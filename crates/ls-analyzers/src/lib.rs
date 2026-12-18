use ls_core::{AnalyzerGroup, AnalyzerMeta, ModuleResult, Result};
use ls_db::SessionDb;
use serde_json::json;

mod attack;
mod coverage;
mod decode;
mod protocols;
mod remaining;
mod gtp;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AnalyzerCatalogEntry {
    pub id: String,
    pub name: String,
    pub group: String,
    pub description: String,
    pub default_enabled: bool,
    pub heavy: bool,
}

pub fn analyzer_catalog() -> Vec<AnalyzerCatalogEntry> {
    serde_json::from_str(include_str!("analyzer_catalog.json")).expect("embedded analyzer catalog must be valid")
}

pub fn implemented_analyzer_ids() -> &'static [&'static str] {
    &["overview", "streams", "http", "dns", "icmp", "ftp", "file_carving", "flags", "tls", "port_scan", "packet_loss", "udp", "arp", "telnet", "ssh", "smtp", "pop3", "imap", "tftp", "snmp", "syslog", "mysql", "postgresql", "mongodb", "redis", "dhcp", "dhcpv6", "ntp", "sqli", "webshell", "cmdi", "var_overwrite", "jndi", "idor", "websocket", "graphql", "secrets", "reverse_shell", "upload_spoof", "web_brute_force", "scanner", "asset_profile", "capture_correlation", "cookie", "xor_payload", "entropy", "smb", "ntlm", "udp_exfil", "fake_tls", "c2", "attack_timeline", "proxy_tunnels", "cs_beacon", "clickfix", "quic", "grpc", "rtsp", "rtmp", "rtp", "sip", "tftp_files", "gtp", "ip_defrag", "pop3_mail", "imap_mail", "mqtt", "coap", "irc", "wechat", "qq", "cms", "rdp", "vnc", "rmcp", "radius", "ike", "ssdp", "stun", "wireguard", "zabbix", "loopback", "opcua", "modbus", "iec104", "cotp", "s7", "mms", "dnp3", "bacnet", "ethernetip", "omron_fins", "profinet", "goose", "lte", "wifi", "bluetooth", "bluetooth_le", "can_pcap", "gnss_track", "mavlink", "someip", "dicom", "hl7", "mctp", "zigbee", "pn_ptcp", "kerberos", "ldap", "ldap_seal", "smb3", "winrm", "k8s", "ad_domain", "wireshark_adapter", "lldp", "network_control", "ospf", "cdp", "network_services", "network_facts", "kcp", "lan_naming", "vpn", "tunnel_decap", "http_objects", "video_streams", "sim_card", "private_protocols", "crs", "app_server_abuse", "cs_callback", "modern_c2", "c2_sessions", "cn_rat", "vshell", "fake_smb_c2", "client_crypto", "yinhu", "threat_intel", "suricata", "tunnel", "covert_channel", "usb_keyboard", "usb_mouse", "usb_hid_reports", "gamepad"]
}

pub trait PcapAnalyzer: Send + Sync {
    fn meta(&self) -> AnalyzerMeta;
    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult>;
}

pub fn core_analyzers() -> Vec<Box<dyn PcapAnalyzer>> {
    let base: Vec<Box<dyn PcapAnalyzer>> = vec![
        Box::new(OverviewAnalyzer),
        Box::new(StreamAnalyzer),
        Box::new(HttpAnalyzer),
        Box::new(DnsAnalyzer),
        Box::new(IcmpAnalyzer),
        Box::new(RtpAnalyzer),
        Box::new(TftpAnalyzer),
        Box::new(IpDefragAnalyzer),
        Box::new(FtpAnalyzer),
        Box::new(FileCarvingAnalyzer),
        Box::new(FlagsAnalyzer),
        Box::new(CovertChannelAnalyzer),
    ];
    base.into_iter().chain(protocols::generic_protocol_analyzers()).chain(attack::attack_analyzers()).chain(coverage::coverage_analyzers()).chain(remaining::remaining_analyzers()).chain(gtp::gtp_analyzers()).collect()
}

pub fn run_analyzers(db: &SessionDb, session_id: &str) -> Result<Vec<ModuleResult>> {
    run_analyzers_with_options(db, session_id, false)
}

pub fn run_analyzers_with_options(db: &SessionDb, session_id: &str, include_manual: bool) -> Result<Vec<ModuleResult>> {
    let catalog = analyzer_catalog();
    let mut out = Vec::new();
    for analyzer in core_analyzers() {
        let id = analyzer.meta().id;
        if std::env::var("LS_TRACE_MODULES").is_ok(){eprintln!("starting {id}");}
        let manual = catalog.iter().find(|e| e.id == id).map(|e| !e.default_enabled).unwrap_or(false);
        if manual && !include_manual { continue; }
        let start=std::time::Instant::now();
        let caught=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||analyzer.analyze(db,session_id)));
        let result = match caught{
            Err(_)=>ModuleResult{module_id:id.into(),summary:json!({"error":"analyzer panicked"}),data:json!({"error":"analyzer panicked"}),artifacts:vec![],warnings:vec![format!("analyzer {id} panicked")]},
            Ok(Err(e))=>{let meta=analyzer.meta();ModuleResult{module_id:id.into(),summary:json!({"error":e.to_string()}),data:json!({"error":e.to_string()}),artifacts:vec![],warnings:vec![format!("analyzer {} failed: {}",meta.name,e)]}},
            Ok(Ok(r))=>r,
        };
        let elapsed=start.elapsed();
        if elapsed.as_millis()>50{eprintln!("analyzer {id} took {}ms",elapsed.as_millis())}
        db.save_module_result(session_id, &result)?;
        out.push(result);
    }
    // artifact deep-decode post-pass: rescan extracted files through recursive decode chains after ALL modules stored artifacts
    {
        let re_flag=regex::bytes::Regex::new(r"(?i)\b[a-z0-9_]*(?:ctf|flag|key)\{[^{}]{4,256}\}").unwrap();
        if let Ok(rows)=db.list_artifacts_for_flags(session_id){
            if std::env::var("LS_TRACE_MODULES").is_ok(){eprintln!("postpass artifact rows: {}",rows.len())}
            if let Some(flags_pos)=out.iter().position(|r|r.module_id=="flags"){
                let mut updated=false;
                {
                    let flags=&mut out[flags_pos];
                    let mut seen=flags.data["flags"].as_array().map(|a|a.iter().filter_map(|x|x["value"].as_str().map(|s|s.to_string())).collect::<std::collections::BTreeSet<_>>()).unwrap_or_default();
                    let mut arr=flags.data["flags"].as_array().cloned().unwrap_or_default();
                    for (name,data) in &rows{
                        if data.len()>512*1024{continue}
                        // direct scan of artifact bytes too (carved files often contain plaintext flags)
                        for m in re_flag.find_iter(data){
                            let value=String::from_utf8_lossy(m.as_bytes()).to_string();
                            if seen.insert(value.clone()){arr.push(json!({"value":value,"encoding":"artifact_plain","artifact":name}));updated=true}
                        }
                        if let Some(dd)=crate::decode::decode_chain(data,2){
                            if let Some(fv)=dd.get("flag").and_then(|v|v.as_str()){
                                let value=fv.to_string();
                                if seen.insert(value.clone()){
                                    let chain=dd.get("chain").and_then(|c|c.as_array()).map(|a|a.iter().filter_map(|x|x.as_str()).collect::<Vec<_>>().join(">")).unwrap_or_default();
                                    arr.push(json!({"value":value,"encoding":format!("chain:{chain}"),"artifact":name}));
                                    updated=true;
                                }
                            }
                        }
                    }
                    // stream-level deep scan: xor/hex-encoded flags sitting directly in tcp/udp streams
                    if let Ok(streams)=db.list_streams(session_id){
                        if let Some(arrv)=streams.as_array(){
                            for s in arrv.iter().take(200){
                                let sid=s["stream_id"].as_i64().unwrap_or(0);
                                if let Ok(chunks)=db.stream_payloads(session_id,sid){
                                    let mut blob=Vec::new();
                                    for (_d,p) in chunks.iter(){
                                        if blob.len()>=256*1024{break}
                                        blob.extend_from_slice(p);
                                    }
                                    if blob.len()<24{continue}
                                    blob.truncate(64*1024);
                                    let pr=blob.iter().take(400).filter(|c|c.is_ascii_graphic()||**c==b' ').count() as f64/blob.len().min(400) as f64;
                                    let ddopt=crate::decode::decode_chain(&blob,2);
                                    if std::env::var("LS_TRACE_MODULES").is_ok(){eprintln!("stream {sid} blob {} pr {:.2} dd {}",blob.len(),pr,ddopt.as_ref().map(|d|d.to_string().chars().take(100).collect::<String>()).unwrap_or_else(||"None".into()))}
                                    if let Some(dd)=ddopt{
                                        if let Some(fv)=dd.get("flag").and_then(|v|v.as_str()){
                                            let value=fv.to_string();
                                            if seen.insert(value.clone()){
                                                let chain=dd.get("chain").and_then(|c|c.as_array()).map(|a|a.iter().filter_map(|x|x.as_str()).collect::<Vec<_>>().join(">")).unwrap_or_default();
                                                arr.push(json!({"value":value,"encoding":format!("stream_chain:{chain}"),"stream_id":sid}));
                                                updated=true;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if updated{
                        flags.data=json!({"flags":arr.clone()});
                        flags.summary=json!({"flags":arr.len()});
                    }
                }
                if updated{
                    let flags=out[flags_pos].clone();
                    let _=db.save_module_result(session_id,&flags);
                }
            }
        }
    }

    if let Some(recovered)=out.iter().find(|r|r.module_id=="sqli").and_then(|r|r.data["blind_injection"]["flags"].as_array()).filter(|x|!x.is_empty()){
        let recovered=recovered.iter().filter_map(|x|x.as_str().map(|s|s.to_string())).collect::<Vec<_>>();
        if let Some(flags)=out.iter_mut().find(|r|r.module_id=="flags"){
            if let Some(arr)=flags.data["flags"].as_array_mut(){
                let mut seen=arr.iter().filter_map(|x|x["value"].as_str().map(|s|s.to_string())).collect::<std::collections::BTreeSet<_>>();
                for value in recovered{if seen.insert(value.clone()){arr.push(json!({"value":value,"encoding":"blind_sqli"}))}}
                flags.summary=json!({"flags":arr.len()});
                db.save_module_result(session_id,flags)?;
            }
        }
    }
    Ok(out)
}

pub(crate) fn result(id: &str, summary: serde_json::Value, data: serde_json::Value) -> ModuleResult {
    ModuleResult { module_id: id.into(), summary, data, artifacts: vec![], warnings: vec![] }
}

pub(crate) fn lossy_preview(bytes: &[u8], max: usize) -> String {
    let mut s = String::from_utf8_lossy(&bytes[..bytes.len().min(max)]).to_string();
    s = s.chars().map(|c| if c.is_control() && c != '\n' && c != '\r' && c != '\t' { '.' } else { c }).collect();
    s
}

pub(crate) fn safe_tail(text:&str,start:usize,max_len:usize)->&str{
    let mut end=(start+max_len).min(text.len());
    while end>start&&!text.is_char_boundary(end){end-=1}
    text.get(start..end).unwrap_or("")
}


struct RtpAnalyzer;
impl PcapAnalyzer for RtpAnalyzer {
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta { id:"rtp", name:"RTP/VoIP", group:AnalyzerGroup::Media, description:"RTP 音视频流识别、G.711 u-law/A-law 解码并导出 WAV 音频文件", default_enabled:true, heavy:false } }
    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult> {
        let mut stmt = db.conn.prepare("SELECT packet_no,src,dst,sport,dport,payload,summary_json FROM packets WHERE session_id=?1 AND protocol='udp' ORDER BY packet_no").map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let rows = stmt.query_map(rusqlite::params![session_id], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,i64>(3)?,r.get::<_,i64>(4)?,r.get::<_,Vec<u8>>(5)?))).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        // flows keyed by (src,dst,sport,dport,ssrc,pt)
        let mut flows=std::collections::BTreeMap::<(String,String,i64,i64,u32,u8),Vec<(u16,u32,Vec<u8>,i64)>>::new();
        for row in rows {
            let (pno,src,dst,sport,dport,payload) = row.map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
            if payload.len()<13{continue}
            let b0=payload[0];
            if b0>>6!=2{continue}
            let cc=(b0&0x0f) as usize;
            let x=(b0>>4)&1;
            let pt=payload[1]&0x7f;
            let marker=payload[1]&0x80!=0;
            let _=marker;
            if cc>4{continue}
            let hdr=12+cc*4+if x==1{4}else{0};
            if payload.len()<hdr+4{continue}
            // audio payload types only (avoid misdetecting random udp): static audio pts + dynamic range
            let audio_pt=matches!(pt,0|3|4|8|9|10|11|14|15|18|33|26)||(96..=127).contains(&pt);
            if !audio_pt{continue}
            let seq=u16::from_be_bytes([payload[2],payload[3]]);
            let ts=u32::from_be_bytes([payload[4],payload[5],payload[6],payload[7]]);
            let ssrc=u32::from_be_bytes([payload[8],payload[9],payload[10],payload[11]]);
            let body=payload[hdr..].to_vec();
            if body.is_empty(){continue}
            flows.entry((src.clone().unwrap_or_default(),dst.clone().unwrap_or_default(),sport,dport,ssrc,pt)).or_default().push((seq,ts,body,pno));
        }
        let mut streams_out=Vec::new();
        let mut saved=0usize;
        for ((src,dst,sport,dport,ssrc,pt),mut plist) in flows {
            if plist.len()<10{continue}
            plist.sort_by_key(|(seq,_,_,_)|*seq);
            let mut audio=Vec::new();
            for (_,_,b,_) in &plist{audio.extend_from_slice(b)}
            let codec=match pt{0=>"PCMU",8=>"PCMA",3=>"GSM",9=>"G722",18=>"G729",33=>"MP2T/video",26=>"JPEG-video",_=>"dynamic/unknown"};
            let mut wav_name=None;
            if pt==33||(!matches!(pt,0|3|4|8|9|10|11|14|15|18)&&audio.len()>=188&&audio[0]==0x47){
                // MPEG-TS video: concatenate payloads into playable .ts
                let name=format!("rtp_{ssrc:x}_video.ts");
                if let Ok(_a)=db.store_file_artifact(session_id,"rtp_video",&name,Some("video/mp2t"),&audio,serde_json::json!({"src":src,"dst":dst,"ssrc":ssrc,"codec":codec,"packets":plist.len()})){
                    saved+=1;wav_name=Some(name);
                }
            }else if pt==0||pt==8{
                let pcm:Vec<u8>=audio.iter().flat_map(|b|{
                    let v=if pt==0{ulaw_to_pcm(*b)}else{alaw_to_pcm(*b)};
                    v.to_le_bytes()
                }).collect();
                let wav=build_wav(&pcm,8000,1,16);
                let name=format!("rtp_{ssrc:x}_{}.wav",if pt==0{"pcmu"}else{"pcma"});
                if let Ok(_a)=db.store_file_artifact(session_id,"rtp_audio",&name,Some("audio/wav"),&wav,serde_json::json!({"src":src,"dst":dst,"ssrc":ssrc,"codec":codec,"packets":plist.len()})){
                    saved+=1;wav_name=Some(name);
                }
            }else{
                // unknown/dynamic codec: save raw payload for manual analysis
                let name=format!("rtp_{ssrc:x}_pt{pt}.raw");
                if let Ok(_a)=db.store_file_artifact(session_id,"rtp_raw",&name,Some("application/octet-stream"),&audio,serde_json::json!({"src":src,"dst":dst,"ssrc":ssrc,"codec":codec,"packets":plist.len()})){
                    saved+=1;wav_name=Some(name);
                }
            }
            let first_ts=plist.first().map(|(_,t,_,_)|*t).unwrap_or(0);
            let last_ts=plist.last().map(|(_,t,_,_)|*t).unwrap_or(0);
            streams_out.push(serde_json::json!({"src":src,"dst":dst,"sport":sport,"dport":dport,"ssrc":format!("{ssrc:x}"),"payload_type":pt,"codec":codec,"packets":plist.len(),"payload_bytes":audio.len(),"duration_ticks":last_ts.wrapping_sub(first_ts),"artifact":wav_name}));
        }
        Ok(result("rtp", serde_json::json!({"streams":streams_out.len(),"artifacts_saved":saved}), serde_json::json!({"streams":streams_out,"artifacts_saved":saved})))
    }
}

fn ulaw_to_pcm(u:u8)->i16{
    let u=!u;
    let sign=(u&0x80)as i32;
    let exponent=((u>>4)&0x07)as i32;
    let mantissa=(u&0x0f)as i32;
    let mut sample=((mantissa<<3)+0x84)<<exponent;
    sample-=0x84;
    if sign!=0{-sample as i16}else{sample as i16}
}
fn alaw_to_pcm(a:u8)->i16{
    let a=a^0x55;
    let sign=(a&0x80)as i32;
    let exponent=((a>>4)&0x07)as i32;
    let mantissa=(a&0x0f)as i32;
    let sample=if exponent==0{(mantissa<<4)+8}else{((mantissa<<4)+0x108)<<(exponent-1)};
    if sign!=0{sample as i16}else{-(sample as i16)}
}
fn build_wav(pcm:&[u8],rate:u32,channels:u16,bits:u16)->Vec<u8>{
    let byte_rate=rate*channels as u32*bits as u32/8;
    let block_align=(channels*bits/8) as u16;
    let data_len=pcm.len() as u32;
    let mut w=Vec::with_capacity(44+pcm.len());
    w.extend_from_slice(b"RIFF");
    w.extend_from_slice(&(36+data_len).to_le_bytes());
    w.extend_from_slice(b"WAVE");
    w.extend_from_slice(b"fmt ");
    w.extend_from_slice(&16u32.to_le_bytes());
    w.extend_from_slice(&1u16.to_le_bytes());
    w.extend_from_slice(&channels.to_le_bytes());
    w.extend_from_slice(&rate.to_le_bytes());
    w.extend_from_slice(&byte_rate.to_le_bytes());
    w.extend_from_slice(&block_align.to_le_bytes());
    w.extend_from_slice(&bits.to_le_bytes());
    w.extend_from_slice(b"data");
    w.extend_from_slice(&data_len.to_le_bytes());
    w.extend_from_slice(pcm);
    w
}


struct TftpAnalyzer;
impl PcapAnalyzer for TftpAnalyzer {
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta { id:"tftp_files", name:"TFTP 文件重组", group:AnalyzerGroup::Files, description:"TFTP RRQ/WRQ 传输识别、按块号重组文件并导出 artifact", default_enabled:true, heavy:false } }
    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult> {
        let mut stmt = db.conn.prepare("SELECT packet_no,src,dst,sport,dport,payload FROM packets WHERE session_id=?1 AND protocol='udp' ORDER BY packet_no").map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let rows = stmt.query_map(rusqlite::params![session_id], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,i64>(3)?,r.get::<_,i64>(4)?,r.get::<_,Vec<u8>>(5)?))).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        struct Transfer{filename:String,client:String,server:String,data_from_server:bool,blocks:std::collections::BTreeMap<u16,Vec<u8>>,last_block:Option<u16>,err:Option<String>}
        let mut transfers:Vec<Transfer>=Vec::new();
        let mut pkts=Vec::new();
        for row in rows {
            let r=row.map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
            pkts.push(r);
        }
        for (pno,src,dst,sport,dport,payload) in &pkts {
            if payload.len()<4||payload[0]!=0{continue}
            let op=payload[1];
            let (Some(src),Some(dst))=(src.clone(),dst.clone())else{continue};
            if op==1||op==2{
                // RRQ/WRQ: opcode + filename  + mode 
                let rest=&payload[2..];
                if let Some(zpos)=rest.iter().position(|b|*b==0){
                    let filename=String::from_utf8_lossy(&rest[..zpos]).to_string();
                    if filename.is_empty()||filename.len()>200{continue}
                    transfers.push(Transfer{filename,client:src.clone(),server:dst.clone(),data_from_server:op==1,blocks:std::collections::BTreeMap::new(),last_block:None,err:None});
                }
            }else if op==3{
                let block=u16::from_be_bytes([payload[2],payload[3]]);
                // attribute to matching open transfer: data direction determines match
                for t in transfers.iter_mut(){
                    let expected_src=if t.data_from_server{&t.server}else{&t.client};
                    let expected_dst=if t.data_from_server{&t.client}else{&t.server};
                    if src==*expected_src&&dst==*expected_dst{
                        t.blocks.entry(block).or_insert_with(||payload[4..].to_vec());
                        if payload.len()<516{t.last_block=Some(block)}
                    }
                }
            }else if op==5&&payload.len()>4{
                let msg=String::from_utf8_lossy(&payload[4..]).trim_end_matches(char::from(0)).to_string();
                for t in transfers.iter_mut(){
                    if (src==t.server&&dst==t.client)||(src==t.client&&dst==t.server){t.err=Some(msg.clone())}
                }
            }
        }
        let mut out=Vec::new();let mut saved=0usize;
        for t in transfers{
            let total_blocks=t.blocks.len();
            let mut data=Vec::new();
            let complete=if let Some(last)=t.last_block{
                let mut ok=true;
                for b in 1..=last{
                    if let Some(chunk)=t.blocks.get(&b){data.extend_from_slice(chunk)}else{ok=false;break}
                }
                ok
            }else{
                for (_,chunk) in &t.blocks{data.extend_from_slice(chunk)}
                false
            };
            let mut art=None;
            if data.len()>0{
                let name=format!("tftp_{}",t.filename.replace('/',"_").replace(char::from(92u8),"_"));
                if let Ok(a)=db.store_file_artifact(session_id,"tftp_file",&name,None,&data,serde_json::json!({"client":t.client,"server":t.server,"filename":t.filename,"complete":complete})){
                    saved+=1;art=Some(a.get("name").cloned().unwrap_or(serde_json::Value::String(name.clone())));
                }
            }
            out.push(serde_json::json!({"filename":t.filename,"client":t.client,"server":t.server,"direction":if t.data_from_server{"download"}else{"upload"},"blocks":total_blocks,"bytes":data.len(),"complete":complete,"error":t.err,"artifact":art}));
        }
        Ok(result("tftp_files", serde_json::json!({"transfers":out.len(),"files_saved":saved}), serde_json::json!({"transfers":out,"files_saved":saved})))
    }
}

struct OverviewAnalyzer;
impl PcapAnalyzer for OverviewAnalyzer {
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta { id:"overview", name:"分析概览", group:AnalyzerGroup::Overview, description:"包数、协议分布、会话数和时间范围", default_enabled:true, heavy:false } }
    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult> {
        let packets = db.packet_count(session_id)?;
        let protocols = db.protocol_counts(session_id)?;
        let streams = db.list_streams(session_id)?;
        let stream_count = streams.as_array().map(|x| x.len()).unwrap_or(0);
        Ok(result("overview", json!({"packets":packets,"streams":stream_count}), json!({"packet_count":packets,"stream_count":stream_count,"protocols":protocols})))
    }
}

struct StreamAnalyzer;
impl PcapAnalyzer for StreamAnalyzer {
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta { id:"streams", name:"数据流", group:AnalyzerGroup::Overview, description:"TCP/UDP 会话清单和双向字节统计", default_enabled:true, heavy:false } }
    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult> {
        let streams = db.list_streams(session_id)?;
        let count = streams.as_array().map(|x| x.len()).unwrap_or(0);
        Ok(result("streams", json!({"streams":count}), json!({"streams":streams})))
    }
}

struct HttpAnalyzer;
impl PcapAnalyzer for HttpAnalyzer {
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta { id:"http", name:"HTTP", group:AnalyzerGroup::Webapp, description:"HTTP 请求/响应、Host、路径、状态码、长连接多请求和对象线索", default_enabled:true, heavy:false } }
    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult> {
        let streams = db.list_streams(session_id)?;
        let mut exchanges = Vec::new();
        let req_re=regex::Regex::new(r"(?m)^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)\s+([^\s]+)\s+HTTP/(1\.[01]|2)").unwrap();
        let host_re=regex::Regex::new(r"(?im)^host:\s*([^\r\n]+)").unwrap();
        let ua_re=regex::Regex::new(r"(?im)^User-Agent:\s*([^\r\n]+)").unwrap();
        let ctype_re=regex::Regex::new(r"(?im)^Content-Type:\s*([^\r\n]+)").unwrap();
        let referer_re=regex::Regex::new(r"(?im)^Referer:\s*([^\r\n]+)").unwrap();
        let status_re=regex::Regex::new(r"HTTP/1\.[01]\s+(\d{3})").unwrap();
        if let Some(arr) = streams.as_array() {
            for s in arr {
                let sid = s["stream_id"].as_i64().unwrap_or(0);
                let chunks = db.stream_payloads(session_id, sid)?;
                let mut dirs=[Vec::new(),Vec::new()];
                for (dir,p) in chunks.iter() { if (*dir as usize)<2{dirs[*dir as usize].extend_from_slice(p)} }
                let text0=lossy_preview(&dirs[0],16384);let text1=lossy_preview(&dirs[1],16384);
                let server_dir=if [80,8080,8000,8081,8888].contains(&(s["port_a"].as_i64().unwrap_or(0) as u16)){0}else if [80,8080,8000,8081,8888].contains(&(s["port_b"].as_i64().unwrap_or(0) as u16)){1}else if req_re.is_match(&text0)&&!req_re.is_match(&text1){1}else{0};
                let req_dir=1-server_dir;let c2s=&dirs[req_dir];let s2c=&dirs[server_dir];
                let text=lossy_preview(c2s,131072);let rtext=lossy_preview(s2c,8192);
                let statuses=status_re.captures_iter(&rtext).map(|c|c[1].parse::<u16>().unwrap_or(0)).collect::<Vec<_>>();
                let matches=req_re.captures_iter(&text).collect::<Vec<_>>();
                for (idx,cap) in matches.iter().enumerate(){
                    let tail=safe_tail(&text,cap.get(0).unwrap().end(),4096);
                    let host=host_re.captures(tail).map(|x|x[1].trim().to_string());
                    let ua=ua_re.captures(tail).map(|x|x[1].trim().to_string());
                    let ctype=ctype_re.captures(tail).map(|x|x[1].trim().to_string());
                    let referer=referer_re.captures(tail).map(|x|x[1].trim().to_string());
                    let body_start=text.as_bytes()[cap.get(0).unwrap().end()..].windows(4).position(|w|w==[13u8,10,13,10]).map(|p|cap.get(0).unwrap().end()+p+4);
                    let gzip_ce=tail.to_ascii_lowercase().contains("content-encoding: gzip")||tail.to_ascii_lowercase().contains("content-encoding:gzip");
                    let req_body=if gzip_ce{
                        // locate gzip magic in the RAW stream bytes (lossy text corrupts binary bodies)
                        let raw_full:&[u8]=&c2s;
                        let gzpos=raw_full.windows(3).position(|w|w==[0x1f,0x8b,0x08]);
                        gzpos.and_then(|gp|{
                            use std::io::Read;
                            let mut dec=flate2::read::GzDecoder::new(&raw_full[gp..]);
                            let mut buf=Vec::new();
                            if dec.read_to_end(&mut buf).is_ok()&&!buf.is_empty(){Some(lossy_preview(&buf,2048))}else{None}
                        }).or_else(||body_start.map(|bp|lossy_preview(&text.as_bytes()[bp..(bp+2048).min(text.len())],2048)))
                    }else{
                        body_start.map(|bp|lossy_preview(&text.as_bytes()[bp..(bp+2048).min(text.len())],2048))
                    };
                    exchanges.push(json!({"stream_id":sid,"request_index":idx+1,"method":cap[1].to_string(),"uri":cap[2].to_string(),"http_version":cap[3].to_string(),"host":host,"user_agent":ua,"content_type":ctype,"referer":referer,"request_body":req_body,"status":statuses.get(idx).copied().or_else(||statuses.first().copied()),"request_preview":lossy_preview(&c2s,512),"response_preview":lossy_preview(&s2c,512)}));
                }
            }
        }
        Ok(result("http", json!({"exchanges":exchanges.len()}), json!({"exchanges":exchanges})))
    }
}

struct DnsAnalyzer;
impl PcapAnalyzer for DnsAnalyzer {
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta { id:"dns", name:"DNS", group:AnalyzerGroup::Network, description:"DNS 查询名、类型和响应统计", default_enabled:true, heavy:false } }
    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult> {
        let mut stmt = db.conn.prepare("SELECT packet_no,sport,dport,payload FROM packets WHERE session_id=?1 AND protocol='udp' AND (sport=53 OR dport=53)").map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let rows = stmt.query_map(rusqlite::params![session_id], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,Option<i64>>(1)?,r.get::<_,Option<i64>>(2)?,r.get::<_,Vec<u8>>(3)?))).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let mut queries = Vec::new();
        for row in rows {
            let (packet_no,sport,dport,payload) = row.map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
            if let Some(msg) = parse_dns_message(&payload) {
                queries.push(json!({"packet_no":packet_no,"sport":sport,"dport":dport,"response":sport==Some(53),"id":msg["id"],"qr":msg["qr"],"opcode":msg["opcode"],"rcode":msg["rcode"],"questions":msg["questions"],"answers":msg["answers"],"name":msg["questions"].as_array().and_then(|x|x.first()).map(|q|q["name"].clone()).unwrap_or(json!(null))}));
            }
        }
        Ok(result("dns", json!({"queries":queries.len()}), json!({"queries":queries})))
    }
}

fn dns_query_name(p: &[u8]) -> Option<String> {
    if p.len() < 13 { return None; }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < p.len() {
        let len = p[pos] as usize;
        if len == 0 { break; }
        if len > 63 || pos + 1 + len > p.len() { return None; }
        labels.push(String::from_utf8_lossy(&p[pos+1..pos+1+len]).to_string());
        pos += 1 + len;
        if labels.len() > 32 { return None; }
    }
    if labels.is_empty() { None } else { Some(labels.join(".")) }
}


fn dns_name(p:&[u8],mut pos:usize,depth:u8)->Option<(String,usize)>{
    if depth>12{return None}
    let mut labels=Vec::new();let mut consumed=None;let mut jumped=false;
    while pos<p.len(){
        let len=p[pos] as usize;
        if len==0{pos+=1;if consumed.is_none(){consumed=Some(pos)}break}
        if len&0xc0==0xc0{
            if pos+1>=p.len(){return None}
            let ptr=(((len&0x3f)<<8)|p[pos+1] as usize) as usize;
            if !jumped{consumed=Some(pos+2)}
            if let Some((suffix,_))=dns_name(p,ptr,depth+1){if !suffix.is_empty(){labels.push(suffix)}}
            pos+=2;break;
        }
        if len>63||pos+1+len>p.len(){return None}
        labels.push(String::from_utf8_lossy(&p[pos+1..pos+1+len]).to_string());pos+=1+len;
        if labels.len()>64{return None}
    }
    let end=consumed.unwrap_or(pos);
    Some((labels.iter().filter(|x|!x.is_empty()).cloned().collect::<Vec<_>>().join("."),end))
}

fn dns_type_name(t:u16)->&'static str{match t{1=>"A",2=>"NS",5=>"CNAME",6=>"SOA",12=>"PTR",15=>"MX",16=>"TXT",28=>"AAAA",33=>"SRV",255=>"ANY",_=>"UNKNOWN"}}

pub(crate) fn parse_dns_message(p:&[u8])->Option<serde_json::Value>{
    if p.len()<12{return None}
    let id=u16::from_be_bytes([p[0],p[1]]);let flags=u16::from_be_bytes([p[2],p[3]]);
    let qd=u16::from_be_bytes([p[4],p[5]]) as usize;let an=u16::from_be_bytes([p[6],p[7]]) as usize;
    let mut pos=12usize;let mut questions=Vec::new();
    for _ in 0..qd.min(32){
        let (name,end)=dns_name(p,pos,0)?;pos=end;
        if pos+4>p.len(){return None}
        let qtype=u16::from_be_bytes([p[pos],p[pos+1]]);let qclass=u16::from_be_bytes([p[pos+2],p[pos+3]]);pos+=4;
        questions.push(json!({"name":name,"type":dns_type_name(qtype),"type_code":qtype,"class":qclass}));
    }
    let mut answers=Vec::new();
    for _ in 0..an.min(128){
        let Some((name,end))=dns_name(p,pos,0) else{break};pos=end;
        if pos+10>p.len(){break}
        let typ=u16::from_be_bytes([p[pos],p[pos+1]]);let class=u16::from_be_bytes([p[pos+2],p[pos+3]]);let ttl=u32::from_be_bytes([p[pos+4],p[pos+5],p[pos+6],p[pos+7]]);let rdlen=u16::from_be_bytes([p[pos+8],p[pos+9]]) as usize;pos+=10;
        if pos+rdlen>p.len(){break}
        let rd=&p[pos..pos+rdlen];
        let value=match typ{
            1 if rdlen==4=>json!(rd.iter().map(|x|x.to_string()).collect::<Vec<_>>().join(".")),
            28 if rdlen==16=>json!(format!("{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}",u16::from_be_bytes([rd[0],rd[1]]),u16::from_be_bytes([rd[2],rd[3]]),u16::from_be_bytes([rd[4],rd[5]]),u16::from_be_bytes([rd[6],rd[7]]),u16::from_be_bytes([rd[8],rd[9]]),u16::from_be_bytes([rd[10],rd[11]]),u16::from_be_bytes([rd[12],rd[13]]),u16::from_be_bytes([rd[14],rd[15]]))),
            5|2|12=>dns_name(p,pos,0).map(|x|json!(x.0)).unwrap_or(json!(hex::encode(rd))),
            16=>{let mut parts=Vec::new();let mut q=0;while q<rdlen{let l=rd[q] as usize;q+=1;if q+l>rdlen{break}parts.push(String::from_utf8_lossy(&rd[q..q+l]).to_string());q+=l}json!(parts)},
            _=>json!(hex::encode(rd))
        };
        answers.push(json!({"name":name,"type":dns_type_name(typ),"type_code":typ,"class":class,"ttl":ttl,"data":value}));
        pos+=rdlen;
    }
    Some(json!({"id":id,"qr":flags&0x8000!=0,"opcode":(flags>>11)&0xf,"rcode":flags&0xf,"questions":questions,"answers":answers}))
}

fn decycled_single_byte_channel(chunks:&[Vec<u8>])->Option<(usize,usize,Vec<u8>)>{
    if chunks.len()<26{return None}
    let single=chunks.iter().filter(|c|c.len()==1).count();
    if single*5<chunks.len()*4{return None}
    let s=chunks.iter().filter_map(|c|if c.len()==1{Some(c[0])}else{None}).collect::<Vec<u8>>();
    if s.len()<24{return None}
    for period in 2..=32usize{
        if s.len()<period*3{continue}
        let total=s.len()-period;
        let matches=(period..s.len()).filter(|i|s[*i]==s[*i-period]).count();
        if matches*4<total*3{continue}
        let mut best:Option<(i64,usize,Vec<u8>)>=None;
        for phase in 0..period{
            let out=(phase..s.len()).step_by(period).map(|i|s[i]).collect::<Vec<u8>>();
            if out.len()<8{continue}
            let printable=out.iter().filter(|b|b.is_ascii_graphic()||**b==b' ').count();
            if printable*5<out.len()*4{continue}
            let unique=out.iter().collect::<std::collections::BTreeSet<_>>().len() as i64;
            let punct=out.iter().filter(|b|matches!(**b,b'_'|b'{'|b'}'|b'-'|b'['|b']'|b'('|b')'|b'0'..=b'9')).count() as i64;
            let score=unique*100+punct*8+out.len().min(200) as i64;
            if best.as_ref().map(|x|score>x.0).unwrap_or(true){best=Some((score,phase,out))}
        }
        if let Some((_,phase,out))=best{return Some((period,phase,out))}
    }
    None
}

struct IcmpAnalyzer;
impl PcapAnalyzer for IcmpAnalyzer {
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta { id:"icmp", name:"ICMP", group:AnalyzerGroup::Network, description:"ICMP 包统计、隧道/隐写 payload 线索和可打印数据重组", default_enabled:true, heavy:false } }
    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult> {
        let mut stmt = db.conn.prepare("SELECT packet_no,src,dst,length(payload),payload,summary_json FROM packets WHERE session_id=?1 AND protocol='icmp' ORDER BY packet_no").map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let rows = stmt.query_map(rusqlite::params![session_id], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,i64>(3)?,r.get::<_,Vec<u8>>(4)?,r.get::<_,String>(5)?))).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let mut packets = Vec::new();let mut flows=std::collections::BTreeMap::<(String,String),Vec<Vec<u8>>>::new();
        let mut len_flows=std::collections::BTreeMap::<(String,String),Vec<(i64,bool)>>::new();
        let mut last_echo=std::collections::BTreeMap::<(String,String),(Vec<u8>,bool)>::new();
        for row in rows {
            let (packet_no,src,dst,len,payload,sumtxt) = row.map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
            let sum:serde_json::Value=serde_json::from_str(&sumtxt).unwrap_or_default();
            let icmp_type=sum["icmp_type"].as_u64().unwrap_or(0) as u8;let code=sum["icmp_code"].as_u64().unwrap_or(0) as u8;let data:&[u8]=&payload;
            let printable=if data.is_empty(){0.0}else{data.iter().filter(|b|b.is_ascii_graphic()||**b==b' '||**b==b'\r'||**b==b'\n').count() as f64/data.len() as f64};
            if printable>0.65&&!data.is_empty()&&icmp_type!=8{
                if let (Some(a),Some(b))=(src.clone(),dst.clone()){flows.entry((a,b)).or_default().push(data.to_vec())}
            }
            if icmp_type==8&&!data.is_empty(){
                if let (Some(a),Some(b))=(src.clone(),dst.clone()){flows.entry((a,b)).or_default().push(data.to_vec())}
            }
            if icmp_type==8{
                if let (Some(a),Some(b))=(src.clone(),dst.clone()){len_flows.entry((a,b)).or_default().push((len,data.iter().all(|b|*b==0)))}
            }
            packets.push(json!({"packet_no":packet_no,"src":src,"dst":dst,"icmp_type":icmp_type,"code":code,"payload_len":len,"data_len":data.len(),"printable_ratio":printable,"preview":lossy_preview(data,96)}));
        }
        let mut reassembled=Vec::new();
        for ((src,dst),chunks) in flows{
            // loopback captures duplicate each packet exactly once; detect pairwise duplication first
            let pairs=chunks.len().saturating_sub(1);
            let dups=chunks.windows(2).filter(|w|w[0]==w[1]).count();
            let mut data=Vec::new();
            if pairs>=6&&dups*2>=pairs{
                // alternating collapse: keep,drop,keep,drop — genuine repeated bytes survive
                let mut prev:Option<&Vec<u8>>=None;let mut prev_kept=false;
                for c in &chunks{
                    let is_dup=prev==Some(c)&&prev_kept;
                    if !is_dup{data.extend_from_slice(c)}
                    prev=Some(c);prev_kept=!is_dup;
                }
            }else{
                for c in &chunks{data.extend_from_slice(c)}
            }
            // null-stripping: captures like icmp3 carry "50   "-style padded bytes
            let stripped:Vec<u8>=if data.iter().filter(|b|**b==0).count()*5>data.len(){data.iter().copied().filter(|b|*b!=0).collect()}else{data.clone()};
            let text=String::from_utf8_lossy(&stripped).to_string();
            let hexish=text.chars().filter(|c|c.is_ascii_hexdigit()).collect::<String>();
            let hex_raw=if hexish.len()>=16&&hexish.len()%2==0{hex::decode(&hexish).ok()}else{None};
            let hex_decoded=hex_raw.as_ref().map(|b|String::from_utf8_lossy(b).to_string());
            // covert-file carving: if the channel payload is a file (image/zip/exe/audio...), save it as an artifact
            let mut carved_name=None;
            let candidates:Vec<(&str,&[u8])>={
                let mut v:Vec<(&str,&[u8])>=vec![("raw",&stripped)];
                if let Some(hb)=&hex_raw{v.push(("hex",hb))}
                v
            };
            for (enc,blob) in candidates{
                if let Some((offset,ext,mime))=detect_file_magic(blob){
                    let carved=&blob[offset..];
                    if carved.len()>=16{
                        let name=format!("icmp_covert_{}_{}.{}",src.replace('.',"_"),enc,ext);
                        if let Ok(_a)=db.store_file_artifact(session_id,"covert_file",&name,Some(mime),carved,serde_json::json!({"src":src,"dst":dst,"encoding":enc,"magic_offset":offset})){
                            carved_name=Some(name);
                        }
                        break;
                    }
                }
            }
            let mut decycled_info=json!(null);
            if let Some((period,phase,bytes))=decycled_single_byte_channel(&chunks){
                let printable=bytes.iter().filter(|b|b.is_ascii_graphic()||**b==b' ').count();
                let dtext=String::from_utf8_lossy(&bytes).to_string();
                let mut artifact=None;
                if bytes.len()>=8&&printable*5>=bytes.len()*4{
                    let clean_src=src.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).collect::<String>();
                    let clean_dst=dst.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).collect::<String>();
                    let name=format!("icmp_decycled_{clean_src}_{clean_dst}.txt");
                    artifact=db.store_file_artifact(session_id,"icmp_decycled_text",&name,Some("text/plain"),&bytes,serde_json::json!({"src":src,"dst":dst,"period":period,"phase":phase})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
                }
                decycled_info=json!({"period":period,"phase":phase,"bytes":bytes.len(),"text":dtext.chars().take(1000).collect::<String>(),"artifact":artifact});
            }
            reassembled.push(json!({"src":src,"dst":dst,"bytes":data.len(),"text":text.chars().take(2000).collect::<String>(),"hexish_decode":hex_decoded,"carved_file":carved_name,"decycled_single_byte":decycled_info,"entropy":shannon_entropy(&data)}));
        }
        let mut len_channels=Vec::new();
        for ((src,dst),lens) in &len_flows{
            let zeros=lens.iter().filter(|(_,z)|*z).count();
            if lens.len()<8||zeros*5<lens.len()*4{continue}
            let all:Vec<u8>=lens.iter().map(|(l,_)|(*l&0xff) as u8).collect();
            let printable_count=all.iter().filter(|b|(32u8..=126u8).contains(b)).count();
            // accept if mostly printable OR has a long printable prefix (e.g. FLAG[ + binary tail)
            let mut prefix=0usize;
            for b in &all{if (32u8..=126u8).contains(b){prefix+=1}else{break}}
            if printable_count*5<lens.len()*4&&prefix<5{continue}
            let text:String=all.iter().map(|b|if (32u8..=126u8).contains(b){*b as char}else{'.'}).collect();
            len_channels.push(json!({"src":src,"dst":dst,"channel":"icmp_payload_length","packets":lens.len(),"printable_prefix":prefix,"text":text}));
        }
        Ok(result("icmp", json!({"packets":packets.len(),"reassembled_flows":reassembled.len(),"len_channels":len_channels.len()}), json!({"packets":packets,"reassembled_flows":reassembled,"len_channels":len_channels})))
    }
}



struct IpDefragAnalyzer;
impl PcapAnalyzer for IpDefragAnalyzer {
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta { id:"ip_defrag", name:"IP 分片重组", group:AnalyzerGroup::Network, description:"IPv4 分片按 ip_id 重组,内容扫描 flag/文件 carving", default_enabled:true, heavy:false } }
    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult> {
        // first fragments: protocol udp/tcp/icmp with mf flag set; later fragments: protocol ip_fragment
        let mut stmt = db.conn.prepare("SELECT packet_no,src,dst,sport,dport,protocol,payload,summary_json FROM packets WHERE session_id=?1 AND (protocol='ip_fragment' OR summary_json LIKE '%ip_frag_mf\":true%') ORDER BY packet_no").map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let rows = stmt.query_map(rusqlite::params![session_id], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Option<i64>>(3)?,r.get::<_,Option<i64>>(4)?,r.get::<_,String>(5)?,r.get::<_,Vec<u8>>(6)?,r.get::<_,String>(7)?))).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        use std::collections::BTreeMap;
        struct Frag{offset:usize,data:Vec<u8>,first:bool,hlen:usize}
        let mut groups=BTreeMap::<String,Vec<Frag>>::new();
        for row in rows{
            let (_pno,src,dst,sport,dport,proto,payload,sumtxt)=row.map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
            let sum:serde_json::Value=serde_json::from_str(&sumtxt).unwrap_or_default();
            let ip_id=sum["ip_id"].as_u64().unwrap_or(0);
            let offset=sum["ip_frag_offset"].as_u64().unwrap_or(0) as usize;
            let mf=sum["ip_frag_mf"].as_bool().unwrap_or(false);
            let first=offset==0;
            if first&&!mf{continue}
            let iproto=if proto=="ip_fragment"{sum["ip_proto"].as_u64().unwrap_or(0) as u8}else{match proto.as_str(){"tcp"=>6,"udp"=>17,"icmp"=>1,_=>0}};
            let hlen=match iproto{17|1=>8,6=>20,_=>8};
            let key=format!("{}>{}:id{}",src.clone().unwrap_or_default(),dst.clone().unwrap_or_default(),ip_id);
            let _=(sport,dport);
            groups.entry(key).or_default().push(Frag{offset,data:payload,first,hlen});
        }
        let flag_re=regex::bytes::Regex::new(r"(?i)\b[a-z0-9_]*(?:ctf|flag|key)\{[^{}]{4,256}\}").unwrap();
        let mut out=Vec::new();let mut saved=0usize;
        for (key,frags) in &groups{
            if frags.len()<2{continue}
            // payload-space sparse buffer: first fragment payload starts at hlen in datagram space
            let mut buf=BTreeMap::<usize,u8>::new();
            let mut minstart=None;
            for f in frags{
                if f.first{
                    minstart=Some(f.hlen);
                    for (i,b) in f.data.iter().enumerate(){buf.insert(f.hlen+i,*b);}
                }else{
                    let start=f.offset;
                    for (i,b) in f.data.iter().enumerate(){buf.insert(start+i,*b);}
                }
            }
            let hlen=minstart.unwrap_or(8);
            // contiguous transport-payload reconstruction starting at hlen
            let mut data=Vec::new();
            let mut pos=hlen;
            while let Some(b)=buf.get(&pos){data.push(*b);pos+=1}
            if data.len()<8{continue}
            let flags_found:Vec<String>=flag_re.find_iter(&data).take(3).map(|m|String::from_utf8_lossy(m.as_bytes()).to_string()).collect();
            let pr=if data.is_empty(){0.0}else{data.iter().filter(|b|b.is_ascii_graphic()||**b==b' ').count() as f64/data.len() as f64};
            let mut carved=None;
            if let Some((offset,ext,mime))=detect_file_magic(&data){
                let blob=&data[offset..];
                if blob.len()>=16{
                    let name=format!("defrag_{}.{}",key.replace(['>','.',':'],"_"),ext);
                    if let Ok(_a)=db.store_file_artifact(session_id,"defrag_file",&name,Some(mime),blob,serde_json::json!({"group":key})){
                        saved+=1;carved=Some(name);
                    }
                }
            }
            out.push(json!({"group":key,"fragments":frags.len(),"reassembled_bytes":data.len(),"printable_ratio":pr,"preview":lossy_preview(&data,300),"flags":flags_found,"carved_file":carved}));
        }
        Ok(result("ip_defrag", json!({"groups":out.len(),"files_saved":saved}), json!({"groups":out,"files_saved":saved})))
    }
}

struct CovertChannelAnalyzer;
impl PcapAnalyzer for CovertChannelAnalyzer {
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta { id:"covert_channel", name:"Covert Channels", group:AnalyzerGroup::Network, description:"侧信道隐写检测: IP id/TTL/TCP seq/ICMP checksum/时序通道", default_enabled:true, heavy:false } }
    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult> {
        let mut stmt = db.conn.prepare("SELECT packet_no,ts_ns,src,dst,protocol,tcp_seq,payload,summary_json FROM packets WHERE session_id=?1 ORDER BY packet_no").map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let rows = stmt.query_map(rusqlite::params![session_id], |row| {
            Ok((row.get::<_,i64>(0)?,row.get::<_,i64>(1)?,row.get::<_,Option<String>>(2)?,row.get::<_,Option<String>>(3)?,row.get::<_,String>(4)?,row.get::<_,Option<i64>>(5)?,row.get::<_,Vec<u8>>(6)?,row.get::<_,String>(7)?))
        }).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        use std::collections::BTreeMap;
        // per-flow collectors: (src,dst,proto) -> values
        let mut ipids=BTreeMap::<String,Vec<u8>>::new();
        let mut ttls=BTreeMap::<String,Vec<u8>>::new();
        let mut seqs=BTreeMap::<String,Vec<u8>>::new();
        let mut cksums=BTreeMap::<String,Vec<u8>>::new();
        let mut icmpids=BTreeMap::<String,Vec<u8>>::new();
        let mut icmpseqs=BTreeMap::<String,Vec<u8>>::new();
        let mut times=BTreeMap::<String,Vec<i64>>::new();
        let mut plfirst=BTreeMap::<String,Vec<u8>>::new();
        let mut pllast=BTreeMap::<String,Vec<u8>>::new();
        let mut total=0usize;
        for row in rows {
            let (pno,ts,src,dst,proto,tcp_seq,payload,sumtxt) = row.map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
            total+=1;
            let sum:serde_json::Value=serde_json::from_str(&sumtxt).unwrap_or_default();
            let key=format!("{}>{}",src.clone().unwrap_or_default(),dst.clone().unwrap_or_default());
            if let Some(id)=sum["ip_id"].as_u64(){
                // skip incremental ids (normal stacks increment); collect low byte
                ipids.entry(key.clone()).or_default().push((id&0xff) as u8);
            }
            if let Some(t)=sum["ttl"].as_u64(){ttls.entry(key.clone()).or_default().push(t as u8)}
            if proto=="tcp"{if let Some(sq)=tcp_seq{seqs.entry(key.clone()).or_default().push((sq&0xff) as u8)}}
            if proto=="icmp"{
                if let Some(c)=sum["icmp_checksum"].as_u64(){cksums.entry(key.clone()).or_default().push((c&0xff) as u8)}
                if let Some(i)=sum["icmp_id"].as_u64(){icmpids.entry(key.clone()).or_default().push((i&0xff) as u8)}
                if let Some(q)=sum["icmp_seq"].as_u64(){icmpseqs.entry(key.clone()).or_default().push((q&0xff) as u8)}
                if sum["icmp_type"].as_u64()==Some(8){times.entry(key.clone()).or_default().push(ts)}
            }
            if (proto=="udp"||proto=="tcp")&&!payload.is_empty(){
                plfirst.entry(key.clone()).or_default().push(payload[0]);
                pllast.entry(key.clone()).or_default().push(*payload.last().unwrap());
            }
            let _=pno;let _=payload;
        }
        fn printable_ratio(b:&[u8])->f64{if b.is_empty(){return 0.0}b.iter().filter(|x|**x>=32&&**x<=126).count() as f64/b.len() as f64}
        fn try_decode(map:&BTreeMap<String,Vec<u8>>,channel:&str,out:&mut Vec<serde_json::Value>,db:&SessionDb,session_id:&str){
            for (key,vals) in map{
                if vals.len()<12{continue}
                let uniq:std::collections::BTreeSet<u8>=vals.iter().copied().collect();
                if uniq.len()<8{continue} // real messages have byte variety; constant-ish fields are noise
                // filter long repeated runs (natural constant fields like fixed TTL/seq)
                let mut maxrun=1usize;let mut run=1usize;
                for w in vals.windows(2){if w[0]==w[1]{run+=1;maxrun=maxrun.max(run)}else{run=1}}
                if maxrun*2>vals.len(){continue}
                // skip natural incrementing counters (ip_id/seq increment by small constant deltas)
                let incr=vals.windows(2).filter(|w|{let d=(w[1] as i32)-(w[0] as i32);(1..=4).contains(&d)}).count();
                if incr*5>vals.len().saturating_sub(1)*4{continue}
                // file carving: binary channels carrying images/zips are common (multi-field byte assembly)
                let mut carved=None;
                if let Some((offset,ext,mime))=detect_file_magic(vals){
                    let blob=&vals[offset..];
                    if blob.len()>=16{
                        let name=format!("covert_{}_{}.{}",channel,key.replace(['>','.',':'],"_"),ext);
                        if let Ok(_a)=db.store_file_artifact(session_id,"covert_file",&name,Some(mime),blob,serde_json::json!({"flow":key,"channel":channel})){
                            carved=Some(name);
                        }
                    }
                }
                let pr=printable_ratio(vals);
                if pr>0.7||carved.is_some(){
                    let text:String=vals.iter().map(|b|if *b>=32&&*b<=126{*b as char}else{'.'}).collect();
                    out.push(json!({"flow":key,"channel":channel,"packets":vals.len(),"printable_ratio":pr,"text":text.chars().take(500).collect::<String>(),"carved_file":carved}));
                }
            }
        }
        let mut channels=Vec::new();
        try_decode(&ipids,"ip_id_low_byte",&mut channels,db,session_id);
        try_decode(&ttls,"ip_ttl",&mut channels,db,session_id);
        try_decode(&seqs,"tcp_seq_low_byte",&mut channels,db,session_id);
        try_decode(&cksums,"icmp_checksum_low_byte",&mut channels,db,session_id);
        try_decode(&icmpids,"icmp_id_low_byte",&mut channels,db,session_id);
        try_decode(&icmpseqs,"icmp_seq_low_byte",&mut channels,db,session_id);
        try_decode(&plfirst,"payload_first_byte",&mut channels,db,session_id);
        try_decode(&pllast,"payload_last_byte",&mut channels,db,session_id);
        // timing channel: icmp flows with two distinct inter-arrival clusters -> bits
        let mut timing=Vec::new();
        for (key,tss) in &times{
            if tss.len()<16{continue}
            let mut gaps:Vec<i64>=tss.windows(2).map(|w|w[1]-w[0]).filter(|g|*g>0).collect();
            if gaps.len()<15{continue}
            gaps.sort();
            let med=gaps[gaps.len()/2];
            // binary scheme: gap > 1.5*median = 1 else 0 (or inverse); require both populations exist
            let long_count=gaps.iter().filter(|g|**g>med*3/2).count();
            if long_count==0||long_count*4<gaps.len(){continue}
            let bits:String=tss.windows(2).map(|w|if w[1]-w[0]>med*3/2{'1'}else{'0'}).collect();
            let bytes:Vec<u8>=bits.as_bytes().chunks(8).filter(|c|c.len()==8).map(|c|u8::from_str_radix(std::str::from_utf8(c).unwrap_or(""),2).unwrap_or(0)).collect();
            if printable_ratio(&bytes)>0.6{
                let text:String=bytes.iter().map(|b|if *b>=32&&*b<=126{*b as char}else{'.'}).collect();
                timing.push(json!({"flow":key,"channel":"icmp_timing_binary","packets":tss.len(),"text":text.chars().take(300).collect::<String>()}));
            }
        }
        channels.extend(timing);
        Ok(result("covert_channel", json!({"packets_scanned":total,"channels":channels.len()}), json!({"channels":channels})))
    }
}

fn shannon_entropy(data:&[u8])->f64{
    if data.is_empty(){return 0.0}
    let mut counts=[0usize;256];for b in data{counts[*b as usize]+=1}
    counts.iter().filter(|c|**c>0).map(|c|{let p=*c as f64/data.len() as f64;-p*p.log2()}).sum()
}

struct FtpAnalyzer;
impl PcapAnalyzer for FtpAnalyzer {
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta { id:"ftp", name:"FTP", group:AnalyzerGroup::Remote, description:"FTP 命令、响应、账号线索和文件传输线索", default_enabled:true, heavy:false } }
    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult> {
        let streams = db.list_streams(session_id)?;
        let mut sessions = Vec::new();
        if let Some(arr) = streams.as_array() {
            for s in arr {
                let sid = s["stream_id"].as_i64().unwrap_or(0);
                let port_match = s["port_a"].as_i64() == Some(21) || s["port_b"].as_i64() == Some(21);
                let chunks = db.stream_events(session_id, sid)?;
                let mut all = Vec::new(); for (_,p) in chunks.iter() { all.extend_from_slice(p); }
                let text = lossy_preview(&all, 8192);
                if port_match || text.contains("USER ") || text.contains("PASS ") || text.starts_with("220") {
                    let commands: Vec<&str> = text.lines().filter(|l| l.starts_with("USER ") || l.starts_with("PASS ") || l.starts_with("RETR ") || l.starts_with("STOR ") || l.starts_with("LIST") || l.starts_with("PWD") || l.starts_with("CWD ")).collect();
                    let epsv_re=regex::Regex::new(r"229[^\r\n]*\(\|\|\|(\d+)\|\)").unwrap();
                    let pasv_re=regex::Regex::new(r"227[^\r\n]*\((\d+,\d+,\d+,\d+),(\d+),(\d+)\)").unwrap();
                    let transfer_re=regex::Regex::new(r"(?i)^(RETR|STOR)\s+([^\r\n]+)").unwrap();
                    let mut transfers=Vec::new();let mut current_port=None;
                    for line in text.lines(){
                        if let Some(c)=epsv_re.captures(line){current_port=c[1].parse::<u16>().ok()}
                        if let Some(c)=pasv_re.captures(line){current_port=Some(c[2].parse::<u16>().unwrap_or(0)*256+c[3].parse::<u16>().unwrap_or(0))}
                        if let Some(cap)=transfer_re.captures(line){
                            let command=cap[1].to_uppercase();let filename=cap[2].trim().to_string();
                            let mut transfer=json!({"command":command,"filename":filename,"passive_port":current_port,"status":"unresolved"});
                            if let Some(port)=current_port{
                                if let Some(arr2)=streams.as_array(){
                                    for ds in arr2{
                                        let dports=[ds["port_a"].as_i64(),ds["port_b"].as_i64()];
                                        if dports.contains(&Some(port as i64))&&ds["stream_id"].as_i64()!=Some(sid){
                                            let dsid=ds["stream_id"].as_i64().unwrap_or(0);let dchunks=db.stream_payloads(session_id,dsid)?;
                                            let mut d0=Vec::new();let mut d1=Vec::new();for (dir,p) in dchunks.iter(){if *dir==0{d0.extend_from_slice(p)}else{d1.extend_from_slice(p)}}
                                            let (data,direction)=if d0.len()>=d1.len(){(d0,0)}else{(d1,1)};
                                            if !data.is_empty(){
                                                if let Ok(artifact)=db.store_file_artifact(session_id,"ftp_transfer",&filename,None,&data,json!({"control_stream":sid,"data_stream":dsid,"command":command})){
                                                    transfer=json!({"command":command,"filename":filename,"passive_port":current_port,"status":"extracted","data_stream":dsid,"direction":direction,"bytes":data.len(),"artifact":artifact});
                                                }
                                            }
                                            break;
                                        }
                                    }
                                }
                            }
                            transfers.push(transfer);
                        }
                    }
                    sessions.push(json!({"stream_id":sid,"commands":commands,"transfers":transfers,"preview":lossy_preview(&all,1024)}));
                }
            }
        }
        Ok(result("ftp", json!({"sessions":sessions.len()}), json!({"sessions":sessions})))
    }
}

struct FileCarvingAnalyzer;
impl PcapAnalyzer for FileCarvingAnalyzer {
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta { id:"file_carving", name:"文件雕刻", group:AnalyzerGroup::Files, description:"基于常见文件魔数从 TCP/UDP 流中提取文件", default_enabled:true, heavy:false } }
    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult> {
        let streams = db.list_streams(session_id)?;
        let mut files = Vec::new();
        if let Some(arr) = streams.as_array() {
            for s in arr {
                let sid = s["stream_id"].as_i64().unwrap_or(0);
                let chunks = db.stream_payloads(session_id, sid)?;
                for direction in [0u8,1u8] {
                    let mut data = Vec::new();
                    for (dir,p) in chunks.iter() { if *dir == direction { data.extend_from_slice(p); } }
                    if data.len() < 4 { continue; }
                    if let Some((offset,ext,mime)) = detect_file_magic(&data) {
                        let carved = &data[offset..];
                        if carved.len() < 16 { continue; }
                        let name = format!("stream{}_dir{}.{}", sid, direction, ext);
                        let stored = db.store_file_artifact(session_id, "carved_file", &name, Some(mime), carved, json!({"stream_id":sid,"direction":direction,"offset":offset}))?;
                        files.push(stored);
                    }
                }
            }
        }
        Ok(result("file_carving", json!({"files":files.len()}), json!({"files":files})))
    }
}

pub(crate) fn detect_file_magic_pub(data:&[u8])->Option<(usize,&'static str,&'static str)>{detect_file_magic(data)}
fn detect_file_magic(data: &[u8]) -> Option<(usize,&'static str,&'static str)> {
    let sigs: &[(&[u8],&str,&str)] = &[
        (b"PK\x03\x04","zip","application/zip"),
        (b"MZ","exe","application/vnd.microsoft.portable-executable"),
        (b"%PDF-","pdf","application/pdf"),
        (b"\x89PNG\r\n\x1a\n","png","image/png"),
        (b"\xff\xd8\xff","jpg","image/jpeg"),
        (b"\x1f\x8b\x08","gz","application/gzip"),
        (b"7z\xbc\xaf\x27\x1c","7z","application/x-7z-compressed"),
        (b"Rar!\x1a\x07","rar","application/vnd.rar"),
    ];
    let limit = data.len().min(4096);
    for i in 0..limit {
        for (sig,ext,mime) in sigs {
            if data.len() >= i + sig.len() && &data[i..i+sig.len()] == *sig { return Some((i,ext,mime)); }
        }
    }
    None
}

struct FlagsAnalyzer;
impl PcapAnalyzer for FlagsAnalyzer {
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta { id:"flags", name:"Flag 检测", group:AnalyzerGroup::Files, description:"常见 flag{...} 格式直接扫描", default_enabled:true, heavy:false } }
    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult> {
        let re = regex::bytes::Regex::new(r"(?i)\b[a-z0-9_]*(?:ctf|flag|key)\{[^{}]{4,256}\}").unwrap();
        let payloads = db.payloads(session_id)?;
        let mut seen = std::collections::BTreeSet::new();
        let mut flags = Vec::new();
        let css_check=|value:&str|->bool{
            let inner=&value[value.find('{').map(|i|i+1).unwrap_or(0)..value.len().saturating_sub(1)];
            inner.contains(';')||inner.contains("px")||inner.contains("padding")||inner.contains("width")||inner.contains("margin")||inner.contains("color:")||inner.contains("background")
        };
        for payload in payloads.iter() {
            for m in re.find_iter(payload) {
                let value = String::from_utf8_lossy(m.as_bytes()).to_string();
                if css_check(&value){continue}
                if seen.insert(value.clone()) { flags.push(json!({"value":value,"encoding":"plain"})); }
            }
            // quoted-printable soft-break layer: strip =\r\n and =\n joins then rescan (mail traffic)
            if payload.windows(2).any(|w|w==b"=\r"||w==b"=\n"){
                let mut qp=Vec::with_capacity(payload.len());
                let mut i=0usize;
                while i<payload.len(){
                    if payload[i]==b'='&&(payload.get(i+1)==Some(&b'\n')||(payload.get(i+1)==Some(&b'\r')&&payload.get(i+2)==Some(&b'\n'))){
                        i+=if payload.get(i+1)==Some(&b'\r'){3}else{2};
                    }else if payload[i]==b'='&&i+2<payload.len()&&payload[i+1].is_ascii_hexdigit()&&payload[i+2].is_ascii_hexdigit(){
                        let hv=u8::from_str_radix(&String::from_utf8_lossy(&payload[i+1..i+3]),16).unwrap_or(61);
                        qp.push(hv);i+=3;
                    }else{qp.push(payload[i]);i+=1}
                }
                for m in re.find_iter(&qp){
                    let value=String::from_utf8_lossy(m.as_bytes()).to_string();
                    if css_check(&value){continue}
                    if seen.insert(value.clone()){flags.push(json!({"value":value,"encoding":"quoted-printable"}))}
                }
            }
        }
        // encoded-flag layer: base64/hex tokens in payloads decoded then rescanned
        use base64::Engine;
        let b64re=regex::bytes::Regex::new(r"[A-Za-z0-9+/]{16,}={0,2}").unwrap();
        let hexre=regex::bytes::Regex::new(r"(?:[0-9a-fA-F]{2}){10,}").unwrap();
        let _=hexre;
        for payload in payloads.iter(){
            for m in b64re.find_iter(payload){
                let tok=m.as_bytes();
                if tok.len()>400{continue}
                let mut s=String::from_utf8_lossy(tok).to_string();
                while s.len()%4!=0{s.push('=')}
                if let Ok(decoded)=base64::engine::general_purpose::STANDARD.decode(&s){
                    for fm in re.find_iter(&decoded){
                        let value=String::from_utf8_lossy(fm.as_bytes()).to_string();
                        if css_check(&value){continue}
                        if seen.insert(value.clone()){flags.push(json!({"value":value,"encoding":"base64","token":String::from_utf8_lossy(tok).chars().take(80).collect::<String>()}))}
                    }
                }
            }
        }
        Ok(result("flags", json!({"flags":flags.len()}), json!({"flags":flags})))
    }
}
