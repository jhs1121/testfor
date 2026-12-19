use ls_core::{AnalyzerGroup, AnalyzerMeta, ModuleResult, Result};
use ls_db::SessionDb;
use serde_json::json;

mod asr;
mod attack;
mod can;
mod coverage;
pub mod decode;
mod protocols;
mod zigbee;
mod rdpclip;
mod remaining;
mod gtp;
mod ocr;
mod phporacle;
mod srtp;
mod tls13;
mod h2;
mod vnc;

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
    &["overview", "streams", "http", "dns", "icmp", "ftp", "file_carving", "flags", "tls", "port_scan", "packet_loss", "udp", "arp", "telnet", "ssh", "smtp", "pop3", "imap", "tftp", "snmp", "syslog", "mysql", "postgresql", "mongodb", "redis", "dhcp", "dhcpv6", "ntp", "sqli", "webshell","webshell_decode", "cmdi", "var_overwrite", "jndi", "idor", "websocket", "graphql", "secrets", "reverse_shell", "upload_spoof", "web_brute_force", "scanner", "asset_profile", "capture_correlation", "cookie", "xor_payload", "entropy", "smb", "ntlm", "udp_exfil", "fake_tls", "c2", "attack_timeline", "proxy_tunnels", "cs_beacon", "clickfix", "quic", "quic_initial", "h2", "ppp_eap_creds", "snmp_creds", "x11_keys", "grpc", "rtsp", "rtmp", "rtp", "sip", "tftp_files", "gtp", "fiveg_identity", "diameter_location", "php_filter_oracle", "ip_defrag", "pop3_mail", "imap_mail", "mqtt", "coap", "irc", "wechat", "qq", "cms", "rdp", "vnc", "rmcp", "radius", "ike", "ssdp", "stun", "wireguard", "zabbix", "loopback", "opcua", "modbus", "iec104", "cotp", "s7", "mms", "dnp3", "bacnet", "ethernetip", "omron_fins", "profinet", "goose", "lte", "wifi", "bluetooth", "bluetooth_le", "can_pcap", "gnss_track", "mavlink", "someip", "dicom", "hl7", "mctp", "zigbee", "pn_ptcp", "kerberos", "ldap", "ldap_seal", "smb3", "winrm", "k8s", "ad_domain", "wireshark_adapter", "lldp", "network_control", "ospf", "cdp", "network_services", "network_facts", "kcp", "lan_naming", "vpn", "tunnel_decap", "http_objects", "video_streams", "sim_card", "private_protocols", "crs", "app_server_abuse", "cs_callback", "modern_c2", "c2_sessions", "cn_rat", "vshell", "fake_smb_c2", "client_crypto", "yinhu", "threat_intel", "suricata", "tunnel", "covert_channel","field_stego", "iscsi", "smb_files", "ftp_data", "irc_dcc", "nfs_files", "usb_mass_storage", "usb_keyboard", "usb_mouse", "usb_hid_reports", "gamepad", "rdp_clipboard", "speech_asr"]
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
        Box::new(FtpAnalyzer),
        Box::new(FileCarvingAnalyzer),
        Box::new(RtpAnalyzer),
        Box::new(rdpclip::RdpClipboardAnalyzer),
        Box::new(TftpAnalyzer),
        Box::new(IpDefragAnalyzer),
        Box::new(FlagsAnalyzer),
        Box::new(CovertChannelAnalyzer),
    ];
    base.into_iter().chain(protocols::generic_protocol_analyzers()).chain(attack::attack_analyzers()).chain(coverage::coverage_analyzers()).chain(remaining::remaining_analyzers()).chain(gtp::gtp_analyzers()).chain([Box::new(phporacle::PhpFilterOracleAnalyzer) as Box<dyn PcapAnalyzer>,Box::new(asr::SpeechAsrAnalyzer),Box::new(vnc::VncAnalyzer)]).collect()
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
        let re_flag=regex::bytes::Regex::new(r"(?i:\b[a-z0-9_]*(?:ctf|flag|key)\{[\x20-\x7a\x7c\x7e]{4,256}\})|\b[A-Za-z0-9][A-Za-z0-9_]{1,32}\{[\x20-\x7a\x7c\x7e]{4,256}\}").unwrap();
        if let Ok(rows)=db.list_artifacts_for_flags(session_id){
            let mut rows=rows;
            if std::env::var("LS_TRACE_MODULES").is_ok(){eprintln!("postpass artifact rows: {}",rows.len())}
            let stream_uris=http_stream_uris(&out);
            if let Some(flags_pos)=out.iter().position(|r|r.module_id=="flags"){
                let module_flag_blobs=out.iter().filter(|m|m.module_id!="flags").map(|m|(m.module_id.clone(),format!("{}{}",m.summary,m.data))).collect::<Vec<_>>();
                let mut structured_module_flags=Vec::<String>::new();
                for module in out.iter().filter(|m|m.module_id=="rtp"){
                    if let Some(fsks)=module.data["fsk_decodes"].as_array(){
                        for fsk in fsks{
                            if let Some(decs)=fsk["decryptions"].as_array(){
                                for dec in decs{
                                    if let Some(value)=dec["flag"].as_str(){structured_module_flags.push(value.to_string())}
                                }
                            }
                        }
                    }
                }
                let mut updated=false;
                {
                    let flags=&mut out[flags_pos];
                    let mut seen=flags.data["flags"].as_array().map(|a|a.iter().filter_map(|x|x["value"].as_str().map(|s|s.to_string())).collect::<std::collections::BTreeSet<_>>()).unwrap_or_default();
                    let mut arr=flags.data["flags"].as_array().cloned().unwrap_or_default();
                    let mut rowidx=0usize;
                    let mut ocr_done=0usize;
                    let mut ocr_seen=std::collections::BTreeSet::<String>::new();
                    while rowidx<rows.len(){
                        let (name,data)=rows[rowidx].clone();rowidx+=1;
                        let ext4_magic=data.get(1080..1082)==Some(&[0x53,0xef][..]);let iso_magic=data.get(32769..32774)==Some(b"CD001");let udf_magic=crate::remaining::is_udf_image(&data);let diskish=data.len()>=512&&data.len()<=64*1024*1024&&(data.get(3..11)==Some(b"EXFAT   ")||data.get(3..11)==Some(b"NTFS    ")||ext4_magic||iso_magic||udf_magic||(data[510]==0x55&&data[511]==0xaa));
                        if diskish&&!name.starts_with("usb_mass_storage_"){
                            let mut seen_disk_files=std::collections::BTreeSet::<(String,u64)>::new();
                            for (fs,files) in [("fat",crate::remaining::extract_fat_files(&data).0),("exfat",crate::remaining::extract_exfat_files(&data).0),("ext4",crate::remaining::extract_ext4_files(&data).0),("ntfs",crate::remaining::extract_ntfs_files(&data).0),("udf",crate::remaining::extract_udf_files(&data).0),("iso9660",crate::remaining::extract_iso9660_files(&data).0)]{
                                for (fname,fdata,size,deleted) in files.into_iter().take(40){
                                    if !seen_disk_files.insert((fname.to_lowercase(),size)){continue}
                                    if fdata.is_empty()||fdata.len()>32*1024*1024{continue}
                                    let stem=name.rsplit_once('.').map(|x|x.0).unwrap_or(&name).chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).take(32).collect::<String>();
                                    let clean=fname.rsplit(['/', '\\']).next().unwrap_or("file").chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'-'){c}else{'_'}).take(80).collect::<String>();
                                    let outname=format!("diskfs_{fs}_{stem}_{clean}");
                                    let captured_size=fdata.len();
                                    let complete=captured_size as u64>=size;
                                    if db.store_file_artifact(session_id,"disk_image_file",&outname,None,&fdata,json!({"source_artifact":name,"name":fname,"filesystem":fs,"declared_size":size,"captured_size":captured_size,"complete":complete,"deleted":deleted})).is_ok()&&rows.len()<800{
                                        rows.push((outname,fdata));
                                    }
                                }
                            }
                        }
                        let imageish=data.starts_with(b"\x89PNG\r\n\x1a\n")||data.starts_with(b"\xff\xd8\xff")||data.starts_with(b"BM");
                        let secondary_generated_track=(name.starts_with("mavlink_track")||name.starts_with("mavlink_mission_track")||name.starts_with("gnss_track"))&&!name.contains("north_up");
                        if imageish&&!secondary_generated_track&&ocr_done<24{
                            use sha2::Digest;
                            let sha=hex::encode(sha2::Sha256::digest(&data));
                            if ocr_seen.insert(sha){
                                ocr_done+=1;
                                if let Some(ocr)=crate::ocr::ocr_image(&data){
                                    let stem=name.rsplit_once('.').map(|x|x.0).unwrap_or(&name).chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).take(56).collect::<String>();
                                    let prefer_lowercase=!ocr.engines.iter().any(|x|x=="tesseract");
                                    let repaired=crate::ocr::repaired_flag_lines_with_case_preference(&ocr.primary_text,prefer_lowercase);
                                    let mut text=ocr.text.clone();
                                    if !repaired.is_empty(){
                                        text.push_str("\n[repaired_flag_candidates]\n");
                                        text.push_str(&repaired.join("\n"));
                                        text.push('\n');
                                    }
                                    let mut scan_text=crate::ocr::normalize_spaced_braces(&ocr.primary_text);
                                    if !repaired.is_empty(){
                                        scan_text.push('\n');
                                        scan_text.push_str(&repaired.join("\n"));
                                    }
                                    let outname=format!("image_ocr_{stem}.txt");
                                    if db.store_file_artifact(session_id,"image_ocr",&outname,Some("text/plain"),text.as_bytes(),json!({"source_artifact":name,"engines":ocr.engines,"repaired_candidates":repaired,"note":"offline OCR text; repaired candidates normalize OCR brace/underscore spacing errors"})).is_ok()&&rows.len()<800{
                                        rows.push((outname,scan_text.into_bytes()));
                                    }
                                }
                            }
                        }
                        if data.len()>512*1024{
                            // Modem WAV payloads are often multi-megabyte.  Unlike the generic recursive
                            // decoder, the FFSK chain is linear in the audio length, so run this targeted
                            // decoder before applying the normal large-artifact skip.
                            if data.starts_with(b"RIFF")&&data.get(8..12)==Some(b"WAVE")&&data.len()<=64*1024*1024{
                                if let Some(decoded)=crate::decode::try_ffsk_modem(&data){
                                    let stem=name.rsplit_once('.').map(|x|x.0).unwrap_or(&name);
                                    let (_off,ext,mime)=detect_file_magic(&decoded).unwrap_or((0,"bin","application/octet-stream"));
                                    let outname=format!("ffsk_decoded_{}.{}",stem,ext);
                                    if db.store_file_artifact(session_id,"ffsk_modem",&outname,Some(mime),&decoded,json!({"source_artifact":name,"hint":"Bell103/FFSK Manchester/Hamming20 decoded payload"})).is_ok()&&rows.len()<800{
                                        rows.push((outname,decoded));
                                    }
                                }
                                for (kind,func) in [("rtty_audio",crate::decode::try_wav_rtty as fn(&[u8])->Option<Vec<u8>>),("psk31_audio",crate::decode::try_wav_psk31 as fn(&[u8])->Option<Vec<u8>>)]{
                                    if let Some(decoded)=func(&data){
                                        let stem=name.rsplit_once('.').map(|x|x.0).unwrap_or(&name);
                                        let outname=format!("{kind}_{stem}.txt");
                                        if db.store_file_artifact(session_id,kind,&outname,Some("text/plain"),&decoded,json!({"source_artifact":name,"hint":"audio modulation decoded text"})).is_ok()&&rows.len()<800{
                                            rows.push((outname,decoded));
                                        }
                                    }
                                }
                                if let Some(decoded)=crate::decode::try_wav_sstv(&data){
                                    let stem=name.rsplit_once('.').map(|x|x.0).unwrap_or(&name);
                                    let outname=format!("sstv_image_{stem}.png");
                                    if db.store_file_artifact(session_id,"sstv_image",&outname,Some("image/png"),&decoded,json!({"source_artifact":name,"hint":"SSTV decoded image"})).is_ok()&&rows.len()<800{
                                        rows.push((outname,decoded));
                                    }
                                }
                            }
                            continue
                        }
                        // direct scan of artifact bytes too (carved files often contain plaintext flags)
                        for m in re_flag.find_iter(&data){
                            let value=String::from_utf8_lossy(m.as_bytes()).to_string();
                            // Gamepad grid reconstruction is already a structured decoder output;
                            // custom event prefixes such as cd20{...} should not be discarded by
                            // the conservative generic flag-noise heuristic.
                            if !name.starts_with("usb_gamepad_")&&!crate::decode::plausible_flag_candidate(&value){continue}
                            if seen.insert(value.clone()){arr.push(json!({"value":value,"encoding":"artifact_plain","artifact":name}));updated=true}
                        }
                        if data.len()<=50*1024*1024{
                            if let Some((off,ext,mime))=find_embedded_file_magic(&data){
                                let (carved,complete)=trim_file_end(ext,&data,off);
                                if carved.len()>=16{
                                    let outname=format!("embedded_{off:x}_{}.{}",name.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).take(48).collect::<String>(),ext);
                                    if db.store_file_artifact(session_id,"embedded_file",&outname,Some(mime),&carved,json!({"source_artifact":name,"offset":off,"complete":complete})).is_ok()&&rows.len()<800{
                                        rows.push((outname,carved));
                                    }
                                }
                            }
                        }
                        if data.starts_with(b"\x89PNG\r\n\x1a\n")&&data.len()<=20*1024*1024{
                            for (w,h,png) in crate::decode::png_dimension_candidates(&data,6){
                                let outname=format!("pngdim_{w}x{h}_{}",name.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).take(48).collect::<String>());
                                let _=db.store_file_artifact(session_id,"png_dimension_fixed",&outname,Some("image/png"),&png,json!({"source_artifact":name,"width":w,"height":h,"hint":"dimension-bruteforced candidate; inspect visually"}));
                            }
                        }
                        if !name.starts_with("usb_mouse_trace")&&!name.starts_with("mavlink_track")&&!name.starts_with("mavlink_mission_track")&&!name.starts_with("gnss_track")&&(data.starts_with(b"\x89PNG\r\n\x1a\n")||data.starts_with(b"\xff\xd8\xff")||data.starts_with(b"BM"))&&data.len()<=12*1024*1024{
                            if let Ok(img)=image::load_from_memory(&data){
                                if img.width()as u64*img.height()as u64<=16_000_000{
                                    let stem=name.rsplit_once('.').map(|x|x.0).unwrap_or(&name);
                                    if img.width()as u64*img.height()as u64<=4_000_000{
                                        let rgb=img.to_rgb8();
                                        for bit in [0u8,1u8]{
                                            for (ch,chn) in [(0usize,"r"),(1,"g"),(2,"b")]{
                                                let mut plane=image::GrayImage::new(img.width(),img.height());
                                                for (x,y,p) in plane.enumerate_pixels_mut(){
                                                    let v=rgb.get_pixel(x,y)[ch];
                                                    *p=image::Luma([if (v>>bit)&1!=0{255}else{0}]);
                                                }
                                                let mut cur=std::io::Cursor::new(Vec::new());
                                                if image::DynamicImage::ImageLuma8(plane).write_to(&mut cur,image::ImageFormat::Png).is_ok(){
                                                    let outname=format!("bitplane_{chn}{bit}_{}.png",stem);
                                                    let _=db.store_file_artifact(session_id,"image_bitplane",&outname,Some("image/png"),&cur.into_inner(),json!({"source_artifact":name,"channel":chn,"bit":bit,"hint":"inspect visually for bitplane-hidden text"}));
                                                }
                                            }
                                        }
                                    }
                                    for (suffix,variant) in [("fliph",img.fliph()),("flipv",img.flipv()),("rot180",img.rotate180())]{
                                        let mut cur=std::io::Cursor::new(Vec::new());
                                        if variant.write_to(&mut cur,image::ImageFormat::Png).is_ok(){
                                            let outname=format!("img_{suffix}_{}.png",stem);
                                            let _=db.store_file_artifact(session_id,"image_orientation_variant",&outname,Some("image/png"),&cur.into_inner(),json!({"source_artifact":name,"transform":suffix,"hint":"orientation-flipped candidate for visually hidden text"}));
                                        }
                                    }
                                }
                            }
                        }
                        if data.starts_with(b"RIFF")&&data.get(8..12)==Some(b"WAVE")&&data.len()>=1024&&data.len()<=30*1024*1024{
                            if let Some(spec)=crate::decode::wav_spectrogram_bmp(&data,768,256){
                                let spec_name=format!("spectrogram_{}.bmp",name.rsplit_once('.').map(|x|x.0).unwrap_or(&name));
                                let _=db.store_file_artifact(session_id,"wav_spectrogram",&spec_name,Some("image/bmp"),&spec,json!({"source_artifact":name,"hint":"inspect visually for spectrogram-hidden text"}));
                            }
                        }
                        let decode_start=std::time::Instant::now();
                        // content-hash dedupe: identical artifact bytes (carved dupes across
                        // retransmitted streams) must not pay the recursive chain twice.
                        thread_local!{static SEEN_DECODE:std::cell::RefCell<std::collections::HashSet<u64>>=std::cell::RefCell::new(std::collections::HashSet::new())}
                        let content_key={
                            use sha2::Digest as _;
                            let mut h=sha2::Sha256::new();
                            h.update((data.len() as u64).to_be_bytes());
                            h.update(&data[..data.len().min(4096)]);
                            if data.len()>8192{h.update(&data[data.len()/2..data.len()/2+2048.min(data.len()-data.len()/2)])}
                            let d=h.finalize();
                            u64::from_be_bytes(d[..8].try_into().unwrap())
                        };
                        let already=SEEN_DECODE.with(|c|!c.borrow_mut().insert(content_key));
                        let decoded_chain=if already||name.starts_with("usb_mouse_trace")||name.starts_with("mavlink_track")||name.starts_with("mavlink_mission_track")||name.starts_with("gnss_track")||name.starts_with("vnc_screen"){None}else{crate::decode::decode_chain(&data,4)};
                        let decode_ms=decode_start.elapsed().as_millis();
                        if decode_ms>20{eprintln!("postpass artifact {name} {} bytes decode_chain {decode_ms}ms",data.len())}
                        if let Some(dd)=decoded_chain{
                            let chain=dd.get("chain").and_then(|c|c.as_array()).map(|a|a.iter().filter_map(|x|x.as_str()).collect::<Vec<_>>().join(">")).unwrap_or_default();
                            if let Some(fv)=dd.get("flag").and_then(|v|v.as_str()){
                                let value=fv.to_string();
                                if seen.insert(value.clone()){
                                    arr.push(json!({"value":value,"encoding":format!("chain:{chain}"),"artifact":name}));
                                    updated=true;
                                }
                            }
                            if !chain.is_empty(){
                                if let Some(encoded)=dd.get("data_b64").and_then(|v|v.as_str()){
                                    use base64::Engine;
                                    if let Ok(decoded_bytes)=base64::engine::general_purpose::STANDARD.decode(encoded){
                                        let printable=decoded_bytes.iter().take(512).filter(|c|c.is_ascii_graphic()||matches!(**c,b' '|b'\n'|b'\r'|b'\t')).count() as f64/decoded_bytes.len().min(512).max(1) as f64;
                                        let lower=String::from_utf8_lossy(&decoded_bytes[..decoded_bytes.len().min(2048)]).to_ascii_lowercase();
                                        let clue=lower.contains("pass")||lower.contains("token")||lower.contains("key")||lower.contains("user")||lower.contains("id")||lower.contains("flag")||lower.contains("ctf");
                                        let media_chain=chain.contains("wav_")||chain.contains("image_lsb")||chain.contains("png_lsb");
                                        let magic=crate::detect_file_magic_pub(&decoded_bytes).is_some();
                                        if decoded_bytes.len()>=4&&decoded_bytes.len()<=2*1024*1024&&(clue||media_chain||magic)&&(printable>0.65||magic){
                                            let clean_chain=chain.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).collect::<String>();
                                            let outname=format!("decoded_{}_{}",clean_chain,name);
                                            if db.store_file_artifact(session_id,"decoded_artifact",&outname,None,&decoded_bytes,json!({"source_artifact":name,"decode_chain":chain,"clue":clue,"media_chain":media_chain})).is_ok()&&rows.len()<800{
                                                // feed back into the fixpoint scan so embedded files in
                                                // decoded output (git pack jpeg blobs etc) get carved/OCRed
                                                rows.push((outname,decoded_bytes));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // 网鼎/misc04-style fragment sets often arrive as artifacts named 1,2,3.
                    // Concatenate numeric artifact names and expose the resulting file when it
                    // becomes a recognizable archive/image/container.
                    let mut numeric=rows.iter().filter_map(|(name,data)|{
                        let stem=name.rsplit_once('.').map(|x|x.0).unwrap_or(&name);
                        if !stem.is_empty()&&stem.len()<=4&&stem.bytes().all(|c|c.is_ascii_digit()){stem.parse::<usize>().ok().map(|n|(n,name.clone(),data.clone()))}else{None}
                    }).collect::<Vec<_>>();
                    numeric.sort_by_key(|x|x.0);
                    numeric.dedup_by_key(|x|x.0);
                    if numeric.len()>=2&&numeric.len()<=100{
                        let total=numeric.iter().map(|x|x.2.len()).sum::<usize>();
                        if total>0&&total<=100*1024*1024{
                            let mut combined=Vec::with_capacity(total);
                            for (_,_,data) in &numeric{combined.extend_from_slice(data)}
                            if let Some((off,ext,mime))=detect_file_magic(&combined).filter(|x|x.0==0){
                                let lo=numeric.first().map(|x|x.0).unwrap_or(0);let hi=numeric.last().map(|x|x.0).unwrap_or(0);
                                let outname=format!("concat_numeric_{lo}_{hi}.{ext}");
                                let _=db.store_file_artifact(session_id,"concatenated_fragments",&outname,Some(mime),&combined,json!({"parts":numeric.iter().map(|x|x.1.clone()).collect::<Vec<_>>() ,"count":numeric.len()}));
                            }
                        }
                    }
                    for (value,encoding,source) in cross_artifact_recoveries(db,session_id,&rows,&stream_uris){
                        if seen.insert(value.clone()){
                            arr.push(json!({"value":value,"encoding":encoding,"artifact":source}));
                            updated=true;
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
                                    let ddopt=crate::decode::decode_chain(&blob,4);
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
                    // analyzer-produced structured recoveries (covert-channel text, RTP metadata,
                    // archive passwords) are outcomes too; scan their serialized JSON for flags.
                    for value in &structured_module_flags{
                        if seen.insert(value.clone()){
                            arr.push(json!({"value":value,"encoding":"module:rtp.fsk_xor"}));
                            updated=true;
                        }
                    }
                    for (module_id,blob) in &module_flag_blobs{
                        for m in re_flag.find_iter(blob.as_bytes()){
                            let value=String::from_utf8_lossy(m.as_bytes()).to_string();
                            if !crate::decode::plausible_flag_candidate(&value){continue}
                            if seen.insert(value.clone()){
                                arr.push(json!({"value":value,"encoding":format!("module:{module_id}")}));
                                updated=true;
                            }
                        }
                    }
                    if updated{
                        suppress_rot_derived_flags(&mut arr);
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
    // final quality ordering across all collection passes: candidates carrying
    // digits/word separators first, gibberish noise sinks to the bottom.
    if let Some(fp)=out.iter().position(|r|r.module_id=="flags"){
        if let Some(arr)=out[fp].data["flags"].as_array().cloned(){
            let quality=|v:&str|->u8{
                let inner=&v[v.find('{').map(|i|i+1).unwrap_or(0)..v.len().saturating_sub(1)];
                let mut q=0u8;
                if inner.chars().any(|c|c.is_ascii_digit()){q+=2}
                if inner.contains('_')||inner.contains('-'){q+=2}
                let prefix=&v[..v.find('{').unwrap_or(v.len())];
                if !prefix.is_empty()&&prefix.chars().all(|c|c.is_lowercase()||c.is_ascii_digit()||c=='_'){q+=1}
                q
            };
            let mut idx:Vec<usize>=(0..arr.len()).collect();
            idx.sort_by_key(|i|std::cmp::Reverse(quality(arr[*i]["value"].as_str().unwrap_or(""))));
            let sorted:Vec<serde_json::Value>=idx.into_iter().map(|i|arr[i].clone()).collect();
            out[fp].data["flags"]=serde_json::Value::Array(sorted);
            let _=db.save_module_result(session_id,&out[fp]);
        }
    }
    Ok(out)
}

fn rot_alpha_text(s:&str,shift:u8)->String{
    s.chars().map(|c|{
        if c.is_ascii_uppercase(){(((c as u8-b'A')+shift)%26+b'A') as char}
        else if c.is_ascii_lowercase(){(((c as u8-b'a')+shift)%26+b'a') as char}
        else{c}
    }).collect()
}

fn suppress_rot_derived_flags(arr:&mut Vec<serde_json::Value>){
    let originals=arr.iter()
        .filter(|x|!x["encoding"].as_str().unwrap_or("").contains("rot"))
        .filter_map(|x|x["value"].as_str().map(str::to_string))
        .collect::<std::collections::BTreeSet<_>>();
    if originals.is_empty(){return}
    arr.retain(|x|{
        let enc=x["encoding"].as_str().unwrap_or("");
        let Some(value)=x["value"].as_str()else{return true};
        let Some(pos)=enc.find("rot")else{return true};
        let digits=enc[pos+3..].chars().take_while(|c|c.is_ascii_digit()).collect::<String>();
        let Ok(shift)=digits.parse::<u8>()else{return true};
        if shift==0||shift>=26{return true}
        let inverse=rot_alpha_text(value,26-shift);
        !originals.contains(&inverse)
    });
}

fn decode_b64_lenient_token(token:&str)->Option<Vec<u8>>{
    use base64::Engine;
    let compact=token.trim();
    if compact.len()<12||compact.len()>512{return None}
    let mut padded=compact.to_string();while padded.len()%4!=0{padded.push('=')}
    base64::engine::general_purpose::STANDARD.decode(&padded).ok().filter(|v|v.len()>=8&&v.len()<=384)
}

fn scan_b64_tokens(data:&[u8])->Vec<(String,Vec<u8>)>{
    let re=regex::bytes::Regex::new(r"[A-Za-z0-9+/]{12,384}={0,2}").unwrap();
    let mut out=Vec::new();let mut seen=std::collections::BTreeSet::new();
    for m in re.find_iter(data).take(256){
        let token=String::from_utf8_lossy(m.as_bytes()).to_string();
        if !seen.insert(token.clone()){continue}
        if let Some(dec)=decode_b64_lenient_token(&token){out.push((token,dec))}
    }
    out
}

fn collect_udp_dns_b64_tokens(db:&SessionDb,session_id:&str)->Vec<(String,Vec<u8>)>{
    let mut out=Vec::new();let mut seen=std::collections::BTreeSet::new();
    if let Ok(mut stmt)=db.conn.prepare("SELECT payload FROM packets WHERE session_id=?1 AND protocol IN ('udp','dns') AND length(payload)<512 LIMIT 20000"){
        if let Ok(rows)=stmt.query_map(rusqlite::params![session_id],|r|r.get::<_,Vec<u8>>(0)){
            for row in rows.flatten(){
                for (token,dec) in scan_b64_tokens(&row){
                    if seen.insert(token.clone()){out.push((token,dec))}
                }
            }
        }
    }
    out
}

fn json_key_material(v:&serde_json::Value,out:&mut Vec<Vec<u8>>){
    if let serde_json::Value::Object(map)=v{
        for (k,val) in map{
            let kl=k.to_ascii_lowercase();
            if kl.contains("key"){
                if let Some(s)=val.as_str(){
                    let clean=s.trim().trim_start_matches("0x");
                    if clean.len()>=16&&clean.len()<=256&&clean.len()%2==0&&clean.chars().all(|c|c.is_ascii_hexdigit()){
                        if let Ok(key)=hex::decode(clean){if key.len()>=8&&key.len()<=128{out.push(key)}}
                    }
                }
            }
            json_key_material(val,out);
        }
    }else if let serde_json::Value::Array(arr)=v{for x in arr{json_key_material(x,out)}}
}

fn artifact_stream_id(name:&str)->Option<i64>{
    let re=regex::Regex::new(r"^(?:http_)?stream(\d+)_").unwrap();
    re.captures(name).and_then(|c|c[1].parse().ok())
}

fn http_stream_uris(out:&[ModuleResult])->std::collections::BTreeMap<i64,String>{
    let mut map=std::collections::BTreeMap::new();
    if let Some(http)=out.iter().find(|r|r.module_id=="http"){
        if let Some(exchanges)=http.data["exchanges"].as_array(){
            for ex in exchanges{
                if let (Some(sid),Some(uri))=(ex["stream_id"].as_i64(),ex["uri"].as_str()){map.insert(sid,uri.to_string());}
            }
        }
    }
    map
}

fn cross_artifact_recoveries(db:&SessionDb,session_id:&str,rows:&[(String,Vec<u8>)],stream_uris:&std::collections::BTreeMap<i64,String>)->Vec<(String,String,String)>{
    use sha2::Digest;
    let flag_re=regex::bytes::Regex::new(r"(?i:\b[a-z0-9_]*(?:ctf|flag|key)\{[\x20-\x7a\x7c\x7e]{4,256}\})|\b[A-Za-z0-9][A-Za-z0-9_]{1,32}\{[\x20-\x7a\x7c\x7e]{4,256}\}").unwrap();
    let mut found=Vec::new();let mut seen=std::collections::BTreeSet::new();
    let mut push_hits=|data:&[u8],encoding:&str,source:&str,found:&mut Vec<(String,String,String)>,seen:&mut std::collections::BTreeSet<String>|{
        for m in flag_re.find_iter(data){
            let value=String::from_utf8_lossy(m.as_bytes()).to_string();
            if !crate::decode::plausible_flag_candidate(&value){continue}
            if seen.insert(value.clone()){found.push((value,encoding.to_string(),source.to_string()))}
        }
    };

    let mut keys=Vec::<Vec<u8>>::new();
    let mut xor_hint=false;
    let mut aes_manifests=Vec::<(String,serde_json::Value)>::new();
    let mut parity_manifests=Vec::<(String,serde_json::Value)>::new();
    let mut artifact_tokens=Vec::<(String,Vec<u8>)>::new();
    for (name,data) in rows{
        let text=String::from_utf8_lossy(data);
        let lower=text.to_ascii_lowercase();
        if lower.contains("xor")||lower.contains("share"){xor_hint=true}
        if let Ok(v)=serde_json::from_slice::<serde_json::Value>(data){
            json_key_material(&v,&mut keys);
            if v.get("algorithm").and_then(|x|x.as_str()).map(|s|s.to_ascii_uppercase().contains("GCM")).unwrap_or(false)&&v.get("nonce").is_some(){aes_manifests.push((name.clone(),v.clone()))}
            if v.get("count").is_some()&&v.get("length").is_some()&&v.get("parity").and_then(|x|x.as_str()).map(|s|s.eq_ignore_ascii_case("xor")).unwrap_or(false){parity_manifests.push((name.clone(),v.clone()))}
        }
        let keyre=regex::Regex::new("(?i)(?:xor[_ -]?key|key[_ -]?hex|key)\\s*[\"':= ]+([0-9a-f]{16,256})").unwrap();
        for cap in keyre.captures_iter(&text){
            if let Ok(key)=hex::decode(&cap[1]){if key.len()>=8&&key.len()<=128{keys.push(key)}}
        }
        let trimmed=text.trim();
        if trimmed.len()>=12&&trimmed.len()<=384&&trimmed.chars().all(|c|c.is_ascii_alphanumeric()||matches!(c,'+'|'/'|'=')){
            if let Some(dec)=decode_b64_lenient_token(trimmed){artifact_tokens.push((name.clone(),dec))}
        }
        for (_token,dec) in scan_b64_tokens(data){artifact_tokens.push((name.clone(),dec))}
    }
    keys.sort();keys.dedup();
    artifact_tokens.sort_by(|a,b|a.0.cmp(&b.0).then_with(||a.1.cmp(&b.1)));artifact_tokens.dedup();

    for (ctname,ct) in artifact_tokens.iter().filter(|(_,ct)|ct.len()>=12&&ct.len()<=1024){
        for key in keys.iter().take(16){
            let plain=ct.iter().enumerate().map(|(i,b)|b^key[i%key.len()]).collect::<Vec<_>>();
            push_hits(&plain,"cross:base64_xor_key",ctname,&mut found,&mut seen);
        }
    }

    let need_channel_tokens=xor_hint||!aes_manifests.is_empty();
    let channel_tokens=if need_channel_tokens{collect_udp_dns_b64_tokens(db,session_id)}else{Vec::new()};
    let mut all_tokens=artifact_tokens.iter().map(|(n,d)|(n.clone(),d.clone())).collect::<Vec<_>>();
    all_tokens.extend(channel_tokens.iter().map(|(n,d)|(format!("packet:{n}"),d.clone())));
    all_tokens.sort();all_tokens.dedup();

    if xor_hint{
        let mut bylen:std::collections::BTreeMap<usize,Vec<Vec<u8>>>=std::collections::BTreeMap::new();
        for (_,dec) in all_tokens.iter(){
            if dec.len()>=16&&dec.len()<=128{
                let group=bylen.entry(dec.len()).or_default();
                if !group.contains(dec){group.push(dec.clone())}
            }
        }
        for shares in bylen.values_mut(){
            if shares.len()>16{shares.truncate(16)}
            if shares.len()<3{continue}
            for i in 0..shares.len()-2{for j in i+1..shares.len()-1{for k in j+1..shares.len(){
                let plain=(0..shares[i].len()).map(|x|shares[i][x]^shares[j][x]^shares[k][x]).collect::<Vec<_>>();
                push_hits(&plain,"cross:xor_three_base64_shares","mixed_channel_shares",&mut found,&mut seen);
            }}}
        }
    }

    for (mname,manifest) in parity_manifests.iter().take(4){
        let count=manifest.get("count").and_then(|v|v.as_u64()).unwrap_or(0) as usize;
        let length=manifest.get("length").and_then(|v|v.as_u64()).unwrap_or(0) as usize;
        if count<2||count>64||length==0||length>1024*1024{continue}
        let mut blocks:std::collections::BTreeMap<usize,Vec<u8>>=std::collections::BTreeMap::new();let mut parity:Option<Vec<u8>>=None;
        for (name,data) in rows{
            let sid=artifact_stream_id(name);
            let uri=sid.and_then(|sid|stream_uris.get(&sid).cloned()).unwrap_or_default();
            let text=String::from_utf8_lossy(data).trim().to_string();
            let decoded=if text.len()<=384{text.as_str()}else{""};
            let decoded=if decoded.is_empty(){None}else{decode_b64_lenient_token(decoded)};
            if let Some(dec)=decoded{
                if uri=="/parity"{parity=Some(dec)}
                else if let Some(idx)=uri.strip_prefix("/block/").and_then(|x|x.parse::<usize>().ok()){blocks.insert(idx,dec);}
                else{
                    let stem=name.rsplit_once('.').map(|x|x.0).unwrap_or(name);
                    if !stem.is_empty()&&stem.len()<=4&&stem.bytes().all(|c|c.is_ascii_digit()){
                        if let Ok(idx)=stem.parse::<usize>(){blocks.insert(idx,dec);}
                    }
                }
            }
        }
        if let Some(par)=parity{
            if std::env::var("LS_TRACE_MODULES").is_ok(){eprintln!("parity manifest {mname}: count={count} length={length} blocks={:?} parity_len={}",blocks.keys().collect::<Vec<_>>(),par.len())}
            if blocks.len()+1==count&&(0..count).all(|i|blocks.contains_key(&i)||(0..count).filter(|x|!blocks.contains_key(x)).count()==1){
                let missing=(0..count).find(|i|!blocks.contains_key(i));
                if let Some(miss)=missing{
                    let size=par.len();
                    if blocks.values().all(|b|b.len()==size){
                        let mut rec=par.clone();
                        for b in blocks.values(){for i in 0..size{rec[i]^=b[i]}}
                        blocks.insert(miss,rec);
                        let mut joined=Vec::new();
                        for i in 0..count{if let Some(b)=blocks.get(&i){joined.extend_from_slice(b)}}
                        joined.truncate(length);
                        if let Some(dd)=crate::decode::decode_chain(&joined,4){
                            if let Some(fv)=dd.get("flag").and_then(|v|v.as_str()){
                                if seen.insert(fv.to_string()){found.push((fv.to_string(),"cross:missing_block_xor_parity".into(),mname.clone()))}
                            }
                        }
                        push_hits(&joined,"cross:missing_block_xor_parity",mname,&mut found,&mut seen);
                    }
                }
            }
        }
    }

    for (mname,manifest) in aes_manifests.iter().take(4){
        let nonce_hex=manifest.get("nonce").and_then(|v|v.as_str()).unwrap_or("");
        let aad=manifest.get("aad").and_then(|v|v.as_str()).unwrap_or("").as_bytes().to_vec();
        let expected=manifest.get("key_sha256").and_then(|v|v.as_str()).unwrap_or("").to_ascii_lowercase();
        let Ok(nonce)=hex::decode(nonce_hex) else{continue};
        if nonce.len()!=12||expected.len()!=64{continue}
        let mut shares=Vec::<Vec<u8>>::new();
        for (_,dec) in all_tokens.iter(){
            if dec.len()==16&&!shares.contains(dec){shares.push(dec.clone())}
        }
        if shares.len()>12{shares.truncate(12)}
        let mut keys=Vec::<Vec<u8>>::new();
        for i in 0..shares.len(){for j in 0..shares.len(){
            if i==j{continue}
            let mut key=shares[i].clone();key.extend_from_slice(&shares[j]);
            if hex::encode(sha2::Sha256::digest(&key))==expected{keys.push(key)}
        }}
        keys.sort();keys.dedup();
        if keys.is_empty(){continue}
        let mut cts=Vec::new();
        for (name,data) in rows{
            if name==mname{continue}
            let printable=data.iter().take(64).filter(|c|c.is_ascii_graphic()||**c==b' ').count() as f64/data.len().min(64).max(1) as f64;
            if data.len()>=29&&data.len()<=1024*1024&&printable<0.7{cts.push((name.clone(),data.clone()))}
            if cts.len()>=64{break}
        }
        for key in keys.iter(){
            for (ctname,ct) in cts.iter(){
                if let Ok(plain)=ls_crypto::aes_gcm_decrypt(ct,key,&nonce,&aad){
                    push_hits(&plain,"cross:aes_gcm_split_key",ctname,&mut found,&mut seen);
                    if let Some(dd)=crate::decode::decode_chain(&plain,4){
                        if let Some(fv)=dd.get("flag").and_then(|v|v.as_str()){
                            if seen.insert(fv.to_string()){found.push((fv.to_string(),"cross:aes_gcm_split_key".into(),ctname.clone()))}
                        }
                    }
                }
            }
        }
    }
    found
}

pub(crate) fn result(id: &str, summary: serde_json::Value, data: serde_json::Value) -> ModuleResult {
    ModuleResult { module_id: id.into(), summary, data, artifacts: vec![], warnings: vec![] }
}

pub(crate) fn find_subslice_pub(hay:&[u8],needle:&[u8])->Option<usize>{hay.windows(needle.len()).position(|w|w==needle)}
fn lossy_preview(bytes: &[u8], max: usize) -> String {
    let mut s = String::from_utf8_lossy(&bytes[..bytes.len().min(max)]).to_string();
    s = s.chars().map(|c| if c.is_control() && c != '\n' && c != '\r' && c != '\t' { '.' } else { c }).collect();
    s
}

pub(crate) fn safe_tail(text:&str,start:usize,max_len:usize)->&str{
    let mut end=(start+max_len).min(text.len());
    while end>start&&!text.is_char_boundary(end){end-=1}
    text.get(start..end).unwrap_or("")
}


fn depacketize_h264(payloads:&[Vec<u8>])->Vec<u8>{
    let mut out=Vec::new();let mut in_fu=false;
    for body in payloads{
        if body.is_empty(){continue}
        let nal_type=body[0]&0x1f;
        match nal_type{
            1..=23=>{out.extend_from_slice(&[0,0,1]);out.extend_from_slice(body);in_fu=false}
            24=>{
                let mut pos=1usize;
                while pos+2<=body.len(){
                    let n=u16::from_be_bytes([body[pos],body[pos+1]]) as usize;pos+=2;
                    if pos+n>body.len()||n==0{break}
                    out.extend_from_slice(&[0,0,1]);out.extend_from_slice(&body[pos..pos+n]);pos+=n;
                }
                in_fu=false;
            }
            28 if body.len()>=3=>{
                let fu=body[1];let start=fu&0x80!=0;
                if start{
                    out.extend_from_slice(&[0,0,1]);
                    out.push((body[0]&0xe0)|(fu&0x1f));
                    in_fu=true;
                }
                if in_fu{out.extend_from_slice(&body[2..])}
            }
            _=>{}
        }
    }
    out
}

fn ogg_crc32(data:&[u8])->u32{
    let mut crc=0u32;
    for b in data{
        crc^=(*b as u32)<<24;
        for _ in 0..8{crc=if crc&0x8000_0000!=0{(crc<<1)^0x04c11db7}else{crc<<1}}
    }
    crc
}

fn ogg_page(serial:u32,seq:u32,granule:u64,packet:&[u8],header_type:u8)->Vec<u8>{
    let mut lacing=Vec::new();let mut left=packet.len();
    while left>=255{lacing.push(255u8);left-=255}
    lacing.push(left as u8);
    let mut out=Vec::with_capacity(27+lacing.len()+packet.len());
    out.extend_from_slice(b"OggS");out.push(0);out.push(header_type);out.extend_from_slice(&granule.to_le_bytes());out.extend_from_slice(&serial.to_le_bytes());out.extend_from_slice(&seq.to_le_bytes());out.extend_from_slice(&0u32.to_le_bytes());out.push(lacing.len() as u8);out.extend_from_slice(&lacing);out.extend_from_slice(packet);
    let crc=ogg_crc32(&out);out[22..26].copy_from_slice(&crc.to_le_bytes());out
}

fn build_opus_ogg(packets:&[Vec<u8>],serial:u32)->Vec<u8>{
    let mut out=Vec::new();let mut seq=0u32;
    let head=[b"OpusHead".as_slice(),&[1,1],&0u16.to_le_bytes(),&48000u32.to_le_bytes(),&0i16.to_le_bytes(),&[0]].concat();
    out.extend_from_slice(&ogg_page(serial,seq,0,&head,2));seq+=1;
    let vendor=b"lovelyspark-clone";
    let tags=[b"OpusTags".as_slice(),&(vendor.len() as u32).to_le_bytes(),vendor,&0u32.to_le_bytes()].concat();
    out.extend_from_slice(&ogg_page(serial,seq,0,&tags,0));seq+=1;
    let mut granule=0u64;
    for (i,p) in packets.iter().take(20_000).enumerate(){
        if p.len()>255*255{continue}
        granule+=960;
        let ht=if i+1==packets.len(){4}else{0};
        out.extend_from_slice(&ogg_page(serial,seq,granule,p,ht));seq+=1;
    }
    out
}


#[derive(Clone)]
struct FskDecodeResult{
    bytes:Vec<u8>,mark:u32,space:u32,phase:f64,valid_frames:usize,bits:usize,inverted:bool,score:f64,
}

fn tone_energy(samples:&[i16],start:usize,end:usize,cos_table:&[f32],sin_table:&[f32])->f32{
    let mut re=0f32;let mut im=0f32;
    for (i,pos) in (start..end).enumerate(){
        if i>=cos_table.len(){break}
        let v=samples[pos] as f32/32768.0;
        re+=v*cos_table[i];im+=v*sin_table[i];
    }
    (re*re+im*im).sqrt()/((end-start).max(1) as f32)
}

fn uart_bytes(bits:&[u8],inverted:bool)->(Vec<u8>,usize){
    let mut out=Vec::new();let mut valid=0usize;let mut i=0usize;
    while i+10<=bits.len(){
        let bit=|idx:usize|bits[idx]^(if inverted{1}else{0});
        if bit(i)==0&&bit(i+9)==1{
            let mut v=0u8;for j in 0..8{v|=bit(i+1+j)<<j}
            out.push(v);valid+=1;i+=10;
        }else{i+=1}
    }
    (out,valid)
}

fn score_uart_text(bytes:&[u8],valid:usize)->f64{
    let mut printable=0usize;let mut longest=0usize;let mut run=0usize;
    for &b in bytes{
        if (32..=126).contains(&b)||matches!(b,b'\n'|b'\r'|b'\t'){printable+=1;run+=1;longest=longest.max(run)}else{run=0}
    }
    let lower=String::from_utf8_lossy(bytes).to_ascii_lowercase();
    let keywords=["xor","encrypted","flag","code","password","key"].iter().filter(|x|lower.contains(**x)).count();
    printable as f64+longest as f64*1.5+valid as f64*0.15+keywords as f64*30.0-bytes.len() as f64*0.02
}

fn demodulate_bell103(samples:&[i16],rate:u32)->Option<FskDecodeResult>{
    if samples.len()<rate as usize/2{return None}
    let baud=300.0;let spb=rate as f64/baud;let half=spb*0.42;
    if spb<4.0{return None}
    let maxn=(half*2.0).ceil() as usize+2;
    let pairs=[(1270u32,1070u32),(2225u32,2025u32)];
    let tables=pairs.iter().flat_map(|(m,s)|[*m,*s]).collect::<Vec<_>>().into_iter().map(|f|{
        let mut cos=Vec::with_capacity(maxn);let mut sin=Vec::with_capacity(maxn);
        for n in 0..maxn{let a=2.0*std::f64::consts::PI*f as f64*n as f64/rate as f64;cos.push(a.cos() as f32);sin.push(a.sin() as f32)}
        (f,(cos,sin))
    }).collect::<std::collections::BTreeMap<_,_>>();
    let phases=80usize;
    let mut best:Option<FskDecodeResult>=None;
    for &(mark,space) in &pairs{
        let Some((mc,ms))=tables.get(&mark)else{continue};
        let Some((sc,ss))=tables.get(&space)else{continue};
        for phasei in 0..phases{
            let mut bits=Vec::new();let mut pos=(phasei as f64*spb/phases as f64)+spb/2.0;
            while pos+half<(samples.len() as f64){
                let start=(pos-half).max(0.0) as usize;let end=((pos+half) as usize).min(samples.len());
                if end>start{
                    let em=tone_energy(samples,start,end,mc,ms);
                    let es=tone_energy(samples,start,end,sc,ss);
                    bits.push(if em>=es{1u8}else{0u8});
                }
                pos+=spb;
            }
            if bits.len()<80{continue}
            for inverted in [false,true]{
                let (bytes,valid)=uart_bytes(&bits,inverted);
                let score=score_uart_text(&bytes,valid);
                let replace=best.as_ref().map(|b|score>b.score).unwrap_or(true);
                if replace{best=Some(FskDecodeResult{bytes,mark,space,phase:phasei as f64*spb/phases as f64,valid_frames:valid,bits:bits.len(),inverted,score})}
            }
        }
    }
    best.filter(|b|b.score>500.0)
}

fn telephone_digit(event:u8)->Option<char>{
    match event{0..=9=>Some((b'0'+event) as char),10=>Some('*'),11=>Some('#'),12..=15=>Some((b'A'+(event-12)) as char),_=>None}
}

fn telephone_event_sequences(events:&[(i64,u32,u8,bool)])->Vec<serde_json::Value>{
    let mut by_ssrc=std::collections::BTreeMap::<u32,Vec<(i64,u8,bool)>>::new();
    for &(seq,ssrc,event,end) in events{if event<=15{by_ssrc.entry(ssrc).or_default().push((seq,event,end))}}
    let mut out=Vec::new();
    for (ssrc,rows) in by_ssrc{
        let mut digits=String::new();let mut active:Option<u8>=None;let mut closed=true;let mut log=Vec::new();let mut last_seq:Option<i64>=None;
        for (seq,event,end) in rows{
            if closed&&!digits.is_empty()&&last_seq.map(|last|seq-last>150).unwrap_or(false){
                out.push(serde_json::json!({"ssrc":format!("{ssrc:x}"),"digits":std::mem::take(&mut digits),"events":std::mem::take(&mut log)}));
            }
            last_seq=Some(seq);
            if active==Some(event){
                if end{closed=true;continue}
                if !closed{continue}
            }
            if let Some(d)=telephone_digit(event){
                digits.push(d);log.push(serde_json::json!({"event":event,"digit":d,"rtp_seq":seq}));
                active=Some(event);closed=end;
            }
        }
        if !digits.is_empty(){out.push(serde_json::json!({"ssrc":format!("{ssrc:x}"),"digits":digits,"events":log}))}
    }
    out
}

fn xor_repeating(data:&[u8],key:&[u8])->Vec<u8>{
    data.iter().enumerate().map(|(i,b)|b^key[i%key.len()]).collect()
}

fn printable_ratio(data:&[u8])->f64{
    if data.is_empty(){return 0.0}
    data.iter().filter(|b|(32..=126).contains(*b)||matches!(**b,b'\n'|b'\r'|b'\t')).count() as f64/data.len() as f64
}

fn store_rtp_audio_dtmf(db:&SessionDb,session_id:&str,wav:&[u8],ssrc:u32,src:&str,dst:&str)->(Option<String>,usize){
    if let Some(digits)=crate::decode::try_wav_dtmf(wav){
        let text=String::from_utf8_lossy(&digits).to_string();
        let name=format!("rtp_{ssrc:x}_audio_dtmf.txt");
        let mut saved=db.store_file_artifact(session_id,"rtp_audio_dtmf",&name,Some("text/plain"),&digits,serde_json::json!({"src":src,"dst":dst,"ssrc":ssrc,"digits":text,"note":"DTMF tones decoded from compressed audio; add challenge-specific flag wrapper manually"})).is_ok() as usize;
        if let Some(ascii)=crate::decode::try_dtmf_ascii_decimal(&digits){
            let aname=format!("rtp_{ssrc:x}_audio_dtmf_ascii.txt");
            saved+=db.store_file_artifact(session_id,"rtp_audio_dtmf_ascii",&aname,Some("text/plain"),&ascii,serde_json::json!({"src":src,"dst":dst,"ssrc":ssrc,"digits":text,"note":"#-separated DTMF decimal byte values decoded as ASCII"})).is_ok() as usize;
        }
        return (Some(text),saved)
    }
    (None,0)
}

struct RtpAnalyzer;
impl PcapAnalyzer for RtpAnalyzer {
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta { id:"rtp", name:"RTP/VoIP", group:AnalyzerGroup::Media, description:"RTP 音视频流识别、TLS1.0–1.3 keylog/RSA 私钥解密、SDES SRTP、G.711/G.722 WAV、RFC2833/音频 DTMF、Bell103 FSK 文本和 XOR 密钥链自动恢复", default_enabled:true, heavy:false } }
    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult> {
        let mut stmt = db.conn.prepare("SELECT packet_no,src,dst,sport,dport,payload,summary_json FROM packets WHERE session_id=?1 AND protocol='udp' ORDER BY packet_no").map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let rows = stmt.query_map(rusqlite::params![session_id], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,i64>(3)?,r.get::<_,i64>(4)?,r.get::<_,Vec<u8>>(5)?))).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let mut codecmap=std::collections::BTreeMap::<u8,String>::new();
        let mut sip_numbers=std::collections::BTreeSet::<String>::new();
        if let Ok(mut sdpstmt)=db.conn.prepare("SELECT payload FROM packets WHERE session_id=?1 AND protocol IN ('tcp','udp') AND length(payload)<65536 LIMIT 20000"){
            if let Ok(sdprows)=sdpstmt.query_map(rusqlite::params![session_id],|r|r.get::<_,Vec<u8>>(0)){
                let rtpmap=regex::Regex::new(r"(?im)a=rtpmap:(\d+)\s+([A-Za-z0-9-]+)/").unwrap();
                let sipre=regex::Regex::new(r"(?i)(?:sip|tel):\+?([0-9][0-9 .\-]{5,24}[0-9])@").unwrap();
                for row in sdprows.flatten(){
                    let text=String::from_utf8_lossy(&row);
                    for cap in sipre.captures_iter(&text){
                        let digits=cap[1].chars().filter(|c|c.is_ascii_digit()).collect::<String>();
                        if digits.len()>=7{sip_numbers.insert(digits);}
                    }
                    if text.contains("rtpmap"){
                        for cap in rtpmap.captures_iter(&text){
                            if let Ok(pt)=cap[1].parse::<u8>(){codecmap.insert(pt,cap[2].to_ascii_lowercase());}
                        }
                    }
                }
            }
        }
        // flows keyed by (src,dst,sport,dport,ssrc,pt)
        let sdes_material=crate::srtp::extract_sdes_material(db,session_id);
        for plain in &sdes_material.tls13.plaintexts{
            if !plain.data.is_empty(){
                let name=format!("tls_stream_{}_dir{}.txt",plain.stream_id,plain.direction);
                let _=db.store_file_artifact(session_id,"tls_plaintext",&name,Some("text/plain"),&plain.data,serde_json::json!({"stream_id":plain.stream_id,"direction":plain.direction,"records_decrypted":plain.records_decrypted,"note":"TLS 1.0–1.3 application data decrypted with SSLKEYLOGFILE evidence or a captured RSA private key; may contain signaling keys or other capture-local secrets"}));
            }
        }
        let savp_media_ports=&sdes_material.media_ports;
        let mut srtp_decryptor=crate::srtp::SrtpDecryptor::new(&sdes_material.keys);
        let mut flows=std::collections::BTreeMap::<(String,String,i64,i64,u32,u8),Vec<(u16,u32,Vec<u8>,i64)>>::new();
        let mut telephone_rows=Vec::<(i64,u32,u8,bool)>::new();
        for row in rows {
            let (pno,src,dst,sport,dport,payload) = row.map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
            let mut decrypted_payload=None;
            if let Some(decryptor)=srtp_decryptor.as_mut(){
                if (savp_media_ports.is_empty()||savp_media_ports.contains(&sport)||savp_media_ports.contains(&dport))&&payload.len()>=22&&payload[0]>>6==2{
                    decrypted_payload=decryptor.decrypt_rtp(&payload);
                }
            }
            let payload=decrypted_payload.as_ref().unwrap_or(&payload);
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
            if (pt==101||codecmap.get(&pt).map(|x|x.contains("telephone-event")).unwrap_or(false))&&body.len()>=4&&body[0]<=15{
                telephone_rows.push((seq as i64,ssrc,body[0],body[1]&0x80!=0));
            }
            flows.entry((src.clone().unwrap_or_default(),dst.clone().unwrap_or_default(),sport,dport,ssrc,pt)).or_default().push((seq,ts,body,pno));
        }
        let telephone_events=telephone_event_sequences(&telephone_rows);
        let telephone_digits=telephone_events.iter().filter_map(|x|x["digits"].as_str().map(str::to_string)).collect::<Vec<_>>();
        let mut streams_out=Vec::new();
        let mut saved=0usize;
        let mut fsk_results=Vec::new();
        for ((src,dst,sport,dport,ssrc,pt),mut plist) in flows {
            if plist.len()<10{continue}
            plist.sort_by_key(|(seq,_,_,_)|*seq);
            plist.dedup_by_key(|x|x.0);
            let mut audio=Vec::new();let mut bodies=Vec::new();
            for (_,_,b,_) in &plist{audio.extend_from_slice(b);bodies.push(b.clone())}
            let static_codec=match pt{0=>"PCMU",8=>"PCMA",3=>"GSM",9=>"G722",18=>"G729",33=>"MP2T/video",26=>"JPEG-video",_=>"dynamic/unknown"};
            let mapped=codecmap.get(&pt).cloned().unwrap_or_default();
            let nal_like=bodies.iter().filter(|b|!b.is_empty()&&(1..=28).contains(&(b[0]&0x1f))).count();
            let h264_guess=(96..=127).contains(&pt)&&bodies.len()>=10&&nal_like*5>=bodies.len()*3&&bodies.iter().any(|b|b.len()>2&&(b[0]&0x1f)==28);
            let is_h264=mapped.contains("h264")||(mapped.is_empty()&&h264_guess);
            let is_opus=mapped.contains("opus");
            let codec=if is_h264{"H264"}else if is_opus{"Opus"}else{static_codec};
            let mut wav_name=None;let mut stream_audio_dtmf=None;
            if is_h264{
                let annexb=depacketize_h264(&bodies);
                if annexb.len()>=32{
                    let name=format!("rtp_{ssrc:x}_video.h264");
                    if let Ok(_a)=db.store_file_artifact(session_id,"rtp_video",&name,Some("video/h264"),&annexb,serde_json::json!({"src":src,"dst":dst,"ssrc":ssrc,"codec":codec,"packets":plist.len(),"format":"annexb"})){
                        saved+=1;wav_name=Some(name);
                    }
                }
            }else if is_opus{
                let ogg=build_opus_ogg(&bodies,ssrc);
                if ogg.len()>=64{
                    let name=format!("rtp_{ssrc:x}_opus.ogg");
                    if let Ok(_a)=db.store_file_artifact(session_id,"rtp_audio",&name,Some("audio/ogg"),&ogg,serde_json::json!({"src":src,"dst":dst,"ssrc":ssrc,"codec":codec,"packets":plist.len(),"note":"Opus packets framed in Ogg; timestamps use nominal 20ms granules"})){
                        saved+=1;wav_name=Some(name);
                    }
                }
            }else if pt==33||(!matches!(pt,0|3|4|8|9|10|11|14|15|18)&&audio.len()>=188&&audio[0]==0x47){
                // MPEG-TS video: concatenate payloads into playable .ts
                let name=format!("rtp_{ssrc:x}_video.ts");
                if let Ok(_a)=db.store_file_artifact(session_id,"rtp_video",&name,Some("video/mp2t"),&audio,serde_json::json!({"src":src,"dst":dst,"ssrc":ssrc,"codec":codec,"packets":plist.len()})){
                    saved+=1;wav_name=Some(name);
                }
            }else if pt==9{
                let mut decoder=oxideav_g722::Decoder::new(oxideav_g722::Mode::Mode1);
                let pcm_samples=decoder.decode_pcm16(&audio);
                let pcm:Vec<u8>=pcm_samples.iter().flat_map(|v|v.to_le_bytes()).collect();
                let wav=build_wav(&pcm,16000,1,16);
                let name=format!("rtp_{ssrc:x}_g722.wav");
                if let Ok(_a)=db.store_file_artifact(session_id,"rtp_audio",&name,Some("audio/wav"),&wav,serde_json::json!({"src":src,"dst":dst,"ssrc":ssrc,"codec":codec,"packets":plist.len(),"sample_rate":16000,"mode":"64kbit/s"})){
                    saved+=1;wav_name=Some(name);
                }
                let (dtmf,extra)=store_rtp_audio_dtmf(db,session_id,&wav,ssrc,&src,&dst);stream_audio_dtmf=dtmf;saved+=extra;
            }else if pt==0||pt==8{
                let pcm_samples:Vec<i16>=audio.iter().map(|b|if pt==0{ulaw_to_pcm(*b)}else{alaw_to_pcm(*b)}).collect();
                let pcm:Vec<u8>=pcm_samples.iter().flat_map(|v|v.to_le_bytes()).collect();
                let wav=build_wav(&pcm,8000,1,16);
                let name=format!("rtp_{ssrc:x}_{}.wav",if pt==0{"pcmu"}else{"pcma"});
                if let Ok(_a)=db.store_file_artifact(session_id,"rtp_audio",&name,Some("audio/wav"),&wav,serde_json::json!({"src":src,"dst":dst,"ssrc":ssrc,"codec":codec,"packets":plist.len()})){
                    saved+=1;wav_name=Some(name);
                }
                let (dtmf,extra)=store_rtp_audio_dtmf(db,session_id,&wav,ssrc,&src,&dst);stream_audio_dtmf=dtmf;saved+=extra;
                if pcm_samples.len()>=8000{
                    if let Some(fsk)=demodulate_bell103(&pcm_samples,8000){
                        let tname=format!("rtp_{ssrc:x}_bell103.txt");
                        let transcript_text=String::from_utf8_lossy(&fsk.bytes).to_string();
                        if let Ok(_a)=db.store_file_artifact(session_id,"rtp_fsk",&tname,Some("text/plain"),&fsk.bytes,serde_json::json!({"src":src,"dst":dst,"ssrc":ssrc,"mark_hz":fsk.mark,"space_hz":fsk.space,"baud":300,"inverted":fsk.inverted,"valid_frames":fsk.valid_frames})){
                            saved+=1;
                        }
                        let mut decryptions=Vec::new();
                        let hexre=regex::Regex::new(r"(?i)\b[0-9a-f]{32,1024}\b").unwrap();
                        let mut hexes=hexre.find_iter(&transcript_text).map(|m|m.as_str().to_string()).filter(|x|x.len()%2==0).collect::<Vec<_>>();
                        hexes.sort_by_key(|x|x.len());hexes.reverse();let mut seen_hex=std::collections::BTreeSet::new();hexes.retain(|x|seen_hex.insert(x.clone()));
                        if let Some(hexcode)=hexes.first(){
                            if let Ok(cipher)=hex::decode(hexcode){
                                let mut keys=std::collections::BTreeSet::<String>::new();
                                for phone in &sip_numbers{
                                    keys.insert(phone.clone());
                                    for access in &telephone_digits{
                                        keys.insert(format!("{phone}{access}"));
                                        keys.insert(format!("{access}{phone}"));
                                    }
                                }
                                for access in &telephone_digits{keys.insert(access.clone());}
                                let shaped=regex::Regex::new(r"(?i)\b[a-z0-9_]{2,32}\{[\x20-\x7a\x7c\x7e]{4,256}\}").unwrap();
                                let mut best_plain:Option<(f64,String,Vec<u8>,f64,Option<String>)>=None;
                                for key in keys{
                                    if key.is_empty(){continue}
                                    let plain=xor_repeating(&cipher,key.as_bytes());
                                    let ratio=printable_ratio(&plain);
                                    if ratio<0.90{continue}
                                    let ptext=String::from_utf8_lossy(&plain).to_string();
                                    let flag=shaped.find(&ptext).map(|m|m.as_str().to_string());
                                    let mut score=ratio*100.0;
                                    if ptext.to_ascii_lowercase().contains("flag"){score+=20.0}
                                    if let Some(f)=&flag{
                                        score+=100.0;
                                        if let Some(inner)=f.strip_suffix('}').and_then(|x|x.split_once('{')).map(|(_,v)|v){
                                            let good=inner.chars().filter(|c|c.is_ascii_alphanumeric()||matches!(*c,'-'|'_')).count();
                                            score+=50.0*good as f64/(inner.len().max(1) as f64);
                                        }
                                    }
                                    if best_plain.as_ref().map(|b|score>b.0).unwrap_or(true){best_plain=Some((score,key,plain,ratio,flag))}
                                }
                                if let Some((score,key,plain,ratio,flag))=best_plain{
                                    let ptext=String::from_utf8_lossy(&plain).to_string();
                                    let dname=format!("rtp_{ssrc:x}_xor_decoded.txt");
                                    if let Ok(_a)=db.store_file_artifact(session_id,"rtp_fsk_decoded",&dname,Some("text/plain"),&plain,serde_json::json!({"src":src,"dst":dst,"ssrc":ssrc,"key":key,"cipher_hex_len":hexcode.len(),"printable_ratio":ratio,"score":score})){
                                        saved+=1;
                                    }
                                    decryptions.push(serde_json::json!({"key":key,"plaintext":ptext,"printable_ratio":ratio,"flag":flag,"artifact":dname,"score":score,"selected":true}));
                                }
                            }
                        }
                        fsk_results.push(serde_json::json!({"ssrc":format!("{ssrc:x}"),"src":src,"dst":dst,"mark_hz":fsk.mark,"space_hz":fsk.space,"baud":300,"phase":fsk.phase,"inverted":fsk.inverted,"valid_frames":fsk.valid_frames,"bits":fsk.bits,"score":fsk.score,"transcript_artifact":tname,"transcript_preview":transcript_text.chars().filter(|c|c.is_ascii_graphic()||matches!(*c,' '|'\n'|'\r'|'\t')).take(2000).collect::<String>(),"decryptions":decryptions}));
                    }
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
            streams_out.push(serde_json::json!({"src":src,"dst":dst,"sport":sport,"dport":dport,"ssrc":format!("{ssrc:x}"),"payload_type":pt,"codec":codec,"packets":plist.len(),"payload_bytes":audio.len(),"duration_ticks":last_ts.wrapping_sub(first_ts),"artifact":wav_name,"audio_dtmf_digits":stream_audio_dtmf,"srtp":srtp_decryptor.as_ref().map(|d|d.decrypts_ssrc(ssrc)).unwrap_or(false)}));
        }
        let (sdes_key_count,srtp_packets,srtp_failed,srtp_streams)=srtp_decryptor.as_ref().map(|d|(d.key_count(),d.decrypted_packets,d.failed_packets,d.stream_count())).unwrap_or((0,0,0,0));
        let tls13_keylog_entries=sdes_material.tls13.keylog_entries;
        let tls_rsa_private_keys=sdes_material.tls13.rsa_private_keys;
        let tls13_streams_decrypted=sdes_material.tls13.streams_decrypted;
        let tls13_records_decrypted=sdes_material.tls13.records_decrypted;
        Ok(result("rtp", serde_json::json!({"streams":streams_out.len(),"artifacts_saved":saved,"telephone_event_sequences":telephone_events.len(),"fsk_decodes":fsk_results.len(),"sdes_keys":sdes_key_count,"srtp_packets":srtp_packets,"srtp_streams":srtp_streams,"tls_streams_decrypted":tls13_streams_decrypted,"tls13_streams_decrypted":tls13_streams_decrypted}), serde_json::json!({"streams":streams_out,"artifacts_saved":saved,"telephone_events":telephone_events,"telephone_digits":telephone_digits,"sip_numbers":sip_numbers,"fsk_decodes":fsk_results,"sdes_keys":sdes_key_count,"srtp_packets":srtp_packets,"srtp_failed_packets":srtp_failed,"srtp_streams":srtp_streams,"tls_keylog_entries":tls13_keylog_entries,"tls_rsa_private_keys":tls_rsa_private_keys,"tls_streams_decrypted":tls13_streams_decrypted,"tls_records_decrypted":tls13_records_decrypted,"tls13_keylog_entries":tls13_keylog_entries,"tls13_streams_decrypted":tls13_streams_decrypted,"tls13_records_decrypted":tls13_records_decrypted})))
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
                // RRQ/WRQ: opcode + filename\0 + mode\0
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
        // Indexed TXT reassembly: CTF DNS exfil often stores base64 fragments as
        // "1/5:chunk" answers for the same owner name.  Reassemble in index order
        // and expose both the joined text and decoded bytes to the artifact post-pass.
        use base64::Engine;
        let mut groups=std::collections::BTreeMap::<(String,usize),std::collections::BTreeMap<usize,String>>::new();
        for q in &queries{
            if q["response"].as_bool()!=Some(true){continue}
            let owner=q["name"].as_str().unwrap_or("").to_string();
            if let Some(answers)=q["answers"].as_array(){
                for a in answers{
                    if a["type_code"].as_u64()!=Some(16){continue}
                    if let Some(parts)=a["data"].as_array(){
                        for part in parts.iter().filter_map(|x|x.as_str()){
                            let Some((idxspec,chunk))=part.split_once(':') else{continue};
                            let Some((idx,total))=idxspec.split_once('/') else{continue};
                            if let (Ok(i),Ok(t))=(idx.parse::<usize>(),total.parse::<usize>()){
                                if i>0&&t>0&&i<=t&&t<=512{groups.entry((owner.clone(),t)).or_default().insert(i,chunk.to_string());}
                            }
                        }
                    }
                }
            }
        }
        let mut indexed_txt=Vec::new();
        for ((owner,total),chunks) in groups{
            if chunks.len()<2{continue}
            let joined=(1..=total).filter_map(|i|chunks.get(&i)).cloned().collect::<Vec<_>>().join("");
            if joined.len()<12{continue}
            let mut artifact=None;let mut decoded_len=0usize;
            let clean_owner=owner.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).take(48).collect::<String>();
            let raw_name=format!("dns_indexed_txt_{clean_owner}.txt");
            let _=db.store_file_artifact(session_id,"dns_indexed_txt",&raw_name,Some("text/plain"),joined.as_bytes(),serde_json::json!({"owner":owner,"total":total,"parts":chunks.len()}));
            if let Ok(decoded)=base64::engine::general_purpose::STANDARD.decode(&joined){
                decoded_len=decoded.len();
                let name=format!("dns_indexed_txt_{clean_owner}.bin");
                artifact=db.store_file_artifact(session_id,"dns_indexed_txt_decoded",&name,Some("application/octet-stream"),&decoded,serde_json::json!({"owner":owner,"total":total,"parts":chunks.len(),"encoding":"base64"})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
            }
            indexed_txt.push(json!({"owner":owner,"total":total,"parts":chunks.len(),"joined_len":joined.len(),"decoded_len":decoded_len,"artifact":artifact,"preview":joined.chars().take(200).collect::<String>()}));
        }
        // Sequential TXT/label shell-channel reassembly (utctf do_not_stop style):
        // each TXT answer carries an independent base64 chunk of the session
        // transcript; queries carry base64-encoded commands as labels.  Decode
        // each item independently and concatenate in packet order.
        let b64seq=|items:Vec<(i64,String)>|->Option<Vec<u8>>{
            let mut out=Vec::new();let mut hits=0usize;
            for (_,txt) in items{
                let t=txt.trim_end_matches('=');
                if t.len()<4{continue}
                if !t.chars().all(|c|c.is_ascii_alphanumeric()||c=='+'||c=='/'||c=='-'||c=='_'){continue}
                let norm=t.replace('-',"+").replace('_',"/");
                let pad=(4-norm.len()%4)%4;
                let padded=format!("{}{}",norm,"=".repeat(pad));
                if let Ok(dec)=base64::engine::general_purpose::STANDARD.decode(&padded){
                    let printable=dec.iter().filter(|x|x.is_ascii_graphic()||b" \r\n\t".contains(x)).count();
                    if dec.len()>=2&&printable*2>=dec.len(){out.extend_from_slice(&dec);hits+=1}
                }
            }
            if hits>=3&&out.len()>=24{Some(out)}else{None}
        };
        let mut txt_items=Vec::<(i64,String)>::new();
        let mut qlabel_items=Vec::<(i64,String)>::new();
        for q in &queries{
            let pn=q["packet_no"].as_i64().unwrap_or(0);
            if q["response"].as_bool()==Some(true){
                if let Some(answers)=q["answers"].as_array(){
                    for a in answers{
                        if a["type_code"].as_u64()!=Some(16){continue}
                        if let Some(parts)=a["data"].as_array(){
                            for part in parts.iter().filter_map(|x|x.as_str()){
                                if !part.contains(':'){txt_items.push((pn,part.to_string()))}
                            }
                        }
                    }
                }
            }else if let Some(name)=q["name"].as_str(){
                // query names carrying base64 commands as the leftmost label(s)
                let labels=name.split('.').filter(|x|!x.is_empty()).collect::<Vec<_>>();
                if labels.len()>=2{
                    let first=labels[0];
                    if first.len()>=6&&first.len()<=64&&first.chars().all(|c|c.is_ascii_alphanumeric()||"+/=_-".contains(c)){
                        qlabel_items.push((pn,first.to_string()))
                    }
                }
            }
        }
        for (kind,items) in [("dns_txt_sequence",txt_items),("dns_query_label_sequence",qlabel_items)]{
            if items.len()<3{continue}
            if let Some(blob)=b64seq(items){
                let name=format!("{kind}.bin");
                let _=db.store_file_artifact(session_id,kind,&name,Some("application/octet-stream"),&blob,json!({"reassembled":true}));
            }
        }
        // Subdomain exfiltration reassembly: clients hide chunks in the
        // leftmost labels of query names (hex/base32/base64).  Group by the
        // registrable suffix, drop consecutive retransmission duplicates, then
        // try strict decoders and expose recovered payloads as artifacts.
        use std::collections::BTreeMap;
        let mut groups2=BTreeMap::<String,Vec<(i64,String)>>::new();
        for q in &queries{
            if q["response"].as_bool()!=Some(false){continue}
            let Some(name)=q["name"].as_str() else{continue};
            let labels=name.split('.').filter(|x|!x.is_empty()).collect::<Vec<_>>();
            if labels.len()<3{continue}
            let suffix=labels[labels.len()-2..].join(".");
            let data_labels=labels[..labels.len()-2].join("");
            if data_labels.len()<6||data_labels.len()>512{continue}
            if !data_labels.chars().all(|c|c.is_ascii_alphanumeric()||c=='-'||c=='_'||c=='='){continue}
            groups2.entry(suffix).or_default().push((q["packet_no"].as_i64().unwrap_or(0),data_labels));
        }
        let mut exfil=Vec::new();
        let hexset=|t:&str|t.chars().all(|c|c.is_ascii_hexdigit());
        let b32set=|t:&str|t.chars().all(|c|c.is_ascii_uppercase()||c.is_ascii_digit()||c=='=');
        let b64set=|t:&str|t.chars().all(|c|c.is_ascii_alphanumeric()||"+/-_=".contains(c));
        for (suffix,mut items) in groups2{
            items.sort();
            if items.len()<4{continue}
            let mut joined=String::new();let mut last="";
            for (_,lbl) in items.iter(){
                if lbl==last{continue}
                joined.push_str(lbl);last=lbl;
            }
            if joined.len()<16{continue}
            let joined_clean=joined.trim_end_matches('=');
            let mut recovered=None::<(&str,Vec<u8>)>;
            if hexset(&joined)&&joined.len()%2==0{
                if let Ok(d)=ls_crypto::decode_bytes(&joined,"hex"){recovered=Some(("hex",d))}
            }
            if recovered.is_none()&&b32set(&joined_clean){
                use base64::Engine;
                let mut t=joined_clean.to_string();
                while t.len()%8!=0{t.push('=')}
                if let Ok(d)=base64::engine::general_purpose::STANDARD.decode(&t).or_else(|_|base64::engine::general_purpose::STANDARD_NO_PAD.decode(joined_clean)){
                    recovered=Some(("base32ish",d));
                }
                if recovered.is_none(){
                    if let Ok(d)=base32_decode(joined_clean){recovered=Some(("base32",d))}
                }
            }
            if recovered.is_none()&&b64set(&joined){
                use base64::Engine;
                let t=joined.replace('-',"+").replace('_',"/");
                if let Ok(d)=base64::engine::general_purpose::STANDARD.decode(&t).or_else(|_|base64::engine::general_purpose::STANDARD_NO_PAD.decode(&t)){
                    recovered=Some(("base64",d));
                }
            }
            let Some((encoding,decoded))=recovered else{continue};
            if decoded.len()<8{continue}
            let printable=decoded.iter().filter(|b|b.is_ascii_graphic()||b" \r\n\t".contains(b)).count() as f64/decoded.len() as f64;
            let magic=decoded.starts_with(b"PK\x03\x04")||decoded.starts_with(&[0x1f,0x8b])||decoded.starts_with(b"\x89PNG")||decoded.starts_with(b"%PDF")||decoded.starts_with(b"\xff\xd8\xff")||printable>0.75;
            if !magic{continue}
            let clean_suffix=suffix.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).take(48).collect::<String>();
            let name=format!("dns_exfil_{clean_suffix}.bin");
            let artifact=db.store_file_artifact(session_id,"dns_exfil",&name,Some("application/octet-stream"),&decoded,serde_json::json!({"suffix":suffix,"queries":items.len(),"encoding":encoding})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
            exfil.push(json!({"suffix":suffix,"queries":items.len(),"encoding":encoding,"decoded_len":decoded.len(),"artifact":artifact,"preview":String::from_utf8_lossy(&decoded[..decoded.len().min(120)]).to_string()}));
        }
        Ok(result("dns", json!({"queries":queries.len(),"indexed_txt":indexed_txt.len(),"subdomain_exfil":exfil.len()}), json!({"queries":queries,"indexed_txt":indexed_txt,"subdomain_exfil":exfil})))
    }
}

fn base32_decode(input:&str)->std::result::Result<Vec<u8>,()>{
    let table=b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits=0u32;let mut nbits=0u32;let mut out=Vec::new();
    for c in input.chars(){
        if c=='='{break}
        let Some(v)=table.iter().position(|x|*x==c.to_ascii_uppercase() as u8) else{return Err(())};
        bits=(bits<<5)|(v as u32);nbits+=5;
        if nbits>=8{nbits-=8;out.push((bits>>nbits)as u8);bits&=(1<<nbits)-1}
    }
    if out.is_empty(){Err(())}else{Ok(out)}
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

fn png_structure(data:&[u8],offset:usize)->(usize,bool,usize){
    if data.len()<offset+8||data[offset..offset+8]!=*b"\x89PNG\r\n\x1a\n"{return (0,false,0)}
    let mut pos=offset+8;let mut chunks=0usize;
    while pos+8<=data.len(){
        let len=u32::from_be_bytes([data[pos],data[pos+1],data[pos+2],data[pos+3]]) as usize;
        let typ=&data[pos+4..pos+8];
        if len>64*1024*1024||pos+12+len>data.len()||!typ.iter().all(|b|b.is_ascii_alphabetic()){break}
        chunks+=1;pos+=12+len;
        if typ==b"IEND"{return (chunks,true,pos)}
    }
    (chunks,false,pos)
}

pub(crate) fn trim_file_end(ext:&str,data:&[u8],offset:usize)->(Vec<u8>,bool){
    match ext{
        "png"=>{
            let (_,complete,end)=png_structure(data,offset);
            if complete{(data[offset..end].to_vec(),true)}else{(data[offset..].to_vec(),false)}
        }
        "jpg"=>{
            if let Some(pos)=data.windows(2).rposition(|w|w==[0xff,0xd9]){
                if pos+2>offset+4{return (data[offset..pos+2].to_vec(),true)}
            }
            (data[offset..].to_vec(),false)
        }
        "zip"=>{
            if let Some(pos)=data.windows(4).rposition(|w|w==[0x50,0x4b,0x05,0x06]){
                if pos+22<=data.len(){
                    let comment=u16::from_le_bytes([data[pos+20],data[pos+21]]) as usize;
                    let end=(pos+22+comment).min(data.len());
                    return (data[offset..end].to_vec(),end==pos+22+comment)
                }
            }
            (data[offset..].to_vec(),false)
        }
        "pdf"=>{
            if let Some(pos)=data.windows(5).rposition(|w|w==b"%%EOF"){return (data[offset..(pos+5).min(data.len())].to_vec(),true)}
            (data[offset..].to_vec(),false)
        }
        _=>(data[offset..].to_vec(),false)
    }
}

fn icmp_file_quality(ext:&str,data:&[u8],offset:usize,complete:bool)->i64{
    let mut score=1000i64-(offset.min(512)as i64)+(data.len().min(1024*1024)/64)as i64;
    match ext{
        "png"=>{
            let (chunks,png_complete,end)=png_structure(data,offset);
            score+=chunks as i64*120+if png_complete{1600}else{0}+(end/64)as i64;
        }
        "jpg"=>{if data.windows(2).any(|w|w==[0xff,0xd9]){score+=1000}}
        "zip"=>{if data.windows(4).any(|w|w==[0x50,0x4b,0x05,0x06]){score+=800}}
        "pdf"=>{if data.windows(5).any(|w|w==b"%%EOF"){score+=500}}
        _=>{}
    }
    if complete{score+=400}
    score
}

fn icmp_decompress(cur:&[u8])->Option<(Vec<u8>,bool,&'static str)>{
    use std::io::Read;
    if cur.len()>=3&&cur[0]==0x1f&&cur[1]==0x8b&&cur[2]==8{
        let mut out=Vec::new();let ok=flate2::read::GzDecoder::new(cur).read_to_end(&mut out).is_ok();
        if !out.is_empty(){return Some((out,ok,"gzip"))}
    }
    if cur.len()>=2&&cur[0]==0x78{
        let mut out=Vec::new();let ok=flate2::read::ZlibDecoder::new(cur).read_to_end(&mut out).is_ok();
        if !out.is_empty(){return Some((out,ok,"zlib"))}
    }
    None
}

fn icmp_base64_lenient(clean:&[u8])->Option<Vec<u8>>{
    fn val(b:u8)->Option<u8>{
        match b{b'A'..=b'Z'=>Some(b-b'A'),b'a'..=b'z'=>Some(b-b'a'+26),b'0'..=b'9'=>Some(b-b'0'+52),b'+'=>Some(62),b'/'=>Some(63),_=>None}
    }
    if clean.len()<8{return None}
    let mut out=Vec::new();
    for chunk in clean.chunks(4){
        if chunk.len()==1{return None}
        let pad=chunk.iter().filter(|b|**b==b'=').count();
        let vals=chunk.iter().filter(|b|**b!=b'=').map(|b|val(*b)).collect::<Option<Vec<u8>>>()?;
        if vals.len()<2{return None}
        let a=vals[0];let b=vals[1];
        out.push((a<<2)|(b>>4));
        if vals.len()>=3{
            let c=vals[2];out.push(((b&0x0f)<<4)|(c>>2));
            if vals.len()>=4&&pad==0{
                let d=vals[3];out.push(((c&3)<<6)|d);
            }
        }
        if chunk.len()<4||pad>0{break}
    }
    if out.is_empty(){None}else{Some(out)}
}

fn icmp_decoded_layers(input:&[u8])->Vec<(Vec<String>,Vec<u8>,bool)>{
    let mut out=vec![(Vec::<String>::new(),input.to_vec(),true)];
    let mut cur=input.to_vec();let mut chain=Vec::<String>::new();
    for _ in 0..5{
        let clean=cur.iter().copied().filter(|b|!b.is_ascii_whitespace()).collect::<Vec<u8>>();
        let hexchars=clean.iter().filter(|b|b.is_ascii_hexdigit()).count();
        if clean.len()>=16&&clean.len()%2==0&&hexchars*20>=clean.len()*19{
            if let Ok(dec)=hex::decode(&clean){
                if !dec.is_empty(){chain.push("hex".into());cur=dec;out.push((chain.clone(),cur.clone(),true));continue}
            }
        }
        let b64chars=clean.iter().filter(|b|b.is_ascii_alphanumeric()||**b==b'+'||**b==b'/'||**b==b'=').count();
        if clean.len()>=16&&b64chars*50>=clean.len()*49{
            if let Some(dec)=icmp_base64_lenient(&clean){
                if !dec.is_empty()&&dec!=cur{chain.push("base64".into());cur=dec;out.push((chain.clone(),cur.clone(),true));continue}
            }
        }
        if let Some((dec,complete,kind))=icmp_decompress(&cur){
            chain.push(kind.into());cur=dec;out.push((chain.clone(),cur.clone(),complete));continue
        }
        break
    }
    out
}

fn icmp_tagged_chunk_candidate(chunks:&[Vec<u8>])->Option<(String,Vec<u8>)>{
    let mut chunk_tagged=Vec::<(usize,Vec<u8>)>::new();
    let mut data_tagged=Vec::<(usize,Vec<u8>)>::new();
    for c in chunks{
        let printable=c.iter().filter(|b|b.is_ascii_graphic()||**b==b' '||**b==b'\r'||**b==b'\n').count();
        if c.is_empty()||printable*5<c.len()*4{continue}
        let s=String::from_utf8_lossy(c).trim().to_string();
        if let Some(rest)=s.strip_prefix("CHUNK_"){
            let mut parts=rest.splitn(2,':');
            if let (Some(idx),Some(data))=(parts.next(),parts.next()){
                if let Ok(n)=idx.parse::<usize>(){chunk_tagged.push((n,data.as_bytes().to_vec()))}
            }
        }else if let Some(rest)=s.strip_prefix("data:"){
            let mut parts=rest.splitn(3,':');
            if let (Some(idx),Some(_total),Some(data))=(parts.next(),parts.next(),parts.next()){
                if let Ok(n)=idx.parse::<usize>(){data_tagged.push((n,data.as_bytes().to_vec()))}
            }
        }
    }
    for (label,mut tagged) in [("numbered_chunks",chunk_tagged),("sequenced_data_hex",data_tagged)]{
        if tagged.len()<3{continue}
        tagged.sort_by_key(|(n,_)|*n);
        let mut seen=std::collections::BTreeSet::new();let mut out=Vec::new();
        for (n,data) in tagged{if seen.insert(n){out.extend_from_slice(&data)}}
        if out.len()>=24{return Some((label.into(),out))}
    }
    None
}

fn icmp_candidate_blobs(chunks:&[Vec<u8>])->Vec<(String,Vec<u8>)>{
    fn simple_hash(b:&[u8])->u64{let mut h=0xcbf29ce484222325u64;for x in b{h^=*x as u64;h=h.wrapping_mul(0x100000001b3)}h}
    let mut out=Vec::<(String,Vec<u8>)>::new();let mut seen=std::collections::HashSet::new();
    let mut push=|label:String,blob:Vec<u8>|{
        if blob.len()>=16&&seen.insert((blob.len(),simple_hash(&blob))){out.push((label,blob))}
    };
    push("raw".into(),chunks.concat());
    if let Some((label,blob))=icmp_tagged_chunk_candidate(chunks){push(label,blob)}
    if chunks.len()>=6{
        for phase in 0..2usize{
            push(format!("stride2_phase{phase}"),chunks.iter().skip(phase).step_by(2).flat_map(|c|c.iter().copied()).collect());
        }
    }
    let mut counts=std::collections::BTreeMap::<usize,usize>::new();
    for c in chunks{*counts.entry(c.len()).or_insert(0)+=1}
    if let Some((dominant,count))=counts.into_iter().max_by_key(|(_,c)|*c){
        if count*5>=chunks.len()*4&&dominant>=8&&chunks.len()>=3{
            let widths_base=[4usize,8,12,16,24,32,48,64];
            for offset in 0..dominant.min(64){
                let mut widths=widths_base.to_vec();widths.push(dominant-offset);widths.sort_unstable();widths.dedup();
                for width in widths{
                    if width==0||offset+width>dominant{continue}
                    let pieces=chunks.iter().filter(|c|c.len()>=offset+width).map(|c|&c[offset..offset+width]).collect::<Vec<_>>();
                    if pieces.len()<3{continue}
                    let blob=pieces.concat();
                    push(format!("slice_off{offset}_w{width}"),blob);
                }
            }
        }
    }
    out
}

fn icmp_ascii_timing_candidates(events:&[(i64,i64)])->Vec<(String,Vec<u8>,f64)>{
    let mut ev=events.to_vec();ev.sort_by_key(|(ts,pno)|(*ts,*pno));
    let mut out=Vec::new();
    for (label,divisor,max_ms) in [("timing_ms",1_000_000i64,255i64),("timing_10ms",10_000_000i64,2550i64)]{
        let mut bytes=Vec::new();
        for w in ev.windows(2){
            let delta_ns=w[1].0.saturating_sub(w[0].0);
            let ms=delta_ns/divisor;
            if ms>=9&&ms<=max_ms{bytes.push(ms as u8)}
        }
        if bytes.len()<8{continue}
        let printable=bytes.iter().filter(|b|b.is_ascii_graphic()||**b==b' ').count() as f64/bytes.len() as f64;
        if printable>=0.8{out.push((label.into(),bytes,printable))}
    }
    out
}

struct IcmpAnalyzer;
impl PcapAnalyzer for IcmpAnalyzer {
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta { id:"icmp", name:"ICMP", group:AnalyzerGroup::Network, description:"ICMP 包统计、隧道/隐写 payload 重组、UDP key/IV 关联 AES-CBC 密文解密", default_enabled:true, heavy:false } }
    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult> {
        let mut stmt = db.conn.prepare("SELECT ts_ns,packet_no,src,dst,length(payload),payload,summary_json FROM packets WHERE session_id=?1 AND protocol='icmp' ORDER BY packet_no").map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let rows = stmt.query_map(rusqlite::params![session_id], |r| Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Option<String>>(3)?,r.get::<_,i64>(4)?,r.get::<_,Vec<u8>>(5)?,r.get::<_,String>(6)?))).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let mut packets = Vec::new();let mut flows=std::collections::BTreeMap::<(String,String),Vec<Vec<u8>>>::new();
        let mut len_flows=std::collections::BTreeMap::<(String,String),Vec<(i64,bool)>>::new();
        let mut seq_flows=std::collections::BTreeMap::<(String,String),Vec<i64>>::new();
        let mut timing_flows=std::collections::BTreeMap::<(String,String),Vec<(i64,i64)>>::new();
        let mut last_echo=std::collections::BTreeMap::<(String,String),(Vec<u8>,bool)>::new();
        for row in rows {
            let (ts_ns,packet_no,src,dst,len,payload,sumtxt) = row.map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
            let sum:serde_json::Value=serde_json::from_str(&sumtxt).unwrap_or_default();
            let icmp_type=sum["icmp_type"].as_u64().unwrap_or(0) as u8;let code=sum["icmp_code"].as_u64().unwrap_or(0) as u8;let icmp_seq=sum["icmp_seq"].as_i64().unwrap_or(-1);let data:&[u8]=&payload;
            let printable=if data.is_empty(){0.0}else{data.iter().filter(|b|b.is_ascii_graphic()||**b==b' '||**b==b'\r'||**b==b'\n').count() as f64/data.len() as f64};
            // Echo requests and replies can both carry binary exfiltration chunks.  Do not
            // printable-filter here: JPEG/PNG/gzip fragments are deliberately non-printable.
            if matches!(icmp_type,0|8)&&!data.is_empty(){
                if let (Some(a),Some(b))=(src.clone(),dst.clone()){flows.entry((a.clone(),b.clone())).or_default().push(data.to_vec());seq_flows.entry((a.clone(),b.clone())).or_default().push(icmp_seq);timing_flows.entry((a,b)).or_default().push((ts_ns,packet_no))}
            }
            if icmp_type==8{
                if let (Some(a),Some(b))=(src.clone(),dst.clone()){len_flows.entry((a,b)).or_default().push((len,data.iter().all(|b|*b==0)))}
            }
            packets.push(json!({"packet_no":packet_no,"src":src,"dst":dst,"icmp_type":icmp_type,"code":code,"payload_len":len,"data_len":data.len(),"printable_ratio":printable,"preview":lossy_preview(data,96)}));
        }
        let mut udp_keys=std::collections::BTreeSet::<Vec<u8>>::new();
        let mut udp_ivs=std::collections::BTreeSet::<Vec<u8>>::new();
        let mut udp_key_labels=std::collections::BTreeMap::<Vec<u8>,String>::new();
        let mut udp_iv_labels=std::collections::BTreeMap::<Vec<u8>,String>::new();
        if let Ok(mut ustmt)=db.conn.prepare("SELECT payload FROM packets WHERE session_id=?1 AND protocol='udp' AND length(payload)<8192 LIMIT 20000"){
            if let Ok(urows)=ustmt.query_map(rusqlite::params![session_id],|r|r.get::<_,Vec<u8>>(0)){
                use base64::Engine;
                for row in urows.flatten(){
                    let text=String::from_utf8_lossy(&row);
                    for run in text.split(|c:char|!(c.is_ascii_alphanumeric()||matches!(c,'+'|'/'|'='))){
                        let mut candidates=Vec::new();
                        if [24usize,32,44].contains(&run.len()){candidates.push(run)}
                        for width in [44usize,32,24]{
                            if run.len()>width&&run.ends_with('='){candidates.push(&run[run.len()-width..])}
                        }
                        for tok in candidates{
                            if let Ok(dec)=base64::engine::general_purpose::STANDARD.decode(tok){
                                if [16,24,32].contains(&dec.len()){
                                    if dec.len()==16{udp_ivs.insert(dec.clone());udp_iv_labels.insert(dec.clone(),tok.to_string());}
                                    udp_keys.insert(dec.clone());udp_key_labels.insert(dec.clone(),tok.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
        let udp_keys=udp_keys.into_iter().take(12).collect::<Vec<_>>();
        let udp_ivs=udp_ivs.into_iter().take(12).collect::<Vec<_>>();
        let mut reassembled=Vec::new();
        let mut seen_icmp_carves=std::collections::BTreeSet::<(usize,Vec<u8>,Vec<u8>)>::new();
        for ((src,dst),mut chunks) in flows{
            // Fragmented exfiltration is commonly indexed by icmp.seq; reorder only when
            // the capture order is visibly not sequence order (normal ascending pings are unchanged).
            if let Some(seqs)=seq_flows.get(&(src.clone(),dst.clone())){
                if seqs.len()==chunks.len(){
                    let unique=seqs.iter().collect::<std::collections::BTreeSet<_>>().len();
                    let out_of_order=seqs.windows(2).any(|w|w[0]>w[1]);
                    if out_of_order&&unique*2>=seqs.len(){
                        let mut pairs=seqs.iter().copied().zip(chunks.into_iter()).collect::<Vec<_>>();
                        pairs.sort_by_key(|(seq,_)|*seq);
                        chunks=pairs.into_iter().map(|(_,chunk)|chunk).collect();
                    }
                }
            }
            // loopback captures duplicate each packet exactly once; detect pairwise duplication first
            let pairs=chunks.len().saturating_sub(1);
            let dups=chunks.windows(2).filter(|w|w[0]==w[1]).count();
            let mut data=Vec::new();let mut dedup_chunks=Vec::<Vec<u8>>::new();
            if pairs>=6&&dups*2>=pairs{
                // alternating collapse: keep,drop,keep,drop — genuine repeated bytes survive
                let mut prev:Option<&Vec<u8>>=None;let mut prev_kept=false;
                for c in &chunks{
                    let is_dup=prev==Some(c)&&prev_kept;
                    if !is_dup{data.extend_from_slice(c);dedup_chunks.push(c.clone())}
                    prev=Some(c);prev_kept=!is_dup;
                }
            }else{
                for c in &chunks{data.extend_from_slice(c);dedup_chunks.push(c.clone())}
            }
            // null-stripping: captures like icmp3 carry "50\0\0\0"-style padded bytes
            let zero_count=data.iter().filter(|b|**b==0).count();
            let nonzero=data.len().saturating_sub(zero_count);
            let nonzero_printable=data.iter().filter(|b|**b!=0&&(b.is_ascii_graphic()||**b==b' ')).count();
            let strip_zeros=!data.is_empty()&&zero_count*2>data.len()&&nonzero>0&&nonzero_printable*5>=nonzero*4;
            let stripped:Vec<u8>=if strip_zeros{data.iter().copied().filter(|b|*b!=0).collect()}else{data.clone()};
            let text=String::from_utf8_lossy(&stripped).to_string();
            let hexish=text.chars().filter(|c|c.is_ascii_hexdigit()).collect::<String>();
            let hex_raw=if hexish.len()>=16&&hexish.len()%2==0{hex::decode(&hexish).ok()}else{None};
            let hex_decoded=hex_raw.as_ref().map(|b|String::from_utf8_lossy(b).to_string());
            let mut encrypted_info=json!(null);
            if !udp_keys.is_empty()&&!udp_ivs.is_empty()&&data.len()>=32{
                let mut best_encrypted:Option<(i64,Vec<u8>,Vec<u8>,Vec<u8>,usize)>=None;
                for cut in 0..=96usize{
                    if cut>=data.len()||(data.len()-cut)%16!=0||data.len()-cut<32{continue}
                    let cipher=&data[..data.len()-cut];
                    for key in &udp_keys{
                        for iv in &udp_ivs{
                            if let Ok(plain)=ls_crypto::aes_cbc_decrypt(cipher,key,iv){
                                let printable=printable_ratio(&plain);
                                let magic=detect_file_magic(&plain);
                                let flagish=match (plain.iter().position(|b|*b==b'{'),plain.iter().position(|b|*b==b'}')){(Some(a),Some(b))=>b>a&&a>=3,_=>false};
                                if magic.is_none()&&(printable<0.90||!flagish){continue}
                                let mut score=(printable*100.0) as i64;
                                if magic.is_some(){score+=500}
                                if flagish{score+=150}
                                score-=cut as i64;
                                if best_encrypted.as_ref().map(|x|score>x.0).unwrap_or(true){
                                    best_encrypted=Some((score,plain,key.clone(),iv.clone(),cut));
                                }
                            }
                        }
                    }
                    if best_encrypted.is_some(){break}
                }
                if let Some((score,plain,key,iv,cut))=best_encrypted{
                    let mut out=plain.clone();let mut ext="bin";let mut mime="application/octet-stream";let mut magic_offset=0usize;
                    if let Some((off,e,m))=detect_file_magic(&plain){
                        let (carved,complete)=trim_file_end(e,&plain,off);let _=complete;
                        out=carved;ext=e;mime=m;magic_offset=off;
                    }
                    let name=format!("icmp_aes_cbc_{}.{}",src.replace('.',"_"),ext);
                    if let Ok(_a)=db.store_file_artifact(session_id,"icmp_encrypted_file",&name,Some(mime),&out,serde_json::json!({"src":src,"dst":dst,"key_base64":udp_key_labels.get(&key),"iv_base64":udp_iv_labels.get(&iv),"key_hex":hex::encode(&key),"iv_hex":hex::encode(&iv),"trailing_cut":cut,"score":score,"magic_offset":magic_offset})){
                        encrypted_info=json!({"artifact":name,"key_base64":udp_key_labels.get(&key),"iv_base64":udp_iv_labels.get(&iv),"trailing_cut":cut,"score":score,"magic_offset":magic_offset,"mime":mime,"plaintext_bytes":out.len()});
                    }
                }
            }
            // Covert-file carving.  CTF ICMP exfiltration often uses a fixed offset/width
            // inside every padded payload (HacktivityCon), plain binary echo replies
            // (247CTF), or hex(base64(gzip(file))) text (UTCTF Nittaku).  Score structural
            // file validity rather than accepting the first magic bytes in corrupted padding.
            let mut carved_name=None;let mut carving_info=json!(null);
            let mut best_hit:Option<(i64,String,String,String,Vec<u8>,usize,Vec<String>,bool,usize)>=None;
            for (label,candidate) in icmp_candidate_blobs(&dedup_chunks){
                for (chain,decoded,decode_complete) in icmp_decoded_layers(&candidate){
                    if decoded.len()<16{continue}
                    if let Some((offset,ext,mime))=detect_file_magic(&decoded){
                        let (carved,file_complete)=trim_file_end(ext,&decoded,offset);
                        if carved.len()<16{continue}
                        let mut quality=icmp_file_quality(ext,&decoded,offset,file_complete)+chain.len()as i64*15;
                        if !decode_complete{quality-=200}
                        let complete=file_complete&&decode_complete;
                        if best_hit.as_ref().map(|x|quality>x.0).unwrap_or(true){
                            best_hit=Some((quality,label.clone(),ext.to_string(),mime.to_string(),carved,offset,chain.clone(),complete,decoded.len()));
                        }
                    }
                }
            }
            if let Some((quality,label,ext,mime,carved,offset,chain,complete,decoded_len))=best_hit{
                let mut strategy=label.clone();
                if !chain.is_empty(){strategy.push('_');strategy.push_str(&chain.join("_"))}
                let clean_strategy=strategy.chars().map(|c|if c.is_ascii_alphanumeric()||c=='_'{c}else{'_'}).take(56).collect::<String>();
                let name=format!("icmp_covert_{}_{}.{}",src.replace('.',"_"),clean_strategy,ext);
                let dedupe_key=(carved.len(),carved.iter().take(32).copied().collect::<Vec<u8>>(),carved.iter().rev().take(32).copied().collect::<Vec<u8>>());
                let duplicate=!seen_icmp_carves.insert(dedupe_key);
                if !duplicate{
                    if let Ok(_a)=db.store_file_artifact(session_id,"covert_file",&name,Some(&mime),&carved,serde_json::json!({"src":src,"dst":dst,"strategy":label,"decode_chain":chain,"magic_offset":offset,"complete":complete,"quality":quality,"decoded_bytes":decoded_len})){
                        carved_name=Some(name);
                    }
                }
                carving_info=json!({"strategy":label,"decode_chain":chain,"magic_offset":offset,"complete":complete,"quality":quality,"decoded_bytes":decoded_len,"file_bytes":carved.len(),"mime":mime,"duplicate_of_earlier_flow":duplicate});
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
            reassembled.push(json!({"src":src,"dst":dst,"bytes":data.len(),"text":text.chars().take(2000).collect::<String>(),"hexish_decode":hex_decoded,"carved_file":carved_name,"carving":carving_info,"encrypted_aes_cbc":encrypted_info,"decycled_single_byte":decycled_info,"entropy":shannon_entropy(&data)}));
        }
        let mut timing_channels=Vec::new();
        for ((src,dst),events) in &timing_flows{
            for (mode,bytes,printable) in icmp_ascii_timing_candidates(events){
                let text=String::from_utf8_lossy(&bytes).to_string();
                let flagish=match (text.find('{'),text.find('}')){(Some(open),Some(close))=>open>=3&&close>open&&text[..open].chars().all(|c|c.is_ascii_alphanumeric()||c=='_'),_=>false};
                let distinct=bytes.iter().collect::<std::collections::BTreeSet<_>>().len();
                if !flagish&&(printable<0.95||bytes.len()<16||distinct<4){continue}
                let mut artifact=None;
                let clean_src=src.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).collect::<String>();
                let clean_dst=dst.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).collect::<String>();
                let name=format!("icmp_{mode}_{clean_src}_{clean_dst}.txt");
                artifact=db.store_file_artifact(session_id,"icmp_timing_text",&name,Some("text/plain"),&bytes,serde_json::json!({"src":src,"dst":dst,"mode":mode,"printable_ratio":printable})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
                timing_channels.push(json!({"src":src,"dst":dst,"mode":mode,"bytes":bytes.len(),"printable_ratio":printable,"text":text.chars().take(1000).collect::<String>(),"artifact":artifact}));
            }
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
        Ok(result("icmp", json!({"packets":packets.len(),"reassembled_flows":reassembled.len(),"len_channels":len_channels.len(),"timing_channels":timing_channels.len()}), json!({"packets":packets,"reassembled_flows":reassembled,"len_channels":len_channels,"timing_channels":timing_channels})))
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
        let flag_re=regex::bytes::Regex::new(r"(?i:\b[a-z0-9_]*(?:ctf|flag|key)\{[\x20-\x7a\x7c\x7e]{4,256}\})|\b[A-Za-z0-9][A-Za-z0-9_]{1,32}\{[\x20-\x7a\x7c\x7e]{4,256}\}").unwrap();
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
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta { id:"covert_channel", name:"Covert Channels", group:AnalyzerGroup::Network, description:"侧信道隐写检测: IP id/TTL/TCP seq/ICMP checksum/时序通道/IPv4 evil-bit 碎片筛选", default_enabled:true, heavy:false } }
    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult> {
        let mut stmt = db.conn.prepare("SELECT packet_no,ts_ns,src,dst,protocol,tcp_seq,payload,summary_json,linktype,raw_frame FROM packets WHERE session_id=?1 ORDER BY packet_no").map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let rows = stmt.query_map(rusqlite::params![session_id], |row| {
            Ok((row.get::<_,i64>(0)?,row.get::<_,i64>(1)?,row.get::<_,Option<String>>(2)?,row.get::<_,Option<String>>(3)?,row.get::<_,String>(4)?,row.get::<_,Option<i64>>(5)?,row.get::<_,Vec<u8>>(6)?,row.get::<_,String>(7)?,row.get::<_,i64>(8)?,row.get::<_,Vec<u8>>(9)?))
        }).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        use std::collections::BTreeMap;
        // per-flow collectors: (src,dst,proto) -> values
        let mut ipids=BTreeMap::<String,Vec<u8>>::new();
        let mut ttls=BTreeMap::<String,Vec<u8>>::new();
        let mut seqs=BTreeMap::<String,Vec<u8>>::new();
        let mut cksums=BTreeMap::<String,Vec<u8>>::new();
        let mut icmpids=BTreeMap::<String,Vec<u8>>::new();
        let mut icmpseqs=BTreeMap::<String,Vec<u8>>::new();
        let mut icmptstamps=BTreeMap::<String,Vec<u8>>::new();
        let mut seqbits=BTreeMap::<String,Vec<u8>>::new();
        let mut ackbits=BTreeMap::<String,Vec<u8>>::new();
        let mut icmpckbits=BTreeMap::<String,Vec<u8>>::new();
        let mut icmpidbits=BTreeMap::<String,Vec<u8>>::new();
        let mut times=BTreeMap::<String,Vec<i64>>::new();
        let mut plfirst=BTreeMap::<String,Vec<u8>>::new();
        let mut pllast=BTreeMap::<String,Vec<u8>>::new();
        let mut evil_payloads=Vec::<(i64,Vec<u8>)>::new();
        let mut evil_packets=0usize;
        let mut total=0usize;
        for row in rows {
            let (pno,ts,src,dst,proto,tcp_seq,payload,sumtxt,linktype,raw_frame) = row.map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
            total+=1;
            let sum:serde_json::Value=serde_json::from_str(&sumtxt).unwrap_or_default();
            let key=format!("{}>{}",src.clone().unwrap_or_default(),dst.clone().unwrap_or_default());
            if let Some(id)=sum["ip_id"].as_u64(){
                // skip incremental ids (normal stacks increment); collect low byte
                ipids.entry(key.clone()).or_default().push((id&0xff) as u8);
            }
            if let Some(t)=sum["ttl"].as_u64(){ttls.entry(key.clone()).or_default().push(t as u8)}
            if proto=="tcp"{
                if let Some(sq)=tcp_seq{
                    seqs.entry(key.clone()).or_default().push((sq&0xff) as u8);
                    seqbits.entry(key.clone()).or_default().push((sq&1) as u8);
                }
                if let Some(ack)=sum["tcp_ack"].as_u64(){ackbits.entry(key.clone()).or_default().push((ack&1) as u8)}
            }
            if proto=="icmp"{
                if let Some(c)=sum["icmp_checksum"].as_u64(){cksums.entry(key.clone()).or_default().push((c&0xff) as u8);icmpckbits.entry(key.clone()).or_default().push((c&1) as u8)}
                if let Some(i)=sum["icmp_id"].as_u64(){icmpids.entry(key.clone()).or_default().push((i&0xff) as u8);icmpidbits.entry(key.clone()).or_default().push((i&1) as u8)}
                if let Some(q)=sum["icmp_seq"].as_u64(){icmpseqs.entry(key.clone()).or_default().push((q&0xff) as u8)}
                if sum["icmp_type"].as_u64()==Some(8){times.entry(key.clone()).or_default().push(ts)}
                if matches!(sum["icmp_type"].as_u64(),Some(13)|Some(14))&&payload.len()>=12{
                    let vals=icmptstamps.entry(key.clone()).or_default();
                    for chunk in payload[..12].chunks_exact(4){vals.push(chunk[3])}
                }
            }
            if (proto=="udp"||proto=="tcp")&&!payload.is_empty(){
                plfirst.entry(key.clone()).or_default().push(payload[0]);
                pllast.entry(key.clone()).or_default().push(*payload.last().unwrap());
            }
            // RFC3514-style reserved/"evil" bit selection.  Some forensic tasks mark the
            // correct fragment-bearing packets with the high bit of the IPv4 flags field;
            // the remaining packets are decoys and must not be mixed into the stream.
            let ipoff=match linktype{
                1 if raw_frame.len()>=34&&raw_frame.get(12..14)==Some(b"\x08\x00")=>Some(14usize),
                113 if raw_frame.len()>=36=>Some(16usize),
                101|228|229 if raw_frame.first().map(|v|v>>4)==Some(4)=>Some(0usize),
                _=>None,
            };
            if let Some(off)=ipoff{
                if raw_frame.len()>=off+8&&raw_frame[off]>>4==4{
                    let flags_frag=u16::from_be_bytes([raw_frame[off+6],raw_frame[off+7]]);
                    if flags_frag&0x8000!=0{
                        evil_packets+=1;
                        if !payload.is_empty(){evil_payloads.push((pno,payload.clone()))}
                    }
                }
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
        fn try_bit_decode(map:&BTreeMap<String,Vec<u8>>,channel:&str,out:&mut Vec<serde_json::Value>,db:&SessionDb,session_id:&str){
            for (key,bits) in map{
                if bits.len()<32{continue}
                let mut best:Option<(f64,Vec<u8>,&'static str)>=None;
                for msb in [true,false]{
                    for invert in [false,true]{
                        let mut vals=Vec::with_capacity(bits.len()/8);let mut acc=0u8;let mut n=0u8;
                        for bit0 in bits.iter().take((bits.len()/8)*8){
                            let bit=if invert{1-bit0}else{*bit0};
                            if msb{acc=(acc<<1)|bit}else{acc|=bit<<n}
                            n+=1;if n==8{vals.push(acc);acc=0;n=0}
                        }
                        if vals.len()<4{continue}
                        let pr=printable_ratio(&vals);
                        let distinct=vals.iter().copied().collect::<std::collections::BTreeSet<_>>().len();
                        let magic=detect_file_magic(&vals).is_some();
                        let score=pr*10.0+distinct as f64/8.0+if magic{4.0}else{0.0};
                        if score>best.as_ref().map(|x|x.0).unwrap_or(-1.0){best=Some((score,vals,if invert{"inverted"}else{"normal"}))}
                    }
                }
                let Some((score,vals,mode))=best else{continue};
                let pr=printable_ratio(&vals);let distinct=vals.iter().copied().collect::<std::collections::BTreeSet<_>>().len();
                let mut carved=None;let magic=detect_file_magic(&vals);
                if let Some((offset,ext,mime))=magic{
                    let blob=&vals[offset..];
                    if blob.len()>=16{
                        let name=format!("covert_{}_{}.{}",channel,key.replace(['>','.',':'],"_"),ext);
                        if let Ok(_a)=db.store_file_artifact(session_id,"covert_file",&name,Some(mime),blob,serde_json::json!({"flow":key,"channel":channel,"bit_mode":mode})){carved=Some(name)}
                    }
                }
                if (pr>0.78&&distinct>=5)||carved.is_some(){
                    let text:String=vals.iter().map(|b|if *b>=32&&*b<=126{*b as char}else{'.'}).collect();
                    out.push(json!({"flow":key,"channel":channel,"packets":bits.len(),"printable_ratio":pr,"text":text.chars().take(500).collect::<String>(),"carved_file":carved,"bit_mode":mode,"score":score}));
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
        try_decode(&icmptstamps,"icmp_timestamp_low_bytes",&mut channels,db,session_id);
        try_decode(&plfirst,"payload_first_byte",&mut channels,db,session_id);
        try_decode(&pllast,"payload_last_byte",&mut channels,db,session_id);
        try_bit_decode(&seqbits,"tcp_seq_lsb",&mut channels,db,session_id);
        try_bit_decode(&ackbits,"tcp_ack_lsb",&mut channels,db,session_id);
        try_bit_decode(&icmpckbits,"icmp_checksum_lsb",&mut channels,db,session_id);
        try_bit_decode(&icmpidbits,"icmp_id_lsb",&mut channels,db,session_id);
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
        let mut evilbit=serde_json::json!(null);
        if evil_packets>=2&&!evil_payloads.is_empty(){
            evil_payloads.sort_by_key(|(pn,_)|*pn);
            let mut joined=Vec::new();
            for (_,p) in &evil_payloads{joined.extend_from_slice(p)}
            use base64::Engine;
            // RFC3514-style exercises often hand-assemble chunks, so their final
            // base64 quantum may carry non-zero spare bits.  Accept those bits here;
            // the file-magic/printable checks below keep this from becoming generic noise.
            let b64engine=base64::engine::general_purpose::GeneralPurpose::new(
                &base64::alphabet::STANDARD,
                base64::engine::general_purpose::GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
            );
            let mut chunks=Vec::new();
            let mut encoded_chunks=Vec::new();
            let json_re=regex::bytes::Regex::new(r#""data"\s*:\s*"([A-Za-z0-9+/=\s]{16,8192})""#).unwrap();
            for cap in json_re.captures_iter(&joined){
                let encoded=cap.get(1).map(|m|m.as_bytes()).unwrap_or_default();
                let compact:Vec<u8>=encoded.iter().copied().filter(|b|!b.is_ascii_whitespace()).collect();
                if compact.len()<16{continue}
                encoded_chunks.push(compact.clone());
                let mut padded=compact;while padded.len()%4!=0{padded.push(b'=')}
                if let Ok(dec)=b64engine.decode(&padded){
                    if dec.len()>=8{chunks.push(dec)}
                }
            }
            let mut candidates=Vec::<(&str,Vec<u8>)>::new();
            let independently_padded=encoded_chunks.len()>1&&encoded_chunks[..encoded_chunks.len()-1].iter().any(|c|c.ends_with(b"="));
            if encoded_chunks.len()>1&&!independently_padded{
                // Some exercises split one continuous base64 stream across packet
                // payloads.  Decode the concatenated alphabet first; decoding each
                // piece independently invents corrupt bytes at non-quantum boundaries.
                let mut encoded=Vec::new();
                for chunk in &encoded_chunks{
                    let end=chunk.iter().rposition(|b|*b!=b'=').map(|i|i+1).unwrap_or(0);
                    encoded.extend_from_slice(&chunk[..end]);
                }
                while encoded.len()%4!=0{encoded.push(b'=')}
                if let Ok(blob)=b64engine.decode(&encoded){
                    if blob.len()>=8{candidates.push(("json_data_base64_stream",blob))}
                }
            }
            if candidates.is_empty()&&!chunks.is_empty(){
                let mut blob=Vec::new();for chunk in &chunks{blob.extend_from_slice(chunk)}
                candidates.push(("json_data_base64_concat",blob));
            }
            if chunks.is_empty(){candidates.push(("payload_concat",joined.clone()))}
            let mut artifacts=Vec::new();
            for (label,blob) in candidates{
                if blob.len()<16{continue}
                let magic=detect_file_magic(&blob);
                let printable=printable_ratio(&blob);
                if magic.is_none()&&printable<0.65{continue}
                let (off,ext,mime)=magic.unwrap_or((0,"bin","application/octet-stream"));
                if off>=blob.len(){continue}
                let data=&blob[off..];
                let name=format!("evilbit_{label}.{ext}");
                if db.store_file_artifact(session_id,"covert_file",&name,Some(mime),data,serde_json::json!({"channel":"ipv4_evil_bit","selection":label,"evil_packets":evil_packets,"chunks":chunks.len()})).is_ok(){
                    artifacts.push(name);
                }
            }
            if !artifacts.is_empty(){
                let channel=json!({"flow":"selected_packets","channel":"ipv4_evil_bit","packets":evil_packets,"json_base64_chunks":chunks.len(),"artifacts":artifacts,"note":"only packets with IPv4 reserved/evil flag bit set were selected"});
                channels.push(channel.clone());
                evilbit=channel;
            }
        }
        Ok(result("covert_channel", json!({"packets_scanned":total,"channels":channels.len(),"evilbit_packets":evil_packets}), json!({"channels":channels,"evilbit":evilbit})))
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
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta { id:"file_carving", name:"文件雕刻", group:AnalyzerGroup::Files, description:"基于常见文件魔数从 TCP/UDP 流中提取文件，JPEG/PE/gzip 短魔数二次校验降低随机噪声误雕刻", default_enabled:true, heavy:false } }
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
fn plausible_jpeg_at(data:&[u8],i:usize)->bool{
    if data.len()<i+8||data[i]!=0xff||data[i+1]!=0xd8||data[i+2]!=0xff{return false}
    let mut pos=i+2;
    for _ in 0..20{
        if pos+4>data.len()||data[pos]!=0xff{return false}
        let marker=data[pos+1];
        if marker==0x00||marker==0xff||marker==0xd8||marker==0xd9||marker==0x01||(0xd0..=0xd7).contains(&marker){return false}
        let seglen=u16::from_be_bytes([data[pos+2],data[pos+3]]) as usize;
        if seglen<2||pos+2+seglen>data.len(){return false}
        let payload=data.get(pos+4..pos+2+seglen).unwrap_or(&[]);
        match marker{
            0xc0..=0xc3|0xc5..=0xc7|0xc9..=0xcb|0xcd..=0xcf if seglen>=8=>return true,
            0xdb if seglen>=67=>return true,
            0xc4 if seglen>=18=>return true,
            0xe0 if payload.starts_with(b"JFIF\0")||payload.starts_with(b"JFXX\0")=>return true,
            0xe1 if payload.starts_with(b"Exif\0\0")=>return true,
            0xe0..=0xef|0xfe|0xdd=>{}
            _=>return false,
        }
        pos+=2+seglen;
    }
    false
}

fn file_magic_signature_matches(data:&[u8],i:usize,sig:&[u8],ext:&str)->bool{
    if data.len()<i+sig.len()||&data[i..i+sig.len()]!=sig{return false}
    match ext{
        "jpg"=>plausible_jpeg_at(data,i),
        "exe"=>{
            let end=data.len().min(i+4096);
            if let Some(x)=data.get(i+0x3c..i+0x40){
                let off=u32::from_le_bytes(x.try_into().unwrap_or([0,0,0,0])) as usize;
                let pos=i+off;
                pos>=i+64&&pos+4<=end&&data.get(pos..pos+4)==Some(b"PE\0\0")
            }else{false}
        }
        "gz"=>data.get(i+3).map(|flg|flg&0xe0==0).unwrap_or(false),
        _=>true,
    }
}

pub(crate) fn find_embedded_file_magic(data:&[u8])->Option<(usize,&'static str,&'static str)>{
    let sigs: &[(&[u8],&str,&str)] = &[
        (b"PK\x03\x04","zip","application/zip"),(b"MZ","exe","application/vnd.microsoft.portable-executable"),(b"%PDF-","pdf","application/pdf"),(b"\x89PNG\r\n\x1a\n","png","image/png"),(b"\xff\xd8\xff","jpg","image/jpeg"),(b"\x1f\x8b\x08","gz","application/gzip"),(b"7z\xbc\xaf\x27\x1c","7z","application/x-7z-compressed"),(b"Rar!\x1a\x07","rar","application/vnd.rar"),
    ];
    let limit=data.len().saturating_sub(4).min(2*1024*1024);
    // When the input itself is a complete ZIP, local PK headers inside that ZIP are
    // not embedded containers.  Start behind its EOCD so concatenated 1+2+3 style
    // challenge files expose the next archive rather than carving random members.
    let mut start_i=1usize;
    if data.starts_with(b"PK\x03\x04"){
        let (_,complete)=trim_file_end("zip",data,0);
        if complete{start_i=start_i.max(1)}
        if let Some(pos)=data.windows(4).position(|w|w==[0x50,0x4b,0x05,0x06]){
            if pos+22<=data.len(){
                let comment=u16::from_le_bytes([data[pos+20],data[pos+21]]) as usize;
                let end=(pos+22+comment).min(data.len());
                if end>0&&end<data.len(){start_i=end}
            }
        }
    }
    for i in start_i..limit{
        for (sig,ext,mime) in sigs{
            if file_magic_signature_matches(data,i,sig,ext){return Some((i,ext,mime))}
        }
    }
    None
}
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
            if file_magic_signature_matches(data,i,sig,ext) { return Some((i,ext,mime)); }
        }
    }
    None
}

struct FlagsAnalyzer;
impl PcapAnalyzer for FlagsAnalyzer {
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta { id:"flags", name:"Flag 检测", group:AnalyzerGroup::Files, description:"常见 flag{...} 格式直接扫描", default_enabled:true, heavy:false } }
    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult> {
        let re = regex::bytes::Regex::new(r"(?i:\b[a-z0-9_]*(?:ctf|flag|key)\{[\x20-\x7a\x7c\x7e]{4,256}\})|\b[A-Za-z0-9][A-Za-z0-9_]{1,32}\{[\x20-\x7a\x7c\x7e]{4,256}\}").unwrap();
        let payloads = db.payloads(session_id)?;
        let mut seen = std::collections::BTreeSet::new();
        let mut flags = Vec::new();
        let css_check=|value:&str|->bool{
            let inner=&value[value.find('{').map(|i|i+1).unwrap_or(0)..value.len().saturating_sub(1)];
            inner.contains(';')||inner.contains("px")||inner.contains("padding")||inner.contains("width")||inner.contains("margin")||inner.contains("color:")||inner.contains("background")
        };
        for payload in payloads.iter() {
            for (fs,fe) in crate::decode::scan_flag_like(payload){
                let m_bytes=&payload[fs..fe];
                let value = String::from_utf8_lossy(m_bytes).to_string();
                if css_check(&value)||!crate::decode::plausible_flag_candidate(&value){continue}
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
                    if css_check(&value)||!crate::decode::plausible_flag_candidate(&value){continue}
                    if seen.insert(value.clone()){flags.push(json!({"value":value,"encoding":"quoted-printable"}))}
                }
            }
        }
        // encoded-flag layer: base64/hex tokens in payloads decoded then rescanned
        use base64::Engine;
        let b64re=regex::bytes::Regex::new(r"[A-Za-z0-9+/]{16,}={0,2}").unwrap();
        let hexre=regex::bytes::Regex::new(r"[0-9a-fA-F]{20,}").unwrap();
        for payload in payloads.iter(){
            for m in hexre.find_iter(payload){
                let tok=m.as_bytes();
                if tok.len()>2000{continue}
                let usable=if tok.len()%2==0{tok}else{&tok[..tok.len()-1]};
                if let Ok(decoded)=hex::decode(usable){
                    for fm in re.find_iter(&decoded){
                        let value=String::from_utf8_lossy(fm.as_bytes()).to_string();
                        if css_check(&value)||!crate::decode::plausible_flag_candidate(&value){continue}
                        if seen.insert(value.clone()){flags.push(json!({"value":value,"encoding":"hex","token":String::from_utf8_lossy(tok).chars().take(80).collect::<String>()}))}
                    }
                }
            }
            for m in b64re.find_iter(payload){
                let tok=m.as_bytes();
                if tok.len()>400{continue}
                let mut s=String::from_utf8_lossy(tok).to_string();
                while s.len()%4!=0{s.push('=')}
                if let Ok(decoded)=base64::engine::general_purpose::STANDARD.decode(&s){
                    for fm in re.find_iter(&decoded){
                        let value=String::from_utf8_lossy(fm.as_bytes()).to_string();
                        if css_check(&value)||!crate::decode::plausible_flag_candidate(&value){continue}
                        if seen.insert(value.clone()){flags.push(json!({"value":value,"encoding":"base64","token":String::from_utf8_lossy(tok).chars().take(80).collect::<String>()}))}
                    }
                }
            }
        }
                // Stream-level reassembly scan: flags straddling TCP segments are invisible
        // to per-packet scanning. Concatenate each direction's chunks in order.
        if let Some(arr)=db.list_streams(session_id)?.as_array(){
            for st in arr{
                let sid=st["stream_id"].as_i64().unwrap_or(0);
                let chunks=db.stream_payloads(session_id,sid)?;
                let mut dirs=[Vec::new(),Vec::new()];
                for (d,pdata) in chunks.iter(){if (*d as usize)<2{dirs[*d as usize].extend_from_slice(pdata)}}
                for dir in dirs.iter(){
                    if dir.len()>32*1024*1024{continue}
                    for (fs,fe) in crate::decode::scan_flag_like(dir){
                        let value=String::from_utf8_lossy(&dir[fs..fe]).to_string();
                        if css_check(&value)||!crate::decode::plausible_flag_candidate(&value){continue}
                        if seen.insert(value.clone()){flags.push(json!({"value":value,"encoding":"plain-stream"}))}
                    }
                    // Encoded stream content (base64 shell sessions etc): run the recursive
                    // decode chain over the reassembled direction and scan its best output.
                    if dir.len()>=32&&dir.len()<=8*1024*1024{
                        if let Some(dd)=crate::decode::decode_chain(dir,3){
                            if let Some(b64)=dd.get("data_b64").and_then(|v|v.as_str()){
                                use base64::Engine;
                                if let Ok(dec)=base64::engine::general_purpose::STANDARD.decode(b64){
                                    for (fs,fe) in crate::decode::scan_flag_like(&dec){
                                        let value=String::from_utf8_lossy(&dec[fs..fe]).to_string();
                                        if css_check(&value)||!crate::decode::plausible_flag_candidate(&value){continue}
                                        let enc=dd.get("chain").and_then(|c|c.as_array()).map(|a|a.iter().filter_map(|x|x.as_str()).collect::<Vec<_>>().join(">")).unwrap_or_default();
                                        if seen.insert(value.clone()){flags.push(json!({"value":value,"encoding":format!("stream-chain:{enc}")}))}
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        // quality ordering: noise from xor/bruteforce layers tends to be short
        // vowel-less mixed-case gibberish; real flags almost always carry digits
        // or word separators. Stable sort keeps extraction order within a tier.
        let quality=|f:&serde_json::Value|->u8{
            let v=f["value"].as_str().unwrap_or("");
            let inner=&v[v.find('{').map(|i|i+1).unwrap_or(0)..v.len().saturating_sub(1)];
            let mut q=0u8;
            if inner.chars().any(|c|c.is_ascii_digit()){q+=2}
            if inner.contains('_')||inner.contains('-'){q+=2}
            if v.starts_with(|c:char|c.is_lowercase())||v[..v.find('{').unwrap_or(0)].chars().all(|c|c.is_lowercase()||c.is_ascii_digit()||c=='_'){q+=1}
            q
        };
        let mut idx:Vec<usize>=(0..flags.len()).collect();
        idx.sort_by_key(|i|std::cmp::Reverse(quality(&flags[*i])));
        let flags:Vec<serde_json::Value>=idx.into_iter().map(|i|flags[i].clone()).collect();
        Ok(result("flags", json!({"flags":flags.len()}), json!({"flags":flags})))
    }
}

#[cfg(test)]
mod icmp_helper_tests {
    use super::*;

    #[test]
    fn lenient_base64_accepts_truncated_final_quantum() {
        use base64::Engine;
        let raw=b"\x1f\x8b\x08\x08partial-gzip";
        let encoded=base64::engine::general_purpose::STANDARD.encode(raw);
        let truncated=&encoded[..encoded.len()-1];
        let decoded=icmp_base64_lenient(truncated.as_bytes()).unwrap();
        assert!(decoded.len()>=raw.len()-1);
        assert_eq!(&decoded[..8],&raw[..8]);
    }

    #[test]
    fn png_structure_detects_complete_iend() {
        let mut png=b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&13u32.to_be_bytes());png.extend_from_slice(b"IHDR");png.extend_from_slice(&[0;13]);png.extend_from_slice(&[0;4]);
        png.extend_from_slice(&0u32.to_be_bytes());png.extend_from_slice(b"IEND");png.extend_from_slice(&[0;4]);
        let (chunks,complete,end)=png_structure(&png,0);
        assert_eq!(chunks,2);assert!(complete);assert_eq!(end,png.len());
    }

    #[test]
    fn file_magic_rejects_random_short_signatures() {
        assert!(detect_file_magic_pub(b"\xff\xd8\xff\xf4random-compressed-noise").is_none());
        assert_eq!(detect_file_magic_pub(b"\xff\xd8\xff\xe0\x00\x10JFIF\0\x01\x01\0\0\x01\0\x01\0\0").map(|x|x.1),Some("jpg"));
        assert!(detect_file_magic_pub(b"MZrandom-noise").is_none());
        let mut pe=vec![0u8;256];pe[..2].copy_from_slice(b"MZ");pe[0x3c..0x40].copy_from_slice(&128u32.to_le_bytes());pe[128..132].copy_from_slice(b"PE\0\0");
        assert_eq!(detect_file_magic_pub(&pe).map(|x|x.1),Some("exe"));
    }

    #[test]
    fn fixed_width_slice_candidate_is_generated() {
        let chunks=(0..4).map(|i|{
            let mut c=vec![0u8;40];
            let chunkbytes:[u8;8]=if i==0{*b"\x89PNG\r\n\x1a\n"}else{[i as u8;8]};
            c[16..24].copy_from_slice(&chunkbytes);
            c
        }).collect::<Vec<_>>();
        let candidates=icmp_candidate_blobs(&chunks);
        assert!(candidates.iter().any(|(label,blob)|label=="slice_off16_w8"&&blob.starts_with(b"\x89PNG\r\n\x1a\n")));
    }
}
