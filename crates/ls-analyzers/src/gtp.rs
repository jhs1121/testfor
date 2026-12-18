use ls_core::{AnalyzerGroup, AnalyzerMeta, ModuleResult, Result};
use ls_db::SessionDb;
use serde_json::json;
use crate::{lossy_preview,result,PcapAnalyzer,detect_file_magic_pub};

fn recursive_gtp_teids(payload:&[u8],depth:u8)->Vec<u32>{
    if depth>5||payload.len()<12{return Vec::new()}
    let flags=payload[0];
    if flags>>5!=1||(flags&0x10)==0{return Vec::new()}
    let msgtype=payload[1];
    let declared=u16::from_be_bytes([payload[2],payload[3]]) as usize;
    if declared+8>payload.len(){return Vec::new()}
    let mut out=vec![u32::from_be_bytes([payload[4],payload[5],payload[6],payload[7]])];
    if msgtype!=0xff{return out}
    let mut pos=8usize;
    if flags&0x07!=0{pos+=4}
    if flags&0x04!=0&&pos<payload.len(){
        for _ in 0..6{
            if pos>=payload.len(){break}
            let ext_len=(payload[pos] as usize)*4;
            if ext_len==0||pos+ext_len>payload.len(){break}
            let next_type=payload[pos+ext_len-1];
            pos+=ext_len;
            if next_type==0{break}
        }
    }
    if pos>=payload.len(){return out}
    let inner=&payload[pos..];
    if inner.len()>=20&&inner[0]>>4==4&&inner[9]==17{
        let ihl=((inner[0]&0x0f)as usize)*4;
        if inner.len()>=ihl+8{
            let udp=&inner[ihl..];
            let ulen=u16::from_be_bytes([udp[4],udp[5]]) as usize;
            if ulen>=8&&udp.len()>=ulen{
                out.extend(recursive_gtp_teids(&udp[8..ulen],depth+1));
            }
        }
    }
    out
}


fn tbcd_digits(bytes:&[u8])->String{
    let mut out=String::new();
    for b in bytes{
        for nib in [b&0x0f,b>>4]{
            if nib<=9{out.push((b'0'+nib) as char)}else if nib==0x0f{return out}else{return String::new()}
        }
    }
    out
}


fn decode_suci_content(content:&[u8])->Option<(String,Option<String>)>{
    if content.len()<9{return None}
    let first=content[0];
    let typ=first&0x07;
    let supi_format=(first>>4)&0x07;
    if typ!=1||!(supi_format==0||supi_format>=4){return None}
    let mcc1=content[1]&0x0f;let mcc2=content[1]>>4;
    let mcc3=content[2]&0x0f;let mnc3=content[2]>>4;
    let mnc1=content[3]&0x0f;let mnc2=content[3]>>4;
    if mcc1>9||mcc2>9||mcc3>9||mnc1>9||mnc2>9{return None}
    let mcc=format!("{}{}{}",mcc1,mcc2,mcc3);
    let mnc=if mnc3<=9{format!("{}{}{}",mnc1,mnc2,mnc3)}else{format!("{}{}",mnc1,mnc2)};
    let ri=tbcd_digits(&content[4..6]);
    let protection=content[6]&0x0f;
    let key_id=content[7];
    if protection==0{
        let msin=tbcd_digits(&content[8..]);
        if msin.len()<5{return None}
        let imsi=format!("{}{}{}",mcc,mnc,msin);
        Some((format!("suci-0-{}-{}-{}-{}-{}-{}",mcc,mnc,ri,protection,key_id,msin),Some(format!("imsi-{imsi}"))))
    }else{
        let output=hex::encode(&content[8..]);
        if output.len()<8{return None}
        Some((format!("suci-0-{}-{}-{}-{}-{}-{}",mcc,mnc,ri,protection,key_id,output),None))
    }
}

fn scan_nas_suci(data:&[u8])->Vec<(usize,String,Option<String>)>{
    // Parse cleartext initial-registration NAS mobile identity directly:
    // 7e <security-header> 41 <registration-type/ngKSI> <len16> <5GS mobile identity>.
    let mut out=Vec::new();
    if data.len()<16{return out}
    for i in 0..data.len().saturating_sub(15){
        if data[i]!=0x7e||data[i+2]!=0x41{continue}
        let len=u16::from_be_bytes([data[i+4],data[i+5]]) as usize;
        if !(9..=160).contains(&len)||i+6+len>data.len(){continue}
        let content=&data[i+6..i+6+len];
        if let Some((suci,supi))=decode_suci_content(content){out.push((i+6,suci,supi))}
    }
    out
}

fn scan_fiveg_text(data:&[u8])->Vec<(String,String)>{
    use std::sync::OnceLock;
    static KVRE:OnceLock<regex::Regex>=OnceLock::new();
    static RES:OnceLock<[regex::Regex;4]>=OnceLock::new();
    let text=String::from_utf8_lossy(data);
    let mut out=Vec::<(String,String)>::new();
    let kvre=KVRE.get_or_init(||regex::Regex::new(r#"(?i)"(supi|ueId|supiOrSuci|gpsi|pei)"\s*:\s*"([^"]{4,240})""#).unwrap());
    for cap in kvre.captures_iter(&text){
        out.push((format!("json:{}",&cap[1]),cap[2].to_string()));
    }
    let res=RES.get_or_init(||[
        regex::Regex::new(r"(?i)\bimsi-\d{5,20}\b").unwrap(),
        regex::Regex::new(r"(?i)\bsuci-[0-9A-Za-z\-]{8,240}\b").unwrap(),
        regex::Regex::new(r"(?i)\bmsisdn-\d{5,20}\b").unwrap(),
        regex::Regex::new(r"(?i)\bimeisv?-\d{8,20}\b").unwrap(),
    ]);
    for (label,re) in [("supi",&res[0]),("suci",&res[1]),("gpsi",&res[2]),("pei",&res[3])]{
        for m in re.find_iter(&text){out.push((label.into(),m.as_str().to_string()))}
    }
    out
}

pub struct FiveGIdentityAnalyzer;
impl PcapAnalyzer for FiveGIdentityAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"fiveg_identity",name:"5G SUPI/SUCI 身份",group:AnalyzerGroup::Network,description:"提取 5G SBI/NAS 中的 SUPI、SUCI、IMSI、MSISDN、IMEI，并生成网鼎杯 Get_supi 类候选答案",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        use std::collections::{BTreeMap,BTreeSet};
        let mut evidence=BTreeMap::<String,(BTreeSet<String>,BTreeSet<i64>,usize)>::new();
        let mut suci_evidence=BTreeMap::<String,(BTreeSet<String>,BTreeSet<i64>,usize)>::new();
        let mut other_ids=BTreeMap::<String,(BTreeSet<String>,BTreeSet<i64>,usize)>::new();
        let mut nas_hits=Vec::new();
        let mut add=|map:&mut BTreeMap<String,(BTreeSet<String>,BTreeSet<i64>,usize)>,value:String,source:String,packet:Option<i64>|{
            let ent=map.entry(value).or_default();ent.0.insert(source);if let Some(p)=packet{ent.1.insert(p);}ent.2+=1;
        };
        let mut scan_blob=|data:&[u8],source:&str,packet:Option<i64>,evidence:&mut BTreeMap<String,(BTreeSet<String>,BTreeSet<i64>,usize)>,suci_evidence:&mut BTreeMap<String,(BTreeSet<String>,BTreeSet<i64>,usize)>,other_ids:&mut BTreeMap<String,(BTreeSet<String>,BTreeSet<i64>,usize)>,nas_hits:&mut Vec<serde_json::Value>|{
            for (kind,value) in scan_fiveg_text(data){
                let low=value.to_ascii_lowercase();
                if low.starts_with("imsi-"){
                    // Strip copy/paste punctuation but preserve the standardized imsi- prefix.
                    let normalized=low.trim_end_matches(|c:char|!c.is_ascii_digit()).to_string();
                    add(evidence,normalized,format!("{source}:{kind}"),packet);
                }else if low.starts_with("suci-"){
                    add(suci_evidence,low,format!("{source}:{kind}"),packet);
                }else if low.starts_with("msisdn-")||low.starts_with("imei"){
                    add(other_ids,low,format!("{source}:{kind}"),packet);
                }
            }
            for (off,suci,supi) in scan_nas_suci(data){
                add(suci_evidence,suci.clone(),format!("{source}:nas_registration_suci@0x{off:x}"),packet);
                if let Some(supi)=supi.clone(){add(evidence,supi.clone(),format!("{source}:nas_null_scheme_imsi"),packet)}
                nas_hits.push(json!({"offset":off,"suci":suci,"supi":supi,"packet_no":packet,"source":source}));
            }
        };
        let mut stmt=db.conn.prepare("SELECT packet_no,payload,COALESCE(raw_frame,x'') FROM packets WHERE session_id=?1 AND length(payload)>0 ORDER BY packet_no").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,Vec<u8>>(2)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut scanned=0usize;
        for row in rows{
            let (pno,payload,raw)=row.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            scanned+=1;
            scan_blob(&payload,"packet",Some(pno),&mut evidence,&mut suci_evidence,&mut other_ids,&mut nas_hits);
            if raw!=payload&&raw.len()<20*1024{scan_blob(&raw,"raw_frame",Some(pno),&mut evidence,&mut suci_evidence,&mut other_ids,&mut nas_hits)}
        }
        if let Ok(streams)=db.list_streams(session_id){
            if let Some(arr)=streams.as_array(){
                for st in arr{
                    let Some(sid)=st["stream_id"].as_i64()else{continue};
                    if let Ok(chunks)=db.stream_payloads(session_id,sid){
                        let mut by_dir=BTreeMap::<u8,Vec<u8>>::new();
                        for (dir,payload) in chunks.iter(){by_dir.entry(*dir).or_default().extend_from_slice(payload)}
                        for (dir,joined) in by_dir{
                            if joined.len()<=4*1024*1024{
                                let label=format!("tcp_stream{sid}_dir{dir}");
                                scan_blob(&joined,&label,None,&mut evidence,&mut suci_evidence,&mut other_ids,&mut nas_hits);
                            }
                        }
                    }
                }
            }
        }
        let mut supis=evidence.iter().map(|(value,(src,packets,count))|json!({"supi":value,"imsi_digits":value.trim_start_matches("imsi-"),"occurrences":count,"packet_nos":packets.iter().take(20).collect::<Vec<_>>(),"sources":src.iter().take(20).collect::<Vec<_>>(),"explicit":src.iter().any(|s|s.contains("json:supi")||s.contains("json:ueId")||s.contains("nas_null"))})).collect::<Vec<_>>();
        supis.sort_by_key(|v|(if v["explicit"].as_bool().unwrap_or(false){0}else{1},-(v["occurrences"].as_i64().unwrap_or(0)),v["supi"].as_str().unwrap_or("").to_string()));
        let sucis=suci_evidence.iter().map(|(value,(src,packets,count))|json!({"suci":value,"occurrences":count,"packet_nos":packets.iter().take(20).collect::<Vec<_>>(),"sources":src.iter().take(20).collect::<Vec<_>>()})).collect::<Vec<_>>();
        let others=other_ids.iter().map(|(value,(src,packets,count))|json!({"identity":value,"occurrences":count,"packet_nos":packets.iter().take(20).collect::<Vec<_>>(),"sources":src.iter().take(20).collect::<Vec<_>>()})).collect::<Vec<_>>();
        let best=supis.first().and_then(|v|v["imsi_digits"].as_str().map(|s|s.to_string()));
        let candidate_flag=best.as_ref().map(|digits|format!("flag{{{digits}}}"));
        let mut artifact_name=None;
        if !supis.is_empty()||!sucis.is_empty(){
            let mut txt=String::from("5G subscriber identity extraction\n");
            txt.push_str("题型提示: 5G 网络侧常在 SBI HTTP/2 JSON/URI（Nudm/Nausf/Namf）或 NAS null-scheme SUCI 中暴露 SUPI。\n\n");
            for v in &supis{
                txt.push_str(&format!("SUPI {} occurrences={} explicit={} packets={} sources={}\n",v["supi"].as_str().unwrap_or(""),v["occurrences"],v["explicit"],v["packet_nos"],v["sources"]));
            }
            for v in &sucis{txt.push_str(&format!("SUCI {} occurrences={} packets={}\n",v["suci"].as_str().unwrap_or(""),v["occurrences"],v["packet_nos"]))}
            for v in &others{txt.push_str(&format!("IDENTITY {} occurrences={} packets={}\n",v["identity"].as_str().unwrap_or(""),v["occurrences"],v["packet_nos"]))}
            if let Some(flag)=&candidate_flag{txt.push_str(&format!("\nget_supi_candidate={flag}\n"))}
            artifact_name=db.store_file_artifact(session_id,"fiveg_identity_candidates","fiveg_identity_candidates.txt",Some("text/plain"),txt.as_bytes(),json!({"supi_count":supis.len(),"suci_count":sucis.len()})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
        }
        Ok(result("fiveg_identity",json!({"supi_candidates":supis.len(),"suci_observations":sucis.len(),"nas_null_hits":nas_hits.len(),"best_supi":best,"candidate_flag":candidate_flag}),json!({"supi_candidates":supis,"suci_observations":sucis,"other_identities":others,"nas_null_hits":nas_hits,"best_supi":best,"candidate_flag":candidate_flag,"artifact":artifact_name,"packets_scanned":scanned})))
    }
}


fn walk_diameter_avps(data:&[u8],depth:u8,path:&str,hits:&mut Vec<(u32,String,Vec<u8>,String)>,parsed:&mut usize){
    if depth>5{ return }
    let mut pos=0usize;
    while pos+8<=data.len(){
        let code=u32::from_be_bytes([data[pos],data[pos+1],data[pos+2],data[pos+3]]);
        let flags=data[pos+4];
        let len=((data[pos+5] as usize)<<16)|((data[pos+6] as usize)<<8)|data[pos+7] as usize;
        let hdr=8+if flags&0x80!=0{4}else{0};
        if len<hdr||pos+len>data.len()||len>16*1024{break}
        let value=data[pos+hdr..pos+len].to_vec();
        *parsed+=1;
        let label=match code{1496=>"EPS-Location-Information",1600=>"MME-Location-Information",1601=>"SGSN-Location-Information",1602=>"E-UTRAN-Cell-Global-Identity",1603=>"Tracking-Area-Identity",1604=>"Cell-Global-Identity",_=>"AVP"};
        let here=if path.is_empty(){label.to_string()}else{format!("{path}/{label}")};
        if matches!(code,1602|1603|1604){hits.push((code,here.clone(),value.clone(),hex::encode(&value)))}
        // Recurse into grouped values conservatively: nested AVPs must parse cleanly
        // enough to yield at least one known location AVP or a second plausible AVP.
        if depth<5&&!value.is_empty()&&(matches!(code,1496|1600|1601)||matches!(code,1495|1497)){
            walk_diameter_avps(&value,depth+1,&here,hits,parsed);
        }
        pos+=(len+3)&!3;
    }
}

fn scan_diameter_locations(data:&[u8])->Vec<(usize,u32,Vec<(u32,String,Vec<u8>,String)>)>{
    let mut out=Vec::new();
    if data.len()<32{return out}
    for i in 0..data.len().saturating_sub(31){
        if data[i]!=1{continue}
        let msglen=((data[i+1] as usize)<<16)|((data[i+2] as usize)<<8)|data[i+3] as usize;
        if msglen<20||msglen>16*1024||i+msglen>data.len(){continue}
        let cmd=((data[i+5] as u32)<<16)|((data[i+6] as u32)<<8)|data[i+7] as u32;
        if cmd==0{continue}
        let mut hits=Vec::new();let mut parsed=0usize;
        walk_diameter_avps(&data[i+20..i+msglen],0,"", &mut hits,&mut parsed);
        if !hits.is_empty(){out.push((i,cmd,hits))}
    }
    out
}

pub struct DiameterLocationAnalyzer;
impl PcapAnalyzer for DiameterLocationAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"diameter_location",name:"Diameter/EPS 位置",group:AnalyzerGroup::Network,description:"解析 Diameter EPS/MME Location AVP，提取 E-UTRAN-Cell-Global-Identity/TAI/CGI 并生成网鼎杯 MME 类 MD5 候选",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        use std::collections::{BTreeMap,BTreeSet};
        let mut identities=BTreeMap::<String,(BTreeSet<String>,BTreeSet<i64>,usize)>::new();
        let mut messages=Vec::new();
        let mut scan=|data:&[u8],source:&str,packet:Option<i64>,identities:&mut BTreeMap<String,(BTreeSet<String>,BTreeSet<i64>,usize)>,messages:&mut Vec<serde_json::Value>|{
            for (off,cmd,hits) in scan_diameter_locations(data){
                messages.push(json!({"offset":off,"command_code":cmd,"packet_no":packet,"source":source,"location_values":hits.iter().map(|(_,path,_,hexv)|json!({"path":path,"hex":hexv})).collect::<Vec<_>>() }));
                for (code,path,value,hexv) in hits{
                    let key=format!("{}:{}",path,hexv);let _=code;let _=value;
                    let ent=identities.entry(key).or_default();ent.0.insert(source.to_string());if let Some(p)=packet{ent.1.insert(p);}ent.2+=1;
                }
            }
        };
        let mut stmt=db.conn.prepare("SELECT packet_no,payload,COALESCE(raw_frame,x'') FROM packets WHERE session_id=?1 AND length(payload)>0 ORDER BY packet_no").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,Vec<u8>>(2)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        for row in rows{
            let (pno,payload,raw)=row.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            scan(&payload,"packet",Some(pno),&mut identities,&mut messages);
            if raw!=payload&&raw.len()<64*1024{scan(&raw,"raw_frame",Some(pno),&mut identities,&mut messages)}
        }
        let mut values=Vec::new();
        let mut artifact_lines=String::from("Diameter EPS/MME location extraction\n网鼎杯 MME 类题通常取 E-UTRAN-Cell-Global-Identity 十六进制值后计算 MD5。\n\n");
        let mut primary_candidate=None;
        for (key,(src,packets,count)) in &identities{
            let Some((path,hexv))=key.rsplit_once(':')else{continue};
            let lower=hexv.to_ascii_lowercase();
            let md5_hex=format!("{:x}",md5::compute(lower.as_bytes()));
            let md5_raw=hex::decode(hexv).map(|b|format!("{:x}",md5::compute(&b))).unwrap_or_default();
            let md5_upper=format!("{:x}",md5::compute(hexv.to_ascii_uppercase().as_bytes()));
            if primary_candidate.is_none()&&path.contains("E-UTRAN-Cell-Global-Identity"){primary_candidate=Some(format!("wdflag{{{md5_hex}}}"))}
            values.push(json!({"path":path,"hex":hexv,"occurrences":count,"packet_nos":packets.iter().take(20).collect::<Vec<_>>(),"sources":src.iter().collect::<Vec<_>>(),"md5_lower_hex_text":md5_hex,"md5_upper_hex_text":md5_upper,"md5_raw_bytes":md5_raw}));
            artifact_lines.push_str(&format!("{path} hex={hexv} occurrences={count} packets={packets:?}\n  md5(lower-hex-text)={md5_hex}\n  md5(upper-hex-text)={md5_upper}\n  md5(raw-bytes)={md5_raw}\n"));
        }
        if let Some(flag)=&primary_candidate{artifact_lines.push_str(&format!("\nprimary_mme_location_candidate={flag}\n"))}
        let artifact=if !values.is_empty(){db.store_file_artifact(session_id,"diameter_location_candidates","diameter_location_candidates.txt",Some("text/plain"),artifact_lines.as_bytes(),json!({"values":values.len()})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()))}else{None};
        Ok(result("diameter_location",json!({"location_values":values.len(),"diameter_messages":messages.len(),"primary_candidate":primary_candidate}),json!({"location_values":values,"diameter_messages":messages,"primary_candidate":primary_candidate,"artifact":artifact})))
    }
}


fn gtpc_aes_ecb_plaintext(payload:&[u8])->Option<(u32,Vec<u8>,f64)>{
    // 网鼎杯白虎 Misc-01 style GTP-C/echo-like command channel:
    // 30 <type:01/02> <len16> <transaction/key32> <AES-ECB ciphertext>.
    // The 32-bit transaction value is packed big-endian and NUL-padded to 16 bytes.
    if payload.len()<24||payload[0]>>5!=1||!matches!(payload[1],1|2){return None}
    let declared=u16::from_be_bytes([payload[2],payload[3]]) as usize;
    if declared+8!=payload.len(){return None}
    let key32=u32::from_be_bytes([payload[4],payload[5],payload[6],payload[7]]);
    let mut key=[0u8;16];key[..4].copy_from_slice(&key32.to_be_bytes());
    let ct=&payload[8..];
    let end=ct.len()/16*16;
    if end<16{return None}
    let dec=ls_crypto::aes_ecb_decrypt(&ct[..end],&key).ok()?;
    let printable=dec.iter().filter(|b|b.is_ascii_graphic()||matches!(**b,b' '|b'\n'|b'\r'|b'\t')).count();
    let alnum=dec.iter().filter(|b|b.is_ascii_alphanumeric()).count();
    let ratio=printable as f64/dec.len() as f64;
    if ratio<0.82||alnum*5<dec.len(){return None}
    Some((key32,dec,ratio))
}

pub struct GtpAnalyzer;
impl PcapAnalyzer for GtpAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"gtp",name:"GTP/5G 隧道",group:AnalyzerGroup::Network,description:"GTP-U 隧道解包: 内层 IP/协议/流重组、文件 carving,覆盖 5G 核心网/网鼎杯类题型",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT packet_no,src,dst,sport,dport,payload FROM packets WHERE session_id=?1 AND protocol='udp' ORDER BY packet_no").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,i64>(3)?,r.get::<_,i64>(4)?,r.get::<_,Vec<u8>>(5)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        use std::collections::BTreeMap;
        // inner flows: (isrc,idst,proto,sport,dport) -> payloads
        let mut flows=BTreeMap::<(String,String,u8,u16,u16),Vec<Vec<u8>>>::new();
        let mut teids=BTreeMap::<u32,usize>::new();
        let mut teid_events=Vec::new();
        let mut raw_by_teid=BTreeMap::<u32,Vec<Vec<u8>>>::new();
        let mut inner_hosts=std::collections::BTreeSet::new();
        let mut tpdu=0usize;
        let mut gtpc_aes_hits=Vec::new();
        for row in rows{
            let (pno,src,dst,sport,dport,payload)=row.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            if sport==2123||dport==2123{
                if let Some((key32,dec,score))=gtpc_aes_ecb_plaintext(&payload){
                    gtpc_aes_hits.push(json!({"packet_no":pno,"src":src,"dst":dst,"message_type":payload[1],"key_hex":format!("0x{key32:08x}"),"key_decimal":key32,"plaintext":String::from_utf8_lossy(&dec).trim_end().to_string(),"score":score}));
                }
                continue
            }
            if sport!=2152&&dport!=2152{continue}
            if payload.len()<12{continue}
            let flags=payload[0];
            if flags>>5!=1||(flags&0x10)==0{continue} // version1 + PT=1
            if payload[1]!=0xff{continue} // T-PDU only
            let teid_chain=recursive_gtp_teids(&payload,0);
            if teid_chain.is_empty(){continue}
            for teid in &teid_chain{*teids.entry(*teid).or_insert(0)+=1}
            if teid_chain.len()>1{
                teid_events.push(json!({"packet_no":pno,"src":src,"dst":dst,"teid_chain":teid_chain.iter().map(|x|format!("0x{x:08x}")).collect::<Vec<_>>(),"attacker_teid":teid_chain.last().map(|x|format!("0x{x:08x}")),"attacker_teid_decimal":teid_chain.last().copied()}));
            }
            let teid=teid_chain[0];
            let mut pos=8usize;
            if flags&0x07!=0{pos+=4}
            // extension header chain if E bit set
            if flags&0x04!=0&&pos<payload.len(){
                for _ in 0..6{
                    if pos>=payload.len(){break}
                    let ext_len=(payload[pos] as usize)*4;
                    if ext_len==0||pos+ext_len>payload.len(){break}
                    let next_type=payload[pos+ext_len-1];
                    pos+=ext_len;
                    if next_type==0{break}
                }
            }
            if pos>=payload.len(){continue}
            let inner=&payload[pos..];
            if inner.len()<20{continue}
            raw_by_teid.entry(teid).or_default().push(inner.to_vec());
            tpdu+=1;
            let ver=inner[0]>>4;
            if ver==4{
                let ihl=((inner[0]&0x0f) as usize)*4;
                if ihl<20||inner.len()<ihl+4{continue}
                let total_len=u16::from_be_bytes([inner[2],inner[3]]) as usize;
                // Random encrypted bytes often start with nibble 4 by accident.  Require the
                // IPv4 length fields to be coherent before treating them as an inner packet.
                if total_len<ihl||total_len>inner.len(){continue}
                let proto=inner[9];
                let isrc=format!("{}.{}.{}.{}",inner[12],inner[13],inner[14],inner[15]);
                let idst=format!("{}.{}.{}.{}",inner[16],inner[17],inner[18],inner[19]);
                inner_hosts.insert(isrc.clone());inner_hosts.insert(idst.clone());
                let rest=&inner[ihl..total_len.min(inner.len())];
                let (sp,dp,l4)=if proto==6||proto==17{
                    if rest.len()<4{continue}
                    (u16::from_be_bytes([rest[0],rest[1]]),u16::from_be_bytes([rest[2],rest[3]]),&rest[if proto==17{8.min(rest.len())}else{20.min(rest.len())}..])
                }else{(0,0,&rest[..])};
                let _=(&src,&dst);
                if !l4.is_empty(){flows.entry((isrc,idst,proto,sp,dp)).or_default().push(l4.to_vec())}
            }else if ver==6&&inner.len()>=40{
                let payload_len=u16::from_be_bytes([inner[4],inner[5]]) as usize;
                if payload_len+40>inner.len(){continue}
                let proto=inner[6];
                let fmt6=|b:&[u8]|(0..8).map(|i|format!("{:x}",u16::from_be_bytes([b[i*2],b[i*2+1]]))).collect::<Vec<_>>().join(":");
                let isrc=fmt6(&inner[8..24]);let idst=fmt6(&inner[24..40]);
                inner_hosts.insert(isrc.clone());inner_hosts.insert(idst.clone());
                let end=40+payload_len;
                let rest=&inner[40..end.min(inner.len())];
                let (sp,dp,l4)=if proto==6||proto==17{
                    if rest.len()<4{continue}
                    (u16::from_be_bytes([rest[0],rest[1]]),u16::from_be_bytes([rest[2],rest[3]]),&rest[if proto==17{8.min(rest.len())}else{20.min(rest.len())}..])
                }else{(0,0,&rest[..])};
                if !l4.is_empty(){flows.entry((isrc,idst,proto,sp,dp)).or_default().push(l4.to_vec())}
            }
        }
        let mut out_flows=Vec::new();
        let mut saved=0usize;
        let flag_re=regex::bytes::Regex::new(r"(?i)\b[a-z0-9_]*(?:ctf|flag|key)\{[\x20-\x7a\x7c\x7e]{4,256}\}").unwrap();
        for ((isrc,idst,proto,sp,dp),chunks) in &flows{
            let mut data=Vec::new();
            for c in chunks{data.extend_from_slice(c)}
            let pr=if data.is_empty(){0.0}else{data.iter().filter(|b|b.is_ascii_graphic()||**b==b' ').count() as f64/data.len() as f64};
            let proto_name=match proto{6=>"tcp",17=>"udp",1=>"icmp",_=>"other"};
            let mut carved=None;
            if let Some((offset,ext,mime))=detect_file_magic_pub(&data){
                let blob=&data[offset..];
                if blob.len()>=16{
                    let name=format!("gtp_inner_{}_{}.{}",isrc.replace('.',"_"),sp,ext);
                    if let Ok(_a)=db.store_file_artifact(session_id,"gtp_inner_file",&name,Some(mime),blob,json!({"inner_src":isrc,"inner_dst":idst,"proto":proto_name})){
                        saved+=1;carved=Some(name);
                    }
                }
            }
            let flags_found:Vec<String>=flag_re.find_iter(&data).take(3).map(|m|String::from_utf8_lossy(m.as_bytes()).to_string()).collect();
            out_flows.push(json!({"inner_src":isrc,"inner_dst":idst,"proto":proto_name,"sport":sp,"dport":dp,"packets":chunks.len(),"bytes":data.len(),"printable_ratio":pr,"preview":lossy_preview(&data,200),"carved_file":carved,"flags":flags_found}));
        }
        // 网鼎杯 5G misc02 类题：GTP T-PDU 里的非 IP 负载可能是 AES-ECB 密文，
        // key 为 TEID 的 32-bit 大端值左对齐到 16 字节。逐 TEID/流尝试并只保留高可读明文。
        let mut aes_hits=Vec::new();
        for (teid,chunks) in &raw_by_teid{
            let mut key=[0u8;16];key[..4].copy_from_slice(&teid.to_be_bytes());
            let mut candidates=Vec::<(&str,Vec<u8>)>::new();
            let joined=chunks.concat();
            if joined.len()>=32{candidates.push(("stream",joined))}
            for (idx,c) in chunks.iter().enumerate(){if c.len()>=32{candidates.push(("packet",c.clone()));let _=idx;}}
            let mut best:Option<(f64,String,Vec<u8>,usize)>=None;
            for (mode,blob) in candidates{
                for off in 0..blob.len().saturating_sub(32).min(16)+1{
                    let end=off+(blob.len()-off)/16*16;
                    if end-off<32{continue}
                    if let Ok(dec)=ls_crypto::aes_ecb_decrypt(&blob[off..end],&key){
                        let printable=dec.iter().filter(|b|b.is_ascii_graphic()||**b==b' '||**b==b'\n'||**b==b'\r'||**b==b'\t').count();
                        let letters=dec.iter().filter(|b|b.is_ascii_alphanumeric()).count();
                        if dec.is_empty()||printable*20<dec.len()*17||letters*2<dec.len(){continue}
                        let low=dec.iter().map(|b|b.to_ascii_lowercase()).collect::<Vec<u8>>();
                        let flagish=low.windows(5).any(|w|w==b"flag{")||low.windows(4).any(|w|w==b"ctf{");
                        let score=printable as f64/dec.len() as f64+if flagish{2.0}else{0.0};
                        if best.as_ref().map(|x|score>x.0).unwrap_or(true){best=Some((score,format!("{mode}_off{off}"),dec,end-off))}
                    }
                }
            }
            if let Some((score,mode,dec,ciphertext_bytes))=best{
                let name=format!("gtp_aes_ecb_{teid:08x}.bin");
                let artifact=db.store_file_artifact(session_id,"gtp_aes_ecb",&name,None,&dec,json!({"teid":format!("0x{teid:08x}"),"key_hex":hex::encode(key),"mode":mode,"ciphertext_bytes":ciphertext_bytes,"score":score})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
                aes_hits.push(json!({"teid":format!("0x{teid:08x}"),"packets":chunks.len(),"mode":mode,"ciphertext_bytes":ciphertext_bytes,"plaintext_bytes":dec.len(),"preview":lossy_preview(&dec,240),"artifact":artifact}));
            }
        }
        let mut gtpc_transcript_artifact=None;
        if !gtpc_aes_hits.is_empty(){
            let mut transcript=String::from("GTP-C AES-ECB command transcript\nkey = big-endian transaction/TEID field padded with NUL\n\n");
            let mut combined=Vec::new();
            for hit in &gtpc_aes_hits{
                let line=format!("packet={} type={} key={} plaintext={}\n",hit["packet_no"],hit["message_type"],hit["key_hex"].as_str().unwrap_or(""),hit["plaintext"].as_str().unwrap_or(""));
                transcript.push_str(&line);
                combined.extend_from_slice(hit["plaintext"].as_str().unwrap_or("").as_bytes());combined.push(b'\n');
            }
            let _=db.store_file_artifact(session_id,"gtpc_aes_plaintext","gtpc_aes_plaintext.bin",Some("text/plain"),&combined,json!({"packets":gtpc_aes_hits.len()}));
            gtpc_transcript_artifact=db.store_file_artifact(session_id,"gtpc_aes_transcript","gtpc_aes_transcript.txt",Some("text/plain"),transcript.as_bytes(),json!({"packets":gtpc_aes_hits.len()})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
        }
        let mut attack_teids=Vec::<u32>::new();
        for ev in &teid_events{
            if let Some(v)=ev["attacker_teid_decimal"].as_u64(){attack_teids.push(v as u32)}
        }
        let rare_teids=teids.iter().filter(|(_,c)|**c==1).map(|(t,c)|json!({"teid":format!("0x{t:08x}"),"decimal":t,"count":c})).collect::<Vec<_>>();
        let hex_concat=attack_teids.iter().map(|t|format!("{t:08x}")).collect::<String>();
        let dec_concat=attack_teids.iter().map(|t|t.to_string()).collect::<String>();
        let mut teid_candidate_artifact=None;let mut candidate_flag=None;
        if !attack_teids.is_empty(){
            candidate_flag=Some(format!("wdflag{{{dec_concat}}}"));
            let mut txt=String::from("5G/GTP TEID anomaly extraction\n");
            txt.push_str(&format!("multi_teid_packets={}\n",teid_events.len()));
            txt.push_str(&format!("attacker_teids={}\n",attack_teids.iter().map(|t|format!("0x{t:08x}")).collect::<Vec<_>>().join(",")));
            txt.push_str(&format!("hex_concat={hex_concat}\ndecimal_concat={dec_concat}\ncandidate_flag={}\n",candidate_flag.as_deref().unwrap_or("")));
            txt.push_str("note=网鼎杯类题通常取多 TEID 畸形报文的最后一个/内层 TEID，按时间顺序转成十进制拼接\n");
            teid_candidate_artifact=db.store_file_artifact(session_id,"gtp_teid_candidates","gtp_teid_candidates.txt",Some("text/plain"),txt.as_bytes(),json!({"attack_teids":attack_teids,"hex_concat":hex_concat,"decimal_concat":dec_concat})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
        }
        Ok(result("gtp",json!({"t_pdu_packets":tpdu,"teids":teids.len(),"inner_hosts":inner_hosts.len(),"inner_flows":out_flows.len(),"multi_teid_packets":teid_events.len()}),json!({"t_pdu_packets":tpdu,"teid_distribution":teids,"multi_teid_packets":teid_events,"rare_teids":rare_teids,"teid_hex_concat":hex_concat,"teid_decimal_concat":dec_concat,"teid_candidate_flag":candidate_flag,"teid_candidate_artifact":teid_candidate_artifact,"aes_ecb_decryptions":aes_hits,"gtpc_aes_echo_decryptions":gtpc_aes_hits,"gtpc_transcript_artifact":gtpc_transcript_artifact,"inner_hosts":inner_hosts,"inner_flows":out_flows,"files_saved":saved})))
    }
}

pub fn gtp_analyzers()->Vec<Box<dyn PcapAnalyzer>>{
    vec![Box::new(GtpAnalyzer),Box::new(FiveGIdentityAnalyzer),Box::new(DiameterLocationAnalyzer)]
}
