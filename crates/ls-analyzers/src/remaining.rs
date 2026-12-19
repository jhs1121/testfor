use ls_core::{AnalyzerGroup, AnalyzerMeta, ModuleResult, Result};
use ls_db::SessionDb;
use serde_json::json;
use crate::{lossy_preview,result,PcapAnalyzer};
use crate::protocols::PortTextAnalyzer;
use crate::coverage::RegexBytesAnalyzer;

pub struct WiresharkAdapterAnalyzer;
impl PcapAnalyzer for WiresharkAdapterAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"wireshark_adapter",name:"Wireshark 适配",group:AnalyzerGroup::Overview,description:"检测 tshark/wireshark 可用性并提供外部解码适配信息",default_enabled:true,heavy:false}}
    fn analyze(&self,_db:&SessionDb,_session_id:&str)->Result<ModuleResult>{
        let mut found=Vec::new();
        for exe in ["tshark.exe","wireshark.exe"]{
            let ok=std::process::Command::new("where").arg(exe).output().map(|o|o.status.success()).unwrap_or(false);
            if ok{found.push(exe)}
        }
        Ok(result("wireshark_adapter",json!({"tools_found":found.len()}),json!({"tools_found":found,"note":"外部工具调用器在 ls-tools 规划中；当前模块负责能力发现"})))
    }
}

pub struct HttpObjectsAnalyzer;
impl PcapAnalyzer for HttpObjectsAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"http_objects",name:"HTTP 对象",group:AnalyzerGroup::Webapp,description:"从 HTTP 响应中按 Header/Content-Type/Content-Length 提取对象",default_enabled:true,heavy:true}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;let mut objects=Vec::new();
        let mut range_parts:std::collections::BTreeMap<(String,String,usize),std::collections::BTreeMap<usize,Vec<u8>>>=std::collections::BTreeMap::new();
        if let Some(arr)=streams.as_array(){for s in arr{
            let sid=s["stream_id"].as_i64().unwrap_or(0);let chunks=db.stream_payloads(session_id,sid)?;
            let pa=s["port_a"].as_i64().unwrap_or(0);let pb=s["port_b"].as_i64().unwrap_or(0);
            let mut server_dir=if [80,8080,8000,8081,8888].contains(&(pa as u16)){0}else if [80,8080,8000,8081,8888].contains(&(pb as u16)){1}else{1};
            let mut resp=Vec::new();let mut reqdata=Vec::new();for (d,p) in chunks.iter(){if *d==server_dir{resp.extend_from_slice(p)}else{reqdata.extend_from_slice(p)}}
            // Content sniffing fallback: response data starts with HTTP/, request data
            // with a method verb.  Non-standard ports (gitea:3000 etc) need this.
            let meth=regex::bytes::Regex::new(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s").unwrap();
            let resp_is_resp=resp.starts_with(b"HTTP/");
            let req_is_req=meth.is_match(&reqdata);
            if !(resp_is_resp&&req_is_req){
                let d0resp=chunks.iter().filter(|(d,_)|*d==0).map(|(_,p)|p.starts_with(b"HTTP/")).next().unwrap_or(false);
                let d1req=chunks.iter().filter(|(d,_)|*d==1).map(|(_,p)|meth.is_match(p)).next().unwrap_or(false);
                let d1resp=chunks.iter().filter(|(d,_)|*d==1).map(|(_,p)|p.starts_with(b"HTTP/")).next().unwrap_or(false);
                let d0req=chunks.iter().filter(|(d,_)|*d==0).map(|(_,p)|meth.is_match(p)).next().unwrap_or(false);
                let correct=if d1resp&&d0req{1}else if d0resp&&d1req{0}else{server_dir};
                if correct!=server_dir{
                    server_dir=correct;
                    resp=Vec::new();reqdata=Vec::new();
                    for (d,p) in chunks.iter(){if *d==server_dir{resp.extend_from_slice(p)}else{reqdata.extend_from_slice(p)}}
                }
            }
            let reqtext=String::from_utf8_lossy(&reqdata).to_string();
            let reqline=reqtext.lines().next().unwrap_or("");
            let mut reqparts=reqline.split_whitespace();
            let method=reqparts.next().unwrap_or("").to_ascii_uppercase();
            let reqpath=reqparts.next().unwrap_or("").to_string();
            let host=reqtext.lines().find_map(|l|if l.to_ascii_lowercase().starts_with("host:"){l[5..].trim().split(':').next().map(str::to_string)}else{None}).unwrap_or_default();
            for (filename,mime,body,field) in extract_multipart_uploads(&reqdata){
                if body.len()>=2{
                    if let Ok(stored)=db.store_file_artifact(session_id,"http_upload",&filename,Some(&mime),&body,json!({"stream_id":sid,"field":field,"direction":"request"})){objects.push(stored)}
                }
            }
            // Raw POST/PUT bodies (git pack pushes, binary API uploads, malware
            // exfil posts): framed by Content-Length like responses.  Skip small
            // form posts; binary/git/octet-stream payloads are the interesting ones.
            let mre=regex::bytes::Regex::new(r"(?m)(POST|PUT|PATCH)\s+([^\s]+)\s+HTTP/").unwrap();
            let mpositions=mre.find_iter(&reqdata).map(|m|(m.start(),m.end())).collect::<Vec<_>>();
            for (mi,(mstart,_)) in mpositions.iter().enumerate(){
                let region_end=mpositions.get(mi+1).map(|x|x.0).unwrap_or(reqdata.len());
                let region=&reqdata[*mstart..region_end.min(reqdata.len())];
                let Some(he)=find_subslice(region,b"\r\n\r\n").map(|x|x+4) else{continue};
                let hdrs=lossy_preview(&region[..he],8192).to_ascii_lowercase();
                let clen=hdrs.lines().find_map(|l|l.strip_prefix("content-length:").and_then(|v|v.trim().parse::<usize>().ok()));
                let ctype=hdrs.lines().find_map(|l|l.strip_prefix("content-type:").map(|v|v.trim().to_string())).unwrap_or_default();
                if ctype.contains("urlencoded"){continue}
                let Some(cl)=clen else{continue};
                if cl<32||he+cl>region.len()+32{continue}
                let body=region[he..(he+cl).min(region.len())].to_vec();
                if body.len()<32{continue}
                let interesting=crate::detect_file_magic_pub(&body).is_some()||ctype.contains("octet-stream")||ctype.contains("git-")||body.windows(4).take(2048).any(|w|w==b"PACK");
                if !interesting{continue}
                let upath=hdrs.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("").to_string();
                let bname=upath.rsplit('/').next().unwrap_or("").split('?').next().unwrap_or("").chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'-'){c}else{'_'}).take(48).collect::<String>();
                let name=format!("http_post_{}_{}.bin",sid,if bname.is_empty(){"body".into()}else{bname});
                if let Ok(stored)=db.store_file_artifact(session_id,"http_post_body",&name,Some("application/octet-stream"),&body,json!({"stream_id":sid,"path":upath,"content_type":ctype,"direction":"request"})){objects.push(stored)}
            }
            let mut pos=0usize;let mut idx=0u32;
            while pos+16<resp.len(){
                if !resp[pos..].starts_with(b"HTTP/"){if let Some(next)=find_subslice(&resp[pos+1..],b"HTTP/"){pos+=next+1;continue}else{break}}
                let header_end=match find_subslice(&resp[pos..],b"\r\n\r\n"){Some(x)=>pos+x+4,None=>break};
                let headers=lossy_preview(&resp[pos..header_end],8192);let lower=headers.to_ascii_lowercase();
                let content_length=lower.lines().find_map(|l|l.strip_prefix("content-length:").and_then(|v|v.trim().parse::<usize>().ok()));
                let mime=headers.lines().find_map(|l|if l.to_ascii_lowercase().starts_with("content-type:"){Some(l[13..].trim().split(';').next().unwrap_or("application/octet-stream").to_string())}else{None}).unwrap_or("application/octet-stream".into());
                let max_end=resp.len();let end=content_length.map(|l|header_end.saturating_add(l).min(max_end)).unwrap_or(max_end);
                let raw_body=&resp[header_end..end];idx+=1;
                let (body,transforms)=decode_http_transfer(&headers,raw_body);
                if ["GET","HEAD"].contains(&method.as_str())&&!reqpath.is_empty(){
                    if let Some((start,finish,total))=parse_content_range(&lower){
                        let expected=finish.saturating_sub(start).saturating_add(1);
                        if start<total&&total<=128*1024*1024&&!body.is_empty(){
                            let piece=body.iter().take(expected).copied().collect::<Vec<_>>();
                            range_parts.entry((host.clone(),reqpath.clone(),total)).or_default().insert(start,piece);
                        }
                    }
                }
                if body.len()>=16{
                    let ext=extension_for_mime(&mime);
                    let basename=reqpath.rsplit('/').next().unwrap_or("").split('?').next().unwrap_or("");
                    let name=if !basename.is_empty()&&basename.len()<=4&&basename.bytes().all(|c|c.is_ascii_digit()){basename.to_string()}else{format!("http_stream{}_{}.{}",sid,idx,ext)};
                    if let Ok(stored)=db.store_file_artifact(session_id,"http_object",&name,Some(&mime),&body,json!({"stream_id":sid,"object_index":idx,"request_path":reqpath,"transforms":transforms})){objects.push(stored)}
                }
                if end<=pos{break}pos=end;
            }
        }}
        for ((host,path,total),parts) in range_parts.iter(){
            if *total==0||*total>128*1024*1024{continue}
            let mut joined=vec![0u8;*total];let mut filled=vec![false;*total];
            for (start,piece) in parts.iter(){
                for (i,b) in piece.iter().enumerate(){
                    let pos=start+i;if pos>=*total{break}
                    joined[pos]=*b;filled[pos]=true;
                }
            }
            let covered=filled.iter().filter(|x|**x).count();
            if covered==*total{
                let clean=path.rsplit('/').next().unwrap_or("object").chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'-'){c}else{'_'}).collect::<String>();
                let name=format!("http_range_joined_{}",if clean.is_empty(){"object".into()}else{clean});
                if let Ok(stored)=db.store_file_artifact(session_id,"http_object",&name,Some("application/octet-stream"),&joined,json!({"content_range_joined":true,"host":host,"path":path,"total":total,"parts":parts.len()})){objects.push(stored)}
            }
        }
        Ok(result("http_objects",json!({"objects":objects.len()}),json!({"objects":objects})))
    }
}
fn extension_for_mime(m:&str)->&'static str{match m{"text/html"=>"html","text/plain"=>"txt","application/json"=>"json","image/png"=>"png","image/jpeg"=>"jpg","application/zip"=>"zip","application/pdf"=>"pdf",_=>"bin"}}
fn find_subslice(hay:&[u8],needle:&[u8])->Option<usize>{hay.windows(needle.len()).position(|w|w==needle)}

fn parse_content_range(headers_lower:&str)->Option<(usize,usize,usize)>{
    let line=headers_lower.lines().find_map(|l|l.strip_prefix("content-range:"))?.trim();
    let spec=line.strip_prefix("bytes ")?;
    let (range,total_s)=spec.split_once('/')?;
    let total=total_s.trim().parse::<usize>().ok()?;
    let (start_s,end_s)=range.split_once('-')?;
    Some((start_s.trim().parse().ok()?,end_s.trim().parse().ok()?,total))
}


fn base32_decode(input:&str)->Option<Vec<u8>>{
    let alphabet=b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut table=[255u8;256];
    for (i,c) in alphabet.iter().enumerate(){table[*c as usize]=i as u8;table[(*c).to_ascii_lowercase() as usize]=i as u8}
    let clean:Vec<u8>=input.bytes().filter(|b|*b!=b'=').collect();
    if clean.is_empty(){return None}
    let mut out=Vec::new();let mut acc:u64=0;let mut nbits=0u32;
    for b in &clean{
        let v=table[*b as usize];if v==255{return None}
        acc=(acc<<5)|(v as u64);nbits+=5;
        if nbits>=8{nbits-=8;out.push((acc>>nbits) as u8);acc&=(1u64<<nbits)-1}
    }
    if out.is_empty(){None}else{Some(out)}
}
fn base64url_decode(input:&str)->Option<Vec<u8>>{
    use base64::Engine;
    let std=input.replace('-',"+").replace('_',"/");
    for pad in 0..3{
        let mut t=std.clone();t.push_str(&"=".repeat(pad));
        if let Ok(b)=base64::engine::general_purpose::STANDARD.decode(&t){if !b.is_empty(){return Some(b)}}
    }
    None
}
fn ipv6_flowlabel_from_inner(payload:&[u8])->Option<u32>{
    if payload.len()>=4&&payload[0]>>4==6{
        Some((((payload[1]&0x0f)as u32)<<16)|((payload[2]as u32)<<8)|payload[3]as u32)
    }else{None}
}
fn inflate_maybe(data:&[u8])->Option<Vec<u8>>{
    use std::io::Read;
    let mut out=Vec::new();
    if flate2::read::DeflateDecoder::new(data).read_to_end(&mut out).is_ok()&&!out.is_empty(){return Some(out)}
    let mut out=Vec::new();
    if flate2::read::ZlibDecoder::new(data).read_to_end(&mut out).is_ok()&&!out.is_empty(){return Some(out)}
    None
}
fn crc32_ieee_simple(data:&[u8])->u32{
    let mut crc=0xffffffffu32;
    for b in data{
        crc^=*b as u32;
        for _ in 0..8{crc=if crc&1!=0{(crc>>1)^0xedb88320}else{crc>>1}}
    }
    !crc
}
fn decode_dns_joined_payload(joined:&str)->Option<(Vec<u8>,serde_json::Value)>{
    let hexonly:String=joined.chars().filter(|c|c.is_ascii_hexdigit()).collect();
    if hexonly.len()>=16&&hexonly.len()%2==0&&hexonly.len()*100>=joined.len()*80{
        if let Ok(bytes)=hex::decode(&hexonly){return Some((bytes,json!("hex")))}
    }
    if joined.len()>=16&&joined.chars().all(|c|c.is_ascii_alphanumeric()||c=='='){
        let b32ish=joined.chars().filter(|c|matches!(c,'a'..='z'|'A'..='Z'|'2'..='7')).count()*100>=joined.len()*92;
        if b32ish{
            if let Some(bytes)=base32_decode(joined){
                let pr=bytes.iter().filter(|b|b.is_ascii_graphic()||**b==b' ').count() as f64/bytes.len().max(1) as f64;
                let magic=bytes.starts_with(b"PK\x03\x04")||bytes.starts_with(b"flag")||bytes.starts_with(b"CTF")||bytes.starts_with(b"\x7fELF")||pr>0.6;
                if magic{return Some((bytes,json!("base32")))}
            }
        }
        if let Some(bytes)=base64url_decode(joined){
            let pr=bytes.iter().filter(|b|b.is_ascii_graphic()||**b==b' ').count() as f64/bytes.len().max(1) as f64;
            let magic=bytes.starts_with(b"PK\x03\x04")||bytes.starts_with(b"flag")||bytes.starts_with(b"CTF")||pr>0.6;
            if magic{return Some((bytes,json!("base64")))}
        }
    }
    None
}

pub struct TunnelAnalyzer;
impl PcapAnalyzer for TunnelAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"tunnel",name:"隧道检测",group:AnalyzerGroup::Files,description:"IPIP/GRE/VXLAN/DNS 隧道、IPv6 FlowLabel 传输和 TCP 时序隐写重组",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT packet_no,sport,dport,payload FROM packets WHERE session_id=?1 AND protocol='udp' AND (sport=53 OR dport=53) ORDER BY packet_no").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Option<i64>>(1)?,r.get::<_,Option<i64>>(2)?,r.get::<_,Vec<u8>>(3)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut suspicious=Vec::new();let mut groups=std::collections::BTreeMap::<String,Vec<String>>::new();let mut ordered_groups=std::collections::BTreeMap::<String,Vec<(usize,String,usize)>>::new();let mut artifacts=Vec::new();
        for row in rows{
            let (packet_no,sport,dport,payload)=row.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            if sport==Some(53){continue}
            if let Some(msg)=crate::parse_dns_message(&payload){
                if let Some(q)=msg["questions"].as_array().and_then(|x|x.first()){
                    let name=q["name"].as_str().unwrap_or("").to_ascii_lowercase();let labels=name.split('.').filter(|x|!x.is_empty()).map(|x|x.to_string()).collect::<Vec<_>>();
                    if labels.len()>=3{
                        let suffix=if labels.len()>=2{labels[labels.len()-2..].join(".")}else{name.clone()};
                        let raw_labels=labels[..labels.len().saturating_sub(2)].to_vec();
                        let data_labels=raw_labels.iter().filter(|l|l.len()>=10).cloned().collect::<Vec<_>>();
                        let encoded=if data_labels.is_empty(){raw_labels.concat()}else{data_labels.concat()};
                        if raw_labels.len()>=2{
                            let first=raw_labels[0].as_str();
                            let ordinal=if first.len()<=6&&first.bytes().all(|c|c.is_ascii_digit()){first.parse::<usize>().ok()}
                            else if first.len()>=2&&first.bytes().all(|c|c.is_ascii_hexdigit())&&first.bytes().any(|c|c.is_ascii_alphabetic()){usize::from_str_radix(first,16).ok()}
                            else if first.len()>=2&&(first.starts_with('p')||first.starts_with('c'))&&first[1..].bytes().all(|c|c.is_ascii_digit()){first[1..].parse::<usize>().ok()}
                            else{None};
                            if let Some(idx)=ordinal{
                                let payload_labels=raw_labels[1..].iter().filter(|l|l.len()>=8).cloned().collect::<Vec<_>>();
                                let chunk=if payload_labels.is_empty(){raw_labels[1..].concat()}else{payload_labels.concat()};
                                if !chunk.is_empty(){ordered_groups.entry(suffix.clone()).or_default().push((idx,chunk,packet_no as usize))}
                            }
                        }
                        let long_label=labels.iter().map(|x|x.len()).max().unwrap_or(0)>=24;
                        let hexchars=encoded.chars().filter(|c|c.is_ascii_hexdigit()).count();let encoded_hexish=encoded.len()>=16&&hexchars*100>=encoded.len()*90;
                        let encoded_b32ish=encoded.len()>=16&&encoded.chars().all(|c|matches!(c,'a'..='z'|'A'..='Z'|'2'..='7'|'='));
                        let is_reverse=name.ends_with(".arpa")||name.ends_with(".arpa.");
                        if !is_reverse&&(long_label||encoded_hexish||encoded_b32ish||(labels.len()>=5&&encoded.len()>=16)){
                            suspicious.push(json!({"packet_no":packet_no,"name":name,"encoded":encoded,"suffix":suffix,"long_label":long_label,"hexish":encoded_hexish,"base32ish":encoded_b32ish}));
                            let g=groups.entry(suffix).or_default();
                            if g.last().map(|x|x.as_str())!=Some(encoded.as_str()){g.push(encoded)}
                        }
                    }
                }
            }
        }
        let mut reconstructions=Vec::new();
        for (suffix,parts) in groups{
            let joined=parts.concat();
            if let Some((bytes,encoding))=decode_dns_joined_payload(&joined){
                let printable=String::from_utf8_lossy(&bytes).chars().filter(|c|c.is_ascii_graphic()||*c==' ').collect::<String>();
                let name=format!("dns_tunnel_{}.bin",suffix.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).collect::<String>());
                let artifact=db.store_file_artifact(session_id,"dns_tunnel",&name,None,&bytes,json!({"suffix":suffix,"encoding":encoding,"parts":parts.len()})).ok();
                if let Some(a)=artifact.clone(){artifacts.push(a)}
                reconstructions.push(json!({"suffix":suffix,"encoding":encoding,"parts":parts.len(),"bytes":bytes.len(),"printable":printable,"artifact":artifact}))
            }
        }
        for (suffix,mut parts) in ordered_groups{
            if parts.len()<2{continue}
            parts.sort_by_key(|(idx,_,_)|*idx);
            let indices=parts.iter().map(|x|x.0).collect::<Vec<_>>();
            let joined=parts.iter().map(|x|x.1.as_str()).collect::<Vec<_>>().concat();
            if let Some((bytes,encoding))=decode_dns_joined_payload(&joined){
                let printable=String::from_utf8_lossy(&bytes).chars().filter(|c|c.is_ascii_graphic()||*c==' ').collect::<String>();
                let name=format!("dns_ordered_{}.bin",suffix.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).collect::<String>());
                let artifact=db.store_file_artifact(session_id,"dns_ordered_tunnel",&name,None,&bytes,json!({"suffix":suffix,"encoding":encoding,"indices":indices,"parts":parts.len()})).ok();
                if let Some(a)=artifact.clone(){artifacts.push(a)}
                reconstructions.push(json!({"suffix":suffix,"encoding":encoding,"parts":parts.len(),"bytes":bytes.len(),"printable":printable,"artifact":artifact,"ordered":true,"indices":indices}))
            }
        }
        // TCP timing covert channels: some challenges encode one bit per small application
        // payload through inter-packet delay.  Use two-cluster 1D k-means on the gaps so no
        // challenge-specific fixed threshold is needed, then expose the bitstream plus common
        // nibble/byte interpretations and 56-bit VM-instruction frames when present.
        let mut timing_channels=Vec::new();
        if let Ok(mut stmtt)=db.conn.prepare("SELECT ts_ns,src,dst,sport,dport,payload FROM packets WHERE session_id=?1 AND protocol='tcp' AND length(payload)>0 ORDER BY ts_ns,packet_no"){
            if let Ok(rowst)=stmtt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Option<i64>>(3)?,r.get::<_,Option<i64>>(4)?,r.get::<_,Vec<u8>>(5)?))){
                let mut tgroups=std::collections::BTreeMap::<(String,String,i64,i64),Vec<(i64,Vec<u8>)>>::new();
                for r in rowst{
                    if let Ok((ts,src,dst,sport,dport,payload))=r{
                        let key=(src.unwrap_or_default(),dst.unwrap_or_default(),sport.unwrap_or(-1),dport.unwrap_or(-1));
                        tgroups.entry(key).or_default().push((ts,payload));
                    }
                }
                for ((src,dst,sport,dport),events) in tgroups{
                    if events.len()<60{continue}
                    let small=events.iter().filter(|(_,p)|p.len()<=4).count();
                    if small*5<events.len()*4{continue}
                    let payload_packets=events.len();
                    let mut gaps=Vec::<i64>::new();let mut last:Option<i64>=None;
                    for (ts,p) in events{
                        if p.len()<=4{
                            for _ in &p{gaps.push(last.map(|l|ts-l).unwrap_or(0))}
                        }
                        last=Some(ts);
                    }
                    if gaps.len()<120{continue}
                    let mut lo=*gaps.iter().min().unwrap_or(&0) as f64;
                    let mut hi=*gaps.iter().max().unwrap_or(&0) as f64;
                    if hi-lo<20_000_000.0{continue}
                    for _ in 0..30{
                        let mid=(lo+hi)/2.0;
                        let lows=gaps.iter().filter(|x|(**x) as f64<=mid).copied().collect::<Vec<_>>();
                        let highs=gaps.iter().filter(|x|(**x) as f64>mid).copied().collect::<Vec<_>>();
                        if lows.is_empty()||highs.is_empty(){break}
                        lo=lows.iter().sum::<i64>() as f64/lows.len() as f64;
                        hi=highs.iter().sum::<i64>() as f64/highs.len() as f64;
                    }
                    let mid=(lo+hi)/2.0;
                    let low_count=gaps.iter().filter(|x|(**x) as f64<=mid).count();
                    let high_count=gaps.len()-low_count;
                    if low_count<20||high_count<20||hi<lo*2.5+5_000_000.0{continue}
                    let bits=gaps.iter().map(|x|(*x) as f64>mid).collect::<Vec<bool>>();
                    let bitstring=bits.iter().map(|b|if *b{'1'}else{'0'}).collect::<String>();
                    let mut nibbles=Vec::<u8>::new();
                    for chunk in bitstring.as_bytes().chunks(4){
                        if chunk.len()==4{
                            let mut v=0u8;for b in chunk{v=(v<<1)|(b-b'0')}
                            nibbles.push(v);
                        }
                    }
                    let hexout=nibbles.iter().map(|n|char::from_digit(*n as u32,16).unwrap_or('0')).collect::<String>();
                    let bytes8=bitstring.as_bytes().chunks(8).filter(|c|c.len()==8).map(|c|{let mut v=0u8;for b in c{v=(v<<1)|(b-b'0')}v}).collect::<Vec<u8>>();
                    let printable8=bytes8.iter().filter(|b|b.is_ascii_graphic()||**b==b' ').count();
                    let ascii_preview=String::from_utf8_lossy(&bytes8).chars().take(300).collect::<String>();
                    let label=format!("{}_{}_{}_{}_{}",src.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).collect::<String>(),sport,dst.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).collect::<String>(),dport,"bits");
                    let mut bit_artifact=None;let mut instruction_artifact=None;
                    let mut instructions=Vec::new();
                    if bits.len()>=168&&bits.len()%56==0{
                        for chunk in bitstring.as_bytes().chunks(56){
                            let nib=chunk.chunks(4).map(|c|{let mut v=0u32;for b in c{v=(v<<1)|(*b-b'0')as u32}v}).collect::<Vec<u32>>();
                            if nib.len()==14{
                                let mut idx=0usize;let mut vals=Vec::new();
                                for size in [4usize,2,4,4]{
                                    let mut v=0u32;for _ in 0..size{v=(v<<4)|nib[idx];idx+=1}
                                    vals.push(v);
                                }
                                instructions.push(json!({"ip":vals[0],"instr_type":vals[1],"op_type":vals[2],"data":vals[3]}));
                            }
                        }
                        if instructions.len()>=3{
                            let lines=instructions.iter().map(|x|x.to_string()).collect::<Vec<_>>().join("\n")+"\n";
                            if let Ok(a)=db.store_file_artifact(session_id,"tcp_timing_instructions",&format!("tcp_timing_{label}_instructions.jsonl"),Some("application/jsonl"),lines.as_bytes(),json!({"frame_bits":56,"fields":["ip:16","instr_type:8","op_type:16","data:16"],"count":instructions.len()})){
                                instruction_artifact=Some(a["name"].as_str().unwrap_or("").to_string());artifacts.push(a);
                            }
                        }
                    }
                    if instructions.len()>=3||bits.len()%8==0{
                        if let Ok(a)=db.store_file_artifact(session_id,"tcp_timing_bits",&format!("tcp_timing_{label}.txt"),Some("text/plain"),bitstring.as_bytes(),json!({"src":src,"dst":dst,"sport":sport,"dport":dport,"threshold_ns":mid as i64,"low_mean_ns":lo as i64,"high_mean_ns":hi as i64})){
                            bit_artifact=Some(a["name"].as_str().unwrap_or("").to_string());artifacts.push(a);
                        }
                    }
                    timing_channels.push(json!({"src":src,"dst":dst,"sport":sport,"dport":dport,"payload_packets":payload_packets,"bits":bits.len(),"low_mean_ms":lo/1_000_000.0,"high_mean_ms":hi/1_000_000.0,"threshold_ms":mid/1_000_000.0,"high_bits":high_count,"hex_preview":hexout.chars().take(300).collect::<String>(),"ascii8_preview":ascii_preview,"ascii8_printable_ratio":printable8 as f64/bytes8.len().max(1) as f64,"instruction_frames":instructions.len(),"bit_artifact":bit_artifact,"instruction_artifact":instruction_artifact}));
                }
            }
        }
        // A request/response pair often produces timing structure in both directions because
        // acknowledgements follow data.  Keep only the strongest direction for each connection.
        let mut best_timing=std::collections::BTreeMap::<String,serde_json::Value>::new();
        for ch in timing_channels{
            let a=format!("{}:{}",ch["src"].as_str().unwrap_or(""),ch["sport"].as_i64().unwrap_or(-1));
            let b=format!("{}:{}",ch["dst"].as_str().unwrap_or(""),ch["dport"].as_i64().unwrap_or(-1));
            let key=if a<=b{format!("{a}<->{b}")}else{format!("{b}<->{a}")};
            let score=ch["instruction_frames"].as_i64().unwrap_or(0)*1_000_000+ch["bits"].as_i64().unwrap_or(0);
            let replace=best_timing.get(&key).map(|old|score>old["instruction_frames"].as_i64().unwrap_or(0)*1_000_000+old["bits"].as_i64().unwrap_or(0)).unwrap_or(true);
            if replace{best_timing.insert(key,ch);}
        }
        let timing_channels=best_timing.into_values().collect::<Vec<_>>();
        let mut ipproto=std::collections::BTreeMap::new();
        let mut stmt2=db.conn.prepare("SELECT protocol,count(*) FROM packets WHERE session_id=?1 AND protocol IN ('ip_proto_4','ip_proto_41','ip_proto_47') GROUP BY protocol").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows2=stmt2.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        for r in rows2{let (p,c)=r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;ipproto.insert(p,c);}

        // IPv6-in-IPv6 flow-label transport: some CTF chat/file-transfer protocols randomize
        // every inner IPv6 header field except FlowLabel and carry two compressed bytes per packet.
        // Values 0x10000/0x10001 frame one message; acknowledgements repeat the same label once.
        let mut flow_groups=std::collections::BTreeMap::<String,Vec<(i64,u32)>>::new();
        if let Ok(mut stmt3)=db.conn.prepare("SELECT packet_no,src,dst,payload FROM packets WHERE session_id=?1 AND protocol IN ('ip_proto_4','ip_proto_41') ORDER BY packet_no"){
            if let Ok(rows3)=stmt3.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Vec<u8>>(3)?))){
                for r in rows3{
                    if let Ok((pn,src,dst,payload))=r{
                        if let Some(fl)=ipv6_flowlabel_from_inner(&payload){
                            let a=src.unwrap_or_default();let b=dst.unwrap_or_default();
                            let key=if a<=b{format!("{a}<->{b}")}else{format!("{b}<->{a}")};
                            flow_groups.entry(key).or_default().push((pn,fl));
                        }
                    }
                }
            }
        }
        let mut flow_messages=Vec::new();let mut flow_text_parts=Vec::<Vec<u8>>::new();let mut flow_packets=0usize;
        for (key,vals) in flow_groups{
            flow_packets+=vals.len();
            let mut dedup=Vec::<(i64,u32)>::new();
            for v in vals{if dedup.last().map(|x|x.1)!=Some(v.1){dedup.push(v)}}
            let mut collecting=false;let mut start_pn=0i64;let mut encoded=Vec::<u32>::new();
            for (pn,fl) in dedup{
                if fl==0x10000{
                    collecting=true;start_pn=pn;encoded.clear();
                }else if fl==0x10001{
                    if collecting&&!encoded.is_empty(){
                        let le:Vec<u8>=encoded.iter().flat_map(|v|(*v as u16).to_le_bytes()).collect();
                        let be:Vec<u8>=encoded.iter().flat_map(|v|(*v as u16).to_be_bytes()).collect();
                        let decoded=inflate_maybe(&le).or_else(||inflate_maybe(&be));
                        if let Some(bytes)=decoded{
                            flow_text_parts.push(bytes.clone());
                            flow_messages.push(json!({"flow":key,"start_packet":start_pn,"end_packet":pn,"values":encoded.len(),"bytes":bytes.len(),"preview":lossy_preview(&bytes,240)}));
                        }
                    }
                    collecting=false;encoded.clear();
                }else if collecting&&fl<=0xffff{
                    encoded.push(fl);
                }
            }
        }
        let mut flow_file_artifact=None;let mut flow_crc_match=None;let mut flow_file_bytes=0usize;
        if !flow_text_parts.is_empty(){
            let transcript=flow_text_parts.iter().flat_map(|m|{let mut x=m.clone();x.push(b'\n');x}).collect::<Vec<u8>>();
            if let Ok(a)=db.store_file_artifact(session_id,"ipv6_flowlabel_transcript","ipv6_flowlabel_messages.txt",Some("text/plain"),&transcript,json!({"messages":flow_messages.len()})){artifacts.push(a)}
            use base64::Engine;
            let text=String::from_utf8_lossy(&transcript);
            let mut combined=Vec::new();let mut parts=0usize;
            for line in text.lines(){
                let clean=line.trim();
                if clean.len()>=64&&clean.len()%4==0&&clean.chars().all(|c|c.is_ascii_alphanumeric()||matches!(c,'+'|'/'|'=')){
                    if let Ok(part)=base64::engine::general_purpose::STANDARD.decode(clean){
                        if part.len()>=16{combined.extend_from_slice(&part);parts+=1}
                    }
                }
            }
            if parts>0{
                flow_file_bytes=combined.len();
                let (ext,mime)=if combined.starts_with(b"MZ"){("exe","application/vnd.microsoft.portable-executable")}else if combined.starts_with(b"PK\x03\x04"){("zip","application/zip")}else if combined.starts_with(b"\x89PNG"){("png","image/png")}else{("bin","application/octet-stream")};
                let expected=regex::Regex::new(r"(?i)crc32:\s*0x([0-9a-f]{1,8})").ok().and_then(|re|re.captures(&text).and_then(|c|c.get(1).map(|m|u32::from_str_radix(m.as_str(),16).unwrap_or(0))));
                if let Some(want)=expected{flow_crc_match=Some(crc32_ieee_simple(&combined)==want)}
                let name=format!("ipv6_flowlabel_transfer.{ext}");
                if let Ok(a)=db.store_file_artifact(session_id,"ipv6_flowlabel_file",&name,Some(mime),&combined,json!({"base64_parts":parts,"crc32_match":flow_crc_match,"messages":flow_messages.len()})){
                    flow_file_artifact=Some(a.clone());artifacts.push(a);
                }
            }
        }
        let flow_out=json!({"packets":flow_packets,"messages":flow_messages,"transcript_messages":flow_text_parts.len(),"file_bytes":flow_file_bytes,"file_artifact":flow_file_artifact,"crc32_match":flow_crc_match,"note":"识别 IPv6-in-IPv6 FlowLabel 双字节 raw-deflate 传输；0x10000/0x10001 作为消息边界"});
        Ok(result("tunnel",json!({"suspicious_dns":suspicious.len(),"reconstructions":reconstructions.len(),"ip_tunnel_packets":ipproto.values().sum::<i64>(),"ipv6_flowlabel_messages":flow_text_parts.len(),"ipv6_flowlabel_files":if flow_file_bytes>0{1}else{0},"tcp_timing_channels":timing_channels.len()}),json!({"suspicious_dns":suspicious.into_iter().take(500).collect::<Vec<_>>() ,"reconstructions":reconstructions,"ip_tunnel_protocols":ipproto,"tcp_timing_channels":timing_channels,"ipv6_flowlabel":flow_out,"artifacts":artifacts})))
    }
}

pub struct PortInventoryAnalyzer{pub id:&'static str,pub name:&'static str,pub desc:&'static str,pub include_control:bool}
impl PcapAnalyzer for PortInventoryAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:self.id,name:self.name,group:AnalyzerGroup::Network,description:self.desc,default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT coalesce(dport,sport,-1),count(*),sum(length(payload)) FROM packets WHERE session_id=?1 AND protocol IN ('tcp','udp') GROUP BY 1 ORDER BY 2 DESC").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,Option<i64>>(2)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut services=Vec::new();for r in rows{let (port,count,bytes)=r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;services.push(json!({"port":port,"service":service_name(port,self.include_control),"packets":count,"bytes":bytes}))}
        Ok(result(self.id,json!({"services":services.len()}),json!({"services":services})))
    }
}
fn service_name(port:i64,control:bool)->&'static str{match port{20|21=>"ftp",22=>"ssh",23=>"telnet",25=>"smtp",53=>"dns",67|68=>"dhcp",69=>"tftp",80=>"http",110=>"pop3",123=>"ntp",137|138=>"netbios",143=>"imap",161|162=>"snmp",179 if control=>"bgp",389=>"ldap",443=>"https",445=>"smb",514=>"syslog",520 if control=>"rip",546|547=>"dhcpv6",3306=>"mysql",3389=>"rdp",5432=>"postgresql",5900=>"vnc",6379=>"redis",_=>"unknown"}}

pub struct ProtocolCountAnalyzer{pub id:&'static str,pub name:&'static str,pub group:AnalyzerGroup,pub protocols:&'static [&'static str],pub payload_needle:&'static [u8],pub desc:&'static str}
impl PcapAnalyzer for ProtocolCountAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:self.id,name:self.name,group:self.group,description:self.desc,default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut count=0u64;let mut samples=Vec::new();
        for (i,p) in db.payloads(session_id)?.iter().enumerate(){
            // protocol name matching is done below with SQL-like packets inaccessible here, payload signature is the fallback
            let sig=!self.payload_needle.is_empty()&&find_subslice(p,self.payload_needle).is_some();
            if sig{count+=1;if samples.len()<20{samples.push(json!({"payload_index":i,"preview":lossy_preview(&p,160)}))}}
        }
        let mut stmt=db.conn.prepare("SELECT protocol,count(*) FROM packets WHERE session_id=?1 GROUP BY protocol").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut byproto=std::collections::BTreeMap::new();for r in rows{let (p,c)=r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;byproto.insert(p.clone(),c);if self.protocols.contains(&p.as_str()){count+=c as u64}}
        Ok(result(self.id,json!({"packets":count}),json!({"packets":count,"samples":samples,"protocol_counts":byproto})))
    }
}

pub struct CrsAnalyzer;
impl PcapAnalyzer for CrsAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"crs",name:"OWASP CRS",group:AnalyzerGroup::Attack,description:"简化内置 CRS 风格规则：SQLi/XSS/LFI/RCE/协议异常",default_enabled:false,heavy:true}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let rules=[("942100",r"(?i)union\s+select|information_schema"),("941100",r"(?i)<script|javascript:|onerror\s*="),("930100",r"(?i)\.\./|/etc/passwd|boot\.ini"),("932100",r"(?i);\s*(?:cat|id|whoami)\b|cmd\.exe|powershell"),("920100",r"(?i)content-length:\s*\d+[^\r]*\r\n[^\r]*transfer-encoding")];
        let compiled=rules.iter().map(|(rid,pat)|(*rid,regex::Regex::new(pat).unwrap())).collect::<Vec<_>>();let mut hits=Vec::new();for p in db.payloads(session_id)?.iter(){let text=String::from_utf8_lossy(p);for (rid,re) in &compiled{if let Some(m)=re.find(&text){hits.push(json!({"rule_id":rid,"match":m.as_str(),"context":text[m.start().saturating_sub(80)..(m.end()+120).min(text.len())]}))}}}
        Ok(result("crs",json!({"hits":hits.len()}),json!({"hits":hits,"note":"这是简化内置规则，不等价完整 OWASP CRS；完整规则引擎在 ls-rules 规划中"})))
    }
}

pub struct BluetoothAnalyzer{pub id:&'static str,pub name:&'static str,pub le:bool}
impl PcapAnalyzer for BluetoothAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:self.id,name:self.name,group:AnalyzerGroup::IcsIot,description:"Bluetooth HCI/L2CAP/ATT 解析，BTHID 与 BLE HID 键盘报告按键重建",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let proto=if self.le{"bluetooth_le"}else{"bluetooth"};
        let mut stmt=db.conn.prepare("SELECT packet_no,payload,summary_json FROM packets WHERE session_id=?1 AND protocol=?2 ORDER BY packet_no").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id,proto],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,String>(2)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut packets=0u64;let mut kinds=std::collections::BTreeMap::<String,u64>::new();let mut cids=std::collections::BTreeMap::<String,u64>::new();let mut handles=std::collections::BTreeMap::<String,u64>::new();let mut opcodes=std::collections::BTreeMap::<String,u64>::new();
        let mut reports=Vec::new();let mut events=Vec::new();let mut text=String::new();let mut prev_keys=std::collections::BTreeSet::<u8>::new();
        let mut sbc_raw=Vec::<u8>::new();let mut sbc_pcm=Vec::<i16>::new();let mut sbc_packets=0u64;let mut sbc_frames=0u64;let mut sbc_errors=0u64;let mut sbc_rate=0u32;let mut sbc_channels=0u16;
        let mut sbc_decoder=bt_classic_sbc::Decoder::new();
        for r in rows{
            let (pn,p,sumtxt)=r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            let sum:serde_json::Value=serde_json::from_str(&sumtxt).unwrap_or_default();
            packets+=1;
            if let Some(k)=sum["hci_kind"].as_str(){*kinds.entry(k.to_string()).or_insert(0)+=1}
            if let Some(c)=sum["l2cap_cid"].as_str(){*cids.entry(c.to_string()).or_insert(0)+=1}
            if let Some(h)=sum["att_handle"].as_str(){*handles.entry(h.to_string()).or_insert(0)+=1}
            if let Some(o)=sum["att_opcode_name"].as_str().or_else(||sum["att_opcode"].as_str()){*opcodes.entry(o.to_string()).or_insert(0)+=1}
            // Classic Bluetooth A2DP media channels carry RTP on dynamic L2CAP CIDs.
            // For SBC the RTP payload starts with a frame-count byte followed by 0x9c-sync frames.
            if !self.le&&p.len()>14&&p[0]>>6==2{
                let cc=(p[0]&0x0f)as usize;let mut hdr=12+cc*4;
                if p[0]&0x10!=0&&p.len()>=hdr+4{
                    let ext_words=u16::from_be_bytes([p[hdr+2],p[hdr+3]])as usize;hdr+=4+ext_words*4;
                }
                if p.len()>hdr+1&&(p[hdr]>0)&&(p[hdr+1]==bt_classic_sbc::SBC_SYNC_WORD){
                    sbc_packets+=1;
                    let media=&p[hdr+1..];sbc_raw.extend_from_slice(media);
                    let mut pos=0usize;
                    while pos+4<=media.len()&&media[pos]==bt_classic_sbc::SBC_SYNC_WORD{
                        let flen=match bt_classic_sbc::Decoder::frame_len(&media[pos..]){Ok(x)=>x,Err(_)=>break};
                        if flen<4||pos+flen>media.len(){break}
                        let mut out=[0i16;bt_classic_sbc::MAX_PCM_SAMPLES];
                        match sbc_decoder.decode(&media[pos..pos+flen],&mut out){
                            Ok(df)=>{
                                sbc_frames+=1;sbc_pcm.extend_from_slice(&out[..df.samples]);
                                sbc_rate=df.config.frequency.hertz();sbc_channels=df.config.channels()as u16;
                                pos+=df.bytes_consumed.max(flen);
                            }
                            Err(_)=>{sbc_errors+=1;pos+=flen}
                        }
                    }
                }
            }
            if sum["hid_report_candidate"].as_bool()!=Some(true){continue}
            if self.le&&!matches!(sum["att_opcode_name"].as_str(),Some("handle_value_notification")|Some("handle_value_indication")){continue}
            let (modifier,keys_slice)=if p.len()==7{(p[0],&p[1..7])}else if p.len()==8{(p[0],&p[2..8])}else if p.len()>=9&&p.len()<=10{(p[1],&p[3..9])}else{continue};
            reports.push(json!({"packet_no":pn,"handle":sum["att_handle"],"report_hex":hex::encode(&p)}));
            let mut keys_now=std::collections::BTreeSet::new();
            for k in keys_slice{if *k!=0&&*k!=1{keys_now.insert(*k);}}
            let has_keydata=keys_now.iter().any(|k|(4u8..=101).contains(k));
            if has_keydata||!prev_keys.is_empty(){
                for k in keys_now.iter(){
                    if !prev_keys.contains(k){
                        if let Some(ch)=hid_key_char_full(*k,modifier){text.push(ch)}
                        events.push(json!({"packet_no":pn,"usage":format!("0x{k:02x}"),"modifier":format!("0x{modifier:02x}"),"char":hid_key_char_full(*k,modifier).map(|c|c.to_string())}));
                    }
                }
                prev_keys=if has_keydata{keys_now}else{std::collections::BTreeSet::new()};
            }
        }
        let mut cleaned=String::new();
        for ch in text.chars(){if ch==char::from(8){cleaned.pop();}else if ch!=char::from(9)&&ch!=char::from(27){cleaned.push(ch)}}
        let re=regex::Regex::new(r"(?i)\b[a-z0-9_]*(?:ctf|flag|key)\{[\x20-\x7a\x7c\x7e]{4,256}\}").unwrap();
        let flags:Vec<String>=re.find_iter(&cleaned).map(|m|m.as_str().to_string()).collect();
        let mut artifact=None;
        if !cleaned.is_empty(){
            let name=format!("{}_decoded_keys.txt",self.id);
            artifact=db.store_file_artifact(session_id,"bluetooth_keyboard",&name,Some("text/plain"),cleaned.as_bytes(),json!({"packets":packets,"reports":reports.len()})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
        }
        let mut sbc_artifacts=Vec::new();let mut sbc_wav_artifact=None;
        if !sbc_raw.is_empty(){
            if let Ok(a)=db.store_file_artifact(session_id,"bluetooth_sbc","bluetooth_a2dp.sbc",Some("audio/sbc"),&sbc_raw,json!({"packets":sbc_packets,"frames":sbc_frames,"decode_errors":sbc_errors})){sbc_artifacts.push(a)}
        }
        if !sbc_pcm.is_empty(){
            let pcm_bytes=sbc_pcm.iter().flat_map(|x|x.to_le_bytes()).collect::<Vec<u8>>();
            let wav=crate::build_wav(&pcm_bytes,if sbc_rate>0{sbc_rate}else{44100},if sbc_channels>0{sbc_channels}else{2},16);
            if let Ok(a)=db.store_file_artifact(session_id,"bluetooth_audio","bluetooth_a2dp.wav",Some("audio/wav"),&wav,json!({"packets":sbc_packets,"frames":sbc_frames,"sample_rate":sbc_rate,"channels":sbc_channels,"pcm_samples":sbc_pcm.len()})){
                sbc_wav_artifact=a["name"].as_str().map(|s|s.to_string());sbc_artifacts.push(a);
            }
        }
        Ok(result(self.id,json!({"packets":packets,"hid_reports":reports.len(),"key_events":events.len(),"decoded_len":cleaned.len(),"flags":flags.len(),"sbc_packets":sbc_packets,"sbc_frames":sbc_frames}),json!({"packet_kinds":kinds,"l2cap_cids":cids,"att_handles":handles,"att_opcodes":opcodes,"reports":reports.into_iter().take(500).collect::<Vec<_>>() ,"events":events.into_iter().take(500).collect::<Vec<_>>() ,"decoded_keys":cleaned,"flags":flags,"artifact":artifact,"sbc_audio":{"packets":sbc_packets,"frames":sbc_frames,"decode_errors":sbc_errors,"raw_bytes":sbc_raw.len(),"pcm_samples":sbc_pcm.len(),"sample_rate":sbc_rate,"channels":sbc_channels,"wav_artifact":sbc_wav_artifact,"artifacts":sbc_artifacts},"note":"支持 HCI H4/H4_WITH_PHDR/Linux Monitor；ATT notification 与 BTHID DATA 报告按 USB boot keyboard 布局解码；动态 L2CAP CID 上的 A2DP/RTP/SBC 会导出 .sbc 并纯 Rust 解码为 WAV"})))
    }
}

#[derive(Clone,Debug)]
struct MouseMoveEvent{buttons:u8,dx:i32,dy:i32}

fn le_i16_at(data:&[u8],pos:usize)->i32{
    i16::from_le_bytes([data[pos],data[pos+1]]) as i32
}

fn le_u16_at(data:&[u8],pos:usize)->i32{
    u16::from_le_bytes([data[pos],data[pos+1]]) as i32
}

fn absolute_mouse_events(rows:Vec<(u8,i32,i32)>)->Vec<MouseMoveEvent>{
    let mut out=Vec::new();let mut prev=None::<(i32,i32)>;
    for (buttons,x,y) in rows{
        let (dx,dy)=if let Some((px,py))=prev{(x-px,y-py)}else{(0,0)};
        if dx!=0||dy!=0||out.is_empty(){out.push(MouseMoveEvent{buttons,dx,dy});}
        prev=Some((x,y));
    }
    out
}

fn mouse_events_equal(a:&[MouseMoveEvent],b:&[MouseMoveEvent])->bool{
    a.len()==b.len()&&a.iter().zip(b.iter()).all(|(x,y)|x.buttons==y.buttons&&x.dx==y.dx&&x.dy==y.dy)
}

fn push_mouse_interpretation(out:&mut Vec<(&'static str,Vec<MouseMoveEvent>)>,name:&'static str,events:Vec<MouseMoveEvent>){
    if events.len()>=8&&!out.iter().any(|(_,old)|mouse_events_equal(old,&events)){out.push((name,events))}
}

fn absolute_positions_plausible(rows:&[(u8,i32,i32)])->bool{
    if rows.len()<8{return false}
    // Signed i16 relative reports reinterpreted as unsigned absolute positions
    // produce a characteristic bimodal cloud near zero and 65535. True tablet
    // coordinates may be high, but they do not normally alternate between the
    // two ends of the u16 range from sample to sample.
    for axis in 0..2{
        let (mut low,mut high)=(0usize,0usize);
        for row in rows{
            let v=if axis==0{row.1}else{row.2};
            if v<8192{low+=1}
            if v>=32768{high+=1}
        }
        if high*20>rows.len()&&low*2>rows.len(){return false}
    }
    true
}

fn mouse_stream_interpretations(reports:&[(i64,Vec<u8>)])->Vec<(&'static str,Vec<MouseMoveEvent>)>{
    let mut boot=Vec::new();let mut rid=Vec::new();
    let mut wide=Vec::new();let mut rid_wide=Vec::new();
    let mut abs_rows=Vec::new();let mut rid_abs_rows=Vec::new();
    let mut boot_valid=0usize;let mut boot_total=0usize;
    let mut rid_valid=0usize;let mut rid_total=0usize;
    let mut wide_total=0usize;let mut wide_valid=0usize;
    let mut rid_wide_total=0usize;let mut rid_wide_valid=0usize;
    let mut abs_total=0usize;let mut abs_valid=0usize;
    let mut rid_abs_total=0usize;let mut rid_abs_valid=0usize;
    let mut first_values=std::collections::BTreeSet::new();
    for (_pn,p) in reports{
        if p.len()<3||p.len()>12{continue}
        first_values.insert(p[0]);
        boot_total+=1;if p[0]<=0x0f{boot_valid+=1}
        if p[1]!=0||p[2]!=0||p[0]!=0{
            boot.push(MouseMoveEvent{buttons:p[0],dx:p[1] as i8 as i32,dy:p[2] as i8 as i32});
        }
        if p.len()>=4{
            rid_total+=1;if p[1]<=0x0f{rid_valid+=1}
            if p[2]!=0||p[3]!=0||p[1]!=0{
                rid.push(MouseMoveEvent{buttons:p[1],dx:p[2] as i8 as i32,dy:p[3] as i8 as i32});
            }
        }
        if p.len()>=5{
            wide_total+=1;if p[0]<=0x0f{wide_valid+=1}
            let dx=le_i16_at(p,1);let dy=le_i16_at(p,3);
            if dx!=0||dy!=0||p[0]!=0{wide.push(MouseMoveEvent{buttons:p[0],dx,dy});}
            abs_total+=1;if p[0]<=0x0f{abs_valid+=1}
            abs_rows.push((p[0],le_u16_at(p,1),le_u16_at(p,3)));
        }
        if p.len()>=6{
            rid_wide_total+=1;if p[1]<=0x0f{rid_wide_valid+=1}
            let dx=le_i16_at(p,2);let dy=le_i16_at(p,4);
            if dx!=0||dy!=0||p[1]!=0{rid_wide.push(MouseMoveEvent{buttons:p[1],dx,dy});}
            rid_abs_total+=1;if p[1]<=0x0f{rid_abs_valid+=1}
            rid_abs_rows.push((p[1],le_u16_at(p,2),le_u16_at(p,4)));
        }
    }
    let frac=|a:usize,b:usize|if b==0{0.0}else{a as f64/b as f64};
    let boot_button=frac(boot_valid,boot_total);let rid_button=frac(rid_valid,rid_total);
    let mut out=Vec::new();
    let constant_id=first_values.len()==1&&first_values.iter().next().copied().unwrap_or(0)>0;
    let constant_value=first_values.iter().next().copied().unwrap_or(0);
    // Report id 1 is genuinely ambiguous with a boot mouse whose left button
    // stays pressed while drawing; keep both interpretations in that case.
    let prefer_rid=constant_id&&constant_value!=1&&rid_button>=0.9;
    if boot.len()>=8&&boot_button>=0.75&&!prefer_rid{out.push(("boot",boot))}
    // Report-ID layouts put a constant small report number before the button
    // byte.  When ambiguous with a boot mouse, retain both candidates; the
    // rendered artifacts are cheap and the wrong one is usually visibly noise.
    if rid.len()>=8&&rid_button>=0.75&&(constant_id||rid_button>boot_button+0.15){
        push_mouse_interpretation(&mut out,"report_id",rid);
    }
    // High-resolution mice and many graphical tablets use 16-bit little-endian
    // relative X/Y rather than boot-protocol i8 deltas. Tablets/digitizers
    // instead carry absolute u16 coordinates; convert positions back into
    // deltas so the same renderer can reconstruct them up to translation.
    if frac(wide_valid,wide_total)>=0.75{push_mouse_interpretation(&mut out,"wide_i16",wide)}
    if frac(abs_valid,abs_total)>=0.75&&absolute_positions_plausible(&abs_rows){push_mouse_interpretation(&mut out,"absolute_u16",absolute_mouse_events(abs_rows))}
    if constant_id&&frac(rid_wide_valid,rid_wide_total)>=0.75{push_mouse_interpretation(&mut out,"report_id_wide_i16",rid_wide)}
    if constant_id&&frac(rid_abs_valid,rid_abs_total)>=0.75&&absolute_positions_plausible(&rid_abs_rows){push_mouse_interpretation(&mut out,"report_id_absolute_u16",absolute_mouse_events(rid_abs_rows))}
    out
}

fn mouse_line_points(x0:i64,y0:i64,x1:i64,y1:i64,out:&mut std::collections::BTreeSet<(i64,i64)>){
    let dx=x1-x0;let dy=y1-y0;
    let steps=dx.abs().max(dy.abs()).max(1);
    for i in 0..=steps{
        let x=x0+dx*i/steps;let y=y0+dy*i/steps;
        out.insert((x,y));
    }
}

#[derive(Clone,Copy,PartialEq,Eq)]
enum MouseTraceMode{Pen,Continuous}

fn render_mouse_trace(events:&[MouseMoveEvent],mode:MouseTraceMode,flip_y:bool)->Option<(Vec<u8>,usize,usize,usize)>{
    if events.len()<8{return None}
    if mode==MouseTraceMode::Pen&&!events.iter().any(|e|e.buttons&1!=0){return None}
    if mode==MouseTraceMode::Continuous&&!events.iter().any(|e|e.buttons==0&&(e.dx!=0||e.dy!=0)){return None}
    let mut ink=std::collections::BTreeSet::<(i64,i64)>::new();
    let mut x=0i64;let mut y=0i64;
    for e in events{
        let nx=x+e.dx as i64;let ny=y+e.dy as i64;
        let draw=match mode{
            MouseTraceMode::Pen=>e.buttons&1!=0,
            // Many mouse-drawing captures contain no click state at all: the
            // continuous movement itself is the ink, while a large one-report
            // jump is the pen being repositioned.
            MouseTraceMode::Continuous=>e.buttons==0&&e.dx.abs()<=20&&e.dy.abs()<=20,
        };
        if draw{mouse_line_points(x,y,nx,ny,&mut ink)}
        if ink.len()>1_000_000{return None}
        x=nx;y=ny;
    }
    if ink.len()<24{return None}
    let minx=ink.iter().map(|p|p.0).min()?;let maxx=ink.iter().map(|p|p.0).max()?;
    let miny=ink.iter().map(|p|p.1).min()?;let maxy=ink.iter().map(|p|p.1).max()?;
    let spanx=(maxx-minx).max(1);let spany=(maxy-miny).max(1);
    if spanx<5&&spany<5{return None}
    let margin=8.0;
    let scale=(1900.0/(spanx.max(spany) as f64+1.0)).min(1.0);
    let width=((spanx as f64+1.0)*scale+margin*2.0).ceil() as usize;
    let height=((spany as f64+1.0)*scale+margin*2.0).ceil() as usize;
    if width<16||height<12||width>2200||height>2200{return None}
    let mut pix=vec![255u8;width*height];
    for (px,py) in &ink{
        let sx=((*px-minx) as f64*scale).round() as i64+margin as i64;
        let yy=if flip_y{maxy-*py}else{*py-miny};
        let sy=(yy as f64*scale).round() as i64+margin as i64;
        for oy in -1..=1{for ox in -1..=1{
            let xx=sx+ox;let yy=sy+oy;
            if xx>=0&&yy>=0&&(xx as usize)<width&&(yy as usize)<height{pix[yy as usize*width+xx as usize]=0}
        }}
    }
    let img=image::GrayImage::from_raw(width as u32,height as u32,pix)?;
    let mut cur=std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageLuma8(img).write_to(&mut cur,image::ImageFormat::Png).ok()?;
    Some((cur.into_inner(),width,height,ink.len()))
}

#[derive(Default)]
struct SwitchProDecode{state:[bool;6],x:usize,y:usize,grid:String,sequence:String,events:Vec<serde_json::Value>}

fn decode_switch_pro_report(dec:&mut SwitchProDecode,pn:i64,p:&[u8]){
    if p.len()<12||p[0]!=0x30{return}
    // Switch Pro Controller full input report. Byte 3 is the right button
    // group, byte 5 the left/group directional buttons. The pressed-state
    // report repeats at 60+ Hz, so transitions matter rather than samples.
    let pressed=[
        p[5]&0x02!=0, // up
        p[5]&0x01!=0, // down
        p[5]&0x08!=0, // left
        p[5]&0x04!=0, // right
        p[3]&0x08!=0, // A
        p[3]&0x02!=0, // X
    ];
    let names=["↑","↓","←","→","A","X"];
    for i in 0..6{
        if pressed[i]&&!dec.state[i]{
            dec.state[i]=true;dec.sequence.push_str(names[i]);
            match i{
                0=>dec.y=(dec.y+5)%6,
                1=>dec.y=(dec.y+1)%6,
                2=>dec.x=(dec.x+9)%10,
                3=>dec.x=(dec.x+1)%10,
                4=>{
                    const GRID:&str="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz.,-=:;{}";
                    if let Some(ch)=GRID.as_bytes().get(dec.y*10+dec.x){dec.grid.push(*ch as char)}
                }
                5=>{dec.x=0;dec.y=0}
                _=>{}
            }
            dec.events.push(json!({"packet_no":pn,"button":names[i],"x":dec.x,"y":dec.y,"grid_len":dec.grid.len()}));
        }else if !pressed[i]&&dec.state[i]{dec.state[i]=false}
    }
}

fn decode_switch_pro_stream(reports:&[(i64,Vec<u8>)])->SwitchProDecode{
    let mut dec=SwitchProDecode::default();
    for (pn,p) in reports{decode_switch_pro_report(&mut dec,*pn,p)}
    dec
}

#[derive(Default)]
struct XboxOneDecode{state:[bool;5],x:usize,y:usize,grid:String,sequence:String,events:Vec<serde_json::Value>}

fn decode_xbox_one_report(dec:&mut XboxOneDecode,pn:i64,p:&[u8]){
    if p.len()<18||p[0]!=0x20{return}
    // GIP/Xbox One gamepad input report: digital buttons are byte4 LSB and
    // byte5 MSB. D-pad bits live in MSB low nibble; A is LSB bit 0x10.
    let pressed=[
        p[5]&0x01!=0, // up
        p[5]&0x02!=0, // down
        p[5]&0x04!=0, // left
        p[5]&0x08!=0, // right
        p[4]&0x10!=0, // A
    ];
    let names=["U","D","L","R","A"];
    for i in 0..5{
        if pressed[i]&&!dec.state[i]{
            dec.state[i]=true;dec.sequence.push_str(names[i]);
            match i{
                0=>dec.y=dec.y.saturating_sub(1),
                1=>dec.y=(dec.y+1).min(6),
                2=>dec.x=dec.x.saturating_sub(1),
                3=>dec.x=(dec.x+1).min(9),
                4=>{
                    const GRID:&str="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.,-_:;{}";
                    // Written as rows in the challenge UI:
                    // ABCDEFGHIJ/KLMNOPQRST/UVWXYZabcd/efghijklmn/opqrstuvwx/yz01234567/89.,-_:;{}
                    if let Some(ch)=GRID.as_bytes().get(dec.y*10+dec.x){dec.grid.push(*ch as char)}
                }
                _=>{}
            }
            dec.events.push(json!({"packet_no":pn,"button":names[i],"x":dec.x,"y":dec.y,"grid_len":dec.grid.len()}));
        }else if !pressed[i]&&dec.state[i]{dec.state[i]=false}
    }
}

fn decode_xbox_one_stream(reports:&[(i64,Vec<u8>)])->XboxOneDecode{
    let mut dec=XboxOneDecode::default();
    for (pn,p) in reports{decode_xbox_one_report(&mut dec,*pn,p)}
    dec
}

pub struct GamepadAnalyzer;
impl PcapAnalyzer for GamepadAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"gamepad",name:"游戏手柄",group:AnalyzerGroup::Files,description:"USB 游戏手柄报告解析；Switch Pro/Xbox One 按键边沿、方向导航字符网格与按钮序列恢复",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT packet_no,payload,summary_json FROM packets WHERE session_id=?1 AND protocol='usb' ORDER BY packet_no").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,String>(2)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut streams=std::collections::BTreeMap::<(i64,i64,i64),Vec<(i64,Vec<u8>)>>::new();let mut devices=std::collections::BTreeMap::<(i64,i64),serde_json::Value>::new();
        for r in rows{
            let (pn,p,sumtxt)=r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            let sum:serde_json::Value=serde_json::from_str(&sumtxt).unwrap_or_default();
            let transfer=sum["usbpcap_transfer"].as_i64().or_else(||sum["usb_transfer_type"].as_i64()).unwrap_or(-1);
            let endpoint=sum["usbpcap_endpoint"].as_i64().or_else(||sum["usb_endpoint"].as_i64()).unwrap_or(-1);
            let bus=sum["usbpcap_bus"].as_i64().or_else(||sum["usb_bus"].as_i64()).unwrap_or(-1);
            let device=sum["usbpcap_device"].as_i64().or_else(||sum["usb_device"].as_i64()).unwrap_or(-1);
            if transfer==2&&p.len()>=12&&p[1]==1{
                let vid=u16::from_le_bytes([p[8],p[9]]);let pid=u16::from_le_bytes([p[10],p[11]]);
                devices.insert((bus,device),json!({"bus":bus,"device":device,"vendor_id":format!("0x{vid:04x}"),"product_id":format!("0x{pid:04x}"),"nintendo_switch_pro":vid==0x057e&&pid==0x2009,"xbox_controller":vid==0x045e&&matches!(pid,0x02dd|0x02e3|0x02ea|0x0b00|0x0b12)}));
            }
            if transfer!=1||endpoint<0x80{continue}
            if (p.len()>=12&&p[0]==0x30)||(p.len()>=18&&p[0]==0x20){
                let stream=streams.entry((bus,device,endpoint)).or_default();
                if stream.len()<100_000{stream.push((pn,p))}
            }
        }
        let mut out_streams=Vec::new();let mut artifacts=Vec::new();let mut total_reports=0usize;let mut total_edges=0usize;
        for ((bus,device,endpoint),reports) in streams{
            total_reports+=reports.len();
            let switch_count=reports.iter().filter(|(_,p)|p.first()==Some(&0x30)).count();
            let xbox_count=reports.iter().filter(|(_,p)|p.first()==Some(&0x20)).count();
            let (kind,button_sequence,grid_decode,events)=if xbox_count>switch_count{
                let dec=decode_xbox_one_stream(&reports);("xbox_one",dec.sequence,dec.grid,dec.events)
            }else{
                let dec=decode_switch_pro_stream(&reports);("switch_pro",dec.sequence,dec.grid,dec.events)
            };
            total_edges+=events.len();
            let event_lines=events.iter().map(|e|format!("packet {} {} x{} y{}",e["packet_no"],e["button"],e["x"],e["y"])).collect::<Vec<_>>().join("\n");
            let detail=format!("{kind}_buttons bus{bus} device{device} endpoint{endpoint:x}\nbutton_sequence: {button_sequence}\ngrid_decode: {grid_decode}\nevents: {event_lines}\n");
            let name=format!("usb_gamepad_{kind}_b{bus}_d{device}_e{endpoint:x}.txt");
            let artifact=db.store_file_artifact(session_id,"usb_gamepad_buttons",&name,Some("text/plain"),detail.as_bytes(),json!({"bus":bus,"device":device,"endpoint":endpoint,"kind":kind,"reports":reports.len(),"button_edges":events.len(),"grid_decode":grid_decode.clone()})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
            if artifact.is_some(){artifacts.push(artifact.clone())}
            out_streams.push(json!({"bus":bus,"device":device,"endpoint":endpoint,"kind":kind,"reports":reports.len(),"button_edges":events.len(),"button_sequence":button_sequence,"grid_decode":grid_decode,"artifact":artifact,"events":events.into_iter().take(500).collect::<Vec<_>>() }));
        }
        Ok(result("gamepad",json!({"streams":out_streams.len(),"switch_pro_reports":total_reports,"button_edges":total_edges,"artifacts":artifacts.len()}),json!({"streams":out_streams,"devices":devices.into_values().collect::<Vec<_>>() ,"note":"Switch Pro Controller type-0x30 与 Xbox One/GIP type-0x20 USB 输入报告；支持方向键字符网格导航、A 选择、X 重置（DragonCTF PlayCAP / CrySyS 30FPS 题型），同时保留通用按钮边沿序列"})))
    }
}

pub struct UsbAnalyzer{pub id:&'static str,pub name:&'static str,pub keyboard:bool}
impl PcapAnalyzer for UsbAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:self.id,name:self.name,group:AnalyzerGroup::Files,description:if self.keyboard{"USB HID 键盘按键重建（边沿检测/修饰键）"}else{"USB HID 鼠标轨迹解析与画图 PNG 自动重建"},default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT packet_no,payload,summary_json FROM packets WHERE session_id=?1 AND protocol='usb' ORDER BY packet_no").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,String>(2)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut events=Vec::new();let mut text=String::new();let mut cur_modifier=0u8;
        let mut mouse_moves=Vec::new();let mut clicks=0u64;let mut mouse_raw=std::collections::BTreeMap::<(i64,i64,i64),Vec<(i64,Vec<u8>)>>::new();
        let mut key_groups=std::collections::BTreeMap::<(i64,i64,i64),(std::collections::BTreeSet<u8>,String)>::new();
        let mut keyboard_devices=std::collections::BTreeSet::<(i64,i64)>::new();let mut mouse_devices=std::collections::BTreeSet::<(i64,i64)>::new();
        for r in rows{
            let (pn,p,sumtxt)=r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            let sum:serde_json::Value=serde_json::from_str(&sumtxt).unwrap_or_default();
            // USBPcap/usbmon: skip control/descriptor traffic; keep interrupt IN data-stage packets
            let transfer=sum["usbpcap_transfer"].as_i64().or_else(||sum["usb_transfer_type"].as_i64()).unwrap_or(-1);
            let endpoint=sum["usbpcap_endpoint"].as_i64().or_else(||sum["usb_endpoint"].as_i64()).unwrap_or(-1);
            let bus=sum["usbpcap_bus"].as_i64().or_else(||sum["usb_bus"].as_i64()).unwrap_or(-1);
            let device=sum["usbpcap_device"].as_i64().or_else(||sum["usb_device"].as_i64()).unwrap_or(-1);
            if transfer==2{
                // Configuration descriptors are control transfers. Scan nested interface descriptors
                // so keyboard/mouse reports can be attributed to the right USB device instead of mixed together.
                for i in 0..p.len().saturating_sub(8){
                    if p[i]==9&&p[i+1]==4&&p[i+5]==3{
                        if p[i+7]==1{keyboard_devices.insert((bus,device));}
                        if p[i+7]==2{mouse_devices.insert((bus,device));}
                    }
                }
            }
            if transfer>=0{
                let is_interrupt=transfer==1;
                let in_dir=endpoint<0||endpoint>=0x80;
                if !is_interrupt||!in_dir{continue}
                if p.len()==8&&p[0]==0x80&&(p[1]==6||p[1]==9){continue} // residual setup frames
            }
            let devkey=(bus,device);
            if !self.keyboard&&!mouse_devices.is_empty()&&!mouse_devices.contains(&devkey){continue}
            if self.keyboard{
                if p.len()>=8&&p.len()<=64{
                    let modifier=p[0];let mut keys_now=std::collections::BTreeSet::new();
                    for k in &p[2..8]{if *k!=0&&*k!=1{keys_now.insert(*k);}}
                    let has_keydata=keys_now.iter().any(|k|(4u8..=101).contains(k));
                    let state=key_groups.entry((bus,device,endpoint)).or_default();
                    if has_keydata||!state.0.is_empty(){
                        let typing_modifier=modifier&!0x22==0; // shift is text input; ctrl/alt/gui chords are shortcuts
                        for k in keys_now.iter(){
                            if !state.0.contains(k){
                                if typing_modifier{if let Some(ch)=hid_key_char_full(*k,modifier){state.1.push(ch)}}
                                events.push(json!({"packet_no":pn,"bus":bus,"device":device,"endpoint":endpoint,"usage":format!("0x{k:02x}"),"modifier":format!("0x{modifier:02x}"),"char":if typing_modifier{hid_key_char_full(*k,modifier).map(|c|c.to_string())}else{None::<String>}}));
                            }
                        }
                        state.0=keys_now;cur_modifier=modifier;
                        if !has_keydata{state.0.clear()}
                    }
                    let _=cur_modifier;
                }
            }else{
                if p.len()>=3&&p.len()<=12{
                    let stream=mouse_raw.entry((bus,device,endpoint)).or_default();
                    if stream.len()<50_000{stream.push((pn,p.clone()));}
                    let buttons=p[0];let x=p[1] as i8;let y=p[2] as i8;
                    if x!=0||y!=0||buttons!=0{
                        if mouse_moves.len()<2000{mouse_moves.push(json!({"packet_no":pn,"buttons":buttons,"dx":x,"dy":y}));}
                        if buttons!=0{clicks+=1}
                    }
                }
            }
            let _=sum;
        }
        if self.keyboard{
            let mut group_texts=Vec::new();let mut best_score=-1i64;
            for ((bus,device,endpoint),(_,rawtxt)) in key_groups{
                let mut cand=String::new();
                for ch in rawtxt.chars(){if ch==char::from(8){cand.pop();}else if ch!=char::from(9){cand.push(ch)}}
                if cand.is_empty(){continue}
                let printable=cand.chars().filter(|c|c.is_ascii_graphic()||*c==' '||*c=='\n').count() as i64;
                let flagish=regex::Regex::new(r"(?i)\b[a-z0-9_]*(?:ctf|flag|key)\{").unwrap().find_iter(&cand).count() as i64;
                let unique=cand.chars().collect::<std::collections::BTreeSet<_>>().len() as f64;
                let entropy=crate::shannon_entropy(cand.as_bytes());
                let descriptor_boost=if keyboard_devices.contains(&(bus,device)){80.0}else{0.0};
                let score=(entropy*100.0+unique*20.0+(cand.len().min(200)as f64)+descriptor_boost+flagish as f64*100000.0+printable as f64)as i64;
                group_texts.push(json!({"bus":bus,"device":device,"endpoint":endpoint,"decoded_keys":cand,"score":score}));
                if score>best_score{best_score=score;text=cand}
            }
            // post-process: backspace semantics, then detect hex-typed blobs and embedded files/flags
            let mut cleaned=String::new();
            for ch in text.chars(){
                if ch==char::from(8){cleaned.pop();}else if ch!=char::from(9){cleaned.push(ch)}
            }
            let hexchars=cleaned.chars().filter(|c|c.is_ascii_hexdigit()).count();
            let mut extra=json!({});
            if cleaned.len()>=40&&hexchars*100>=cleaned.len()*85{
                let hexstr:String=cleaned.chars().filter(|c|c.is_ascii_hexdigit()).collect();
                let n=if hexstr.len()%2==1{hexstr.len()-1}else{hexstr.len()};
                let blob=(0..n/2).filter_map(|i|u8::from_str_radix(&hexstr[i*2..i*2+2],16).ok()).collect::<Vec<u8>>();
                extra["hex_blob_len"]=json!(blob.len());
                let mut carved=Vec::new();
                let sigs: Vec<(&[u8], &str)> = vec![
                    (&[0x52,0x61,0x72,0x21], "rar"),
                    (&[0x50,0x4b,0x03,0x04], "zip"),
                    (&[0x37,0x7a,0xbc,0xaf], "7z"),
                    (&[0x50,0x4b,0x05,0x06], "zip_eocd"),
                ];
                for (sig,name) in sigs{
                    if blob.len()>=sig.len()&& blob.starts_with(sig){carved.push(name)}
                }
                if !carved.is_empty(){extra["hex_blob_file_type"]=json!(carved)}
                extra["hex_blob"]=json!(hex::encode(&blob));
                extra["hex_hint"]=json!("键盘输入内容为 hex 编码文件,可用 hex_blob 字段导出后用 compute_archive_analysis/extract_archive_entry 处理");
            }
            // direct flag scan in decoded text
            let re=regex::Regex::new(r"(?i)\b[a-z0-9_]*(?:ctf|flag|key)\{[\x20-\x7a\x7c\x7e]{4,256}\}").unwrap();
            let flags:Vec<String>=re.find_iter(&cleaned).map(|m|m.as_str().to_string()).collect();
            if !flags.is_empty(){extra["flags"]=json!(flags)}
            let mut key_artifact=None;
            if cleaned.len()>=4{
                key_artifact=db.store_file_artifact(session_id,"usb_keyboard_text","usb_keyboard_decoded.txt",Some("text/plain"),cleaned.as_bytes(),serde_json::json!({"source":"usb_keyboard"})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
            }
            let mut detail=json!({"events":events.into_iter().take(500).collect::<Vec<_>>() ,"decoded_keys":cleaned,"decoded_keys_artifact":key_artifact,"keyboard_groups":group_texts,"keyboard_devices":keyboard_devices.into_iter().map(|(b,d)|json!({"bus":b,"device":d})).collect::<Vec<_>>() ,"note":"boot protocol 键盘报告，边沿触发重建；按 USB bus/device/endpoint 分组并排除鼠标/Ctrl-Alt 快捷键噪声"});
            if let serde_json::Value::Object(m)=&extra{if !m.is_empty(){detail["analysis"]=extra}}
            Ok(result(self.id,json!({"key_events":detail["events"].as_array().map(|x|x.len()).unwrap_or(0),"decoded_len":detail["decoded_keys"].as_str().map(|x|x.len()).unwrap_or(0),"flags":detail["analysis"]["flags"].as_array().map(|x|x.len()).unwrap_or(0)}),detail))
        }else{
            let mut trace_images=Vec::new();let mut seen_png=std::collections::BTreeSet::new();let mut layout_debug=Vec::new();
            use sha2::Digest;
            for ((bus,device,endpoint),reports) in (if self.id=="usb_mouse"{mouse_raw}else{Default::default()}){
                let interpretations=mouse_stream_interpretations(&reports);
                layout_debug.push(json!({"bus":bus,"device":device,"endpoint":endpoint,"reports":reports.len(),"layouts":interpretations.iter().map(|(layout,events)|json!({"layout":layout,"events":events.len(),"first_events":events.iter().take(8).map(|e|json!({"buttons":e.buttons,"dx":e.dx,"dy":e.dy})).collect::<Vec<_>>() })).collect::<Vec<_>>() }));
                for (layout,events) in interpretations{
                    for trace_mode in [MouseTraceMode::Pen,MouseTraceMode::Continuous]{
                        for flip_y in [false,true]{
                            let Some((png,width,height,ink))=render_mouse_trace(&events,trace_mode,flip_y)else{continue};
                            let sha=hex::encode(sha2::Sha256::digest(&png));
                            if !seen_png.insert(format!("{layout}:{sha}")){continue}
                            let mode=if trace_mode==MouseTraceMode::Pen{"pen"}else{"continuous"};
                            let orient=if flip_y{"yflip"}else{"normal"};
                            let name=format!("usb_mouse_trace_b{bus}_d{device}_e{endpoint:x}_{layout}_{mode}_{orient}.png");
                            let artifact=db.store_file_artifact(session_id,"usb_mouse_trace",&name,Some("image/png"),&png,json!({"bus":bus,"device":device,"endpoint":endpoint,"layout":layout,"pen_only":trace_mode==MouseTraceMode::Pen,"flip_y":flip_y,"width":width,"height":height,"ink_points":ink,"events":events.len(),"sha256":sha})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
                            trace_images.push(json!({"bus":bus,"device":device,"endpoint":endpoint,"layout":layout,"mode":mode,"orientation":orient,"width":width,"height":height,"ink_points":ink,"events":events.len(),"artifact":artifact}));
                        }
                    }
                }
            }
            Ok(result(self.id,json!({"mouse_events":mouse_moves.len(),"clicks":clicks,"trace_images":trace_images.len()}),json!({"events":mouse_moves.into_iter().take(500).collect::<Vec<_>>() ,"clicks":clicks,"trace_images":trace_images,"layout_debug":layout_debug,"note":"boot/report-id 鼠标报告 dx/dy/buttons；左键按下轨迹和无按键连续移动轨迹都会重建为 PNG（含 y 轴翻转变体）"})))
        }
    }
}
fn hid_key_char_full(code:u8,modifier:u8)->Option<char>{
    let shift=modifier&0x22!=0;
    if (4u8..=29).contains(&code){let base=(code-4)+b'a';let c=base as char;return Some(if shift{c.to_ascii_uppercase()}else{c})}
    if (30u8..=38).contains(&code){
        let digit=code-30;
        if shift{return Some(['!','@','#','$','%','^','&','*','('][digit as usize])}
        return Some((b'1'+digit) as char)
    }
    if code==39{return Some(if shift{')'}else{'0'})}
    let c=match code{
        40=>char::from(10),41=>char::from(27),42=>char::from(8),43=>char::from(9),44=>char::from(32),
        45=>char::from(if shift{95}else{45}),46=>char::from(if shift{43}else{61}),47=>char::from(if shift{123}else{91}),48=>char::from(if shift{125}else{93}),
        49=>char::from(if shift{124}else{92}),51=>char::from(if shift{58}else{59}),52=>char::from(if shift{34}else{39}),53=>char::from(if shift{126}else{96}),
        54=>char::from(if shift{60}else{44}),55=>char::from(if shift{62}else{46}),56=>char::from(if shift{63}else{47}),
        _=>return None,
    };
    Some(c)
}


pub struct ThreatIntelAnalyzer;
impl PcapAnalyzer for ThreatIntelAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"threat_intel",name:"威胁情报",group:AnalyzerGroup::Threat,description:"本地 IOC feed 匹配 IP/域名/hash；不联网查询",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let feed_path=std::path::Path::new("threat_intel.json");let mut hits=Vec::new();let mut note="未发现本地 threat_intel.json，未进行匹配";
        if let Ok(text) = std::fs::read_to_string(feed_path) {
            note = "已加载本地 threat_intel.json";
            if let Ok(feed) = serde_json::from_str::<serde_json::Value>(&text) {
                let streams = db.list_streams(session_id)?.to_string();
                if let Some(arr) = feed["indicators"].as_array() {
                    for ioc in arr {
                        if let Some(v) = ioc["value"].as_str() {
                            if streams.contains(v) { hits.push(json!({"ioc":ioc})); }
                        }
                    }
                }
            }
        }
        Ok(result("threat_intel",json!({"hits":hits.len()}),json!({"hits":hits,"note":note})))
    }
}

pub struct SuricataAdapterAnalyzer;
impl PcapAnalyzer for SuricataAdapterAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"suricata",name:"Suricata IDS",group:AnalyzerGroup::Threat,description:"调用本机 Suricata 按规则库扫描 PCAP 并解析 eve.json/fast.log 告警",default_enabled:false,heavy:true}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let configured=db.get_setting("set_suricata_path").ok().flatten().and_then(|v|v.as_str().map(|x|x.to_string()));
        let detected=ls_tools::detect_tool("suricata");
        let exe=configured.or_else(||detected["path"].as_str().map(|x|x.to_string())).filter(|x|!x.is_empty());
        let Some(exe)=exe else{return Ok(result("suricata",json!({"suricata_found":false,"alerts":0}),json!({"suricata_found":false,"note":"未找到 Suricata，可通过 set_suricata_path 配置"})))};
        let source:Option<String>=db.conn.query_row("SELECT source_path FROM sessions WHERE id=?1",rusqlite::params![session_id],|r|r.get(0)).ok();
        let Some(source)=source else{return Ok(result("suricata",json!({"suricata_found":true,"alerts":0}),json!({"suricata_found":true,"error":"session source_path not found"})))};
        let outdir=std::env::temp_dir().join(format!("lovelyspark_suricata_{session_id}"));let _=std::fs::remove_dir_all(&outdir);std::fs::create_dir_all(&outdir)?;
        let mut args=vec!["-r".into(),source,"-l".into(),outdir.to_string_lossy().to_string()];
        if let Ok(Some(rules))=db.get_setting("set_suricata_rules_path"){
            if let Some(rule)=rules.as_str(){if !rule.is_empty(){args.push("-S".into());args.push(rule.to_string())}}
        }
        let run=ls_tools::run_process(&exe,&args,120_000)?;
        let mut alerts=Vec::new();
        let eve=outdir.join("eve.json");
        if eve.exists(){
            if let Ok(text)=std::fs::read_to_string(&eve){
                for line in text.lines().filter(|x|x.contains("\"event_type\":\"alert\"")){
                    if let Ok(v)=serde_json::from_str::<serde_json::Value>(line){
                        alerts.push(json!({"timestamp":v["timestamp"],"src":v["src_ip"],"dest":v["dest_ip"],"proto":v["proto"],"signature":v["alert"]["signature"],"severity":v["alert"]["severity"],"category":v["alert"]["category"]}))
                    }
                }
            }
        }
        let fast=outdir.join("fast.log");
        if alerts.is_empty()&&fast.exists(){if let Ok(text)=std::fs::read_to_string(&fast){alerts.extend(text.lines().take(500).map(|x|json!({"line":x})))}}
        Ok(result("suricata",json!({"suricata_found":true,"alerts":alerts.len()}),json!({"suricata_found":true,"alerts":alerts,"run":run,"output_dir":outdir.to_string_lossy()})))
    }
}

fn archive_password_candidates(db:&SessionDb,session_id:&str,artifact_rows:&[(String,Vec<u8>)])->Vec<String>{
    let mut out=Vec::<String>::new();let mut seen=std::collections::BTreeSet::new();
    let mut push=|s:&str|{
        let s=s.trim().trim_matches(['"', '\'']).to_string();
        if s.len()>=3&&s.len()<=80&&seen.insert(s.clone()){out.push(s)}
    };
    let pass_re=regex::Regex::new(r#"(?i)(?:pass(?:word)?|pwd|key|token|secret|zipkey|archivekey)\s*(?:is|was|=|:|：)?\s*[\"']?([A-Za-z0-9!@#$%^&*_?.,+-]{3,80})"#).unwrap();
    let mask_re=regex::Regex::new(r"[A-Za-z0-9!@#$%^&_?.,+-]{2,48}\*{1,4}").unwrap();
    let mut texts=Vec::new();
    for (name,data) in artifact_rows.iter().take(500){
        if data.len()>256*1024{continue}
        let lname=name.to_ascii_lowercase();
        // Reconstructed keyboard input is often exactly the archive password in
        // USB forensics challenges (HackTM StrangePCAP style), without any
        // "password=" label.  Treat short printable lines/tokens as candidates.
        if lname.contains("keyboard")||lname.contains("decoded_keys")||lname.contains("clipboard"){
            let text=String::from_utf8_lossy(&data[..data.len().min(8192)]);
            for tok in text.split_whitespace().take(100){
                if tok.len()>=6&&tok.len()<=80&&tok.chars().all(|c|c.is_ascii_graphic()){push(tok)}
            }
        }
        let printable=data.iter().take(2048).filter(|c|c.is_ascii_graphic()||matches!(**c,b' '|b'\n'|b'\r'|b'\t')).count() as f64/data.len().min(2048).max(1) as f64;
        if printable>0.65||name.ends_with(".txt")||name.ends_with(".json")||data.len()<=64*1024{texts.push(String::from_utf8_lossy(&data[..data.len().min(256*1024)]).to_string())}
    }
    if let Ok(mut stmt)=db.conn.prepare("SELECT payload FROM packets WHERE session_id=?1 AND length(payload)<65536 LIMIT 20000"){
        if let Ok(rows)=stmt.query_map(rusqlite::params![session_id],|r|r.get::<_,Vec<u8>>(0)){
            for row in rows.flatten().take(20000){
                let printable=row.iter().take(512).filter(|c|c.is_ascii_graphic()||matches!(**c,b' '|b'\n'|b'\r'|b'\t')).count() as f64/row.len().min(512).max(1) as f64;
                if printable>0.7||row.len()<=4096{texts.push(String::from_utf8_lossy(&row).to_string())}
                if texts.len()>1500{break}
            }
        }
    }
    for text in &texts{
        for cap in pass_re.captures_iter(text).take(100){push(&cap[1])}
        for cap in mask_re.find_iter(text).take(100){push(cap.as_str())}
    }
    for word in ["password","123456","12345678","123456789","1234567890","1234","0000","1111","admin","flag","ctf","zip","secret","qwerty","letmein","passw0rd","P@ssw0rd","iloveyou"]{push(word)}
    let base=out.clone();let mut expanded=Vec::new();
    for cand in base.iter().take(200){
        let stars=cand.bytes().filter(|b|*b==b'*').count();
        if stars==0||stars>4{continue}
        let total=10usize.pow(stars as u32);
        if total>10000{continue}
        for n in 0..total{
            let digits=format!("{:0width$}",n,width=stars);
            let mut s=cand.clone();
            for d in digits.bytes(){if let Some(pos)=s.find('*'){s.replace_range(pos..pos+1,std::str::from_utf8(&[d]).unwrap_or("0"))}}
            if seen.insert(s.clone()){expanded.push(s)}
        }
    }
    out.extend(expanded);
    out.truncate(12000);
    out
}

fn split_first_zip_prefix(data:&[u8])->Option<(Vec<u8>,usize)>{
    if !data.starts_with(b"PK\x03\x04"){return None}
    let pos=data.windows(4).position(|w|w==b"PK\x05\x06")?;
    if pos+22>data.len(){return None}
    let comment=u16::from_le_bytes([data[pos+20],data[pos+21]]) as usize;
    let end=pos+22+comment;
    if end<=data.len()&&end<data.len(){Some((data[..end].to_vec(),end))}else{None}
}

fn repair_zip_missing_usize(data:&[u8])->Option<Vec<u8>>{
    // Fragmented challenge zips sometimes lose the four-byte uncompressed-size
    // field in a local header. The filename-length field then lands four bytes
    // early and looks absurd, while the actual printable filename starts at +26.
    // Reinsert the compressed size as a best-effort usize value; the central
    // directory remains authoritative for extraction metadata.
    let mut pos=0usize;
    while pos+30<data.len(){
        let Some(rel)=data[pos..].windows(4).position(|w|w==b"PK\x03\x04")else{break};
        let at=pos+rel;
        if at+30>data.len(){break}
        let namelen=u16::from_le_bytes([data[at+26],data[at+27]]) as usize;
        let extralen=u16::from_le_bytes([data[at+28],data[at+29]]) as usize;
        let valid=namelen<=512&&at+30+namelen+extralen<=data.len()&&data[at+30..at+30+namelen].iter().all(|b|b.is_ascii_graphic());
        if !valid&&at+26<data.len(){
            let shifted_name_len=u16::from_le_bytes([data[at+22],data[at+23]]) as usize;
            let shifted_extra_len=u16::from_le_bytes([data[at+24],data[at+25]]) as usize;
            let name_start=at+26;
            let name_end=name_start+shifted_name_len;
            let plausible=shifted_name_len>0&&shifted_name_len<=256&&shifted_extra_len<=1024&&name_end<=data.len()&&data[name_start..name_end].iter().all(|b|b.is_ascii_graphic()||matches!(*b,b'/'|b'\\'|b'.'|b'_'|b'-'));
            if plausible{
                let mut fixed=data[..at+22].to_vec();
                fixed.extend_from_slice(&data[at+18..at+22]);
                fixed.extend_from_slice(&data[at+22..]);
                if zip::ZipArchive::new(std::io::Cursor::new(fixed.clone())).is_ok(){return Some(fixed)}
            }
        }
        pos=at+4;
    }
    None
}

fn zip_header_repairs(data:&[u8])->Vec<(&'static str,Vec<u8>)>{
    let mut out=Vec::new();
    if data.len()>=4&&data.starts_with(b"PK\x03\x04"){
        out.push(("identity",data.to_vec()));
    }
    if data.len()>=4&&!data.starts_with(b"PK\x03\x04"){
        if data.starts_with(b"\x03\x04"){
            let mut fixed=b"PK".to_vec();fixed.extend_from_slice(data);out.push(("prepend_PK",fixed));
        }else if data.starts_with(b"PK")&&!data[2..].starts_with(b"\x03\x04"){
            let mut fixed=b"PK\x03\x04".to_vec();fixed.extend_from_slice(&data[2..]);out.push(("insert_local_sig",fixed));
        }
        if let Some(pos)=data[..data.len().min(64)].windows(4).position(|w|w==b"PK\x03\x04"){
            if pos>0{out.push(("trim_prefix",data[pos..].to_vec()))}
        }
    }
    let mut expanded=Vec::new();
    for (repair,fixed) in out{
        expanded.push((repair,fixed.clone()));
        if let Some(usize_fixed)=repair_zip_missing_usize(&fixed){expanded.push(("missing_local_usize",usize_fixed))}
    }
    expanded.retain(|(_,v)|zip::ZipArchive::new(std::io::Cursor::new(v.clone())).is_ok());
    expanded
}

fn strip_zip_encryption_bits(data:&[u8])->Vec<u8>{
    let mut out=data.to_vec();
    for sig in [b"PK\x03\x04".as_slice(),b"PK\x01\x02".as_slice()]{
        let mut pos=0usize;
        while pos+10<out.len(){
            let Some(rel)=out[pos..].windows(4).position(|w|w==sig) else{break};
            let at=pos+rel;
            let flagoff=at+if sig==b"PK\x03\x04"{6}else{8};
            if flagoff+1<out.len(){out[flagoff]&=0xfe}
            pos=at+4;
        }
    }
    out
}

fn extract_zip_bytes(db:&SessionDb,session_id:&str,archive_name:&str,data:&[u8],candidates:&[String],variant:&str)->Result<Vec<serde_json::Value>>{
    use std::io::Read;
    let mut out=Vec::new();
    let cursor=std::io::Cursor::new(data.to_vec());
    let Ok(mut archive)=zip::ZipArchive::new(cursor) else{return Ok(out)};
    for idx in 0..archive.len().min(100){
        let (name,encrypted,compressed_size,size)=match archive.by_index_raw(idx){
            Ok(f)=>(f.name().to_string(),f.encrypted(),f.compressed_size(),f.size()),
            Err(_)=>continue,
        };
        if name.ends_with('/'){continue}
        if size>32*1024*1024{out.push(json!({"entry":name,"status":"skipped_large","size":size}));continue}
        let mut extracted=None;let mut password_used=None;let mut error=None;
        if !encrypted{
            match archive.by_index(idx){
                Ok(mut f)=>{let mut buf=Vec::new();match f.read_to_end(&mut buf){Ok(_)=>extracted=Some(buf),Err(e)=>error=Some(e.to_string())}},
                Err(e)=>error=Some(e.to_string()),
            }
        }else{
            for pw in candidates{
                match archive.by_index_decrypt(idx,pw.as_bytes()){
                    Ok(mut f)=>{
                        let mut buf=Vec::new();
                        if f.read_to_end(&mut buf).is_ok(){extracted=Some(buf);password_used=Some(pw.clone());break}
                    }
                    Err(_)=>{}
                }
            }
            if extracted.is_none(){error=Some(if candidates.is_empty(){"no candidates".into()}else{"password not recovered".into()})}
        }
        if let Some(bytes)=extracted{
            let clean=name.rsplit(['/', '\\']).next().unwrap_or("entry").chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'-'){c}else{'_'}).take(100).collect::<String>();
            let outname=format!("zipentry_{}_{}_{}",variant,archive_name.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).take(40).collect::<String>(),clean);
            let artifact=db.store_file_artifact(session_id,"zip_entry",&outname,None,&bytes,json!({"archive":archive_name,"entry":name,"variant":variant,"password":password_used,"encrypted":encrypted})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
            out.push(json!({"entry":name,"status":"extracted","encrypted":encrypted,"password":password_used,"size":bytes.len(),"compressed_size":compressed_size,"artifact":artifact}));
        }else{
            out.push(json!({"entry":name,"status":"failed","encrypted":encrypted,"size":size,"compressed_size":compressed_size,"error":error}));
        }
    }
    Ok(out)
}

fn extract_7z_entries(data:&[u8],password:Option<&str>)->Option<Vec<(String,Vec<u8>,u64)>>{
    use std::io::Read;
    let pw=password.map(sevenz_rust2::Password::new).unwrap_or_else(sevenz_rust2::Password::empty);
    let cursor=std::io::Cursor::new(data.to_vec());
    let mut reader=sevenz_rust2::ArchiveReader::new(cursor,pw).ok()?;
    let mut entries=Vec::new();
    let result=reader.for_each_entries(&mut |entry:&sevenz_rust2::ArchiveEntry,input:&mut dyn std::io::Read|{
        if entry.is_directory||!entry.has_stream{return Ok(true)}
        if entry.size>32*1024*1024{return Ok(true)}
        let mut buf=Vec::new();
        input.read_to_end(&mut buf).map_err(sevenz_rust2::Error::from)?;
        entries.push((entry.name.clone(),buf,entry.size));
        Ok(entries.len()<100)
    });
    if result.is_ok(){Some(entries)}else{None}
}

fn extract_rar_entries(data:&[u8],password:Option<&str>)->Option<Vec<(String,Vec<u8>,u64,bool)>>{
    let cursor=std::io::Cursor::new(data.to_vec());
    let mut archive=match password{
        Some(pw)=>unrar_rs::RarArchive::open_with_password(cursor,pw).ok()?,
        None=>unrar_rs::RarArchive::open(cursor).ok()?,
    };
    if let Some(pw)=password{archive.set_password(pw)}
    let infos=archive.entries().take(100).collect::<Vec<_>>();
    let mut out=Vec::new();
    for (idx,info) in infos.into_iter().enumerate(){
        if info.is_directory{continue}
        if info.unpacked_size.unwrap_or(0)>32*1024*1024{continue}
        let options=match password{
            Some(pw)=>unrar_rs::ExtractOptions::default().with_password(pw),
            None=>unrar_rs::ExtractOptions::default(),
        };
        #[allow(deprecated)]
        if let Ok(extracted)=archive.extract_member(idx,&options,None){
            if let Ok(bytes)=extracted.into_bytes(){out.push((info.name.clone(),bytes,info.unpacked_size.unwrap_or(0),info.is_encrypted))}
        }
    }
    Some(out)
}

fn preexpand_container_artifact(db:&SessionDb,session_id:&str,rows:&mut Vec<(String,Vec<u8>)>,name:&str,data:&[u8]){
    if let Some((prefix,end))=split_first_zip_prefix(data){
        let outname=format!("zipprefix_{}.zip",name.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).take(48).collect::<String>());
        let _=db.store_file_artifact(session_id,"zip_concatenated_prefix",&outname,Some("application/zip"),&prefix,json!({"source_artifact":name,"bytes":end}));
        rows.push((outname,prefix));
    }
    if let Some((off,ext,mime))=crate::find_embedded_file_magic(data){
        let (carved,complete)=crate::trim_file_end(ext,data,off);
        if carved.len()>=16{
            let outname=format!("embedded_{off:x}_{}.{}",name.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).take(48).collect::<String>(),ext);
            let _=db.store_file_artifact(session_id,"embedded_file",&outname,Some(mime),&carved,json!({"source_artifact":name,"offset":off,"complete":complete}));
            rows.push((outname,carved));
        }
    }
}





pub struct IrcDccAnalyzer;
impl PcapAnalyzer for IrcDccAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"irc_dcc",name:"IRC DCC 文件重组",group:AnalyzerGroup::Files,description:"IRC DCC SEND 协商解析+端口关联重组传输文件",default_enabled:true,heavy:true}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;
        let re=regex::Regex::new(r"(?i)\x01DCC SEND ([^\s]+) (\d+) (\d+) (\d+)\x01").unwrap();
        let mut saved=Vec::new();
        if let Some(arr)=streams.as_array(){
            // scan all text streams for DCC offers
            let mut offers=Vec::new();
            for st in arr{
                let sid=st["stream_id"].as_i64().unwrap_or(0);
                let chunks=db.stream_payloads(session_id,sid)?;
                for (_d,data) in merge_iscsi_chunks(&chunks){
                    let txt=String::from_utf8_lossy(&data);
                    for c in re.captures_iter(&txt){
                        let port:i64=c[3].parse().unwrap_or(0);
                        offers.push((c[1].to_string(),port,c[4].parse::<i64>().unwrap_or(0)));
                    }
                }
            }
            for (fname,port,_size) in &offers{
                if *port<1024{continue}
                for st in arr{
                    let pa=st["port_a"].as_i64().unwrap_or(0);let pb=st["port_b"].as_i64().unwrap_or(0);
                    if pa!=*port&&pb!=*port{continue}
                    let sid=st["stream_id"].as_i64().unwrap_or(0);
                    let chunks=db.stream_payloads(session_id,sid)?;
                    let mut best:Vec<u8>=Vec::new();
                    for (_d,data) in merge_iscsi_chunks(&chunks){
                        if data.len()>best.len(){best=data;}
                    }
                    if best.len()<8{continue}
                    let clean=fname.chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'-'){c}else{'_'}).take(80).collect::<String>();
                    let outname=format!("dcc_{sid}_{clean}");
                    let artifact=db.store_file_artifact(session_id,"irc_dcc",&outname,Some("application/octet-stream"),&best,json!({"filename":fname,"port":port,"bytes":best.len()})).ok().and_then(|a|a["name"].as_str().map(|x|x.to_string()));
                    saved.push(json!({"filename":fname,"port":port,"bytes":best.len(),"artifact":artifact}));
                }
            }
        }
        Ok(result("irc_dcc",json!({"files":saved.len()}),json!({"files":saved})))
    }
}



pub struct NfsAnalyzer;
impl PcapAnalyzer for NfsAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"nfs_files",name:"NFS 文件重组",group:AnalyzerGroup::Files,description:"ONC-RPC/NFSv3 READ/WRITE 按文件句柄重组,LOOKUP/CREATE 还原文件名",default_enabled:true,heavy:true}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        // collect rpc messages: (xid, is_call, body-after-headers, proc, vers)
        let mut calls:std::collections::BTreeMap<u32,(u32,u32,Vec<u8>)>=std::collections::BTreeMap::new(); // xid -> (vers,proc,args)
        let mut replies:Vec<(u32,Vec<u8>)>=Vec::new(); // xid -> result bytes
        let mut scan_msg=|msg:&[u8],calls:&mut std::collections::BTreeMap<u32,(u32,u32,Vec<u8>)>,replies:&mut Vec<(u32,Vec<u8>)>|{
            if msg.len()<24{return}
            let g32=|o:usize|->u32{u32::from_be_bytes([msg[o],msg[o+1],msg[o+2],msg[o+3]])};
            let xid=g32(0);let mtype=g32(4);
            if mtype==0{
                if msg.len()<40{return}
                let prog=g32(12);let vers=g32(16);let proc=g32(20);
                if prog!=100003{return}
                // skip cred: flavor(4)+len(4)+len bytes, then verf same
                let cf=g32(24)as usize;let cl=g32(28)as usize;
                let mut pos=32+cl;
                pos+=4; // align not needed, opaque lens are padded to 4
                if cl%4!=0{pos+=4-cl%4}
                pos-=4;
                if pos+8>msg.len(){return}
                let _=cf;
                let vl=g32(pos+4)as usize;
                pos+=8+vl;
                if vl%4!=0{pos+=4-vl%4}
                if pos>msg.len(){return}
                calls.insert(xid,(vers,proc,msg[pos..].to_vec()));
            }else if mtype==1{
                if msg.len()<24{return}
                if g32(8)!=0{return} // reply_stat accepted
                let vl=g32(16)as usize;
                let mut pos=20+vl;
                if vl%4!=0{pos+=4-vl%4}
                if pos+4>msg.len(){return}
                if g32(pos)!=0{return} // accept_stat success
                replies.push((xid,msg[pos+4..].to_vec()));
            }
        };
        let streams=db.list_streams(session_id)?;
        if let Some(arr)=streams.as_array(){for st in arr{
            let sid=st["stream_id"].as_i64().unwrap_or(0);
            let chunks=db.stream_payloads(session_id,sid)?;
            for (_dir,data) in merge_iscsi_chunks(&chunks){
                // TCP record marking reassembly
                let mut pos=0usize;
                while pos+4<=data.len(){
                    let rh=u32::from_be_bytes([data[pos],data[pos+1],data[pos+2],data[pos+3]]);
                    let len=(rh&0x7fffffff)as usize;
                    if len==0||len>8*1024*1024||pos+4+len>data.len(){pos+=1;continue}
                    let msg=&data[pos+4..pos+4+len];
                    scan_msg(msg,&mut calls,&mut replies);
                    pos+=4+len;
                }
            }
        }}
        // UDP payloads: rpc message starts at payload start
        for data in db.payloads(session_id)?.iter(){
            if data.len()>=28&&(data.len()<2000){
                let mtype=u32::from_be_bytes([data[4],data[5],data[6],data[7]]);
                if mtype<=1{scan_msg(data,&mut calls,&mut replies);}
            }
        }
        // fh name table + data regions
        let mut names:std::collections::BTreeMap<String,String>=std::collections::BTreeMap::new();
        let mut regions:std::collections::BTreeMap<String,Vec<(u64,Vec<u8>)>>=std::collections::BTreeMap::new();
        for (xid,res) in &replies{
            let Some((vers,proc,args))=calls.get(xid)else{continue};
            let g32=|d:&[u8],o:usize|->Option<u32>{if o+4<=d.len(){Some(u32::from_be_bytes([d[o],d[o+1],d[o+2],d[o+3]]))}else{None}};
            if *vers==3&&*proc==3{
                // LOOKUP reply: status(4) then fh len+bytes; learn mapping from call args name
                if res.len()>=8&&g32(res,0)==Some(0){
                    // call args: dirfh len+data then name len+data
                    let dl=g32(args,0).unwrap_or(0)as usize;
                    let np=4+dl;if dl%4!=0{}
                    let npad=(4-(dl%4))%4;
                    let npos=4+dl+npad;
                    if let Some(nl)=g32(args,npos){
                        let nl=nl as usize;
                        if nl>=1&&nl<255&&npos+4+nl<=args.len(){
                            let name=String::from_utf8_lossy(&args[npos+4..npos+4+nl]).to_string();
                            if let Some(flen)=g32(res,4){
                                let fl=flen as usize;
                                if fl>=1&&fl<=64&&8+fl<=res.len(){
                                    let fh=hex::encode(&res[8..8+fl]);
                                    names.insert(fh,name);
                                }
                            }
                        }
                    }
                }
            }else if *vers==3&&(*proc==6||*proc==7){
                // READ reply / WRITE call data
                if *proc==6{
                    // read args: fh len+data, offset8, count4
                    let fl=g32(args,0).unwrap_or(0)as usize;
                    if fl<1||fl>64||4+fl+12>args.len(){continue}
                    let fpad=(4-(fl%4))%4;
                    let opos=4+fl+fpad;
                    if opos+12>args.len(){continue}
                    let fh=hex::encode(&args[4..4+fl]);
                    let off=((g32(args,opos).unwrap_or(0)as u64)<<32)|(g32(args,opos+4).unwrap_or(0)as u64);
                    // reply: status(4) postopattr(bool4+84) count(4) datalen(4)+data eof
                    if res.len()<12||g32(res,0)!=Some(0){continue}
                    let mut pos=4;
                    if g32(res,pos)==Some(1){pos+=4+84}else{pos+=4}
                    if pos+8>res.len(){continue}
                    let dlen=g32(res,pos+4).unwrap_or(0)as usize;
                    pos+=8;
                    if dlen==0||pos+dlen>res.len(){continue}
                    regions.entry(fh).or_default().push((off,res[pos..pos+dlen].to_vec()));
                }else{
                    // WRITE call: fh, offset8, count4, stable4, datalen4+data
                    let fl=g32(args,0).unwrap_or(0)as usize;
                    if fl<1||fl>64||4+fl+24>args.len(){continue}
                    let fpad=(4-(fl%4))%4;
                    let opos=4+fl+fpad;
                    if opos+20>args.len(){continue}
                    let fh=hex::encode(&args[4..4+fl]);
                    let off=((g32(args,opos).unwrap_or(0)as u64)<<32)|(g32(args,opos+4).unwrap_or(0)as u64);
                    let dlen=g32(args,opos+16).unwrap_or(0)as usize;
                    let dpos=opos+20;
                    if dlen==0||dpos+dlen>args.len(){continue}
                    regions.entry(fh).or_default().push((off,args[dpos..dpos+dlen].to_vec()));
                }
            }
        }
        let mut files=Vec::new();
        for (fh,parts) in regions{
            if parts.is_empty(){continue}
            let max_end=parts.iter().map(|(o,d)|o+d.len()as u64).max().unwrap_or(0);
            if max_end==0||max_end>64*1024*1024{continue}
            let mut img=vec![0u8;max_end as usize];
            for (off,data) in &parts{
                let st2=*off as usize;
                if st2<img.len(){let end=(st2+data.len()).min(img.len());img[st2..end].copy_from_slice(&data[..end-st2]);}
            }
            if img.len()<8||!img.iter().any(|b|*b!=0){continue}
            let disp=names.get(&fh).cloned();
            let fname=if let Some(n)=&disp{let cl=n.chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'-'){c}else{'_'}).take(80).collect::<String>();format!("nfs_{cl}")}else{format!("nfs_{}.bin",&fh[..8.min(fh.len())])};
            let artifact=db.store_file_artifact(session_id,"nfs_file",&fname,Some("application/octet-stream"),&img,json!({"fh":fh,"bytes":img.len()})).ok().and_then(|a|a["name"].as_str().map(|x|x.to_string()));
            files.push(json!({"fh":fh,"name":disp,"bytes":img.len(),"artifact":artifact}));
        }
        Ok(result("nfs_files",json!({"files":files.len()}),json!({"files":files})))
    }
}

pub struct H2Analyzer;
impl PcapAnalyzer for H2Analyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"h2",name:"HTTP/2 重组",group:AnalyzerGroup::Files,description:"HPACK+h2 帧解析,从解密 TLS/明文 h2c 流重组请求响应并提取响应体文件",default_enabled:true,heavy:true}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        use crate::h2::{looks_like_h2,parse_h2_direction};
        use std::collections::BTreeMap;
        // per tls/tcp stream: direction -> per-h2-stream headers+data
        // key: connection tag (stream_id or artifact name)
        struct Conn{client:BTreeMap<u32,crate::h2::H2StreamData>,server:BTreeMap<u32,crate::h2::H2StreamData>}
        let mut conns:Vec<Conn>=Vec::new();
        let streams=db.list_streams(session_id)?;
        if let Some(arr)=streams.as_array(){
            for st in arr{
                let sid=st["stream_id"].as_i64().unwrap_or(0);
                let chunks=db.stream_payloads(session_id,sid)?;
                let mut dirs:Vec<Vec<u8>>=Vec::new();
                for (_d,data) in merge_iscsi_chunks(&chunks){
                    if looks_like_h2(&data){dirs.push(data)}
                }
                if dirs.len()>=2{
                    let (a,b)=(&dirs[0],&dirs[1]);
                    // client direction starts with preface or odd-stream HEADERS; server starts with SETTINGS
                    let a_client=a.starts_with(b"PRI * HTTP/2.0");
                    let b_client=b.starts_with(b"PRI * HTTP/2.0");
                    let (c,s)=if a_client&&!b_client{(a,b)}else if b_client&&!a_client{(b,a)}else{(a,b)};
                    conns.push(Conn{client:parse_h2_direction(c),server:parse_h2_direction(s)});
                }else if dirs.len()==1{
                    let d=&dirs[0];
                    if d.starts_with(b"PRI * HTTP/2.0"){
                        conns.push(Conn{client:parse_h2_direction(d),server:BTreeMap::new()});
                    }else{
                        conns.push(Conn{client:BTreeMap::new(),server:parse_h2_direction(d)});
                    }
                }
            }
        }
        // tls plaintext artifacts (dir0/dir1 pairs)
        if let Ok(rows)=db.list_artifacts_for_flags(session_id){
            let mut by_stream:BTreeMap<i64,BTreeMap<i64,Vec<u8>>>=BTreeMap::new();
            for (name,data) in rows{
                if let Some(rest)=name.strip_prefix("tls_stream_"){
                    if let Some(u)=rest.find("_dir"){
                        if let Ok(sid)=rest[..u].parse::<i64>(){
                            if let Some(dend)=rest[u+4..].find('.'){
                                if let Ok(dir)=rest[u+4..u+4+dend].parse::<i64>(){
                                    if looks_like_h2(&data){by_stream.entry(sid).or_default().insert(dir,data);}
                                }
                            }
                        }
                    }
                }
            }
            for (_sid,dirs) in by_stream{
                let mut keys:Vec<i64>=dirs.keys().cloned().collect();
                keys.sort();
                if keys.len()>=2{
                    let a=&dirs[&keys[0]];let b=&dirs[&keys[1]];
                    let a_client=a.starts_with(b"PRI * HTTP/2.0");
                    let b_client=b.starts_with(b"PRI * HTTP/2.0");
                    let (c,s)=if a_client&&!b_client{(a,b)}else if b_client&&!a_client{(b,a)}else{(a,b)};
                    conns.push(Conn{client:parse_h2_direction(c),server:parse_h2_direction(s)});
                }else if keys.len()==1{
                    let d=&dirs[&keys[0]];
                    if d.starts_with(b"PRI * HTTP/2.0"){conns.push(Conn{client:parse_h2_direction(d),server:BTreeMap::new()});}
                    else{conns.push(Conn{client:BTreeMap::new(),server:parse_h2_direction(d)});}
                }
            }
        }
        let mut saved=Vec::new();
        let mut transcript=String::new();
        for conn in &conns{
            for (sid,sdata) in &conn.server{
                let status=sdata.headers.iter().find(|(n,_)|n==b":status").map(|(_,v)|String::from_utf8_lossy(v).to_string());
                // find matching request path
                let (method,path)=conn.client.get(sid).map(|cdata|{
                    let m=cdata.headers.iter().find(|(n,_)|n==b":method").map(|(_,v)|String::from_utf8_lossy(v).to_string());
                    let p=cdata.headers.iter().find(|(n,_)|n==b":path").map(|(_,v)|String::from_utf8_lossy(v).to_string());
                    (m,p)
                }).unwrap_or((None,None));
                transcript.push_str(&format!("h2 stream {sid} {} {} -> status {}\n",method.clone().unwrap_or_default(),path.clone().unwrap_or_default(),status.clone().unwrap_or_default()));
                if sdata.data.len()>=8{
                    let fname=path.as_deref().and_then(|p|p.rsplit('/').next()).filter(|f|!f.is_empty()&&f.len()<100).unwrap_or("h2_object.bin");
                    let clean=fname.chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'-'){c}else{'_'}).take(80).collect::<String>();
                    let outname=format!("h2_{sid}_{clean}");
                    let artifact=db.store_file_artifact(session_id,"h2",&outname,Some("application/octet-stream"),&sdata.data,json!({"stream":sid,"path":path,"status":status,"bytes":sdata.data.len()})).ok().and_then(|a|a["name"].as_str().map(|x|x.to_string()));
                    saved.push(json!({"stream":sid,"method":method,"path":path,"status":status,"bytes":sdata.data.len(),"artifact":artifact}));
                }
            }
        }
        if !transcript.is_empty(){
            let _=db.store_file_artifact(session_id,"h2","h2_transcript.txt",Some("text/plain"),transcript.as_bytes(),json!({"note":"HTTP/2 request/response header transcript"}));
        }
        Ok(result("h2",json!({"objects":saved.len(),"connections":conns.len()}),json!({"objects":saved})))
    }
}

pub struct FtpDataAnalyzer;
impl PcapAnalyzer for FtpDataAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"ftp_data",name:"FTP 数据通道重组",group:AnalyzerGroup::Files,description:"FTP 控制通道 PASV/PORT/RETR/STOR 关联数据连接,按文件名重组传输文件",default_enabled:true,heavy:true}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;
        let mut saved=Vec::new();
        if let Some(arr)=streams.as_array(){for st in arr{
            let pa=st["port_a"].as_i64().unwrap_or(0);let pb=st["port_b"].as_i64().unwrap_or(0);
            if pa!=21&&pb!=21{continue}
            let ctrl_sid=st["stream_id"].as_i64().unwrap_or(0);
            let ctrl_ip_server=if pa==21{st["endpoint_a"].as_str().unwrap_or("")}else{st["endpoint_b"].as_str().unwrap_or("")};
            let ctrl_ip_client=if pa==21{st["endpoint_b"].as_str().unwrap_or("")}else{st["endpoint_a"].as_str().unwrap_or("")};
            let chunks=db.stream_payloads(ctrl_sid.to_string().as_str(),ctrl_sid).unwrap_or_else(|_|std::sync::Arc::new(Vec::new()));
            let _=chunks;
            let chunks=db.stream_payloads(session_id,ctrl_sid)?;
            let mut pasv_ports=Vec::<i64>::new();
            let mut active_ports=Vec::<i64>::new();
            let mut last_file=String::new();
            let re_pasv=regex::Regex::new(r"\((\d+,\d+,\d+,\d+,)?(\d+),(\d+)\)").unwrap();
            let re_port=regex::Regex::new(r"(?i)PORT\s+\d+,\d+,\d+,\d+,(\d+),(\d+)").unwrap();
            let re_file=regex::Regex::new(r"(?im)^(RETR|STOR)\s+([^\r\n]+)").unwrap();
            let mut text_all=String::new();
            for (_d,data) in merge_iscsi_chunks(&chunks){text_all.push_str(&String::from_utf8_lossy(&data));}
            for c in re_file.captures_iter(&text_all){last_file=c[2].trim().to_string();}
            for c in re_pasv.captures_iter(&text_all){
                if let (Some(p1),Some(p2))=(c.get(2),c.get(3)){
                    if let (Ok(a),Ok(b))=(c[2].parse::<i64>(),c[3].parse::<i64>()){
                        let port=a*256+b;
                        if port>1024&&port<65536{pasv_ports.push(port);}
                    }
                }
            }
            for c in re_port.captures_iter(&text_all){
                if let (Ok(a),Ok(b))=(c[1].parse::<i64>(),c[2].parse::<i64>()){
                    let port=a*256+b;
                    if port>1024&&port<65536{active_ports.push(port);}
                }
            }
            // find data streams matching
            if let Some(arr2)=streams.as_array(){for st2 in arr2{
                let qa=st2["port_a"].as_i64().unwrap_or(0);let qb=st2["port_b"].as_i64().unwrap_or(0);
                let dsid=st2["stream_id"].as_i64().unwrap_or(0);
                if dsid==ctrl_sid{continue}
                let hit_pasv=pasv_ports.contains(&qa)||pasv_ports.contains(&qb);
                let hit_active=active_ports.contains(&qa)||active_ports.contains(&qb);
                if !hit_pasv&&!hit_active{continue}
                let dchunks=db.stream_payloads(session_id,dsid)?;
                // passive: data flows server->client (retr) or client->server (stor); concatenate both directions by volume
                let mut by_dir:std::collections::BTreeMap<u8,Vec<u8>>=std::collections::BTreeMap::new();
                for (d,p) in dchunks.iter(){by_dir.entry(*d).or_default().extend_from_slice(p);}
                for (d,blob) in by_dir{
                    if blob.len()<8{continue}
                    let base=last_file.rsplit(['/', '\\']).next().unwrap_or("file");
                    let clean=if base.is_empty(){"ftp_data"}else{base};
                    let fname=format!("ftp_{}_{}_{}",ctrl_sid,dsid,clean.chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'-'){c}else{'_'}).take(80).collect::<String>());
                    let artifact=db.store_file_artifact(session_id,"ftp_data",&fname,Some("application/octet-stream"),&blob,json!({"control_stream":ctrl_sid,"data_stream":dsid,"direction":d,"bytes":blob.len(),"filename":last_file,"server":ctrl_ip_server,"client":ctrl_ip_client})).ok().and_then(|a|a["name"].as_str().map(|x|x.to_string()));
                    saved.push(json!({"control_stream":ctrl_sid,"data_stream":dsid,"filename":last_file,"bytes":blob.len(),"artifact":artifact}));
                    break // one direction only (dominant direction first is fine for ctf)
                }
            }}
        }}
        Ok(result("ftp_data",json!({"files":saved.len()}),json!({"files":saved,"note":"PASV/PORT 端口关联+RETR/STOR 文件名;加密 FTPES 需先 TLS 解密"})))
    }
}

pub struct SmbFileAnalyzer;
impl PcapAnalyzer for SmbFileAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"smb_files",name:"SMB 文件重组",group:AnalyzerGroup::Files,description:"SMB2/3 READ/WRITE 数据段按 FileId 重组文件(明文 SMB)",default_enabled:true,heavy:true}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;
        let mut files=Vec::new();
        if let Some(arr)=streams.as_array(){for st in arr{
            let pa=st["port_a"].as_i64().unwrap_or(0);let pb=st["port_b"].as_i64().unwrap_or(0);
            if pa!=445&&pb!=445&&pa!=139&&pb!=139{continue}
            let sid=st["stream_id"].as_i64().unwrap_or(0);
            let chunks=db.stream_payloads(session_id,sid)?;
            // fileid -> accumulated write/read data keyed by fileid hex
            let mut regions:std::collections::BTreeMap<String,Vec<(u64,Vec<u8>)>>=std::collections::BTreeMap::new();
            let mut smb1_names:std::collections::BTreeMap<String,String>=std::collections::BTreeMap::new();
            let mut create_queue:Vec<String>=Vec::new();
            for (_dir,data) in merge_iscsi_chunks(&chunks){
                // parse NetBIOS session framing: 4-byte len prefix per message
                let mut pos=0usize;
                while pos+4<=data.len(){
                    let mlen=((data[pos+1]as usize)<<16)|((data[pos+2]as usize)<<8)|data[pos+3]as usize;
                    if mlen==0||mlen>16*1024*1024||pos+4+mlen>data.len(){pos+=1;continue}
                    let msg=&data[pos+4..pos+4+mlen];
                    if msg.len()>=64&&&msg[..4]==b"\xfeSMB"{
                        let cmd=u16::from_le_bytes([msg[12],msg[13]]);
                        let fileid=hex::encode(&msg[40..56.min(msg.len())]);
                        if cmd==9&&msg.len()>=112{
                            // WRITE request: dataoffset u16@112? actually offset in struct: dataoffset(2B)@112 absolute in smb hdr? use documented: write req dataoffset at 112, length at 116? layout after 64B header: structsize(2) dataoffset(2) length(4) offset(8) fileid(16) channel(4) remaining(4) writechaninfooffset(2) writechaninfolength(2) flags(4)
                            let dataoff=u16::from_le_bytes([msg[66],msg[67]]) as usize;
                            let length=u32::from_le_bytes([msg[68],msg[69],msg[70],msg[71]]) as usize;
                            let foff=u64::from_le_bytes([msg[72],msg[73],msg[74],msg[75],msg[76],msg[77],msg[78],msg[79]]);
                            // dataoffset is relative to start of SMB2 header; here header starts at msg
                            if dataoff>=64&&dataoff<=msg.len(){
                                let avail=msg.len()-dataoff;
                                let take=length.min(avail);
                                if take>0{regions.entry(fileid).or_default().push((foff,msg[dataoff..dataoff+take].to_vec()));}
                            }
                        }else if cmd==8&&msg.len()>=80{
                            // READ response: structsize(2) dataoffset(2)=80 datalength(4) dataremaining(4)
                            let dataoff=msg[66] as usize;
                            let length=u32::from_le_bytes([msg[68],msg[69],msg[70],msg[71]]) as usize;
                            let base=if dataoff>=64{dataoff}else{80};
                            if base<=msg.len(){
                                let take=length.min(msg.len()-base);
                                if take>0{regions.entry(fileid).or_default().push((0u64,msg[base..base+take].to_vec()));}
                            }
                        }
                    }
                    if msg.len()>=33&&&msg[..4]==b"\xffSMB"{
                        let cmd=msg[4];
                        let is_resp=msg[9]&0x80!=0;
                        let unicode=u16::from_le_bytes([msg[10],msg[11]])&0x8000!=0;
                        let wc=msg[32] as usize;
                        let pstart=33usize;
                        let mid=u16::from_le_bytes([msg[28],msg[29]]);
                        let _=mid;
                        if cmd==0xa2&&!is_resp{
                            // NT_CREATE_ANDX request: filename after params+bytecount
                            let bcpos=pstart+wc*2;
                            if bcpos+2<=msg.len(){
                                let namestart=bcpos+2;
                                if namestart<msg.len(){
                                    let namebytes=&msg[namestart..];
                                    let fname=if unicode{
                                        let mut u16s=Vec::new();
                                        let mut i=if (namestart%2)==1&&namebytes.len()>=2&&namebytes[0]==0{1}else{0};
                                        while i+1<namebytes.len(){
                                            let c=u16::from_le_bytes([namebytes[i],namebytes[i+1]]);
                                            if c==0{break}
                                            u16s.push(c);i+=2;
                                        }
                                        String::from_utf16_lossy(&u16s)
                                    }else{
                                        let end=namebytes.iter().position(|b|*b==0).unwrap_or(namebytes.len());
                                        String::from_utf8_lossy(&namebytes[..end.min(255)]).to_string()
                                    };
                                    let base=fname.rsplit(|c|c=='\\'||c=='/').next().unwrap_or("");
                                    if !base.is_empty(){create_queue.push(base.to_string());}
                                }
                            }
                        }else if cmd==0xa2&&is_resp&&wc>=3{
                            // response: fid at pstart+1 (after oplock byte)
                            if pstart+3<=msg.len(){
                                let fid=u16::from_le_bytes([msg[pstart+1],msg[pstart+2]]);
                                if let Some(name)=create_queue.first().cloned(){
                                    smb1_names.insert(format!("smb1_{fid}"),name);
                                    create_queue.remove(0);
                                }
                            }
                        }else if cmd==0x2f&&!is_resp&&wc>=6{
                            // WRITE_ANDX request
                            let fid=u16::from_le_bytes([msg[pstart],msg[pstart+1]]);
                            let foff=u32::from_le_bytes([msg[pstart+2],msg[pstart+3],msg[pstart+4],msg[pstart+5]]) as u64;
                            let dlen=u16::from_le_bytes([msg[pstart+16],msg[pstart+17]]) as usize;
                            let doff=u16::from_le_bytes([msg[pstart+18],msg[pstart+19]]) as usize;
                            if doff<=msg.len()&&dlen>0{
                                let take=dlen.min(msg.len()-doff);
                                if take>0{regions.entry(format!("smb1_{fid}")).or_default().push((foff,msg[doff..doff+take].to_vec()));}
                            }
                        }else if cmd==0x2e&&is_resp&&wc>=5{
                            // READ_ANDX response
                            let dlen=u16::from_le_bytes([msg[pstart+6],msg[pstart+7]]) as usize;
                            let doff=u16::from_le_bytes([msg[pstart+8],msg[pstart+9]]) as usize;
                            if doff<=msg.len()&&dlen>0{
                                let take=dlen.min(msg.len()-doff);
                                if take>0{
                                    // fid unknown in response; lump into catch-all keyed by length signature
                                    regions.entry("smb1_read".to_string()).or_default().push((0u64,msg[doff..doff+take].to_vec()));
                                }
                            }
                        }
                    }
                    pos+=4+mlen;
                }
            }
            for (fid,parts) in regions{
                if parts.is_empty(){continue}
                let max_end=parts.iter().map(|(o,d)|o+d.len()as u64).max().unwrap_or(0);
                if max_end==0||max_end>64*1024*1024{continue}
                let contiguous=parts.iter().all(|(o,_)|*o==0);
                let blob=if contiguous&&parts.len()==1{parts[0].1.clone()}else{
                    let mut img=vec![0u8;max_end as usize];
                    for (off,data) in &parts{
                        let st2=*off as usize;
                        if st2<img.len(){let end=(st2+data.len()).min(img.len());img[st2..end].copy_from_slice(&data[..end-st2]);}
                    }
                    img
                };
                if blob.len()<8||!blob.iter().any(|b|*b!=0){continue}
                let dispname=smb1_names.get(&fid).cloned();
                let fname=if let Some(n)=&dispname{let cl=n.chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'-'){c}else{'_'}).take(80).collect::<String>();format!("smb_{sid}_{cl}")}else{format!("smb_file_{sid}_{}.bin",&fid[..8.min(fid.len())])};
                let artifact=db.store_file_artifact(session_id,"smb_file",&fname,Some("application/octet-stream"),&blob,json!({"file_id":fid,"stream_id":sid,"bytes":blob.len()})).ok().and_then(|a|a["name"].as_str().map(|x|x.to_string()));
                files.push(json!({"stream_id":sid,"file_id":fid,"bytes":blob.len(),"artifact":artifact}));
            }
        }}
        Ok(result("smb_files",json!({"files":files.len()}),json!({"files":files,"note":"明文 SMB2/3 WRITE 按 offset 稀疏重组,READ 响应按 fileid 聚合;加密 SMB3 由 smb3 模块先解密"})))
    }
}

pub struct IscsiAnalyzer;
impl PcapAnalyzer for IscsiAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"iscsi",name:"iSCSI 磁盘重组",group:AnalyzerGroup::Files,description:"iSCSI SCSI 命令/数据 PDU 配对,按 LBA 稀疏重组磁盘并提取文件系统",default_enabled:true,heavy:true}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;
        let mut operations=Vec::new();let mut images=Vec::new();let mut fat_count=0usize;
        if let Some(arr)=streams.as_array(){for st in arr{
            let pa=st["port_a"].as_i64().unwrap_or(0);let pb=st["port_b"].as_i64().unwrap_or(0);
            if pa!=3260&&pb!=3260{continue}
            let sid=st["stream_id"].as_i64().unwrap_or(0);
            let chunks=db.stream_payloads(session_id,sid)?;
            #[derive(Default)]
            struct Cmd{op:String,lba:u64,blocks:u64,data:Vec<u8>}
            let mut cmds:std::collections::BTreeMap<u32,Cmd>=std::collections::BTreeMap::new();
            let mut dataouts:std::collections::BTreeMap<u32,Vec<u8>>=std::collections::BTreeMap::new();
            let mut datains:std::collections::BTreeMap<u32,Vec<u8>>=std::collections::BTreeMap::new();
            for (_dir,data) in merge_iscsi_chunks(&chunks){
                let mut pos=0usize;
                while pos+48<=data.len(){
                    let dslen=((data[pos+5]as usize)<<16)|((data[pos+6]as usize)<<8)|data[pos+7]as usize;
                    if dslen>16*1024*1024{break}
                    let total=48+((dslen+3)/4)*4;
                    if pos+total>data.len(){break}
                    let opcode=data[pos]&0x3f;
                    let itt=u32::from_be_bytes([data[pos+16],data[pos+17],data[pos+18],data[pos+19]]);
                    let segstart=pos+48;
                    let segend=(pos+48+dslen).min(data.len());
                    let seg=&data[segstart..segend];
                    match opcode{
                        0x01=>{
                            let mut cdb=[0u8;16];cdb.copy_from_slice(&data[pos+32..pos+48]);
                            if let Some((op,lba,blocks))=scsi_rw_info(&cdb){
                                let mut c=Cmd{op:op.to_string(),lba,blocks,data:Vec::new()};
                                if op.starts_with("write")&&!seg.is_empty(){c.data.extend_from_slice(seg);}
                                cmds.insert(itt,c);
                            }
                        }
                        0x05=>{dataouts.entry(itt).or_default().extend_from_slice(seg);}
                        0x25=>{datains.entry(itt).or_default().extend_from_slice(seg);}
                        _=>{}
                    }
                    pos+=total;
                }
            }
            let mut regions:Vec<(u64,Vec<u8>,String)>=Vec::new();
            for (itt,cmd) in &cmds{
                let mut payload=cmd.data.clone();
                if cmd.op.starts_with("write"){
                    if let Some(d)=dataouts.get(itt){payload.extend_from_slice(d);}
                }else if let Some(d)=datains.get(itt){
                    payload.extend_from_slice(d);
                }
                if payload.is_empty(){continue}
                let bs=infer_usb_block_size(cmd.blocks,0,payload.len());
                let take=payload.len().min((cmd.blocks*bs) as usize).min(64*1024*1024);
                if take==0{continue}
                regions.push((cmd.lba*bs,payload[..take].to_vec(),cmd.op.clone()));
                operations.push(json!({"stream_id":sid,"itt":itt,"operation":cmd.op,"lba":cmd.lba,"blocks":cmd.blocks,"block_size":bs,"captured_bytes":payload.len()}));
            }
            if !regions.is_empty(){
                let max_end=regions.iter().map(|(o,d,_)|o+d.len()as u64).max().unwrap_or(0);
                if max_end>0&&max_end<=128*1024*1024{
                    let mut img=vec![0u8;max_end as usize];
                    for (off,data,_) in &regions{
                        let st2=*off as usize;
                        if st2<img.len(){let end=(st2+data.len()).min(img.len());img[st2..end].copy_from_slice(&data[..end-st2]);}
                    }
                    if img.iter().any(|b|*b!=0){
                        let imgname=format!("iscsi_stream{sid}.img");
                        let artifact=db.store_file_artifact(session_id,"iscsi_image",&imgname,Some("application/octet-stream"),&img,json!({"stream_id":sid,"regions":regions.len(),"bytes":img.len()})).ok().and_then(|a|a["name"].as_str().map(|x|x.to_string()));
                        let (ff,_notes)=extract_fat_files(&img);
                        fat_count+=ff.len();
                        images.push(json!({"stream_id":sid,"bytes":img.len(),"regions":regions.len(),"artifact":artifact,"fat_files":ff.len()}));
                    }
                }
            }
        }}
        Ok(result("iscsi",json!({"operations":operations.len(),"images":images.len(),"fat_files":fat_count}),json!({"operations":operations.into_iter().take(300).collect::<Vec<_>>() ,"images":images,"note":"iSCSI opcode 0x01/0x05/0x25 ITT 配对;磁盘镜像进 artifact 深扫"})))
    }
}
fn merge_iscsi_chunks(chunks:&[(u8,Vec<u8>)])->Vec<(u8,Vec<u8>)>{
    let mut out=Vec::<(u8,Vec<u8>)>::new();
    for (d,p) in chunks{
        if let Some(last)=out.last_mut(){if last.0==*d{last.1.extend_from_slice(p);continue}}
        out.push((*d,p.clone()))
    }
    out
}

pub struct ArchiveRecoveryAnalyzer;
impl PcapAnalyzer for ArchiveRecoveryAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"archive_recovery",name:"压缩包恢复",group:AnalyzerGroup::Files,description:"ZIP/伪加密识别、流量密码线索爆破、条目提取；RAR/7z 输出结构化线索",default_enabled:true,heavy:true}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut rows=db.list_artifacts_for_flags(session_id).unwrap_or_default();
        // Pre-expand containers hidden inside other artifacts and numeric fragment sets in
        // this same analyzer pass; otherwise a zip stitched from files 1/2/3 would only be
        // visible on a second manual run.
        let original=rows.clone();
        for (name,data) in original.iter().take(500){
            if data.len()>50*1024*1024{continue}
            preexpand_container_artifact(db,session_id,&mut rows,name,data);
        }
        let mut numeric=original.iter().filter_map(|(name,data)|{
            let stem=name.rsplit_once('.').map(|x|x.0).unwrap_or(name);
            if !stem.is_empty()&&stem.len()<=4&&stem.bytes().all(|c|c.is_ascii_digit()){stem.parse::<usize>().ok().map(|n|(n,name.clone(),data.clone()))}else{None}
        }).collect::<Vec<_>>();
        numeric.sort_by_key(|x|x.0);numeric.dedup_by_key(|x|x.0);
        if numeric.len()>=2&&numeric.len()<=100{
            let total=numeric.iter().map(|x|x.2.len()).sum::<usize>();
            if total>0&&total<=100*1024*1024{
                let mut combined=Vec::with_capacity(total);
                for (_,_,data) in &numeric{combined.extend_from_slice(data)}
                let mut boundary_combined=Vec::with_capacity(total+8);
                for (_,_,data) in &numeric{
                    if data.len()>=2&&matches!(&data[..2],b"\x03\x04"|b"\x01\x02"|b"\x05\x06"){boundary_combined.extend_from_slice(b"PK")}
                    boundary_combined.extend_from_slice(data);
                }
                let lo=numeric.first().map(|x|x.0).unwrap_or(0);let hi=numeric.last().map(|x|x.0).unwrap_or(0);
                if let Some((off,ext,mime))=crate::detect_file_magic_pub(&combined).filter(|x|x.0==0){
                    let outname=format!("concat_numeric_{lo}_{hi}.{ext}");
                    let _=db.store_file_artifact(session_id,"concatenated_fragments",&outname,Some(mime),&combined,json!({"parts":numeric.iter().map(|x|x.1.clone()).collect::<Vec<_>>() ,"count":numeric.len()}));
                    preexpand_container_artifact(db,session_id,&mut rows,&outname,&combined);
                    rows.push((outname,combined));
                }else{
                    let outname=format!("concat_numeric_{lo}_{hi}.bin");
                    let _=db.store_file_artifact(session_id,"concatenated_fragments",&outname,Some("application/octet-stream"),&combined,json!({"parts":numeric.iter().map(|x|x.1.clone()).collect::<Vec<_>>() ,"count":numeric.len(),"magic_repaired":false}));
                    for (source_label,source_bytes) in [("raw",combined.as_slice()),("boundarysig",boundary_combined.as_slice())]{
                        for (repair,fixed) in zip_header_repairs(source_bytes){
                            let fixedname=format!("concat_numeric_repaired_{source_label}_{repair}_{lo}_{hi}.zip");
                            let _=db.store_file_artifact(session_id,"concatenated_fragments",&fixedname,Some("application/zip"),&fixed,json!({"parts":numeric.iter().map(|x|x.1.clone()).collect::<Vec<_>>() ,"count":numeric.len(),"repair":repair,"signature_boundaries":source_label}));
                            preexpand_container_artifact(db,session_id,&mut rows,&fixedname,&fixed);
                            rows.push((fixedname,fixed));
                        }
                    }
                }
            }
        }
        // Concatenation, prefix splitting and embedded carving often rediscover the
        // exact same archive bytes under several derived names. Archive recovery is
        // byte-oriented, so deduplicate before the expensive password/extraction pass.
        {
            use sha2::{Digest,Sha256};
            let mut seen=std::collections::HashSet::new();
            rows.retain(|(_,data)|seen.insert(Sha256::digest(data)));
        }
        let candidates=archive_password_candidates(db,session_id,&rows);
        let mut learned_zip_passwords:Vec<String>=Vec::new();
        let mut archives=Vec::new();let mut artifacts=Vec::new();let mut extracted_count=0usize;
        for (name,data) in rows.iter().take(500){
            if data.len()>100*1024*1024{continue}
            if let Some((off,"zip",_))=crate::detect_file_magic_pub(data).filter(|x|x.1=="zip"){
                if off>4096{continue}
                let zipdata=&data[off..];
                let ordered_candidates=learned_zip_passwords.iter().cloned().chain(candidates.iter().filter(|c|!learned_zip_passwords.contains(c)).cloned()).collect::<Vec<_>>();
                let mut entries=extract_zip_bytes(db,session_id,&name,zipdata,&ordered_candidates,"normal")?;
                for pw in entries.iter().filter_map(|e|e["password"].as_str()){
                    if !learned_zip_passwords.iter().any(|x|x==pw){learned_zip_passwords.push(pw.to_string())}
                }
                let failed_encrypted=entries.iter().any(|e|e["status"].as_str()==Some("failed")&&e["encrypted"].as_bool()==Some(true));
                let mut fake_stripped=None;
                if failed_encrypted{
                    let stripped=strip_zip_encryption_bits(zipdata);
                    let sentries=extract_zip_bytes(db,session_id,&name,&stripped,&candidates,"fakeenc_stripped")?;
                    if sentries.iter().any(|e|e["status"].as_str()==Some("extracted")){
                        let clean=format!("zip_fakeenc_stripped_{}",name.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).take(60).collect::<String>());
                        if let Ok(a)=db.store_file_artifact(session_id,"zip_fake_encryption_stripped",&clean,Some("application/zip"),&stripped,json!({"source_artifact":name})){fake_stripped=a["name"].as_str().map(|s|s.to_string());artifacts.push(a)}
                        entries.extend(sentries);
                    }
                }
                extracted_count+=entries.iter().filter(|e|e["status"].as_str()==Some("extracted")).count();
                let failed=entries.iter().filter(|e|e["status"].as_str()==Some("failed")&&e["encrypted"].as_bool()==Some(true)).cloned().collect::<Vec<_>>();
                let mut workflow_artifact=None;
                if !failed.is_empty(){
                    let workflow=json!({
                        "source_archive_artifact":name,
                        "status":"encrypted entries remain; use recovered password candidates first, or ZIP known-plaintext attack when at least 12 plaintext bytes are known",
                        "encrypted_entries":failed,
                        "password_candidates":candidates.iter().take(100).collect::<Vec<_>>(),
                        "bkcrack_command_template":"bkcrack -C <encrypted.zip> -c <entry-name> -p <known_plaintext.bin> -x 0 <plaintext-prefix-hex-if-known>",
                        "required_output_hint":"bkcrack recovers ZipCrypto keys; use bkcrack -D or zipcrypto-inflate tooling afterwards to produce a clean decrypted zip/entry"
                    });
                    let wfname=format!("zip_known_plaintext_workflow_{}.json",name.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).take(56).collect::<String>());
                    workflow_artifact=db.store_file_artifact(session_id,"zip_known_plaintext_workflow",&wfname,Some("application/json"),workflow.to_string().as_bytes(),json!({"source_artifact":name})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
                }
                archives.push(json!({"artifact":name,"type":"zip","offset":off,"entries":entries,"candidates_tried":candidates.len(),"fake_encryption_stripped":fake_stripped,"known_plaintext_workflow":workflow_artifact}));
            }else if let Some((off,ext,_))=crate::detect_file_magic_pub(data).filter(|x|matches!(x.1,"rar"|"7z")){
                if off>4096{continue}
                let blob=&data[off..];
                let mut password_used=None;
                let mut extracted:Vec<(String,Vec<u8>,u64,bool)>=Vec::new();
                if ext=="7z"{
                    if let Some(xs)=extract_7z_entries(blob,None).filter(|x|!x.is_empty()){
                        extracted=xs.into_iter().map(|(n,b,s)|(n,b,s,false)).collect();
                    }else{
                        for pw in candidates.iter().take(500){
                            if let Some(xs)=extract_7z_entries(blob,Some(pw)).filter(|x|!x.is_empty()){
                                password_used=Some(pw.clone());extracted=xs.into_iter().map(|(n,b,s)|(n,b,s,true)).collect();break
                            }
                        }
                    }
                }else{
                    if let Some(xs)=extract_rar_entries(blob,None).filter(|x|!x.is_empty()){
                        extracted=xs;
                    }else{
                        for pw in candidates.iter().take(500){
                            if let Some(xs)=extract_rar_entries(blob,Some(pw)).filter(|x|!x.is_empty()){
                                password_used=Some(pw.clone());extracted=xs;break
                            }
                        }
                    }
                }
                let mut entries=Vec::new();
                for (entry,bytes,size,encrypted) in extracted{
                    let clean=entry.rsplit(['/', '\\']).next().unwrap_or("entry").chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'-'){c}else{'_'}).take(100).collect::<String>();
                    let outname=format!("{}entry_{}_{}",ext,name.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).take(40).collect::<String>(),clean);
                    let artifact=db.store_file_artifact(session_id,&format!("{ext}_entry"),&outname,None,&bytes,json!({"archive":name,"entry":entry,"password":password_used,"encrypted":encrypted})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
                    entries.push(json!({"entry":entry,"status":"extracted","size":bytes.len(),"declared_size":size,"artifact":artifact}));
                    extracted_count+=1;
                }
                let status=if entries.is_empty(){"detected_not_extracted"}else{"extracted"};
                archives.push(json!({"artifact":name,"type":ext,"offset":off,"status":status,"entries":entries,"password":password_used,"candidates_tried":candidates.len().min(500),"note":if entries.is_empty(){"not extracted: unsupported layout, corrupt/truncated archive, or password not in candidates"}else{""}}));
            }
        }
        Ok(result("archive_recovery",json!({"archives":archives.len(),"extracted_entries":extracted_count,"password_candidates":candidates.len()}),json!({"archives":archives,"password_candidates_preview":candidates.iter().take(50).collect::<Vec<_>>(),"artifacts":artifacts})))
    }
}


#[derive(Clone,Debug)]
struct UsbCbw{tag:u32,transfer_len:u32,flags:u8,lun:u8,cdb:[u8;16]}

fn parse_usb_cbw(p:&[u8])->Option<UsbCbw>{
    if p.len()<31||&p[..4]!=b"USBC"{return None}
    let mut cdb=[0u8;16];cdb.copy_from_slice(&p[15..31]);
    Some(UsbCbw{tag:u32::from_le_bytes(p[4..8].try_into().ok()?),transfer_len:u32::from_le_bytes(p[8..12].try_into().ok()?),flags:p[12],lun:p[13]&0x0f,cdb})
}

fn parse_usb_csw(p:&[u8])->Option<(u32,u8)>{
    if p.len()<13||&p[..4]!=b"USBS"{return None}
    Some((u32::from_le_bytes(p[4..8].try_into().ok()?),p[12]))
}

fn scsi_rw_info(cdb:&[u8;16])->Option<(&'static str,u64,u64)>{
    let (op,lba,blocks)=match cdb[0]{
        0x08=>("read6",(((cdb[1]&0x1f)as u64)<<16)|((cdb[2]as u64)<<8)|cdb[3]as u64,if cdb[4]==0{256}else{cdb[4]as u64}),
        0x0a=>("write6",(((cdb[1]&0x1f)as u64)<<16)|((cdb[2]as u64)<<8)|cdb[3]as u64,if cdb[4]==0{256}else{cdb[4]as u64}),
        0x28=>("read10",u32::from_be_bytes(cdb[2..6].try_into().ok()?)as u64,u16::from_be_bytes(cdb[7..9].try_into().ok()?)as u64),
        0x2a=>("write10",u32::from_be_bytes(cdb[2..6].try_into().ok()?)as u64,u16::from_be_bytes(cdb[7..9].try_into().ok()?)as u64),
        0x88=>("read16",u64::from_be_bytes(cdb[2..10].try_into().ok()?),u32::from_be_bytes(cdb[10..14].try_into().ok()?)as u64),
        0x8a=>("write16",u64::from_be_bytes(cdb[2..10].try_into().ok()?),u32::from_be_bytes(cdb[10..14].try_into().ok()?)as u64),
        0xa8=>("read12",u32::from_be_bytes(cdb[2..6].try_into().ok()?)as u64,u32::from_be_bytes(cdb[6..10].try_into().ok()?)as u64),
        0xaa=>("write12",u32::from_be_bytes(cdb[2..6].try_into().ok()?)as u64,u32::from_be_bytes(cdb[6..10].try_into().ok()?)as u64),
        _=>return None,
    };
    Some((op,lba,blocks))
}

#[derive(Clone,Debug)]
struct UasCommand{tag:u16,cdb:[u8;16],packet_no:i64,endpoint:i64}

fn parse_uas_command(p:&[u8],packet_no:i64,endpoint:i64)->Option<UasCommand>{
    // Linux UAS command_iu: id/tag/prio/len/lun/cdb[16].  Commands using the
    // SCSI READ/WRITE 6/10/12/16 opcodes fit in exactly one 32-byte IU.
    if p.len()!=32||p[0]!=0x01{return None}
    let mut cdb=[0u8;16];cdb.copy_from_slice(&p[16..32]);
    Some(UasCommand{tag:u16::from_be_bytes([p[2],p[3]]),cdb,packet_no,endpoint})
}

fn parse_uas_sense(p:&[u8])->Option<(u16,u8)>{
    if p.len()<8||p[0]!=0x03{return None}
    Some((u16::from_be_bytes([p[2],p[3]]),p[6]))
}

fn infer_usb_block_size(blocks:u64,expected:u64,actual:usize)->u64{
    for bs in [512u64,1024,2048,4096,256]{
        if blocks>0&&blocks*bs==expected{return bs}
        if blocks>0&&blocks*bs==actual as u64{return bs}
    }
    if blocks>0&&expected%blocks==0{
        let q=expected/blocks;if matches!(q,256|512|1024|2048|4096){return q}
    }
    512
}

fn fat_kind(fat_type:u8,img:&[u8],fat_start:usize,cluster:u32)->Option<u32>{
    match fat_type{
        12=>{
            let pos=fat_start+cluster as usize+cluster as usize/2;
            let v=*img.get(pos)?as u32|((*img.get(pos+1)?as u32)<<8);
            Some(if cluster&1==0{v&0x0fff}else{v>>4})
        }
        16=>{
            let pos=fat_start+cluster as usize*2;
            Some(u16::from_le_bytes([*img.get(pos)?,*img.get(pos+1)?])as u32)
        }
        32=>{
            let pos=fat_start+cluster as usize*4;
            Some(u32::from_le_bytes([*img.get(pos)?,*img.get(pos+1)?,*img.get(pos+2)?,*img.get(pos+3)?])&0x0fffffff)
        }
        _=>None,
    }
}

fn read_fat_chain(img:&[u8],fat_type:u8,fat_start:usize,data_start:usize,bytes_per_cluster:usize,start_cluster:u32,max_bytes:usize)->Vec<u8>{
    let mut out=Vec::new();let mut cl=start_cluster;let mut seen=std::collections::BTreeSet::new();
    let eoc=match fat_type{12=>0x0ff8,16=>0xfff8,_=>0x0ffffff8};
    while cl>=2&&cl<eoc&&seen.insert(cl)&&out.len()<max_bytes{
        let off=data_start+(cl as usize-2).saturating_mul(bytes_per_cluster);
        if off>=img.len(){break}
        let end=(off+bytes_per_cluster).min(img.len());
        out.extend_from_slice(&img[off..end]);
        let Some(next)=fat_kind(fat_type,img,fat_start,cl)else{break};
        if next==cl{break}
        cl=next;
    }
    out.truncate(max_bytes);
    out
}

fn fat_lfn_chars(entry:&[u8])->String{
    let mut units=Vec::new();
    for pos in [1usize,3,5,7,9,14,16,18,20,22,24,28,30]{
        if pos+1>=entry.len(){continue}
        let u=u16::from_le_bytes([entry[pos],entry[pos+1]]);
        if u==0||u==0xffff{continue}
        if let Some(ch)=char::from_u32(u as u32){units.push(ch)}
    }
    units.into_iter().collect()
}

fn parse_fat_dirs(img:&[u8],fat_type:u8,fat_start:usize,data_start:usize,bytes_per_cluster:usize,dir:&[u8],depth:usize,out:&mut Vec<serde_json::Value>,files:&mut Vec<(String,Vec<u8>,u64,bool)>){
    if depth>6||out.len()+files.len()>256{return}
    let mut lfn=String::new();
    for ent in dir.chunks_exact(32){
        let first=ent[0];
        if first==0{break}
        let attr=ent[11];
        if attr==0x0f{
            let part=fat_lfn_chars(ent);
            if !part.is_empty(){lfn=format!("{part}{lfn}")}
            continue
        }
        if first==0x05||attr&0x08!=0{lfn.clear();continue}
        let deleted=first==0xe5;
        let mut name_bytes=ent[0..8].to_vec();
        if deleted{name_bytes[0]=b'_'}
        let mut short=String::from_utf8_lossy(&name_bytes).trim_end().to_string();
        let ext=String::from_utf8_lossy(&ent[8..11]).trim_end().to_string();
        if !ext.is_empty(){short.push('.');short.push_str(&ext)}
        let name=if !lfn.is_empty(){lfn.clone()}else{short};
        lfn.clear();
        if name.is_empty()||name=="."||name==".."{continue}
        let cluster=((u16::from_le_bytes([ent[20],ent[21]])as u32)<<16)|u16::from_le_bytes([ent[26],ent[27]])as u32;
        let size=u32::from_le_bytes([ent[28],ent[29],ent[30],ent[31]])as usize;
        if attr&0x10!=0{
            if cluster>=2{
                let sub=read_fat_chain(img,fat_type,fat_start,data_start,bytes_per_cluster,cluster,2*1024*1024);
                parse_fat_dirs(img,fat_type,fat_start,data_start,bytes_per_cluster,&sub,depth+1,out,files);
            }
            continue
        }
        if size==0||size>32*1024*1024{continue}
        let data=if cluster>=2{read_fat_chain(img,fat_type,fat_start,data_start,bytes_per_cluster,cluster,size)}else{Vec::new()};
        if data.len()>=size.min(16){
            files.push((name.clone(),data,size as u64,deleted));
        }else{
            out.push(json!({"name":name,"size":size,"cluster":cluster,"status":"truncated_or_missing","deleted":deleted}));
        }
    }
}

fn extract_fat_files_direct(img:&[u8])->(Vec<(String,Vec<u8>,u64,bool)>,Vec<serde_json::Value>){
    let mut files=Vec::new();let mut notes=Vec::new();
    if img.len()<512||img[510]!=0x55||img[511]!=0xaa{return (files,notes)}
    let bps=u16::from_le_bytes([img[11],img[12]])as usize;
    let spc=img[13]as usize;
    let reserved=u16::from_le_bytes([img[14],img[15]])as usize;
    let fats=img[16]as usize;
    let root_entries=u16::from_le_bytes([img[17],img[18]])as usize;
    let fat16_size=u16::from_le_bytes([img[22],img[23]])as usize;
    let fat32_size=u32::from_le_bytes([img[36],img[37],img[38],img[39]])as usize;
    let fat_size=if fat16_size!=0{fat16_size}else{fat32_size};
    if bps<512||bps>4096||spc==0||spc>128||reserved==0||fats==0||fat_size==0{return (files,notes)}
    let fat_start=reserved*bps;
    let root_start=fat_start+fats*fat_size*bps;
    let root_bytes=root_entries*32;
    let root_sectors=(root_bytes+bps-1)/bps;
    let data_start=root_start+root_sectors*bps;
    let bytes_per_cluster=spc*bps;
    let total16=u16::from_le_bytes([img[19],img[20]])as usize;
    let total32=u32::from_le_bytes([img[32],img[33],img[34],img[35]])as usize;
    let total_sectors=if total16!=0{total16}else{total32};
    let data_sectors=total_sectors.saturating_sub(reserved+fats*fat_size+root_sectors);
    let cluster_count=if spc>0{data_sectors/spc}else{0};
    let fat_type=if root_entries==0||cluster_count>=65525{32}else if cluster_count<4085{12}else{16};
    if fat_type==32{
        let root_cluster=u32::from_le_bytes([img[44],img[45],img[46],img[47]]);
        let root=read_fat_chain(img,fat_type,fat_start,data_start,bytes_per_cluster,root_cluster,2*1024*1024);
        parse_fat_dirs(img,fat_type,fat_start,data_start,bytes_per_cluster,&root,0,&mut notes,&mut files);
    }else if root_start+root_bytes<=img.len(){
        parse_fat_dirs(img,fat_type,fat_start,data_start,bytes_per_cluster,&img[root_start..root_start+root_bytes],0,&mut notes,&mut files);
    }
    (files,notes)
}

pub(crate) fn extract_fat_files(img:&[u8])->(Vec<(String,Vec<u8>,u64,bool)>,Vec<serde_json::Value>){
    let direct=extract_fat_files_direct(img);
    if !direct.0.is_empty(){return direct}
    // Real USB disk dumps often have an MBR before the FAT volume.  Follow the
    // first plausible FAT partition instead of requiring the image to start at
    // the boot sector.
    if img.len()>=512&&img[510]==0x55&&img[511]==0xaa{
        for i in 0..4{
            let ent=446+i*16;
            let typ=img[ent+4];
            if !matches!(typ,0x01|0x04|0x06|0x0b|0x0c|0x0e){continue}
            let lba=u32::from_le_bytes([img[ent+8],img[ent+9],img[ent+10],img[ent+11]])as usize;
            let off=lba.saturating_mul(512);
            if lba>0&&off+512<=img.len(){
                let part=extract_fat_files_direct(&img[off..]);
                if !part.0.is_empty(){return part}
            }
        }
    }
    direct
}

#[derive(Clone,Copy)]
struct ExfatLayout{bytes_per_cluster:usize,fat_start:usize,heap_start:usize,root_cluster:u32}

fn exfat_layout(img:&[u8])->Option<ExfatLayout>{
    if img.len()<512||img.get(3..11)!=Some(b"EXFAT   ")||img[510]!=0x55||img[511]!=0xaa{return None}
    if img[108]>12||img[109]>8{return None}
    let bps=1usize<<img[108];
    let bpc=bps.checked_mul(1usize<<img[109])?;
    let fat_off=u32::from_le_bytes(img[80..84].try_into().ok()?)as usize;
    let fat_len=u32::from_le_bytes(img[84..88].try_into().ok()?)as usize;
    let heap_off=u32::from_le_bytes(img[88..92].try_into().ok()?)as usize;
    let root_cluster=u32::from_le_bytes(img[96..100].try_into().ok()?);
    if bps<512||bpc<bps||fat_len==0||root_cluster<2{return None}
    let fat_start=fat_off.checked_mul(bps)?;
    let heap_start=heap_off.checked_mul(bps)?;
    if fat_start>=img.len()||heap_start>=img.len(){return None}
    Some(ExfatLayout{bytes_per_cluster:bpc,fat_start,heap_start,root_cluster})
}

fn exfat_cluster_offset(l:ExfatLayout,cluster:u32)->Option<usize>{
    if cluster<2{return None}
    l.heap_start.checked_add((cluster as usize-2).checked_mul(l.bytes_per_cluster)?)
}

fn exfat_fat_entry(img:&[u8],l:ExfatLayout,cluster:u32)->u32{
    let Some(pos)=l.fat_start.checked_add(cluster as usize*4)else{return 0xfffffff8};
    let Some(b)=img.get(pos..pos+4)else{return 0xfffffff8};
    u32::from_le_bytes(b.try_into().unwrap_or([0xff;4]))
}

fn exfat_read_allocation(img:&[u8],l:ExfatLayout,start_cluster:u32,length:u64,contiguous:bool,max_bytes:usize)->Vec<u8>{
    let wanted=(length as usize).min(max_bytes);
    if start_cluster<2||wanted==0{return Vec::new()}
    if contiguous{
        let Some(off)=exfat_cluster_offset(l,start_cluster)else{return Vec::new()};
        if off>=img.len(){return Vec::new()}
        let end=off.saturating_add(wanted).min(img.len());
        return img[off..end].to_vec()
    }
    let mut out=Vec::new();let mut cl=start_cluster;let mut seen=std::collections::BTreeSet::new();
    while cl>=2&&cl<0xfffffff8&&seen.insert(cl)&&out.len()<wanted{
        let Some(off)=exfat_cluster_offset(l,cl)else{break};
        if off>=img.len(){break}
        let take=(wanted-out.len()).min(l.bytes_per_cluster);
        let end=off.saturating_add(take).min(img.len());
        out.extend_from_slice(&img[off..end]);
        let next=exfat_fat_entry(img,l,cl);
        if next==cl{break}
        cl=next;
    }
    out.truncate(wanted);
    out
}

fn exfat_filename_units(entry:&[u8])->Vec<u16>{
    let mut out=Vec::new();
    for pos in (2..32).step_by(2){
        if pos+1>=entry.len(){break}
        let u=u16::from_le_bytes([entry[pos],entry[pos+1]]);
        if u!=0{out.push(u)}
    }
    out
}

fn parse_exfat_dirs(img:&[u8],l:ExfatLayout,dir:&[u8],prefix:&str,depth:usize,visited:&mut std::collections::BTreeSet<u32>,out:&mut Vec<serde_json::Value>,files:&mut Vec<(String,Vec<u8>,u64,bool)>){
    if depth>6||files.len()>=128{return}
    for pos in (0..dir.len().saturating_sub(31)).step_by(32){
        let first=dir[pos];
        if first==0{break}
        if first&0x7f!=0x05{continue}
        let deleted=first&0x80==0;
        let attr=u16::from_le_bytes([dir[pos+4],dir[pos+5]]);
        let sp=pos+32;
        if sp+32>dir.len()||dir[sp]&0x7f!=0x40{continue}
        let stream=&dir[sp..sp+32];
        let flags=stream[1];
        let name_len=(stream[3]as usize).min(255);
        let valid_len=u64::from_le_bytes(stream[8..16].try_into().unwrap_or([0;8]));
        let cluster=u32::from_le_bytes(stream[20..24].try_into().unwrap_or([0;4]));
        let declared_len=u64::from_le_bytes(stream[24..32].try_into().unwrap_or([0;8]));
        let data_len=if valid_len>0{declared_len.min(valid_len)}else{declared_len};
        let mut units=Vec::new();
        let mut np=pos+64;
        while units.len()<name_len&&np+32<=dir.len()&&dir[np]&0x7f==0x41{
            units.extend(exfat_filename_units(&dir[np..np+32]));
            np+=32;
        }
        if units.len()<name_len{continue}
        let name=String::from_utf16(&units[..name_len]).unwrap_or_else(|_|String::from_utf16_lossy(&units[..name_len]));
        if name.is_empty()||name=="."||name==".."{continue}
        let path=if prefix.is_empty(){name.clone()}else{format!("{prefix}/{name}")};
        if attr&0x10!=0{
            if cluster>=2&&data_len>0&&data_len<=16*1024*1024&&visited.insert(cluster){
                let sub=exfat_read_allocation(img,l,cluster,data_len,flags&2!=0,2*1024*1024);
                parse_exfat_dirs(img,l,&sub,&path,depth+1,visited,out,files);
            }
            continue
        }
        if cluster<2||data_len==0||data_len>32*1024*1024{continue}
        let data=exfat_read_allocation(img,l,cluster,data_len,flags&2!=0,data_len as usize);
        if data.len()>=((data_len as usize).min(16)){
            files.push((path,data,data_len,deleted));
        }else{
            out.push(json!({"name":path,"size":data_len,"cluster":cluster,"status":"truncated_or_missing","deleted":deleted,"filesystem":"exfat"}));
        }
    }
}

fn extract_exfat_files_direct(img:&[u8])->(Vec<(String,Vec<u8>,u64,bool)>,Vec<serde_json::Value>){
    let mut files=Vec::new();let mut notes=Vec::new();
    let Some(l)=exfat_layout(img)else{return (files,notes)};
    let root=exfat_read_allocation(img,l,l.root_cluster,2*1024*1024,false,2*1024*1024);
    if root.is_empty(){notes.push(json!({"status":"exfat_root_missing"}));return (files,notes)}
    let mut visited=std::collections::BTreeSet::new();
    visited.insert(l.root_cluster);
    parse_exfat_dirs(img,l,&root,"",0,&mut visited,&mut notes,&mut files);
    (files,notes)
}

pub(crate) fn extract_exfat_files(img:&[u8])->(Vec<(String,Vec<u8>,u64,bool)>,Vec<serde_json::Value>){
    let direct=extract_exfat_files_direct(img);
    if !direct.0.is_empty(){return direct}
    if img.len()>=512&&img[510]==0x55&&img[511]==0xaa{
        for i in 0..4{
            let ent=446+i*16;
            if img[ent+4]!=0x07{continue}
            let lba=u32::from_le_bytes([img[ent+8],img[ent+9],img[ent+10],img[ent+11]])as usize;
            let off=lba.saturating_mul(512);
            if lba>0&&off+512<=img.len(){
                let part=extract_exfat_files_direct(&img[off..]);
                if !part.0.is_empty(){return part}
            }
        }
    }
    direct
}


fn ntfs_magic_at(img:&[u8],off:usize)->bool{
    off.checked_add(11).map(|end|end<=img.len()&&img.get(off+3..off+11)==Some(b"NTFS    ")).unwrap_or(false)
}

fn ntfs_declared_len(attr:&ntfs_core::Attribute)->u64{
    match attr.body{
        ntfs_core::AttributeBody::Resident{content_length,..}=>u64::from(content_length),
        ntfs_core::AttributeBody::NonResident{real_size,..}=>real_size,
    }
}

fn parse_ntfs_dirs<R:std::io::Read+std::io::Seek>(fs:&ntfs_core::NtfsFs<R>,record_number:u64,prefix:&str,depth:usize,out:&mut Vec<serde_json::Value>,files:&mut Vec<(String,Vec<u8>,u64,bool)>){
    use ntfs_core::{parse_attributes,MftRecordHeader};
    const NTFS_DATA:u32=0x80;
    const NTFS_DIRECTORY:u32=0x1000_0000;
    if depth>8||files.len()>=128{return}
    let record=match fs.read_record(record_number){Ok(x)=>x,Err(e)=>{out.push(json!({"status":"ntfs_record_error","record":record_number,"error":e.to_string()}));return}};
    let entries=match fs.directory_entries(&record){Ok(x)=>x,Err(e)=>{out.push(json!({"status":"ntfs_readdir_error","record":record_number,"error":e.to_string()}));return}};
    for entry in entries{
        let Some(fname)=entry.file_name.as_ref()else{continue};
        if fname.is_dos_namespace(){continue}
        let name=fname.name.as_str();
        if name=="."||name==".."||name.starts_with('$'){continue}
        let display=if prefix.is_empty(){name.to_string()}else{format!("{prefix}/{name}")};
        let child=entry.file_reference.record_number;
        if fname.flags&NTFS_DIRECTORY!=0{
            parse_ntfs_dirs(fs,child,&display,depth+1,out,files);
        }else{
            let max=32*1024*1024;
            let mut emitted_default=false;
            if fname.real_size>0&&fname.real_size<=max as u64{
                if let Ok(data)=fs.read_data_by_record(child,None,max as u64){
                    if !data.is_empty(){
                        files.push((display.clone(),data,fname.real_size,false));
                        emitted_default=true;
                    }
                }
            }
            // NTFS alternate data streams are a classic hiding place.  They are
            // not represented as separate directory entries, so inspect the
            // file record's named $DATA attributes explicitly.
            if let Ok(file_record)=fs.read_record(child){
                if let Ok(header)=MftRecordHeader::parse(&file_record){
                    if let Ok(attrs)=parse_attributes(&file_record,header.first_attribute_offset as usize){
                        for attr in attrs.iter().filter(|a|a.type_code==NTFS_DATA){
                            let Some(stream)=attr.name.as_deref()else{continue};
                            let declared=ntfs_declared_len(attr);
                            if declared==0||declared>max as u64{continue}
                            if let Ok(data)=fs.read_data_by_record(child,Some(stream),max as u64){
                                if !data.is_empty(){
                                    files.push((format!("{display}:{stream}"),data,declared,false));
                                }
                            }
                        }
                    }
                }
            }
            if !emitted_default&&fname.real_size>0&&fname.real_size<=max as u64{
                out.push(json!({"name":display,"status":"ntfs_unreadable_or_empty"}));
            }
        }
        if files.len()>=128{break}
    }
}

fn extract_ntfs_files_at(img:&[u8],base:usize)->(Vec<(String,Vec<u8>,u64,bool)>,Vec<serde_json::Value>){
    let mut files=Vec::new();let mut notes=Vec::new();
    if base>=img.len()||!ntfs_magic_at(img,base){return (files,notes)}
    let part=&img[base..];
    let fs=match ntfs_core::NtfsFs::open(std::io::Cursor::new(part.to_vec())){
        Ok(x)=>x,
        Err(e)=>{notes.push(json!({"status":"ntfs_load_error","offset":base,"error":e.to_string()}));return (files,notes)}
    };
    notes.push(json!({"status":"ntfs_mounted","offset":base,"cluster_size":fs.boot().cluster_size(),"serial":format!("{:016x}",fs.boot().volume_serial)}));
    parse_ntfs_dirs(&fs,5,"",0,&mut notes,&mut files);
    (files,notes)
}

pub(crate) fn extract_ntfs_files(img:&[u8])->(Vec<(String,Vec<u8>,u64,bool)>,Vec<serde_json::Value>){
    let direct=extract_ntfs_files_at(img,0);
    if !direct.0.is_empty(){return direct}
    let mut candidates=Vec::<usize>::new();
    if img.len()>=512&&img[510]==0x55&&img[511]==0xaa{
        for i in 0..4{
            let ent=446+i*16;
            if img[ent+4]==0x07{
                let lba=u32::from_le_bytes([img[ent+8],img[ent+9],img[ent+10],img[ent+11]])as usize;
                let off=lba.saturating_mul(512);
                if lba>0&&off+512<=img.len(){candidates.push(off)}
            }
        }
        // GPT Windows/basic-data partitions vary in practice; validate each
        // plausible first LBA by NTFS OEM magic instead of trusting a GUID.
        if img.get(512..520)==Some(b"EFI PART"){
            let entry_lba=u64::from_le_bytes(img[512+72..512+80].try_into().unwrap_or([0;8]));
            let count=u32::from_le_bytes(img[512+80..512+84].try_into().unwrap_or([0;4])).min(128);
            let esz=u32::from_le_bytes(img[512+84..512+88].try_into().unwrap_or([0;4])) as usize;
            if (128..=1024).contains(&esz){
                for i in 0..count as u64{
                    let Some(pos)=entry_lba.checked_mul(512).and_then(|x|x.checked_add(i.checked_mul(esz as u64).unwrap_or(0))).and_then(|x|usize::try_from(x).ok()) else{continue};
                    if pos+48>img.len()||img[pos..pos+16].iter().all(|x|*x==0){continue}
                    let first=u64::from_le_bytes(img[pos+32..pos+40].try_into().unwrap_or([0;8]));
                    if let Some(off)=first.checked_mul(512).and_then(|x|usize::try_from(x).ok()){
                        if off+512<=img.len()&&ntfs_magic_at(img,off){candidates.push(off)}
                    }
                }
            }
        }
    }
    candidates.sort_unstable();candidates.dedup();
    for off in candidates{
        let part=extract_ntfs_files_at(img,off);
        if !part.0.is_empty(){return part}
    }
    direct
}


fn ext4_magic_at(img:&[u8],off:usize)->bool{
    off.checked_add(1082).map(|end|end<=img.len()&&img[off+1080]==0x53&&img[off+1081]==0xef).unwrap_or(false)
}

fn read_ext4_file_partial(fs:&ext4_view::Ext4,path:&ext4_view::PathBuf,max_bytes:usize)->Option<(Vec<u8>,u64)>{
    let mut file=fs.open(path).ok()?;
    let declared=file.metadata().len();
    if declared==0||declared>32*1024*1024{return None}
    let wanted=(declared as usize).min(max_bytes);
    let mut data=Vec::with_capacity(wanted.min(1024*1024));
    while data.len()<wanted{
        let take=(wanted-data.len()).min(64*1024);
        let start=data.len();
        data.resize(start+take,0);
        match file.read_bytes(&mut data[start..]){
            Ok(0)=>{data.truncate(start);break}
            Ok(n)=>{data.truncate(start+n)}
            Err(_)=>{data.truncate(start);break}
        }
    }
    Some((data,declared))
}

fn parse_ext4_dirs(fs:&ext4_view::Ext4,path:&ext4_view::PathBuf,depth:usize,out:&mut Vec<serde_json::Value>,files:&mut Vec<(String,Vec<u8>,u64,bool)>){
    if depth>8||files.len()>=128{return}
    let entries=match fs.read_dir(path){Ok(x)=>x,Err(e)=>{out.push(json!({"path":path.display().to_string(),"status":"ext4_readdir_error","error":e.to_string()}));return}};
    for entry in entries{
        let Ok(entry)=entry else{continue};
        let name_bytes=entry.file_name();
        if name_bytes==b"."||name_bytes==b".."{continue}
        let pbuf=entry.path();
        let display=pbuf.display().to_string().trim_start_matches('/').to_string();
        let ty=match entry.file_type(){Ok(x)=>x,Err(_)=>continue};
        if ty.is_dir(){
            parse_ext4_dirs(fs,&pbuf,depth+1,out,files);
        }else if ty.is_regular_file()||ty.is_symlink(){
            // Ext4::open follows symlinks; looped or dangling links simply fail
            // and are skipped like unreadable regular files.
            let Some((data,declared))=read_ext4_file_partial(fs,&pbuf,32*1024*1024)else{continue};
            if !data.is_empty(){
                files.push((display,data,declared,false));
            }else{
                out.push(json!({"name":display,"status":"ext4_empty_or_unreadable"}));
            }
        }
        if files.len()>=128{break}
    }
}

fn extract_ext4_files_at(img:&[u8],base:usize)->(Vec<(String,Vec<u8>,u64,bool)>,Vec<serde_json::Value>){
    let mut files=Vec::new();let mut notes=Vec::new();
    if base>=img.len()||!ext4_magic_at(img,base){return (files,notes)}
    let part=&img[base..];
    let fs=match ext4_view::Ext4::load(Box::new(part.to_vec())){
        Ok(x)=>x,
        Err(e)=>{notes.push(json!({"status":"ext4_load_error","offset":base,"error":e.to_string()}));return (files,notes)}
    };
    notes.push(json!({"status":"ext4_mounted","offset":base,"label":fs.label().display().to_string()}));
    let root=ext4_view::PathBuf::new(&"/");
    parse_ext4_dirs(&fs,&root,0,&mut notes,&mut files);
    (files,notes)
}

pub(crate) fn extract_ext4_files(img:&[u8])->(Vec<(String,Vec<u8>,u64,bool)>,Vec<serde_json::Value>){
    let direct=extract_ext4_files_at(img,0);
    if !direct.0.is_empty(){return direct}
    let mut candidates=Vec::<usize>::new();
    if img.len()>=512&&img[510]==0x55&&img[511]==0xaa{
        for i in 0..4{
            let ent=446+i*16;
            if img[ent+4]==0x83{
                let lba=u32::from_le_bytes([img[ent+8],img[ent+9],img[ent+10],img[ent+11]])as usize;
                let off=lba.saturating_mul(512);
                if lba>0&&off+2048<=img.len(){candidates.push(off)}
            }
        }
        // GPT Linux data partitions are common on modern removable media.  Do
        // not depend on the exact partition-type GUID here: probing the ext
        // superblock magic is both simpler and more tolerant of type mistakes.
        if img.get(512..520)==Some(b"EFI PART"){
            let entry_lba=u64::from_le_bytes(img[512+72..512+80].try_into().unwrap_or([0;8]));
            let count=u32::from_le_bytes(img[512+80..512+84].try_into().unwrap_or([0;4])).min(128);
            let esz=u32::from_le_bytes(img[512+84..512+88].try_into().unwrap_or([0;4])) as usize;
            if (128..=1024).contains(&esz){
                for i in 0..count as u64{
                    let Some(pos)=entry_lba.checked_mul(512).and_then(|x|x.checked_add(i.checked_mul(esz as u64).unwrap_or(0))).and_then(|x|usize::try_from(x).ok()) else{continue};
                    if pos+48>img.len(){continue}
                    if img[pos..pos+16].iter().all(|x|*x==0){continue}
                    let first=u64::from_le_bytes(img[pos+32..pos+40].try_into().unwrap_or([0;8]));
                    if let Some(off)=first.checked_mul(512).and_then(|x|usize::try_from(x).ok()){
                        if off+2048<=img.len()&&ext4_magic_at(img,off){candidates.push(off)}
                    }
                }
            }
        }
    }
    candidates.sort_unstable();candidates.dedup();
    for off in candidates{
        let part=extract_ext4_files_at(img,off);
        if !part.0.is_empty(){return part}
    }
    direct
}


#[derive(Clone,Debug)]
struct IsoRecord{extent:u64,size:u64,flags:u8,extattr:u64,name:String}

fn iso_both_endian_u32(data:&[u8],off:usize)->u32{
    data.get(off..off+4).and_then(|x|x.try_into().ok()).map(u32::from_le_bytes).unwrap_or(0)
}

fn parse_iso_dir_record(dir:&[u8],pos:usize,joliet:bool)->Option<(IsoRecord,usize)>{
    let len=*dir.get(pos)?as usize;
    if len==0{return None}
    if len<34||pos+len>dir.len(){return None}
    let rec=&dir[pos..pos+len];
    let extent=iso_both_endian_u32(rec,2)as u64;
    let size=iso_both_endian_u32(rec,10)as u64;
    let flags=rec[25];
    let name_len=rec[32]as usize;
    if 33+name_len>rec.len(){return None}
    let raw=&rec[33..33+name_len];
    let mut name=if name_len==1&&raw[0]==0{".".to_string()}else if name_len==1&&raw[0]==1{"..".to_string()}else if joliet{
        let units=raw.chunks_exact(2).map(|c|u16::from_be_bytes([c[0],c[1]])).collect::<Vec<_>>();
        String::from_utf16_lossy(&units)
    }else{
        String::from_utf8_lossy(raw).to_string()
    };
    if !joliet&&name_len>1{
        if let Some(idx)=name.rfind(';'){if name[idx+1..].chars().all(|c|c.is_ascii_digit()){name.truncate(idx)}}
        if name.ends_with('.')&&name.len()>1{name.pop();}
    }
    // Rock Ridge NM entries live in the system-use area after the padded file
    // identifier.  Continuation entries are concatenated before use.
    let sua_start=33+name_len+(name_len%2==0)as usize;
    let mut rr=Vec::new();
    if sua_start+4<=rec.len(){
        let mut p=sua_start;
        while p+4<=rec.len(){
            let elen=rec[p+2]as usize;
            if elen<4||p+elen>rec.len(){break}
            if &rec[p..p+2]==b"NM"&&elen>5{rr.extend_from_slice(&rec[p+5..p+elen])}
            p+=elen;
        }
    }
    if !rr.is_empty()&&rr.iter().all(|b|*b>=0x20||*b==b'/'){
        if let Ok(s)=String::from_utf8(rr){if !s.is_empty(){name=s}}
    }
    Some((IsoRecord{extent,size,flags,extattr:rec[1]as u64,name},pos+len))
}

fn parse_iso_directory(img:&[u8],sector_size:usize,extent:u64,size:u64,joliet:bool,prefix:&str,depth:usize,seen:&mut std::collections::BTreeSet<u64>,files:&mut Vec<(String,Vec<u8>,u64,bool)>,notes:&mut Vec<serde_json::Value>){
    if depth>16||files.len()>=256||size==0||size>64*1024*1024||!seen.insert(extent){return}
    let start=(extent as usize).saturating_mul(sector_size);
    let end=start.saturating_add(size as usize);
    if start>=img.len(){return}
    let dir=&img[start..end.min(img.len())];
    let mut pos=0usize;
    while pos<dir.len()&&files.len()<256{
        if dir[pos]==0{
            pos=((pos/sector_size)+1)*sector_size;
            if pos>=dir.len(){break}
            continue
        }
        let Some((rec,next))=parse_iso_dir_record(dir,pos,joliet)else{break};
        pos=next;
        if rec.name=="."||rec.name==".."{continue}
        let path=if prefix.is_empty(){rec.name.clone()}else{format!("{prefix}/{}",rec.name)};
        if rec.flags&2!=0{
            parse_iso_directory(img,sector_size,rec.extent,rec.size,joliet,&path,depth+1,seen,files,notes);
        }else if rec.size>0&&rec.size<=32*1024*1024{
            let fstart=((rec.extent+rec.extattr)as usize).saturating_mul(sector_size);
            let fend=fstart.saturating_add(rec.size as usize);
            if fstart<img.len(){
                let data=img[fstart..fend.min(img.len())].to_vec();
                files.push((path,data,rec.size,false));
            }else{
                notes.push(json!({"name":path,"size":rec.size,"extent":rec.extent,"status":"extent_outside_capture"}));
            }
        }
    }
}

pub(crate) fn extract_iso9660_files(img:&[u8])->(Vec<(String,Vec<u8>,u64,bool)>,Vec<serde_json::Value>){
    let mut files=Vec::new();let mut notes=Vec::new();
    if img.len()<17*2048{return (files,notes)}
    let mut primary=None;let mut joliet=None;
    for sector in 16..72{
        let off=sector*2048;
        if off+2048>img.len(){break}
        let vd=&img[off..off+2048];
        if vd.get(1..6)!=Some(b"CD001")||vd[6]!=1{continue}
        match vd[0]{
            255=>break,
            1=>{if primary.is_none(){primary=Some((vd.to_vec(),false))}}
            2=>{
                let esc=&vd[88..120];
                if esc.starts_with(b"%/@")||esc.starts_with(b"%/C")||esc.starts_with(b"%/E"){joliet=Some((vd.to_vec(),true))}
            }
            _=>{}
        }
    }
    let Some((vd,joliet_mode))=joliet.or(primary)else{return (files,notes)};
    let sector_size=vd.get(128..130).and_then(|x|x.try_into().ok()).map(u16::from_le_bytes).unwrap_or(2048)as usize;
    if !(512..=4096).contains(&sector_size)||!sector_size.is_power_of_two(){return (files,notes)}
    let Some((root,_))=parse_iso_dir_record(&vd,156,joliet_mode)else{return (files,notes)};
    notes.push(json!({"status":"iso9660_mounted","sector_size":sector_size,"joliet":joliet_mode,"root_extent":root.extent,"root_size":root.size}));
    let mut seen=std::collections::BTreeSet::new();
    parse_iso_directory(img,sector_size,root.extent,root.size,joliet_mode,"",0,&mut seen,&mut files,&mut notes);
    (files,notes)
}


pub(crate) fn is_udf_image(img:&[u8])->bool{
    for lba in 16usize..32{
        let off=lba*2048+1;
        let Some(id)=img.get(off..off+5)else{break};
        if id==b"NSR02"||id==b"NSR03"{return true}
        if id==b"TEA01"{break}
    }
    false
}

fn walk_udf_directory(reader:&mut std::io::Cursor<&[u8]>,block_size:u32,partition_start:u32,fe_lba:u32,prefix:&str,depth:usize,seen:&mut std::collections::BTreeSet<u32>,files:&mut Vec<(String,Vec<u8>,u64,bool)>,notes:&mut Vec<serde_json::Value>){
    if depth>16||files.len()>=256||!seen.insert(fe_lba){return}
    let Some(entries)=udf_core::read_dir_at_lba(reader,block_size,partition_start,fe_lba)else{
        notes.push(json!({"name":prefix,"fe_lba":fe_lba,"status":"udf_directory_unreadable"}));return
    };
    for entry in entries{
        if files.len()>=256{break}
        let path=if prefix.is_empty(){entry.name.clone()}else{format!("{prefix}/{}",entry.name)};
        if entry.is_dir{
            walk_udf_directory(reader,block_size,partition_start,entry.fe_lba,&path,depth+1,seen,files,notes);
        }else if entry.size>0&&entry.size<=32*1024*1024{
            if let Some(data)=udf_core::read_fe_data(reader,block_size,partition_start,entry.fe_lba){
                files.push((path,data,entry.size,false));
            }else{
                notes.push(json!({"name":path,"fe_lba":entry.fe_lba,"size":entry.size,"status":"udf_file_unreadable"}));
            }
        }
    }
}

pub(crate) fn extract_udf_files(img:&[u8])->(Vec<(String,Vec<u8>,u64,bool)>,Vec<serde_json::Value>){
    let mut files=Vec::new();let mut notes=Vec::new();
    if !is_udf_image(img){return (files,notes)}
    let mut reader=std::io::Cursor::new(img);
    let Some(state)=udf_core::parse_udf_state(&mut reader)else{return (files,notes)};
    notes.push(json!({"status":"udf_mounted","block_size":state.block_size,"partition_start":state.partition_start,"partition_kind":format!("{:?}",state.partition_kind),"partition_maps":state.partition_map_count}));
    if state.partition_kind!=udf_core::UdfPartitionKind::Physical{
        notes.push(json!({"status":"udf_partition_map_unsupported","partition_kind":format!("{:?}",state.partition_kind)}));
        return (files,notes)
    }
    let mut seen=std::collections::BTreeSet::new();
    walk_udf_directory(&mut reader,state.block_size,state.partition_start,state.root_fe_lba,"",0,&mut seen,&mut files,&mut notes);
    (files,notes)
}

fn usb_file_sig_at(data:&[u8],i:usize)->Option<(&'static str,&'static str)>{
    let sigs:&[(&[u8],&str,&str)]=&[
        (b"PK\x03\x04","zip","application/zip"),(b"%PDF-","pdf","application/pdf"),(b"\x89PNG\r\n\x1a\n","png","image/png"),(b"\xff\xd8\xff","jpg","image/jpeg"),(b"\x1f\x8b\x08","gz","application/gzip"),(b"7z\xbc\xaf\x27\x1c","7z","application/x-7z-compressed"),(b"Rar!\x1a\x07","rar","application/vnd.rar"),(b"MZ","exe","application/vnd.microsoft.portable-executable"),
    ];
    for (sig,ext,mime) in sigs{
        if data.get(i..i+sig.len())==Some(*sig){
            let plausible=match *ext{
                "jpg"=>data.get(i+2)==Some(&0xff),
                "exe"=>{
                    if data.len()<=i+0x40{false}else{
                        let peoff=u32::from_le_bytes(data[i+0x3c..i+0x40].try_into().unwrap_or([0;4]))as usize;
                        let pe=i.saturating_add(peoff);
                        pe>=i+64&&pe+4<=data.len()&&data.get(pe..pe+4)==Some(b"PE\0\0")
                    }
                }
                _=>true,
            };
            if plausible{return Some((*ext,*mime))}
        }
    }
    None
}

struct UsbMassStorageAnalyzer;
impl PcapAnalyzer for UsbMassStorageAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"usb_mass_storage",name:"USB 大容量存储",group:AnalyzerGroup::Files,description:"USB Mass Storage BOT/SCSI READ/WRITE 重组磁盘镜像，解析 FAT/exFAT/ext4/NTFS/ISO9660/UDF 目录并雕刻嵌入文件",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT packet_no,payload,summary_json FROM packets WHERE session_id=?1 AND protocol='usb' ORDER BY packet_no").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,String>(2)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        #[derive(Default)]
        struct Pending{cbw:Option<UsbCbw>,data:Vec<u8>,data_packets:usize,first_packet:i64}
        let mut pending=std::collections::BTreeMap::<(i64,i64),Pending>::new();
        #[derive(Default)]
        struct UasPending{cmd:Option<UasCommand>,data:Vec<u8>,data_packets:usize}
        let mut uas_pending=std::collections::BTreeMap::<(i64,i64),Vec<UasPending>>::new();
        let mut regions=std::collections::BTreeMap::<(i64,i64),Vec<(u64,Vec<u8>,String)>>::new();
        let mut operations=Vec::new();let mut cbw_count=0usize;let mut csw_count=0usize;let mut uas_commands=0usize;let mut uas_completions=0usize;let mut incomplete=0usize;
        for r in rows{
            let (pn,p,sumtxt)=r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            let sum:serde_json::Value=serde_json::from_str(&sumtxt).unwrap_or_default();
            let bus=sum["usbpcap_bus"].as_i64().or_else(||sum["usb_bus"].as_i64()).unwrap_or(-1);
            let device=sum["usbpcap_device"].as_i64().or_else(||sum["usb_device"].as_i64()).unwrap_or(-1);
            let endpoint=sum["usbpcap_endpoint"].as_i64().or_else(||sum["usb_endpoint"].as_i64()).unwrap_or(-1);
            let key=(bus,device);
            if let Some(cbw)=parse_usb_cbw(&p){
                cbw_count+=1;
                pending.insert(key,Pending{cbw:Some(cbw),data:Vec::new(),data_packets:0,first_packet:pn});
                continue
            }
            if let Some(cmd)=parse_uas_command(&p,pn,endpoint){
                uas_commands+=1;
                uas_pending.entry(key).or_default().push(UasPending{cmd:Some(cmd),data:Vec::new(),data_packets:0});
                continue
            }
            if let Some((tag,status))=parse_uas_sense(&p){
                uas_completions+=1;
                if let Some(queue)=uas_pending.get_mut(&key){
                    if let Some(idx)=queue.iter().position(|q|q.cmd.as_ref().map(|c|c.tag)==Some(tag)){
                        let pend=queue.remove(idx);
                        if let Some(cmd)=pend.cmd{
                            if let Some((op,lba,blocks))=scsi_rw_info(&cmd.cdb){
                                let bs=infer_usb_block_size(blocks,0,pend.data.len());
                                let take=pend.data.len().min(64*1024*1024);
                                if take>0{regions.entry(key).or_default().push((lba*bs,pend.data[..take].to_vec(),op.to_string()));}
                                operations.push(json!({"transport":"uas","tag":tag,"packet_no":cmd.packet_no,"sense_packet_no":pn,"status":status,"expected_bytes":blocks*bs,"captured_bytes":pend.data.len(),"data_packets":pend.data_packets,"complete":pend.data.len()as u64>=blocks*bs,"scsi_op":format!("0x{:02x}",cmd.cdb[0]),"operation":op,"lba":lba,"blocks":blocks,"block_size":bs,"byte_offset":lba*bs}));
                            }else{
                                operations.push(json!({"transport":"uas","tag":tag,"packet_no":cmd.packet_no,"sense_packet_no":pn,"status":status,"captured_bytes":pend.data.len(),"data_packets":pend.data_packets,"scsi_op":format!("0x{:02x}",cmd.cdb[0])}));
                            }
                        }
                        continue
                    }
                }
                continue
            }
            if let Some((tag,status))=parse_usb_csw(&p){
                csw_count+=1;
                if let Some(mut pend)=pending.remove(&key){
                    if let Some(cbw)=pend.cbw.take().filter(|c|c.tag==tag){
                        let expected=cbw.transfer_len as usize;
                        let complete=pend.data.len()>=expected;
                        if !complete{incomplete+=1}
                        let mut info=json!({"tag":tag,"packet_no":pend.first_packet,"csw_packet_no":pn,"status":status,"lun":cbw.lun,"expected_bytes":expected,"captured_bytes":pend.data.len(),"data_packets":pend.data_packets,"complete":complete,"scsi_op":format!("0x{:02x}",cbw.cdb[0])});
                        if let Some((op,lba,blocks))=scsi_rw_info(&cbw.cdb){
                            let bs=infer_usb_block_size(blocks,expected as u64,pend.data.len());
                            let take=expected.min(pend.data.len()).min(64*1024*1024);
                            if take>0{
                                regions.entry(key).or_default().push((lba*bs,pend.data[..take].to_vec(),op.to_string()));
                            }
                            info["operation"]=json!(op);info["lba"]=json!(lba);info["blocks"]=json!(blocks);info["block_size"]=json!(bs);info["byte_offset"]=json!(lba*bs);
                        }
                        operations.push(info);
                    }
                }
                continue
            }
            if p.is_empty(){continue}
            if let Some(queue)=uas_pending.get_mut(&key){
                let packet_in=endpoint>=0x80;
                let bulk_endpoint=endpoint>=0&&(endpoint&0x7f)!=0;
                let small_iu = p.len() <= 32 && matches!(p.first(), Some(1..=7));
                if let Some(pend)=if small_iu{None}else{queue.iter_mut().find(|q|{
                    let Some(cmd)=&q.cmd else{return false};
                    let op=scsi_rw_info(&cmd.cdb).map(|x|x.0).unwrap_or("");
                    endpoint!=cmd.endpoint&&bulk_endpoint&&((op.starts_with("read")&&packet_in)||(op.starts_with("write")&&!packet_in))
                })}{
                    // UAS bulk data streams carry no per-packet tag.  CTF captures overwhelmingly use
                    // one active tagged command per direction, so associate by device and direction.
                    if pend.data.len()<64*1024*1024{
                        pend.data.extend_from_slice(&p);
                        pend.data_packets+=1;
                        continue
                    }
                }
            }
            if let Some(pend)=pending.get_mut(&key){
                if let Some(cbw)=&pend.cbw{
                    let expect_in=cbw.flags&0x80!=0;
                    let packet_in=endpoint>=0x80;
                    if cbw.transfer_len>0&&(endpoint&0x7f)!=0&&expect_in==packet_in&&pend.data.len()<64*1024*1024{
                        pend.data.extend_from_slice(&p);
                        pend.data_packets+=1;
                    }
                }
            }
        }
        // Finalize capture-truncated commands that never received a CSW.
        for (key,mut pend) in pending{
            if let Some(cbw)=pend.cbw.take(){
                if !pend.data.is_empty(){
                    incomplete+=1;
                    let expected=cbw.transfer_len as usize;
                    let mut info=json!({"tag":cbw.tag,"packet_no":pend.first_packet,"status":"missing_csw","lun":cbw.lun,"expected_bytes":expected,"captured_bytes":pend.data.len(),"data_packets":pend.data_packets,"complete":false,"scsi_op":format!("0x{:02x}",cbw.cdb[0])});
                    if let Some((op,lba,blocks))=scsi_rw_info(&cbw.cdb){
                        let bs=infer_usb_block_size(blocks,expected as u64,pend.data.len());
                        let take=expected.min(pend.data.len()).min(64*1024*1024);
                        regions.entry(key).or_default().push((lba*bs,pend.data[..take].to_vec(),op.to_string()));
                        info["operation"]=json!(op);info["lba"]=json!(lba);info["blocks"]=json!(blocks);info["block_size"]=json!(bs);info["byte_offset"]=json!(lba*bs);
                    }
                    operations.push(info);
                }
            }
        }
        for (key,queue) in uas_pending{
            for pend in queue{
                if pend.data.is_empty(){continue}
                incomplete+=1;
                if let Some(cmd)=pend.cmd{
                    if let Some((op,lba,blocks))=scsi_rw_info(&cmd.cdb){
                        let bs=infer_usb_block_size(blocks,0,pend.data.len());
                        let take=pend.data.len().min(64*1024*1024);
                        regions.entry(key).or_default().push((lba*bs,pend.data[..take].to_vec(),op.to_string()));
                        operations.push(json!({"transport":"uas","tag":cmd.tag,"packet_no":cmd.packet_no,"status":"missing_sense","expected_bytes":blocks*bs,"captured_bytes":pend.data.len(),"data_packets":pend.data_packets,"complete":false,"scsi_op":format!("0x{:02x}",cmd.cdb[0]),"operation":op,"lba":lba,"blocks":blocks,"block_size":bs,"byte_offset":lba*bs}));
                    }
                }
            }
        }
        let mut images=Vec::new();let mut carved_files=Vec::new();let mut fat_files=Vec::new();
        for ((bus,device),parts) in regions{
            if parts.is_empty(){continue}
            let max_end=parts.iter().map(|(off,d,_)|off.saturating_add(d.len()as u64)).max().unwrap_or(0);
            if max_end==0||max_end>128*1024*1024{continue}
            let mut img=vec![0u8;max_end as usize];
            for (off,data,_) in &parts{
                let start=*off as usize;
                if start<img.len(){let end=(start+data.len()).min(img.len());img[start..end].copy_from_slice(&data[..end-start]);}
            }
            let meaningful=img.iter().any(|b|*b!=0);
            if !meaningful{continue}
            let imgname=format!("usb_mass_storage_bus{bus}_dev{device}.img");
            let artifact=db.store_file_artifact(session_id,"usb_mass_storage_image",&imgname,Some("application/octet-stream"),&img,json!({"bus":bus,"device":device,"regions":parts.len(),"bytes":img.len()})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
            images.push(json!({"bus":bus,"device":device,"bytes":img.len(),"regions":parts.len(),"artifact":artifact}));
            // FAT directory extraction: exposes filenames even when payload has no magic signature.
            let (ff,notes)=extract_fat_files(&img);
            for (name,data,size,deleted) in ff.into_iter().take(100){
                let clean=name.rsplit(['/', '\\']).next().unwrap_or("file").chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'-'){c}else{'_'}).take(100).collect::<String>();
                let outname=format!("usb_fat_bus{bus}_dev{device}_{clean}");
                let captured_size=data.len();
                let complete=captured_size as u64>=size;
                let artifact=db.store_file_artifact(session_id,"usb_fat_file",&outname,None,&data,json!({"bus":bus,"device":device,"name":name,"declared_size":size,"captured_size":captured_size,"complete":complete,"deleted":deleted})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
                fat_files.push(json!({"bus":bus,"device":device,"name":name,"size":size,"captured_size":captured_size,"complete":complete,"deleted":deleted,"filesystem":"fat","artifact":artifact}));
            }
            for note in notes.into_iter().take(20){fat_files.push(json!({"bus":bus,"device":device,"status_note":note}))}
            let (xf,xnotes)=extract_exfat_files(&img);
            for (name,data,size,deleted) in xf.into_iter().take(100){
                let clean=name.rsplit(['/', '\\']).next().unwrap_or("file").chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'-'){c}else{'_'}).take(100).collect::<String>();
                let outname=format!("usb_exfat_bus{bus}_dev{device}_{clean}");
                let captured_size=data.len();
                let complete=captured_size as u64>=size;
                let artifact=db.store_file_artifact(session_id,"usb_exfat_file",&outname,None,&data,json!({"bus":bus,"device":device,"name":name,"declared_size":size,"captured_size":captured_size,"complete":complete,"deleted":deleted})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
                fat_files.push(json!({"bus":bus,"device":device,"name":name,"size":size,"captured_size":captured_size,"complete":complete,"deleted":deleted,"filesystem":"exfat","artifact":artifact}));
            }
            for note in xnotes.into_iter().take(20){fat_files.push(json!({"bus":bus,"device":device,"status_note":note}))}
            let (ef,enotes)=extract_ext4_files(&img);
            for (name,data,size,deleted) in ef.into_iter().take(100){
                let clean=name.rsplit(['/', '\\']).next().unwrap_or("file").chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'-'){c}else{'_'}).take(100).collect::<String>();
                let outname=format!("usb_ext4_bus{bus}_dev{device}_{clean}");
                let captured_size=data.len();
                let complete=captured_size as u64>=size;
                let artifact=db.store_file_artifact(session_id,"usb_ext4_file",&outname,None,&data,json!({"bus":bus,"device":device,"name":name,"declared_size":size,"captured_size":captured_size,"complete":complete,"deleted":deleted})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
                fat_files.push(json!({"bus":bus,"device":device,"name":name,"size":size,"captured_size":captured_size,"complete":complete,"deleted":deleted,"filesystem":"ext4","artifact":artifact}));
            }
            for note in enotes.into_iter().take(20){fat_files.push(json!({"bus":bus,"device":device,"status_note":note}))}
            let (nf,nnotes)=extract_ntfs_files(&img);
            for (name,data,size,deleted) in nf.into_iter().take(100){
                let clean=name.rsplit(['/', '\\', ':']).next().unwrap_or("file").chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'-'){c}else{'_'}).take(100).collect::<String>();
                let outname=format!("usb_ntfs_bus{bus}_dev{device}_{clean}");
                let captured_size=data.len();
                let complete=captured_size as u64>=size;
                let artifact=db.store_file_artifact(session_id,"usb_ntfs_file",&outname,None,&data,json!({"bus":bus,"device":device,"name":name,"declared_size":size,"captured_size":captured_size,"complete":complete,"deleted":deleted})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
                fat_files.push(json!({"bus":bus,"device":device,"name":name,"size":size,"captured_size":captured_size,"complete":complete,"deleted":deleted,"filesystem":"ntfs","artifact":artifact}));
            }
            for note in nnotes.into_iter().take(20){fat_files.push(json!({"bus":bus,"device":device,"status_note":note}))}
            let (ifiles,inotes)=extract_iso9660_files(&img);
            for (name,data,size,deleted) in ifiles.into_iter().take(100){
                let clean=name.rsplit(['/', '\\', ':']).next().unwrap_or("file").chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'-'){c}else{'_'}).take(100).collect::<String>();
                let outname=format!("usb_iso_bus{bus}_dev{device}_{clean}");
                let captured_size=data.len();
                let complete=captured_size as u64>=size;
                let artifact=db.store_file_artifact(session_id,"usb_iso_file",&outname,None,&data,json!({"bus":bus,"device":device,"name":name,"declared_size":size,"captured_size":captured_size,"complete":complete,"deleted":deleted})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
                fat_files.push(json!({"bus":bus,"device":device,"name":name,"size":size,"captured_size":captured_size,"complete":complete,"deleted":deleted,"filesystem":"iso9660","artifact":artifact}));
            }
            for note in inotes.into_iter().take(20){fat_files.push(json!({"bus":bus,"device":device,"status_note":note}))}
            let (uf,unotes)=extract_udf_files(&img);
            for (name,data,size,deleted) in uf.into_iter().take(100){
                let clean=name.rsplit(['/', '\\', ':']).next().unwrap_or("file").chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'-'){c}else{'_'}).take(100).collect::<String>();
                let outname=format!("usb_udf_bus{bus}_dev{device}_{clean}");
                let captured_size=data.len();
                let complete=captured_size as u64>=size;
                let artifact=db.store_file_artifact(session_id,"usb_udf_file",&outname,None,&data,json!({"bus":bus,"device":device,"name":name,"declared_size":size,"captured_size":captured_size,"complete":complete,"deleted":deleted})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
                fat_files.push(json!({"bus":bus,"device":device,"name":name,"size":size,"captured_size":captured_size,"complete":complete,"deleted":deleted,"filesystem":"udf","artifact":artifact}));
            }
            for note in unotes.into_iter().take(20){fat_files.push(json!({"bus":bus,"device":device,"status_note":note}))}
            // Raw carving across the reconstructed sectors.  ZIP/PNG/JPEG/PDF endings are trimmed;
            // other formats remain useful as contiguous-prefix artifacts for the recursive decoder.
            let scan_limit=img.len().saturating_sub(4).min(16*1024*1024);
            let mut pos=0usize;let mut carved_count=0usize;
            while pos<scan_limit&&carved_count<24{
                if let Some((ext,mime))=usb_file_sig_at(&img,pos){
                    let (blob,complete)=crate::trim_file_end(ext,&img,pos);
                    if blob.len()>=16&&blob.len()<=64*1024*1024{
                        let outname=format!("usb_carved_bus{bus}_dev{device}_{pos:x}.{ext}");
                        let artifact=db.store_file_artifact(session_id,"usb_mass_storage_file",&outname,Some(mime),&blob,json!({"bus":bus,"device":device,"offset":pos,"complete":complete})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
                        carved_files.push(json!({"bus":bus,"device":device,"offset":pos,"type":ext,"size":blob.len(),"complete":complete,"artifact":artifact}));
                        carved_count+=1;
                        pos+=blob.len().max(4);
                        continue
                    }
                }
                pos+=1;
            }
        }
        Ok(result("usb_mass_storage",json!({"cbw_commands":cbw_count,"csw_responses":csw_count,"uas_commands":uas_commands,"uas_completions":uas_completions,"operations":operations.len(),"images":images.len(),"fat_files":fat_files.len(),"carved_files":carved_files.len(),"incomplete_operations":incomplete}),json!({"operations":operations.into_iter().take(300).collect::<Vec<_>>() ,"images":images,"fat_files":fat_files,"carved_files":carved_files,"note":"按 USB BOT CBW/CSW 或 UAS tag/sense 配对，READ/WRITE 6/10/12/16 根据 LBA 稀疏重组；解析 FAT12/16/32、exFAT、ext2/3/4、NTFS 目录/删除项/ADS 与 ISO9660/Joliet/Rock Ridge 与 UDF 文件，同时支持捕获截断时的不完整数据"})))
    }
}

pub fn remaining_analyzers()->Vec<Box<dyn PcapAnalyzer>>{
    let mut out:Vec<Box<dyn PcapAnalyzer>>=vec![
        Box::new(WiresharkAdapterAnalyzer),Box::new(HttpObjectsAnalyzer),Box::new(PortInventoryAnalyzer{id:"network_services",name:"网络服务",desc:"端口到服务映射和流量统计",include_control:false}),Box::new(PortInventoryAnalyzer{id:"network_facts",name:"网络设备取证",desc:"网络服务/设备角色线索统计",include_control:true}),Box::new(CrsAnalyzer),Box::new(ThreatIntelAnalyzer),Box::new(SuricataAdapterAnalyzer),
        Box::new(BluetoothAnalyzer{id:"bluetooth",name:"Bluetooth",le:false}),Box::new(BluetoothAnalyzer{id:"bluetooth_le",name:"Bluetooth LE",le:true}),
        Box::new(UsbMassStorageAnalyzer),Box::new(UsbAnalyzer{id:"usb_keyboard",name:"USB 键盘",keyboard:true}),Box::new(UsbAnalyzer{id:"usb_mouse",name:"USB 鼠标",keyboard:false}),Box::new(UsbAnalyzer{id:"usb_hid_reports",name:"USB HID 通用",keyboard:false}),Box::new(GamepadAnalyzer),
        Box::new(ProtocolCountAnalyzer{id:"lldp",name:"LLDP",group:AnalyzerGroup::Network,protocols:&["lldp","ethertype_0x88cc"],payload_needle:&[0x02,0x07],desc:"LLDP 邻居发现 TLV 统计"}),
        Box::new(ProtocolCountAnalyzer{id:"ospf",name:"OSPF 路由协议",group:AnalyzerGroup::Network,protocols:&["ip_proto_89"],payload_needle:&[],desc:"OSPF IP 协议号 89 统计"}),
        Box::new(ProtocolCountAnalyzer{id:"cdp",name:"CDP 思科发现协议",group:AnalyzerGroup::Network,protocols:&[],payload_needle:&[0xaa,0xaa,0x03,0x00,0x00,0x0c,0x20,0x00],desc:"CDP SNAP 帧统计"}),
        Box::new(TunnelAnalyzer),Box::new(ArchiveRecoveryAnalyzer),Box::new(IscsiAnalyzer),Box::new(SmbFileAnalyzer),Box::new(FtpDataAnalyzer),Box::new(IrcDccAnalyzer),Box::new(H2Analyzer),Box::new(NfsAnalyzer),
        Box::new(ProtocolCountAnalyzer{id:"video_streams",name:"视频流",group:AnalyzerGroup::Webapp,protocols:&[],payload_needle:&[0x47],desc:"MPEG-TS/H.264 视频流启发式检测"}),
        Box::new(ProtocolCountAnalyzer{id:"sim_card",name:"SIM / UICC",group:AnalyzerGroup::IcsIot,protocols:&[],payload_needle:&[0xa0,0xa4],desc:"SIM APDU 选择指令启发式检测"}),
    ];
    let specs:&[(&'static str,&'static str,AnalyzerGroup,&'static [u16],&'static [&'static str])]=&[
        ("network_control","路由控制面",AnalyzerGroup::Network,&[179,520],&[]),("kcp","KCP",AnalyzerGroup::Network,&[],&[]),("lan_naming","NBNS / LLMNR",AnalyzerGroup::Network,&[137,138,5355],&[]),("vpn","VPN",AnalyzerGroup::Network,&[1194,1701,1723,500,4500,51820],&[]),("tunnel_decap","Geneve / VXLAN",AnalyzerGroup::Network,&[4789,6081,4790],&[]),
    ];
    for (id,name,group,ports,keys) in specs{out.push(Box::new(PortTextAnalyzer{id,name,group:*group,ports,keywords:keys}))}
    let regex_specs:&[(&'static str,&'static str,AnalyzerGroup,&'static str,&'static str)]=&[
        ("private_protocols","私有协议",AnalyzerGroup::IcsIot,r"(?i)(magic|proto|custom|login|hello)","私有协议文本握手和自定义 magic 线索"),
        ("app_server_abuse","应用后台滥用",AnalyzerGroup::Attack,r"(?i)(/manager/html|/jmx-console|/actuator|/console\b|/jenkins|/solr/|/phpmyadmin)","Java/PHP/中间件管理后台和敏感端点访问"),
        ("cs_callback","CS Beacon 回调",AnalyzerGroup::Threat,r"(?i)(POST\s+/(?:submit\.php|pixel|visit|jquery)[^\r]*\r\n|content-type:\s*application/octet-stream)","Cobalt Strike 回调 POST 和二进制 body 线索"),
        ("modern_c2","现代 C2 框架",AnalyzerGroup::Threat,r"(?i)(sliver|mythic|brute\s*ratel|havoc|nighthawk|grunt|covenant)","现代 C2 框架字符串/默认指纹线索"),
        ("c2_sessions","C2 会话解析",AnalyzerGroup::Threat,r"(?i)(beacon|checkin|heartbeat|task|result|implant|agent_id)","C2 心跳、任务下发和 implant 文本线索"),
        ("cn_rat","国产远控",AnalyzerGroup::Threat,r"(?i)(gh0st|big5|plugx|quasar|njrat|nano core|winos|银狐)","国产远控/常见 RAT 字符串指纹"),
        ("vshell","vshell C2",AnalyzerGroup::Threat,r"(?i)(vshell|v-shell|/api/client/|x-agent-id)","vshell C2 默认接口和 agent 特征"),
        ("fake_smb_c2","伪 SMB C2",AnalyzerGroup::Threat,r"(?i)(SMB2|PIPE\\|IPC\$|NTLMSSP|MAILSLOT)","SMB 伪装/命名管道 C2 线索"),
        ("client_crypto","客户端加密",AnalyzerGroup::Threat,r"(?i)(AES\.encrypt|CryptoJS|BEGIN ENCRYPTED|rsa_encrypt|client_key|iv=)","客户端 JS/业务层加密参数和算法线索"),
        ("yinhu","银狐流量",AnalyzerGroup::Threat,r"(?i)(yinhu|silver fox|winos|valleyrat|x64\.dll|update\.dat)","银狐/WinOS/ValleyRAT 家族字符串和载荷文件线索"),
    ];
    for (id,name,group,pat,desc) in regex_specs{out.push(Box::new(RegexBytesAnalyzer{id,name,group:*group,pattern:pat,desc}))}
    out
}

fn extract_multipart_uploads(data:&[u8])->Vec<(String,String,Vec<u8>,String)>{
    let text=String::from_utf8_lossy(&data[..data.len().min(16384)]).to_string();
    let re=regex::Regex::new(r"(?i)content-type:\s*multipart/form-data\s*;\s*boundary=([^\s;\r\n]+)").unwrap();
    let mut out=Vec::new();
    for cap in re.captures_iter(&text){
        let boundary=cap[1].trim_matches('"').as_bytes().to_vec();
        let approx=text[..cap.get(0).unwrap().end()].len();
        let start=find_subslice(&data[approx.min(data.len())..],b"\r\n\r\n").map(|x|approx+x+4).unwrap_or(approx);
        let marker=[b"--".as_slice(),boundary.as_slice()].concat();
        let mut pos=start;
        while pos+marker.len()+4<data.len()&&out.len()<100{
            let part_start=match find_subslice(&data[pos..],&marker){Some(x)=>pos+x,None=>break};
            let mut cursor=part_start+marker.len();
            if cursor+2<=data.len()&&&data[cursor..cursor+2]==b"\r\n"{cursor+=2}
            if cursor+2<=data.len()&&&data[cursor..cursor+2]==b"--"{break}
            let head_end=match find_subslice(&data[cursor..],b"\r\n\r\n"){Some(x)=>cursor+x+4,None=>break};
            let head=String::from_utf8_lossy(&data[cursor..head_end]).to_string();
            let next=find_subslice(&data[head_end..],&[b"\r\n".as_slice(),marker.as_slice()].concat()).map(|x|head_end+x).unwrap_or(data.len());
            if next<=head_end{break}
            let body=data[head_end..next].to_vec();
            let name_re=regex::Regex::new(r#"(?i)filename\*?=(?:UTF-8'' )?"?([^";\r\n]+)"#).unwrap();
            let name=name_re.captures(&head).map(|c|c[1].trim().to_string()).unwrap_or_else(||format!("part_{}",out.len()+1));
            let mime=regex::Regex::new(r"(?im)^content-type:\s*([^\r\n;]+)").unwrap().captures(&head).map(|c|c[1].trim().to_string()).unwrap_or_else(||"application/octet-stream".into());
            let disposition=regex::Regex::new(r#"(?i)name="?([^";\r\n]+)"#).unwrap().captures(&head).map(|c|c[1].trim().to_string()).unwrap_or_default();
            out.push((name,mime,body,disposition));
            pos=next+2;
        }
    }
    out
}

fn decode_chunked_body(body:&[u8])->Option<Vec<u8>>{
    let mut pos=0usize;let mut out=Vec::new();
    loop{
        let line_end=find_subslice(&body[pos..],b"\r\n")?+pos;
        let line=std::str::from_utf8(&body[pos..line_end]).ok()?.trim();
        let size=usize::from_str_radix(line.split(';').next().unwrap_or("0"),16).ok()?;
        pos=line_end+2;
        if size==0{return Some(out)}
        if pos+size>body.len(){return None}
        out.extend_from_slice(&body[pos..pos+size]);pos+=size;
        if pos+2<=body.len()&&&body[pos..pos+2]==b"\r\n"{pos+=2}
    }
}

fn decode_http_transfer(headers:&str,body:&[u8])->(Vec<u8>,Vec<String>){
    let lower=headers.to_ascii_lowercase();let mut data=body.to_vec();let mut transforms=Vec::new();
    if lower.contains("transfer-encoding:")&&lower.contains("chunked"){
        if let Some(x)=decode_chunked_body(&data){data=x;transforms.push("chunked".into())}
    }
    if lower.contains("content-encoding:"){
        use std::io::Read;
        if lower.contains("gzip"){
            let mut d=flate2::read::GzDecoder::new(&data[..]);let mut out=Vec::new();if d.read_to_end(&mut out).is_ok(){data=out;transforms.push("gzip".into())}
        }else if lower.contains("deflate"){
            let mut d=flate2::read::ZlibDecoder::new(&data[..]);let mut out=Vec::new();if d.read_to_end(&mut out).is_ok(){data=out;transforms.push("deflate".into())}
        }
    }
    (data,transforms)
}

#[cfg(test)]
mod usb_mass_storage_tests {
    use super::*;

    fn test_cbw(write: bool) -> Vec<u8> {
        let mut cdb=[0u8;16];
        cdb[0]=if write{0x2a}else{0x28};
        cdb[7]=0;
        cdb[8]=2;
        let mut p=b"USBC".to_vec();
        p.extend_from_slice(&7u32.to_le_bytes());
        p.extend_from_slice(&1024u32.to_le_bytes());
        p.push(if write{0}else{0x80});
        p.push(0);
        p.push(10);
        p.extend_from_slice(&cdb);
        p
    }

    #[test]
    fn decodes_switch_pro_playcap_grid_edges() {
        fn report(b3:u8,b5:u8)->Vec<u8>{let mut p=vec![0u8;64];p[0]=0x30;p[3]=b3;p[5]=b5;p}
        let mut reports=Vec::new();let mut pn=1i64;
        let mut tap=|b3,b5,reports:&mut Vec<(i64,Vec<u8>)>,pn:&mut i64|{reports.push((*pn,report(b3,b5)));*pn+=1;reports.push((*pn,report(0,0)));*pn+=1};
        // Three right taps move to column 3; A selects grid row0/col3 = D.
        for _ in 0..3{tap(0,0x04,&mut reports,&mut pn)}
        tap(0x08,0,&mut reports,&mut pn);
        // Four down taps then A selects row4/col3 = r in the PlayCAP grid.
        for _ in 0..4{tap(0,0x01,&mut reports,&mut pn)}
        tap(0x08,0,&mut reports,&mut pn);
        let dec=decode_switch_pro_stream(&reports);
        assert_eq!(dec.sequence,"→→→A↓↓↓↓A");
        assert_eq!(dec.grid,"Dr");
        assert_eq!(dec.events.len(),9);
    }

    #[test]
    fn decodes_xbox_one_grid_edges() {
        fn report(b4:u8,b5:u8)->Vec<u8>{let mut p=vec![0u8;18];p[0]=0x20;p[4]=b4;p[5]=b5;p}
        let mut reports=Vec::new();let mut pn=1i64;
        let mut tap=|b4,b5,reports:&mut Vec<(i64,Vec<u8>)>,pn:&mut i64|{reports.push((*pn,report(b4,b5)));*pn+=1;reports.push((*pn,report(0,0)));*pn+=1};
        // Row 0 column 2 is uppercase C; moving down twice first reaches row2/column0 U.
        tap(0,0x08,&mut reports,&mut pn);tap(0,0x08,&mut reports,&mut pn);tap(0x10,0,&mut reports,&mut pn);
        assert_eq!(decode_xbox_one_stream(&reports).grid,"C");
        let mut reports2=Vec::new();let mut pn=1i64;
        for _ in 0..2{tap(0,0x02,&mut reports2,&mut pn)}
        tap(0x10,0,&mut reports2,&mut pn);
        assert_eq!(decode_xbox_one_stream(&reports2).grid,"U");
    }

    #[test]
    fn parses_bot_cbw_and_scsi_write10() {
        let cbw=parse_usb_cbw(&test_cbw(true)).unwrap();
        assert_eq!(cbw.tag,7);
        assert_eq!(cbw.transfer_len,1024);
        let (op,lba,blocks)=scsi_rw_info(&cbw.cdb).unwrap();
        assert_eq!((op,lba,blocks),("write10",0,2));
    }

    #[test]
    fn parses_uas_command_and_sense() {
        let mut cdb=[0u8;16];cdb[0]=0x28;cdb[8]=1;
        let mut p=vec![1,0,0,9,0,0,0,0];
        p.extend_from_slice(&[0;8]);
        p.extend_from_slice(&cdb);
        let cmd=parse_uas_command(&p,1,2).unwrap();
        assert_eq!(cmd.tag,9);
        assert_eq!(scsi_rw_info(&cmd.cdb).unwrap().0,"read10");
        assert_eq!(parse_uas_sense(&[3,0,0,9,0,14,0,0]),Some((9,0)));
    }

    fn simple_fat_image(total_sectors: usize) -> Vec<u8> {
        let mut img=vec![0u8;total_sectors*512];
        img[0..3].copy_from_slice(&[0xeb,0x3c,0x90]);
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13]=1;
        img[14..16].copy_from_slice(&1u16.to_le_bytes());
        img[16]=1;
        img[17..19].copy_from_slice(&16u16.to_le_bytes());
        if total_sectors<65536{img[19..21].copy_from_slice(&(total_sectors as u16).to_le_bytes())}else{img[32..36].copy_from_slice(&(total_sectors as u32).to_le_bytes())}
        img[21]=0xf8;
        img[22..24].copy_from_slice(&1u16.to_le_bytes());
        img[510]=0x55;img[511]=0xaa;
        img[512..518].copy_from_slice(&[0xf8,0xff,0xff,0xff,0xff,0xff]);
        img[1024..1035].copy_from_slice(b"FLAG    TXT");
        img[1024+11]=0x20;
        img[1024+26..1024+28].copy_from_slice(&2u16.to_le_bytes());
        img[1024+28..1024+32].copy_from_slice(&4u32.to_le_bytes());
        img[1536..1540].copy_from_slice(b"test");
        img
    }

    #[test]
    fn extracts_simple_fat12_file() {
        let img=simple_fat_image(64);
        let (files,notes)=extract_fat_files(&img);
        assert!(notes.is_empty());
        assert_eq!(files.len(),1);
        assert_eq!(files[0].0,"FLAG.TXT");
        assert_eq!(&files[0].1,b"test");
    }

    #[test]
    fn extracts_simple_fat16_file() {
        let img=simple_fat_image(4200);
        let (files,notes)=extract_fat_files(&img);
        assert!(notes.is_empty());
        assert_eq!(files.len(),1);
        assert_eq!(files[0].0,"FLAG.TXT");
        assert_eq!(&files[0].1,b"test");
    }

    #[test]
    fn follows_mbr_partition_to_fat_volume() {
        let volume=simple_fat_image(64);
        let mut disk=vec![0u8;2048*512+volume.len()];
        disk[446+4]=0x0e;
        disk[446+8..446+12].copy_from_slice(&2048u32.to_le_bytes());
        disk[446+12..446+16].copy_from_slice(&64u32.to_le_bytes());
        disk[510]=0x55;disk[511]=0xaa;
        disk[2048*512..].copy_from_slice(&volume);
        let (files,notes)=extract_fat_files(&disk);
        assert!(notes.is_empty());
        assert_eq!(files.len(),1);
        assert_eq!(&files[0].1,b"test");
    }
    fn put_exfat_file_entry(dir:&mut [u8],pos:usize,name:&str,attr:u16,flags:u8,cluster:u32,data_len:u64){
        let units=name.encode_utf16().collect::<Vec<_>>();
        let name_entries=(units.len()+14)/15;
        dir[pos]=0x85;
        dir[pos+1]=(1+name_entries) as u8;
        dir[pos+4..pos+6].copy_from_slice(&attr.to_le_bytes());
        let stream=pos+32;
        dir[stream]=0xc0;
        dir[stream+1]=flags;
        dir[stream+3]=units.len() as u8;
        dir[stream+8..stream+16].copy_from_slice(&data_len.to_le_bytes());
        dir[stream+20..stream+24].copy_from_slice(&cluster.to_le_bytes());
        dir[stream+24..stream+32].copy_from_slice(&data_len.to_le_bytes());
        for entry_idx in 0..name_entries{
            let fname=pos+64+entry_idx*32;
            dir[fname]=0xc1;
            for (i,u) in units.iter().skip(entry_idx*15).take(15).enumerate(){
                dir[fname+2+i*2..fname+4+i*2].copy_from_slice(&u.to_le_bytes());
            }
        }
    }

    fn simple_exfat_image()->Vec<u8>{
        let mut img=vec![0u8;16*512];
        img[0..3].copy_from_slice(&[0xeb,0x76,0x90]);
        img[3..11].copy_from_slice(b"EXFAT   ");
        img[80..84].copy_from_slice(&1u32.to_le_bytes());
        img[84..88].copy_from_slice(&1u32.to_le_bytes());
        img[88..92].copy_from_slice(&4u32.to_le_bytes());
        img[92..96].copy_from_slice(&8u32.to_le_bytes());
        img[96..100].copy_from_slice(&2u32.to_le_bytes());
        img[108]=9;
        img[109]=0;
        img[110]=1;
        img[510]=0x55;img[511]=0xaa;
        for cl in [2u32,3,4]{img[512+cl as usize*4..516+cl as usize*4].copy_from_slice(&0xffffffffu32.to_le_bytes())}
        img[512+5*4..516+5*4].copy_from_slice(&6u32.to_le_bytes());
        img[512+6*4..516+6*4].copy_from_slice(&0xffffffffu32.to_le_bytes());
        img[512+7*4..516+7*4].copy_from_slice(&0xffffffffu32.to_le_bytes());
        img[512+8*4..516+8*4].copy_from_slice(&0xffffffffu32.to_le_bytes());
        let root=2048;
        put_exfat_file_entry(&mut img[root..root+512],0,"flag.txt",0x20,3,3,14);
        put_exfat_file_entry(&mut img[root..root+512],96,"dir",0x10,3,4,512);
        img[2560..2574].copy_from_slice(b"flag{exfat_ok}");
        let dir=3072;
        put_exfat_file_entry(&mut img[dir..dir+512],0,"inner.bin",0x20,1,5,600);
        put_exfat_file_entry(&mut img[dir..dir+512],96,"very_long_flag_file_name.txt",0x20,3,7,24);
        put_exfat_file_entry(&mut img[dir..dir+512],224,"flag😀name超出十五个字符.txt",0x20,3,8,21);
        img[4608..4632].copy_from_slice(b"flag{long_exfat_name_ok}");
        img[5120..5141].copy_from_slice(b"flag{unicode_name_ok}");
        img[3584..4096].copy_from_slice(&vec![b'a';512]);
        img[4096..4184].copy_from_slice(&vec![b'b';88]);
        img
    }

    #[test]
    fn extracts_exfat_contiguous_and_chain_files() {
        let img=simple_exfat_image();
        let (files,_notes)=extract_exfat_files(&img);
        assert_eq!(files.len(),4);
        assert!(files.iter().any(|(n,d,_,_)|n=="flag.txt"&&d==b"flag{exfat_ok}"));
        assert!(files.iter().any(|(n,d,_,_)|n=="dir/very_long_flag_file_name.txt"&&d==b"flag{long_exfat_name_ok}"));
        assert!(files.iter().any(|(n,d,_,_)|n=="dir/flag😀name超出十五个字符.txt"&&d==b"flag{unicode_name_ok}"));
        let inner=files.iter().find(|(n,_,_,_)|n=="dir/inner.bin").expect("inner file");
        assert_eq!(inner.1.len(),600);
        assert!(inner.1[..512].iter().all(|b|*b==b'a'));
        assert!(inner.1[512..].iter().all(|b|*b==b'b'));
    }

    #[test]
    fn follows_mbr_partition_to_exfat_volume() {
        let volume=simple_exfat_image();
        let mut disk=vec![0u8;2048*512+volume.len()];
        disk[446+4]=0x07;
        disk[446+8..446+12].copy_from_slice(&2048u32.to_le_bytes());
        disk[446+12..446+16].copy_from_slice(&16u32.to_le_bytes());
        disk[510]=0x55;disk[511]=0xaa;
        disk[2048*512..].copy_from_slice(&volume);
        let (files,_notes)=extract_exfat_files(&disk);
        assert!(files.iter().any(|(n,d,_,_)|n=="flag.txt"&&d==b"flag{exfat_ok}"));
    }


    #[test]
    fn extracts_deleted_exfat_entry_when_set_survives() {
        let mut img=simple_exfat_image();
        let base=3072+96;
        for off in [base,base+32,base+64,base+96]{img[off]&=0x7f}
        let (files,_notes)=extract_exfat_files(&img);
        let deleted=files.iter().find(|(n,_,_,_)|n=="dir/very_long_flag_file_name.txt").expect("deleted file");
        assert!(deleted.3);
        assert_eq!(&deleted.1,b"flag{long_exfat_name_ok}");
    }

    fn ext4_fixture()->Vec<u8>{
        use std::io::Read;
        let mut d=flate2::read::GzDecoder::new(&include_bytes!("../testdata/ext4_flag.img.gz")[..]);
        let mut out=Vec::new();d.read_to_end(&mut out).unwrap();out
    }

    fn ntfs_fixture()->Vec<u8>{
        use std::io::Read;
        let mut d=flate2::read::GzDecoder::new(&include_bytes!("../testdata/ntfs_flag_ads.img.gz")[..]);
        let mut out=Vec::new();d.read_to_end(&mut out).unwrap();out
    }

    fn iso_fixture()->Vec<u8>{
        use std::io::Read;
        let mut d=flate2::read::GzDecoder::new(&include_bytes!("../testdata/iso9660_flag.iso.gz")[..]);
        let mut out=Vec::new();d.read_to_end(&mut out).unwrap();out
    }

    #[test]
    fn extracts_iso9660_joliet_and_rockridge_files() {
        let img=iso_fixture();
        assert_eq!(&img[32769..32774],b"CD001");
        let (files,notes)=extract_iso9660_files(&img);
        assert!(notes.iter().any(|x|x["status"]=="iso9660_mounted"),"{notes:?}");
        assert!(files.iter().any(|(n,d,_,_)|(n=="flag.txt"||n=="FLAG.TXT")&&d==b"flag{iso9660_ok}\n"),"files {:?}",files.iter().map(|x|x.0.clone()).collect::<Vec<_>>());
        let inner=files.iter().find(|(n,_,_,_)|n=="sub/inner.bin"||n=="SUB/INNER.BIN").unwrap_or_else(||panic!("missing inner: {:?}",files.iter().map(|x|x.0.clone()).collect::<Vec<_>>()));
        assert_eq!(inner.1.len(),768);
        assert_eq!(&inner.1[..16],&(0u8..16).collect::<Vec<_>>()[..]);
    }

    #[test]
    fn extracts_ext4_files_from_real_mkfs_image() {
        let img=ext4_fixture();
        let (files,notes)=extract_ext4_files(&img);
        assert!(notes.iter().any(|n|n["status"]=="ext4_mounted"),"{notes:?}");
        assert!(files.iter().any(|(n,d,_,_)|n=="flag.txt"&&d==b"flag{ext4_ok}\n"),"{files:?}");
        let inner=files.iter().find(|(n,_,_,_)|n=="sub/inner.bin").expect("inner.bin");
        assert_eq!(inner.1.len(),768);
        assert_eq!(inner.1[..16],(0u8..16).collect::<Vec<_>>()[..]);
    }

    fn udf_fixture()->Vec<u8>{
        use std::io::Read;
        let mut d=flate2::read::GzDecoder::new(&include_bytes!("../testdata/udf_flag.iso.gz")[..]);
        let mut out=Vec::new();d.read_to_end(&mut out).unwrap();out
    }

    #[test]
    fn extracts_udf_files_from_physical_partition_image() {
        let img=udf_fixture();
        assert!(is_udf_image(&img));
        let (files,notes)=extract_udf_files(&img);
        assert!(notes.iter().any(|x|x["status"]=="udf_mounted"),"{notes:?}");
        assert!(files.iter().any(|(n,d,_,_)|n=="flag.txt"&&d==b"flag{iso9660_ok}\n"),"files {:?}",files.iter().map(|x|x.0.clone()).collect::<Vec<_>>());
        let inner=files.iter().find(|(n,_,_,_)|n=="sub/inner.bin").unwrap_or_else(||panic!("missing inner: {:?}",files.iter().map(|x|x.0.clone()).collect::<Vec<_>>()));
        assert_eq!(inner.1.len(),768);
        assert_eq!(&inner.1[..16],&(0u8..16).collect::<Vec<_>>()[..]);
    }

    #[test]
    fn extracts_plain_and_rockridge_iso_names() {
        use std::io::Read;
        let mut d=flate2::read::GzDecoder::new(&include_bytes!("../testdata/iso9660_plain.iso.gz")[..]);
        let mut plain=Vec::new();d.read_to_end(&mut plain).unwrap();
        let (files,_)=extract_iso9660_files(&plain);
        assert!(files.iter().any(|(n,d,_,_)|n=="FLAG.TXT"&&d==b"flag{iso9660_ok}\n"),"plain {:?}",files.iter().map(|x|x.0.clone()).collect::<Vec<_>>());
        let mut d=flate2::read::GzDecoder::new(&include_bytes!("../testdata/iso9660_rr.iso.gz")[..]);
        let mut rr=Vec::new();d.read_to_end(&mut rr).unwrap();
        let (files,_)=extract_iso9660_files(&rr);
        assert!(files.iter().any(|(n,d,_,_)|n=="lower-flag-name.txt"&&d==b"flag{iso9660_ok}\n"),"rr {:?}",files.iter().map(|x|x.0.clone()).collect::<Vec<_>>());
    }

    #[test]
    fn infers_mouse_layouts_and_renders_trace_image() {
        let boot_reports=(0..40).map(|i|(i as i64,vec![1u8,4,3,0])).collect::<Vec<_>>();
        let boot_layouts=mouse_stream_interpretations(&boot_reports);
        assert!(boot_layouts.iter().any(|x|x.0=="boot"));
        let boot_pos=boot_layouts.iter().position(|x|x.0=="boot").unwrap();
        let rid_reports=(0..40).map(|i|(i as i64,vec![2u8,1,4,3])).collect::<Vec<_>>();
        let rid_layouts=mouse_stream_interpretations(&rid_reports);
        assert_eq!(rid_layouts.len(),1);
        assert_eq!(rid_layouts[0].0,"report_id");
        let (png,w,h,ink)=render_mouse_trace(&boot_layouts[boot_pos].1,MouseTraceMode::Pen,false).expect("trace png");
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(w>=16&&h>=12&&ink>=24);
        let img=image::load_from_memory(&png).expect("png").to_luma8();
        assert!(img.as_raw().iter().any(|x|*x==0));
    }

    #[test]
    fn infers_wide_and_absolute_mouse_layouts() {
        let wide_reports=(0..12).map(|i|(i as i64,vec![1u8,0x2c,0x01,0x38,0xff])).collect::<Vec<_>>();
        let wide_layouts=mouse_stream_interpretations(&wide_reports);
        let wide=wide_layouts.iter().find(|x|x.0=="wide_i16").expect("wide layout");
        assert!(wide.1.iter().any(|e|e.dx==300&&e.dy==-200));

        let positions=[(100,100),(110,100),(110,120),(130,120),(130,100),(100,100),(110,100),(110,120),(130,120),(130,100)];
        let abs_reports=positions.iter().enumerate().map(|(i,(x,y))|(i as i64,vec![1u8,*x as u8,0,(*y as u16).to_le_bytes()[0],(*y as u16).to_le_bytes()[1]])).collect::<Vec<_>>();
        let abs_layouts=mouse_stream_interpretations(&abs_reports);
        let abs=abs_layouts.iter().find(|x|x.0=="absolute_u16").expect("absolute layout");
        assert!(abs.1.iter().any(|e|e.dx==10&&e.dy==0));
        assert!(abs.1.iter().any(|e|e.dx==0&&e.dy==20));
        let (png,_w,_h,ink)=render_mouse_trace(&abs.1,MouseTraceMode::Pen,false).expect("absolute png");
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n")&&ink>=24);

        let rid_abs_reports=positions.iter().enumerate().map(|(i,(x,y))|(i as i64,vec![2u8,1,*x as u8,0,(*y as u16).to_le_bytes()[0],(*y as u16).to_le_bytes()[1]])).collect::<Vec<_>>();
        let rid_abs_layouts=mouse_stream_interpretations(&rid_abs_reports);
        assert!(rid_abs_layouts.iter().any(|x|x.0=="report_id_absolute_u16"));
    }

    #[test]
    fn extracts_ntfs_files_and_ads_from_real_mkntfs_image() {
        let img=ntfs_fixture();
        assert_eq!(&img[3..11],b"NTFS    ");
        let (files,notes)=extract_ntfs_files(&img);
        assert!(notes.iter().any(|x|x["status"]=="ntfs_mounted"),"{notes:?}");
        assert!(files.iter().any(|(n,d,_,_)|n=="flag.txt"&&d==b"flag{ntfs_ok}\n"),"files {:?}",files.iter().map(|x|x.0.clone()).collect::<Vec<_>>());
        let ads=files.iter().find(|(n,_,_,_)|n=="flag.txt:secret").unwrap_or_else(||panic!("missing ADS: {:?}",files.iter().map(|x|x.0.clone()).collect::<Vec<_>>()));
        assert_eq!(ads.1.len(),768);
        assert_eq!(&ads.1[..16],&(0u8..16).collect::<Vec<_>>()[..]);
    }

    #[test]
    fn follows_mbr_and_gpt_to_ntfs_volume() {
        let volume=ntfs_fixture();
        for gpt in [false,true]{
            let mut disk=vec![0u8;2048*512+volume.len()];
            disk[510]=0x55;disk[511]=0xaa;
            if gpt{
                disk[512..520].copy_from_slice(b"EFI PART");
                disk[512+72..512+80].copy_from_slice(&2u64.to_le_bytes());
                disk[512+80..512+84].copy_from_slice(&1u32.to_le_bytes());
                disk[512+84..512+88].copy_from_slice(&128u32.to_le_bytes());
                let ent=1024;
                disk[ent..ent+16].copy_from_slice(&[1u8;16]);
                disk[ent+32..ent+40].copy_from_slice(&2048u64.to_le_bytes());
                disk[ent+40..ent+48].copy_from_slice(&(2048u64+volume.len()as u64/512).to_le_bytes());
            }else{
                disk[446+4]=0x07;
                disk[446+8..446+12].copy_from_slice(&2048u32.to_le_bytes());
                disk[446+12..446+16].copy_from_slice(&(volume.len()as u32/512).to_le_bytes());
            }
            disk[2048*512..].copy_from_slice(&volume);
            let (files,_notes)=extract_ntfs_files(&disk);
            assert!(files.iter().any(|(n,d,_,_)|n=="flag.txt"&&d==b"flag{ntfs_ok}\n"),"gpt {gpt} files {:?}",files.iter().map(|x|x.0.clone()).collect::<Vec<_>>());
            assert!(files.iter().any(|(n,d,_,_)|n=="flag.txt:secret"&&d.len()==768));
        }
    }

    #[test]
    fn follows_mbr_and_gpt_to_ext4_volume() {
        let volume=ext4_fixture();
        for gpt in [false,true]{
            let mut disk=vec![0u8;2048*512+volume.len()];
            disk[510]=0x55;disk[511]=0xaa;
            if gpt{
                disk[512..520].copy_from_slice(b"EFI PART");
                disk[512+72..512+80].copy_from_slice(&2u64.to_le_bytes());
                disk[512+80..512+84].copy_from_slice(&1u32.to_le_bytes());
                disk[512+84..512+88].copy_from_slice(&128u32.to_le_bytes());
                let ent=1024;
                disk[ent..ent+16].copy_from_slice(&[0xaf,0x3d,0xc6,0x0f,0x83,0x84,0x72,0x47,0x8e,0x79,0x3d,0x69,0xd8,0x47,0x7d,0xe4]);
                disk[ent+32..ent+40].copy_from_slice(&2048u64.to_le_bytes());
                disk[ent+40..ent+48].copy_from_slice(&(2048u64+volume.len()as u64/512).to_le_bytes());
            }else{
                disk[446+4]=0x83;
                disk[446+8..446+12].copy_from_slice(&2048u32.to_le_bytes());
                disk[446+12..446+16].copy_from_slice(&(volume.len()as u32/512).to_le_bytes());
            }
            disk[2048*512..].copy_from_slice(&volume);
            let (files,_notes)=extract_ext4_files(&disk);
            assert!(files.iter().any(|(n,d,_,_)|n=="flag.txt"&&d==b"flag{ext4_ok}\n"),"gpt {gpt} {files:?}");
        }
    }

}
