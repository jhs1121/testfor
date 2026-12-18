use ls_core::{AnalyzerGroup, AnalyzerMeta, ModuleResult, Result};
use ls_db::SessionDb;
use serde_json::json;
use crate::{lossy_preview,result,PcapAnalyzer};

pub struct PortTextAnalyzer {
    pub id: &'static str,
    pub name: &'static str,
    pub group: AnalyzerGroup,
    pub ports: &'static [u16],
    pub keywords: &'static [&'static str],
}

impl PcapAnalyzer for PortTextAnalyzer {
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta { id:self.id,name:self.name,group:self.group,description:"端口/协议文本特征分析",default_enabled:true,heavy:false } }
    fn analyze(&self, db: &SessionDb, session_id: &str) -> Result<ModuleResult> {
        let streams = db.list_streams(session_id)?;
        let mut sessions = Vec::new();
        if let Some(arr)=streams.as_array(){
            for s in arr {
                let pa=s["port_a"].as_i64().unwrap_or(-1) as i32;
                let pb=s["port_b"].as_i64().unwrap_or(-1) as i32;
                let port_match=self.ports.iter().any(|p|pa==*p as i32||pb==*p as i32);
                let sid=s["stream_id"].as_i64().unwrap_or(0);
                let chunks=db.stream_payloads(session_id,sid)?;
                let mut data=Vec::new();
                for (_,p) in chunks.iter() { data.extend_from_slice(p); if data.len()>65536{break} }
                let text=lossy_preview(&data,65536);
                let kw_match=self.keywords.iter().any(|k|!k.is_empty()&&text.to_ascii_lowercase().contains(&k.to_ascii_lowercase()));
                // keyword match can rescue nonstandard-port deployments; skip only when neither hits
                if !port_match&&!kw_match{continue}
                if port_match || kw_match {
                    let lines:Vec<String>=text.lines().take(120).map(|x|x.chars().take(500).collect()).collect();
                    sessions.push(json!({"stream_id":sid,"endpoint_a":s["endpoint_a"],"port_a":s["port_a"],"endpoint_b":s["endpoint_b"],"port_b":s["port_b"],"lines":lines,"preview":lossy_preview(&data,1024)}));
                }
            }
        }
        Ok(result(self.id,json!({"sessions":sessions.len()}),json!({"sessions":sessions})))
    }
}


pub struct SmtpAnalyzer;
impl PcapAnalyzer for SmtpAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"smtp",name:"SMTP",group:AnalyzerGroup::Remote,description:"SMTP 命令解析和 DATA 邮件 MIME 提取",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;let mut sessions=Vec::new();let mut artifacts=Vec::new();
        if let Some(arr)=streams.as_array(){for st in arr{
            let port_a=st["port_a"].as_i64().unwrap_or(0);let port_b=st["port_b"].as_i64().unwrap_or(0);if ![25,465,587].contains(&(port_a as u16))&&![25,465,587].contains(&(port_b as u16)){continue}
            let sid=st["stream_id"].as_i64().unwrap_or(0);let chunks=db.stream_events(session_id,sid)?;let mut data=Vec::new();for (_,p) in chunks.iter(){data.extend_from_slice(p)}
            let text=String::from_utf8_lossy(&data).to_string();let lines=text.lines().filter(|l|l.to_ascii_uppercase().starts_with("MAIL FROM")||l.to_ascii_uppercase().starts_with("RCPT TO")||l.to_ascii_uppercase().starts_with("DATA")||l.to_ascii_uppercase().starts_with("AUTH")).map(|x|x.chars().take(300).collect::<String>()).collect::<Vec<_>>();
            let lower=text.to_ascii_uppercase();let mut mails=Vec::new();let mut search=0usize;
            while let Some(pos)=lower[search..].find("DATA").map(|x|x+search){
                let line_end=text[pos..].find("\r\n").map(|x|pos+x+2).unwrap_or(pos+4);
                if let Some(endrel)=text[line_end..].find("\r\n.\r\n"){
                    let end=line_end+endrel;let mail=text[line_end..end].as_bytes().to_vec();
                    if mail.len()>20{
                        let name=format!("smtp_{}_{}.eml",sid,mails.len()+1);
                        if let Ok(a)=db.store_file_artifact(session_id,"mail",&name,Some("message/rfc822"),&mail,json!({"stream_id":sid})){mails.push(a.clone());artifacts.push(a)}
                    }
                    search=end+5;
                }else{search=pos+4}
            }
            sessions.push(json!({"stream_id":sid,"commands":lines,"mail_artifacts":mails,"preview":lossy_preview(&data,1024)}))
        }}
        Ok(result("smtp",json!({"sessions":sessions.len(),"mail_artifacts":artifacts.len()}),json!({"sessions":sessions,"artifacts":artifacts})))
    }
}


fn crlf()->String{String::from_utf8(vec![13u8,10u8]).unwrap()}
fn crlfdot()->String{String::from_utf8(vec![13u8,10u8,46,13u8,10u8]).unwrap()}
fn dcrlf()->String{String::from_utf8(vec![13u8,10u8,13u8,10u8]).unwrap()}
pub struct Pop3Analyzer;
impl PcapAnalyzer for Pop3Analyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"pop3_mail",name:"POP3 邮件提取",group:AnalyzerGroup::Remote,description:"POP3 RETR 响应完整邮件 MIME 提取落盘",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;let mut sessions=Vec::new();let mut saved=0usize;
        if let Some(arr)=streams.as_array(){for st in arr{
            let port_a=st["port_a"].as_i64().unwrap_or(0);let port_b=st["port_b"].as_i64().unwrap_or(0);
            if ![110,995].contains(&(port_a as u16))&&![110,995].contains(&(port_b as u16)){continue}
            let sid=st["stream_id"].as_i64().unwrap_or(0);
            let chunks=db.stream_events(session_id,sid)?;
            let mut server=Vec::new();let mut creds=Vec::new();
            for (d,p) in chunks.iter(){
                if *d==1{server.extend_from_slice(p)}
                // creds from client side
                let text=String::from_utf8_lossy(p);
                for line in text.lines(){
                    let up=line.to_ascii_uppercase();
                    if up.starts_with("USER ")||up.starts_with("PASS "){creds.push(line.trim().chars().take(120).collect::<String>())}
                }
            }
            let text=String::from_utf8_lossy(&server).to_string();
            let mut mails=Vec::new();
            // RETR response extraction
            let mut search=0usize;
            let upper=text.to_ascii_uppercase();
            while let Some(pos)=upper[search..].find("+OK").map(|x|x+search){
                let line_end=text[pos..].find(&crlf()).map(|x|pos+x+2).unwrap_or(pos+3);
                // heuristic: mail data starts with headers like From/To/Subject/Date/Content-Type within next 200 bytes
                let window=&text[line_end..(line_end+400).min(text.len())];
                let looks_mime=window.contains("From:")||window.contains("Subject:")||window.contains("Content-Type:")||window.contains("Date:");
                if looks_mime{
                    if let Some(endrel)=text[line_end..].find(&crlfdot()){
                        let end=line_end+endrel;
                        let mail=text[line_end..end].as_bytes().to_vec();
                        if mail.len()>30{
                            let name=format!("pop3_{}_{}.eml",sid,mails.len()+1);
                            if let Ok(a)=db.store_file_artifact(session_id,"mail",&name,Some("message/rfc822"),&mail,serde_json::json!({"stream_id":sid})){saved+=1;mails.push(a.get("name").cloned().unwrap_or(serde_json::json!(name)))}
                        }
                        search=end+5;continue;
                    }
                }
                search=pos+3;
            }
            if !creds.is_empty()||!mails.is_empty(){
                sessions.push(json!({"stream_id":sid,"creds":creds,"mail_artifacts":mails}))
            }
        }}
        Ok(result("pop3_mail",json!({"sessions":sessions.len(),"mails":saved}),json!({"sessions":sessions,"mails_saved":saved})))
    }
}

pub struct ImapAnalyzer;
impl PcapAnalyzer for ImapAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"imap_mail",name:"IMAP 邮件提取",group:AnalyzerGroup::Remote,description:"IMAP FETCH 响应 MIME 块提取落盘",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;let mut sessions=Vec::new();let mut saved=0usize;
        if let Some(arr)=streams.as_array(){for st in arr{
            let port_a=st["port_a"].as_i64().unwrap_or(0);let port_b=st["port_b"].as_i64().unwrap_or(0);
            if ![143,993].contains(&(port_a as u16))&&![143,993].contains(&(port_b as u16)){continue}
            let sid=st["stream_id"].as_i64().unwrap_or(0);
            let chunks=db.stream_events(session_id,sid)?;
            let mut server=Vec::new();
            for (d,p) in chunks.iter(){if *d==1{server.extend_from_slice(p)}}
            let text=String::from_utf8_lossy(&server).to_string();
            let mut mails=Vec::new();
            // carve mime blocks: find "Content-Type:" anchored segments bounded reasonably
            let mut search=0usize;
            while let Some(pos)=text[search..].find("Content-Type:").map(|x|x+search){
                // backtrack to start of headers (blank line boundaries)
                let start=text[..pos].rfind(&dcrlf()).map(|x|x+4).unwrap_or(pos);
                let window_start=if pos-start>400{pos}else{start};
                let end=text[pos..].find(&dcrlf()).map(|x|pos+x+4).unwrap_or((pos+4000).min(text.len()));
                let seg=text[window_start..end.min(text.len())].as_bytes().to_vec();
                if seg.len()>60{
                    let name=format!("imap_{}_{}.eml",sid,mails.len()+1);
                    if let Ok(a)=db.store_file_artifact(session_id,"mail",&name,Some("message/rfc822"),&seg,serde_json::json!({"stream_id":sid,"partial":true})){saved+=1;mails.push(a.get("name").cloned().unwrap_or(serde_json::json!(name)))}
                }
                search=end.max(pos+13);
                if mails.len()>=8{break}
            }
            if !mails.is_empty(){sessions.push(json!({"stream_id":sid,"mail_artifacts":mails}))}
        }}
        Ok(result("imap_mail",json!({"sessions":sessions.len(),"mails":saved}),json!({"sessions":sessions,"mails_saved":saved})))
    }
}

pub struct TlsAnalyzer;
impl PcapAnalyzer for TlsAnalyzer {
    fn meta(&self) -> AnalyzerMeta { AnalyzerMeta{id:"tls",name:"TLS",group:AnalyzerGroup::Threat,description:"TLS ClientHello、SNI、版本和加密流统计",default_enabled:true,heavy:false} }
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;let mut sessions=Vec::new();
        if let Some(arr)=streams.as_array(){
            for s in arr{
                let sid=s["stream_id"].as_i64().unwrap_or(0);let chunks=db.stream_payloads(session_id,sid)?;
                let mut client=Vec::new();let mut server=Vec::new();
                for (d,p) in chunks.iter(){if *d==0{client.extend_from_slice(p)}else{server.extend_from_slice(p)}}
                let sni=parse_tls_sni(&client);
                let tls_like=(client.len()>5&&client[0]==0x16&&client[1]==3)||(server.len()>5&&server[0]==0x16&&server[1]==3);
                let port_tls=[443,8443,9443].iter().any(|p|s["port_a"].as_i64()==Some(*p)||s["port_b"].as_i64()==Some(*p));
                if sni.is_some()||tls_like||port_tls{
                    sessions.push(json!({"stream_id":sid,"sni":sni,"client_bytes":client.len(),"server_bytes":server.len(),"endpoint_a":s["endpoint_a"],"endpoint_b":s["endpoint_b"],"port_a":s["port_a"],"port_b":s["port_b"]}));
                }
            }
        }
        Ok(result("tls",json!({"sessions":sessions.len()}),json!({"sessions":sessions})))
    }
}

fn parse_tls_sni(p:&[u8])->Option<String>{
    if p.len()<9||p[0]!=0x16{return None}
    if p[5]!=1{return None}
    let mut pos=5+4+2+32;
    if pos>=p.len(){return None}
    pos+=1+p[pos] as usize;
    if pos+2>p.len(){return None}
    let cs_len=u16::from_be_bytes([p[pos],p[pos+1]]) as usize;pos+=2+cs_len;
    if pos>=p.len(){return None}
    pos+=1+p[pos] as usize;
    if pos+2>p.len(){return None}
    pos+=2;
    while pos+4<=p.len(){
        let typ=u16::from_be_bytes([p[pos],p[pos+1]]);let len=u16::from_be_bytes([p[pos+2],p[pos+3]]) as usize;pos+=4;
        if pos+len>p.len(){return None}
        if typ==0&&len>=5{
            let mut q=pos+2;
            while q+3<=pos+len{
                let name_type=p[q];let nlen=u16::from_be_bytes([p[q+1],p[q+2]]) as usize;q+=3;
                if name_type==0&&q+nlen<=pos+len{return Some(String::from_utf8_lossy(&p[q..q+nlen]).to_string())}
                q+=nlen;
            }
        }
        pos+=len;
    }
    None
}

pub struct PortScanAnalyzer;
impl PcapAnalyzer for PortScanAnalyzer {
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"port_scan",name:"端口扫描",group:AnalyzerGroup::Network,description:"同一源地址向大量目的端口发起 SYN/连接尝试",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT src,dst,count(DISTINCT dport),count(*) FROM packets WHERE session_id=?1 AND protocol='tcp' AND dport IS NOT NULL AND tcp_flags IS NOT NULL AND (tcp_flags & 2)!=0 GROUP BY src,dst HAVING count(DISTINCT dport)>=10 ORDER BY 3 DESC").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok(json!({"src":r.get::<_,Option<String>>(0)?,"dst":r.get::<_,Option<String>>(1)?,"distinct_ports":r.get::<_,i64>(2)?,"syn_packets":r.get::<_,i64>(3)?}))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut suspects=Vec::new();for r in rows{suspects.push(r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?)}
        Ok(result("port_scan",json!({"suspects":suspects.len()}),json!({"suspects":suspects})))
    }
}

pub struct PacketLossAnalyzer;
impl PcapAnalyzer for PacketLossAnalyzer {
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"packet_loss",name:"重传与丢包",group:AnalyzerGroup::Overview,description:"重复 TCP sequence/payload 的粗略重传统计",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT src,dst,sport,dport,tcp_seq,count(*) FROM packets WHERE session_id=?1 AND protocol='tcp' AND tcp_seq IS NOT NULL AND length(payload)>0 GROUP BY src,dst,sport,dport,tcp_seq HAVING count(*)>1 LIMIT 200").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok(json!({"src":r.get::<_,Option<String>>(0)?,"dst":r.get::<_,Option<String>>(1)?,"sport":r.get::<_,Option<i64>>(2)?,"dport":r.get::<_,Option<i64>>(3)?,"seq":r.get::<_,i64>(4)?,"count":r.get::<_,i64>(5)?}))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut retrans=Vec::new();for r in rows{retrans.push(r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?)}
        Ok(result("packet_loss",json!({"retransmissions":retrans.len()}),json!({"retransmissions":retrans,"note":"粗略实现，未做完整 TCP 状态机"})))
    }
}

pub struct UdpAnalyzer;
impl PcapAnalyzer for UdpAnalyzer {
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"udp",name:"UDP",group:AnalyzerGroup::Network,description:"UDP 流量、端口和字节统计",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT coalesce(dport,sport,-1),count(*),sum(length(payload)) FROM packets WHERE session_id=?1 AND protocol='udp' GROUP BY 1 ORDER BY 2 DESC LIMIT 100").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok(json!({"port":r.get::<_,i64>(0)?,"packets":r.get::<_,i64>(1)?,"payload_bytes":r.get::<_,Option<i64>>(2)?}))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut ports=Vec::new();for r in rows{ports.push(r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?)}
        // UDP datagrams are self-contained: scan each payload for embedded zlib/gzip
        // members (CTFs often use a small marker such as ZLIB\0 followed by deflate data).
        let mut compressed=Vec::new();let mut seen=std::collections::BTreeSet::new();
        if let Ok(mut ps)=db.conn.prepare("SELECT packet_no,src,dst,sport,dport,payload FROM packets WHERE session_id=?1 AND protocol='udp' AND length(payload)>=8"){
            if let Ok(prow_iter)=ps.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Option<i64>>(3)?,r.get::<_,Option<i64>>(4)?,r.get::<_,Vec<u8>>(5)?))){
                use std::io::Read;
                for row in prow_iter{
                    let Ok((pno,src,dst,sport,dport,payload))=row else{continue};
                    for off in 0..payload.len().saturating_sub(2){
                        let two=&payload[off..off+2];
                        let gzip=two==b"\x1f\x8b";
                        let zlib=!gzip&&two[0]&0x0f==8&&((two[0] as usize)*256+two[1] as usize)%31==0;
                        if !gzip&&!zlib{continue}
                        let mut out=Vec::new();
                        let ok=if gzip{flate2::read::GzDecoder::new(&payload[off..]).read_to_end(&mut out).is_ok()}else{flate2::read::ZlibDecoder::new(&payload[off..]).read_to_end(&mut out).is_ok()};
                        if !ok||out.len()<4||out.len()>4*1024*1024{continue}
                        let key=(out.len(),out.iter().take(32).copied().collect::<Vec<u8>>());
                        if !seen.insert(key){continue}
                        let name=format!("udp_compressed_p{pno}.bin");
                        let artifact=db.store_file_artifact(session_id,"udp_compressed",&name,Some("application/octet-stream"),&out,serde_json::json!({"packet_no":pno,"src":src,"dst":dst,"sport":sport,"dport":dport,"offset":off,"encoding":if gzip{"gzip"}else{"zlib"}})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
                        compressed.push(json!({"packet_no":pno,"src":src,"dst":dst,"sport":sport,"dport":dport,"offset":off,"encoding":if gzip{"gzip"}else{"zlib"},"bytes":out.len(),"preview":lossy_preview(&out,160),"artifact":artifact}));
                        break;
                    }
                }
            }
        }
        Ok(result("udp",json!({"ports":ports.len(),"compressed_payloads":compressed.len()}),json!({"ports":ports,"compressed_payloads":compressed})))
    }
}

pub struct ArpAnalyzer;
impl PcapAnalyzer for ArpAnalyzer {
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"arp",name:"ARP",group:AnalyzerGroup::Network,description:"ARP 请求/响应、IP-MAC 映射、冲突和 gratuitous ARP 线索",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT packet_no,src,dst,summary_json FROM packets WHERE session_id=?1 AND protocol='arp' ORDER BY packet_no").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,String>(3)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut requests=0;let mut replies=0;let mut mappings=std::collections::BTreeMap::<String,std::collections::BTreeSet<String>>::new();let mut gratuitous=Vec::new();let mut packets=0;
        for row in rows{
            let (packet_no,src,dst,summary)=row.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;packets+=1;let val=serde_json::from_str::<serde_json::Value>(&summary).unwrap_or(json!({}));
            let opcode=val["arp_opcode"].as_u64().unwrap_or(0);if opcode==1{requests+=1}else if opcode==2{replies+=1}
            if let (Some(ip),Some(mac))=(val["sender_ip"].as_str(),val["sender_mac"].as_str()){mappings.entry(ip.to_string()).or_default().insert(mac.to_string());}
            if opcode==1&&src.is_some()&&src==dst{gratuitous.push(json!({"packet_no":packet_no,"ip":src,"mac":val["sender_mac"]}))}
        }
        let conflicts=mappings.iter().filter(|(_,v)|v.len()>1).map(|(ip,v)|json!({"ip":ip,"macs":v.iter().collect::<Vec<_>>() })).collect::<Vec<_>>();
        Ok(result("arp",json!({"packets":packets,"requests":requests,"replies":replies,"conflicts":conflicts.len()}),json!({"packets":packets,"requests":requests,"replies":replies,"ip_mac_mappings":mappings,"conflicts":conflicts,"gratuitous":gratuitous})))
    }
}

pub struct PostgreSqlAnalyzer;
impl PcapAnalyzer for PostgreSqlAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"postgresql",name:"PostgreSQL",group:AnalyzerGroup::Database,description:"PostgreSQL startup、Simple Query、错误/命令完成和连接参数解析",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;let mut sessions=Vec::new();
        if let Some(arr)=streams.as_array(){for st in arr{
            let pa=st["port_a"].as_i64().unwrap_or(0);let pb=st["port_b"].as_i64().unwrap_or(0);if pa!=5432&&pb!=5432{continue}
            let sid=st["stream_id"].as_i64().unwrap_or(0);let server_dir=if pa==5432{0}else{1};let chunks=db.stream_payloads(session_id,sid)?;
            let mut startup=json!(null);let mut queries=Vec::new();let mut messages=Vec::new();let mut errors=Vec::new();let mut commands=Vec::new();
            for (dir,data) in merge_direction_chunks_local(&chunks){
                let parsed=parse_postgres_wire(&data,dir==server_dir);
                for m in parsed{
                    if messages.len()<500{let mut row=m.clone();row["direction"]=json!(dir);messages.push(row)}
                    if dir!=server_dir{
                        if let Some(q)=m["query"].as_str(){queries.push(json!({"query":q,"type":m["type_name"]}))}
                        if !m["startup"].is_null(){startup=m["startup"].clone()}
                    }else{
                        if m["type"].as_str()==Some("E"){errors.push(m.clone())}
                        if m["type"].as_str()==Some("C"){commands.push(m["tag"].clone())}
                    }
                }
            }
            sessions.push(json!({"stream_id":sid,"startup":startup,"queries":queries,"query_count":queries.len(),"commands":commands,"errors":errors,"messages":messages}))
        }}
        let q=sessions.iter().map(|x|x["query_count"].as_u64().unwrap_or(0)).sum::<u64>();
        Ok(result("postgresql",json!({"sessions":sessions.len(),"queries":q}),json!({"sessions":sessions})))
    }
}

fn merge_direction_chunks_local(chunks:&[(u8,Vec<u8>)])->Vec<(u8,Vec<u8>)>{
    let mut out=Vec::<(u8,Vec<u8>)>::new();for (d,p) in chunks{if let Some(last)=out.last_mut(){if last.0==*d{last.1.extend_from_slice(p);continue}}out.push((*d,p.clone()))}out
}

fn parse_postgres_wire(data:&[u8],server:bool)->Vec<serde_json::Value>{
    let mut out=Vec::new();let mut pos=0usize;
    while pos+4<=data.len(){
        if !server{
            let len=i32::from_be_bytes(data[pos..pos+4].try_into().unwrap()) as usize;
            if len>=8&&pos+len<=data.len(){
                let proto=i32::from_be_bytes(data[pos+4..pos+8].try_into().unwrap());
                if proto==196608||proto==80877103||proto==80877104{
                    let mut kv=json!({});let mut q=pos+8;
                    while q+1<pos+len{
                        let end=data[q..pos+len].iter().position(|x|*x==0).map(|x|q+x).unwrap_or(pos+len);let key=String::from_utf8_lossy(&data[q..end]).to_string();q=end+1;
                        if key.is_empty(){break}
                        let end=data[q..pos+len].iter().position(|x|*x==0).map(|x|q+x).unwrap_or(pos+len);let val=String::from_utf8_lossy(&data[q..end]).to_string();q=end+1;kv[key]=json!(val);
                    }
                    out.push(json!({"type_name":match proto{196608=>"StartupMessage",80877103=>"SSLRequest",_=>"GSSENCRequest"},"startup":{"protocol":proto,"parameters":kv},"offset":pos}));pos+=len;continue
                }
            }
        }
        if pos+5>data.len(){break}
        let typ=data[pos] as char;let len=i32::from_be_bytes(data[pos+1..pos+5].try_into().unwrap()) as usize;
        if len<4||pos+1+len>data.len(){break}
        let body=&data[pos+5..pos+1+len];
        let type_name=match typ{'Q'=>"SimpleQuery",'P'=>"Parse",'B'=>"Bind",'E'=>if server{"ErrorResponse"}else{"Execute"},'D'=>if server{"DataRow"}else{"Describe"},'C'=>if server{"CommandComplete"}else{"Close"},'S'=>if server{"ParameterStatus"}else{"Sync"},'X'=>"Terminate",'T'=>"RowDescription",'R'=>"Authentication",'K'=>"BackendKeyData",'Z'=>"ReadyForQuery",'N'=>"NoticeResponse",'1'=>"ParseComplete",'2'=>"BindComplete",'3'=>"CloseComplete",'I'=>"EmptyQueryResponse",'F'=>"FunctionCall",'d'=>"CopyData",'c'=>"CopyDone",'f'=>"CopyFail",_=>"other"};
        let mut row=json!({"type":typ.to_string(),"type_name":type_name,"len":len,"offset":pos});
        if typ=='Q'||typ=='P'||typ=='F'{row["query"]=json!(String::from_utf8_lossy(body).trim_end_matches(char::from(0)).chars().take(4000).collect::<String>())}
        if server&&(typ=='E'||typ=='N'){row["error_text"]=json!(String::from_utf8_lossy(body).replace(char::from(0),"|").chars().take(1000).collect::<String>())}
        if server&&typ=='C'{row["tag"]=json!(String::from_utf8_lossy(body).trim_end_matches(char::from(0)).to_string())}
        out.push(row);pos+=1+len;
    }
    out
}

pub struct RedisAnalyzer;
impl PcapAnalyzer for RedisAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"redis",name:"Redis",group:AnalyzerGroup::Database,description:"Redis RESP 命令、响应、鉴权和敏感 key/value 线索",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;let mut sessions=Vec::new();
        if let Some(arr)=streams.as_array(){for st in arr{
            let pa=st["port_a"].as_i64().unwrap_or(0);let pb=st["port_b"].as_i64().unwrap_or(0);if pa!=6379&&pb!=6379{continue}
            let sid=st["stream_id"].as_i64().unwrap_or(0);let server_dir=if pa==6379{0}else{1};let chunks=db.stream_payloads(session_id,sid)?;
            let mut commands=Vec::new();let mut responses=Vec::new();
            for (dir,data) in merge_direction_chunks_local(&chunks){
                if dir==server_dir{responses.extend(parse_resp_lines(&data,false).into_iter().map(|x|json!({"direction":dir,"response":x})))}else{
                    for cmd in parse_redis_commands(&data){commands.push(json!({"direction":dir,"command":cmd.0,"args":cmd.1,"sensitive":cmd.0.eq_ignore_ascii_case("auth")||cmd.1.iter().any(|a|a.to_ascii_lowercase().contains("pass")||a.to_ascii_lowercase().contains("secret")||a.to_ascii_lowercase().contains("token"))}))}
                }
            }
            if !commands.is_empty()||!responses.is_empty(){sessions.push(json!({"stream_id":sid,"commands":commands,"responses":responses.iter().take(200).cloned().collect::<Vec<_>>() ,"command_count":commands.len()}))}
        }}
        let c=sessions.iter().map(|x|x["command_count"].as_u64().unwrap_or(0)).sum::<u64>();
        Ok(result("redis",json!({"sessions":sessions.len(),"commands":c}),json!({"sessions":sessions})))
    }
}
fn parse_resp_lines(data:&[u8],_server:bool)->Vec<String>{String::from_utf8_lossy(data).lines().filter(|l|l.starts_with('+')||l.starts_with('-')||l.starts_with(':')||l.starts_with('$')||l.starts_with('*')).take(500).map(|x|x.chars().take(300).collect()).collect()}
fn parse_redis_commands(data:&[u8])->Vec<(String,Vec<String>)>{
    let text=String::from_utf8_lossy(data).to_string();let lines=text.split("\r\n").collect::<Vec<_>>();let mut out=Vec::new();let mut i=0usize;
    while i<lines.len(){
        if let Some(n)=lines[i].strip_prefix('*').and_then(|x|x.parse::<usize>().ok()){
            if i+1+2*n<=lines.len(){let mut parts=Vec::new();let mut j=i+1;while j<i+1+2*n{if lines[j].starts_with('$'){parts.push(lines.get(j+1).copied().unwrap_or("").to_string())}j+=2}
                if !parts.is_empty(){out.push((parts[0].to_ascii_uppercase(),parts[1..].to_vec()))}i=i+1+2*n;continue
            }
        }
        let raw=lines[i].trim();if !raw.is_empty()&&!raw.starts_with('+')&&!raw.starts_with('-')&&!raw.starts_with('$')&&!raw.starts_with(':'){let parts=raw.split_whitespace().collect::<Vec<_>>();if !parts.is_empty()&&parts[0].chars().all(|c|c.is_ascii_alphabetic())&&parts[0].len()<32{out.push((parts[0].to_ascii_uppercase(),parts[1..].iter().map(|x|x.to_string()).collect()))}}
        i+=1
    }
    out.truncate(1000);out
}

pub struct MongoDbAnalyzer;
impl PcapAnalyzer for MongoDbAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"mongodb",name:"MongoDB",group:AnalyzerGroup::Database,description:"MongoDB wire header、OP_MSG/OP_QUERY、集合和命令字符串线索",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;let mut sessions=Vec::new();
        if let Some(arr)=streams.as_array(){for st in arr{
            let pa=st["port_a"].as_i64().unwrap_or(0);let pb=st["port_b"].as_i64().unwrap_or(0);if pa!=27017&&pb!=27017{continue}
            let sid=st["stream_id"].as_i64().unwrap_or(0);let chunks=db.stream_payloads(session_id,sid)?;let mut messages=Vec::new();let mut commands=Vec::new();
            for (dir,data) in merge_direction_chunks_local(&chunks){for m in parse_mongo_wire(&data){if let Some(cmd)=m["command"].as_str(){commands.push(json!({"direction":dir,"command":cmd,"collection":m["collection"]}))}if messages.len()<500{let mut row=m;row["direction"]=json!(dir);messages.push(row)}}}
            sessions.push(json!({"stream_id":sid,"messages":messages,"commands":commands,"command_count":commands.len()}))
        }}
        let c=sessions.iter().map(|x|x["command_count"].as_u64().unwrap_or(0)).sum::<u64>();
        Ok(result("mongodb",json!({"sessions":sessions.len(),"commands":c}),json!({"sessions":sessions})))
    }
}
fn parse_mongo_wire(data:&[u8])->Vec<serde_json::Value>{
    let mut out=Vec::new();let mut pos=0usize;
    while pos+16<=data.len(){
        let len=i32::from_le_bytes(data[pos..pos+4].try_into().unwrap()) as usize;if len<16||pos+len>data.len(){break}
        let req=i32::from_le_bytes(data[pos+4..pos+8].try_into().unwrap());let resp=i32::from_le_bytes(data[pos+8..pos+12].try_into().unwrap());let op=i32::from_le_bytes(data[pos+12..pos+16].try_into().unwrap());let body=&data[pos+16..pos+len];
        let opname=match op{1=>"OP_REPLY",2004=>"OP_QUERY",2005=>"OP_GET_MORE",2006=>"OP_DELETE",2002=>"OP_INSERT",2003=>"OP_UPDATE",2013=>"OP_MSG",2010=>"OP_COMPRESSED",_=>"other"};
        let mut row=json!({"offset":pos,"len":len,"request_id":req,"response_to":resp,"opcode":op,"opcode_name":opname});
        let text=String::from_utf8_lossy(body);
        for key in ["find","insert","update","delete","aggregate","ismaster","isMaster","hello","buildInfo","listCollections","count"]{if text.contains(key){row["command"]=json!(key);break}}
        if op==2004&&body.len()>4{let tail=&body[4..];if let Some(z)=tail.iter().position(|x|*x==0){row["collection"]=json!(String::from_utf8_lossy(&tail[..z]).to_string())}}
        if row["command"].is_null(){if let Some(cap)=regex::Regex::new(r"(?i)(find|insert|update|delete|aggregate|listCollections|count)").unwrap().find(&text){row["command"]=json!(cap.as_str())}}
        row["preview"]=json!(text.chars().filter(|c|c.is_ascii_graphic()||*c==' ').take(240).collect::<String>());
        out.push(row);pos+=len;
    }
    out
}

pub fn generic_protocol_analyzers()->Vec<Box<dyn PcapAnalyzer>>{
    vec![
        Box::new(TlsAnalyzer),Box::new(PortScanAnalyzer),Box::new(PacketLossAnalyzer),Box::new(UdpAnalyzer),Box::new(ArpAnalyzer),
        Box::new(PortTextAnalyzer{id:"telnet",name:"Telnet",group:AnalyzerGroup::Remote,ports:&[23],keywords:&["login:","password:"]}),
        Box::new(PortTextAnalyzer{id:"ssh",name:"SSH",group:AnalyzerGroup::Remote,ports:&[22],keywords:&["SSH-"]}),
        Box::new(SmtpAnalyzer),
        Box::new(PortTextAnalyzer{id:"pop3",name:"POP3",group:AnalyzerGroup::Remote,ports:&[110,995],keywords:&["+OK","USER "]}),
        Box::new(Pop3Analyzer),Box::new(ImapAnalyzer),
        Box::new(PortTextAnalyzer{id:"imap",name:"IMAP",group:AnalyzerGroup::Remote,ports:&[143,993],keywords:&[" LOGIN "," SELECT "]}),
        Box::new(PortTextAnalyzer{id:"tftp",name:"TFTP",group:AnalyzerGroup::Remote,ports:&[69],keywords:&[]}),
        Box::new(PortTextAnalyzer{id:"snmp",name:"SNMP",group:AnalyzerGroup::Remote,ports:&[161,162],keywords:&["public","private"]}),
        Box::new(PortTextAnalyzer{id:"syslog",name:"Syslog",group:AnalyzerGroup::Remote,ports:&[514],keywords:&["<134>","<190>"]}),
        Box::new(PostgreSqlAnalyzer),
        Box::new(MongoDbAnalyzer),
        Box::new(RedisAnalyzer),
        Box::new(PortTextAnalyzer{id:"dhcp",name:"DHCP",group:AnalyzerGroup::Network,ports:&[67,68],keywords:&[]}),
        Box::new(PortTextAnalyzer{id:"dhcpv6",name:"DHCPv6",group:AnalyzerGroup::Network,ports:&[546,547],keywords:&[]}),
        Box::new(PortTextAnalyzer{id:"ntp",name:"NTP",group:AnalyzerGroup::Network,ports:&[123],keywords:&[]}),
    ]
}
