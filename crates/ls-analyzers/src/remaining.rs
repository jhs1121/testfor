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
        if let Some(arr)=streams.as_array(){for s in arr{
            let sid=s["stream_id"].as_i64().unwrap_or(0);let chunks=db.stream_payloads(session_id,sid)?;
            let pa=s["port_a"].as_i64().unwrap_or(0);let pb=s["port_b"].as_i64().unwrap_or(0);
            let server_dir=if [80,8080,8000,8081,8888].contains(&(pa as u16)){0}else if [80,8080,8000,8081,8888].contains(&(pb as u16)){1}else{1};
            let mut resp=Vec::new();let mut reqdata=Vec::new();for (d,p) in chunks.iter(){if *d==server_dir{resp.extend_from_slice(p)}else{reqdata.extend_from_slice(p)}}
            for (filename,mime,body,field) in extract_multipart_uploads(&reqdata){
                if body.len()>=2{
                    if let Ok(stored)=db.store_file_artifact(session_id,"http_upload",&filename,Some(&mime),&body,json!({"stream_id":sid,"field":field,"direction":"request"})){objects.push(stored)}
                }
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
                if body.len()>=16{
                    let ext=extension_for_mime(&mime);let name=format!("http_stream{}_{}.{}",sid,idx,ext);
                    if let Ok(stored)=db.store_file_artifact(session_id,"http_object",&name,Some(&mime),&body,json!({"stream_id":sid,"object_index":idx,"transforms":transforms})){objects.push(stored)}
                }
                if end<=pos{break}pos=end;
            }
        }}
        Ok(result("http_objects",json!({"objects":objects.len()}),json!({"objects":objects})))
    }
}
fn extension_for_mime(m:&str)->&'static str{match m{"text/html"=>"html","text/plain"=>"txt","application/json"=>"json","image/png"=>"png","image/jpeg"=>"jpg","application/zip"=>"zip","application/pdf"=>"pdf",_=>"bin"}}
fn find_subslice(hay:&[u8],needle:&[u8])->Option<usize>{hay.windows(needle.len()).position(|w|w==needle)}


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
pub struct TunnelAnalyzer;
impl PcapAnalyzer for TunnelAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"tunnel",name:"隧道检测",group:AnalyzerGroup::Files,description:"IPIP/GRE/VXLAN/DNS 隧道线索，重组 DNS 子域名 hex/base32 风格载荷",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT packet_no,sport,dport,payload FROM packets WHERE session_id=?1 AND protocol='udp' AND (sport=53 OR dport=53) ORDER BY packet_no").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Option<i64>>(1)?,r.get::<_,Option<i64>>(2)?,r.get::<_,Vec<u8>>(3)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut suspicious=Vec::new();let mut groups=std::collections::BTreeMap::<String,Vec<String>>::new();let mut artifacts=Vec::new();
        for row in rows{
            let (packet_no,sport,dport,payload)=row.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            if sport==Some(53){continue}
            if let Some(msg)=crate::parse_dns_message(&payload){
                if let Some(q)=msg["questions"].as_array().and_then(|x|x.first()){
                    let name=q["name"].as_str().unwrap_or("").to_ascii_lowercase();let labels=name.split('.').filter(|x|!x.is_empty()).map(|x|x.to_string()).collect::<Vec<_>>();
                    if labels.len()>=3{
                        let suffix=if labels.len()>=2{labels[labels.len()-2..].join(".")}else{name.clone()};
                        let data_labels=labels[..labels.len().saturating_sub(2)].iter().filter(|l|l.len()>=10).cloned().collect::<Vec<_>>();
                        let encoded=if data_labels.is_empty(){labels[..labels.len().saturating_sub(2)].concat()}else{data_labels.concat()};
                        let long_label=labels.iter().map(|x|x.len()).max().unwrap_or(0)>=24;
                        let hexchars=encoded.chars().filter(|c|c.is_ascii_hexdigit()).count();let encoded_hexish=encoded.len()>=16&&hexchars*100>=encoded.len()*90;
                        let encoded_b32ish=encoded.len()>=16&&encoded.chars().all(|c|matches!(c,'a'..='z'|'A'..='Z'|'2'..='7'|'='));
                        let is_reverse=name.ends_with(".arpa")||name.ends_with(".arpa.");
                        if !is_reverse&&(long_label||encoded_hexish||encoded_b32ish||(labels.len()>=5&&encoded.len()>=16)){
                            suspicious.push(json!({"packet_no":packet_no,"name":name,"encoded":encoded,"suffix":suffix,"long_label":long_label,"hexish":encoded_hexish,"base32ish":encoded_b32ish}));
                            groups.entry(suffix).or_default().push(encoded);
                        }
                    }
                }
            }
        }
        let mut reconstructions=Vec::new();
        for (suffix,parts) in groups{
            let joined=parts.concat();
            let mut decoded=None;let mut encoding=json!(null);
            let hexonly:String=joined.chars().filter(|c|c.is_ascii_hexdigit()).collect();
            if hexonly.len()>=16&&hexonly.len()%2==0&&hexonly.len()*100>=joined.len()*80{
                if let Ok(bytes)=hex::decode(&hexonly){decoded=Some(bytes);encoding=json!("hex")}
            }
            if decoded.is_none()&&joined.len()>=16&&joined.chars().all(|c|c.is_ascii_alphanumeric()||c=='='){
                let b32ish=joined.chars().filter(|c|matches!(c,'a'..='z'|'A'..='Z'|'2'..='7')).count()*100>=joined.len()*92;
                if b32ish{
                    if let Some(bytes)=base32_decode(&joined){
                        // sanity: decoded should be shorter than encoded and have some printable or known magic
                        let pr=bytes.iter().filter(|b|b.is_ascii_graphic()||**b==b' ').count() as f64/bytes.len().max(1) as f64;
                        let magic=bytes.starts_with(b"PK")||bytes.starts_with(b"flag")||bytes.starts_with(b"CTF")||bytes.starts_with(b"ELF")||pr>0.6;
                        if magic{decoded=Some(bytes);encoding=json!("base32")}
                    }
                }
                if decoded.is_none(){
                    if let Some(bytes)=base64url_decode(&joined){
                        let pr=bytes.iter().filter(|b|b.is_ascii_graphic()||**b==b' ').count() as f64/bytes.len().max(1) as f64;
                        let magic=bytes.starts_with(b"PK")||bytes.starts_with(b"flag")||bytes.starts_with(b"CTF")||pr>0.6;
                        if magic{decoded=Some(bytes);encoding=json!("base64")}
                    }
                }
            }
            if let Some(bytes)=decoded{
                let printable=String::from_utf8_lossy(&bytes).chars().filter(|c|c.is_ascii_graphic()||*c==' ').collect::<String>();
                let name=format!("dns_tunnel_{}.bin",suffix.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).collect::<String>());
                let artifact=db.store_file_artifact(session_id,"dns_tunnel",&name,None,&bytes,json!({"suffix":suffix,"encoding":encoding,"parts":parts.len()})).ok();
                if let Some(a)=artifact.clone(){artifacts.push(a)}
                reconstructions.push(json!({"suffix":suffix,"encoding":encoding,"parts":parts.len(),"bytes":bytes.len(),"printable":printable,"artifact":artifact}))
            }
        }
        let mut ipproto=std::collections::BTreeMap::new();
        let mut stmt2=db.conn.prepare("SELECT protocol,count(*) FROM packets WHERE session_id=?1 AND protocol IN ('ip_proto_4','ip_proto_41','ip_proto_47') GROUP BY protocol").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows2=stmt2.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        for r in rows2{let (p,c)=r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;ipproto.insert(p,c);}
        Ok(result("tunnel",json!({"suspicious_dns":suspicious.len(),"reconstructions":reconstructions.len(),"ip_tunnel_packets":ipproto.values().sum::<i64>()}),json!({"suspicious_dns":suspicious.into_iter().take(500).collect::<Vec<_>>() ,"reconstructions":reconstructions,"ip_tunnel_protocols":ipproto,"artifacts":artifacts})))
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
        for r in rows{
            let (pn,p,sumtxt)=r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            let sum:serde_json::Value=serde_json::from_str(&sumtxt).unwrap_or_default();
            packets+=1;
            if let Some(k)=sum["hci_kind"].as_str(){*kinds.entry(k.to_string()).or_insert(0)+=1}
            if let Some(c)=sum["l2cap_cid"].as_str(){*cids.entry(c.to_string()).or_insert(0)+=1}
            if let Some(h)=sum["att_handle"].as_str(){*handles.entry(h.to_string()).or_insert(0)+=1}
            if let Some(o)=sum["att_opcode_name"].as_str().or_else(||sum["att_opcode"].as_str()){*opcodes.entry(o.to_string()).or_insert(0)+=1}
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
        let re=regex::Regex::new(r"(?i)(?:flag|ctf|key|dasctf|nssctf|wd)\{[^{}]{4,256}\}").unwrap();
        let flags:Vec<String>=re.find_iter(&cleaned).map(|m|m.as_str().to_string()).collect();
        let mut artifact=None;
        if !cleaned.is_empty(){
            let name=format!("{}_decoded_keys.txt",self.id);
            artifact=db.store_file_artifact(session_id,"bluetooth_keyboard",&name,Some("text/plain"),cleaned.as_bytes(),json!({"packets":packets,"reports":reports.len()})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
        }
        Ok(result(self.id,json!({"packets":packets,"hid_reports":reports.len(),"key_events":events.len(),"decoded_len":cleaned.len(),"flags":flags.len()}),json!({"packet_kinds":kinds,"l2cap_cids":cids,"att_handles":handles,"att_opcodes":opcodes,"reports":reports.into_iter().take(500).collect::<Vec<_>>() ,"events":events.into_iter().take(500).collect::<Vec<_>>() ,"decoded_keys":cleaned,"flags":flags,"artifact":artifact,"note":"支持 HCI H4/H4_WITH_PHDR/Linux Monitor；ATT notification 与 BTHID DATA 报告按 USB boot keyboard 布局解码"})))
    }
}

pub struct UsbAnalyzer{pub id:&'static str,pub name:&'static str,pub keyboard:bool}
impl PcapAnalyzer for UsbAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:self.id,name:self.name,group:AnalyzerGroup::Files,description:"USB HID 键盘按键重建（边沿检测/修饰键）和鼠标移动解析",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT packet_no,payload,summary_json FROM packets WHERE session_id=?1 AND protocol='usb' ORDER BY packet_no").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,String>(2)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut events=Vec::new();let mut text=String::new();let mut prev_keys=std::collections::BTreeSet::<u8>::new();let mut cur_modifier=0u8;
        let mut mouse_moves=Vec::new();let mut clicks=0u64;
        for r in rows{
            let (pn,p,sumtxt)=r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            let sum:serde_json::Value=serde_json::from_str(&sumtxt).unwrap_or_default();
            // USBPcap/usbmon: skip control/descriptor traffic; keep interrupt IN data-stage packets
            let transfer=sum["usbpcap_transfer"].as_i64().unwrap_or(-1);
            let endpoint=sum["usbpcap_endpoint"].as_i64().unwrap_or(-1);
            if transfer>=0{
                let is_interrupt=transfer==1;
                let in_dir=endpoint<0||endpoint>=0x80;
                if !is_interrupt||!in_dir{continue}
                if p.len()==8&&p[0]==0x80&&(p[1]==6||p[1]==9){continue} // residual setup frames
            }
            if self.keyboard{
                if p.len()>=8&&p.len()<=64{
                    let modifier=p[0];let mut keys_now=std::collections::BTreeSet::new();
                    for k in &p[2..8]{if *k!=0&&*k!=1{keys_now.insert(*k);}}
                    let has_keydata=keys_now.iter().any(|k|(4u8..=101).contains(k));
                    if has_keydata||!prev_keys.is_empty(){
                        for k in keys_now.iter(){
                            if !prev_keys.contains(k){
                                if let Some(ch)=hid_key_char_full(*k,modifier){text.push(ch)}
                                events.push(json!({"packet_no":pn,"usage":format!("0x{k:02x}"),"modifier":format!("0x{modifier:02x}"),"char":hid_key_char_full(*k,modifier).map(|c|c.to_string())}));
                            }
                        }
                        prev_keys=keys_now;cur_modifier=modifier;
                        if !has_keydata{prev_keys.clear()}
                    }
                    let _=cur_modifier;
                }
            }else{
                if p.len()>=3&&p.len()<=8{
                    let buttons=p[0];let x=p[1] as i8;let y=p[2] as i8;
                    if x!=0||y!=0||buttons!=0{
                        mouse_moves.push(json!({"packet_no":pn,"buttons":buttons,"dx":x,"dy":y}));
                        if buttons!=0{clicks+=1}
                    }
                    if mouse_moves.len()>2000{break}
                }
            }
            let _=sum;
        }
        if self.keyboard{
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
            let re=regex::Regex::new(r"(?i)(?:flag|ctf|key)\{[^{}]{4,256}\}").unwrap();
            let flags:Vec<String>=re.find_iter(&cleaned).map(|m|m.as_str().to_string()).collect();
            if !flags.is_empty(){extra["flags"]=json!(flags)}
            let mut detail=json!({"events":events.into_iter().take(500).collect::<Vec<_>>() ,"decoded_keys":cleaned,"note":"boot protocol 键盘报告，边沿触发重建"});
            if let serde_json::Value::Object(m)=&extra{if !m.is_empty(){detail["analysis"]=extra}}
            Ok(result(self.id,json!({"key_events":detail["events"].as_array().map(|x|x.len()).unwrap_or(0),"decoded_len":detail["decoded_keys"].as_str().map(|x|x.len()).unwrap_or(0),"flags":detail["analysis"]["flags"].as_array().map(|x|x.len()).unwrap_or(0)}),detail))
        }else{
            Ok(result(self.id,json!({"mouse_events":mouse_moves.len(),"clicks":clicks}),json!({"events":mouse_moves.into_iter().take(500).collect::<Vec<_>>() ,"clicks":clicks,"note":"boot protocol 鼠标报告 dx/dy/buttons"})))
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

pub fn remaining_analyzers()->Vec<Box<dyn PcapAnalyzer>>{
    let mut out:Vec<Box<dyn PcapAnalyzer>>=vec![
        Box::new(WiresharkAdapterAnalyzer),Box::new(HttpObjectsAnalyzer),Box::new(PortInventoryAnalyzer{id:"network_services",name:"网络服务",desc:"端口到服务映射和流量统计",include_control:false}),Box::new(PortInventoryAnalyzer{id:"network_facts",name:"网络设备取证",desc:"网络服务/设备角色线索统计",include_control:true}),Box::new(CrsAnalyzer),Box::new(ThreatIntelAnalyzer),Box::new(SuricataAdapterAnalyzer),
        Box::new(BluetoothAnalyzer{id:"bluetooth",name:"Bluetooth",le:false}),Box::new(BluetoothAnalyzer{id:"bluetooth_le",name:"Bluetooth LE",le:true}),
        Box::new(UsbAnalyzer{id:"usb_keyboard",name:"USB 键盘",keyboard:true}),Box::new(UsbAnalyzer{id:"usb_mouse",name:"USB 鼠标",keyboard:false}),Box::new(UsbAnalyzer{id:"usb_hid_reports",name:"USB HID 通用",keyboard:false}),Box::new(UsbAnalyzer{id:"gamepad",name:"游戏手柄",keyboard:false}),
        Box::new(ProtocolCountAnalyzer{id:"lldp",name:"LLDP",group:AnalyzerGroup::Network,protocols:&["lldp","ethertype_0x88cc"],payload_needle:&[0x02,0x07],desc:"LLDP 邻居发现 TLV 统计"}),
        Box::new(ProtocolCountAnalyzer{id:"ospf",name:"OSPF 路由协议",group:AnalyzerGroup::Network,protocols:&["ip_proto_89"],payload_needle:&[],desc:"OSPF IP 协议号 89 统计"}),
        Box::new(ProtocolCountAnalyzer{id:"cdp",name:"CDP 思科发现协议",group:AnalyzerGroup::Network,protocols:&[],payload_needle:&[0xaa,0xaa,0x03,0x00,0x00,0x0c,0x20,0x00],desc:"CDP SNAP 帧统计"}),
        Box::new(TunnelAnalyzer),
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
