use ls_core::{AnalyzerGroup, AnalyzerMeta, ModuleResult, Result};
use ls_db::SessionDb;
use serde_json::json;
use crate::{lossy_preview,result,PcapAnalyzer};
use crate::protocols::PortTextAnalyzer;



pub struct MySqlAnalyzer;
impl PcapAnalyzer for MySqlAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"mysql",name:"MySQL",group:AnalyzerGroup::Network,description:"MySQL wire packet、认证线索和 COM_QUERY SQL 语句提取",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;let mut sessions=Vec::new();
        if let Some(arr)=streams.as_array(){for st in arr{
            let port_a=st["port_a"].as_i64().unwrap_or(0);let port_b=st["port_b"].as_i64().unwrap_or(0);
            if port_a!=3306&&port_b!=3306{continue}
            let sid=st["stream_id"].as_i64().unwrap_or(0);let chunks=db.stream_payloads(session_id,sid)?;
            let server_dir=if port_a==3306{0}else{1};
            let mut queries=Vec::new();let mut packets=Vec::new();let mut server_info=json!(null);
            for (dir,data) in merge_direction_chunks(&chunks){
                for pkt in parse_mysql_wire_packets(&data){
                    if packets.len()<500{let mut x=pkt.clone();x["direction"]=json!(dir);packets.push(x)}
                    if dir!=server_dir&&pkt["payload_len"].as_u64().unwrap_or(0)>1{
                        if let Some(sql)=pkt["sql"].as_str(){queries.push(json!({"sequence":pkt["sequence"],"sql":sql}))}
                    }
                    if dir==server_dir&&server_info.is_null(){server_info=pkt["server_info"].clone()}
                }
            }
            sessions.push(json!({"stream_id":sid,"server_info":server_info,"queries":queries,"query_count":queries.len(),"packets":packets}))
        }}
        let query_count=sessions.iter().map(|x|x["query_count"].as_u64().unwrap_or(0)).sum::<u64>();
        Ok(result("mysql",json!({"sessions":sessions.len(),"queries":query_count}),json!({"sessions":sessions})))
    }
}

fn parse_mysql_wire_packets(data:&[u8])->Vec<serde_json::Value>{
    let mut out=Vec::new();let mut pos=0usize;
    while pos+4<=data.len(){
        let len=(data[pos] as usize)|((data[pos+1]as usize)<<8)|((data[pos+2]as usize)<<16);let seq=data[pos+3];pos+=4;
        if len==0||pos+len>data.len(){break}
        let body=&data[pos..pos+len];let command=body.first().copied().unwrap_or(0);
        let command_name=match command{0=>"COM_SLEEP",1=>"COM_QUIT",2=>"COM_INIT_DB",3=>"COM_QUERY",4=>"COM_FIELD_LIST",5=>"COM_CREATE_DB",6=>"COM_DROP_DB",9=>"COM_STATISTICS",10=>"COM_PROCESS_INFO",11=>"COM_CONNECT",14=>"COM_PING",22=>"COM_STMT_PREPARE",23=>"COM_STMT_EXECUTE",25=>"COM_STMT_CLOSE",26=>"COM_STMT_RESET",_=>"other"};
        let mut item=json!({"sequence":seq,"payload_len":len,"command":command,"command_name":command_name});
        if command==3&&len>1{item["sql"]=json!(String::from_utf8_lossy(&body[1..]).to_string())}
        if body.len()>10&&(body[0]==10||body[0]==9){
            let nul=body.iter().skip(1).position(|x|*x==0).map(|x|x+1).unwrap_or(1);
            item["server_info"]=json!({"protocol_version":body[0],"server_version":String::from_utf8_lossy(&body[1..nul]).to_string(),"connection_id":if body.len()>=nul+5{u32::from_le_bytes([body[nul+1],body[nul+2],body[nul+3],body[nul+4]])}else{0}})
        }
        out.push(item);pos+=len;
    }
    out
}

pub struct MqttAnalyzer;
impl PcapAnalyzer for MqttAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"mqtt",name:"MQTT",group:AnalyzerGroup::Webapp,description:"MQTT CONNECT/PUBLISH/SUBSCRIBE 解析、topic/payload 提取",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;let mut messages=Vec::new();let mut publishes=Vec::new();
        if let Some(arr)=streams.as_array(){for st in arr{
            let port_a=st["port_a"].as_i64().unwrap_or(0);let port_b=st["port_b"].as_i64().unwrap_or(0);
            if ![1883,8883].contains(&(port_a as u16))&&![1883,8883].contains(&(port_b as u16)){continue}
            let sid=st["stream_id"].as_i64().unwrap_or(0);let chunks=db.stream_payloads(session_id,sid)?;
            let mut topic_streams=std::collections::BTreeMap::<String,Vec<u8>>::new();
            for (dir,data) in merge_direction_chunks(&chunks){
                let mut idx=0usize;
                for msg in parse_mqtt_packets(&data){
                    let typ=msg["type"].as_u64().unwrap_or(0);
                    if messages.len()<500{let mut row=msg.clone();row["stream_id"]=json!(sid);row["direction"]=json!(dir);messages.push(row)}
                    if typ==3{
                        if let Some(payload_hex)=msg["payload_hex"].as_str(){
                            if let Ok(bytes)=hex::decode(payload_hex){
                                idx+=1;
                                let topic=msg["topic"].as_str().unwrap_or("unknown");
                                let tname=topic.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).collect::<String>();
                                let name=format!("mqtt_{}_{}_{}_{}.bin",sid,dir,tname,idx);
                                if let Ok(artifact)=db.store_file_artifact(session_id,"mqtt",&name,None,&bytes,json!({"stream_id":sid,"topic":msg["topic"]})){
                                    publishes.push(artifact)
                                }
                                topic_streams.entry(format!("{}_{}_{}",sid,dir,tname)).or_default().extend_from_slice(&bytes);
                            }
                        }
                    }
                }
            }
            // CTF pattern: flag split byte-by-byte across many PUBLISH packets on one topic —
            // the concatenated per-topic stream is the artifact that reassembles it.
            for (key,concat) in topic_streams{
                let count=concat.len();
                if count>=8{
                    let name=format!("mqtt_topicstream_{}.bin",key);
                    if let Ok(artifact)=db.store_file_artifact(session_id,"mqtt_concat",&name,None,&concat,json!({"stream_id":sid,"reassembled":true})){
                        publishes.push(artifact)
                    }
                }
            }
        }}
        Ok(result("mqtt",json!({"messages":messages.len(),"published_payloads":publishes.len()}),json!({"messages":messages,"published_payloads":publishes})))
    }
}

fn merge_direction_chunks(chunks:&[(u8,Vec<u8>)])->Vec<(u8,Vec<u8>)>{
    let mut out=Vec::<(u8,Vec<u8>)>::new();
    for (d,p) in chunks{
        if let Some(last)=out.last_mut(){if last.0==*d{last.1.extend_from_slice(p);continue}}
        out.push((*d,p.clone()))
    }
    out
}

fn parse_mqtt_packets(data:&[u8])->Vec<serde_json::Value>{
    let mut out=Vec::new();let mut pos=0usize;
    while pos+2<=data.len(){
        let first=data[pos];let typ=first>>4;let mut multiplier=1usize;let mut rem=0usize;let mut used=0usize;
        loop{
            if pos+1+used>=data.len()||used>=4{return out}
            let b=data[pos+1+used];rem+=(b as usize&127)*multiplier;used+=1;if b&128==0{break}multiplier*=128;
        }
        let start=pos+1+used;let end=start+rem;if end>data.len(){break}
        let body=&data[start..end];let type_name=match typ{1=>"CONNECT",2=>"CONNACK",3=>"PUBLISH",4=>"PUBACK",5=>"PUBREC",6=>"PUBREL",7=>"PUBCOMP",8=>"SUBSCRIBE",9=>"SUBACK",10=>"UNSUBSCRIBE",11=>"UNSUBACK",12=>"PINGREQ",13=>"PINGRESP",14=>"DISCONNECT",15=>"AUTH",_=>"RESERVED"};
        let mut item=json!({"type":typ,"type_name":type_name,"flags":first&0xf,"remaining_len":rem});
        if typ==3&&body.len()>=2{
            let tl=((body[0] as usize)<<8)|body[1] as usize;
            if 2+tl<=body.len(){
                let topic=String::from_utf8_lossy(&body[2..2+tl]).to_string();let qos=(first>>1)&3;let mut ppos=2+tl;if qos>0{ppos+=2}
                if ppos<=body.len(){item["topic"]=json!(topic);item["payload_len"]=json!(body.len()-ppos);item["payload_preview"]=json!(String::from_utf8_lossy(&body[ppos..]).chars().take(200).collect::<String>());item["payload_hex"]=json!(hex::encode(&body[ppos..]))}
            }
        }else if typ==1&&body.len()>=10{
            let plen=((body[0] as usize)<<8)|body[1] as usize;if 2+plen+4<=body.len(){item["protocol"]=json!(String::from_utf8_lossy(&body[2..2+plen]));item["protocol_level"]=json!(body[2+plen]);item["connect_flags"]=json!(body[2+plen+1]);item["keepalive"]=json!(((body[2+plen+2]as u16)<<8)|body[2+plen+3]as u16)}
        }else if typ==8&&body.len()>=4{
            item["subscribe_preview"]=json!(String::from_utf8_lossy(&body[2..]).chars().take(200).collect::<String>())
        }
        out.push(item);pos=end;
    }
    out
}

pub struct AssetProfileAnalyzer;
impl PcapAnalyzer for AssetProfileAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"asset_profile",name:"资产画像",group:AnalyzerGroup::Overview,description:"端点、端口、协议、字节量和活跃时间画像",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;let mut hosts=std::collections::BTreeMap::<String,serde_json::Value>::new();
        if let Some(arr)=streams.as_array(){for s in arr{for side in ["a","b"]{
            let ip=s[format!("endpoint_{side}")].as_str().unwrap_or("").to_string();if ip.is_empty(){continue}
            let port=s[format!("port_{side}")].as_i64().unwrap_or(0);let bytes=s[if side=="a"{"bytes_a_to_b"}else{"bytes_b_to_a"}].as_i64().unwrap_or(0);
            let e=hosts.entry(ip.clone()).or_insert(json!({"ip":ip,"ports":[],"sessions":0,"bytes":0}));
            e["sessions"]=json!(e["sessions"].as_i64().unwrap_or(0)+1);e["bytes"]=json!(e["bytes"].as_i64().unwrap_or(0)+bytes);
            if port>0&&!e["ports"].as_array().map(|a|a.iter().any(|x|x.as_i64()==Some(port))).unwrap_or(false){e["ports"].as_array_mut().unwrap().push(json!(port))}
        }}}
        let mut assets:Vec<_>=hosts.into_values().collect();assets.sort_by_key(|x|std::cmp::Reverse(x["bytes"].as_i64().unwrap_or(0)));
        Ok(result("asset_profile",json!({"assets":assets.len()}),json!({"assets":assets})))
    }
}

pub struct CaptureCorrelationAnalyzer;
impl PcapAnalyzer for CaptureCorrelationAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"capture_correlation",name:"抓包关联",group:AnalyzerGroup::Overview,description:"会话时序、端点重合和通信矩阵关联",default_enabled:false,heavy:true}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;let mut pairs=std::collections::BTreeMap::<String,u64>::new();
        if let Some(arr)=streams.as_array(){for s in arr{let a=s["endpoint_a"].as_str().unwrap_or("?");let b=s["endpoint_b"].as_str().unwrap_or("?");*pairs.entry(format!("{} -> {}",a,b)).or_default()+=1}}
        let matrix:Vec<_>=pairs.into_iter().map(|(pair,count)|json!({"pair":pair,"sessions":count})).collect();
        Ok(result("capture_correlation",json!({"pairs":matrix.len()}),json!({"matrix":matrix,"streams":streams})))
    }
}

pub struct CookieAnalyzer;
impl PcapAnalyzer for CookieAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"cookie",name:"Cookie",group:AnalyzerGroup::Threat,description:"HTTP Cookie/Set-Cookie 提取、敏感属性和会话线索",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let re=regex::bytes::Regex::new(r"(?i)(?:^|\r\n)(?:set-)?cookie:\s*([^\r\n]{1,2048})").unwrap();let mut hits=Vec::new();let mut seen=std::collections::BTreeSet::new();
        for p in db.payloads(session_id)?.iter(){for c in re.captures_iter(p){if let Some(m)=c.get(1){let v=String::from_utf8_lossy(m.as_bytes()).to_string();if seen.insert(v.clone()){hits.push(json!({"cookie":v}))}}}}
        Ok(result("cookie",json!({"cookies":hits.len()}),json!({"cookies":hits})))
    }
}

pub struct XorPayloadAnalyzer;
impl PcapAnalyzer for XorPayloadAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"xor_payload",name:"XOR 载荷",group:AnalyzerGroup::Threat,description:"单字节 XOR 爆破并检测可打印文本、MZ/HTTP/flag 特征",default_enabled:true,heavy:true}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut hits=Vec::new();
        for (pi,payload) in db.payloads(session_id)?.iter().enumerate(){
            if payload.len()<16||payload.len()>16384||pi>=200{continue}
            let sample=&payload[..payload.len().min(1024)];
            let plain_score=sample.iter().filter(|b|b.is_ascii_graphic()||**b==b'\r'||**b==b'\n'||**b==b'\t').count() as f64/sample.len() as f64;
            if plain_score>0.72{continue}
            let mut best=(0f64,0u8,String::new());
            for key in 1u16..=255{let decoded:Vec<u8>=sample.iter().map(|b|b^(key as u8)).collect();let printable=decoded.iter().filter(|b|b.is_ascii_graphic()||**b==b'\r'||**b==b'\n'||**b==b'\t').count() as f64/decoded.len() as f64;
                let text=String::from_utf8_lossy(&decoded).to_string();let bonus=if text.contains("MZ")||text.contains("HTTP")||text.to_ascii_lowercase().contains("flag{"){0.5}else{0.0};let score=printable+bonus;if score>best.0{best=(score,key as u8,text.chars().take(300).collect())}
            }
            if best.0>1.05{hits.push(json!({"payload_index":pi,"key":format!("0x{:02x}",best.1),"score":best.0,"preview":best.2}))}
        }
        Ok(result("xor_payload",json!({"hits":hits.len()}),json!({"hits":hits})))
    }
}

pub struct EntropyAnalyzer;
impl PcapAnalyzer for EntropyAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"entropy",name:"高熵数据",group:AnalyzerGroup::Files,description:"高熵 payload 统计，辅助发现加密/压缩/随机隧道数据",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut hits=Vec::new();for (i,p) in db.payloads(session_id)?.iter().enumerate(){if p.len()>=64{let e=shannon_entropy(p);if e>7.2{hits.push(json!({"payload_index":i,"len":p.len(),"entropy":e}))}}}
        hits.sort_by(|a,b|b["entropy"].as_f64().partial_cmp(&a["entropy"].as_f64()).unwrap_or(std::cmp::Ordering::Equal));hits.truncate(200);
        Ok(result("entropy",json!({"high_entropy":hits.len()}),json!({"items":hits})))
    }
}
fn shannon_entropy(p:&[u8])->f64{let mut counts=[0usize;256];for b in p{counts[*b as usize]+=1}let len=p.len() as f64;counts.iter().filter(|c|**c>0).map(|c|{let x=*c as f64/len;-x*x.log2()}).sum()}

pub struct RegexBytesAnalyzer{pub id:&'static str,pub name:&'static str,pub group:AnalyzerGroup,pub pattern:&'static str,pub desc:&'static str}
impl PcapAnalyzer for RegexBytesAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:self.id,name:self.name,group:self.group,description:self.desc,default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let re=regex::bytes::Regex::new(self.pattern).unwrap();let mut hits=Vec::new();for (i,p) in db.payloads(session_id)?.iter().enumerate(){for m in re.find_iter(p).take(10){hits.push(json!({"payload_index":i,"match":String::from_utf8_lossy(m.as_bytes()),"context":lossy_preview(&p[m.start().saturating_sub(80)..(m.end()+160).min(p.len())],300)}))}}
        Ok(result(self.id,json!({"hits":hits.len()}),json!({"hits":hits})))
    }
}

const WPA_WORDLIST:&str=include_str!("wpa_wordlist.txt");

pub struct SmbAnalyzer;
impl PcapAnalyzer for SmbAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"smb",name:"SMB",group:AnalyzerGroup::Threat,description:"SMB2/3 消息解析、CREATE/READ/WRITE 关联和文件提取",default_enabled:true,heavy:true}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;let mut messages=Vec::new();let mut files=Vec::new();
        if let Some(arr)=streams.as_array(){
            for st in arr{
                let port_a=st["port_a"].as_i64().unwrap_or(0);let port_b=st["port_b"].as_i64().unwrap_or(0);
                if port_a!=445&&port_b!=445{continue}
                let sid=st["stream_id"].as_i64().unwrap_or(0);
                let chunks=db.stream_payloads(session_id,sid)?;
                let mut d0=Vec::new();let mut d1=Vec::new();
                for (dir,p) in chunks.iter(){if *dir==0{d0.extend_from_slice(p)}else{d1.extend_from_slice(p)}}
                let server_dir=if port_a==445{0}else{1};
                let client_data=if server_dir==0{&d1}else{&d0};
                let server_data=if server_dir==0{&d0}else{&d1};
                let mut create_names=std::collections::HashMap::<u64,String>::new();
                let mut file_names=std::collections::HashMap::<String,String>::new();
                let mut read_files=std::collections::HashMap::<u64,String>::new();
                let mut chunks_by_file=std::collections::HashMap::<String,Vec<(u64,Vec<u8>)>>::new();
                let mut message_count=0usize;
                for (is_server,data) in [(false,client_data),(true,server_data)]{
                    for msg in smb2_frames(data){
                        if msg.len()<64{continue}
                        message_count+=1;
                        let command=u16le(msg,12);let msgid=u64le(msg,28);let status=u32le(msg,8);
                        let cmdname=smb2_command_name(command);
                        if messages.len()<200{messages.push(json!({"stream_id":sid,"server":is_server,"command":command,"command_name":cmdname,"message_id":msgid,"status":format!("0x{:08x}",status)}))}
                        if command==5&&!is_server&&msg.len()>=112{
                            let name_off=u16le(msg,108) as usize;let name_len=u16le(msg,110) as usize;
                            if name_off>=64&&name_len>0&&name_off+name_len<=msg.len(){
                                let name=decode_utf16le(&msg[name_off..name_off+name_len]);
                                if !name.is_empty(){create_names.insert(msgid,name);}
                            }
                        }else if command==5&&is_server&&status==0&&msg.len()>=144{
                            let fid=hex::encode(&msg[128..144]);
                            if let Some(name)=create_names.get(&msgid){file_names.insert(fid.clone(),name.clone());}
                        }else if command==8&&!is_server&&msg.len()>=96{
                            let fid=hex::encode(&msg[80..96]);read_files.insert(msgid,fid);
                        }else if command==8&&is_server&&status==0&&msg.len()>=72{
                            if let Some(fid)=read_files.get(&msgid){
                                let data_off=msg[66] as usize;let data_len=u32le(msg,68) as usize;
                                if data_off>=64&&data_len>0&&data_off+data_len<=msg.len(){chunks_by_file.entry(fid.clone()).or_default().push((u64::MAX,msg[data_off..data_off+data_len].to_vec()))}
                            }
                        }else if command==9&&!is_server&&msg.len()>=96{
                            let fid=hex::encode(&msg[80..96]);let file_offset=u64le(msg,72);let data_off=u16le(msg,66) as usize;let data_len=u32le(msg,68) as usize;
                            if data_off>=64&&data_len>0&&data_off+data_len<=msg.len(){chunks_by_file.entry(fid).or_default().push((file_offset,msg[data_off..data_off+data_len].to_vec()))}
                        }
                    }
                }
                for (fid,mut parts) in chunks_by_file{
                    let sequential=parts.iter().any(|x|x.0==u64::MAX);
                    if !sequential{parts.sort_by_key(|x|x.0)}
                    let mut data=Vec::new();for (_,part) in parts{data.extend_from_slice(&part)}
                    if data.len()<4{continue}
                    let name=file_names.get(&fid).cloned().unwrap_or_else(||format!("smb_file_{}.bin",&fid[..8.min(fid.len())]));
                    if let Ok(artifact)=db.store_file_artifact(session_id,"smb",&name,None,&data,json!({"stream_id":sid,"file_id":fid})){
                        files.push(artifact)
                    }
                }
                if message_count>0{
                    // stream accounted in per-message rows
                }
            }
        }
        Ok(result("smb",json!({"messages":messages.len(),"files":files.len()}),json!({"messages":messages,"files":files})))
    }
}

fn u16le(b:&[u8],o:usize)->u16{if o+2<=b.len(){u16::from_le_bytes([b[o],b[o+1]])}else{0}}
fn u32le(b:&[u8],o:usize)->u32{if o+4<=b.len(){u32::from_le_bytes([b[o],b[o+1],b[o+2],b[o+3]])}else{0}}
fn u64le(b:&[u8],o:usize)->u64{if o+8<=b.len(){u64::from_le_bytes([b[o],b[o+1],b[o+2],b[o+3],b[o+4],b[o+5],b[o+6],b[o+7]])}else{0}}
fn decode_utf16le(b:&[u8])->String{let units=b.chunks_exact(2).map(|x|u16::from_le_bytes([x[0],x[1]])).collect::<Vec<_>>();String::from_utf16_lossy(&units).trim_end_matches('\0').to_string()}
fn smb2_command_name(c:u16)->&'static str{match c{0=>"NEGOTIATE",1=>"SESSION_SETUP",2=>"LOGOFF",3=>"TREE_CONNECT",4=>"TREE_DISCONNECT",5=>"CREATE",6=>"CLOSE",7=>"FLUSH",8=>"READ",9=>"WRITE",10=>"LOCK",11=>"IOCTL",12=>"CANCEL",13=>"ECHO",14=>"QUERY_DIRECTORY",15=>"CHANGE_NOTIFY",16=>"QUERY_INFO",17=>"SET_INFO",18=>"OPLOCK_BREAK",_=>"UNKNOWN"}}

fn smb2_frames(data:&[u8])->Vec<&[u8]>{
    let mut out=Vec::new();let mut pos=0usize;
    while pos+68<=data.len(){
        let n=((data[pos] as usize)<<16)|((data[pos+1] as usize)<<8)|(data[pos+2] as usize);
        if n>=64&&pos+4+n<=data.len()&&data[pos+4..].starts_with(b"\xfeSMB")&&u16le(&data[pos+4..],4)==64{
            out.push(&data[pos+4..pos+4+n]);pos+=4+n;continue
        }
        if data[pos..].starts_with(b"\xfeSMB")&&u16le(&data[pos..],4)==64{
            out.push(&data[pos..]);break
        }
        let scan_start=pos+1;
        let mut found=None;
        for i in scan_start..data.len().saturating_sub(68){
            if data[i..].starts_with(b"\xfeSMB")&&u16le(&data[i..],4)==64{found=Some(i);break}
        }
        if let Some(i)=found{pos=i;continue}
        break
    }
    out
}

fn hmac_md5_local(key:&[u8],data:&[u8])->Vec<u8>{
    let mut k=key.to_vec();
    let md5raw=|d:&[u8]|->Vec<u8>{md5::compute(d).to_vec()};
    if k.len()>64{k=md5raw(&k)}
    k.resize(64,0);
    let ipad=k.iter().map(|b|b^0x36).collect::<Vec<_>>();
    let opad=k.iter().map(|b|b^0x5c).collect::<Vec<_>>();
    let mut inner=ipad;inner.extend_from_slice(data);
    let ih=md5raw(&inner);
    let mut outer=opad;outer.extend_from_slice(&ih);
    md5raw(&outer)
}

pub struct NtlmAnalyzer;
impl PcapAnalyzer for NtlmAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"ntlm",name:"NTLM",group:AnalyzerGroup::Threat,description:"NTLMSSP 协商/挑战/认证字段、用户域名主机和响应哈希提取",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut hits=Vec::new();let mut credentials=Vec::new();let mut last_challenge=String::new();let mut hashcat_lines=Vec::new();let mut ntlmv1_captures=Vec::<(String,String,String,String)>::new();let mut ntlmv1_cracked=Vec::new();
        for (i,p) in db.payloads(session_id)?.iter().enumerate(){
            let mut search=0usize;
            while let Some(pos)=find_subslice(&p[search..],b"NTLMSSP\0").map(|x|x+search){
                let msg=p[pos..].to_vec();let parsed=parse_ntlm_message(&msg);
                if let Some(mut v)=parsed{
                    if v["message_type"].as_u64()==Some(2){
                        if let Some(ch)=v["server_challenge"].as_str(){last_challenge=ch.to_string()}
                    }
                    if v["message_type"].as_u64()==Some(3){
                        let nt_hex=v["nt_response"].as_str().unwrap_or("").to_string();
                        if nt_hex.len()>32&&!last_challenge.is_empty(){
                            let proof=&nt_hex[..32];let blob=&nt_hex[32..];
                            let line=format!("{}::{}:{}:{}:{}",v["user"].as_str().unwrap_or(""),v["domain"].as_str().unwrap_or(""),last_challenge,proof,blob);
                            v["hashcat_netntlmv2"]=json!(line.clone());
                            hashcat_lines.push(line);
                        }
                        // NetNTLMv1: nt_response is exactly 24 bytes (DES x3 of challenge)
                        if nt_hex.len()==48&&!last_challenge.is_empty(){
                            v["ntlm_version"]=json!(1);
                            ntlmv1_captures.push((v["user"].as_str().unwrap_or("").to_string(),v["domain"].as_str().unwrap_or("").to_string(),last_challenge.clone(),nt_hex.clone()));
                        }
                        credentials.push(v.clone())
                    }
                    hits.push(json!({"payload_index":i,"offset":pos,"message":v,"strings":printable_strings(&p[pos..p.len().min(pos+512)])}))
                }
                search=pos+8;
            }
        }
        // Offline first-pass NetNTLMv2 dictionary crack: verify proof =
        // HMAC-MD5(response_key_nt(user,domain,MD4(utf16(pw))), server_challenge||blob).
        let weak_ntlm=["password","123456","password123","12345678","qwerty","letmein","welcome","admin","administrator","p@ssw0rd","Passw0rd","Password1","Password123","passw0rd","secret","changeme","Winter2020","Summer2021","Spring2022","Autumn2021","Winter2021","Summer2020","Welcome1","Welcome123","login","test","user","guest","master","monkey","dragon","football","sunshine","princess","starwars","trustno1","hunter2","corona","covid19","hackthebox","cybrics","HTB{not_a_flag}"];
        let mut cracks=Vec::new();
        for line in &hashcat_lines{
            let parts=line.split(':').collect::<Vec<_>>();
            if parts.len()<6{continue}
            let user=parts[0];let domain=parts[2];
            let challenge=hex::decode(parts[3]).unwrap_or_default();let proof=hex::decode(parts[4]).unwrap_or_default();let blob=hex::decode(parts[5..].concat()).unwrap_or_default();
            if challenge.len()!=8||proof.len()!=16||blob.is_empty(){continue}
            let ntlm_wordlist=weak_ntlm.iter().map(|x|x.to_string()).chain(WPA_WORDLIST.lines().map(|x|x.to_string())).collect::<Vec<_>>();
            for pw in &ntlm_wordlist{
                let nth=ls_crypto::ntlm_hash(pw);
                let rknt=ls_crypto::response_key_nt(user,domain,&nth);
                let mut msg=challenge.clone();msg.extend_from_slice(&blob);
                let calc=hmac_md5_local(&rknt,&msg);
                if calc==proof{
                    cracks.push(json!({"user":user,"domain":domain,"password":pw,"hashcat_netntlmv2":line}));
                    break
                }
            }
        }
        for c in cracks.iter(){
            for cred in credentials.iter_mut(){
                if cred["user"].as_str()==c["user"].as_str(){cred["cracked_password"]=json!(c["password"])}
            }
        }
        // NetNTLMv1 DES crack: response = DES(k1,c)+DES(k2,c)+DES(k3,c) from MD4 hash
        for (user,domain,ch,resp) in &ntlmv1_captures{
            if ntlmv1_cracked.len()>=6{break}
            let chb=hex::decode(ch).unwrap_or_default();let respb=hex::decode(resp).unwrap_or_default();
            if chb.len()!=8||respb.len()!=24{continue}
            let mut wordlist:Vec<String>=["password","123456","admin","test","secret","Password1","passw0rd","qwerty","letmein","changeme","welcome"].iter().map(|x|x.to_string()).collect();
            wordlist.extend(WPA_WORDLIST.lines().take(40000).map(|x|x.to_string()));
            for pw in &wordlist{
                if ls_crypto::ntlmv1_check(pw,&chb,&respb){
                    ntlmv1_cracked.push(json!({"user":user,"domain":domain,"password":pw}));
                    break
                }
            }
        }
        // Full chain: cracked NetNTLMv2 -> NTLMv2 session key -> SMB3 transform decryption.
        // Derives SMB 3.0/3.1.1 AES-128-CCM keys per direction and decrypts any
        // fdSMB transform packets, then reassembles transferred files by offset.
        let mut smb3_decrypted=0usize;let mut smb3_failed=0usize;let mut smb3_files=Vec::new();let mut smb3_msgs=Vec::new();
        if !cracks.is_empty(){
            let mut keymap=std::collections::BTreeMap::<String,Vec<u8>>::new();
            for c in &cracks{
                let line=c["hashcat_netntlmv2"].as_str().unwrap_or("");
                let parts=line.split(':').collect::<Vec<_>>();
                if parts.len()<6{continue}
                let cred=credentials.iter().find(|x|x["user"].as_str()==c["user"].as_str());
                let esk=cred.and_then(|x|x["session_key"].as_str()).unwrap_or("");
                if let Ok(keys)=ls_crypto::smb3_keys_from_password(c["password"].as_str().unwrap_or(""),c["user"].as_str().unwrap_or(""),c["domain"].as_str().unwrap_or(""),parts[4],esk){
                    for v in ["smb311","smb30"]{
                        for dir in ["server_to_client_key","client_to_server_key"]{
                            if let Some(k)=keys[v][dir].as_str(){if let Ok(kk)=hex::decode(k){keymap.insert(format!("{v}/{dir}"),kk);}}
                        }
                    }
                }
            }
            if !keymap.is_empty(){
                if let Ok(mut st)=db.conn.prepare("SELECT packet_no,payload FROM packets WHERE session_id=?1 AND protocol='tcp' AND (sport=445 OR dport=445) ORDER BY packet_no"){
                    if let Ok(rows)=st.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?))){
                        let mut file_data=std::collections::BTreeMap::<String,Vec<(u64,Vec<u8>)>>::new();
                        let mut fid_names=std::collections::BTreeMap::<String,String>::new();let mut last_create=String::new();
                        for r in rows.flatten(){
                            let (pn,payload)=r;
                            if !ls_crypto::smb2_is_transform(&payload){continue}
                            for (variant,key) in &keymap{
                                if let Some((_sid,plain))=ls_crypto::smb2_decrypt_transform(&payload,key){
                                    smb3_decrypted+=1;
                                    let mut starts=Vec::new();let mut scan=0usize;
                                    while scan+4<=plain.len(){if plain[scan..scan+4]==[0xfe,0x53,0x4d,0x42]{starts.push(scan);scan+=64}else{scan+=1}}
                                    for (mi,&pos) in starts.iter().enumerate(){
                                        let end=starts.get(mi+1).copied().map(|e|e.saturating_sub(4)).unwrap_or(plain.len()).min(plain.len());
                                        if end<=pos{continue}
                                        if let Some(v)=ls_crypto::smb2_parse_message(&plain[pos..end]){
                                            let mut v=v;v["packet_no"]=json!(pn);v["key_variant"]=json!(variant);
                                            if v["command"]=="create"&&v["is_response"]==false{if let Some(n)=v["file_name"].as_str(){last_create=n.to_string()}}
                                            if v["command"]=="create"&&v["is_response"]==true{if let Some(fid)=v["file_id"].as_str(){fid_names.insert(fid.to_string(),last_create.clone());}}
                                            if let Some(dh)=v["data_hex"].as_str(){
                                                let data=hex::decode(dh).unwrap_or_default();let off=v["file_offset"].as_u64().unwrap_or(0);
                                                let key2=v["file_id"].as_str().map(|f|f.to_string()).unwrap_or_else(||last_create.clone());
                                                if !data.is_empty(){file_data.entry(key2).or_default().push((off,data))}
                                            }
                                            if smb3_msgs.len()<500{smb3_msgs.push(v)}
                                        }
                                    }
                                    break;
                                }
                            }
                        }
                        for (key,chunks) in &file_data{
                            let mut sorted=chunks.clone();sorted.sort_by_key(|c|c.0);sorted.dedup_by_key(|c|c.0);
                            let mut buf=Vec::new();
                            for (off,data) in sorted{
                                if off as usize>buf.len(){buf.resize(off as usize,0)}
                                if off as usize+data.len()>buf.len(){buf.resize(off as usize+data.len(),0)}
                                buf[off as usize..off as usize+data.len()].copy_from_slice(&data);
                            }
                            if buf.len()<4{continue}
                            let name=fid_names.get(key).cloned().unwrap_or_else(||if key.contains('/')||key.contains('.')||key.contains('\\'){key.clone()}else{format!("file_{}",&key[..key.len().min(16)])});
                            let safe=name.rsplit(['\\','/']).next().unwrap_or("smb_file").chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'-'|'_'){c}else{'_'}).collect::<String>();
                            if db.store_file_artifact(session_id,"smb2_decrypted",&format!("smb2_decrypted_{safe}"),None,&buf,json!({"file_name":name})).is_ok(){
                                smb3_files.push(json!({"file_name":name,"artifact":format!("smb2_decrypted_{safe}"),"size":buf.len()}));
                            }
                        }
                    }
                }
            }
        }
        Ok(result("ntlm",json!({"messages":hits.len(),"auth_messages":credentials.len(),"hashcat_lines":hashcat_lines.len(),"cracked":cracks.len(),"smb3_decrypted":smb3_decrypted,"smb3_files":smb3_files.len()}),json!({"messages":hits,"credentials":credentials,"hashcat_netntlmv2":hashcat_lines,"hashcat_mode":5600,"cracked_passwords":cracks,"smb3_decrypted_packets":smb3_decrypted,"smb3_failed":smb3_failed,"smb3_files":smb3_files,"smb3_messages":smb3_msgs,"ntlmv1_cracked":ntlmv1_cracked,"note":"NetNTLMv2 弱口令自动爆破；成功密码可用于 SMB3 会话密钥推导，完整爆破用 hashcat 5600"})))
    }
}

fn hmac_sha1_local(key:&[u8],data:&[u8])->Vec<u8>{
    use sha1::Digest as _;
    let mut k=key.to_vec();
    if k.len()>64{k=sha1::Sha1::digest(&k).to_vec()}
    k.resize(64,0);
    let ipad=k.iter().map(|b|b^0x36).collect::<Vec<_>>();
    let opad=k.iter().map(|b|b^0x5c).collect::<Vec<_>>();
    let mut inner=ipad;inner.extend_from_slice(data);
    let ih=sha1::Sha1::digest(&inner);
    let mut outer=opad;outer.extend_from_slice(&ih);
    sha1::Sha1::digest(&outer).to_vec()
}

fn ntlm_secbuf(msg:&[u8],off:usize)->Option<Vec<u8>>{
    if off+8>msg.len(){return None}
    let len=u16::from_le_bytes([msg[off],msg[off+1]]) as usize;let pos=u32::from_le_bytes([msg[off+4],msg[off+5],msg[off+6],msg[off+7]]) as usize;
    if pos+len>msg.len(){return None}
    Some(msg[pos..pos+len].to_vec())
}
fn ntlm_text(bytes:&[u8],unicode:bool)->String{if unicode{decode_utf16le(bytes)}else{String::from_utf8_lossy(bytes).trim_end_matches('\0').to_string()}}
fn parse_ntlm_message(msg:&[u8])->Option<serde_json::Value>{
    if msg.len()<12{return None}
    let typ=u32::from_le_bytes([msg[8],msg[9],msg[10],msg[11]]);
    let mut out=json!({"message_type":typ});
    match typ{
        1=>{
            if msg.len()>=16{let flags=u32::from_le_bytes([msg[12],msg[13],msg[14],msg[15]]);out["flags"]=json!(format!("0x{:08x}",flags))}
        }
        2=>{
            if let Some(target)=ntlm_secbuf(msg,12){out["target_name"]=json!(ntlm_text(&target,true))}
            if msg.len()>=32{out["server_challenge"]=json!(hex::encode(&msg[24..32]))}
            if let Some(info)=ntlm_secbuf(msg,40){out["target_info"]=json!(hex::encode(info))}
        }
        3=>{
            let lm=ntlm_secbuf(msg,12).unwrap_or_default();let nt=ntlm_secbuf(msg,20).unwrap_or_default();
            let domain=ntlm_secbuf(msg,28).unwrap_or_default();let user=ntlm_secbuf(msg,36).unwrap_or_default();let host=ntlm_secbuf(msg,44).unwrap_or_default();
            let unicode=msg.len()>=64&&(u32::from_le_bytes([msg[60],msg[61],msg[62],msg[63]])&1)!=0||user.iter().skip(1).step_by(2).filter(|x|**x==0).count()>user.len()/4;
            out["domain"]=json!(ntlm_text(&domain,unicode));out["user"]=json!(ntlm_text(&user,unicode));out["workstation"]=json!(ntlm_text(&host,unicode));
            out["lm_response"]=json!(hex::encode(lm));out["nt_response"]=json!(hex::encode(nt));
            if let Some(key)=ntlm_secbuf(msg,52){out["session_key"]=json!(hex::encode(key))}
        }
        _=>{}
    }
    Some(out)
}

fn find_subslice(hay:&[u8],needle:&[u8])->Option<usize>{hay.windows(needle.len()).position(|w|w==needle)}
fn printable_strings(p:&[u8])->Vec<String>{let re=regex::bytes::Regex::new("[ -~]{4,80}").unwrap();re.find_iter(p).take(12).map(|m|String::from_utf8_lossy(m.as_bytes()).to_string()).collect()}

pub struct UdpExfilAnalyzer;
impl PcapAnalyzer for UdpExfilAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"udp_exfil",name:"UDP 外传",group:AnalyzerGroup::Threat,description:"大 payload UDP、长 DNS label 和高频小包外传线索",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT packet_no,src,dst,sport,dport,length(payload),payload FROM packets WHERE session_id=?1 AND protocol='udp'").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Option<i64>>(3)?,r.get::<_,Option<i64>>(4)?,r.get::<_,i64>(5)?,r.get::<_,Vec<u8>>(6)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut items=Vec::new();
        // Generic UDP flow reassembly: exfil/challenge data split across datagrams
        // reassembles into files/flags only after concatenation in packet order.
        let mut flows=std::collections::BTreeMap::<(String,String,i64,i64),(Vec<u8>,usize)>::new();
        for r in rows{let (packet_no,src,dst,sport,dport,len,payload)=r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;let long_label=String::from_utf8_lossy(&payload).split(|c:char|!c.is_ascii_alphanumeric()&&c!='-'&&c!='.').any(|x|x.len()>=32);if len>=512||long_label{items.push(json!({"packet_no":packet_no,"src":src,"dst":dst,"sport":sport,"dport":dport,"len":len,"long_label":long_label}))}
            let sp=sport.unwrap_or(0);let dp=dport.unwrap_or(0);
            if sp==53||dp==53||sp==123||dp==123{continue}
            if payload.is_empty(){continue}
            let key=(src.clone().unwrap_or_default(),dst.clone().unwrap_or_default(),sp,dp);
            let e=flows.entry(key).or_default();
            e.0.extend_from_slice(&payload);e.1+=1;
        }
        let mut reassembled=0usize;
        for ((src,dst,sp,dp),(blob,count)) in flows.iter(){
            if *count<4||blob.len()<64||blob.len()>64*1024*1024{continue}
            let clean=|x:&str|x.chars().map(|c|if c.is_ascii_alphanumeric(){c}else{'_'}).take(24).collect::<String>();
            let name=format!("udpflow_{}_{}_{}_{}.bin",clean(src),clean(dst),sp,dp);
            if db.store_file_artifact(session_id,"udp_flow_reassembly",&name,None,blob,json!({"src":src,"dst":dst,"sport":sp,"dport":dp,"packets":count})).is_ok(){reassembled+=1}
        }
        Ok(result("udp_exfil",json!({"items":items.len(),"reassembled_flows":reassembled}),json!({"items":items})))
    }
}

pub struct FakeTlsAnalyzer;
impl PcapAnalyzer for FakeTlsAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"fake_tls",name:"伪装 TLS",group:AnalyzerGroup::Threat,description:"443/8443 端口但非 TLS record 的明文或私有协议线索",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;let mut items=Vec::new();
        if let Some(arr)=streams.as_array(){for s in arr{if ![443,8443,9443].iter().any(|p|s["port_a"].as_i64()==Some(*p)||s["port_b"].as_i64()==Some(*p)){continue}let sid=s["stream_id"].as_i64().unwrap_or(0);let chunks=db.stream_payloads(session_id,sid)?;let mut data=Vec::new();for (_,p) in chunks.iter(){data.extend_from_slice(p)}if data.len()>4&&!(data[0]==0x16&&data[1]==3){items.push(json!({"stream_id":sid,"preview":lossy_preview(&data,256)}))}}}
        Ok(result("fake_tls",json!({"streams":items.len()}),json!({"streams":items})))
    }
}

pub struct C2Analyzer;
impl PcapAnalyzer for C2Analyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"c2",name:"C2 会话",group:AnalyzerGroup::Threat,description:"重复外联、小包心跳、固定间隔和可疑端点基础识别",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;let mut bydst=std::collections::BTreeMap::<String,Vec<serde_json::Value>>::new();
        if let Some(arr)=streams.as_array(){for s in arr{let dst=format!("{}:{}",s["endpoint_b"].as_str().unwrap_or("?"),s["port_b"].as_i64().unwrap_or(0));bydst.entry(dst).or_default().push(s.clone())}}
        let mut suspects=Vec::new();for (dst,ss) in bydst{if ss.len()>=3{suspects.push(json!({"endpoint":dst,"sessions":ss.len(),"reason":" repeated destination sessions"}))}else if ss.len()==1{let s=&ss[0];let total=s["bytes_a_to_b"].as_i64().unwrap_or(0)+s["bytes_b_to_a"].as_i64().unwrap_or(0);if total<2048&&s["port_b"].as_i64().map(|p|p>1024).unwrap_or(false){suspects.push(json!({"endpoint":dst,"sessions":1,"reason":"small high-port exchange"}))}}}
        Ok(result("c2",json!({"suspects":suspects.len()}),json!({"suspects":suspects})))
    }
}

pub struct AttackTimelineAnalyzer;
impl PcapAnalyzer for AttackTimelineAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"attack_timeline",name:"攻击时间线",group:AnalyzerGroup::Threat,description:"按时间聚合扫描、注入、爆破和可疑模块命中",default_enabled:false,heavy:true}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let modules=db.load_module_results(session_id)?;let mut events=Vec::new();
        if let Some(arr)=modules.as_array(){for m in arr{if ["sqli","webshell","cmdi","scanner","web_brute_force","reverse_shell","secrets"].contains(&m["module_id"].as_str().unwrap_or("")){events.push(json!({"module":m["module_id"],"summary":m["summary"]}))}}}
        Ok(result("attack_timeline",json!({"events":events.len()}),json!({"events":events,"note":"当前为模块级聚合，未精细到包级时间戳"})))
    }
}

#[derive(Debug,Clone)]
pub struct DerNode{
    pub class:u8,
    pub tag:u32,
    pub constructed:bool,
    pub value:Vec<u8>,
    pub children:Vec<DerNode>,
}

pub fn parse_der(data:&[u8])->Vec<DerNode>{
    let mut pos=0usize;let mut out=Vec::new();
    while pos+2<=data.len(){
        let b0=data[pos];pos+=1;
        let class=b0>>6;let constructed=b0&0x20!=0;
        let mut tag=(b0&0x1f) as u32;
        if tag==0x1f{
            tag=0;
            loop{
                if pos>=data.len(){return out}
                let tb=data[pos];pos+=1;
                tag=(tag<<7)|(tb&0x7f) as u32;
                if tb&0x80==0{break}
            }
        }
        if pos>=data.len(){break}
        let lb=data[pos];pos+=1;
        let len=if lb&0x80==0{lb as usize}else{
            let n=(lb&0x7f) as usize;
            if n==0||n>4||pos+n>data.len(){break}
            let mut l=0usize;for i in 0..n{l=(l<<8)|data[pos+i] as usize}
            pos+=n;l
        };
        if pos+len>data.len(){break}
        let value=data[pos..pos+len].to_vec();
        pos+=len;
        let children=if constructed{parse_der(&value)}else{Vec::new()};
        out.push(DerNode{class,tag,constructed,value,children});
    }
    out
}

pub fn find_encrypted_data(nodes:&[DerNode],results:&mut Vec<(i64,Vec<u8>)>){
    for n in nodes{
        if n.constructed{
            if n.class==0&&n.tag==16&&n.children.len()>=2{
                let mut etype=None;let mut cipher=None;
                for c in &n.children{
                    if c.class==2&&c.tag==0{
                        if let Some(i)=c.children.iter().find(|x|x.class==0&&x.tag==2){
                            if i.value.len()<=4{etype=Some(i.value.iter().fold(0i64,|a,b|(a<<8)|*b as i64))}
                        }
                    }
                    if c.class==2&&c.tag==2{
                        if let Some(o)=c.children.iter().find(|x|x.class==0&&x.tag==4){
                            cipher=Some(o.value.clone())
                        }
                    }
                }
                if let (Some(e),Some(c))=(etype,cipher){
                    if c.len()>24{results.push((e,c))}
                }
            }
            find_encrypted_data(&n.children,results);
        }
    }
}

pub fn extract_kerberoast(payload:&[u8])->Option<serde_json::Value>{
    for (tagbyte,kind) in [(0x6bu8,"AS-REP"),(0x6d,"TGS-REP")]{
        if let Some(start)=payload.iter().position(|b|*b==tagbyte){
            let nodes=parse_der(&payload[start..]);
            let mut ciphers=Vec::new();
            find_encrypted_data(&nodes,&mut ciphers);
            for (etype,cipher) in ciphers{
                if cipher.len()>32{
                    let first16=hex::encode(&cipher[..16]);let rest=hex::encode(&cipher[16..]);
                    return Some(json!({"kind":kind,"etype":etype,"cipher_len":cipher.len(),"checksum16":first16,"edata":rest}))
                }
            }
        }
    }
    None
}

pub struct KerberosAnalyzer;

fn krb_tcp_messages(data:&[u8])->Vec<&[u8]>{
    let mut out=Vec::new();let mut pos=0usize;
    while pos+4<=data.len(){
        let len=u32::from_be_bytes(data[pos..pos+4].try_into().unwrap()) as usize;
        if (8..=16*1024*1024).contains(&len)&&pos+4+len<=data.len(){
            out.push(&data[pos+4..pos+4+len]);pos+=4+len;
        }else{pos+=1}
    }
    out
}

fn kerberos_strings(payload:&[u8])->Vec<String>{
    let mut strings=Vec::new();let mut cur=Vec::new();
    for b in payload{if b.is_ascii_graphic()&&(*b!=b'|'&&*b!=b'{'&&*b!=b'}'){cur.push(*b)}else{if cur.len()>=4{strings.push(String::from_utf8_lossy(&cur).to_string())}cur.clear()}}
    if cur.len()>=4{strings.push(String::from_utf8_lossy(&cur).to_string())}
    strings
}

impl PcapAnalyzer for KerberosAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"kerberos",name:"Kerberos",group:AnalyzerGroup::Threat,description:"Kerberos AS/TGS 消息类型、realm、principal、TCP 分片重组和加密类型线索",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT packet_no,payload FROM packets WHERE session_id=?1 AND (sport=88 OR dport=88) ORDER BY packet_no").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let msgtypes=[(0x6au8,"AS-REQ"),(0x6b,"AS-REP"),(0x6c,"TGS-REQ"),(0x6d,"TGS-REP"),(0x6e,"AP-REQ"),(0x6f,"AP-REP"),(0x7e,"KRB-ERROR"),(0x7b,"KRB-SAFE"),(0x7d,"KRB-PRIV")];
        let etypes=[(1u8,"des-cbc-crc"),(3,"des-cbc-md5"),(17,"aes128-cts-hmac-sha1-96"),(18,"aes256-cts-hmac-sha1-96"),(23,"rc4-hmac"),(24,"rc4-hmac-exp"),(25,"camellia128"),(26,"camellia256")];
        let mut observations=Vec::<(i64,String,Vec<u8>)>::new();
        for r in rows{
            let (pn,raw)=r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            let framed=krb_tcp_messages(&raw);
            if !framed.is_empty(){for m in framed{observations.push((pn,"packet".into(),m.to_vec()))}}else if raw.len()>8&&raw[0]==0&&(u32::from_be_bytes(raw[0..4].try_into().unwrap()) as usize+4)==raw.len(){observations.push((pn,"packet".into(),raw[4..].to_vec()))}else{observations.push((pn,"packet".into(),raw))}
        }
        let mut stream_hits=0u64;
        if let Ok(streams)=db.list_streams(session_id){
            if let Some(arr)=streams.as_array(){
                for st in arr{
                    if st["transport"].as_str()!=Some("tcp"){continue}
                    if st["port_a"].as_i64()!=Some(88)&&st["port_b"].as_i64()!=Some(88){continue}
                    let sid=st["stream_id"].as_i64().unwrap_or(0);
                    if let Ok(chunks)=db.stream_payloads(session_id,sid){
                        let mut directions=std::collections::BTreeMap::<u8,Vec<u8>>::new();
                        for (dir,data) in chunks.iter(){directions.entry(*dir).or_default().extend_from_slice(data)}
                        for (dir,data) in directions{
                            for msg in krb_tcp_messages(&data){
                                stream_hits+=1;observations.push((0,format!("tcp_stream_{sid}_dir{dir}"),msg.to_vec()));
                            }
                        }
                    }
                }
            }
        }
        let mut msg_counts=std::collections::BTreeMap::<String,u64>::new();let mut realms=std::collections::BTreeSet::new();let mut principals=std::collections::BTreeSet::new();let mut etype_set=std::collections::BTreeSet::new();let mut packets=Vec::new();let mut seen=std::collections::BTreeSet::<Vec<u8>>::new();
        for (pn,origin,payload) in observations{
            if payload.len()<8||!seen.insert(payload.clone()){continue}
            let mut found_type=None;
            for (tag,name) in msgtypes{if payload.iter().take(12).any(|b|*b==tag){found_type=Some(name);*msg_counts.entry(name.into()).or_insert(0)+=1;break}}
            let mut et=Vec::new();
            for w in payload.windows(3){
                if w[0]==0x02&&w[1]==0x01{if let Some((_,name))=etypes.iter().find(|(v,_)|*v==w[2]){etype_set.insert(*name);et.push(*name)}}
            }
            let strings=kerberos_strings(&payload);
            for st in strings.iter().filter(|x|x.len()<=64&&x.chars().all(|c|c.is_ascii_alphanumeric()||c=='.'||c=='-'||c=='_'||c=='@'||c=='/'||c=='$')){
                let clean=st.trim_matches(|c:char|c=='.');
                if clean.chars().all(|c|c.is_uppercase()||c.is_ascii_digit()||c=='.'||c=='-'||c=='_')&&clean.contains('.'){realms.insert(clean.to_string());}
                else if clean.len()>=3&&!clean.chars().all(|c|c.is_ascii_digit())&&(!clean.contains('.')||clean.contains('/')){principals.insert(clean.to_string());}
            }
            let roast=extract_kerberoast(&payload);
            if packets.len()<100{packets.push(json!({"packet_no":pn,"origin":origin,"msg_type":found_type,"etypes":et,"strings":strings.into_iter().filter(|x|x.len()<=64).take(15).collect::<Vec<_>>() ,"kerberoast":roast}))}
        }
        let mut hashcat=Vec::new();let mut roast_blobs=Vec::<(String,Vec<u8>,Vec<u8>,String,String)>::new();
        let mut aes_roast_blobs=Vec::<(Vec<u8>,String,String)>::new();
        for pk in &packets{
            if let Some(r)=pk.get("kerberoast").and_then(|x|if x.is_null(){None}else{Some(x)}){
                let realm=realms.iter().next().cloned().unwrap_or_default();
                let user=principals.iter().find(|x|!x.ends_with('$')&&!x.contains('/')).cloned().unwrap_or_default();
                let spn=principals.iter().find(|x|x.contains('/')).cloned().unwrap_or_else(||"krbtgt".to_string());
                if r["etype"].as_i64()==Some(23){
                    let csum_b=hex::decode(r["checksum16"].as_str().unwrap_or("")).unwrap_or_default();
                    let edata_b=hex::decode(r["edata"].as_str().unwrap_or("")).unwrap_or_default();
                    if csum_b.len()==16&&!edata_b.is_empty(){roast_blobs.push((r["kind"].as_str().unwrap_or("").to_string(),csum_b.clone(),edata_b.clone(),user.clone(),realm.clone()))}
                    if [17,18].contains(&r["etype"].as_i64().unwrap_or(0)){
                        let mut full=csum_b.clone();full.extend_from_slice(&edata_b);
                        aes_roast_blobs.push((full,user.clone(),realm.clone()));
                    }
                    if r["kind"].as_str()==Some("TGS-REP"){
                        hashcat.push(format!("$krb5tgs$23$*{}${}${}*${}${}",user,realm,spn,r["checksum16"].as_str().unwrap_or(""),r["edata"].as_str().unwrap_or("")))
                    }else{
                        hashcat.push(format!("$krb5asrep$23${}@{}:{}${}",user,realm,r["checksum16"].as_str().unwrap_or(""),r["edata"].as_str().unwrap_or("")))
                    }
                }
            }
        }

        // offline rc4-hmac (etype 23) roast crack: K1=HMAC(MD4(utf16le(pw)),usage),
        // K3=HMAC(K1,checksum), plaintext=RC4(K3,edata), verify HMAC(K1,plain)==checksum
        let mut krb_cracked=Vec::new();
        for (kind,csum,edata,user,realm) in &roast_blobs{
            let usage:u32=if kind=="TGS-REP"{8}else{3};
            let mut wordlist:Vec<String>=["password","123456","admin","test","secret","Password1","password123","Passw0rd","P@ssw0rd","qwerty","letmein","changeme","Summer2020","Winter2021"].iter().map(|x|x.to_string()).collect();
            wordlist.extend(WPA_WORDLIST.lines().take(40000).map(|x|x.to_string()));
            for pw in &wordlist{
                let key=ls_crypto::ntlm_hash(pw);
                let k1=hmac_md5_local(&key,&usage.to_le_bytes());
                let k3=hmac_md5_local(&k1,csum);
                let plain=ls_crypto::rc4_crypt(&k3,edata);
                let verify=hmac_md5_local(&k1,&plain);
                if verify[..16]==csum[..]{
                    krb_cracked.push(json!({"kind":kind,"user":user,"realm":realm,"password":pw}));
                    break
                }
            }
        }
        for (cipher,user,realm) in &aes_roast_blobs{
            let salt=format!("{realm}{user}").into_bytes();
            let mut wordlist:Vec<String>=["password","password123","admin","123456","test","nighthawk","secret"].iter().map(|x|x.to_string()).collect();
            wordlist.extend(WPA_WORDLIST.lines().take(40000).map(|x|x.to_string()));
            for pw in &wordlist{
                if ls_crypto::krb5_aes_check(pw,&salt,17,3,cipher)||ls_crypto::krb5_aes_check(pw,&salt,18,3,cipher)||ls_crypto::krb5_aes_check(pw,&salt,17,8,cipher)||ls_crypto::krb5_aes_check(pw,&salt,18,8,cipher){
                    krb_cracked.push(json!({"kind":"aes","user":user,"realm":realm,"password":pw}));
                    break
                }
            }
        }
        Ok(result("kerberos",json!({"packets":packets.len(),"stream_messages":stream_hits,"realms":realms.len(),"principals":principals.len(),"roastable":hashcat.len(),"cracked":krb_cracked.len()}),json!({"packets":packets,"msg_type_counts":msg_counts,"realms":realms,"principals":principals,"encryption_types":etype_set,"hashcat_lines":hashcat,"cracked_passwords":krb_cracked,"hashcat_modes":{"krb5tgs":13100,"krb5asrep":18200},"note":"etype23 RC4-HMAC 可直接爆破；AES etype 17/18 格式为 19900/19700 需完整 principal；TCP 88 流已按 4 字节长度前缀跨分片重组"})))
    }
}


fn pmkids_from_rsn_ie(data:&[u8])->Vec<Vec<u8>>{
    let mut out=Vec::new();
    if data.len()<20||data[0]!=0x30{return out}
    let end=(2+data[1] as usize).min(data.len());
    let body=&data[2..end];
    if body.len()<18{return out}
    let mut pos=2+4;
    if body.len()<pos+2{return out}
    let pair_count=u16::from_le_bytes([body[pos],body[pos+1]]) as usize;pos+=2+4*pair_count;
    if body.len()<pos+2{return out}
    let akm_count=u16::from_le_bytes([body[pos],body[pos+1]]) as usize;pos+=2+4*akm_count;
    if body.len()<pos+4{return out}
    pos+=2;
    let pmkid_count=u16::from_le_bytes([body[pos],body[pos+1]]) as usize;pos+=2;
    for _ in 0..pmkid_count{
        if body.len()<pos+16{break}
        out.push(body[pos..pos+16].to_vec());pos+=16;
    }
    out
}

fn pmkids_from_key_data(data:&[u8])->Vec<Vec<u8>>{
    let mut out=pmkids_from_rsn_ie(data);
    for pos in 0..data.len().saturating_sub(21){
        if data[pos..pos+6]==[0xdd,0x14,0x00,0x0f,0xac,0x04]{
            out.push(data[pos+6..pos+22].to_vec());
        }
    }
    out.sort();out.dedup();out
}

fn assoc_frame_info(frame:&[u8])->(Option<String>,Vec<Vec<u8>>){
    let mut pmkids=Vec::new();let mut ssid=None;
    if frame.len()<24{return (ssid,pmkids)}
    let fc=u16::from_le_bytes([frame[0],frame[1]]);
    if (fc>>2)&3!=0{return (ssid,pmkids)}
    let subtype=(fc>>4)&15;
    let mut pos=match subtype{0=>28,1=>30,2=>34,_=>return (ssid,pmkids)};
    while pos+2<=frame.len(){
        let tag=frame[pos];let len=frame[pos+1] as usize;
        if pos+2+len>frame.len(){break}
        if tag==0{ssid=Some(String::from_utf8_lossy(&frame[pos+2..pos+2+len]).to_string())}
        if tag==0x30{pmkids.extend(pmkids_from_rsn_ie(&frame[pos..pos+2+len]))}
        pos+=2+len;
    }
    pmkids.sort();pmkids.dedup();(ssid,pmkids)
}

pub struct WiFiAnalyzer;
impl PcapAnalyzer for WiFiAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"wifi",name:"WiFi",group:AnalyzerGroup::IcsIot,description:"802.11 beacon/probe SSID、BSSID、deauth 风暴、WPA 四次握手/PMKID 识别、弱口令首轮爆破、hashcat 22000 证据和 CCMP/TKIP 自动解密",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT packet_no,ts_ns,protocol,src,dst,summary_json,payload FROM packets WHERE session_id=?1 AND protocol IN ('wlan_mgmt','wlan_data','eapol','wlan') ORDER BY packet_no").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?,r.get::<_,Option<String>>(3)?,r.get::<_,Option<String>>(4)?,r.get::<_,String>(5)?,r.get::<_,Vec<u8>>(6)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut ssids=std::collections::BTreeMap::<String,serde_json::Value>::new();let mut deauth=0u64;let mut disassoc=0u64;let mut mgmt_counts=std::collections::BTreeMap::<String,u64>::new();
        let mut handshakes=std::collections::BTreeMap::<String,serde_json::Value>::new();let mut total=0u64;
        let mut eapol_payloads=Vec::<(i64,Vec<u8>)>::new();
        let mut data_payloads=Vec::<(i64,Vec<u8>)>::new();
        let mut wep_payloads=Vec::<(i64,Vec<u8>)>::new();
        struct PmkidHit{pn:i64,src:String,dst:String,ap:String,client:String,pmkid:Vec<u8>}
        let mut pmkid_hits=Vec::<PmkidHit>::new();
        for r in rows{
            let (pn,ts_ns,proto,src,dst,sumtxt,payload)=r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            total+=1;let sum:serde_json::Value=serde_json::from_str(&sumtxt).unwrap_or_default();
            if proto=="eapol"{eapol_payloads.push((pn,payload.clone()))}
            if proto=="wlan_data"{
                if data_payloads.len()<4000{data_payloads.push((pn,payload.clone()))}
                if wep_payloads.len()<600_000&&ls_crypto::wep_frame_info(&payload).is_some(){wep_payloads.push((ts_ns,payload.clone()))}
            }
            if proto=="wlan_mgmt"{
                let (assoc_ssid,assoc_pmkids)=assoc_frame_info(&payload);
                let fc=u16::from_le_bytes([payload[0],payload[1]]);let subtype=(fc>>4)&15;
                let assoc_bssid=match subtype{0|2=>dst.clone(),1=>src.clone(),_=>None};
                if !assoc_pmkids.is_empty(){
                    let (ap,client)=if subtype==1{(src.clone().unwrap_or_default(),dst.clone().unwrap_or_default())}else{(dst.clone().unwrap_or_default(),src.clone().unwrap_or_default())};
                    for pmkid in assoc_pmkids{pmkid_hits.push(PmkidHit{pn,src:src.clone().unwrap_or_default(),dst:dst.clone().unwrap_or_default(),ap:ap.clone(),client:client.clone(),pmkid})}
                }
                let mt=sum["mgmt_type"].as_str().unwrap_or("other");*mgmt_counts.entry(mt.into()).or_insert(0)+=1;
                if mt=="deauth"{deauth+=1}
                if mt=="disassoc"{disassoc+=1}
                if let Some(ssid)=sum["ssid"].as_str().or(assoc_ssid.as_deref()){
                    if !ssid.is_empty(){
                        let e=ssids.entry(ssid.to_string()).or_insert_with(||json!({"ssid":ssid,"bssids":[],"channels":[],"frames":0}));
                        e["frames"]=json!(e["frames"].as_u64().unwrap_or(0)+1);
                        if let Some(b)=sum["bssid"].as_str().or(assoc_bssid.as_deref()){let arr=e["bssids"].as_array().cloned().unwrap_or_default();if !arr.iter().any(|x|x.as_str()==Some(b)){let mut v=arr;v.push(json!(b));e["bssids"]=json!(v)}}
                        if let Some(c)=sum["channel"].as_u64(){let arr=e["channels"].as_array().cloned().unwrap_or_default();if !arr.iter().any(|x|x.as_u64()==Some(c)){let mut v=arr;v.push(json!(c));e["channels"]=json!(v)}}
                    }
                }
            }
            if proto=="eapol"{
                if let Some(hs)=sum.get("wpa_handshake"){
                    let a=src.clone().unwrap_or_default();let b=dst.clone().unwrap_or_default();
                    let key=if a<b{format!("{a}<->{b}")}else{format!("{b}<->{a}")};
                    let e=handshakes.entry(key).or_insert_with(||json!({"messages":[],"frames":[]}));
                    let m=hs["message_guess"].as_u64().unwrap_or(0);
                    let mut msgs=e["messages"].as_array().cloned().unwrap_or_default();
                    if !msgs.iter().any(|x|x.as_u64()==Some(m)){msgs.push(json!(m));e["messages"]=json!(msgs)}
                    let mut fr=e["frames"].as_array().cloned().unwrap_or_default();fr.push(json!(pn));e["frames"]=json!(fr);
                }
            }
        }
        let mut hs_out=Vec::new();
        for (pair,e) in handshakes{
            let msgs=e["messages"].as_array().cloned().unwrap_or_default().iter().filter_map(|x|x.as_u64()).collect::<Vec<_>>();
            let crackable=msgs.contains(&1)&&msgs.contains(&2);
            hs_out.push(json!({"pair":pair,"messages":msgs,"crackable_m1_m2":crackable,"frame_count":e["frames"].as_array().map(|x|x.len()).unwrap_or(0)}));
        }
        // Small offline first-pass dictionary.  This intentionally is not a full
        // rockyou clone; it covers common WPA training/CTF passwords and leaves
        // larger offline cracking to hashcat/aircrack workflows.

        let weak=[
            "Induction","12345678","password","1234567890","qwerty123","letmein123","iloveyou","admin123","wifipassword","passphrase","123456789","00000000",
            "password123","qwertyuiop","football","baseball","welcome1","monkey","dragon","master","sunshine","princess","starwars","superman","batman","mickeymouse",
            "charlie","donald","jordan","michael","freedom","whatever","trustno1","killer","ninja","mustang","chelsea","liverpool","arsenal","winter","summer","spring","autumn",
            "chicken","pepper","ginger","muffin","cookie","pokemon","digimon","naruto","spongebob","linksys","netgear","wireless","internet","homewifi","wifi1234",
            "0123456789","12345678910","0987654321","qazwsxedc","zxcvbnm","asdfghjkl"
        ];
        let mut ssid_by_bssid=std::collections::BTreeMap::<String,String>::new();
        for e in ssids.values(){
            if let (Some(ssid),Some(arr))=(e["ssid"].as_str(),e["bssids"].as_array()){
                for b in arr{if let Some(bstr)=b.as_str(){ssid_by_bssid.insert(bstr.to_string(),ssid.to_string());}}
            }
        }
        let macb=|s:&str|->Vec<u8>{s.split(':').filter_map(|h|u8::from_str_radix(h,16).ok()).collect()};
        let mut pmkid_evidence=Vec::new();
        let mut pmkid_cracks=Vec::new();
        // auto WPA decrypt: weak-password crack + frame decryption, decrypted blob stored as artifact for the post-pass flag scan
        let mut wpa_auto=serde_json::Value::Null;
        if !eapol_payloads.is_empty(){
            struct Hs{pn:i64,src:String,dst:String,keyinfo:u16,replay:u64,nonce:Vec<u8>,mic:Vec<u8>,eapol:Vec<u8>}
            let mut m1s=Vec::new();let mut m2s=Vec::new();
            let macstr=|b:&[u8]|->String{b.iter().map(|x|format!("{:02x}",x)).collect::<Vec<_>>().join(":")};
            for (pn,frame) in &eapol_payloads{
                if frame.len()<24+8+99{continue}
                let fc=u16::from_le_bytes([frame[0],frame[1]]);
                let tods=fc&0x0100!=0;let fromds=fc&0x0200!=0;
                let subtype=(fc>>4)&15;
                let hdrlen=if tods&&fromds{30}else{24};let qos=if subtype&0x8!=0{2}else{0};
                let off=hdrlen+qos;
                if frame.len()<off+8+99||!(frame[off]==0xaa&&frame[off+1]==0xaa){continue}
                if u16::from_be_bytes([frame[off+6],frame[off+7]])!=0x888e{continue}
                let base=off+8;
                if frame[base+1]!=3{continue}
                let keyinfo=u16::from_be_bytes([frame[base+5],frame[base+6]]);
                let replay=u64::from_be_bytes(frame[base+9..base+17].try_into().unwrap_or([0;8]));
                let nonce=frame[base+17..base+49].to_vec();
                let mic=frame[base+81..base+97].to_vec();
                let elen=4+u16::from_be_bytes([frame[base+2],frame[base+3]]) as usize;
                let end=(base+elen).min(frame.len());
                let kdlen=u16::from_be_bytes([frame[base+97],frame[base+98]]) as usize;
                let kd_end=(base+99+kdlen).min(end);
                if base+99<kd_end{
                    for pmkid in pmkids_from_key_data(&frame[base+99..kd_end]){
                        pmkid_hits.push(PmkidHit{pn:*pn,src:macstr(&frame[10..16]),dst:macstr(&frame[4..10]),ap:macstr(&frame[10..16]),client:macstr(&frame[4..10]),pmkid});
                    }
                }
                let hs=Hs{pn:*pn,src:macstr(&frame[10..16]),dst:macstr(&frame[4..10]),keyinfo,replay,nonce,mic,eapol:frame[base..end].to_vec()};
                let ack=keyinfo&0x0080!=0;let mic_set=keyinfo&0x0100!=0;
                let nz=hs.nonce.iter().all(|b|*b==0);
                if ack&&!mic_set{m1s.push(hs)}else if !ack&&mic_set&&!nz{m2s.push(hs)}
            }
            let flagre=regex::bytes::Regex::new(r"(?i)\b[a-z0-9_]*(?:ctf|flag|key)\{[\x20-\x7a\x7c\x7e]{4,256}\}").unwrap();
            'outer: for m2 in &m2s{
                let m1=m1s.iter().find(|m1|m1.replay==m2.replay&&(m1.src==m2.dst||m1.dst==m2.dst)).or_else(||m1s.iter().find(|m1|m1.src==m2.dst||m1.dst==m2.dst));
                let Some(m1)=m1 else{continue};
                let ap=if m1.keyinfo&0x0080!=0{&m1.src}else{&m2.dst};
                let client=if ap==&m1.src{&m1.dst}else{&m2.src};
                let Some(essid)=ssid_by_bssid.get(ap).cloned().or_else(||ssids.keys().next().cloned()) else{continue};
                let mut eapol=m2.eapol.clone();
                if eapol.len()>=97{for i in 81..97{eapol[i]=0}}
                let aa=macb(ap);let sa=macb(client);
                if aa.len()!=6||sa.len()!=6{continue}
                let wordlist:Vec<String>=weak.iter().map(|x|x.to_string()).chain(WPA_WORDLIST.lines().map(|x|x.to_string())).collect();
                let found=std::sync::Mutex::new(None::<String>);
                let nthreads=std::thread::available_parallelism().map(|n|n.get()).unwrap_or(4).min(8);
                let essid_r=&essid;let aa_r=&aa;let sa_r=&sa;let m1n_r=&m1.nonce;let m2n_r=&m2.nonce;let eapol_r=&eapol;let mic_r=&m2.mic;
                std::thread::scope(|scope|{
                    let chunk=(wordlist.len()+nthreads-1)/nthreads;
                    let mut handles=Vec::new();
                    for part in wordlist.chunks(chunk.max(1)){
                        let found=&found;let essid=essid_r;let aa=aa_r;let sa=sa_r;let m1n=m1n_r;let m2n=m2n_r;let eapol=eapol_r;let mic=mic_r;
                        handles.push(scope.spawn(move||{
                            for pw in part{
                                if found.lock().unwrap().is_some(){return}
                                if ls_crypto::wpa_try_password(pw,essid,aa,sa,m1n,m2n,eapol,mic){
                                    *found.lock().unwrap()=Some(pw.clone());return
                                }
                            }
                        }));
                    }
                    for h in handles{let _=h.join();}
                });
                if let Some(pw)=found.into_inner().unwrap(){
                        let pmk=ls_crypto::wpa_pmk(&pw,&essid);
                        let ptk=ls_crypto::wpa_ptk(&pmk,&aa,&sa,&m1.nonce,&m2.nonce);
                        let tk=ptk[32..48].to_vec();
                        let mut decrypted_count=0usize;let mut dec_bytes=Vec::new();let mut hits=Vec::new();
                        let mut tcp_flows=std::collections::BTreeMap::<(Vec<u8>,Vec<u8>,u16,u16),(Vec<u8>,u32)>::new();
                        for (_pn,frame) in &data_payloads{
                            if let Some((dec,_etype))=ls_crypto::wpa_ccmp_decrypt(frame,&tk).or_else(||ls_crypto::wpa_tkip_decrypt(frame,&tk)){
                                decrypted_count+=1;
                                if let Some(m)=flagre.find(&dec){hits.push(String::from_utf8_lossy(m.as_bytes()).to_string())}
                                if dec_bytes.len()<1024*1024{dec_bytes.extend_from_slice(&dec)}
                                // re-parse decrypted MSDU: LLC SNAP (aa aa 03 00 00 00 + ethertype)
                                // -> IPv4 TCP -> payload, reassemble per-flow for file carving/flags.
                                if dec.len()>8+20+20&&dec[..3]==[0xaa,0xaa,0x03]{
                                    let etype=u16::from_be_bytes([dec[6],dec[7]]);
                                    if etype==0x0800{
                                        let ip=&dec[8..];
                                        let ihl=((ip[0]&0x0f) as usize)*4;
                                        if ihl>=20&&ip.len()>=ihl&&ip[9]==6{
                                            let src=ip[12..16].to_vec();let dst=ip[16..20].to_vec();
                                            let tcp=&ip[ihl..];
                                            if tcp.len()>=20{
                                                let sport=u16::from_be_bytes([tcp[0],tcp[1]]);let dport=u16::from_be_bytes([tcp[2],tcp[3]]);
                                                let seq=u32::from_be_bytes([tcp[4],tcp[5],tcp[6],tcp[7]]);
                                                let doff=((tcp[12]>>4) as usize)*4;
                                                if tcp.len()>doff{
                                                    let plen=tcp.len()-doff;
                                                    if plen>0{
                                                        let e=tcp_flows.entry((src,dst,sport,dport)).or_insert((Vec::new(),seq));
                                                        if seq>=e.1{e.0.extend_from_slice(&tcp[doff..]);e.1=seq+plen as u32}
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        let mut artifact=None;
                        if decrypted_count>0&&dec_bytes.len()>=32{
                            artifact=db.store_file_artifact(session_id,"wpa_decrypted","wpa_decrypted_stream.bin",Some("application/octet-stream"),&dec_bytes,serde_json::json!({"essid":essid,"password":pw})).ok();
                        }
                        // per-flow TCP payload reassembly artifacts (decrypted captures carry
                        // fragmented transfers whose file only exists across frames)
                        for ((src,dst,sport,dport),(blob,_)) in &tcp_flows{
                            if blob.len()<64||blob.len()>64*1024*1024{continue}
                            for m in flagre.find_iter(blob){hits.push(String::from_utf8_lossy(m.as_bytes()).to_string())}
                            let name=format!("wpa_tcp_{}_{}_{}_{}.bin",src.iter().map(|b|format!("{:02x}",b)).collect::<String>(),dst.iter().map(|b|format!("{:02x}",b)).collect::<String>(),sport,dport);
                            let _=db.store_file_artifact(session_id,"wpa_decrypted_tcp",&name,Some("application/octet-stream"),blob,serde_json::json!({"essid":essid,"reassembled":true}));
                        }
                        wpa_auto=json!({"cracked_password":pw,"essid":essid,"decrypted_frames":decrypted_count,"total_data_frames":data_payloads.len(),"flags":hits,"artifact":artifact,"note":"decrypt_wpa op 可导出完整 pcap"});
                        break 'outer;
                    }
            }
        }
        let mut wep_auto=serde_json::Value::Null;
        if !wep_payloads.is_empty(){
            let wep_frames_only=wep_payloads.iter().map(|(_,f)|f.as_slice()).collect::<Vec<_>>();
            if let Some(rec)=ls_crypto::wep_recover_key(&wep_frames_only){
                let flagre=regex::bytes::Regex::new(r"(?i)\b[a-z0-9_]*(?:ctf|flag|key)\{[\x20-\x7a\x7c\x7e]{4,256}\}").unwrap();
                let mut hits=Vec::new();let mut decrypted=0usize;let mut etypes=std::collections::BTreeMap::<u16,usize>::new();
                for (_,frame) in &wep_payloads{
                    if let Some((dec,etype))=ls_crypto::wep_decrypt(frame,&rec.key){
                        decrypted+=1;
                        if let Some(e)=etype{*etypes.entry(e).or_insert(0)+=1}
                        if let Some(m)=flagre.find(&dec){hits.push(String::from_utf8_lossy(m.as_bytes()).to_string())}
                    }
                }
                let key_hex=hex::encode(&rec.key);
                let key_ascii=if rec.key.iter().all(|b|b.is_ascii_graphic()||*b==b' '){Some(String::from_utf8_lossy(&rec.key).to_string())}else{None};
                let bssid_colon=rec.bssid.iter().map(|x|format!("{x:02x}")).collect::<Vec<_>>().join(":");
                let essid=ssid_by_bssid.get(&bssid_colon).cloned();
                if let (Some(ssid),Some(ascii))=(essid.as_ref(),key_ascii.as_ref()){
                    let ssid_usable=(3..=12).contains(&ssid.chars().count())&&ssid.chars().all(|c|c.is_ascii_alphanumeric()||matches!(c,'_'|'-'));
                    let key_clue=(8..=64).contains(&ascii.len())&&ascii.bytes().all(|b|b.is_ascii_graphic()&&b!=b' ')&&ascii.bytes().any(|b|b.is_ascii_alphabetic())&&ascii.bytes().any(|b|b.is_ascii_digit()||matches!(b,b'_'|b'-'|b'!'|b'?'|b'#'|b'@'));
                    if ssid_usable&&key_clue{hits.push(format!("{ssid}{{{ascii}}}"))}
                }
                hits.sort();hits.dedup();
                let mut artifact=None;let mut pcap_frames=0usize;let mut pcap_truncated=false;
                if decrypted>0{
                    let mut pcap=Vec::new();
                    pcap.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());pcap.extend_from_slice(&2u16.to_le_bytes());pcap.extend_from_slice(&4u16.to_le_bytes());pcap.extend_from_slice(&0i32.to_le_bytes());pcap.extend_from_slice(&0u32.to_le_bytes());pcap.extend_from_slice(&65535u32.to_le_bytes());pcap.extend_from_slice(&1u32.to_le_bytes());
                    for (ts_ns,frame) in &wep_payloads{
                        if pcap.len()>32*1024*1024{pcap_truncated=true;break}
                        let Some((dec,_))=ls_crypto::wep_decrypt(frame,&rec.key)else{continue};
                        let Some(eth)=ls_crypto::wep_ethernet_frame(frame,&dec)else{continue};
                        let sec=(*ts_ns/1_000_000_000) as u32;let usec=((*ts_ns%1_000_000_000)/1000) as u32;
                        pcap.extend_from_slice(&sec.to_le_bytes());pcap.extend_from_slice(&usec.to_le_bytes());pcap.extend_from_slice(&(eth.len() as u32).to_le_bytes());pcap.extend_from_slice(&(eth.len() as u32).to_le_bytes());pcap.extend_from_slice(&eth);
                        pcap_frames+=1;
                    }
                    if pcap_frames>0{
                        artifact=db.store_file_artifact(session_id,"wep_decrypted","wep_decrypted.pcap",Some("application/vnd.tcpdump.pcap"),&pcap,serde_json::json!({"bssid":hex::encode(rec.bssid),"keyid":rec.keyid,"key_hex":key_hex,"frames":pcap_frames,"linktype":"ethernet","truncated":pcap_truncated})).ok();
                    }
                }
                wep_auto=json!({"key_hex":key_hex,"key_ascii":key_ascii,"bssid":hex::encode(rec.bssid),"essid":essid,"keyid":rec.keyid,"unique_ivs":rec.iv_count,"frames_collected":wep_payloads.len(),"decrypted_frames":decrypted,"pcap_frames":pcap_frames,"pcap_truncated":pcap_truncated,"llc_ethertypes":etypes,"flags":hits,"artifact":artifact});
            }
        }
        pmkid_hits.sort_by(|a,b|a.pmkid.cmp(&b.pmkid).then_with(||a.ap.cmp(&b.ap)).then_with(||a.client.cmp(&b.client)).then_with(||a.pn.cmp(&b.pn)));
        pmkid_hits.dedup_by(|a,b|a.pmkid==b.pmkid&&a.ap==b.ap&&a.client==b.client);
        for hit in &pmkid_hits{
            let essid=ssid_by_bssid.get(&hit.ap).cloned().or_else(||ssids.keys().next().cloned()).unwrap_or_default();
            pmkid_evidence.push(json!({"packet":hit.pn,"src":hit.src,"dst":hit.dst,"ap":hit.ap,"client":hit.client,"pmkid":hex::encode(&hit.pmkid),"hashcat_22000":format!("WPA*01*{}*{}*{}*{}***",hex::encode(&hit.pmkid),hit.ap.replace(":",""),hit.client.replace(":",""),hex::encode(essid.as_bytes()))}));
        }
        for hit in &pmkid_hits{
            let pmkid:&[u8]=&hit.pmkid;
            'orientation: for (ap,client) in [(&hit.ap,&hit.client),(&hit.client,&hit.ap)]{
                let aa=macb(ap);let sa=macb(client);
                if aa.len()!=6||sa.len()!=6{continue}
                let Some(essid)=ssid_by_bssid.get(ap).cloned().or_else(||ssids.keys().next().cloned()) else{continue};
                for pw in &weak{
                    if ls_crypto::wpa_pmkid(&ls_crypto::wpa_pmk(pw,&essid),&aa,&sa).as_slice()==pmkid{
                        pmkid_cracks.push(json!({"packet":hit.pn,"ap":ap,"client":client,"essid":essid,"cracked_password":pw,"hashcat_22000":format!("WPA*01*{}*{}*{}*{}***",hex::encode(pmkid),ap.replace(":",""),client.replace(":",""),hex::encode(essid.as_bytes()))}));
                        break 'orientation;
                    }
                }
            }
        }
        Ok(result("wifi",json!({"wlan_packets":total,"ssids":ssids.len(),"handshake_pairs":hs_out.len(),"deauth":deauth,"pmkid_count":pmkid_hits.len(),"pmkid_cracked":pmkid_cracks.len(),"wpa_auto_decrypted":wpa_auto["decrypted_frames"].as_u64().unwrap_or(0),"wep_frames":wep_payloads.len(),"wep_decrypted":wep_auto["decrypted_frames"].as_u64().unwrap_or(0)}),json!({"ssids":ssids.values().collect::<Vec<_>>() ,"mgmt_counts":mgmt_counts,"deauth":deauth,"disassoc":disassoc,"wpa_handshakes":hs_out,"pmkids":pmkid_evidence,"pmkid_cracks":pmkid_cracks,"wpa_auto":wpa_auto,"wep_auto":wep_auto,"note":"PMKID/WPA M1+M2 弱口令先自动爆破；WEP PTW/Klein 已知明文攻击自动恢复并 ICV 校验解密；完整爆破可用 hashcat 22000/2500/16800 格式离线继续"})))
    }
}


pub struct ModbusAnalyzer;
impl PcapAnalyzer for ModbusAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"modbus",name:"Modbus",group:AnalyzerGroup::IcsIot,description:"Modbus TCP MBAP 解析：功能码、读写线圈/寄存器地址和值、异常响应、按寄存器拆分 covert bit/low-byte 流",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT packet_no,sport,dport,payload FROM packets WHERE session_id=?1 AND protocol='tcp' AND (sport=502 OR dport=502) ORDER BY packet_no").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Option<i64>>(1)?,r.get::<_,Option<i64>>(2)?,r.get::<_,Vec<u8>>(3)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let fnames=[(1u8,"read_coils"),(2,"read_discrete_inputs"),(3,"read_holding_registers"),(4,"read_input_registers"),(5,"write_single_coil"),(6,"write_single_register"),(15,"write_multiple_coils"),(16,"write_multiple_registers"),(20,"read_file_record"),(21,"write_file_record"),(22,"mask_write_register"),(23,"read_write_multiple_registers"),(43,"encapsulated_interface")];
        let mut transactions=Vec::new();let mut fc_counts=std::collections::BTreeMap::<String,u64>::new();let mut exceptions=Vec::new();let mut writes=Vec::new();
        let mut exfil_writes=Vec::<(i64,Vec<u8>)>::new();
        let mut register_write_rows=Vec::<(u16,u8,u16,u16)>::new();
        for r in rows{
            let (pn,sport,dport,payload)=r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            let mut pos=0usize;
            while pos+8<=payload.len(){
                let tid=u16::from_be_bytes([payload[pos],payload[pos+1]]);
                let proto=u16::from_be_bytes([payload[pos+2],payload[pos+3]]);
                if proto!=0{break}
                let len=u16::from_be_bytes([payload[pos+4],payload[pos+5]]) as usize;
                if len<2||pos+6+len>payload.len(){break}
                let unit=payload[pos+6];let fc=payload[pos+7];let data=&payload[pos+8..pos+6+len];
                let is_response=sport==Some(502);let direction=if is_response{"response"}else{"request"};
                let base_fc=fc&0x7f;let is_exception=fc&0x80!=0;
                let fname=fnames.iter().find(|(c,_)|*c==base_fc).map(|(_,n)|*n).unwrap_or("unknown");
                *fc_counts.entry(fname.to_string()).or_insert(0)+=1;
                let mut detail=json!({"packet_no":pn,"transaction_id":tid,"unit_id":unit,"function":fname,"function_code":base_fc,"direction":direction});
                if is_exception&&!data.is_empty(){
                    let exc=match data[0]{1=>"illegal function",2=>"illegal data address",3=>"illegal data value",4=>"slave device failure",6=>"slave device busy",8=>"memory parity error",10=>"gateway path unavailable",11=>"gateway target failed",x=>"unknown"};
                    detail["exception"]=json!({"code":data[0],"name":exc});
                    exceptions.push(json!({"packet_no":pn,"function":fname,"exception":exc}))
                }else{
                    match base_fc{
                        1|2|3|4 if !is_response&&data.len()>=4=>{
                            detail["start_address"]=json!(u16::from_be_bytes([data[0],data[1]]));
                            detail["quantity"]=json!(u16::from_be_bytes([data[2],data[3]]));
                        }
                        3|4 if is_response&&!data.is_empty()=>{
                            let count=data[0] as usize;
                            let mut regs=Vec::new();
                            for i in 0..count/2{
                                if 1+i*2+1<data.len(){regs.push(u16::from_be_bytes([data[1+i*2],data[2+i*2]]))}
                            }
                            detail["registers"]=json!(regs);
                        }
                        5|6 if data.len()>=4=>{
                            detail["address"]=json!(u16::from_be_bytes([data[0],data[1]]));
                            detail["value"]=json!(u16::from_be_bytes([data[2],data[3]]));
                            writes.push(json!({"packet_no":pn,"function":fname,"address":u16::from_be_bytes([data[0],data[1]]),"value":u16::from_be_bytes([data[2],data[3]]),"direction":direction}));
                            register_write_rows.push((tid,base_fc,u16::from_be_bytes([data[0],data[1]]),u16::from_be_bytes([data[2],data[3]])));
                            if base_fc==6&&!is_response{exfil_writes.push((pn,data[2..4].to_vec()))}
                        }
                        15|16 if !is_response&&data.len()>=5=>{
                            detail["start_address"]=json!(u16::from_be_bytes([data[0],data[1]]));
                            detail["quantity"]=json!(u16::from_be_bytes([data[2],data[3]]));
                            let byte_count=data[4] as usize;
                            let wbytes=&data[5..(5+byte_count).min(data.len())];
                            detail["data_hex"]=json!(hex::encode(wbytes));
                            writes.push(json!({"packet_no":pn,"function":fname,"start_address":u16::from_be_bytes([data[0],data[1]]),"quantity":u16::from_be_bytes([data[2],data[3]]),"direction":direction}));
                            exfil_writes.push((pn,wbytes.to_vec()));
                        }
                        _=>{}
                    }
                }
                transactions.push(detail);
                pos+=6+len;
            }
            let _=(sport,dport);
        }
        // exfiltration extraction: dedup loopback-duplicated writes, assemble register payload stream, try decodes
        let mut exfil=serde_json::json!(null);
        if exfil_writes.len()>=8{
            let mut dedup=Vec::new();
            for (pn,d) in &exfil_writes{
                if dedup.last().map(|(_,ld):&(_,Vec<u8>)|ld==d)!=Some(true){dedup.push((pn,d.clone()))}
            }
            let _=dedup.len();
            let mut blob=Vec::new();
            for (_,d) in &dedup{blob.extend_from_slice(d)}
            // low bytes of each register (u16) — common 1-byte-per-write exfil
            let mut lows=Vec::new();
            for (_,d) in &dedup{let mut i=0usize;while i+1<d.len()+1&&i+1<=d.len(){if i+1<d.len(){lows.push(d[i+1])}else if i<d.len(){lows.push(d[i])}i+=2}}
            use base64::Engine;
            let mut decodes=Vec::new();
            for (label,bytes) in [("raw",&blob),("register_low_bytes",&lows)]{
                if bytes.len()<8{continue}
                let pr=bytes.iter().filter(|b|b.is_ascii_graphic()||**b==b' ').count() as f64/bytes.len() as f64;
                let text=String::from_utf8_lossy(bytes).to_string();
                let b64text:String=text.chars().filter(|c|c.is_ascii_alphanumeric()||*c=='+'||*c=='/'||*c=='=').collect();
                let mut entry=json!({"stream":label,"bytes":bytes.len(),"printable_ratio":pr,"text_preview":text.chars().take(500).collect::<String>()});
                // deep recursive decode chain (base64/hex/xor/zlib/reverse layers)
                if let Some(dd)=crate::decode::decode_chain(bytes,3){
                    let mut ddmut=dd.clone();
                    if let Some(b64data)=dd.get("data_b64").and_then(|v|v.as_str()){
                        use base64::Engine;
                        if let Ok(raw)=base64::engine::general_purpose::STANDARD.decode(b64data){
                            let name=format!("modbus_exfil_deep_{}.bin",label);
                            if let Ok(_a)=db.store_file_artifact(session_id,"modbus_exfil",&name,None,&raw,json!({"chain":dd.get("chain"),"stream":label})){
                                ddmut["artifact"]=json!(name);
                            }
                        }
                    }
                    entry["deep_decode"]=ddmut;
                }
                // base64 chain decode: utf8 / utf16le interpretations
                if b64text.len()>=16{
                    // brute-force start offsets: exfil streams often have junk/noise prefix bytes breaking alignment
                    let mut best:Option<(usize,Vec<u8>,f64,String)>=None;
                    for off in 0..8usize{
                        if off>=b64text.len(){break}
                        let mut tok=b64text[off..].to_string();
                        tok.truncate(tok.len()/4*4);
                        if tok.len()<12{continue}
                        if let Ok(dec)=base64::engine::general_purpose::STANDARD.decode(&tok){
                            let utf8=String::from_utf8_lossy(&dec).to_string();
                            let sample:Vec<char>=utf8.chars().take(300).collect();
                            if sample.is_empty(){continue}
                            let printable_chars=|cs:&[char]|cs.iter().filter(|c|c.is_ascii_graphic()||**c==char::from(32u8)||(**c as u32)==10||(**c as u32)==13).count() as f64/cs.len() as f64;
                            let pr8=printable_chars(&sample);
                            let nul_ratio=sample.iter().filter(|c|(**c as u32)==0).count() as f64/sample.len() as f64;
                            let score=if nul_ratio>0.2{
                                let u16v:Vec<u16>=dec.chunks_exact(2).map(|c|u16::from_le_bytes([c[0],c[1]])).collect();
                                let u16s:Vec<char>=u16v.iter().take(150).map(|c|char::from_u32(*c as u32).unwrap_or(char::from(46u8))).collect();
                                printable_chars(&u16s).max(pr8*0.5)
                            }else{pr8};
                            if best.as_ref().map(|(_,_,bpr,_)|score>*bpr).unwrap_or(true){
                                best=Some((off,dec.clone(),score,utf8));
                            }
                        }
                    }
                    if let Some((off,dec,pr8,utf8))=best{
                        let u16v:Vec<u16>=dec.chunks_exact(2).map(|c|u16::from_le_bytes([c[0],c[1]])).collect();
                        let utf16:String=u16v.iter().map(|c|char::from_u32(*c as u32).unwrap_or('.')).collect();
                        entry["base64_decode"]=json!({"bytes":dec.len(),"start_offset":off,"printable_ratio":pr8,"utf8_preview":utf8.chars().take(400).collect::<String>(),"utf16le_preview":utf16.chars().take(400).collect::<String>()});
                        // save best-decoded plaintext as artifact too — the decoded payload is the answer in most exfil challenges
                        if pr8>0.35&&dec.len()>=16{
                            let name=format!("modbus_exfil_decoded_off{off}.txt");
                            if let Ok(_a)=db.store_file_artifact(session_id,"modbus_exfil",&name,Some("text/plain"),&dec,json!({"chain":"base64","stream":label,"offset":off})){
                                entry["decoded_artifact"]=json!(name);
                            }
                        }
                        if let Some((off2,ext,mime))=crate::detect_file_magic_pub(&dec){
                            let blob2=&dec[off2..];
                            if blob2.len()>=16{
                                let name=format!("modbus_exfil_decoded.{ext}");
                                if let Ok(_a)=db.store_file_artifact(session_id,"modbus_exfil",&name,Some(mime),blob2,json!({"chain":"base64","stream":label})){
                                    entry["carved_file"]=json!(name);
                                }
                            }
                        }
                    }
                }
                decodes.push(entry);
            }
            // save raw assembled streams as artifacts for manual analysis
            let mut artifacts=Vec::new();
            if blob.len()>=16{
                if let Ok(a)=db.store_file_artifact(session_id,"modbus_exfil","modbus_writes_raw.bin",Some("application/octet-stream"),&blob,json!({"writes":dedup.len()})){
                    artifacts.push(json!("modbus_writes_raw.bin"));
                }
            }
            if lows.len()>=16{
                if let Ok(a)=db.store_file_artifact(session_id,"modbus_exfil","modbus_writes_lowbytes.bin",Some("application/octet-stream"),&lows,json!({"writes":dedup.len()})){
                    artifacts.push(json!("modbus_writes_lowbytes.bin"));
                }
            }
            exfil=json!({"writes":exfil_writes.len(),"after_dedup":dedup.len(),"streams":decodes,"artifacts":artifacts});
        }
        // Register-aware extraction.  ICS challenges often spread independent covert
        // channels across register addresses; mixing them into one byte stream destroys
        // the payload.  Query/response pairs carry the same value, so deduplicate exact
        // Modbus transaction echoes while preserving repeated values from distinct writes.
        let mut register_streams=Vec::new();
        if register_write_rows.len()>=8{
            let mut seen_tx=std::collections::BTreeSet::new();
            let mut by_addr=std::collections::BTreeMap::<(u8,u16),Vec<u16>>::new();
            for row in register_write_rows{
                if seen_tx.insert(row){
                    by_addr.entry((row.1,row.2)).or_default().push(row.3);
                }
            }
            for ((fc,address),values) in by_addr{
                if values.len()<8{continue}
                let mut entry=json!({"function_code":fc,"address":address,"writes":values.len()});
                let lows:Vec<u8>=values.iter().map(|v|*v as u8).collect();
                let low_printable=lows.iter().filter(|b|b.is_ascii_graphic()||matches!(**b,b' '|b'\n'|b'\r'|b'\t')).count() as f64/lows.len() as f64;
                if lows.len()>=16&&(low_printable>0.55||crate::decode::decode_chain(&lows,2).is_some()){
                    let name=format!("modbus_fc{fc}_reg{address}_values.bin");
                    if db.store_file_artifact(session_id,"modbus_register_stream",&name,None,&lows,json!({"function_code":fc,"address":address,"encoding":"u16_low_bytes","writes":values.len()})).is_ok(){
                        entry["values_artifact"]=json!(name);
                    }
                }
                let bitvals:Vec<u8>=values.iter().map(|v|if *v!=0{1}else{0}).collect();
                let binaryish=values.iter().all(|v|matches!(*v,0|1|0x0000|0xff00));
                if binaryish&&bitvals.len()>=32{
                    let mut packed=Vec::with_capacity(bitvals.len()/8);
                    for chunk in bitvals.chunks_exact(8){
                        let mut v=0u8;
                        for bit in chunk{v=(v<<1)|bit}
                        packed.push(v);
                    }
                    let magic=crate::detect_file_magic_pub(&packed);
                    let printable=crate::decode::printable_ratio(&packed);
                    // Bit-packed ICS channels are useful even when they are compressed or
                    // encrypted; expose all complete bytes and let the archive/decode passes decide.
                    if magic.is_some()||printable>0.35||packed.len()>=32{
                        let ext=magic.map(|x|x.1).unwrap_or("bin");
                        let name=format!("modbus_fc{fc}_reg{address}_bits_msb.{ext}");
                        let mime=magic.map(|x|x.2);
                        if db.store_file_artifact(session_id,"modbus_register_stream",&name,mime,&packed,json!({"function_code":fc,"address":address,"encoding":"register_values_as_bits_msb_first","writes":values.len(),"bytes":packed.len()})).is_ok(){
                            entry["bitstream_artifact"]=json!(name);
                        }
                    }
                }
                if entry.get("values_artifact").is_some()||entry.get("bitstream_artifact").is_some(){register_streams.push(entry)}
            }
        }
        if !register_streams.is_empty(){
            if exfil.is_null(){exfil=json!({"writes":0,"streams":[],"artifacts":[]})}
            exfil["register_streams"]=json!(register_streams);
        }
        Ok(result("modbus",json!({"transactions":transactions.len(),"writes":writes.len(),"exceptions":exceptions.len()}),json!({"transactions":transactions.into_iter().take(500).collect::<Vec<_>>() ,"function_counts":fc_counts,"writes":writes,"exceptions":exceptions,"exfil":exfil})))
    }
}

pub struct S7Analyzer;
impl PcapAnalyzer for S7Analyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"s7",name:"Siemens S7",group:AnalyzerGroup::IcsIot,description:"S7comm over COTP：ROSCTR 类型、读写作业、DB/区域线索",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT packet_no,payload FROM packets WHERE session_id=?1 AND protocol='tcp' AND (sport=102 OR dport=102) ORDER BY packet_no").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut messages=Vec::new();let mut rosctr_counts=std::collections::BTreeMap::<String,u64>::new();let mut jobs=Vec::new();
        let mut writevar_stream=Vec::new();let mut readdata_stream=Vec::new();let mut userdata_stream=Vec::new();
        for r in rows{
            let (pn,payload)=r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            if let Some(pos)=payload.windows(2).position(|w|w==[0x32,0x01]).or_else(||payload.iter().position(|b|*b==0x32)){
                if payload.len()>=pos+12{
                    let rosctr=payload[pos+1];
                    let rname=match rosctr{1=>"job",2=>"ack",3=>"ack_data",7=>"userdata",x=>"unknown"};
                    *rosctr_counts.entry(rname.to_string()).or_insert(0)+=1;
                    let pdu_ref=u16::from_be_bytes([payload[pos+4],payload[pos+5]]);
                    let param_len=u16::from_be_bytes([payload[pos+6],payload[pos+7]]) as usize;
                    let data_len=u16::from_be_bytes([payload[pos+8],payload[pos+9]]) as usize;
                    let mut msg=json!({"packet_no":pn,"rosctr":rname,"pdu_reference":pdu_ref,"param_len":param_len,"data_len":data_len});
                    if rosctr==1&&payload.len()>pos+10{
                        let func=payload[pos+10];
                        msg["function"]=json!(match func{0x04=>"read_var",0x05=>"write_var",0x1a=>"request_download",0x1b=>"download_block",0x1c=>"download_end",0x1d=>"start_upload",0x1e=>"upload",0x1f=>"end_upload",0x28=>"plc_control",0x29=>"plc_stop",0xf0=>"setup_communication",x=>"other"});
                        if func==0x04||func==0x05{
                            let param=&payload[pos+10..payload.len().min(pos+10+param_len+2)];
                            let mut items=Vec::new();
                            if param.len()>=2{
                                let count=param[1] as usize;
                                let mut ip=2usize;
                                for _ in 0..count{
                                    if ip+12>param.len(){break}
                                    let syntaxid=param[ip+2];
                                    let area=param[ip+8];
                                    let dbnum=u16::from_be_bytes([param[ip+6],param[ip+7]]);
                                    let addr=((param[ip+9] as u32)<<16)|((param[ip+10] as u32)<<8)|(param.get(ip+11).copied().unwrap_or(0) as u32);
                                    let area_name=match area{0x81=>"inputs",0x82=>"outputs",0x83=>"flags",0x84=>"db",0x1c=>"counter",0x1d=>"timer",_=>"other"};
                                    let bit=addr&7;let byte=addr>>3;
                                    let addr_text=if area==0x84{format!("DB{}.DB{}{}{}",dbnum,if syntaxid==0x10||syntaxid==0x02{"X"}else{"B"},byte,if syntaxid==0x10{format!(".{}",bit)}else{String::new()})}else{format!("{} byte {}",area_name,byte)};
                                    items.push(json!({"area":area_name,"db":dbnum,"address":addr_text}));
                                    ip+=12;
                                }
                            }
                            if !items.is_empty(){msg["items"]=json!(items);}
                            jobs.push(msg.clone());
                        }
                    }
                    // Extract data-section bytes (written values / read responses / userdata payloads)
                    // so flags split one character per PLC write reassemble into scannable artifacts.
                    let header_len=if rosctr==7{12usize}else{10usize};
                    let dstart=pos+header_len+param_len;
                    let dend=(dstart+data_len).min(payload.len());
                    if data_len>0&&dstart<dend&&(rosctr==1||rosctr==3){
                        let mut ip=dstart;
                        while ip+4<=dend{
                            let len_bits=u16::from_be_bytes([payload[ip+2],payload[ip+3]]) as usize;
                            let dlen=(len_bits+7)/8;ip+=4;
                            let take=dlen.min(dend.saturating_sub(ip));
                            let target=if rosctr==1{&mut writevar_stream}else{&mut readdata_stream};
                            target.extend_from_slice(&payload[ip..ip+take]);
                            ip+=take;if take%2==1{ip+=1}
                        }
                    }else if rosctr==7&&dstart<dend{
                        userdata_stream.extend_from_slice(&payload[dstart..dend]);
                    }
                    messages.push(msg);
                }
            }
        }
        let mut artifacts_out=Vec::new();
        for (name,stream) in [("s7_writevar_data.bin",&writevar_stream),("s7_readdata.bin",&readdata_stream),("s7_userdata.bin",&userdata_stream)]{
            if stream.len()>=4{
                if let Ok(a)=db.store_file_artifact(session_id,"s7_data",name,Some("application/octet-stream"),stream,json!({"bytes":stream.len()})){artifacts_out.push(a)}
            }
        }
        Ok(result("s7",json!({"messages":messages.len(),"jobs":jobs.len(),"data_streams":artifacts_out.len()}),json!({"messages":messages.into_iter().take(500).collect::<Vec<_>>() ,"rosctr_counts":rosctr_counts,"jobs":jobs,"data_stream_bytes":{"write_var":writevar_stream.len(),"read_data":readdata_stream.len(),"userdata":userdata_stream.len()}})))
    }
}

pub struct Iec104Analyzer;
impl PcapAnalyzer for Iec104Analyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"iec104",name:"IEC 104",group:AnalyzerGroup::IcsIot,description:"IEC 60870-5-104 APCI/ASDU 类型、IOA 地址、控制命令",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT packet_no,payload FROM packets WHERE session_id=?1 AND protocol='tcp' AND (sport=2404 OR dport=2404) ORDER BY packet_no").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let type_names=[(1u8,"M_SP_NA_1 single point"),(3,"M_DP_NA_1 double point"),(9,"M_ME_NA_1 measured normalized"),(11,"M_ME_NB_1 measured scaled"),(13,"M_ME_NC_1 measured short float"),(30,"M_SP_TB_1 single point time56"),(45,"C_SC_NA_1 single command"),(46,"C_DC_NA_1 double command"),(47,"C_RC_NA_1 regulating step"),(48,"C_SE_NA_1 setpoint normalized"),(100,"C_IC_NA_1 interrogation"),(101,"C_CI_NA_1 counter interrogation"),(103,"C_CS_NA_1 clock sync"),(105,"C_RP_NA_1 reset process")];
        let mut frames=Vec::new();let mut type_counts=std::collections::BTreeMap::<String,u64>::new();let mut commands=Vec::new();
        // Information-object data byte sizes (after the 3-byte IOA) for common types;
        // used to concatenate per-object values so split-character flags reassemble.
        let obj_data_len=|t:u8|->Option<usize>{match t{1|2|3|4=>Some(1),5=>Some(2),6=>Some(2),7=>Some(4),8=>Some(4),9=>Some(3),10=>Some(3),11=>Some(3),12=>Some(3),13=>Some(5),14=>Some(5),15=>Some(5),16=>Some(6),17|18|19=>Some(5),20=>Some(1),21=>Some(3),30=>Some(8),31=>Some(8),32=>Some(9),33=>Some(9),34=>Some(10),35=>Some(11),36=>Some(12),37=>Some(5),45=>Some(1),46=>Some(1),47=>Some(1),48=>Some(3),49=>Some(3),50=>Some(5),51=>Some(4),58|59|60|61|62|63|64=>Some(8),100=>Some(1),101=>Some(1),103=>Some(7),104=>Some(16),105=>Some(1),106=>Some(2),107=>Some(3),110=>Some(3),111=>Some(4),112=>Some(5),113=>Some(6),_=>None}};
        let mut io_stream=Vec::new();let mut ioa_low_stream=Vec::new();
        for r in rows{
            let (pn,payload)=r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            let mut pos=0usize;
            while pos+6<=payload.len(){
                if payload[pos]!=0x68{pos+=1;continue}
                let len=payload[pos+1] as usize;
                if len<4||pos+2+len>payload.len(){break}
                let ctrl=&payload[pos+2..pos+6];
                let frame_type=if ctrl[0]&1==0{"I"}else if ctrl[0]&3==1{"S"}else{"U"};
                if len>=6&&frame_type=="I"{
                    let typeid=payload[pos+6];let vsq=payload[pos+7];
                    let tname=type_names.iter().find(|(c,_)|*c==typeid).map(|(_,n)|*n).unwrap_or("other");
                    *type_counts.entry(tname.to_string()).or_insert(0)+=1;
                    let ioa=if pos+15<=payload.len(){u32::from_le_bytes([payload[pos+12],payload[pos+13],payload[pos+14],0])}else{0};
                    frames.push(json!({"packet_no":pn,"frame_type":frame_type,"type":tname,"type_id":typeid,"count":vsq&0x7f,"ioa_first":ioa}));
                    if typeid>=45&&typeid<=48{commands.push(json!({"packet_no":pn,"type":tname,"ioa":ioa}))}
                    // Concatenate information-object data bytes and IOA low bytes per frame.
                    let asdu_end=pos+2+len;let count=(vsq&0x7f) as usize;let sequenced=vsq&0x80!=0;
                    let mut op=pos+12;
                    for idx in 0..count.max(1){
                        if op+3>asdu_end{break}
                        if idx==0||!sequenced{ioa_low_stream.push(payload[op]);op+=3}
                        let dlen=obj_data_len(typeid).unwrap_or_else(||if count<=1{asdu_end.saturating_sub(op)}else{0});
                        let take=dlen.min(asdu_end.saturating_sub(op));
                        io_stream.extend_from_slice(&payload[op..op+take]);
                        op+=take;
                        if sequenced{break}
                        if obj_data_len(typeid).is_none(){break}
                    }
                }else{
                    frames.push(json!({"packet_no":pn,"frame_type":frame_type}))
                }
                pos+=2+len;
            }
        }
        let mut artifact_names=Vec::new();
        for (name,stream) in [("iec104_io_data.bin",&io_stream),("iec104_ioa_lowbytes.bin",&ioa_low_stream)]{
            if stream.len()>=4{
                if db.store_file_artifact(session_id,"iec104_data",name,Some("application/octet-stream"),stream,json!({"bytes":stream.len()})).is_ok(){artifact_names.push(name)}
            }
        }
        Ok(result("iec104",json!({"frames":frames.len(),"commands":commands.len(),"data_streams":artifact_names.len()}),json!({"frames":frames.into_iter().take(500).collect::<Vec<_>>() ,"type_counts":type_counts,"control_commands":commands,"data_stream_bytes":{"io_data":io_stream.len(),"ioa_low":ioa_low_stream.len()}})))
    }
}


#[derive(Clone,Debug)]
struct MavlinkFrame{version:u8,seq:u8,sysid:u8,compid:u8,msgid:u32,payload:Vec<u8>}

fn parse_mavlink_datagram(data:&[u8])->Vec<MavlinkFrame>{
    let mut out=Vec::new();let mut pos=0usize;
    while pos+8<data.len(){
        let magic=data[pos];
        if magic!=0xfe&&magic!=0xfd{pos+=1;continue}
        let payload_len=data[pos+1] as usize;
        let header_len=if magic==0xfe{6usize}else{10usize};
        let signed=magic==0xfd&&data.get(pos+2).copied().unwrap_or(0)&1!=0;
        let total=header_len+payload_len+2+if signed{13}else{0};
        if payload_len>255||pos+total>data.len(){pos+=1;continue}
        let (seq,sysid,compid,msgid,payload_start)=if magic==0xfe{
            (data[pos+2],data[pos+3],data[pos+4],data[pos+5] as u32,pos+6)
        }else{
            (data[pos+4],data[pos+5],data[pos+6],(data[pos+7] as u32)|((data[pos+8] as u32)<<8)|((data[pos+9] as u32)<<16),pos+10)
        };
        out.push(MavlinkFrame{version:if magic==0xfe{1}else{2},seq,sysid,compid,msgid,payload:data[payload_start..payload_start+payload_len].to_vec()});
        pos+=total;
    }
    out
}

fn mav_f32(p:&[u8],pos:usize)->Option<f32>{p.get(pos..pos+4).map(|x|f32::from_le_bytes([x[0],x[1],x[2],x[3]]))}
fn mav_u16(p:&[u8],pos:usize)->Option<u16>{p.get(pos..pos+2).map(|x|u16::from_le_bytes([x[0],x[1]]))}
fn mav_i32(p:&[u8],pos:usize)->Option<i32>{p.get(pos..pos+4).map(|x|i32::from_le_bytes([x[0],x[1],x[2],x[3]]))}

fn mavlink_text(p:&[u8])->String{
    let end=p.iter().position(|x|*x==0).unwrap_or(p.len());
    String::from_utf8_lossy(&p[..end]).trim().to_string()
}

fn draw_path_line(pix:&mut [u8],width:usize,x0:i64,y0:i64,x1:i64,y1:i64){
    let dx=x1-x0;let dy=y1-y0;let steps=dx.abs().max(dy.abs()).max(1);let height=pix.len()/width.max(1);
    for i in 0..=steps{
        let x=x0+dx*i/steps;let y=y0+dy*i/steps;
        if x>=0&&y>=0&&(x as usize)<width&&(y as usize)<height{
            let idx=y as usize*width+x as usize;
            if idx<pix.len(){pix[idx]=0}
        }
    }
}

fn render_mavlink_path(points:&[(f64,f64,f64)],flip_y:bool)->Option<(Vec<u8>,usize,usize)>{
    if points.len()<4{return None}
    let minx=points.iter().map(|p|p.1).fold(f64::INFINITY,f64::min);let maxx=points.iter().map(|p|p.1).fold(f64::NEG_INFINITY,f64::max);
    let miny=points.iter().map(|p|p.0).fold(f64::INFINITY,f64::min);let maxy=points.iter().map(|p|p.0).fold(f64::NEG_INFINITY,f64::max);
    let spanx=(maxx-minx).max(1e-9);let spany=(maxy-miny).max(1e-9);
    let margin=24.0;let target=800.0;
    let scale=(target/spanx.max(spany)).min(1e12);
    let width=(spanx*scale+margin*2.0).ceil() as usize;
    let height=(spany*scale+margin*2.0).ceil() as usize;
    if width<32||height<32||width>1800||height>1800{return None}
    let mut pix=vec![255u8;width*height];
    let mapped=points.iter().map(|p|{
        let x=((p.1-minx)*scale).round() as i64+margin as i64;
        let yy=(p.0-miny)*scale;
        let y=(if flip_y{(maxy-miny)*scale-yy}else{yy}).round() as i64+margin as i64;
        (x,y)
    }).collect::<Vec<_>>();
    for w in mapped.windows(2){draw_path_line(&mut pix,width,w[0].0,w[0].1,w[1].0,w[1].1)}
    for (x,y) in [mapped.first().copied(),mapped.last().copied()].into_iter().flatten(){
        for oy in -2..=2{for ox in -2..=2{draw_path_line(&mut pix,width,x+ox,y+oy,x+ox,y+oy)}}
    }
    let img=image::GrayImage::from_raw(width as u32,height as u32,pix)?;
    let mut cur=std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageLuma8(img).write_to(&mut cur,image::ImageFormat::Png).ok()?;
    Some((cur.into_inner(),width,height))
}

pub struct MavlinkAnalyzer;
impl PcapAnalyzer for MavlinkAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"mavlink",name:"MAVLink",group:AnalyzerGroup::IcsIot,description:"MAVLink v1/v2 UDP 遥测解析：STATUSTEXT 拼接、参数/命令/ACK、GPS/GLOBAL_POSITION_INT CSV 与航迹 PNG、危险空中指令识别、FTP 文件重组",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT packet_no,payload,sport,dport FROM packets WHERE session_id=?1 AND protocol='udp' AND (sport IN (14550,14580) OR dport IN (14550,14580)) ORDER BY packet_no").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,i64>(2).unwrap_or(0),r.get::<_,i64>(3).unwrap_or(0)))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut frames_out=Vec::new();let mut type_counts=std::collections::BTreeMap::<String,u64>::new();
        let mut statustexts=Vec::<(i64,u8,u8,String,u16,u8)>::new();let mut params=Vec::new();let mut commands=Vec::new();let mut acks=Vec::new();
        let mut positions=std::collections::BTreeMap::<u8,Vec<(i64,f64,f64,f64,String)>>::new();let mut mission_positions=std::collections::BTreeMap::<u8,Vec<(u16,i64,f64,f64,f64,String,u16)>>::new();
        let mut heartbeats=Vec::new();
        // FILE_TRANSFER_PROTOCOL (110) reassembly state: session -> current open path,
        // (session,path) -> sparse offset chunks. FTP inner header: seq u16le@0,
        // session@2, opcode@3, size@4, req_opcode@5, burst@6, pad@7, offset u32le@8, data@12.
        let mut ftp_paths=std::collections::BTreeMap::<u8,String>::new();
        let mut ftp_chunks=std::collections::BTreeMap::<(u8,String),std::collections::BTreeMap<u32,Vec<u8>>>::new();
        let mut ftp_ops=std::collections::BTreeMap::<String,u64>::new();
        for r in rows{
            let (pn,payload,sport,dport)=r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            for f in parse_mavlink_datagram(&payload){
                let msg_name=match f.msgid{0=>"HEARTBEAT",1=>"SYS_STATUS",20=>"PARAM_REQUEST_READ",21=>"PARAM_REQUEST_LIST",22=>"PARAM_VALUE",23=>"PARAM_SET",24=>"GPS_RAW_INT",30=>"ATTITUDE",33=>"GLOBAL_POSITION_INT",39=>"MISSION_ITEM",42=>"MISSION_CURRENT",62=>"NAV_CONTROLLER_OUTPUT",73=>"MISSION_ITEM_INT",74=>"VFR_HUD",76=>"COMMAND_LONG",77=>"COMMAND_ACK",105=>"HIGH_LATENCY",110=>"FILE_TRANSFER_PROTOCOL",253=>"STATUSTEXT",_=>"other"};
                *type_counts.entry(format!("{}({})",msg_name,f.msgid)).or_insert(0)+=1;
                let direction=if dport==14550||dport==14580{"to_vehicle"}else if sport==14550||sport==14580{"from_vehicle"}else{"unknown"};
                let mut row=json!({"packet_no":pn,"direction":direction,"version":f.version,"sequence":f.seq,"system":f.sysid,"component":f.compid,"message_id":f.msgid,"message":msg_name,"payload_len":f.payload.len()});
                match f.msgid{
                    0=>{
                        let status=f.payload.get(6).copied().unwrap_or(0);let autopilot=f.payload.get(5).copied().unwrap_or(0);let mav_type=f.payload.get(4).copied().unwrap_or(0);
                        row["system_status"]=json!(status);row["autopilot"]=json!(autopilot);row["vehicle_type"]=json!(mav_type);
                        heartbeats.push(json!({"packet_no":pn,"system":f.sysid,"status":status,"vehicle_type":mav_type,"autopilot":autopilot}));
                    },
                    22|23=>{
                        let raw_id=if f.msgid==22{
                            if f.payload.len()>=24{&f.payload[8..f.payload.len().min(24)]}else{&[]}
                        }else if f.payload.len()>=22{&f.payload[6..f.payload.len().min(22)]}else{&[]};
                        let param_id=mavlink_text(raw_id);
                        let value=mav_f32(&f.payload,0).unwrap_or(0.0);
                        if !param_id.is_empty(){
                            row["param_id"]=json!(param_id);row["param_value"]=json!(value);
                            if f.msgid==22{
                                row["param_count"]=json!(mav_u16(&f.payload,4).unwrap_or(0));row["param_index"]=json!(mav_u16(&f.payload,6).unwrap_or(0));
                            }else{
                                row["target_system"]=json!(f.payload.get(4).copied().unwrap_or(0));row["target_component"]=json!(f.payload.get(5).copied().unwrap_or(0));
                            }
                            params.push(json!({"packet_no":pn,"system":f.sysid,"message":msg_name,"param_id":param_id,"value":value,"raw_le_hex":hex::encode(&f.payload[..f.payload.len().min(4)])}));
                        }
                    },
                    24=>{
                        if let (Some(lat),Some(lon),Some(alt))=(mav_i32(&f.payload,8),mav_i32(&f.payload,12),mav_i32(&f.payload,16)){
                            let latf=lat as f64/1e7;let lonf=lon as f64/1e7;let altf=alt as f64/1000.0;
                            row["lat"]=json!(latf);row["lon"]=json!(lonf);row["alt_m"]=json!(altf);row["fix_type"]=json!(f.payload.get(28).copied().unwrap_or(0));row["satellites"]=json!(f.payload.get(29).copied().unwrap_or(0));
                            positions.entry(f.sysid).or_default().push((pn,latf,lonf,altf,"GPS_RAW_INT".into()));
                        }
                    },
                    33=>{
                        if let (Some(lat),Some(lon),Some(rel))=(mav_i32(&f.payload,4),mav_i32(&f.payload,8),mav_i32(&f.payload,16)){
                            let latf=lat as f64/1e7;let lonf=lon as f64/1e7;let altf=rel as f64/1000.0;
                            row["lat"]=json!(latf);row["lon"]=json!(lonf);row["relative_alt_m"]=json!(altf);row["heading_cdeg"]=json!(mav_u16(&f.payload,26).unwrap_or(0));
                            positions.entry(f.sysid).or_default().push((pn,latf,lonf,altf,"GLOBAL_POSITION_INT".into()));
                        }
                    },
                    39|73=>{
                        if f.payload.len()>=32{
                            let seq=mav_u16(&f.payload,28).unwrap_or(0);let command=mav_u16(&f.payload,30).unwrap_or(0);let frame_kind=f.payload.get(34).copied().unwrap_or(0);
                            let (x,y,z)=if f.msgid==73{
                                let xi=mav_i32(&f.payload,16).unwrap_or(i32::MAX);let yi=mav_i32(&f.payload,20).unwrap_or(i32::MAX);
                                let global=matches!(frame_kind,0|3|5|8|9|10|11);
                                if xi==i32::MAX||yi==i32::MAX{(f64::NAN,f64::NAN,0.0)}else if global{(xi as f64/1e7,yi as f64/1e7,mav_f32(&f.payload,24).unwrap_or(0.0) as f64)}else{(xi as f64/1e4,yi as f64/1e4,mav_f32(&f.payload,24).unwrap_or(0.0) as f64)}
                            }else{
                                (mav_f32(&f.payload,16).unwrap_or(f32::NAN) as f64,mav_f32(&f.payload,20).unwrap_or(f32::NAN) as f64,mav_f32(&f.payload,24).unwrap_or(0.0) as f64)
                            };
                            let target_system=f.payload.get(32).copied().unwrap_or(f.sysid);
                            row["seq"]=json!(seq);row["command"]=json!(command);row["frame"]=json!(frame_kind);row["target_system"]=json!(target_system);row["x_lat"]=json!(x);row["y_lon"]=json!(y);row["z_alt"]=json!(z);
                            if x.is_finite()&&y.is_finite(){mission_positions.entry(target_system).or_default().push((seq,pn,x,y,z,if f.msgid==73{"MISSION_ITEM_INT".into()}else{"MISSION_ITEM".into()},command))}
                        }
                    },
                    76=>{
                        let command=mav_u16(&f.payload,28).unwrap_or(0);let p1=mav_f32(&f.payload,0).unwrap_or(0.0);let p2=mav_f32(&f.payload,4).unwrap_or(0.0);
                        let target_system=f.payload.get(30).copied().unwrap_or(0);
                        let name=match command{22=>"MAV_CMD_NAV_TAKEOFF",21=>"MAV_CMD_NAV_LAND",176=>"MAV_CMD_DO_SET_MODE",400=>"MAV_CMD_COMPONENT_ARM_DISARM",246=>"MAV_CMD_PREFLIGHT_REBOOT_SHUTDOWN",_=>"other"};
                        row["command"]=json!(command);row["command_name"]=json!(name);row["param1"]=json!(p1);row["param2"]=json!(p2);row["target_system"]=json!(target_system);
                        let airborne_evidence=positions.get(&target_system).and_then(|pts|pts.iter().rev().find(|pt|pt.4=="GLOBAL_POSITION_INT")).map(|pt|pt.3>3.0).unwrap_or(false);
                        commands.push(json!({"packet_no":pn,"system":f.sysid,"direction":direction,"command":command,"command_name":name,"param1":p1,"param2":p2,"target_system":target_system,"force_magic":(p2-21196.0).abs()<0.1,"airborne_evidence":airborne_evidence}));
                    },
                    77=>{
                        let command=mav_u16(&f.payload,0).unwrap_or(0);let result=f.payload.get(2).copied().unwrap_or(0);
                        let result_name=match result{0=>"ACCEPTED",1=>"TEMPORARILY_REJECTED",2=>"DENIED",3=>"UNSUPPORTED",4=>"FAILED",5=>"IN_PROGRESS",6=>"CANCELLED",7=>"LONG_ONLY",8=>"INT_ONLY",9=>"UNSUPPORTED_MAV_FRAME",_=>"unknown"};
                        row["command"]=json!(command);row["result"]=json!(result_name);
                        acks.push(json!({"packet_no":pn,"system":f.sysid,"command":command,"result":result_name}));
                    },
                    253=>{
                        let severity=f.payload.first().copied().unwrap_or(255);
                        let text=mavlink_text(if f.payload.len()>1{&f.payload[1..f.payload.len().min(51)]}else{&[]});
                        let chunk_id=mav_u16(&f.payload,51).unwrap_or(0);let chunk_seq=f.payload.get(53).copied().unwrap_or(0);
                        row["severity"]=json!(severity);row["text"]=json!(text);row["chunk_id"]=json!(chunk_id);row["chunk_seq"]=json!(chunk_seq);
                        if !text.is_empty(){statustexts.push((pn,f.sysid,severity,text,chunk_id,chunk_seq))}
                    },
                    110=>{
                        if f.payload.len()>=15{
                            let ftp=&f.payload[3..];
                            let seq_no=u16::from_le_bytes([ftp[0],ftp[1]]);
                            let session=ftp[2];let opcode=ftp[3];let size=ftp[4] as usize;let req_op=ftp[5];
                            let offset=u32::from_le_bytes([ftp[8],ftp[9],ftp[10],ftp[11]]);
                            let dend=ftp.len().min(12+size);let data=if dend>12{&ftp[12..dend]}else{&[]};
                            let opname=match opcode{1=>"terminate",2=>"reset",3=>"list_dir",4=>"open_ro",5=>"read",6=>"create",7=>"write",8=>"remove",9=>"mkdir",10=>"rmdir",11=>"open_wo",13=>"rename",14=>"crc32",15=>"burst_read",128=>"ack",129=>"nak",_=>"other"};
                            *ftp_ops.entry(format!("{}({})",opname,opcode)).or_insert(0)+=1;
                            row["ftp_session"]=json!(session);row["ftp_opcode"]=json!(opname);row["ftp_offset"]=json!(offset);row["ftp_size"]=json!(size);row["ftp_seq"]=json!(seq_no);
                            let text=mavlink_text(data);
                            if matches!(opcode,3|4|6|11|13)&&!text.is_empty(){
                                row["ftp_path"]=json!(text);
                                ftp_paths.insert(session,text.clone());
                            }
                            let carries_file_data=opcode==7||(opcode==128&&matches!(req_op,5|7|15))||(opcode==128&&req_op==3);
                            if carries_file_data&&!data.is_empty(){
                                let path=if opcode==128&&req_op==3{format!("@listing_s{}",session)}else{ftp_paths.get(&session).cloned().unwrap_or_else(||format!("@unknown_s{}",session))};
                                ftp_chunks.entry((session,path)).or_default().insert(offset,data.to_vec());
                            }
                            if opcode==129&&!text.is_empty(){row["ftp_error"]=json!(text)}
                        }
                    },
                    _=>{}
                }
                if frames_out.len()<800{frames_out.push(row)}
            }
        }
        let mut artifacts=Vec::new();
        let mut status_lines=String::new();let mut concat=String::new();
        for (pn,sys,severity,text,_,_) in &statustexts{
            concat.push_str(text);
            status_lines.push_str(&format!("packet {pn} sys{sys} severity{severity}: {text}\n"));
        }
        if !statustexts.is_empty(){
            for (name,data) in [("mavlink_statustext.txt",status_lines.into_bytes()),("mavlink_statustext_concat.txt",concat.clone().into_bytes())]{
                if let Ok(a)=db.store_file_artifact(session_id,"mavlink",&name,Some("text/plain"),&data,json!({"source":"statustext"})){artifacts.push(a)}
            }
            let mut groups=std::collections::BTreeMap::<(u8,u16),Vec<(u8,String)>>::new();let mut unchunked=Vec::new();
            for (_,sys,_,text,cid,cseq) in &statustexts{
                if *cid!=0{groups.entry((*sys,*cid)).or_default().push((*cseq,text.clone()))}else{unchunked.push(text.clone())}
            }
            let mut chunked=String::new();
            for (_,mut parts) in groups{parts.sort_by_key(|p|p.0);for (_,text) in parts{chunked.push_str(&text)}}
            for text in unchunked{chunked.push_str(&text)}
            if !chunked.is_empty()&&chunked!=concat{
                if let Ok(a)=db.store_file_artifact(session_id,"mavlink","mavlink_statustext_chunked.txt",Some("text/plain"),chunked.as_bytes(),json!({"source":"statustext_chunk_reassembly"})){artifacts.push(a)}
            }
        }
        if !params.is_empty(){
            let mut csv=String::from("packet,system,param_id,value,raw_le_hex\n");
            for p in &params{csv.push_str(&format!("{},{},{},{},{}\n",p["packet_no"].as_i64().unwrap_or(0),p["system"].as_i64().unwrap_or(0),p["param_id"].as_str().unwrap_or(""),p["value"].as_f64().unwrap_or(0.0),p["raw_le_hex"].as_str().unwrap_or("")))}
            if let Ok(a)=db.store_file_artifact(session_id,"mavlink","mavlink_params.csv",Some("text/csv"),csv.as_bytes(),json!({"count":params.len()})){artifacts.push(a)}
            let raw=params.iter().filter_map(|p|hex::decode(p["raw_le_hex"].as_str().unwrap_or("")).ok()).flatten().collect::<Vec<_>>();
            if raw.len()>=8{let _=db.store_file_artifact(session_id,"mavlink","mavlink_param_values_le.bin",Some("application/octet-stream"),&raw,json!({"count":params.len(),"encoding":"float32_le_raw_bytes_concatenated"}));}
        }
        let mut position_summaries=Vec::new();
        for (sys,pts) in positions{
            let mut csv=String::from("packet,lat,lon,alt_m,source\n");
            for (pn,lat,lon,alt,source) in &pts{csv.push_str(&format!("{pn},{lat:.8},{lon:.8},{alt:.2},{source}\n"))}
            let csv_name=format!("mavlink_track_sys{sys}.csv");
            if let Ok(a)=db.store_file_artifact(session_id,"mavlink",&csv_name,Some("text/csv"),csv.as_bytes(),json!({"system":sys,"points":pts.len()})){artifacts.push(a)}
            let xy=pts.iter().map(|(_,lat,lon,alt,_)|(*lat,*lon,*alt)).collect::<Vec<_>>();
            let mut paths=Vec::new();
            for flip in [false,true]{
                if let Some((png,w,h))=render_mavlink_path(&xy,flip){
                    let name=format!("mavlink_track_sys{sys}{}.png",if flip{"_north_up"}else{""});
                    if let Ok(a)=db.store_file_artifact(session_id,"mavlink_track",&name,Some("image/png"),&png,json!({"system":sys,"points":pts.len(),"width":w,"height":h,"north_up":flip})){
                        artifacts.push(a.clone());paths.push(json!({"artifact":a["name"],"width":w,"height":h,"north_up":flip}));
                    }
                }
            }
            position_summaries.push(json!({"system":sys,"points":pts.len(),"first":pts.first().map(|p|json!({"lat":p.1,"lon":p.2,"alt_m":p.3})).unwrap_or(json!(null)),"last":pts.last().map(|p|json!({"lat":p.1,"lon":p.2,"alt_m":p.3})).unwrap_or(json!(null)),"path_images":paths}));
        }
        for (sys,mut pts) in mission_positions{
            pts.sort_by_key(|p|p.0);
            let mut csv=String::from("seq,packet,lat_or_x,lon_or_y,alt_or_z,source,command\n");
            for (seq,pn,x,y,z,source,command) in &pts{csv.push_str(&format!("{seq},{pn},{x:.8},{y:.8},{z:.2},{source},{command}\n"))}
            let csv_name=format!("mavlink_mission_sys{sys}.csv");
            if let Ok(a)=db.store_file_artifact(session_id,"mavlink",&csv_name,Some("text/csv"),csv.as_bytes(),json!({"system":sys,"points":pts.len()})){artifacts.push(a)}
            let xy=pts.iter().map(|(_,_,x,y,z,_,_)|(*x,*y,*z)).collect::<Vec<_>>();
            let mut paths=Vec::new();
            for flip in [false,true]{
                if let Some((png,w,h))=render_mavlink_path(&xy,flip){
                    let name=format!("mavlink_mission_track_sys{sys}{}.png",if flip{"_north_up"}else{""});
                    if let Ok(a)=db.store_file_artifact(session_id,"mavlink_track",&name,Some("image/png"),&png,json!({"system":sys,"points":pts.len(),"width":w,"height":h,"north_up":flip,"mission":true})){
                        artifacts.push(a.clone());paths.push(json!({"artifact":a["name"],"width":w,"height":h,"north_up":flip}));
                    }
                }
            }
            position_summaries.push(json!({"system":sys,"points":pts.len(),"mission":true,"first":pts.first().map(|p|json!({"lat":p.2,"lon":p.3,"alt_m":p.4,"seq":p.0})).unwrap_or(json!(null)),"last":pts.last().map(|p|json!({"lat":p.2,"lon":p.3,"alt_m":p.4,"seq":p.0})).unwrap_or(json!(null)),"path_images":paths}));
        }
        let dangerous=commands.iter().filter(|c|((c["command"].as_u64()==Some(400)&&c["param1"].as_f64().unwrap_or(1.0).abs()<0.1)||c["command"].as_u64()==Some(246))&&(c["airborne_evidence"].as_bool().unwrap_or(false)||c["force_magic"].as_bool().unwrap_or(false))).cloned().collect::<Vec<_>>();
        // Reassemble FTP file transfers: sort sparse chunks by offset, trim overlaps,
        // skip leading gaps, cap at 8 MiB, and store each recovered file as an artifact.
        let mut ftp_files=Vec::new();
        for ((session,path),chunks) in ftp_chunks{
            let mut out=Vec::<u8>::new();let mut end=0u32;let mut started=false;let mut truncated=false;
            for (off,data) in chunks{
                if out.len()>=8*1024*1024{truncated=true;break}
                if !started{
                    if off>4096{continue} // implausible first offset, ignore straggler chunks
                    if off>0{out.extend(std::iter::repeat(0u8).take(off as usize))}
                    end=off;started=true;
                }
                if off>end+65536{continue} // wild gap: likely unrelated generation
                let skip=(end as i64-off as i64).clamp(0,data.len() as i64) as usize;
                if off<end&&skip>=data.len(){continue}
                let piece=&data[if off<end{skip}else{0}..];
                if off>end{out.extend(std::iter::repeat(0u8).take((off-end) as usize))}
                out.extend_from_slice(piece);end=end.max(off+data.len() as u32);
            }
            if out.len()>=4{
                let base=path.rsplit('/').next().unwrap_or(&path).trim_start_matches('@');
                let safe=base.chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'-'|'_'){c}else{'_'}).collect::<String>();
                let name=if safe.is_empty(){format!("mavlink_ftp_s{session}.bin")}else if path.starts_with("@listing"){format!("mavlink_ftp_listing_s{session}.txt")}else{format!("mavlink_ftp_{safe}")};
                let mime=if name.ends_with(".txt")||path.starts_with("@listing"){Some("text/plain")}else{None};
                if let Ok(a)=db.store_file_artifact(session_id,"mavlink_ftp",&name,mime,&out,json!({"session":session,"path":path,"bytes":out.len(),"truncated":truncated})){
                    artifacts.push(a);ftp_files.push(json!({"session":session,"path":path,"artifact":name,"bytes":out.len(),"truncated":truncated}));
                }
            }
        }
        Ok(result("mavlink",json!({"frames":type_counts.values().sum::<u64>(),"statustexts":statustexts.len(),"positions":position_summaries.iter().map(|x|x["points"].as_u64().unwrap_or(0)).sum::<u64>(),"commands":commands.len(),"dangerous_commands":dangerous.len(),"ftp_files":ftp_files.len()}),json!({"frames":frames_out,"message_counts":type_counts,"ftp_files":ftp_files,"ftp_op_counts":ftp_ops,"statustexts":statustexts.iter().map(|(pn,sys,sev,text,cid,cseq)|json!({"packet_no":pn,"system":sys,"severity":sev,"text":text,"chunk_id":cid,"chunk_seq":cseq})).collect::<Vec<_>>() ,"params":params,"positions":position_summaries,"heartbeats":heartbeats.into_iter().take(100).collect::<Vec<_>>() ,"commands":commands,"acks":acks,"dangerous_commands":dangerous,"artifacts":artifacts.into_iter().map(|a|a["name"].clone()).collect::<Vec<_>>() ,"note":"MAVLink v1/v2 UDP 14550/14580；STATUSTEXT 逐帧与拼接文本均落盘，位置流生成 CSV 和航迹 PNG（north_up 变体更接近 matplotlib 纬度向上视图）"})))
    }
}

// ---- Webshell （冰蝎/哥斯拉/蚁剑/菜刀） payload decode ----

fn b64loose(input:&[u8])->Option<Vec<u8>>{
    let clean:Vec<u8>=input.iter().filter(|b|b.is_ascii_alphanumeric()||b"+/=".contains(b)).copied().collect();
    if clean.len()<16{return None}
    ls_crypto::decode_bytes(std::str::from_utf8(&clean).ok()?,"base64").ok().filter(|d|d.len()>=8)
}

fn printable_ratio(d:&[u8])->f64{
    if d.is_empty(){return 0.0}
    d.iter().filter(|b|b.is_ascii_graphic()||b" \r\n\t".contains(b)).count() as f64/d.len() as f64
}

fn interesting_plain(d:&[u8])->bool{
    if d.len()<4{return false}
    d.starts_with(&[0x1f,0x8b])||d.starts_with(b"PK\x03\x04")||d.starts_with(b"<?")||d.starts_with(b"eval")||d.starts_with(b"function")||d.starts_with(b"<%@")||printable_ratio(d)>0.7
}

fn webshell_key_candidates(passwords:&std::collections::BTreeSet<String>)->Vec<Vec<u8>>{
    let mut keys=Vec::<Vec<u8>>::new();
    let mut push_unique=|k:Vec<u8>,keys:&mut Vec<Vec<u8>>|{if k.len()>=16&&!keys.contains(&k[..16].to_vec()){keys.push(k[..16].to_vec())}};
    // Behinder default pass "rebeyond": hexstring md5 prefix as ascii bytes
    push_unique(b"e45e329feb5d925b".to_vec(),&mut keys);
    for pw in passwords.iter().cloned().chain(["rebeyond","pass","key","shell","admin","123456","test","godzilla"].iter().map(|x|x.to_string())){
        let digest=md5::compute(pw.as_bytes());
        let hexs=format!("{:x}",digest);
        push_unique(hexs.as_bytes().to_vec(),&mut keys);
        push_unique(digest.to_vec(),&mut keys);
    }
    keys
}

fn try_webshell_decrypt(blob:&[u8],keys:&[Vec<u8>])->Vec<(String,Vec<u8>)>{
    let mut out=Vec::new();
    for key in keys{
        if blob.len()%16==0{
            if let Ok(pt)=ls_crypto::aes_ecb_decrypt(blob,key){
                if interesting_plain(&pt){out.push((format!("aes-ecb key={}",hex_encode(key)),pt))}
            }
        }
        if blob.len()>32&&(blob.len()-16)%16==0{
            if let Ok(pt)=ls_crypto::aes_cbc_decrypt(&blob[16..],key,&blob[..16]){
                if interesting_plain(&pt){out.push((format!("aes-cbc-ivprefix key={}",hex_encode(key)),pt))}
            }
        }
        if blob.len()%16==0{
            if let Ok(pt)=ls_crypto::aes_cbc_decrypt(blob,key,&[0u8;16]){
                if interesting_plain(&pt){out.push((format!("aes-cbc-iv0 key={}",hex_encode(key)),pt))}
            }
        }
    }
    // Godzilla also ships a raw XOR variant; only keep highly printable hits
    for key in keys{
        let xored=ls_crypto::xor_bytes(blob,key);
        if xored.len()>=16&&printable_ratio(&xored)>0.9&&(xored.starts_with(b"<?")||xored.starts_with(b"function")||xored.starts_with(b"eval")||xored.windows(5).any(|w|w==b"flag{")){
            out.push((format!("xor key={}",hex_encode(key)),xored));
        }
    }
    out
}

fn hex_encode(d:&[u8])->String{d.iter().map(|b|format!("{b:02x}")).collect()}

fn maybe_gunzip(d:&[u8])->Vec<u8>{
    if d.starts_with(&[0x1f,0x8b]){
        use std::io::Read;
        let mut out=Vec::new();
        if flate2::read::MultiGzDecoder::new(d).read_to_end(&mut out).is_ok()&&!out.is_empty(){return out}
    }
    d.to_vec()
}

pub struct WebshellDecodeAnalyzer;
impl PcapAnalyzer for WebshellDecodeAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"webshell_decode",name:"Webshell 流量解密",group:AnalyzerGroup::Threat,description:"冰蝎/哥斯拉/蚁剑/菜刀 webshell 的 AES/XOR/base64 载荷自动解密与还原",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut artifacts=Vec::<(String,Vec<u8>)>::new();
        let mut evidence=Vec::<serde_json::Value>::new();
        let mut passwords=std::collections::BTreeSet::<String>::new();
        let mut bodies=Vec::<(String,Vec<u8>)>::new();
        let streams=db.list_streams(session_id).unwrap_or(serde_json::json!([]));
        if let Some(arr)=streams.as_array(){
            for st in arr{
                if st["transport"].as_str()!=Some("tcp"){continue}
                let sid=st["stream_id"].as_i64().unwrap_or(0);
                let chunks=db.stream_payloads(session_id,sid).unwrap_or_default();
                let mut directions=std::collections::BTreeMap::<u8,Vec<u8>>::new();
                for (dir,data) in chunks.iter(){directions.entry(*dir).or_default().extend_from_slice(data)}
                for (dir,data) in directions{
                    let is_http=data.starts_with(b"GET ")||data.starts_with(b"POST ")||data.starts_with(b"PUT ")||data.starts_with(b"HTTP/");
                    if !is_http{continue}
                    // collect passwords from request target / params
                    for m in data.windows(5).enumerate().filter_map(|(i,w)|if *w==b"pass="[..]{Some(i)}else{None}).take(4){
                        let tail=&data[m+5..data.len().min(m+69)];
                        let end=tail.iter().position(|b|b"==& ;\r\n".contains(b)).unwrap_or(tail.len());
                        if end>=3&&end<=64{
                            if let Ok(pw)=std::str::from_utf8(&tail[..end]){
                                if pw.chars().all(|c|c.is_ascii_alphanumeric()||"_-.".contains(c)){passwords.insert(pw.to_string());}
                            }
                        }
                    }
                    // split into HTTP messages and harvest bodies
                    let mut pos=0usize;
                    while pos<data.len(){
                        let hdr_end=data[pos..].windows(4).position(|w|w==b"\r\n\r\n").map(|x|pos+x+4);
                        let Some(body_start)=hdr_end else{break};
                        // harvest params of form z0=...& from the body for antsword/chopper
                        let mut body_end=data.len();
                        if let Some(next)=data[body_start..].windows(5).position(|w|w==b"POST"||w==b"GET /"||w==b"HTTP/"){body_end=body_start+next}
                        let body=&data[body_start..body_end];
                        if body.len()>=16{bodies.push((format!("stream{sid}_dir{dir}_at{pos}"),body.to_vec()));}
                        pos=body_end.max(body_start+1);
                        if pos>=data.len()||artifacts.len()>120{break}
                    }
                }
            }
        }
        let keys=webshell_key_candidates(&passwords);
        let mut seen=std::collections::BTreeSet::<u64>::new();
        let mut idx=0usize;
        let mut decode_count=0u64;
        for (origin,body) in bodies.iter(){
            // AntSword/Chopper: zN params are base64 php/jsp code fragments
            let text=String::from_utf8_lossy(body);
            for zn in ["z0=","z1=","z2=","z3="]{
                if let Some(p)=text.find(zn){
                    let rest=&text[p+3..];
                    let end=rest.find('&').unwrap_or(rest.len());
                    let val=rest[..end].replace("%3D","=").replace("%3d","=");
                    if let Ok(dec)=ls_crypto::decode_bytes(&val,"base64"){
                        if dec.len()>=8&&interesting_plain(&dec){
                            let h=md5::compute(&dec);
                            if seen.insert(format!("{:x}",h).chars().take(16).collect::<String>().parse::<u64>().unwrap_or(0).wrapping_add(dec.len() as u64)){
                                idx+=1;decode_count+=1;
                                artifacts.push((format!("webshell_param_{}_{idx}.txt",&zn[..2]),dec.clone()));
                                evidence.push(serde_json::json!({"kind":"antsword_param","param":&zn[..2],"origin":origin,"len":dec.len()}));
                            }
                        }
                    }
                }
            }
            // Behinder/Godzilla: whole-body base64 blob or longest b64 run
            let mut candidates=Vec::<Vec<u8>>::new();
            if let Some(d)=b64loose(body){candidates.push(d)}
            candidates.push(body.clone());
            for blob in candidates.iter(){
                for (method,pt) in try_webshell_decrypt(blob,&keys){
                    let pt=maybe_gunzip(&pt);
                    let digest=format!("{:x}",md5::compute(&pt));
                    let key64=u64::from_str_radix(&digest[..16],16).unwrap_or(0);
                    if !seen.insert(key64){continue}
                    idx+=1;decode_count+=1;
                    let printable=printable_ratio(&pt)>0.85;
                    let ext=if printable{"txt"}else{"bin"};
                    artifacts.push((format!("webshell_decoded_{idx}.{ext}"),pt.clone()));
                    let preview=String::from_utf8_lossy(&pt[..pt.len().min(400)]).to_string();
                    evidence.push(serde_json::json!({"kind":"encrypted_payload","origin":origin,"method":method,"len":pt.len(),"preview":preview}));
                    if artifacts.len()>120{break}
                }
                if artifacts.len()>120{break}
            }
            if artifacts.len()>120{break}
        }
        for (name,data) in artifacts.iter(){db.store_file_artifact(session_id,"webshell_decode",name,None,data,serde_json::json!({"source":"webshell_decode"})).ok();}
        Ok(result("webshell_decode",serde_json::json!({"decoded":decode_count,"password_candidates":passwords.len(),"bodies_examined":bodies.len()}),serde_json::json!({"evidence":evidence,"password_candidates":passwords,"artifact_count":artifacts.len(),"note":"冰蝎默认密钥 e45e329feb5d925b 已内置；其他密码来自流量 pass= 参数和常见字典；AES-ECB/CBC、XOR、gzip 二次解压自动尝试"})))
    }
}

// ---- Protocol field steganography (IP id / TCP seq classic CTF channels) ----
pub struct FieldStegoAnalyzer;
impl PcapAnalyzer for FieldStegoAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"field_stego",name:"协议字段隐写",group:AnalyzerGroup::Network,description:"IP identification / TCP 初始序列号字段携带数据的经典隐写重组",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT packet_no,src,dst,protocol,tcp_seq,tcp_flags,summary_json FROM packets WHERE session_id=?1 ORDER BY packet_no LIMIT 300000").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,String>(3)?,r.get::<_,Option<i64>>(4)?,r.get::<_,Option<i64>>(5)?,r.get::<_,String>(6)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut ipid_flows=std::collections::BTreeMap::<(String,String),Vec<u16>>::new();
        let mut synseqs=Vec::<u32>::new();
        for row in rows.flatten(){
            let (_pn,src,dst,proto,tcp_seq,tcp_flags,sumtxt)=row;
            let sum:serde_json::Value=serde_json::from_str(&sumtxt).unwrap_or_default();
            if let (Some(a),Some(b))=(src.clone(),dst.clone()){
                if let Some(ipid)=sum["ip_id"].as_u64(){
                    ipid_flows.entry((a,b)).or_default().push(ipid as u16);
                }
            }
            if proto=="tcp"{
                if let (Some(flags),Some(seq))=(tcp_flags,tcp_seq){
                    if flags&0x02!=0&&flags&0x10==0{synseqs.push(seq as u32)}
                }
            }
        }
        let mut artifacts=Vec::<(String,Vec<u8>,String)>::new();
        let mut evidence=Vec::<serde_json::Value>::new();
        let mut interesting=0u64;
        let validate=|bytes:&[u8]|->bool{
            if bytes.len()<12{return false}
            let printable=bytes.iter().filter(|b|b.is_ascii_graphic()||b" \r\n\t".contains(b)).count() as f64/bytes.len() as f64;
            bytes.starts_with(b"PK\x03\x04")||bytes.starts_with(&[0x1f,0x8b])||bytes.starts_with(b"\x89PNG")||bytes.starts_with(b"%PDF")||bytes.starts_with(b"\xff\xd8\xff")||printable>0.8
        };
        for ((src,dst),ids) in ipid_flows.iter(){
            if ids.len()<12{continue}
            // normal stacks emit incrementing or zero ids; stego channels look random/ascii
            let mut inc=0usize;let zero=ids.iter().filter(|x|**x==0).count();
            for w in ids.windows(2){if w[1]==w[0].wrapping_add(1){inc+=1}}
            if inc*3>=ids.len()*2||zero*2>=ids.len(){continue}
            let variants:Vec<(&str,Vec<u8>)>=vec![
                ("be",ids.iter().flat_map(|x|x.to_be_bytes()).collect()),
                ("hi",ids.iter().map(|x|(x>>8)as u8).collect()),
                ("lo",ids.iter().map(|x|*x as u8).collect()),
            ];
            for (tag,bytes) in variants{
                if validate(&bytes){
                    interesting+=1;
                    artifacts.push((format!("field_stego_ipid_{src}_{dst}_{tag}.bin").replace([':','.'],"_"),bytes.clone(),format!("{src}→{dst}")));
                    evidence.push(serde_json::json!({"kind":"ip_id","flow":format!("{src}→{dst}"),"variant":tag,"len":bytes.len(),"preview":String::from_utf8_lossy(&bytes[..bytes.len().min(120)]).to_string()}));
                }
            }
        }
        if synseqs.len()>=6{
            // initial sequence numbers as 4 ascii bytes (both endiannesses) or low byte streams
            for (tag,bytes) in [
                ("be",synseqs.iter().flat_map(|x|x.to_be_bytes()).collect::<Vec<u8>>()),
                ("le",synseqs.iter().flat_map(|x|x.to_le_bytes()).collect::<Vec<u8>>()),
                ("lo",synseqs.iter().map(|x|*x as u8).collect::<Vec<u8>>()),
                ("b3",synseqs.iter().map(|x|(x>>24)as u8).collect::<Vec<u8>>()),
            ]{
                if validate(&bytes){
                    interesting+=1;
                    artifacts.push((format!("field_stego_tcpseq_{tag}.bin"),bytes.clone(),"tcp_syn".into()));
                    evidence.push(serde_json::json!({"kind":"tcp_initial_seq","variant":tag,"len":bytes.len(),"preview":String::from_utf8_lossy(&bytes[..bytes.len().min(120)]).to_string()}));
                }
            }
        }
        let mut saved=0u64;
        for (name,data,srcflow) in artifacts.iter(){
            if db.store_file_artifact(session_id,"field_stego",name,None,data,serde_json::json!({"flow":srcflow})).is_ok(){saved+=1}
        }
        Ok(result("field_stego",serde_json::json!({"channels":interesting,"artifacts":saved}),serde_json::json!({"evidence":evidence,"note":"正常递增/全零 IP id 自动排除；支持 hi/lo/BE 字节序与 TCP SYN 初始序列号"})))
    }
}

pub struct GnssAnalyzer;
fn nmea_checksum_ok(sentence:&str)->bool{
    let body=sentence.strip_prefix('$').unwrap_or(sentence);
    if let Some((data,ck))=body.split_once('*'){
        let mut x=0u8;for b in data.bytes(){x^=b}
        if let Ok(v)=u8::from_str_radix(ck.get(..2).unwrap_or(""),16){return v==x}
        return false
    }
    true // no checksum present: accept, CTF generators often omit it
}
fn nmea_coord(raw:&str,hemi:&str,lon:bool)->Option<f64>{
    if raw.len()<4{return None}
    let v=raw.parse::<f64>().ok()?;
    let degdigits=if lon{3}else{2};
    let deg=(v/100.0).trunc();
    let min=v-deg*100.0;
    let mut out=deg+min/60.0;
    if (deg as i32)>if lon{180}else{90}{return None}
    let _=degdigits;
    if hemi=="S"||hemi=="W"{out=-out}
    if out.abs()>180.0{return None}
    Some(out)
}
impl PcapAnalyzer for GnssAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"gnss_track",name:"GNSS 轨迹",group:AnalyzerGroup::IcsIot,description:"NMEA-0183 GGA/RMC/GLL 位置提取：CSV 与朝北航迹 PNG、原始语句落盘",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT packet_no,payload FROM packets WHERE session_id=?1 AND protocol IN ('tcp','udp') AND length(payload)<8192 ORDER BY packet_no LIMIT 200000").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut points=Vec::<(i64,f64,f64,f64,String)>::new();let mut sentences=Vec::<String>::new();let mut type_counts=std::collections::BTreeMap::<String,u64>::new();
        for r in rows{
            let (pn,payload)=r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            if !payload.windows(3).any(|w|w==b"$GP"||w==b"$GN"||w==b"$GL"||w==b"$BD"||w==b"$GA"){continue}
            let text=String::from_utf8_lossy(&payload);
            for line in text.split(['\r','\n']){
                let line=line.trim_matches(|c: char|!c.is_ascii_graphic()&&c!='*'&&c!=','&&c!='$'&&c!='.');
                if !line.starts_with('$')||line.len()<10||line.len()>512{continue}
                let body=line.split('*').next().unwrap_or(line);
                if !(body.starts_with("$GP")||body.starts_with("$GN")||body.starts_with("$GL")||body.starts_with("$BD")||body.starts_with("$GA")){continue}
                if !nmea_checksum_ok(line){continue}
                let fields=body.split(',').collect::<Vec<_>>();
                let stype=fields.first().map(|x|&x[3..]).unwrap_or("");
                *type_counts.entry(stype.to_string()).or_insert(0)+=1;
                if sentences.len()<20000{sentences.push(format!("{pn}: {line}"))}
                let mut parsed=None::<(f64,f64,f64)>;
                match stype{
                    "GGA"=>{
                        if fields.len()>9{parsed=nmea_coord(fields[2],fields[3],false).zip(nmea_coord(fields[4],fields[5],true)).map(|(la,lo)|(la,lo,fields[9].parse::<f64>().unwrap_or(0.0)))}
                    },
                    "RMC"=>{
                        if fields.len()>6&&fields[2]=="A"{parsed=nmea_coord(fields[3],fields[4],false).zip(nmea_coord(fields[5],fields[6],true)).map(|(la,lo)|(la,lo,0.0))}
                    },
                    "GLL"=>{
                        if fields.len()>5{parsed=nmea_coord(fields[1],fields[2],false).zip(nmea_coord(fields[3],fields[4],true)).map(|(la,lo)|(la,lo,0.0))}
                    },
                    _=>{}
                }
                if let Some((la,lo,alt))=parsed{points.push((pn,la,lo,alt,stype.to_string()))}
            }
        }
        let mut artifacts=Vec::new();let mut paths=Vec::new();
        if !sentences.is_empty(){
            if let Ok(a)=db.store_file_artifact(session_id,"gnss","gnss_sentences.txt",Some("text/plain"),sentences.join("\n").as_bytes(),json!({"lines":sentences.len()})){artifacts.push(a)}
        }
        if points.len()>=2{
            let mut csv=String::from("packet,lat,lon,alt_m,type\n");
            for (pn,la,lo,alt,t) in &points{csv.push_str(&format!("{pn},{la:.8},{lo:.8},{alt:.1},{t}\n"))}
            if let Ok(a)=db.store_file_artifact(session_id,"gnss","gnss_track.csv",Some("text/csv"),csv.as_bytes(),json!({"points":points.len()})){artifacts.push(a)}
            let xy=points.iter().map(|p|(p.1,p.2,p.3)).collect::<Vec<_>>();
            for flip in [true]{
                if let Some((png,w,h))=render_mavlink_path(&xy,flip){
                    if let Ok(a)=db.store_file_artifact(session_id,"gnss_track","gnss_track_north_up.png",Some("image/png"),&png,json!({"points":points.len(),"width":w,"height":h,"north_up":true})){
                        artifacts.push(a.clone());paths.push(json!({"artifact":a["name"],"width":w,"height":h}));
                    }
                }
            }
        }
        Ok(result("gnss_track",json!({"sentences":sentences.len(),"points":points.len()}),json!({"type_counts":type_counts,"points":points.len(),"first":points.first().map(|p|json!({"lat":p.1,"lon":p.2,"alt_m":p.3})).unwrap_or(json!(null)),"last":points.last().map(|p|json!({"lat":p.1,"lon":p.2,"alt_m":p.3})).unwrap_or(json!(null)),"path_images":paths,"artifacts":artifacts.into_iter().map(|a|a["name"].clone()).collect::<Vec<_>>() ,"note":"NMEA GGA/RMC/GLL 校验和验证后提取位置；gnss_sentences.txt 保留全部原始语句供 flag/线索扫描"})))
    }
}


pub struct DigestCrackAnalyzer;
impl PcapAnalyzer for DigestCrackAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"digest_crack",name:"Digest 认证爆破",group:AnalyzerGroup::Threat,description:"HTTP/SIP Digest MD5 认证弱口令离线爆破",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;
        let mut scans_done=0usize;
        let mut attempts=Vec::new();let mut cracked=Vec::new();
        if let Some(arr)=streams.as_array(){for st in arr{
            let sid=st["stream_id"].as_i64().unwrap_or(0);
            let chunks=db.stream_payloads(session_id,sid)?;
            for (dir,data) in merge_direction_chunks(&chunks){
                if data.len()<32||data.len()>32*1024*1024{continue}
                let txt=String::from_utf8_lossy(&data);
                let authre=regex::Regex::new(r"(?i)(?:proxy-)?authorization:\s*digest\s+([^\r\n]+)").unwrap();
                for m in authre.captures_iter(&txt){
                    let params=m.get(1).unwrap().as_str();
                    let get=|k:&str|->String{
                        let re=regex::Regex::new(&format!(r#"(?i){k}=(?:"([^"]*)"|([^,\s]+))"#)).unwrap();
                        re.captures(params).map(|c|c.get(1).or_else(||c.get(2)).map(|x|x.as_str().to_string()).unwrap_or_default()).unwrap_or_default()
                    };
                    let user=get("username");let realm=get("realm");let nonce=get("nonce");let uri=get("uri");let response=get("response");let nc=get("nc");let cnonce=get("cnonce");let qop=get("qop");
                    if user.is_empty()||realm.is_empty()||nonce.is_empty()||response.len()!=32{continue}
                    // find method: scan backwards for start of request line
                    let pos=m.get(0).unwrap().start();
                    let before=&txt[..pos];
                    let method=["REGISTER","INVITE","GET","POST","SUBSCRIBE","OPTIONS","PUT","DELETE","MESSAGE","ACK","BYE"].iter().filter_map(|mm|before.rfind(*mm).map(|p|(p,*mm))).max_by_key(|(p,_)|*p).map(|(_,mm)|mm.to_string()).unwrap_or_else(||"GET".to_string());
                    attempts.push(json!({"stream_id":sid,"direction":dir,"user":user,"realm":realm,"uri":uri,"method":method}));
                    if cracked.iter().any(|c:&serde_json::Value|c["user"]==json!(user)&&c["nonce"]==json!(nonce)){continue}
                    if scans_done>=6{continue} // cap: noise captures with many digest nonces must not multiply the 40k scan
                    let mut wordlist:Vec<String>=["password","123456","admin","test","secret","1234","12345678","password123","qwerty","letmein","changeme","P@ssw0rd","Passw0rd","Password1"].iter().map(|x|x.to_string()).collect();
                    wordlist.extend(WPA_WORDLIST.lines().take(40000).map(|x|x.to_string()));
                    scans_done+=1;
                    // parallel crack: md5 is cheap but 40k x 3 hashes per candidate adds up
                    let found=std::sync::Mutex::new(None::<String>);
                    let nthreads=std::thread::available_parallelism().map(|n|n.get()).unwrap_or(4).min(8);
                    let method_r=&method;let uri_r=&uri;let nonce_r=&nonce;let nc_r=&nc;let cnonce_r=&cnonce;let qop_r=&qop;let user_r=&user;let realm_r=&realm;let response_r=&response;
                    std::thread::scope(|scope|{
                        let chunk=(wordlist.len()+nthreads-1)/nthreads;
                        let mut handles=Vec::new();
                        for part in wordlist.chunks(chunk.max(1)){
                            let found=&found;
                            handles.push(scope.spawn(move||{
                                for pw in part{
                                    if found.lock().unwrap().is_some(){return}
                                    let ha1=hex::encode(md5::compute(format!("{user_r}:{realm_r}:{pw}").as_bytes()).0);
                                    let ha2=hex::encode(md5::compute(format!("{method_r}:{uri_r}").as_bytes()).0);
                                    let calc=if !qop_r.is_empty(){
                                        hex::encode(md5::compute(format!("{ha1}:{nonce_r}:{nc_r}:{cnonce_r}:{qop_r}:{ha2}").as_bytes()).0)
                                    }else{
                                        hex::encode(md5::compute(format!("{ha1}:{nonce_r}:{ha2}").as_bytes()).0)
                                    };
                                    if calc==*response_r{
                                        *found.lock().unwrap()=Some(pw.clone());return
                                    }
                                }
                            }));
                        }
                        for h in handles{let _=h.join();}
                    });
                    if let Some(pw)=found.into_inner().unwrap(){
                        cracked.push(json!({"stream_id":sid,"user":user,"password":pw,"realm":realm,"method":method,"uri":uri,"nonce":nonce}));
                    }
                }
            }
        }}
        Ok(result("digest_crack",json!({"digest_attempts":attempts.len(),"cracked":cracked.len()}),json!({"attempts":attempts,"cracked_passwords":cracked,"note":"HTTP/SIP Digest MD5 弱口令爆破；支持 qop=auth 与无 qop 两种"})))
    }
}


pub struct IkePskAnalyzer;
impl PcapAnalyzer for IkePskAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"ike_psk",name:"IKE PSK 爆破",group:AnalyzerGroup::Threat,description:"IKEv1 aggressive mode 预共享密钥离线爆破(HMAC-MD5/SHA1)",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        // IKEv1 aggressive mode: SKEYID=HMAC(psk,Ni|Nr); HASH_I=HMAC(SKEYID,gxi|gxr|CKYI|CKYR|SAi|IDii)
        // capture the initiator first message (SA/KE/Ni/IDii) plus any message
        // carrying a HASH payload, then dictionary-verify.
        let streams=db.list_streams(session_id)?;
        let mut handshakes=Vec::new();let mut cracked=Vec::new();
        fn parse_isakmp(d:&[u8])->Option<(Vec<u8>,Vec<u8>,u8,Vec<(u8,Vec<u8>)>)>{
            if d.len()<28{return None}
            let ckylen=8usize;
            let ckyi=d[0..ckylen].to_vec();let ckyr=d[8..16].to_vec();
            let exch=d[18];
            let total=u32::from_be_bytes([d[24],d[25],d[26],d[27]]) as usize;
            if total>d.len()||total<28{return None}
            let mut pos=28;let mut next=d[16];let mut pls=Vec::new();
            while pos+4<=total&&next!=0{
                let l=u16::from_be_bytes([d[pos+2],d[pos+3]]) as usize;
                if l<4||pos+l>total{break}
                let body=d[pos+4..pos+l].to_vec();
                let following=d[pos];
                pls.push((next,(vec![following],body.clone()).1));
                pos+=l;next=following;
            }
            Some((ckyi,ckyr,exch,pls))
        }
        if let Some(arr)=streams.as_array(){for st in arr{
            let sid=st["stream_id"].as_i64().unwrap_or(0);
            let pa=st["port_a"].as_i64().unwrap_or(0);let pb=st["port_b"].as_i64().unwrap_or(0);
            if pa!=500&&pb!=500&&pa!=4500&&pb!=4500{continue}
            let chunks=db.stream_payloads(session_id,sid)?;
            let mut init:Option<(Vec<u8>,Vec<u8>,Vec<u8>,Vec<u8>)>=None; // ke,ni,sa,idii bodies raw incl hdr? use body
            let mut hashmsg:Option<(Vec<u8>,Vec<u8>,Vec<u8>)>=None; // ckyi,ckyr,hash bytes + raw elements
            let mut ckyi_g=Vec::new();let mut ckyr_g=Vec::new();
            let mut gxr=Vec::new();let mut nr=Vec::new();let mut idir=Vec::new();
            let mut hdr_i=None;let mut hdr_r=None;
            for (dir,data) in merge_direction_chunks(&chunks){
                // ISAKMP messages may concat in one udp payload segment; scan offsets
                let mut pos=0usize;
                while pos+28<=data.len(){
                    if data[pos+17]&0xf0!=0x10{pos+=1;continue} // version 1.x
                    let total=u32::from_be_bytes([data[pos+24],data[pos+25],data[pos+26],data[pos+27]]) as usize;
                    if total<28||pos+total>data.len(){pos+=1;continue}
                    if let Some((ckyi,ckyr,exch,pls))=parse_isakmp(&data[pos..pos+total]){
                        if exch==2||exch==4{ // aggressive or base
                            let getp=|t:u8|->Vec<u8>{pls.iter().find(|(x,_)|*x==t).map(|(_,b)|b.clone()).unwrap_or_default()};
                            let sa=getp(1);let ke=getp(4);let nonce=getp(10);let id=getp(5);let hash=getp(8);
                            if !sa.is_empty()&&!ke.is_empty()&&!nonce.is_empty()&&!id.is_empty()&&init.is_none(){
                                init=Some((ke,nonce,sa,id));ckyi_g=ckyi.clone();ckyr_g=ckyr.clone();hdr_i=Some(dir);
                            }else if !ke.is_empty()&&!nonce.is_empty()&&!hash.is_empty(){
                                gxr=ke;nr=nonce;idir=id;ckyr_g=ckyr.clone();
                                hashmsg=Some((ckyi.clone(),ckyr.clone(),hash));hdr_r=Some(dir);
                            }else if !hash.is_empty()&&hashmsg.is_none(){
                                hashmsg=Some((ckyi.clone(),ckyr.clone(),hash));
                            }
                        }
                    }
                    pos+=total.max(1);
                }
            }
            let Some((kei,ni,sai,idii))=init.clone() else{continue};
            let Some((_,_,hashbytes))=hashmsg.clone() else{continue};
            if hashbytes.len()<16{continue}
            handshakes.push(json!({"stream_id":sid,"hash_len":hashbytes.len()}));
            let use_sha=hashbytes.len()>16;
            let hmac=|key:&[u8],msg:&[u8]|->Vec<u8>{
                if use_sha{hmac_sha1_local(key,msg)}else{hmac_md5_local(key,msg)}
            };
            let mut wordlist:Vec<String>=["password","123456","secret","test","admin","12345678","vpn123","cisco","password123"].iter().map(|x|x.to_string()).collect();
            wordlist.extend(WPA_WORDLIST.lines().take(40000).map(|x|x.to_string()));
            for pw in &wordlist{
                let mut nb=ni.clone();nb.extend_from_slice(&nr);
                let skeyid=hmac(pw.as_bytes(),&nb);
                // try HASH_R form: gxr|gxi|CKYR|CKYI|SAi|IDir(approximated by idii) and HASH_I form
                let rid=if idir.is_empty(){&idii}else{&idir};
                let mut m1=gxr.clone();m1.extend_from_slice(&kei);m1.extend_from_slice(&ckyr_g);m1.extend_from_slice(&ckyi_g);m1.extend_from_slice(&sai);m1.extend_from_slice(rid);
                let mut m2=kei.clone();m2.extend_from_slice(&gxr);m2.extend_from_slice(&ckyi_g);m2.extend_from_slice(&ckyr_g);m2.extend_from_slice(&sai);m2.extend_from_slice(&idii);
                let c1=hmac(&skeyid,&m1);let c2=hmac(&skeyid,&m2);
                if c1[..hashbytes.len().min(c1.len())]==hashbytes[..]||c2[..hashbytes.len().min(c2.len())]==hashbytes[..]{
                    cracked.push(json!({"stream_id":sid,"psk":pw}));
                    break
                }
            }
        }}
        Ok(result("ike_psk",json!({"handshakes":handshakes.len(),"cracked":cracked.len()}),json!({"handshakes":handshakes,"cracked_psks":cracked,"note":"IKEv1 aggressive/base mode PSK HMAC-MD5/SHA1 爆破"})))
    }
}







pub struct TdsAnalyzer;
impl PcapAnalyzer for TdsAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"tds_crack",name:"MSSQL 登录提取",group:AnalyzerGroup::Threat,description:"MSSQL TDS Login7 用户名/密码 XOR0xA5 解混淆",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;
        let mut creds=Vec::new();
        if let Some(arr)=streams.as_array(){for st in arr{
            let pa=st["port_a"].as_i64().unwrap_or(0);let pb=st["port_b"].as_i64().unwrap_or(0);
            if pa!=1433&&pb!=1433{continue}
            let sid=st["stream_id"].as_i64().unwrap_or(0);
            let chunks=db.stream_payloads(session_id,sid)?;
            let server_dir=if pa==1433{0u8}else{1u8};
            for (dir,data) in merge_direction_chunks(&chunks){
                if dir==server_dir{continue}
                // TDS login packet: type 0x10 header 8B; LOGIN7 offsets at fixed positions
                let mut scan=0usize;
                while scan+96<=data.len(){
                    if data[scan]==0x10{
                        let base=scan+8;
                        if base+90<=data.len(){
                            let uoff=u16::from_le_bytes([data[base+40],data[base+41]]) as usize;
                            let ulen=u16::from_le_bytes([data[base+42],data[base+43]]) as usize;
                            let poff=u16::from_le_bytes([data[base+44],data[base+45]]) as usize;
                            let plen=u16::from_le_bytes([data[base+46],data[base+47]]) as usize;
                            if uoff>0&&poff>0&&ulen<64&&plen<128{
                                let deob=|off:usize,len:usize|->String{
                                    let start=base+off;
                                    if start+len*2>data.len(){return String::new()}
                                    let raw=&data[start..start+len*2];
                                    let mut out=String::new();
                                    for pair in raw.chunks(2){
                                        let sw=((pair[0]&0xf)<<4)|(pair[0]>>4);
                                        let b=sw^0xA5;
                                        if (32..127).contains(&b){out.push(b as char);}
                                    }
                                    out
                                };
                                let user=deob(uoff,ulen);let pass=deob(poff,plen);
                                if !pass.is_empty()||!user.is_empty(){
                                    creds.push(json!({"stream_id":sid,"user":user,"password":pass}));
                                    break
                                }
                            }
                        }
                    }
                    scan+=1;
                }
            }
        }}
        Ok(result("tds_crack",json!({"logins":creds.len()}),json!({"logins":creds,"note":"TDS Login7 XOR0xA5 半字节交换解混淆"})))
    }
}

pub struct RadiusCrackAnalyzer;
impl PcapAnalyzer for RadiusCrackAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"radius_crack",name:"RADIUS 口令解密",group:AnalyzerGroup::Threat,description:"RADIUS User-Password XOR-MD5 解密(共享密钥字典爆破)",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        // User-Password = pw_padded XOR md5(secret+RA) chain; crack secret via wordlist, check printable
        let packets=db.packets_by_protocol(session_id,"udp").unwrap_or_default();
        let mut found=Vec::new();
        for (_pn,_ts,_summary,payload) in &packets{
            // payload is L4 data (udp payload); RADIUS hdr: code(1) id(1) len(2) RA(16) attrs
            if payload.len()<40{continue}
            if payload[0]!=1{continue} // Access-Request
            let plen=u16::from_be_bytes([payload[2],payload[3]]) as usize;
            if plen!=payload.len()&&plen+8!=payload.len(){}
            let ra=&payload[4..20];
            // walk attrs
            let mut pos=20usize;
            while pos+2<=payload.len()&&pos+2<=plen.min(payload.len()){
                let atype=payload[pos];let alen=payload[pos+1] as usize;
                if alen<2||pos+alen>payload.len(){break}
                if atype==2&&alen>16{
                    let enc=&payload[pos+2..pos+alen];
                    if enc.len()%16==0{
                        // try secrets
                        let mut wordlist:Vec<String>=["secret","testing123","password","admin","radius","123456","cisco","secret123","sharedsecret","test"].iter().map(|x|x.to_string()).collect();
                        wordlist.extend(WPA_WORDLIST.lines().take(40000).map(|x|x.to_string()));
                        for sec in &wordlist{
                            let mut out=Vec::new();let mut prev=ra.to_vec();
                            let mut ok=true;
                            for chunk in enc.chunks(16){
                                let mut inp=sec.as_bytes().to_vec();inp.extend_from_slice(&prev);
                                let m=md5::compute(&inp).0;
                                let block:Vec<u8>=chunk.iter().zip(m.iter()).map(|(a,b)|a^b).collect();
                                out.extend_from_slice(&block);
                                prev=chunk.to_vec();
                            }
                            // must be >=4 printable chars followed by all-zero padding
                            let trimmed:Vec<u8>=out.iter().take_while(|b|**b!=0).cloned().collect();
                            let pad_ok=out[trimmed.len()..].iter().all(|b|*b==0);
                            if trimmed.len()>=4&&pad_ok&&trimmed.iter().all(|b|b.is_ascii_graphic()||*b==b' '){ok=true;}else{ok=false}
                            if ok{
                                found.push(json!({"secret":sec,"password":String::from_utf8_lossy(&trimmed).to_string()}));
                                break
                            }
                        }
                    }
                }
                pos+=alen;
            }
        }
        Ok(result("radius_crack",json!({"decrypted":found.len()}),json!({"decrypted_passwords":found})))
    }
}



pub struct QuicInitialAnalyzer;
impl PcapAnalyzer for QuicInitialAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"quic_initial",name:"QUIC Initial 解密",group:AnalyzerGroup::Files,description:"QUIC v1 Initial 包公开派生密钥离线解密+CRYPTO 帧重组(无需 keylog)",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let payloads=db.payloads(session_id)?;
        let mut decrypted=0usize;let mut crypto_bytes=Vec::new();let mut saved=Vec::new();
        for data in payloads.iter(){
            if data.len()<20{continue}
            // long header initial: byte0 form+fixed bits set, version 1 at bytes1-4
            if data[0]&0xc0!=0xc0{continue}
            if u32::from_be_bytes([data[1],data[2],data[3],data[4]])!=1{continue}
            if let Some((plain,_client,_pn))=ls_crypto::quic_decrypt_initial(data){
                decrypted+=1;
                for f in ls_crypto::quic_extract_crypto_frames(&plain){
                    crypto_bytes.push(f);
                }
            }
        }
        let crypto_count=crypto_bytes.len();
        if !crypto_bytes.is_empty(){
            let mut uniq:Vec<Vec<u8>>=Vec::new();
            for f in crypto_bytes{
                if !uniq.iter().any(|u|u==&f){uniq.push(f)}
            }
            uniq.sort_by_key(|x|std::cmp::Reverse(x.len()));
            let blob=uniq.concat();
            if blob.len()>=32{
                let artifact=db.store_file_artifact(session_id,"quic_initial_crypto","quic_initial_crypto.bin",Some("application/octet-stream"),&blob,json!({"bytes":blob.len()})).ok().and_then(|a|a["name"].as_str().map(|x|x.to_string()));
                saved.push(artifact);
            }
        }
        Ok(result("quic_initial",json!({"decrypted_packets":decrypted,"crypto_frames":crypto_count}),json!({"artifact":saved,"note":"QUIC v1 Initial 公开密钥派生(RFC9001);Handshake/Application 密钥需 SSLKEYLOGFILE"})))
    }
}

pub struct LeapCrackAnalyzer;
impl PcapAnalyzer for LeapCrackAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"leap_crack",name:"LEAP 认证爆破",group:AnalyzerGroup::Threat,description:"Cisco LEAP/MSCHAPv1 8字节挑战 3DES 响应离线爆破",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        // LEAP==MSCHAPv1: response24 = ntlmv1-style 3DES of the raw 8-byte challenge (no sha1 mixing)
        let payloads=db.payloads(session_id)?;
        let mut challenges=Vec::new();let mut responses=Vec::new();
        for data in payloads.iter(){
            for i in 0..data.len().saturating_sub(12){
                // loose: eap-leap request: type17 ver res count(8?) challenge8 name...
                // challenge packet: after type17: version(1) reserved(1) count(1)=8 challenge(8)
                if data[i]==17&&data[i+3]==8&&i+12<=data.len(){
                    let cand=&data[i+4..i+12];
                    if cand.iter().any(|b|*b!=0){challenges.push(cand.to_vec());}
                }
                // response packet: count(1)=24 response(24) then name
                if data[i]==17&&data[i+3]==24&&i+28<=data.len(){
                    let cand=&data[i+4..i+28];
                    if cand.iter().any(|b|*b!=0){responses.push(cand.to_vec());}
                }
            }
        }
        let mut cracked=Vec::new();
        if !challenges.is_empty()&&!responses.is_empty(){
            let mut wordlist:Vec<String>=["password","password123","admin","123456","test","nighthawk","secret","letmein","cisco"].iter().map(|x|x.to_string()).collect();
            wordlist.extend(WPA_WORDLIST.lines().take(40000).map(|x|x.to_string()));
            for resp in responses.iter().take(4){
                'outer: for ch in challenges.iter().take(4){
                    for pw in &wordlist{
                        if ls_crypto::ntlmv1_check(pw,ch,resp){
                            cracked.push(json!({"password":pw}));
                            break 'outer
                        }
                    }
                }
            }
        }
        Ok(result("leap_crack",json!({"challenges":challenges.len(),"responses":responses.len(),"cracked":cracked.len()}),json!({"cracked_passwords":cracked,"note":"Cisco LEAP=EAP type17 MSCHAPv1;与 MSCHAPv2 差别仅在无 sha1 挑战混合"})))
    }
}

pub struct Mschapv2CrackAnalyzer;
impl PcapAnalyzer for Mschapv2CrackAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"mschapv2_crack",name:"MSCHAPv2 认证爆破",group:AnalyzerGroup::Threat,description:"MSCHAPv2/EAP-MSCHAPv2 挑战响应离线爆破(PPTP/802.1X)",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        // challenge8 = sha1(peer_ch16 + auth_ch + username)[:8]; response 24B = ntlmv1-style 3DES
        let payloads=db.payloads(session_id)?;
        let mut challenges:Vec<Vec<u8>>=Vec::new();
        let mut responses:Vec<(Vec<u8>,Vec<u8>,String)>=Vec::new(); // peerch, resp24, user
        for data in payloads.iter(){
            // scan for mschapv2 challenge: opcode1 ... value-size in {8,16}
            for i in 0..data.len().saturating_sub(30){
                if data[i]==1&&(data[i+4]==8||data[i+4]==16){
                    let vs=data[i+4] as usize;
                    if i+5+vs<=data.len(){
                        let cand=data[i+5..i+5+vs].to_vec();
                        if cand.iter().any(|b|*b!=0){challenges.push(cand);}
                    }
                }
                // response: opcode2, ms-len u16be, value-size 49
                if data[i]==2&&data[i+4]==49&&i+5+49<=data.len(){
                    let val=&data[i+5..i+5+49];
                    if val[16..24].iter().all(|b|*b==0){
                        let peerch=val[0..16].to_vec();
                        let resp=val[24..48].to_vec();
                        let name_start=i+5+49;
                        let name_end=data[name_start..].iter().position(|x|*x==0||*x<32).map(|p|name_start+p).unwrap_or((name_start+32).min(data.len()));
                        let user=String::from_utf8_lossy(&data[name_start..name_end.min(data.len())]).trim_matches(|c:char|!c.is_ascii_graphic()).to_string();
                        responses.push((peerch,resp,user));
                    }
                }
            }
        }
        let mut cracked=Vec::new();
        use sha1::{Sha1,Digest};
        for (peerch,resp,user) in &responses{
            for authch in &challenges{
                for pw_src in 0..2{
                    let _=pw_src;
                    let mut wordlist:Vec<String>=["password","password123","admin","123456","test","nighthawk","secret","letmein"].iter().map(|x|x.to_string()).collect();
                    wordlist.extend(WPA_WORDLIST.lines().take(40000).map(|x|x.to_string()));
                    let mut hit=None;
                    for pw in &wordlist{
                        // challenge hash uses username without domain
                        let uname=user.split('\\').last().unwrap_or(user.as_str());
                        let mut h=Sha1::new();
                        h.update(peerch);h.update(authch);h.update(uname.as_bytes());
                        let digest=h.finalize();
                        let ch8=&digest[..8];
                        if ls_crypto::ntlmv1_check(pw,ch8,resp){
                            hit=Some(pw.clone());break
                        }
                    }
                    if let Some(pw)=hit{
                        cracked.push(json!({"user":user,"password":pw}));
                        break
                    }
                }
                if cracked.iter().any(|c|true){break}
            }
        }
        Ok(result("mschapv2_crack",json!({"challenges":challenges.len(),"responses":responses.len(),"cracked":cracked.len()}),json!({"cracked_passwords":cracked,"note":"MSCHAPv2 challenge8=sha1(peerch+authch+user)[:8] + NetNTLMv1 3DES 验证;覆盖 PPTP/PPP 与 EAP-MSCHAPv2 松散扫描"})))
    }
}

pub struct VncCrackAnalyzer;
impl VncCrackAnalyzer{
    fn vnc_key(pw:&str)->[u8;8]{
        let mut k=[0u8;8];
        for (i,b) in pw.as_bytes().iter().take(8).enumerate(){k[i]=b.reverse_bits();}
        k
    }
}
impl PcapAnalyzer for VncCrackAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"vnc_crack",name:"VNC 认证爆破",group:AnalyzerGroup::Threat,description:"VNC 挑战响应 DES 离线爆破(bit-reversed 密钥)",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        // server sends "RFB x.y\n", sec types, then 16-byte challenge; client replies 16-byte DES(challenge)
        let streams=db.list_streams(session_id)?;
        let mut auths=Vec::new();let mut cracked=Vec::new();
        if let Some(arr)=streams.as_array(){for st in arr{
            let pa=st["port_a"].as_i64().unwrap_or(0);let pb=st["port_b"].as_i64().unwrap_or(0);
            if pa!=5900&&pb!=5900&&!(5900..=5910).contains(&pa)&&!(5900..=5910).contains(&pb){continue}
            let sid=st["stream_id"].as_i64().unwrap_or(0);
            let chunks=db.stream_payloads(session_id,sid)?;
            let server_port=if (5900..=5910).contains(&pa){pa}else{pb};
            let server_dir=if pa==server_port{0u8}else{1u8};
            let mut challenge=Vec::new();let mut response=Vec::new();
            for (dir,data) in merge_direction_chunks(&chunks){
                if dir==server_dir{
                    // find 16-byte challenge after "RFB" banner/security handshake: take last 16-byte-ish window before client reply; heuristic: scan for the banner, then any subsequent 16-byte aligned blob
                    if challenge.is_empty(){
                        if let Some(rfb)=data.windows(3).position(|w|w==b"RFB"){
                            let rest=&data[rfb..];
                            // challenge is the final 16 bytes of server stream
                            if rest.len()>=16{challenge=rest[rest.len()-16..].to_vec();}
                        }
                    }
                }else if response.is_empty(){
                    if data.len()>=16{response=data[data.len()-16..].to_vec();}
                }
            }
            if challenge.len()==16&&response.len()==16{
                auths.push(json!({"stream_id":sid}));
                let mut wordlist:Vec<String>=["password","123456","admin","secret","test","vnc","letmein","password123","changeme","qwerty"].iter().map(|x|x.to_string()).collect();
                wordlist.extend(WPA_WORDLIST.lines().take(40000).map(|x|x.to_string()));
                for pw in &wordlist{
                    if ls_crypto::vnc_des_check(pw,&challenge,&response){
                        cracked.push(json!({"stream_id":sid,"password":pw}));
                        break
                    }
                }
            }
        }}
        Ok(result("vnc_crack",json!({"vnc_auths":auths.len(),"cracked":cracked.len()}),json!({"auths":auths,"cracked_passwords":cracked})))
    }
}

pub struct MysqlCrackAnalyzer;
impl MysqlCrackAnalyzer{
    fn mysql_sha1(data:&[u8])->[u8;20]{use sha1::{Sha1,Digest};let mut h=Sha1::new();h.update(data);let r=h.finalize();let mut o=[0u8;20];o.copy_from_slice(&r);o}
}
impl PcapAnalyzer for MysqlCrackAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"mysql_crack",name:"MySQL 认证爆破",group:AnalyzerGroup::Threat,description:"MySQL native password sha1 挑战响应离线爆破",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        // token = sha1(pw) XOR sha1(seed + sha1(sha1(pw)))
        let streams=db.list_streams(session_id)?;
        let mut auths=Vec::new();let mut cracked=Vec::new();
        if let Some(arr)=streams.as_array(){for st in arr{
            let pa=st["port_a"].as_i64().unwrap_or(0);let pb=st["port_b"].as_i64().unwrap_or(0);
            if pa!=3306&&pb!=3306{continue}
            let sid=st["stream_id"].as_i64().unwrap_or(0);
            let chunks=db.stream_payloads(session_id,sid)?;
            let server_dir=if pa==3306{0u8}else{1u8};
            let mut seed=Vec::new();let mut token=Vec::new();let mut user=String::new();
            for (dir,data) in merge_direction_chunks(&chunks){
                if dir==server_dir{
                    // handshake v10: pkt hdr(4) proto(1) version\0 connid(4) salt1(8) filler caplo(2) charset status caphi(2) authlen reserved(10) salt2(12+)
                    if seed.is_empty()&&data.len()>40{
                        let mut pos=4usize;
                        if pos<data.len()&&data[pos]==10{
                            pos+=1;
                            if let Some(vend)=data[pos..].iter().position(|x|*x==0){
                                let base=pos+vend+1+4;
                                if base+8+20+12<=data.len(){
                                    let salt1=&data[base..base+8];
                                    let s2start=base+8+1+2+1+2+2+1+10;
                                    if s2start+12<=data.len(){
                                        let mut s2=data[s2start..s2start+13.min(data.len()-s2start)].to_vec();
                                        while s2.last()==Some(&0){s2.pop();}
                                        seed=salt1.to_vec();seed.extend_from_slice(&s2);
                                        seed.truncate(20);
                                    }
                                }
                            }
                        }
                    }
                }else{
                    // client login: cap(4) maxpkt(4) charset(1) reserved(23) user\0 authlen(1) token
                    if token.is_empty()&&data.len()>36{
                        let pos=4+4+4+1+23;
                        if pos<data.len(){
                            if let Some(uend)=data[pos..].iter().position(|x|*x==0){
                                user=String::from_utf8_lossy(&data[pos..pos+uend]).to_string();
                                let ap=pos+uend+1;
                                if ap<data.len(){
                                    let alen=data[ap] as usize;
                                    if alen==20&&ap+1+20<=data.len(){
                                        token=data[ap+1..ap+21].to_vec();
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if seed.len()>=19&&token.len()==20{
                auths.push(json!({"stream_id":sid,"user":user}));
                let mut wordlist:Vec<String>=["root","password","123456","admin","test","secret","mysql","password123","12345678","root123"].iter().map(|x|x.to_string()).collect();
                wordlist.extend(WPA_WORDLIST.lines().take(40000).map(|x|x.to_string()));
                for pw in &wordlist{
                    let h1=Self::mysql_sha1(pw.as_bytes());
                    let h2=Self::mysql_sha1(&h1);
                    let mut sd=seed.clone();sd.extend_from_slice(&h2);
                    let h3=Self::mysql_sha1(&sd);
                    let cand:Vec<u8>=h1.iter().zip(h3.iter()).map(|(a,b)|a^b).collect();
                    if cand==token{
                        cracked.push(json!({"stream_id":sid,"user":user,"password":pw}));
                        break
                    }
                }
            }
        }}
        Ok(result("mysql_crack",json!({"native_auths":auths.len(),"cracked":cracked.len()}),json!({"auths":auths,"cracked_passwords":cracked})))
    }
}

pub struct PgsqlCrackAnalyzer;
impl PcapAnalyzer for PgsqlCrackAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"pgsql_crack",name:"PostgreSQL 认证爆破",group:AnalyzerGroup::Threat,description:"PostgreSQL md5 认证离线条款爆破、scram 线索",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        // md5 scheme: response = "md5" + md5hex(md5hex(password+username) + salt)
        let streams=db.list_streams(session_id)?;
        let mut auths=Vec::new();let mut cracked=Vec::new();
        if let Some(arr)=streams.as_array(){for st in arr{
            let pa=st["port_a"].as_i64().unwrap_or(0);let pb=st["port_b"].as_i64().unwrap_or(0);
            if pa!=5432&&pb!=5432{continue}
            let sid=st["stream_id"].as_i64().unwrap_or(0);
            let chunks=db.stream_payloads(session_id,sid)?;
            let server_dir=if pa==5432{0}else{1};
            let mut user=String::new();let mut salt=Vec::new();let mut md5resp=String::new();
            for (dir,data) in merge_direction_chunks(&chunks){
                if dir==server_dir{
                    // scan R auth messages: type byte 'R' + len + int32 authcode(5=md5) + salt4
                    let mut pos=0usize;
                    while pos+9<=data.len(){
                        if data[pos]==b'R'{
                            let len=u32::from_be_bytes([data[pos+1],data[pos+2],data[pos+3],data[pos+4]]) as usize;
                            if len>=12&&len<=32&&pos+1+len<=data.len()&&data[pos+5..pos+9]==[0,0,0,5]{
                                salt=data[pos+9..pos+13].to_vec();
                                pos+=1+len;continue
                            }
                            pos+=1;
                        }else{pos+=1}
                    }
                }else{
                    // startup message: len + protocol + key\0value\0 (no type byte)
                    if user.is_empty(){
                        if let Some(up)=data.windows(5).position(|w|w==b"user\0"){
                            let rest=&data[up+5..];
                            let end=rest.iter().position(|x|*x==0).unwrap_or(rest.len());
                            user=String::from_utf8_lossy(&rest[..end]).to_string();
                        }
                    }
                    // password message 'p' + len + md5hash
                    let mut pos=0usize;
                    while pos+40<=data.len(){
                        if data[pos]==b'p'{
                            let len=u32::from_be_bytes([data[pos+1],data[pos+2],data[pos+3],data[pos+4]]) as usize;
                            if len>=8&&len<=41&&pos+1+len<=data.len(){
                                let body=&data[pos+5..pos+1+len];
                                if body.starts_with(b"md5")&&body.len()>=35{
                                    md5resp=String::from_utf8_lossy(&body[3..35]).to_string();
                                    pos+=1+len;continue
                                }
                            }
                            pos+=1;
                        }else{pos+=1}
                    }
                }
            }
            if salt.len()>=4&&md5resp.len()==32&&!user.is_empty(){
                auths.push(json!({"stream_id":sid,"user":user}));
                let mut wordlist:Vec<String>=["postgres","password","123456","admin","test","secret","password123","postgres123","12345678"].iter().map(|x|x.to_string()).collect();
                wordlist.extend(WPA_WORDLIST.lines().take(40000).map(|x|x.to_string()));
                for pw in &wordlist{
                    let inner=hex::encode(md5::compute(format!("{pw}{user}").as_bytes()).0);
                    let mut outer_in=inner.into_bytes();
                    outer_in.extend_from_slice(&salt[..4]);
                    let outer=hex::encode(md5::compute(&outer_in).0);
                    if outer==md5resp{
                        cracked.push(json!({"stream_id":sid,"user":user,"password":pw}));
                        break
                    }
                }
            }
        }}
        Ok(result("pgsql_crack",json!({"md5_auths":auths.len(),"cracked":cracked.len()}),json!({"auths":auths,"cracked_passwords":cracked,"note":"PostgreSQL md5 认证爆破;scram-sha-256 线索提取未实现"})))
    }
}

pub struct PppEapCredsAnalyzer;
impl PcapAnalyzer for PppEapCredsAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"ppp_eap_creds",name:"PPP/EAP 凭证提取",group:AnalyzerGroup::Threat,description:"PPPoE PAP 明文/CHAP MD5 爆破+EAP-GTC 明文/EAP-MD5 爆破",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let payloads=db.payloads(session_id)?;
        let mut pap_creds=Vec::new();
        let mut gtc_creds=Vec::new();
        let mut chap_pairs:Vec<(u8,Vec<u8>,Vec<u8>,String)>=Vec::new(); // id,challenge,response,name
        for data in payloads.iter(){
            if data.len()<8{continue}
            // PPPoE session: v1t1 code0 sid len then ppp-proto — or loose scan for \xc0\x23/\xc2\x23 ppp proto headers
            for i in 0..data.len().saturating_sub(8){
                let proto=if data[i]==0x11&&data[i+1]==0&&i+8<=data.len(){Some(i+6)}else if (data[i]==0xc0&&data[i+1]==0x23)||(data[i]==0xc2&&data[i+1]==0x23){Some(i)}else{None};
                let Some(pp)=proto else{continue};
                if pp+2>data.len(){continue}
                let ptype=u16::from_be_bytes([data[pp],data[pp+1]]);
                if ptype==0xc023&&pp+6<data.len(){
                    // PAP: code id len peerlen peer passlen pass
                    let code=data[pp+2];let idlen=data[pp+4] as usize*0;let _=idlen;
                    if code==1{
                        let len=u16::from_be_bytes([data[pp+4],data[pp+5]]) as usize;
                        if len>=6&&pp+2+len<=data.len()&&len<300{
                            let body=&data[pp+6..pp+2+len];
                            if body.len()>=2{
                                let ul=body[0] as usize;
                                if ul>=1&&ul<body.len()&&body.len()>1+ul{
                                    let pl=body[1+ul] as usize;
                                    if pl>=1&&1+ul+1+pl<=body.len(){
                                        let user=String::from_utf8_lossy(&body[1..1+ul]).to_string();
                                        let pass=String::from_utf8_lossy(&body[2+ul..2+ul+pl]).to_string();
                                        if user.chars().all(|c|c.is_ascii_graphic())&&pass.chars().all(|c|c.is_ascii_graphic()){
                                            pap_creds.push((user,pass));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }else if ptype==0xc223&&pp+6<data.len(){
                    // CHAP: code id len valuesize value name
                    let code=data[pp+2];
                    let len=u16::from_be_bytes([data[pp+4],data[pp+5]]) as usize;
                    if len>=8&&len<300&&pp+2+len<=data.len(){
                        let body=&data[pp+6..pp+2+len];
                        let vs=body[0] as usize;
                        if vs==16&&body.len()>=1+vs{
                            let val=body[1..1+vs].to_vec();
                            let name=String::from_utf8_lossy(&body[1+vs..]).to_string();
                            if code==1{chap_pairs.push((data[pp+3],val.clone(),Vec::new(),name.clone()))}
                            else if code==2{chap_pairs.push((data[pp+3],Vec::new(),val,name))}
                        }
                    }
                }
            }
            // EAP loose scan: eapol ver(1|2) type0 len2 then eap code id len type
            for i in 0..data.len().saturating_sub(10){
                if (data[i]==1||data[i]==2)&&data[i+1]==0&&i+9<data.len(){
                    let elen=u16::from_be_bytes([data[i+2],data[i+3]]) as usize;
                    if elen<5||elen>500||i+4+elen>data.len(){continue}
                    let eap=&data[i+4..i+4+elen];
                    if eap.len()<5{continue}
                    let code=eap[0];let etype=eap[4];
                    if code==2&&etype==6{
                        // GTC response: cleartext password
                        let pw=String::from_utf8_lossy(&eap[5..]).to_string();
                        if pw.len()>=2&&pw.len()<80&&pw.chars().all(|c|c.is_ascii_graphic()||c==' '){
                            gtc_creds.push(pw);
                        }
                    }else if etype==4&&eap.len()>=6{
                        let vs=eap[5] as usize;
                        if vs==16&&eap.len()>=6+vs{
                            let val=eap[6..6+vs].to_vec();
                            let name=String::from_utf8_lossy(&eap[6+vs..]).to_string();
                            if code==1{chap_pairs.push((eap[1],val,Vec::new(),name))}
                            else if code==2{chap_pairs.push((eap[1],Vec::new(),val,name))}
                        }
                    }
                }
            }
        }
        // crack chap/eap-md5: md5(id + pw + challenge) == response
        let mut cracked=Vec::new();
        let mut challenges=Vec::new();let mut responses=Vec::new();
        for (id,c,r,n) in &chap_pairs{
            if c.len()==16{challenges.push((*id,c.clone(),n.clone()))}
            if r.len()==16{responses.push((*id,r.clone(),n.clone()))}
        }
        for (rid,rval,rname) in &responses{
            for (cid,cval,cname) in &challenges{
                if rid!=cid{continue}
                let _=(rname,cname);
                for pw in WPA_WORDLIST.lines().take(40000){
                    let mut inp=vec![*rid];
                    inp.extend_from_slice(pw.as_bytes());
                    inp.extend_from_slice(cval);
                    if md5::compute(&inp).0==rval[..]{
                        cracked.push((rname.clone(),pw.to_string()));
                        break;
                    }
                }
            }
        }
        pap_creds.sort();pap_creds.dedup();
        gtc_creds.sort();gtc_creds.dedup();
        cracked.sort();cracked.dedup();
        let mut text=String::new();
        for (u,p) in &pap_creds{text.push_str(&format!("PAP plaintext user={u} pass={p}\n"));}
        for p in &gtc_creds{text.push_str(&format!("EAP-GTC plaintext password={p}\n"));}
        for (u,p) in &cracked{text.push_str(&format!("CHAP/EAP-MD5 cracked user={u} pass={p}\n"));}
        if !text.is_empty(){
            let _=db.store_file_artifact(session_id,"ppp_eap_creds","ppp_eap_credentials.txt",Some("text/plain"),text.as_bytes(),json!({"pap":pap_creds.len(),"gtc":gtc_creds.len(),"cracked":cracked.len()}));
        }
        Ok(result("ppp_eap_creds",json!({"pap":pap_creds.len(),"gtc":gtc_creds.len(),"cracked":cracked.len()}),json!({"pap_credentials":pap_creds,"gtc_passwords":gtc_creds,"cracked":cracked})))
    }
}

pub struct SnmpCommunityAnalyzer;
impl PcapAnalyzer for SnmpCommunityAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"snmp_creds",name:"SNMP community 提取",group:AnalyzerGroup::Threat,description:"SNMPv1/v2c ASN.1 community 字符串明文提取",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let payloads=db.payloads(session_id)?;
        let mut communities=Vec::new();
        for data in payloads.iter(){
            // ASN.1: 30 len 02 01 ver 04 clen community — loose scan
            for i in 0..data.len().saturating_sub(8){
                if data[i]!=0x30{continue}
                if data.get(i+2)!=Some(&0x02)||data.get(i+3)!=Some(&0x01){continue}
                let ver=data[i+4];
                if ver>1{continue}
                if data.get(i+5)!=Some(&0x04){continue}
                let cl=data[i+6] as usize;
                if cl<2||cl>64||i+7+cl>data.len(){continue}
                let com=&data[i+7..i+7+cl];
                if com.iter().all(|b|b.is_ascii_graphic()){
                    communities.push(String::from_utf8_lossy(com).to_string());
                }
            }
        }
        communities.sort();communities.dedup();
        if !communities.is_empty(){
            let text=communities.iter().map(|c|format!("SNMP community: {c}\n")).collect::<String>();
            let _=db.store_file_artifact(session_id,"snmp_creds","snmp_communities.txt",Some("text/plain"),text.as_bytes(),json!({"count":communities.len()}));
        }
        Ok(result("snmp_creds",json!({"communities":communities.len()}),json!({"communities":communities})))
    }
}

pub struct X11KeysAnalyzer;
impl PcapAnalyzer for X11KeysAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"x11_keys",name:"X11 击键重建",group:AnalyzerGroup::Threat,description:"X11 KeyPress 事件流重建键盘输入(evdev/us 键码表)",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        fn keymap()->std::collections::BTreeMap<u8,(char,char)>{
            let mut m=std::collections::BTreeMap::new();
            let rows:[(&[u8],&str,&str);4]=[
                (&[10,11,12,13,14,15,16,17,18,19],"1234567890","!@#$%^&*()"),
                (&[24,25,26,27,28,29,30,31,32,33],"qwertyuiop","QWERTYUIOP"),
                (&[38,39,40,41,42,43,44,45,46],"asdfghjkl","ASDFGHJKL"),
                (&[52,53,54,55,56,57,58],"zxcvbnm","ZXCVBNM"),
            ];
            for (codes,lo,hi) in rows{
                for (i,c) in codes.iter().enumerate(){
                    m.insert(*c,(lo.as_bytes()[i] as char,hi.as_bytes()[i] as char));
                }
            }
            m.insert(20,('-','_'));m.insert(21,('=','+'));m.insert(34,('[','{'));m.insert(35,(']','}'));
            m.insert(47,(';',':'));m.insert(48,('\'','"'));m.insert(49,('`','~'));m.insert(51,('\\','|'));
            m.insert(59,(',','<'));m.insert(60,('.','>'));m.insert(61,('/','?'));
            m.insert(65,(' ',' '));
            m
        }
        let streams=db.list_streams(session_id)?;
        let mut results=Vec::new();
        if let Some(arr)=streams.as_array(){for st in arr{
            let sid=st["stream_id"].as_i64().unwrap_or(0);
            let chunks=db.stream_payloads(session_id,sid)?;
            for (_dir,data) in merge_direction_chunks(&chunks){
                // scan for coherent runs of X11 KeyPress/KeyRelease events (32-byte records)
                let km=keymap();
                for start in 0..data.len().saturating_sub(96){
                    if data[start]&0x7f!=2&&data[start]&0x7f!=3{continue}
                    let kc=data[start+1];
                    if !(8..=248).contains(&kc){continue}
                    // walk stride 32
                    let mut pos=start;let mut text=String::new();let mut events=0usize;
                    while pos+32<=data.len(){
                        let t=data[pos]&0x7f;
                        if t!=2&&t!=3{break}
                        let code=data[pos+1];
                        let state=u16::from_le_bytes([data[pos+28],data[pos+29]]);
                        if data[pos+30]>1{break}
                        let samescreen=data[pos+31];
                        if samescreen>1{break}
                        events+=1;
                        if t==2{
                            let shift=state&1!=0;
                            if matches!(code,37|50|62|64|105|108|133|134|66|67|77|116){
                                // modifier/lock keys: no text output
                            }else if let Some((lo,hi))=km.get(&code){
                                text.push(if shift{*hi}else{*lo});
                            }else if code==36{text.push('\n')}
                            else if code==22{text.push_str("[BS]")}
                            else{text.push('?')}
                        }
                        pos+=32;
                    }
                    if events>=8{
                        let printable=text.chars().filter(|c|!c.is_control()||*c=='\n').count();
                        if printable>=5&&!results.iter().any(|(s2,_):&(i64,String)|*s2==sid){
                            results.push((sid,text.clone()));
                            break;
                        }
                    }
                }
            }
        }}
        let mut outtext=String::new();
        for (sid,t) in &results{outtext.push_str(&format!("stream {sid}: {t}\n"));}
        if !outtext.is_empty(){
            let _=db.store_file_artifact(session_id,"x11_keys","x11_keystrokes.txt",Some("text/plain"),outtext.as_bytes(),json!({"streams":results.len()}));
        }
        Ok(result("x11_keys",json!({"streams":results.len()}),json!({"keystrokes":results.iter().map(|(s,t)|json!({"stream":s,"text":t})).collect::<Vec<_>>()})))
    }
}

pub fn coverage_analyzers()->Vec<Box<dyn PcapAnalyzer>>{
    let mut out:Vec<Box<dyn PcapAnalyzer>>=vec![
        Box::new(MySqlAnalyzer),Box::new(DigestCrackAnalyzer),Box::new(IkePskAnalyzer),Box::new(PgsqlCrackAnalyzer),Box::new(MysqlCrackAnalyzer),Box::new(VncCrackAnalyzer),Box::new(Mschapv2CrackAnalyzer),Box::new(LeapCrackAnalyzer),Box::new(PppEapCredsAnalyzer),Box::new(SnmpCommunityAnalyzer),Box::new(X11KeysAnalyzer),Box::new(QuicInitialAnalyzer),Box::new(RadiusCrackAnalyzer),Box::new(TdsAnalyzer),Box::new(KerberosAnalyzer),Box::new(WiFiAnalyzer),Box::new(crate::can::CanAnalyzer),Box::new(crate::zigbee::ZigbeeAnalyzer),Box::new(ModbusAnalyzer),Box::new(S7Analyzer),Box::new(Iec104Analyzer),Box::new(MqttAnalyzer),Box::new(MavlinkAnalyzer),Box::new(GnssAnalyzer),Box::new(FieldStegoAnalyzer),Box::new(WebshellDecodeAnalyzer),Box::new(AssetProfileAnalyzer),Box::new(CaptureCorrelationAnalyzer),Box::new(CookieAnalyzer),Box::new(XorPayloadAnalyzer),Box::new(EntropyAnalyzer),Box::new(SmbAnalyzer),Box::new(NtlmAnalyzer),Box::new(UdpExfilAnalyzer),Box::new(FakeTlsAnalyzer),Box::new(C2Analyzer),Box::new(AttackTimelineAnalyzer),
        Box::new(RegexBytesAnalyzer{id:"proxy_tunnels",name:"代理隧道",group:AnalyzerGroup::Threat,pattern:r"(?i)(CONNECT\s+\S+:\d+\s+HTTP|\x05\x01\x00|socks5|hans|iodine|dnscat)",desc:"HTTP CONNECT、SOCKS 和常见隧道工具特征"}),
        Box::new(RegexBytesAnalyzer{id:"cs_beacon",name:"Cobalt Strike Beacon",group:AnalyzerGroup::Threat,pattern:r"(?i)(/jquery-3\.3\.1\.min\.js|/pixel\b|/__utm\.gif|Mzzl|User-Agent:\s*Mozilla/5\.0[^\r\n]*Chrome/[^\r\n]*Safari/)",desc:"Cobalt Strike 默认 URI、Malleable C2 常见指纹和编码元数据线索"}),
        Box::new(RegexBytesAnalyzer{id:"clickfix",name:"ClickFix",group:AnalyzerGroup::Attack,pattern:r"(?i)(powershell[^\r\n]{0,200}(?:iex|invoke-expression|downloadstring)|mshta[^\r\n]{0,200}http|curl[^\r\n]{0,200}\|\s*(?:sh|bash))",desc:"诱导复制粘贴执行的 PowerShell/mshta/curl 管道特征"}),
    ];
    let specs:&[(&'static str,&'static str,AnalyzerGroup,&'static [u16],&'static [&'static str])]=&[
        ("quic","QUIC",AnalyzerGroup::Webapp,&[443,8443],&[]),("grpc","gRPC",AnalyzerGroup::Webapp,&[50051],&["grpc"]),("rtsp","RTSP",AnalyzerGroup::Webapp,&[554,8554],&["RTSP/"]),("rtmp","RTMP",AnalyzerGroup::Webapp,&[1935],&[]),("sip","SIP",AnalyzerGroup::Webapp,&[5060,5061],&["INVITE sip:","REGISTER sip:"]),("coap","CoAP",AnalyzerGroup::Webapp,&[5683,5684],&[]),("irc","IRC",AnalyzerGroup::Webapp,&[6667,6697],&["NICK ","JOIN #","PRIVMSG"]),("wechat","微信流量线索",AnalyzerGroup::Webapp,&[80,443],&["weixin","wechat","micromessenger"]),("qq","QQ 流量线索",AnalyzerGroup::Webapp,&[80,443,8080],&["tencent","qq.com"]),("cms","CMS 识别",AnalyzerGroup::Webapp,&[80,8080],&["wp-content","wp-login","dedecms","phpcms","thinkphp"]),
        ("rdp","RDP",AnalyzerGroup::Remote,&[3389],&["mstshash","Cookie:"]),("rmcp","RMCP/IPMI",AnalyzerGroup::Remote,&[623],&[]),
        ("radius","RADIUS",AnalyzerGroup::Network,&[1812,1813],&[]),("ike","IKE/IPsec",AnalyzerGroup::Network,&[500,4500],&[]),("ssdp","SSDP",AnalyzerGroup::Network,&[1900],&["M-SEARCH","NOTIFY * HTTP"]),("stun","STUN",AnalyzerGroup::Network,&[3478,5349],&[]),("wireguard","WireGuard",AnalyzerGroup::Network,&[51820],&[]),("zabbix","Zabbix",AnalyzerGroup::Network,&[10050,10051],&["ZBXD"]),("loopback","Loopback",AnalyzerGroup::Network,&[],&["localhost","127.0.0.1"]),
        ("opcua","OPC UA",AnalyzerGroup::IcsIot,&[4840,4843],&[]),("cotp","COTP",AnalyzerGroup::IcsIot,&[102],&[]),("mms","MMS",AnalyzerGroup::IcsIot,&[102],&[]),("dnp3","DNP3",AnalyzerGroup::IcsIot,&[20000],&[]),("bacnet","BACnet",AnalyzerGroup::IcsIot,&[47808],&[]),("ethernetip","EtherNet/IP",AnalyzerGroup::IcsIot,&[44818,2222],&[]),("omron_fins","Omron FINS",AnalyzerGroup::IcsIot,&[9600],&["FINS"]),("profinet","PROFINET",AnalyzerGroup::IcsIot,&[34962,34963,34964],&[]),("goose","GOOSE",AnalyzerGroup::IcsIot,&[],&[]),("lte","LTE",AnalyzerGroup::IcsIot,&[2152,2123,36412],&[]),("someip","SOME/IP",AnalyzerGroup::IcsIot,&[30490],&[]),("dicom","DICOM",AnalyzerGroup::IcsIot,&[104,11112],&["DICM"]),("hl7","HL7",AnalyzerGroup::IcsIot,&[2575],&["MSH|"]),("mctp","MCTP",AnalyzerGroup::IcsIot,&[],&[]),("pn_ptcp","PN-PTCP",AnalyzerGroup::IcsIot,&[],&[]),
        ("ldap","LDAP",AnalyzerGroup::Threat,&[389,636,3268,3269],&[]),("ldap_seal","LDAP Seal",AnalyzerGroup::Threat,&[389,636,3268,3269],&[]),("smb3","SMB3",AnalyzerGroup::Threat,&[445],&[]),("winrm","WinRM",AnalyzerGroup::Threat,&[5985,5986],&["wsman","wsman.xsd"]),("k8s","Kubernetes",AnalyzerGroup::Threat,&[6443,10250,2379,2380],&["kubernetes","/api/v1/"]),("ad_domain","AD 域名线索",AnalyzerGroup::Threat,&[88,389,445],&["_ldap._tcp","_kerberos._tcp"]),
    ];
    for (id,name,group,ports,keys) in specs{out.push(Box::new(PortTextAnalyzer{id,name,group:*group,ports,keywords:keys}))}
    out
}

#[cfg(test)]
mod mavlink_tests{
    use super::*;

    fn v1(seq:u8,msgid:u8,payload:&[u8])->Vec<u8>{
        let mut out=vec![0xfe,payload.len() as u8,seq,1,1,msgid];
        out.extend_from_slice(payload);out.extend_from_slice(&[0,0]);out
    }

    #[test]
    fn parses_mavlink_v1_statustext_param_and_multiple_frames(){
        let mut text=vec![2u8];text.extend_from_slice(b"FLAG MAVCTF{test}");text.resize(51,0);
        let mut param=vec![0u8;25];param[..4].copy_from_slice(&1.5f32.to_le_bytes());param[4..6].copy_from_slice(&6u16.to_le_bytes());param[6..8].copy_from_slice(&2u16.to_le_bytes());param[8..24].copy_from_slice(b"ARMING_CHECK\0\0\0\0");
        let datagram=[v1(1,253,&text),v1(2,22,&param)].concat();
        let frames=parse_mavlink_datagram(&datagram);
        assert_eq!(frames.len(),2);
        assert_eq!(frames[0].msgid,253);
        assert_eq!(mavlink_text(&frames[0].payload[1..51]),"FLAG MAVCTF{test}");
        assert_eq!(frames[1].seq,2);
        assert_eq!(mavlink_text(&frames[1].payload[8..24]),"ARMING_CHECK");
        assert_eq!(mav_u16(&frames[1].payload,4),Some(6));

        let mut set=vec![0u8;23];set[..4].copy_from_slice(&2.0f32.to_le_bytes());set[4]=1;set[5]=1;set[6..22].copy_from_slice(b"FENCE_ENABLE    ");set[22]=9;
        let sf=parse_mavlink_datagram(&v1(4,23,&set));
        assert_eq!(sf.len(),1);
        assert_eq!(mavlink_text(&sf[0].payload[6..22]),"FENCE_ENABLE");
        assert_eq!(sf[0].payload[4],1);
    }

    #[test]
    fn parses_signed_mavlink_v2_and_renders_track_png(){
        let payload=[9u8,0,0,0,0,0,6,8,0];
        let mut frame=vec![0xfd,payload.len() as u8,1,0,7,1,1,0,0,0];
        frame.extend_from_slice(&payload);frame.extend_from_slice(&[0,0]);frame.extend_from_slice(&[0xaa;13]);
        let frames=parse_mavlink_datagram(&frame);
        assert_eq!(frames.len(),1);
        assert_eq!(frames[0].version,2);
        assert_eq!(frames[0].sysid,1);
        assert_eq!(frames[0].msgid,0);
        let pts=[(48.0,2.0,10.0),(48.0001,2.0001,11.0),(48.0002,2.0001,12.0),(48.0003,2.0003,13.0),(48.0004,2.0004,14.0)];
        let (png,w,h)=render_mavlink_path(&pts,true).expect("track png");
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n")&&w>=32&&h>=32);

        let mut mission=vec![0u8;37];
        mission[16..20].copy_from_slice(&(481234567i32).to_le_bytes());
        mission[20..24].copy_from_slice(&(21234567i32).to_le_bytes());
        mission[24..28].copy_from_slice(&30.0f32.to_le_bytes());
        mission[28..30].copy_from_slice(&4u16.to_le_bytes());
        mission[30..32].copy_from_slice(&16u16.to_le_bytes());
        mission[34]=5;
        let mf=parse_mavlink_datagram(&v1(3,73,&mission));
        assert_eq!(mf.len(),1);
        assert_eq!(mav_i32(&mf[0].payload,16),Some(481234567));
        assert_eq!(mav_u16(&mf[0].payload,28),Some(4));
    }
}
