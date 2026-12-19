use ls_core::{AnalyzerGroup, AnalyzerMeta, ModuleResult, Result};
use ls_db::SessionDb;
use serde_json::json;
use crate::{lossy_preview,result,PcapAnalyzer};

fn http_requests(db:&SessionDb,session_id:&str)->Result<Vec<(i64,String,Vec<u8>,String,i64,String,i64)>>{
    let streams=db.list_streams(session_id)?;let mut out=Vec::new();
    let req_re=regex::Regex::new(r"(?m)^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)\s+([^\s]+)\s+HTTP/").unwrap();
    if let Some(arr)=streams.as_array(){for s in arr{
        let sid=s["stream_id"].as_i64().unwrap_or(0);let chunks=db.stream_payloads(session_id,sid)?;
        let mut dirs=[Vec::new(),Vec::new()];
        for (d,p) in chunks.iter(){if (*d as usize)<2{dirs[*d as usize].extend_from_slice(p)}}
        // fast skip: encrypted/binary noise streams dominate big captures; if
        // neither direction carries plaintext HTTP markers, no split is needed.
        let has_http=|d:&[u8]|->bool{d.windows(5).any(|w|w==b"HTTP/")||d.starts_with(b"GET ")||d.starts_with(b"POST")||d.starts_with(b"PUT ")||d.starts_with(b"HEAD")||d.windows(5).any(|w|w==b" HTTP")};
        if !has_http(&dirs[0])&&!has_http(&dirs[1]){continue}
        let text0=lossy_preview(&dirs[0],16384);let text1=lossy_preview(&dirs[1],16384);
        let server_dir=if [80,8080,8000,8081,8888].contains(&(s["port_a"].as_i64().unwrap_or(0) as u16)){0}else if [80,8080,8000,8081,8888].contains(&(s["port_b"].as_i64().unwrap_or(0) as u16)){1}else if req_re.is_match(&text0)&&!req_re.is_match(&text1){1}else{0};
        let req_dir=1-server_dir;
        let req=dirs[req_dir].clone();let resp=dirs[server_dir].clone();let text=lossy_preview(&req,131072);
        let first=text.split("\r\n").next().unwrap_or("");
        let looks_http=req_re.is_match(&text)||first.split_whitespace().last().map(|x|x.starts_with("HTTP/")).unwrap_or(false)||s["port_a"].as_i64()==Some(80)||s["port_b"].as_i64()==Some(80)||s["port_a"].as_i64()==Some(8080)||s["port_b"].as_i64()==Some(8080);
        if looks_http&&!text.is_empty(){
            let endpoint_a=s["endpoint_a"].as_str().unwrap_or("").to_string();let port_a=s["port_a"].as_i64().unwrap_or(0);
            let endpoint_b=s["endpoint_b"].as_str().unwrap_or("").to_string();let port_b=s["port_b"].as_i64().unwrap_or(0);
            let (client,client_port,server,server_port)=if req_dir==0{(endpoint_a,port_a,endpoint_b,port_b)}else{(endpoint_b,port_b,endpoint_a,port_a)};
            out.push((sid,text,resp,client,client_port,server,server_port))
        }
    }}
    Ok(out)
}

fn split_http_messages(blob:&[u8],is_req:bool)->Vec<Vec<u8>>{
    // Operate on raw bytes throughout: lossy UTF-8 conversion shifts positions
    // (U+FFFD is 3 bytes) and slicing it at byte offsets can panic mid-char.
    if !is_req{
        // Responses must be framed by Content-Length: keep-alive bodies do not
        // end at a line boundary, so a bare `^HTTP/` split merges messages.
        // Status-line shape avoids matching "HTTP/" inside bodies; messages are
        // adjacent, so no leading newline is required.
        let re=regex::bytes::Regex::new(r"HTTP/\d(?:\.\d)?\s+\d{3}").unwrap();
        let clre=regex::bytes::Regex::new(r"(?i)content-length:\s*(\d+)").unwrap();
        let mut out=Vec::new();let mut search_from=0usize;
        loop{
            let Some(m)=re.find_at(blob,search_from) else{break};
            let pos=m.start();
            let hdr_end=blob[pos..].windows(4).position(|w|w==b"\r\n\r\n").map(|x|pos+x+4);
            let Some(he)=hdr_end else{out.push(blob[pos..].to_vec());break};
            let headers=&blob[pos..he];
            let clen=clre.captures(headers).and_then(|c|c.get(1)).and_then(|m|std::str::from_utf8(m.as_bytes()).ok()).and_then(|t|t.parse::<usize>().ok());
            let end=clen.map(|c|(he+c).min(blob.len())).unwrap_or(he);
            out.push(blob[pos..end].to_vec());
            search_from=end;
        }
        if out.is_empty()&&!blob.is_empty(){out.push(blob.to_vec())}
        return out
    }
    let re=regex::bytes::Regex::new(r"(?m)^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)\s+[^\s]+\s+HTTP/").unwrap();
    let positions=re.find_iter(blob).map(|m|m.start()).collect::<Vec<_>>();
    let mut out=Vec::new();
    for (i,pos) in positions.iter().enumerate(){
        let end=positions.get(i+1).copied().unwrap_or(blob.len());
        if end>*pos{out.push(blob[*pos..end].to_vec())}
    }
    if out.is_empty()&&!blob.is_empty(){out.push(blob.to_vec())}
    out
}

/// Per-transaction HTTP pairs: (stream_id, request, response, client…server tuple)
fn http_transactions(db:&SessionDb,session_id:&str)->Result<Vec<(i64,String,Vec<u8>,String,i64,String,i64)>>{
    let streams=db.list_streams(session_id)?;let mut out=Vec::new();
    let req_re=regex::Regex::new(r"(?m)^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)\s+([^\s]+)\s+HTTP/").unwrap();
    if let Some(arr)=streams.as_array(){for s in arr{
        let sid=s["stream_id"].as_i64().unwrap_or(0);let chunks=db.stream_payloads(session_id,sid)?;
        let mut dirs=[Vec::new(),Vec::new()];
        for (d,p) in chunks.iter(){if (*d as usize)<2{dirs[*d as usize].extend_from_slice(p)}}
        let text0=lossy_preview(&dirs[0],16384);let text1=lossy_preview(&dirs[1],16384);
        let server_dir=if [80,8080,8000,8081,8888].contains(&(s["port_a"].as_i64().unwrap_or(0) as u16)){0}else if [80,8080,8000,8081,8888].contains(&(s["port_b"].as_i64().unwrap_or(0) as u16)){1}else if req_re.is_match(&text0)&&!req_re.is_match(&text1){1}else{0};
        let req_dir=1-server_dir;
        let reqs=split_http_messages(&dirs[req_dir],true);
        let resps=split_http_messages(&dirs[server_dir],false);
        if reqs.is_empty(){continue}
        let endpoint_a=s["endpoint_a"].as_str().unwrap_or("").to_string();let port_a=s["port_a"].as_i64().unwrap_or(0);
        let endpoint_b=s["endpoint_b"].as_str().unwrap_or("").to_string();let port_b=s["port_b"].as_i64().unwrap_or(0);
        let (client,client_port,server,server_port)=if req_dir==0{(endpoint_a,port_a,endpoint_b,port_b)}else{(endpoint_b,port_b,endpoint_a,port_a)};
        for (i,rq) in reqs.iter().enumerate(){
            let resp=resps.get(i).cloned().or_else(||resps.last().cloned()).unwrap_or_default();
            let text=String::from_utf8_lossy(rq).chars().take(16384).collect::<String>();
            out.push((sid,text,resp,client.clone(),client_port,server.clone(),server_port))
        }
    }}
    Ok(out)
}

pub struct RegexAttackAnalyzer{
    pub id:&'static str,pub name:&'static str,pub pattern:&'static str,pub label:&'static str
}
impl PcapAnalyzer for RegexAttackAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:self.id,name:self.name,group:AnalyzerGroup::Attack,description:self.label,default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let re=regex::Regex::new(self.pattern).unwrap();let mut hits=Vec::new();
        for (sid,text,_,client,client_port,server,server_port) in http_requests(db,session_id)?{for m in re.find_iter(&text).take(20){hits.push(json!({"stream_id":sid,"client":client,"client_port":client_port,"server":server,"server_port":server_port,"match":m.as_str(),"context":context(&text,m.start())}))}}
        Ok(result(self.id,json!({"hits":hits.len()}),json!({"hits":hits})))
    }
}

fn context(text:&str,pos:usize)->String{
    let mut start=pos.saturating_sub(90);
    while start<pos&&!text.is_char_boundary(start){start+=1}
    let mut end=(pos+180).min(text.len());
    while end>start&&!text.is_char_boundary(end){end-=1}
    if start>=end{return String::new()}
    text[start..end].chars().take(320).collect()
}

pub struct SecretsAnalyzer;
impl PcapAnalyzer for SecretsAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"secrets",name:"密钥/凭据",group:AnalyzerGroup::Attack,description:"扫描 token、API key、JWT、私钥和常见账号密码参数",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let patterns=[
            ("jwt",r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}"),
            ("aws_access_key",r"AKIA[0-9A-Z]{16}"),
            ("private_key",r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
            ("password_param",r"(?i)(?:password|passwd|pwd|secret|token|api[_-]?key)=[^&\s\r\n]{3,120}"),
            ("authorization",r"(?i)authorization:\s*(?:basic|bearer)\s+[^\r\n]{4,200}"),
        ];
        let mut hits=Vec::new();let mut seen=std::collections::BTreeSet::new();
        let compiled=patterns.iter().map(|(kind,pat)|(*kind,regex::Regex::new(pat).unwrap())).collect::<Vec<_>>();
        for payload in db.payloads(session_id)?.iter(){
            let text=String::from_utf8_lossy(payload);
            for (kind,re) in &compiled{for m in re.find_iter(&text){let v=m.as_str();if seen.insert((*kind,v.to_string())){hits.push(json!({"kind":kind,"value":v,"len":v.len()}))}}}
        }
        Ok(result("secrets",json!({"hits":hits.len()}),json!({"hits":hits})))
    }
}

pub struct ReverseShellAnalyzer;
impl PcapAnalyzer for ReverseShellAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"reverse_shell",name:"反弹 Shell",group:AnalyzerGroup::Attack,description:"bash/sh/cmd/powershell 反弹命令和交互式 shell 文本特征",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let re=regex::Regex::new(r"(?i)(bash\s+-i|/dev/tcp/|nc\s+-e|powershell\s+-(?:enc|nop)|cmd\.exe|/bin/(?:ba)?sh|whoami|uname\s+-a)").unwrap();let mut hits=Vec::new();
        for payload in db.payloads(session_id)?.iter(){let text=String::from_utf8_lossy(payload);for m in re.find_iter(&text).take(10){hits.push(json!({"match":m.as_str(),"context":context(&text,m.start())}))}}
        Ok(result("reverse_shell",json!({"hits":hits.len()}),json!({"hits":hits})))
    }
}

pub struct UploadSpoofAnalyzer;
impl PcapAnalyzer for UploadSpoofAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"upload_spoof",name:"上传伪装",group:AnalyzerGroup::Attack,description:"multipart 上传、双扩展名、危险脚本扩展和 Content-Type 异常",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let re=regex::Regex::new(r#"(?i)(multipart/form-data|filename="[^"]*(?:\.php|\.jsp|\.asp|\.aspx|\.exe|\.sh|\.py)[^"]*")"#).unwrap();let mut hits=Vec::new();
        for (sid,text,_,client,client_port,server,server_port) in http_requests(db,session_id)?{for m in re.find_iter(&text).take(20){hits.push(json!({"stream_id":sid,"client":client,"client_port":client_port,"server":server,"server_port":server_port,"match":m.as_str(),"context":context(&text,m.start())}))}}
        Ok(result("upload_spoof",json!({"hits":hits.len()}),json!({"hits":hits})))
    }
}

pub struct WebBruteforceAnalyzer;
impl PcapAnalyzer for WebBruteforceAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"web_brute_force",name:"Web 爆破",group:AnalyzerGroup::Attack,description:"登录路径的重复 POST/401/403 行为",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut by_stream=Vec::new();
        for (sid,text,resp,client,client_port,server,server_port) in http_requests(db,session_id)?{
            let lower=text.to_ascii_lowercase();
            if lower.contains("login")||lower.contains("password")||lower.contains("signin"){
                let posts=text.matches("POST ").count()+text.matches("post ").count();
                let denied=String::from_utf8_lossy(&resp).matches(" 401").count()+String::from_utf8_lossy(&resp).matches(" 403").count();
                if posts>0||denied>0{by_stream.push(json!({"stream_id":sid,"client":client,"client_port":client_port,"server":server,"server_port":server_port,"posts":posts,"denied":denied,"preview":text.chars().take(300).collect::<String>()}))}
            }
        }
        Ok(result("web_brute_force",json!({"streams":by_stream.len()}),json!({"streams":by_stream})))
    }
}

pub struct ScannerAnalyzer;
impl PcapAnalyzer for ScannerAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"scanner",name:"扫描器识别",group:AnalyzerGroup::Attack,description:"Nmap/sqlmap/nikto/acunetix/nuclei/dirsearch 等 UA 或路径特征",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let re=regex::Regex::new(r"(?i)(sqlmap|nmap|nikto|acunetix|nuclei|dirsearch|gobuster|wpscan|masscan|zgrab)").unwrap();let mut hits=Vec::new();
        for (sid,text,_,client,client_port,server,server_port) in http_requests(db,session_id)?{for m in re.find_iter(&text).take(20){hits.push(json!({"stream_id":sid,"client":client,"client_port":client_port,"server":server,"server_port":server_port,"match":m.as_str(),"context":context(&text,m.start())}))}}
        Ok(result("scanner",json!({"hits":hits.len()}),json!({"hits":hits})))
    }
}


pub struct WebSocketAnalyzer;
impl PcapAnalyzer for WebSocketAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"websocket",name:"WebSocket",group:AnalyzerGroup::Webapp,description:"WebSocket 握手识别、帧解析、mask 还原和消息载荷提取",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;let mut sessions=Vec::new();let mut artifacts=Vec::new();
        if let Some(arr)=streams.as_array(){for st in arr{
            let sid=st["stream_id"].as_i64().unwrap_or(0);let chunks=db.stream_payloads(session_id,sid)?;
            let mut directions=[Vec::new(),Vec::new()];
            for (d,p) in chunks.iter(){if (*d as usize)<2{directions[*d as usize].extend_from_slice(p)}}
            let combined=[directions[0].clone(),directions[1].clone()].concat();
            let text=String::from_utf8_lossy(&combined[..combined.len().min(8192)]).to_ascii_lowercase();
            if !text.contains("upgrade: websocket")&&!text.contains("sec-websocket-key"){continue}
            let mut frames=Vec::new();
            for dir in 0..2{
                let data=&directions[dir];
                let start=find_bytes(data,b"\r\n\r\n").map(|x|x+4).unwrap_or(0);
                for frame in parse_websocket_frames(&data[start.min(data.len())..]){
                    let mut f=frame.clone();f["stream_id"]=json!(sid);f["direction"]=json!(dir);frames.push(f.clone());
                    let opcode=f["opcode"].as_u64().unwrap_or(0);
                    if (opcode==1||opcode==2)&&f["payload_len"].as_u64().unwrap_or(0)>0{
                        if let Some(h)=f["payload_hex"].as_str(){if let Ok(bytes)=hex::decode(h){
                            let mime=if opcode==1{Some("text/plain")}else{Some("application/octet-stream")};
                            let name=format!("websocket_{}_{}_{}.{}",sid,dir,f["frame_index"].as_u64().unwrap_or(0),if opcode==1{"txt"}else{"bin"});
                            if let Ok(a)=db.store_file_artifact(session_id,"websocket",&name,mime,&bytes,json!({"stream_id":sid,"direction":dir,"opcode":opcode})){artifacts.push(a)}
                        }}
                    }
                }
            }
            sessions.push(json!({"stream_id":sid,"frames":frames.iter().take(500).cloned().collect::<Vec<_>>() ,"frame_count":frames.len()}))
        }}
        Ok(result("websocket",json!({"sessions":sessions.len(),"artifacts":artifacts.len()}),json!({"sessions":sessions,"artifacts":artifacts})))
    }
}

fn find_bytes(hay:&[u8],needle:&[u8])->Option<usize>{hay.windows(needle.len()).position(|w|w==needle)}
fn parse_websocket_frames(data:&[u8])->Vec<serde_json::Value>{
    let mut out=Vec::new();let mut pos=0usize;let mut idx=0u64;
    while pos+2<=data.len(){
        let b0=data[pos];let b1=data[pos+1];let fin=b0&0x80!=0;let opcode=b0&0xf;let masked=b1&0x80!=0;let mut len=(b1&0x7f)as usize;let mut p=pos+2;
        if len==126{if p+2>data.len(){break}len=u16::from_be_bytes([data[p],data[p+1]]) as usize;p+=2}else if len==127{if p+8>data.len(){break}len=u64::from_be_bytes([data[p],data[p+1],data[p+2],data[p+3],data[p+4],data[p+5],data[p+6],data[p+7]]) as usize;p+=8}
        let mask=if masked{if p+4>data.len(){break}[data[p],data[p+1],data[p+2],data[p+3]]}else{[0,0,0,0]};if masked{p+=4}
        if p+len>data.len(){break}
        let mut payload=data[p..p+len].to_vec();if masked{for i in 0..payload.len(){payload[i]^=mask[i%4]}}
        idx+=1;
        out.push(json!({"frame_index":idx,"fin":fin,"opcode":opcode,"opcode_name":match opcode{0=>"continuation",1=>"text",2=>"binary",8=>"close",9=>"ping",10=>"pong",_=>"other"},"masked":masked,"payload_len":len,"payload_preview":String::from_utf8_lossy(&payload).chars().take(200).collect::<String>(),"payload_hex":hex::encode(&payload)}));
        pos=p+len;
    }
    out
}

pub fn attack_analyzers()->Vec<Box<dyn PcapAnalyzer>>{
    vec![
        Box::new(SqliAnalyzer),
        Box::new(RegexAttackAnalyzer{id:"webshell",name:"Webshell",pattern:r"(?i)(eval\s*\(|assert\s*\(|system\s*\(|passthru\s*\(|shell_exec\s*\(|\.jsp\?|\.php\?[^\s]*(?:cmd|pass|shell)|冰蝎|哥斯拉|蚁剑)",label:"常见 PHP/JSP webshell 参数、执行函数和客户端特征"}),
        Box::new(RegexAttackAnalyzer{id:"cmdi",name:"命令注入",pattern:r"(?i)(;\s*(?:cat|id|whoami|ls|dir|type)\b|&&\s*(?:cat|id|whoami)\b|\|\s*(?:cat|id|whoami)\b|`[^`]+`|\$\([^)]+\))",label:"shell 命令拼接、反引号和命令替换特征"}),
        Box::new(RegexAttackAnalyzer{id:"var_overwrite",name:"变量覆盖",pattern:r"(?i)(?:^|[?&])(?:GLOBALS|_POST|_GET|_REQUEST|_COOKIE)(?:\[|%5B)",label:"PHP 变量覆盖/超全局数组注入特征"}),
        Box::new(RegexAttackAnalyzer{id:"jndi",name:"JNDI 注入",pattern:r"(?i)\$\{jndi:(?:ldap|rmi|dns|iiop|corba|nds|nis):",label:"Log4Shell/JNDI lookup 特征"}),
        Box::new(RegexAttackAnalyzer{id:"idor",name:"IDOR 线索",pattern:r"(?i)(?:^|[?&/])(?:id|uid|user_id|file|doc|order)=(?:\d{1,10})(?:&|\s|$)",label:"可枚举数字 ID 参数线索，需人工确认"}),
        Box::new(WebSocketAnalyzer),
        Box::new(RegexAttackAnalyzer{id:"graphql",name:"GraphQL",pattern:r"(?i)(/graphql\b|__schema|query\s*\{|mutation\s*\{)",label:"GraphQL endpoint、查询和内省特征"}),
        Box::new(SecretsAnalyzer),Box::new(ReverseShellAnalyzer),Box::new(UploadSpoofAnalyzer),Box::new(WebBruteforceAnalyzer),Box::new(ScannerAnalyzer),
    ]
}

pub struct SqliAnalyzer;
impl PcapAnalyzer for SqliAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"sqli",name:"SQL 注入",group:AnalyzerGroup::Attack,description:"SQL 注入语法识别、布尔盲注 oracle 推断和 ASCII 二分提取",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let re=regex::Regex::new(r"(?i)(union\s+(?:all\s+)?select|or\s+1=1|and\s+1=1|information_schema|concat\s*\(|updatexml\s*\(|extractvalue\s*\(|sleep\s*\(|benchmark\s*\(|substr\()").unwrap();
        let blind_re=regex::Regex::new(r"(?i)ascii\(substr\((.*),\s*(\d+)\s*,\s*1\s*\)\)\s*>\s*(\d+)").unwrap();
        let len_re=regex::Regex::new(r"(?i)content-length:\s*(\d+)").unwrap();let space_re=regex::Regex::new(r"\s+").unwrap();
        let mut hits=Vec::new();let mut observations=Vec::new();let mut error_frags=Vec::<String>::new();
        let sqli_txs=http_transactions(db,session_id)?;
        for (sid,text,resp,client,client_port,server,server_port) in sqli_txs{
            // fast prefilter: noise captures are full of benign HTTP; only
            // requests carrying injection-ish tokens justify scanning the
            // response body (which dominates runtime on big captures).
            {
                let probe=&text[..text.len().min(4096)].to_ascii_lowercase();
                let suspicious=["select","union","sleep(","benchmark","substr(","ascii(","updatexml","extractvalue","information_schema","concat(","or%201","and%201","or 1=1","and 1=1","%27","%22"].iter().any(|n|probe.contains(n));
                if !suspicious{continue}
            }
            for m in re.find_iter(&text).take(10){hits.push(json!({"stream_id":sid,"client":client,"client_port":client_port,"server":server,"server_port":server_port,"match":m.as_str(),"context":context(&text,m.start())}))}
            let first=text.split("\r\n").next().unwrap_or("");let parts=first.split_whitespace().collect::<Vec<_>>();if parts.len()<2{continue}
            let url=url_decode(parts[1]);
            let resp_text=String::from_utf8_lossy(&resp).to_string();
            let content_len=len_re.captures(&resp_text).and_then(|c|c.get(1)).and_then(|m|m.as_str().parse::<u64>().ok()).unwrap_or(resp.len() as u64);
            // Error-based injection: the database error message itself carries
            // the extracted fragment (XPATH syntax error / duplicate entry).
            for ere in [regex::Regex::new(r"(?i)XPATH syntax error: '\s*'?~?([^'\n]{1,200}?)\s*'").unwrap(),regex::Regex::new(r"(?i)Duplicate entry '\s*([^'\n]{1,200}?)\s*' for key").unwrap()]{
                for m in ere.captures_iter(&resp_text){
                    let frag=m[1].trim_matches('~').to_string();
                    if frag.len()>=2&&!error_frags.contains(&frag){error_frags.push(frag)}
                }
            }
            if let Some(c)=blind_re.captures(&url){
                let expr=space_re.replace_all(c[1].trim()," ").to_string();let pos=c[2].parse::<u32>().unwrap_or(0);let threshold=c[3].parse::<u32>().unwrap_or(0);
                observations.push((sid,expr,pos,threshold,content_len));
            }
        }
        // Time-based blind injection: `if(cond,sleep(N),0)` probes encode the
        // oracle in response latency rather than content.  Group consecutive
        // same-direction packets per HTTP flow and measure request→response gaps.
        let mut time_obs=Vec::<(i64,String,u32,u32,u64)>::new();
        if let Ok(mut tstmt)=db.conn.prepare("SELECT ts_ns,sport,dport,payload FROM packets WHERE session_id=?1 AND protocol='tcp' ORDER BY ts_ns LIMIT 200000"){
            if let Ok(trows)=tstmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Option<i64>>(1)?,r.get::<_,Option<i64>>(2)?,r.get::<_,Vec<u8>>(3)?))){
                let mut flows=std::collections::BTreeMap::<(i64,i64),Vec<(i64,bool,Vec<u8>)>>::new();
                for row in trows.flatten(){
                    let (ts,sport,dport,payload)=row;
                    if payload.is_empty(){continue}
                    let is_http_port=|p:Option<i64>|matches!(p,Some(x) if x==80||x==8080||(8000..=9999).contains(&x));
                    if !(is_http_port(sport)||is_http_port(dport)){continue}
                    let to_server=is_http_port(dport)&&!is_http_port(sport);
                    let key=(if to_server{sport.unwrap_or(0)}else{dport.unwrap_or(0)},if to_server{dport.unwrap_or(0)}else{sport.unwrap_or(0)});
                    flows.entry(key).or_default().push((ts,to_server,payload));
                }
                for (_,pkts) in flows{
                    let mut i=0usize;
                    while i<pkts.len(){
                        let (ts,to_server,payload)=&pkts[i];
                        if !to_server{i+=1;continue}
                        let text=String::from_utf8_lossy(payload);
                        if !(text.starts_with("GET ")||text.starts_with("POST ")){i+=1;continue}
                        let first=text.split("\r\n").next().unwrap_or("");
                        let parts=first.split_whitespace().collect::<Vec<_>>();
                        let url=if parts.len()>=2{url_decode(parts[1])}else{String::new()};
                        let mut j=i+1;let mut resp_ts=None;
                        while j<pkts.len()&&j<i+64{if !pkts[j].1{resp_ts=Some(pkts[j].0);j+=1}else{break}}
                        if let Some(rt)=resp_ts{
                            let delay_ms=((rt-*ts)/1_000_000).max(0) as u64;
                            let has_sleep=url.to_ascii_lowercase().contains("sleep(")||url.to_ascii_lowercase().contains("benchmark(");
                            if has_sleep{
                                if let Some(c)=blind_re.captures(&url){
                                    let expr=space_re.replace_all(c[1].trim()," ").to_string();
                                    let pos=c[2].parse::<u32>().unwrap_or(0);
                                    let threshold=c[3].parse::<u32>().unwrap_or(0);
                                    time_obs.push((0,expr,pos,threshold,delay_ms));
                                }
                            }
                        }
                        i+=1;
                    }
                }
            }
        }
        // Latencies are continuous; split into short/long at the largest gap so
        // the two-state oracle inference sees a clean binary channel.
        if !time_obs.is_empty(){
            let mut delays=time_obs.iter().map(|x|x.4).collect::<Vec<_>>();
            delays.sort();
            let mut cut=None::<u64>;let mut best_gap=0u64;
            for w in delays.windows(2){let g=w[1]-w[0];if g>best_gap{best_gap=g;cut=Some(w[0]+g/2)}}
            if let Some(c)=cut{
                for o in time_obs.iter_mut(){o.4=if o.4>c{1}else{0}}
            }
        }
        let mut blind=infer_blind_sqli(&observations);
        let time_blind=infer_blind_sqli(&time_obs);
        if time_blind["extractions"].as_array().map(|x|!x.is_empty()).unwrap_or(false){
            if let Some(obj)=blind.as_object_mut(){obj.insert("time_based".into(),time_blind);}
            else{blind=time_blind}
        }
        if let Some(arr)=blind["extractions"].as_array(){
            for (i,e) in arr.iter().enumerate(){
                let text=e["text"].as_str().unwrap_or("");
                if text.len()>=4{
                    db.store_file_artifact(session_id,"blind_sqli",&format!("blind_sqli_{i}.txt"),Some("text/plain"),text.as_bytes(),json!({"expression":e["expression"]})).ok();
                }
            }
        }
        if let Some(arr)=blind["time_based"]["extractions"].as_array(){
            for (i,e) in arr.iter().enumerate(){
                let text=e["text"].as_str().unwrap_or("");
                if text.len()>=4{
                    db.store_file_artifact(session_id,"blind_sqli",&format!("blind_sqli_time_{i}.txt"),Some("text/plain"),text.as_bytes(),json!({"expression":e["expression"],"oracle":"time"})).ok();
                }
            }
        }
        if !error_frags.is_empty(){
            let joined=error_frags.join("");
            db.store_file_artifact(session_id,"error_sqli","error_sqli_fragments.txt",Some("text/plain"),joined.as_bytes(),json!({"fragments":error_frags.len()})).ok();
        }
        if let Some(obj)=blind.as_object_mut(){
            obj.remove("lengths");
            if !error_frags.is_empty(){obj.insert("error_based".into(),json!({"fragments":error_frags,"joined":error_frags.join("")}));}
        }
        Ok(result("sqli",json!({"hits":hits.len(),"error_fragments":error_frags.len(),"blind_positions":blind["extractions"].as_array().map(|x|x.iter().map(|e|e["positions"].as_array().map(|p|p.len()).unwrap_or(0)).sum::<usize>()).unwrap_or(0),"recovered_flags":blind["flags"].as_array().map(|x|x.len()).unwrap_or(0)}),json!({"hits":hits,"blind_injection":blind})))
    }
}

fn url_decode(s:&str)->String{
    let bytes=s.as_bytes();let mut out=Vec::new();let mut i=0;
    while i<bytes.len(){
        if bytes[i]==b'%'&&i+2<bytes.len(){
            let hb=&bytes[i+1..i+3];
            if hb.iter().all(|b|b.is_ascii_hexdigit()){
                if let Ok(v)=u8::from_str_radix(std::str::from_utf8(hb).unwrap_or(""),16){out.push(v);i+=3;continue}
            }
        }
        if bytes[i]==b'+'{out.push(b' ')}else{out.push(bytes[i])}i+=1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn blind_extract(obs:&[(i64,String,u32,u32,u64)],true_len:u64)->std::collections::BTreeMap<String,(Vec<serde_json::Value>,String,usize,usize)>{
    let mut by_pos=std::collections::BTreeMap::<(String,u32),Vec<(u32,bool)>>::new();
    for (_,expr,pos,threshold,len) in obs{if *pos>0{by_pos.entry((expr.clone(),*pos)).or_default().push((*threshold,*len==true_len))}}
    let mut extractions=std::collections::BTreeMap::<String,(Vec<serde_json::Value>,String,usize,usize)>::new();
    for ((expr,pos),tests) in by_pos{
        let mut lower=1u32;let mut upper=255u32;
        for (threshold,is_true) in tests{if is_true{lower=lower.max(threshold+1)}else{upper=upper.min(threshold)}}
        if lower<=upper{let value=if lower==upper{lower}else{(lower+upper)/2};if (32..=126).contains(&value){let ch=(value as u8) as char;let e=extractions.entry(expr).or_default();e.0.push(json!({"position":pos,"char":ch,"ascii":value,"lower":lower,"upper":upper,"exact":lower==upper}));e.1.push(ch);if lower==upper{e.2+=1}e.3+=1}}
    }
    extractions
}

fn infer_blind_sqli(obs:&[(i64,String,u32,u32,u64)])->serde_json::Value{
    let mut lengths=std::collections::BTreeMap::<u64,u64>::new();
    for (_,_,_,_,len) in obs{*lengths.entry(*len).or_insert(0)+=1}
    if lengths.len()<2{return json!({"positions":[],"flags":[],"note":"response length oracle did not converge to two states"})}
    // The true/false assignment is ambiguous from lengths alone: try every
    // length as the "true" oracle and keep the extraction whose characters
    // converge exactly and look printable.
    let mut best=None::<(i64,u64,std::collections::BTreeMap<String,(Vec<serde_json::Value>,String,usize,usize)>)>;
    for (cand,_) in lengths.iter(){
        let ext=blind_extract(obs,*cand);
        let mut score=0i64;
        for (_,(_,text,exact,total)) in ext.iter(){
            let printable=text.chars().filter(|c|c.is_ascii_graphic()||*c==' ').count() as i64;
            score+=(*exact as i64)*10+printable+(*total as i64);
            if text.contains("flag")||text.contains("ctf"){score+=200}
        }
        if best.as_ref().map(|b|score>b.0).unwrap_or(true){best=Some((score,*cand,ext))}
    }
    let Some((_,true_len,extractions))=best else{return json!({"positions":[],"flags":[],"note":"no oracle candidate"})};
    let false_len=lengths.iter().filter(|x|*x.0!=true_len).max_by_key(|x|x.1).map(|x|*x.0).unwrap_or(true_len);
    let flag_re=regex::Regex::new(r"(?i)\b[a-z0-9_]*(?:ctf|flag|key)\{[\x20-\x7a\x7c\x7e]{4,256}\}").unwrap();
    let mut flags=Vec::new();let mut extraction_json=Vec::new();
    for (expr,(positions,text,exact,total)) in extractions{
        let found=flag_re.find_iter(&text).map(|m|m.as_str().to_string()).collect::<Vec<_>>();flags.extend(found.clone());
        extraction_json.push(json!({"expression":expr,"text":text,"positions":positions,"flags":found,"exact":exact,"total":total}));
    }
    extraction_json.sort_by(|a,b|b["positions"].as_array().map(|x|x.len()).unwrap_or(0).cmp(&a["positions"].as_array().map(|x|x.len()).unwrap_or(0)));
    json!({"lengths":lengths,"true_length":true_len,"false_length":false_len,"extractions":extraction_json,"flags":flags,"observations":obs.len()})
}
