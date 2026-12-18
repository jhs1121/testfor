use ls_core::{CoreError, ModuleResult, Result};
use ls_db::SessionDb;
use rusqlite::params;
use serde_json::json;

pub fn import_log_file(db: &SessionDb, session_id: &str, path: &std::path::Path) -> Result<u64> {
    let text = std::fs::read_to_string(path).or_else(|_| {
        let bytes = std::fs::read(path)?;
        Ok::<String, std::io::Error>(String::from_utf8_lossy(&bytes).to_string())
    })?;
    let tx = db.conn.unchecked_transaction().map_err(|e| CoreError::Database(e.to_string()))?;
    let mut count = 0u64;
    {
        let mut stmt = tx.prepare("INSERT OR REPLACE INTO logs(session_id,log_index,ts,source,level,event_id,message,fields_json) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)")
            .map_err(|e| CoreError::Database(e.to_string()))?;
        for line in text.lines() {
            if line.trim().is_empty() { continue; }
            count += 1;
            let rec = parse_log_line(line);
            stmt.execute(params![session_id,count as i64,rec.ts,path.file_name().map(|x|x.to_string_lossy().to_string()),rec.level,rec.event_id,line,rec.fields.to_string()])
                .map_err(|e| CoreError::Database(e.to_string()))?;
        }
    }
    tx.commit().map_err(|e| CoreError::Database(e.to_string()))?;
    Ok(count)
}

struct ParsedLogLine {
    ts: Option<String>,
    level: Option<String>,
    event_id: Option<String>,
    fields: serde_json::Value,
}

fn parse_log_line(line: &str) -> ParsedLogLine {
    let access = regex::Regex::new(r#"^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+\"(\S+)\s+(\S+)\s+[^\"]+\"\s+(\d{3})\s+(\S+)(?:\s+\"([^\"]*)\"\s+\"([^\"]*)\")?"#).unwrap();
    if let Some(c) = access.captures(line) {
        return ParsedLogLine {
            ts: Some(c[2].to_string()), level: None, event_id: None,
            fields: json!({"ip":c[1].to_string(),"method":c[3].to_string(),"path":c[4].to_string(),"status":c[5].parse::<u16>().unwrap_or(0),"bytes":c[6].to_string(),"referer":c.get(7).map(|x|x.as_str()),"ua":c.get(8).map(|x|x.as_str()),"format":"web_access"}),
        };
    }
    let level = ["ERROR","WARN","INFO","DEBUG","FAILED","FAIL","CRITICAL"].iter().find(|x| line.to_ascii_uppercase().contains(**x)).map(|x| x.to_string());
    let ts = regex::Regex::new(r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?)")
        .unwrap().captures(line).map(|c| c[1].to_string());
    let ips: Vec<String> = regex::Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap().find_iter(line).map(|m|m.as_str().to_string()).collect();
    ParsedLogLine { ts, level, event_id: None, fields: json!({"format":"generic","ips":ips}) }
}

pub fn analyze_logs(db: &SessionDb, session_id: &str) -> Result<Vec<ModuleResult>> {
    let mut out = vec![log_overview(db,session_id)?, log_flags(db,session_id)?, attack_detection(db,session_id)?, brute_force(db,session_id)?, sensitive_leakage(db,session_id)?, timeline(db,session_id)?];
    out.extend(extra_log_modules(db,session_id)?);
    for r in &out { db.save_module_result(session_id,r)?; }
    Ok(out)
}

fn result(id:&str,summary:serde_json::Value,data:serde_json::Value)->ModuleResult{ModuleResult{module_id:id.into(),summary,data,artifacts:vec![],warnings:vec![]}}

fn rows(db:&SessionDb,session_id:&str)->Result<Vec<(i64,String,serde_json::Value)>> {
    let mut stmt=db.conn.prepare("SELECT log_index,message,fields_json FROM logs WHERE session_id=?1 ORDER BY log_index").map_err(|e|CoreError::Database(e.to_string()))?;
    let iter=stmt.query_map(params![session_id],|r|{let f:String=r.get(2)?;Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,serde_json::from_str(&f).unwrap_or(json!({}))))}).map_err(|e|CoreError::Database(e.to_string()))?;
    let mut out=Vec::new();for row in iter{out.push(row.map_err(|e|CoreError::Database(e.to_string()))?)}Ok(out)
}

fn log_overview(db:&SessionDb,session_id:&str)->Result<ModuleResult>{
    let rows=rows(db,session_id)?;
    let mut ips=std::collections::BTreeMap::<String,u64>::new();let mut paths=std::collections::BTreeMap::<String,u64>::new();let mut status=std::collections::BTreeMap::<u64,u64>::new();
    for (_,_,f) in &rows{
        if let Some(ip)=f["ip"].as_str(){*ips.entry(ip.into()).or_default()+=1}
        if let Some(p)=f["path"].as_str(){*paths.entry(p.into()).or_default()+=1}
        if let Some(s)=f["status"].as_u64(){*status.entry(s).or_default()+=1}
    }
    let top_ips=topn(ips,10);let top_paths=topn(paths,10);
    Ok(result("log_overview",json!({"entries":rows.len()}),json!({"entries":rows.len(),"top_ips":top_ips,"top_paths":top_paths,"status_counts":status})))
}

fn topn(m:std::collections::BTreeMap<String,u64>,n:usize)->serde_json::Value{let mut v: Vec<(String,u64)>=m.into_iter().collect();v.sort_by_key(|x|std::cmp::Reverse(x.1));json!(v.into_iter().take(n).map(|(k,c)|json!({"value":k,"count":c})).collect::<Vec<_>>())}

fn log_flags(db:&SessionDb,session_id:&str)->Result<ModuleResult>{
    let re=regex::Regex::new(r"(?i)\b[a-z0-9_]*(?:ctf|flag|key)\{[ -~]{4,256}\}").unwrap();let mut found=Vec::new();let mut seen=std::collections::BTreeSet::new();
    for (idx,msg,_) in rows(db,session_id)? {for m in re.find_iter(&msg){let v=m.as_str().to_string();if seen.insert(v.clone()){found.push(json!({"value":v,"log_index":idx}))}}}
    Ok(result("flags",json!({"flags":found.len()}),json!({"flags":found})))
}

fn attack_detection(db:&SessionDb,session_id:&str)->Result<ModuleResult>{
    let re=regex::Regex::new(r"(?i)(union\s+select|or\s+1=1|<script|\.\./|\.\.\\|/etc/passwd|cmd\.exe|powershell|;\s*(?:cat|id|whoami)\b)").unwrap();
    let mut hits=Vec::new();for (idx,msg,_) in rows(db,session_id)? {if let Some(m)=re.find(&msg){hits.push(json!({"log_index":idx,"pattern":m.as_str(),"message":preview(&msg)}))}}
    Ok(result("attack_detection",json!({"hits":hits.len()}),json!({"hits":hits})))
}

fn brute_force(db:&SessionDb,session_id:&str)->Result<ModuleResult>{
    let mut by_ip=std::collections::BTreeMap::<String,u64>::new();
    for (_,_,f) in rows(db,session_id)? {if let (Some(ip),Some(st))=(f["ip"].as_str(),f["status"].as_u64()){if st==401||st==403{*by_ip.entry(ip.into()).or_default()+=1}}}
    let suspects:Vec<_>=by_ip.into_iter().filter(|x|x.1>=5).map(|(ip,c)|json!({"ip":ip,"failures":c})).collect();
    Ok(result("brute_force",json!({"suspects":suspects.len()}),json!({"suspects":suspects})))
}

fn sensitive_leakage(db:&SessionDb,session_id:&str)->Result<ModuleResult>{
    let re=regex::Regex::new(r"(?i)(api[_-]?key|secret|token|password|passwd|authorization:)\s*[=: ]\s*[^\s&]+").unwrap();
    let mut hits=Vec::new();for (idx,msg,_) in rows(db,session_id)? {if let Some(m)=re.find(&msg){hits.push(json!({"log_index":idx,"match":m.as_str(),"message":preview(&msg)}))}}
    Ok(result("sensitive_leakage",json!({"hits":hits.len()}),json!({"hits":hits})))
}

fn timeline(db:&SessionDb,session_id:&str)->Result<ModuleResult>{
    let mut stmt=db.conn.prepare("SELECT substr(coalesce(ts,'unknown'),1,13),count(*) FROM logs WHERE session_id=?1 GROUP BY 1 ORDER BY 1").map_err(|e|CoreError::Database(e.to_string()))?;
    let rows=stmt.query_map(params![session_id],|r|Ok(json!({"bucket":r.get::<_,String>(0)?,"count":r.get::<_,i64>(1)?}))).map_err(|e|CoreError::Database(e.to_string()))?;
    let mut arr=Vec::new();for r in rows{arr.push(r.map_err(|e|CoreError::Database(e.to_string()))?)}
    Ok(result("timeline",json!({"buckets":arr.len()}),json!({"timeline":arr})))
}


fn regex_hits(db:&SessionDb,session_id:&str,id:&str,pat:&str,limit:usize)->Result<ModuleResult>{
    let re=regex::Regex::new(pat).unwrap();let mut hits=Vec::new();
    for (idx,msg,_) in rows(db,session_id)?{if let Some(m)=re.find(&msg){hits.push(json!({"log_index":idx,"match":m.as_str(),"message":preview(&msg)}));if hits.len()>=limit{break}}}
    Ok(result(id,json!({"hits":hits.len()}),json!({"hits":hits})))
}

fn field_counts(db:&SessionDb,session_id:&str,field:&str,limit:usize)->Result<serde_json::Value>{
    let mut counts=std::collections::BTreeMap::<String,u64>::new();
    for (_,_,f) in rows(db,session_id)?{if let Some(v)=f[field].as_str(){*counts.entry(v.into()).or_default()+=1}}
    let mut v:Vec<(String,u64)>=counts.into_iter().collect();v.sort_by_key(|x|std::cmp::Reverse(x.1));
    Ok(json!(v.into_iter().take(limit).map(|(k,c)|json!({"value":k,"count":c})).collect::<Vec<_>>()))
}

fn extra_log_modules(db:&SessionDb,session_id:&str)->Result<Vec<ModuleResult>>{
    let mut out=Vec::new();
    out.push(regex_hits(db,session_id,"log_sqli",r"(?i)(union\s+(?:all\s+)?select|select\s+.+\s+from|or\s+['x]?1['x]?=|sleep\s*\(|benchmark\s*\(|extractvalue\s*\(|updatexml\s*\()",500)?);
    out.push(regex_hits(db,session_id,"log_sql_audit",r"(?i)(audit|sqltext|statement|execute\s+sql|query\s*=|db_user|schema|table_name)",300)?);
    out.push(regex_hits(db,session_id,"log_host_intrusion",r"(?i)(ssh|sshd|accepted\s+password|failed\s+password|sudo:|auditd|useradd|chmod\s+\+s|iptables|firewalld)",500)?);
    out.push(regex_hits(db,session_id,"log_command_reconstruction",r"(?i)(cmdline|commandline|argv|processcommandline|bash\s+-c|sh\s+-c|powershell|certutil|curl\s+http|wget\s+http)",500)?);
    out.push(regex_hits(db,session_id,"log_xxe_ssrf",r"(?i)(<!entity|system\s+file:|xmlversion|gopher://|dict://|file://|127\.0\.0\.1|169\.254\.169\.254|metadata\.google)",300)?);
    out.push(regex_hits(db,session_id,"log_can_bus",r"(?i)(can[0-9]|canbus|[0-9a-f]{3,8}#[0-9a-f]{2,16}|iso-?tp|uds\s+service)",200)?);

    let rowsall=rows(db,session_id)?;
    let total=rowsall.len();
    let mut status=std::collections::BTreeMap::<String,u64>::new();let mut methods=std::collections::BTreeMap::<String,u64>::new();let mut ips=std::collections::BTreeMap::<String,u64>::new();let mut paths=std::collections::BTreeMap::<String,u64>::new();let mut uas=std::collections::BTreeMap::<String,u64>::new();let mut referers=std::collections::BTreeMap::<String,u64>::new();let mut bytes_total=0u64;
    let mut suspicious_status=Vec::new();let mut excessive=Vec::new();
    for (idx,msg,f) in &rowsall{
        if let Some(st)=f["status"].as_u64(){let k=st.to_string();*status.entry(k.clone()).or_default()+=1;if st>=500{suspicious_status.push(json!({"log_index":idx,"status":st,"message":preview(msg)}))}}
        if let Some(m)=f["method"].as_str(){*methods.entry(m.into()).or_default()+=1}
        if let Some(ip)=f["ip"].as_str(){*ips.entry(ip.into()).or_default()+=1}
        if let Some(p)=f["path"].as_str(){*paths.entry(p.into()).or_default()+=1;if p.len()>180||p.matches('%').count()>12{excessive.push(json!({"log_index":idx,"path":p}))}}
        if let Some(u)=f["ua"].as_str().or_else(||f["user_agent"].as_str()){*uas.entry(u.into()).or_default()+=1}
        if let Some(r)=f["referer"].as_str(){*referers.entry(r.into()).or_default()+=1}
        bytes_total+=f["bytes"].as_u64().or_else(||f["size"].as_u64()).unwrap_or(0);
    }
    let ip_counts=ips.clone().into_iter().collect::<Vec<_>>();let max_ip=ip_counts.iter().max_by_key(|x|x.1).cloned().unwrap_or_default();
    out.push(result("log_forensic_overview",json!({"entries":total}),json!({"entries":total,"distinct_ips":ips.len(),"distinct_paths":paths.len(),"bytes_total":bytes_total,"top_ip":max_ip})));
    out.push(result("log_security_overview",json!({"entries":total}),json!({"entries":total,"status_counts":status,"method_counts":methods,"top_ips":topn(ips.clone().into_iter().collect(),10),"top_paths":topn(paths.clone().into_iter().collect(),10)})));
    out.push(result("log_cc_frequency",json!({"top_ip_count":max_ip.1}),json!({"top_ips":topn(ips.clone().into_iter().collect(),20),"possible_cc":ip_counts.iter().filter(|x|x.1>=20).map(|x|json!({"ip":x.0,"count":x.1})).collect::<Vec<_>>()})));
    out.push(result("log_attack_chain",json!({"entries":total}),json!({"note":"按侦察/探测/利用/持久化/外泄关键字粗粒度关联","timeline":timeline(db,session_id)?.data})));
    out.push(result("log_status_code_analysis",json!({"server_errors":suspicious_status.len()}),json!({"status_counts":status,"server_error_samples":suspicious_status.into_iter().take(200).collect::<Vec<_>>()})));
    out.push(result("log_behavior_baseline",json!({"outliers":excessive.len()}),json!({"outliers":excessive.into_iter().take(300).collect::<Vec<_>>() ,"distinct_ips":ips.len(),"distinct_paths":paths.len()})));
    out.push(regex_hits(db,session_id,"log_data_exfiltration",r"(?i)(\.zip|\.rar|\.7z|\.tar|backup|dump|database|export|download|outfile|copy\s+.+\s+\\)",300)?);
    out.push(result("log_http_methods",json!({"methods":methods.len()}),json!({"method_counts":methods,"unusual":regex::Regex::new("(?i)(put|delete|trace|connect|options)").unwrap().find_iter(&rowsall.iter().map(|x|x.1.clone()).collect::<Vec<_>>().join("\n")).map(|m|m.as_str()).collect::<Vec<_>>()})));
    out.push(result("log_ip_analysis",json!({"distinct_ips":ips.len()}),json!({"top_ips":topn(ips.into_iter().collect(),30)})));
    out.push(result("log_path_analysis",json!({"distinct_paths":paths.len()}),json!({"top_paths":topn(paths.into_iter().collect(),30)})));
    out.push(result("log_ua_analysis",json!({"distinct_uas":uas.len()}),json!({"top_uas":topn(uas.into_iter().collect(),30)})));
    out.push(result("log_referer_analysis",json!({"distinct_referers":referers.len()}),json!({"top_referers":topn(referers.into_iter().collect(),30)})));
    out.push(result("log_site_overview",json!({"entries":total,"bytes_total":bytes_total}),json!({"entries":total,"bytes_total":bytes_total,"uv":field_counts(db,session_id,"ip",1000)?,"top_paths":field_counts(db,session_id,"path",30)?})));
    Ok(out)
}

fn evtx_placeholder()->ModuleResult{ModuleResult{module_id:"evtx_modules".into(),summary:json!({"implemented":false}),data:json!({"note":"EVTX parser and Windows-specific modules are planned in the ls-logs crate; current build implements text/web log ingestion."}),artifacts:vec![],warnings:vec!["EVTX parser not implemented yet".into()]}}

fn preview(s:&str)->String{s.chars().take(240).collect()}

pub fn import_evtx_file(db: &SessionDb, session_id: &str, path: &std::path::Path) -> Result<u64> {
    let mut parser = evtx::EvtxParser::from_path(path).map_err(|e| CoreError::Parse(e.to_string()))?;
    let tx = db.conn.unchecked_transaction().map_err(|e| CoreError::Database(e.to_string()))?;
    let mut count = 0u64;
    {
        let mut stmt = tx.prepare("INSERT OR REPLACE INTO logs(session_id,log_index,ts,source,level,event_id,message,fields_json) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)")
            .map_err(|e| CoreError::Database(e.to_string()))?;
        for rec in parser.records_json_value() {
            let rec = rec.map_err(|e| CoreError::Parse(e.to_string()))?;
            count += 1;
            let event = &rec.data["Event"];
            let system = &event["System"];
            let event_id = system["EventID"].as_u64().or_else(||system["EventID"]["#text"].as_u64()).or_else(||system["EventID"].as_str().and_then(|x|x.parse::<u64>().ok())).map(|x|x.to_string());
            let ts = system["TimeCreated"]["#attributes"]["SystemTime"].as_str().or_else(||system["TimeCreated"]["SystemTime"].as_str()).map(|x|x.to_string());
            let level = system["Level"].as_u64().or_else(||system["Level"]["#text"].as_u64()).map(|x|x.to_string());
            let provider = system["Provider"]["#attributes"]["Name"].as_str().or_else(||system["Provider"]["Name"].as_str()).map(|x|x.to_string());
            let fields = event.get("EventData").cloned().unwrap_or_else(||event.get("UserData").cloned().unwrap_or(json!({})));
            stmt.execute(params![session_id,count as i64,ts,provider,level,event_id,rec.data.to_string(),fields.to_string()])
                .map_err(|e| CoreError::Database(e.to_string()))?;
        }
    }
    tx.commit().map_err(|e| CoreError::Database(e.to_string()))?;
    Ok(count)
}

pub fn analyze_evtx(db: &SessionDb, session_id: &str) -> Result<Vec<ModuleResult>> {
    let rows = rows(db, session_id)?;
    let mut by_event = std::collections::BTreeMap::<String,u64>::new();
    let mut process_events=Vec::new();let mut logon_failures=Vec::new();let mut powershell=Vec::new();let mut services=Vec::new();let mut tasks=Vec::new();let mut rdp=Vec::new();let mut accounts=Vec::new();
    for (idx,message,fields) in rows {
        let v=serde_json::from_str::<serde_json::Value>(&message).unwrap_or(json!({}));
        let eid=v["Event"]["System"]["EventID"].as_u64().or_else(||v["Event"]["System"]["EventID"]["#text"].as_u64()).unwrap_or(0).to_string();
        *by_event.entry(eid.clone()).or_default()+=1;
        let item=json!({"log_index":idx,"event_id":eid,"fields":fields});
        match eid.as_str() {
            "4688"|"1" => process_events.push(item),
            "4625" => logon_failures.push(item),
            "4104"|"400"|"403"|"600" => powershell.push(item),
            "7045"|"4697" => services.push(item),
            "4698"|"106"|"140" => tasks.push(item),
            "4778"|"4779"|"21"|"23"|"24"|"25" => rdp.push(item),
            "4720"|"4722"|"4723"|"4724"|"4726"|"4732"|"4756" => accounts.push(item),
            _=>{}
        }
    }
    let specs=[("evtx_process_creation",process_events),("evtx_logon_failures",logon_failures),("evtx_powershell",powershell),("evtx_service_install",services),("evtx_scheduled_tasks",tasks),("evtx_rdp_sessions",rdp),("evtx_account_changes",accounts)];
    let mut out=Vec::new();
    for (id,items) in specs{let r=result(id,json!({"events":items.len()}),json!({"events":items.into_iter().take(500).collect::<Vec<_>>() ,"event_counts":by_event}));db.save_module_result(session_id,&r)?;out.push(r)}
    Ok(out)
}
