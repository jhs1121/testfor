use ls_core::Result;
use ls_db::SessionDb;
use serde_json::json;

pub fn export_full_json(db: &SessionDb, session_id: &str, output: &std::path::Path) -> Result<()> {
    let report = json!({
        "format":"lovelyspark-clone-report",
        "version":1,
        "session_id":session_id,
        "overview":db.packet_overview(session_id).unwrap_or(json!(null)),
        "streams":db.list_streams(session_id).unwrap_or(json!([])),
        "modules":db.load_module_results(session_id)?,
        "artifacts":db.query_artifacts(session_id,None).unwrap_or(json!({"artifacts":[]})),
    });
    std::fs::write(output, serde_json::to_vec_pretty(&report).unwrap())?;
    Ok(())
}

pub fn export_html_report(db: &SessionDb, session_id: &str, output: &std::path::Path) -> Result<()> {
    let modules = db.load_module_results(session_id)?;
    let overview = db.packet_overview(session_id).unwrap_or(json!(null));
    let streams = db.list_streams(session_id).unwrap_or(json!([]));
    let artifacts = db.query_artifacts(session_id,None).unwrap_or(json!({"artifacts":[]}));
    // collect flags: dedicated flags module + scan all module data
    let flag_re = regex::Regex::new(r"(?i)\b[a-z0-9_]*(?:ctf|flag|key)\{[^{}]{4,256}\}").unwrap();
    let alltxt = serde_json::to_string(&modules).unwrap_or_default();
    let mut flags=std::collections::BTreeSet::new();
    for m in flag_re.find_iter(&alltxt){
        let v=m.as_str();
        let inner=&v[v.find('{').map(|i|i+1).unwrap_or(0)..v.len().saturating_sub(1)];
        if inner.contains(';')||inner.contains("px")||inner.contains("padding")||inner.contains("width")||inner.contains("margin"){continue}
        flags.insert(v.to_string());
    }
    let mut body=String::new();
    // header/overview
    body.push_str(&format!("<section><h2>Overview</h2><pre>{}</pre></section>",escape(&serde_json::to_string_pretty(&overview).unwrap_or_default())));
    if !flags.is_empty(){
        let items=flags.iter().map(|f|format!("<li class=flag>{}</li>",escape(f))).collect::<String>();
        body.push_str(&format!("<section class=flagsec><h2>Flags ({})</h2><ul>{}</ul></section>",flags.len(),items));
    }
    // streams table
    if let Some(arr)=streams.as_array(){
        let rows=arr.iter().map(|st|format!("<tr><td>{}</td><td>{}</td><td>{}:{}</td><td>{}:{}</td><td>{}</td></tr>",
            st["stream_id"].as_i64().unwrap_or(0),escape(st["transport"].as_str().unwrap_or("")),
            escape(st["endpoint_a"].as_str().unwrap_or("")),st["port_a"].as_i64().unwrap_or(0),
            escape(st["endpoint_b"].as_str().unwrap_or("")),st["port_b"].as_i64().unwrap_or(0),
            st["packet_count"].as_i64().unwrap_or(0))).collect::<String>();
        body.push_str(&format!("<section><h2>Streams ({})</h2><table><tr><th>id</th><th>proto</th><th>endpoint A</th><th>endpoint B</th><th>packets</th></tr>{}</table></section>",arr.len(),rows));
    }
    // artifacts table
    if let Some(arr)=artifacts["artifacts"].as_array(){
        let rows=arr.iter().map(|a|format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape(a["kind"].as_str().unwrap_or("")),escape(a["name"].as_str().unwrap_or("")),
            a["size"].as_i64().unwrap_or(0),escape(a["sha256"].as_str().unwrap_or("").chars().take(16).collect::<String>().as_str()))).collect::<String>();
        body.push_str(&format!("<section><h2>Artifacts ({})</h2><table><tr><th>kind</th><th>name</th><th>size</th><th>sha256</th></tr>{}</table></section>",arr.len(),rows));
    }
    // modules
    if let Some(arr)=modules.as_array(){
        for m in arr{
            let summary_txt=serde_json::to_string_pretty(&m["summary"]).unwrap_or_default();
            let data_txt=serde_json::to_string_pretty(&m["data"]).unwrap_or_default();
            // highlight flag occurrences inside data
            let data_html=flag_re.replace_all(&escape(&data_txt),"<mark>$0</mark>").to_string();
            body.push_str(&format!("<details><summary>{}</summary><h4>Summary</h4><pre>{}</pre><h4>Data</h4><pre>{}</pre></details>",
                escape(m["module_id"].as_str().unwrap_or("module")),
                escape(&summary_txt),data_html));
        }
    }
    let html=format!("<!doctype html><html><head><meta charset='utf-8'><title>LovelySpark Clone Report</title><style>body{{font-family:system-ui,Segoe UI,sans-serif;margin:32px;background:#10151d;color:#e8eef7;max-width:1100px}}section,details{{border:1px solid #2e3a4d;border-radius:10px;padding:16px;margin:16px 0}}pre{{white-space:pre-wrap;background:#171e29;padding:12px;border-radius:8px;overflow:auto;font-size:12px}}table{{border-collapse:collapse;width:100%;font-size:12px}}td,th{{border-bottom:1px solid #2e3a4d;padding:5px 8px;text-align:left}}.flagsec{{border-color:#3fb950}}.flag{{color:#3fb950;font-weight:700;font-size:16px;font-family:monospace}}mark{{background:#7a4d00;color:#ffe08a}}summary{{cursor:pointer;font-weight:600}}h1{{font-size:22px}}</style></head><body><h1>LovelySpark Clone Report</h1><p>session: {}</p>{}</body></html>",escape(session_id),body);
    std::fs::write(output,html)?;
    Ok(())
}

pub fn export_markdown_report(db:&SessionDb,session_id:&str,output:&std::path::Path)->Result<()>{
    let modules=db.load_module_results(session_id)?;let mut text=format!("# LovelySpark Clone Report\n\nsession_id: `{session_id}`\n\n");
    if let Ok(ov)=db.packet_overview(session_id){text.push_str(&format!("## Overview\n\n```json\n{}\n```\n\n",serde_json::to_string_pretty(&ov).unwrap_or_default()))}
    if let Ok(arts)=db.query_artifacts(session_id,None){text.push_str(&format!("## Artifacts\n\n```json\n{}\n```\n\n",serde_json::to_string_pretty(&arts).unwrap_or_default()))}
    if let Some(arr)=modules.as_array(){for m in arr{text.push_str(&format!("## {}\n\n### Summary\n\n```json\n{}\n```\n\n### Data\n\n```json\n{}\n```\n\n",m["module_id"].as_str().unwrap_or("module"),serde_json::to_string_pretty(&m["summary"]).unwrap_or_default(),serde_json::to_string_pretty(&m["data"]).unwrap_or_default()))}}
    std::fs::write(output,text)?;Ok(())
}

pub fn export_iocs_csv(db: &SessionDb, session_id: &str, output: &std::path::Path) -> Result<()> {
    let modules = db.load_module_results(session_id)?.to_string();
    let ip_re = regex::Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").unwrap();
    let flag_re = regex::Regex::new(r"(?i)\b[a-z0-9_]*(?:ctf|flag|key)\{[ -~]{4,256}\}").unwrap();
    let mut seen=std::collections::BTreeSet::new();
    let mut rows=String::from("type,value,source\n");
    for m in ip_re.find_iter(&modules){if seen.insert(("ip",m.as_str().to_string())){rows.push_str(&format!("ip,{},module_results\n",m.as_str()))}}
    for m in flag_re.find_iter(&modules){if seen.insert(("flag",m.as_str().to_string())){rows.push_str(&format!("flag,\"{}\",module_results\n",m.as_str().replace('"',"\"")))}}
    std::fs::write(output,rows)?;
    Ok(())
}

fn escape(s:&str)->String{s.replace('&',"&amp;").replace('<',"&lt;").replace('>',"&gt;").replace('"',"&quot;")}
