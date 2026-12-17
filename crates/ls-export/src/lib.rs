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
    let mut body = String::new();
    if let Some(arr)=modules.as_array(){
        for m in arr{
            body.push_str(&format!("<section><h2>{}</h2><h3>Summary</h3><pre>{}</pre><h3>Data</h3><pre>{}</pre></section>",
                escape(m["module_id"].as_str().unwrap_or("module")),
                escape(&serde_json::to_string_pretty(&m["summary"]).unwrap_or_default()),
                escape(&serde_json::to_string_pretty(&m["data"]).unwrap_or_default())));
        }
    }
    let html=format!("<!doctype html><html><head><meta charset='utf-8'><title>LovelySpark Clone Report</title><style>body{{font-family:system-ui,Segoe UI,sans-serif;margin:32px;background:#10151d;color:#e8eef7}}section{{border:1px solid #2e3a4d;border-radius:10px;padding:16px;margin:16px 0}}pre{{white-space:pre-wrap;background:#171e29;padding:12px;border-radius:8px;overflow:auto}}</style></head><body><h1>LovelySpark Clone Report</h1>{}</body></html>",body);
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
    let flag_re = regex::Regex::new(r"(?i)(?:flag|ctf|key)\{[ -~]{4,256}\}").unwrap();
    let mut seen=std::collections::BTreeSet::new();
    let mut rows=String::from("type,value,source\n");
    for m in ip_re.find_iter(&modules){if seen.insert(("ip",m.as_str().to_string())){rows.push_str(&format!("ip,{},module_results\n",m.as_str()))}}
    for m in flag_re.find_iter(&modules){if seen.insert(("flag",m.as_str().to_string())){rows.push_str(&format!("flag,\"{}\",module_results\n",m.as_str().replace('"',"\"")))}}
    std::fs::write(output,rows)?;
    Ok(())
}

fn escape(s:&str)->String{s.replace('&',"&amp;").replace('<',"&lt;").replace('>',"&gt;").replace('"',"&quot;")}
