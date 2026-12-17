use serde_json::json;

fn map_err<E: std::fmt::Display>(e: E) -> String { e.to_string() }

#[tauri::command]
fn get_analyzer_catalog() -> serde_json::Value {
    let implemented = ls_analyzers::implemented_analyzer_ids();
    let catalog = ls_analyzers::analyzer_catalog().into_iter().map(|e| json!({
        "id":e.id.clone(),"name":e.name,"group":e.group,"description":e.description,"default_enabled":e.default_enabled,"implemented":implemented.contains(&e.id.as_str())
    })).collect::<Vec<_>>();
    json!({"analyzers":catalog})
}

#[tauri::command]
async fn analyze_pcap(path: String) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move||analyze_pcap_inner(path).map_err(map_err)).await.map_err(map_err)?
}

fn analyze_pcap_inner(path: String) -> ls_core::Result<serde_json::Value> {
    ls_ops::invoke_operation("analyze_pcap_deep",json!({"path":path}))
}

#[tauri::command]
async fn analyze_log(path: String) -> Result<serde_json::Value, String> {
    return tauri::async_runtime::spawn_blocking(move||analyze_log_inner(path)).await.map_err(map_err)?;
}

fn analyze_log_inner(path: String) -> Result<serde_json::Value, String> {
    let input = std::path::PathBuf::from(&path);
    let evtx = input.extension().map(|x|x.to_string_lossy().eq_ignore_ascii_case("evtx")).unwrap_or(false);
    ls_ops::invoke_operation(if evtx{"analyze_evtx"}else{"import_log_full"},json!({"path":path})).map_err(map_err)
}

#[tauri::command]
async fn invoke_operation(name: String, args: serde_json::Value) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move||ls_ops::invoke_operation(&name,args).map_err(map_err)).await.map_err(map_err)?
}

#[tauri::command]
async fn query_packets(db_path: String, session_id: String, page: u32, page_size: u32, protocol: Option<String>, ip: Option<String>) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move||{
        let db = ls_db::SessionDb::open(std::path::Path::new(&db_path)).map_err(map_err)?;
        db.query_packets(&session_id,page,page_size,protocol.as_deref(),ip.as_deref()).map_err(map_err)
    }).await.map_err(map_err)?
}

#[tauri::command]
fn get_packet_hex_dump(db_path: String, session_id: String, packet_no: u64) -> Result<serde_json::Value, String> {
    let db = ls_db::SessionDb::open(std::path::Path::new(&db_path)).map_err(map_err)?;
    db.packet_hex_dump(&session_id,packet_no).map_err(map_err)
}

#[tauri::command]
async fn export_report(db_path: String, session_id: String, output_path: String, format: String) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move||export_report_inner(db_path,session_id,output_path,format)).await.map_err(map_err)?
}

fn export_report_inner(db_path: String, session_id: String, output_path: String, format: String) -> Result<serde_json::Value, String> {
    let db = ls_db::SessionDb::open(std::path::Path::new(&db_path)).map_err(map_err)?;
    let out = std::path::Path::new(&output_path);
    match format.as_str() {
        "html" => ls_export::export_html_report(&db,&session_id,out).map_err(map_err)?,
        "markdown"|"md" => ls_export::export_markdown_report(&db,&session_id,out).map_err(map_err)?,
        _ => ls_export::export_full_json(&db,&session_id,out).map_err(map_err)?,
    }
    Ok(json!({"exported":output_path}))
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_analyzer_catalog,
            analyze_pcap,
            analyze_log,
            invoke_operation,
            query_packets,
            get_packet_hex_dump,
            export_report
        ])
        .run(tauri::generate_context!())
        .expect("error while running LovelySpark Clone");
}
