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



fn fallback_file_dialog(save: bool, file_name: &str) -> Option<String> {
    if !cfg!(target_os = "linux") { return None; }
    let home=std::env::var("HOME").unwrap_or_else(|_|"/home".into());
    let commands: Vec<(&str, Vec<String>)> = if save {
        vec![
            ("kdialog", vec!["--getsavefilename".into(), format!("{home}/{file_name}")]),
            ("zenity", vec!["--file-selection".into(), "--save".into(), "--confirm-overwrite".into(), format!("--filename={file_name}")]),
        ]
    } else {
        vec![
            ("kdialog", vec!["--getopenfilename".into(), home.clone()]),
            ("zenity", vec!["--file-selection".into()]),
        ]
    };
    for (program, args) in commands {
        let available=std::process::Command::new("which").arg(program).output().map(|o|o.status.success()).unwrap_or(false);
        if !available { continue; }
        if let Ok(out) = std::process::Command::new(program).args(&args).output() {
            let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if out.status.success() && !path.is_empty() { return Some(path); }
        }
        return None;
    }
    None
}

fn linux_dialog_available() -> bool {
    cfg!(target_os = "linux") && ["kdialog","zenity"].iter().any(|program|{
        std::process::Command::new("which").arg(program).output().map(|o|o.status.success()).unwrap_or(false)
    })
}

#[tauri::command]
fn probe_input_file(path: String) -> String {
    let input=std::path::PathBuf::from(&path);
    let ext=input.extension().map(|x|x.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    if ext=="evtx"{return "log".into()}
    if let Ok(mut file)=std::fs::File::open(&input){
        use std::io::Read;
        let mut data=vec![0u8;8192];
        if let Ok(n)=file.read(&mut data){
            if ls_pcap::is_candump_sample(&data[..n]){return "traffic".into()}
        }
    }
    if ext=="log"{"log".into()}else{"traffic".into()}
}

#[tauri::command]
fn pick_input_file() -> Option<String> {
    if linux_dialog_available() { return fallback_file_dialog(false,""); }
    rfd::FileDialog::new()
        .add_filter("流量 / 日志", &["pcap","pcapng","cap","btsnoop","snoop","log","candump","asc","trc","pklg","evtx"])
        .add_filter("所有文件", &["*"])
        .pick_file()
        .map(|p|p.to_string_lossy().to_string())
}

#[tauri::command]
fn pick_report_path(format: String) -> Option<String> {
    let ext=match format.as_str(){"html"=>"html","markdown"|"md"=>"md",_=>"json"};
    if linux_dialog_available() { return fallback_file_dialog(true,&format!("lovelyspark-report.{ext}")); }
    rfd::FileDialog::new()
        .set_file_name(&format!("lovelyspark-report.{ext}"))
        .add_filter("报告", &[ext])
        .save_file()
        .map(|p|p.to_string_lossy().to_string())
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
            export_report,
            probe_input_file,
            pick_input_file,
            pick_report_path
        ])
        .run(tauri::generate_context!())
        .expect("error while running LovelySpark Clone");
}
