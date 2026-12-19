use ls_core::SourceType;
use serde_json::json;

#[tokio::main]
async fn main() {
    if let Err(e) = real_main().await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

async fn real_main() -> ls_core::Result<()> {
    let mut args = std::env::args().skip(1);
    let command = args.next().ok_or_else(|| ls_core::CoreError::InvalidInput("usage: ls-cli <capture>|--catalog|--log <file>|--export-json <db> <session> <out>|--export-html <db> <session> <out>".into()))?;
    if command == "download-asr-model" || command == "--download-asr-model" {
        let dir=args.next().map(std::path::PathBuf::from).unwrap_or_else(||{
            let home=std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap_or_else(||std::path::PathBuf::from("."));
            home.join(".local/share/lovelyspark-clone/whisper-base-en-q5")
        });
        let result=ls_ops::invoke_operation("download_asr_model",json!({"dir":dir}))?;
        println!("{}",serde_json::to_string_pretty(&result).unwrap());
        return Ok(());
    }
    if command == "download-ocr-model" || command == "--download-ocr-model" {
        let dir=args.next().map(std::path::PathBuf::from).unwrap_or_else(||{
            let home=std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap_or_else(||std::path::PathBuf::from("."));
            home.join(".local/share/lovelyspark-clone/ocrs")
        });
        let result=ls_ops::invoke_operation("download_ocr_model",json!({"dir":dir}))?;
        println!("{}",serde_json::to_string_pretty(&result).unwrap());
        return Ok(());
    }
    if command == "--catalog" {
        let implemented = ls_analyzers::implemented_analyzer_ids();
        let catalog = ls_analyzers::analyzer_catalog().into_iter().map(|e| json!({
            "id":e.id.clone(),"name":e.name,"group":e.group,"description":e.description,"default_enabled":e.default_enabled,"implemented":implemented.contains(&e.id.as_str())
        })).collect::<Vec<_>>();
        println!("{}", serde_json::to_string_pretty(&json!({"analyzers":catalog})).unwrap());
        return Ok(());
    }
    if command == "--mcp" {
        use std::io::{BufRead, Write};
        let stdin=std::io::stdin();
        let mut stdout=std::io::stdout();
        for line in stdin.lock().lines(){
            let line=line.map_err(|e|ls_core::CoreError::Io(e))?;
            if line.trim().is_empty(){continue}
            match ls_mcp::handle_message(&line){
                Ok(resp)=>{writeln!(stdout,"{}",resp).map_err(|e|ls_core::CoreError::Io(e))?;stdout.flush().map_err(|e|ls_core::CoreError::Io(e))?;}
                Err(e)=>{writeln!(stdout,"{}",serde_json::json!({"jsonrpc":"2.0","error":{"code":-32000,"message":e.to_string()}})).map_err(|e|ls_core::CoreError::Io(e))?;stdout.flush().map_err(|e|ls_core::CoreError::Io(e))?;}
            }
        }
        return Ok(());
    }
    if command == "--op" {
        let name = args.next().ok_or_else(|| ls_core::CoreError::InvalidInput("missing operation name".into()))?;
        let raw_args = args.next().unwrap_or_else(|| "{}".into());
        let op_args: serde_json::Value = serde_json::from_str(&raw_args).map_err(|e| ls_core::CoreError::InvalidInput(format!("invalid operation args json: {e}")))?;
        let result = ls_ops::invoke_operation(&name,op_args)?;
        println!("{}", serde_json::to_string_pretty(&result).unwrap());
        return Ok(());
    }
    if command == "--log" {
        let path = args.next().ok_or_else(|| ls_core::CoreError::InvalidInput("missing log path".into()))?;
        let input = std::path::PathBuf::from(&path);
        let mut db_name = input.as_os_str().to_os_string(); db_name.push(".db");
        let db_path = std::path::PathBuf::from(db_name);
        let db = ls_db::SessionDb::open(&db_path)?;
        let session_id = uuid::Uuid::new_v4().to_string();
        db.create_session(&session_id,&path,SourceType::Log)?;
        let entries = ls_logs::import_log_file(&db,&session_id,&input)?;
        let results = ls_logs::analyze_logs(&db,&session_id)?;
        println!("{}",serde_json::to_string_pretty(&json!({"session_id":session_id,"db_path":db_path,"entries":entries,"modules":results.iter().map(|r|json!({"module_id":r.module_id,"summary":r.summary,"data":r.data})).collect::<Vec<_>>()})).unwrap());
        return Ok(());
    }
    if command == "--evtx" {
        let path = args.next().ok_or_else(|| ls_core::CoreError::InvalidInput("missing evtx path".into()))?;
        let input = std::path::PathBuf::from(&path);
        let mut db_name = input.as_os_str().to_os_string(); db_name.push(".db");
        let db_path = std::path::PathBuf::from(db_name);
        let db = ls_db::SessionDb::open(&db_path)?;
        let session_id = uuid::Uuid::new_v4().to_string();
        db.create_session(&session_id,&path,SourceType::Log)?;
        let records = ls_logs::import_evtx_file(&db,&session_id,&input)?;
        let results = ls_logs::analyze_evtx(&db,&session_id)?;
        println!("{}",serde_json::to_string_pretty(&json!({"session_id":session_id,"db_path":db_path,"records":records,"modules":results.iter().map(|r|json!({"module_id":r.module_id,"summary":r.summary,"data":r.data})).collect::<Vec<_>>()})).unwrap());
        return Ok(());
    }
    if command == "--export-json" || command == "--export-html" {
        let db_path = std::path::PathBuf::from(args.next().ok_or_else(|| ls_core::CoreError::InvalidInput("missing db path".into()))?);
        let session_id = args.next().ok_or_else(|| ls_core::CoreError::InvalidInput("missing session id".into()))?;
        let out = std::path::PathBuf::from(args.next().ok_or_else(|| ls_core::CoreError::InvalidInput("missing output path".into()))?);
        let db = ls_db::SessionDb::open(&db_path)?;
        if command == "--export-json" { ls_export::export_full_json(&db,&session_id,&out)?; }
        else { ls_export::export_html_report(&db,&session_id,&out)?; }
        println!("{}", serde_json::to_string_pretty(&json!({"exported":out})).unwrap());
        return Ok(());
    }

    let path = command;
    let input = std::path::PathBuf::from(&path);
    let parse_start=std::time::Instant::now();
    let capture = ls_pcap::parse_capture(&input)?;
    eprintln!("parse_capture {}ms",parse_start.elapsed().as_millis());
    let mut db_name = input.as_os_str().to_os_string();
    db_name.push(".db");
    let mut db_path = std::path::PathBuf::from(db_name);
    let mut summary_only=false;
    while let Some(flag)=args.next(){
        if flag=="--db"{if let Some(x)=args.next(){db_path=std::path::PathBuf::from(x)}}
        if flag=="--summary"{summary_only=true}
    }
    let db = ls_db::SessionDb::open(&db_path)?;
    let session_id = uuid::Uuid::new_v4().to_string();
    db.create_session(&session_id, &path, SourceType::Pcap)?;
    if !capture.metadata.is_null(){db.set_setting(&format!("capture_meta:{session_id}"),capture.metadata.clone())?;}
    let insert_start=std::time::Instant::now();
    db.insert_capture(&session_id, &capture.packets)?;
    eprintln!("insert_capture {}ms",insert_start.elapsed().as_millis());
    let analysis_start=std::time::Instant::now();
    let results = ls_analyzers::run_analyzers(&db, &session_id)?;
    eprintln!("analysis {}ms",analysis_start.elapsed().as_millis());
    let output = json!({
        "session_id": session_id,
        "db_path": db_path,
        "packets": capture.packets.len(),
        "capture_metadata": capture.metadata,
        "modules": results.iter().map(|r| if summary_only{json!({"module_id":r.module_id,"summary":r.summary})}else{json!({"module_id":r.module_id,"summary":r.summary,"data":r.data})}).collect::<Vec<_>>()
    });
    println!("{}", serde_json::to_string_pretty(&output).unwrap());
    Ok(())
}
