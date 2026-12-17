use ls_core::{CoreError, Result};
use serde_json::json;

pub fn run_python(code:&str,working_dir:Option<&str>,timeout_ms:u64)->Result<serde_json::Value>{
    let dir=working_dir.map(std::path::PathBuf::from).unwrap_or_else(||std::env::temp_dir().join("lovelyspark_clone_scripts"));
    std::fs::create_dir_all(&dir)?;
    let script=dir.join(format!("lspark_script_{}.py",uuid::Uuid::new_v4()));
    std::fs::write(&script,code)?;
    let start=std::time::Instant::now();
    let output=ls_tools::run_process_in_dir("python",&["-u".into(),script.to_string_lossy().to_string()],timeout_ms,Some(&dir))?;
    let stdout=output["stdout"].as_str().unwrap_or("").to_string();let stderr=output["stderr"].as_str().unwrap_or("").to_string();
    let mut structured=Vec::new();
    for line in stdout.lines(){
        if let Some(rest)=line.strip_prefix("LSPARK_JSON:"){if let Ok(v)=serde_json::from_str::<serde_json::Value>(rest){structured.push(json!({"type":"json","value":v}))}}
        else if let Some(rest)=line.strip_prefix("LSPARK_FILE:"){structured.push(json!({"type":"file","path":rest}))}
    }
    let _=std::fs::remove_file(&script);
    Ok(json!({"exit_code":output["exit_code"],"stdout":stdout,"stderr":stderr,"structured":structured,"elapsed_ms":start.elapsed().as_millis(),"timed_out":output["timed_out"]}))
}

pub fn python_templates()->serde_json::Value{
    json!([
        {"id":"extract_strings","name":"提取字符串","code":"import sys,re\nprint('\\n'.join(re.findall(rb'[ -~]{4,}',open(sys.argv[1],'rb').read())))"},
        {"id":"json_output","name":"结构化输出","code":"print('LSPARK_JSON:{\"hello\":\"world\"}')"},
        {"id":"pcap_scan","name":"字节扫描","code":"print('python template ready')"}
    ])
}
