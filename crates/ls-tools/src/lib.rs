use ls_core::{CoreError, Result};
use serde_json::json;

pub fn detect_tool(name:&str)->serde_json::Value{
    let which=if cfg!(windows){"where"}else{"which"};
    let exe=if cfg!(windows)&&!name.ends_with(".exe"){format!("{name}.exe")}else{name.to_string()};
    let output=std::process::Command::new(which).arg(&exe).output();
    match output{Ok(o) if o.status.success()=>json!({"tool":name,"found":true,"path":String::from_utf8_lossy(&o.stdout).lines().next().unwrap_or("")}),_=>json!({"tool":name,"found":false,"path":null})}
}

pub fn detect_tools()->serde_json::Value{
    let names=["tshark","wireshark","suricata","hashcat","john","python","openssl","java"];
    json!(names.iter().map(|x|detect_tool(x)).collect::<Vec<_>>())
}

pub fn run_process(program:&str,args:&[String],timeout_ms:u64)->Result<serde_json::Value>{
    run_process_in_dir(program,args,timeout_ms,None)
}

pub fn run_process_in_dir(program:&str,args:&[String],timeout_ms:u64,working_dir:Option<&std::path::Path>)->Result<serde_json::Value>{
    let mut cmd=std::process::Command::new(program);
    if let Some(dir)=working_dir{cmd.current_dir(dir);}
    cmd.args(args).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let start=std::time::Instant::now();
    let child=cmd.spawn().map_err(|e|CoreError::InvalidInput(format!("spawn {program}: {e}")))?;
    let (output,timed_out)=wait_with_timeout(child,timeout_ms)?;
    Ok(json!({"program":program,"args":args,"exit_code":output.status.code(),"stdout":String::from_utf8_lossy(&output.stdout),"stderr":String::from_utf8_lossy(&output.stderr),"elapsed_ms":start.elapsed().as_millis(),"timed_out":timed_out}))
}

fn wait_with_timeout(mut child:std::process::Child,timeout_ms:u64)->Result<(std::process::Output,bool)>{
    let deadline=std::time::Instant::now()+std::time::Duration::from_millis(timeout_ms);
    loop{
        if let Some(_)=child.try_wait().map_err(CoreError::Io)?{return child.wait_with_output().map_err(CoreError::Io).map(|x|(x,false))}
        if std::time::Instant::now()>=deadline{
            let _=child.kill();
            return child.wait_with_output().map_err(CoreError::Io).map(|x|(x,true));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

pub fn run_tshark(pcap:&str,extra_args:&[String])->Result<serde_json::Value>{
    let mut args=vec!["-r".into(),pcap.into()];args.extend(extra_args.iter().cloned());
    run_process("tshark",&args,120_000)
}

pub fn run_hashcat(hash_file:&str,wordlist:&str,extra_args:&[String])->Result<serde_json::Value>{
    let mut args=vec![hash_file.into(),wordlist.into(),"--potfile-disable".into(),"--quiet".into()];args.extend(extra_args.iter().cloned());
    run_process("hashcat",&args,300_000)
}

pub fn run_john(hash_file:&str,wordlist:Option<&str>,extra_args:&[String])->Result<serde_json::Value>{
    let mut args=Vec::new();if let Some(w)=wordlist{args.push(format!("--wordlist={w}"))}args.push(hash_file.into());args.extend(extra_args.iter().cloned());
    run_process("john",&args,300_000)
}
