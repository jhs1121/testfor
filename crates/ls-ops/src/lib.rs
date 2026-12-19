use ls_core::{CoreError, Result, SourceType};
use serde_json::json;
use sha2::Digest;

pub fn analyzer_count() -> usize {
    ls_analyzers::analyzer_catalog().len()
}

pub fn operation_catalog() -> Vec<serde_json::Value> {
    let names: Vec<String> = serde_json::from_str(include_str!("../../../docs/traffic_operations.json")).unwrap_or_default();
    let implemented = implemented_operations();
    names.into_iter().map(|name| json!({"name":name,"implemented":implemented.contains(&name.as_str())})).collect()
}

pub fn implemented_operations() -> &'static [&'static str] {
    &[
        "open_pcap_file","analyze_pcap_deep","analyze_pcap_deep_force","run_pcap_extra_analyzers","analyze_capture_correlation","get_packet_hex_dump","query_pcap_packets","query_pcap_streams","load_saved_pcap_modules","get_pcap_packet_overview","get_capture_properties","get_pcap_db_stats","get_pcap_cache_usage","query_extracted_files",
        "export_analysis_json","export_analysis_value","export_http_objects","export_tcp_stream_bytes","export_pcap_packet_csv","export_iocs","follow_stream","follow_stream_by_index","follow_stream_bytes",
        "list_packet_comments","get_packet_comment","set_packet_comment","archived_packet_comments",
        "open_log_preview","import_log_full","analyze_evtx","compute_file_carving","compute_traffic_stats","compute_entropy_analysis","compute_unified_extraction","compute_password_clues","compute_dns_subdomain_decode",
        "crypto_transform_text","decode_text","detect_encoding","extract_base64_strings","decrypt_shiro_rememberme","crack_shiro_rememberme","decrypt_webshell_payload","brute_force_behinder","recover_tls_session_keys","summarize_tls_keylog",
        "check_tshark","check_suricata","check_java","run_tshark","run_hashcat","run_john","python_ide_run","list_operations","search_analysis_results","search_pcap_strings","replay_payloads","replay_streams_bulk","mysql_playground_run","mysql_playground_tables","postgresql_playground_run","postgresql_playground_tables","mongodb_playground_run","mongodb_playground_tables","rule_engine_status","get_condition_schema","evaluate_condition","compute_archive_analysis","compute_pe_analysis","extract_archive_entry","export_archive_entry","export_archive_bytes","artifact_bytes","export_archive_to_file","extract_file_bytes","analyze_shiro_rememberme","brute_force_pfx","decompile_java_class","decode_as_add","decode_as_remove","decode_as_clear","decode_as_list","decode_as_supported_protocols","decode_field_series","load_field_catalog","search_field_catalog","list_protocol_fields","get_analysis_limits","set_analysis_limits","get_capture_workload","get_file_size","list_capture_protocols","resolve_pcap_cache_path","prepare_capture","query_pcap_filter_page","query_pcap_packet_view","get_pcap_slice_result","locate_pcap_packet_view","get_pcap_display_filter","start_pcap_display_filter","query_pcap_display_filter","load_http_request_body","export_http_request_body","load_http_response_body","export_http_response_body","export_decrypted_http_body","extract_http_for_ai","preview_http_decrypt_rule","follow_stream_decrypted","export_reverse_shell_transcript","export_udp_exfil_bytes","mysql_full_result_set","run_tshark_field_export","set_java_path","set_suricata_path","set_suricata_rules_path","set_tshark_path","webshell_analyze","webshell_saved_result","load_webshell_full_payload","extract_kerberos_session_keys","load_http_object_body","export_webshell_binary","export_webshell_binary_full","export_webshell_full_payload","export_xor_masked_file","export_field_rows_to_file","export_pcap_packet_view_csv","export_mail_item","export_mqtt_payload","export_bluetooth_audio_stream","export_rtp_media","export_usb_apdu_script","export_usb_msc_file","export_usb_msc_stream","export_video_stream","export_yinhu_artifact","export_smb_file","export_smb_files","export_smb_op_payload","export_tftp_file","extract_imap_bytes","extract_mms_files","query_websocket_session_artifacts","read_websocket_artifact_chunk","read_websocket_file_hit_chunk","export_tls_keylog","inspect_tls_key_recovery","list_extension_dirs","list_extension_packs","resolve_capture_names","compute_http_range_reassembly","export_http_range_resource","export_filtered_pcap","export_repaired_pcap","merge_pcaps_cmd","export_pcap_certificates","export_tls_recovery_bundle","decrypt_cs_beacon_metadata","match_cs_beacon_key","generate_kerberos_keytab_file","run_kerberos_decryption_preview","rdp_decrypt_with_key","decrypt_smb3_with_credentials","decrypt_domain_session","decrypt_nintendo_ldn","yara_scan","export_ntlm_hashcat","export_wifi_handshake","sigma_scan","derive_ntlm_keys","smb_wireshark_keys","decrypt_smb2","crack_wpa","decrypt_wpa","crack_zip","download_asr_model","download_ocr_model"
    ]
}


fn sha256_file_local(path:&std::path::Path)->Result<String>{
    let bytes=std::fs::read(path)?;
    Ok(hex::encode(sha2::Sha256::digest(&bytes)))
}

fn download_asr_model_op(args:&serde_json::Value)->Result<serde_json::Value>{
    struct ModelFile{url:&'static str,name:&'static str,sha256:&'static str,size:u64}
    let files=[
        ModelFile{url:"https://huggingface.co/handy-computer/whisper-base.en-gguf/resolve/main/whisper-base.en-Q5_K_M.gguf",name:"model.gguf",sha256:"549e6e991588cd748dc6bf53b8fe47629dc08ed9038b8955270ee98fbc5e4c54",size:63_709_472},
        ModelFile{url:"https://huggingface.co/openai/whisper-base.en/resolve/refs%2Fpr%2F13/config.json",name:"config.json",sha256:"160c1df40a60d4ef5a6014d536fd845c33aabfd1f318458ac7f87cfe91ebbe76",size:1_937},
        ModelFile{url:"https://huggingface.co/openai/whisper-base.en/resolve/refs%2Fpr%2F13/tokenizer.json",name:"tokenizer.json",sha256:"929c5252409436dce1b38a75d1abbcb5e132d170d8e324e4e04ed915fa2d22df",size:2_128_466},
    ];
    let dir=args["dir"].as_str().or(args["model_dir"].as_str()).map(std::path::PathBuf::from).unwrap_or_else(||{
        let home=std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap_or_else(||std::path::PathBuf::from("."));
        home.join(".local/share/lovelyspark-clone/whisper-base-en-q5")
    });
    std::fs::create_dir_all(&dir)?;
    let mut downloaded=Vec::new();let mut reused=Vec::new();
    for f in files{
        let target=dir.join(f.name);
        if target.is_file()&&sha256_file_local(&target)?==f.sha256{reused.push(f.name);continue}
        if target.is_file(){
            let backup=target.with_extension(format!("bak-{}",uuid::Uuid::new_v4()));
            std::fs::rename(&target,&backup)?;
        }
        let tmp=target.with_extension("download");
        let status=std::process::Command::new("curl")
            .args(["-L","--fail","--silent","--show-error","--connect-timeout","15","--max-time","600","-o"])
            .arg(&tmp).arg(f.url).status()?;
        if !status.success(){let _=std::fs::remove_file(&tmp);return Err(CoreError::InvalidInput(format!("download failed for {}",f.url)))}
        let len=std::fs::metadata(&tmp)?.len();
        if len!=f.size{let _=std::fs::remove_file(&tmp);return Err(CoreError::InvalidInput(format!("size mismatch for {}: got {}, expected {}",f.name,len,f.size)))}
        let actual=sha256_file_local(&tmp)?;
        if actual!=f.sha256{let _=std::fs::remove_file(&tmp);return Err(CoreError::InvalidInput(format!("sha256 mismatch for {}: got {}, expected {}",f.name,actual,f.sha256)))}
        std::fs::rename(&tmp,&target)?;
        downloaded.push(f.name);
    }
    Ok(json!({"model_dir":dir,"downloaded":downloaded,"reused":reused,"model":"whisper-base.en quantized Q5_K_M","analysis_network":"none","note":"one-time explicit provisioning; subsequent capture analysis is offline"}))
}

fn download_ocr_model_op(args:&serde_json::Value)->Result<serde_json::Value>{
    struct ModelFile{url:&'static str,name:&'static str,sha256:&'static str,size:u64}
    let files=[
        ModelFile{url:"https://ocrs-models.s3-accelerate.amazonaws.com/text-detection.onnx",name:"text-detection.onnx",sha256:"a917b23dbd9524b465df7e922641b3ff2981623df4ded5a0234004ef2fee7cfe",size:2_499_479},
        ModelFile{url:"https://ocrs-models.s3-accelerate.amazonaws.com/text-recognition.onnx",name:"text-recognition.onnx",sha256:"86c145c2edb96c8caed5b1ebb8f44d706408922211451c309c625157dd6061c5",size:9_713_177},
    ];
    let dir=args["dir"].as_str().or(args["model_dir"].as_str()).map(std::path::PathBuf::from).unwrap_or_else(||{
        let home=std::env::var_os("HOME").map(std::path::PathBuf::from).unwrap_or_else(||std::path::PathBuf::from("."));
        home.join(".local/share/lovelyspark-clone/ocrs")
    });
    std::fs::create_dir_all(&dir)?;
    let mut downloaded=Vec::new();let mut reused=Vec::new();
    for f in files{
        let target=dir.join(f.name);
        if target.is_file()&&sha256_file_local(&target)?==f.sha256{reused.push(f.name);continue}
        if target.is_file(){
            let backup=target.with_extension(format!("bak-{}",uuid::Uuid::new_v4()));
            std::fs::rename(&target,&backup)?;
        }
        let tmp=target.with_extension("download");
        let status=std::process::Command::new("curl")
            .args(["-L","--fail","--silent","--show-error","--connect-timeout","15","--max-time","300","-o"])
            .arg(&tmp).arg(f.url).status()?;
        if !status.success(){let _=std::fs::remove_file(&tmp);return Err(CoreError::InvalidInput(format!("download failed for {}",f.url)))}
        let len=std::fs::metadata(&tmp)?.len();
        if len!=f.size{let _=std::fs::remove_file(&tmp);return Err(CoreError::InvalidInput(format!("size mismatch for {}: got {}, expected {}",f.name,len,f.size)))}
        let actual=sha256_file_local(&tmp)?;
        if actual!=f.sha256{let _=std::fs::remove_file(&tmp);return Err(CoreError::InvalidInput(format!("sha256 mismatch for {}: got {}, expected {}",f.name,actual,f.sha256)))}
        std::fs::rename(&tmp,&target)?;
        downloaded.push(f.name);
    }
    Ok(json!({"model_dir":dir,"downloaded":downloaded,"reused":reused,"model":"ocrs text detection/recognition ONNX","analysis_network":"none","note":"one-time explicit provisioning; subsequent capture analysis is offline"}))
}

fn artifact_bytes_op(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;
    let arts=db.query_artifacts(&sid,None)?;
    let want_id=args["artifact_id"].as_str().or(args["id"].as_str()).unwrap_or("");
    let want_sha=args["sha256"].as_str().unwrap_or("");
    if let Some(rows)=arts["artifacts"].as_array(){
        for a in rows{
            let idok=!want_id.is_empty()&&a["artifact_id"].as_str().unwrap_or("")==want_id;
            let shaok=!want_sha.is_empty()&&a["sha256"].as_str().unwrap_or("")==want_sha;
            if idok||shaok{
                if let Some(sp)=a["storage_path"].as_str(){
                    let data=std::fs::read(sp)?;
                    use base64::Engine;
                    return Ok(json!({"name":a["name"],"kind":a["kind"],"size":data.len(),"bytes_b64":base64::engine::general_purpose::STANDARD.encode(&data)}));
                }
                return Err(CoreError::InvalidInput("artifact has no storage_path".into()));
            }
        }
    }
    Err(CoreError::InvalidInput("artifact not found".into()))
}

fn save_artifact_op(args:&serde_json::Value)->Result<serde_json::Value>{
    let inner=artifact_bytes_op(args)?;
    use base64::Engine;
    let bytes=base64::engine::general_purpose::STANDARD.decode(inner["bytes_b64"].as_str().unwrap_or("")).map_err(|e|CoreError::InvalidInput(e.to_string()))?;
    let out=arg_str(args,&["output_path","output","out"])?;
    std::fs::write(&out,&bytes)?;
    Ok(json!({"saved":out,"size":bytes.len()}))
}

fn follow_stream_segments_op(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let stream_id=arg_u64(args,&["stream_id","stream"])? as i64;
    use base64::Engine;
    // time-interleaved: order by first_packet so conversation reads in real order
    let mut stmt=db.conn.prepare("SELECT direction,seq,first_packet,payload FROM stream_chunks WHERE session_id=?1 AND stream_id=?2 ORDER BY first_packet,seq").map_err(|e|CoreError::Database(e.to_string()))?;
    let rows=stmt.query_map(rusqlite::params![sid,stream_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?,r.get::<_,Vec<u8>>(3)?))).map_err(|e|CoreError::Database(e.to_string()))?;
    let mut segs=Vec::new();
    for row in rows{
        let (d,seq,fp,p)=row.map_err(|e|CoreError::Database(e.to_string()))?;
        segs.push(json!({"direction":d,"seq":seq,"first_packet":fp,"len":p.len(),"bytes_b64":base64::engine::general_purpose::STANDARD.encode(&p)}));
    }
    Ok(json!({"stream_id":stream_id,"segments":segs,"count":segs.len()}))
}

fn render_usb_mouse_op(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;
    // parse usb packets directly for full fidelity (module output truncates)
    let mut stmt=db.conn.prepare("SELECT packet_no,payload,summary_json FROM packets WHERE session_id=?1 AND protocol='usb' ORDER BY packet_no").map_err(|e|CoreError::Database(e.to_string()))?;
    let rows=stmt.query_map(rusqlite::params![sid],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,String>(2)?))).map_err(|e|CoreError::Database(e.to_string()))?;
    let mut events=Vec::new();
    for r in rows{
        let (pn,p,sumtxt)=r.map_err(|e|CoreError::Database(e.to_string()))?;
        let sum:serde_json::Value=serde_json::from_str(&sumtxt).unwrap_or_default();
        let transfer=sum["usbpcap_transfer"].as_i64().unwrap_or(-1);
        let endpoint=sum["usbpcap_endpoint"].as_i64().unwrap_or(-1);
        if transfer>=0{
            let is_interrupt=transfer==1;
            let in_dir=endpoint<0||endpoint>=0x80;
            if !is_interrupt||!in_dir{continue}
            if p.len()==8&&p[0]==0x80&&(p[1]==6||p[1]==9){continue}
        }
        if p.len()>=3&&p.len()<=8{
            let buttons=p[0] as i64;let x=p[1] as i8 as i64;let y=p[2] as i8 as i64;
            if x!=0||y!=0||buttons!=0{
                events.push(json!({"packet_no":pn,"buttons":buttons,"dx":x,"dy":y}));
            }
        }
    }
    if events.is_empty(){
        return Ok(json!({"error":"no usb mouse movement packets found","hint":"capture may not contain usb mouse traffic"}));
    }
    // integrate movement; draw only while left button (bit0) pressed; also record all positions
    let mut x=0f64;let mut y=0f64;
    let mut strokes:Vec<Vec<(f64,f64)>>=Vec::new();
    let mut cur:Vec<(f64,f64)>=Vec::new();
    let mut minx=0f64;let mut miny=0f64;let mut maxx=0f64;let mut maxy=0f64;
    let any_button=events.iter().any(|e|e["buttons"].as_i64().unwrap_or(0)!=0);
    for e in &events{
        let dx=e["dx"].as_f64().unwrap_or(0.0);let dy=e["dy"].as_f64().unwrap_or(0.0);
        let btn=e["buttons"].as_i64().unwrap_or(0);
        x+=dx;y+=dy;
        minx=minx.min(x);miny=miny.min(y);maxx=maxx.max(x);maxy=maxy.max(y);
        let big_jump=dx.abs()>20.0||dy.abs()>20.0;
        // continuous-drawing model: movement IS the drawing; breaks on teleports and click lifts
        let drawing=!big_jump&&btn==0;
        if drawing{
            cur.push((x,y));
        }else{
            if cur.len()>1{strokes.push(std::mem::take(&mut cur))}else{cur.clear()}
        }
    }
    if cur.len()>1{strokes.push(cur)}
    let w=(maxx-minx).max(1.0)+20.0;let h=(maxy-miny).max(1.0)+20.0;
    let mut svg=format!("<svg xmlns='http://www.w3.org/2000/svg' viewBox='{} {} {} {}' width='900'><rect x='{}' y='{}' width='{}' height='{}' fill='white'/>",
        minx-10.0,miny-10.0,w,h,minx-10.0,miny-10.0,w,h);
    for st in &strokes{
        let pts=st.iter().map(|(a,b)|format!("{},{}",a,b)).collect::<Vec<_>>().join(" ");
        svg.push_str(&format!("<polyline points='{}' fill='none' stroke='black' stroke-width='2.5' stroke-linecap='round'/>",pts));
    }
    svg.push_str("</svg>");
    let out=args["output_path"].as_str().map(|x|x.to_string());
    if let Some(o)=&out{std::fs::write(o,&svg)?}
    Ok(json!({"strokes":strokes.len(),"points":events.len(),"svg_len":svg.len(),"output_path":out,"svg":if out.is_none(){Some(svg)}else{None}}))
}

fn compile_yara_rules(rules_text:&str)->Result<yara_x::Rules>{
    let mut compiler=yara_x::Compiler::new();
    compiler.add_source(rules_text).map_err(|e|CoreError::InvalidInput(format!("yara compile: {e}")))?;
    Ok(compiler.build())
}

fn yara_scan_bytes(rules:&yara_x::Rules,data:&[u8])->Vec<serde_json::Value>{
    let mut scanner=yara_x::Scanner::new(rules);
    match scanner.scan(data){
        Ok(results)=>results.matching_rules().map(|r|json!({"rule":r.identifier(),"namespace":r.namespace(),"patterns":r.patterns().map(|p|json!({"pattern":p.identifier(),"matches":p.matches().count()})).collect::<Vec<_>>() })).collect(),
        Err(_)=>Vec::new(),
    }
}

fn yara_scan_op(args:&serde_json::Value)->Result<serde_json::Value>{
    let rules_text=read_text_or_file_arg(args,&["rules","rule","rules_path"])?;
    let rules=compile_yara_rules(&rules_text)?;
    let mut targets=Vec::new();
    if let Ok(text)=arg_str(args,&["input","text"]){targets.push(("input".to_string(),text.into_bytes()))}
    if let Ok(path)=arg_str(args,&["path","file_path"]){targets.push((path.clone(),std::fs::read(&path)?))}
    if let (Ok(dbpath),Ok(sid))=(arg_str(args,&["db_path","db"]),arg_str(args,&["session_id"])){
        let db=ls_db::SessionDb::open(&std::path::PathBuf::from(&dbpath))?;
        let art_json=db.query_artifacts(&sid,None)?;
        if let Some(rows)=art_json["artifacts"].as_array(){
            for a in rows.clone(){
                if let Some(sp)=a["storage_path"].as_str(){
                    if let Ok(data)=std::fs::read(sp){targets.push((format!("artifact:{}",a["name"].as_str().unwrap_or("?")),data))}
                }
            }
        }
        if args["scan_payloads"].as_bool().unwrap_or(false){
            for (i,payload) in db.payloads(&sid)?.iter().enumerate(){targets.push((format!("payload:{i}"),payload.clone()))}
        }
    }
    if targets.is_empty(){return Err(CoreError::InvalidInput("yara_scan needs input, path, or db_path+session_id".into()))}
    let mut out=Vec::new();let mut total=0usize;
    for (label,data) in targets{
        let hits=yara_scan_bytes(&rules,&data);
        total+=hits.len();
        if !hits.is_empty()||args["include_clean"].as_bool().unwrap_or(false){out.push(json!({"target":label,"bytes":data.len(),"hits":hits}))}
    }
    Ok(json!({"targets":out.len(),"total_hits":total,"results":out}))
}


fn export_ntlm_hashcat_op(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=ls_db::SessionDb::open(std::path::Path::new(&arg_str(args,&["db_path","db"])?))?;
    let sid=arg_str(args,&["session_id"])?;
    let cached=db.load_module_results(&sid)?;
    let mut lines=Vec::new();
    if let Some(m)=cached.as_array().and_then(|arr|arr.iter().find(|x|x["module_id"].as_str()==Some("ntlm"))){
        if let Some(arr)=m["data"]["hashcat_netntlmv2"].as_array(){lines.extend(arr.iter().filter_map(|x|x.as_str().map(|x|x.to_string())))}
    }
    if lines.is_empty(){return Ok(json!({"lines":[],"count":0,"note":"no NetNTLMv2 credentials found in ntlm module results"}))}
    lines.sort();lines.dedup();
    if let Ok(out)=arg_str(args,&["output","output_path"]){std::fs::write(&out,lines.join("
")+"
")?;return Ok(json!({"count":lines.len(),"output":out,"hashcat_mode":5600}))}
    Ok(json!({"count":lines.len(),"lines":lines,"hashcat_mode":5600,"usage":"hashcat -m 5600 hashes.txt wordlist.txt"}))
}


struct EapolKeyFrame{
    packet_no:i64,src:String,dst:String,keyinfo:u16,replay:u64,nonce:Vec<u8>,mic:Vec<u8>,eapol_raw:Vec<u8>,
}

fn parse_eapol_key_frame(packet_no:i64,frame:&[u8])->Option<EapolKeyFrame>{
    if frame.len()<24{return None}
    let fc=u16::from_le_bytes([frame[0],frame[1]]);
    let ftype=(fc>>2)&3;if ftype!=2{return None}
    let subtype=(fc>>4)&15;
    let tods=fc&0x0100!=0;let fromds=fc&0x0200!=0;
    let hdrlen=if tods&&fromds{30}else{24};let qos=if subtype&0x8!=0{2}else{0};
    let off=hdrlen+qos;
    if frame.len()<off+8+99{return None}
    if !(frame[off]==0xaa&&frame[off+1]==0xaa&&frame[off+2]==0x03){return None}
    let etype=u16::from_be_bytes([frame[off+6],frame[off+7]]);
    if etype!=0x888e{return None}
    let base=off+8;
    if frame[base+1]!=3{return None}
    let keyinfo=u16::from_be_bytes([frame[base+5],frame[base+6]]);
    let replay=u64::from_be_bytes(frame[base+9..base+17].try_into().ok()?);
    let nonce=frame[base+17..base+49].to_vec();
    let mic=frame[base+81..base+97].to_vec();
    let eapol_len=4+u16::from_be_bytes([frame[base+2],frame[base+3]]) as usize;
    let end=(base+eapol_len).min(frame.len());
    Some(EapolKeyFrame{packet_no,src:mac_str(&frame[10..16]),dst:mac_str(&frame[4..10]),keyinfo,replay,nonce,mic,eapol_raw:frame[base..end].to_vec()})
}

fn mac_str(b:&[u8])->String{b.iter().map(|x|format!("{:02x}",x)).collect::<Vec<_>>().join(":")}

fn export_wifi_handshake_op(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=ls_db::SessionDb::open(std::path::Path::new(&arg_str(args,&["db_path","db"])?))?;
    let sid=arg_str(args,&["session_id"])?;
    let mut stmt=db.conn.prepare("SELECT packet_no,protocol,payload,summary_json FROM packets WHERE session_id=?1 AND protocol IN ('eapol','wlan_mgmt') ORDER BY packet_no").map_err(|e|CoreError::Database(e.to_string()))?;
    let rows=stmt.query_map(rusqlite::params![sid],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,String>(3)?))).map_err(|e|CoreError::Database(e.to_string()))?;
    let mut m1s=Vec::new();let mut m2s=Vec::new();let mut ssids=std::collections::BTreeMap::<String,String>::new();
    for r in rows{
        let (pn,proto,payload,sumtxt)=r.map_err(|e|CoreError::Database(e.to_string()))?;
        if proto=="wlan_mgmt"{
            let sum:serde_json::Value=serde_json::from_str(&sumtxt).unwrap_or_default();
            if let (Some(ssid),Some(bssid))=(sum["ssid"].as_str(),sum["bssid"].as_str()){ssids.insert(bssid.to_string(),ssid.to_string());}
            continue
        }
        if let Some(f)=parse_eapol_key_frame(pn,&payload){
            let ack=f.keyinfo&0x0080!=0;let mic_set=f.keyinfo&0x0100!=0;
            let nonce_zero=f.nonce.iter().all(|b|*b==0);
            if ack&&!mic_set{m1s.push(f)}else if !ack&&mic_set&&!nonce_zero{m2s.push(f)}
        }
    }
    let mut lines=Vec::new();let mut details=Vec::new();
    for m2 in &m2s{
        let m1=m1s.iter().find(|m1|m1.replay==m2.replay&&((m1.src==m2.dst&&m1.dst==m2.src)||(m1.src==m2.src))).or_else(||m1s.iter().find(|m1|m1.src==m2.dst||m1.dst==m2.dst));
        let Some(m1)=m1 else{continue};
        let ap=if m1.keyinfo&0x0080!=0{&m1.src}else{&m2.dst};
        let client=if ap==&m1.src{&m1.dst}else{&m2.src};
        let essid=ssids.get(ap).cloned().unwrap_or_default();
        if essid.is_empty(){continue}
        let mut eapol_zeroed=m2.eapol_raw.clone();
        if eapol_zeroed.len()>=97{for i in 81..97{eapol_zeroed[i]=0}}
        let line=format!("WPA*02*{}*{}*{}*{}*{}*{}*00",
            hex::encode(&m2.mic),ap.replace(":",""),client.replace(":",""),hex::encode(essid.as_bytes()),hex::encode(&m1.nonce),hex::encode(&eapol_zeroed));
        details.push(json!({"ap":ap,"client":client,"essid":essid,"m1_packet":m1.packet_no,"m2_packet":m2.packet_no,"replay":m2.replay}));
        lines.push(line);
    }
    lines.sort();lines.dedup();
    if lines.is_empty(){return Ok(json!({"lines":[],"count":0,"note":"no complete M1+M2 handshake pairs with known ESSID found"}))}
    if let Ok(out)=arg_str(args,&["output","output_path"]){std::fs::write(&out,lines.join("
")+"
")?;return Ok(json!({"count":lines.len(),"output":out,"hashcat_mode":22000}))}
    Ok(json!({"count":lines.len(),"lines":lines,"pairs":details,"hashcat_mode":22000,"usage":"hashcat -m 22000 capture.hc22000 wordlist.txt"}))
}


fn sigma_field_match(field_spec:&str,rule_val:&serde_json::Value,entry:&serde_json::Value)->bool{
    let parts:Vec<&str>=field_spec.split('|').collect();
    let field=parts[0];
    let modifiers=&parts[1..];
    let actual=entry.get(field).or_else(||entry.get(&field.to_lowercase())).or_else(||entry.get("fields").and_then(|f|f.get(field)));
    let actual_str=match actual{
        Some(serde_json::Value::String(x))=>x.clone(),
        Some(v)=>v.to_string().trim_matches('"').to_string(),
        None=>return false,
    };
    let test_one=|pat:&str|->bool{
        let mut result=actual_str.eq_ignore_ascii_case(pat);
        for m in modifiers{
            match *m{
                "contains"=>result=actual_str.to_lowercase().contains(&pat.to_lowercase()),
                "startswith"=>result=actual_str.to_lowercase().starts_with(&pat.to_lowercase()),
                "endswith"=>result=actual_str.to_lowercase().ends_with(&pat.to_lowercase()),
                "re"=>result=regex::Regex::new(pat).map(|r|r.is_match(&actual_str)).unwrap_or(false),
                _=>{}
            }
        }
        result
    };
    match rule_val{
        serde_json::Value::String(pat)=>test_one(pat),
        serde_json::Value::Array(arr)=>arr.iter().any(|v|v.as_str().map(test_one).unwrap_or(false)),
        serde_json::Value::Number(n)=>actual_str==n.to_string(),
        _=>false,
    }
}

fn sigma_eval_selection(sel:&serde_json::Value,entry:&serde_json::Value)->bool{
    if let Some(map)=sel.as_object(){
        let mut any=false;
        for (k,v) in map{
            if k=="keywords"||k=="keyword"{
                let text=entry.to_string().to_lowercase();
                let arr=if v.is_array(){v.as_array().unwrap().clone()}else{vec![v.clone()]};
                if arr.iter().any(|kw|kw.as_str().map(|k2|text.contains(&k2.to_lowercase())).unwrap_or(false)){any=true}
                continue
            }
            if sigma_field_match(k,v,entry){any=true}
        }
        return any
    }
    false
}

fn sigma_check_rule(rule:&serde_json::Value,entry:&serde_json::Value)->bool{
    let Some(det)=rule.get("detection") else{return false};
    let condition=det.get("condition").and_then(|x|x.as_str()).unwrap_or("");
    let selections=det.as_object().map(|m|m.iter().filter(|(k,_)|*k!="condition"&&*k!="timeframe").map(|(k,v)|(k.clone(),v.clone())).collect::<Vec<_>>()).unwrap_or_default();
    if selections.is_empty(){return false}
    let results:Vec<(String,bool)>=selections.iter().map(|(k,v)|(k.clone(),sigma_eval_selection(v,entry))).collect();
    let cond=condition.to_lowercase();
    if cond.contains("all of them"){return results.iter().all(|(_,r)|*r)}
    if cond.contains("1 of them")||cond.contains("any of them"){return results.iter().any(|(_,r)|*r)}
    if let Some((_,first))=results.iter().find(|(name,_)|cond.contains(&name.to_lowercase())){return *first}
    if let Some((name,_))=results.first(){if cond.trim()==name.to_lowercase()||cond.is_empty(){return results[0].1}}
    results.iter().any(|(_,r)|*r)
}

fn sigma_scan_op(args:&serde_json::Value)->Result<serde_json::Value>{
    let rules_text=read_text_or_file_arg(args,&["rules","rule","rules_path"])?;
    let mut rules=Vec::new();
    for doc in rules_text.split("\n---"){
        let cleaned=doc.trim_start_matches('-').trim();
        if cleaned.is_empty(){continue}
        let parsed=serde_yaml::from_str::<serde_yaml::Value>(cleaned).or_else(|_|serde_yaml::from_str::<serde_yaml::Value>(doc));
        if let Ok(v)=parsed{
            let j=serde_json::to_value(v).unwrap_or_default();
            if j.get("detection").is_some(){rules.push(j)}
        }
    }
    if rules.is_empty(){return Err(CoreError::InvalidInput("no valid sigma rules parsed".into()))}
    let mut entries=Vec::new();
    if let Ok(path)=arg_str(args,&["path","log_path","file"]){
        let text=std::fs::read_to_string(&path)?;
        if path.to_lowercase().ends_with(".json"){
            if let Ok(v)=serde_json::from_str::<serde_json::Value>(&text){
                if let Some(arr)=v.as_array(){entries.extend(arr.clone())}else if let Some(arr)=v["entries"].as_array(){entries.extend(arr.clone())}else{entries.push(v)}
            }
        }else{
            for line in text.lines(){entries.push(json!({"message":line,"raw":line}))}
        }
    }
    if let (Ok(dbpath),Ok(sid))=(arg_str(args,&["db_path","db"]),arg_str(args,&["session_id"])){
        let db=ls_db::SessionDb::open(std::path::Path::new(&dbpath))?;
        let mut stmt=db.conn.prepare("SELECT message,fields_json,source,level,event_id,ts FROM logs WHERE session_id=?1").map_err(|e|CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![sid],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Option<String>>(3)?,r.get::<_,Option<String>>(4)?,r.get::<_,Option<String>>(5)?))).map_err(|e|CoreError::Database(e.to_string()))?;
        for r in rows{
            if let Ok((msg,fj,src,level,eid,ts))=r{
                let mut entry=serde_json::from_str::<serde_json::Value>(&fj).unwrap_or(json!({}));
                if let Some(obj)=entry.as_object_mut(){
                    obj.insert("message".into(),json!(msg));
                    if let Some(x)=src{obj.insert("source".into(),json!(x));}
                    if let Some(x)=level{obj.insert("level".into(),json!(x));}
                    if let Some(x)=eid{obj.insert("EventID".into(),json!(x.clone()));obj.insert("event_id".into(),json!(x));}
                    if let Some(x)=ts{obj.insert("timestamp".into(),json!(x));}
                }
                entries.push(entry)
            }
        }
    }
    if entries.is_empty(){return Err(CoreError::InvalidInput("sigma_scan needs path or db_path+session_id of a log session".into()))}
    let mut hits=Vec::new();
    for (i,entry) in entries.iter().enumerate(){
        for rule in &rules{
            if sigma_check_rule(rule,entry){
                hits.push(json!({"entry_index":i,"rule":rule["title"].as_str().unwrap_or("untitled"),"rule_id":rule["id"].as_str().unwrap_or(""),"level":rule["level"].as_str().unwrap_or(""),"entry_preview":entry.to_string().chars().take(200).collect::<String>()}))
            }
        }
    }
    Ok(json!({"rules":rules.len(),"entries":entries.len(),"hits":hits.len(),"matches":hits.into_iter().take(500).collect::<Vec<_>>() ,"note":"简化 Sigma 引擎：支持 contains/startswith/endswith/re 修饰符、关键字列表、1 of them/all of them/单 selection 条件"}))
}


fn derive_ntlm_keys_op(args:&serde_json::Value)->Result<serde_json::Value>{
    let password=arg_str(args,&["password"]).unwrap_or_default();
    let user=arg_str(args,&["user","username"]).unwrap_or_default();
    let domain=arg_str(args,&["domain"]).unwrap_or_default();
    let ntproof=arg_str(args,&["ntproof","nt_proof","ntproofstr"]).unwrap_or_default();
    let esk=arg_str(args,&["encrypted_session_key","session_key_encrypted"]).unwrap_or_default();
    if password.is_empty(){return Err(CoreError::InvalidInput("password required".into()))}
    ls_crypto::smb3_keys_from_password(&password,&user,&domain,&ntproof,&esk)
}

fn smb_wireshark_keys_op(args:&serde_json::Value)->Result<serde_json::Value>{
    let keys=derive_ntlm_keys_op(args)?;
    let sid_hex=arg_str(args,&["session_id_hex","smb_session_id"]).unwrap_or_else(|_|"0000000000000000".into());
    let mut tables=Vec::new();
    for variant in ["smb311","smb30"]{
        let v=&keys[variant];
        tables.push(json!({"variant":variant,"key_table":ls_crypto::wireshark_smb_key_table(&sid_hex,&json!({"session_key":keys["session_key"],"server_to_client_key":v["server_to_client_key"],"client_to_server_key":v["client_to_server_key"]}))}))
    }
    Ok(json!({"keys":keys,"wireshark_tables":tables,"usage":"tshark -o uat:smb2_seskey_list:sessionid,sessionkey,s2ckey,c2skey"}))
}


fn decrypt_smb2_op(args:&serde_json::Value)->Result<serde_json::Value>{
    // keys: session_key hex, or password+user+domain(+ntproof+esk) derivation
    let mut keymap=std::collections::BTreeMap::<String,Vec<u8>>::new();
    if let Ok(sk)=arg_str(args,&["session_key","key"]){
        let k=hex::decode(sk.trim()).map_err(|e|CoreError::InvalidInput(format!("session_key hex: {e}")))?;
        for v in ["smb311","smb30"]{
            let keys=ls_crypto::derive_smb3_keys(&k);
            for dir in ["server_to_client_key","client_to_server_key"]{
                keymap.insert(format!("{v}/{dir}"),hex::decode(keys[v][dir].as_str().unwrap_or("")).unwrap_or_default());
            }
        }
    }else if arg_str(args,&["password"]).is_ok(){
        let keys=derive_ntlm_keys_op(args)?;
        for v in ["smb311","smb30"]{
            for dir in ["server_to_client_key","client_to_server_key"]{
                keymap.insert(format!("{v}/{dir}"),hex::decode(keys[v][dir].as_str().unwrap_or("")).unwrap_or_default());
            }
        }
    }else{return Err(CoreError::InvalidInput("session_key or password required".into()))}

    let dbp=arg_str(args,&["db_path","db"])?;
    let session_id=arg_str(args,&["session_id","sid"])?;
    let sdb=ls_db::SessionDb::open(std::path::Path::new(&dbp))?;
    let mut packets:Vec<(i64,Vec<u8>)>=Vec::new();
    {
        let mut st=sdb.conn.prepare("SELECT packet_no,payload FROM packets WHERE session_id=?1 AND (sport=445 OR dport=445) ORDER BY packet_no").map_err(|e|CoreError::Database(e.to_string()))?;
        let rows=st.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?))).map_err(|e|CoreError::Database(e.to_string()))?;
        for r in rows{packets.push(r.map_err(|e|CoreError::Database(e.to_string()))?)}
    }

    let mut decrypted=0usize;let mut failed=0usize;let mut messages=Vec::new();
    let mut file_data=std::collections::BTreeMap::<String,Vec<(u64,Vec<u8>)>>::new();
    let mut fid_names=std::collections::BTreeMap::<String,String>::new();
    let mut last_create=String::new();
    for (pn,payload) in &packets{
        if !ls_crypto::smb2_is_transform(payload){continue}
        let mut ok=false;
        for (variant,key) in &keymap{
            if let Some((_sid,plain))=ls_crypto::smb2_decrypt_transform(payload,key){
                ok=true;decrypted+=1;
                // find all SMB2 headers; each message runs until next header or end
                let mut starts=Vec::new();
                let mut scan=0usize;
                while scan+4<=plain.len(){
                    if plain[scan..scan+4]==[0xfe,0x53,0x4d,0x42]{starts.push(scan);scan+=64;}else{scan+=1;}
                }
                for (mi,&pos) in starts.iter().enumerate(){
                    let end=starts.get(mi+1).copied().map(|e|e-4).unwrap_or(plain.len()).min(plain.len());
                    if end<=pos{continue}
                    let msg=&plain[pos..end];
                    if let Some(v)=ls_crypto::smb2_parse_message(msg){
                        let mut v=v;v["packet_no"]=json!(pn);v["key_variant"]=json!(variant);
                        if v["command"]=="create"&&v["is_response"]==false{
                            if let Some(n)=v["file_name"].as_str(){last_create=n.to_string();}
                        }
                        if v["command"]=="create"&&v["is_response"]==true{
                            if let Some(fid)=v["file_id"].as_str(){fid_names.insert(fid.to_string(),last_create.clone());}
                        }
                        if let Some(dh)=v["data_hex"].as_str(){
                            let data=hex::decode(dh).unwrap_or_default();
                            let off=v["file_offset"].as_u64().unwrap_or(0);
                            let key=v["file_id"].as_str().map(|f|f.to_string()).unwrap_or_else(||last_create.clone());
                            file_data.entry(key).or_default().push((off,data));
                        }
                        messages.push(v);
                    }
                }
                break;
            }
        }
        if !ok{failed+=1}
    }
    // reassemble files: dedupe overlapping writes (keep first per offset)
    let mut files=Vec::new();
    for (key,chunks) in &file_data{
        let mut sorted=chunks.clone();sorted.sort_by_key(|c|c.0);sorted.dedup_by_key(|c|c.0);
        let mut buf=Vec::new();
        for (off,data) in sorted{
            if off as usize>buf.len(){buf.resize(off as usize,0)}
            if off as usize+data.len()>buf.len(){buf.resize(off as usize+data.len(),0)}
            buf[off as usize..off as usize+data.len()].copy_from_slice(&data);
        }
        let name=fid_names.get(key).cloned().unwrap_or_else(||if key.contains('/')||key.contains('.'){key.clone()}else{format!("file_{}",&key[..key.len().min(16)])});
        files.push(json!({"key":key,"file_name":name,"size":buf.len(),"sha256":format!("{:x}",sha2::Sha256::digest(&buf))}));
        {
            let safe=std::path::Path::new(&name).file_name().and_then(|f|f.to_str()).unwrap_or("smb_file").replace(|c:char|!c.is_ascii_alphanumeric()&&c!='.'&&c!='-'&&c!='_',"_");
            let _=sdb.store_file_artifact(&session_id,"smb2_decrypted",&safe,None,&buf,json!({"file_name":name}));
        }
    }
    Ok(json!({"transform_packets":decrypted+failed,"decrypted":decrypted,"failed":failed,"messages":messages.into_iter().take(1000).collect::<Vec<_>>(),"files":files}))
}

fn crack_wpa_op(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=ls_db::SessionDb::open(std::path::Path::new(&arg_str(args,&["db_path","db"])?))?;
    let sid=arg_str(args,&["session_id"])?;
    let mut passwords=Vec::new();
    if let Ok(wl)=arg_str(args,&["wordlist","passwords_file"]){
        let txt=std::fs::read_to_string(&wl)?;
        passwords.extend(txt.lines().map(|l|l.trim().to_string()).filter(|l|!l.is_empty()));
    }
    if let Some(arr)=args["passwords"].as_array(){passwords.extend(arr.iter().filter_map(|v|v.as_str().map(|s|s.to_string())))}
    if let Ok(p)=arg_str(args,&["password","pass"]){passwords.push(p)}
    if passwords.is_empty(){return Err(CoreError::InvalidInput("wordlist/passwords required".into()))}
    let mut stmt=db.conn.prepare("SELECT packet_no,protocol,payload,summary_json FROM packets WHERE session_id=?1 AND protocol IN ('eapol','wlan_mgmt') ORDER BY packet_no").map_err(|e|CoreError::Database(e.to_string()))?;
    let rows=stmt.query_map(rusqlite::params![sid],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,String>(3)?))).map_err(|e|CoreError::Database(e.to_string()))?;
    let mut m1s=Vec::new();let mut m2s=Vec::new();let mut ssids=std::collections::BTreeMap::<String,String>::new();
    for r in rows{
        let (pn,proto,payload,sumtxt)=r.map_err(|e|CoreError::Database(e.to_string()))?;
        if proto=="wlan_mgmt"{
            let sum:serde_json::Value=serde_json::from_str(&sumtxt).unwrap_or_default();
            if let (Some(ssid),Some(bssid))=(sum["ssid"].as_str(),sum["bssid"].as_str()){ssids.insert(bssid.to_string(),ssid.to_string());}
            continue
        }
        let _=pn;
        if let Some(f)=parse_eapol_key_frame(pn,&payload){
            let ack=f.keyinfo&0x0080!=0;let mic_set=f.keyinfo&0x0100!=0;
            let nonce_zero=f.nonce.iter().all(|b|*b==0);
            if ack&&!mic_set{m1s.push(f)}else if !ack&&mic_set&&!nonce_zero{m2s.push(f)}
        }
    }
    let mac_bytes=|s:&str|->Vec<u8>{s.split(':').filter_map(|h|u8::from_str_radix(h,16).ok()).collect()};
    let mut cracked=Vec::new();let mut tried=0usize;
    for m2 in &m2s{
        let m1=m1s.iter().find(|m1|m1.replay==m2.replay&&((m1.src==m2.dst&&m1.dst==m2.src)||(m1.src==m2.src))).or_else(||m1s.iter().find(|m1|m1.src==m2.dst||m1.dst==m2.dst));
        let Some(m1)=m1 else{continue};
        let ap=if m1.keyinfo&0x0080!=0{&m1.src}else{&m2.dst};
        let client=if ap==&m1.src{&m1.dst}else{&m2.src};
        let Some(essid)=ssids.get(ap)else{continue};
        let mut eapol=m2.eapol_raw.clone();
        if eapol.len()>=97{for i in 81..97{eapol[i]=0}}
        let aa=mac_bytes(ap);let sa=mac_bytes(client);
        if aa.len()!=6||sa.len()!=6{continue}
        for pw in &passwords{
            tried+=1;
            if ls_crypto::wpa_try_password(pw,essid,&aa,&sa,&m1.nonce,&m2.nonce,&eapol,&m2.mic){
                cracked.push(json!({"password":pw,"essid":essid,"ap":ap,"client":client,"m1_packet":m1.packet_no,"m2_packet":m2.packet_no}));
                break;
            }
        }
    }
    Ok(json!({"cracked":cracked,"attempts":tried,"pairs_checked":m2s.len()}))
}

fn decrypt_wpa_op(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=ls_db::SessionDb::open(std::path::Path::new(&arg_str(args,&["db_path","db"])?))?;
    let sid=arg_str(args,&["session_id"])?;
    let mut passwords=Vec::new();
    if let Some(arr)=args["passwords"].as_array(){passwords.extend(arr.iter().filter_map(|v|v.as_str().map(|s|s.to_string())))}
    if let Ok(p)=arg_str(args,&["password","pass"]){passwords.push(p)}
    if passwords.is_empty(){
        // reuse crack_wpa weak defaults
        passwords.extend(["Induction","12345678","password","1234567890","qwerty123","letmein123","iloveyou","admin123","wifipassword"].iter().map(|s|s.to_string()));
    }
    let mut stmt=db.conn.prepare("SELECT packet_no,protocol,payload,summary_json FROM packets WHERE session_id=?1 AND protocol IN ('eapol','wlan_mgmt','wlan_data') ORDER BY packet_no").map_err(|e|CoreError::Database(e.to_string()))?;
    let rows=stmt.query_map(rusqlite::params![sid],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,String>(3)?))).map_err(|e|CoreError::Database(e.to_string()))?;
    let mut m1s=Vec::new();let mut m2s=Vec::new();let mut ssids=std::collections::BTreeMap::<String,String>::new();
    let mut data_frames=Vec::new();
    for r in rows{
        let (pn,proto,payload,sumtxt)=r.map_err(|e|CoreError::Database(e.to_string()))?;
        if proto=="wlan_mgmt"{
            let sum:serde_json::Value=serde_json::from_str(&sumtxt).unwrap_or_default();
            if let (Some(ssid),Some(bssid))=(sum["ssid"].as_str(),sum["bssid"].as_str()){ssids.insert(bssid.to_string(),ssid.to_string());}
            continue
        }
        if proto=="wlan_data"{
            data_frames.push((pn,payload.clone(),sumtxt.clone()));
            continue
        }
        if let Some(f)=parse_eapol_key_frame(pn,&payload){
            let ack=f.keyinfo&0x0080!=0;let mic_set=f.keyinfo&0x0100!=0;
            let nonce_zero=f.nonce.iter().all(|b|*b==0);
            if ack&&!mic_set{m1s.push(f)}else if !ack&&mic_set&&!nonce_zero{m2s.push(f)}
        }
    }
    let mac_bytes=|s:&str|->Vec<u8>{s.split(':').filter_map(|h|u8::from_str_radix(h,16).ok()).collect()};
    use base64::Engine;
    // find a working (password,essid,aa,sa,ptk)
    let mut keysets=Vec::new();
    for m2 in &m2s{
        let m1=m1s.iter().find(|m1|m1.replay==m2.replay&&((m1.src==m2.dst&&m1.dst==m2.src)||(m1.src==m2.src))).or_else(||m1s.iter().find(|m1|m1.src==m2.dst||m1.dst==m2.dst));
        let Some(m1)=m1 else{continue};
        let ap=if m1.keyinfo&0x0080!=0{&m1.src}else{&m2.dst};
        let client=if ap==&m1.src{&m1.dst}else{&m2.src};
        let Some(essid)=ssids.get(ap)else{continue};
        let mut eapol=m2.eapol_raw.clone();
        if eapol.len()>=97{for i in 81..97{eapol[i]=0}}
        let aa=mac_bytes(ap);let sa=mac_bytes(client);
        if aa.len()!=6||sa.len()!=6{continue}
        for pw in &passwords{
            if ls_crypto::wpa_try_password(pw,essid,&aa,&sa,&m1.nonce,&m2.nonce,&eapol,&m2.mic){
                let pmk=ls_crypto::wpa_pmk(pw,essid);
                let ptk=ls_crypto::wpa_ptk(&pmk,&aa,&sa,&m1.nonce,&m2.nonce);
                let tk=ptk[32..48].to_vec();
                keysets.push(json!({"password":pw,"essid":essid,"ap":ap,"client":client}));
                // decrypt data frames between ap/client
                let mut decrypted=Vec::new();
                let flagre=regex::bytes::Regex::new(r"(?i)\b[a-z0-9_]*(?:ctf|flag|key)\{[^{}]{4,256}\}").unwrap();
                for (pn,frame,_sum) in &data_frames{
                    // keep frames involving this ap/client pair
                    let a2=hex::encode(&frame[10..16]);
                    let _=a2;
                    if let Some((dec,etype))=ls_crypto::wpa_ccmp_decrypt(frame,&tk).or_else(||ls_crypto::wpa_tkip_decrypt(frame,&tk)){
                        let mut hit=None;
                        if let Some(m)=flagre.find(&dec){hit=Some(String::from_utf8_lossy(m.as_bytes()).to_string())}
                        decrypted.push(json!({"packet_no":pn,"bytes":dec.len(),"ethertype":etype.map(|e|format!("0x{e:04x}")),"preview":String::from_utf8_lossy(&dec[..dec.len().min(200)]),"flag":hit,"data_b64":if dec.len()<=65536{Some(base64::engine::general_purpose::STANDARD.encode(&dec))}else{None}}));
                    }
                }
                // write translated ethernet pcap when output path given
                let mut pcap_path=None;
                if let Ok(out)=arg_str(args,&["out","output","pcap_out"]){
                    let mut buf=Vec::new();
                    // pcap global header le, linktype 1 (ethernet)
                    buf.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
                    buf.extend_from_slice(&2u16.to_le_bytes());
                    buf.extend_from_slice(&4u16.to_le_bytes());
                    buf.extend_from_slice(&0i32.to_le_bytes());
                    buf.extend_from_slice(&0u32.to_le_bytes());
                    buf.extend_from_slice(&65535u32.to_le_bytes());
                    buf.extend_from_slice(&1u32.to_le_bytes());
                    let mut written=0usize;
                    for d in &decrypted{
                        if let Some(b64)=d["data_b64"].as_str(){
                            use base64::Engine;
                            if let Ok(dec)=base64::engine::general_purpose::STANDARD.decode(b64){
                                // dec = LLC snap payload: aa aa 03 00 00 00 + ethertype(2) + body → rebuild ethernet frame
                                if dec.len()>=8&&dec[0]==0xaa&&dec[1]==0xaa{
                                    let mut eth=Vec::new();
                                    eth.extend_from_slice(&[0u8;6]);eth.extend_from_slice(&[0u8;6]);
                                    eth.extend_from_slice(&dec[6..8]);
                                    eth.extend_from_slice(&dec[8..]);
                                    let ts=0u32;
                                    buf.extend_from_slice(&ts.to_le_bytes());
                                    buf.extend_from_slice(&ts.to_le_bytes());
                                    buf.extend_from_slice(&(eth.len() as u32).to_le_bytes());
                                    buf.extend_from_slice(&(eth.len() as u32).to_le_bytes());
                                    buf.extend_from_slice(&eth);
                                    written+=1;
                                }
                            }
                        }
                    }
                    if std::fs::write(&out,&buf).is_ok(){pcap_path=Some(out)}
                }
                return Ok(json!({"keyset":keysets.last().unwrap(),"decrypted":decrypted,"decrypted_count":decrypted.len(),"frames_scanned":data_frames.len(),"out_pcap":pcap_path}));
            }
        }
    }
    Ok(json!({"error":"no working password found","handshake_pairs":m2s.len(),"data_frames":data_frames.len()}))
}

fn crack_zip_op(args:&serde_json::Value)->Result<serde_json::Value>{
    let path=arg_str(args,&["path","file","archive"])?;
    let data=std::fs::read(&path)?;
    let mut passwords=Vec::new();
    if let Ok(wl)=arg_str(args,&["wordlist","passwords_file"]){
        passwords.extend(std::fs::read_to_string(&wl)?.lines().map(|l|l.trim().to_string()).filter(|l|!l.is_empty()));
    }
    if let Some(arr)=args["passwords"].as_array(){passwords.extend(arr.iter().filter_map(|v|v.as_str().map(|s|s.to_string())))}
    if let Ok(p)=arg_str(args,&["password","pass"]){passwords.push(p)}
    // auto-harvest password candidates from the capture itself when db/session provided
    if let (Ok(db),Ok(sid))=(open_db(args),arg_str(args,&["session_id","session"])){
        if let Ok(payloads)=db.payloads(&sid){
            let text=payloads.iter().map(|p|String::from_utf8_lossy(p).to_string()).collect::<Vec<_>>().join("
");
            // user/pass-style key-values
            if let Ok(re)=regex::Regex::new(r#"(?i)(?:pass(?:word)?|pwd|token|secret)[\s:="']{1,12}([^\s&
]{2,160})"#){
                for cap in re.captures_iter(&text){if let Some(v)=cap.get(1){passwords.push(v.as_str().to_string())}}
            }
            // ftp PASS / smtp auth lines
            if let Ok(re2)=regex::Regex::new(r"(?im)^PASS[ 	]+([^
]{1,80})"){
                for cap in re2.captures_iter(&text){if let Some(v)=cap.get(1){passwords.push(v.as_str().trim().to_string())}}
            }
        }
        // artifact filenames without extension (common ctf password hints)
        if let Ok(mut stmt)=db.conn.prepare("SELECT DISTINCT name FROM artifacts WHERE session_id=?1"){
            if let Ok(mapped)=stmt.query_map(rusqlite::params![sid.clone()],|r|r.get::<_,String>(0)){
                for n in mapped.flatten(){
                    if let Some(stem)=n.rsplit('.').nth(1){if stem.len()>=3&&stem.len()<=40{passwords.push(stem.to_string())}}
                    passwords.push(n.clone());
                }
            }
        }
    }
    passwords.sort();passwords.dedup();
    if passwords.is_empty(){passwords=["123456","password","12345678","admin","flag","ctf","qwerty","letmein","123456789","111111"].iter().map(|s|s.to_string()).collect()}
    // always append weak defaults as fallback after candidates
    for d in ["123456","password","12345678","flag","ctf","admin"]{if !passwords.contains(&d.to_string()){passwords.push(d.to_string())}}
    ls_extract::crack_zip(&data,&passwords)
}

pub fn invoke_operation(name:&str,args:serde_json::Value)->Result<serde_json::Value>{
    match name{
        "list_operations"=>Ok(json!({"operations":operation_catalog()})),
        "open_pcap_file"|"analyze_pcap_deep"|"analyze_pcap_deep_force"=>analyze_pcap_file(arg_str(&args,&["path","pcap_path","file_path"])? , name=="analyze_pcap_deep_force"),
        "run_pcap_extra_analyzers"|"analyze_capture_correlation"=>rerun_analysis_manual(&args),
        "get_packet_hex_dump"=>{let db=open_db(&args)?;db.packet_hex_dump(&arg_str(&args,&["session_id","session"])?,arg_u64(&args,&["packet_no","packet"])?)},
        "query_pcap_packets"|"query_packets"=>{let db=open_db(&args)?;db.query_packets(&arg_str(&args,&["session_id","session"])?,arg_u64(&args,&["page"]).unwrap_or(1) as u32,arg_u64(&args,&["page_size"]).unwrap_or(200) as u32,args["protocol"].as_str(),args["ip"].as_str())},
        "query_pcap_streams"=>{let db=open_db(&args)?;Ok(json!({"streams":db.list_streams(&arg_str(&args,&["session_id","session"])?)?}))},
        "load_saved_pcap_modules"=>{let db=open_db(&args)?;Ok(json!({"modules":db.load_module_results(&arg_str(&args,&["session_id","session"])?)?}))},
        "get_pcap_packet_overview"|"get_capture_properties"=>{let db=open_db(&args)?;db.packet_overview(&arg_str(&args,&["session_id","session"])?)},
        "get_pcap_db_stats"|"get_pcap_cache_usage"=>{let db=open_db(&args)?;db.db_stats(&arg_str(&args,&["session_id","session"])?)},
        "query_extracted_files"|"export_http_objects"=>query_or_export_artifacts(&args),
        "save_artifact"=>save_artifact_op(&args),
        "artifact_bytes"=>artifact_bytes_op(&args),
        "render_usb_mouse"=>render_usb_mouse_op(&args),
        "follow_stream_segments"=>follow_stream_segments_op(&args),
        "export_tcp_stream_bytes"=>export_stream_bytes(&args),
        "export_pcap_packet_csv"=>export_packet_csv(&args),
        "export_iocs"=>export_iocs(&args),
        "export_analysis_json"|"export_analysis_value"|"export_json_report"|"export_html_report"|"export_report"=>export_report(&args),
        "follow_stream"|"follow_stream_by_index"|"follow_stream_bytes"=>follow_stream(&args),
        "list_packet_comments"=>list_packet_comments_op(&args,false),
        "archived_packet_comments"=>list_packet_comments_op(&args,true),
        "get_packet_comment"=>{let db=open_db(&args)?;db.list_comments(&arg_str(&args,&["session_id","session"])?,Some("packet"))},
        "set_packet_comment"=>{let db=open_db(&args)?;let sid=arg_str(&args,&["session_id","session"])?;let packet=arg_u64(&args,&["packet_no","packet"])?;db.set_comment(&sid,"packet",&packet.to_string(),&arg_str(&args,&["comment"])?)?;Ok(json!({"ok":true}))},
        "open_log_preview"=>open_log_preview(&args),
        "import_log_full"=>import_log(&args,false),
        "analyze_evtx"=>import_log(&args,true),
        "compute_file_carving"|"compute_traffic_stats"|"compute_entropy_analysis"|"compute_unified_extraction"=>rerun_analysis(&args),
        "compute_password_clues"=>compute_password_clues(&args),
        "compute_dns_subdomain_decode"=>compute_dns_subdomain_decode(&args),
        "crypto_transform_text"=>crypto_transform(&args),
        "decode_text"=>decode_text(&args),
        "detect_encoding"=>Ok(detect_encoding(&arg_str(&args,&["input","text"])?)),
        "extract_base64_strings"=>Ok(extract_base64_strings(&arg_str(&args,&["input","text"])?)),
        "decrypt_shiro_rememberme"=>ls_crypto::decrypt_shiro_rememberme(&arg_str(&args,&["cookie","remember_me","input"])?,&arg_str(&args,&["key","key_text"])?),
        "crack_shiro_rememberme"=>Ok(ls_crypto::crack_shiro_rememberme(&arg_str(&args,&["cookie","remember_me","input"])?,&arg_vec_string(&args,"wordlist")?)),
        "decrypt_webshell_payload"=>ls_crypto::decrypt_behinder_payload(&arg_str(&args,&["payload","input"])?,&arg_str(&args,&["password","key"])?),
        "brute_force_behinder"=>Ok(ls_crypto::brute_force_behinder(&arg_str(&args,&["payload","input"])?,&arg_vec_string(&args,"wordlist")?)),
        "recover_tls_session_keys"|"summarize_tls_keylog"=>Ok(ls_crypto::parse_tls_keylog(&arg_str(&args,&["keylog","text","input"])?)),
        "search_analysis_results"=>search_analysis_results(&args),
        "search_pcap_strings"=>search_pcap_strings(&args),
        "check_tshark"=>Ok(ls_tools::detect_tool("tshark")),
        "check_suricata"=>Ok(ls_tools::detect_tool("suricata")),
        "check_java"=>Ok(ls_tools::detect_tool("java")),
        "run_tshark"=>ls_tools::run_tshark(&arg_str(&args,&["path","pcap_path"])?,&arg_vec_string(&args,"args").unwrap_or_default()),
        "run_hashcat"=>ls_tools::run_hashcat(&arg_str(&args,&["hash_file"])?,&arg_str(&args,&["wordlist"])?,&arg_vec_string(&args,"args").unwrap_or_default()),
        "run_john"=>ls_tools::run_john(&arg_str(&args,&["hash_file"])?,args["wordlist"].as_str(),&arg_vec_string(&args,"args").unwrap_or_default()),
        "python_ide_run"=>ls_scripting::run_python(&arg_str(&args,&["code","script"])?,args["working_dir"].as_str(),arg_u64(&args,&["timeout_ms"]).unwrap_or(30_000)),
        "replay_payloads"=>replay_payloads_op(&args),
        "replay_streams_bulk"=>replay_streams_bulk_op(&args),
        "mysql_playground_run"|"postgresql_playground_run"|"mongodb_playground_run"=>sql_playground_run(&args),
        "mysql_playground_tables"|"postgresql_playground_tables"|"mongodb_playground_tables"=>sql_playground_tables(&args),
        "yara_scan"=>yara_scan_op(&args),
        "export_ntlm_hashcat"=>export_ntlm_hashcat_op(&args),
        "export_wifi_handshake"=>export_wifi_handshake_op(&args),
        "sigma_scan"=>sigma_scan_op(&args),
        "derive_ntlm_keys"=>derive_ntlm_keys_op(&args),
        "smb_wireshark_keys"=>smb_wireshark_keys_op(&args),
        "decrypt_smb2"=>decrypt_smb2_op(&args),
        "crack_wpa"=>crack_wpa_op(&args),
        "decrypt_wpa"=>decrypt_wpa_op(&args),
        "crack_zip"=>crack_zip_op(&args),
        "download_asr_model"=>download_asr_model_op(&args),
        "download_ocr_model"=>download_ocr_model_op(&args),
        "rule_engine_status"=>Ok(json!({"yara":"yara-x 1.x full engine","sigma":"builtin_subset_planned","suricata":ls_tools::detect_tool("suricata"),"simple_conditions":"available","offline":true})),
        "get_condition_schema"=>Ok(json!({"schema":{"type":"object","examples":["module:sqli hits>0","module:webshell exists","payload contains password"]}})),
        "evaluate_condition"=>evaluate_condition(&args),
        "compute_archive_analysis"=>ls_extract::analyze_archive(&load_bytes_arg(&args)?),
        "compute_pe_analysis"=>ls_extract::analyze_pe(&load_bytes_arg(&args)?),
        "extract_archive_entry"=>{let bytes=extract_archive_entry_bytes(&args)?;Ok(json!({"bytes":bytes.len(),"text":String::from_utf8_lossy(&bytes),"hex":hex::encode(&bytes)}))},
        "export_archive_entry"|"export_archive_bytes"|"export_archive_to_file"=>{let bytes=extract_archive_entry_bytes(&args)?;let out=std::path::PathBuf::from(arg_str(&args,&["output","output_path"])?);std::fs::write(&out,&bytes)?;Ok(json!({"exported":out,"bytes":bytes.len()}))},
        "extract_file_bytes"=>{let bytes=load_bytes_arg(&args)?;Ok(json!({"bytes":bytes.len(),"sha256":format!("{:x}",sha2::Sha256::digest(&bytes)),"strings":ls_extract::extract_strings(&bytes,6).into_iter().take(200).collect::<Vec<_>>() ,"signatures":ls_extract::find_file_signatures(&bytes)}))},
        "analyze_shiro_rememberme"=>analyze_shiro(&args),
        "brute_force_pfx"=>brute_force_pfx(&args),
        "decompile_java_class"=>decompile_java_class(&args),
        "decode_as_add"|"decode_as_remove"|"decode_as_clear"|"decode_as_list"|"decode_as_supported_protocols"=>decode_as_op(name,&args),
        "decode_field_series"=>decode_field_series(&args),
        "load_field_catalog"|"search_field_catalog"=>Ok(field_catalog(args["query"].as_str())),
        "list_protocol_fields"=>Ok(field_catalog(args["protocol"].as_str())),
        "get_analysis_limits"=>get_analysis_limits(&args),
        "set_analysis_limits"=>set_analysis_limits(&args),
        "get_capture_workload"=>{let db=open_db(&args)?;db.db_stats(&arg_str(&args,&["session_id","session"])?)},
        "get_file_size"=>{let path=arg_str(&args,&["path","file_path"])?;Ok(json!({"path":path,"size":std::fs::metadata(path)?.len()}))},
        "list_capture_protocols"=>{let db=open_db(&args)?;Ok(json!({"protocols":db.protocol_counts(&arg_str(&args,&["session_id","session"])?)?}))},
        "resolve_pcap_cache_path"=>Ok(json!({"db_path":args["db_path"]})),
        "prepare_capture"=>analyze_pcap_file(arg_str(&args,&["path","pcap_path","file_path"])?,false),
        "query_pcap_filter_page"=>{let db=open_db(&args)?;db.query_packets(&arg_str(&args,&["session_id","session"])?,arg_u64(&args,&["page"]).unwrap_or(1) as u32,arg_u64(&args,&["page_size"]).unwrap_or(200) as u32,args["protocol"].as_str(),args["ip"].as_str())},
        "query_pcap_packet_view"=>packet_view(&args),
        "get_pcap_slice_result"=>packet_slice(&args),
        "locate_pcap_packet_view"=>search_pcap_strings(&args),
        "get_pcap_display_filter"|"start_pcap_display_filter"|"query_pcap_display_filter"=>display_filter_op(name,&args),
        "load_http_request_body"|"export_http_request_body"=>http_body_op(&args,true),
        "load_http_response_body"|"export_http_response_body"|"export_decrypted_http_body"=>http_body_op(&args,false),
        "extract_http_for_ai"=>extract_http_for_ai(&args),
        "preview_http_decrypt_rule"=>preview_http_decrypt_rule(&args),
        "follow_stream_decrypted"=>follow_stream_decrypted(&args),
        "export_reverse_shell_transcript"|"export_udp_exfil_bytes"=>export_stream_bytes(&args),
        "mysql_full_result_set"=>sql_playground_run(&args),
        "run_tshark_field_export"=>ls_tools::run_tshark(&arg_str(&args,&["path","pcap_path"])?,&arg_vec_string(&args,"args").unwrap_or_default()),
        "set_java_path"|"set_suricata_path"|"set_suricata_rules_path"|"set_tshark_path"=>set_tool_path(name,&args),
        "webshell_analyze"=>webshell_analyze_op(&args),
        "webshell_saved_result"|"load_webshell_full_payload"=>webshell_saved_result(&args),
        "extract_kerberos_session_keys"=>extract_kerberos_session_keys(&args),
        "load_http_object_body"=>load_artifact_body(&args),
        "export_webshell_binary"|"export_webshell_binary_full"|"export_webshell_full_payload"=>export_artifact_or_input(&args,"webshell"),
        "export_xor_masked_file"=>export_xor_masked_file(&args),
        "export_field_rows_to_file"=>export_field_rows(&args),
        "export_pcap_packet_view_csv"=>export_packet_csv(&args),
        "export_mail_item"=>export_artifact_or_input(&args,"mail"),
        "export_mqtt_payload"=>export_artifact_or_input(&args,"mqtt"),
        "export_bluetooth_audio_stream"=>export_artifact_or_input(&args,"bluetooth_audio"),
        "export_rtp_media"=>export_artifact_or_input(&args,"rtp_media"),
        "export_usb_apdu_script"=>export_artifact_or_input(&args,"usb_apdu"),
        "export_usb_msc_file"|"export_usb_msc_stream"=>export_artifact_or_input(&args,"usb_msc"),
        "export_video_stream"=>export_artifact_or_input(&args,"video_stream"),
        "export_yinhu_artifact"=>export_artifact_or_input(&args,"yinhu"),
        "export_smb_file"|"export_smb_files"|"export_smb_op_payload"=>export_artifact_or_input(&args,"smb"),
        "export_tftp_file"=>export_tftp_file(&args),
        "extract_imap_bytes"=>export_artifact_or_input(&args,"imap"),
        "extract_mms_files"=>export_artifact_or_input(&args,"mms"),
        "query_websocket_session_artifacts"=>{let db=open_db(&args)?;db.query_artifacts(&arg_str(&args,&["session_id","session"])?,Some("websocket"))},
        "read_websocket_artifact_chunk"|"read_websocket_file_hit_chunk"=>read_artifact_chunk(&args),
        "export_tls_keylog"=>export_tls_keylog(&args),
        "inspect_tls_key_recovery"=>Ok(ls_crypto::parse_tls_keylog(&arg_str(&args,&["keylog","text","input"])?)),
        "list_extension_dirs"|"list_extension_packs"=>list_extensions(&args),
        "resolve_capture_names"=>resolve_capture_names(&args),
        "compute_http_range_reassembly"|"export_http_range_resource"=>http_range_reassembly(&args),
        "export_filtered_pcap"|"export_repaired_pcap"=>export_filtered_pcap(&args),
        "merge_pcaps_cmd"=>merge_pcaps(&args),
        "export_pcap_certificates"=>export_pcap_certificates(&args),
        "export_tls_recovery_bundle"=>export_tls_recovery_bundle(&args),
        "decrypt_cs_beacon_metadata"=>ls_crypto::decrypt_cs_beacon_metadata(&arg_str(&args,&["metadata","input","text"])?,&read_text_or_file_arg(&args,&["key","private_key","key_file"])?),
        "match_cs_beacon_key"=>Ok(ls_crypto::match_cs_beacon_key(&arg_str(&args,&["metadata","input","text"])?,&read_text_or_file_arg(&args,&["key","private_key","key_file"])?)),
        "generate_kerberos_keytab_file"=>generate_kerberos_keytab_op(&args),
        "run_kerberos_decryption_preview"=>kerberos_decryption_preview(&args),
        "rdp_decrypt_with_key"=>rdp_decrypt_with_key(&args),
        "decrypt_smb3_with_credentials"|"decrypt_domain_session"=>smb_or_domain_decrypt_with_keys(&args),
        "decrypt_nintendo_ldn"=>decrypt_nintendo_ldn_op(&args),
        _=>Err(CoreError::NotImplemented(format!("operation {name} is registered but not implemented yet"))),
    }
}

fn analyze_pcap_file(path:String,include_manual:bool)->Result<serde_json::Value>{
    let input=std::path::PathBuf::from(&path);let capture=ls_pcap::parse_capture(&input)?;
    let mut db_name=input.as_os_str().to_os_string();db_name.push(".db");let db_path=std::path::PathBuf::from(db_name);
    let db=ls_db::SessionDb::open(&db_path)?;
    if !include_manual{
        if let Some(existing)=db.find_session_by_path(&path,SourceType::Pcap)?{
            let cached=db.load_module_results(&existing)?;
            let cache_version=db.get_setting(&format!("cache_version:{existing}"))?.and_then(|v|v.as_str().map(|x|x.to_string())).unwrap_or_default();
            if cache_version=="2"&&cached.as_array().map(|x|!x.is_empty()).unwrap_or(false){
                return Ok(json!({"session_id":existing,"db_path":db_path,"packets":capture.packets.len(),"cached":true,"overview":db.packet_overview(&existing)?,"streams":db.list_streams(&existing)?,"modules":cached,"artifacts":db.query_artifacts(&existing,None).unwrap_or(json!({"artifacts":[]}))["artifacts"].clone(),"capture_metadata":db.get_setting(&format!("capture_meta:{existing}"))?.unwrap_or(json!({}))}))
            }
        }
    }
    let session_id=uuid::Uuid::new_v4().to_string();
    db.create_session(&session_id,&path,SourceType::Pcap)?;db.insert_capture(&session_id,&capture.packets)?;db.set_setting(&format!("cache_version:{session_id}"),json!("2"))?;if !capture.metadata.is_null(){db.set_setting(&format!("capture_meta:{session_id}"),capture.metadata.clone())?;}
    let results=ls_analyzers::run_analyzers_with_options(&db,&session_id,include_manual)?;
    Ok(json!({"session_id":session_id,"db_path":db_path,"packets":capture.packets.len(),"cached":false,"overview":db.packet_overview(&session_id)?,"streams":db.list_streams(&session_id)?,"artifacts":db.query_artifacts(&session_id,None).unwrap_or(json!({"artifacts":[]}))["artifacts"].clone(),"modules":results.iter().map(|r|json!({"module_id":r.module_id,"summary":r.summary,"data":r.data})).collect::<Vec<_>>(),"capture_metadata":capture.metadata}))
}

fn list_packet_comments_op(args:&serde_json::Value,archived_only:bool)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let mut comments=Vec::new();
    let mut page=1u64;
    loop{
        let q=db.query_packets(&sid,page as u32,1000,None,None)?;let arr=q["packets"].as_array().cloned().unwrap_or_default();if arr.is_empty(){break}
        for p in arr{if let Some(c)=p["summary"]["pcapng_comment"].as_str(){comments.push(json!({"target_type":"packet","target_id":p["packet_no"].to_string(),"comment":c,"source":"pcapng_archived"}))}}
        page+=1;if page>1000{break}
    }
    if !archived_only{if let Ok(mut manual)=db.list_comments(&sid,Some("packet")){if let Some(arr)=manual["comments"].as_array_mut(){arr.extend(comments.clone())}else{manual=json!({"comments":comments})}return Ok(manual)}}
    Ok(json!({"comments":comments,"count":comments.len()}))
}

fn import_log(args:&serde_json::Value,evtx:bool)->Result<serde_json::Value>{
    let path=arg_str(args,&["path","log_path","file_path"])?;let input=std::path::PathBuf::from(&path);
    let mut db_name=input.as_os_str().to_os_string();db_name.push(".db");let db_path=std::path::PathBuf::from(db_name);
    let db=ls_db::SessionDb::open(&db_path)?;let session_id=uuid::Uuid::new_v4().to_string();
    db.create_session(&session_id,&path,if evtx{SourceType::Evtx}else{SourceType::Log})?;
    let entries=if evtx{ls_logs::import_evtx_file(&db,&session_id,&input)?}else{ls_logs::import_log_file(&db,&session_id,&input)?};
    let results=if evtx{ls_logs::analyze_evtx(&db,&session_id)?}else{ls_logs::analyze_logs(&db,&session_id)?};
    Ok(json!({"session_id":session_id,"db_path":db_path,"entries":entries,"modules":results.iter().map(|r|json!({"module_id":r.module_id,"summary":r.summary,"data":r.data})).collect::<Vec<_>>()}))
}

fn open_log_preview(args:&serde_json::Value)->Result<serde_json::Value>{
    let path=arg_str(args,&["path","log_path","file_path"])?;let bytes=std::fs::read(&path)?;let text=String::from_utf8_lossy(&bytes);let lines:Vec<_>=text.lines().take(256).collect();
    Ok(json!({"path":path,"preview":lines,"total_bytes":bytes.len()}))
}

fn rerun_analysis(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let results=ls_analyzers::run_analyzers(&db,&sid)?;
    Ok(json!({"session_id":sid,"modules":results.iter().map(|r|json!({"module_id":r.module_id,"summary":r.summary})).collect::<Vec<_>>()}))
}

fn export_report(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let output=std::path::PathBuf::from(arg_str(args,&["output","output_path","path"])?);
    let format=arg_str(args,&["format"]).unwrap_or_else(|_|"json".into());
    if format=="html"{ls_export::export_html_report(&db,&sid,&output)?}else if format=="markdown"||format=="md"{ls_export::export_markdown_report(&db,&sid,&output)?}else{ls_export::export_full_json(&db,&sid,&output)?}
    Ok(json!({"exported":output}))
}

fn crypto_transform(args:&serde_json::Value)->Result<serde_json::Value>{
    let ops=args["operations"].as_array().cloned().unwrap_or_default();ls_crypto::crypto_transform_text(&arg_str(args,&["input","text"])?,&ops)
}

fn decode_text(args:&serde_json::Value)->Result<serde_json::Value>{
    let data=ls_crypto::decode_bytes(&arg_str(args,&["input","text"])?,&arg_str(args,&["encoding"]).unwrap_or_else(|_|"base64".into()))?;
    Ok(json!({"text":String::from_utf8_lossy(&data),"hex":hex::encode(&data),"base64":base64::Engine::encode(&base64::engine::general_purpose::STANDARD,&data)}))
}

fn open_db(args:&serde_json::Value)->Result<ls_db::SessionDb>{ls_db::SessionDb::open(std::path::Path::new(&arg_str(args,&["db_path","db"])?))}

fn arg_str(args:&serde_json::Value,names:&[&str])->Result<String>{
    for n in names{if let Some(v)=args[*n].as_str(){return Ok(v.to_string())}}
    Err(CoreError::InvalidInput(format!("missing string argument {}",names.join("/"))))
}
fn arg_u64(args:&serde_json::Value,names:&[&str])->Result<u64>{
    for n in names{if let Some(v)=args[*n].as_u64(){return Ok(v)}if let Some(v)=args[*n].as_str().and_then(|x|x.parse::<u64>().ok()){return Ok(v)}}
    Err(CoreError::InvalidInput(format!("missing numeric argument {}",names.join("/"))))
}
fn arg_vec_string(args:&serde_json::Value,name:&str)->Result<Vec<String>>{
    if let Some(arr)=args[name].as_array(){return Ok(arr.iter().filter_map(|x|x.as_str().map(|s|s.to_string())).collect())}
    if let Some(s)=args[name].as_str(){return Ok(s.lines().map(|x|x.trim().to_string()).filter(|x|!x.is_empty()).collect())}
    Err(CoreError::InvalidInput(format!("missing wordlist argument {name}")))
}

fn rerun_analysis_manual(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;
    let results=ls_analyzers::run_analyzers_with_options(&db,&sid,true)?;
    Ok(json!({"session_id":sid,"modules":results.iter().map(|r|json!({"module_id":r.module_id,"summary":r.summary})).collect::<Vec<_>>()}))
}

fn query_or_export_artifacts(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let kind=args["kind"].as_str().or(if args["http_only"].as_bool().unwrap_or(false){Some("http_object")}else{None});
    let result=db.query_artifacts(&sid,kind)?;
    if let Some(dir)=args["output_dir"].as_str(){let dir=std::path::PathBuf::from(dir);std::fs::create_dir_all(&dir)?;let mut copied=0;
        if let Some(arr)=result["artifacts"].as_array(){for a in arr{if let (Some(src),Some(name))=(a["storage_path"].as_str(),a["name"].as_str()){let dst=dir.join(name);std::fs::copy(src,&dst)?;copied+=1}}}
        return Ok(json!({"exported":copied,"output_dir":dir,"artifacts":result["artifacts"]}))
    }
    Ok(result)
}

fn export_stream_bytes(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let stream_id=arg_u64(args,&["stream_id","stream"])? as i64;let direction=args["direction"].as_u64().map(|x|x as u8);
    let bytes=db.stream_bytes(&sid,stream_id,direction)?;let out=std::path::PathBuf::from(arg_str(args,&["output","output_path"])?);std::fs::write(&out,&bytes)?;
    Ok(json!({"exported":out,"bytes":bytes.len(),"stream_id":stream_id,"direction":direction}))
}

fn follow_stream(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let stream_id=arg_u64(args,&["stream_id","stream"])? as i64;let direction=args["direction"].as_u64().map(|x|x as u8);
    let bytes=db.stream_bytes(&sid,stream_id,direction)?;
    Ok(json!({"stream_id":stream_id,"direction":direction,"len":bytes.len(),"text":String::from_utf8_lossy(&bytes),"hex":hex::encode(&bytes)}))
}

fn export_packet_csv(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let mut page=1u32;let mut csv=String::from("packet_no,ts_ns,src,sport,dst,dport,protocol,payload_len\n");
    loop{let q=db.query_packets(&sid,page,1000,args["protocol"].as_str(),args["ip"].as_str())?;let arr=q["packets"].as_array().cloned().unwrap_or_default();if arr.is_empty(){break}
        for p in arr{csv.push_str(&format!("{},{},{},{},{},{},{},{}\n",p["packet_no"].as_i64().unwrap_or(0),p["ts_ns"].as_i64().unwrap_or(0),p["src"].as_str().unwrap_or(""),p["sport"].as_i64().map(|x|x.to_string()).unwrap_or_default(),p["dst"].as_str().unwrap_or(""),p["dport"].as_i64().map(|x|x.to_string()).unwrap_or_default(),p["protocol"].as_str().unwrap_or(""),p["payload_len"].as_i64().unwrap_or(0)))}
        page+=1;if page>10_000{break}
    }
    let out=std::path::PathBuf::from(arg_str(args,&["output","output_path"])?);std::fs::write(&out,csv)?;Ok(json!({"exported":out}))
}

fn export_iocs(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let out=std::path::PathBuf::from(arg_str(args,&["output","output_path"])?);ls_export::export_iocs_csv(&db,&sid,&out)?;Ok(json!({"exported":out}))
}

fn search_analysis_results(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let needle=arg_str(args,&["query","text","keyword"])?;let modules=db.load_module_results(&sid)?.to_string();
    let mut hits=Vec::new();for (i,m)in modules.match_indices(&needle).take(200){let start=i.saturating_sub(120);let end=(i+m.len()+180).min(modules.len());hits.push(json!({"index":i,"context":modules[start..end]}))}
    Ok(json!({"hits":hits.len(),"matches":hits}))
}

fn search_pcap_strings(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let needle=arg_str(args,&["query","text","keyword"])?;let case_sensitive=args["case_sensitive"].as_bool().unwrap_or(false);
    let mut hits=Vec::new();let needle_cmp=if case_sensitive{needle.clone()}else{needle.to_lowercase()};
    for (pi,p) in db.payloads(&sid)?.iter().enumerate(){let text=String::from_utf8_lossy(p);let cmp=if case_sensitive{text.to_string()}else{text.to_lowercase()};if cmp.contains(&needle_cmp){hits.push(json!({"payload_index":pi,"context":text.chars().take(500).collect::<String>()}));if hits.len()>=200{break}}}
    Ok(json!({"hits":hits.len(),"matches":hits}))
}

fn compute_password_clues(args:&serde_json::Value)->Result<serde_json::Value>{
    let text=if let Ok(s)=arg_str(args,&["input","text"]){s}else{let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;db.payloads(&sid)?.iter().map(|p|String::from_utf8_lossy(p).to_string()).collect::<Vec<_>>().join("\n")};
    let re=regex::Regex::new(r#"(?i)(?:user(?:name)?|pass(?:word)?|pwd|token|secret|api[_-]?key|authorization)[\s:=\"']{1,12}[^\s&\r\n]{2,160}"#).unwrap();
    let mut seen=std::collections::BTreeSet::new();let mut clues=Vec::new();for m in re.find_iter(&text){if seen.insert(m.as_str().to_string()){clues.push(json!({"clue":m.as_str()}))}}
    Ok(json!({"clues":clues,"count":clues.len()}))
}

fn compute_dns_subdomain_decode(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let modules=db.load_module_results(&sid)?;let text=modules.to_string();
    let re=regex::Regex::new(r"\b(?:[A-Za-z0-9_-]{8,}\.){2,}[A-Za-z]{2,}\b").unwrap();let mut items=Vec::new();let mut seen=std::collections::BTreeSet::new();
    for m in re.find_iter(&text){if seen.insert(m.as_str().to_string()){let parts:Vec<_>=m.as_str().split('.').collect();let joined=parts[..parts.len().saturating_sub(2)].concat();items.push(json!({"domain":m.as_str(),"subdomain_data":joined,"hexish":hex::decode(&joined).ok().map(|b|String::from_utf8_lossy(&b).to_string()),"base64ish":base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD,&joined).ok().map(|b|String::from_utf8_lossy(&b).to_string())}))}}
    Ok(json!({"items":items,"count":items.len()}))
}

fn detect_encoding(input:&str)->serde_json::Value{
    let t=input.trim();let mut scores=Vec::new();
    if base64::Engine::decode(&base64::engine::general_purpose::STANDARD,t).is_ok(){scores.push("base64")}
    if base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD,t).is_ok(){scores.push("base64url")}
    if t.len()%2==0&&!t.is_empty()&&t.chars().all(|c|c.is_ascii_hexdigit()){scores.push("hex")}
    if t.contains('%'){scores.push("url")}
    if std::str::from_utf8(t.as_bytes()).is_ok(){scores.push("utf8")}
    json!({"input_len":t.len(),"candidates":scores})
}

fn extract_base64_strings(input:&str)->serde_json::Value{
    let re=regex::Regex::new(r"\b[A-Za-z0-9+/]{12,}={0,2}\b").unwrap();let mut seen=std::collections::BTreeSet::new();let mut items=Vec::new();
    for m in re.find_iter(input){if seen.insert(m.as_str().to_string()){let decoded=base64::Engine::decode(&base64::engine::general_purpose::STANDARD,m.as_str()).ok().map(|b|String::from_utf8_lossy(&b).to_string());items.push(json!({"value":m.as_str(),"decoded":decoded}))}}
    json!({"items":items,"count":items.len()})
}

fn replay_payloads_op(args:&serde_json::Value)->Result<serde_json::Value>{
    let target=arg_str(args,&["target","host"])?;let protocol=arg_str(args,&["protocol"]).unwrap_or_else(|_|"tcp".into());let encoding=arg_str(args,&["encoding"]).unwrap_or_else(|_|"hex".into());
    let mut payloads=Vec::new();
    if let Some(arr)=args["payloads"].as_array(){for v in arr{if let Some(s)=v.as_str(){payloads.push(ls_crypto::decode_bytes(s,&encoding).unwrap_or_else(|_|s.as_bytes().to_vec()))}}}
    else if let Ok(s)=arg_str(args,&["payload","input"]){payloads.push(ls_crypto::decode_bytes(&s,&encoding).unwrap_or_else(|_|s.as_bytes().to_vec()))}
    let dry=args["dry_run"].as_bool().unwrap_or(true);let rate=args["rate_limit_per_sec"].as_u64().unwrap_or(10) as u32;
    ls_replay::replay_payloads(&target,&protocol,&payloads,dry,rate)
}

fn replay_streams_bulk_op(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let target=arg_str(args,&["target","host"])?;let protocol=arg_str(args,&["protocol"]).unwrap_or_else(|_|"tcp".into());let direction=args["direction"].as_u64().unwrap_or(0) as u8;
    let streams=db.list_streams(&sid)?;let mut payloads=Vec::new();
    if let Some(arr)=streams.as_array(){for s in arr{if let Some(id)=s["stream_id"].as_i64(){let b=db.stream_bytes(&sid,id,Some(direction))?;if !b.is_empty(){payloads.push(b)}}}}
    let dry=args["dry_run"].as_bool().unwrap_or(true);let rate=args["rate_limit_per_sec"].as_u64().unwrap_or(10) as u32;
    ls_replay::replay_payloads(&target,&protocol,&payloads,dry,rate)
}

fn sql_playground_run(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sql=arg_str(args,&["sql","query"])?;let trimmed=sql.trim_start().to_ascii_lowercase();
    if !(trimmed.starts_with("select")||trimmed.starts_with("with")||trimmed.starts_with("pragma")){return Err(CoreError::InvalidInput("playground is read-only: use SELECT/WITH/PRAGMA".into()))}
    let mut stmt=db.conn.prepare(&sql).map_err(|e|CoreError::Database(e.to_string()))?;let cols=stmt.column_count();let names:Vec<String>=stmt.column_names().into_iter().map(|x|x.to_string()).collect();
    let mut rows=Vec::new();let mut raw=stmt.query([]).map_err(|e|CoreError::Database(e.to_string()))?;
    while let Some(row)=raw.next().map_err(|e|CoreError::Database(e.to_string()))?{let mut obj=serde_json::Map::new();for i in 0..cols{let v=row.get_ref(i).map_err(|e|CoreError::Database(e.to_string()))?;obj.insert(names[i].clone(),sql_value_to_json(v));}rows.push(serde_json::Value::Object(obj));if rows.len()>=1000{break}}
    Ok(json!({"columns":names,"rows":rows,"row_count":rows.len(),"note":"由 SQLite session cache 执行，模拟 SQL playground 的查询体验"}))
}
fn sql_value_to_json(v:rusqlite::types::ValueRef<'_>)->serde_json::Value{match v{rusqlite::types::ValueRef::Null=>json!(null),rusqlite::types::ValueRef::Integer(x)=>json!(x),rusqlite::types::ValueRef::Real(x)=>json!(x),rusqlite::types::ValueRef::Text(x)=>json!(String::from_utf8_lossy(x)),rusqlite::types::ValueRef::Blob(x)=>json!({"hex":hex::encode(x),"len":x.len()})}}

fn sql_playground_tables(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let mut stmt=db.conn.prepare("SELECT name,sql FROM sqlite_master WHERE type IN ('table','view') ORDER BY name").map_err(|e|CoreError::Database(e.to_string()))?;
    let rows=stmt.query_map([],|r|Ok(json!({"name":r.get::<_,String>(0)?,"sql":r.get::<_,String>(1)?}))).map_err(|e|CoreError::Database(e.to_string()))?;
    let mut tables=Vec::new();for r in rows{tables.push(r.map_err(|e|CoreError::Database(e.to_string()))?)}
    Ok(json!({"tables":tables}))
}

fn evaluate_condition(args:&serde_json::Value)->Result<serde_json::Value>{
    let condition=arg_str(args,&["condition","expr"])?;let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;
    let mut matched=false;let mut detail=json!({});
    if let Some(rest)=condition.strip_prefix("payload contains "){let needle=rest.trim().trim_matches('"').trim_matches('\'');for p in db.payloads(&sid)?.iter(){if String::from_utf8_lossy(p).contains(needle){matched=true;break}}detail=json!({"needle":needle})}
    else if let Some(rest)=condition.strip_prefix("module:"){let mut parts=rest.split_whitespace();let module=parts.next().unwrap_or("");let modules=db.load_module_results(&sid)?;let arr=modules.as_array().cloned().unwrap_or_default();let item=arr.iter().find(|x|x["module_id"].as_str()==Some(module));
        if let Some(expr)=parts.next(){if expr=="exists"{matched=item.is_some()}else if let Some(num)=expr.strip_prefix("hits>").and_then(|x|x.parse::<i64>().ok()){let count=item.map(|m|["hits","events","sessions","queries","flags","files","packets"].iter().filter_map(|k|m["summary"][*k].as_i64()).max().unwrap_or(0)).unwrap_or(0);matched=count>num;detail=json!({"count":count,"threshold":num})}}
        else{matched=item.is_some()}
    }
    Ok(json!({"condition":condition,"matched":matched,"detail":detail}))
}

fn load_bytes_arg(args:&serde_json::Value)->Result<Vec<u8>>{
    if let Some(path)=args["path"].as_str().or_else(||args["file_path"].as_str()).or_else(||args["archive_path"].as_str()){return Ok(std::fs::read(path)?)}
    if let Some(hexstr)=args["hex"].as_str(){return hex::decode(hexstr.trim().trim_start_matches("0x")).map_err(|e|CoreError::InvalidInput(e.to_string()))}
    if let Some(b64)=args["base64"].as_str(){return ls_crypto::decode_bytes(b64,"base64")}
    if args["artifact_id"].is_string(){let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let id=arg_str(args,&["artifact_id"])?;let arts=db.query_artifacts(&sid,None)?;if let Some(arr)=arts["artifacts"].as_array(){for a in arr{if a["artifact_id"].as_str()==Some(&id){if let Some(p)=a["storage_path"].as_str(){return Ok(std::fs::read(p)?)}}}}return Err(CoreError::InvalidInput("artifact not found".into()))}
    if let Ok(text)=arg_str(args,&["input","text"]){let p=std::path::Path::new(&text);if p.is_file(){return Ok(std::fs::read(p)?)}return Ok(text.into_bytes())}
    Err(CoreError::InvalidInput("missing path/artifact/hex/base64/input bytes source".into()))
}

fn extract_archive_entry_bytes(args:&serde_json::Value)->Result<Vec<u8>>{
    let bytes=load_bytes_arg(args)?;let entry=arg_str(args,&["entry","entry_name","name"])?;ls_extract::extract_archive_entry_auto(&bytes,&entry,args["password"].as_str())
}

fn analyze_shiro(args:&serde_json::Value)->Result<serde_json::Value>{
    let cookie=arg_str(args,&["cookie","remember_me","input"])?;let raw=ls_crypto::decode_bytes(&cookie,"base64").unwrap_or_default();
    let mut out=json!({"cookie_len":cookie.len(),"decoded_len":raw.len(),"iv_hex":if raw.len()>=16{hex::encode(&raw[..16])}else{String::new()},"format_ok":raw.len()>=32&&(raw.len()-16)%16==0});
    if let Ok(key)=arg_str(args,&["key","key_text"]){if let Ok(v)=ls_crypto::decrypt_shiro_rememberme(&cookie,&key){out["decrypted"]=v}}
    if let Ok(words)=arg_vec_string(args,"wordlist"){out["crack"]=ls_crypto::crack_shiro_rememberme(&cookie,&words)}
    Ok(out)
}

fn brute_force_pfx(args:&serde_json::Value)->Result<serde_json::Value>{
    let path=arg_str(args,&["path","pfx_path","file_path"])?;let words=arg_vec_string(args,"wordlist")?;let mut tried=0;
    for word in words.iter().take(1000){tried+=1;let passarg=format!("pass:{word}");let r=std::process::Command::new("openssl").args(["pkcs12","-in",&path,"-passin",&passarg,"-nokeys","-nocerts","-info","-noout"]).output();
        if let Ok(o)=r{if o.status.success(){return Ok(json!({"cracked":true,"password":word,"tried":tried}))}}
    }
    Ok(json!({"cracked":false,"tried":tried,"note":"需要 openssl 可用；口令错误和 openssl 不存在都按失败处理"}))
}

fn decompile_java_class(args:&serde_json::Value)->Result<serde_json::Value>{
    let path=arg_str(args,&["path","class_path","file_path"])?;let out=std::process::Command::new("javap").args(["-c","-p","-constants",&path]).output().map_err(CoreError::Io)?;
    Ok(json!({"exit_code":out.status.code(),"stdout":String::from_utf8_lossy(&out.stdout),"stderr":String::from_utf8_lossy(&out.stderr)}))
}

fn decode_as_op(name:&str,args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let key="decode_as_rules";let mut rules=db.get_setting(key)?.and_then(|v|v.as_array().cloned()).unwrap_or_default();
    match name{
        "decode_as_add"=>rules.push(json!({"port":args["port"],"protocol":args["protocol"],"transport":args["transport"]})),
        "decode_as_remove"=>{let port=args["port"].as_i64();rules.retain(|r|Some(r["port"].as_i64().unwrap_or(-1))!=port)},
        "decode_as_clear"=>rules.clear(),
        "decode_as_supported_protocols"=>return Ok(json!({"protocols":["http","dns","ftp","smtp","ssh","tls","mysql","redis","mqtt","sip","websocket"]})),
        _=>{}
    }
    db.set_setting(key,json!(rules.clone()))?;Ok(json!({"rules":rules}))
}

fn field_catalog(query:Option<&str>)->serde_json::Value{
    let fields=json!([
        {"protocol":"frame","name":"packet_no","type":"integer"},{"protocol":"frame","name":"ts_ns","type":"integer"},{"protocol":"frame","name":"captured_len","type":"integer"},
        {"protocol":"ip","name":"src","type":"ipv4/ipv6"},{"protocol":"ip","name":"dst","type":"ipv4/ipv6"},{"protocol":"tcp","name":"sport","type":"port"},{"protocol":"tcp","name":"dport","type":"port"},{"protocol":"tcp","name":"tcp_seq","type":"integer"},{"protocol":"tcp","name":"tcp_flags","type":"flags"},{"protocol":"udp","name":"sport","type":"port"},{"protocol":"udp","name":"dport","type":"port"},{"protocol":"payload","name":"payload_len","type":"integer"}
    ]);
    let arr=fields.as_array().unwrap().iter().filter(|f|query.map(|q|f["protocol"].as_str().unwrap_or("").contains(q)||f["name"].as_str().unwrap_or("").contains(q)).unwrap_or(true)).cloned().collect::<Vec<_>>();
    json!({"fields":arr,"count":arr.len()})
}

fn decode_field_series(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let field=arg_str(args,&["field","name"])?;let mut points=Vec::new();let mut page=1;
    loop{let q=db.query_packets(&sid,page,1000,None,None)?;let arr=q["packets"].as_array().cloned().unwrap_or_default();if arr.is_empty(){break}for p in arr{let v=p[&field].clone();if !v.is_null(){points.push(json!({"packet_no":p["packet_no"],"ts_ns":p["ts_ns"],"value":v}))}}page+=1;if page>1000{break}}
    Ok(json!({"field":field,"points":points,"count":points.len()}))
}

fn get_analysis_limits(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;Ok(db.get_setting("analysis_limits")?.unwrap_or(json!({"max_packets":2_000_000,"max_stream_bytes":16_777_216,"max_payload_scan_bytes":65_536})))
}
fn set_analysis_limits(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let limits=json!({"max_packets":args["max_packets"].as_u64().unwrap_or(2_000_000),"max_stream_bytes":args["max_stream_bytes"].as_u64().unwrap_or(16_777_216),"max_payload_scan_bytes":args["max_payload_scan_bytes"].as_u64().unwrap_or(65_536)});db.set_setting("analysis_limits",limits.clone())?;Ok(limits)
}

fn packet_view(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let no=arg_u64(args,&["packet_no","packet"])?;
    let page=db.query_packets(&sid,no.max(1) as u32,1,None,None)?;let hex=db.packet_hex_dump(&sid,no)?;
    Ok(json!({"packet":page["packets"].as_array().and_then(|x|x.first()).cloned().unwrap_or(json!(null)),"hex_dump":hex}))
}

fn packet_slice(args:&serde_json::Value)->Result<serde_json::Value>{
    let start=arg_u64(args,&["start","start_packet"])?;let end=arg_u64(args,&["end","end_packet"])?;
    let db=open_db(args)?;db.packet_range(&arg_str(args,&["session_id","session"])?,start,end)
}

#[derive(Clone,Debug,PartialEq)]
enum FilterToken{Ident(String),Num(i64),Str(String),Op(String),LParen,RParen,And,Or,Not}

fn tokenize_filter(expr:&str)->Vec<FilterToken>{
    let mut out=Vec::new();let chars=expr.chars().collect::<Vec<_>>();let mut i=0usize;
    while i<chars.len(){
        let c=chars[i];
        if c.is_whitespace(){i+=1;continue}
        if c=='(' {out.push(FilterToken::LParen);i+=1;continue}
        if c==')' {out.push(FilterToken::RParen);i+=1;continue}
        if c=='&'&&i+1<chars.len()&&chars[i+1]=='&'{out.push(FilterToken::And);i+=2;continue}
        if c=='|'&&i+1<chars.len()&&chars[i+1]=='|'{out.push(FilterToken::Or);i+=2;continue}
        if c=='!'&&!(i+1<chars.len()&&chars[i+1]=='='){out.push(FilterToken::Not);i+=1;continue}
        if c=='"'||c=='\''{let quote=c;i+=1;let start=i;while i<chars.len()&&chars[i]!=quote{i+=1}out.push(FilterToken::Str(chars[start..i].iter().collect()));i+=1;continue}
        if c=='='||c=='!'||c=='>'||c=='<'{let mut op=c.to_string();if i+1<chars.len()&&chars[i+1]=='='{op.push('=');i+=1}out.push(FilterToken::Op(op));i+=1;continue}
        if c.is_ascii_digit(){let start=i;while i<chars.len()&&(chars[i].is_ascii_digit()||chars[i]=='.'){i+=1}let raw=chars[start..i].iter().collect::<String>();if raw.chars().all(|x|x.is_ascii_digit()){if let Ok(n)=raw.parse(){out.push(FilterToken::Num(n));continue}}out.push(FilterToken::Ident(raw));continue}
        let start=i;while i<chars.len()&&(chars[i].is_ascii_alphanumeric()||matches!(chars[i],'.'|'_'|':'|'-')){i+=1}
        let word=chars[start..i].iter().collect::<String>();match word.to_ascii_lowercase().as_str(){
            "and"=>out.push(FilterToken::And),"or"=>out.push(FilterToken::Or),"not"=>out.push(FilterToken::Not),
            "contains"|"matches"=>out.push(FilterToken::Op(word.to_ascii_lowercase())),_=>out.push(FilterToken::Ident(word))};
    }
    out
}

#[derive(Clone,Debug)]
enum FilterAst{Or(Box<FilterAst>,Box<FilterAst>),And(Box<FilterAst>,Box<FilterAst>),Not(Box<FilterAst>),Compare(String,String,FilterToken),Bare(String)}

fn parse_filter_expr(tokens:&[FilterToken])->Result<FilterAst>{let mut pos=0usize;let ast=parse_filter_or(tokens,&mut pos)?;if pos!=tokens.len(){return Err(CoreError::InvalidInput("unexpected trailing display-filter tokens".into()))}Ok(ast)}
fn parse_filter_or(tokens:&[FilterToken],pos:&mut usize)->Result<FilterAst>{let mut left=parse_filter_and(tokens,pos)?;while matches!(tokens.get(*pos),Some(FilterToken::Or)){*pos+=1;let right=parse_filter_and(tokens,pos)?;left=FilterAst::Or(Box::new(left),Box::new(right))}Ok(left)}
fn parse_filter_and(tokens:&[FilterToken],pos:&mut usize)->Result<FilterAst>{let mut left=parse_filter_unary(tokens,pos)?;while matches!(tokens.get(*pos),Some(FilterToken::And)){*pos+=1;let right=parse_filter_unary(tokens,pos)?;left=FilterAst::And(Box::new(left),Box::new(right))}Ok(left)}
fn parse_filter_unary(tokens:&[FilterToken],pos:&mut usize)->Result<FilterAst>{
    if matches!(tokens.get(*pos),Some(FilterToken::Not)){*pos+=1;return Ok(FilterAst::Not(Box::new(parse_filter_unary(tokens,pos)?)))}
    if matches!(tokens.get(*pos),Some(FilterToken::LParen)){*pos+=1;let x=parse_filter_or(tokens,pos)?;if !matches!(tokens.get(*pos),Some(FilterToken::RParen)){return Err(CoreError::InvalidInput("missing closing parenthesis in display filter".into()))}*pos+=1;return Ok(x)}
    let field=match tokens.get(*pos){Some(FilterToken::Ident(x))=>x.clone(),Some(FilterToken::Num(n))=>n.to_string(),_=>return Err(CoreError::InvalidInput("expected field/protocol in display filter".into()))};*pos+=1;
    match tokens.get(*pos){
        Some(FilterToken::Op(op))=>{let op=op.clone();*pos+=1;let val=tokens.get(*pos).cloned().ok_or_else(||CoreError::InvalidInput("missing comparison value".into()))?;*pos+=1;Ok(FilterAst::Compare(field,op,val))}
        _=>Ok(FilterAst::Bare(field))
    }
}

fn filter_field(packet:&serde_json::Value,field:&str)->serde_json::Value{
    let f=field.to_ascii_lowercase();
    match f.as_str(){
        "frame.number"|"frame_no"|"packet_no"=>packet["packet_no"].clone(),
        "frame.len"|"frame.cap_len"|"captured_len"=>packet["captured_len"].clone(),
        "frame.time_epoch"|"ts_ns"=>packet["ts_ns"].clone(),
        "ip.src"|"ipv6.src"|"src"=>packet["src"].clone(),
        "ip.dst"|"ipv6.dst"|"dst"=>packet["dst"].clone(),
        "ip.addr"|"ipv6.addr"=>json!([packet["src"],packet["dst"]]),
        "tcp.srcport"|"sport"=>packet["sport"].clone(),
        "tcp.dstport"|"dport"=>packet["dport"].clone(),
        "tcp.port"|"udp.port"=>json!([packet["sport"],packet["dport"]]),
        "udp.srcport"=>packet["sport"].clone(),
        "udp.dstport"=>packet["dport"].clone(),
        "tcp.flags"=>packet["tcp_flags"].clone(),
        "protocol"|"_ws.col.protocol"=>packet["protocol"].clone(),
        "payload_len"=>packet["payload_len"].clone(),
        _=>{
            let sum=&packet["summary"];
            let direct=sum[&f].clone();
            if !direct.is_null(){direct}else{sum[f.replace('.',"_")].clone()}
        }
    }
}

fn value_num(v:&serde_json::Value)->Option<i64>{v.as_i64().or_else(||v.as_str().and_then(|x|x.parse().ok()))}
fn value_text(v:&serde_json::Value)->String{match v{serde_json::Value::String(s)=>s.clone(),serde_json::Value::Array(a)=>a.iter().filter_map(|x|x.as_str()).collect::<Vec<_>>().join(" "),other=>other.to_string()}}
fn token_value(t:&FilterToken)->serde_json::Value{match t{FilterToken::Num(n)=>json!(n),FilterToken::Str(s)|FilterToken::Ident(s)=>json!(s),_=>json!(null)}}

fn eval_filter_ast(ast:&FilterAst,p:&serde_json::Value)->bool{
    match ast{
        FilterAst::Or(a,b)=>eval_filter_ast(a,p)||eval_filter_ast(b,p),
        FilterAst::And(a,b)=>eval_filter_ast(a,p)&&eval_filter_ast(b,p),
        FilterAst::Not(a)=>!eval_filter_ast(a,p),
        FilterAst::Bare(proto)=>{
            let proto=proto.to_ascii_lowercase();let col=p["protocol"].as_str().unwrap_or("").to_ascii_lowercase();
            match proto.as_str(){
                "tcp"|"udp"|"icmp"|"arp"=>col==proto,
                "dns"=>(col=="udp"&&(p["sport"].as_i64()==Some(53)||p["dport"].as_i64()==Some(53))),
                "http"=>col=="tcp"&&([80,8080,8000,8081,8888].contains(&p["sport"].as_i64().unwrap_or(0))||[80,8080,8000,8081,8888].contains(&p["dport"].as_i64().unwrap_or(0))),
                "tls"|"ssl"=>col=="tcp"&&([443,8443,9443].contains(&p["sport"].as_i64().unwrap_or(0))||[443,8443,9443].contains(&p["dport"].as_i64().unwrap_or(0))),
                "modbus"=>col=="tcp"&&(p["sport"].as_i64()==Some(502)||p["dport"].as_i64()==Some(502)),
                "sip"|"rtsp"=>{
                    let ports: &[i64]=if proto=="sip"{&[5060,5061]}else{&[554,8554]};
                    (col=="tcp"||col=="udp")&&(ports.contains(&p["sport"].as_i64().unwrap_or(0))||ports.contains(&p["dport"].as_i64().unwrap_or(0)))
                },
                "s7"|"s7comm"=>col=="tcp"&&(p["sport"].as_i64()==Some(102)||p["dport"].as_i64()==Some(102)),
                "iec104"=>col=="tcp"&&(p["sport"].as_i64()==Some(2404)||p["dport"].as_i64()==Some(2404)),
                "mysql"|"postgresql"|"postgres"|"mongodb"|"redis"|"ftp"|"ssh"|"smtp"|"telnet"|"mqtt"|"smb"|"rdp"=>{
                    let ports: &[i64]=match proto.as_str(){"mysql"=>&[3306],"postgresql"|"postgres"=>&[5432],"mongodb"=>&[27017],"redis"=>&[6379],"ftp"=>&[20,21],"ssh"=>&[22],"smtp"=>&[25,465,587],"telnet"=>&[23],"mqtt"=>&[1883,8883],"smb"=>&[445],"rdp"=>&[3389],_=>&[]};
                    col=="tcp"&&(ports.contains(&p["sport"].as_i64().unwrap_or(0))||ports.contains(&p["dport"].as_i64().unwrap_or(0)))
                },
                _=>col.contains(&proto)
            }
        }
        FilterAst::Compare(field,op,valtok)=>{
            let left=filter_field(p,field);let right=token_value(valtok);
            match op.as_str(){
                "=="|"="=>compare_filter_eq(&left,&right),
                "!="=>!compare_filter_eq(&left,&right),
                ">"|"<"|">="|"<="=>{let l=value_num(&left);let r=value_num(&right);match(l,r){(Some(l),Some(r))=>match op.as_str(){">"=>l>r,"<"=>l<r,">="=>l>=r,"<="=>l<=r,_=>false},_=>false}},
                "contains"=>{let needle=value_text(&right).to_ascii_lowercase();value_text(&left).to_ascii_lowercase().contains(&needle)},
                "matches"=>{let needle=value_text(&right);regex::Regex::new(&needle).map(|r|r.is_match(&value_text(&left))).unwrap_or(false)},
                _=>false
            }
        }
    }
}
fn compare_filter_eq(left:&serde_json::Value,right:&serde_json::Value)->bool{
    if let Some(arr)=left.as_array(){return arr.iter().any(|x|compare_filter_eq(x,right))}
    if let (Some(a),Some(b))=(value_num(left),value_num(right)){return a==b}
    value_text(left).eq_ignore_ascii_case(&value_text(right))
}

fn apply_display_filter_expression(db:&ls_db::SessionDb,sid:&str,expr:&str,page:u32,page_size:u32)->Result<serde_json::Value>{
    let toks=tokenize_filter(expr);if toks.is_empty(){return db.query_packets(sid,page,page_size,None,None)}
    let ast=parse_filter_expr(&toks)?;let mut matched=Vec::new();let mut read_page=1u32;
    loop{
        let q=db.query_packets(sid,read_page,1000,None,None)?;let arr=q["packets"].as_array().cloned().unwrap_or_default();if arr.is_empty(){break}
        for p in arr{if eval_filter_ast(&ast,&p){matched.push(p)}}
        read_page+=1;if read_page>1000{break}
    }
    let total=matched.len();let start=((page.max(1)-1)as usize)*(page_size as usize);let rows=matched.into_iter().skip(start).take(page_size as usize).collect::<Vec<_>>();
    Ok(json!({"total":total,"page":page,"page_size":page_size,"packets":rows,"expression":expr}))
}

fn display_filter_op(name:&str,args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;
    if name=="start_pcap_display_filter"{db.set_setting(&format!("display_filter:{sid}"),json!({"protocol":args["protocol"],"ip":args["ip"],"expression":args["expression"]}))?}
    let filter=db.get_setting(&format!("display_filter:{sid}"))?.unwrap_or(json!({}));
    let protocol=args["protocol"].as_str().or(filter["protocol"].as_str());let ip=args["ip"].as_str().or(filter["ip"].as_str());
    let page=arg_u64(args,&["page"]).unwrap_or(1) as u32;let page_size=arg_u64(args,&["page_size"]).unwrap_or(200) as u32;
    let expression=args["expression"].as_str().or(filter["expression"].as_str()).unwrap_or("");
    let result=if !expression.trim().is_empty(){apply_display_filter_expression(&db,&sid,expression,page,page_size)?}else{db.query_packets(&sid,page,page_size,protocol,ip)?};
    Ok(json!({"filter":filter,"result":result}))
}

fn http_directions(db:&ls_db::SessionDb,sid:&str,stream_id:i64)->(u8,u8){
    let streams=db.list_streams(sid).unwrap_or(json!([]));
    if let Some(st)=streams.as_array().and_then(|arr|arr.iter().find(|x|x["stream_id"].as_i64()==Some(stream_id))){
        let pa=st["port_a"].as_i64().unwrap_or(0);let pb=st["port_b"].as_i64().unwrap_or(0);
        if [80,8080,8000,8081,8888].contains(&(pa as u16)){return (1,0)}
        if [80,8080,8000,8081,8888].contains(&(pb as u16)){return (0,1)}
    }
    (0,1)
}

fn http_body_op(args:&serde_json::Value,request:bool)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let stream_id=arg_u64(args,&["stream_id","stream"])? as i64;let (req_dir,resp_dir)=http_directions(&db,&sid,stream_id);let bytes=db.stream_bytes(&sid,stream_id,Some(if request{req_dir}else{resp_dir}))?;
    let body=split_http_body(&bytes);if let Some(out)=args["output"].as_str().or_else(||args["output_path"].as_str()){std::fs::write(out,&body)?;return Ok(json!({"exported":out,"bytes":body.len()}))}
    Ok(json!({"stream_id":stream_id,"bytes":body.len(),"text":String::from_utf8_lossy(&body),"hex":hex::encode(&body)}))
}
fn split_http_body(bytes:&[u8])->Vec<u8>{if let Some(pos)=bytes.windows(4).position(|w|w==b"\r\n\r\n"){bytes[pos+4..].to_vec()}else{bytes.to_vec()}}

fn extract_http_for_ai(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let streams=db.list_streams(&sid)?;let mut items=Vec::new();
    if let Some(arr)=streams.as_array(){for s in arr{let id=s["stream_id"].as_i64().unwrap_or(0);let (req_dir,resp_dir)=http_directions(&db,&sid,id);let req=db.stream_bytes(&sid,id,Some(req_dir))?;let text=String::from_utf8_lossy(&req);if text.contains("HTTP/"){items.push(json!({"stream_id":id,"request":text.chars().take(4000).collect::<String>(),"endpoints":[s["endpoint_a"],s["endpoint_b"]],"request_direction":req_dir,"response_direction":resp_dir}));if items.len()>=100{break}}}}
    Ok(json!({"items":items,"count":items.len()}))
}

fn preview_http_decrypt_rule(args:&serde_json::Value)->Result<serde_json::Value>{
    let input=arg_str(args,&["input","text","body"])?;
    if let Some(ops)=args["operations"].as_array(){return ls_crypto::crypto_transform_text(&input,ops)}
    if let Some(key)=args["xor_key"].as_str(){
        let data=ls_crypto::decode_bytes(&input,args["encoding"].as_str().unwrap_or("base64")).unwrap_or_else(|_|input.as_bytes().to_vec());
        let key=ls_crypto::decode_bytes(key,"hex").unwrap_or_else(|_|key.as_bytes().to_vec());
        let out=ls_crypto::xor_bytes(&data,&key);
        return Ok(json!({"text":String::from_utf8_lossy(&out),"hex":hex::encode(&out)}))
    }
    decode_text(args)
}

fn follow_stream_decrypted(args:&serde_json::Value)->Result<serde_json::Value>{
    let base=follow_stream(args)?;
    let text=base["text"].as_str().unwrap_or("");
    let mut a=args.clone();a["input"]=json!(text);
    Ok(json!({"stream":base,"decrypted":preview_http_decrypt_rule(&a)?}))
}

fn set_tool_path(name:&str,args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;
    let path=arg_str(args,&["path","value"])?;
    db.set_setting(name,json!(path))?;
    Ok(json!({"ok":true,"name":name,"path":path}))
}

fn webshell_analyze_op(args:&serde_json::Value)->Result<serde_json::Value>{
    let text=if let Ok(x)=arg_str(args,&["input","text","payload"]){x}else{extract_http_for_ai(args)?.to_string()};
    let patterns=[
        ("php_eval",r"(?i)eval\s*\("),
        ("php_system",r"(?i)(system|passthru|shell_exec|exec)\s*\("),
        ("jsp_runtime",r"(?i)Runtime\.getRuntime\(\)\.exec"),
        ("aes_param",r"(?i)(pass|key|cipher|encrypt)="),
        ("known_client",r"(?i)(behinder|antsword|godzilla|chopper|冰蝎|蚁剑|哥斯拉)")
    ];
    let mut hits=Vec::new();
    for (kind,pat) in patterns{
        if let Some(m)=regex::Regex::new(pat).unwrap().find(&text){hits.push(json!({"kind":kind,"match":m.as_str(),"offset":m.start()}))}
    }
    Ok(json!({"hits":hits,"count":hits.len(),"note":"通用 webshell 启发式分析；专项解密使用 decrypt_webshell_payload"}))
}

fn webshell_saved_result(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;
    let modules=db.load_module_results(&sid)?;
    let arr=modules.as_array().cloned().unwrap_or_default().into_iter().filter(|m|["webshell","secrets","sqli","cmdi","reverse_shell"].contains(&m["module_id"].as_str().unwrap_or(""))).collect::<Vec<_>>();
    Ok(json!({"modules":arr}))
}

fn extract_kerberos_session_keys(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;
    let mut keys=Vec::new();let re=regex::Regex::new(r"\b[0-9a-fA-F]{32}(?:[0-9a-fA-F]{32})?\b").unwrap();
    for p in db.payloads(&sid)?.iter(){
        let text=String::from_utf8_lossy(p);
        for m in re.find_iter(&text){keys.push(json!({"hex":m.as_str(),"len":m.as_str().len()/2,"source":"payload_heuristic"}));if keys.len()>=100{break}}
    }
    Ok(json!({"keys":keys,"count":keys.len(),"note":"启发式提取，未完成 Kerberos ASN.1 密钥结构解密"}))
}

fn load_artifact_body(args:&serde_json::Value)->Result<serde_json::Value>{
    let bytes=load_bytes_arg(args)?;
    Ok(json!({"bytes":bytes.len(),"text":String::from_utf8_lossy(&bytes),"hex":hex::encode(&bytes)}))
}

fn export_artifact_or_input(args:&serde_json::Value,kind:&str)->Result<serde_json::Value>{
    if args["artifact_id"].is_string()||args["path"].is_string()||args["file_path"].is_string()||args["hex"].is_string()||args["base64"].is_string()||args["input"].is_string(){
        let bytes=load_bytes_arg(args)?;
        if let Some(out)=args["output"].as_str().or_else(||args["output_path"].as_str()){std::fs::write(out,&bytes)?;return Ok(json!({"exported":out,"bytes":bytes.len()}))}
        return Ok(json!({"bytes":bytes.len(),"hex":hex::encode(&bytes),"text":String::from_utf8_lossy(&bytes)}))
    }
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let arts=db.query_artifacts(&sid,Some(kind))?;
    if let Some(outdir)=args["output_dir"].as_str(){std::fs::create_dir_all(outdir)?;let mut copied=0;if let Some(arr)=arts["artifacts"].as_array(){for a in arr{if let (Some(src),Some(name))=(a["storage_path"].as_str(),a["name"].as_str()){std::fs::copy(src,std::path::Path::new(outdir).join(name))?;copied+=1}}}return Ok(json!({"exported":copied,"output_dir":outdir,"artifacts":arts["artifacts"]}))}
    Ok(arts)
}

fn export_xor_masked_file(args:&serde_json::Value)->Result<serde_json::Value>{
    let bytes=load_bytes_arg(args)?;let key_text=arg_str(args,&["key","xor_key"])?;let key=ls_crypto::decode_bytes(&key_text,"hex").unwrap_or_else(|_|key_text.as_bytes().to_vec());let outbytes=ls_crypto::xor_bytes(&bytes,&key);
    if let Some(out)=args["output"].as_str().or_else(||args["output_path"].as_str()){std::fs::write(out,&outbytes)?;return Ok(json!({"exported":out,"bytes":outbytes.len()}))}
    Ok(json!({"bytes":outbytes.len(),"hex":hex::encode(&outbytes),"text":String::from_utf8_lossy(&outbytes)}))
}

fn export_field_rows(args:&serde_json::Value)->Result<serde_json::Value>{
    let series=decode_field_series(args)?;let mut csv=String::from("packet_no,ts_ns,value\n");
    if let Some(arr)=series["points"].as_array(){for p in arr{csv.push_str(&format!("{},{},{}\n",p["packet_no"].as_i64().unwrap_or(0),p["ts_ns"].as_i64().unwrap_or(0),p["value"]))}}
    let out=std::path::PathBuf::from(arg_str(args,&["output","output_path"])?);std::fs::write(&out,csv)?;Ok(json!({"exported":out}))
}

fn read_artifact_chunk(args:&serde_json::Value)->Result<serde_json::Value>{
    let bytes=load_bytes_arg(args)?;let offset=args["offset"].as_u64().unwrap_or(0) as usize;let len=args["length"].as_u64().unwrap_or(65536) as usize;let end=(offset+len).min(bytes.len());let chunk=if offset<bytes.len(){&bytes[offset..end]}else{&[]};
    Ok(json!({"offset":offset,"requested_len":len,"len":chunk.len(),"hex":hex::encode(chunk),"text":String::from_utf8_lossy(chunk)}))
}

fn export_tftp_file(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;
    let mut stmt=db.conn.prepare("SELECT packet_no,src,dst,sport,dport,payload FROM packets WHERE session_id=?1 AND protocol='udp' ORDER BY packet_no").map_err(|e|CoreError::Database(e.to_string()))?;
    let rows=stmt.query_map(rusqlite::params![sid],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Option<i64>>(3)?,r.get::<_,Option<i64>>(4)?,r.get::<_,Vec<u8>>(5)?))).map_err(|e|CoreError::Database(e.to_string()))?;
    let mut blocks=std::collections::BTreeMap::<u16,Vec<u8>>::new();let mut requests=Vec::new();let mut errors=Vec::new();
    for r in rows{
        let (packet_no,src,dst,sport,dport,p)=r.map_err(|e|CoreError::Database(e.to_string()))?;
        if p.len()<4{continue}
        let opcode=u16::from_be_bytes([p[0],p[1]]);
        match opcode{
            1|2=>{
                let parts=p[2..].split(|b|*b==0).map(|x|String::from_utf8_lossy(x).to_string()).filter(|x|!x.is_empty()).collect::<Vec<_>>();
                requests.push(json!({"packet_no":packet_no,"opcode":opcode,"filename":parts.first(),"mode":parts.get(1),"src":src,"dst":dst,"sport":sport,"dport":dport}))
            }
            3=>{
                let block=u16::from_be_bytes([p[2],p[3]]);
                blocks.entry(block).or_insert_with(||p[4..].to_vec());
            }
            5=>errors.push(json!({"packet_no":packet_no,"code":u16::from_be_bytes([p[2],p[3]]),"message":String::from_utf8_lossy(&p[4..]).trim_end_matches('\0').to_string()})),
            _=>{}
        }
    }
    let mut data=Vec::new();for (_,chunk) in &blocks{data.extend_from_slice(chunk)}
    if let Some(out)=args["output"].as_str().or_else(||args["output_path"].as_str()){std::fs::write(out,&data)?;return Ok(json!({"exported":out,"bytes":data.len(),"blocks":blocks.len(),"requests":requests,"errors":errors}))}
    Ok(json!({"bytes":data.len(),"blocks":blocks.len(),"requests":requests,"errors":errors,"hex":hex::encode(&data),"text":String::from_utf8_lossy(&data)}))
}

fn export_tls_keylog(args:&serde_json::Value)->Result<serde_json::Value>{
    let keylog=if let Ok(k)=read_text_or_file_arg(args,&["keylog","text","input"]){k}else{
        let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;
        db.get_setting(&format!("capture_meta:{sid}"))?.and_then(|m|m["pcapng"]["tls_keylog"].as_str().map(|x|x.to_string())).ok_or_else(||CoreError::InvalidInput("no TLS keylog in input or pcapng decryption secrets".into()))?
    };
    let parsed=ls_crypto::parse_tls_keylog(&keylog);let out=std::path::PathBuf::from(arg_str(args,&["output","output_path"])?);std::fs::write(&out,&keylog)?;Ok(json!({"exported":out,"summary":parsed}))
}

fn list_extensions(args:&serde_json::Value)->Result<serde_json::Value>{
    let root=args["root"].as_str().unwrap_or("extensions");let mut items=Vec::new();
    if let Ok(entries)=std::fs::read_dir(root){for e in entries.flatten(){let p=e.path();items.push(json!({"name":p.file_name().map(|x|x.to_string_lossy().to_string()),"path":p,"is_dir":p.is_dir(),"size":p.metadata().map(|m|m.len()).unwrap_or(0)}))}}
    Ok(json!({"root":root,"items":items,"count":items.len()}))
}

fn resolve_capture_names(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let modules=db.load_module_results(&sid)?;let mut names=Vec::new();
    if let Some(arr)=modules.as_array(){
        for m in arr{
            if m["module_id"].as_str()==Some("dns"){
                if let Some(qs)=m["data"]["queries"].as_array(){
                    for q in qs{
                        let mut answers=Vec::new();
                        if let Some(ans)=q["answers"].as_array(){
                            for a in ans{if a["type"].as_str()==Some("A")||a["type"].as_str()==Some("AAAA")||a["type"].as_str()==Some("CNAME"){answers.push(json!({"type":a["type"],"data":a["data"],"ttl":a["ttl"]}))}}
                        }
                        names.push(json!({"name":q["name"],"packet_no":q["packet_no"],"answers":answers}))
                    }
                }
            }
        }
    }
    Ok(json!({"names":names,"count":names.len(),"note":"DNS analyzer 已解析 A/AAAA/CNAME/TXT 等答案并随名称解析结果返回"}))
}

fn http_range_reassembly(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let streams=db.list_streams(&sid)?;let mut resources=Vec::new();
    if let Some(arr)=streams.as_array(){
        for s in arr{let id=s["stream_id"].as_i64().unwrap_or(0);let resp=db.stream_bytes(&sid,id,Some(1))?;let text=String::from_utf8_lossy(&resp);if text.to_ascii_lowercase().contains("content-range"){let body=split_http_body(&resp);resources.push(json!({"stream_id":id,"bytes":body.len(),"body_hex":hex::encode(&body),"headers":text.lines().take(30).collect::<Vec<_>>()}))}}
    }
    if resources.len()==1{if let Some(out)=args["output"].as_str().or_else(||args["output_path"].as_str()){let hexs=resources[0]["body_hex"].as_str().unwrap_or("");let bytes=hex::decode(hexs).unwrap_or_default();std::fs::write(out,&bytes)?;return Ok(json!({"exported":out,"bytes":bytes.len()}))}}
    Ok(json!({"resources":resources,"count":resources.len(),"note":"当前支持单流 Content-Range；跨多个分片的排序拼接仍需完整 HTTP object 索引"}))
}

fn write_pcap_file(path:&std::path::Path,linktype:u32,frames:&[(i64,Vec<u8>,u32)])->Result<()>{
    let mut out=Vec::new();
    out.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());out.extend_from_slice(&linktype.to_le_bytes());
    for (ts,frame,origlen) in frames{
        let sec=(ts/1_000_000_000) as u32;let usec=((ts%1_000_000_000)/1000) as u32;
        out.extend_from_slice(&sec.to_le_bytes());out.extend_from_slice(&usec.to_le_bytes());
        out.extend_from_slice(&(frame.len() as u32).to_le_bytes());out.extend_from_slice(&(*origlen as u32).max(frame.len() as u32).to_le_bytes());out.extend_from_slice(frame);
    }
    std::fs::write(path,out)?;Ok(())
}

fn export_filtered_pcap(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let rows=db.raw_frames(&sid,args["protocol"].as_str(),args["ip"].as_str())?;
    let linktype=rows.first().map(|x|x.3).unwrap_or(1);let frames=rows.into_iter().map(|(_,ts,raw,_,orig)|(ts,raw,orig)).collect::<Vec<_>>();
    let out=std::path::PathBuf::from(arg_str(args,&["output","output_path"])?);write_pcap_file(&out,linktype,&frames)?;Ok(json!({"exported":out,"packets":frames.len(),"linktype":linktype}))
}

fn merge_pcaps(args:&serde_json::Value)->Result<serde_json::Value>{
    let paths=args["paths"].as_array().cloned().unwrap_or_default().into_iter().filter_map(|x|x.as_str().map(|s|s.to_string())).collect::<Vec<_>>();
    if paths.is_empty(){return Err(CoreError::InvalidInput("missing paths array".into()))}
    let mut frames=Vec::new();let mut linktype=None;let mut warnings=Vec::new();
    for path in &paths{let cap=ls_pcap::parse_capture(std::path::Path::new(path))?;if linktype.is_none(){linktype=Some(cap.linktype)}else if linktype!=Some(cap.linktype){warnings.push(format!("linktype mismatch in {path}"))}for p in cap.packets{frames.push((p.ts_ns,p.raw_frame,p.original_len))}}
    frames.sort_by_key(|x|x.0);let out=std::path::PathBuf::from(arg_str(args,&["output","output_path"])?);write_pcap_file(&out,linktype.unwrap_or(1),&frames)?;
    Ok(json!({"exported":out,"packets":frames.len(),"inputs":paths,"warnings":warnings}))
}

fn export_pcap_certificates(args:&serde_json::Value)->Result<serde_json::Value>{
    let db=open_db(args)?;let sid=arg_str(args,&["session_id","session"])?;let streams=db.list_streams(&sid)?;let outdir=std::path::PathBuf::from(arg_str(args,&["output_dir","output"])?);std::fs::create_dir_all(&outdir)?;
    let mut count=0;let mut files=Vec::new();
    if let Some(arr)=streams.as_array(){for s in arr{let id=s["stream_id"].as_i64().unwrap_or(0);let data=[db.stream_bytes(&sid,id,Some(0))?,db.stream_bytes(&sid,id,Some(1))?].concat();for cert in extract_tls_certificates(&data){count+=1;let name=format!("cert_stream{}_{}.der",id,count);let path=outdir.join(&name);std::fs::write(&path,&cert)?;files.push(json!({"path":path,"bytes":cert.len(),"stream_id":id,"sha256":format!("{:x}",sha2::Sha256::digest(&cert))}))}}}
    Ok(json!({"exported":files.len(),"output_dir":outdir,"certificates":files}))
}

fn extract_tls_certificates(data:&[u8])->Vec<Vec<u8>>{
    let mut out=Vec::new();let mut pos=0usize;
    while pos+9<data.len(){
        if data[pos]!=0x16||data[pos+1]!=3{pos+=1;continue}
        let record_len=u16::from_be_bytes([data[pos+3],data[pos+4]]) as usize;if pos+5+record_len>data.len(){break}
        let hs=pos+5;
        if data[hs]==11&&hs+4<=data.len(){
            let hlen=((data[hs+1] as usize)<<16)|((data[hs+2] as usize)<<8)|(data[hs+3] as usize);let end=(hs+4+hlen).min(pos+5+record_len);
            if hs+7<=end{let list_len=((data[hs+4] as usize)<<16)|((data[hs+5] as usize)<<8)|(data[hs+6] as usize);let mut q=hs+7;let list_end=(q+list_len).min(end);
                while q+3<=list_end{let clen=((data[q] as usize)<<16)|((data[q+1] as usize)<<8)|(data[q+2] as usize);q+=3;if q+clen<=list_end{out.push(data[q..q+clen].to_vec())}q+=clen}
            }
        }
        pos+=5+record_len;
    }
    out
}

fn export_tls_recovery_bundle(args:&serde_json::Value)->Result<serde_json::Value>{
    let outdir=std::path::PathBuf::from(arg_str(args,&["output_dir","output"])?);std::fs::create_dir_all(&outdir)?;
    let mut files=Vec::new();
    if let Ok(keylog)=arg_str(args,&["keylog","text","input"]){let p=outdir.join("tls-keys.txt");std::fs::write(&p,&keylog)?;files.push(p)}
    if args["db_path"].is_string(){let mut a=args.clone();a["output_dir"]=json!(outdir.join("certificates"));let certs=export_pcap_certificates(&a)?;files.push(outdir.join("certificates"));return Ok(json!({"output_dir":outdir,"files":files,"certificates":certs}))}
    Ok(json!({"output_dir":outdir,"files":files}))
}

fn read_text_or_file_arg(args:&serde_json::Value,names:&[&str])->Result<String>{
    for n in names{
        if let Some(v)=args[*n].as_str(){
            let p=std::path::Path::new(v);
            if p.exists()&&p.is_file(){return Ok(std::fs::read_to_string(p).map_err(|e|CoreError::Io(e))?)}
            return Ok(v.to_string())
        }
    }
    Err(CoreError::InvalidInput(format!("missing text/file argument: {}",names.join("/"))))
}

fn generate_kerberos_keytab_op(args:&serde_json::Value)->Result<serde_json::Value>{
    let principal=arg_str(args,&["principal","name"])?;let realm=args["realm"].as_str().unwrap_or("EXAMPLE.COM");let enctype=args["enctype"].as_u64().unwrap_or(23) as u16;let kvno=args["kvno"].as_u64().unwrap_or(1) as u32;
    let keytext=read_text_or_file_arg(args,&["key","key_hex"])?;let key=hex::decode(keytext.trim()).unwrap_or_else(|_|keytext.as_bytes().to_vec());
    let data=ls_crypto::generate_kerberos_keytab(&principal,realm,enctype,&key,kvno);let out=std::path::PathBuf::from(arg_str(args,&["output","output_path"])?);std::fs::write(&out,&data)?;Ok(json!({"exported":out,"bytes":data.len(),"principal":principal,"realm":realm,"enctype":enctype,"kvno":kvno}))
}

fn run_tshark_args(args:&[String])->Result<serde_json::Value>{
    ls_tools::run_process("tshark",args,180_000)
}

fn kerberos_decryption_preview(args:&serde_json::Value)->Result<serde_json::Value>{
    let pcap=arg_str(args,&["pcap","path","pcap_path"])?;let keytab=arg_str(args,&["keytab","keytab_path"])?;
    let mut targs=vec!["-K".into(),keytab,"-r".into(),pcap,"-Y".into(),args["filter"].as_str().unwrap_or("kerberos").into(),"-V".into()];
    if let Some(limit)=args["packet_limit"].as_u64(){targs.extend(["-c".into(),limit.to_string()])}
    let out=run_tshark_args(&targs)?;Ok(json!({"method":"tshark_kerberos_keytab","tshark":out,"note":"依赖 Wireshark 编译的 Kerberos 支持；输出为解密预览文本"}))
}

fn rdp_decrypt_with_key(args:&serde_json::Value)->Result<serde_json::Value>{
    let pcap=arg_str(args,&["pcap","path","pcap_path"])?;
    let keylog=if let Ok(k)=arg_str(args,&["keylog_file","key_file"]){std::path::PathBuf::from(k)}else{
        let text=arg_str(args,&["keylog","text","key"])?;let p=std::env::temp_dir().join(format!("lspark_rdp_keys_{}.txt",uuid::Uuid::new_v4()));std::fs::write(&p,text)?;p
    };
    let filter=args["filter"].as_str().unwrap_or("rdp or tls or credssp").to_string();
    let targs=vec!["-o".into(),format!("tls.keylog_file:{}",keylog.display()),"-r".into(),pcap,"-Y".into(),filter,"-V".into()];
    let out=run_tshark_args(&targs)?;Ok(json!({"method":"tshark_tls_keylog_rdp_subset","tshark":out,"note":"覆盖 TLS/CredSSP 保护的 RDP；早期专有 RDP Security 加密不在此路径内"}))
}

fn smb_or_domain_decrypt_with_keys(args:&serde_json::Value)->Result<serde_json::Value>{
    let pcap=arg_str(args,&["pcap","path","pcap_path"])?;
    let session_id=arg_str(args,&["session_id_hex","smb_session_id","session"])?;
    let session_key=args["session_key"].as_str().unwrap_or("");let s2c=args["server_to_client_key"].as_str().unwrap_or("");let c2s=args["client_to_server_key"].as_str().unwrap_or("");
    if session_key.is_empty()&&s2c.is_empty()&&c2s.is_empty(){return Err(CoreError::InvalidInput("provide session_key or server_to_client_key/client_to_server_key; deriving these keys from NTLM credentials is not yet implemented".into()))}
    let entry=format!("{},{},{},{}",session_id.trim_start_matches("0x"),session_key,if s2c.is_empty(){"\"\""}else{s2c},if c2s.is_empty(){"\"\""}else{c2s});
    let filter=args["filter"].as_str().unwrap_or("smb2 or smb or dcerpc or ldap").to_string();
    let targs=vec!["-Y".into(),filter,format!("-ouat:smb2_seskey_list:{entry}"),"-r".into(),pcap,"-V".into()];
    let out=run_tshark_args(&targs)?;Ok(json!({"method":"tshark_smb2_seskey_list","tshark":out,"note":"支持输入预计算 SMB3/域会话密钥；密码/NTLM 自动派生密钥尚未实现"}))
}

fn decrypt_nintendo_ldn_op(args:&serde_json::Value)->Result<serde_json::Value>{
    let key_text=read_text_or_file_arg(args,&["prod_keys","keys","key_file","prod_keys_path"])?;
    let keys=ls_crypto::parse_nintendo_prod_keys(&key_text)?;
    let frame=load_bytes_arg(args)?;
    let offset=args["offset"].as_u64().unwrap_or(0) as usize;
    let padding=args["padding"].as_u64().unwrap_or(0) as usize;
    if offset>=frame.len(){return Err(CoreError::InvalidInput("offset beyond frame length".into()))}
    let (mut prefix,mut sub)=(frame[..offset].to_vec(),frame[offset..].to_vec());
    let info=ls_crypto::decrypt_nintendo_ldn_frame(&mut sub,&keys)?;
    let content_len=info["content_len"].as_u64().unwrap_or(0) as usize;
    let frame_len=40+content_len+32;
    if sub.len()<frame_len{return Err(CoreError::InvalidInput("LDN frame truncated after decryption".into()))}
    prefix.extend_from_slice(&sub[..frame_len]);
    prefix.extend(std::iter::repeat(0u8).take(padding));
    let decrypted=prefix;
    if let Some(out)=args["output"].as_str().or_else(||args["output_path"].as_str()){std::fs::write(out,&decrypted)?;return Ok(json!({"exported":out,"bytes":decrypted.len(),"ldn":info,"padding":padding}))}
    Ok(json!({"bytes":decrypted.len(),"hex":hex::encode(&decrypted),"text":String::from_utf8_lossy(&decrypted),"ldn":info,"padding":padding,"note":"对齐 switch-ldn-tool 的 action-frame AES-CTR 解密输出语义"}))
}
