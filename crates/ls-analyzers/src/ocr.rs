use std::path::PathBuf;

pub struct ImageOcrOutput{
    pub text:String,
    pub primary_text:String,
    pub engines:Vec<String>,
}

fn model_dir()->Option<PathBuf>{
    let mut candidates=Vec::new();
    if let Ok(v)=std::env::var("LS_OCR_MODEL_DIR"){candidates.push(PathBuf::from(v))}
    if let Some(home)=std::env::var_os("HOME").map(PathBuf::from){
        candidates.push(home.join(".local/share/lovelyspark-clone/ocrs"));
    }
    candidates.into_iter().find(|d|d.join("text-detection.onnx").is_file()&&d.join("text-recognition.onnx").is_file())
}

fn load_image(data:&[u8])->Option<image::RgbImage>{
    if data.len()>32*1024*1024{return None}
    let img=image::load_from_memory(data).ok()?.into_rgb8();
    let pixels=(img.width()as u64).saturating_mul(img.height()as u64);
    if img.width()<8||img.height()<8||img.width()>8192||img.height()>8192||pixels>32_000_000{return None}
    Some(img)
}

fn tesseract_available()->bool{
    use std::sync::OnceLock;
    static AVAILABLE:OnceLock<bool>=OnceLock::new();
    *AVAILABLE.get_or_init(||{
        std::process::Command::new("tesseract").arg("--version").stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().map(|s|s.success()).unwrap_or(false)
    })
}

fn png_bytes(img:&image::RgbImage)->Option<Vec<u8>>{
    let mut cur=std::io::Cursor::new(Vec::new());
    let dynimg=image::DynamicImage::ImageRgb8(img.clone());
    dynimg.write_to(&mut cur,image::ImageFormat::Png).ok()?;
    Some(cur.into_inner())
}

fn upscale_for_tesseract(img:&image::RgbImage)->image::RgbImage{
    // Tesseract is unreliable on very small CTF flag renders. Upscale only small
    // inputs; large photos/screens are already dense enough and resizing them
    // would just burn CPU.
    if img.width()>=800||img.height()>=160{return img.clone()}
    let scale=((1200usize/img.width().max(1)as usize).max(2)).min(8)as u32;
    image::imageops::resize(img,img.width()*scale,img.height()*scale,image::imageops::FilterType::Lanczos3)
}

fn tesseract_text(img:&image::RgbImage)->Option<String>{
    if !tesseract_available(){return None}
    let prepared=upscale_for_tesseract(img);
    let png=png_bytes(&prepared)?;
    let dir=std::env::temp_dir().join(format!("ls-ocr-{}-{}",std::process::id(),uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).ok()?;
    let input=dir.join("input.png");
    if std::fs::write(&input,&png).is_err(){let _=std::fs::remove_dir_all(&dir);return None}
    let output=std::process::Command::new("tesseract")
        .arg(&input).arg("stdout").args(["--psm","6"])
        .stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).output().ok();
    let _=std::fs::remove_dir_all(&dir);
    let output=output?;
    if !output.status.success(){return None}
    let text=String::from_utf8_lossy(&output.stdout).trim().to_string();
    if text.chars().filter(|c|c.is_ascii_alphanumeric()).count()>=3{Some(text)}else{None}
}

thread_local!{
    static OCRS_ENGINE:std::cell::RefCell<Option<ocrs::OcrEngine>>=const{std::cell::RefCell::new(None)};
}

fn load_ocrs_engine()->Option<ocrs::OcrEngine>{
    let dir=model_dir()?;
    let detection=rten::Model::load_file(dir.join("text-detection.onnx")).ok()?;
    let recognition=rten::Model::load_file(dir.join("text-recognition.onnx")).ok()?;
    ocrs::OcrEngine::new(ocrs::OcrEngineParams{detection_model:Some(detection),recognition_model:Some(recognition),..Default::default()}).ok()
}

fn ocrs_text(img:&image::RgbImage)->Option<String>{
    OCRS_ENGINE.with(|cell|{
        if cell.borrow().is_none(){*cell.borrow_mut()=load_ocrs_engine();}
        let borrowed=cell.borrow();
        let engine=borrowed.as_ref()?;
        let source=ocrs::ImageSource::from_bytes(img.as_raw(),img.dimensions()).ok()?;
        let input=engine.prepare_input(source).ok()?;
        let text=engine.get_text(&input).ok()?.trim().to_string();
        if text.chars().filter(|c|c.is_ascii_alphanumeric()).count()>=3{Some(text)}else{None}
    })
}

pub fn ocr_image(data:&[u8])->Option<ImageOcrOutput>{
    if std::env::var("LS_OCR").ok().map(|v|v=="0"||v.eq_ignore_ascii_case("false")).unwrap_or(false){return None}
    let img=load_image(data)?;
    let mut sections=Vec::new();let mut engines=Vec::new();
    let tess=tesseract_text(&img);
    if let Some(text)=tess.as_ref(){
        engines.push("tesseract".to_string());sections.push(format!("[tesseract]\n{text}"));
    }
    let mut primary=tess.clone().unwrap_or_default();
    // Running both neural OCR and tesseract on every embedded image would make
    // large captures needlessly slow. The pure-Rust model is the fallback for
    // missing/very sparse tesseract output, where it often still recovers noisy
    // SSTV/screen text.
    let tess_sparse=tess.as_ref().map(|x|x.chars().filter(|c|c.is_ascii_alphanumeric()).count()<8).unwrap_or(true);
    if tess_sparse{
        if let Some(text)=ocrs_text(&img){
            if primary.is_empty(){primary=text.clone()}
            engines.push("ocrs".to_string());sections.push(format!("[ocrs]\n{text}"));
        }
    }
    if sections.is_empty(){return None}
    Some(ImageOcrOutput{text:sections.join("\n"),primary_text:primary,engines})
}



fn common_word_score(token:&str)->i32{
    if token.is_empty(){return -8}
    let lower=token.to_ascii_lowercase();
    let known=matches!(lower.as_str(),
        "a"|"an"|"and"|"april"|"are"|"as"|"at"|"be"|"best"|"but"|"by"|"can"|"capture"|"code"|"congrats"|"congratulations"|"ctf"|"cyber"|"data"|"did"|"do"|"done"|"easy"|"flag"|"fool"|"fools"|"for"|"found"|"fun"|"get"|"good"|"got"|"great"|"hack"|"hacker"|"hard"|"have"|"hidden"|"hide"|"how"|"i"|"image"|"in"|"is"|"it"|"its"|"job"|"key"|"me"|"my"|"network"|"next"|"nice"|"no"|"not"|"now"|"of"|"on"|"one"|"or"|"packet"|"pass"|"password"|"pcap"|"please"|"really"|"secret"|"seriously"|"so"|"take"|"text"|"the"|"this"|"time"|"to"|"traffic"|"transfer"|"u"|"you"|"win"|"wire"|"with"|"wow"|"yes"|"your"
    );
    let len=token.chars().count() as i32;
    if known{return len*len+10}
    if len<=2&&token.chars().all(|c|c.is_ascii_alphabetic()){return 1}
    if len<=4{return -1}
    -(len.min(12))
}

fn segmentation_score(inner:&str)->i32{
    inner.split('_').map(common_word_score).sum()
}

fn join_wrapped_parts(parts:&[String])->String{
    if parts.is_empty(){return String::new()}
    let mut variants=vec![parts[0].clone()];
    for part in &parts[1..]{
        let mut next=Vec::new();
        for cur in variants{
            let fixed=cur.ends_with('_')||part.starts_with('_')||cur.is_empty()||part.is_empty();
            if fixed{
                let mut x=cur.clone();x.push_str(part);next.push(x);
            }else{
                let mut plain=cur.clone();plain.push_str(part);
                let mut underscored=cur;underscored.push('_');underscored.push_str(part);
                next.push(plain);next.push(underscored);
            }
        }
        variants=next;
    }
    variants.into_iter().max_by_key(|x|(segmentation_score(x),-((x.matches('_').count()) as i32))).unwrap_or_default()
}

fn multiline_flag_candidates(text:&str)->Vec<String>{
    let lines=text.lines().map(str::trim).filter(|x|!x.is_empty()).collect::<Vec<_>>();
    let start_re=regex::Regex::new(r"^([A-Za-z0-9][A-Za-z0-9_]{0,32})([\{\[\(\?])([[:print:]]{0,180})$").unwrap();
    let mut out=Vec::new();
    for (i,line) in lines.iter().enumerate(){
        let Some(caps)=start_re.captures(line)else{continue};
        let prefix=caps.get(1).map(|x|x.as_str()).unwrap_or("");
        let first=caps.get(3).map(|x|x.as_str()).unwrap_or("");
        if first.contains(['}',']',')'].as_ref()){continue}
        let mut parts=vec![first.chars().map(|c|if c.is_whitespace(){'_'}else{c}).collect::<String>()];
        let mut closed=false;
        for cont in lines.iter().skip(i+1).take(7){
            let mut part=cont.chars().map(|c|if c.is_whitespace(){'_'}else{c}).collect::<String>();
            if let Some(pos)=part.find(['}',']',')'].as_ref()){
                part.truncate(pos);
                closed=true;
                parts.push(part);
                break
            }
            // Skip isolated border/spur lines rather than treating them as text.
            if part.len()<=1&&!part.chars().next().map(|c|c.is_ascii_alphanumeric()||c=='_').unwrap_or(false){continue}
            if part.len()>180{break}
            parts.push(part);
        }
        if !closed{continue}
        let inner=join_wrapped_parts(&parts).trim().to_string();
        if inner.len()<4||inner.len()>256{continue}
        for case_inner in [inner.clone(),inner.to_ascii_lowercase()]{
            out.push(format!("{prefix}{{{case_inner}}}"));
        }
    }
    out
}

pub fn repaired_flag_lines(text:&str)->Vec<String>{
    repaired_flag_lines_with_case_preference(text,false)
}

pub fn repaired_flag_lines_with_case_preference(text:&str,prefer_lowercase:bool)->Vec<String>{
    let re=regex::Regex::new(r"(?i)\b([a-z0-9][a-z0-9_]{0,32})([\{\[\(\?])([^\{\}\[\]\(\)\r\n]{4,200})([\}\]\?)])").unwrap();
    let mut out=std::collections::BTreeSet::new();
    for caps in re.captures_iter(text){
        let prefix=caps.get(1).map(|x|x.as_str()).unwrap_or("");
        let opener=caps.get(2).map(|x|x.as_str()).unwrap_or("");
        let closer=caps.get(4).map(|x|x.as_str()).unwrap_or("");
        let raw_inner=caps.get(3).map(|x|x.as_str()).unwrap_or("").trim();
        if raw_inner.len()<4{continue}
        // OCR engines commonly turn low underscores into spaces and curly braces
        // into `?`/parentheses. Emit repaired variants in addition to the raw OCR;
        // strict downstream flag shape validation keeps random prose mostly out.
        let mut inner=raw_inner.chars().map(|c|if c.is_whitespace(){'_'}else{c}).collect::<String>();
        inner=inner.trim_matches(|c|c=='_'||c=='`'||c=='\'').to_string();
        if inner.len()<4{continue}
        let brace_like=opener!="{"||closer!="}"||raw_inner.chars().any(char::is_whitespace);
        if !brace_like{continue}
        for case_inner in [inner.clone(),inner.to_ascii_lowercase()]{
            out.insert(format!("{prefix}{{{case_inner}}}"));
        }
    }
    for candidate in multiline_flag_candidates(text){
        out.insert(candidate);
    }
    let mut items=out.into_iter().collect::<Vec<_>>();
    if prefer_lowercase{
        let lower=items.iter().map(|x|x.to_ascii_lowercase()).collect::<std::collections::BTreeSet<_>>();
        items.retain(|candidate|{
            let lowercase=candidate.to_ascii_lowercase();
            if *candidate==lowercase||!lower.contains(&lowercase){return true}
            let Some(inner)=candidate.find('{').and_then(|a|candidate.rfind('}').map(|b|&candidate[a+1..b]))else{return true};
            let letters=inner.chars().filter(|c|c.is_ascii_alphabetic()).count();
            let upper=inner.chars().filter(|c|c.is_ascii_uppercase()).count();
            let lower_count=inner.chars().filter(|c|c.is_ascii_lowercase()).count();
            // ocrs often uppercases one short lowercase word; in that shape the lowercase repair is much more trustworthy.
            !(upper>0&&lower_count>=6&&upper*5<=letters)
        });
    }
    items.into_iter().take(200).collect()
}

pub fn normalize_spaced_braces(text:&str)->String{
    let re=regex::Regex::new(r"(?i)(\b[a-z0-9][a-z0-9_]{0,32}\{)([^}\n]*\s[^}\n]*)(\})").unwrap();
    re.replace_all(text,|caps:&regex::Captures|{
        let inner=caps.get(2).map(|x|x.as_str()).unwrap_or("").chars().map(|c|if c.is_whitespace(){'_'}else{c}).collect::<String>();
        format!("{}{inner}}}",caps.get(1).map(|x|x.as_str()).unwrap_or(""))
    }).to_string()
}

pub fn provisioning_status()->serde_json::Value{
    serde_json::json!({
        "tesseract":tesseract_available(),
        "ocrs_model_dir":model_dir().map(|x|x.display().to_string()),
        "hint":"OCR is optional and offline. Run ls-cli download-ocr-model for the pure-Rust ocrs models; a system tesseract binary is used automatically when installed."
    })
}

#[cfg(test)]
mod tests{
    #[test]
    fn provisioning_status_is_json(){
        assert!(super::provisioning_status().is_object());
    }

    #[test]
    fn repairs_tesseract_space_and_ocrs_brace_errors(){
        let xs=super::repaired_flag_lines("TG20{rdp_transfer_is wicked}\nTG20?rdp transfer IS wicked}\n");
        assert!(xs.contains(&"TG20{rdp_transfer_is_wicked}".to_string()),"{xs:?}");
        assert!(xs.contains(&"TG20{rdp_transfer_IS_wicked}".to_string()),"{xs:?}");
        assert!(!xs.iter().any(|x|x.contains("rdptransferiswicked")),"{xs:?}");
        assert_eq!(super::normalize_spaced_braces("TG20{rdp_transfer_is wicked}"),"TG20{rdp_transfer_is_wicked}");
        let xs=super::repaired_flag_lines("uiuctf{time_to\n_take_april_fo\nols_seriously_\nnext_time}\n");
        assert!(xs.contains(&"uiuctf{time_to_take_april_fools_seriously_next_time}".to_string()),"{xs:?}");
        let xs=super::repaired_flag_lines_with_case_preference("TG20?rdp transfer IS wicked}\n",true);
        assert_eq!(xs,vec!["TG20{rdp_transfer_is_wicked}".to_string()]);
        let xs=super::repaired_flag_lines_with_case_preference("uiuctf(time to\ntake april fo\nols seriously_\nnext time)\n",true);
        assert!(xs.contains(&"uiuctf{time_to_take_april_fools_seriously_next_time}".to_string()),"{xs:?}");
        assert!(!xs.contains(&"uiuctf{time_totake_april_fools_seriously_next_time}".to_string()),"{xs:?}");
    }
}
