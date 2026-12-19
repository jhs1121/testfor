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

fn upscale_for_tesseract_filter(img:&image::RgbImage,filter:image::imageops::FilterType)->image::RgbImage{
    // Small CTF flag renders need magnification, but avoid exploding large photos.
    let pixels=(img.width()as u64).saturating_mul(img.height()as u64);
    if img.width()>=800||pixels>4_000_000{return img.clone()}
    let scale=((1200+img.width().max(1)-1)/img.width().max(1)).max(3).min(8);
    image::imageops::resize(img,img.width()*scale,img.height()*scale,filter)
}

fn upscale_for_tesseract(img:&image::RgbImage)->image::RgbImage{
    upscale_for_tesseract_filter(img,image::imageops::FilterType::Lanczos3)
}

fn threshold_variant(img:&image::RgbImage,invert:bool)->image::RgbImage{
    let mut out=image::RgbImage::new(img.width(),img.height());
    for (x,y,p) in img.enumerate_pixels(){
        let luma=(299u32*p[0]as u32+587u32*p[1]as u32+114u32*p[2]as u32)/1000;
        let v=if invert{255-luma}else{luma};
        let bw=if v<128{0u8}else{255u8};
        out.put_pixel(x,y,image::Rgb([bw,bw,bw]));
    }
    out
}

fn ocr_regions(img:&image::RgbImage)->Vec<image::RgbImage>{
    let h=img.height()as usize;let w=img.width();
    if h<=320{return vec![img.clone()]}
    let band=(h/3).clamp(160,320).min(h)as u32;
    let mut ys=vec![0u32,(img.height()-band)/2,img.height()-band];
    ys.sort_unstable();ys.dedup();
    ys.into_iter().map(|y|image::imageops::crop_imm(img,0,y,w,band).to_image()).collect()
}

fn run_tesseract_image(img:&image::RgbImage)->Option<String>{
    let png=png_bytes(img)?;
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

fn plausible_flag_candidate(candidate:&str)->bool{
    let re=regex::Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_]{0,32}\{([^\{\}]{4,120})\}$").unwrap();
    let Some(caps)=re.captures(candidate)else{return false};
    let inner=caps.get(1).map(|x|x.as_str()).unwrap_or("");
    let len=inner.chars().count();
    if !(4..=120).contains(&len){return false}
    let useful=inner.chars().filter(|c|c.is_ascii_alphanumeric()||*c=='_'||*c=='-').count();
    useful*4>=len*3
}

fn text_has_flag_shape(text:&str)->bool{
    let exact=regex::Regex::new(r"(?i)\b[a-z0-9][a-z0-9_]{1,32}\{[^\{\}\r\n]{4,200}\}").unwrap();
    exact.find_iter(text).any(|m|plausible_flag_candidate(m.as_str()))||repaired_flag_lines(text).iter().any(|x|plausible_flag_candidate(x))
}

fn high_frequency_noise(img:&image::RgbImage)->f64{
    let w=img.width()as usize;let h=img.height()as usize;
    if w<2||h<1{return 0.0}
    let step=((w*h)/120_000).max(1).isqrt().max(1);
    let mut diff=0usize;let mut total=0usize;
    for y in (0..h).step_by(step){
        for x in (0..w-1).step_by(step){
            let a=img.get_pixel(x as u32,y as u32);let b=img.get_pixel((x+1)as u32,y as u32);
            let d=(a[0]as i32-b[0]as i32).abs()+(a[1]as i32-b[1]as i32).abs()+(a[2]as i32-b[2]as i32).abs();
            if d>30{diff+=1}
            total+=1;
        }
    }
    if total==0{0.0}else{diff as f64/total as f64}
}

fn tesseract_texts(img:&image::RgbImage)->Vec<(&'static str,String)>{
    if !tesseract_available(){return Vec::new()}
    let mut out=Vec::<(&'static str,String)>::new();
    let pixels=(img.width()as u64).saturating_mul(img.height()as u64);
    let noisy=pixels>100_000&&high_frequency_noise(img)>0.24;
    let mut good=false;
    if !noisy{
        let prepared=upscale_for_tesseract(img);
        if let Some(text)=run_tesseract_image(&prepared){
            good=text_has_flag_shape(&text);
            out.push(("tesseract",text));
        }
    }
    // Bitplane and noisy stego renders often use white text on black/static-like
    // noise. A binary inverted view makes those readable; the non-inverted view
    // covers dark text on light noise. Horizontal bands keep large noisy images
    // fast and avoid letting the flag line drown in unrelated noise.
    if !good&&pixels<=4_000_000{
        let regions=ocr_regions(img);
        'polarity:for (label,invert) in [("tesseract_inverted_threshold",true),("tesseract_threshold",false)]{
            for region in &regions{
                let variant=upscale_for_tesseract_filter(&threshold_variant(region,invert),image::imageops::FilterType::CatmullRom);
                if let Some(text)=run_tesseract_image(&variant){
                    if out.iter().any(|(_,old)|*old==text){continue}
                    good=text_has_flag_shape(&text);
                    out.push((label,text));
                    if good{break 'polarity}
                }
            }
        }
    }
    if noisy&&!good{
        let prepared=upscale_for_tesseract(img);
        if let Some(text)=run_tesseract_image(&prepared){
            if !out.iter().any(|(_,old)|*old==text){out.push(("tesseract",text))}
        }
    }
    out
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
    let tess_sections=tesseract_texts(&img);
    for (label,text) in &tess_sections{
        engines.push(label.to_string());sections.push(format!("[{label}]\n{text}"));
    }
    let mut primary=tess_sections.iter().find(|(_,x)|text_has_flag_shape(x)).or_else(||tess_sections.first()).map(|(_,x)|x.clone()).unwrap_or_default();
    // Running both neural OCR and tesseract on every embedded image would make
    // large captures needlessly slow. The pure-Rust model is the fallback for
    // missing/very sparse tesseract output, where it often still recovers noisy
    // SSTV/screen text.
    let tess_sparse=tess_sections.first().map(|(_,x)|x.chars().filter(|c|c.is_ascii_alphanumeric()).count()<8).unwrap_or(true);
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
        let original_items=items.clone();
        items.retain(|candidate|{
            let lowercase=candidate.to_ascii_lowercase();
            let Some(inner)=candidate.find('{').and_then(|a|candidate.rfind('}').map(|b|&candidate[a+1..b]))else{return true};
            if *candidate==lowercase{
                // Long uppercase words are often intentional emphasis in visual flags
                // (`MAD` here), while one/two-letter uppercase artifacts are common
                // neural-OCR case noise (`IS` in the RDP sample). Do not emit a
                // duplicate lowercase form when a long-uppercase original survived.
                return !original_items.iter().any(|other|{
                    other!=candidate&&other.eq_ignore_ascii_case(candidate)&&other.find('{').and_then(|a|other.rfind('}').map(|b|&other[a+1..b])).map(|x|{
                        let mut best=0usize;let mut cur=0usize;
                        for c in x.chars(){if c.is_ascii_uppercase(){cur+=1;best=best.max(cur)}else{cur=0}}
                        best>=3
                    }).unwrap_or(false)
                });
            }
            if !lower.contains(&lowercase){return true}
            let letters=inner.chars().filter(|c|c.is_ascii_alphabetic()).count();
            let upper=inner.chars().filter(|c|c.is_ascii_uppercase()).count();
            let lower_count=inner.chars().filter(|c|c.is_ascii_lowercase()).count();
            // ocrs often uppercases one short lowercase word; in that shape the lowercase repair is much more trustworthy.
            !(upper>0&&lower_count>=6&&upper*5<=letters)
        });
    }
    items.retain(|x|plausible_flag_candidate(x));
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
        let xs=super::repaired_flag_lines_with_case_preference("flag?two MAD_spies)\n",true);
        assert_eq!(xs,vec!["flag{two_MAD_spies}".to_string()]);
        assert!(super::text_has_flag_shape("noise\nflag{two_MAD_spies}i7 noise"));
    }
}
