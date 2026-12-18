//! Recursive multi-layer decoding (cyberchef-lite) for CTF exfil channels.
//! Tries base64/hex/xor/reverse/zlib/urlencode layers recursively, scores by
//! printable ratio, file magic and flag patterns, returns the best plaintext chains.

use base64::Engine;
use serde_json::{json, Value};

pub fn printable_ratio(b: &[u8]) -> f64 {
    if b.is_empty() { return 0.0 }
    let n = b.len().min(400);
    b[..n].iter().filter(|c| c.is_ascii_graphic() || **c == b' ' || **c == 9 || **c == 10 || **c == 13).count() as f64 / n as f64
}

fn looks_utf16le(b: &[u8]) -> Option<String> {
    if b.len() < 8 { return None }
    let nul = b.iter().take(200).skip(1).step_by(2).filter(|x| **x == 0).count();
    if nul < 20 { return None }
    let u16v: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let s: String = u16v.iter().take(2000).map(|c| char::from_u32(*c as u32).unwrap_or('\u{fffd}')).collect();
    let good = s.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').count();
    if good as f64 / s.chars().count().max(1) as f64 > 0.6 { Some(s) } else { None }
}

fn xor_probe_sample(b: &[u8]) -> Vec<u8> {
    // Score representative windows rather than XOR-copying the whole blob 255 times.
    // Include middle/tail data because CTF secrets are often appended after bulk content.
    let mut sample=Vec::new();
    let take=|start:usize,len:usize,out:&mut Vec<u8>|{
        if start<b.len(){out.extend_from_slice(&b[start..b.len().min(start+len)])}
    };
    take(0,5*1024,&mut sample);
    if b.len()>7*1024{take(b.len()/2,1024,&mut sample)}
    if b.len()>8*1024{take(b.len().saturating_sub(2*1024),2*1024,&mut sample)}
    sample
}

fn try_xor_single(b: &[u8]) -> Option<(u8, Vec<u8>, f64)> {
    let sample=xor_probe_sample(b);
    let mut best: Option<(u8, f64)> = None;
    for k in 1u16..256 {
        let dec: Vec<u8> = sample.iter().map(|v| v ^ (k as u8)).collect();
        let pr = printable_ratio(&dec);
        // flag/common-token bonus: punctuation-heavy intermediates otherwise mislead key selection
        let mut score = pr;
        let low: Vec<u8> = dec.iter().take(300).map(|c| c.to_ascii_lowercase()).collect();
        for tok in [b"select" as &[u8], b"http", b"the ", b"pass", b"user", b"powershell", b"cmd", b"#!/", b"<?", b"function"] {
            if low.windows(tok.len()).any(|w| w == tok) { score += 0.5; break }
        }
        if pr > 0.6 && best.as_ref().map(|(_, p)| score > *p).unwrap_or(true) {
            best = Some((k as u8, score));
        }
    }
    let (k,mut score)=best?;
    let decoded:Vec<u8>=b.iter().map(|v|v^k).collect();
    if flag_hit(&decoded).is_some(){score+=2.0}
    Some((k,decoded,score))
}

fn try_xor_utf16(b: &[u8]) -> Option<(u8, Vec<u8>, f64)> {
    // xor with single byte on data that is utf16le plaintext: high bytes of ascii chars are key itself
    let mut freq = [0u32; 256];
    for x in b.iter().skip(1).step_by(2).take(600) { freq[*x as usize] += 1; }
    let (k, cnt) = freq.iter().enumerate().max_by_key(|(_, c)| *c).map(|(i, c)| (i, *c)).unwrap_or((0, 0));
    if k == 0 || cnt < 12 { return None }
    let dec: Vec<u8> = b.iter().map(|v| v ^ (k as u8)).collect();
    let u16v: Vec<u16> = dec.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let s: String = u16v.iter().take(400).map(|c| char::from_u32(*c as u32).unwrap_or('\u{fffd}')).collect();
    let good = s.chars().filter(|c| c.is_ascii_graphic() || *c == ' ').count() as f64 / s.chars().count().max(1) as f64;
    if good > 0.6 { Some((k as u8, dec, good)) } else { None }
}

fn hamming(a: &[u8], b: &[u8]) -> u32 {
    a.iter().zip(b.iter()).map(|(x, y)| (x ^ y).count_ones()).sum()
}

/// repeating-key xor crack: brute-force all keysizes 2-24, per-column chi-squared key,
/// final keysize selection by common-english-word density (small keysizes overfit otherwise)
pub fn try_xor_repeating(b: &[u8]) -> Option<(Vec<u8>, Vec<u8>, f64)> {
    if b.len() < 60 || b.len() > 1024 * 1024 { return None }
    let eng: &[(u8, f64)] = &[(b' ', 18.3), (b'e', 10.3), (b't', 7.5), (b'a', 6.5), (b'o', 6.2), (b'i', 5.7), (b'n', 5.7), (b's', 5.3), (b'h', 4.9), (b'r', 4.9), (b'd', 3.3), (b'l', 3.3), (b'u', 2.3), (b'c', 2.2), (b'm', 2.0), (b'w', 1.7), (b'f', 1.7), (b'g', 1.6), (b'y', 1.4), (b'p', 1.5), (b'b', 1.3)];
    let words: &[&[u8]] = &[b" the ", b"the ", b" the", b"ing", b" and ", b"you", b"flag{", b"ctf{", b"pass", b" is ", b"tion", b"ent", b" th"];
    // Cheap keysize preselection: repeating-key XOR preserves the high per-column
    // index-of-coincidence of natural language, while compressed/random noise stays flat.
    let sample_len=b.len().min(8192);
    let sample=&b[..sample_len];
    let mut ic_scores=Vec::<(f64,usize)>::new();
    for ks in 2..=24usize{
        if sample.len()<ks*8{break}
        let mut total=0f64;let mut cols=0usize;
        for pos in 0..ks{
            let mut freq=[0usize;256];let mut n=0usize;
            for v in sample.iter().skip(pos).step_by(ks).take(160){freq[*v as usize]+=1;n+=1}
            if n<8{continue}
            let num:usize=freq.iter().map(|c|c.saturating_mul(c.saturating_sub(1))).sum();
            total+=num as f64/(n*(n-1)) as f64;cols+=1;
        }
        if cols>0{ic_scores.push((total/cols as f64,ks))}
    }
    ic_scores.sort_by(|a,b|b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    let candidate_keysizes:Vec<usize>=ic_scores.iter().filter(|(ic,_)|*ic>0.010).take(5).map(|(_,ks)|*ks).collect();
    if candidate_keysizes.is_empty(){return None}
    let mut best: Option<(f64, Vec<u8>, Vec<u8>)> = None;
    for ks in candidate_keysizes {
        if b.len() < ks * 4 { continue }
        let mut key = Vec::with_capacity(ks);
        for pos in 0..ks {
            let col: Vec<u8> = b.iter().skip(pos).step_by(ks).cloned().collect();
            let mut bestk = 0u8;
            let mut bestsc = -1e9f64;
            for k in 0u16..256 {
                let mut sc = 0f64;
                let mut bad = 0u32;
                for v in col.iter().take(120) {
                    let c = v ^ (k as u8);
                    if !c.is_ascii_graphic() && c != b' ' && c != 9 && c != 10 && c != 13 { bad += 1; continue }
                    let lc = c.to_ascii_lowercase();
                    if let Some((_, f)) = eng.iter().find(|(ch, _)| *ch == lc) { sc += f }
                }
                sc -= bad as f64 * 8.0;
                if sc > bestsc { bestsc = sc; bestk = k as u8 }
            }
            key.push(bestk);
        }
        let dec: Vec<u8> = b.iter().enumerate().map(|(i, v)| v ^ key[i % ks]).collect();
        let pr = printable_ratio(&dec);
        if pr < 0.6 { continue }
        // word-density score: real english has common substrings; overfit small keys produce punct noise
        let low: Vec<u8> = dec.iter().map(|c| c.to_ascii_lowercase()).collect();
        let mut word_hits = 0f64;
        for w in words {
            word_hits += low.windows(w.len()).filter(|win| *win == *w).count() as f64;
        }
        let punct = dec.iter().take(300).filter(|c| c.is_ascii_punctuation() && **c != b'{' && **c != b'}').count() as f64;
        let n = dec.len().min(300) as f64;
        let quality = word_hits / n * 100.0 - punct / n * 30.0 + if flag_hit(&dec).is_some() { 50.0 } else { 0.0 };
        if best.as_ref().map(|(q, _, _)| quality > *q).unwrap_or(true) {
            best = Some((quality, key, dec));
        }
    }
    let (quality, key, dec) = best?;
    let pr = printable_ratio(&dec);
    if quality > 1.0 {
        let score = pr + if flag_hit(&dec).is_some() { 2.0 } else { 0.0 };
        Some((key, dec, score))
    } else { None }
}

fn try_base64(b: &[u8]) -> Option<Vec<u8>> {
    if b.len() < 12 || b.len() > 8 * 1024 * 1024 { return None }
    let txt: String = b.iter().filter(|c| c.is_ascii_alphanumeric() || **c == b'+' || **c == b'/' || **c == b'=').map(|c| *c as char).collect();
    if txt.len() < 12 || (txt.len() as f64) < (b.len() as f64) * 0.85 { return None }
    let mut best: Option<Vec<u8>> = None;
    for off in 0..4usize {
        if off >= txt.len() { break }
        let t = &txt[off..];
        let t = &t[..t.len() / 4 * 4];
        if t.len() < 12 { continue }
        if let Ok(dec) = base64::engine::general_purpose::STANDARD.decode(t) {
            let pr = printable_ratio(&dec);
            if pr > 0.5 || crate::detect_file_magic_pub(&dec).is_some() {
                let score = pr + if crate::detect_file_magic_pub(&dec).is_some() { 1.0 } else { 0.0 };
                if best.as_ref().map(|d| (printable_ratio(d) + if crate::detect_file_magic_pub(d).is_some() { 1.0 } else { 0.0 }) < score).unwrap_or(true) {
                    best = Some(dec);
                }
            }
        }
    }
    best
}

fn try_hex(b: &[u8]) -> Option<Vec<u8>> {
    if b.len() < 20 || b.len() > 8 * 1024 * 1024 { return None }
    let hexchars = b.iter().filter(|c| c.is_ascii_hexdigit()).count();
    if (hexchars as f64) < (b.len() as f64) * 0.9 || hexchars < 20 { return None }
    let clean: Vec<u8> = b.iter().filter(|c| c.is_ascii_hexdigit()).cloned().collect();
    let clean = &clean[..clean.len() / 2 * 2];
    hex::decode(clean).ok().filter(|d| printable_ratio(d) > 0.4 || crate::detect_file_magic_pub(d).is_some())
}

fn decode_ascii85(input:&[u8])->Option<Vec<u8>>{
    let mut clean=Vec::new();let mut i=0usize;
    while i<input.len(){
        if input[i].is_ascii_whitespace(){i+=1;continue}
        if input[i]==b'<'&&input.get(i+1)==Some(&b'~'){i+=2;continue}
        if input[i]==b'~'&&input.get(i+1)==Some(&b'>'){break}
        clean.push(input[i]);i+=1;
    }
    if clean.len()<5{return None}
    let mut out=Vec::new();let mut pos=0usize;
    while pos<clean.len(){
        if clean[pos]==b'z'{out.extend_from_slice(&[0,0,0,0]);pos+=1;continue}
        let end=(pos+5).min(clean.len());let n=end-pos;
        if n<2{return None}
        let mut vals=Vec::new();
        for c in &clean[pos..end]{
            if *c<33||*c>117{return None}
            vals.push((*c-33) as u32)
        }
        while vals.len()<5{vals.push(84)}
        let mut acc=0u32;
        for v in vals{acc=acc.checked_mul(85)?.checked_add(v)?}
        let bytes=acc.to_be_bytes();
        let keep=if n==5{4}else{n-1};
        out.extend_from_slice(&bytes[..keep]);
        pos=end;
    }
    if out.is_empty(){None}else{Some(out)}
}

fn decode_git_base85(input:&[u8])->Option<Vec<u8>>{
    const ALPH:&[u8;85]=b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";
    let clean:Vec<u8>=input.iter().copied().filter(|c|!c.is_ascii_whitespace()).collect();
    if clean.len()<5{return None}
    let mut out=Vec::new();let mut pos=0usize;
    while pos<clean.len(){
        let end=(pos+5).min(clean.len());let n=end-pos;
        if n<2{return None}
        let mut vals=Vec::new();
        for c in &clean[pos..end]{
            let v=ALPH.iter().position(|x|x==c)? as u32;
            vals.push(v)
        }
        while vals.len()<5{vals.push(84)}
        let mut acc=0u32;
        for v in vals{acc=acc.checked_mul(85)?.checked_add(v)?}
        let bytes=acc.to_be_bytes();
        let keep=if n==5{4}else{n-1};
        out.extend_from_slice(&bytes[..keep]);
        pos=end;
    }
    if out.is_empty(){None}else{Some(out)}
}

fn try_base85(b:&[u8])->Option<Vec<u8>>{
    if b.len()<10||b.len()>4*1024*1024{return None}
    let valid_ascii=b.iter().filter(|c|c.is_ascii_whitespace()||(**c>=33&&**c<=117)).count();
    if valid_ascii*20>=b.len()*19{
        if let Some(dec)=decode_ascii85(b){
            if printable_ratio(&dec)>0.4||flag_hit(&dec).is_some()||crate::detect_file_magic_pub(&dec).is_some(){return Some(dec)}
        }
    }
    let valid_git=b.iter().filter(|c|c.is_ascii_whitespace()||c.is_ascii_alphanumeric()||b"!#$%&()*+-;<=>?@^_`{|}~".contains(c)).count();
    if valid_git*20<b.len()*19{return None}
    let dec=decode_git_base85(b)?;
    if printable_ratio(&dec)>0.4||flag_hit(&dec).is_some()||crate::detect_file_magic_pub(&dec).is_some(){Some(dec)}else{None}
}

fn try_base32(b:&[u8])->Option<Vec<u8>>{
    if b.len()<16||b.len()>4*1024*1024{return None}
    let clean:Vec<u8>=b.iter().filter(|c|!c.is_ascii_whitespace()).copied().collect();
    let valid=clean.iter().filter(|c|c.is_ascii_uppercase()||c.is_ascii_lowercase()||matches!(c,b'2'..=b'7')||**c==b'=').count();
    if valid*20<clean.len()*19{return None}
    let mut vals=Vec::new();
    for c in clean.iter().copied().take_while(|c|*c!=b'='){
        let v=match c{
            b'A'..=b'Z'=>c-b'A',b'a'..=b'z'=>c-b'a',b'2'..=b'7'=>c-b'2'+26,_=>return None
        };vals.push(v);
    }
    if vals.len()<8{return None}
    let mut out=Vec::new();let mut acc=0u32;let mut bits=0u8;
    for v in vals{
        acc=(acc<<5)|v as u32;bits+=5;
        while bits>=8{bits-=8;out.push(((acc>>bits)&0xff) as u8)}
    }
    if printable_ratio(&out)>0.4||flag_hit(&out).is_some()||crate::detect_file_magic_pub(&out).is_some(){Some(out)}else{None}
}

fn try_json_encoded_values(b:&[u8])->Option<Vec<u8>>{
    if b.len()<20||b.len()>2*1024*1024{return None}
    let v:serde_json::Value=serde_json::from_slice(b).ok()?;
    let mut strings=Vec::new();
    fn walk(v:&serde_json::Value,out:&mut Vec<String>){
        match v{
            serde_json::Value::String(s)=>out.push(s.clone()),
            serde_json::Value::Array(a)=>for x in a{walk(x,out)},
            serde_json::Value::Object(o)=>for x in o.values(){walk(x,out)},
            _=>{}
        }
    }
    walk(&v,&mut strings);
    let mut out=Vec::new();
    for s in strings{
        let compact:String=s.chars().filter(|c|!c.is_whitespace()).collect();
        if compact.len()<12||compact.len()>1024*1024{continue}
        let mut padded=compact.clone();while padded.len()%4!=0{padded.push('=')}
        if let Ok(dec)=base64::engine::general_purpose::STANDARD.decode(&padded){
            if dec.len()>=6&&(printable_ratio(&dec)>0.4||flag_hit(&dec).is_some()||crate::detect_file_magic_pub(&dec).is_some()){
                if !out.is_empty(){out.push(b'\n')}out.extend_from_slice(&dec)
            }
        }
    }
    if out.len()>=6{Some(out)}else{None}
}

fn try_zlib(b: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read;
    for (name, gz) in [("zlib", false), ("gzip", true)] {
        let _ = name;
        let mut out = Vec::new();
        let ok = if gz {
            flate2::read::GzDecoder::new(b).read_to_end(&mut out).is_ok()
        } else {
            flate2::read::ZlibDecoder::new(b).read_to_end(&mut out).is_ok()
        };
        if ok && out.len() >= 8 { return Some(out) }
    }
    None
}

fn try_quoted_printable(b:&[u8])->Option<Vec<u8>>{
    if b.len()<8{return None}
    let escapes=b.windows(3).filter(|w|w[0]==b'='&&w[1].is_ascii_hexdigit()&&w[2].is_ascii_hexdigit()).count();
    let soft=b.windows(2).filter(|w|*w==b"=\n"||*w==b"=\r").count();
    if escapes<3&&soft<2{return None}
    let mut out=Vec::with_capacity(b.len());let mut i=0usize;
    while i<b.len(){
        if b[i]==b'='&&i+2<b.len()&&b[i+1].is_ascii_hexdigit()&&b[i+2].is_ascii_hexdigit(){
            if let Ok(v)=u8::from_str_radix(&String::from_utf8_lossy(&b[i+1..i+3]),16){out.push(v);i+=3;continue}
        }
        if b[i]==b'='&&i+1<b.len()&&b[i+1]==b'\n'{i+=2;continue}
        if b[i]==b'='&&i+2<b.len()&&b[i+1]==b'\r'&&b[i+2]==b'\n'{i+=3;continue}
        out.push(b[i]);i+=1;
    }
    if out!=b&&(printable_ratio(&out)>0.45||flag_hit(&out).is_some()||crate::detect_file_magic_pub(&out).is_some()){Some(out)}else{None}
}

fn try_zip_entries(b:&[u8])->Option<Vec<u8>>{
    use std::io::Read;
    if !b.starts_with(b"PK\x03\x04"){return None}
    let mut pos=0usize;let mut out=Vec::new();let mut entries=0usize;
    while pos+30<=b.len()&&entries<64{
        if b[pos..pos+4]!=*b"PK\x03\x04"{break}
        let method=u16::from_le_bytes([b[pos+8],b[pos+9]]);
        let csize=u32::from_le_bytes([b[pos+18],b[pos+19],b[pos+20],b[pos+21]]) as usize;
        let nlen=u16::from_le_bytes([b[pos+26],b[pos+27]]) as usize;
        let xlen=u16::from_le_bytes([b[pos+28],b[pos+29]]) as usize;
        let name_start=pos+30;let data_start=name_start+nlen+xlen;
        if nlen>512||data_start>b.len()||data_start+csize>b.len(){break}
        let compressed=&b[data_start..data_start+csize];
        let decoded=match method{
            0=>Some(compressed.to_vec()),
            8=>{let mut v=Vec::new();flate2::read::DeflateDecoder::new(compressed).read_to_end(&mut v).ok().map(|_|v)},
            _=>None
        };
        if let Some(v)=decoded{
            entries+=1;
            if !out.is_empty(){out.push(b'\n')}
            out.extend_from_slice(&v);
        }
        pos=data_start+csize;
    }
    if entries>0&&!out.is_empty(){Some(out)}else{None}
}

fn try_tar_entries(b:&[u8])->Option<Vec<u8>>{
    if b.len()<1024||b.get(257..262)!=Some(b"ustar"){return None}
    let mut pos=0usize;let mut out=Vec::new();let mut entries=0usize;
    while pos+512<=b.len()&&entries<128{
        let h=&b[pos..pos+512];
        if h.iter().all(|c|*c==0){break}
        let size_txt=String::from_utf8_lossy(&h[124..136]).trim_end_matches('\0').trim().to_string();
        let size=usize::from_str_radix(&size_txt,8).unwrap_or(0);
        let typeflag=h[156];
        let data_start=pos+512;
        if data_start+size>b.len(){break}
        if matches!(typeflag,b'0'|0){
            if !out.is_empty(){out.push(b'\n')}
            out.extend_from_slice(&b[data_start..data_start+size]);entries+=1;
        }
        pos=data_start+((size+511)/512)*512;
    }
    if entries>0&&!out.is_empty(){Some(out)}else{None}
}

fn try_json_indexed_records(b:&[u8])->Option<Vec<u8>>{
    if b.len()<32||b.len()>2*1024*1024{return None}
    let v:serde_json::Value=serde_json::from_slice(b).ok()?;
    let mut arrays=Vec::new();
    fn walk(v:&serde_json::Value,out:&mut Vec<Vec<(i64,String)>>){
        match v{
            serde_json::Value::Array(a)=>{
                let rows=a.iter().filter_map(|x|{
                    let idx=x.get("index").and_then(|v|v.as_i64())?;
                    let text=x.get("text").and_then(|v|v.as_str())?;
                    Some((idx,text.to_string()))
                }).collect::<Vec<_>>();
                if rows.len()>=2{out.push(rows)}
                for x in a{walk(x,out)}
            },
            serde_json::Value::Object(o)=>for x in o.values(){walk(x,out)},
            _=>{}
        }
    }
    walk(&v,&mut arrays);
    for mut rows in arrays{
        rows.sort_by_key(|(i,_)|*i);
        let joined=rows.into_iter().map(|(_,t)|t).collect::<Vec<_>>().join("");
        for candidate in [joined.clone(),joined.chars().rev().collect::<String>()]{
            let mut padded=candidate;while padded.len()%4!=0{padded.push('=')}
            if let Ok(dec)=base64::engine::general_purpose::STANDARD.decode(&padded){
                if printable_ratio(&dec)>0.4||flag_hit(&dec).is_some()||crate::detect_file_magic_pub(&dec).is_some(){return Some(dec)}
            }
        }
    }
    None
}

fn png_paeth(a:u8,b:u8,c:u8)->u8{
    let a=a as i32;let b=b as i32;let c=c as i32;
    let p=a+b-c;let pa=(p-a).abs();let pb=(p-b).abs();let pc=(p-c).abs();
    if pa<=pb&&pa<=pc{a as u8}else if pb<=pc{b as u8}else{c as u8}
}

fn decode_png_pixels(b:&[u8])->Option<(usize,usize,usize,Vec<u8>)>{
    use std::io::Read;
    if b.len()<16||b[..8]!=*b"\x89PNG\r\n\x1a\n"{return None}
    let mut pos=8usize;let mut width=0usize;let mut height=0usize;let mut bitdepth=0u8;let mut color=0u8;let mut idat=Vec::new();
    while pos+12<=b.len(){
        let len=u32::from_be_bytes([b[pos],b[pos+1],b[pos+2],b[pos+3]]) as usize;
        let typ=&b[pos+4..pos+8];let start=pos+8;
        if len>64*1024*1024||start+len>b.len(){break}
        let data=&b[start..start+len];
        if typ==b"IHDR"&&len>=13{
            width=u32::from_be_bytes([data[0],data[1],data[2],data[3]]) as usize;
            height=u32::from_be_bytes([data[4],data[5],data[6],data[7]]) as usize;
            bitdepth=data[8];color=data[9];
        }else if typ==b"IDAT"{idat.extend_from_slice(data)}
        pos=start+len+4;
        if typ==b"IEND"{break}
    }
    if width==0||height==0||bitdepth!=8||idat.is_empty(){return None}
    let bpp=match color{0=>1,2=>3,4=>2,6=>4,_=>return None};
    let rowlen=width*bpp;
    if rowlen==0||height>20000{return None}
    let mut comp=Vec::new();
    if flate2::read::ZlibDecoder::new(&idat[..]).read_to_end(&mut comp).is_err(){return None}
    if comp.len()<height*(rowlen+1){return None}
    let mut out=vec![0u8;height*rowlen];
    for y in 0..height{
        let filter=comp[y*(rowlen+1)];
        let row=&comp[y*(rowlen+1)+1..(y+1)*(rowlen+1)];
        for x in 0..rowlen{
            let left=if x>=bpp{out[y*rowlen+x-bpp]}else{0};
            let up=if y>0{out[(y-1)*rowlen+x]}else{0};
            let ul=if y>0&&x>=bpp{out[(y-1)*rowlen+x-bpp]}else{0};
            let v=match filter{
                0=>row[x],
                1=>row[x].wrapping_add(left),
                2=>row[x].wrapping_add(up),
                3=>row[x].wrapping_add(((left as u16+up as u16)/2) as u8),
                4=>row[x].wrapping_add(png_paeth(left,up,ul)),
                _=>return None
            };
            out[y*rowlen+x]=v;
        }
    }
    Some((width,height,bpp,out))
}

fn try_png_lsb(b:&[u8])->Option<Vec<u8>>{
    let (_w,_h,bpp,pixels)=decode_png_pixels(b)?;
    if bpp<3{return None}
    let mut best:Option<(i64,Vec<u8>)>=None;
    for msb_first in [true,false]{
        let bitcount=pixels.len();
        let mut allbits=Vec::with_capacity(bitcount/8+1);
        let mut acc=0u8;let mut nbits=0u8;
        for v in &pixels{
            let bit=v&1;
            if msb_first{acc=(acc<<1)|bit}else{acc|=bit<<nbits}
            nbits+=1;
            if nbits==8{allbits.push(acc);acc=0;nbits=0}
        }
        if allbits.len()<40{continue}
        for endian_be in [true,false]{
            let len=if endian_be{u32::from_be_bytes([allbits[0],allbits[1],allbits[2],allbits[3]])}else{u32::from_le_bytes([allbits[0],allbits[1],allbits[2],allbits[3]])} as usize;
            if len<4||len>allbits.len().saturating_sub(4)||len>1024*1024{continue}
            let payload=allbits[4..4+len].to_vec();
            let mut score=printable_ratio(&payload) as i64;
            if payload.starts_with(b"\x78\x01")||payload.starts_with(b"\x78\x9c")||payload.starts_with(b"\x78\xda")||payload.starts_with(b"\x1f\x8b"){score+=10}
            if flag_hit(&payload).is_some(){score+=20}
            if crate::detect_file_magic_pub(&payload).is_some(){score+=5}
            if score>0&&best.as_ref().map(|(s,_)|score>*s).unwrap_or(true){best=Some((score,payload))}
        }
    }
    best.map(|(_,v)|v)
}

fn try_wav_tone_nibbles(b:&[u8])->Option<Vec<u8>>{
    if b.len()<64||&b[..4]!=b"RIFF"||&b[8..12]!=b"WAVE"{return None}
    let mut pos=12usize;let mut rate=0u32;let mut channels=1u16;let mut bits=16u16;let mut samples:Vec<i16>=Vec::new();
    while pos+8<=b.len(){
        let len=u32::from_le_bytes([b[pos+4],b[pos+5],b[pos+6],b[pos+7]]) as usize;
        let start=pos+8;if start+len>b.len(){break}
        if &b[pos..pos+4]==b"fmt "&&len>=16{
            channels=u16::from_le_bytes([b[start+2],b[start+3]]);
            rate=u32::from_le_bytes([b[start+4],b[start+5],b[start+6],b[start+7]]);
            bits=u16::from_le_bytes([b[start+14],b[start+15]]);
        }else if &b[pos..pos+4]==b"data"{
            if bits==16{
                samples=b[start..start+len].chunks_exact(2).step_by(channels.max(1) as usize).map(|x|i16::from_le_bytes([x[0],x[1]])).collect();
            }else if bits==8{
                samples=b[start..start+len].iter().step_by(channels.max(1) as usize).map(|x|((*x as i16)-128)*256).collect();
            }
        }
        pos=start+len+(len&1);
    }
    if rate<1000||samples.len()<200{return None}
    let mut best:Option<(i64,Vec<u8>)>=None;
    for divisor in [10usize,20,40,80]{
        let sym=(rate as usize)/divisor;
        if sym<50||samples.len()<sym*4{continue}
        let count=samples.len()/sym;if count>4096{continue}
        let mut nibbles=Vec::with_capacity(count);let mut strong=0usize;let mut margin_sum=0f64;
        for idx in 0..count{
            let seg=&samples[idx*sym..(idx+1)*sym];
            let mut powers=Vec::with_capacity(16);
            for n in 0..16u8{
                let freq=400.0+100.0*n as f64;
                let w=2.0*std::f64::consts::PI*freq/rate as f64;
                let coeff=2.0*w.cos();
                let mut q0=0f64;let mut q1=0f64;let mut q2=0f64;
                for x in seg{q0=coeff*q1-q2+*x as f64;q2=q1;q1=q0}
                powers.push(q1*q1+q2*q2-coeff*q1*q2);
            }
            let mut order=(0..16).collect::<Vec<_>>();order.sort_by(|a,b|powers[*b].partial_cmp(&powers[*a]).unwrap_or(std::cmp::Ordering::Equal));
            let p1=powers[order[0]];let p2=powers[order[1]];
            if p1<=0.0{return None}
            margin_sum+=p1/(p2+1.0);
            if p1>p2*2.0{strong+=1}
            nibbles.push(order[0] as u8);
        }
        if strong*5<count*3{continue}
        let mut bytes=Vec::with_capacity(nibbles.len()/2);
        for pair in nibbles.chunks_exact(2){bytes.push((pair[0]<<4)|pair[1])}
        let score=(margin_sum/count as f64*10.0) as i64+strong as i64;
        if bytes.len()>=4&&(printable_ratio(&bytes)>0.25||flag_hit(&bytes).is_some()||crate::detect_file_magic_pub(&bytes).is_some()){
            if best.as_ref().map(|(s,_)|score>*s).unwrap_or(true){best=Some((score,bytes))}
        }
    }
    best.map(|(_,v)|v)
}

fn try_png_text(b:&[u8])->Option<Vec<u8>>{
    use std::io::Read;
    if b.len()<16||b[..8]!=*b"\x89PNG\r\n\x1a\n"{return None}
    let mut pos=8usize;let mut out=Vec::new();
    while pos+12<=b.len(){
        let len=u32::from_be_bytes([b[pos],b[pos+1],b[pos+2],b[pos+3]]) as usize;
        let typ=&b[pos+4..pos+8];let data_start=pos+8;
        if len>16*1024*1024||data_start+len>b.len(){break}
        let data=&b[data_start..data_start+len];
        let mut add_text=|keyword:&[u8],text:Vec<u8>|{
            if !text.is_empty(){
                if !out.is_empty(){out.push(b'\n')}
                out.extend_from_slice(keyword);out.extend_from_slice(b": ");out.extend_from_slice(&text);
            }
        };
        if typ==b"tEXt"{
            if let Some(z)=data.iter().position(|c|*c==0){add_text(&data[..z],data[z+1..].to_vec())}
        }else if typ==b"zTXt"{
            if let Some(z)=data.iter().position(|c|*c==0){
                if z+2<data.len()&&data[z+1]==0{
                    let mut text=Vec::new();
                    if flate2::read::ZlibDecoder::new(&data[z+2..]).read_to_end(&mut text).is_ok(){add_text(&data[..z],text)}
                }
            }
        }else if typ==b"iTXt"{
            if let Some(z)=data.iter().position(|c|*c==0){
                if z+3<data.len(){
                    let compressed=data[z+1]==1;let rest=&data[z+3..];
                    if let Some(lang_end)=rest.iter().position(|c|*c==0){
                        let rest2=&rest[lang_end+1..];
                        if let Some(trans_end)=rest2.iter().position(|c|*c==0){
                            let textdata=&rest2[trans_end+1..];
                            let text=if compressed{let mut v=Vec::new();flate2::read::ZlibDecoder::new(textdata).read_to_end(&mut v).ok().map(|_|v)}else{Some(textdata.to_vec())};
                            if let Some(v)=text{add_text(&data[..z],v)}
                        }
                    }
                }
            }
        }
        pos=data_start+len+4;
        if typ==b"IEND"{break}
    }
    if out.len()>=4{Some(out)}else{None}
}

fn looks_utf16be(b:&[u8])->Option<String>{
    if b.len()<8{return None}
    let nul=b.iter().take(200).step_by(2).filter(|x|**x==0).count();
    if nul<20{return None}
    let u16v:Vec<u16>=b.chunks_exact(2).map(|c|u16::from_be_bytes([c[0],c[1]])).collect();
    let s:String=u16v.iter().take(2000).map(|c|char::from_u32(*c as u32).unwrap_or('\u{fffd}')).collect();
    let good=s.chars().filter(|c|c.is_ascii_graphic()||*c==' ').count();
    if good as f64/s.chars().count().max(1) as f64>0.6{Some(s)}else{None}
}

fn try_rot(b: &[u8]) -> Option<(u8, Vec<u8>)> {
    // caesar/rot13 brute force — only apply when input is mostly alpha+space (encoded english text)
    if b.len() < 16 || b.len() > 512 * 1024 { return None }
    let alphaish = b.iter().filter(|x| x.is_ascii_alphabetic() || **x == b' ' || (**x as u32)==10 || x.is_ascii_digit() || **x == b'_' || **x == b'{' || **x == b'}').count();

    if alphaish * 4 < b.len() * 3 { return None }
    let eng = [(b't', 9.1f64), (b'e', 10.2), (b'a', 8.0), (b'o', 7.5), (b'i', 7.0), (b'n', 6.7), (b' ', 16.0)];
    let mut best: Option<(u8, f64)> = None;
    let mut best_out = Vec::new();
    for rot in 1u8..26 {
        let dec: Vec<u8> = b.iter().map(|x| {
            if x.is_ascii_uppercase() { (*x - b'A' + rot) % 26 + b'A' }
            else if x.is_ascii_lowercase() { (*x - b'a' + rot) % 26 + b'a' }
            else { *x }
        }).collect();
        let mut sc = 0.0;
        let n = dec.len() as f64;
        for (ch, freq) in &eng {
            let cnt = dec.iter().filter(|c| c.to_ascii_lowercase() == *ch || (*ch == b' ' && **c == b' ')).count() as f64;
            sc -= (cnt / n * 100.0 - freq).abs();
        }
        sc += if flag_hit(&dec).is_some() { 30.0 } else { 0.0 };
        // common word bonus
        let low: Vec<u8> = dec.iter().map(|c| c.to_ascii_lowercase()).collect();
        for w in [b"the" as &[u8], b"and", b"flag", b"ctf", b"pass", b"you", b"ing"] {
            sc += low.windows(w.len()).filter(|win| *win == w).count() as f64 * 0.8;
        }
        if best.map(|(_, bs)| sc > bs).unwrap_or(true) { best = Some((rot, sc)); best_out = dec; }
    }
    // require positive quality — random rotations score low
    if let Some((rot, sc)) = best { if sc > 6.0 { return Some((rot, best_out)) } }
    None
}

fn flag_hit(b: &[u8]) -> Option<String> {
    static RE: std::sync::OnceLock<regex::bytes::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| regex::bytes::Regex::new(r"(?i:\b[a-z0-9_]*(?:ctf|flag|key)\{[^{}]{4,256}\})|\b[A-Z][A-Z0-9_]{2,32}\{[^{}]{4,256}\}").unwrap());
    re.find(b).map(|m| String::from_utf8_lossy(m.as_bytes()).to_string())
}

/// Recursively decode a blob, returning the best chain: list of layer names, final plaintext, score.
pub fn decode_chain(input: &[u8], max_depth: usize) -> Option<Value> {
    let trace=std::env::var("LS_TRACE_DECODE").is_ok();
    let total_start=std::time::Instant::now();
    let mut nodes=0usize;
    let mut timings=std::collections::BTreeMap::<&'static str,u128>::new();
    let mut best: Option<(Vec<String>, Vec<u8>, f64)> = None;
    let mut stack: Vec<(Vec<u8>, Vec<String>, usize)> = vec![(input.to_vec(), vec![], 0)];
    let mut visited = std::collections::HashSet::new();
    let mut budget = 80usize; // avoid combinatorial blowup across large artifact corpora
    macro_rules! timed {
        ($name:literal,$expr:expr)=>{{
            let st=std::time::Instant::now();let r=$expr;*timings.entry($name).or_insert(0)+=st.elapsed().as_micros();r
        }}
    }
    while let Some((cur, chain, depth)) = stack.pop() {
        nodes+=1;
        if budget == 0 { break }
        budget -= 1;
        let pr = printable_ratio(&cur);
        let magic = crate::detect_file_magic_pub(&cur).is_some();
        let fl = flag_hit(&cur);
        let utf16 = looks_utf16le(&cur);
        let score = pr + if magic { 1.5 } else { 0.0 } + if fl.is_some() { 2.0 } else { 0.0 } + if utf16.is_some() { 0.6 } else { 0.0 };
        if !chain.is_empty() && score > 0.35 {
            let better = best.as_ref().map(|(_, _, bs)| score > *bs).unwrap_or(true);
            if better { best = Some((chain.clone(), cur.clone(), score)); }
        }
        if depth >= max_depth { continue }
        let key = (cur.len(), cur.iter().take(32).cloned().collect::<Vec<u8>>());
        if !visited.insert(key) { continue }
        if let Some(dec) = timed!("base64",try_base64(&cur)) {
            let mut c = chain.clone(); c.push("base64".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("base85",try_base85(&cur)) {
            let mut c = chain.clone(); c.push("base85".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("base32",try_base32(&cur)) {
            let mut c = chain.clone(); c.push("base32".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("hex",try_hex(&cur)) {
            let mut c = chain.clone(); c.push("hex".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("quoted_printable",try_quoted_printable(&cur)) {
            let mut c = chain.clone(); c.push("quoted_printable".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("zip",try_zip_entries(&cur)) {
            let mut c = chain.clone(); c.push("zip".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("tar",try_tar_entries(&cur)) {
            let mut c = chain.clone(); c.push("tar".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("json_indexed",try_json_indexed_records(&cur)) {
            let mut c = chain.clone(); c.push("json_indexed".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("png_text",try_png_text(&cur)) {
            let mut c = chain.clone(); c.push("png_text".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("png_lsb",try_png_lsb(&cur)) {
            let mut c = chain.clone(); c.push("png_lsb".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("wav_tones",try_wav_tone_nibbles(&cur)) {
            let mut c = chain.clone(); c.push("wav_tones".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("json_base64",try_json_encoded_values(&cur)) {
            let mut c = chain.clone(); c.push("json_base64".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(s)=&utf16 {
            let mut c = chain.clone(); c.push("utf16le".into());
            stack.push((s.as_bytes().to_vec(), c, depth + 1));
        }
        if let Some(s)=timed!("utf16be",looks_utf16be(&cur)) {
            let mut c = chain.clone(); c.push("utf16be".into());
            stack.push((s.as_bytes().to_vec(), c, depth + 1));
        }
        // XOR layers are only plausible when the current bytes are not already plain text.
        // Applying them to ordinary printable HTTP/noise creates a large false-branch tree.
        if pr < 0.8 {
            if let Some((k, dec, _)) = timed!("xor_single",try_xor_single(&cur)) {
                let dec_pr=printable_ratio(&dec);
                if flag_hit(&dec).is_some()||dec_pr>pr+0.25{
                    let mut c = chain.clone(); c.push(format!("xor_{k:02x}"));
                    stack.push((dec, c, depth + 1));
                }
            }
            if let Some((k, dec, _)) = timed!("xor_utf16",try_xor_utf16(&cur)) {
                let mut c = chain.clone(); c.push(format!("xor_utf16_{k:02x}"));
                stack.push((dec, c, depth + 1));
            }
            if cur.len()>=60&&cur.len()<=256*1024&&pr<0.55 {
                if let Some((key, dec, _)) = timed!("xor_repeating",try_xor_repeating(&cur)) {
                    let kh=hex::encode(&key);
                    let mut c = chain.clone(); c.push(format!("xorrep_{kh}"));
                    stack.push((dec, c, depth + 1));
                }
            }
        }
        if let Some((rot, dec)) = timed!("rot",try_rot(&cur)) {
            let mut c = chain.clone(); c.push(format!("rot{rot}"));
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("zlib",try_zlib(&cur)) {
            let mut c = chain.clone(); c.push("zlib".into());
            stack.push((dec, c, depth + 1));
        }
        if cur.len() < 4 * 1024 * 1024 {
            let rev: Vec<u8> = cur.iter().rev().cloned().collect();
            if printable_ratio(&rev) > pr + 0.25 {
                let mut c = chain.clone(); c.push("reverse".into());
                stack.push((rev, c, depth + 1));
            }
        }
    }
    if trace{eprintln!("decode_chain input {} nodes {} total {}us timings {:?}",input.len(),nodes,total_start.elapsed().as_micros(),timings)}
    best.map(|(chain, data, score)| {
        let text = String::from_utf8_lossy(&data).chars().take(600).collect::<String>();
        let utf16 = looks_utf16le(&data);
        json!({
            "chain": chain,
            "bytes": data.len(),
            "score": score,
            "flag": flag_hit(&data),
            "preview": text,
            "utf16le_preview": utf16.map(|s| s.chars().take(600).collect::<String>()),
            "data_b64": if data.len() <= 2 * 1024 * 1024 { Some(base64::engine::general_purpose::STANDARD.encode(&data)) } else { None },
        })
    })
}
