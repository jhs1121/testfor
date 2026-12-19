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
    // Truncated captures (CTF ping-pong exfil) cut streams mid-deflate.  An
    // incremental decompressor keeps the partial output instead of failing
    // wholesale; require a recognizable magic or readable text so random bytes
    // do not emit garbage artifacts.
    for gz in [false,true]{
        let mut out=Vec::with_capacity(b.len()*3);
        let mut buf=[0u8;8192];
        if gz{
            let mut dec=flate2::read::GzDecoder::new(b);
            loop{match dec.read(&mut buf){Ok(0)|Err(_)=>break,Ok(n)=>out.extend_from_slice(&buf[..n])}}
        }else{
            let mut dec=flate2::read::ZlibDecoder::new(b);
            loop{match dec.read(&mut buf){Ok(0)|Err(_)=>break,Ok(n)=>out.extend_from_slice(&buf[..n])}}
        }
        if out.len()>=64&&(crate::detect_file_magic_pub(&out).is_some()||printable_ratio(&out)>0.6){return Some(out)}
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

// --- git packfile extraction (clone/push captures) ---
fn pkt_line_strip(b:&[u8])->Option<Vec<u8>>{
    // git smart-http sideband framing: 4-hex-digit length, then optional channel
    // byte (\x01 data /\x02 progress /\x03 error).  Reassemble channel-1 data.
    if b.len()<5||!b[..4].iter().all(|c|c.is_ascii_hexdigit()){return None}
    let mut out=Vec::new();let mut pos=0usize;let mut frames=0usize;
    while pos+5<=b.len(){
        let Ok(hexstr)=std::str::from_utf8(&b[pos..pos+4]) else{return None};
        let Ok(len)=usize::from_str_radix(hexstr,16) else{return None};
        if len==0{pos+=4;continue}
        if len<4||pos+len>b.len(){return None}
        let payload=&b[pos+4..pos+len];
        if !payload.is_empty()&&payload[0]<=3{
            if payload[0]==1{out.extend_from_slice(&payload[1..])}
        }else{out.extend_from_slice(payload)}
        frames+=1;pos+=len;
    }
    if frames>=1&&out.len()>=12{Some(out)}else{None}
}

fn git_pack_objects(pack:&[u8])->Option<Vec<(u8,Vec<u8>)>>{
    // returns (type,content) for commit=1 tree=2 blob=3 tag=4, resolving deltas
    let dbg=std::env::var("LS_TRACE_DECODE").is_ok();
    if pack.len()<12+20||&pack[..4]!=b"PACK"{if dbg{eprintln!("gitpack: bad magic/len {}",pack.len())}return None}
    let count=u32::from_be_bytes([pack[8],pack[9],pack[10],pack[11]]) as usize;
    if count==0||count>20000{if dbg{eprintln!("gitpack: bad count {}",count)}return None}
    let mut pos=12usize;
    struct Ent{typ:u8,content:Vec<u8>,off:usize}
    let mut raw=Vec::<(usize,u8,Vec<u8>,i64)>::new(); // (offset, type, data, delta_base)
    for _ in 0..count{
        if pos>=pack.len()-20{if dbg{eprintln!("gitpack: ran out at obj pos {}",pos)}return None}
        let objstart=pos;
        let mut c=pack[pos];pos+=1;
        let typ=(c>>4)&7;
        let mut size=(c&0x0f) as u64;let mut shift=4u32;
        while c&0x80!=0{
            if pos>=pack.len(){return None}
            c=pack[pos];pos+=1;
            size|=((c&0x7f) as u64)<<shift;shift+=7;
        }
        let mut delta_base=-1i64;
        if typ==6{
            if pos>=pack.len(){return None}
            let mut c2=pack[pos];pos+=1;
            let mut off=(c2&0x7f) as u64;
            while c2&0x80!=0{
                if pos>=pack.len(){return None}
                c2=pack[pos];pos+=1;
                off=((off+1)<<7)|(c2&0x7f) as u64;
            }
            delta_base=(objstart as i64)-(off as i64);
        }else if typ==7{
            if pos+20>pack.len(){return None}
            pos+=20;delta_base=-2; // ref-delta: unsupported base lookup, try best-effort skip
        }
        use std::io::Read;
        let mut zd=flate2::read::ZlibDecoder::new(&pack[pos..]);
        let mut content=Vec::new();
        let consumed=match zd.read_to_end(&mut content){
            Ok(_)=>zd.total_in() as usize,
            Err(_)=>zd.total_in() as usize,
        };
        if consumed==0&&(typ<=5){if dbg{eprintln!("gitpack: zlib empty typ {} pos {}",typ,pos)}return None}
        pos+=consumed.max(1);
        raw.push((objstart,typ,content,delta_base));
        let _=size;
    }
    fn apply_delta(base:&[u8],delta:&[u8])->Option<Vec<u8>>{
        let mut pos=0usize;
        fn varint(d:&[u8],pos:&mut usize)->Option<u64>{
            let mut v=0u64;let mut shift=0u32;
            loop{
                if *pos>=d.len(){return None}
                let c=d[*pos];*pos+=1;
                v|=((c&0x7f) as u64)<<shift;shift+=7;
                if c&0x80==0{break}
                if shift>63{return None}
            }
            Some(v)
        }
        let _srcsz=varint(delta,&mut pos)?;
        let tgtsz=varint(delta,&mut pos)? as usize;
        let mut out=Vec::with_capacity(tgtsz);
        while pos<delta.len(){
            let op=delta[pos];pos+=1;
            if op&0x80!=0{
                let mut cp_off=0usize;let mut cp_size=0usize;
                for i in 0..4{if op&(1<<i)!=0{if pos>=delta.len(){return None}cp_off|=(delta[pos] as usize)<<(i*8);pos+=1}}
                for i in 0..3{if op&(0x10<<i)!=0{if pos>=delta.len(){return None}cp_size|=(delta[pos] as usize)<<(i*8);pos+=1}}
                if cp_size==0{cp_size=0x10000}
                if cp_off+cp_size>base.len(){return None}
                out.extend_from_slice(&base[cp_off..cp_off+cp_size]);
            }else if op>0{
                let n=op as usize;
                if pos+n>delta.len(){return None}
                out.extend_from_slice(&delta[pos..pos+n]);pos+=n;
            }else{return None}
        }
        if out.len()==tgtsz{Some(out)}else{Some(out)}
    }
    // resolve in order: non-delta first, then ofs-delta by base offset
    let mut resolved=std::collections::HashMap::<usize,(u8,Vec<u8>)>::new();
    for (off,typ,content,dbase) in &raw{
        if *typ<=4{resolved.insert(*off,(*typ,content.clone()));}
    }
    let mut progress=true;
    while progress{
        progress=false;
        for (off,typ,content,dbase) in &raw{
            if resolved.contains_key(off){continue}
            if *typ==6&&*dbase>=0{
                if let Some((btyp,bcontent))=resolved.get(&(*dbase as usize)){
                    if let Some(applied)=apply_delta(bcontent,content){
                        let bt=*btyp;
                        resolved.insert(*off,(bt,applied));progress=true;
                    }
                }
            }
        }
    }
    let mut out=Vec::new();
    for (off,typ,_,_) in &raw{
        if let Some((t,c))=resolved.get(off){out.push((*t,c.clone()))}
    }
    if out.is_empty(){None}else{Some(out)}
}

fn try_git_pack(b:&[u8])->Option<Vec<u8>>{
    // detect pkt-line sideband-wrapped or bare packfiles; emit concatenated blob
    // contents plus commit messages so flags in files/commits surface.
    let mut pack=None;
    if b.len()>40&&b[..4]==*b"PACK"{pack=Some(b.to_vec())}
    if pack.is_none(){
        // scan for PACK magic in the first 8K (HTTP/pkt-line framing prefixes);
        // validate by structure since ascii noise can contain the bytes
        for idx in b.windows(4).take(8192).enumerate().filter_map(|(i,w)|if w==b"PACK"{Some(i)}else{None}){
            if b.len()-idx>=32&&git_pack_objects(&b[idx..]).is_some(){
                pack=Some(b[idx..].to_vec());break
            }
        }
    }
    if pack.is_none(){
        if let Some(stripped)=pkt_line_strip(b){
            if let Some(idx)=stripped.windows(4).position(|w|w==b"PACK"){
                pack=Some(stripped[idx..].to_vec())
            }
        }
    }
    let pack=pack?;
    let objects=git_pack_objects(&pack)?;
    let mut blobs=Vec::new();let mut commits=Vec::new();let mut trees=0usize;
    for (t,content) in &objects{
        match t{
            3=>blobs.push(content.clone()),
            1=>commits.push(content.clone()),
            2=>trees+=1,
            _=>{}
        }
    }
    if blobs.is_empty()&&commits.is_empty(){return None}
    let mut out=Vec::new();
    for c in &commits{out.extend_from_slice(c);out.push(b'\n')}
    for blob in &blobs{
        out.extend_from_slice(blob);
        if !out.ends_with(b"\n"){out.push(b'\n')}
    }
    let _=trees;
    if out.len()>=8{Some(out)}else{None}
}


fn try_pdf_text(b:&[u8])->Option<Vec<u8>>{
    // minimal PDF text extraction. Each font carries its own ToUnicode cmap
    // with overlapping glyph codes, so merged decoding is impossible; instead
    // decode the extracted string bytes once per cmap and emit every variant -
    // any consistent-font hidden text (white-on-white flags) survives intact.
    if b.len()<64||b.len()>64*1024*1024{return None}
    if !b.starts_with(b"%PDF-"){return None}
    use std::io::Read;
    let mut streams=Vec::<Vec<u8>>::new();
    let mut pos=0usize;
    while pos+6<b.len(){
        let Some(sp)=b[pos..].windows(6).position(|w|w==b"stream") else{break};
        let start=pos+sp+6;
        let skip=if b[start..].starts_with(b"\r\n"){2}else if b[start..].starts_with(b"\n")||b[start..].starts_with(b"\r"){1}else{0};
        let sstart=start+skip;
        let Some(ep)=b[sstart..].windows(9).position(|w|w==b"endstream") else{break};
        let raw=&b[sstart..sstart+ep];
        let trimmed=raw.strip_suffix(b"\r\n").or_else(||raw.strip_suffix(b"\n")).unwrap_or(raw);
        let mut dec=Vec::new();
        if flate2::read::ZlibDecoder::new(trimmed).read_to_end(&mut dec).is_ok()&&dec.len()>=8{streams.push(dec)}
        else{streams.push(trimmed.to_vec())}
        pos=sstart+ep+9;
    }
    if streams.is_empty(){return None}
    // per-font cmaps: list of byte->char maps (1-byte keys; 2-byte rarely used)
    let mut cmaps=Vec::<std::collections::HashMap<u16,char>>::new();
    let pair_re=regex::bytes::Regex::new(r"<([0-9A-Fa-f]{2,4})>\s*<([0-9A-Fa-f]{4,8})>").unwrap();
    let range_re=regex::bytes::Regex::new(r"<([0-9A-Fa-f]{2,4})>\s*<([0-9A-Fa-f]{2,4})>\s*<([0-9A-Fa-f]{4,8})>").unwrap();
    for st in &streams{
        if !(st.windows(11).any(|w|w==b"beginbfchar")||st.windows(12).any(|w|w==b"beginbfrange")){continue}
        let mut m=std::collections::HashMap::<u16,char>::new();
        let txt=st.clone();
        // bfrange must be parsed first and its lines removed to avoid double-counting
        let mut consumed=vec![false;txt.len()];
        for cm in range_re.captures_iter(&txt){
            let lo=u32::from_str_radix(&String::from_utf8_lossy(cm.get(1).unwrap().as_bytes()),16).unwrap_or(0);
            let hi=u32::from_str_radix(&String::from_utf8_lossy(cm.get(2).unwrap().as_bytes()),16).unwrap_or(0);
            let base=u32::from_str_radix(&String::from_utf8_lossy(cm.get(3).unwrap().as_bytes()),16).unwrap_or(0);
            if hi>=lo&&hi-lo<512{
                for k in lo..=hi{
                    if let Some(ch)=char::from_u32(base+(k-lo)){m.insert(k as u16,ch);}
                }
            }
            for i in cm.get(0).unwrap().start()..cm.get(0).unwrap().end(){if i<consumed.len(){consumed[i]=true}}
        }
        for cm in pair_re.captures_iter(&txt){
            if consumed[cm.get(0).unwrap().start()]{continue}
            let src=u32::from_str_radix(&String::from_utf8_lossy(cm.get(1).unwrap().as_bytes()),16).unwrap_or(0);
            let dh=cm.get(2).unwrap().as_bytes();
            let cp=if dh.len()<=4{u32::from_str_radix(&String::from_utf8_lossy(dh),16).unwrap_or(0)}else{u32::from_str_radix(&String::from_utf8_lossy(&dh[dh.len()-4..]),16).unwrap_or(0)};
            if let Some(ch)=char::from_u32(cp){m.insert(src as u16,ch);}
        }
        if !m.is_empty(){cmaps.push(m)}
    }
    if cmaps.is_empty(){return None}
    // literal-string tokenizer with PDF unescaping (octal \NNN glyph codes)
    fn pdf_literals(st:&[u8])->Vec<Vec<u8>>{
        let mut out=Vec::new();
        let mut i=0usize;
        while i<st.len(){
            if st[i]==b'('{
                let mut depth=1usize;let mut j=i+1;let mut cur=Vec::new();
                while j<st.len()&&depth>0{
                    let c=st[j];
                    if c==b'\\'&&j+1<st.len(){
                        let n=st[j+1];
                        if n>=b'0'&&n<=b'7'{
                            let mut v=0u32;let mut cnt=0;
                            while cnt<3&&j+1<st.len()&&st[j+1]>=b'0'&&st[j+1]<=b'7'{v=v*8+(st[j+1]-b'0') as u32;j+=1;cnt+=1}
                            cur.push((v&0xff) as u8);j+=1;
                        }else{
                            let mapped=match n{b'n'=>b'\n',b'r'=>b'\r',b't'=>b'\t',b'('=>b'(',b')'=>b')',b'\\'=>b'\\',x=>x};
                            cur.push(mapped);j+=2;
                        }
                    }else if c==b'('{depth+=1;cur.push(c);j+=1}
                    else if c==b')'{depth-=1;if depth>0{cur.push(c)}j+=1}
                    else{cur.push(c);j+=1}
                }
                if cur.len()>=2{out.push(cur)}
                i=j;
            }else{i+=1}
        }
        out
    }
    let mut textbytes=Vec::<Vec<u8>>::new();
    for st in &streams{
        if !st.windows(2).any(|w|w==b"BT"){continue}
        for lit in pdf_literals(st){textbytes.push(lit)}
    }
    if textbytes.is_empty(){return None}
    let decode_with=|m:&std::collections::HashMap<u16,char>|->String{
        let mut r=String::new();
        for bs in &textbytes{
            let mut line=String::new();
            for &x in bs{
                if let Some(c)=m.get(&(x as u16)){line.push(*c)}
                else if x.is_ascii_graphic()||x==b' '{line.push(x as char)}
            }
            let t=line.trim();
            if !t.is_empty(){r.push_str(t);r.push('\n')}
        }
        r
    };
    let mut out=String::new();
    for m in &cmaps{out.push_str(&decode_with(m));out.push('\n')}
    let trimmed=out.trim();
    if trimmed.len()<6{return None}
    Some(trimmed.as_bytes().to_vec())
}

fn try_mime_parts(b:&[u8])->Option<Vec<u8>>{
    // MIME multipart attachments (pop3/imap/smtp .eml artifacts): decode
    // base64/quoted-printable parts, prefer file-magic binary payloads, fall
    // back to concatenated text parts. Pure byte processing: lossy UTF-8
    // conversion shifts offsets and panics on mid-char slices.
    if b.len()<64||b.len()>64*1024*1024{return None}
    fn find_sub(h:&[u8],n:&[u8])->Option<usize>{h.windows(n.len()).position(|w|w==n)}
    let hdr_end=find_sub(b,b"\r\n\r\n").or_else(||find_sub(b,b"\n\n"))?;
    let head_raw=&b[..hdr_end.min(4096)];
    let head=head_raw.to_ascii_lowercase();
    if !head.windows(13).any(|w|w==b"content-type:")||!head.windows(10).any(|w|w==b"multipart/"){return None}
    let bpos=head.windows(9).position(|w|w==b"boundary=")?+9;
    let boundary_bytes=&head_raw[bpos..];
    let blen=boundary_bytes.iter().position(|c|b";\r\n ".contains(c)).unwrap_or(boundary_bytes.len());
    let boundary=std::str::from_utf8(&boundary_bytes[..blen]).ok()?.trim_matches('"').to_string();
    if boundary.len()<2||boundary.len()>80{return None}
    let marker=format!("--{boundary}").into_bytes();
    use base64::Engine;
    let mut binaries=Vec::<Vec<u8>>::new();
    let mut texts=Vec::<Vec<u8>>::new();
    // split body on marker lines
    let mut segs=Vec::<&[u8]>::new();
    let mut cur_start=0usize;let mut i=0usize;
    while i+marker.len()<=b.len(){
        if &b[i..i+marker.len()]==marker.as_slice(){
            segs.push(&b[cur_start..i]);
            i+=marker.len();
            cur_start=i;
            if b[i..].starts_with(b"--"){cur_start=b.len();break}
        }else{i+=1}
    }
    if cur_start<b.len(){segs.push(&b[cur_start..])}
    for seg in segs.into_iter().skip(1){
        let split=find_sub(seg,b"\r\n\r\n").map(|x|(x,4)).or_else(||find_sub(seg,b"\n\n").map(|x|(x,2)));
        let Some((hs,hlen))=split else{continue};
        let part_headers=seg[..hs].to_ascii_lowercase();
        let body=&seg[hs+hlen..];
        let mut bend=body.len();
        while bend>0&&(body[bend-1]==b'\r'||body[bend-1]==b'\n'||body[bend-1]==b'-'){bend-=1}
        let body=&body[..bend];
        if body.len()<8{continue}
        let decoded=if part_headers.windows(6).any(|w|w==b"base64"){
            let compact:Vec<u8>=body.iter().filter(|c|!c.is_ascii_whitespace()).cloned().collect();
            base64::engine::general_purpose::STANDARD.decode(&compact).ok()
        }else if part_headers.windows(16).any(|w|w==b"quoted-printable"){
            try_quoted_printable(body)
        }else{Some(body.to_vec())};
        let Some(dec)=decoded else{continue};
        if dec.is_empty(){continue}
        if crate::detect_file_magic_pub(&dec).is_some(){binaries.push(dec)}
        else{let pr=dec.iter().filter(|x|x.is_ascii_graphic()||b" \r\n\t".contains(x)).count() as f64/dec.len().max(1) as f64;if pr>0.5{texts.push(dec)}}
    }
    if binaries.len()==1&&texts.len()<=2{return binaries.into_iter().next()}
    if !binaries.is_empty(){
        let mut out=Vec::new();
        for bin in binaries{out.extend_from_slice(&bin);out.push(0)}
        return Some(out)
    }
    if texts.len()>=2{
        let mut out=Vec::new();
        for t in texts{if !out.is_empty(){out.push(b'\n')}out.extend_from_slice(&t)}
        return Some(out)
    }
    None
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
    if comp.len()!=height*(rowlen+1){return None}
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

fn crc32_png(data:&[u8])->u32{
    let mut crc=0xffff_ffffu32;
    for b in data{
        crc^=*b as u32;
        for _ in 0..8{crc=if crc&1!=0{(crc>>1)^0xedb8_8320}else{crc>>1}}
    }
    !crc
}

fn png_write_chunk(out:&mut Vec<u8>,typ:&[u8;4],data:&[u8]){
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(typ);out.extend_from_slice(data);
    let mut crcdata=typ.to_vec();crcdata.extend_from_slice(data);
    out.extend_from_slice(&crc32_png(&crcdata).to_be_bytes());
}

pub(crate) fn png_dimension_candidates(b:&[u8],max_candidates:usize)->Vec<(usize,usize,Vec<u8>)>{
    use std::io::Read;
    if b.len()<16||b[..8]!=*b"\x89PNG\r\n\x1a\n"{return Vec::new()}
    let mut pos=8usize;let mut ihdr=None;let mut ihdr_crc=None;let mut idat=Vec::new();
    while pos+12<=b.len(){
        let len=u32::from_be_bytes([b[pos],b[pos+1],b[pos+2],b[pos+3]]) as usize;
        let typ=&b[pos+4..pos+8];let start=pos+8;
        if len>64*1024*1024||start+len>b.len(){break}
        let data=&b[start..start+len];
        if typ==b"IHDR"&&len>=13{ihdr=Some(data[..13].to_vec());if start+len+4<=b.len(){ihdr_crc=Some(u32::from_be_bytes([b[start+len],b[start+len+1],b[start+len+2],b[start+len+3]]))}}else if typ==b"IDAT"{idat.extend_from_slice(data)}
        pos=start+len+4;if typ==b"IEND"{break}
    }
    let Some(ihdr)=ihdr else{return Vec::new()};
    if idat.is_empty()||ihdr[8]!=8{return Vec::new()}
    let bpp=match ihdr[9]{0=>1usize,2=>3,4=>2,6=>4,_=>return Vec::new()};
    let orig_w=u32::from_be_bytes([ihdr[0],ihdr[1],ihdr[2],ihdr[3]]) as usize;
    let orig_h=u32::from_be_bytes([ihdr[4],ihdr[5],ihdr[6],ihdr[7]]) as usize;
    if decode_png_pixels(b).is_some(){return Vec::new()}
    let mut raw=Vec::new();
    if flate2::read::ZlibDecoder::new(&idat[..]).read_to_end(&mut raw).is_err()||raw.is_empty(){return Vec::new()}
    let mut candidates=Vec::new();
    for h in 1..=raw.len().min(4096){
        if raw.len()%h!=0{continue}
        let stride=raw.len()/h;
        if stride<=1||(stride-1)%bpp!=0{continue}
        let w=(stride-1)/bpp;
        if w==0||w>8192||(w==orig_w&&h==orig_h){continue}
        if (0..h).all(|y|raw[y*stride]<=4){
            let mut newihdr=ihdr.clone();
            newihdr[..4].copy_from_slice(&(w as u32).to_be_bytes());
            newihdr[4..8].copy_from_slice(&(h as u32).to_be_bytes());
            let mut png=b"\x89PNG\r\n\x1a\n".to_vec();
            png_write_chunk(&mut png,b"IHDR",&newihdr);
            png_write_chunk(&mut png,b"IDAT",&idat);
            png_write_chunk(&mut png,b"IEND",b"");
            let mut crcdata=b"IHDR".to_vec();crcdata.extend_from_slice(&newihdr);
            let crc_ok=ihdr_crc==Some(crc32_png(&crcdata));
            candidates.push((w,h,png,crc_ok));
        }
    }
    candidates.sort_by_key(|(w,h,_,crc_ok)|{
        let aspect=(*w as f64/(*h).max(1) as f64).ln().abs();
        (if *crc_ok{0}else{10_000})+(aspect*100.0) as i64 - if *h==orig_h||*w==orig_w{25}else{0}
    });
    candidates.truncate(max_candidates);
    candidates.into_iter().map(|(w,h,png,_)|(w,h,png)).collect()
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

fn compressed_or_flag_score(data:&[u8],length_prefixed:bool)->i64{
    if data.is_empty(){return 0}
    let mut score=(printable_ratio(data)*20.0) as i64;
    if flag_hit(data).is_some(){score+=100}
    if crate::detect_file_magic_pub(data).is_some(){score+=30}
    if data.starts_with(b"\x78\x01")||data.starts_with(b"\x78\x9c")||data.starts_with(b"\x78\xda")||data.starts_with(b"\x1f\x8b"){score+=40}
    if length_prefixed{score+=12}
    score
}

fn collect_lsb_bytes(samples:&[u8],step:usize,channels:&[usize],plane:u8,msb_first:bool,max_bits:usize)->Vec<u8>{
    let mut out=Vec::new();let mut acc=0u8;let mut nbits=0u8;let mut used=0usize;
    'outer: for px in samples.chunks_exact(step){
        for ch in channels{
            if *ch>=px.len(){continue}
            let bit=(px[*ch]>>plane)&1;
            if msb_first{acc=(acc<<1)|bit}else{acc|=bit<<nbits}
            nbits+=1;used+=1;
            if nbits==8{out.push(acc);acc=0;nbits=0}
            if used>=max_bits{break 'outer}
        }
    }
    out
}

fn score_lsb_variants(bits:Vec<u8>)->Option<(i64,Vec<u8>)>{
    if bits.len()<16{return None}
    let mut best:Option<(i64,Vec<u8>)>=None;
    for be in [true,false]{
        let n=if be{u32::from_be_bytes([bits[0],bits[1],bits[2],bits[3]])}else{u32::from_le_bytes([bits[0],bits[1],bits[2],bits[3]])} as usize;
        if n>=4&&n<=bits.len().saturating_sub(4)&&n<=1024*1024{
            let payload=bits[4..4+n].to_vec();
            let score=compressed_or_flag_score(&payload,true);
            if best.as_ref().map(|(s,_)|score>*s).unwrap_or(true){best=Some((score,payload))}
        }
    }
    let raw_len=bits.len().min(512*1024);
    let raw=bits[..raw_len].to_vec();
    let score=compressed_or_flag_score(&raw,false)-8;
    if best.as_ref().map(|(s,_)|score>*s).unwrap_or(true){best=Some((score,raw))}
    best.filter(|(score,_)|*score>=25)
}

fn try_image_lsb(b:&[u8])->Option<Vec<u8>>{
    if !(b.starts_with(b"\x89PNG\r\n\x1a\n")||b.starts_with(b"\xff\xd8\xff")||b.starts_with(b"BM")){return None}
    let img=image::load_from_memory(b).ok()?;
    let (w,h)=(img.width(),img.height());
    if w==0||h==0||w as usize*h as usize>8_000_000{return None}
    let rgb=img.to_rgb8().into_raw();
    let rgba=img.to_rgba8().into_raw();
    let mut best:Option<(i64,Vec<u8>)>=None;
    let channel_sets:[[usize;4];5]=[[0,1,2,99],[0,99,99,99],[1,99,99,99],[2,99,99,99],[0,1,2,3]];
    for (bpp,pixels) in [(3usize,rgb),(4usize,rgba)]{
        for plane in 0u8..2{
            for set in channel_sets{
                let channels=set.iter().copied().filter(|x|*x<4&&*x<bpp).collect::<Vec<_>>();
                if channels.is_empty(){continue}
                for msb in [true,false]{
                    let bits=collect_lsb_bytes(&pixels,bpp,&channels,plane,msb,2_000_000);
                    if let Some((score,payload))=score_lsb_variants(bits){
                        if best.as_ref().map(|(s,_)|score>*s).unwrap_or(true){best=Some((score,payload))}
                    }
                }
            }
        }
    }
    best.map(|(_,v)|v)
}

fn decode_wav_pcm(b:&[u8])->Option<(u32,Vec<i16>)>{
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
    if rate<1000||samples.len()<200{None}else{Some((rate,samples))}
}

fn uart_decode_bytes(bits:&[u8],inverted:bool)->(Vec<u8>,usize){
    let mut out=Vec::new();let mut valid=0usize;let mut i=0usize;
    while i+10<=bits.len(){
        let bit=|idx:usize|bits[idx]^(if inverted{1}else{0});
        if bit(i)==0&&bit(i+9)==1{
            let mut v=0u8;
            for j in 0..8{v|=bit(i+1+j)<<j}
            out.push(v);valid+=1;i+=10;
        }else{i+=1}
    }
    (out,valid)
}

fn fsk_bits_window(samples:&[i16],rate:u32,mark:f64,space:f64,baud:f64,phase:f64,max_bits:usize)->Vec<u8>{
    let spb=rate as f64/baud;
    if spb<4.0{return Vec::new()}
    let half=spb*0.42;
    let mut out=Vec::new();
    let mut pos=phase+spb/2.0;
    while pos+half<samples.len() as f64&&out.len()<max_bits{
        let start=(pos-half).max(0.0) as usize;
        let end=((pos+half) as usize).min(samples.len());
        if end>start{
            let seg=&samples[start..end];
            let em=goertzel_power(seg,rate,mark);
            let es=goertzel_power(seg,rate,space);
            out.push(if em>=es{1}else{0});
        }
        pos+=spb;
    }
    out
}

fn manchester_pair_score(bits:&[u8])->f64{
    if bits.len()<32{return 0.0}
    let pairs=bits.len()/2;
    let valid=(0..pairs).filter(|i|bits[i*2]!=bits[i*2+1]).count();
    valid as f64/pairs as f64
}

fn manchester_decode_bits(bits:&[u8],ieee8023:bool)->Vec<u8>{
    let mut out=Vec::with_capacity(bits.len()/2);
    for pair in bits.chunks_exact(2){
        match (pair[0],pair[1]){
            (0,1)=>out.push(if ieee8023{1}else{0}),
            (1,0)=>out.push(if ieee8023{0}else{1}),
            _=>out.push(0),
        }
    }
    out
}

// ACTF-style (20,15) Hamming blocks.  The on-air block order treats the first
// received bit as the most-significant bit, while parity positions are the
// one-based little-endian positions 1,2,4,8,16.  One bit error per block is
// corrected by XORing the positions of all set bits.
fn hamming20_decode_bits(bits:&[u8])->(Vec<u8>,usize){
    let mut out=Vec::with_capacity(bits.len()*15/20);let mut corrected=0usize;
    for chunk in bits.chunks_exact(20){
        let mut code=0u32;
        for &b in chunk{code=(code<<1)|(b as u32)}
        let mut wrong=0u32;
        for ind in 0..20u32{
            if code&(1u32<<ind)!=0{wrong^=ind+1}
        }
        if wrong>0&&wrong<=20{code^=1u32<<(wrong-1);corrected+=1}
        for ind in (0..20u32).rev(){
            if (ind+1)&ind!=0{
                out.push(if code&(1u32<<ind)!=0{1}else{0})
            }
        }
    }
    (out,corrected)
}

fn extract_data_uri_image(text:&[u8])->Option<Vec<u8>>{
    let s=String::from_utf8_lossy(text);
    let pos=s.find("data:image/")?;
    let b64pos=s[pos..].find(";base64,").map(|x|pos+x+8)?;
    let encoded:String=s[b64pos..].chars().take_while(|c|c.is_ascii_alphanumeric()||matches!(*c,'+'|'/'|'=')).collect();
    let encoded=encoded.trim_end_matches('=');
    if encoded.len()<64{return None}
    let mut padded=encoded.to_string();
    while padded.len()%4!=0{padded.push('=')}
    let decoded=base64::engine::general_purpose::STANDARD.decode(padded).ok()?;
    if crate::detect_file_magic_pub(&decoded).is_some(){Some(decoded)}else{None}
}

pub fn try_ffsk_modem(b:&[u8])->Option<Vec<u8>>{
    let (rate,samples)=decode_wav_pcm(b)?;
    if samples.len()<rate as usize||rate<8000{return None}
    let baud=300.0;
    let spb=rate as f64/baud;
    if spb<8.0{return None}
    // Clock recovery: Manchester-encoded traffic has no repeated half-bit pair.
    // Try a coarse set of bit phases using only the leading symbols, then decode
    // the whole capture once at the best phase.
    let probe_len=(samples.len() as f64/spb).floor() as usize;
    if probe_len<80{return None}
    let mut best_phase=0.0;let mut best_score=0.0;
    for pi in 0..32usize{
        let phase=pi as f64*spb/32.0;
        let bits=fsk_bits_window(&samples,rate,1270.0,1070.0,baud,phase,probe_len.min(480));
        let score=manchester_pair_score(&bits);
        if score>best_score{best_score=score;best_phase=phase}
    }
    let server_bits=fsk_bits_window(&samples,rate,2225.0,2025.0,baud,best_phase,usize::MAX);
    let client_bits=fsk_bits_window(&samples,rate,1270.0,1070.0,baud,best_phase,usize::MAX);
    if server_bits.len()<80||client_bits.len()<80{return None}
    let (server_plain,server_valid)=uart_decode_bytes(&server_bits,false);
    let mut best_client:Option<(f64,Vec<u8>,usize,usize)>=None;
    for ieee in [true,false]{
        let manchester=manchester_decode_bits(&client_bits,ieee);
        let (ecc_bits,corrected)=hamming20_decode_bits(&manchester);
        let (plain,valid)=uart_decode_bytes(&ecc_bits,false);
        let pr=printable_ratio(&plain);
        let meaningful=plain.iter().filter(|v|(32..=126).contains(*v)||matches!(**v,b'\n'|b'\r'|b'\t')).count();
        let score=pr*100.0+meaningful.min(2000) as f64/20.0+valid.min(1000) as f64/100.0;
        if best_client.as_ref().map(|(s,_,_,_)|score>*s).unwrap_or(true){best_client=Some((score,plain,valid,corrected))}
    }
    let (_,client_plain,client_valid,_corrected)=best_client?;
    let server_pr=printable_ratio(&server_plain);
    let client_pr=printable_ratio(&client_plain);
    let server_good=server_valid>=8&&server_pr>0.65;
    let client_good=client_valid>=8&&client_pr>0.65;
    if !server_good&&!client_good{return None}
    if let Some(img)=extract_data_uri_image(&client_plain){return Some(img)}
    let mut transcript=Vec::new();
    if server_good{
        transcript.extend_from_slice(b"[ffsk server 2225/2025]\n");
        transcript.extend_from_slice(&server_plain);
        transcript.extend_from_slice(b"\n");
    }
    if client_good{
        transcript.extend_from_slice(b"[ffsk client 1270/1070 manchester hamming20]\n");
        transcript.extend_from_slice(&client_plain);
    }
    while transcript.last()==Some(&0){transcript.pop();}
    if transcript.len()>=32{Some(transcript)}else{None}
}

fn rtty_freq_pairs(samples:&[i16],rate:u32)->Vec<(f64,f64)>{
    let n=samples.len().min((rate as usize*3).max(4096)).min(160_000);
    if n<1024{return Vec::new()}
    let seg=&samples[..n];
    let hi=(rate as f64/2.0).min(3400.0);
    if hi<650.0{return Vec::new()}
    let step=10.0;
    let count=((hi-350.0)/step) as usize;
    let mut spectrum=Vec::with_capacity(count);
    for i in 0..count{
        let f=350.0+i as f64*step;
        spectrum.push((f,goertzel_power(seg,rate,f)));
    }
    let mut pairs=Vec::<(f64,f64)>::new();
    let mut push=|a:f64,b:f64,pairs:&mut Vec<(f64,f64)>|{
        if a<300.0||b<=a+40.0||b>hi{return}
        if !pairs.iter().any(|(x,y)|(x-a).abs()<20.0&&(y-b).abs()<20.0){pairs.push((a,b))}
    };
    for shift in [170.0,200.0,450.0,850.0]{
        let mut best:Option<(f64,f64,f64)>=None;
        for &(f,p) in &spectrum{
            let target=f+shift;
            let idx=((target-350.0)/step).round() as isize;
            if idx<0||idx as usize>=spectrum.len(){continue}
            let (f2,p2)=spectrum[idx as usize];
            if (f2-target).abs()>step*0.75{continue}
            let score=p.min(p2);
            if best.map(|(s,_,_)|score>s).unwrap_or(true){best=Some((score,f,f2))}
        }
        if let Some((_,a,b))=best{push(a,b,&mut pairs)}
    }
    // Common amateur/CTF RTTY frequencies.  Polarity is tried separately, so
    // mark/space order here is only a starting hypothesis.
    for (a,b) in [(915.0,1085.0),(1000.0,1170.0),(1275.0,1445.0),(2125.0,2295.0)]{push(a,b,&mut pairs)}
    pairs.truncate(6);
    pairs
}

fn baudot_char(code:u8,figures:bool)->Option<char>{
    if code==0||code==27||code==31{return None}
    if code==8{return Some('\r')}
    if code==2{return Some('\n')}
    if code==4{return Some(' ')}
    let letter=match code{
        23=>'Q',19=>'W',1=>'E',10=>'R',16=>'T',21=>'Y',7=>'U',6=>'I',24=>'O',22=>'P',
        3=>'A',5=>'S',9=>'D',13=>'F',26=>'G',20=>'H',11=>'J',15=>'K',18=>'L',17=>'Z',
        29=>'X',14=>'C',30=>'V',25=>'B',12=>'N',28=>'M',_=>return None
    };
    if !figures{return Some(letter)}
    match code{
        23=>Some('1'),19=>Some('2'),1=>Some('3'),10=>Some('4'),16=>Some('5'),21=>Some('6'),7=>Some('7'),6=>Some('8'),24=>Some('9'),22=>Some('0'),
        3=>Some('-'),5=>Some('\''),9=>Some('$'),13=>Some('!'),26=>Some('&'),20=>Some('#'),11=>Some('\''),15=>Some('('),18=>Some(')'),17=>Some('+'),
        29=>Some('/'),14=>Some(':'),30=>Some('='),25=>Some('?'),12=>Some(','),28=>Some('.'),_=>Some(letter)
    }
}

fn decode_baudot_halfbits(bits:&[u8],width:usize,inverted:bool)->(Vec<u8>,usize,usize){
    let bit=|idx:usize|bits[idx]^(if inverted{1}else{0});
    let mut out=Vec::new();let mut valid=0usize;let mut uncertain=0usize;let mut i=0usize;let mut figures=false;
    while i+width<=bits.len(){
        if bit(i)!=0{i+=1;continue}
        let mut code=0u8;let mut unsure=false;
        for j in 0..5{
            let a=bit(i+2+j*2);let b=bit(i+3+j*2);
            if a!=b{unsure=true}
            if a+b!=0{code|=1<<j}
        }
        let stop_ok=(i+12..i+width).all(|x|bit(x)==1);
        if !stop_ok{i+=1;continue}
        if unsure{uncertain+=1}
        valid+=1;
        if code==27{figures=true}else if code==31{figures=false}else if let Some(ch)=baudot_char(code,figures){out.push(ch as u8)}
        i+=width;
    }
    (out,valid,uncertain)
}

fn compress_halfbits(bits:&[u8])->Vec<u8>{
    bits.chunks_exact(2).map(|p|if p[0]+p[1]==0{0}else if p[0]+p[1]==2{1}else{p[0]}).collect()
}

fn rtty_text_score(text:&[u8],valid:usize,uncertain:usize)->f64{
    if text.len()<6||valid<6{return 0.0}
    let printable=printable_ratio(text);
    let alnum=text.iter().filter(|b|b.is_ascii_alphanumeric()).count() as f64;
    let distinct=text.iter().collect::<std::collections::BTreeSet<_>>().len() as f64;
    let upper=String::from_utf8_lossy(text).to_uppercase();
    let mut score=printable*100.0+alnum+distinct*3.0+valid.min(500) as f64/4.0-uncertain as f64/2.0;
    if upper.contains("FLAG")||upper.contains("CTF"){score+=100.0}
    if upper.contains('{')&&upper.contains('}'){score+=50.0}
    score
}


fn rtty_has_low_rate_fsk(samples:&[i16],rate:u32,pairs:&[(f64,f64)])->bool{
    // Low-speed RTTY changes frequency tens of times per second.  Voice/noise
    // decorrelates almost every 400Hz probe cell, while Bell103/FFSK is much
    // faster and constant carriers do not transition at all.
    for (fa,fb) in pairs.iter().take(4){
        let bits=fsk_bits_window(samples,rate,*fa,*fb,400.0,0.0,2400);
        if bits.len()<80{continue}
        let changes=bits.windows(2).filter(|w|w[0]!=w[1]).count() as f64/(bits.len()-1) as f64;
        if (0.015..=0.24).contains(&changes){return true}
    }
    false
}

pub fn try_wav_rtty(b:&[u8])->Option<Vec<u8>>{
    let (rate,samples)=decode_wav_pcm(b)?;
    if rate<6000||samples.len()<rate as usize/2{return None}
    let pairs=rtty_freq_pairs(&samples,rate);
    if pairs.is_empty()||!rtty_has_low_rate_fsk(&samples,rate,&pairs){return None}
    let bauds=[45.45,50.0,75.0,100.0,110.0];
    let mut best:Option<(f64,Vec<u8>,String)>=None;
    for (fa,fb) in pairs{
        for baud in bauds{
            let half_baud=baud*2.0;
            let sph=rate as f64/half_baud;
            if sph<2.5{continue}
            for pi in 0..4usize{
                let phase=pi as f64*sph*2.0/4.0;
                let halfbits=fsk_bits_window(&samples,rate,fa,fb,half_baud,phase,8_000);
                if halfbits.len()<80{continue}
                for inverted in [false,true]{
                    let fullbits=compress_halfbits(&halfbits);
                    let (ascii,ascii_valid)=uart_decode_bytes(&fullbits,inverted);
                    let ascii_score=rtty_text_score(&ascii,ascii_valid,0);
                    if ascii_score>0.0{
                        let meta=format!("rtty-ascii {:.2}baud {:.0}/{:.0}Hz{}",baud,fa,fb,if inverted{" inverted"}else{""});
                        if best.as_ref().map(|(s,_,_)|ascii_score>*s).unwrap_or(true){best=Some((ascii_score,ascii,meta))}
                    }
                    for width in [14usize,15,16]{
                        let (text,valid,uncertain)=decode_baudot_halfbits(&halfbits,width,inverted);
                        let score=rtty_text_score(&text,valid,uncertain)+8.0;
                        if score>0.0{
                            let meta=format!("rtty-baudot {:.2}baud {:.0}/{:.0}Hz stop{}{}",baud,fa,fb,width-12,if inverted{" inverted"}else{""});
                            if best.as_ref().map(|(s,_,_)|score>*s).unwrap_or(true){best=Some((score,text,meta))}
                        }
                    }
                }
            }
        }
    }
    let (score,text,meta)=best?;
    if score<70.0||text.len()<8{return None}
    let mut out=format!("[{meta}]\n").into_bytes();
    out.extend_from_slice(&text);
    while matches!(out.last(),Some(0)|Some(b'\r')|Some(b'\n')){out.pop();}
    Some(out)
}

pub fn try_wav_psk31(b:&[u8])->Option<Vec<u8>>{
    use num_complex::Complex32 as C32;
    use orion_sdr::{codec::psk31::Psk31Stream,sync::psk31_sync::psk31_sync};
    let (rate,samples)=decode_wav_pcm(b)?;
    if rate<7000||samples.len()<rate as usize{return None}
    let cap=samples.len().min(rate as usize*30);
    // WAV audio is real-valued.  Convert it to an analytic complex baseband
    // representation before demodulation; this matters especially for QPSK31,
    // where the mirrored negative-frequency image otherwise corrupts phase.
    let mut iq:Vec<C32>=samples[..cap].iter().map(|x|C32::new(*x as f32/32768.0,0.0)).collect();
    let n=iq.len();
    let mut planner=rustfft::FftPlanner::<f32>::new();
    let fft=planner.plan_fft_forward(n);
    let ifft=planner.plan_fft_inverse(n);
    fft.process(&mut iq);
    for k in 0..n{
        if 2*k<n&&k!=0{iq[k]*=2.0}else if 2*k>n{iq[k]=C32::new(0.0,0.0)}
    }
    ifft.process(&mut iq);
    let inv=1.0/n as f32;
    for x in &mut iq{*x*=inv}
    let fs=rate as f32;
    let max_hz=(fs/2.0-100.0).min(3000.0);
    if max_hz<700.0{return None}
    let nbits=(cap/(fs/31.25) as usize).saturating_add(32).min(4096);
    let sync=psk31_sync(&iq,fs,400.0,max_hz,6,3.0,nbits,4);
    let mut carriers:Vec<f32>=Vec::new();
    for f in [1000.0,1500.0,2000.0]{carriers.push(f)}
    for f in sync.iter().map(|x|x.carrier_hz){if !carriers.iter().any(|x|(*x-f).abs()<20.0){carriers.push(f)}}
    carriers.truncate(7);
    let mut best:Option<(f64,String,f32,&str)>=None;
    for carrier in carriers{
        for (qpsk,mode) in [(false,"bpsk31"),(true,"qpsk31")]{
            let mut stream=if qpsk{Psk31Stream::new_qpsk(fs,carrier,1.0)}else{Psk31Stream::new_bpsk(fs,carrier,1.0)};
            let mut text=stream.feed(&iq);
            text.push_str(&stream.flush());
            let bytes=text.as_bytes();
            if bytes.len()<6{continue}
            let distinct=bytes.iter().collect::<std::collections::BTreeSet<_>>().len();
            let upper=text.to_uppercase();
            let mut score=text.len().min(500) as f64+distinct as f64*4.0;
            if upper.contains("FLAG")||upper.contains("CTF"){score+=100.0}
            if upper.contains('{')&&upper.contains('}'){score+=50.0}
            if upper.contains(" CQ ")||upper.starts_with("CQ "){score+=20.0}
            if best.as_ref().map(|(s,_,_,_)|score>*s).unwrap_or(true){best=Some((score,text,carrier,mode))}
        }
    }
    let (score,text,carrier,mode)=best?;
    let distinct=text.as_bytes().iter().collect::<std::collections::BTreeSet<_>>().len();
    if score<34.0||text.len()<8||distinct<4{return None}
    Some(format!("[{mode} {carrier:.0}Hz]\n{text}").into_bytes())
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum SstvMode{Robot36,Robot8Bw,Robot24Bw,MartinM1,MartinM2,ScottieS1,ScottieS2,ScottieDx}

fn sstv_frequency_track(samples:&[i16],rate:u32)->Option<(Vec<f32>,Vec<f64>)>{
    use num_complex::Complex32 as C32;
    if rate<6000||samples.len()<rate as usize/2{return None}
    // Build the analytic signal with a Hilbert transform.  Unlike a narrow
    // quadrature low-pass, this has no frequency-dependent group delay; that
    // matters because SSTV uses the 1100/1200 Hz VIS/sync tones as the timing
    // reference for scan tones spanning 1500..2300 Hz.
    let mut iq:Vec<C32>=samples.iter().map(|x|C32::new(*x as f32/32768.0,0.0)).collect();
    let n=iq.len();
    let mut planner=rustfft::FftPlanner::<f32>::new();
    let fft=planner.plan_fft_forward(n);
    let ifft=planner.plan_fft_inverse(n);
    fft.process(&mut iq);
    for k in 0..n{
        if 2*k<n&&k!=0{iq[k]*=2.0}else if 2*k>n{iq[k]=C32::new(0.0,0.0)}
    }
    ifft.process(&mut iq);
    let inv=1.0/n as f32;
    for x in &mut iq{*x*=inv}
    let fs=rate as f32;
    let mut freq=Vec::with_capacity(n.saturating_sub(1));
    for w in iq.windows(2){
        let cross=w[1]*w[0].conj();
        let mut hz=cross.arg()*fs/(2.0*std::f32::consts::PI);
        if !hz.is_finite(){hz=0.0}
        freq.push(hz.clamp(0.0,fs/2.0));
    }
    if freq.len()<rate as usize/2{return None}
    // Only a very small moving average is needed for numerical noise.  Long
    // filtering would smear the short chroma pixels used by Robot modes.
    let smooth=(rate as usize/5000).max(1); // about 0.2 ms
    let mut sm=vec![0f32;freq.len()];
    let mut acc=0f32;
    for i in 0..freq.len(){
        acc+=freq[i];
        if i>=smooth{acc-=freq[i-smooth]}
        let n=(i+1).min(smooth) as f32;
        sm[i]=acc/n;
    }
    let mut prefix=Vec::with_capacity(sm.len()+1);prefix.push(0f64);
    for x in sm{prefix.push(prefix.last().unwrap()+x as f64)}
    Some((freq,prefix))
}

fn freq_avg(prefix:&[f64],start:f64,end:f64)->f64{
    if end<=start||start<0.0{return 0.0}
    let a=start.floor().max(0.0) as usize;
    let b=end.ceil().max(a as f64+1.0) as usize;
    if a+1>=prefix.len(){return 0.0}
    let b=b.min(prefix.len()-1);
    if b<=a{return 0.0}
    (prefix[b]-prefix[a])/(b-a) as f64
}

fn decode_sstv_vis(prefix:&[f64],rate:u32)->Option<(SstvMode,usize)>{
    let fs=rate as f64;
    let max_start=((prefix.len() as f64)-15.0*fs).max(0.0).min(20.0*fs);
    if max_start<fs{return None}
    let step=(fs*0.002).max(1.0) as usize;
    let avg=|pos:f64,ms0:f64,ms1:f64|freq_avg(prefix,pos+ms0*fs/1000.0,pos+ms1*fs/1000.0);
    let mut best:Option<(f64,SstvMode,usize,u8)>=None;
    let mut posi=0usize;
    while (posi as f64)<max_start{
        let pos=posi as f64;
        let l1=avg(pos,80.0,240.0);
        if (l1-1900.0).abs()<130.0{
            let sync=avg(pos,301.0,308.0);
            let l2=avg(pos,360.0,560.0);
            let start=avg(pos,613.0,636.0);
            let stop=avg(pos,883.0,906.0);
            if (sync-1200.0).abs()<130.0&&(l2-1900.0).abs()<130.0&&(start-1200.0).abs()<130.0&&(stop-1200.0).abs()<130.0{
                let mut vis=0u8;let mut ones=0u8;let mut biterr=0f64;
                for bit in 0..7{
                    let off=640.0+bit as f64*30.0;
                    let f=avg(pos,off+6.0,off+24.0);
                    let one=f<1210.0;
                    if one{vis|=1<<bit;ones+=1}
                    biterr+=(f-if one{1100.0}else{1300.0}).abs()/100.0;
                }
                let pf=avg(pos,856.0,874.0);
                let parity_one=pf<1210.0;
                let parity_err=if parity_one as u8!=ones&1{1.5}else{0.0};
                let mode=match vis{
                    0x08=>Some(SstvMode::Robot36),
                    0x02=>Some(SstvMode::Robot8Bw),
                    0x0a=>Some(SstvMode::Robot24Bw),
                    0x2c=>Some(SstvMode::MartinM1),
                    0x28=>Some(SstvMode::MartinM2),
                    0x3c=>Some(SstvMode::ScottieS1),
                    0x38=>Some(SstvMode::ScottieS2),
                    0x4c=>Some(SstvMode::ScottieDx),
                    _=>None,
                };
                if let Some(mode)=mode{
                    let score=(l1-1900.0).abs()/100.0+(sync-1200.0).abs()/100.0+(l2-1900.0).abs()/100.0+(start-1200.0).abs()/100.0+(stop-1200.0).abs()/100.0+biterr+parity_err;
                    if best.as_ref().map(|(s,_,_,_)|score<*s).unwrap_or(true){
                        let image_start=posi+(0.910*fs) as usize;
                        best=Some((score,mode,image_start,vis));
                    }
                }
            }
        }
        posi+=step;
    }
    let (score,mode,start,_)=best?;
    if score>9.0||start>=prefix.len().saturating_sub(2){None}else{Some((mode,start))}
}

fn sstv_sample_channel(prefix:&[f64],rate:u32,start:f64,scan_ms:f64,width:usize,shift_ms:f64)->Vec<u8>{
    let fs=rate as f64;
    let pix=scan_ms*fs/1000.0/width as f64;
    let start=start+shift_ms*fs/1000.0;
    let mut out=vec![0u8;width];
    for (x,v) in out.iter_mut().enumerate(){
        let a=start+x as f64*pix+pix*0.22;
        let b=start+(x+1) as f64*pix-pix*0.18;
        let hz=freq_avg(prefix,a,b);
        *v=((hz-1500.0)*255.0/800.0).round().clamp(0.0,255.0) as u8;
    }
    out
}

fn png_rgb(width:usize,height:usize,pixels:&[u8])->Option<Vec<u8>>{
    if pixels.len()<width*height*3{return None}
    let img=image::RgbImage::from_raw(width as u32,height as u32,pixels[..width*height*3].to_vec())?;
    let mut cur=std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgb8(img).write_to(&mut cur,image::ImageFormat::Png).ok()?;
    Some(cur.into_inner())
}

fn png_gray(width:usize,height:usize,pixels:&[u8])->Option<Vec<u8>>{
    if pixels.len()<width*height{return None}
    let img=image::GrayImage::from_raw(width as u32,height as u32,pixels[..width*height].to_vec())?;
    let mut cur=std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageLuma8(img).write_to(&mut cur,image::ImageFormat::Png).ok()?;
    Some(cur.into_inner())
}

fn decode_robot36(prefix:&[f64],rate:u32,start:usize)->Option<Vec<u8>>{
    let fs=rate as f64;let width=320usize;let height=240usize;
    let line=150.0*fs/1000.0;
    if start as f64+line*height as f64>prefix.len() as f64+fs*0.03{return None}
    let mut ys=Vec::with_capacity(height);let mut chroma=Vec::with_capacity(height);
    for y in 0..height{
        let line_start=start as f64+y as f64*line;
        ys.push(sstv_sample_channel(prefix,rate,line_start+12.0*fs/1000.0,88.0,width,0.0));
        chroma.push(sstv_sample_channel(prefix,rate,line_start+106.0*fs/1000.0,44.0,width,-0.75));
    }
    let mut rgb=vec![0u8;width*height*3];
    for y in 0..height{
        let cr_line=if y%2==0{y}else{y.saturating_sub(1)};
        let cb_line=if y%2==1{y}else{(y+1).min(height-1)};
        for x in 0..width{
            let yy=ys[y][x] as f32;
            let cb=chroma[cb_line][x] as f32-128.0;
            let cr=chroma[cr_line][x] as f32-128.0;
            let r=(yy+1.402*cr).round().clamp(0.0,255.0) as u8;
            let g=(yy-0.344136*cb-0.714136*cr).round().clamp(0.0,255.0) as u8;
            let b=(yy+1.772*cb).round().clamp(0.0,255.0) as u8;
            let p=(y*width+x)*3;rgb[p]=r;rgb[p+1]=g;rgb[p+2]=b;
        }
    }
    png_rgb(width,height,&rgb)
}

fn decode_martin(prefix:&[f64],rate:u32,start:usize,wide:bool)->Option<Vec<u8>>{
    let fs=rate as f64;
    let width=if wide{320usize}else{160usize};
    let height=256usize;
    let scan=if wide{146.432}else{73.216};
    let sync=4.862f64;let gap=0.572f64;
    let line=(sync+4.0*gap+3.0*scan)*fs/1000.0;
    if start as f64+line*height as f64>prefix.len() as f64+fs*0.03{return None}
    let mut rgb=vec![0u8;width*height*3];
    for y in 0..height{
        let line_start=start as f64+y as f64*line;
        let green_start=line_start+(sync+gap)*fs/1000.0;
        let blue_start=green_start+(scan+gap)*fs/1000.0;
        let red_start=blue_start+(scan+gap)*fs/1000.0;
        let green=sstv_sample_channel(prefix,rate,green_start,scan,width,0.0);
        let blue=sstv_sample_channel(prefix,rate,blue_start,scan,width,0.0);
        let red=sstv_sample_channel(prefix,rate,red_start,scan,width,0.0);
        for x in 0..width{
            let p=(y*width+x)*3;rgb[p]=red[x];rgb[p+1]=green[x];rgb[p+2]=blue[x];
        }
    }
    png_rgb(width,height,&rgb)
}

fn decode_scottie(prefix:&[f64],rate:u32,start:usize,width:usize,scan_ms:f64)->Option<Vec<u8>>{
    let fs=rate as f64;let height=256usize;let sync=9.0f64;let gap=1.5f64;
    // Scottie places the horizontal sync immediately before the red channel
    // rather than at the start of the line.  PySSTV-compatible timing has a
    // black separator both after one channel and before the next.
    let line=(sync+6.0*gap+3.0*scan_ms)*fs/1000.0;
    if start as f64+line*height as f64>prefix.len() as f64+fs*0.03{return None}
    let mut rgb=vec![0u8;width*height*3];
    for y in 0..height{
        let line_start=start as f64+y as f64*line;
        let green_start=line_start+gap*fs/1000.0;
        let blue_start=green_start+(scan_ms+2.0*gap)*fs/1000.0;
        let red_start=blue_start+(scan_ms+sync+2.0*gap)*fs/1000.0;
        let green=sstv_sample_channel(prefix,rate,green_start,scan_ms,width,0.0);
        let blue=sstv_sample_channel(prefix,rate,blue_start,scan_ms,width,0.0);
        let red=sstv_sample_channel(prefix,rate,red_start,scan_ms,width,0.0);
        for x in 0..width{
            let p=(y*width+x)*3;rgb[p]=red[x];rgb[p+1]=green[x];rgb[p+2]=blue[x];
        }
    }
    png_rgb(width,height,&rgb)
}

fn decode_robot_gray(prefix:&[f64],rate:u32,start:usize,width:usize,height:usize,scan_ms:f64)->Option<Vec<u8>>{
    let fs=rate as f64;let sync=7.0f64;
    let line=(sync+scan_ms)*fs/1000.0;
    if start as f64+line*height as f64>prefix.len() as f64+fs*0.03{return None}
    let mut gray=vec![0u8;width*height];
    for y in 0..height{
        let line_start=start as f64+y as f64*line;
        let row=sstv_sample_channel(prefix,rate,line_start+sync*fs/1000.0,scan_ms,width,0.0);
        gray[y*width..(y+1)*width].copy_from_slice(&row);
    }
    png_gray(width,height,&gray)
}


pub fn try_wav_sstv(b:&[u8])->Option<Vec<u8>>{
    let (rate,samples)=decode_wav_pcm(b)?;
    if rate<8000||samples.len()<rate as usize*5{return None}
    // SSTV modes used in CTFs are normally below three minutes.  Keeping a
    // generous cap prevents pathological multi-hour audio from causing very
    // large allocations while still covering Martin/Scottie-length images.
    let cap=samples.len().min(rate as usize*130);
    let (_freq,prefix)=sstv_frequency_track(&samples[..cap],rate)?;
    let (mode,start)=decode_sstv_vis(&prefix,rate)?;
    match mode{
        SstvMode::Robot36=>decode_robot36(&prefix,rate,start),
        SstvMode::Robot8Bw=>decode_robot_gray(&prefix,rate,start,160,120,60.0),
        SstvMode::Robot24Bw=>decode_robot_gray(&prefix,rate,start,320,240,93.0),
        SstvMode::MartinM1=>decode_martin(&prefix,rate,start,true),
        SstvMode::MartinM2=>decode_martin(&prefix,rate,start,false),
        SstvMode::ScottieS1=>decode_scottie(&prefix,rate,start,320,136.74),
        SstvMode::ScottieS2=>decode_scottie(&prefix,rate,start,160,86.564),
        SstvMode::ScottieDx=>decode_scottie(&prefix,rate,start,320,344.1),
    }
}

pub fn try_image_qr(b:&[u8])->Option<Vec<u8>>{
    if !(b.starts_with(b"\x89PNG\r\n\x1a\n")||b.starts_with(b"\xff\xd8\xff")||b.starts_with(b"BM")){return None}
    let img=image::load_from_memory(b).ok()?;
    if img.width()<21||img.height()<21||img.width()as u64*img.height()as u64>4_000_000{return None}
    let gray=img.to_luma8();
    let w=gray.width() as usize;let h=gray.height() as usize;
    let mut prepared=rqrr::PreparedImage::prepare_from_greyscale(w,h,|x,y|gray.get_pixel(x as u32,y as u32)[0]);
    let grids=prepared.detect_grids();
    let mut outputs=Vec::new();
    for grid in grids.iter().take(3){
        if let Ok((_meta,text))=grid.decode(){
            if !text.trim().is_empty(){outputs.push(text)}
        }
    }
    if outputs.is_empty(){None}else{Some(outputs.join("\n").into_bytes())}
}

fn try_wav_lsb(b:&[u8])->Option<Vec<u8>>{
    let (_rate,samples)=decode_wav_pcm(b)?;
    let mut best:Option<(i64,Vec<u8>)>=None;
    let bytes=samples.iter().flat_map(|x|x.to_le_bytes()).collect::<Vec<_>>();
    let lowbytes=samples.iter().map(|x|(x&0xff) as u8).collect::<Vec<_>>();
    for data in [bytes,lowbytes]{
        for step in [1usize,2]{
            for plane in 0u8..2{
                for msb in [true,false]{
                    let bits=collect_lsb_bytes(&data,step,&[0],plane,msb,2_000_000);
                    if let Some((score,payload))=score_lsb_variants(bits){
                        if best.as_ref().map(|(s,_)|score>*s).unwrap_or(true){best=Some((score,payload))}
                    }
                }
            }
        }
    }
    best.map(|(_,v)|v)
}

fn goertzel_power(seg:&[i16],rate:u32,freq:f64)->f64{
    let w=2.0*std::f64::consts::PI*freq/rate as f64;
    let coeff=2.0*w.cos();
    let mut q0=0f64;let mut q1=0f64;let mut q2=0f64;
    for x in seg{q0=coeff*q1-q2+*x as f64;q2=q1;q1=q0}
    q1*q1+q2*q2-coeff*q1*q2
}

fn wav_activity_segments(samples:&[i16],rate:u32,frames_per_sec:usize)->Vec<(usize,usize,bool)>{
    let frame=(rate as usize/frames_per_sec).max(1);
    let count=samples.len()/frame;
    if count<4{return Vec::new()}
    let mut rms=Vec::with_capacity(count);
    for i in 0..count{
        let seg=&samples[i*frame..(i+1)*frame];
        let v=(seg.iter().map(|x|(*x as f64)*(*x as f64)).sum::<f64>()/seg.len() as f64).sqrt();
        rms.push(v);
    }
    let max=rms.iter().copied().fold(0f64,f64::max);
    if max<100.0{return Vec::new()}
    let threshold=(max*0.18).max(30.0);
    let active=rms.iter().map(|v|*v>threshold).collect::<Vec<_>>();
    let mut out=Vec::new();let mut i=0usize;
    while i<count{
        let state=active[i];let start=i;
        while i<count&&active[i]==state{i+=1}
        out.push((start*frame,i*frame,state));
    }
    out
}

pub(crate) fn try_dtmf_ascii_decimal(b:&[u8])->Option<Vec<u8>>{
    if b.len()<8||b.len()>4096{return None}
    if !b.iter().all(|c|c.is_ascii_digit()||matches!(*c,b'#'|b'*')){return None}
    let text=String::from_utf8_lossy(b);
    let mut out=Vec::new();let mut groups=0usize;let mut valid=0usize;
    for part in text.split('#'){
        if part.is_empty(){continue}
        groups+=1;
        if part.len()>3||!part.bytes().all(|c|c.is_ascii_digit()){continue}
        if let Ok(v)=part.parse::<u32>(){
            if (32..=126).contains(&v){out.push(v as u8);valid+=1}else{out.push(b'?')}
        }
    }
    if groups>=4&&valid*3>=groups*2&&out.len()>=4{return Some(out)}
    if b.iter().all(|c|c.is_ascii_digit())&&b.len()>=12&&b.len()%3==0{
        let mut triples=Vec::new();let mut good=0usize;
        for chunk in b.chunks_exact(3){
            let v=std::str::from_utf8(chunk).ok()?.parse::<u32>().ok()?;
            if (32..=126).contains(&v){triples.push(v as u8);good+=1}else{triples.push(b'?')}
        }
        if good*4>=triples.len()*3{return Some(triples)}
    }
    None
}

pub(crate) fn try_wav_dtmf(b:&[u8])->Option<Vec<u8>>{
    let (rate,samples)=decode_wav_pcm(b)?;
    let win=(rate as usize*40/1000).max(32);
    let step=(win/2).max(16);
    if samples.len()<win*4{return None}
    let lows=[697.0,770.0,852.0,941.0];let highs=[1209.0,1336.0,1477.0,1633.0];
    let keys=[b'1',b'2',b'3',b'A',b'4',b'5',b'6',b'B',b'7',b'8',b'9',b'C',b'*',b'0',b'#',b'D'];
    let count=(samples.len()-win)/step+1;
    let mut rmses=Vec::with_capacity(count);
    for i in 0..count{
        let seg=&samples[i*step..i*step+win];
        let rms=(seg.iter().map(|x|(*x as f64)*(*x as f64)).sum::<f64>()/seg.len() as f64).sqrt();
        rmses.push(rms);
    }
    let max_rms=rmses.iter().copied().fold(0f64,f64::max);
    let noise_floor=(max_rms*0.08).max(50.0);
    let mut frames=Vec::with_capacity(count);
    for (i,&rms) in rmses.iter().enumerate(){
        let seg=&samples[i*step..i*step+win];
        let lp=lows.iter().map(|f|goertzel_power(seg,rate,*f)).collect::<Vec<_>>();
        let hp=highs.iter().map(|f|goertzel_power(seg,rate,*f)).collect::<Vec<_>>();
        fn top2(p:&[f64])->(usize,f64,f64){
            let mut idx=(0..p.len()).collect::<Vec<_>>();idx.sort_by(|a,b|p[*b].partial_cmp(&p[*a]).unwrap_or(std::cmp::Ordering::Equal));
            (idx[0],p[idx[0]],p[idx[1]])
        }
        let (li,l1,l2)=top2(&lp);let (hi,h1,h2)=top2(&hp);
        if rms>=noise_floor&&l1>=l2*10.0&&h1>=h2*10.0{
            frames.push(Some(keys[li*4+hi]));
        }else{
            frames.push(None);
        }
    }
    let mut cur:Option<u8>=None;let mut run=0usize;let mut gap=0usize;
    let mut presses=Vec::<(u8,usize,usize)>::new();
    for (frame_index,frame) in frames.iter().enumerate(){
        match *frame{
            Some(d) if cur==Some(d)=>{run+=1;gap=0}
            Some(d)=>{
                if cur.is_some()&&run>=3{if let Some(cd)=cur{presses.push((cd,frame_index.saturating_sub(run+gap),frame_index.saturating_sub(gap)))}}
                cur=Some(d);run=1;gap=0;
            }
            None=>{
                if cur.is_some(){
                    gap+=1;
                    if gap>1{
                        if run>=3{if let Some(cd)=cur{presses.push((cd,frame_index.saturating_sub(run+gap),frame_index.saturating_sub(gap)))}}
                        cur=None;run=0;gap=0;
                    }
                }
            }
        }
    }
    if cur.is_some()&&run>=3{if let Some(cd)=cur{presses.push((cd,frames.len().saturating_sub(run),frames.len()))}}
    if presses.len()<4{return None}
    let max_gap=(rate as usize*3/step).max(1);
    let mut groups=Vec::<Vec<u8>>::new();let mut cur_group=Vec::new();let mut last_end:Option<usize>=None;
    for (digit,start,end) in presses{
        if let Some(prev_end)=last_end{
            if start.saturating_sub(prev_end)>max_gap&&!cur_group.is_empty(){
                groups.push(std::mem::take(&mut cur_group));
            }
        }
        cur_group.push(digit);last_end=Some(end);
    }
    if !cur_group.is_empty(){groups.push(cur_group)}
    groups.sort_by_key(|g|g.len());
    let out=groups.pop().unwrap_or_default();
    if out.len()>=4{Some(out)}else{None}
}

fn morse_lookup(code:&str)->Option<char>{
    Some(match code{
        ".-"=>'A',"-..."=>'B',"-.-."=>'C',"-.."=> 'D',"."=>'E',"..-."=>'F',"--."=>'G',"...."=>'H',".."=> 'I',".---"=>'J',"-.-"=>'K',".-.."=> 'L',"--"=> 'M',"-."=>'N',"---"=>'O',".--."=>'P',"--.-"=>'Q',".-."=>'R',"..."=>'S',"-"=> 'T',"..-"=>'U',"...-"=>'V',".--"=>'W',"-..-"=>'X',"-.--"=>'Y',"--.."=> 'Z',
        "-----"=>'0',".----"=>'1',"..---"=>'2',"...--"=>'3',"....-"=>'4',"....."=>'5',"-...."=>'6',"--..."=>'7',"---.."=>'8',"----."=>'9',
        _=>return None
    })
}

fn try_wav_morse(b:&[u8])->Option<Vec<u8>>{
    let (rate,samples)=decode_wav_pcm(b)?;
    let segments=wav_activity_segments(&samples,rate,100);
    let active=segments.iter().filter(|x|x.2).map(|x|(x.1-x.0)*1000/rate as usize).filter(|x|*x>=5).collect::<Vec<_>>();
    if active.len()<4{return None}
    let unit=active.iter().copied().min().unwrap_or(0).max(5);
    if unit>250{return None}
    let mut out=String::new();let mut cur=String::new();let mut letters=0usize;
    for (start,end,is_on) in segments{
        let dur=(end-start)*1000/rate as usize;
        if is_on{
            if dur<=unit*2{cur.push('.')}else{cur.push('-')}
        }else if dur>=unit*5{
            if let Some(ch)=morse_lookup(&cur){out.push(ch);letters+=1}
            cur.clear();out.push(' ');
        }else if dur>=unit*2{
            if let Some(ch)=morse_lookup(&cur){out.push(ch);letters+=1}
            cur.clear();
        }
    }
    if let Some(ch)=morse_lookup(&cur){out.push(ch);letters+=1}
    if letters>=4{Some(out.trim().as_bytes().to_vec())}else{None}
}

fn fft_inplace(re:&mut [f64],im:&mut [f64]){
    let n=re.len();if n<=1{return}
    let mut j=0usize;
    for i in 1..n{
        let mut bit=n>>1;
        while j&bit!=0{j^=bit;bit>>=1}
        j^=bit;
        if i<j{re.swap(i,j);im.swap(i,j)}
    }
    let mut len=2usize;
    while len<=n{
        let ang=-2.0*std::f64::consts::PI/len as f64;
        let wr=ang.cos();let wi=ang.sin();
        for i in (0..n).step_by(len){
            let mut cr=1.0;let mut ci=0.0;
            for k in 0..len/2{
                let ur=re[i+k];let ui=im[i+k];
                let vr=re[i+k+len/2]*cr-im[i+k+len/2]*ci;
                let vi=re[i+k+len/2]*ci+im[i+k+len/2]*cr;
                re[i+k]=ur+vr;im[i+k]=ui+vi;
                re[i+k+len/2]=ur-vr;im[i+k+len/2]=ui-vi;
                let ncr=cr*wr-ci*wi;ci=cr*wi+ci*wr;cr=ncr;
            }
        }
        len*=2;
    }
}

fn bmp24(width:usize,height:usize,rgb:&[u8])->Option<Vec<u8>>{
    if rgb.len()<width*height*3{return None}
    let row_bytes=width*3;let stride=(row_bytes+3)&!3;let img_len=stride*height;let file_len=54+img_len;
    let mut out=Vec::with_capacity(file_len);
    out.extend_from_slice(b"BM");out.extend_from_slice(&(file_len as u32).to_le_bytes());out.extend_from_slice(&[0;4]);out.extend_from_slice(&54u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());out.extend_from_slice(&(width as i32).to_le_bytes());out.extend_from_slice(&(height as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());out.extend_from_slice(&24u16.to_le_bytes());out.extend_from_slice(&[0;4]);out.extend_from_slice(&(img_len as u32).to_le_bytes());
    out.extend_from_slice(&2835i32.to_le_bytes());out.extend_from_slice(&2835i32.to_le_bytes());out.extend_from_slice(&[0;8]);
    for y in (0..height).rev(){
        let mut row=Vec::with_capacity(stride);
        for x in 0..width{
            let pos=(y*width+x)*3;
            row.push(rgb[pos+2]);row.push(rgb[pos+1]);row.push(rgb[pos]);
        }
        row.resize(stride,0);out.extend_from_slice(&row);
    }
    Some(out)
}

pub(crate) fn wav_spectrogram_bmp(b:&[u8],width:usize,height:usize)->Option<Vec<u8>>{
    let (_rate,samples)=decode_wav_pcm(b)?;
    if samples.len()<512||width<64||height<32{return None}
    let nfft=256usize;let bins=nfft/2;let width=width.min(1024);let height=height.min(512);
    let mut mags=vec![0f64;width*bins];let mut maxv=0f64;
    for x in 0..width{
        let start=x*(samples.len().saturating_sub(nfft))/width.max(1);
        if start+nfft>samples.len(){break}
        let mut re=vec![0f64;nfft];let mut im=vec![0f64;nfft];
        for i in 0..nfft{
            let win=0.54-0.46*(2.0*std::f64::consts::PI*i as f64/(nfft-1) as f64).cos();
            re[i]=samples[start+i] as f64*win;
        }
        fft_inplace(&mut re,&mut im);
        for k in 0..bins{
            let mag=(re[k]*re[k]+im[k]*im[k]).sqrt().ln_1p();
            mags[x*bins+k]=mag;if mag>maxv{maxv=mag}
        }
    }
    if maxv<=0.0{return None}
    let mut rgb=vec![0u8;width*height*3];
    for y in 0..height{
        let bin=(height-1-y)*bins/height;
        for x in 0..width{
            let v=(mags[x*bins+bin]/maxv*255.0) as u8;
            let pos=(y*width+x)*3;
            rgb[pos]=v;rgb[pos+1]=(v as u16*2).min(255) as u8;rgb[pos+2]=255u8.saturating_sub(v/2);
        }
    }
    bmp24(width,height,&rgb)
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

pub(crate) fn plausible_flag_candidate(value:&str)->bool{
    let Some(open)=value.find('{')else{return false};
    if !value.ends_with('}'){return false}
    let prefix=&value[..open];
    let inner=&value[open+1..value.len()-1];
    if prefix.len()>12||inner.len()<4||inner.len()>160{return false}
    let prefix_mixed=prefix.bytes().any(|c|c.is_ascii_uppercase())&&prefix.bytes().any(|c|c.is_ascii_lowercase());
    let prefix_lower=prefix.to_ascii_lowercase();
    let trusted_short_prefix=prefix_lower.contains("ctf")||prefix_lower.contains("flag")||prefix_lower.contains("key")||prefix.bytes().all(|c|c.is_ascii_uppercase()||c.is_ascii_digit()||c==b'_');
    if prefix.len()>8&&prefix_mixed&&!trusted_short_prefix{return false}
    if inner.len()<8&&!trusted_short_prefix{return false}
    // A lone lowercase character glued to an all-caps event prefix is usually a
    // base64/transport byte adjacent to the real flag rather than a deliberate
    // mixed-case prefix (eg nMALOY{...}).
    if prefix.len()>=3&&prefix.as_bytes()[0].is_ascii_lowercase()&&prefix[1..].bytes().all(|c|c.is_ascii_uppercase()||c.is_ascii_digit()||c==b'_'){return false}
    if inner.bytes().any(|c|matches!(c,b'\\'|b'['|b']'|b'"'|b'`'|b';'|b'<'|b'>')){return false}
    let len=inner.len();
    let alnum=inner.bytes().filter(|c|c.is_ascii_alphanumeric()).count();
    if !trusted_short_prefix&&alnum*10<len*7{return false}
    let safe=inner.bytes().filter(|c|c.is_ascii_alphanumeric()||matches!(*c,b'_'|b'-'|b'!'|b'@'|b'#'|b'$'|b'%'|b'^'|b'&'|b'*'|b'('|b')'|b'.'|b','|b'?')).count();
    if safe*5<len*4{return false}
    let digits=inner.bytes().filter(|c|c.is_ascii_digit()).count();
    let separators=inner.bytes().filter(|c|matches!(*c,b'_'|b'-')).count();
    if len>64&&digits+separators==0{return false}
    let upper=inner.bytes().filter(|c|c.is_ascii_uppercase()).count();
    let lower=inner.bytes().filter(|c|c.is_ascii_lowercase()).count();
    if len>24&&digits+separators==0&&upper*3>=lower{return false}
    let letters=upper+lower;
    let vowels=inner.bytes().filter(|c|matches!(*c,b'a'|b'e'|b'i'|b'o'|b'u'|b'A'|b'E'|b'I'|b'O'|b'U')).count();
    if len>=6&&upper>0&&lower>0&&digits+separators==0&&vowels*5<letters{return false}
    true
}

fn flag_hit(b: &[u8]) -> Option<String> {
    static RE: std::sync::OnceLock<regex::bytes::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| regex::bytes::Regex::new(r"(?i:\b[a-z0-9_]*(?:ctf|flag|key)\{[\x20-\x7a\x7c\x7e]{4,256}\})|\b[A-Za-z0-9][A-Za-z0-9_]{1,32}\{[\x20-\x7a\x7c\x7e]{4,256}\}").unwrap());
    re.find_iter(b).map(|m| String::from_utf8_lossy(m.as_bytes()).to_string()).find(|v|plausible_flag_candidate(v))
}

/// Recursively decode a blob, returning the best chain: list of layer names, final plaintext, score.

// memchr-driven flag scanner: the full regex costs ~1 byte/us on binary noise
// because every alphanumeric byte starts a match attempt; anchoring on `{`
// first makes scanning effectively linear at memchr speed.
pub fn scan_flag_like(data:&[u8])->Vec<(usize,usize)>{
    let mut out=Vec::new();
    for (i,&c) in data.iter().enumerate(){
        if c!=b'{'{continue}
        // backwards: prefix 2..33 chars [A-Za-z0-9_], first char alphanumeric
        let mut ps=i;
        while ps>0&&i-ps<=32&&(data[ps-1].is_ascii_alphanumeric()||data[ps-1]==b'_'){ps-=1}
        let plen=i-ps;
        if plen<2||!data[ps].is_ascii_alphanumeric(){continue}
        // forward: printable 4..=256 chars until }
        let mut j=i+1;let mut ok=false;
        while j<data.len()&&j-i<=257{
            let b=data[j];
            if b==b'}'{ok=(j-i-1)>=4;break}
            if !(0x20..=0x7e).contains(&b){break}
            j+=1;
        }
        if ok{out.push((ps,j+1))}
    }
    out
}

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
        let pr = if cur.len()<=600{printable_ratio(&cur)}else{
            let mut sample=Vec::with_capacity(600);
            sample.extend_from_slice(&cur[..200]);
            let mid=cur.len()/2;sample.extend_from_slice(&cur[mid..(mid+200).min(cur.len())]);
            sample.extend_from_slice(&cur[cur.len().saturating_sub(200)..]);
            printable_ratio(&sample)
        };
        let magic_kind = crate::detect_file_magic_pub(&cur);
        let magic = magic_kind.is_some();
        // Archive/container nodes hold phantom flags (filename+content concatenation, compressed
        // plaintext). Their proper extraction surfaces the real content, so don't let a raw flag
        // match inside the container outscore the extracted payload.
        let is_archive = magic_kind.map(|(_,k,_)| matches!(k,"zip"|"gz"|"tar"|"rar"|"7z")).unwrap_or(false);
        let fl = flag_hit(&cur);
        let utf16 = looks_utf16le(&cur);
        let flag_bonus = if fl.is_some() { if is_archive { 0.4 } else { 2.0 } } else { 0.0 };
        let score = pr + if magic { 1.5 } else { 0.0 } + flag_bonus + if utf16.is_some() { 0.6 } else { 0.0 };
        if !chain.is_empty() && score > 0.35 {
            let better = best.as_ref().map(|(_, _, bs)| score > *bs).unwrap_or(true);
            if std::env::var("LS_TRACE_DECODE").is_ok(){eprintln!("score depth={} len={} chain={:?} pr={:.2} magic={} fl={:?} score={:.2} better={}",depth,cur.len(),chain,pr,magic,fl,score,better);}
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
        if let Some(dec) = timed!("mime",try_mime_parts(&cur)) {
            let mut c = chain.clone(); c.push("mime".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("git_pack",try_git_pack(&cur)) {
            let mut c = chain.clone(); c.push("git_pack".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("pdf_text",try_pdf_text(&cur)) {
            let mut c = chain.clone(); c.push("pdf_text".into());
            stack.push((dec, c, depth + 1));
        }
        let zr=timed!("zip",try_zip_entries(&cur));
        if std::env::var("LS_TRACE_DECODE").is_ok(){eprintln!("ziptry depth={} len={} chain={:?} hit={}",depth,cur.len(),chain,zr.is_some());}
        if let Some(dec) = zr {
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
        if let Some(dec) = timed!("image_lsb",try_image_lsb(&cur)) {
            let mut c = chain.clone(); c.push("image_lsb".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("wav_lsb",try_wav_lsb(&cur)) {
            let mut c = chain.clone(); c.push("wav_lsb".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("wav_dtmf",try_wav_dtmf(&cur)) {
            let mut c = chain.clone(); c.push("wav_dtmf".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("dtmf_ascii",try_dtmf_ascii_decimal(&cur)) {
            let mut c = chain.clone(); c.push("dtmf_ascii".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("wav_morse",try_wav_morse(&cur)) {
            let mut c = chain.clone(); c.push("wav_morse".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("wav_rtty",try_wav_rtty(&cur)) {
            let mut c = chain.clone(); c.push("wav_rtty".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("wav_psk31",try_wav_psk31(&cur)) {
            let mut c = chain.clone(); c.push("wav_psk31".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("wav_sstv",try_wav_sstv(&cur)) {
            let mut c = chain.clone(); c.push("wav_sstv".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("ffsk_modem",try_ffsk_modem(&cur)) {
            let mut c = chain.clone(); c.push("ffsk_modem".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = timed!("image_qr",try_image_qr(&cur)) {
            let mut c = chain.clone(); c.push("image_qr".into());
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

#[cfg(test)]
mod tests{
    use super::*;
    fn wav16(samples:&[i16],rate:u32)->Vec<u8>{
        let data=samples.iter().flat_map(|x|x.to_le_bytes()).collect::<Vec<_>>();
        let mut out=b"RIFF".to_vec();out.extend_from_slice(&(36+data.len() as u32).to_le_bytes());out.extend_from_slice(b"WAVEfmt ");out.extend_from_slice(&16u32.to_le_bytes());out.extend_from_slice(&1u16.to_le_bytes());out.extend_from_slice(&1u16.to_le_bytes());out.extend_from_slice(&rate.to_le_bytes());out.extend_from_slice(&(rate*2).to_le_bytes());out.extend_from_slice(&2u16.to_le_bytes());out.extend_from_slice(&16u16.to_le_bytes());out.extend_from_slice(b"data");out.extend_from_slice(&(data.len() as u32).to_le_bytes());out.extend_from_slice(&data);out
    }
    #[test]
    fn flag_plausibility_rejects_xor_noise(){
        for good in ["APRK{PHr34k1n6}","MALOY{893d0c85065c6cf39d2f3f66}","kernel{bda5f253a372c85d5e537f4998a80417}","flag{two_MAD_spies}","HTB{13713#}","HackTM{88f1005c6b308c2713993af1218d8ad2ffaf3eb927a3f73dad3654dc1d00d4ae}","encryptCTF{W45_17_R34L?!}","3DS{4952061545946271}"]{
            assert!(plausible_flag_candidate(good),"{good}");
        }
        for bad in ["FDM{z[XwhguE@APjgs\\\\}","KFKDHN{JLkIDckBkMMKkeXIITNmhIDyF^MMKJHbEHZfnMo@fHd}","cxEAvXbeGafZKEY{@WzEuzy`XEDhF@w`yWzuzTvzxddU`vtVbUPfzQUtDdDzZVfbAYW@YWetBvDzYVvHaaEWWbzTpEF}","HX_SX{rswqrstY}","cc{.x.7i}","bV{-###}","C8o{x2|J%k8.}","nMALOY{845b503a7fb9d7150a846135}"]{
            assert!(!plausible_flag_candidate(bad),"{bad}");
        }
    }

    #[test]
    fn decodes_dtmf_ascii_decimal(){
        assert_eq!(try_dtmf_ascii_decimal(b"65#80#82#75#123#80#72#114#51#52#107#49#110#54#125"),Some(b"APRK{PHr34k1n6}".to_vec()));
        assert_eq!(try_dtmf_ascii_decimal(b"104101108108111"),Some(b"hello".to_vec()));
    }

    #[test]
    fn decodes_dtmf_sequence(){
        let rate=8000u32;let mut samples=Vec::new();
        let rows=[697.0,770.0,852.0,941.0];let cols=[1209.0,1336.0,1477.0,1633.0];
        for &(row,col) in &[(0usize,0usize),(1usize,1usize),(2usize,2usize),(3usize,1usize)]{
            for i in 0..rate/5{
                let t=i as f64/rate as f64;
                samples.push((7000.0*(2.0*std::f64::consts::PI*rows[row]*t).sin()+7000.0*(2.0*std::f64::consts::PI*cols[col]*t).sin()) as i16);
            }
            samples.extend(std::iter::repeat(0).take(rate as usize/5));
        }
        let wav=wav16(&samples,rate);
        assert_eq!(try_wav_dtmf(&wav),Some(b"1590".to_vec()));
    }

    #[test]
    fn decodes_morse_userid(){
        let table=[('U',"..-"),('S',"..."),('E',"."),('R',".-."),('I',".."),('D',"-..")];
        let mut samples=Vec::new();let unit=80usize;let rate=8000u32;
        for (_ch,code) in table{
            for sym in code.bytes(){
                let n=if sym==b'.'{unit}else{unit*3};
                for i in 0..n{samples.push((7000.0*(2.0*std::f64::consts::PI*700.0*i as f64/rate as f64).sin()) as i16)}
                samples.extend(std::iter::repeat(0).take(unit));
            }
            samples.extend(std::iter::repeat(0).take(unit*2));
        }
        let wav=wav16(&samples,rate);
        let segs=wav_activity_segments(&samples,rate,100);
        eprintln!("segs {:?}",segs.iter().take(12).collect::<Vec<_>>());
        eprintln!("direct {:?}",try_wav_morse(&wav));
        assert_eq!(try_wav_morse(&wav),Some(b"USERID".to_vec()));
    }

    fn baudot_encode_bits(text:&str,stop_halfcells:usize)->Vec<u8>{
        let mut bits=Vec::new();
        bits.extend([1,1,1,1]);
        let mut figures=false;
        for ch in text.chars(){
            let want_fig=ch.is_ascii_digit()||"-'$!&#()+/:=?,.\" ".contains(ch);
            if want_fig&&!figures{bits.extend([0,0,1,1,1,1,0,0,1,1,1,1]);bits.extend(std::iter::repeat(1).take(stop_halfcells));figures=true}
            if !want_fig&&figures{bits.extend([0,0,1,1,1,1,1,1,1,1,1,1]);bits.extend(std::iter::repeat(1).take(stop_halfcells));figures=false}
            let code=(0u8..32).find(|c|baudot_char(*c,want_fig)==Some(ch)).unwrap_or(4);
            bits.extend([0,0]);
            for j in 0..5{let b=(code>>j)&1;bits.extend([b,b])}
            bits.extend(std::iter::repeat(1).take(stop_halfcells));
        }
        bits.extend([1,1,1,1]);
        bits
    }

    fn rtty_wav(bits:&[u8],rate:u32,baud:f64,space:f64,mark:f64)->Vec<u8>{
        let halfbaud=baud*2.0;
        let len=(bits.len() as f64/halfbaud*rate as f64).ceil() as usize+32;
        let mut samples=Vec::with_capacity(len);let mut phase=0f64;
        for i in 0..len{
            let idx=((i as f64/rate as f64)*halfbaud).floor() as usize;
            let bit=bits.get(idx).copied().unwrap_or(1);
            let f=if bit==1{mark}else{space};
            phase+=2.0*std::f64::consts::PI*f/rate as f64;
            samples.push((phase.sin()*12000.0) as i16);
        }
        wav16(&samples,rate)
    }

    #[test]
    fn decodes_baudot_rtty(){
        let bits=baudot_encode_bits("FLAG 1234",2);
        let wav=rtty_wav(&bits,8000,45.45,915.0,1085.0);
        let out=try_wav_rtty(&wav).expect("rtty decode");
        let text=String::from_utf8_lossy(&out);
        assert!(text.contains("FLAG 1234"),"{text}");
    }

    #[test]
    fn decodes_ascii_rtty(){
        let text=b"flag{rtty_ascii_ok}";
        let mut bits=Vec::new();
        bits.extend([1,1,1,1]);
        for byte in text{
            bits.extend([0,0]);
            for j in 0..8{let b=(byte>>j)&1;bits.extend([b,b])}
            bits.extend([1,1]);
        }
        bits.extend([1,1,1,1]);
        let wav=rtty_wav(&bits,8000,50.0,1000.0,1170.0);
        let out=try_wav_rtty(&wav).expect("ascii rtty decode");
        let text=String::from_utf8_lossy(&out);
        assert!(text.contains("flag{rtty_ascii_ok}"),"{text}");
    }

    #[test]
    fn decodes_bpsk31(){
        use num_complex::Complex32 as C32;
        use orion_sdr::modulate::psk31::Bpsk31Mod;
        let rate=48000u32;
        let iq=Bpsk31Mod::new(rate as f32,1000.0,1.0).modulate_text(b"flag{psk31_ok}",64,32);
        let samples:Vec<i16>=iq.iter().map(|x:&C32|(x.re*16000.0) as i16).collect();
        let wav=wav16(&samples,rate);
        let out=try_wav_psk31(&wav).expect("psk31 decode");
        let text=String::from_utf8_lossy(&out);
        assert!(text.contains("flag{psk31_ok}"),"{text}");
    }

    #[test]
    fn decodes_qpsk31(){
        use num_complex::Complex32 as C32;
        use orion_sdr::modulate::psk31::Qpsk31Mod;
        let rate=48000u32;
        let iq=Qpsk31Mod::new(rate as f32,1500.0,1.0).modulate_text(b"flag{qpsk31_ok}",64,32);
        let samples:Vec<i16>=iq.iter().map(|x:&C32|(x.re*16000.0) as i16).collect();
        let wav=wav16(&samples,rate);
        let out=try_wav_psk31(&wav).expect("qpsk31 decode");
        let text=String::from_utf8_lossy(&out);
        assert!(text.contains("flag{qpsk31_ok}"),"{text}");
    }
    fn sstv_synth_segments(segments:&[(f64,f64)],rate:u32)->Vec<i16>{
        let spms=rate as f64/1000.0;
        let mut out=Vec::new();let mut emitted=0usize;let mut target=0f64;let mut phase=0f64;
        for &(freq,ms) in segments{
            target+=ms*spms;
            let end=target.floor() as usize;
            while emitted<end{
                phase+=2.0*std::f64::consts::PI*freq/rate as f64;
                out.push((phase.sin()*14000.0) as i16);
                emitted+=1;
            }
        }
        out
    }

    fn robot36_test_wav(rate:u32)->Vec<u8>{
        let mut segs=vec![(1900.0,300.0),(1200.0,10.0),(1900.0,300.0),(1200.0,30.0)];
        let vis=0x08u8;let mut ones=0u8;
        for bit in 0..7{
            let one=(vis>>bit)&1!=0;if one{ones+=1}
            segs.push((if one{1100.0}else{1300.0},30.0));
        }
        segs.push((if ones&1!=0{1100.0}else{1300.0},30.0));
        segs.push((1200.0,30.0));
        for y in 0..240usize{
            segs.push((1200.0,9.0));segs.push((1500.0,3.0));
            for x in 0..320usize{
                let v=(x*255/319) as f64;
                segs.push((1500.0+800.0*v/255.0,88.0/320.0));
            }
            segs.push((if y%2==0{1500.0}else{2300.0},4.5));segs.push((1900.0,1.5));
            for _x in 0..320usize{segs.push((1500.0+800.0*128.0/255.0,44.0/320.0))}
        }
        let mut samples=vec![0i16;rate as usize/5];
        samples.extend(sstv_synth_segments(&segs,rate));
        wav16(&samples,rate)
    }

    #[test]
    fn decodes_robot36_sstv_image(){
        let wav=robot36_test_wav(11025);
        let png=try_wav_sstv(&wav).expect("sstv decode");
        let img=image::load_from_memory(&png).expect("png").to_rgb8();
        assert_eq!((img.width(),img.height()),(320,240));
        let dark=img.get_pixel(8,20);
        let bright=img.get_pixel(312,20);
        assert!(dark[0]<80&&dark[1]<80&&dark[2]<80,"dark {dark:?}");
        assert!(bright[0]>170&&bright[1]>170&&bright[2]>170,"bright {bright:?}");
    }

}




