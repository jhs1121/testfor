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

fn try_xor_single(b: &[u8]) -> Option<(u8, Vec<u8>, f64)> {
    let mut best: Option<(u8, Vec<u8>, f64)> = None;
    for k in 1u16..256 {
        let dec: Vec<u8> = b.iter().map(|v| v ^ (k as u8)).collect();
        let pr = printable_ratio(&dec);
        // flag/common-token bonus: punctuation-heavy intermediates otherwise mislead key selection
        let mut score = pr;
        if flag_hit(&dec).is_some() { score += 2.0 }
        else {
            let low: Vec<u8> = dec.iter().take(300).map(|c| c.to_ascii_lowercase()).collect();
            for tok in [b"select" as &[u8], b"http", b"the ", b"pass", b"user", b"powershell", b"cmd", b"#!/", b"<?", b"function"] {
                if low.windows(tok.len()).any(|w| w == tok) { score += 0.5; break }
            }
        }
        if pr > 0.6 && best.as_ref().map(|(_, _, p)| score > *p).unwrap_or(true) {
            best = Some((k as u8, dec, score));
        }
    }
    best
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
    let mut best: Option<(f64, Vec<u8>, Vec<u8>)> = None;
    for ks in 2..=24usize {
        if b.len() < ks * 4 { break }
        let mut key = Vec::with_capacity(ks);
        for pos in 0..ks {
            let col: Vec<u8> = b.iter().skip(pos).step_by(ks).cloned().collect();
            let mut bestk = 0u8;
            let mut bestsc = -1e9f64;
            for k in 0u16..256 {
                let mut sc = 0f64;
                let mut bad = 0u32;
                for v in col.iter().take(300) {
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
    let re = regex::bytes::Regex::new(r"(?i)(?:flag|ctf|key|dasctf|nssctf)\{[^{}]{4,256}\}").unwrap();
    re.find(b).map(|m| String::from_utf8_lossy(m.as_bytes()).to_string())
}

/// Recursively decode a blob, returning the best chain: list of layer names, final plaintext, score.
pub fn decode_chain(input: &[u8], max_depth: usize) -> Option<Value> {
    let mut best: Option<(Vec<String>, Vec<u8>, f64)> = None;
    let mut stack: Vec<(Vec<u8>, Vec<String>, usize)> = vec![(input.to_vec(), vec![], 0)];
    let mut visited = std::collections::HashSet::new();
    let mut budget = 400usize; // avoid blowup
    while let Some((cur, chain, depth)) = stack.pop() {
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
        if let Some(dec) = try_base64(&cur) {
            let mut c = chain.clone(); c.push("base64".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = try_hex(&cur) {
            let mut c = chain.clone(); c.push("hex".into());
            stack.push((dec, c, depth + 1));
        }
        if let Some((k, dec, _)) = try_xor_single(&cur) {
            let mut c = chain.clone(); c.push(format!("xor_{k:02x}"));
            stack.push((dec, c, depth + 1));
        }
        if let Some((k, dec, _)) = try_xor_utf16(&cur) {
            let mut c = chain.clone(); c.push(format!("xor_utf16_{k:02x}"));
            stack.push((dec, c, depth + 1));
        }
        if cur.len()>=60&&cur.len()<=256*1024 {
            if let Some((key, dec, _)) = try_xor_repeating(&cur) {
                let kh=hex::encode(&key);
                let mut c = chain.clone(); c.push(format!("xorrep_{kh}"));
                stack.push((dec, c, depth + 1));
            }
        }
        if let Some((rot, dec)) = try_rot(&cur) {
            let mut c = chain.clone(); c.push(format!("rot{rot}"));
            stack.push((dec, c, depth + 1));
        }
        if let Some(dec) = try_zlib(&cur) {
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
