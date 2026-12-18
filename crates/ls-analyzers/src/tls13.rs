use ls_db::SessionDb;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub struct Tls13DecryptOutcome {
    pub plaintexts: Vec<Tls13Plaintext>,
    pub keylog_entries: usize,
    pub streams_seen: usize,
    pub streams_decrypted: usize,
    pub records_decrypted: usize,
}

pub struct Tls13Plaintext {
    pub stream_id: i64,
    pub direction: u8,
    pub data: Vec<u8>,
    pub records_decrypted: usize,
}

#[derive(Clone, Copy, PartialEq)]
enum Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    Chacha20Poly1305Sha256,
}

impl Suite {
    fn from_u16(v: u16) -> Option<Self> {
        match v {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::Chacha20Poly1305Sha256),
            _ => None,
        }
    }
    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::Chacha20Poly1305Sha256 => 32,
        }
    }
    fn sha384(self) -> bool { self == Self::Aes256GcmSha384 }
}

#[derive(Clone)]
struct TlsRecord {
    ctype: u8,
    header: [u8; 5],
    body: Vec<u8>,
}

fn parse_records(data: &[u8]) -> Vec<TlsRecord> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 5 <= data.len() {
        let len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
        if len > 18432 || pos + 5 + len > data.len() { break }
        let ctype = data[pos];
        if ![20, 21, 22, 23].contains(&ctype) { break }
        out.push(TlsRecord {
            ctype,
            header: data[pos..pos + 5].try_into().unwrap(),
            body: data[pos + 5..pos + 5 + len].to_vec(),
        });
        pos += 5 + len;
    }
    out
}

fn handshake_messages(records: &[TlsRecord]) -> Vec<(u8, Vec<u8>)> {
    let mut hs = Vec::new();
    for rec in records.iter().filter(|r| r.ctype == 22) { hs.extend_from_slice(&rec.body); }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= hs.len() {
        let len = ((hs[pos + 1] as usize) << 16) | ((hs[pos + 2] as usize) << 8) | hs[pos + 3] as usize;
        if pos + 4 + len > hs.len() { break }
        out.push((hs[pos], hs[pos + 4..pos + 4 + len].to_vec()));
        pos += 4 + len;
    }
    out
}

fn server_cipher(body: &[u8]) -> Option<u16> {
    if body.len() < 37 { return None }
    let sid_len = *body.get(34)? as usize;
    let pos = 35usize.checked_add(sid_len)?;
    if pos + 2 > body.len() { return None }
    Some(u16::from_be_bytes([body[pos], body[pos + 1]]))
}

fn server_encrypt_then_mac(body: &[u8]) -> bool {
    if body.len() < 37 { return false }
    let sid_len = match body.get(34) { Some(v) => *v as usize, None => return false };
    let mut pos = 35usize.saturating_add(sid_len);
    if pos + 3 > body.len() { return false }
    pos += 3; // cipher suite + compression method
    if pos + 2 > body.len() { return false }
    let ext_end = pos + 2 + u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    while pos + 4 <= body.len().min(ext_end) {
        let typ = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        if typ == 0x0016 { return true }
        pos += 4 + len;
    }
    false
}

fn valid_keylog_label(label: &str) -> bool {
    matches!(label, "CLIENT_RANDOM" | "CLIENT_HANDSHAKE_TRAFFIC_SECRET" | "SERVER_HANDSHAKE_TRAFFIC_SECRET" | "CLIENT_TRAFFIC_SECRET_0" | "SERVER_TRAFFIC_SECRET_0" | "EXPORTER_SECRET" | "EARLY_TRAFFIC_SECRET" | "CLIENT_EARLY_TRAFFIC_SECRET")
}

fn parse_keylog_text(text: &str, secrets: &mut BTreeMap<String, BTreeMap<String, Vec<u8>>>) -> usize {
    let mut count = 0usize;
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 3 || !valid_keylog_label(parts[0]) || parts[1].len() != 64 { continue }
        if hex::decode(parts[1]).is_err() { continue }
        let Ok(secret) = hex::decode(parts[2]) else { continue };
        if secret.len() < 16 || secret.len() > 64 { continue }
        secrets.entry(parts[1].to_ascii_lowercase()).or_default().insert(parts[0].to_string(), secret);
        count += 1;
    }
    count
}

fn scan_keylog_blob(name: &str, data: &[u8], depth: usize, texts: &mut Vec<String>) {
    if depth > 3 || data.len() > 64 * 1024 * 1024 { return }
    if data.len() < 1024 * 1024 {
        let text = String::from_utf8_lossy(data);
        if text.contains("CLIENT_RANDOM") || text.contains("CLIENT_HANDSHAKE_TRAFFIC_SECRET") || text.contains("SERVER_TRAFFIC_SECRET_0") || text.contains("CLIENT_TRAFFIC_SECRET_0") {
            texts.push(text.to_string());
        }
    }
    if data.starts_with(b"\x1f\x8b") {
        use std::io::Read;
        let mut dec = flate2::read::GzDecoder::new(data);
        let mut plain = Vec::new();
        if dec.take(32 * 1024 * 1024).read_to_end(&mut plain).is_ok() {
            scan_keylog_blob(name, &plain, depth + 1, texts);
        }
    }
    if data.len() > 512 && (data.get(257..262) == Some(b"ustar") || depth > 0) {
        let mut archive = tar::Archive::new(std::io::Cursor::new(data));
        if let Ok(entries) = archive.entries() {
            for mut entry in entries.flatten() {
                use std::io::Read;
                let ename = entry.path().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|_| name.to_string());
                let mut buf = Vec::new();
                if entry.take(8 * 1024 * 1024).read_to_end(&mut buf).is_ok() {
                    scan_keylog_blob(&ename, &buf, depth + 1, texts);
                }
            }
        }
    }
}

fn collect_keylogs(db: &SessionDb, session_id: &str) -> (BTreeMap<String, BTreeMap<String, Vec<u8>>>, usize) {
    let mut texts = Vec::new();
    if let Ok(Some(meta)) = db.get_setting(&format!("capture_meta:{session_id}")) {
        if let Some(text) = meta["pcapng"]["tls_keylog"].as_str() {
            if !text.is_empty() { texts.push(text.to_string()) }
        }
    }
    if let Ok(streams) = db.list_streams(session_id) {
        if let Some(arr) = streams.as_array() {
            for stream in arr.iter().filter(|s| s["transport"].as_str() == Some("tcp")) {
                let Some(stream_id) = stream["stream_id"].as_i64() else { continue };
                let Ok(chunks) = db.stream_payloads(session_id, stream_id) else { continue };
                let mut directions = BTreeMap::<u8, Vec<u8>>::new();
                for (dir, data) in chunks.iter() {
                    let joined = directions.entry(*dir).or_default();
                    // Keylog files exchanged over HTTP/FTP are small.  Cap the
                    // temporary joined copy so large captures do not duplicate
                    // entire streams just to look for the labels.
                    let remaining = (128 * 1024usize).saturating_sub(joined.len());
                    if remaining > 0 { joined.extend_from_slice(&data[..data.len().min(remaining)]) }
                }
                for (dir, joined) in directions {
                    scan_keylog_blob(&format!("tcp_stream_{stream_id}_dir{dir}"), &joined, 0, &mut texts);
                }
            }
        }
    }
    if let Ok(rows) = db.list_artifacts_for_flags(session_id) {
        for (name, data) in rows { scan_keylog_blob(&name, &data, 0, &mut texts) }
    }
    let mut secrets = BTreeMap::new();
    for text in texts { let _ = parse_keylog_text(&text, &mut secrets); }
    let count = secrets.values().map(|entries| entries.len()).sum();
    (secrets, count)
}

fn hkdf_expand_sha256(secret: &[u8], info: &[u8], len: usize) -> Option<Vec<u8>> {
    use hmac::{Hmac, Mac};
    type HmacSha256 = Hmac<sha2::Sha256>;
    let mut out = Vec::new();
    let mut t = Vec::new();
    for counter in 1u8..=255 {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).ok()?;
        mac.update(&t);
        mac.update(info);
        mac.update(&[counter]);
        t = mac.finalize().into_bytes().to_vec();
        out.extend_from_slice(&t);
        if out.len() >= len { out.truncate(len); return Some(out) }
    }
    None
}

fn hkdf_expand_sha384(secret: &[u8], info: &[u8], len: usize) -> Option<Vec<u8>> {
    use hmac::{Hmac, Mac};
    type HmacSha384 = Hmac<sha2::Sha384>;
    let mut out = Vec::new();
    let mut t = Vec::new();
    for counter in 1u8..=255 {
        let mut mac = <HmacSha384 as Mac>::new_from_slice(secret).ok()?;
        mac.update(&t);
        mac.update(info);
        mac.update(&[counter]);
        t = mac.finalize().into_bytes().to_vec();
        out.extend_from_slice(&t);
        if out.len() >= len { out.truncate(len); return Some(out) }
    }
    None
}

fn hkdf_expand_label(secret: &[u8], label: &str, len: usize, sha384: bool) -> Option<Vec<u8>> {
    let full = format!("tls13 {label}").into_bytes();
    let mut info = Vec::new();
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(&full);
    info.push(0);
    if sha384 { hkdf_expand_sha384(secret, &info, len) } else { hkdf_expand_sha256(secret, &info, len) }
}

fn traffic_key_iv(secret: &[u8], suite: Suite) -> Option<(Vec<u8>, Vec<u8>)> {
    let key = hkdf_expand_label(secret, "key", suite.key_len(), suite.sha384())?;
    let iv = hkdf_expand_label(secret, "iv", 12, suite.sha384())?;
    Some((key, iv))
}

fn nonce(iv: &[u8], seq: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out.copy_from_slice(iv);
    for (i, b) in seq.to_be_bytes().iter().enumerate() { out[4 + i] ^= b }
    out
}

fn aead_decrypt(suite: Suite, key: &[u8], nonce_bytes: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let payload = Payload { msg: ciphertext, aad };
    match suite {
        Suite::Aes128GcmSha256 => {
            let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).ok()?;
            cipher.decrypt(aes_gcm::Nonce::from_slice(nonce_bytes), payload).ok()
        }
        Suite::Aes256GcmSha384 => {
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(key).ok()?;
            cipher.decrypt(aes_gcm::Nonce::from_slice(nonce_bytes), payload).ok()
        }
        Suite::Chacha20Poly1305Sha256 => {
            let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key).ok()?;
            cipher.decrypt(chacha20poly1305::Nonce::from_slice(nonce_bytes), payload).ok()
        }
    }
}

fn strip_inner_plaintext(mut plain: Vec<u8>) -> Option<(u8, Vec<u8>)> {
    while plain.last() == Some(&0) { plain.pop(); }
    let inner = plain.pop()?;
    Some((inner, plain))
}

fn decrypt_direction(
    records: &[TlsRecord],
    secret_set: &BTreeMap<String, Vec<u8>>,
    prefix: &str,
    suite: Suite,
) -> (Vec<u8>, usize) {
    let Some(hs_secret) = secret_set.get(&format!("{prefix}_HANDSHAKE_TRAFFIC_SECRET")) else { return (Vec::new(), 0) };
    let Some(app_secret) = secret_set.get(&format!("{prefix}_TRAFFIC_SECRET_0")) else { return (Vec::new(), 0) };
    let Some((hs_key, hs_iv)) = traffic_key_iv(hs_secret, suite) else { return (Vec::new(), 0) };
    let Some((app_key, app_iv)) = traffic_key_iv(app_secret, suite) else { return (Vec::new(), 0) };
    let mut appdata = Vec::new();
    let mut decrypted = 0usize;
    let mut hs_seq = 0u64;
    let mut app_seq = 0u64;
    let mut application_phase = false;
    for rec in records.iter().filter(|r| r.ctype == 23) {
        let mut used_application = application_phase;
        let mut plain = if !application_phase {
            aead_decrypt(suite, &hs_key, &nonce(&hs_iv, hs_seq), &rec.header, &rec.body)
        } else {
            aead_decrypt(suite, &app_key, &nonce(&app_iv, app_seq), &rec.header, &rec.body)
        };
        if plain.is_none() && !application_phase {
            if let Some(p) = aead_decrypt(suite, &app_key, &nonce(&app_iv, app_seq), &rec.header, &rec.body) {
                plain = Some(p);
                used_application = true;
                application_phase = true;
            }
        }
        if !used_application { hs_seq = hs_seq.wrapping_add(1) } else { app_seq = app_seq.wrapping_add(1) }
        let Some(plain) = plain else { continue };
        decrypted += 1;
        let Some((inner, content)) = strip_inner_plaintext(plain) else { continue };
        if inner == 23 {
            appdata.extend_from_slice(&content);
        } else if inner == 22 && !used_application {
            let fake = [TlsRecord { ctype: 22, header: [0, 0, 0, 0, 0], body: content }];
            if handshake_messages(&fake).iter().any(|(ty, _)| *ty == 20) {
                application_phase = true;
            }
        }
    }
    (appdata, decrypted)
}


#[derive(Clone, Copy, PartialEq)]
enum Tls12Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    Chacha20Poly1305Sha256,
    Aes128CbcSha,
    Aes256CbcSha,
    Aes128CbcSha256,
    Aes256CbcSha384,
}

impl Tls12Suite {
    fn from_u16(v: u16) -> Option<Self> {
        match v {
            0x009e | 0xc02f | 0xc02b | 0xc09e => Some(Self::Aes128GcmSha256),
            0x009f | 0xc030 | 0xc02c | 0xc09f => Some(Self::Aes256GcmSha384),
            0xcca8 | 0xcca9 => Some(Self::Chacha20Poly1305Sha256),
            0x002f | 0x0033 | 0xc009 | 0xc013 => Some(Self::Aes128CbcSha),
            0x0035 | 0x0039 | 0xc00a | 0xc014 => Some(Self::Aes256CbcSha),
            0x003c | 0xc023 | 0xc027 => Some(Self::Aes128CbcSha256),
            0x003d | 0xc024 | 0xc028 => Some(Self::Aes256CbcSha384),
            _ => None,
        }
    }
    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::Aes128CbcSha | Self::Aes128CbcSha256 => 16,
            Self::Aes256GcmSha384 | Self::Chacha20Poly1305Sha256 | Self::Aes256CbcSha | Self::Aes256CbcSha384 => 32,
        }
    }
    fn is_cbc(self) -> bool { matches!(self, Self::Aes128CbcSha | Self::Aes256CbcSha | Self::Aes128CbcSha256 | Self::Aes256CbcSha384) }
    fn mac_len(self) -> usize {
        match self {
            Self::Aes128CbcSha | Self::Aes256CbcSha => 20,
            Self::Aes128CbcSha256 => 32,
            Self::Aes256CbcSha384 => 48,
            _ => 0,
        }
    }
    fn iv_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::Aes256GcmSha384 => 4,
            Self::Chacha20Poly1305Sha256 => 12,
            Self::Aes128CbcSha | Self::Aes256CbcSha | Self::Aes128CbcSha256 | Self::Aes256CbcSha384 => 0,
        }
    }
    fn explicit_nonce_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::Aes256GcmSha384 => 8,
            Self::Chacha20Poly1305Sha256 => 0,
            Self::Aes128CbcSha | Self::Aes256CbcSha | Self::Aes128CbcSha256 | Self::Aes256CbcSha384 => 0,
        }
    }
    fn sha384(self) -> bool { matches!(self, Self::Aes256GcmSha384 | Self::Aes256CbcSha384) }
    fn aead_suite(self) -> Suite {
        match self {
            Self::Aes128GcmSha256 => Suite::Aes128GcmSha256,
            Self::Aes256GcmSha384 => Suite::Aes256GcmSha384,
            Self::Chacha20Poly1305Sha256 => Suite::Chacha20Poly1305Sha256,
            Self::Aes128CbcSha | Self::Aes256CbcSha | Self::Aes128CbcSha256 | Self::Aes256CbcSha384 => Suite::Aes128GcmSha256,
        }
    }
}

fn hmac_sha1_once(secret: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    use hmac::{Hmac, Mac};
    type HmacSha1 = Hmac<sha1::Sha1>;
    let mut mac = <HmacSha1 as Mac>::new_from_slice(secret).ok()?;
    mac.update(data);
    Some(mac.finalize().into_bytes().to_vec())
}

fn hmac_sha256_once(secret: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    use hmac::{Hmac, Mac};
    type HmacSha256 = Hmac<sha2::Sha256>;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).ok()?;
    mac.update(data);
    Some(mac.finalize().into_bytes().to_vec())
}

fn hmac_sha384_once(secret: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    use hmac::{Hmac, Mac};
    type HmacSha384 = Hmac<sha2::Sha384>;
    let mut mac = <HmacSha384 as Mac>::new_from_slice(secret).ok()?;
    mac.update(data);
    Some(mac.finalize().into_bytes().to_vec())
}

fn tls12_prf(secret: &[u8], label: &str, seed: &[u8], len: usize, sha384: bool) -> Option<Vec<u8>> {
    let mut seedfull = label.as_bytes().to_vec();
    seedfull.extend_from_slice(seed);
    let hmac_once = if sha384 { hmac_sha384_once } else { hmac_sha256_once };
    let mut a = hmac_once(secret, &seedfull)?;
    let mut out = Vec::new();
    while out.len() < len {
        let mut round = a.clone();
        round.extend_from_slice(&seedfull);
        out.extend_from_slice(&hmac_once(secret, &round)?);
        a = hmac_once(secret, &a)?;
    }
    out.truncate(len);
    Some(out)
}

struct Tls12Keys {
    client_key: Vec<u8>,
    server_key: Vec<u8>,
    client_iv: Vec<u8>,
    server_iv: Vec<u8>,
    client_mac: Vec<u8>,
    server_mac: Vec<u8>,
}

fn derive_tls12_keys(master: &[u8], client_random: &[u8], server_random: &[u8], suite: Tls12Suite) -> Option<Tls12Keys> {
    let mut seed = server_random.to_vec();
    seed.extend_from_slice(client_random);
    let key_len = suite.key_len();
    if suite.is_cbc() {
        let mac_len = suite.mac_len();
        let block = tls12_prf(master, "key expansion", &seed, 2 * (mac_len + key_len), suite.sha384())?;
        let mut pos = 0usize;
        let client_mac = block[pos..pos + mac_len].to_vec(); pos += mac_len;
        let server_mac = block[pos..pos + mac_len].to_vec(); pos += mac_len;
        let client_key = block[pos..pos + key_len].to_vec(); pos += key_len;
        let server_key = block[pos..pos + key_len].to_vec();
        return Some(Tls12Keys { client_key, server_key, client_iv: Vec::new(), server_iv: Vec::new(), client_mac, server_mac });
    }
    let iv_len = suite.iv_len();
    let block = tls12_prf(master, "key expansion", &seed, 2 * key_len + 2 * iv_len, suite.sha384())?;
    let mut pos = 0usize;
    let client_key = block[pos..pos + key_len].to_vec(); pos += key_len;
    let server_key = block[pos..pos + key_len].to_vec(); pos += key_len;
    let client_iv = block[pos..pos + iv_len].to_vec(); pos += iv_len;
    let server_iv = block[pos..pos + iv_len].to_vec();
    Some(Tls12Keys { client_key, server_key, client_iv, server_iv, client_mac: Vec::new(), server_mac: Vec::new() })
}

fn aes_cbc_decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
    use aes::cipher::{BlockDecrypt, KeyInit};
    use aes::cipher::generic_array::GenericArray;
    if iv.len() != 16 || ciphertext.len() % 16 != 0 { return None }
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut prev = iv.to_vec();
    macro_rules! decrypt_with {
        ($cipher:expr) => {{
            for chunk in ciphertext.chunks_exact(16) {
                let mut block = *GenericArray::from_slice(chunk);
                $cipher.decrypt_block(&mut block);
                for i in 0..16 { out.push(block[i] ^ prev[i]); }
                prev.copy_from_slice(chunk);
            }
        }};
    }
    match key.len() {
        16 => { let cipher = aes::Aes128::new_from_slice(key).ok()?; decrypt_with!(cipher); }
        32 => { let cipher = aes::Aes256::new_from_slice(key).ok()?; decrypt_with!(cipher); }
        _ => return None,
    }
    Some(out)
}

fn tls12_cbc_mac(mac_len: usize, secret: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    match mac_len {
        20 => hmac_sha1_once(secret, data),
        32 => hmac_sha256_once(secret, data),
        48 => hmac_sha384_once(secret, data),
        _ => None,
    }
}

fn decrypt_tls12_cbc_record(rec: &TlsRecord, key: &[u8], mac_secret: &[u8], mac_len: usize, seq: u64, encrypt_then_mac: bool) -> Option<Vec<u8>> {
    // EtM appends the MAC outside the ciphertext; classic CBC carries it
    // inside the first ciphertext block, so a short record can be just IV+block.
    let min_len = 16 + 16 + if encrypt_then_mac { mac_len } else { 1 };
    if rec.body.len() < min_len { return None }
    if encrypt_then_mac {
        let (iv_and_ct, expected_mac) = rec.body.split_at(rec.body.len().checked_sub(mac_len)?);
        if iv_and_ct.len() < 32 { return None }
        let (iv, ciphertext) = iv_and_ct.split_at(16);
        if ciphertext.len() % 16 != 0 { return None }
        let mut mac_input = seq.to_be_bytes().to_vec();
        mac_input.extend_from_slice(&rec.header[..3]);
        mac_input.extend_from_slice(&(iv_and_ct.len() as u16).to_be_bytes());
        mac_input.extend_from_slice(iv_and_ct);
        let actual = tls12_cbc_mac(mac_len, mac_secret, &mac_input)?;
        if actual != expected_mac { return None }
        let decrypted = aes_cbc_decrypt(key, iv, ciphertext)?;
        let pad_len = *decrypted.last()? as usize;
        if pad_len + 1 > decrypted.len() { return None }
        if decrypted.iter().rev().take(pad_len + 1).any(|b| *b as usize != pad_len) { return None }
        let content_len = decrypted.len() - (pad_len + 1);
        return Some(decrypted[..content_len].to_vec());
    }
    let (iv, ciphertext) = rec.body.split_at(16);
    let decrypted = aes_cbc_decrypt(key, iv, ciphertext)?;
    let pad_len = *decrypted.last()? as usize;
    if pad_len + 1 > decrypted.len() { return None }
    if decrypted.iter().rev().take(pad_len + 1).any(|b| *b as usize != pad_len) { return None }
    let content_mac_len = decrypted.len() - (pad_len + 1);
    if content_mac_len < mac_len { return None }
    let content_len = content_mac_len - mac_len;
    let content = &decrypted[..content_len];
    let expected_mac = &decrypted[content_len..content_mac_len];
    let mut mac_input = seq.to_be_bytes().to_vec();
    mac_input.extend_from_slice(&rec.header[..3]);
    mac_input.extend_from_slice(&(content_len as u16).to_be_bytes());
    mac_input.extend_from_slice(content);
    let actual = tls12_cbc_mac(mac_len, mac_secret, &mac_input)?;
    if actual != expected_mac { return None }
    Some(content.to_vec())
}

fn tls12_nonce(suite: Tls12Suite, fixed_iv: &[u8], explicit: &[u8], seq: u64) -> Option<[u8; 12]> {
    let mut out = [0u8; 12];
    if suite.explicit_nonce_len() > 0 {
        if fixed_iv.len() != 4 || explicit.len() != 8 { return None }
        out[..4].copy_from_slice(fixed_iv);
        out[4..].copy_from_slice(explicit);
    } else {
        if fixed_iv.len() != 12 { return None }
        out.copy_from_slice(fixed_iv);
        for (i, b) in seq.to_be_bytes().iter().enumerate() { out[4 + i] ^= b }
    }
    Some(out)
}

fn decrypt_tls12_direction(records: &[TlsRecord], key: &[u8], fixed_iv: &[u8], mac_secret: &[u8], suite: Tls12Suite, encrypt_then_mac: bool) -> (Vec<u8>, usize) {
    let mut appdata = Vec::new();
    let mut decrypted = 0usize;
    let mut encrypted_phase = false;
    let mut seq = 0u64;
    for rec in records {
        if rec.ctype == 20 {
            encrypted_phase = true;
            continue;
        }
        if !encrypted_phase { continue }
        let plain = if suite.is_cbc() {
            decrypt_tls12_cbc_record(rec, key, mac_secret, suite.mac_len(), seq, encrypt_then_mac)
        } else {
            let explicit_len = suite.explicit_nonce_len();
            let ciphertext = if explicit_len > 0 && rec.body.len() > explicit_len { &rec.body[explicit_len..] } else { rec.body.as_slice() };
            let explicit = if explicit_len > 0 && rec.body.len() >= explicit_len { &rec.body[..explicit_len] } else { &[][..] };
            let mut aad = seq.to_be_bytes().to_vec();
            // TLS 1.2 AEAD authenticates TLSCompressed.length (the plaintext
            // length), unlike TLS 1.3 which authenticates the full record length.
            let plain_len = rec.body.len().saturating_sub(explicit_len + 16).min(u16::MAX as usize) as u16;
            aad.extend_from_slice(&rec.header[..3]);
            aad.extend_from_slice(&plain_len.to_be_bytes());
            tls12_nonce(suite, fixed_iv, explicit, seq)
                .and_then(|nonce| aead_decrypt(suite.aead_suite(), key, &nonce, &aad, ciphertext))
        };
        seq = seq.wrapping_add(1);
        let Some(plain) = plain else { continue };
        decrypted += 1;
        if rec.ctype == 23 { appdata.extend_from_slice(&plain) }
    }
    (appdata, decrypted)
}

fn decrypt_tls12_streams_only(db: &SessionDb, session_id: &str, secrets: &BTreeMap<String, BTreeMap<String, Vec<u8>>>) -> Tls13DecryptOutcome {
    let mut out = Tls13DecryptOutcome::default();
    let Ok(streams) = db.list_streams(session_id) else { return out };
    let Some(arr) = streams.as_array() else { return out };
    for stream in arr.iter().filter(|s| s["transport"].as_str() == Some("tcp")) {
        let Some(stream_id) = stream["stream_id"].as_i64() else { continue };
        let Ok(chunks) = db.stream_payloads(session_id, stream_id) else { continue };
        let mut directions = BTreeMap::<u8, Vec<u8>>::new();
        for (dir, data) in chunks.iter() { directions.entry(*dir).or_default().extend_from_slice(data); }
        if directions.len() < 2 { continue }
        let data0 = directions.get(&0).cloned().unwrap_or_default();
        let data1 = directions.get(&1).cloned().unwrap_or_default();
        let records0 = parse_records(&data0);
        let records1 = parse_records(&data1);
        if records0.is_empty() || records1.is_empty() { continue }
        let msgs0 = handshake_messages(&records0);
        let msgs1 = handshake_messages(&records1);
        let client_dir = if msgs0.iter().any(|(ty, _)| *ty == 1) { 0 } else if msgs1.iter().any(|(ty, _)| *ty == 1) { 1 } else { continue };
        let server_dir = 1 - client_dir;
        let (client_msgs, server_msgs) = if client_dir == 0 { (&msgs0, &msgs1) } else { (&msgs1, &msgs0) };
        let Some(client_hello) = client_msgs.iter().find(|(ty, _)| *ty == 1).map(|(_, b)| b) else { continue };
        let Some(server_hello) = server_msgs.iter().find(|(ty, _)| *ty == 2).map(|(_, b)| b) else { continue };
        if client_hello.len() < 34 || server_hello.len() < 34 { continue }
        let client_random_bytes = &client_hello[2..34];
        let server_random = &server_hello[2..34];
        let client_random = hex::encode(client_random_bytes);
        let Some(secret_set) = secrets.get(&client_random) else { continue };
        let Some(master) = secret_set.get("CLIENT_RANDOM") else { continue };
        let Some(suite_val) = server_cipher(server_hello) else { continue };
        let Some(suite) = Tls12Suite::from_u16(suite_val) else { continue };
        let Some(keys) = derive_tls12_keys(master, client_random_bytes, server_random, suite) else { continue };
        let encrypt_then_mac = server_encrypt_then_mac(server_hello);
        out.streams_seen += 1;
        let (client_records, server_records) = if client_dir == 0 { (&records0, &records1) } else { (&records1, &records0) };
        let (client_plain, client_decrypted) = decrypt_tls12_direction(client_records, &keys.client_key, &keys.client_iv, &keys.client_mac, suite, encrypt_then_mac);
        let (server_plain, server_decrypted) = decrypt_tls12_direction(server_records, &keys.server_key, &keys.server_iv, &keys.server_mac, suite, encrypt_then_mac);
        out.records_decrypted += client_decrypted + server_decrypted;
        let mut any = false;
        if !client_plain.is_empty() {
            out.plaintexts.push(Tls13Plaintext { stream_id, direction: client_dir as u8, data: client_plain, records_decrypted: client_decrypted });
            any = true;
        }
        if !server_plain.is_empty() {
            out.plaintexts.push(Tls13Plaintext { stream_id, direction: server_dir as u8, data: server_plain, records_decrypted: server_decrypted });
            any = true;
        }
        if any { out.streams_decrypted += 1 }
    }
    out
}

fn decrypt_tls13_streams_only(db: &SessionDb, session_id: &str, secrets: &BTreeMap<String, BTreeMap<String, Vec<u8>>>) -> Tls13DecryptOutcome {
    let mut out = Tls13DecryptOutcome::default();
    if secrets.is_empty() { return out }
    let Ok(streams) = db.list_streams(session_id) else { return out };
    let Some(arr) = streams.as_array() else { return out };
    for stream in arr.iter().filter(|s| s["transport"].as_str() == Some("tcp")) {
        let Some(stream_id) = stream["stream_id"].as_i64() else { continue };
        let Ok(chunks) = db.stream_payloads(session_id, stream_id) else { continue };
        let mut directions = BTreeMap::<u8, Vec<u8>>::new();
        for (dir, data) in chunks.iter() { directions.entry(*dir).or_default().extend_from_slice(data); }
        if directions.len() < 2 { continue }
        let data0 = directions.get(&0).cloned().unwrap_or_default();
        let data1 = directions.get(&1).cloned().unwrap_or_default();
        let records0 = parse_records(&data0);
        let records1 = parse_records(&data1);
        if records0.is_empty() || records1.is_empty() { continue }
        out.streams_seen += 1;
        let msgs0 = handshake_messages(&records0);
        let msgs1 = handshake_messages(&records1);
        let client_dir = if msgs0.iter().any(|(ty, _)| *ty == 1) { 0 } else if msgs1.iter().any(|(ty, _)| *ty == 1) { 1 } else { continue };
        let server_dir = 1 - client_dir;
        let (client_msgs, server_msgs) = if client_dir == 0 { (&msgs0, &msgs1) } else { (&msgs1, &msgs0) };
        let Some(client_hello) = client_msgs.iter().find(|(ty, _)| *ty == 1).map(|(_, b)| b) else { continue };
        let Some(server_hello) = server_msgs.iter().find(|(ty, _)| *ty == 2).map(|(_, b)| b) else { continue };
        if client_hello.len() < 34 { continue }
        let client_random = hex::encode(&client_hello[2..34]);
        let Some(suite_val) = server_cipher(server_hello) else { continue };
        let Some(suite) = Suite::from_u16(suite_val) else { continue };
        let Some(secret_set) = secrets.get(&client_random) else { continue };
        let (client_records, server_records) = if client_dir == 0 { (&records0, &records1) } else { (&records1, &records0) };
        let (client_plain, client_decrypted) = decrypt_direction(client_records, secret_set, "CLIENT", suite);
        let (server_plain, server_decrypted) = decrypt_direction(server_records, secret_set, "SERVER", suite);
        out.records_decrypted += client_decrypted + server_decrypted;
        let mut any = false;
        if !client_plain.is_empty() {
            out.plaintexts.push(Tls13Plaintext { stream_id, direction: client_dir as u8, data: client_plain, records_decrypted: client_decrypted });
            any = true;
        }
        if !server_plain.is_empty() {
            out.plaintexts.push(Tls13Plaintext { stream_id, direction: server_dir as u8, data: server_plain, records_decrypted: server_decrypted });
            any = true;
        }
        if any { out.streams_decrypted += 1 }
    }
    out
}

pub fn decrypt_tls_streams(db: &SessionDb, session_id: &str) -> Tls13DecryptOutcome {
    let (secrets, keylog_entries) = collect_keylogs(db, session_id);
    let mut out = decrypt_tls13_streams_only(db, session_id, &secrets);
    let tls12 = decrypt_tls12_streams_only(db, session_id, &secrets);
    out.keylog_entries = keylog_entries;
    out.streams_seen += tls12.streams_seen;
    out.streams_decrypted += tls12.streams_decrypted;
    out.records_decrypted += tls12.records_decrypted;
    out.plaintexts.extend(tls12.plaintexts);
    out
}

pub fn decrypt_tls13_streams(db: &SessionDb, session_id: &str) -> Tls13DecryptOutcome {
    decrypt_tls_streams(db, session_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tls13_keylog_without_exposing_material() {
        let random = "aa".repeat(32);
        let secret = "bb".repeat(48);
        let text = format!("CLIENT_HANDSHAKE_TRAFFIC_SECRET {random} {secret}\nSERVER_TRAFFIC_SECRET_0 {random} {secret}\n");
        let mut map = BTreeMap::new();
        assert_eq!(parse_keylog_text(&text, &mut map), 2);
        assert!(map[&random].contains_key("CLIENT_HANDSHAKE_TRAFFIC_SECRET"));
    }

    #[test]
    fn parses_tls12_client_random_keylog() {
        let random = "aa".repeat(32);
        let secret = "cc".repeat(48);
        let text = format!("CLIENT_RANDOM {random} {secret}
");
        let mut map = BTreeMap::new();
        assert_eq!(parse_keylog_text(&text, &mut map), 1);
        assert_eq!(map[&random]["CLIENT_RANDOM"].len(), 48);
    }

    #[test]
    fn tls12_prf_is_stable_and_label_sensitive() {
        let a = tls12_prf(&[9u8; 48], "key expansion", b"seed", 40, false).unwrap();
        assert_eq!(a.len(), 40);
        assert_eq!(a, tls12_prf(&[9u8; 48], "key expansion", b"seed", 40, false).unwrap());
        assert_ne!(a, tls12_prf(&[9u8; 48], "master secret", b"seed", 40, false).unwrap());
    }

    #[test]
    fn hkdf_label_produces_expected_len_and_stable_output() {
        let a = hkdf_expand_label(&[7u8; 48], "key", 32, true).unwrap();
        let b = hkdf_expand_label(&[7u8; 48], "key", 32, true).unwrap();
        assert_eq!(a.len(), 32);
        assert_eq!(a, b);
        assert_ne!(a, hkdf_expand_label(&[7u8; 48], "iv", 32, true).unwrap());
    }
}
