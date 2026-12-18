use ls_db::SessionDb;
use rtci_srtp::context::Context;
use rtci_srtp::crypto;
use rtci_srtp::protection_profile::ProtectionProfile;

#[derive(Clone)]
pub struct SdesKey {
    pub master_key: Vec<u8>,
    pub master_salt: Vec<u8>,
    pub profile: ProtectionProfile,
}

pub struct SrtpDecryptor {
    contexts: Vec<Context>,
    by_ssrc: std::collections::BTreeMap<u32, usize>,
    pub decrypted_packets: usize,
    pub failed_packets: usize,
}

impl SrtpDecryptor {
    pub fn new(keys: &[SdesKey]) -> Option<Self> {
        if keys.is_empty() { return None }
        let provider = crypto::default_provider().ok()?;
        let crypto = provider.crypto();
        let mut contexts = Vec::new();
        for key in keys {
            if let Ok(ctx) = Context::new(&key.master_key, &key.master_salt, key.profile, None, None, crypto) {
                contexts.push(ctx);
            }
        }
        if contexts.is_empty() { return None }
        Some(Self { contexts, by_ssrc: std::collections::BTreeMap::new(), decrypted_packets: 0, failed_packets: 0 })
    }

    pub fn decrypt_rtp(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        if packet.len() < 22 || packet[0] >> 6 != 2 { return None }
        let ssrc = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]);
        let mut order = Vec::with_capacity(self.contexts.len());
        if let Some(&idx) = self.by_ssrc.get(&ssrc) { order.push(idx) }
        for idx in 0..self.contexts.len(){
            if !order.contains(&idx){order.push(idx)}
        }
        for idx in order {
            if let Ok(plain) = self.contexts[idx].decrypt_rtp(packet) {
                if plain.len() >= 12 {
                    self.by_ssrc.insert(ssrc, idx);
                    self.decrypted_packets += 1;
                    return Some(plain.to_vec());
                }
            }
        }
        self.failed_packets += 1;
        None
    }

    pub fn stream_count(&self) -> usize { self.by_ssrc.len() }
    pub fn key_count(&self) -> usize { self.contexts.len() }
    pub fn decrypts_ssrc(&self, ssrc: u32) -> bool { self.by_ssrc.contains_key(&ssrc) }
}


fn scan_sdes_text(
    text: &str,
    crypto_re: &regex::Regex,
    media_re: &regex::Regex,
    keys: &mut Vec<SdesKey>,
    seen: &mut std::collections::BTreeSet<Vec<u8>>,
    media_ports: &mut std::collections::BTreeSet<i64>,
) {
    use base64::Engine;
    for cap in media_re.captures_iter(text) {
        if let Ok(port) = cap[1].parse::<i64>() { media_ports.insert(port); }
    }
    for cap in crypto_re.captures_iter(text) {
        let suite = cap[1].to_ascii_uppercase();
        let (profile, key_len, salt_len) = match suite.as_str() {
            "AES_CM_128_HMAC_SHA1_80" => (ProtectionProfile::Aes128CmHmacSha1_80, 16usize, 14usize),
            "AES_CM_128_HMAC_SHA1_32" => (ProtectionProfile::Aes128CmHmacSha1_32, 16, 14),
            "AES_CM_256_HMAC_SHA1_80" => (ProtectionProfile::Aes256CmHmacSha1_80, 32, 14),
            "AES_CM_256_HMAC_SHA1_32" => (ProtectionProfile::Aes256CmHmacSha1_32, 32, 14),
            _ => continue,
        };
        let mut b64 = cap[2].to_string();
        while b64.len() % 4 != 0 { b64.push('='); }
        let Ok(material) = base64::engine::general_purpose::STANDARD.decode(&b64) else { continue };
        if material.len() < key_len + salt_len { continue }
        let master_key = material[..key_len].to_vec();
        let master_salt = material[key_len..key_len + salt_len].to_vec();
        let mut fingerprint = master_key.clone();
        fingerprint.extend_from_slice(&master_salt);
        fingerprint.push(match profile {
            ProtectionProfile::Aes128CmHmacSha1_80 => 1,
            ProtectionProfile::Aes128CmHmacSha1_32 => 2,
            ProtectionProfile::Aes256CmHmacSha1_80 => 3,
            ProtectionProfile::Aes256CmHmacSha1_32 => 4,
            _ => 255,
        });
        if seen.insert(fingerprint) {
            keys.push(SdesKey { master_key, master_salt, profile });
        }
    }
}

pub struct SdesMaterial {
    pub keys: Vec<SdesKey>,
    pub media_ports: std::collections::BTreeSet<i64>,
    pub tls13: crate::tls13::Tls13DecryptOutcome,
}

pub fn extract_sdes_material(db: &SessionDb, session_id: &str) -> SdesMaterial {
    let crypto_re = regex::Regex::new(r"(?im)^a=crypto\s*:\s*\d+\s+([A-Z0-9_]+)\s+inline:([A-Za-z0-9+/=]{32,128})").unwrap();
    let media_re = regex::Regex::new(r"(?im)^m=(?:audio|video)\s+(\d+)\s+RTP/SAVPF?").unwrap();
    let mut keys = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut media_ports = std::collections::BTreeSet::new();
    if let Ok(mut stmt) = db.conn.prepare("SELECT payload FROM packets WHERE session_id=?1 AND protocol IN ('tcp','udp') AND length(payload)<65536 AND (CAST(payload AS TEXT) LIKE '%a=crypto:%' OR CAST(payload AS TEXT) LIKE '%m=audio%RTP/SAVP%' OR CAST(payload AS TEXT) LIKE '%m=video%RTP/SAVP%')") {
        if let Ok(rows) = stmt.query_map(rusqlite::params![session_id], |r| r.get::<_, Vec<u8>>(0)) {
            for row in rows.flatten() {
                scan_sdes_text(&String::from_utf8_lossy(&row),&crypto_re,&media_re,&mut keys,&mut seen,&mut media_ports);
            }
        }
    }
    if keys.is_empty(){
    if let Ok(streams)=db.list_streams(session_id){
        if let Some(arr)=streams.as_array(){
            for stream in arr.iter().filter(|s|s["transport"].as_str()==Some("tcp")&&(s["port_a"].as_i64()==Some(5060)||s["port_a"].as_i64()==Some(5061)||s["port_b"].as_i64()==Some(5060)||s["port_b"].as_i64()==Some(5061))){
                let Some(stream_id)=stream["stream_id"].as_i64()else{continue};
                if let Ok(chunks)=db.stream_payloads(session_id,stream_id){
                    let mut directions=std::collections::BTreeMap::<u8,Vec<u8>>::new();
                    for (dir,data) in chunks.iter(){directions.entry(*dir).or_default().extend_from_slice(data)}
                    for data in directions.values(){
                        if data.windows(8).any(|w|w==b"a=crypto")||data.windows(7).any(|w|w==b"m=audio")||data.windows(7).any(|w|w==b"m=video"){
                            scan_sdes_text(&String::from_utf8_lossy(data),&crypto_re,&media_re,&mut keys,&mut seen,&mut media_ports);
                        }
                    }
                }
            }
        }
    }
    }
    let tls13=crate::tls13::decrypt_tls13_streams(db,session_id);
    for plain in &tls13.plaintexts{
        scan_sdes_text(&String::from_utf8_lossy(&plain.data),&crypto_re,&media_re,&mut keys,&mut seen,&mut media_ports);
    }
    SdesMaterial{keys,media_ports,tls13}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_context(material: &[u8]) -> Context {
        let provider = crypto::default_provider().unwrap();
        Context::new(&material[..16], &material[16..30], ProtectionProfile::Aes128CmHmacSha1_80, None, None, provider.crypto()).unwrap()
    }

    #[test]
    fn srtp_round_trip_and_wrong_key_fails() {
        let material: Vec<u8> = (0..30).collect();
        let mut sender = test_context(&material);
        let mut decryptor = SrtpDecryptor::new(&[SdesKey {
            master_key: material[..16].to_vec(),
            master_salt: material[16..30].to_vec(),
            profile: ProtectionProfile::Aes128CmHmacSha1_80,
        }]).unwrap();
        let mut packet = vec![0x80, 0, 0, 1, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44];
        packet.extend_from_slice(&[7u8; 160]);
        let encrypted = sender.encrypt_rtp(&packet).unwrap();
        assert_ne!(&encrypted[..packet.len()], &packet[..]);
        assert_eq!(decryptor.decrypt_rtp(&encrypted).as_deref(), Some(packet.as_slice()));

        let wrong: Vec<u8> = (30..60).collect();
        let wrong_key = SdesKey {
            master_key: wrong[..16].to_vec(),
            master_salt: wrong[16..30].to_vec(),
            profile: ProtectionProfile::Aes128CmHmacSha1_80,
        };
        let mut wrong_decryptor = SrtpDecryptor::new(std::slice::from_ref(&wrong_key)).unwrap();
        assert!(wrong_decryptor.decrypt_rtp(&encrypted).is_none());
        let mut mixed = SrtpDecryptor::new(&[wrong_key, SdesKey {
            master_key: material[..16].to_vec(),
            master_salt: material[16..30].to_vec(),
            profile: ProtectionProfile::Aes128CmHmacSha1_80,
        }]).unwrap();
        assert_eq!(mixed.decrypt_rtp(&encrypted).as_deref(), Some(packet.as_slice()));
    }
}
