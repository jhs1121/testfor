use base64::Engine;
use rtci_srtp::context::Context;
use rtci_srtp::crypto;
use rtci_srtp::protection_profile::ProtectionProfile;
use std::io::Write;

fn ulaw_encode(sample: i16) -> u8 {
    const BIAS: i32 = 0x84;
    let mut pcm = sample as i32;
    let mask = if pcm < 0 { pcm = BIAS - pcm; 0x7f } else { pcm += BIAS; 0xff };
    if pcm > 32635 { pcm = 32635; }
    let mut seg = 0;
    while seg < 7 && pcm >= (1 << (seg + 8)) { seg += 1; }
    let uval = (seg << 4) | ((pcm >> (seg + 3)) & 0xf);
    (uval ^ mask) as u8
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in data.chunks(2) {
        sum += u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]) as u32;
    }
    while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16); }
    !(sum as u16)
}

fn udp_packet(src: [u8;4], dst: [u8;4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0x02,0,0,0,0,2, 0x02,0,0,0,0,1, 0x08,0x00]);
    let total = 20 + 8 + payload.len();
    let mut ip = vec![0x45,0, (total>>8) as u8,total as u8, 0,0,0,0,64,17,0,0];
    ip.extend_from_slice(&src); ip.extend_from_slice(&dst);
    let c = checksum(&ip); ip[10]=(c>>8) as u8; ip[11]=c as u8;
    out.extend_from_slice(&ip);
    out.extend_from_slice(&sport.to_be_bytes());
    out.extend_from_slice(&dport.to_be_bytes());
    out.extend_from_slice(&((8+payload.len()) as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn write_record(f: &mut Vec<u8>, usec: &mut u32, packet: &[u8]) {
    *usec += 20000;
    f.extend_from_slice(&(1700000000u32 + *usec/1_000_000).to_le_bytes());
    f.extend_from_slice(&(*usec%1_000_000).to_le_bytes());
    f.extend_from_slice(&(packet.len() as u32).to_le_bytes());
    f.extend_from_slice(&(packet.len() as u32).to_le_bytes());
    f.extend_from_slice(packet);
}

fn main() {
    let material: Vec<u8> = (0u8..30).collect();
    let encoded = base64::engine::general_purpose::STANDARD.encode(&material);
    let sdp = format!("v=0\r\no=- 0 0 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/SAVP 0 101\r\na=rtpmap:0 PCMU/8000\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:{}\r\n", encoded);
    let mut out = Vec::new();
    out.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&65535u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    let mut usec = 0u32;
    let sip = udp_packet([10,0,0,1],[10,0,0,2],5060,5060,sdp.as_bytes());
    write_record(&mut out,&mut usec,&sip);

    let provider = crypto::default_provider().unwrap();
    let mut sender = Context::new(&material[..16],&material[16..30],ProtectionProfile::Aes128CmHmacSha1_80,None,None,provider.crypto()).unwrap();
    let digits: String = "flag{srtp_ok}".bytes().map(|b| format!("{:03}",b)).collect();
    let freqs = |d: u8| match d { b'1'=>(697.0,1209.0),b'2'=>(697.0,1336.0),b'3'=>(697.0,1477.0),b'4'=>(770.0,1209.0),b'5'=>(770.0,1336.0),b'6'=>(770.0,1477.0),b'7'=>(852.0,1209.0),b'8'=>(852.0,1336.0),b'9'=>(852.0,1477.0),b'0'=>(941.0,1336.0),b'*'=>(941.0,1209.0),b'#'=>(941.0,1477.0),_=>(0.0,0.0) };
    let mut pcm = Vec::<u8>::new();
    for d in digits.bytes() {
        let (lo,hi)=freqs(d);
        for n in 0..2800 {
            let t=n as f64/8000.0;
            let v=(8000.0*(2.0*std::f64::consts::PI*lo*t).sin()+8000.0*(2.0*std::f64::consts::PI*hi*t).sin()) as i16;
            pcm.push(ulaw_encode(v));
        }
        pcm.extend(std::iter::repeat(0xffu8).take(1200));
    }
    let mut seq=1u16;
    for (i,chunk) in pcm.chunks(160).enumerate() {
        let mut rtp=vec![0x80,0x80];
        rtp.extend_from_slice(&seq.to_be_bytes());
        rtp.extend_from_slice(&((i as u32)*160).to_be_bytes());
        rtp.extend_from_slice(&0x11223344u32.to_be_bytes());
        rtp.extend_from_slice(chunk);
        let encrypted=sender.encrypt_rtp(&rtp).unwrap();
        let pkt=udp_packet([10,0,0,1],[10,0,0,2],4000,5000,&encrypted);
        write_record(&mut out,&mut usec,&pkt);
        seq=seq.wrapping_add(1);
    }
    let path=std::env::args().nth(1).unwrap_or_else(||"/tmp/srtp_dtmf.pcap".into());
    std::fs::File::create(path).unwrap().write_all(&out).unwrap();
}
