use ls_core::{CoreError, PacketRecord, Result};
use serde_json::json;

pub struct CaptureData {
    pub linktype: u32,
    pub packets: Vec<PacketRecord>,
    pub metadata: serde_json::Value,
}

pub fn parse_capture(path: &std::path::Path) -> Result<CaptureData> {
    let data = std::fs::read(path)?;
    if data.len() < 4 {
        return Err(CoreError::Parse("file too small".into()));
    }
    if data.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]) {
        parse_pcapng(&data)
    } else {
        parse_pcap(&data)
    }
}

fn parse_pcap(data: &[u8]) -> Result<CaptureData> {
    if data.len() < 24 { return Err(CoreError::Parse("truncated pcap header".into())); }
    let magic = &data[0..4];
    let (le, nano) = match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] => (true, false),
        [0xa1, 0xb2, 0xc3, 0xd4] => (false, false),
        [0x4d, 0x3c, 0xb2, 0xa1] => (true, true),
        [0xa1, 0xb2, 0x3c, 0x4d] => (false, true),
        _ => return Err(CoreError::Parse("unsupported capture magic".into())),
    };
    let u32e = |b: &[u8]| if le { u32::from_le_bytes(b.try_into().unwrap()) } else { u32::from_be_bytes(b.try_into().unwrap()) };
    let linktype = u32e(&data[20..24]) & 0xffff;
    let mut off = 24usize;
    let mut packets = Vec::new();
    while off + 16 <= data.len() {
        let ts_sec = u32e(&data[off..off+4]) as i64;
        let ts_frac = u32e(&data[off+4..off+8]) as i64;
        let caplen = u32e(&data[off+8..off+12]);
        let origlen = u32e(&data[off+12..off+16]);
        off += 16;
        let end = off.saturating_add(caplen as usize);
        if end > data.len() { break; }
        let frame = &data[off..end];
        let ts_ns = ts_sec * 1_000_000_000 + if nano { ts_frac } else { ts_frac * 1000 };
        let mut p = parse_frame(frame, linktype).unwrap_or_default();
        p.packet_no = packets.len() as u64 + 1;
        p.ts_ns = ts_ns;
        p.captured_len = caplen;
        p.original_len = origlen;
        p.linktype = linktype;
        p.raw_frame = frame.to_vec();
        packets.push(p);
        off = end;
    }
    if packets.is_empty() { return Err(CoreError::Parse("no packets decoded".into())); }
    Ok(CaptureData { linktype, packets, metadata: json!({}) })
}

fn parse_pcapng(data: &[u8]) -> Result<CaptureData> {
    let mut off = 0usize;
    let mut linktypes = Vec::<u32>::new();
    let mut packets = Vec::new();
    let mut keylogs=Vec::<String>::new();
    let mut packet_comments=0u64;
    let mut be=false;
    while off + 12 <= data.len() {
        // block type 0x0a0d0d0a is endianness-neutral (palindrome); other types depend on current endianness
        let block_type_ne = u32::from_le_bytes(data[off..off+4].try_into().unwrap());
        if block_type_ne==0x0a0d0d0a{
            // determine endianness from byte-order magic before interpreting lengths
            if off+12<=data.len(){
                let bom=&data[off+8..off+12];
                be=bom==[0x1a,0x2b,0x3c,0x4d];
            }
        }
        let u32e=|b:&[u8]|->u32{if be{u32::from_be_bytes(b.try_into().unwrap())}else{u32::from_le_bytes(b.try_into().unwrap())}};
        let u16e=|b:&[u8]|->u16{if be{u16::from_be_bytes(b.try_into().unwrap())}else{u16::from_le_bytes(b.try_into().unwrap())}};
        let block_type = if block_type_ne==0x0a0d0d0a{0x0a0d0d0a}else{u32e(&data[off..off+4])};
        let block_len = u32e(&data[off+4..off+8]) as usize;
        if block_len < 12 || off + block_len > data.len() { break; }
        let body = &data[off+8..off+block_len-4];
        match block_type {
            0x0a0d0d0a => {
                linktypes.clear();
            }
            1 => {
                if body.len() >= 2 { linktypes.push(u16e(&body[0..2]) as u32); }
            }
            6 => {
                if body.len() >= 20 {
                    let iface = u32e(&body[0..4]) as usize;
                    let ts_high = u32e(&body[4..8]) as i64;
                    let ts_low = u32e(&body[8..12]) as i64;
                    let caplen = u32e(&body[12..16]);
                    let origlen = u32e(&body[16..20]);
                    let avail = body.len() - 20;
                    let take = (caplen as usize).min(avail);
                    let frame = &body[20..20+take];
                    let linktype = linktypes.get(iface).copied().unwrap_or(1);
                    let ts_units = ((ts_high << 32) | ts_low) as i64;
                    let mut p = parse_frame(frame, linktype).unwrap_or_default();
                    p.packet_no = packets.len() as u64 + 1;
                    p.ts_ns = if ts_units > 10_000_000_000_000_000 { ts_units } else { ts_units.saturating_mul(1000) };
                    p.captured_len = caplen;
                    p.original_len = origlen;
                    p.linktype = linktype;
                    p.raw_frame = frame.to_vec();
                    let padded=(take+3)&!3;
                    if body.len()>20+padded+4{
                        let mut q=20+padded;
                        while q+4<=body.len(){
                            let code=u16e(&body[q..q+2]);let len=u16e(&body[q+2..q+4]) as usize;q+=4;
                            if code==0{break}
                            if q+len>body.len(){break}
                            if code==1{if let Ok(c)=std::str::from_utf8(&body[q..q+len]){p.summary["pcapng_comment"]=json!(c.trim_end_matches(char::from(0)));packet_comments+=1}}
                            q+=(len+3)&!3;
                        }
                    }
                    packets.push(p);
                }
            }
            10 => {
                if body.len()>=8{
                    let secret_type=u32e(&body[0..4]);
                    let secret_len=u32e(&body[4..8]) as usize;
                    let end=(8+secret_len).min(body.len());
                    let raw=&body[8..end];
                    if let Ok(text)=std::str::from_utf8(raw){
                        if text.contains("CLIENT_RANDOM")||text.contains("CLIENT_HANDSHAKE_TRAFFIC_SECRET"){keylogs.push(text.trim_end_matches(char::from(0)).to_string())}
                    }
                    let _=secret_type;
                }
            }
            3 => {
                if body.len() >= 4 {
                    let origlen = u32e(&body[0..4]);
                    let frame = &body[4..];
                    let linktype = linktypes.first().copied().unwrap_or(1);
                    let mut p = parse_frame(frame, linktype).unwrap_or_default();
                    p.packet_no = packets.len() as u64 + 1;
                    p.captured_len = frame.len() as u32;
                    p.original_len = origlen;
                    p.linktype = linktype;
                    p.raw_frame = frame.to_vec();
                    packets.push(p);
                }
            }
            _ => {}
        }
        off += block_len;
    }
    if packets.is_empty() { return Err(CoreError::Parse("no packets decoded".into())); }
    Ok(CaptureData { linktype: linktypes.first().copied().unwrap_or(1), packets, metadata: json!({"pcapng":{"tls_keylog":keylogs.concat(),"tls_keylog_blocks":keylogs.len(),"packet_comments":packet_comments,"big_endian":be}}) })
}


fn parse_frame_ethpayload(body:&[u8],proto:u16)->Result<PacketRecord>{
    match proto{
        0x0800=>parse_ipv4(body),
        0x86dd=>parse_ipv6(body),
        _=>Ok(PacketRecord{protocol:format!("ethertype_{proto:#x}"),payload:body.to_vec(),summary:json!({}),..Default::default()})
    }
}

pub fn parse_frame(frame: &[u8], linktype: u32) -> Result<PacketRecord> {
    if linktype==276{
        // LINKTYPE_LINUX_SLL2: 20-byte header, proto(2) res(2) ifindex(4) hatype(2) pkttype(1) halen(1) addr(8)
        if frame.len()<20{return Ok(PacketRecord{protocol:"sll2".into(),payload:frame.to_vec(),summary:json!({"error":"short sll2"}),..Default::default()})}
        let proto=u16::from_be_bytes([frame[0],frame[1]]);
        let body=&frame[20..];
        return parse_frame_ethpayload(body,proto)
    }
    if linktype==113{
        // LINKTYPE_LINUX_SLL: 16-byte header proto at offset 14
        if frame.len()<16{return Ok(PacketRecord{protocol:"sll".into(),payload:frame.to_vec(),summary:json!({"error":"short sll"}),..Default::default()})}
        let proto=u16::from_be_bytes([frame[14],frame[15]]);
        let body=&frame[16..];
        return parse_frame_ethpayload(body,proto)
    }
    if linktype==249{
        if frame.len()>=27{
            let header_len=u16::from_le_bytes([frame[0],frame[1]]) as usize;
            let endpoint=frame.get(21).copied().unwrap_or(0);let transfer=frame.get(22).copied().unwrap_or(0);let data_len=u32::from_le_bytes([frame[23],frame[24],frame[25],frame[26]]) as usize;
            let start=header_len.max(27).min(frame.len());
            return Ok(PacketRecord{protocol:"usb".into(),payload:frame[start..].to_vec(),summary:json!({"usbpcap_endpoint":endpoint,"usbpcap_transfer":transfer,"usbpcap_data_len":data_len,"usbpcap_header_len":header_len}),..Default::default()})
        }
        return Ok(PacketRecord{protocol:"usb".into(),payload:Vec::new(),summary:json!({"error":"short usbpcap frame"}),..Default::default()})
    }
    if linktype==189||linktype==220{
        let header_len=if linktype==220{64}else{48};
        if frame.len()>=48{
            let xfer_type=frame[9];let epnum=frame[10];let devnum=frame[11];let data_len=u32::from_le_bytes([frame[40],frame[41],frame[42],frame[43]]);
            let start=header_len.min(frame.len());
            return Ok(PacketRecord{protocol:"usb".into(),payload:frame[start..].to_vec(),summary:json!({"usb_transfer_type":xfer_type,"usb_endpoint":epnum,"usb_device":devnum,"usb_data_len":data_len,"usbmon_header_len":header_len}),..Default::default()})
        }
        return Ok(PacketRecord{protocol:"usb".into(),payload:Vec::new(),summary:json!({"error":"short usbmon frame"}),..Default::default()})
    }
    if linktype==105||linktype==127{
        let mut body=frame;
        let mut rt=serde_json::json!(null);
        if linktype==127{
            if frame.len()<8{return Ok(PacketRecord{protocol:"wlan".into(),payload:frame.to_vec(),summary:json!({"error":"short radiotap"}),..Default::default()})}
            let rtlen=u16::from_le_bytes([frame[2],frame[3]]) as usize;
            rt=json!({"radiotap_len":rtlen,"radiotap_version":frame[0]});
            body=&frame[rtlen.min(frame.len())..];
        }
        return parse_80211(body,rt);
    }
    let mut cur = frame;
    if linktype == 1 {
        if cur.len() < 14 { return Err(CoreError::Parse("short ethernet frame".into())); }
        let mut ethertype = u16::from_be_bytes(cur[12..14].try_into().unwrap());
        let mut pos = 14usize;
        while ethertype == 0x8100 || ethertype == 0x88a8 {
            if cur.len() < pos + 4 { return Err(CoreError::Parse("short vlan frame".into())); }
            ethertype = u16::from_be_bytes(cur[pos+2..pos+4].try_into().unwrap());
            pos += 4;
        }
        if ethertype == 0x0806 {
            let arp=&cur[pos..];
            if arp.len()>=28{
                let opcode=u16::from_be_bytes([arp[6],arp[7]]);
                return Ok(PacketRecord{protocol:"arp".into(),src:Some(ipv4_addr(&arp[14..18])),dst:Some(ipv4_addr(&arp[24..28])),payload:arp.to_vec(),summary:json!({"ethertype":ethertype,"arp_opcode":opcode,"sender_mac":mac_addr(&arp[8..14]),"sender_ip":ipv4_addr(&arp[14..18]),"target_mac":mac_addr(&arp[18..24]),"target_ip":ipv4_addr(&arp[24..28])}),..Default::default()})
            }
            return Ok(PacketRecord{protocol:"arp".into(),payload:arp.to_vec(),summary:json!({"ethertype":ethertype,"error":"short arp"}),..Default::default()})
        }
        if ethertype != 0x0800 && ethertype != 0x86dd {
            return Ok(PacketRecord { protocol: format!("ethertype_0x{ethertype:04x}"), payload: cur[pos..].to_vec(), summary: json!({"ethertype": ethertype}), ..Default::default() });
        }
        cur = &cur[pos..];
    } else if linktype == 113 {
        if cur.len() < 16 { return Err(CoreError::Parse("short linux cooked frame".into())); }
        cur = &cur[16..];
    } else if linktype == 0 || linktype == 108 {
        // BSD loopback/null: 4-byte address family header (host endianness, usually LE)
        if cur.len() < 4 { return Err(CoreError::Parse("short null frame".into())); }
        cur = &cur[4..];
    } else if linktype != 101 && linktype != 228 && linktype != 229 {
        return Ok(PacketRecord { protocol: format!("linktype_{linktype}"), payload: cur.to_vec(), ..Default::default() });
    }
    if cur.is_empty() { return Err(CoreError::Parse("empty network packet".into())); }
    match cur[0] >> 4 {
        4 => parse_ipv4(cur),
        6 => parse_ipv6(cur),
        v => Err(CoreError::Parse(format!("unsupported ip version {v}"))),
    }
}


fn ipv4_addr(b: &[u8]) -> String { format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]) }
fn mac_addr(b:&[u8])->String{b.iter().map(|x|format!("{x:02x}")).collect::<Vec<_>>().join(":")}

fn parse_ipv4(cur: &[u8]) -> Result<PacketRecord> {
    if cur.len() < 20 { return Err(CoreError::Parse("short ipv4".into())); }
    let ihl = ((cur[0] & 0x0f) as usize) * 4;
    if cur.len() < ihl || ihl < 20 { return Err(CoreError::Parse("bad ipv4 header".into())); }
    let proto = cur[9];
    let src = ipv4_addr(&cur[12..16]);
    let dst = ipv4_addr(&cur[16..20]);
    let ip_id=u16::from_be_bytes([cur[4],cur[5]]);
    let ttl=cur[8];
    let frag_raw=if cur.len()>=8{u16::from_be_bytes([cur[6],cur[7]])}else{0};
    let frag_offset=(frag_raw&0x1fff)*8;
    // non-first fragments have no transport header: keep raw ip payload for defrag reassembly
    if frag_offset>0{
        let mut rec=PacketRecord::default();
        rec.protocol="ip_fragment".to_string();
        rec.src=Some(src.clone());rec.dst=Some(dst.clone());
        rec.payload=cur[ihl..].to_vec();
        rec.summary["ip_proto"]=json!(proto);
        rec.summary["ip_id"]=json!(ip_id);
        rec.summary["ttl"]=json!(ttl);
        rec.summary["ip_frag_offset"]=json!(frag_offset);
        rec.summary["ip_frag_mf"]=json!(frag_raw&0x2000!=0);
        return Ok(rec)
    }
    let mut rec=parse_transport(&cur[ihl..], proto, src, dst)?;
    rec.summary["ip_id"]=json!(ip_id);
    rec.summary["ttl"]=json!(ttl);
    if cur.len()>=8{
        let frag=u16::from_be_bytes([cur[6],cur[7]]);
        rec.summary["ip_frag_offset"]=json!((frag&0x1fff)*8);
        rec.summary["ip_frag_mf"]=json!(frag&0x2000!=0);
    }
    Ok(rec)
}

fn ipv6_addr(b: &[u8]) -> String {
    let mut parts = Vec::new();
    for i in (0..16).step_by(2) { parts.push(format!("{:x}", u16::from_be_bytes([b[i], b[i+1]]))); }
    parts.join(":")
}

fn parse_ipv6(cur: &[u8]) -> Result<PacketRecord> {
    if cur.len() < 40 { return Err(CoreError::Parse("short ipv6".into())); }
    let proto = cur[6];
    let src = ipv6_addr(&cur[8..24]);
    let dst = ipv6_addr(&cur[24..40]);
    parse_transport(&cur[40..], proto, src, dst)
}

fn parse_transport(data: &[u8], proto: u8, src: String, dst: String) -> Result<PacketRecord> {
    let mut p = PacketRecord { src: Some(src), dst: Some(dst), ..Default::default() };
    match proto {
        6 => {
            if data.len() < 20 { return Err(CoreError::Parse("short tcp".into())); }
            p.protocol = "tcp".into();
            p.sport = Some(u16::from_be_bytes(data[0..2].try_into().unwrap()));
            p.dport = Some(u16::from_be_bytes(data[2..4].try_into().unwrap()));
            p.tcp_seq = Some(u32::from_be_bytes(data[4..8].try_into().unwrap()));
            let off = ((data[12] >> 4) as usize) * 4;
            p.tcp_flags = Some(data[13]);
            p.payload = if data.len() > off { data[off..].to_vec() } else { Vec::new() };
            p.summary = json!({"transport":"tcp","payload_len":p.payload.len(),"flags":p.tcp_flags});
        }
        17 => {
            if data.len() < 8 { return Err(CoreError::Parse("short udp".into())); }
            p.protocol = "udp".into();
            p.sport = Some(u16::from_be_bytes(data[0..2].try_into().unwrap()));
            p.dport = Some(u16::from_be_bytes(data[2..4].try_into().unwrap()));
            p.payload = if data.len() > 8 { data[8..].to_vec() } else { Vec::new() };
            p.summary = json!({"transport":"udp","payload_len":p.payload.len()});
        }
        1 | 58 => {
            p.protocol = "icmp".into();
            p.payload = if data.len() > 8 { data[8..].to_vec() } else { data.to_vec() };
            let cksum=if data.len()>=4{u16::from_be_bytes([data[2],data[3]])}else{0};
            let icmp_id=if data.len()>=6{u16::from_be_bytes([data[4],data[5]])}else{0};
            let icmp_seq=if data.len()>=8{u16::from_be_bytes([data[6],data[7]])}else{0};
            p.summary = json!({"transport":"icmp","icmp_type":data.first(),"icmp_code":data.get(1),"payload_len":p.payload.len(),"icmp_checksum":cksum,"icmp_id":icmp_id,"icmp_seq":icmp_seq});
        }
        n => {
            p.protocol = format!("ip_proto_{n}");
            p.payload = data.to_vec();
            p.summary = json!({"ip_proto":n,"payload_len":p.payload.len()});
        }
    }
    Ok(p)
}

pub fn parse_80211(f:&[u8],rt:serde_json::Value)->Result<PacketRecord>{
    if f.len()<24{return Ok(PacketRecord{protocol:"wlan".into(),payload:f.to_vec(),summary:json!({"error":"short 802.11 frame","radiotap":rt}),..Default::default()})}
    let fc=u16::from_le_bytes([f[0],f[1]]);let ftype=(fc>>2)&3;let subtype=(fc>>4)&15;
    let tods=fc&0x0100!=0;let fromds=fc&0x0200!=0;
    let addr1=mac_addr(&f[4..10]);let addr2=mac_addr(&f[10..16]);let addr3=mac_addr(&f[16..22]);
    let mut summary=json!({"frame_type":ftype,"subtype":subtype,"addr1":addr1,"addr2":addr2,"addr3":addr3,"to_ds":tods,"from_ds":fromds,"radiotap":rt});
    let mut protocol="wlan".to_string();
    if ftype==0{
        protocol="wlan_mgmt".into();
        summary["mgmt_type"]=json!(match subtype{0=>"assoc_req",1=>"assoc_resp",2=>"reassoc_req",4=>"probe_req",5=>"probe_resp",8=>"beacon",10=>"disassoc",11=>"auth",12=>"deauth",_=>"other"});
        if matches!(subtype,4|5|8){
            let mut pos=if subtype==4{24}else{36};let mut ssid=None;let mut channels=None;
            while pos+2<=f.len(){
                let tag=f[pos];let len=f[pos+1] as usize;pos+=2;
                if pos+len>f.len(){break}
                if tag==0{ssid=Some(String::from_utf8_lossy(&f[pos..pos+len]).to_string())}
                if tag==3&&len>0{channels=Some(f[pos])}
                pos+=len;
            }
            if let Some(s2)=ssid{summary["ssid"]=json!(s2)}
            if let Some(c)=channels{summary["channel"]=json!(c)}
            summary["bssid"]=json!(addr3);
        }
    }else if ftype==2{
        protocol="wlan_data".into();
        let hdrlen=if tods&&fromds{30}else{24};let qos=if subtype&0x8!=0{2}else{0};
        let off=hdrlen+qos;
        if f.len()>=off+8&&f[off]==0xaa&&f[off+1]==0xaa&&f[off+2]==0x03{
            let etype=u16::from_be_bytes([f[off+6],f[off+7]]);
            summary["llc_ethertype"]=json!(format!("0x{etype:04x}"));
            if etype==0x888e&&f.len()>=off+12{
                protocol="eapol".into();
                let eapol_type=f[off+9];
                summary["eapol_type"]=json!(eapol_type);
                if eapol_type==3&&f.len()>=off+8+97{
                    let base=off+8;
                    let keyinfo=u16::from_be_bytes([f[base+5],f[base+6]]);
                    let nonce=&f[base+17..base+49];let mic=&f[base+81..base+97];
                    let key_ack=keyinfo&0x0080!=0;let key_mic=keyinfo&0x0100!=0;let install=keyinfo&0x0040!=0;
                    let nonce_zero=nonce.iter().all(|b|*b==0);
                    let guess=if key_ack&&!key_mic{1u8}else if !key_ack&&key_mic&&!nonce_zero{2u8}else if key_ack&&key_mic{3u8}else if !key_ack&&key_mic&&nonce_zero{4u8}else{0u8};
                    summary["wpa_handshake"]=json!({"key_info":format!("0x{keyinfo:04x}"),"ack":key_ack,"mic":key_mic,"install":install,"message_guess":guess,"nonce_zero":nonce_zero,"mic_hex":hex_encode_bytes(mic),"nonce_hex":hex_encode_bytes(nonce)});
                }
            }
        }
    }
    Ok(PacketRecord{protocol,payload:f.to_vec(),src:Some(addr2),dst:Some(addr1),summary,..Default::default()})
}

pub fn hex_encode_bytes(b:&[u8])->String{b.iter().map(|x|format!("{:02x}",x)).collect::<Vec<_>>().join("")}
