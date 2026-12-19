use ls_core::{CoreError, PacketRecord, Result};
use serde_json::json;

pub struct CaptureData {
    pub linktype: u32,
    pub packets: Vec<PacketRecord>,
    pub metadata: serde_json::Value,
}

pub fn parse_capture(path: &std::path::Path) -> Result<CaptureData> {
    let mut data = std::fs::read(path)?;
    if data.len() < 4 {
        return Err(CoreError::Parse("file too small".into()));
    }
    // CTF challenges often distribute gzipped captures; decompress transparently.
    if data.starts_with(&[0x1f,0x8b]){
        use std::io::Read;
        let mut out=Vec::new();
        let mut dec=flate2::read::MultiGzDecoder::new(&data[..]);
        if dec.read_to_end(&mut out).is_ok()&&out.len()>=4{data=out}
    }
    // Repaired/concatenated captures sometimes carry prepended garbage before
    // the real pcap/pcapng magic; accept a small leading offset.
    if !data.starts_with(&[0x0a,0x0d,0x0d,0x0a])&&!matches!(&data[0..4],[0xd4,0xc3,0xb2,0xa1]|[0xa1,0xb2,0xc3,0xd4]|[0x4d,0x3c,0xb2,0xa1]|[0xa1,0xb2,0x3c,0x4d])&&!data.starts_with(b"btsnoop\0"){
        let scan=data.len().min(8192);
        let mut found=None::<usize>;
        for magic in [&[0x0a,0x0d,0x0d,0x0a][..],&[0xd4,0xc3,0xb2,0xa1][..],&[0xa1,0xb2,0xc3,0xd4][..]]{
            if let Some(pos)=data[..scan].windows(4).position(|w|w==magic){
                // Plausibility gate: classic pcap magic must be followed by
                // version 2.x in the matching byte order, pcapng by a sane
                // section-header block length. This keeps binary formats that
                // merely contain the magic bytes (pklg, btsnoop) untouched.
                let plausible=if magic[0]==0x0a{
                    pos+8<=data.len()&&{let bl=u32::from_le_bytes([data[pos+4],data[pos+5],data[pos+6],data[pos+7]]);(28..=65536).contains(&bl)}
                }else{
                    pos+8<=data.len()&&data[pos+4]==2&&data[pos+5]==0
                };
                if plausible&&pos>0&&pos<4096{found=Some(pos);break}
            }
        }
        if let Some(pos)=found{data=data[pos..].to_vec()}
    }
    if data.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]) {
        parse_pcapng(&data)
    } else if data.starts_with(b"btsnoop\0") {
        parse_btsnoop(&data)
    } else if data.starts_with(b"RTSS") || data.starts_with(b"GMBU") {
        parse_netmon(&data)
    } else if let Ok(cap)=parse_candump(&data) {
        Ok(cap)
    } else if let Ok(cap)=parse_can_asc_trc(&data) {
        Ok(cap)
    } else if let Ok(cap)=parse_packetlogger(&data) {
        Ok(cap)
    } else {
        parse_pcap(&data)
    }
}

fn unix_time_ns(year: u16, month: u16, day: u16, hour: u16, minute: u16, second: u16, msec: u16) -> i64 {
    let y = year as i64;
    let m = month as i64;
    let d = day as i64;
    let yy = if m <= 2 { y - 1 } else { y };
    let era = if yy >= 0 { yy } else { yy - 399 } / 400;
    let yoe = yy - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    days * 86_400_000_000_000 + (hour as i64) * 3_600_000_000_000 + (minute as i64) * 60_000_000_000 + (second as i64) * 1_000_000_000 + (msec as i64) * 1_000_000
}

fn netmon_linktype(network: u16) -> Option<u32> {
    if (network & 0xf000) == 0xe000 { return Some((network & 0x0fff) as u32); }
    match network {
        0 | 1 => Some(1),
        6 => Some(105),
        7 | 8 | 9 => Some(101),
        _ => None,
    }
}

fn hex_nibble(c:u8)->Option<u8>{
    match c{b'0'..=b'9'=>Some(c-b'0'),b'a'..=b'f'=>Some(c-b'a'+10),b'A'..=b'F'=>Some(c-b'A'+10),_=>None}
}

fn hex_encode_ascii(data:&[u8])->String{
    data.iter().map(|b|format!("{b:02x}")).collect()
}

fn decode_hex_ascii(s:&str)->Option<Vec<u8>>{
    let b=s.as_bytes();if b.len()%2!=0{return None}
    let mut out=Vec::with_capacity(b.len()/2);
    for pair in b.chunks_exact(2){out.push((hex_nibble(pair[0])?<<4)|hex_nibble(pair[1])?)}
    Some(out)
}

fn candump_timestamp_ns(tok:&str)->i64{
    let t=tok.trim_matches(|c|c=='('||c==')');
    let Some((sec,frac))=t.split_once('.')else{return t.parse::<i64>().unwrap_or(0)*1_000_000_000};
    let sec=sec.parse::<i64>().unwrap_or(0);
    let mut frac=frac.as_bytes().iter().filter(|c|c.is_ascii_digit()).copied().collect::<Vec<_>>();
    frac.truncate(9);while frac.len()<9{frac.push(b'0')}
    sec*1_000_000_000+String::from_utf8_lossy(&frac).parse::<i64>().unwrap_or(0)
}

pub fn is_candump_sample(data:&[u8])->bool{
    parse_candump(data).is_ok()
}

fn parse_candump(data:&[u8])->Result<CaptureData>{
    let Ok(text)=std::str::from_utf8(data)else{return Err(CoreError::Parse("not candump text".into()))};
    if text.len()>64*1024*1024{return Err(CoreError::Parse("candump log too large".into()))}
    let mut packets=Vec::new();
    for (line_no,line) in text.lines().enumerate(){
        let line=line.trim();if line.is_empty()||line.starts_with('#')||line.starts_with("//"){continue}
        let parts=line.split_whitespace().collect::<Vec<_>>();
        let (ts_ns,frame_idx)=if parts.len()>=3&&parts[0].starts_with('('){
            (candump_timestamp_ns(parts[0]),2usize)
        }else if parts.len()>=3&&parts[0].chars().next().map(|c|c.is_ascii_digit()).unwrap_or(false)&&parts[0].contains('.'){
            (candump_timestamp_ns(parts[0]),2usize)
        }else if parts.len()>=2{(line_no as i64*1_000_000,1usize)}else{continue};
        if frame_idx>=parts.len(){continue}
        let mut owned_frame=String::new();
        let mut frame_tok=parts[frame_idx];
        // candump's human-readable terminal form: `can0 7E8 [8] 10 0E ...`.
        if frame_idx+2<parts.len()&&parts[frame_idx+1].starts_with('[')&&parts[frame_idx+1].ends_with(']'){
            if let Ok(dlen)=parts[frame_idx+1].trim_matches(|c|c=='['||c==']').parse::<usize>(){
                if parts.len()>=frame_idx+2+dlen{
                    let datahex=parts[frame_idx+2..frame_idx+2+dlen].concat();
                    owned_frame=if dlen>8{format!("{}##0{datahex}",parts[frame_idx])}else{format!("{}#{datahex}",parts[frame_idx])};
                    frame_tok=&owned_frame;
                }
            }
        }
        let (idhex,datahex,fd)=if let Some((a,b))=frame_tok.split_once("##"){(a,b.get(1..).unwrap_or(""),true)}else if let Some((a,b))=frame_tok.split_once('#'){(a,b,false)}else{continue};
        if idhex.is_empty()||idhex.len()>8||!idhex.bytes().all(|c|hex_nibble(c).is_some()){continue}
        let can_id=u32::from_str_radix(idhex,16).map_err(|_|CoreError::Parse("bad candump can id".into()))?;
        let remote=datahex.starts_with('R')||datahex.starts_with('r');
        let payload=if remote{Vec::new()}else{decode_hex_ascii(datahex).ok_or_else(||CoreError::Parse("bad candump data hex".into()))?};
        if payload.len()>64{continue}
        let max_len=if fd{64}else{8};
        let wire_id=if remote{can_id|0x40000000}else{can_id};
        let mut frame=wire_id.to_be_bytes().to_vec();
        frame.push(payload.len() as u8);frame.push(if fd{4}else{0});frame.push(0);frame.push(0);
        frame.extend_from_slice(&payload);frame.resize(8+max_len,0);
        let mut p=parse_frame(&frame,227)?;
        p.packet_no=packets.len() as u64+1;p.ts_ns=ts_ns;p.captured_len=frame.len() as u32;p.original_len=frame.len() as u32;p.linktype=227;p.raw_frame=frame;
        p.summary["candump_line"]=json!(line_no+1);
        packets.push(p);
    }
    if packets.is_empty(){return Err(CoreError::Parse("no candump frames decoded".into()))}
    Ok(CaptureData{linktype:227,packets,metadata:json!({"format":"candump"})})
}

fn can_record(can_id:u32,payload:&[u8],fd:bool,remote:bool,ts_ns:i64,packets:&mut Vec<PacketRecord>,extra:serde_json::Value)->Result<()>{
    if payload.len()>64{return Ok(())}
    let max_len=if fd{64}else{8};
    let wire_id=if remote{can_id|0x40000000}else{can_id};
    let mut frame=wire_id.to_be_bytes().to_vec();
    frame.push(payload.len() as u8);frame.push(if fd{4}else{0});frame.push(0);frame.push(0);
    frame.extend_from_slice(payload);frame.resize(8+max_len,0);
    let mut p=parse_frame(&frame,227)?;
    p.packet_no=packets.len() as u64+1;p.ts_ns=ts_ns;p.captured_len=frame.len() as u32;p.original_len=frame.len() as u32;p.linktype=227;p.raw_frame=frame;
    p.summary["can_text"]=extra;
    packets.push(p);
    Ok(())
}

fn rel_sec_ns(tok:&str)->i64{
    let t=tok.trim_matches(|c|c=='('||c==')');
    let Some((sec,frac))=t.split_once('.')else{return t.parse::<i64>().unwrap_or(0)*1_000_000_000};
    let sec=sec.parse::<i64>().unwrap_or(0);
    let mut frac=frac.as_bytes().iter().filter(|c|c.is_ascii_digit()).copied().collect::<Vec<_>>();
    frac.truncate(9);while frac.len()<9{frac.push(b'0')}
    sec*1_000_000_000+String::from_utf8_lossy(&frac).parse::<i64>().unwrap_or(0)
}

// Vector ASCII `.asc` and PCAN-View `.trc` CAN logs. Both are common automotive
// capture formats; each frame becomes a linktype-227 SocketCAN classical/FD frame
// so the existing CAN analyzers work unchanged.
fn parse_can_asc_trc(data:&[u8])->Result<CaptureData>{
    let Ok(text)=std::str::from_utf8(data)else{return Err(CoreError::Parse("not can asc/trc text".into()))};
    if text.len()>64*1024*1024{return Err(CoreError::Parse("can text log too large".into()))}
    let is_trc=text[..text.len().min(4096)].contains(";$FILEVERSION")||text[..text.len().min(4096)].contains(";$STARTTIME");
    let is_asc=!is_trc&&text[..text.len().min(4096)].lines().any(|l|l.trim_start().starts_with("base ")||l.trim_start().starts_with("date "));
    if !is_trc&&!is_asc{return Err(CoreError::Parse("not can asc/trc".into()))}
    let mut packets=Vec::new();
    for (line_no,line) in text.lines().enumerate(){
        let line=line.trim();
        if line.is_empty()||line.starts_with("//")||line.starts_with(';')||line.starts_with("date ")||line.starts_with("base ")||line.starts_with("internal")||line.starts_with("Begin ")||line.starts_with("End ")||line.starts_with("CAN")&&line.contains("HIL"){continue}
        let parts=line.split_whitespace().collect::<Vec<_>>();
        if is_asc{
            // <time> <channel> <id>[x] <Rx|Tx> [x] d <len> <hex bytes...>
            if parts.len()<6||!parts[0].chars().next().map(|c|c.is_ascii_digit()).unwrap_or(false){continue}
            let ts_ns=rel_sec_ns(parts[0]);
            let mut idtok=parts[2];
            if parts.len()<7&&parts.len()>3&&parts[3]!="Rx"&&parts[3]!="Tx"{continue}
            if parts[3]!="Rx"&&parts[3]!="Tx"{continue}
            let ext=idtok.ends_with('x')||idtok.ends_with('X');
            if ext{idtok=&idtok[..idtok.len()-1]}
            let Ok(mut can_id)=u32::from_str_radix(idtok,16)else{continue};
            if ext{can_id|=0x80000000}
            // locate 'd' + len after direction token (optional flags may intervene)
            let mut idx=4;
            while idx<parts.len()&&parts[idx].len()==1&&parts[idx]!="d"&&!parts[idx].bytes().all(|c|c.is_ascii_digit()){idx+=1}
            if idx+1>=parts.len()||parts[idx]!="d"{continue}
            let Ok(dlen)=parts[idx+1].parse::<usize>()else{continue};
            if parts.len()<idx+2+dlen{continue}
            let hexs=parts[idx+2..idx+2+dlen].concat();
            let Some(payload)=decode_hex_ascii(&hexs)else{continue};
            if payload.len()!=dlen||dlen>8{continue}
            let _=can_record(can_id&0x1fffffff,&payload,false,false,ts_ns,&mut packets,json!({"format":"asc","line":line_no+1}));
        }else{
            // PCAN TRC: `<n>) <time_ms> [bus] <Type> <ID> <len> <hex bytes...>`
            if !parts[0].ends_with(')'){continue}
            let data_idx=1usize;
            if parts.len()<data_idx+5{continue}
            let ts_ms=parts[data_idx].parse::<f64>().unwrap_or(0.0);
            let mut idx=data_idx+1;
            // optional bus column: type token is alphabetic (Rx/Tx/Warng/Error); bus is numeric
            if parts.len()>idx+1&&parts[idx].bytes().all(|c|c.is_ascii_digit()||c==b'.')&&(parts[idx+1]=="Rx"||parts[idx+1]=="Tx"){idx+=1}
            let typ=parts.get(idx).copied().unwrap_or("");
            if typ!="Rx"&&typ!="Tx"{continue}
            let remote=parts.get(idx+3).copied().unwrap_or("")=="";let _=remote;
            let idtok=parts.get(idx+1).copied().unwrap_or("");if idtok.is_empty(){continue}
            let Ok(can_id)=u32::from_str_radix(idtok,16)else{continue};
            let len_tok=parts.get(idx+2).copied().unwrap_or("");
            let is_rtr=len_tok=="RTR"||len_tok=="rtr";
            let Ok(dlen)=len_tok.parse::<usize>().or(Ok::<usize,()>(if is_rtr{0}else{usize::MAX}))else{continue};
            if dlen==usize::MAX{continue}
            let mut payload=Vec::new();
            if !is_rtr{
                if parts.len()<idx+3+dlen{continue}
                let hexs=parts[idx+3..idx+3+dlen].concat();
                let Some(pl)=decode_hex_ascii(&hexs)else{continue};
                if pl.len()!=dlen||dlen>8{continue}
                payload=pl;
            }
            let ts_ns=(ts_ms*1e6) as i64;
            let _=can_record(can_id,&payload,false,is_rtr,ts_ns,&mut packets,json!({"format":"trc","line":line_no+1}));
        }
    }
    if packets.is_empty(){return Err(CoreError::Parse("no can asc/trc frames decoded".into()))}
    Ok(CaptureData{linktype:227,packets,metadata:json!({"format":if is_trc{"pcan_trc"}else{"vector_asc"}})})
}

// macOS/Frontline PacketLogger `.pklg`: records are len+ts_secs+ts_usecs u32
// (usually little-endian; byte-swapped detection mirrors wiretap) where len
// counts everything after the len field itself. Payload[0] is a packet type
// (0 cmd/1 event/2 acl-out/3 acl-in/8 sco-out/9 sco-in), the rest is HCI data.
fn parse_packetlogger(data:&[u8])->Result<CaptureData>{
    if data.len()<13{return Err(CoreError::Parse("too small for packetlogger".into()))}
    let le_len=u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
    let le=!((le_len&0xffff)==0&&(le_len&0xffff0000)!=0)&&le_len>=9;
    let u32o=|off:usize|->u32{if le{u32::from_le_bytes(data[off..off+4].try_into().unwrap())}else{u32::from_be_bytes(data[off..off+4].try_into().unwrap())}};
    let known=|t:u8|matches!(t,0|1|2|3|8|9|0x0a|0x0b|0xfc|0xfd|0xfe);
    let mut off=0usize;let mut records=Vec::new();
    while off+13<=data.len()&&records.len()<200000{
        let len=u32o(off) as usize;
        if len<9||off+4+len>data.len(){break}
        let ts_sec=u32o(off+4) as i64;let ts_usec=u32o(off+8) as i64;
        let plen=len-8;
        let rec=&data[off+12..off+12+plen];
        if rec.is_empty()||!known(rec[0]){break}
        records.push((ts_sec*1_000_000_000+ts_usec*1000,rec[0],rec[1..].to_vec(),plen));
        off+=4+len;
    }
    // Conservative acceptance: the record walk must end exactly at EOF (or one
    // trailing partial header at most) with at least two valid records.
    if records.len()<2||off+12<data.len(){return Err(CoreError::Parse("not packetlogger".into()))}
    let mut packets=Vec::new();
    for (ts_ns,typ,body,plen) in records{
        let (hci_typ,dir)=match typ{0=>(1,Some(1)),1=>(4,Some(0)),2=>(2,Some(1)),3=>(2,Some(0)),8=>(3,Some(1)),9=>(3,Some(0)),_=>(0,None)};
        let mut p=if hci_typ==0{
            PacketRecord{protocol:"bluetooth_misc".into(),payload:body.clone(),summary:json!({"pklg_type":typ}),..Default::default()}
        }else{parse_hci_packet(hci_typ,&body,dir,None)};
        p.packet_no=packets.len() as u64+1;
        p.ts_ns=ts_ns;
        p.captured_len=plen as u32;p.original_len=plen as u32;p.linktype=201;
        p.raw_frame=body;
        p.summary["format"]=json!("pklg");
        packets.push(p);
    }
    if packets.is_empty(){return Err(CoreError::Parse("no packetlogger records decoded".into()))}
    Ok(CaptureData{linktype:201,packets,metadata:json!({"format":"packetlogger"})})
}

fn parse_btsnoop(data: &[u8]) -> Result<CaptureData> {
    if data.len() < 16 { return Err(CoreError::Parse("truncated btsnoop header".into())); }
    let version = u32::from_be_bytes(data[8..12].try_into().unwrap());
    let datalink = u32::from_be_bytes(data[12..16].try_into().unwrap());
    if version != 1 { return Err(CoreError::Parse(format!("unsupported btsnoop version {version}"))); }
    if !matches!(datalink,1001|1002|2001) { return Err(CoreError::Parse(format!("unsupported btsnoop datalink {datalink}"))); }
    let mut off=16usize;let mut packets=Vec::new();
    while off+24<=data.len(){
        let orig_len=u32::from_be_bytes(data[off..off+4].try_into().unwrap());
        let incl_len=u32::from_be_bytes(data[off+4..off+8].try_into().unwrap());
        let flags=u32::from_be_bytes(data[off+8..off+12].try_into().unwrap());
        let ts_sym=i64::from_be_bytes(data[off+16..off+24].try_into().unwrap());
        off+=24;
        let end=off.saturating_add(incl_len as usize);
        if end>data.len(){break}
        let body=&data[off..end];off=end;
        let direction=Some((flags&1)^1); // normalize to the phdr convention: 1=host->controller, 0=controller->host
        let mut p=match datalink{
            1001=>{
                let typ=if flags&2!=0{if direction==Some(1){1}else{4}}else{2};
                parse_hci_packet(typ,body,direction,None)
            }
            1002=>if body.is_empty(){PacketRecord{protocol:"bluetooth".into(),payload:Vec::new(),summary:json!({"error":"empty hci h4"}),..Default::default()}}else{parse_hci_packet(body[0],&body[1..],direction,None)}
            2001=>{
                let adapter=(flags>>16) as u16;let opcode=(flags&0xffff) as u16;
                let (typ,dir)=match opcode{2=>(1,Some(1)),3=>(4,Some(0)),4=>(2,Some(1)),5=>(2,Some(0)),6=>(3,Some(1)),7=>(3,Some(0)),_=>(0,None)};
                if typ==0{PacketRecord{protocol:"bluetooth_monitor".into(),payload:body.to_vec(),summary:json!({"adapter":adapter,"monitor_opcode":opcode}),..Default::default()}}else{parse_hci_packet(typ,body,dir,Some(adapter))}
            }
            _=>unreachable!(),
        };
        p.packet_no=packets.len() as u64+1;
        p.ts_ns=ts_sym.saturating_sub(0x00dcddb30f2f8000i64).saturating_mul(1000);
        p.captured_len=incl_len;
        p.original_len=orig_len;
        p.linktype=match datalink{1001=>187,1002=>201,2001=>197,_=>0};
        p.raw_frame=body.to_vec();
        p.summary["btsnoop"]=json!({"datalink":datalink,"flags":flags});
        packets.push(p);
    }
    if packets.is_empty(){return Err(CoreError::Parse("no btsnoop packets decoded".into()))}
    Ok(CaptureData{linktype:match datalink{1001=>187,1002=>201,2001=>197,_=>0},packets,metadata:json!({"format":"btsnoop","datalink":datalink})})
}

fn parse_netmon(data: &[u8]) -> Result<CaptureData> {
    if data.len() < 128 { return Err(CoreError::Parse("truncated NetMon header".into())); }
    let u16le = |off: usize| u16::from_le_bytes([data[off], data[off + 1]]);
    let u32le = |off: usize| u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
    let u64le = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap());
    let major = data[5];
    let minor = data[4];
    if major != 1 && major != 2 { return Err(CoreError::Parse(format!("unsupported NetMon major version {major}"))); }
    let header_network = u16le(6);
    let start_ns = unix_time_ns(u16le(8), u16le(10), u16le(14), u16le(16), u16le(18), u16le(20), u16le(22));
    let table_off = u32le(24) as usize;
    let table_len = u32le(28) as usize;
    if table_len == 0 || table_len % 4 != 0 || table_off.checked_add(table_len).map(|x| x > data.len()).unwrap_or(true) {
        return Err(CoreError::Parse("invalid NetMon frame table".into()));
    }
    let mut packets = Vec::new();
    let trailer_len = if major == 2 && minor >= 1 { if minor == 1 { 2 } else if minor == 2 { 6 } else { 15 } } else { 0 };
    for i in 0..table_len / 4 {
        let rec_off = u32::from_le_bytes(data[table_off + i * 4..table_off + i * 4 + 4].try_into().unwrap()) as usize;
        let (ts_delta, orig_len, incl_len, hdr_len) = if major == 1 {
            if rec_off + 8 > data.len() { continue; }
            (u32::from_le_bytes(data[rec_off..rec_off + 4].try_into().unwrap()) as u64 * 1_000_000,
             u16::from_le_bytes([data[rec_off + 4], data[rec_off + 5]]) as u32,
             u16::from_le_bytes([data[rec_off + 6], data[rec_off + 7]]) as u32, 8usize)
        } else {
            if rec_off + 16 > data.len() { continue; }
            (u64le(&data[rec_off..rec_off + 8]).saturating_mul(1_000),
             u32::from_le_bytes(data[rec_off + 8..rec_off + 12].try_into().unwrap()),
             u32::from_le_bytes(data[rec_off + 12..rec_off + 16].try_into().unwrap()), 16usize)
        };
        let frame_end = rec_off.checked_add(hdr_len).and_then(|x| x.checked_add(incl_len as usize)).unwrap_or(usize::MAX);
        if frame_end > data.len() { continue; }
        let frame = &data[rec_off + hdr_len..frame_end];
        let mut network = header_network;
        let mut ts_ns = start_ns.saturating_add(ts_delta as i64);
        if trailer_len > 0 && frame_end + trailer_len <= data.len() {
            network = u16::from_le_bytes([data[frame_end], data[frame_end + 1]]);
            if trailer_len >= 15 {
                let filetime = u64le(&data[frame_end + 6..frame_end + 14]);
                if filetime >= 116_444_736_000_000_000 { ts_ns = (filetime - 116_444_736_000_000_000).saturating_mul(100) as i64; }
            }
        }
        let Some(linktype) = netmon_linktype(network) else {
            let mut p = PacketRecord { protocol: "netmon_meta".into(), payload: frame.to_vec(), summary: json!({"netmon_network": network}), ..Default::default() };
            p.packet_no = packets.len() as u64 + 1; p.ts_ns = ts_ns; p.captured_len = incl_len; p.original_len = orig_len; p.linktype = 0; p.raw_frame = frame.to_vec(); packets.push(p); continue;
        };
        let mut p = parse_frame(frame, linktype).unwrap_or_default();
        p.packet_no = packets.len() as u64 + 1;
        p.ts_ns = ts_ns;
        p.captured_len = incl_len;
        p.original_len = orig_len;
        p.linktype = linktype;
        p.raw_frame = frame.to_vec();
        p.summary["netmon"] = json!({"version": format!("{major}.{minor}"), "network": network, "frame_offset": rec_off});
        packets.push(p);
    }
    if packets.is_empty() { return Err(CoreError::Parse("no NetMon packets decoded".into())); }
    Ok(CaptureData { linktype: netmon_linktype(header_network).unwrap_or(0), packets, metadata: json!({"format": "netmon", "version": format!("{major}.{minor}")}) })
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

fn parse_hci_packet(typ:u8, body:&[u8], direction:Option<u32>, adapter:Option<u16>)->PacketRecord{
    let mut summary=json!({"hci_type":typ,"direction":direction});
    if let Some(a)=adapter{summary["adapter"]=json!(a)}
    let mut protocol="bluetooth".to_string();
    let mut payload=body.to_vec();
    match typ{
        1=>{
            summary["hci_kind"]=json!("command");
            if body.len()>=3{
                let op=u16::from_le_bytes([body[0],body[1]]);
                let plen=body[2] as usize;
                summary["command_opcode"]=json!(format!("0x{op:04x}"));
                summary["command_param_len"]=json!(plen);
                payload=body[3..(3+plen).min(body.len())].to_vec();
            }
        }
        4=>{
            summary["hci_kind"]=json!("event");
            if body.len()>=2{
                let event=body[0];let plen=body[1] as usize;
                summary["event_code"]=json!(format!("0x{event:02x}"));
                summary["event_param_len"]=json!(plen);
                payload=body[2..(2+plen).min(body.len())].to_vec();
            }
        }
        2=>{
            summary["hci_kind"]=json!("acl");
            if body.len()>=4{
                let handle_flags=u16::from_le_bytes([body[0],body[1]]);
                let acl_len=u16::from_le_bytes([body[2],body[3]]) as usize;
                let acl=&body[4..(4+acl_len).min(body.len())];
                summary["connection_handle"]=json!(handle_flags&0x0fff);
                summary["pb_flag"]=json!((handle_flags>>12)&3);
                summary["bc_flag"]=json!((handle_flags>>14)&3);
                summary["acl_data_len"]=json!(acl_len);
                payload=acl.to_vec();
                if acl.len()>=4{
                    let l2len=u16::from_le_bytes([acl[0],acl[1]]) as usize;
                    let cid=u16::from_le_bytes([acl[2],acl[3]]);
                    let l2=&acl[4..(4+l2len).min(acl.len())];
                    summary["l2cap_len"]=json!(l2len);
                    summary["l2cap_cid"]=json!(format!("0x{cid:04x}"));
                    payload=l2.to_vec();
                    if cid==0x0004&&!l2.is_empty(){
                        protocol="bluetooth_le".into();
                        let opcode=l2[0];
                        let opname=match opcode{0x01=>"error_response",0x02=>"mtu_request",0x03=>"mtu_response",0x04=>"find_info_request",0x05=>"find_info_response",0x08=>"read_by_type_request",0x09=>"read_by_type_response",0x0a=>"read_request",0x0b=>"read_response",0x12=>"write_request",0x13=>"write_response",0x1b=>"handle_value_notification",0x1d=>"handle_value_indication",0x52=>"write_command",_=>"other"};
                        summary["att_opcode"]=json!(format!("0x{opcode:02x}"));
                        summary["att_opcode_name"]=json!(opname);
                        payload=l2.to_vec();
                        if matches!(opcode,0x1b|0x1d)&&l2.len()>=3{
                            let handle=u16::from_le_bytes([l2[1],l2[2]]);
                            let value=&l2[3..];
                            summary["att_handle"]=json!(format!("0x{handle:04x}"));
                            summary["att_value_len"]=json!(value.len());
                            payload=value.to_vec();
                            if (7..=10).contains(&value.len()){summary["hid_report_candidate"]=json!(true)}
                        }else if opcode==0x0b&&l2.len()>=7{
                            let value=&l2[1..];
                            summary["att_value_len"]=json!(value.len());
                            payload=value.to_vec();
                            if (7..=10).contains(&value.len()){summary["hid_report_candidate"]=json!(true)}
                        }else if matches!(opcode,0x12|0x52)&&l2.len()>=5{
                            let handle=u16::from_le_bytes([l2[1],l2[2]]);
                            let value=&l2[3..];
                            summary["att_handle"]=json!(format!("0x{handle:04x}"));
                            summary["att_value_len"]=json!(value.len());
                            payload=value.to_vec();
                            if (7..=10).contains(&value.len()){summary["hid_report_candidate"]=json!(true)}
                        }
                    }else if matches!(cid,0x0011|0x0013)&&!l2.is_empty(){
                        summary["bthid_channel"]=json!(if cid==0x0011{"control"}else{"interrupt"});
                        if l2[0]&0xf0==0xa0{
                            let report=&l2[1..];
                            summary["bthid_report_type"]=json!(l2[0]&0x0f);
                            summary["hid_report_candidate"]=json!((7..=10).contains(&report.len()));
                            payload=report.to_vec();
                        }
                    }
                }
            }else{summary["error"]=json!("short acl")}
        }
        3=>summary["hci_kind"]=json!("sco"),
        5=>summary["hci_kind"]=json!("iso"),
        _=>summary["hci_kind"]=json!("unknown"),
    }
    PacketRecord{protocol,payload,summary,..Default::default()}
}


fn le_u16_at(data:&[u8],pos:usize)->Option<u16>{
    data.get(pos..pos+2).map(|x|u16::from_le_bytes([x[0],x[1]]))
}

fn zbee_addr(data:&[u8],pos:usize,mode:u8)->Option<(String,usize)>{
    match mode{
        2=>le_u16_at(data,pos).map(|v|(format!("0x{v:04x}"),2)),
        3=>data.get(pos..pos+8).map(|x|(x.iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join(":"),8)),
        _=>Some(("".into(),0)),
    }
}

fn ieee802154_crc16(data:&[u8])->u16{
    let mut crc=0u16;
    for &byte in data{
        let mut ch=byte;
        for _ in 0..8{
            if ((crc&1)!=0)^((ch&1)!=0){crc=(crc>>1)^0x8408}else{crc>>=1}
            ch>>=1;
        }
    }
    crc
}

fn zcl_fixed_type_len(typ:u8)->Option<usize>{
    match typ{
        0x08|0x10|0x18|0x20|0x28|0x30|0x38|0xe8|0xf0=>Some(1),
        0x09|0x19|0x21|0x29|0x31|0x39|0xe9|0xf1=>Some(2),
        0x0a|0x1a|0x22|0x2a|0x32|0x3a=>Some(3),
        0x0b|0x1b|0x23|0x2b|0x33|0x3b|0xea=>Some(4),
        0x0c|0x1c|0x24|0x2c|0x34|0x3c=>Some(5),
        0x0d|0x1d|0x25|0x2d|0x35|0x3d=>Some(6),
        0x0e|0x1e|0x26|0x2e|0x36|0x3e|0xeb=>Some(7),
        0x0f|0x1f|0x27|0x2f|0x37|0x3f=>Some(8),
        _=>None,
    }
}

fn zcl_value_len(data:&[u8],pos:usize,typ:u8)->Option<usize>{
    if let Some(n)=zcl_fixed_type_len(typ){return data.get(pos..pos+n).map(|_|n)}
    match typ{
        0x41|0x42|0x43|0x44=>{let n=*data.get(pos)?as usize;data.get(pos+1..pos+1+n).map(|_|1+n)}
        0x4a|0x4b=>{let n=le_u16_at(data,pos)?as usize;data.get(pos+2..pos+2+n).map(|_|2+n)}
        _=>None,
    }
}

pub fn parse_zcl_report_records(data:&[u8])->Vec<serde_json::Value>{
    let mut out=Vec::new();let mut pos=0usize;
    while pos+3<=data.len()&&out.len()<12{
        let attr=le_u16_at(data,pos).unwrap_or(0);let typ=data[pos+2];pos+=3;
        let Some(vlen)=zcl_value_len(data,pos,typ)else{break};
        let value=&data[pos..pos+vlen];
        out.push(json!({"attribute":format!("0x{attr:04x}"),"attribute_num":attr,"type":format!("0x{typ:02x}"),"type_num":typ,"value_hex":hex_encode_ascii(value),"value_preview":String::from_utf8_lossy(value).chars().take(80).collect::<String>()}));
        pos+=vlen;
    }
    out
}

fn parse_zigbee_frame(frame:&[u8],has_fcs:bool)->Result<PacketRecord>{
    let mut fcs_note=serde_json::Value::Null;
    let mut work=frame;
    if has_fcs&&frame.len()>=4{
        let body=&frame[..frame.len()-2];
        let expected=ieee802154_crc16(body);
        let actual=le_u16_at(frame,frame.len()-2).unwrap_or(0);
        fcs_note=json!({"present":true,"valid":expected==actual,"expected":format!("0x{expected:04x}"),"actual":format!("0x{actual:04x}")});
        work=body;
    }
    if work.len()<3{return Ok(PacketRecord{protocol:"ieee802154".into(),payload:work.to_vec(),summary:json!({"error":"short 802.15.4 frame"}),..Default::default()})}
    let fcf=u16::from_le_bytes([work[0],work[1]]);
    let frame_type=(fcf&7)as u8;let mac_security=fcf&0x0008!=0;let pan_compression=fcf&0x0040!=0;
    let dst_mode=((fcf>>10)&3)as u8;let version=((fcf>>12)&3)as u8;let src_mode=((fcf>>14)&3)as u8;
    let mac_seq=work[2];let mut pos=3usize;
    let mut dst_pan=None;let mut src_pan=None;let mut dst_addr=None;let mut src_addr=None;
    if dst_mode!=0{
        if let Some(pan)=le_u16_at(work,pos){dst_pan=Some(pan);pos+=2}
        if let Some((addr,used))=zbee_addr(work,pos,dst_mode){if !addr.is_empty(){dst_addr=Some(addr)}pos+=used}
    }
    if src_mode!=0{
        if pan_compression{src_pan=dst_pan}else if let Some(pan)=le_u16_at(work,pos){src_pan=Some(pan);pos+=2}
        if let Some((addr,used))=zbee_addr(work,pos,src_mode){if !addr.is_empty(){src_addr=Some(addr)}pos+=used}
    }
    if pos>work.len(){return Ok(PacketRecord{protocol:"ieee802154".into(),payload:work.to_vec(),summary:json!({"error":"truncated 802.15.4 addressing","fcf":format!("0x{fcf:04x}")}),..Default::default()})}
    if mac_security{
        // IEEE 802.15.4 auxiliary security header: control, frame counter, optional key identifier.
        if work.len()<pos+5{return Ok(PacketRecord{protocol:"ieee802154".into(),payload:Vec::new(),summary:json!({"error":"truncated mac security header","mac_seq":mac_seq}),..Default::default()})}
        let sc=work[pos];pos+=5;
        let key_mode=(sc>>3)&3;
        if key_mode==2{pos+=5}else if key_mode==3{pos+=9}
    }
    let mac_payload=work.get(pos..).unwrap_or(&[]);
    let mut summary=json!({
        "fcf":format!("0x{fcf:04x}"),"frame_type":frame_type,"frame_type_name":match frame_type{0=>"beacon",1=>"data",2=>"ack",3=>"mac_command",5=>"multipurpose",_=>"reserved"},
        "mac_seq":mac_seq,"dst_pan":dst_pan.map(|x|format!("0x{x:04x}")),"src_pan":src_pan.map(|x|format!("0x{x:04x}")),"dst_addr":dst_addr,"src_addr":src_addr,"pan_compression":pan_compression,"frame_version":version,"mac_security":mac_security,"mac_payload_offset":pos
    });
    if !fcs_note.is_null(){summary["fcs"]=fcs_note}
    let mut payload=mac_payload.to_vec();
    let mut protocol="ieee802154".to_string();
    // Zigbee NWK header. Extended source/destination and source-route fields precede security/payload.
    if frame_type==1&&mac_payload.len()>=8{
        let nfcf=le_u16_at(mac_payload,0).unwrap_or(0);
        let nframe_type=(nfcf&3)as u8;let proto_version=((nfcf>>2)&0xf)as u8;
        if (2..=3).contains(&proto_version){
            let ndst=le_u16_at(mac_payload,2).unwrap_or(0);let nsrc=le_u16_at(mac_payload,4).unwrap_or(0);
            let radius=mac_payload[6];let nseq=mac_payload[7];let mut npos=8usize;
            let discover=((nfcf>>6)&3)as u8;let multicast=nfcf&0x0100!=0;let security=nfcf&0x0200!=0;let source_route=nfcf&0x0400!=0;
            let ext_dst=nfcf&0x0800!=0;let ext_src=nfcf&0x1000!=0;
            if ext_dst&&mac_payload.len()>=npos+8{summary["nwk_ext_dst"]=json!(mac_payload[npos..npos+8].iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join(":"));npos+=8}
            if ext_src&&mac_payload.len()>=npos+8{summary["nwk_ext_src"]=json!(mac_payload[npos..npos+8].iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join(":"));npos+=8}
            if source_route&&mac_payload.len()>=npos+2{
                let relay_count=mac_payload[npos]as usize;summary["nwk_relay_count"]=json!(relay_count);npos+=2+relay_count.saturating_mul(2);
            }
            summary["nwk"]=json!({"fcf":format!("0x{nfcf:04x}"),"frame_type":nframe_type,"protocol_version":proto_version,"dst":format!("0x{ndst:04x}"),"dst_num":ndst,"src":format!("0x{nsrc:04x}"),"src_num":nsrc,"radius":radius,"seq":nseq,"discover_route":discover,"multicast":multicast,"security":security,"source_route":source_route});
            let mut encrypted=false;
            if security&&mac_payload.len()>=npos+5{
                let aux_offset=npos;
                let sc=mac_payload[npos];let sec_level=sc&7;let key_mode=(sc>>3)&3;let ext_nonce=sc&0x20!=0;
                let fc32=u32::from_le_bytes([mac_payload[npos+1],mac_payload[npos+2],mac_payload[npos+3],mac_payload[npos+4]]);
                npos+=5;
                let mut ext_src=None;
                if ext_nonce&&mac_payload.len()>=npos+8{ext_src=Some(hex_encode_ascii(&mac_payload[npos..npos+8]));npos+=8}
                let mut key_seq=None;
                if key_mode==1&&mac_payload.len()>=npos+1{key_seq=Some(mac_payload[npos]);summary["nwk_key_sequence"]=json!(key_seq);npos+=1}
                summary["nwk_security"]=json!({"control":format!("0x{sc:02x}"),"control_num":sc,"security_level":sec_level,"key_id_mode":key_mode,"extended_nonce":ext_nonce,"extended_source_hex":ext_src,"frame_counter":fc32,"key_sequence":key_seq,"aux_offset":aux_offset,"ciphertext_offset":npos,"nwk_frame_len":mac_payload.len()});
                encrypted=true;
            }
            if npos<=mac_payload.len(){
                let npayload=&mac_payload[npos..];
                payload=npayload.to_vec();
                protocol="zigbee".into();
                summary["nwk_payload_len"]=json!(npayload.len());
                summary["nwk_encrypted"]=json!(encrypted);
                if !encrypted&&nframe_type==1&&!npayload.is_empty(){summary["nwk_command"]=json!({"command":format!("0x{:02x}",npayload[0]),"command_num":npayload[0]});}
                if !encrypted&&nframe_type==0&&npayload.len()>=7{
                    // Zigbee APS data header for normal unicast delivery.
                    let afc=npayload[0];let aps_frame_type=afc&3;let delivery=(afc>>2)&3;let aps_security=afc&0x20!=0;
                    if aps_frame_type==0&&(delivery==0||delivery==2)&&!aps_security{
                        let dst_ep=npayload[1];let cluster=le_u16_at(npayload,2).unwrap_or(0);let profile=le_u16_at(npayload,4).unwrap_or(0);let src_ep=npayload[6];let counter=npayload.get(7).copied().unwrap_or(0);
                        let zpos=8.min(npayload.len());
                        payload=npayload[zpos..].to_vec();
                        summary["aps"]=json!({"control":format!("0x{afc:02x}"),"delivery_mode":delivery,"dst_endpoint":dst_ep,"src_endpoint":src_ep,"cluster":format!("0x{cluster:04x}"),"cluster_num":cluster,"profile":format!("0x{profile:04x}"),"profile_num":profile,"counter":counter});
                        if payload.len()>=3{
                            let zfc=payload[0];let mut zp=1usize;let mut manufacturer=None;
                            if zfc&0x04!=0&&payload.len()>=zp+2{manufacturer=Some(le_u16_at(&payload,zp).unwrap_or(0));zp+=2}
                            if payload.len()>=zp+2{
                                let tsn=payload[zp];let cmd=payload[zp+1];zp+=2;
                                let zpayload=&payload[zp.min(payload.len())..];
                                let reports=if cmd==0x0a{parse_zcl_report_records(zpayload)}else{Vec::new()};
                                summary["zcl"]=json!({"control":format!("0x{zfc:02x}"),"frame_type":zfc&3,"manufacturer_specific":zfc&4!=0,"manufacturer_code":manufacturer.map(|x|format!("0x{x:04x}")),"manufacturer_code_num":manufacturer,"direction_server_to_client":zfc&8!=0,"tsn":tsn,"command":format!("0x{cmd:02x}"),"command_num":cmd,"reports":reports});
                                payload=zpayload.to_vec();
                                protocol="zigbee_zcl".into();
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(PacketRecord{
        protocol,payload,
        src:summary["nwk"]["src"].as_str().map(str::to_string).or_else(||summary["src_addr"].as_str().map(str::to_string)),
        dst:summary["nwk"]["dst"].as_str().map(str::to_string).or_else(||summary["dst_addr"].as_str().map(str::to_string)),
        sport:summary["aps"]["src_endpoint"].as_u64().map(|x|x as u16),dport:summary["aps"]["dst_endpoint"].as_u64().map(|x|x as u16),
        summary,..Default::default()
    })
}

pub fn parse_frame(frame: &[u8], linktype: u32) -> Result<PacketRecord> {
    if linktype==195{return parse_zigbee_frame(frame,true)}
    if linktype==215{
        // NONASK_PHY carries preamble(4)+SFD(1)+PHR(usually 1) before the MAC frame.
        for skip in [6usize,7]{
            if frame.len()>skip+8{
                let mut rec=parse_zigbee_frame(&frame[skip..],true)?;
                if rec.protocol!="ieee802154"||rec.summary["error"].is_null(){
                    rec.summary["phy_header_len"]=json!(skip);rec.summary["wpan_offset"]=json!(skip);
                    return Ok(rec)
                }
            }
        }
        return parse_zigbee_frame(frame,true)
    }
    if linktype==230{return parse_zigbee_frame(frame,false)}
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
    if linktype==201{
        // LINKTYPE_BLUETOOTH_HCI_H4_WITH_PHDR: BE direction word + HCI packet indicator + HCI packet
        if frame.len()<5{return Ok(PacketRecord{protocol:"bluetooth".into(),payload:frame.to_vec(),summary:json!({"error":"short bt hci h4 phdr"}),..Default::default()})}
        return Ok(parse_hci_packet(frame[4], &frame[5..], Some(frame[0..4].iter().fold(0u32,|a,b|(a<<8)|(*b as u32))&1), None));
    }
    if linktype==187{
        if frame.is_empty(){return Ok(PacketRecord{protocol:"bluetooth".into(),payload:Vec::new(),summary:json!({"error":"empty bt hci h4"}),..Default::default()})}
        return Ok(parse_hci_packet(frame[0], &frame[1..], None, None));
    }
    if linktype==197{
        if frame.len()<4{return Ok(PacketRecord{protocol:"bluetooth".into(),payload:frame.to_vec(),summary:json!({"error":"short bt linux monitor"}),..Default::default()})}
        let adapter=u16::from_be_bytes([frame[0],frame[1]]);let opcode=u16::from_be_bytes([frame[2],frame[3]]);
        let (typ,dir)=match opcode{2=>(1,Some(1)),3=>(4,Some(0)),4=>(2,Some(1)),5=>(2,Some(0)),6=>(3,Some(1)),7=>(3,Some(0)),_=>(0,None)};
        if typ==0{return Ok(PacketRecord{protocol:"bluetooth_monitor".into(),payload:frame[4..].to_vec(),summary:json!({"adapter":adapter,"monitor_opcode":opcode}),..Default::default()})}
        return Ok(parse_hci_packet(typ,&frame[4..],dir,Some(adapter)));
    }
    if linktype==251||linktype==256{
        // BLE link-layer packet: access address + PDU + CRC. The PHDR variant carries metadata before the same body.
        let off=if linktype==256&&frame.len()>10{10}else{0};
        if frame.len()<off+9{return Ok(PacketRecord{protocol:"bluetooth_le".into(),payload:frame.to_vec(),summary:json!({"error":"short ble link layer"}),..Default::default()})}
        let aa=u32::from_le_bytes([frame[off],frame[off+1],frame[off+2],frame[off+3]]);
        let hdr=u16::from_le_bytes([frame[off+4],frame[off+5]]);
        let plen=(hdr&0x3f) as usize;
        let end=(off+6+plen).min(frame.len().saturating_sub(3));
        return Ok(PacketRecord{protocol:"bluetooth_le".into(),payload:frame[off+6..end].to_vec(),raw_frame:frame.to_vec(),summary:json!({"access_address":format!("0x{aa:08x}"),"pdu_header":format!("0x{hdr:04x}"),"pdu_type":hdr&0xf,"llid":(hdr>>6)&3,"pdu_len":plen}),..Default::default()})
    }
    if linktype==249{
        if frame.len()>=27{
            let header_len=u16::from_le_bytes([frame[0],frame[1]]) as usize;
            let bus=u16::from_le_bytes([frame[17],frame[18]]);let device=u16::from_le_bytes([frame[19],frame[20]]);
            let endpoint=frame.get(21).copied().unwrap_or(0);let transfer=frame.get(22).copied().unwrap_or(0);let data_len=u32::from_le_bytes([frame[23],frame[24],frame[25],frame[26]]) as usize;
            let start=header_len.max(27).min(frame.len());
            return Ok(PacketRecord{protocol:"usb".into(),payload:frame[start..].to_vec(),summary:json!({"usbpcap_bus":bus,"usbpcap_device":device,"usbpcap_endpoint":endpoint,"usbpcap_transfer":transfer,"usbpcap_data_len":data_len,"usbpcap_header_len":header_len}),..Default::default()})
        }
        return Ok(PacketRecord{protocol:"usb".into(),payload:Vec::new(),summary:json!({"error":"short usbpcap frame"}),..Default::default()})
    }
    if linktype==189||linktype==220{
        let header_len=if linktype==220{64}else{48};
        if frame.len()>=48{
            let xfer_type=frame[9];let epnum=frame[10];let devnum=frame[11];let busnum=u16::from_le_bytes([frame[12],frame[13]]);let data_len=u32::from_le_bytes([frame[36],frame[37],frame[38],frame[39]]);
            let start=header_len.min(frame.len());
            return Ok(PacketRecord{protocol:"usb".into(),payload:frame[start..].to_vec(),summary:json!({"usb_transfer_type":xfer_type,"usb_endpoint":epnum,"usb_device":devnum,"usb_bus":busnum,"usb_data_len":data_len,"usbmon_header_len":header_len}),..Default::default()})
        }
        return Ok(PacketRecord{protocol:"usb".into(),payload:Vec::new(),summary:json!({"error":"short usbmon frame"}),..Default::default()})
    }
    if linktype==227{
        // LINKTYPE_CAN_SOCKETCAN. Classical/FD frames use an 8-byte pseudo-header;
        // XL uses a different header distinguished by the high bit in octet 5.
        if frame.len()<8{return Ok(PacketRecord{protocol:"can".into(),payload:frame.to_vec(),summary:json!({"error":"short socketcan frame"}),..Default::default()})}
        if frame[4]&0x80!=0{
            let payload_len=if frame.len()>=8{u16::from_be_bytes([frame[6],frame[7]]) as usize}else{0};
            let payload_end=(12+payload_len).min(frame.len());
            return Ok(PacketRecord{protocol:"canxl".into(),payload:frame.get(12..payload_end).unwrap_or(&[]).to_vec(),summary:json!({"can_xl":true,"payload_len":payload_len,"sdu_type":frame[5]}),..Default::default()})
        }
        let id_flags=u32::from_be_bytes([frame[0],frame[1],frame[2],frame[3]]);
        let can_id=id_flags&0x1fffffff;
        let payload_len=frame[4] as usize;
        let fd_flags=frame[5];
        let payload_end=(8+payload_len).min(frame.len());
        let fd=frame.len()>=72||fd_flags&0x04!=0||payload_len>8;
        return Ok(PacketRecord{protocol:if fd{"canfd"}else{"can"}.into(),payload:frame.get(8..payload_end).unwrap_or(&[]).to_vec(),summary:json!({
            "can_id":format!("0x{can_id:x}"),"can_id_num":can_id,"extended_can_id":id_flags&0x80000000!=0,"remote_frame":id_flags&0x40000000!=0,"error_frame":id_flags&0x20000000!=0,"payload_len":payload_len,"fd":fd,"fd_flags":fd_flags,"len8_dlc":frame[7]
        }),..Default::default()})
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
        if ethertype == 0x809a {
            let mut rec=parse_zigbee_frame(&cur[pos..],true)?;
            rec.summary["ethertype"]=json!(ethertype);rec.summary["wpan_offset"]=json!(pos);
            return Ok(rec)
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
            let tcp_ack=u32::from_be_bytes(data[8..12].try_into().unwrap());
            let off = ((data[12] >> 4) as usize) * 4;
            p.tcp_flags = Some(data[13]);
            p.payload = if data.len() > off { data[off..].to_vec() } else { Vec::new() };
            p.summary = json!({"transport":"tcp","payload_len":p.payload.len(),"flags":p.tcp_flags,"tcp_ack":tcp_ack});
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

#[cfg(test)]
mod tests{
    use super::*;

    fn ble_hci(report:&[u8])->Vec<u8>{
        let mut att=vec![0x1b,0x2c,0x00];att.extend_from_slice(report);
        let mut l2=Vec::new();l2.extend_from_slice(&(att.len() as u16).to_le_bytes());l2.extend_from_slice(&4u16.to_le_bytes());l2.extend_from_slice(&att);
        let mut acl=Vec::new();acl.extend_from_slice(&0x2029u16.to_le_bytes());acl.extend_from_slice(&(l2.len() as u16).to_le_bytes());acl.extend_from_slice(&l2);
        let mut out=0u32.to_be_bytes().to_vec();out.push(2);out.extend_from_slice(&acl);out
    }

    #[test]
    fn parses_ble_hid_notification(){
        let report=[0,0,9,0,0,0,0,0];
        let p=parse_frame(&ble_hci(&report),201).unwrap();
        assert_eq!(p.protocol,"bluetooth_le");
        assert_eq!(p.summary["att_opcode_name"],"handle_value_notification");
        assert_eq!(p.summary["hid_report_candidate"],true);
        assert_eq!(p.payload,report);
    }

    #[test]
    fn parses_btsnoop_h4(){
        let body=ble_hci(&[0,0,9,0,0,0,0,0])[4..].to_vec();
        let mut file=b"btsnoop\0".to_vec();file.extend_from_slice(&1u32.to_be_bytes());file.extend_from_slice(&1002u32.to_be_bytes());
        file.extend_from_slice(&(body.len() as u32).to_be_bytes());file.extend_from_slice(&(body.len() as u32).to_be_bytes());
        file.extend_from_slice(&1u32.to_be_bytes());file.extend_from_slice(&0u32.to_be_bytes());file.extend_from_slice(&0x00dcddb30f2f8000i64.to_be_bytes());file.extend_from_slice(&body);
        let cap=parse_btsnoop(&file).unwrap();
        assert_eq!(cap.packets.len(),1);assert_eq!(cap.packets[0].protocol,"bluetooth_le");assert_eq!(cap.packets[0].payload.len(),8);
    }

    #[test]
    fn parses_netmon_v21(){
        let payload=b"flag{netmon_test}";
        let udp_len=(8+payload.len()) as u16;let ip_len=20+udp_len;
        let mut frame=vec![0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x11,0x22,0x33,0x44,0x55,0x66,0x08,0x00];
        frame.extend_from_slice(&[0x45,0]);frame.extend_from_slice(&ip_len.to_be_bytes());frame.extend_from_slice(&[0x12,0x34,0x40,0,0x40,17,0,0,10,0,0,1,10,0,0,2]);
        frame.extend_from_slice(&1234u16.to_be_bytes());frame.extend_from_slice(&53u16.to_be_bytes());frame.extend_from_slice(&udp_len.to_be_bytes());frame.extend_from_slice(&0u16.to_be_bytes());frame.extend_from_slice(payload);
        let mut f=Vec::new();f.extend_from_slice(b"GMBU");f.extend_from_slice(&[1,2]);f.extend_from_slice(&1u16.to_le_bytes());f.extend_from_slice(&2026u16.to_le_bytes());f.extend_from_slice(&12u16.to_le_bytes());f.extend_from_slice(&5u16.to_le_bytes());f.extend_from_slice(&18u16.to_le_bytes());f.extend_from_slice(&12u16.to_le_bytes());f.extend_from_slice(&0u16.to_le_bytes());f.extend_from_slice(&0u16.to_le_bytes());f.extend_from_slice(&0u16.to_le_bytes());
        let rec_len=16+frame.len()+2;let table_off=128+rec_len;
        f.extend_from_slice(&(table_off as u32).to_le_bytes());f.extend_from_slice(&4u32.to_le_bytes());f.extend_from_slice(&[0;40]);f.resize(128,0);
        f.extend_from_slice(&0u64.to_le_bytes());f.extend_from_slice(&(frame.len() as u32).to_le_bytes());f.extend_from_slice(&(frame.len() as u32).to_le_bytes());f.extend_from_slice(&frame);f.extend_from_slice(&1u16.to_le_bytes());f.extend_from_slice(&128u32.to_le_bytes());
        let cap=parse_netmon(&f).unwrap();
        assert_eq!(cap.packets.len(),1);assert_eq!(cap.packets[0].protocol,"udp");assert_eq!(cap.packets[0].payload,payload);
    }

#[test]
fn parses_socketcan_classical_frame(){
    let frame=[0x00,0x00,0x01,0x23,4,0,0,0,b'f',b'l',b'a',b'g',0,0,0,0];
    let p=parse_frame(&frame,227).unwrap();
    assert_eq!(p.protocol,"can");
    assert_eq!(p.summary["can_id_num"],0x123);
    assert_eq!(p.payload,b"flag");
}


#[test]
fn parses_candump_log(){
    let text=b"(1700000000.000001) can0 123#666c6167\n(1700000000.000002) can0 123#7b6f6b7d\n";
    let cap=parse_candump(text).unwrap();
    assert_eq!(cap.linktype,227);
    assert_eq!(cap.packets.len(),2);
    assert_eq!(cap.packets[0].payload,b"flag");
    assert_eq!(cap.packets[0].summary["can_id_num"],0x123);
    let cap=parse_candump(b"can0  7E8   [4]  66 6C 61 67\ncan0  7E8   [4]  7B 6F 6B 7D\n").unwrap();
    assert_eq!(cap.packets.len(),2);
    assert_eq!(cap.packets[0].payload,b"flag");
    let cap=parse_candump(b"can0  123   [11]  66 6C 61 67 7B 66 64 5F 6F 6B 7D\n").unwrap();
    assert_eq!(cap.packets.len(),1);
    assert_eq!(cap.packets[0].payload,b"flag{fd_ok}");
    assert_eq!(cap.packets[0].summary["fd"],true);
}

}
