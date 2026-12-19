use ls_core::{AnalyzerGroup,AnalyzerMeta,ModuleResult,Result};
use ls_db::SessionDb;
use serde_json::json;
use crate::{result,PcapAnalyzer};

pub struct ZigbeeAnalyzer;

fn printable_ratio(data:&[u8])->f64{
    if data.is_empty(){return 0.0}
    data.iter().filter(|b|b.is_ascii_graphic()||**b==b'\r'||**b==b'\n'||**b==b'\t').count() as f64/data.len() as f64
}

fn interesting(data:&[u8])->bool{
    if data.len()<4{return false}
    data.starts_with(b"PK\x03\x04")||data.starts_with(b"\x89PNG")||data.starts_with(b"\xff\xd8\xff")||data.starts_with(b"BM")||data.starts_with(b"7z\xbc\xaf")||data.starts_with(b"Rar!")||data.starts_with(b"%PDF")||data.starts_with(b"MZ")||printable_ratio(data)>0.30
}

fn pack_bits(bits:&[u8],msb_first:bool)->Vec<u8>{
    let mut out=vec![0u8;(bits.len()+7)/8];
    for (i,bit) in bits.iter().enumerate(){
        if *bit&1==0{continue}
        let shift=if msb_first{7-(i%8)}else{i%8};
        out[i/8]|=1<<shift;
    }
    out
}

fn hex_decode_lossy(s:&str)->Vec<u8>{
    hex::decode(s).unwrap_or_default()
}


#[derive(Clone,Debug)]
struct SecureHeader{
    aux_offset:usize,
    ciphertext_offset:usize,
    control:u8,
    key_id:u8,
    counter_le:[u8;4],
    source64:Option<[u8;8]>,
}

fn bytes_from_hex(s:&str)->Vec<u8>{
    let clean:String=s.chars().filter(|c|c.is_ascii_hexdigit()).collect();
    if clean.len()%2!=0{return Vec::new()}
    hex::decode(clean).unwrap_or_default()
}

fn colon_hex_bytes(s:&str)->Vec<u8>{
    bytes_from_hex(&s.replace(':',""))
}

fn extract_nwk_frame(raw:&[u8],linktype:u32,summary:&serde_json::Value)->Option<Vec<u8>>{
    if raw.is_empty(){return None}
    let wpan_off=summary["wpan_offset"].as_u64().unwrap_or(0) as usize;
    if wpan_off>=raw.len(){return None}
    let mut wpan=&raw[wpan_off..];
    let has_fcs=linktype==195||linktype==215||summary["ethertype"].as_u64().is_some();
    if has_fcs&&wpan.len()>=4{wpan=&wpan[..wpan.len()-2]}
    let mac_payload_off=summary["mac_payload_offset"].as_u64()? as usize;
    if mac_payload_off>=wpan.len(){return None}
    Some(wpan[mac_payload_off..].to_vec())
}


fn plaintext_nwk_payload(frame:&[u8])->Option<Vec<u8>>{
    if frame.len()<8{return None}
    let nfcf=u16::from_le_bytes([frame[0],frame[1]]);
    if nfcf&0x0200!=0{return None}
    let mut pos=8usize;
    if nfcf&0x0800!=0{pos+=8}
    if nfcf&0x1000!=0{pos+=8}
    if nfcf&0x0400!=0{
        let relay_count=*frame.get(pos)?as usize;
        pos+=2+relay_count.saturating_mul(2);
    }
    if pos>frame.len(){return None}
    Some(frame[pos..].to_vec())
}

fn key_material(base:&[u8;16],key_id:u8)->[u8;16]{
    match key_id{
        2=>ls_crypto::zigbee_key_hash(base,0x00),
        3=>ls_crypto::zigbee_key_hash(base,0x02),
        _=>*base,
    }
}

fn plausible_unauthenticated_zigbee_plaintext(plain:&[u8],nwk_layer:bool)->bool{
    if plain.is_empty(){return false}
    if printable_ratio(plain)>0.70{return true}
    if nwk_layer{
        return (1..=0x0d).contains(&plain[0])||(plain.len()>=8&&(plain[0]&3)<=2);
    }
    (plain[0]&3)<=2
}

fn decrypt_secure_frame(frame:&[u8],sec:&SecureHeader,base_key:&[u8;16],source64:&[u8;8],nwk_layer:bool)->Option<(Vec<u8>,u8)>{
    if sec.ciphertext_offset>frame.len()||sec.aux_offset>=sec.ciphertext_offset{return None}
    let key=key_material(base_key,sec.key_id);
    for (level,mic_len) in [(5u8,4usize),(6,8),(7,16)]{
        let control=(sec.control&!7)|level;
        let mut nonce=[0u8;13];
        nonce[..8].copy_from_slice(source64);
        nonce[8..12].copy_from_slice(&sec.counter_le);
        nonce[12]=control;
        let mut aad=frame[..sec.ciphertext_offset].to_vec();
        if sec.aux_offset>=aad.len(){continue}
        aad[sec.aux_offset]=control;
        let ciphertext=&frame[sec.ciphertext_offset..];
        if ciphertext.len()<mic_len{continue}
        if let Some(plain)=ls_crypto::zigbee_ccm_decrypt(&key,&nonce,&aad,ciphertext,mic_len){
            if mic_len!=0||plausible_unauthenticated_zigbee_plaintext(&plain,nwk_layer){
                return Some((plain,level))
            }
        }
    }
    None
}

fn decrypt_secure_frame_encryption_only(frame:&[u8],sec:&SecureHeader,base_key:&[u8;16],source64:&[u8;8])->Option<Vec<u8>>{
    if sec.ciphertext_offset>frame.len()||sec.aux_offset>=sec.ciphertext_offset{return None}
    let key=key_material(base_key,sec.key_id);
    let control=(sec.control&!7)|4;
    let mut nonce=[0u8;13];
    nonce[..8].copy_from_slice(source64);
    nonce[8..12].copy_from_slice(&sec.counter_le);
    nonce[12]=control;
    let mut aad=frame[..sec.ciphertext_offset].to_vec();
    if sec.aux_offset>=aad.len(){return None}
    aad[sec.aux_offset]=control;
    ls_crypto::zigbee_ccm_decrypt(&key,&nonce,&aad,&frame[sec.ciphertext_offset..],0)
}

fn zigbee_plaintext_structure_score(plain:&[u8])->i32{
    if plain.is_empty()||plain.len()>512{return 0}
    let mut score=0i32;
    let has_file_magic=plain.starts_with(b"PK\x03\x04")||plain.starts_with(b"\x89PNG\r\n\x1a\n")||plain.starts_with(b"\xff\xd8\xff")||plain.starts_with(b"GIF8")||plain.starts_with(b"%PDF-")||plain.starts_with(b"7z\xbc\xaf\x27\x1c")||plain.starts_with(b"Rar!\x1a\x07")||plain.starts_with(b"\x1f\x8b\x08");
    if has_file_magic{score+=10}
    if plain.len()>=16&&printable_ratio(plain)>0.80&&plain.iter().any(|b|b.is_ascii_alphabetic()){score+=10}
    if plain.windows(12).any(|w|w.iter().all(|b|b.is_ascii_graphic()||*b==b' ')){score+=3}
    // A syntactically valid ZCL Report Attributes frame is strong evidence for
    // legacy ENC-only traffic, where no MIC exists. Require the reserved ZCL
    // control bits to be clear and the report records themselves to parse.
    if let Some(info)=aps_frame_info(plain){
        if info.frame_type==0&&info.payload_offset<plain.len(){
            let app=&plain[info.payload_offset..];
            if app.len()>=3{
                let zfc=app[0];let cmd=app[2];
                if zfc&0xe0==0{score+=1}
                if cmd==0x0a&&!ls_pcap::parse_zcl_report_records(&app[3..]).is_empty(){score+=8}
                if app.len()>=16&&printable_ratio(app)>0.75&&app.iter().any(|b|b.is_ascii_alphabetic()){score+=5}
            }
        }
    }
    score
}

fn parse_secure_header(frame:&[u8],aux_offset:usize)->Option<SecureHeader>{
    if frame.len()<aux_offset+5{return None}
    let control=frame[aux_offset];
    let key_id=(control>>3)&3;
    let mut pos=aux_offset+1;
    let counter_le:[u8;4]=frame.get(pos..pos+4)?.try_into().ok()?;pos+=4;
    let source64=if control&0x20!=0{
        let arr:[u8;8]=frame.get(pos..pos+8)?.try_into().ok()?;pos+=8;Some(arr)
    }else{None};
    if key_id==1{pos+=1}
    if pos>frame.len(){return None}
    Some(SecureHeader{aux_offset,ciphertext_offset:pos,control,key_id,counter_le,source64})
}

fn aps_security_header(plain:&[u8])->Option<SecureHeader>{
    if plain.len()<3{return None}
    let fcf=plain[0];
    if fcf&0x20==0{return None}
    let frame_type=fcf&3;
    if frame_type==3{return None}
    let delivery=(fcf>>2)&3;
    let mut pos=1usize;
    if frame_type==0{
        if delivery==0||delivery==2{pos+=1}
        if delivery==3{pos+=2}
        pos+=5; // cluster16 + profile16 + source endpoint
    }
    // Command frames have no endpoint addressing. Ack variants are uncommon in
    // key-transport captures; treating them like commands is the least harmful fallback.
    if plain.len()<=pos{return None}
    pos+=1; // APS counter
    if fcf&0x80!=0{
        if plain.len()<=pos{return None}
        let ext=plain[pos];pos+=1;
        if ext&3!=0{pos+=1}
    }
    parse_secure_header(plain,pos)
}

#[derive(Clone,Debug)]
struct ApsFrameInfo{
    frame_type:u8,
    cluster:u16,
    payload_offset:usize,
    security:bool,
}

fn aps_frame_info(plain:&[u8])->Option<ApsFrameInfo>{
    if plain.len()<2{return None}
    let fcf=plain[0];let frame_type=fcf&3;
    if frame_type==3{return None}
    let delivery=(fcf>>2)&3;
    let mut pos=1usize;
    let mut cluster=0u16;
    if frame_type==0{
        if delivery==0||delivery==2{pos+=1}
        if delivery==3{pos+=2}
        if plain.len()<pos+5{return None}
        cluster=u16::from_le_bytes([plain[pos],plain[pos+1]]);pos+=2;
        pos+=2; // profile
        pos+=1; // source endpoint
    }else if frame_type==2&&(delivery==0||delivery==2){
        // Endpoint-addressed ACK; command ACKs skip these fields. Security is
        // uncommon enough here that the fallback is acceptable for recovery.
        pos+=1;
        if plain.len()>=pos+5{
            cluster=u16::from_le_bytes([plain[pos],plain[pos+1]]);pos+=2;
            pos+=2;pos+=1;
        }
    }
    if plain.len()<=pos{return None}
    pos+=1; // APS counter
    if fcf&0x80!=0{
        if plain.len()<=pos{return None}
        let ext=plain[pos];pos+=1;
        if ext&3!=0{pos+=1}
    }
    if pos>plain.len(){return None}
    Some(ApsFrameInfo{frame_type,cluster,payload_offset:pos,security:fcf&0x20!=0})
}

fn zcl_string_logical_value(value:&[u8],typ:u8)->Vec<u8>{
    // ZCL character/octet strings carry a leading length byte. Attribute-report
    // concatenation is a logical-value recovery feature, so strip that framing byte.
    if matches!(typ,0x41|0x42|0x43|0x44)&&value.len()>=2&&(value[0] as usize)<=value.len()-1{
        return value[1..].to_vec()
    }
    value.to_vec()
}

fn looks_keyish_window(win:&[u8],context:&[u8],context_offset:usize)->bool{
    if win.len()!=16{return false}
    let printable=win.iter().filter(|b|b.is_ascii_graphic()).count();
    if printable<13{return false}
    let text=String::from_utf8_lossy(context).to_ascii_lowercase();
    let before_ok=context_offset==0||!context[context_offset-1].is_ascii_alphanumeric();
    let after_pos=context_offset+16;
    let after_ok=after_pos>=context.len()||!context[after_pos].is_ascii_alphanumeric();
    if !before_ok||!after_ok{return false}
    text.contains("zigbee")||text.contains("key")||text.contains("nwk")||text.contains("network")||text.contains("ctf")||text.contains("alliance")||printable==16
}

fn extract_plaintext_key_candidates(data:&[u8],out:&mut std::collections::BTreeSet<[u8;16]>){
    if data.len()<16{return}
    // Raw 16-byte key-looking strings.
    let mut i=0usize;
    while i+16<=data.len(){
        let win=&data[i..i+16];
        let lo=i.saturating_sub(16);let hi=(i+32).min(data.len());
        let wtext=String::from_utf8_lossy(win).to_ascii_lowercase();
        let boundary=i==0||!data[i-1].is_ascii_alphanumeric();
        let embedded_key_name=["zigbee","alliance"].iter().filter_map(|needle|wtext.find(needle)).any(|pos|pos<=5);
        if looks_keyish_window(win,&data[lo..hi],i-lo)&&(embedded_key_name||boundary){
            out.insert(win.try_into().unwrap());
        }
        i+=1;
    }
    // ASCII-hex encoded keys, allowing common separators.
    for i in 0..data.len(){
        if !data[i].is_ascii_hexdigit(){continue}
        let mut hexchars=Vec::new();let mut j=i;
        while j<data.len()&&hexchars.len()<32{
            let c=data[j];
            if c.is_ascii_hexdigit(){hexchars.push(c)}
            else if matches!(c,b':'|b'-'|b' ')&& !hexchars.is_empty(){}
            else{break}
            j+=1;
        }
        if hexchars.len()==32{
            if let Ok(raw)=hex::decode(String::from_utf8_lossy(&hexchars).as_ref()){
                if raw.len()==16{out.insert(raw.try_into().unwrap());}
            }
        }
    }
}

fn extract_zboss_key_candidates(plain:&[u8],out:&mut std::collections::BTreeSet<[u8;16]>){
    // ZBOSS key-report commands have a short command prelude before the 16-byte key.
    // Try the narrow plausible prefix window rather than treating arbitrary ciphertext as keys.
    if plain.len()>=21&&(plain[0]==1||plain[0]==0x21){
        for off in 2..=usize::min(8,plain.len()-16){
            if let Ok(key)=plain[off..off+16].try_into(){out.insert(key);}
        }
    }
}

fn transport_key_candidates(plain:&[u8],out:&mut std::collections::BTreeSet<[u8;16]>)->Vec<serde_json::Value>{
    let mut learned=Vec::new();
    if plain.len()>=18&&plain[0]==0x05{
        let key_type=plain[1];
        if matches!(key_type,0x00|0x01|0x02|0x03|0x04|0x05|0xb2|0xb3){
            if let Ok(key)=plain[2..18].try_into(){
                out.insert(key);
                learned.push(json!({"command":"transport_key","key_type":format!("0x{key_type:02x}"),"key_material":"redacted"}));
            }
        }
    }
    learned
}

fn ingest_zcl_application(
    app:&[u8],packet_no:u64,src:&str,cluster:&str,
    report_groups:&mut std::collections::BTreeMap<String,Vec<u8>>,
    report_groups_all:&mut std::collections::BTreeMap<String,Vec<u8>>,
    attr_groups:&mut std::collections::BTreeMap<String,Vec<u8>>,
    string_values:&mut Vec<serde_json::Value>,
    key_like_values:&mut Vec<serde_json::Value>,
){
    if app.len()>=3{
        let tsn=app[1];let cmd=app[2];
        if cmd==0x0a{
            for rec in ls_pcap::parse_zcl_report_records(&app[3..]){
                let raw_value=hex_decode_lossy(rec["value_hex"].as_str().unwrap_or(""));
                let value=zcl_string_logical_value(&raw_value,rec["type_num"].as_u64().unwrap_or(0) as u8);
                if value.is_empty(){continue}
                let attr=rec["attribute"].as_str().unwrap_or("unknown").trim_start_matches("0x").to_string();
                let key=format!("src_{src}_cluster_{cluster}");
                report_groups_all.entry(key.clone()).or_default().extend_from_slice(&value);
                attr_groups.entry(format!("{key}_attr_{attr}")).or_default().extend_from_slice(&value);
                if tsn!=0{report_groups.entry(key).or_default().extend_from_slice(&value)}
                if value.len()==16{
                    key_like_values.push(json!({"packet_no":packet_no,"src":src,"cluster":cluster,"attribute":rec["attribute"],"hex":rec["value_hex"],"decrypted":true,"note":"16-byte Zigbee key-sized attribute; not assumed to be a key without corroboration"}));
                }
                if printable_ratio(&value)>0.75&&value.iter().any(|b|b.is_ascii_alphabetic())&&value.len()>=3{
                    string_values.push(json!({"packet_no":packet_no,"src":src,"cluster":cluster,"attribute":rec["attribute"],"decrypted":true,"text":String::from_utf8_lossy(&value)}));
                }
            }
        }
    }
}

fn common_zigbee_keys()->Vec<[u8;16]>{
    // Public interoperability/training keys. These are a tiny offline wordlist,
    // not user secrets; capture-specific keys are learned separately and redacted.
    let mut out=Vec::new();
    for s in ["ZigBeeAlliance09","Zigbee Security!","ember EM250 chip"]{
        let b=s.as_bytes();
        if b.len()==16{
            out.push(b.try_into().unwrap());
            let mut rev=b.to_vec();rev.reverse();out.push(rev.try_into().unwrap());
        }
    }
    out.push([0u8;16]);
    out
}

fn ieee802154_crc16(data:&[u8])->u16{
    let mut crc=0u16;
    for &byte in data{
        let mut ch=byte;
        for _ in 0..8{
            crc=if ((crc&1)!=0)^((ch&1)!=0){(crc>>1)^0x8408}else{crc>>1};
            ch>>=1;
        }
    }
    crc
}

fn repaired_fcs_key_candidates(raw:&[u8],out:&mut std::collections::BTreeSet<[u8;16]>){
    if raw.len()<20{return}
    let body_len=raw.len()-2;
    let actual=u16::from_le_bytes([raw[body_len],raw[body_len+1]]);
    // One-bit/one-byte corruption is common in Zigbee key-transport CTFs. For
    // each position there is generally one byte value that makes the FCS valid;
    // accept it only when the corrected region exposes a key-shaped string.
    for pos in 0..body_len{
        let original=raw[pos];
        for replacement in 0u16..=255{
            let replacement=replacement as u8;
            if replacement==original{continue}
            let mut fixed=raw[..body_len].to_vec();fixed[pos]=replacement;
            if ieee802154_crc16(&fixed)!=actual{continue}
            for i in 0..=fixed.len()-16{
                let win=&fixed[i..i+16];
                let lo=i.saturating_sub(16);let hi=(i+32).min(fixed.len());
                if looks_keyish_window(win,&fixed[lo..hi],i-lo){out.insert(win.try_into().unwrap());}
            }
            break;
        }
    }
}

impl PcapAnalyzer for ZigbeeAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"zigbee",name:"Zigbee",group:AnalyzerGroup::IcsIot,description:"IEEE 802.15.4 MAC、Zigbee NWK/APS/ZCL 解析；ZCL 属性报告、序列/计数器/载荷隐写流与安全流量线索提取",default_enabled:true,heavy:false}}

    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let rows=db.packets_by_protocol_full(session_id,"zigbee%")?;
        if rows.is_empty(){return Ok(result("zigbee",json!({"frames":0}),json!({"frames":[],"artifacts":[]})))}

        let mut payload_all=Vec::new();let mut first_all=Vec::new();
        let mut mac_seqs=Vec::new();let mut nwk_seqs=Vec::new();let mut aps_counters=Vec::new();let mut zcl_tsns=Vec::new();
        let mut nwk_src_low=Vec::new();let mut nwk_dst_low=Vec::new();let mut radius_bytes=Vec::new();let mut endpoint_bytes=Vec::new();let mut cluster_low=Vec::new();
        let mut command_text=Vec::new();let mut report_groups=std::collections::BTreeMap::<String,Vec<u8>>::new();
        let mut report_groups_all=std::collections::BTreeMap::<String,Vec<u8>>::new();
        let mut attr_groups=std::collections::BTreeMap::<String,Vec<u8>>::new();
        let mut string_values=Vec::<serde_json::Value>::new();
        let mut frames=Vec::new();let mut encrypted_nwk=0usize;let mut encrypted_mac=0usize;
        let mut key_like_values=Vec::<serde_json::Value>::new();
        let mut key_candidates=std::collections::BTreeSet::<[u8;16]>::new();
        let mut address_candidates=std::collections::BTreeSet::<[u8;8]>::new();
        for key in common_zigbee_keys(){key_candidates.insert(key);}
        let mut fcs_repairs=0usize;

        for (packet_no,ts_ns,summary,payload,raw_frame,linktype) in &rows{
            frames.push((packet_no,ts_ns,summary,payload,raw_frame,linktype));
            payload_all.extend_from_slice(payload);
            if let Some(b)=payload.first(){first_all.push(*b)}
            if let Some(v)=summary["mac_seq"].as_u64(){mac_seqs.push(v as u8)}
            if summary["mac_security"].as_bool().unwrap_or(false){encrypted_mac+=1}
            if summary["nwk_encrypted"].as_bool().unwrap_or(false){encrypted_nwk+=1}
            if key_candidates.len()<160{
                extract_plaintext_key_candidates(payload,&mut key_candidates);
                if !summary["nwk_encrypted"].as_bool().unwrap_or(false){
                    if let Some(nwk_frame)=extract_nwk_frame(raw_frame,*linktype,summary){
                        if let Some(nwk_plain)=plaintext_nwk_payload(&nwk_frame){extract_plaintext_key_candidates(&nwk_plain,&mut key_candidates)}
                    }
                }
            }
            for field in ["src","dst"]{
                if let Some(addr)=summary["mac"][field].as_str().or_else(||summary[field].as_str()){
                    let raw=colon_hex_bytes(addr);if raw.len()==8{if let Ok(a)=raw.try_into(){address_candidates.insert(a);}}
                }
            }
            for field in ["nwk_ext_src","nwk_ext_dst"]{
                if let Some(addr)=summary[field].as_str(){
                    let raw=colon_hex_bytes(addr);if raw.len()==8{if let Ok(a)=raw.try_into(){address_candidates.insert(a);}}
                }
            }
            if let Some(addr)=summary["nwk_security"]["extended_source_hex"].as_str(){
                let raw=bytes_from_hex(addr);if raw.len()==8{if let Ok(a)=raw.try_into(){address_candidates.insert(a);}}
            }
            if summary["fcs"]["present"].as_bool().unwrap_or(false)&&!summary["fcs"]["valid"].as_bool().unwrap_or(true)&&fcs_repairs<24{
                let before=key_candidates.len();
                let wpan_off=summary["wpan_offset"].as_u64().unwrap_or(0) as usize;
                if wpan_off<raw_frame.len(){repaired_fcs_key_candidates(&raw_frame[wpan_off..],&mut key_candidates)}
                if key_candidates.len()>before{fcs_repairs+=1;}
            }
            if let Some(v)=summary["nwk"]["seq"].as_u64(){nwk_seqs.push(v as u8)}
            if let Some(v)=summary["nwk"]["radius"].as_u64(){radius_bytes.push(v as u8)}
            if let Some(v)=summary["nwk"]["src_num"].as_u64(){nwk_src_low.push(v as u8)}
            if let Some(v)=summary["nwk"]["dst_num"].as_u64(){nwk_dst_low.push(v as u8)}
            if let Some(v)=summary["aps"]["counter"].as_u64(){aps_counters.push(v as u8)}
            if let Some(v)=summary["aps"]["src_endpoint"].as_u64(){endpoint_bytes.push(v as u8)}
            if let Some(v)=summary["aps"]["cluster_num"].as_u64(){cluster_low.push(v as u8)}
            if let Some(v)=summary["zcl"]["tsn"].as_u64(){zcl_tsns.push(v as u8)}

            let text=String::from_utf8_lossy(payload);
            if text.chars().any(|c|c.is_ascii_alphabetic())&&printable_ratio(payload)>0.7{
                command_text.extend_from_slice(payload);command_text.push(b'\n');
            }

            let src=summary["nwk"]["src"].as_str().unwrap_or("unknown").trim_start_matches("0x").to_string();
            let cluster=summary["aps"]["cluster"].as_str().unwrap_or("unknown").trim_start_matches("0x").to_string();
            let tsn=summary["zcl"]["tsn"].as_u64().unwrap_or(0);
            if let Some(reports)=summary["zcl"]["reports"].as_array(){
                for rec in reports{
                    let raw_value=hex_decode_lossy(rec["value_hex"].as_str().unwrap_or(""));
                    let value=zcl_string_logical_value(&raw_value,rec["type_num"].as_u64().unwrap_or(0) as u8);
                    if value.is_empty(){continue}
                    let attr=rec["attribute"].as_str().unwrap_or("unknown").trim_start_matches("0x").to_string();
                    let key=format!("src_{src}_cluster_{cluster}");
                    report_groups_all.entry(key.clone()).or_default().extend_from_slice(&value);
                    attr_groups.entry(format!("{key}_attr_{attr}")).or_default().extend_from_slice(&value);
                    if tsn!=0{report_groups.entry(key).or_default().extend_from_slice(&value)}
                    if value.len()==16{
                        key_like_values.push(json!({"packet_no":packet_no,"src":summary["nwk"]["src"],"cluster":summary["aps"]["cluster"],"attribute":rec["attribute"],"hex":rec["value_hex"],"note":"16-byte Zigbee key-sized attribute; not assumed to be a key without corroboration"}));
                    }
                    let printable=printable_ratio(&value)>0.75&&value.iter().any(|b|b.is_ascii_alphabetic());
                    if printable&&value.len()>=3{
                        string_values.push(json!({"packet_no":packet_no,"src":summary["nwk"]["src"],"cluster":summary["aps"]["cluster"],"attribute":rec["attribute"],"text":String::from_utf8_lossy(&value)}));
                    }
                }
            }
        }

        let mut decrypted_events=Vec::<serde_json::Value>::new();
        let mut decrypted_nwk_payloads=Vec::<Vec<u8>>::new();
        let mut decrypted_aps_payloads=Vec::<Vec<u8>>::new();
        let mut decrypted_app_payloads=Vec::<Vec<u8>>::new();
        let mut decrypted_nwk=std::collections::BTreeMap::<u64,Vec<u8>>::new();
        let mut key_successes=std::collections::BTreeMap::<[u8;16],usize>::new();
        let mut plaintext_aps_done=std::collections::BTreeSet::<u64>::new();
        // APS security can be present inside an otherwise unencrypted NWK frame;
        // this is the classic transport-key/bootstrap path that reveals the PAN key.
        for (packet_no,_ts,summary,payload,_raw_frame,_linktype) in &rows{
            if summary["nwk_encrypted"].as_bool().unwrap_or(false)||payload.len()<8{continue}
            let Some(aps_sec)=aps_security_header(payload)else{continue};
            let key_snapshot=key_candidates.iter().copied().collect::<Vec<_>>();
            let mut aps_sources=Vec::<[u8;8]>::new();
            if let Some(src)=aps_sec.source64{aps_sources.push(src)}
            else{aps_sources.extend(address_candidates.iter().copied().take(64));}
            for key in &key_snapshot{
                for source in &aps_sources{
                    if let Some((aps_plain,aps_level))=decrypt_secure_frame(payload,&aps_sec,key,source,false){
                        plaintext_aps_done.insert(*packet_no);
                        decrypted_aps_payloads.push(aps_plain.clone());
                        if let Some(info)=aps_frame_info(payload){
                            if info.frame_type==0{
                                decrypted_app_payloads.push(aps_plain.clone());
                                let src=summary["nwk"]["src"].as_str().unwrap_or("unknown").trim_start_matches("0x").to_string();
                                let cluster=format!("{:04x}",info.cluster);
                                ingest_zcl_application(&aps_plain,*packet_no,&src,&cluster,&mut report_groups,&mut report_groups_all,&mut attr_groups,&mut string_values,&mut key_like_values);
                            }
                        }
                        let learned=transport_key_candidates(&aps_plain,&mut key_candidates);
                        decrypted_events.push(json!({"packet_no":packet_no,"layer":"aps","nwk_layer_encrypted":false,"security_level":aps_level,"key_id_mode":aps_sec.key_id,"key_material":"redacted","learned":learned}));
                        break;
                    }
                }
                if plaintext_aps_done.contains(packet_no){break}
            }
        }

        if encrypted_nwk>0{
            for _round in 0..4{
                let mut progress=false;
                let mut key_snapshot=key_candidates.iter().copied().collect::<Vec<_>>();
                key_snapshot.sort_by_key(|k|std::cmp::Reverse(key_successes.get(k).copied().unwrap_or(0)));
                for (packet_no,_ts,summary,_payload,raw_frame,linktype) in &rows{
                    if !summary["nwk_encrypted"].as_bool().unwrap_or(false)||decrypted_nwk.contains_key(packet_no){continue}
                    let Some(nwk_frame)=extract_nwk_frame(raw_frame,*linktype,summary)else{continue};
                    let Some(aux)=summary["nwk_security"]["aux_offset"].as_u64().map(|x|x as usize)else{continue};
                    let Some(sec)=parse_secure_header(&nwk_frame,aux)else{continue};
                    let mut sources=Vec::<[u8;8]>::new();
                    if let Some(src)=sec.source64{sources.push(src)}
                    else{sources.extend(address_candidates.iter().copied().take(64));}
                    if sources.is_empty(){sources.push([0u8;8]);}
                    'next_packet: for key in &key_snapshot{
                        for source in &sources{
                            if let Some((plain,level))=decrypt_secure_frame(&nwk_frame,&sec,key,source,true){
                                decrypted_nwk.insert(*packet_no,plain.clone());
                                *key_successes.entry(*key).or_default()+=1;
                                decrypted_nwk_payloads.push(plain.clone());
                                decrypted_events.push(json!({"packet_no":packet_no,"layer":"nwk","security_level":level,"key_id_mode":sec.key_id,"key_material":"redacted"}));
                                if let Some(aps_info)=aps_frame_info(&plain){
                                    if aps_info.frame_type==0&&!aps_info.security&&aps_info.payload_offset<plain.len(){
                                        let app=plain[aps_info.payload_offset..].to_vec();
                                        if !app.is_empty(){
                                            let src=summary["nwk"]["src"].as_str().unwrap_or("unknown").trim_start_matches("0x").to_string();
                                            let cluster=format!("{:04x}",aps_info.cluster);
                                            decrypted_app_payloads.push(app.clone());
                                            ingest_zcl_application(&app,*packet_no,&src,&cluster,&mut report_groups,&mut report_groups_all,&mut attr_groups,&mut string_values,&mut key_like_values);
                                        }
                                    }
                                }
                                extract_zboss_key_candidates(&plain,&mut key_candidates);
                                extract_plaintext_key_candidates(&plain,&mut key_candidates);
                                // APS security is nested inside the decrypted NWK payload. Link/transport keys
                                // may differ from the PAN network key, so try the key ring and all known EUI-64s.
                                if let Some(aps_sec)=aps_security_header(&plain){
                                    let mut aps_sources=Vec::<[u8;8]>::new();
                                    if let Some(src)=aps_sec.source64{aps_sources.push(src)}
                                    else{aps_sources.extend(address_candidates.iter().copied().take(64));aps_sources.push(*source);}
                                    for aps_key in &key_snapshot{
                                        for aps_source in &aps_sources{
                                            if let Some((aps_plain,aps_level))=decrypt_secure_frame(&plain,&aps_sec,aps_key,aps_source,false){
                                                decrypted_aps_payloads.push(aps_plain.clone());
                                                if let Some(info)=aps_frame_info(&plain){
                                                    if info.frame_type==0{
                                                        decrypted_app_payloads.push(aps_plain.clone());
                                                        let src=summary["nwk"]["src"].as_str().unwrap_or("unknown").trim_start_matches("0x").to_string();
                                                        let cluster=format!("{:04x}",info.cluster);
                                                        ingest_zcl_application(&aps_plain,*packet_no,&src,&cluster,&mut report_groups,&mut report_groups_all,&mut attr_groups,&mut string_values,&mut key_like_values);
                                                    }
                                                }
                                                let learned=transport_key_candidates(&aps_plain,&mut key_candidates);
                                                decrypted_events.push(json!({"packet_no":packet_no,"layer":"aps","security_level":aps_level,"key_id_mode":aps_sec.key_id,"key_material":"redacted","learned":learned}));
                                                break;
                                            }
                                        }
                                    }
                                }
                                progress=true;
                                break 'next_packet;
                            }
                        }
                    }
                }
                if !progress{break}
            }
            // Legacy ZigBee captures sometimes use ENC (security level 4), which
            // carries no MIC and therefore cannot authenticate a key. Only use
            // this path when no MIC-protected frame yielded a key, then require
            // strong plaintext structure (long printable text, file magic, or a
            // syntactically valid ZCL report) to avoid random plaintext false positives.
            if decrypted_nwk.is_empty(){
                let key_snapshot=key_candidates.iter().copied().collect::<Vec<_>>();
                let mut best_score=0i32;let mut best_plain=std::collections::BTreeMap::<u64,Vec<u8>>::new();
                for key in &key_snapshot{
                    let mut score=0i32;let mut trial=std::collections::BTreeMap::<u64,(Vec<u8>,i32)>::new();
                    for (packet_no,_ts,summary,_payload,raw_frame,linktype) in rows.iter().take(96){
                        if !summary["nwk_encrypted"].as_bool().unwrap_or(false){continue}
                        let Some(nwk_frame)=extract_nwk_frame(raw_frame,*linktype,summary)else{continue};
                        let Some(aux)=summary["nwk_security"]["aux_offset"].as_u64().map(|x|x as usize)else{continue};
                        let Some(sec)=parse_secure_header(&nwk_frame,aux)else{continue};
                        let mut sources=Vec::<[u8;8]>::new();
                        if let Some(src)=sec.source64{sources.push(src)}
                        else{sources.extend(address_candidates.iter().copied().take(16));}
                        let mut local_score=0i32;let mut local_plain=None;
                        for source in &sources{
                            if let Some(plain)=decrypt_secure_frame_encryption_only(&nwk_frame,&sec,key,source){
                                let pscore=zigbee_plaintext_structure_score(&plain);
                                if pscore>local_score{local_score=pscore;local_plain=Some(plain)}
                            }
                        }
                        if let Some(plain)=local_plain{
                            if local_score>0{
                                score+=local_score.min(8);
                                trial.insert(*packet_no,(plain,local_score));
                            }
                        }
                    }
                    if score>best_score{
                        best_score=score;
                        best_plain=trial.into_iter().map(|(pn,(p,_))|(pn,p)).collect();
                    }
                }
                if best_score>=8&&!best_plain.is_empty(){
                    for (packet_no,plain) in best_plain{
                        decrypted_nwk.insert(packet_no,plain.clone());
                        decrypted_nwk_payloads.push(plain);
                        decrypted_events.push(json!({"packet_no":packet_no,"layer":"nwk","security_level":4,"unauthenticated":true,"evidence_validated":true,"key_material":"redacted"}));
                    }
                }
            }
        }

        let mut candidates=Vec::<(&'static str,String,Vec<u8>,serde_json::Value)>::new();
        candidates.push(("zigbee_payload_stream","zigbee_zcl_payload_all.bin".into(),payload_all,json!({"encoding":"concatenated_innermost_zigbee_payloads"})));
        candidates.push(("zigbee_payload_stream","zigbee_payload_first_bytes.bin".into(),first_all,json!({"encoding":"first_innermost_payload_byte_per_frame"})));
        candidates.push(("zigbee_sequence_stream","zigbee_mac_sequence_bytes.bin".into(),mac_seqs.clone(),json!({"encoding":"mac_sequence_bytes"})));
        candidates.push(("zigbee_sequence_stream","zigbee_nwk_sequence_bytes.bin".into(),nwk_seqs.clone(),json!({"encoding":"nwk_sequence_bytes"})));
        candidates.push(("zigbee_sequence_stream","zigbee_aps_counter_bytes.bin".into(),aps_counters,json!({"encoding":"aps_counter_bytes"})));
        candidates.push(("zigbee_sequence_stream","zigbee_zcl_tsn_bytes.bin".into(),zcl_tsns,json!({"encoding":"zcl_transaction_sequence_bytes"})));
        candidates.push(("zigbee_field_stream","zigbee_nwk_src_lowbytes.bin".into(),nwk_src_low,json!({"encoding":"nwk_source_low_bytes"})));
        candidates.push(("zigbee_field_stream","zigbee_nwk_dst_lowbytes.bin".into(),nwk_dst_low,json!({"encoding":"nwk_destination_low_bytes"})));
        candidates.push(("zigbee_field_stream","zigbee_radius_bytes.bin".into(),radius_bytes,json!({"encoding":"nwk_radius_bytes"})));
        candidates.push(("zigbee_field_stream","zigbee_endpoint_bytes.bin".into(),endpoint_bytes,json!({"encoding":"aps_source_endpoint_bytes"})));
        candidates.push(("zigbee_field_stream","zigbee_cluster_lowbytes.bin".into(),cluster_low,json!({"encoding":"aps_cluster_low_bytes"})));
        candidates.push(("zigbee_commands","zigbee_command_payload_text.txt".into(),command_text,json!({"encoding":"printable_zigbee_command_payloads"})));
        if !decrypted_nwk_payloads.is_empty(){
            let mut all=Vec::new();for p in &decrypted_nwk_payloads{all.extend_from_slice(p);all.push(b'\n');}
            candidates.push(("zigbee_decrypted","zigbee_decrypted_nwk_payloads.bin".into(),all,json!({"encoding":"concatenated_decrypted_nwk_payloads"})));
            for (i,p) in decrypted_nwk_payloads.iter().enumerate().take(24){
                candidates.push(("zigbee_decrypted",format!("zigbee_decrypted_nwk_{i:03}.bin"),p.clone(),json!({"encoding":"decrypted_nwk_payload","index":i})));
            }
        }
        if !decrypted_aps_payloads.is_empty(){
            let mut all=Vec::new();for p in &decrypted_aps_payloads{all.extend_from_slice(p);all.push(b'\n');}
            candidates.push(("zigbee_decrypted","zigbee_decrypted_aps_payloads.bin".into(),all,json!({"encoding":"concatenated_decrypted_aps_command_payloads"})));
            for (i,p) in decrypted_aps_payloads.iter().enumerate().take(24){
                candidates.push(("zigbee_decrypted",format!("zigbee_decrypted_aps_{i:03}.bin"),p.clone(),json!({"encoding":"decrypted_aps_payload","index":i})));
            }
        }
        if !decrypted_app_payloads.is_empty(){
            let mut all=Vec::new();for p in &decrypted_app_payloads{all.extend_from_slice(p);all.push(b'\n');}
            candidates.push(("zigbee_decrypted","zigbee_decrypted_application_payloads.bin".into(),all,json!({"encoding":"concatenated_decrypted_aps_application_payloads"})));
            for (i,p) in decrypted_app_payloads.iter().enumerate().take(24){
                candidates.push(("zigbee_decrypted",format!("zigbee_decrypted_application_{i:03}.bin"),p.clone(),json!({"encoding":"decrypted_aps_application_payload","index":i})));
            }
        }
        for endian in [true,false]{
            candidates.push(("zigbee_bitstream",format!("zigbee_mac_seq_lsb_{}.bin",if endian{"msb"}else{"lsb"}),pack_bits(&mac_seqs,endian),json!({"encoding":"mac_sequence_lsb_bitstream","bit_order":if endian{"msb_first"}else{"lsb_first"}})));
            candidates.push(("zigbee_bitstream",format!("zigbee_nwk_seq_lsb_{}.bin",if endian{"msb"}else{"lsb"}),pack_bits(&nwk_seqs,endian),json!({"encoding":"nwk_sequence_lsb_bitstream","bit_order":if endian{"msb_first"}else{"lsb_first"}})));
        }
        let mut group_entries=report_groups.into_iter().collect::<Vec<_>>();group_entries.sort_by_key(|(_,v)|std::cmp::Reverse(v.len()));
        for (key,data) in group_entries.iter().take(40){
            candidates.push(("zigbee_zcl_attribute_stream",format!("zigbee_zcl_values_{key}_tsn.bin"),data.clone(),json!({"encoding":"zcl_report_attribute_values_with_nonzero_tsn","group":key})));
        }
        let mut all_group_entries=report_groups_all.into_iter().collect::<Vec<_>>();all_group_entries.sort_by_key(|(_,v)|std::cmp::Reverse(v.len()));
        for (key,data) in all_group_entries.iter().take(24){
            candidates.push(("zigbee_zcl_attribute_stream",format!("zigbee_zcl_values_{key}_all.bin"),data.clone(),json!({"encoding":"zcl_report_attribute_values","group":key})));
        }
        let mut attr_entries=attr_groups.into_iter().collect::<Vec<_>>();attr_entries.sort_by_key(|(_,v)|std::cmp::Reverse(v.len()));
        for (key,data) in attr_entries.iter().take(32){
            candidates.push(("zigbee_zcl_attribute_stream",format!("zigbee_zcl_values_{key}.bin"),data.clone(),json!({"encoding":"zcl_report_attribute_values_by_attribute","group":key})));
        }

        let mut artifacts=Vec::new();let mut seen=std::collections::BTreeSet::<Vec<u8>>::new();
        for (_kind,name,data,meta) in candidates{
            if artifacts.len()>=64{break}
            if data.len()<4||data.len()>1024*1024||!seen.insert(data.clone()){continue}
            if _kind!="zigbee_decrypted"&&!interesting(&data){continue}
            if let Ok(a)=db.store_file_artifact(session_id,_kind,&name,None,&data,meta){artifacts.push(a)}
        }

        let frame_rows=frames.iter().take(200).map(|(packet_no,_ts,summary,payload,_,_)|json!({
            "packet_no":packet_no,"src":summary["nwk"]["src"],"dst":summary["nwk"]["dst"],"cluster":summary["aps"]["cluster"],"zcl_tsn":summary["zcl"]["tsn"],"zcl_command":summary["zcl"]["command"],"len":payload.len(),"preview":String::from_utf8_lossy(payload).chars().take(80).collect::<String>(),"hex":hex::encode(payload)
        })).collect::<Vec<_>>();
        string_values.sort_by_key(|x|x["packet_no"].as_u64().unwrap_or(0));
        Ok(result("zigbee",json!({
            "frames":rows.len(),"artifacts":artifacts.len(),"encrypted_nwk_frames":encrypted_nwk,"encrypted_mac_frames":encrypted_mac,
            "zcl_report_groups":all_group_entries.len(),"key_sized_attributes":key_like_values.len(),"decrypted_frames":decrypted_nwk.len(),"decrypted_aps_payloads":decrypted_aps_payloads.len(),"decrypted_application_payloads":decrypted_app_payloads.len(),"key_candidates":key_candidates.len(),"fcs_repairs":fcs_repairs
        }),json!({
            "frames":frame_rows,"artifacts":artifacts,"zcl_strings":string_values.into_iter().take(200).collect::<Vec<_>>() ,"key_sized_attributes":key_like_values.into_iter().take(100).collect::<Vec<_>>() ,"decryption":decrypted_events,"key_candidates":key_candidates.len(),"fcs_repairs":fcs_repairs,"encrypted_nwk_frames":encrypted_nwk,"encrypted_mac_frames":encrypted_mac
        })))
    }
}

#[cfg(test)]
mod tests{
    use super::*;

    #[test]
    fn bit_packing_works(){
        assert_eq!(pack_bits(&[1,0,0,0,0,0,0,1],true),vec![0x81]);
        assert_eq!(pack_bits(&[0,1,0,0,0,0,0,0],false),vec![0x02]);
    }

    #[test]
    fn secure_decrypt_reference_frame(){
        let nwk=hex::decode("4802fdff4d2c1e7b2800000000072000ffffda1c000031316d646805adc32b8eafa8e32b726e3bb5a52e9376f9f8").unwrap();
        let sec=parse_secure_header(&nwk,8).unwrap();
        assert_eq!(sec.ciphertext_offset,22);
        let key:[u8;16]=*b"ember EM250 chip";
        let src:[u8;8]=nwk[13..21].try_into().unwrap();
        let (plain,level)=decrypt_secure_frame(&nwk,&sec,&key,&src,true).unwrap();
        assert_eq!(level,5);
        assert_eq!(plain,hex::decode("0800130000000000004d2c072000ffffda1c000e").unwrap());
    }

    #[test]
    fn plaintext_nwk_payload_preserves_key_carrier(){
        let key:[u8;16]=*b"ZigbeePlainKey!!";
        let payload=[b"\x01\xb6\x05\x01".as_slice(),key.as_slice()].concat();
        let nwk=[hex::decode("0800ffff00001eaa").unwrap(),payload.clone()].concat();
        assert_eq!(plaintext_nwk_payload(&nwk).unwrap(),payload);
        let mut keys=std::collections::BTreeSet::new();
        extract_plaintext_key_candidates(&payload,&mut keys);
        assert!(keys.contains(&key));
    }

    #[test]
    fn reflected_802154_crc_matches_wireshark_sample(){
        let body=hex::decode("418801ff01ffff00000800ffff00001eaa0101704354465f5a69674265655f4c4f4cea").unwrap();
        assert_eq!(ieee802154_crc16(&body),0x011f);
    }

    #[test]
    fn encryption_only_scoring_requires_strong_evidence(){
        assert!(zigbee_plaintext_structure_score(b"flag{zigbee_enc_only_ok}")>=8);
        assert_eq!(zigbee_plaintext_structure_score(&[0x0b,0xac,0x8a,0x1a,0xe2,0x85,0xcd,0x61]),0);
    }
}
