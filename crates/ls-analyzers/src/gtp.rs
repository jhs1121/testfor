use ls_core::{AnalyzerGroup, AnalyzerMeta, ModuleResult, Result};
use ls_db::SessionDb;
use serde_json::json;
use crate::{lossy_preview,result,PcapAnalyzer,detect_file_magic_pub};

fn recursive_gtp_teids(payload:&[u8],depth:u8)->Vec<u32>{
    if depth>5||payload.len()<12{return Vec::new()}
    let flags=payload[0];
    if flags>>5!=1||(flags&0x10)==0{return Vec::new()}
    let msgtype=payload[1];
    let declared=u16::from_be_bytes([payload[2],payload[3]]) as usize;
    if declared+8>payload.len(){return Vec::new()}
    let mut out=vec![u32::from_be_bytes([payload[4],payload[5],payload[6],payload[7]])];
    if msgtype!=0xff{return out}
    let mut pos=8usize;
    if flags&0x07!=0{pos+=4}
    if flags&0x04!=0&&pos<payload.len(){
        for _ in 0..6{
            if pos>=payload.len(){break}
            let ext_len=(payload[pos] as usize)*4;
            if ext_len==0||pos+ext_len>payload.len(){break}
            let next_type=payload[pos+ext_len-1];
            pos+=ext_len;
            if next_type==0{break}
        }
    }
    if pos>=payload.len(){return out}
    let inner=&payload[pos..];
    if inner.len()>=20&&inner[0]>>4==4&&inner[9]==17{
        let ihl=((inner[0]&0x0f)as usize)*4;
        if inner.len()>=ihl+8{
            let udp=&inner[ihl..];
            let ulen=u16::from_be_bytes([udp[4],udp[5]]) as usize;
            if ulen>=8&&udp.len()>=ulen{
                out.extend(recursive_gtp_teids(&udp[8..ulen],depth+1));
            }
        }
    }
    out
}

pub struct GtpAnalyzer;
impl PcapAnalyzer for GtpAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"gtp",name:"GTP/5G 隧道",group:AnalyzerGroup::Network,description:"GTP-U 隧道解包: 内层 IP/协议/流重组、文件 carving,覆盖 5G 核心网/网鼎杯类题型",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT packet_no,src,dst,sport,dport,payload FROM packets WHERE session_id=?1 AND protocol='udp' ORDER BY packet_no").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,i64>(3)?,r.get::<_,i64>(4)?,r.get::<_,Vec<u8>>(5)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        use std::collections::BTreeMap;
        // inner flows: (isrc,idst,proto,sport,dport) -> payloads
        let mut flows=BTreeMap::<(String,String,u8,u16,u16),Vec<Vec<u8>>>::new();
        let mut teids=BTreeMap::<u32,usize>::new();
        let mut teid_events=Vec::new();
        let mut raw_by_teid=BTreeMap::<u32,Vec<Vec<u8>>>::new();
        let mut inner_hosts=std::collections::BTreeSet::new();
        let mut tpdu=0usize;
        for row in rows{
            let (pno,src,dst,sport,dport,payload)=row.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            if sport!=2152&&dport!=2152{continue}
            if payload.len()<12{continue}
            let flags=payload[0];
            if flags>>5!=1||(flags&0x10)==0{continue} // version1 + PT=1
            if payload[1]!=0xff{continue} // T-PDU only
            let teid_chain=recursive_gtp_teids(&payload,0);
            if teid_chain.is_empty(){continue}
            for teid in &teid_chain{*teids.entry(*teid).or_insert(0)+=1}
            if teid_chain.len()>1{
                teid_events.push(json!({"packet_no":pno,"src":src,"dst":dst,"teid_chain":teid_chain.iter().map(|x|format!("0x{x:08x}")).collect::<Vec<_>>(),"attacker_teid":teid_chain.last().map(|x|format!("0x{x:08x}")),"attacker_teid_decimal":teid_chain.last().copied()}));
            }
            let teid=teid_chain[0];
            let mut pos=8usize;
            if flags&0x07!=0{pos+=4}
            // extension header chain if E bit set
            if flags&0x04!=0&&pos<payload.len(){
                for _ in 0..6{
                    if pos>=payload.len(){break}
                    let ext_len=(payload[pos] as usize)*4;
                    if ext_len==0||pos+ext_len>payload.len(){break}
                    let next_type=payload[pos+ext_len-1];
                    pos+=ext_len;
                    if next_type==0{break}
                }
            }
            if pos>=payload.len(){continue}
            let inner=&payload[pos..];
            if inner.len()<20{continue}
            raw_by_teid.entry(teid).or_default().push(inner.to_vec());
            tpdu+=1;
            let ver=inner[0]>>4;
            if ver==4{
                let ihl=((inner[0]&0x0f) as usize)*4;
                if ihl<20||inner.len()<ihl+4{continue}
                let total_len=u16::from_be_bytes([inner[2],inner[3]]) as usize;
                // Random encrypted bytes often start with nibble 4 by accident.  Require the
                // IPv4 length fields to be coherent before treating them as an inner packet.
                if total_len<ihl||total_len>inner.len(){continue}
                let proto=inner[9];
                let isrc=format!("{}.{}.{}.{}",inner[12],inner[13],inner[14],inner[15]);
                let idst=format!("{}.{}.{}.{}",inner[16],inner[17],inner[18],inner[19]);
                inner_hosts.insert(isrc.clone());inner_hosts.insert(idst.clone());
                let rest=&inner[ihl..total_len.min(inner.len())];
                let (sp,dp,l4)=if proto==6||proto==17{
                    if rest.len()<4{continue}
                    (u16::from_be_bytes([rest[0],rest[1]]),u16::from_be_bytes([rest[2],rest[3]]),&rest[if proto==17{8.min(rest.len())}else{20.min(rest.len())}..])
                }else{(0,0,&rest[..])};
                let _=(&src,&dst);
                if !l4.is_empty(){flows.entry((isrc,idst,proto,sp,dp)).or_default().push(l4.to_vec())}
            }else if ver==6&&inner.len()>=40{
                let payload_len=u16::from_be_bytes([inner[4],inner[5]]) as usize;
                if payload_len+40>inner.len(){continue}
                let proto=inner[6];
                let fmt6=|b:&[u8]|(0..8).map(|i|format!("{:x}",u16::from_be_bytes([b[i*2],b[i*2+1]]))).collect::<Vec<_>>().join(":");
                let isrc=fmt6(&inner[8..24]);let idst=fmt6(&inner[24..40]);
                inner_hosts.insert(isrc.clone());inner_hosts.insert(idst.clone());
                let end=40+payload_len;
                let rest=&inner[40..end.min(inner.len())];
                let (sp,dp,l4)=if proto==6||proto==17{
                    if rest.len()<4{continue}
                    (u16::from_be_bytes([rest[0],rest[1]]),u16::from_be_bytes([rest[2],rest[3]]),&rest[if proto==17{8.min(rest.len())}else{20.min(rest.len())}..])
                }else{(0,0,&rest[..])};
                if !l4.is_empty(){flows.entry((isrc,idst,proto,sp,dp)).or_default().push(l4.to_vec())}
            }
        }
        let mut out_flows=Vec::new();
        let mut saved=0usize;
        let flag_re=regex::bytes::Regex::new(r"(?i)\b[a-z0-9_]*(?:ctf|flag|key)\{[^{}]{4,256}\}").unwrap();
        for ((isrc,idst,proto,sp,dp),chunks) in &flows{
            let mut data=Vec::new();
            for c in chunks{data.extend_from_slice(c)}
            let pr=if data.is_empty(){0.0}else{data.iter().filter(|b|b.is_ascii_graphic()||**b==b' ').count() as f64/data.len() as f64};
            let proto_name=match proto{6=>"tcp",17=>"udp",1=>"icmp",_=>"other"};
            let mut carved=None;
            if let Some((offset,ext,mime))=detect_file_magic_pub(&data){
                let blob=&data[offset..];
                if blob.len()>=16{
                    let name=format!("gtp_inner_{}_{}.{}",isrc.replace('.',"_"),sp,ext);
                    if let Ok(_a)=db.store_file_artifact(session_id,"gtp_inner_file",&name,Some(mime),blob,json!({"inner_src":isrc,"inner_dst":idst,"proto":proto_name})){
                        saved+=1;carved=Some(name);
                    }
                }
            }
            let flags_found:Vec<String>=flag_re.find_iter(&data).take(3).map(|m|String::from_utf8_lossy(m.as_bytes()).to_string()).collect();
            out_flows.push(json!({"inner_src":isrc,"inner_dst":idst,"proto":proto_name,"sport":sp,"dport":dp,"packets":chunks.len(),"bytes":data.len(),"printable_ratio":pr,"preview":lossy_preview(&data,200),"carved_file":carved,"flags":flags_found}));
        }
        // 网鼎杯 5G misc02 类题：GTP T-PDU 里的非 IP 负载可能是 AES-ECB 密文，
        // key 为 TEID 的 32-bit 大端值左对齐到 16 字节。逐 TEID/流尝试并只保留高可读明文。
        let mut aes_hits=Vec::new();
        for (teid,chunks) in &raw_by_teid{
            let mut key=[0u8;16];key[..4].copy_from_slice(&teid.to_be_bytes());
            let mut candidates=Vec::<(&str,Vec<u8>)>::new();
            let joined=chunks.concat();
            if joined.len()>=32{candidates.push(("stream",joined))}
            for (idx,c) in chunks.iter().enumerate(){if c.len()>=32{candidates.push(("packet",c.clone()));let _=idx;}}
            let mut best:Option<(f64,String,Vec<u8>,usize)>=None;
            for (mode,blob) in candidates{
                for off in 0..blob.len().saturating_sub(32).min(16)+1{
                    let end=off+(blob.len()-off)/16*16;
                    if end-off<32{continue}
                    if let Ok(dec)=ls_crypto::aes_ecb_decrypt(&blob[off..end],&key){
                        let printable=dec.iter().filter(|b|b.is_ascii_graphic()||**b==b' '||**b==b'\n'||**b==b'\r'||**b==b'\t').count();
                        let letters=dec.iter().filter(|b|b.is_ascii_alphanumeric()).count();
                        if dec.is_empty()||printable*20<dec.len()*17||letters*2<dec.len(){continue}
                        let low=dec.iter().map(|b|b.to_ascii_lowercase()).collect::<Vec<u8>>();
                        let flagish=low.windows(5).any(|w|w==b"flag{")||low.windows(4).any(|w|w==b"ctf{");
                        let score=printable as f64/dec.len() as f64+if flagish{2.0}else{0.0};
                        if best.as_ref().map(|x|score>x.0).unwrap_or(true){best=Some((score,format!("{mode}_off{off}"),dec,end-off))}
                    }
                }
            }
            if let Some((score,mode,dec,ciphertext_bytes))=best{
                let name=format!("gtp_aes_ecb_{teid:08x}.bin");
                let artifact=db.store_file_artifact(session_id,"gtp_aes_ecb",&name,None,&dec,json!({"teid":format!("0x{teid:08x}"),"key_hex":hex::encode(key),"mode":mode,"ciphertext_bytes":ciphertext_bytes,"score":score})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
                aes_hits.push(json!({"teid":format!("0x{teid:08x}"),"packets":chunks.len(),"mode":mode,"ciphertext_bytes":ciphertext_bytes,"plaintext_bytes":dec.len(),"preview":lossy_preview(&dec,240),"artifact":artifact}));
            }
        }
        let mut attack_teids=Vec::<u32>::new();
        for ev in &teid_events{
            if let Some(v)=ev["attacker_teid_decimal"].as_u64(){attack_teids.push(v as u32)}
        }
        let rare_teids=teids.iter().filter(|(_,c)|**c==1).map(|(t,c)|json!({"teid":format!("0x{t:08x}"),"decimal":t,"count":c})).collect::<Vec<_>>();
        let hex_concat=attack_teids.iter().map(|t|format!("{t:08x}")).collect::<String>();
        let dec_concat=attack_teids.iter().map(|t|t.to_string()).collect::<String>();
        let mut teid_candidate_artifact=None;let mut candidate_flag=None;
        if !attack_teids.is_empty(){
            candidate_flag=Some(format!("wdflag{{{dec_concat}}}"));
            let mut txt=String::from("5G/GTP TEID anomaly extraction\n");
            txt.push_str(&format!("multi_teid_packets={}\n",teid_events.len()));
            txt.push_str(&format!("attacker_teids={}\n",attack_teids.iter().map(|t|format!("0x{t:08x}")).collect::<Vec<_>>().join(",")));
            txt.push_str(&format!("hex_concat={hex_concat}\ndecimal_concat={dec_concat}\ncandidate_flag={}\n",candidate_flag.as_deref().unwrap_or("")));
            txt.push_str("note=网鼎杯类题通常取多 TEID 畸形报文的最后一个/内层 TEID，按时间顺序转成十进制拼接\n");
            teid_candidate_artifact=db.store_file_artifact(session_id,"gtp_teid_candidates","gtp_teid_candidates.txt",Some("text/plain"),txt.as_bytes(),json!({"attack_teids":attack_teids,"hex_concat":hex_concat,"decimal_concat":dec_concat})).ok().and_then(|a|a["name"].as_str().map(|s|s.to_string()));
        }
        Ok(result("gtp",json!({"t_pdu_packets":tpdu,"teids":teids.len(),"inner_hosts":inner_hosts.len(),"inner_flows":out_flows.len(),"multi_teid_packets":teid_events.len()}),json!({"t_pdu_packets":tpdu,"teid_distribution":teids,"multi_teid_packets":teid_events,"rare_teids":rare_teids,"teid_hex_concat":hex_concat,"teid_decimal_concat":dec_concat,"teid_candidate_flag":candidate_flag,"teid_candidate_artifact":teid_candidate_artifact,"aes_ecb_decryptions":aes_hits,"inner_hosts":inner_hosts,"inner_flows":out_flows,"files_saved":saved})))
    }
}

pub fn gtp_analyzers()->Vec<Box<dyn PcapAnalyzer>>{
    vec![Box::new(GtpAnalyzer)]
}
