use ls_core::{AnalyzerGroup, AnalyzerMeta, ModuleResult, Result};
use ls_db::SessionDb;
use serde_json::json;
use crate::{lossy_preview,result,PcapAnalyzer,detect_file_magic_pub};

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
        let mut inner_hosts=std::collections::BTreeSet::new();
        let mut tpdu=0usize;
        for row in rows{
            let (_pno,src,dst,sport,dport,payload)=row.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            if sport!=2152&&dport!=2152{continue}
            if payload.len()<12{continue}
            let flags=payload[0];
            if flags>>5!=1||(flags&0x10)==0{continue} // version1 + PT=1
            if payload[1]!=0xff{continue} // T-PDU only
            let teid=u32::from_be_bytes([payload[4],payload[5],payload[6],payload[7]]);
            *teids.entry(teid).or_insert(0)+=1;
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
            tpdu+=1;
            let ver=inner[0]>>4;
            if ver==4{
                let proto=inner[9];
                let isrc=format!("{}.{}.{}.{}",inner[12],inner[13],inner[14],inner[15]);
                let idst=format!("{}.{}.{}.{}",inner[16],inner[17],inner[18],inner[19]);
                inner_hosts.insert(isrc.clone());inner_hosts.insert(idst.clone());
                let ihl=((inner[0]&0x0f) as usize)*4;
                if inner.len()<ihl+4{continue}
                let rest=&inner[ihl..];
                let (sp,dp,l4)=if proto==6||proto==17{
                    if rest.len()<4{continue}
                    (u16::from_be_bytes([rest[0],rest[1]]),u16::from_be_bytes([rest[2],rest[3]]),&rest[if proto==17{8.min(rest.len())}else{20.min(rest.len())}..])
                }else{(0,0,&rest[..])};
                let _=(&src,&dst);
                if !l4.is_empty(){flows.entry((isrc,idst,proto,sp,dp)).or_default().push(l4.to_vec())}
            }
        }
        let mut out_flows=Vec::new();
        let mut saved=0usize;
        let flag_re=regex::bytes::Regex::new(r"(?i)(?:flag|ctf|key|dasctf|nssctf|wd)\{[^{}]{4,256}\}").unwrap();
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
        Ok(result("gtp",json!({"t_pdu_packets":tpdu,"teids":teids.len(),"inner_hosts":inner_hosts.len(),"inner_flows":out_flows.len()}),json!({"t_pdu_packets":tpdu,"teid_distribution":teids,"inner_hosts":inner_hosts,"inner_flows":out_flows,"files_saved":saved})))
    }
}

pub fn gtp_analyzers()->Vec<Box<dyn PcapAnalyzer>>{
    vec![Box::new(GtpAnalyzer)]
}
