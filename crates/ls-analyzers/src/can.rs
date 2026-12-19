use ls_core::{AnalyzerGroup,AnalyzerMeta,ModuleResult,Result};
use ls_db::SessionDb;
use serde_json::json;
use crate::{result,PcapAnalyzer};

pub struct CanAnalyzer;

struct CanFrame{
    packet_no:u64,
    ts_ns:i64,
    id:u32,
    payload:Vec<u8>,
    remote:bool,
    error:bool,
    fd:bool,
}

fn printable_ratio(data:&[u8])->f64{
    if data.is_empty(){return 0.0}
    data.iter().filter(|b|b.is_ascii_graphic()||**b==b'\r'||**b==b'\n'||**b==b'\t').count() as f64/data.len() as f64
}

fn interesting(data:&[u8])->bool{
    if data.len()<4{return false}
    data.starts_with(b"PK\x03\x04")||data.starts_with(b"\x89PNG")||data.starts_with(b"\xff\xd8\xff")||data.starts_with(b"BM")||data.starts_with(b"7z\xbc\xaf")||data.starts_with(b"Rar!")||data.starts_with(b"%PDF")||data.starts_with(b"MZ")||printable_ratio(data)>0.35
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

fn isotp_messages(frames:&[&CanFrame])->(Vec<Vec<u8>>,usize){
    struct State{total:usize,data:Vec<u8>,next_sn:u8}
    let mut by_id=std::collections::BTreeMap::<u32,Vec<&CanFrame>>::new();
    for f in frames{by_id.entry(f.id).or_default().push(*f)}
    let mut out=Vec::new();let mut flow_controls=0usize;
    for (_,fs) in by_id{
        let mut state:Option<State>=None;
        for f in fs{
            let Some(&pci)=f.payload.first()else{continue};
            let typ=pci>>4;
            match typ{
                0=>{
                    let len=(pci&0xf) as usize;
                    if len>0&&f.payload.len()>=1+len{
                        let msg=f.payload[1..1+len].to_vec();
                        if msg.len()>=4{out.push(msg)}
                    }
                }
                1 if f.payload.len()>=2=>{
                    let total=(((pci&0xf)as usize)<<8)|f.payload[1]as usize;
                    if total>=4&&total<=4095{
                        let first_len=(f.payload.len().saturating_sub(2)).min(6).min(total);
                        state=Some(State{total,data:f.payload[2..2+first_len].to_vec(),next_sn:1});
                    }
                }
                2=>{
                    let sn=pci&0xf;
                    if let Some(st)=state.as_mut(){
                        if sn==st.next_sn{
                            let remaining=st.total.saturating_sub(st.data.len()).min(f.payload.len().saturating_sub(1));
                            st.data.extend_from_slice(&f.payload[1..1+remaining]);
                            st.next_sn=(st.next_sn+1)&0xf;
                            if st.data.len()>=st.total{
                                let mut msg=std::mem::take(&mut st.data);msg.truncate(st.total);
                                out.push(msg);state=None;
                            }
                        }else{state=None}
                    }
                }
                3=>flow_controls+=1,
                _=>{}
            }
        }
    }
    (out,flow_controls)
}

impl PcapAnalyzer for CanAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"can_pcap",name:"CAN",group:AnalyzerGroup::IcsIot,description:"SocketCAN CC/FD/XL 帧、CAN ID/载荷隐写流、ISO-TP/UDS 重组与 ECU Reset/总线泛洪检测",default_enabled:true,heavy:false}}

    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let rows=db.packets_by_protocol(session_id,"can%")?;
        let mut frames=Vec::new();
        for (packet_no,ts_ns,summary,payload) in rows{
            let Some(id)=summary["can_id_num"].as_u64().map(|x|x as u32)else{continue};
            frames.push(CanFrame{
                packet_no,ts_ns,id,payload,
                remote:summary["remote_frame"].as_bool().unwrap_or(false),
                error:summary["error_frame"].as_bool().unwrap_or(false),
                fd:summary["fd"].as_bool().unwrap_or(false),
            });
        }
        if frames.is_empty(){return Ok(result("can_pcap",json!({"frames":0}),json!({"frames":[],"artifacts":[]})))}

        let data_frames=frames.iter().filter(|f|!f.remote&&!f.error).collect::<Vec<_>>();
        let mut all_payload=Vec::new();let mut first_all=Vec::new();let mut id_low=Vec::new();let mut id_lsb_bits=Vec::new();let mut ts_delta_low=Vec::new();
        let mut per_id=std::collections::BTreeMap::<u32,Vec<u8>>::new();
        let mut first_per_id=std::collections::BTreeMap::<u32,Vec<u8>>::new();
        let mut id_counts=std::collections::BTreeMap::<u32,usize>::new();
        let mut resets=Vec::new();let mut last_ts:Option<i64>=None;
        for f in &data_frames{
            all_payload.extend_from_slice(&f.payload);
            if let Some(b)=f.payload.first(){first_all.push(*b)}
            id_low.push(f.id as u8);id_lsb_bits.push((f.id&1)as u8);
            if let Some(last)=last_ts{ts_delta_low.push((f.ts_ns-last) as u8)}
            last_ts=Some(f.ts_ns);
            per_id.entry(f.id).or_default().extend_from_slice(&f.payload);
            if let Some(b)=f.payload.first(){first_per_id.entry(f.id).or_default().push(*b)}
            *id_counts.entry(f.id).or_default()+=1;
            // ISO-TP PCI type 0/1 carries the UDS service immediately after the PCI byte(s).
            let service=match f.payload.first().map(|x|x>>4){
                Some(0)=>f.payload.get(1).copied(),
                Some(1)=>f.payload.get(2).copied(),
                _=>None,
            };
            if service==Some(0x11){resets.push(json!({"packet_no":f.packet_no,"can_id":format!("0x{:x}",f.id),"service":"ECUReset"}))}
        }

        let mut candidates=Vec::<(&'static str,String,Vec<u8>,serde_json::Value)>::new();
        candidates.push(("can_payload_stream","can_payload_all.bin".into(),all_payload,json!({"encoding":"concatenated_payload_bytes_in_capture_order"})));
        candidates.push(("can_payload_stream","can_first_bytes_all.bin".into(),first_all,json!({"encoding":"first_payload_byte_per_frame"})));
        candidates.push(("can_id_stream","can_id_lowbytes.bin".into(),id_low,json!({"encoding":"low_byte_of_can_id_per_frame"})));
        for endian in [true,false]{
            let packed=pack_bits(&id_lsb_bits,endian);
            candidates.push(("can_id_stream",format!("can_id_lsb_bits_{}.bin",if endian{"msb"}else{"lsb"}),packed,json!({"encoding":"can_id_lsb_bitstream","bit_order":if endian{"msb_first"}else{"lsb_first"}})));
        }
        candidates.push(("can_timing_stream","can_timestamp_delta_lowbytes.bin".into(),ts_delta_low,json!({"encoding":"inter_frame_timestamp_delta_low_bytes"})));
        let mut per_entries=per_id.into_iter().collect::<Vec<_>>();per_entries.sort_by_key(|(_,v)|std::cmp::Reverse(v.len()));
        for (id,data) in per_entries.iter().take(32){
            if data.len()>=4{candidates.push(("can_payload_stream",format!("can_payload_id_{id:x}.bin"),data.clone(),json!({"can_id":format!("0x{id:x}"),"encoding":"concatenated_payload_bytes_for_id"})))}
        }
        let mut first_entries=first_per_id.into_iter().collect::<Vec<_>>();first_entries.sort_by_key(|(_,v)|std::cmp::Reverse(v.len()));
        for (id,data) in first_entries.iter().take(32){
            if data.len()>=4{candidates.push(("can_payload_stream",format!("can_first_bytes_id_{id:x}.bin"),data.clone(),json!({"can_id":format!("0x{id:x}"),"encoding":"first_payload_byte_per_frame_for_id"})))}
        }
        let (isotp,flow_controls)=isotp_messages(&data_frames);
        for (i,msg) in isotp.iter().enumerate().take(32){
            candidates.push(("can_isotp_message",format!("can_isotp_message_{i}.bin"),msg.clone(),json!({"encoding":"iso_tp_reassembled","index":i})));
        }

        let mut artifacts=Vec::new();let mut seen=std::collections::BTreeSet::<Vec<u8>>::new();
        for (kind,name,data,meta) in candidates{
            if artifacts.len()>=48{break}
            if data.len()<4||data.len()>1024*1024||!seen.insert(data.clone()){continue}
            if !interesting(&data)&&!kind.contains("isotp"){continue}
            if let Ok(a)=db.store_file_artifact(session_id,kind,&name,None,&data,meta){artifacts.push(a)}
        }

        let mut top_ids=id_counts.into_iter().map(|(id,count)|json!({"can_id":format!("0x{id:x}"),"frames":count})).collect::<Vec<_>>();
        top_ids.sort_by_key(|x|std::cmp::Reverse(x["frames"].as_u64().unwrap_or(0)));
        let unique_ids=top_ids.len();let total=data_frames.len();
        let flooding=total>=500&&unique_ids*20<total;
        let frame_rows=frames.iter().take(200).map(|f|json!({"packet_no":f.packet_no,"can_id":format!("0x{:x}",f.id),"len":f.payload.len(),"fd":f.fd,"remote":f.remote,"error":f.error,"preview":String::from_utf8_lossy(&f.payload).chars().take(80).collect::<String>(),"hex":hex::encode(&f.payload)})).collect::<Vec<_>>();
        Ok(result("can_pcap",json!({"frames":frames.len(),"data_frames":total,"unique_ids":unique_ids,"artifacts":artifacts.len(),"isotp_messages":isotp.len(),"ecu_resets":resets.len(),"bus_flooding":flooding}),json!({"frames":frame_rows,"top_ids":top_ids.into_iter().take(50).collect::<Vec<_>>() ,"artifacts":artifacts,"isotp_messages":isotp.len(),"flow_control_frames":flow_controls,"ecu_resets":resets,"bus_flooding":flooding})))
    }
}

#[cfg(test)]
mod tests{
    use super::*;

    #[test]
    fn packs_bits_both_orders(){
        assert_eq!(pack_bits(&[1,0,0,0,0,0,0,1],true),vec![0x81]);
        assert_eq!(pack_bits(&[1,0,0,0,0,0,0,1],false),vec![0x81]);
        assert_eq!(pack_bits(&[0,1,0,0,0,0,0,0],true),vec![0x40]);
        assert_eq!(pack_bits(&[0,1,0,0,0,0,0,0],false),vec![0x02]);
    }

    #[test]
    fn reassembles_basic_isotp(){
        let frames=[
            CanFrame{packet_no:1,ts_ns:1,id:0x7e8,payload:vec![0x10,0x10,0x62,b'f',b'l',b'a'],remote:false,error:false,fd:false},
            CanFrame{packet_no:2,ts_ns:2,id:0x7e8,payload:vec![0x21,b'g',b'{',b'c',b'a',b'n',b'_'],remote:false,error:false,fd:false},
            CanFrame{packet_no:3,ts_ns:3,id:0x7e8,payload:vec![0x22,b'o',b'k',b'}',0,0,0],remote:false,error:false,fd:false},
        ];
        let refs=frames.iter().collect::<Vec<_>>();
        let (msgs,_)=isotp_messages(&refs);
        assert!(msgs.iter().any(|x|x.starts_with(b"bflag{can_ok}")||x.windows(13).any(|w|w==b"flag{can_ok}")),"{}",(msgs.iter().map(hex::encode).collect::<Vec<_>>()).join(","));
    }
}
