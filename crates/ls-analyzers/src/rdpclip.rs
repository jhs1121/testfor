use ls_core::{AnalyzerGroup, AnalyzerMeta, ModuleResult, Result};
use ls_db::SessionDb;
use serde_json::json;
use crate::{result,PcapAnalyzer};

#[derive(Clone,Debug)]
struct ClipMsg{stream_id:i64,direction:i64,msg_type:u16,msg_flags:u16,payload:Vec<u8>}

#[derive(Clone,Debug)]
struct ClipFileEntry{index:usize,name:String,size:u64}

#[derive(Clone,Debug)]
struct FileRequest{lindex:u32,flags:u32,position:u64,requested:u32}

fn parse_channel_packets(data:&[u8])->Vec<(u16,u8,Vec<u8>)>{
    let mut out=Vec::new();let mut pos=0usize;
    while pos+8<data.len(){
        let mut found=None;
        for i in pos..data.len().saturating_sub(8){
            if data[i]==0x03&&data[i+1]==0{
                let tpkt_len=u16::from_be_bytes([data[i+2],data[i+3]])as usize;
                if tpkt_len>=11&&i+tpkt_len<=data.len()&&data[i+4..i+7]==[0x02,0xf0,0x80]{found=Some((i,tpkt_len));break}
            }
        }
        let Some((start,tpkt_len))=found else{break};
        let end=start+tpkt_len;let base=start+7;
        if base+8<=end&&matches!(data[base],0x64|0x68){
            let channel=u16::from_be_bytes([data[base+3],data[base+4]]);
            let segmentation=data[base+5];
            let lb=data[base+6];
            let (user_len,header_len)=if lb<0x80{(lb as usize,1usize)}else if lb&0xc0==0x80&&base+7<end{((((lb&0x3f)as usize)<<8)|data[base+7]as usize,2usize)}else{(0,1)};
            let user_start=base+6+header_len;
            if user_len>0&&user_start+user_len<=end{out.push((channel,segmentation,data[user_start..user_start+user_len].to_vec()))}
        }
        pos=end;
    }
    out
}

fn reassemble_channel_data(packets:&[(u16,u8,Vec<u8>)])->Vec<(u16,Vec<u8>)>{
    let mut out=Vec::new();let mut current=std::collections::BTreeMap::<u16,Vec<u8>>::new();
    for (channel,_,pdu) in packets{
        if pdu.len()<8{continue}
        let total=u32::from_le_bytes([pdu[0],pdu[1],pdu[2],pdu[3]])as usize;
        let flags=u32::from_le_bytes([pdu[4],pdu[5],pdu[6],pdu[7]]);
        if total>64*1024*1024{continue}
        let body=&pdu[8..];
        if flags&1!=0{current.insert(*channel,Vec::new());}
        let cur=current.entry(*channel).or_default();
        let remaining=total.saturating_sub(cur.len());
        cur.extend_from_slice(&body[..body.len().min(remaining)]);
        if flags&2!=0&&cur.len()>=total{
            let mut complete=std::mem::take(cur);complete.truncate(total);out.push((*channel,complete));
        }
    }
    out
}

fn parse_clip_messages(stream_id:i64,direction:i64,data:&[u8])->Vec<ClipMsg>{
    let mut out=Vec::new();let mut pos=0usize;
    while pos+8<=data.len(){
        let msg_type=u16::from_le_bytes([data[pos],data[pos+1]]);
        let msg_flags=u16::from_le_bytes([data[pos+2],data[pos+3]]);
        let data_len=u32::from_le_bytes([data[pos+4],data[pos+5],data[pos+6],data[pos+7]])as usize;
        if !(1..=10).contains(&msg_type)||data_len>data.len()-pos-8{break}
        out.push(ClipMsg{stream_id,direction,msg_type,msg_flags,payload:data[pos+8..pos+8+data_len].to_vec()});
        pos+=8+data_len;
    }
    out
}

fn utf16le_text(data:&[u8])->Option<String>{
    if data.len()<4||data.len()%2!=0||data.len()>64*1024{return None}
    let units=data.chunks_exact(2).map(|c|u16::from_le_bytes([c[0],c[1]])).collect::<Vec<_>>();
    let text=String::from_utf16_lossy(&units).trim_matches('\0').to_string();
    if text.is_empty()||text.len()>1024{return None}
    let printable=text.chars().filter(|c|c.is_ascii_graphic()||matches!(c,' '|'\n'|'\r'|'\t')).count();
    if printable*5>=text.chars().count()*4{Some(text)}else{None}
}

fn parse_file_list(payload:&[u8])->Vec<ClipFileEntry>{
    if payload.len()<4{return Vec::new()}
    let count=u32::from_le_bytes([payload[0],payload[1],payload[2],payload[3]])as usize;
    if count==0||count>64||payload.len()<4+count*592{return Vec::new()}
    let mut out=Vec::new();
    for idx in 0..count{
        let d=&payload[4+idx*592..4+(idx+1)*592];
        let high=u32::from_le_bytes([d[64],d[65],d[66],d[67]])as u64;
        let low=u32::from_le_bytes([d[68],d[69],d[70],d[71]])as u64;
        let mut units=Vec::new();
        for c in d[72..592].chunks_exact(2){
            let u=u16::from_le_bytes([c[0],c[1]]);if u==0{break}units.push(u);
        }
        let name=String::from_utf16_lossy(&units);
        if !name.is_empty(){out.push(ClipFileEntry{index:idx,name,size:(high<<32)|low})}
    }
    out
}

fn parse_file_request(payload:&[u8])->Option<FileRequest>{
    if payload.len()<24{return None}
    Some(FileRequest{
        lindex:u32::from_le_bytes([payload[4],payload[5],payload[6],payload[7]]),
        flags:u32::from_le_bytes([payload[8],payload[9],payload[10],payload[11]]),
        position:(u32::from_le_bytes([payload[12],payload[13],payload[14],payload[15]])as u64)|((u32::from_le_bytes([payload[16],payload[17],payload[18],payload[19]])as u64)<<32),
        requested:u32::from_le_bytes([payload[20],payload[21],payload[22],payload[23]]),
    })
}

fn clean_filename(name:&str)->String{
    let clean=name.rsplit(['/', '\\']).next().unwrap_or("file").chars().map(|c|if c.is_ascii_alphanumeric()||matches!(c,'.'|'_'|'-'){c}else{'_'}).take(90).collect::<String>();
    if clean.is_empty(){"file".into()}else{clean}
}

pub struct RdpClipboardAnalyzer;
impl PcapAnalyzer for RdpClipboardAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"rdp_clipboard",name:"RDP 剪贴板文件",group:AnalyzerGroup::Files,description:"解密后的 RDP TPKT/MCS/cliprdr 虚拟通道重组；恢复剪贴板文本、FileGroupDescriptorW 文件列表和 FileContents 分片文件",default_enabled:true,heavy:false}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let mut stmt=db.conn.prepare("SELECT name,storage_path,source_json FROM artifacts WHERE session_id=?1 AND kind='tls_plaintext' ORDER BY rowid").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params![session_id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut messages=Vec::new();let mut channel_blobs=0usize;let mut channel_packets=0usize;
        for row in rows{
            let (name,path,source)=row.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            let Ok(data)=std::fs::read(&path)else{continue};
            if data.len()>64*1024*1024{continue}
            let meta:serde_json::Value=serde_json::from_str(&source).unwrap_or_default();
            let stream_id=meta["stream_id"].as_i64().or_else(||name.strip_prefix("tls_stream_").and_then(|x|x.split('_').next()).and_then(|x|x.parse().ok())).unwrap_or(0);
            let direction=meta["direction"].as_i64().or_else(||name.strip_suffix(".txt").and_then(|x|x.rsplit("dir").next()).and_then(|x|x.parse().ok())).unwrap_or(0);
            let packets=parse_channel_packets(&data);channel_packets+=packets.len();
            for (_channel,blob) in reassemble_channel_data(&packets){
                channel_blobs+=1;messages.extend(parse_clip_messages(stream_id,direction,&blob));
            }
        }
        let mut file_entries=Vec::<ClipFileEntry>::new();let mut clipboard_texts=Vec::<String>::new();
        let mut requests=std::collections::BTreeMap::<(i64,u32),FileRequest>::new();
        let mut responses=Vec::<(i64,u32,Vec<u8>)>::new();
        for msg in &messages{
            match msg.msg_type{
                5=>{
                    let entries=parse_file_list(&msg.payload);
                    if !entries.is_empty(){file_entries=entries}else if let Some(text)=utf16le_text(&msg.payload){
                        if !clipboard_texts.iter().any(|x|x==&text){clipboard_texts.push(text)}
                    }
                }
                8=>{
                    if msg.payload.len()>=4{
                        let stream_key=u32::from_le_bytes([msg.payload[0],msg.payload[1],msg.payload[2],msg.payload[3]]);
                        if let Some(req)=parse_file_request(&msg.payload){requests.insert((msg.stream_id,stream_key),req);}
                    }
                }
                9=>{
                    if msg.payload.len()>=4{
                        let stream_key=u32::from_le_bytes([msg.payload[0],msg.payload[1],msg.payload[2],msg.payload[3]]);
                        responses.push((msg.stream_id,stream_key,msg.payload[4..].to_vec()));
                    }
                }
                _=>{}
            }
        }
        let mut artifacts=Vec::new();
        if !clipboard_texts.is_empty(){
            let text=clipboard_texts.join("\n")+"\n";
            if let Ok(a)=db.store_file_artifact(session_id,"rdp_clipboard_text","rdpclip_clipboard_text.txt",Some("text/plain"),text.as_bytes(),json!({"count":clipboard_texts.len(),"hint":"RDP clipboard text values; short printable values are also archive password candidates"})){artifacts.push(a)}
        }
        #[derive(Default)]
        struct Piece{offset:u64,data:Vec<u8>,requested:u32}
        let mut pieces=std::collections::BTreeMap::<(i64,u32),Vec<Piece>>::new();
        let mut seen_pieces=std::collections::BTreeSet::<(i64,u32,u64,usize)>::new();
        for (stream_id,stream_key,data) in responses{
            if let Some(req)=requests.get(&(stream_id,stream_key)){
                if req.flags&2!=0&&!data.is_empty(){
                    let key=(stream_id,req.lindex);
                    if seen_pieces.insert((key.0,key.1,req.position,data.len())){pieces.entry(key).or_default().push(Piece{offset:req.position,data,requested:req.requested});}
                }
            }else if data.len()>=32{
                let key=(stream_id,0u32);
                if seen_pieces.insert((key.0,key.1,0,data.len())){pieces.entry(key).or_default().push(Piece{offset:0,data,requested:0});}
            }
        }
        let mut files_json=Vec::new();let mut stored_hashes=std::collections::BTreeSet::<String>::new();
        for ((stream_id,lindex),mut ps) in pieces{
            ps.sort_by_key(|p|p.offset);ps.dedup_by(|a,b|a.offset==b.offset&&a.data==b.data);
            let entry=file_entries.iter().find(|e|e.index as u32==lindex).or_else(||file_entries.first());
            let declared_size=entry.map(|e|e.size).unwrap_or(0);
            let end=ps.iter().map(|p|p.offset+p.data.len()as u64).max().unwrap_or(0);
            let target=declared_size.max(end);
            if target==0||target>64*1024*1024{continue}
            let mut buf=vec![0u8;target as usize];let mut covered=vec![false;target as usize];let mut covered_count=0usize;
            for p in &ps{
                let start=p.offset as usize;if start>=buf.len(){continue}
                let copy_len=p.data.len().min(buf.len()-start);
                buf[start..start+copy_len].copy_from_slice(&p.data[..copy_len]);
                for i in start..start+copy_len{if !covered[i]{covered[i]=true;covered_count+=1}}
            }
            let complete=(declared_size==0&&covered_count==end as usize)||(declared_size>0&&covered_count>=declared_size as usize);
            if !complete&&covered_count*20<target as usize*19{continue}
            buf.truncate(covered_count.max(end as usize).min(buf.len()));
            if declared_size>0&&complete{buf.truncate(declared_size as usize)}
            use sha2::Digest;
            let sha=hex::encode(sha2::Sha256::digest(&buf));
            if !stored_hashes.insert(sha){continue}
            let original=entry.map(|e|e.name.as_str()).unwrap_or("rdp_file.bin");
            let outname=format!("rdpclip_{}",clean_filename(original));
            let meta=json!({"stream_id":stream_id,"lindex":lindex,"original_name":original,"declared_size":declared_size,"covered_bytes":covered_count,"complete":complete,"pieces":ps.len(),"hint":"RDP cliprdr FileContents reassembled at requested offsets"});
            if let Ok(a)=db.store_file_artifact(session_id,"rdp_clipboard_file",&outname,None,&buf,meta){
                files_json.push(json!({"name":original,"artifact":a["name"],"size":buf.len(),"declared_size":declared_size,"complete":complete,"pieces":ps.len()}));artifacts.push(a);
            }
        }
        Ok(result("rdp_clipboard",json!({"clipboard_messages":messages.len(),"channel_packets":channel_packets,"channel_blobs":channel_blobs,"clipboard_texts":clipboard_texts.len(),"files":files_json.len()}),json!({"clipboard_texts":clipboard_texts,"file_list":file_entries.iter().map(|e|json!({"index":e.index,"name":e.name,"size":e.size})).collect::<Vec<_>>() ,"files":files_json,"note":"RDP cliprdr 文件按 streamId/lindex/offset 重组；剪贴板短文本会作为压缩包密码候选进入 archive_recovery"})))
    }
}

#[cfg(test)]
mod tests{
    use super::*;

    fn tpkt_clip(channel:u16,user:&[u8])->Vec<u8>{
        let mcs_len=6+if user.len()<0x80{1}else{2}+user.len();
        let total=7+mcs_len;
        let mut out=vec![3,0,(total>>8)as u8,total as u8,2,0xf0,0x80,0x68,0,1,(channel>>8)as u8,channel as u8,0xf0];
        if user.len()<0x80{out.push(user.len()as u8)}else{out.push(0x80|((user.len()>>8)as u8));out.push(user.len()as u8)}
        out.extend_from_slice(user);out
    }

    #[test]
    fn reassembles_cliprdr_filecontents_response(){
        let mut file=vec![0u8;4594];file[..6].copy_from_slice(b"7z\xbc\xaf\x27\x1c");
        let mut payload=1u32.to_le_bytes().to_vec();payload.extend_from_slice(&file);
        let mut clip=9u16.to_le_bytes().to_vec();clip.extend_from_slice(&1u16.to_le_bytes());clip.extend_from_slice(&(payload.len()as u32).to_le_bytes());clip.extend_from_slice(&payload);
        let mut chan=(clip.len()as u32).to_le_bytes().to_vec();chan.extend_from_slice(&3u32.to_le_bytes());chan.extend_from_slice(&clip);
        let stream=tpkt_clip(1006,&chan);
        let packets=parse_channel_packets(&stream);assert_eq!(packets.len(),1);
        let blobs=reassemble_channel_data(&packets);assert_eq!(blobs.len(),1);
        let msgs=parse_clip_messages(3,1,&blobs[0].1);assert_eq!(msgs.len(),1);assert_eq!(msgs[0].msg_type,9);assert_eq!(msgs[0].payload[4..10],*b"7z\xbc\xaf\x27\x1c");
    }
}
