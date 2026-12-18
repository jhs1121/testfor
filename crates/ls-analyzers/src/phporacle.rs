use ls_core::{AnalyzerGroup, AnalyzerMeta, ModuleResult, Result};
use ls_db::SessionDb;
use serde_json::json;
use crate::{result,PcapAnalyzer};
use std::collections::HashMap;
use base64::Engine;

fn form_decode(input:&[u8])->String{
    let mut out=Vec::new();let mut i=0usize;
    while i<input.len(){
        match input[i]{
            b'+'=>{out.push(b' ');i+=1}
            b'%' if i+2<input.len()=>{
                let h=(input[i+1] as char).to_digit(16);let l=(input[i+2] as char).to_digit(16);
                if let (Some(h),Some(l))=(h,l){out.push((h*16+l) as u8);i+=3}else{out.push(input[i]);i+=1}
            }
            b=>{out.push(b);i+=1}
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn join_parts(parts:&[&str])->String{parts.join("|")}
fn blowup_inf(count:usize)->String{vec!["convert.iconv.L1.UCS-4LE";count].join("|")}
fn rot_be_run(rot1:&str,be:&str,count:usize)->String{
    let mut out=String::new();
    for _ in 0..count{out.push_str(rot1);out.push('|');out.push_str(be);out.push('|');}
    out.push_str(rot1);out
}
fn be_rot_run(be:&str,rot1:&str,count:usize)->String{
    let unit=format!("{be}|{rot1}");
    vec![unit;count].join("|")
}
fn get_nth(n:usize,flip:&str,r2:&str,r4:&str)->String{
    let mut parts=Vec::new();let chunk=n/2;
    if chunk%2==1{parts.push(r4)}
    for _ in 0..chunk/2{parts.push(flip);parts.push(r4)}
    if (n%2==1)!=(chunk%2==1){parts.push(r2)}
    parts.join("|")
}

fn send(map:&HashMap<String,u16>,chain:&str)->bool{
    // Missing requests in CTF captures are usually dropped packets or intentionally
    // truncated tails. Treat them as "not wiped" so classification can continue to
    // the more specific probes that were captured.
    map.get(chain).map(|status|*status==500).unwrap_or(true)
}
fn test(map:&HashMap<String,u16>,prefix:&str,middle:&str,blow:&str)->bool{
    send(map,&format!("{prefix}|{middle}|dechunk|{blow}"))
}

fn find_letter(map:&HashMap<String,u16>,prefix:&str,blow:&str)->Option<char>{
    let rot1="convert.iconv.437.CP930";
    let be="convert.quoted-printable-encode|convert.iconv..UTF7|convert.base64-decode|convert.base64-encode";
    // Direct dechunk is special because the original chains append dechunk directly.
    let direct=send(map,&format!("{prefix}|dechunk|{blow}"));
    if !direct{
        if !test(map,prefix,rot1,blow){
            for n in 0..5{
                let middle=rot_be_run(rot1,be,n+1);
                let chain=format!("{prefix}|{middle}|dechunk|{blow}");
                if send(map,&chain){return "edcba".chars().nth(n)}
            }
            return None
        }else if !test(map,prefix,&format!("string.tolower|{rot1}"),blow){
            for n in 0..5{
                let chain=format!("{prefix}|string.tolower|{}|dechunk|{blow}",rot_be_run(rot1,be,n+1));
                if send(map,&chain){return "EDCBA".chars().nth(n)}
            }
            return None
        }else if !test(map,prefix,"convert.iconv.CSISO5427CYRILLIC.855",blow){
            return Some('*')
        }else if !test(map,prefix,"convert.iconv.CP1390.CSIBM932",blow){
            return Some('f')
        }else if !test(map,prefix,"string.tolower|convert.iconv.CP1390.CSIBM932",blow){
            return Some('F')
        }
        return None
    }
    if !test(map,prefix,"string.rot13",blow){
        if !test(map,prefix,&format!("string.rot13|{rot1}"),blow){
            for n in 0..5{
                let chain=format!("{prefix}|string.rot13|{}|dechunk|{blow}",rot_be_run(rot1,be,n+1));
                if send(map,&chain){return "rqpon".chars().nth(n)}
            }
            return None
        }else if !test(map,prefix,&format!("string.rot13|string.tolower|{rot1}"),blow){
            for n in 0..5{
                let chain=format!("{prefix}|string.rot13|string.tolower|{}|dechunk|{blow}",rot_be_run(rot1,be,n+1));
                if send(map,&chain){return "RQPON".chars().nth(n)}
            }
            return None
        }else if !test(map,prefix,"string.rot13|convert.iconv.CP1390.CSIBM932",blow){
            return Some('s')
        }else if !test(map,prefix,"string.rot13|string.tolower|convert.iconv.CP1390.CSIBM932",blow){
            return Some('S')
        }
        return None
    }
    if !test(map,prefix,&format!("{rot1}|string.rot13"),blow){
        let probes=[
            (1,'k'),(2,'j'),(3,'i'),
        ];
        for (n,ch) in probes{
            let chain=format!("{prefix}|{rot1}|string.rot13|{}|dechunk|{blow}",be_rot_run(be,rot1,n));
            if send(map,&chain){return Some(ch)}
        }
        return None
    }
    if !test(map,prefix,&format!("string.tolower|{rot1}|string.rot13"),blow){
        for (n,ch) in [(1,'K'),(2,'J'),(3,'I')]{
            let chain=format!("{prefix}|string.tolower|{rot1}|string.rot13|{}|dechunk|{blow}",be_rot_run(be,rot1,n));
            if send(map,&chain){return Some(ch)}
        }
        return None
    }
    if !test(map,prefix,&format!("string.rot13|{rot1}|string.rot13"),blow){
        for (n,ch) in [(1,'x'),(2,'w'),(3,'v')]{
            let chain=format!("{prefix}|string.rot13|{rot1}|string.rot13|{}|dechunk|{blow}",be_rot_run(be,rot1,n));
            if send(map,&chain){return Some(ch)}
        }
        return None
    }
    if !test(map,prefix,&format!("string.tolower|string.rot13|{rot1}|string.rot13"),blow){
        for (n,ch) in [(1,'X'),(2,'W'),(3,'V')]{
            let chain=format!("{prefix}|string.tolower|string.rot13|{rot1}|string.rot13|{}|dechunk|{blow}",be_rot_run(be,rot1,n));
            if send(map,&chain){return Some(ch)}
        }
        return None
    }
    let singles:[(&str,char);16]=[
        ("convert.iconv.CP285.CP280|string.rot13",'Z'),
        ("string.toupper|convert.iconv.CP285.CP280|string.rot13",'z'),
        ("string.rot13|convert.iconv.CP285.CP280|string.rot13",'M'),
        ("string.rot13|string.toupper|convert.iconv.CP285.CP280|string.rot13",'m'),
        ("convert.iconv.CP273.CP1122|string.rot13",'y'),
        ("string.tolower|convert.iconv.CP273.CP1122|string.rot13",'Y'),
        ("string.rot13|convert.iconv.CP273.CP1122|string.rot13",'l'),
        ("string.tolower|string.rot13|convert.iconv.CP273.CP1122|string.rot13",'L'),
        ("convert.iconv.500.1026|string.tolower|convert.iconv.437.CP930|string.rot13",'h'),
        ("string.tolower|convert.iconv.500.1026|string.tolower|convert.iconv.437.CP930|string.rot13",'H'),
        ("string.rot13|convert.iconv.500.1026|string.tolower|convert.iconv.437.CP930|string.rot13",'u'),
        ("string.rot13|string.tolower|convert.iconv.500.1026|string.tolower|convert.iconv.437.CP930|string.rot13",'U'),
        ("convert.iconv.CP1390.CSIBM932",'g'),
        ("string.tolower|convert.iconv.CP1390.CSIBM932",'G'),
        ("string.rot13|convert.iconv.CP1390.CSIBM932",'t'),
        ("string.rot13|string.tolower|convert.iconv.CP1390.CSIBM932",'T'),
    ];
    for (middle,ch) in singles{
        if !test(map,prefix,middle,blow){return Some(ch)}
    }
    None
}

fn decode_padded_b64(s:&str)->Option<Vec<u8>>{
    let clean:String=s.chars().filter(|c|c.is_ascii_alphanumeric()||matches!(c,'+'|'/'|'=')).collect();
    for pad in 0..=3usize{
        let mut t=clean.clone();t.push_str(&"=".repeat(pad));
        if let Ok(v)=base64::engine::general_purpose::STANDARD.decode(t.as_bytes()){
            if !v.is_empty(){return Some(v)}
        }
    }
    None
}
fn decode_recovered(chars:&str)->Option<(Vec<u8>,String)>{
    let outer=decode_padded_b64(chars)?;
    let mut inner=Vec::new();let mut i=0usize;
    while i<outer.len(){
        if i+4<=outer.len()&&&outer[i..i+4]==b"\x1b$)C"{i+=4;continue}
        inner.push(outer[i]);i+=1;
    }
    if inner.len()<8||inner.iter().filter(|b|b.is_ascii_alphanumeric()||matches!(**b,b'+'|b'/'|b'=')).count()*10<inner.len()*9{return None}
    let inner_s=String::from_utf8_lossy(&inner).to_string();
    let plain=decode_padded_b64(&inner_s)?;
    let text=String::from_utf8_lossy(&plain).to_string();
    if text.len()<8{return None}
    Some((plain,text))
}

fn solve_php_filter_oracle(map:&HashMap<String,u16>)->Option<(String,Vec<u8>,String,usize)>{
    let flip="convert.quoted-printable-encode|convert.quoted-printable-encode|convert.iconv.L1.utf7|convert.iconv.L1.utf7|convert.iconv.L1.utf7|convert.iconv.L1.utf7|convert.iconv.CSUNICODE.CSUNICODE|convert.iconv.UCS-4LE.10646-1:1993|convert.base64-decode|convert.base64-encode";
    let r2="convert.iconv.CSUNICODE.UCS-2BE";
    let r4="convert.iconv.UCS-4LE.10646-1:1993";
    let rot1="convert.iconv.437.CP930";
    let headers=[
        "convert.base64-encode|convert.iconv..CSISO2022KR|convert.base64-encode",
        "convert.base64-encode|convert.base64-encode",
        "convert.base64-encode|convert.iconv..CSISO2022KR|convert.iconv..CSISO2022KR|convert.base64-encode",
    ];
    let mut best:(usize,String,usize)=(0,String::new(),50);
    for header in headers{
        for count in [50usize,15]{
            let blow=blowup_inf(count);let mut score=0usize;
            for i in 0..10{
                let prefix=format!("{header}|{}",get_nth(i,flip,r2,r4));
                if map.contains_key(&format!("{prefix}|dechunk|{blow}")){score+=1}
                if map.contains_key(&format!("{prefix}|string.rot13|dechunk|{blow}")){score+=1}
            }
            if score>best.0{best=(score,header.to_string(),count)}
        }
    }
    if best.0==0{return None}
    let header=best.1;let blow=blowup_inf(best.2);
    let mut chars=String::new();let mut classified=0usize;
    for i in 0..140usize{
        let nth=get_nth(i,flip,r2,r4);
        let prefix=format!("{header}|{nth}");
        let mut letter=find_letter(map,&prefix,&blow);
        if letter==Some('*'){
            let number_prefix=format!("{prefix}|convert.base64-encode");
            let first=find_letter(map,&number_prefix,&blow);
            if matches!(first,Some('M')|Some('N')|Some('O')){
                let shifted=format!("{number_prefix}|{r2}");
                let second=find_letter(map,&shifted,&blow).unwrap_or('*');
                letter=match (first.unwrap(),second){
                    ('M',c) if "CDEFGH".contains(c)=>Some('0'),
                    ('M',c) if "STUVWX".contains(c)=>Some('1'),
                    ('M',c) if "ijklmn".contains(c)=>Some('2'),
                    ('M',c) if "yz*".contains(c)=>Some('3'),
                    ('N',c) if "CDEFGH".contains(c)=>Some('4'),
                    ('N',c) if "STUVWX".contains(c)=>Some('5'),
                    ('N',c) if "ijklmn".contains(c)=>Some('6'),
                    ('N',c) if "yz*".contains(c)=>Some('7'),
                    ('O',c) if "CDEFGH".contains(c)=>Some('8'),
                    ('O',c) if "STUVWX".contains(c)=>Some('9'),
                    _=>None,
                };
            }else{letter=None}
        }
        let Some(ch)=letter else{break};
        chars.push(ch);classified+=1;
        if chars.len()>=20{
            if let Some((plain,text))=decode_recovered(&chars){
                let complete=regex::Regex::new(r"(?i:[a-z0-9_]*(?:ctf|flag|key)\{[\x20-\x7a\x7c\x7e]{4,256}\})").unwrap();
                if complete.is_match(&text){
                    return Some((chars,plain,text,classified))
                }
            }
        }
    }
    // Fall back to the longest useful decoded prefix. Oracle captures often stop
    // before the two padding bytes, so test every trailing cut rather than requiring
    // the original script's fixed hundred iterations.
    for cut in (20..=chars.len()).rev(){
        if let Some((plain,text))=decode_recovered(&chars[..cut]){
            if text.bytes().filter(|b|b.is_ascii_graphic()||matches!(*b,b' '|b'\n'|b'\r'|b'\t')).count()*10>=text.len()*8{
                return Some((chars[..cut].to_string(),plain,text,classified))
            }
        }
    }
    None
}

pub struct PhpFilterOracleAnalyzer;
impl PcapAnalyzer for PhpFilterOracleAnalyzer{
    fn meta(&self)->AnalyzerMeta{AnalyzerMeta{id:"php_filter_oracle",name:"PHP Filter 链 oracle",group:AnalyzerGroup::Webapp,description:"离线重放 php://filter dechunk/UCS-4 error oracle，按 HTTP 500/200 侧信道重建文件",default_enabled:true,heavy:true}}
    fn analyze(&self,db:&SessionDb,session_id:&str)->Result<ModuleResult>{
        let streams=db.list_streams(session_id)?;let mut oracle=HashMap::<String,u16>::new();let mut observations=0usize;let mut streams_seen=0usize;let mut value_streams=0usize;let mut status_missing=0usize;
        if let Some(arr)=streams.as_array(){streams_seen=arr.len();for s in arr{
            let sid=s["stream_id"].as_i64().unwrap_or(0);let chunks=db.stream_payloads(session_id,sid)?;
            for dir in [0u8,1]{
                let ours=chunks.iter().filter(|(d,_)|*d==dir).map(|(_,p)|p.as_slice()).collect::<Vec<_>>();
                if ours.is_empty(){continue}
                let mut req=Vec::new();for p in ours{req.extend_from_slice(p)}
                if !req.windows(6).any(|w|w==b"value="){continue}
                value_streams+=1;
                let Some(body_pos)=crate::find_subslice_pub(&req,b"\r\n\r\n").map(|x|x+4)else{continue};
                let body=&req[body_pos..];
                let value=body.split(|b|*b==b'&').find_map(|part|part.strip_prefix(b"value=")).map(form_decode).unwrap_or_default();
                if !value.starts_with("php://filter/"){continue}
                let Some(filter_end)=value.find("/resource=")else{continue};
                let chain=value[13..filter_end].to_string();
                let other=chunks.iter().filter(|(d,_)|*d!=dir).map(|(_,p)|p.as_slice()).collect::<Vec<_>>();
                let mut resp=Vec::new();for p in other{resp.extend_from_slice(p)}
                let head=&resp[..resp.len().min(1024)];
                let pos500=crate::find_subslice_pub(head,b" 500 ");
                let pos200=crate::find_subslice_pub(head,b" 200 ");
                let status=match (pos200,pos500){
                    (Some(a),Some(b))=>Some(if a<b{200}else{500}),
                    (Some(_),None)=>Some(200),
                    (None,Some(_))=>Some(500),
                    _=>crate::find_subslice_pub(head,b"HTTP/").and_then(|start|{
                        let tail=&resp[start..];
                        let line_end=tail.iter().position(|b|*b==b'\n').unwrap_or(tail.len().min(128));
                        let line=String::from_utf8_lossy(&tail[..line_end]);
                        line.split_whitespace().nth(1).and_then(|x|x.parse::<u16>().ok())
                    })
                };
                if let Some(status)=status{oracle.insert(chain,status);observations+=1}else{status_missing+=1}
            }
        }}
        let mut artifacts=Vec::new();let mut result_json=json!({"observations":observations,"oracle_entries":oracle.len(),"solved":false,"streams_seen":streams_seen,"value_streams":value_streams,"status_missing":status_missing});
        if oracle.len()>=20{
            if let Some((outer,plain,text,classified))=solve_php_filter_oracle(&oracle){
                let report=format!("PHP filter-chain error oracle reconstruction\n\nrecovered outer base64:\n{outer}\n\nrecovered file text:\n{text}\n");
                if let Ok(a)=db.store_file_artifact(session_id,"php_filter_oracle","php_filter_oracle_recovered.txt",Some("text/plain"),report.as_bytes(),json!({"classified_chars":classified,"oracle_entries":oracle.len()})){artifacts.push(a)}
                let _=db.store_file_artifact(session_id,"php_filter_oracle","php_filter_oracle_file.bin",Some("application/octet-stream"),&plain,json!({"classified_chars":classified}));
                let flagre=regex::Regex::new(r"(?i:\b[a-z0-9_]*(?:ctf|flag|key)\{[\x20-\x7a\x7c\x7e]{4,256}\})|\b[A-Za-z0-9][A-Za-z0-9_]{1,32}\{[\x20-\x7a\x7c\x7e]{4,256}\}").unwrap();
                let flags:Vec<String>=flagre.find_iter(&text).map(|m|m.as_str().to_string()).collect();
                result_json=json!({"observations":observations,"oracle_entries":oracle.len(),"solved":true,"classified_chars":classified,"recovered_preview":text.chars().take(300).collect::<String>(),"flags":flags,"candidate_flag":flags.first()});
            }
        }
        Ok(result("php_filter_oracle",json!({"oracle_entries":oracle.len(),"solved":result_json["solved"]}),json!({"oracle":result_json,"artifacts":artifacts})))
    }
}
