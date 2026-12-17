use ls_core::{CoreError, Result};
use serde_json::json;
use std::io::{Cursor,Read};

pub fn analyze_archive(bytes:&[u8])->Result<serde_json::Value>{
    if bytes.starts_with(b"PK\x03\x04")||bytes.starts_with(b"PK\x05\x06"){
        let cursor=Cursor::new(bytes);let mut zip=zip::ZipArchive::new(cursor).map_err(|e|CoreError::Parse(e.to_string()))?;
        let mut entries=Vec::new();let mut encrypted=0;
        for i in 0..zip.len(){let f=zip.by_index_raw(i).map_err(|e|CoreError::Parse(e.to_string()))?;let enc=f.encrypted();if enc{encrypted+=1}entries.push(json!({"index":i,"name":f.name(),"size":f.size(),"compressed_size":f.compressed_size(),"encrypted":enc,"compression":format!("{:?}",f.compression()),"crc32":f.crc32()}))}
        return Ok(json!({"format":"zip","entries":entries,"entry_count":entries.len(),"encrypted_entries":encrypted}))
    }
    if bytes.starts_with(b"\x1f\x8b"){
        let raw=gzip_decompress(bytes)?;
        if raw.len()>262&&&raw[257..262]==b"ustar"{let mut v=analyze_tar(&raw)?;v["format"]=json!("tar.gz");v["gzip_decompressed_size"]=json!(raw.len());return Ok(v)}
        return Ok(json!({"format":"gzip","entries":[{"index":0,"name":"<gzip>","size":raw.len(),"compressed_size":bytes.len(),"encrypted":false,"compression":"gzip"}],"entry_count":1,"encrypted_entries":0,"decompressed_size":raw.len()}))
    }
    if bytes.len()>262&&&bytes[257..262]==b"ustar"{return analyze_tar(bytes)}
    if bytes.len()>6&&bytes[..6]==[0x37,0x7a,0xbc,0xaf,0x27,0x1c]{return analyze_7z(bytes)}
    if bytes.len()>7&&bytes[..7]==[0x52,0x61,0x72,0x21,0x1a,0x07,0x00]||bytes.len()>8&&bytes[..8]==[0x52,0x61,0x72,0x21,0x1a,0x07,0x01,0x00]{return analyze_rar(bytes)}
    Err(CoreError::InvalidInput("unsupported archive format; currently ZIP/TAR/TAR.GZ/GZIP/7z".into()))
}

pub fn extract_zip_entry(bytes:&[u8],entry:&str,password:Option<&str>)->Result<Vec<u8>>{
    let cursor=Cursor::new(bytes);let mut zip=zip::ZipArchive::new(cursor).map_err(|e|CoreError::Parse(e.to_string()))?;
    let mut file=if let Some(pass)=password{zip.by_name_decrypt(entry,pass.as_bytes()).map_err(|e|CoreError::Parse(e.to_string()))?}else{zip.by_name(entry).map_err(|e|CoreError::Parse(e.to_string()))?};
    let mut out=Vec::new();file.read_to_end(&mut out)?;Ok(out)
}


fn gzip_decompress(bytes:&[u8])->Result<Vec<u8>>{
    let mut d=flate2::read::GzDecoder::new(bytes);let mut out=Vec::new();d.read_to_end(&mut out)?;Ok(out)
}

fn analyze_tar(bytes:&[u8])->Result<serde_json::Value>{
    let mut archive=tar::Archive::new(Cursor::new(bytes));let mut entries=Vec::new();
    for (i,e) in archive.entries().map_err(|e|CoreError::Io(e))?.enumerate(){
        let e=e.map_err(|e|CoreError::Io(e))?;
        entries.push(json!({"index":i,"name":e.path().map(|x|x.to_string_lossy().to_string()).unwrap_or_default(),"size":e.size(),"compressed_size":e.size(),"encrypted":false,"compression":"tar"}))
    }
    Ok(json!({"format":"tar","entries":entries,"entry_count":entries.len(),"encrypted_entries":0}))
}

fn extract_tar_entry(bytes:&[u8],entry:&str)->Result<Vec<u8>>{
    let mut archive=tar::Archive::new(Cursor::new(bytes));
    for e in archive.entries().map_err(|e|CoreError::Io(e))?{
        let mut e=e.map_err(|e|CoreError::Io(e))?;
        let name=e.path().map(|x|x.to_string_lossy().to_string()).unwrap_or_default();
        if name==entry{let mut out=Vec::new();e.read_to_end(&mut out)?;return Ok(out)}
    }
    Err(CoreError::InvalidInput(format!("tar entry not found: {entry}")))
}

pub fn extract_archive_entry_auto(bytes:&[u8],entry:&str,password:Option<&str>)->Result<Vec<u8>>{
    if bytes.starts_with(b"PK\x03\x04")||bytes.starts_with(b"PK\x05\x06"){return extract_zip_entry(bytes,entry,password)}
    if bytes.len()>6&&bytes[..6]==[0x37,0x7a,0xbc,0xaf,0x27,0x1c]{return extract_7z_entry(bytes,entry,password)}
    if bytes.len()>7&&bytes[..7]==[0x52,0x61,0x72,0x21,0x1a,0x07,0x00]||bytes.len()>8&&bytes[..8]==[0x52,0x61,0x72,0x21,0x1a,0x07,0x01,0x00]{return extract_rar_entry(bytes,entry,password)}
    let raw=if bytes.starts_with(b"\x1f\x8b"){gzip_decompress(bytes)?}else{bytes.to_vec()};
    if raw.len()>262&&&raw[257..262]==b"ustar"{return extract_tar_entry(&raw,entry)}
    if bytes.starts_with(b"\x1f\x8b")&&(entry.is_empty()||entry=="<gzip>"){return Ok(raw)}
    Err(CoreError::InvalidInput("unsupported archive format or entry; currently ZIP/TAR/TAR.GZ/GZIP".into()))
}

pub fn analyze_pe(bytes:&[u8])->Result<serde_json::Value>{
    if bytes.len()<0x40||!bytes.starts_with(b"MZ"){return Err(CoreError::InvalidInput("not a PE executable".into()))}
    let peoff=u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;if peoff+24>bytes.len()||&bytes[peoff..peoff+4]!=b"PE\0\0"{return Err(CoreError::Parse("bad PE header".into()))}
    let machine=u16::from_le_bytes(bytes[peoff+4..peoff+6].try_into().unwrap());let sections=u16::from_le_bytes(bytes[peoff+6..peoff+8].try_into().unwrap());let opt_size=u16::from_le_bytes(bytes[peoff+20..peoff+22].try_into().unwrap()) as usize;let optoff=peoff+24;
    let magic=if optoff+2<=bytes.len(){u16::from_le_bytes(bytes[optoff..optoff+2].try_into().unwrap())}else{0};
    let mut secinfo=Vec::new();let secoff=optoff+opt_size;
    for i in 0..sections as usize{let off=secoff+i*40;if off+40<=bytes.len(){let name=String::from_utf8_lossy(&bytes[off..off+8]).trim_end_matches('\0').to_string();let vsize=u32::from_le_bytes(bytes[off+8..off+12].try_into().unwrap());let rawsize=u32::from_le_bytes(bytes[off+16..off+20].try_into().unwrap());secinfo.push(json!({"name":name,"virtual_size":vsize,"raw_size":rawsize}))}}
    Ok(json!({"machine":format!("0x{machine:04x}"),"pe32_plus":magic==0x20b,"sections":secinfo,"section_count":sections,"strings":extract_strings(bytes,6).into_iter().take(200).collect::<Vec<_>>()}))
}

pub fn extract_strings(bytes:&[u8],min_len:usize)->Vec<String>{
    let mut out=Vec::new();let mut cur=Vec::new();
    for b in bytes{if b.is_ascii_graphic()||*b==b' '{cur.push(*b)}else{if cur.len()>=min_len{out.push(String::from_utf8_lossy(&cur).to_string())}cur.clear()}}
    if cur.len()>=min_len{out.push(String::from_utf8_lossy(&cur).to_string())}out
}

pub fn find_file_signatures(bytes:&[u8])->serde_json::Value{
    let sigs:&[(&[u8],&str)]=&[(b"PK\x03\x04","zip"),(b"MZ","pe"),(b"%PDF-","pdf"),(b"\x89PNG\r\n\x1a\n","png"),(b"\xff\xd8\xff","jpeg"),(b"\x1f\x8b\x08","gzip"),(b"7z\xbc\xaf\x27\x1c","7z"),(b"Rar!\x1a\x07","rar"),(b"-----BEGIN","pem")];
    let mut hits=Vec::new();for (sig,kind) in sigs{let mut start=0;while let Some(pos)=bytes[start..].windows(sig.len()).position(|w|w==*sig).map(|x|x+start){hits.push(json!({"offset":pos,"type":kind}));start=pos+1;if hits.len()>=500{break}}}
    json!({"hits":hits,"count":hits.len()})
}

fn analyze_7z(bytes:&[u8])->Result<serde_json::Value>{
    let mut cursor=std::io::Cursor::new(bytes);
    let archive=sevenz_rust2::Archive::read(&mut cursor,&sevenz_rust2::Password::empty()).map_err(|e|CoreError::Parse(format!("7z parse: {e}")))?;
    let entries=archive.files.iter().enumerate().filter(|(_,f)|!f.is_directory).map(|(i,f)|json!({"index":i,"name":f.name,"size":f.size,"compressed_size":f.compressed_size,"encrypted":false,"compression":"lzma/7z","crc32":f.crc})).collect::<Vec<_>>();
    Ok(json!({"format":"7z","entries":entries.clone(),"entry_count":entries.len(),"encrypted_entries":0}))
}

fn extract_7z_entry(bytes:&[u8],entry:&str,password:Option<&str>)->Result<Vec<u8>>{
    let cursor=std::io::Cursor::new(bytes);
    let pass=password.map(|p|sevenz_rust2::Password::from(p)).unwrap_or_else(sevenz_rust2::Password::empty);
    let mut reader=sevenz_rust2::ArchiveReader::new(cursor,pass).map_err(|e|CoreError::Parse(format!("7z open: {e}")))?;
    reader.read_file(entry).map_err(|e|CoreError::InvalidInput(format!("7z extract {entry}: {e}")))
}
fn analyze_rar(bytes:&[u8])->Result<serde_json::Value>{
    let cursor=std::io::Cursor::new(bytes.to_vec());
    let archive=unrar_rs::RarArchive::open(cursor).map_err(|e|CoreError::Parse(format!("rar parse: {e}")))?;
    let entries=archive.entries().enumerate().map(|(i,f)|json!({"index":i,"name":f.name,"size":f.unpacked_size,"compressed_size":f.unpacked_size,"encrypted":f.is_encrypted,"compression":"rar","crc32":f.crc32})).collect::<Vec<_>>();
    let encrypted=entries.iter().filter(|e|e["encrypted"].as_bool().unwrap_or(false)).count();
    Ok(json!({"format":"rar","entries":entries.clone(),"entry_count":entries.len(),"encrypted_entries":encrypted}))
}

fn extract_rar_entry(bytes:&[u8],entry:&str,password:Option<&str>)->Result<Vec<u8>>{
    let cursor=std::io::Cursor::new(bytes.to_vec());
    let mut archive=if let Some(pw)=password{unrar_rs::RarArchive::open_with_password(cursor,pw).map_err(|e|CoreError::Parse(format!("rar open: {e}")))?}else{unrar_rs::RarArchive::open(cursor).map_err(|e|CoreError::Parse(format!("rar open: {e}")))?};
    let mut out=Vec::new();
    archive.by_name(entry).map_err(|e|CoreError::InvalidInput(format!("rar entry {entry}: {e}")))?.copy_to(&mut out).map_err(|e|CoreError::Parse(format!("rar extract: {e}")))?;
    Ok(out)
}

pub fn crack_zip(bytes:&[u8],passwords:&[String])->Result<serde_json::Value>{
    let mut archive=zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e|CoreError::Parse(format!("zip open: {e}")))?;
    let mut entry_name=None;let mut encrypted=false;
    for i in 0..archive.len(){
        if let Ok(f)=archive.by_index_raw(i){
            if entry_name.is_none(){entry_name=Some(f.name().to_string())}
            if f.encrypted(){entry_name=Some(f.name().to_string());encrypted=true;break}
        }
    }
    let Some(entry)=entry_name else{return Err(CoreError::InvalidInput("empty archive".into()))};
    if !encrypted{return Ok(json!({"encrypted":false,"note":"archive entries are not encrypted"}))}
    let mut tries=0usize;
    for pw in passwords{
        tries+=1;
        let extracted:Option<Vec<u8>>={
            let mut archive2=zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e|CoreError::Parse(e.to_string()))?;
            let attempt=archive2.by_name_decrypt(&entry,pw.as_bytes());
            match attempt{
                Ok(mut f)=>{
                    let mut out=Vec::new();
                    if f.read_to_end(&mut out).is_ok()&&!out.is_empty(){Some(out)}else{None}
                }
                Err(_)=>None,
            }
        };
        if let Some(out)=extracted{
            return Ok(json!({"cracked":true,"password":pw,"entry":entry,"size":out.len(),"tries":tries,"content":String::from_utf8_lossy(&out[..out.len().min(8192)]).to_string()}))
        }
    }
    Ok(json!({"cracked":false,"tries":tries,"note":"no password matched"}))
}
