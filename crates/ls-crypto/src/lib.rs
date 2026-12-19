use base64::Engine;
use cipher::{BlockDecrypt, BlockDecryptMut, KeyInit, KeyIvInit};
use cipher::block_padding::Pkcs7;
use ls_core::{CoreError, Result};
use serde_json::json;
use sha2::Digest;
mod wep;
pub use wep::{wep_decrypt,wep_ethernet_frame,wep_frame_info,wep_recover_key,wep_session,WepRecovery};

pub fn decode_bytes(input:&str,encoding:&str)->Result<Vec<u8>>{
    match encoding.to_ascii_lowercase().as_str(){
        "base64"|"b64"=>base64::engine::general_purpose::STANDARD.decode(input.trim()).map_err(|e|CoreError::InvalidInput(e.to_string())),
        "base64url"|"b64url"=>base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(input.trim()).or_else(|_|base64::engine::general_purpose::URL_SAFE.decode(input.trim())).map_err(|e|CoreError::InvalidInput(e.to_string())),
        "hex"=>hex::decode(input.trim().trim_start_matches("0x")).map_err(|e|CoreError::InvalidInput(e.to_string())),
        "url"=>Ok(url_decode(input).into_bytes()),
        "utf8"|"raw"|"text"=>Ok(input.as_bytes().to_vec()),
        other=>Err(CoreError::InvalidInput(format!("unsupported encoding {other}"))),
    }
}

pub fn encode_bytes(data:&[u8],encoding:&str)->Result<String>{
    match encoding.to_ascii_lowercase().as_str(){
        "base64"|"b64"=>Ok(base64::engine::general_purpose::STANDARD.encode(data)),
        "base64url"|"b64url"=>Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)),
        "hex"=>Ok(hex::encode(data)),
        "utf8"|"raw"|"text"=>Ok(String::from_utf8_lossy(data).to_string()),
        other=>Err(CoreError::InvalidInput(format!("unsupported encoding {other}"))),
    }
}

fn url_decode(s:&str)->String{let b=s.as_bytes();let mut out=Vec::new();let mut i=0;while i<b.len(){if b[i]==b'%'&&i+2<b.len(){if let Ok(v)=u8::from_str_radix(&s[i+1..i+3],16){out.push(v);i+=3;continue}}if b[i]==b'+'{out.push(b' ')}else{out.push(b[i])}i+=1}String::from_utf8_lossy(&out).to_string()}

pub fn xor_bytes(data:&[u8],key:&[u8])->Vec<u8>{if key.is_empty(){return data.to_vec()}data.iter().enumerate().map(|(i,b)|b^key[i%key.len()]).collect()}

fn parse_key_material(input:&str)->Vec<u8>{
    let t=input.trim();
    if t.len()%2==0&&t.len()>=16&&t.chars().all(|c|c.is_ascii_hexdigit()){if let Ok(v)=hex::decode(t){return v}}
    if let Ok(v)=base64::engine::general_purpose::STANDARD.decode(t){if [16,24,32].contains(&v.len()){return v}}
    if let Ok(v)=base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(t){if [16,24,32].contains(&v.len()){return v}}
    t.as_bytes().to_vec()
}

pub fn aes_cbc_decrypt(data:&[u8],key:&[u8],iv:&[u8])->Result<Vec<u8>>{
    if iv.len()!=16{return Err(CoreError::InvalidInput("AES-CBC IV must be 16 bytes".into()))}
    macro_rules! dec{($ty:ty)=>{{let cipher=<$ty>::new_from_slices(key,iv).map_err(|e|CoreError::InvalidInput(e.to_string()))?;cipher.decrypt_padded_vec_mut::<Pkcs7>(data).map_err(|e|CoreError::Parse(e.to_string()))}}}
    match key.len(){16=>dec!(cbc::Decryptor<aes::Aes128>),24=>dec!(cbc::Decryptor<aes::Aes192>),32=>dec!(cbc::Decryptor<aes::Aes256>),n=>Err(CoreError::InvalidInput(format!("unsupported AES key length {n}")))}
}

pub fn aes_ecb_decrypt(data:&[u8],key:&[u8])->Result<Vec<u8>>{
    if data.len()%16!=0{return Err(CoreError::InvalidInput("AES-ECB input length must be block aligned".into()))}
    macro_rules! dec_blocks{($ty:ty)=>{{let cipher=<$ty>::new_from_slice(key).map_err(|e|CoreError::InvalidInput(e.to_string()))?;let mut out=data.to_vec();for block in out.chunks_exact_mut(16){cipher.decrypt_block(cipher::generic_array::GenericArray::from_mut_slice(block))}Ok::<Vec<u8>,CoreError>(unpad_pkcs7(&out).unwrap_or(out))}}}
    match key.len(){16=>dec_blocks!(aes::Aes128),24=>dec_blocks!(aes::Aes192),32=>dec_blocks!(aes::Aes256),n=>Err(CoreError::InvalidInput(format!("unsupported AES key length {n}")))}
}

pub fn aes_gcm_decrypt(data:&[u8],key:&[u8],nonce:&[u8],aad:&[u8])->Result<Vec<u8>>{
    use aes_gcm::aead::{Aead,Payload};
    if nonce.len()!=12{return Err(CoreError::InvalidInput("AES-GCM nonce must be 12 bytes".into()))}
    macro_rules! dec_gcm{($ty:ty)=>{{
        let cipher=<$ty>::new_from_slice(key).map_err(|e|CoreError::InvalidInput(e.to_string()))?;
        cipher.decrypt(aes_gcm::Nonce::from_slice(nonce),Payload{msg:data,aad}).map_err(|e|CoreError::Parse(e.to_string()))
    }}}
    match key.len(){16=>dec_gcm!(aes_gcm::Aes128Gcm),32=>dec_gcm!(aes_gcm::Aes256Gcm),n=>Err(CoreError::InvalidInput(format!("unsupported AES-GCM key length {n}")))}
}

fn unpad_pkcs7(data:&[u8])->Option<Vec<u8>>{let pad=*data.last()?as usize;if pad==0||pad>16||pad>data.len(){return None}if data[data.len()-pad..].iter().any(|b|*b as usize!=pad){return None}Some(data[..data.len()-pad].to_vec())}

pub fn decrypt_shiro_rememberme(cookie:&str,key_text:&str)->Result<serde_json::Value>{
    let raw=decode_bytes(cookie,"base64")?;if raw.len()<32{return Err(CoreError::InvalidInput("rememberMe cookie too short".into()))}
    let key=parse_key_material(key_text);let iv=&raw[..16];let cipher=&raw[16..];let plain=aes_cbc_decrypt(cipher,&key,iv)?;
    Ok(json!({"plaintext":String::from_utf8_lossy(&plain),"hex":hex::encode(&plain),"key_len":key.len()}))
}

pub fn crack_shiro_rememberme(cookie:&str,wordlist:&[String])->serde_json::Value{
    for word in wordlist{if let Ok(v)=decrypt_shiro_rememberme(cookie,word){return json!({"cracked":true,"key":word,"result":v})}}
    json!({"cracked":false,"tried":wordlist.len()})
}

pub fn decrypt_behinder_payload(payload:&str,password:&str)->Result<serde_json::Value>{
    let data=decode_bytes(payload,"base64").or_else(|_|Ok::<Vec<u8>,CoreError>(payload.as_bytes().to_vec()))?;
    let digest=md5::compute(password.as_bytes());let key=&digest[..16];
    let aes= aes_ecb_decrypt(&data,key).ok().or_else(||aes_cbc_decrypt(&data[16..],key,&data[..16]).ok());
    let xored=xor_bytes(&data,key);
    let printable=xored.iter().filter(|b|b.is_ascii_graphic()||b" \r\n\t".contains(b)).count() as f64/xored.len().max(1) as f64;
    Ok(json!({"aes_result":aes.map(|x|String::from_utf8_lossy(&x).to_string()),"xor_result":if printable>0.5{Some(String::from_utf8_lossy(&xored).to_string())}else{None},"note":"Behinder variants differ by version; AES/XOR candidates are both returned"}))
}

pub fn brute_force_behinder(payload:&str,wordlist:&[String])->serde_json::Value{
    for word in wordlist{if let Ok(v)=decrypt_behinder_payload(payload,word){if v["aes_result"].is_string()||v["xor_result"].is_string(){return json!({"cracked":true,"password":word,"result":v})}}}
    json!({"cracked":false,"tried":wordlist.len()})
}

pub fn xor_bruteforce(data:&[u8])->serde_json::Value{
    let mut scored=Vec::new();
    for key in 1u16..=255{let dec=xor_bytes(data,&[key as u8]);let printable=dec.iter().filter(|b|b.is_ascii_graphic()||b" \r\n\t".contains(b)).count() as f64/dec.len().max(1) as f64;scored.push((printable,key,String::from_utf8_lossy(&dec).chars().take(500).collect::<String>()))}
    scored.sort_by(|a,b|b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    json!(scored.into_iter().take(10).map(|(score,key,preview)|json!({"key":format!("0x{key:02x}"),"printable_score":score,"preview":preview})).collect::<Vec<_>>())
}

pub fn parse_tls_keylog(text:&str)->serde_json::Value{
    let mut entries=Vec::new();for line in text.lines(){let parts:Vec<_>=line.split_whitespace().collect();if parts.len()>=3&&parts[0].starts_with("CLIENT"){entries.push(json!({"label":parts[0],"client_random":parts[1],"secret":parts[2]}))}}
    json!({"entries":entries.len(),"keys":entries})
}

pub fn crypto_transform_text(input:&str,operations:&[serde_json::Value])->Result<serde_json::Value>{
    let mut data=input.as_bytes().to_vec();let mut steps=Vec::new();
    for op in operations{
        let name=op["op"].as_str().unwrap_or("");
        match name{
            "decode_base64"|"base64_decode"|"base64"=>data=decode_bytes(&String::from_utf8_lossy(&data),"base64")?,
            "decode_base64url"|"base64url_decode"|"base64url"=>data=decode_bytes(&String::from_utf8_lossy(&data),"base64url")?,
            "decode_hex"|"hex_decode"|"hex"=>data=decode_bytes(&String::from_utf8_lossy(&data),"hex")?,
            "decode_url"|"url_decode"|"url"=>data=decode_bytes(&String::from_utf8_lossy(&data),"url")?,
            "encode_base64"|"base64_encode"=>data=base64::engine::general_purpose::STANDARD.encode(&data).into_bytes(),
            "encode_hex"|"hex_encode"=>data=hex::encode(&data).into_bytes(),
            "encode_url"|"url_encode"=>data=data.iter().map(|b|if b.is_ascii_alphanumeric()||b"-_.~".contains(b){(*b as char).to_string()}else{format!("%{:02X}",b)}).collect::<String>().into_bytes(),
            "xor"=>{let key=parse_key_material(op["key"].as_str().unwrap_or(""));data=xor_bytes(&data,&key)},
            "aes_cbc_decrypt"=>{let key=parse_key_material(op["key"].as_str().unwrap_or(""));let iv=parse_key_material(op["iv"].as_str().unwrap_or(""));data=aes_cbc_decrypt(&data,&key,&iv)?},
            "aes_ecb_decrypt"=>{let key=parse_key_material(op["key"].as_str().unwrap_or(""));data=aes_ecb_decrypt(&data,&key)?},
            "reverse"=>data.reverse(),
            other=>return Err(CoreError::InvalidInput(format!("unsupported transform {other}"))),
        }
        steps.push(json!({"op":name,"len":data.len(),"preview":String::from_utf8_lossy(&data[..data.len().min(160)])}));
    }
    Ok(json!({"text":String::from_utf8_lossy(&data),"hex":hex::encode(&data),"base64":base64::engine::general_purpose::STANDARD.encode(&data),"steps":steps}))
}

pub fn decrypt_cs_beacon_metadata(metadata:&str,key_material:&str)->Result<serde_json::Value>{
    use rsa::RsaPrivateKey;
    use rsa::traits::PublicKeyParts;
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;
    let raw=decode_bytes(metadata,"base64").unwrap_or_else(|_|hex::decode(metadata.trim()).unwrap_or_else(|_|metadata.as_bytes().to_vec()));
    let key=if key_material.contains("BEGIN"){RsaPrivateKey::from_pkcs8_pem(key_material).or_else(|_|RsaPrivateKey::from_pkcs1_pem(key_material)).map_err(|e|CoreError::InvalidInput(format!("invalid RSA private key: {e}")))?}else{return Err(CoreError::InvalidInput("RSA private key must be PEM for current implementation".into()))};
    let block=key.size();let mut plain=Vec::new();let mut errors=Vec::new();
    for chunk in raw.chunks(block){
        if chunk.len()!=block{errors.push(format!("short RSA block {} bytes",chunk.len()));continue}
        match key.decrypt(rsa::Pkcs1v15Encrypt,chunk){Ok(mut x)=>plain.append(&mut x),Err(e)=>errors.push(e.to_string())}
    }
    let printable=plain.iter().filter(|b|b.is_ascii_graphic()||b" \r\n\t".contains(b)).count() as f64/plain.len().max(1) as f64;
    if plain.is_empty(){return Err(CoreError::Parse(format!("metadata RSA decryption failed: {}",errors.join("; "))))}
    let strings_re=regex::Regex::new("[ -~]{4,120}").unwrap();let text=String::from_utf8_lossy(&plain).to_string();let strings=strings_re.find_iter(&text).map(|m|m.as_str().to_string()).collect::<Vec<_>>();
    Ok(json!({"plaintext_hex":hex::encode(&plain),"text":text,"printable_score":printable,"strings":strings,"rsa_blocks":raw.len()/block,"errors":errors}))
}

pub fn match_cs_beacon_key(metadata:&str,key_material:&str)->serde_json::Value{
    match decrypt_cs_beacon_metadata(metadata,key_material){Ok(v)=>json!({"matched":true,"result":v}),Err(e)=>json!({"matched":false,"error":e.to_string()})}
}

pub fn generate_kerberos_keytab(principal:&str,realm:&str,enctype:u16,key:&[u8],kvno:u32)->Vec<u8>{
    fn w16(out:&mut Vec<u8>,v:u16){out.extend_from_slice(&v.to_be_bytes())}
    fn w32(out:&mut Vec<u8>,v:u32){out.extend_from_slice(&v.to_be_bytes())}
    fn wstr(out:&mut Vec<u8>,s:&str){w16(out,s.len() as u16);out.extend_from_slice(s.as_bytes())}
    let mut body=Vec::new();let comps:Vec<&str>=principal.split('/').collect();
    w16(&mut body,comps.len() as u16);wstr(&mut body,realm);for c in comps{wstr(&mut body,c)}
    w32(&mut body,1);w32(&mut body,std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|x|x.as_secs() as u32).unwrap_or(0));body.push((kvno&0xff) as u8);w16(&mut body,enctype);w16(&mut body,key.len() as u16);body.extend_from_slice(key);
    let mut out=vec![0x05,0x02];w32(&mut out,body.len() as u32);out.extend_from_slice(&body);out
}

fn aes128_ecb_decrypt_block(key:&[u8;16],block:&[u8;16])->[u8;16]{
    use aes::cipher::{BlockDecrypt,KeyInit,generic_array::GenericArray};
    let cipher=aes::Aes128::new(GenericArray::from_slice(key));let mut out=*GenericArray::from_slice(block);cipher.decrypt_block(&mut out);out.into()
}
fn aes128_ecb_encrypt_block(key:&[u8;16],block:&[u8;16])->[u8;16]{
    use aes::cipher::{BlockEncrypt,KeyInit,generic_array::GenericArray};
    let cipher=aes::Aes128::new(GenericArray::from_slice(key));let mut out=*GenericArray::from_slice(block);cipher.encrypt_block(&mut out);out.into()
}
fn aes128_ctr_crypt(data:&mut [u8],key:&[u8;16],nonce:&[u8;16]){
    let mut counter=u128::from_be_bytes(*nonce);let mut off=0usize;
    while off<data.len(){
        let stream=aes128_ecb_encrypt_block(key,&counter.to_be_bytes());
        let n=(data.len()-off).min(16);for i in 0..n{data[off+i]^=stream[i]}off+=n;counter=counter.wrapping_add(1);
    }
}

pub struct NintendoLdnKeys{pub aes_kek_generation_source:[u8;16],pub aes_key_generation_source:[u8;16],pub master_key:[u8;16]}

pub fn parse_nintendo_prod_keys(text:&str)->Result<NintendoLdnKeys>{
    let mut kek_src=None;let mut key_src=None;let mut master=None;
    for line in text.lines(){
        let Some((name,value))=line.split_once('=') else{continue};
        let Ok(bytes)=hex::decode(value.trim()) else{continue};
        if bytes.len()<16{continue}
        let mut arr=[0u8;16];arr.copy_from_slice(&bytes[..16]);
        match name.trim(){
            "aes_kek_generation_source"=>kek_src=Some(arr),
            "aes_key_generation_source"=>key_src=Some(arr),
            "master_key_00"=>master=Some(arr),
            _=>{}
        }
    }
    match (kek_src,key_src,master){(Some(a),Some(b),Some(c))=>Ok(NintendoLdnKeys{aes_kek_generation_source:a,aes_key_generation_source:b,master_key:c}),_=>Err(CoreError::InvalidInput("prod.keys missing aes_kek_generation_source/aes_key_generation_source/master_key_00".into()))}
}

impl NintendoLdnKeys{
    const DERIVE_WITH:[u8;16]=[0xDA,0xD8,0xFC,0x8E,0x2D,0x04,0xAD,0x06,0x72,0xAF,0x4B,0x5B,0x48,0x53,0x25,0xA1];
    const SEAL_KEY_SOURCE:[u8;16]=[0xF4,0x0C,0x16,0x26,0x0D,0x46,0x3B,0xE0,0x8C,0x6A,0x56,0xE5,0x82,0xD4,0x1B,0xF6];
    fn seal_key(&self,key:&[u8;16])->[u8;16]{aes128_ecb_encrypt_block(&Self::SEAL_KEY_SOURCE,key)}
    fn unseal_key(&self,key:&[u8;16])->[u8;16]{aes128_ecb_decrypt_block(&Self::SEAL_KEY_SOURCE,key)}
    fn generate_aes_kek(&self,wrapped_kek:&[u8;16])->[u8;16]{
        let temp=aes128_ecb_decrypt_block(&self.master_key,&self.aes_kek_generation_source);
        let kek=aes128_ecb_decrypt_block(&temp,wrapped_kek);self.seal_key(&kek)
    }
    fn generate_aes_key(&self,access_key:&[u8;16],key_source:&[u8;16])->[u8;16]{
        let kek=self.unseal_key(access_key);let src_kek=aes128_ecb_decrypt_block(&kek,&self.aes_key_generation_source);aes128_ecb_decrypt_block(&src_kek,key_source)
    }
    pub fn derive_key(&self,xor:&[u8;16],key_source:&[u8;16])->[u8;16]{
        let mut t=Self::DERIVE_WITH;for i in 0..16{t[i]^=xor[i]}let kek=self.generate_aes_kek(&t);self.generate_aes_key(&kek,key_source)
    }
}

pub fn decrypt_nintendo_ldn_frame(frame:&mut [u8],keys:&NintendoLdnKeys)->Result<serde_json::Value>{
    const ACTION_KEY:[u8;16]=[0xC3,0xC0,0x78,0xFA,0x13,0x20,0x6A,0x7B,0xF5,0x69,0xD5,0x19,0x4F,0x83,0xE1,0x99];
    if frame.len()<72{return Err(CoreError::InvalidInput("LDN frame too short; expect 40-byte header plus SHA256/content".into()))}
    let header=&frame[..40];let content_len=u16::from_be_bytes([header[34],header[35]]) as usize;
    if frame.len()<40+content_len+32{return Err(CoreError::InvalidInput(format!("LDN frame truncated: need {} bytes",40+content_len+32)))}
    let hash16=sha2::Sha256::digest(&header[..32]);let mut key_source=[0u8;16];key_source.copy_from_slice(&hash16[..16]);
    let key=keys.derive_key(&ACTION_KEY,&key_source);
    let mut nonce=[0u8;16];nonce[..4].copy_from_slice(&header[36..40]);
    let ssid=hex::encode(&header[16..32]);
    aes128_ctr_crypt(&mut frame[40..40+content_len+32],&key,&nonce);
    Ok(json!({"decrypted_bytes":content_len+32,"content_len":content_len,"ssid_hex":ssid,"key_hex":hex::encode(key),"nonce_hex":hex::encode(nonce)}))
}

// NTLM/SMB3 key derivation chain:
// NT hash = MD4(UTF16LE(password))
// ResponseKeyNT = HMAC-MD5(NThash, UTF16LE(uppercase(user) + domain))
// SessionBaseKey = HMAC-MD5(ResponseKeyNT, NTProofStr)
// ExportedSessionKey = RC4(SessionBaseKey, EncryptedSessionKey)  (NTLMv2, non-keyexch simplification: if keyexch)
// SMB3 signing/encryption keys: SP800-108 HMAC-SHA256 counter mode

fn utf16le(s:&str)->Vec<u8>{
    s.encode_utf16().flat_map(|c|c.to_le_bytes()).collect()
}

pub fn ntlm_hash(password:&str)->Vec<u8>{
    use md4::{Md4,Digest};
    let mut h=Md4::new();h.update(utf16le(password));
    h.finalize().to_vec()
}

fn md5_raw(data:&[u8])->Vec<u8>{md5::compute(data).to_vec()}

fn hmac_md5(key:&[u8],data:&[u8])->Vec<u8>{
    let mut k=key.to_vec();
    if k.len()>64{k=md5_raw(&k)}
    k.resize(64,0);
    let ipad=k.iter().map(|b|b^0x36).collect::<Vec<_>>();
    let opad=k.iter().map(|b|b^0x5c).collect::<Vec<_>>();
    let mut inner=ipad;inner.extend_from_slice(data);
    let ih=md5_raw(&inner);
    let mut outer=opad;outer.extend_from_slice(&ih);
    md5_raw(&outer)
}

fn hmac_sha256(key:&[u8],data:&[u8])->Vec<u8>{
    use hmac::{Hmac,Mac};
    let mut m=<Hmac<sha2::Sha256> as Mac>::new_from_slice(key).expect("hmac key");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

pub fn rc4_crypt(key:&[u8],data:&[u8])->Vec<u8>{
    use rc4::{Rc4,KeyInit,StreamCipher};
    use rc4::consts::U16;
    let mut rc=Rc4::<U16>::new_from_slice(key).expect("rc4 key");
    let mut out=data.to_vec();
    rc.apply_keystream(&mut out);
    out
}

pub fn response_key_nt(user:&str,domain:&str,nt_hash:&[u8])->Vec<u8>{
    let id=utf16le(&format!("{}{}",user.to_uppercase(),domain));
    hmac_md5(nt_hash,&id)
}

pub fn session_base_key(rknt:&[u8],ntproof:&[u8])->Vec<u8>{
    hmac_md5(rknt,ntproof)
}

pub fn exported_session_key(base:&[u8],encrypted:&[u8],key_exchange:bool)->Vec<u8>{
    if key_exchange{rc4_crypt(base,encrypted)}else{base.to_vec()}
}

fn sp800_108(key:&[u8],label:&[u8],context:&[u8],bits:usize)->Vec<u8>{
    // counter mode KDF: K(i) = HMAC(key, i(4BE) || label || 0x00 || context || L(4BE bits))
    let mut out=Vec::new();let mut i=1u32;
    while out.len()*8<bits{
        let mut data=Vec::new();
        data.extend_from_slice(&i.to_be_bytes());
        data.extend_from_slice(label);
        data.push(0);
        data.extend_from_slice(context);
        data.extend_from_slice(&(bits as u32).to_be_bytes());
        out.extend_from_slice(&hmac_sha256(key,&data));
        i+=1;
    }
    out.truncate(bits/8);
    out
}

pub fn derive_smb3_keys(session_key:&[u8])->serde_json::Value{
    // SMB 3.1.1 labels
    let signing311=sp800_108(session_key,b"SMBSigningKey",b"SmbSign",128);
    let enc311=sp800_108(session_key,b"SMBCipherKey",b"ServerIn ",128);
    let dec311=sp800_108(session_key,b"SMBCipherKey",b"ServerOut",128);
    // SMB 3.0/3.0.2 labels
    let signing30=sp800_108(session_key,b"SMB2AESCMAC",b"SmbSign",128);
    let enc30=sp800_108(session_key,b"SMB2AESCCM",b"ServerIn ",128);
    let dec30=sp800_108(session_key,b"SMB2AESCCM",b"ServerOut",128);
    json!({
        "session_key":hex::encode(session_key),
        "smb311":{"signing_key":hex::encode(&signing311),"server_to_client_key":hex::encode(&dec311),"client_to_server_key":hex::encode(&enc311)},
        "smb30":{"signing_key":hex::encode(&signing30),"server_to_client_key":hex::encode(&dec30),"client_to_server_key":hex::encode(&enc30)},
        "signing_key":hex::encode(&signing311),
        "server_to_client_key":hex::encode(&dec311),
        "client_to_server_key":hex::encode(&enc311),
    })
}

pub fn smb3_keys_from_password(password:&str,user:&str,domain:&str,ntproof_hex:&str,encrypted_session_key_hex:&str)->Result<serde_json::Value>{
    let nthash=ntlm_hash(password);
    let rknt=response_key_nt(user,domain,&nthash);
    let ntproof=hex::decode(ntproof_hex).map_err(|e|CoreError::InvalidInput(format!("ntproof hex: {e}")))?;
    let base=session_base_key(&rknt,&ntproof);
    let esk=hex::decode(encrypted_session_key_hex).map_err(|e|CoreError::InvalidInput(format!("encrypted session key hex: {e}")))?;
    let session_key=if esk.is_empty(){base.clone()}else{rc4_crypt(&base,&esk)};
    let mut v=derive_smb3_keys(&session_key);
    v["nt_hash"]=json!(hex::encode(&nthash));
    v["session_base_key"]=json!(hex::encode(&base));
    v["key_exchange"]=json!(!esk.is_empty());
    v["note"]=json!("SMB3.0/3.1.1 AES-128-CCM 密钥；可用于 Wireshark smb2_seskey_list 或本工具的 SMB 解密路径");
    Ok(v)
}

pub fn wireshark_smb_key_table(session_id_hex:&str,keys:&serde_json::Value)->String{
    format!("{},{},{},{}",
        session_id_hex,
        keys["session_key"].as_str().unwrap_or(""),
        keys["server_to_client_key"].as_str().unwrap_or(""),
        keys["client_to_server_key"].as_str().unwrap_or(""))
}

// SMB2 Transform Header decryption (SMB3 AES-128-CCM)
// Header: protocol(4)=FD 'SMB', signature(16), nonce(16, uses rightmost 11), orig_size(4), reserved(2), flags(2), session_id(8) = 52 bytes

use ccm::aead::{Aead,Payload};
use ccm::consts::{U11,U16};

type Aes128Ccm = ccm::Ccm<aes::Aes128,U16,U11>;

pub fn smb2_decrypt_transform(packet:&[u8],key:&[u8])->Option<(u64,Vec<u8>)>{
    let pos=packet.windows(4).position(|w|w==[0xfd,0x53,0x4d,0x42])?;
    let hdr=&packet[pos..];
    if hdr.len()<52{return None}
    let nonce=&hdr[20+5..20+16]; // rightmost 11 bytes of 16-byte nonce field (offset 20)
    let orig_size=u32::from_le_bytes([hdr[36],hdr[37],hdr[38],hdr[39]]) as usize;
    let session_id=u64::from_le_bytes([hdr[44],hdr[45],hdr[46],hdr[47],hdr[48],hdr[49],hdr[50],hdr[51]]);
    let aad=&hdr[36..52];
    let cipher_data=&hdr[52..];
    let cipher=match Aes128Ccm::new_from_slice(key){Ok(c)=>c,Err(_)=>return None};
    let out=cipher.decrypt(nonce.into(),Payload{msg:cipher_data,aad}).ok()?;
    if orig_size>0&&out.len()>orig_size{return Some((session_id,out[..orig_size].to_vec()))}
    Some((session_id,out))
}

pub fn smb2_is_transform(packet:&[u8])->bool{
    packet.windows(4).any(|w|w==[0xfd,0x53,0x4d,0x42])
}

pub fn smb2_commands(decrypted:&[u8])->Vec<(u8,u16,u64,u64,usize)>{
    // returns (command, flags, message_id, session_id, offset) for each SMB2 header (starts FE 'SMB', 64 bytes)
    let mut out=Vec::new();
    let mut pos=0usize;
    while pos+68<=decrypted.len(){
        if decrypted[pos..pos+4]!=[0xfe,0x53,0x4d,0x42]{pos+=1;continue}
        // NetBIOS session prefix may precede: check 4-byte length prefix too
        let cmd=u16::from_le_bytes([decrypted[pos+12],decrypted[pos+13]]);
        let flags=u32::from_le_bytes([decrypted[pos+16],decrypted[pos+17],decrypted[pos+18],decrypted[pos+19]]);
        let msg_id=u64::from_le_bytes([decrypted[pos+24],decrypted[pos+25],decrypted[pos+26],decrypted[pos+27],decrypted[pos+28],decrypted[pos+29],decrypted[pos+30],decrypted[pos+31]]);
        let sid=u64::from_le_bytes([decrypted[pos+40],decrypted[pos+41],decrypted[pos+42],decrypted[pos+43],decrypted[pos+44],decrypted[pos+45],decrypted[pos+46],decrypted[pos+47]]);
        out.push((0u8,cmd,msg_id,sid,pos));
        pos+=64;
    }
    out
}

// Simple SMB2 file data extractor from decrypted stream bytes.
// Tracks: CREATE responses (name not in response; name from CREATE request path),
// WRITE request data (offset 64+16?), READ response data.
pub fn smb2_parse_message(msg:&[u8])->Option<serde_json::Value>{
    if msg.len()<68||msg[0..4]!=[0xfe,0x53,0x4d,0x42]{return None}
    let cmd=u16::from_le_bytes([msg[12],msg[13]]);
    let flags=u32::from_le_bytes([msg[16],msg[17],msg[18],msg[19]]);
    let is_response=flags&1!=0;
    let cmd_name=match cmd{0=>"negotiate",1=>"session_setup",2=>"logoff",3=>"tree_connect",4=>"tree_disconnect",5=>"create",6=>"close",7=>"flush",8=>"read",9=>"write",10=>"lock",11=>"ioctl",12=>"cancel",13=>"echo",14=>"query_directory",15=>"change_notify",16=>"query_info",17=>"set_info",18=>"oplock_break",_=>"other"};
    let mut v=json!({"command":cmd_name,"is_response":is_response});
    match cmd{
        5=>{
            // CREATE
            if !is_response&&msg.len()>120{
                let name_off=u16::from_le_bytes([msg[120],msg[121]]) as usize;
                let name_len=u16::from_le_bytes([msg[122],msg[123]]) as usize;
                if name_off>0&&name_len>0&&name_off+name_len<=msg.len(){
                    let __units=msg[name_off..name_off+name_len].chunks_exact(2).map(|c|u16::from_le_bytes([c[0],c[1]])).collect::<Vec<u16>>();
                    let __name=String::from_utf16_lossy(&__units);
                    v["file_name"]=json!(__name.trim_end_matches(char::from(0)).replace(char::from(92),"/"));
                }
            }else if is_response&&msg.len()>152{
                let fid=&msg[132..148];
                v["file_id"]=json!(hex::encode(fid));
            }
        }
        8=>{
            // READ response: data_offset u16 at 66, data_len u32 at 68? per spec response: struct_size 66, data_offset at +2(=68), data_length at +4
            if is_response&&msg.len()>=72{
                let data_off=u16::from_le_bytes([msg[66],msg[67]]) as usize;
                let data_len=u32::from_le_bytes([msg[68],msg[69],msg[70],msg[71]]) as usize;
                if data_off>0&&data_len>0&&data_off+data_len<=msg.len(){
                    v["data_len"]=json!(data_len);
                    v["data_hex"]=json!(hex::encode(&msg[data_off..data_off+data_len]));
                }
            }
        }
        9=>{
            // WRITE request: data_offset at 66, data_len at 68, offset(file) at 72, file_id at 80
            if !is_response&&msg.len()>=112{
                let data_off=u16::from_le_bytes([msg[66],msg[67]]) as usize;
                let data_len=u32::from_le_bytes([msg[68],msg[69],msg[70],msg[71]]) as usize;
                let file_off=u64::from_le_bytes([msg[72],msg[73],msg[74],msg[75],msg[76],msg[77],msg[78],msg[79]]);
                if data_off>0&&data_len>0&&data_off+data_len<=msg.len(){
                    v["data_len"]=json!(data_len);
                    v["file_offset"]=json!(file_off);
                    v["file_id"]=json!(hex::encode(&msg[80..96]));
                    v["data_hex"]=json!(hex::encode(&msg[data_off..data_off+data_len]));
                }
            }
        }
        _=>{}
    }
    Some(v)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn smb2_roundtrip(){
        let key=[7u8;16];
        let session_id=0x1122334455667788u64;
        let mut plaintext=vec![0xfe,0x53,0x4d,0x42];plaintext.extend_from_slice(b"_PLAINTEXT_TEST_FLAG{smb3_dec_ok}");let plaintext:&[u8]=&plaintext;
        // build transform header
        let mut hdr=vec![0xfdu8,0x53,0x4d,0x42];
        hdr.extend_from_slice(&[0u8;16]); // signature
        let nonce16=[9u8;16];
        hdr.extend_from_slice(&nonce16);
        hdr.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
        hdr.extend_from_slice(&[0u8;4]); // reserved+flags
        hdr.extend_from_slice(&session_id.to_le_bytes());
        let aad=hdr[36..52].to_vec();
        let nonce=&nonce16[5..16];
        let cipher=Aes128Ccm::new_from_slice(&key).unwrap();
        let ct=cipher.encrypt(nonce.into(),ccm::aead::Payload{msg:plaintext,aad:&aad}).unwrap();
        let mut packet=hdr.clone();packet.extend_from_slice(&ct);
        let (sid,out)=smb2_decrypt_transform(&packet,&key).unwrap();
        assert_eq!(sid,session_id);
        assert_eq!(&out[..plaintext.len()],plaintext);
    }

    #[test]
    fn wpa_pmkid_matches_reference(){
        let pmk=wpa_pmk("password","testssid");
        let aa=hex::decode("001122334455").unwrap();
        let sa=hex::decode("66778899aabb").unwrap();
        assert_eq!(hex::encode(wpa_pmkid(&pmk,&aa,&sa)),"ea8ff7bfe87ae3478684af5df127f2a6");
    }
}

// WPA/WPA2 offline cracking primitives
// auto-extracted from aircrack-ng crypto.c (TkipSbox)
pub(crate) const TKIP_SBOX0:[u16;256]=[0xC6A5,0xF884,0xEE99,0xF68D,0xFF0D,0xD6BD,0xDEB1,0x9154,0x6050,0x0203,0xCEA9,0x567D,0xE719,0xB562,0x4DE6,0xEC9A,0x8F45,0x1F9D,0x8940,0xFA87,0xEF15,0xB2EB,0x8EC9,0xFB0B,0x41EC,0xB367,0x5FFD,0x45EA,0x23BF,0x53F7,0xE496,0x9B5B,0x75C2,0xE11C,0x3DAE,0x4C6A,0x6C5A,0x7E41,0xF502,0x834F,0x685C,0x51F4,0xD134,0xF908,0xE293,0xAB73,0x6253,0x2A3F,0x080C,0x9552,0x4665,0x9D5E,0x3028,0x37A1,0x0A0F,0x2FB5,0x0E09,0x2436,0x1B9B,0xDF3D,0xCD26,0x4E69,0x7FCD,0xEA9F,0x121B,0x1D9E,0x5874,0x342E,0x362D,0xDCB2,0xB4EE,0x5BFB,0xA4F6,0x764D,0xB761,0x7DCE,0x527B,0xDD3E,0x5E71,0x1397,0xA6F5,0xB968,0x0000,0xC12C,0x4060,0xE31F,0x79C8,0xB6ED,0xD4BE,0x8D46,0x67D9,0x724B,0x94DE,0x98D4,0xB0E8,0x854A,0xBB6B,0xC52A,0x4FE5,0xED16,0x86C5,0x9AD7,0x6655,0x1194,0x8ACF,0xE910,0x0406,0xFE81,0xA0F0,0x7844,0x25BA,0x4BE3,0xA2F3,0x5DFE,0x80C0,0x058A,0x3FAD,0x21BC,0x7048,0xF104,0x63DF,0x77C1,0xAF75,0x4263,0x2030,0xE51A,0xFD0E,0xBF6D,0x814C,0x1814,0x2635,0xC32F,0xBEE1,0x35A2,0x88CC,0x2E39,0x9357,0x55F2,0xFC82,0x7A47,0xC8AC,0xBAE7,0x322B,0xE695,0xC0A0,0x1998,0x9ED1,0xA37F,0x4466,0x547E,0x3BAB,0x0B83,0x8CCA,0xC729,0x6BD3,0x283C,0xA779,0xBCE2,0x161D,0xAD76,0xDB3B,0x6456,0x744E,0x141E,0x92DB,0x0C0A,0x486C,0xB8E4,0x9F5D,0xBD6E,0x43EF,0xC4A6,0x39A8,0x31A4,0xD337,0xF28B,0xD532,0x8B43,0x6E59,0xDAB7,0x018C,0xB164,0x9CD2,0x49E0,0xD8B4,0xACFA,0xF307,0xCF25,0xCAAF,0xF48E,0x47E9,0x1018,0x6FD5,0xF088,0x4A6F,0x5C72,0x3824,0x57F1,0x73C7,0x9751,0xCB23,0xA17C,0xE89C,0x3E21,0x96DD,0x61DC,0x0D86,0x0F85,0xE090,0x7C42,0x71C4,0xCCAA,0x90D8,0x0605,0xF701,0x1C12,0xC2A3,0x6A5F,0xAEF9,0x69D0,0x1791,0x9958,0x3A27,0x27B9,0xD938,0xEB13,0x2BB3,0x2233,0xD2BB,0xA970,0x0789,0x33A7,0x2DB6,0x3C22,0x1592,0xC920,0x8749,0xAAFF,0x5078,0xA57A,0x038F,0x59F8,0x0980,0x1A17,0x65DA,0xD731,0x84C6,0xD0B8,0x82C3,0x29B0,0x5A77,0x1E11,0x7BCB,0xA8FC,0x6DD6,0x2C3A];
pub(crate) const TKIP_SBOX1:[u16;256]=[0xA5C6,0x84F8,0x99EE,0x8DF6,0x0DFF,0xBDD6,0xB1DE,0x5491,0x5060,0x0302,0xA9CE,0x7D56,0x19E7,0x62B5,0xE64D,0x9AEC,0x458F,0x9D1F,0x4089,0x87FA,0x15EF,0xEBB2,0xC98E,0x0BFB,0xEC41,0x67B3,0xFD5F,0xEA45,0xBF23,0xF753,0x96E4,0x5B9B,0xC275,0x1CE1,0xAE3D,0x6A4C,0x5A6C,0x417E,0x02F5,0x4F83,0x5C68,0xF451,0x34D1,0x08F9,0x93E2,0x73AB,0x5362,0x3F2A,0x0C08,0x5295,0x6546,0x5E9D,0x2830,0xA137,0x0F0A,0xB52F,0x090E,0x3624,0x9B1B,0x3DDF,0x26CD,0x694E,0xCD7F,0x9FEA,0x1B12,0x9E1D,0x7458,0x2E34,0x2D36,0xB2DC,0xEEB4,0xFB5B,0xF6A4,0x4D76,0x61B7,0xCE7D,0x7B52,0x3EDD,0x715E,0x9713,0xF5A6,0x68B9,0x0000,0x2CC1,0x6040,0x1FE3,0xC879,0xEDB6,0xBED4,0x468D,0xD967,0x4B72,0xDE94,0xD498,0xE8B0,0x4A85,0x6BBB,0x2AC5,0xE54F,0x16ED,0xC586,0xD79A,0x5566,0x9411,0xCF8A,0x10E9,0x0604,0x81FE,0xF0A0,0x4478,0xBA25,0xE34B,0xF3A2,0xFE5D,0xC080,0x8A05,0xAD3F,0xBC21,0x4870,0x04F1,0xDF63,0xC177,0x75AF,0x6342,0x3020,0x1AE5,0x0EFD,0x6DBF,0x4C81,0x1418,0x3526,0x2FC3,0xE1BE,0xA235,0xCC88,0x392E,0x5793,0xF255,0x82FC,0x477A,0xACC8,0xE7BA,0x2B32,0x95E6,0xA0C0,0x9819,0xD19E,0x7FA3,0x6644,0x7E54,0xAB3B,0x830B,0xCA8C,0x29C7,0xD36B,0x3C28,0x79A7,0xE2BC,0x1D16,0x76AD,0x3BDB,0x5664,0x4E74,0x1E14,0xDB92,0x0A0C,0x6C48,0xE4B8,0x5D9F,0x6EBD,0xEF43,0xA6C4,0xA839,0xA431,0x37D3,0x8BF2,0x32D5,0x438B,0x596E,0xB7DA,0x8C01,0x64B1,0xD29C,0xE049,0xB4D8,0xFAAC,0x07F3,0x25CF,0xAFCA,0x8EF4,0xE947,0x1810,0xD56F,0x88F0,0x6F4A,0x725C,0x2438,0xF157,0xC773,0x5197,0x23CB,0x7CA1,0x9CE8,0x213E,0xDD96,0xDC61,0x860D,0x850F,0x90E0,0x427C,0xC471,0xAACC,0xD890,0x0506,0x01F7,0x121C,0xA3C2,0x5F6A,0xF9AE,0xD069,0x9117,0x5899,0x273A,0xB927,0x38D9,0x13EB,0xB32B,0x3322,0xBBD2,0x70A9,0x8907,0xA733,0xB62D,0x223C,0x9215,0x20C9,0x4987,0xFFAA,0x7850,0x7AA5,0x8F03,0xF859,0x8009,0x171A,0xDA65,0x31D7,0xC684,0xB8D0,0xC382,0xB029,0x775A,0x111E,0xCB7B,0xFCA8,0xD66D,0x3A2C];

// -- TKIP (RC4 + key mixing) decryption, ported from aircrack-ng calc_tkip_ppk --
fn tkip_s(x:u16)->u16{TKIP_SBOX0[(x&0xff) as usize]^TKIP_SBOX1[(x>>8) as usize]}
fn rotr1(x:u16)->u16{(x>>1)|((x&1)<<15)}

/// derive the 16-byte RC4 per-packet key for a TKIP frame. `frame` is the full 802.11 frame.
pub fn tkip_rc4_key(frame:&[u8],tk1:&[u8])->Option<[u8;16]>{
    if tk1.len()<16{return None}
    let fc1=frame[1];
    let mut z:usize=if fc1&3!=3{24}else{30};
    let subtype=(frame[0]>>4)&15;
    if subtype==8{z+=2}
    if frame.len()<z+8{return None}
    let iv16:u16=((frame[z] as u16)<<8)|(frame[z+2] as u16);
    let iv32:u32=(frame[z+4] as u32)|((frame[z+5] as u32)<<8)|((frame[z+6] as u32)<<16)|((frame[z+7] as u32)<<24);
    let tk16=|n:usize|->u16{(tk1[2*n] as u16)|((tk1[2*n+1] as u16)<<8)};
    let mut ppk=[0u16;6];
    ppk[0]=(iv32&0xffff) as u16;
    ppk[1]=(iv32>>16) as u16;
    ppk[2]=(frame[10] as u16)|((frame[11] as u16)<<8);
    ppk[3]=(frame[12] as u16)|((frame[13] as u16)<<8);
    ppk[4]=(frame[14] as u16)|((frame[15] as u16)<<8);
    for i in 0..8u16{
        ppk[0]=ppk[0].wrapping_add(tkip_s(ppk[4]^tk16(((i&1)+0) as usize)));
        ppk[1]=ppk[1].wrapping_add(tkip_s(ppk[0]^tk16(((i&1)+2) as usize)));
        ppk[2]=ppk[2].wrapping_add(tkip_s(ppk[1]^tk16(((i&1)+4) as usize)));
        ppk[3]=ppk[3].wrapping_add(tkip_s(ppk[2]^tk16(((i&1)+6) as usize)));
        ppk[4]=ppk[4].wrapping_add(tkip_s(ppk[3]^tk16((i&1) as usize))).wrapping_add(i);
    }
    ppk[5]=ppk[4].wrapping_add(iv16);
    ppk[0]=ppk[0].wrapping_add(tkip_s(ppk[5]^tk16(0)));
    ppk[1]=ppk[1].wrapping_add(tkip_s(ppk[0]^tk16(1)));
    ppk[2]=ppk[2].wrapping_add(tkip_s(ppk[1]^tk16(2)));
    ppk[3]=ppk[3].wrapping_add(tkip_s(ppk[2]^tk16(3)));
    ppk[4]=ppk[4].wrapping_add(tkip_s(ppk[3]^tk16(4)));
    ppk[5]=ppk[5].wrapping_add(tkip_s(ppk[4]^tk16(5)));
    ppk[0]=ppk[0].wrapping_add(rotr1(ppk[5]^tk16(6)));
    ppk[1]=ppk[1].wrapping_add(rotr1(ppk[0]^tk16(7)));
    ppk[2]=ppk[2].wrapping_add(rotr1(ppk[1]));
    ppk[3]=ppk[3].wrapping_add(rotr1(ppk[2]));
    ppk[4]=ppk[4].wrapping_add(rotr1(ppk[3]));
    ppk[5]=ppk[5].wrapping_add(rotr1(ppk[4]));
    let mut key=[0u8;16];
    key[0]=(iv16>>8) as u8;
    key[1]=(((iv16>>8) as u8)|0x20)&0x7f;
    key[2]=(iv16&0xff) as u8;
    key[3]=((ppk[5]^tk16(0))>>1) as u8;
    for i in 0..6{
        key[4+2*i]=(ppk[i]&0xff) as u8;
        key[5+2*i]=(ppk[i]>>8) as u8;
    }
    Some(key)
}

pub(crate) fn crc32_ieee(data:&[u8])->u32{
    let mut crc:u32=0xffff_ffff;
    for &b in data{
        crc^=b as u32;
        for _ in 0..8{crc=(crc>>1)^if crc&1!=0{0xedb8_8320}else{0}}
    }
    !crc
}

/// decrypt one TKIP-protected data frame. TK1 = temporal key bytes 32..48 of the PTK.
/// returns (msdu_plaintext, ethertype) — MSDU (LLC) after the 802.11 header, MIC/ICV stripped.
pub fn wpa_tkip_decrypt(frame:&[u8],tk:&[u8])->Option<(Vec<u8>,Option<u16>)>{
    use rc4::{Rc4,KeyInit,StreamCipher};
    use rc4::consts::U16;
    let frame=strip_fcs(frame);
    if frame.len()<40{return None}
    let fc=u16::from_le_bytes([frame[0],frame[1]]);
    if fc&0x4000==0{return None}
    let key=tkip_rc4_key(frame,tk)?;
    let fc1=frame[1];
    let mut z:usize=if fc1&3!=3{24}else{30};
    if (frame[0]>>4)&15==8{z+=2}
    let ciphertext=&frame[z+8..];
    if ciphertext.len()<12{return None}
    let mut rc=Rc4::<U16>::new_from_slice(&key).expect("rc4");
    let mut dec=ciphertext.to_vec();
    rc.apply_keystream(&mut dec);
    // ICV = crc32 of everything before it
    let icv_off=dec.len()-4;
    let want=u32::from_le_bytes([dec[icv_off],dec[icv_off+1],dec[icv_off+2],dec[icv_off+3]]);
    if crc32_ieee(&dec[..icv_off])!=want{return None}
    // strip ICV(4) + MIC(8)
    if icv_off<8{return None}
    let msdu=dec[..icv_off-8].to_vec();
    let etype=if msdu.len()>=8&&msdu[0]==0xaa&&msdu[1]==0xaa{Some(u16::from_be_bytes([msdu[6],msdu[7]]))}else{None};
    Some((msdu,etype))
}

pub fn wpa_pmk(password:&str,ssid:&str)->[u8;32]{
    use pbkdf2::pbkdf2_hmac;
    let mut pmk=[0u8;32];
    pbkdf2_hmac::<sha1::Sha1>(password.as_bytes(),ssid.as_bytes(),4096,&mut pmk);
    pmk
}

fn hmac_sha1(key:&[u8],data:&[u8])->Vec<u8>{
    use hmac::{Hmac,Mac};
    let mut m=<Hmac<sha1::Sha1> as Mac>::new_from_slice(key).expect("hmac");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

pub fn wpa_pmkid(pmk:&[u8;32],aa:&[u8],sa:&[u8])->[u8;16]{
    let mut data=b"PMK Name".to_vec();
    data.extend_from_slice(aa);
    data.extend_from_slice(sa);
    hmac_sha1(pmk,&data)[..16].try_into().unwrap_or([0;16])
}

pub fn wpa_ptk(pmk:&[u8;32],aa:&[u8],sa:&[u8],anonce:&[u8],snonce:&[u8])->Vec<u8>{
    // PRF-512: "Pairwise key expansion\0" + min/max macs + min/max nonces + counter
    let mut data=Vec::new();
    let (minmac,maxmac)=if aa<sa{(aa,sa)}else{(sa,aa)};
    let (minn,maxn)=if anonce<snonce{(anonce,snonce)}else{(snonce,anonce)};
    data.extend_from_slice(minmac);data.extend_from_slice(maxmac);
    data.extend_from_slice(minn);data.extend_from_slice(maxn);
    let mut ptk=Vec::new();
    for i in 0..4u8{
        let mut input=b"Pairwise key expansion".to_vec();
        input.push(0);
        input.extend_from_slice(&data);
        input.push(i);
        ptk.extend_from_slice(&hmac_sha1(pmk,&input));
    }
    ptk.truncate(64);
    ptk
}

pub fn wpa_mic(ptk:&[u8],eapol_zeroed:&[u8],wpa2:bool)->Vec<u8>{
    let kck=&ptk[..16];
    if wpa2{
        hmac_sha1(kck,eapol_zeroed)[..16].to_vec()
    }else{
        hmac_md5(kck,eapol_zeroed)[..16].to_vec()
    }
}

use ccm::consts::{U8,U13};
type Aes128CcmWpa = ccm::Ccm<aes::Aes128,U8,U13>;

/// decrypt one 802.11 CCMP-protected data frame with the temporal key (PTK bytes 32..48).
/// returns (decrypted_llc_payload, ethertype) — the plaintext after the 802.11 header.
pub(crate) fn strip_fcs(frame:&[u8])->&[u8]{
    if frame.len()>8&&crc32_ieee(&frame[..frame.len()-4])==u32::from_le_bytes([frame[frame.len()-4],frame[frame.len()-3],frame[frame.len()-2],frame[frame.len()-1]]){
        &frame[..frame.len()-4]
    }else{frame}
}


use ccm::consts::U4;
type Aes128CcmZigbee32 = ccm::Ccm<aes::Aes128,U4,U13>;
type Aes128CcmZigbee64 = ccm::Ccm<aes::Aes128,U8,U13>;
type Aes128CcmZigbee128 = ccm::Ccm<aes::Aes128,U16,U13>;

/// Decrypt a ZigBee CCM* ciphertext carrying its encrypted MIC/tag.
/// `mic_len` is normally 4 for ZigBee PRO ENC-MIC32. A zero-length MIC uses
/// the CCM* encryption-only counter arrangement (message encryption starts at counter block 1).
pub fn zigbee_ccm_decrypt(key:&[u8],nonce:&[u8;13],aad:&[u8],ciphertext_with_mic:&[u8],mic_len:usize)->Option<Vec<u8>>{
    if key.len()!=16{return None}
    match mic_len{
        4=>{let c=Aes128CcmZigbee32::new_from_slice(key).ok()?;c.decrypt(nonce.into(),Payload{msg:ciphertext_with_mic,aad}).ok()}
        8=>{let c=Aes128CcmZigbee64::new_from_slice(key).ok()?;c.decrypt(nonce.into(),Payload{msg:ciphertext_with_mic,aad}).ok()}
        16=>{let c=Aes128CcmZigbee128::new_from_slice(key).ok()?;c.decrypt(nonce.into(),Payload{msg:ciphertext_with_mic,aad}).ok()}
        0=>{
            let mut out=ciphertext_with_mic.to_vec();
            let mut block=[0u8;16];block[0]=1;block[1..14].copy_from_slice(nonce);block[15]=1;
            let key16:[u8;16]=key.try_into().ok()?;aes128_ctr_crypt(&mut out,&key16,&block);
            Some(out)
        }
        _=>None,
    }
}

/// ZigBee Matyas-Meyer-Oseas hash used by the trust-center key-transport/key-load key hashes.
pub fn zigbee_mmo_hash(input:&[u8])->[u8;16]{
    use aes::cipher::{BlockEncrypt,KeyInit};
    let mut out=[0u8;16];
    let mut padded=input.to_vec();
    padded.push(0x80);
    while padded.len()%16!=14{padded.push(0)}
    let bits=(input.len()*8)as u16;
    padded.push((bits>>8)as u8);padded.push(bits as u8);
    for chunk in padded.chunks_exact(16){
        let cipher=aes::Aes128::new((&out).into());
        let mut block=aes::cipher::generic_array::GenericArray::from_slice(chunk).clone();cipher.encrypt_block(&mut block);
        let encrypted:[u8;16]=block.into();
        for j in 0..16{out[j]=encrypted[j]^chunk[j]}
    }
    out
}

/// ZigBee keyed hash: key-transport uses input 0x00, key-load uses 0x02.
pub fn zigbee_key_hash(key:&[u8;16],input:u8)->[u8;16]{
    let mut inner=Vec::with_capacity(17);for b in key{inner.push(*b^0x36)}inner.push(input);
    let ih=zigbee_mmo_hash(&inner);
    let mut outer=Vec::with_capacity(32);for b in key{outer.push(*b^0x5c)}outer.extend_from_slice(&ih);
    zigbee_mmo_hash(&outer)
}

pub fn wpa_ccmp_decrypt(frame:&[u8],tk:&[u8])->Option<(Vec<u8>,Option<u16>)>{
    let frame=strip_fcs(frame);
    if frame.len()<32{return None}
    let fc=u16::from_le_bytes([frame[0],frame[1]]);
    if fc&0x4000==0{return None} // protected bit required
    let tods=fc&0x0100!=0;let fromds=fc&0x0200!=0;
    let subtype=(fc>>4)&15;
    let qos=(subtype&0x8)!=0;
    let mut hdr_len=24usize;
    if tods&&fromds{hdr_len+=6}
    let addr2=&frame[10..16];
    let mut pos=hdr_len;
    let mut tid=0u8;
    if qos&&frame.len()>=pos+2{
        tid=frame[pos]&0x0f;pos+=2;
    }
    if frame.len()<pos+8+8{return None}
    // CCMP header: pn0,pn1,rsvd,keyid,pn2..pn5
    let pn:[u8;6]=[frame[pos+7],frame[pos+6],frame[pos+5],frame[pos+4],frame[pos+1],frame[pos]];
    let mut nonce=[0u8;13];
    nonce[0]=tid;
    nonce[1..7].copy_from_slice(addr2);
    nonce[7..13].copy_from_slice(&pn);
    // AAD: masked FC + addr1 + addr2 + addr3 + masked SC + [addr4] + [qos_ctrl masked]
    let aad_fc=fc&0xC78F;
    let mut aad=Vec::with_capacity(32);
    aad.extend_from_slice(&aad_fc.to_le_bytes());
    aad.extend_from_slice(&frame[4..10]); // addr1
    aad.extend_from_slice(&frame[10..16]); // addr2
    aad.extend_from_slice(&frame[16..22]); // addr3
    let sc=u16::from_le_bytes([frame[22],frame[23]])&0x000f;
    aad.extend_from_slice(&sc.to_le_bytes());
    if tods&&fromds{aad.extend_from_slice(&frame[24..30]);}
    if qos{
        let qc=u16::from_le_bytes([frame[hdr_len],frame[hdr_len+1]])&0x000f;
        aad.extend_from_slice(&qc.to_le_bytes());
    }
    let ciphertext=&frame[pos+8..];
    let cipher=Aes128CcmWpa::new_from_slice(tk).ok()?;
    let dec=cipher.decrypt((&nonce).into(),Payload{msg:ciphertext,aad:&aad}).ok()?;
    let etype=if dec.len()>=8&&dec[0]==0xaa&&dec[1]==0xaa{Some(u16::from_be_bytes([dec[6],dec[7]]))}else{None};
    Some((dec,etype))
}

pub fn wpa_try_password(password:&str,ssid:&str,aa:&[u8],sa:&[u8],anonce:&[u8],snonce:&[u8],eapol_zeroed:&[u8],expected_mic:&[u8])->bool{
    let pmk=wpa_pmk(password,ssid);
    let ptk=wpa_ptk(&pmk,aa,sa,anonce,snonce);
    for wpa2 in [true,false]{
        if wpa_mic(&ptk,eapol_zeroed,wpa2)==expected_mic{return true}
    }
    false
}

#[cfg(test)]
mod zigbee_tests{
    use super::*;

    #[test]
    fn zigbee_nwk_ccm_matches_reference_frame(){
        let nwk=hex::decode("0912fcff000001d158c50d00006f0d00280100000058c50d00006f0d00004015cd19ab20").unwrap();
        let mut aad=nwk[..30].to_vec();aad[16]=0x2d;
        let mut nonce=[0u8;13];nonce[..8].copy_from_slice(&nwk[21..29]);nonce[8..12].copy_from_slice(&nwk[17..21]);nonce[12]=0x2d;
        let out=zigbee_ccm_decrypt(b"ember EM250 chip",&nonce,&aad,&nwk[30..],4).unwrap();
        assert_eq!(out,hex::decode("0860").unwrap());
    }

    #[test]
    fn zigbee_nwk_ccm_matches_longer_reference_frame(){
        let nwk=hex::decode("4802fdff4d2c1e7b2800000000072000ffffda1c000031316d646805adc32b8eafa8e32b726e3bb5a52e9376f9f8").unwrap();
        let mut aad=nwk[..22].to_vec();aad[8]=0x2d;
        let mut nonce=[0u8;13];nonce[..8].copy_from_slice(&nwk[13..21]);nonce[8..12].copy_from_slice(&nwk[9..13]);nonce[12]=0x2d;
        let out=zigbee_ccm_decrypt(b"ember EM250 chip",&nonce,&aad,&nwk[22..],4).unwrap();
        assert_eq!(out,hex::decode("0800130000000000004d2c072000ffffda1c000e").unwrap());
    }
}

// DES key expansion: 7-byte key material -> 8-byte DES key with parity bits
pub fn des_expand_key(k7:&[u8])->[u8;8]{
    let mut k=[0u8;8];
    k[0]=k7[0]&0xfe;
    k[1]=((k7[0]<<7)|(k7[1]>>1))&0xfe;
    k[2]=((k7[1]<<6)|(k7[2]>>2))&0xfe;
    k[3]=((k7[2]<<5)|(k7[3]>>3))&0xfe;
    k[4]=((k7[3]<<4)|(k7[4]>>4))&0xfe;
    k[5]=((k7[4]<<3)|(k7[5]>>5))&0xfe;
    k[6]=((k7[5]<<2)|(k7[6]>>6))&0xfe;
    k[7]=(k7[6]<<1)&0xfe;
    for b in k.iter_mut(){let mut x=*b;let mut p=1u8;for _ in 1..8{p^=x&1;x>>=1}*b|=p}
    k
}
// NetNTLMv1 verify: nt_response(24) = concat(DES(ki,challenge)) for 3 keys from MD4(utf16le(pw))
pub fn ntlmv1_check(password:&str,challenge:&[u8],response:&[u8])->bool{
    use des::{Des, cipher::{KeyInit,BlockEncrypt}};
    use des::cipher::generic_array::GenericArray;
    if challenge.len()!=8||response.len()<24{return false}
    let mut nth=ntlm_hash(password);
    nth.resize(21,0);
    let ch=GenericArray::clone_from_slice(&challenge[..8]);
    for i in 0..3{
        let dk=des_expand_key(&nth[i*7..i*7+7]);
        let cipher=Des::new(&GenericArray::clone_from_slice(&dk));
        let mut block=ch;
        cipher.encrypt_block(&mut block);
        if block[..]!=response[i*8..i*8+8]{return false}
    }
    true
}

pub fn vnc_des_check(password:&str,challenge:&[u8],response:&[u8])->bool{
    use des::{Des,cipher::{KeyInit,BlockEncrypt}};
    use des::cipher::generic_array::GenericArray;
    if challenge.len()<16||response.len()<16{return false}
    let mut key=[0u8;8];
    for (i,b) in password.as_bytes().iter().take(8).enumerate(){key[i]=b.reverse_bits();}
    let cipher=Des::new(GenericArray::from_slice(&key));
    let mut ct=Vec::new();
    for half in 0..2{
        let mut blk=GenericArray::clone_from_slice(&challenge[half*8..half*8+8]);
        cipher.encrypt_block(&mut blk);
        ct.extend_from_slice(&blk);
    }
    ct==response[..16]
}

fn krb5_gcd(a:usize,b:usize)->usize{if b==0{a}else{krb5_gcd(b,a%b)}}
pub fn krb5_nfold(input:&[u8],outlen:usize)->Vec<u8>{
    let inlen=input.len();
    let lcm=inlen*outlen/krb5_gcd(inlen,outlen);
    // build bigstr: copies rotated right by 13*i bits
    let mut bigstr=Vec::new();
    for rep in 0..(lcm/inlen){
        let nbits=inlen*8;
        let rot=(13*rep)%nbits;
        let mut rb=vec![0u8;inlen];
        for i in 0..nbits{
            let bit=(input[i/8]>>(7-(i%8)))&1;
            let j=(i+rot)%nbits;
            rb[j/8]|=bit<<(7-(j%8));
        }
        bigstr.extend_from_slice(&rb);
    }
    // add slices of outlen as big-endian ones' complement integers
    let mut acc=vec![0u8;outlen];
    for chunk in bigstr.chunks(outlen){
        // big-endian addition with end-around carry
        let mut carry=1u32; // ones complement: add then fold carry; start by plain add
        carry=0;
        for i in (0..outlen).rev(){
            let s=acc[i] as u32+chunk[i] as u32+carry;
            acc[i]=(s&0xff) as u8;
            carry=s>>8;
        }
        while carry>0{
            let mut c2=carry;carry=0;
            for i in (0..outlen).rev(){
                let s=acc[i] as u32+(c2&0xff)+carry;
                acc[i]=(s&0xff) as u8;
                carry=s>>8;
                c2>>=8;
            }
        }
    }
    acc
}
pub fn krb5_aes_dk(base:&[u8],constant:&[u8],keylen:usize)->Vec<u8>{
    use aes::cipher::{KeyInit,BlockEncrypt,generic_array::GenericArray};
    // DR: encrypt nfold(constant,16) repeatedly
    let seed=krb5_nfold(constant,16);
    let mut out=Vec::new();
    let mut blk=seed.clone();
    while out.len()<keylen{
        let mut g=GenericArray::clone_from_slice(&blk);
        if base.len()==16{
            let a=aes::Aes128::new(GenericArray::from_slice(base));
            a.encrypt_block(&mut g);
        }else{
            let a=aes::Aes256::new(GenericArray::from_slice(base));
            a.encrypt_block(&mut g);
        }
        let mut enc=[0u8;16];enc.copy_from_slice(&g);
        out.extend_from_slice(&enc);
        blk=enc.to_vec();
    }
    out.truncate(keylen);
    out
}
pub fn krb5_aes_cts_decrypt(key:&[u8],cipher:&[u8])->Option<Vec<u8>>{
    use aes::cipher::{KeyInit,BlockDecrypt,generic_array::GenericArray};
    if cipher.len()<16{return None}
    let dec_blk=|blk:&[u8]|->[u8;16]{
        let mut g=GenericArray::clone_from_slice(blk);
        if key.len()==16{let a=aes::Aes128::new(GenericArray::from_slice(key));a.decrypt_block(&mut g);}else{let a=aes::Aes256::new(GenericArray::from_slice(key));a.decrypt_block(&mut g);}
        let mut o=[0u8;16];o.copy_from_slice(&g);o
    };
    if cipher.len()==16{return Some(dec_blk(cipher).to_vec())}
    let mut blocks:Vec<Vec<u8>>=Vec::new();
    let mut p=0usize;
    while p<cipher.len(){blocks.push(cipher[p..cipher.len().min(p+16)].to_vec());p+=16;}
    if blocks.len()<2{return None}
    let lastlen=blocks.last().unwrap().len();
    let mut plaintext=Vec::new();
    let mut prev=vec![0u8;16];
    for bb in &blocks[..blocks.len()-2]{
        let d=dec_blk(bb);
        for i in 0..16{plaintext.push(d[i]^prev[i]);}
        prev=bb.clone();
    }
    let bb=dec_blk(&blocks[blocks.len()-2]);
    let mut lastplaintext=Vec::new();
    for i in 0..lastlen{lastplaintext.push(bb[i]^blocks[blocks.len()-1][i]);}
    let omitted=&bb[lastlen..];
    let mut padded=blocks[blocks.len()-1].clone();padded.extend_from_slice(omitted);
    let d2=dec_blk(&padded);
    for i in 0..16{plaintext.push(d2[i]^prev[i]);}
    plaintext.extend_from_slice(&lastplaintext);
    Some(plaintext)
}
pub fn krb5_aes_check(password:&str,salt:&[u8],etype:i64,usage:u32,cipher:&[u8])->bool{
    use hmac::{Hmac,Mac};
    if cipher.len()<32{return false}
    let keylen=if etype==17{16}else{32};
    let mut tkey=vec![0u8;keylen];
    pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password.as_bytes(),salt,4096,&mut tkey);
    // constants: usage(4B BE) | 0xAA for encryption key, 0x99 for checksum
    let mut enc_const=usage.to_be_bytes().to_vec();enc_const.push(0xAA);
    let mut mac_const=usage.to_be_bytes().to_vec();mac_const.push(0x55);
    let base=krb5_aes_dk(&tkey,b"kerberos",keylen);
    let ke=krb5_aes_dk(&base,&enc_const,keylen);
    let kc=krb5_aes_dk(&base,&mac_const,keylen);
    let body=&cipher[..cipher.len()-12];
    let expect_hmac=&cipher[cipher.len()-12..];
    let plain=match krb5_aes_cts_decrypt(&ke,body){Some(p)=>p,None=>return false};
    type HmacSha1=Hmac<sha1::Sha1>;
    let mut mac=<HmacSha1 as Mac>::new_from_slice(&kc).unwrap();
    mac.update(&plain);
    let tag=mac.finalize().into_bytes();
    &tag[..12]==expect_hmac
}

fn hkdf_extract_sha256(salt:&[u8],ikm:&[u8])->Vec<u8>{
    use hmac::{Hmac,Mac};
    type H=Hmac<sha2::Sha256>;
    let mut mac=<H as Mac>::new_from_slice(salt).unwrap();
    mac.update(ikm);
    mac.finalize().into_bytes().to_vec()
}
fn hkdf_expand_sha256(prk:&[u8],info:&[u8],len:usize)->Vec<u8>{
    use hmac::{Hmac,Mac};
    type H=Hmac<sha2::Sha256>;
    let mut out=Vec::new();let mut t=Vec::new();let mut counter=1u8;
    while out.len()<len{
        let mut mac=<H as Mac>::new_from_slice(prk).unwrap();
        mac.update(&t);mac.update(info);mac.update(&[counter]);
        t=mac.finalize().into_bytes().to_vec();
        out.extend_from_slice(&t);
        counter+=1;
    }
    out.truncate(len);out
}
fn quic_hkdf_label(label:&str,len:usize)->Vec<u8>{
    let mut out=(len as u16).to_be_bytes().to_vec();
    let full=format!("tls13 {label}");
    out.push(full.len() as u8);
    out.extend_from_slice(full.as_bytes());
    out.push(0);
    out
}
pub struct QuicInitialKeys{pub key:Vec<u8>,pub iv:Vec<u8>,pub hp:Vec<u8>}
pub fn quic_initial_keys(dcid:&[u8],client:bool)->QuicInitialKeys{
    // QUIC v1 RFC9001
    let salt=hex::decode("38762cf7f55934b34d179ae6a4c80cadccbb7f0a").unwrap();
    let secret=hkdf_extract_sha256(&salt,dcid);
    let label=if client{"client in"}else{"server in"};
    let in_secret=hkdf_expand_sha256(&secret,&quic_hkdf_label(label,32),32);
    let key=hkdf_expand_sha256(&in_secret,&quic_hkdf_label("quic key",16),16);
    let iv=hkdf_expand_sha256(&in_secret,&quic_hkdf_label("quic iv",12),12);
    let hp=hkdf_expand_sha256(&in_secret,&quic_hkdf_label("quic hp",16),16);
    QuicInitialKeys{key,iv,hp}
}
pub fn quic_decrypt_initial(packet:&[u8])->Option<(Vec<u8>,bool,u64)>{
    use aes::cipher::{KeyInit,BlockEncrypt,generic_array::GenericArray};
    use aes_gcm::{Aes128Gcm,Nonce,aead::{Aead,Payload}};
    if packet.len()<20{return None}
    let b0=packet[0];
    if b0&0x80==0{return None} // long header only
    let typ=(b0>>4)&3;
    if typ!=0{return None} // initial only
    if packet.len()<7{return None}
    let dlen=packet[5] as usize;
    if packet.len()<6+dlen+1{return None}
    let dcid=&packet[6..6+dlen];
    let scoff=6+dlen;
    let slen=packet[scoff] as usize;
    let mut pos=scoff+1+slen;
    // token length varint
    let (toklen,used)=quic_varint(&packet[pos..])?;
    pos+=used+toklen as usize;
    // length varint
    let (plen,used2)=quic_varint(&packet[pos..])?;
    pos+=used2;
    // header protection: sample starts 4 bytes after packet number offset
    let pn_offset=pos;
    if packet.len()<pn_offset+4+16{return None}
    let sample_start=pn_offset+4;
    let sample=&packet[sample_start..sample_start+16];
    for client in [true,false]{
        let keys=quic_initial_keys(dcid,client);
        let aes=aes::Aes128::new(GenericArray::from_slice(&keys.hp));
        let mut blk=GenericArray::clone_from_slice(sample);
        aes.encrypt_block(&mut blk);
        let mask=&blk[..5];
        let mut hdr=packet[..pn_offset].to_vec();
        hdr[0]^=mask[0]&0x0f;
        let pnlen=(hdr[0]&3)as usize+1;
        if pn_offset+pnlen+16>packet.len(){continue}
        let mut pnbytes=packet[pn_offset..pn_offset+pnlen].to_vec();
        for i in 0..pnlen{pnbytes[i]^=mask[1+i];}
        let pn=pnbytes.iter().fold(0u64,|a,b|(a<<8)|*b as u64);
        let mut fullhdr=hdr.clone();
        fullhdr.extend_from_slice(&pnbytes);
        let end=(pn_offset+plen as usize).min(packet.len());
        if end<=pn_offset+pnlen+16{continue}
        let ct=&packet[pn_offset+pnlen..end];
        // nonce = iv xor pn
        let mut nonce=keys.iv.clone();
        let pnbe=pn.to_be_bytes();
        for i in 0..8{nonce[12-1-i]^=pnbe[8-1-i];}
        let cipher=<Aes128Gcm as aes_gcm::aead::KeyInit>::new_from_slice(&keys.key).unwrap();
        if let Ok(plain)=cipher.decrypt(Nonce::from_slice(&nonce),Payload{msg:ct,aad:&fullhdr}){
            return Some((plain,client,pn))
        }
    }
    None
}
fn quic_varint(b:&[u8])->Option<(u64,usize)>{
    if b.is_empty(){return None}
    let msb=b[0]>>6;
    let len=1usize<<msb;
    if b.len()<len{return None}
    let mut v=(b[0]&0x3f)as u64;
    for i in 1..len{v=(v<<8)|b[i]as u64;}
    Some((v,len))
}
pub fn quic_extract_crypto_frames(plain:&[u8])->Vec<Vec<u8>>{
    // frame types: 0x06 CRYPTO; reassemble by offset
    let mut frames:Vec<(u64,Vec<u8>)>=Vec::new();
    let mut pos=0usize;
    while pos<plain.len(){
        let ft=plain[pos];pos+=1;
        match ft{
            0x00=>{}, // padding
            0x01=>{}, // ping
            0x02|0x03=>{ // ack: type, then smallest ack varints — bail out, rarely useful here
                break
            }
            0x06=>{
                if let Some((off,u1))=quic_varint(&plain[pos..]){
                    pos+=u1;
                    if let Some((len,u2))=quic_varint(&plain[pos..]){
                        pos+=u2;
                        let end=(pos+len as usize).min(plain.len());
                        frames.push((off,plain[pos..end].to_vec()));
                        pos=end;
                        continue
                    }
                }
                break
            }
            _=>break
        }
    }
    frames.sort_by_key(|x|x.0);
    let mut out=Vec::new();
    let mut cur=Vec::new();let mut expect=0u64;
    for (off,data) in frames{
        if off==expect{cur.extend_from_slice(&data);expect+=data.len()as u64;}
        else{if !cur.is_empty(){out.push(std::mem::take(&mut cur));}expect=off+data.len()as u64;cur=data;}
    }
    if !cur.is_empty(){out.push(cur);}
    out
}
