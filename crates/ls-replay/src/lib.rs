use ls_core::{CoreError, Result};
use serde_json::json;
use std::io::Write;
use std::net::{TcpStream,UdpSocket,ToSocketAddrs};
use std::time::Duration;

pub fn replay_payloads(target:&str,protocol:&str,payloads:&[Vec<u8>],dry_run:bool,rate_limit_per_sec:u32)->Result<serde_json::Value>{
    if payloads.is_empty(){return Err(CoreError::InvalidInput("no payloads".into()))}
    if dry_run{return Ok(json!({"dry_run":true,"target":target,"protocol":protocol,"payloads":payloads.len(),"bytes":payloads.iter().map(Vec::len).sum::<usize>(),"note":"未发送网络流量；设置 dry_run=false 才会重放"}))}
    let delay=if rate_limit_per_sec==0{Duration::ZERO}else{Duration::from_millis((1000/rate_limit_per_sec.max(1)) as u64)};
    let mut sent=0usize;let mut errors=Vec::new();
    match protocol.to_ascii_lowercase().as_str(){
        "udp"=>{let sock=UdpSocket::bind("0.0.0.0:0")?;for p in payloads{if let Err(e)=sock.send_to(p,target){errors.push(e.to_string())}else{sent+=1}if !delay.is_zero(){std::thread::sleep(delay)}}},
        "tcp"=>{let addr=target.to_socket_addrs()?.next().ok_or_else(||CoreError::InvalidInput("target did not resolve".into()))?;let mut stream=TcpStream::connect_timeout(&addr,Duration::from_secs(5))?;for p in payloads{if let Err(e)=stream.write_all(p){errors.push(e.to_string());break}else{sent+=1}if !delay.is_zero(){std::thread::sleep(delay)}}},
        other=>return Err(CoreError::InvalidInput(format!("unsupported replay protocol {other}"))),
    }
    Ok(json!({"dry_run":false,"target":target,"protocol":protocol,"payloads":payloads.len(),"sent":sent,"bytes":payloads.iter().take(sent).map(Vec::len).sum::<usize>(),"errors":errors}))
}

pub fn parse_hex_payloads(items:&[String])->Result<Vec<Vec<u8>>>{
    let mut out=Vec::new();for item in items{let cleaned:String=item.chars().filter(|c|!c.is_whitespace()).collect();out.push(hex::decode(&cleaned).map_err(|e|CoreError::InvalidInput(format!("invalid hex payload: {e}")))?)}Ok(out)
}
