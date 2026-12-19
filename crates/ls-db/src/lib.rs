use ls_core::{AnalysisSession, PacketRecord, Result, SourceType};
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;
use rusqlite::{params, Connection};
use serde_json::json;

pub struct SessionDb {
    pub conn: Connection,
    pub path: std::path::PathBuf,
    stream_cache: RefCell<HashMap<(String,i64),Arc<Vec<(u8,Vec<u8>)>>>>,
    payload_cache: RefCell<HashMap<String,Arc<Vec<Vec<u8>>>>>,
}

impl SessionDb {
    pub fn open(path: &std::path::Path) -> Result<Self> {
        let conn = Connection::open(path).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        conn.pragma_update(None, "journal_mode", "WAL").map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        conn.pragma_update(None, "synchronous", "NORMAL").map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let db = Self { conn, path: path.to_path_buf(), stream_cache: RefCell::new(HashMap::new()), payload_cache: RefCell::new(HashMap::new()) };
        db.migrate()?;
        Ok(db)
    }

    fn migrate(&self) -> Result<()> {
        self.conn.execute_batch(r#"
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS sessions(
  id TEXT PRIMARY KEY,
  source_path TEXT NOT NULL,
  source_type TEXT NOT NULL,
  created_at TEXT NOT NULL,
  status TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS packets(
  session_id TEXT NOT NULL,
  packet_no INTEGER NOT NULL,
  ts_ns INTEGER NOT NULL,
  captured_len INTEGER NOT NULL,
  original_len INTEGER NOT NULL,
  linktype INTEGER NOT NULL,
  src TEXT, dst TEXT, sport INTEGER, dport INTEGER,
  protocol TEXT NOT NULL,
  tcp_seq INTEGER, tcp_flags INTEGER,
  payload BLOB NOT NULL,
  raw_frame BLOB,
  summary_json TEXT NOT NULL,
  PRIMARY KEY(session_id, packet_no)
);
CREATE INDEX IF NOT EXISTS idx_packets_session_proto ON packets(session_id, protocol);
CREATE INDEX IF NOT EXISTS idx_packets_session_ports ON packets(session_id, sport, dport);
CREATE TABLE IF NOT EXISTS streams(
  session_id TEXT NOT NULL,
  stream_id INTEGER NOT NULL,
  transport TEXT NOT NULL,
  endpoint_a TEXT NOT NULL, port_a INTEGER NOT NULL,
  endpoint_b TEXT NOT NULL, port_b INTEGER NOT NULL,
  first_ts INTEGER, last_ts INTEGER,
  bytes_a_to_b INTEGER NOT NULL DEFAULT 0,
  bytes_b_to_a INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(session_id, stream_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_streams_key ON streams(session_id, transport, endpoint_a, port_a, endpoint_b, port_b);
CREATE TABLE IF NOT EXISTS stream_chunks(
  session_id TEXT NOT NULL,
  stream_id INTEGER NOT NULL,
  direction INTEGER NOT NULL,
  seq INTEGER NOT NULL,
  first_packet INTEGER NOT NULL,
  payload BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_stream_chunks ON stream_chunks(session_id, stream_id, direction, seq);
CREATE TABLE IF NOT EXISTS artifacts(
  session_id TEXT NOT NULL,
  artifact_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  mime TEXT,
  size INTEGER NOT NULL,
  sha256 TEXT,
  storage_path TEXT,
  source_json TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY(session_id, artifact_id)
);
CREATE TABLE IF NOT EXISTS module_results(
  session_id TEXT NOT NULL,
  module_id TEXT NOT NULL,
  status TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  summary_json TEXT NOT NULL,
  result_json TEXT NOT NULL,
  error TEXT,
  PRIMARY KEY(session_id, module_id)
);
CREATE TABLE IF NOT EXISTS logs(
  session_id TEXT NOT NULL,
  log_index INTEGER NOT NULL,
  ts TEXT,
  source TEXT,
  level TEXT,
  event_id TEXT,
  message TEXT NOT NULL,
  fields_json TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY(session_id, log_index)
);
CREATE INDEX IF NOT EXISTS idx_logs_session_level ON logs(session_id, level);
CREATE TABLE IF NOT EXISTS comments(
  session_id TEXT NOT NULL,
  object_type TEXT NOT NULL,
  object_id TEXT NOT NULL,
  comment TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY(session_id, object_type, object_id)
);
CREATE TABLE IF NOT EXISTS settings(
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL
);
"#).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let _ = self.conn.execute("ALTER TABLE packets ADD COLUMN raw_frame BLOB", []);
        Ok(())
    }

    pub fn create_session(&self, id: &str, source_path: &str, source_type: SourceType) -> Result<()> {
        let st = match source_type { SourceType::Pcap => "pcap", SourceType::Log => "log", SourceType::Evtx => "evtx" };
        self.conn.execute(
            "INSERT OR REPLACE INTO sessions(id,source_path,source_type,created_at,status,metadata_json) VALUES(?1,?2,?3,?4,'created','{}')",
            params![id, source_path, st, chrono_now()],
        ).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn insert_capture(&self, session_id: &str, packets: &[PacketRecord]) -> Result<()> {
        let tx = self.conn.unchecked_transaction().map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        {
            let mut packet_stmt = tx.prepare("INSERT OR REPLACE INTO packets(session_id,packet_no,ts_ns,captured_len,original_len,linktype,src,dst,sport,dport,protocol,tcp_seq,tcp_flags,payload,raw_frame,summary_json) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)")
                .map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
            let mut stream_insert = tx.prepare("INSERT OR IGNORE INTO streams(session_id,stream_id,transport,endpoint_a,port_a,endpoint_b,port_b,first_ts,last_ts) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?8)")
                .map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
            let mut stream_lookup = tx.prepare("SELECT stream_id FROM streams WHERE session_id=?1 AND transport=?2 AND endpoint_a=?3 AND port_a=?4 AND endpoint_b=?5 AND port_b=?6")
                .map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
            let mut chunk_insert = tx.prepare("INSERT INTO stream_chunks(session_id,stream_id,direction,seq,first_packet,payload) VALUES(?1,?2,?3,?4,?5,?6)")
                .map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
            let mut update_a = tx.prepare("UPDATE streams SET bytes_a_to_b=bytes_a_to_b+?3,last_ts=max(last_ts,?4) WHERE session_id=?1 AND stream_id=?2")
                .map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
            let mut update_b = tx.prepare("UPDATE streams SET bytes_b_to_a=bytes_b_to_a+?3,last_ts=max(last_ts,?4) WHERE session_id=?1 AND stream_id=?2")
                .map_err(|e| ls_core::CoreError::Database(e.to_string()))?;

            let mut next_stream_id = 1i64;
            for p in packets {
                packet_stmt.execute(params![
                    session_id,p.packet_no as i64,p.ts_ns,p.captured_len as i64,p.original_len as i64,p.linktype as i64,
                    p.src.clone(),p.dst.clone(),p.sport.map(|x| x as i64),p.dport.map(|x| x as i64),p.protocol.clone(),
                    p.tcp_seq.map(|x| x as i64),p.tcp_flags.map(|x| x as i64),p.payload.clone(),p.raw_frame.clone(),p.summary.to_string()
                ]).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;

                if (p.protocol == "tcp" || p.protocol == "udp") && p.src.is_some() && p.dst.is_some() && p.sport.is_some() && p.dport.is_some() {
                    let src = p.src.clone().unwrap(); let dst = p.dst.clone().unwrap();
                    let sp = p.sport.unwrap() as i64; let dp = p.dport.unwrap() as i64;
                    let (ea, pa, eb, pb, direction) = if (src.clone(), sp) <= (dst.clone(), dp) { (src, sp, dst, dp, 0i64) } else { (dst, dp, src, sp, 1i64) };
                    loop {
                        stream_insert.execute(params![session_id,next_stream_id,p.protocol.clone(),ea.clone(),pa,eb.clone(),pb,p.ts_ns]).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
                        let existing: rusqlite::Result<i64> = stream_lookup.query_row(params![session_id,p.protocol.clone(),ea.clone(),pa,eb.clone(),pb], |r| r.get(0));
                        match existing {
                            Ok(stream_id) => {
                                if !p.payload.is_empty() {
                                    chunk_insert.execute(params![session_id,stream_id,direction,p.tcp_seq.unwrap_or(0) as i64,p.packet_no as i64,p.payload.clone()]).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
                                    if direction == 0 { update_a.execute(params![session_id,stream_id,p.payload.len() as i64,p.ts_ns]).map_err(|e| ls_core::CoreError::Database(e.to_string()))?; }
                                    else { update_b.execute(params![session_id,stream_id,p.payload.len() as i64,p.ts_ns]).map_err(|e| ls_core::CoreError::Database(e.to_string()))?; }
                                }
                                break;
                            }
                            Err(rusqlite::Error::QueryReturnedNoRows) => { next_stream_id += 1; }
                            Err(e) => return Err(ls_core::CoreError::Database(e.to_string())),
                        }
                    }
                }
            }
        }
        tx.commit().map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn packet_count(&self, session_id: &str) -> Result<u64> {
        self.conn.query_row("SELECT count(*) FROM packets WHERE session_id=?1", params![session_id], |r| r.get::<_, i64>(0))
            .map(|x| x as u64).map_err(|e| ls_core::CoreError::Database(e.to_string()))
    }

    pub fn protocol_counts(&self, session_id: &str) -> Result<serde_json::Value> {
        let mut stmt = self.conn.prepare("SELECT protocol,count(*) FROM packets WHERE session_id=?1 GROUP BY protocol ORDER BY count(*) DESC")
            .map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let rows = stmt.query_map(params![session_id], |r| Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?)))
            .map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let mut arr = Vec::new();
        for row in rows { let (p,c)=row.map_err(|e| ls_core::CoreError::Database(e.to_string()))?; arr.push(json!({"protocol":p,"count":c})); }
        Ok(json!(arr))
    }

    pub fn list_streams(&self, session_id: &str) -> Result<serde_json::Value> {
        let mut stmt = self.conn.prepare("SELECT stream_id,transport,endpoint_a,port_a,endpoint_b,port_b,first_ts,last_ts,bytes_a_to_b,bytes_b_to_a FROM streams WHERE session_id=?1 ORDER BY stream_id")
            .map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let rows = stmt.query_map(params![session_id], |r| Ok(json!({
            "stream_id":r.get::<_,i64>(0)?,"transport":r.get::<_,String>(1)?,"endpoint_a":r.get::<_,String>(2)?,"port_a":r.get::<_,i64>(3)?,
            "endpoint_b":r.get::<_,String>(4)?,"port_b":r.get::<_,i64>(5)?,"first_ts":r.get::<_,Option<i64>>(6)?,"last_ts":r.get::<_,Option<i64>>(7)?,
            "bytes_a_to_b":r.get::<_,i64>(8)?,"bytes_b_to_a":r.get::<_,i64>(9)?
        }))).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let mut arr = Vec::new();
        for row in rows { arr.push(row.map_err(|e| ls_core::CoreError::Database(e.to_string()))?); }
        Ok(json!(arr))
    }

    pub fn stream_payloads(&self, session_id: &str, stream_id: i64) -> Result<Arc<Vec<(u8, Vec<u8>)>>> {
        let key=(session_id.to_string(),stream_id);
        if let Some(v)=self.stream_cache.borrow().get(&key){return Ok(v.clone())}
        let transport:String=self.conn.query_row("SELECT transport FROM streams WHERE session_id=?1 AND stream_id=?2",params![session_id,stream_id],|r|r.get(0)).unwrap_or_else(|_|"tcp".into());
        let mut stmt = self.conn.prepare("SELECT direction,seq,payload FROM stream_chunks WHERE session_id=?1 AND stream_id=?2 ORDER BY direction,seq,first_packet")
            .map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let rows = stmt.query_map(params![session_id,stream_id], |r| Ok((r.get::<_,i64>(0)? as u8,r.get::<_,i64>(1)?,r.get::<_,Vec<u8>>(2)?)))
            .map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let mut raw = Vec::new();
        for row in rows { raw.push(row.map_err(|e| ls_core::CoreError::Database(e.to_string()))?); }
        let mut out:Vec<(u8,Vec<u8>)>=Vec::new();
        if transport=="tcp"{
            let mut cur_dir=255u8;let mut next_seq:Option<u64>=None;
            for (dir,seq,payload) in raw{
                if dir!=cur_dir{cur_dir=dir;next_seq=None}
                let start=(seq as u32) as u64;let len=payload.len() as u64;if len==0{continue}
                match next_seq{
                    None=>{out.push((dir,payload.clone()));next_seq=Some(start+len)}
                    Some(expect)=>{
                        if start<expect{
                            let overlap=(expect-start).min(len) as usize;
                            if overlap<payload.len(){out.push((dir,payload[overlap..].to_vec()))}
                        }else{
                            let gap=(start-expect).min(4096) as usize;
                            if gap>0{out.push((dir,vec![0u8;gap]))}
                            out.push((dir,payload.clone()));
                        }
                        next_seq=Some((start+len).max(expect))
                    }
                }
            }
        }else{
            for (dir,_,payload) in raw{out.push((dir,payload))}
        }
        let rc=Arc::new(out);self.stream_cache.borrow_mut().insert(key,rc.clone());Ok(rc)
    }


    pub fn stream_events(&self, session_id:&str, stream_id:i64)->Result<Vec<(u8,Vec<u8>)>>{
        let mut stmt=self.conn.prepare("SELECT direction,payload FROM stream_chunks WHERE session_id=?1 AND stream_id=?2 ORDER BY first_packet").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(params![session_id,stream_id],|r|Ok((r.get::<_,i64>(0)? as u8,r.get::<_,Vec<u8>>(1)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut out=Vec::new();for row in rows{out.push(row.map_err(|e|ls_core::CoreError::Database(e.to_string()))?)}
        Ok(out)
    }

    pub fn payloads(&self, session_id: &str) -> Result<Arc<Vec<Vec<u8>>>> {
        if let Some(v)=self.payload_cache.borrow().get(session_id){return Ok(v.clone())}
        let mut stmt = self.conn.prepare("SELECT payload FROM packets WHERE session_id=?1 AND length(payload)>0")
            .map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let rows = stmt.query_map(params![session_id], |r| r.get::<_,Vec<u8>>(0))
            .map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows { out.push(row.map_err(|e| ls_core::CoreError::Database(e.to_string()))?); }
        let rc=Arc::new(out);self.payload_cache.borrow_mut().insert(session_id.to_string(),rc.clone());Ok(rc)
    }

    pub fn packets_by_protocol(&self, session_id: &str, protocol_like: &str) -> Result<Vec<(u64,i64,serde_json::Value,Vec<u8>)>> {
        let mut stmt=self.conn.prepare("SELECT packet_no,ts_ns,summary_json,payload FROM packets WHERE session_id=?1 AND protocol LIKE ?2 ORDER BY packet_no LIMIT 20000").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(params![session_id,protocol_like],|r|{
            let summary:String=r.get(2)?;
            Ok((r.get::<_,i64>(0)? as u64,r.get::<_,i64>(1)?,serde_json::from_str::<serde_json::Value>(&summary).unwrap_or(json!({})),r.get::<_,Vec<u8>>(3)?))
        }).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut out=Vec::new();for row in rows{out.push(row.map_err(|e|ls_core::CoreError::Database(e.to_string()))?)}
        Ok(out)
    }

    pub fn packets_by_protocol_full(&self, session_id: &str, protocol_like: &str) -> Result<Vec<(u64,i64,serde_json::Value,Vec<u8>,Vec<u8>,u32)>> {
        let mut stmt=self.conn.prepare("SELECT packet_no,ts_ns,summary_json,payload,COALESCE(raw_frame,x''),linktype FROM packets WHERE session_id=?1 AND protocol LIKE ?2 ORDER BY packet_no LIMIT 20000").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(params![session_id,protocol_like],|r|{
            let summary:String=r.get(2)?;
            Ok((r.get::<_,i64>(0)? as u64,r.get::<_,i64>(1)?,serde_json::from_str::<serde_json::Value>(&summary).unwrap_or(json!({})),r.get::<_,Vec<u8>>(3)?,r.get::<_,Vec<u8>>(4)?,r.get::<_,i64>(5)? as u32))
        }).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut out=Vec::new();for row in rows{out.push(row.map_err(|e|ls_core::CoreError::Database(e.to_string()))?)}
        Ok(out)
    }

    pub fn query_packets(&self, session_id: &str, page: u32, page_size: u32, protocol_filter: Option<&str>, ip_filter: Option<&str>) -> Result<serde_json::Value> {
        let page = page.max(1);
        let page_size = page_size.clamp(1, 1000);
        let mut sql = String::from("SELECT packet_no,ts_ns,captured_len,src,dst,sport,dport,protocol,length(payload),summary_json FROM packets WHERE session_id=?1");
        let mut count_sql = String::from("SELECT count(*) FROM packets WHERE session_id=?1");
        let mut bindings: Vec<rusqlite::types::Value> = vec![session_id.to_string().into()];
        if let Some(p) = protocol_filter.filter(|x| !x.trim().is_empty()) {
            sql.push_str(" AND protocol LIKE ?"); count_sql.push_str(" AND protocol LIKE ?");
            bindings.push(format!("%{}%",p).into());
        }
        if let Some(ip) = ip_filter.filter(|x| !x.trim().is_empty()) {
            sql.push_str(" AND (src LIKE ? OR dst LIKE ?)"); count_sql.push_str(" AND (src LIKE ? OR dst LIKE ?)");
            bindings.push(format!("%{}%",ip).into()); bindings.push(format!("%{}%",ip).into());
        }
        let count_params = rusqlite::params_from_iter(bindings.iter().cloned());
        let total: i64 = self.conn.query_row(&count_sql, count_params, |r| r.get(0)).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        sql.push_str(" ORDER BY packet_no LIMIT ? OFFSET ?");
        bindings.push((page_size as i64).into());
        bindings.push((((page - 1) as i64) * (page_size as i64)).into());
        let mut stmt = self.conn.prepare(&sql).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let rows = stmt.query_map(rusqlite::params_from_iter(bindings), |r| {
            let summary: String = r.get(9)?;
            Ok(json!({"packet_no":r.get::<_,i64>(0)?,"ts_ns":r.get::<_,i64>(1)?,"captured_len":r.get::<_,i64>(2)?,"src":r.get::<_,Option<String>>(3)?,"dst":r.get::<_,Option<String>>(4)?,"sport":r.get::<_,Option<i64>>(5)?,"dport":r.get::<_,Option<i64>>(6)?,"protocol":r.get::<_,String>(7)?,"payload_len":r.get::<_,i64>(8)?,"summary":serde_json::from_str::<serde_json::Value>(&summary).unwrap_or(json!({}))}))
        }).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let mut packets = Vec::new();
        for row in rows { packets.push(row.map_err(|e| ls_core::CoreError::Database(e.to_string()))?); }
        Ok(json!({"total":total,"page":page,"page_size":page_size,"packets":packets}))
    }

    pub fn packet_overview(&self, session_id: &str) -> Result<serde_json::Value> {
        let (count,first,last,bytes): (i64,Option<i64>,Option<i64>,i64) = self.conn.query_row(
            "SELECT count(*),min(ts_ns),max(ts_ns),sum(captured_len) FROM packets WHERE session_id=?1",params![session_id],|r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get::<_,Option<i64>>(3)?.unwrap_or(0))))
            .map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        Ok(json!({"packet_count":count,"first_ts":first,"last_ts":last,"captured_bytes":bytes,"protocols":self.protocol_counts(session_id)?,"stream_count":self.list_streams(session_id)?.as_array().map(|x|x.len()).unwrap_or(0)}))
    }


    pub fn packet_range(&self, session_id:&str,start:u64,end:u64)->Result<serde_json::Value>{
        let mut stmt=self.conn.prepare("SELECT packet_no,ts_ns,captured_len,src,dst,sport,dport,protocol,length(payload),summary_json FROM packets WHERE session_id=?1 AND packet_no BETWEEN ?2 AND ?3 ORDER BY packet_no LIMIT 10000").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(params![session_id,start as i64,end as i64],|r|{
            let summary:String=r.get(9)?;
            Ok(json!({"packet_no":r.get::<_,i64>(0)?,"ts_ns":r.get::<_,i64>(1)?,"captured_len":r.get::<_,i64>(2)?,"src":r.get::<_,Option<String>>(3)?,"dst":r.get::<_,Option<String>>(4)?,"sport":r.get::<_,Option<i64>>(5)?,"dport":r.get::<_,Option<i64>>(6)?,"protocol":r.get::<_,String>(7)?,"payload_len":r.get::<_,i64>(8)?,"summary":serde_json::from_str::<serde_json::Value>(&summary).unwrap_or(json!({}))}))
        }).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut packets=Vec::new();for row in rows{packets.push(row.map_err(|e|ls_core::CoreError::Database(e.to_string()))?)}
        Ok(json!({"start":start,"end":end,"count":packets.len(),"packets":packets}))
    }

    pub fn packet_hex_dump(&self, session_id: &str, packet_no: u64) -> Result<serde_json::Value> {
        let payload: Vec<u8> = self.conn.query_row("SELECT COALESCE(NULLIF(raw_frame,x''),payload) FROM packets WHERE session_id=?1 AND packet_no=?2",params![session_id,packet_no as i64],|r| r.get(0)).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let mut lines = Vec::new();
        for (off,chunk) in payload.chunks(16).enumerate() {
            let offset = off*16;
            let hexpart = chunk.iter().map(|b| format!("{:02x}",b)).collect::<Vec<_>>().join(" ");
            let ascii: String = chunk.iter().map(|b| if b.is_ascii_graphic() || *b==b' ' { *b as char } else { '.' }).collect();
            lines.push(format!("{offset:04x}  {hexpart:<47}  {ascii}"));
        }
        Ok(json!({"packet_no":packet_no,"payload_len":payload.len(),"hex_dump":lines.join("\n")}))
    }


    pub fn find_session_by_path(&self, source_path:&str, source_type:SourceType)->Result<Option<String>>{
        let ty=match source_type{SourceType::Pcap=>"pcap",SourceType::Log=>"log",SourceType::Evtx=>"evtx"};
        let mut stmt=self.conn.prepare("SELECT id FROM sessions WHERE source_path=?1 AND source_type=?2 ORDER BY created_at DESC LIMIT 1").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut rows=stmt.query(rusqlite::params![source_path,ty]).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        if let Some(row)=rows.next().map_err(|e|ls_core::CoreError::Database(e.to_string()))?{return Ok(Some(row.get::<_,String>(0).map_err(|e|ls_core::CoreError::Database(e.to_string()))?))}
        Ok(None)
    }

    pub fn store_file_artifact(&self, session_id: &str, kind: &str, name: &str, mime: Option<&str>, bytes: &[u8], source: serde_json::Value) -> Result<serde_json::Value> {
        use sha2::Digest;
        let artifact_id = uuid::Uuid::new_v4().to_string();
        let mut dir = self.path.clone();
        dir.set_extension("artifacts");
        std::fs::create_dir_all(&dir)?;
        let safe_name: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || c=='.' || c=='-' || c=='_' { c } else { '_' }).collect();
        let file_name = format!("{}_{}", artifact_id, safe_name);
        let path = dir.join(file_name);
        std::fs::write(&path, bytes)?;
        let sha = hex::encode(sha2::Sha256::digest(bytes));
        self.conn.execute("INSERT OR REPLACE INTO artifacts(session_id,artifact_id,kind,name,mime,size,sha256,storage_path,source_json) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![session_id,artifact_id.clone(),kind,name,mime,bytes.len() as i64,sha.clone(),path.to_string_lossy().to_string(),source.to_string()])
            .map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        Ok(json!({"artifact_id":artifact_id,"kind":kind,"name":name,"mime":mime,"size":bytes.len(),"sha256":sha,"storage_path":path.to_string_lossy()}))
    }

    pub fn list_artifacts_for_flags(&self, session_id: &str) -> Result<Vec<(String,Vec<u8>)>> {
        let mut stmt=self.conn.prepare("SELECT name,storage_path,size FROM artifacts WHERE session_id=?1").map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(params![session_id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut out=Vec::new();
        for row in rows{
            let (name,sp,size)=row.map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
            if size>512*1024{
                if size>64*1024*1024{continue}
                // Multi-megabyte modem/audio attachments are legitimate CTF inputs.  Keep
                // RIFF/WAVE artifacts available to targeted media decoders while still
                // excluding other bulky transfers from the generic flag-scan corpus.
                let head=std::fs::File::open(&sp).ok().and_then(|mut f|{
                    use std::io::Read;
                    let mut head=[0u8;34*2048+6];let n=f.read(&mut head).ok()?;
                    Some((head,n))
                });
                let is_wav=head.as_ref().map(|(h,n)|*n>=12&&&h[..4]==b"RIFF" && &h[8..12]==b"WAVE").unwrap_or(false);
                let is_image=head.as_ref().map(|(h,n)|*n>=3&&(((*n>=8&&&h[..8]==b"\x89PNG\r\n\x1a\n")||&h[..3]==b"\xff\xd8\xff")||(*n>=2&&&h[..2]==b"BM"))).unwrap_or(false);
                let is_disk=head.as_ref().map(|(h,n)|{
                    let iso=*n>=32774&&&h[32769..32774]==b"CD001";
                    let mut udf=false;
                    if *n>=16*2048+6{
                        for lba in 16usize..32{
                            let off=lba*2048+1;
                            if off+5>*n{break}
                            let id=&h[off..off+5];
                            if id==b"NSR02"||id==b"NSR03"{udf=true;break}
                            if id==b"TEA01"{break}
                        }
                    }
                    *n>=512&&(&h[3..11]==b"EXFAT   "||&h[3..11]==b"NTFS    "||(*n>=1082&&h[1080]==0x53&&h[1081]==0xef)||iso||udf||(h[510]==0x55&&h[511]==0xaa))
                }).unwrap_or(false);
                if !is_wav&&!is_disk&&!is_image{continue}
            }
            if let Ok(data)=std::fs::read(&sp){out.push((name,data))}
        }
        Ok(out)
    }

    pub fn save_module_result(&self, session_id: &str, result: &ls_core::ModuleResult) -> Result<()> {
        self.conn.execute("INSERT OR REPLACE INTO module_results(session_id,module_id,status,finished_at,summary_json,result_json,error) VALUES(?1,?2,'ok',?3,?4,?5,NULL)",
            params![session_id,result.module_id,chrono_now(),result.summary.to_string(),result.data.to_string()])
            .map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn load_module_results(&self, session_id: &str) -> Result<serde_json::Value> {
        let mut stmt = self.conn.prepare("SELECT module_id,status,summary_json,result_json,error FROM module_results WHERE session_id=?1 ORDER BY module_id")
            .map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let rows = stmt.query_map(params![session_id], |r| {
            let summary: String = r.get(2)?; let data: String = r.get(3)?;
            Ok(json!({"module_id":r.get::<_,String>(0)?,"status":r.get::<_,String>(1)?,"summary":serde_json::from_str::<serde_json::Value>(&summary).unwrap_or(json!({})),"data":serde_json::from_str::<serde_json::Value>(&data).unwrap_or(json!({})),"error":r.get::<_,Option<String>>(4)?}))
        }).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let mut arr=Vec::new(); for row in rows { arr.push(row.map_err(|e| ls_core::CoreError::Database(e.to_string()))?); }
        Ok(json!(arr))
    }

    pub fn query_artifacts(&self, session_id: &str, kind: Option<&str>) -> Result<serde_json::Value> {
        let mut sql = String::from("SELECT artifact_id,kind,name,mime,size,sha256,storage_path,source_json FROM artifacts WHERE session_id=?1");
        if kind.is_some() { sql.push_str(" AND kind=?2"); }
        sql.push_str(" ORDER BY rowid");
        let mut stmt = self.conn.prepare(&sql).map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        let mapper = |r: &rusqlite::Row<'_>| {
            let source: String = r.get(7)?;
            Ok(json!({"artifact_id":r.get::<_,String>(0)?,"kind":r.get::<_,String>(1)?,"name":r.get::<_,String>(2)?,"mime":r.get::<_,Option<String>>(3)?,"size":r.get::<_,i64>(4)?,"sha256":r.get::<_,String>(5)?,"storage_path":r.get::<_,String>(6)?,"source":serde_json::from_str::<serde_json::Value>(&source).unwrap_or(json!({}))}))
        };
        let rows: Box<dyn Iterator<Item = rusqlite::Result<serde_json::Value>>> = if let Some(k)=kind {
            Box::new(stmt.query_map(params![session_id,k], mapper).map_err(|e| ls_core::CoreError::Database(e.to_string()))?)
        } else {
            Box::new(stmt.query_map(params![session_id], mapper).map_err(|e| ls_core::CoreError::Database(e.to_string()))?)
        };
        let mut arr=Vec::new();for row in rows{arr.push(row.map_err(|e|ls_core::CoreError::Database(e.to_string()))?)}
        Ok(json!({"artifacts":arr,"count":arr.len()}))
    }

    pub fn set_comment(&self, session_id: &str, object_type: &str, object_id: &str, comment: &str) -> Result<()> {
        self.conn.execute("INSERT OR REPLACE INTO comments(session_id,object_type,object_id,comment,updated_at) VALUES(?1,?2,?3,?4,?5)",params![session_id,object_type,object_id,comment,chrono_now()])
            .map_err(|e| ls_core::CoreError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn list_comments(&self, session_id: &str, object_type: Option<&str>) -> Result<serde_json::Value> {
        let mut sql=String::from("SELECT object_type,object_id,comment,updated_at FROM comments WHERE session_id=?1");if object_type.is_some(){sql.push_str(" AND object_type=?2")}
        let mut stmt=self.conn.prepare(&sql).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mapper=|r:&rusqlite::Row<'_>|Ok(json!({"object_type":r.get::<_,String>(0)?,"object_id":r.get::<_,String>(1)?,"comment":r.get::<_,String>(2)?,"updated_at":r.get::<_,String>(3)?}));
        let rows:Box<dyn Iterator<Item=rusqlite::Result<serde_json::Value>>>=if let Some(t)=object_type{Box::new(stmt.query_map(params![session_id,t],mapper).map_err(|e|ls_core::CoreError::Database(e.to_string()))?)}else{Box::new(stmt.query_map(params![session_id],mapper).map_err(|e|ls_core::CoreError::Database(e.to_string()))?)};
        let mut arr=Vec::new();for row in rows{arr.push(row.map_err(|e|ls_core::CoreError::Database(e.to_string()))?)}
        Ok(json!({"comments":arr}))
    }

    pub fn db_stats(&self, session_id: &str) -> Result<serde_json::Value> {
        let packets:i64=self.conn.query_row("SELECT count(*) FROM packets WHERE session_id=?1",params![session_id],|r|r.get(0)).unwrap_or(0);
        let streams:i64=self.conn.query_row("SELECT count(*) FROM streams WHERE session_id=?1",params![session_id],|r|r.get(0)).unwrap_or(0);
        let chunks:i64=self.conn.query_row("SELECT count(*) FROM stream_chunks WHERE session_id=?1",params![session_id],|r|r.get(0)).unwrap_or(0);
        let artifacts:i64=self.conn.query_row("SELECT count(*) FROM artifacts WHERE session_id=?1",params![session_id],|r|r.get(0)).unwrap_or(0);
        let modules:i64=self.conn.query_row("SELECT count(*) FROM module_results WHERE session_id=?1",params![session_id],|r|r.get(0)).unwrap_or(0);
        let size=std::fs::metadata(&self.path).map(|m|m.len()).unwrap_or(0);
        Ok(json!({"packets":packets,"streams":streams,"stream_chunks":chunks,"artifacts":artifacts,"module_results":modules,"db_bytes":size,"db_path":self.path.to_string_lossy()}))
    }


    pub fn set_setting(&self, key: &str, value: serde_json::Value) -> Result<()> {
        self.conn.execute("INSERT OR REPLACE INTO settings(key,value_json) VALUES(?1,?2)",params![key,value.to_string()]).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<serde_json::Value>> {
        let value: Option<String> = self.conn.query_row("SELECT value_json FROM settings WHERE key=?1",params![key],|r|r.get(0)).ok();
        Ok(value.and_then(|x|serde_json::from_str(&x).ok()))
    }


    pub fn raw_frames(&self, session_id: &str, protocol_filter: Option<&str>, ip_filter: Option<&str>) -> Result<Vec<(i64,i64,Vec<u8>,u32,u32)>> {
        let mut sql=String::from("SELECT packet_no,ts_ns,raw_frame,linktype,original_len FROM packets WHERE session_id=?1 AND raw_frame IS NOT NULL");
        let mut bindings:Vec<rusqlite::types::Value>=vec![session_id.to_string().into()];
        if let Some(p)=protocol_filter.filter(|x|!x.trim().is_empty()){sql.push_str(" AND protocol LIKE ?");bindings.push(format!("%{}%",p).into())}
        if let Some(ip)=ip_filter.filter(|x|!x.trim().is_empty()){sql.push_str(" AND (src LIKE ? OR dst LIKE ?)");bindings.push(format!("%{}%",ip).into());bindings.push(format!("%{}%",ip).into())}
        sql.push_str(" ORDER BY packet_no");
        let mut stmt=self.conn.prepare(&sql).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let rows=stmt.query_map(rusqlite::params_from_iter(bindings),|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,i64>(3)? as u32,r.get::<_,i64>(4)? as u32))).map_err(|e|ls_core::CoreError::Database(e.to_string()))?;
        let mut out=Vec::new();for r in rows{out.push(r.map_err(|e|ls_core::CoreError::Database(e.to_string()))?)}Ok(out)
    }

    pub fn stream_bytes(&self, session_id: &str, stream_id: i64, direction: Option<u8>) -> Result<Vec<u8>> {
        let chunks=self.stream_payloads(session_id,stream_id)?;let mut out=Vec::new();for (d,p) in chunks.iter(){if direction.map(|x|x==*d).unwrap_or(true){out.extend_from_slice(p)}}Ok(out)
    }
}

fn chrono_now() -> String { chrono::Utc::now().to_rfc3339() }
