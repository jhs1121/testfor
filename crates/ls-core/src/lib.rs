use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SourceType {
    Pcap,
    Log,
    Evtx,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisSession {
    pub id: String,
    pub source_path: String,
    pub source_type: SourceType,
    pub created_at: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PacketRecord {
    pub packet_no: u64,
    pub ts_ns: i64,
    pub captured_len: u32,
    pub original_len: u32,
    pub linktype: u32,
    pub src: Option<String>,
    pub dst: Option<String>,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    pub protocol: String,
    pub tcp_seq: Option<u32>,
    pub tcp_flags: Option<u8>,
    pub payload: Vec<u8>,
    pub raw_frame: Vec<u8>,
    pub summary: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamChunk {
    pub stream_id: i64,
    pub direction: u8,
    pub seq: u32,
    pub first_packet: u64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRef {
    pub kind: String,
    pub name: String,
    pub mime: Option<String>,
    pub size: u64,
    pub sha256: Option<String>,
    pub storage_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleResult {
    pub module_id: String,
    pub summary: serde_json::Value,
    pub data: serde_json::Value,
    pub artifacts: Vec<ArtifactRef>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum AnalyzerGroup {
    Overview,
    Network,
    Webapp,
    Remote,
    Database,
    IcsIot,
    Attack,
    Threat,
    Files,
    Media,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyzerMeta {
    pub id: &'static str,
    pub name: &'static str,
    pub group: AnalyzerGroup,
    pub description: &'static str,
    pub default_enabled: bool,
    pub heavy: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("parse error: {0}")]
    Parse(String),
    #[error("database error: {0}")]
    Database(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("not implemented: {0}")]
    NotImplemented(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;
