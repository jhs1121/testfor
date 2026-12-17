# LovelySpark Clone 架构设计

目标：尽量贴近 LovelySpark 原架构做功能复刻，但明确排除 license、设备上报、吊销、遥测、强制更新。

## 1. 技术路线

- 桌面壳：Tauri 2 + Vue 3 + TypeScript
- 后端：Rust workspace
- 缓存：SQLite，按检材生成 `.pcap.db` / `.log.db`
- PCAP 解析：Rust 原生解析 + 可选 tshark 深度字段
- 日志/EVTX：Rust 流式导入，SQLite 分页查询
- 外部工具：tshark/mergecap、Suricata、hashcat、John、Java、Python
- AI/MCP：本地 token 权限化 MCP server，默认只读

## 2. Workspace 拆分

```text
crates/
  ls-core       核心类型、错误、事件、任务、配置、授权无关设置
  ls-db         SQLite session cache、schema migration、分页查询
  ls-pcap       PCAP/PCAPNG 解析、stream 重组、packet 索引、基础统计
  ls-analyzers  138 个流量 analyzer registry 和实现
  ls-logs       通用日志/EVTX 导入、查询、32 个日志/事件模块
  ls-crypto     TLS/SMB/Kerberos/WiFi/Webshell/C2 解密与凭据恢复
  ls-extract    文件雕刻、HTTP object、归档、SMB/TFTP/USB/媒体提取
  ls-export     JSON/HTML/Markdown/CSV/PCAP/artifact 导出
  ls-tools      外部工具检测、路径配置、进程执行、hashcat/john/tshark
  ls-mcp        MCP stdio/HTTP 服务、token、权限、tool registry
  ls-scripting  Python IDE 进程桥、模板、LSPARK_* 输出标记
  ls-replay     dry-run/限速/批量流量重放（默认禁用）
  ls-cli        CLI/MCP 共用的 operation registry
  app           Tauri 应用，仅负责窗口、IPC、事件、文件对话框
```

## 3. 核心数据流

1. 用户导入 `.pcap/.pcapng/.log/.evtx` 或命令行传入；
2. `ls-core` 创建 `AnalysisSession` 和 `run_id`；
3. `ls-db` 建立/复用 session SQLite；
4. `ls-pcap` 或 `ls-logs` 流式写入规范化表；
5. `ls-analyzers` 按 analyzer registry 并行/分批运行；
6. 每个 analyzer 产出结构化 JSON、表格、计数、artifact ref；
7. `app` 通过 Tauri event 推送 progress/partial result；
8. `ls-export` 从 SQLite + module results 生成导出文件；
9. MCP/CLI 复用同一个 operation registry，不走 UI 专用逻辑。

## 4. 核心表结构（初版）

```sql
sessions(id, source_path, source_type, created_at, status, metadata_json)
packets(session_id, packet_no, ts_ns, caplen, len, linktype, src, dst, sport, dport, protocol, payload_offset, payload_len, summary_json)
streams(session_id, stream_id, transport, src, sport, dst, dport, first_ts, last_ts, bytes_c2s, bytes_s2c, state_json)
stream_chunks(session_id, stream_id, direction, seq, first_packet, last_packet, payload BLOB)
http_exchanges(session_id, exchange_id, stream_id, method, host, uri, status, request_headers, response_headers, request_body_ref, response_body_ref, metadata_json)
artifacts(session_id, artifact_id, kind, name, mime, size, sha256, storage_path, source_json)
module_results(session_id, module_id, status, started_at, finished_at, summary_json, result_json, error)
logs(session_id, log_index, ts, source, level, event_id, message, fields_json)
log_module_results(session_id, module_id, status, result_json, error)
comments(session_id, object_type, object_id, comment, updated_at)
settings(key, value_json)
```

## 5. Analyzer 合约

每个 analyzer 必须声明：

```rust
pub struct AnalyzerMeta {
    pub id: &'static str,
    pub name: &'static str,
    pub group: AnalyzerGroup,
    pub description: &'static str,
    pub default_enabled: bool,
    pub requires: &'static [&'static str],
    pub produces_artifacts: bool,
    pub heavy: bool,
}

#[async_trait]
pub trait PcapAnalyzer: Send + Sync {
    fn meta(&self) -> AnalyzerMeta;
    async fn analyze(&self, ctx: &PcapAnalysisContext) -> Result<ModuleResult>;
}
```

统一结果：

```rust
pub struct ModuleResult {
    pub module_id: String,
    pub summary: serde_json::Value,
    pub data: serde_json::Value,
    pub artifacts: Vec<ArtifactRef>,
    pub warnings: Vec<String>,
}
```

## 6. Operation registry

GUI、CLI、MCP 共用 operation registry。原软件 160 个 traffic operation 分为：

- capture/input：`open_pcap_file`、`analyze_pcap_deep*`、`prepare_capture`
- query：`query_pcap_packets`、`query_pcap_streams`、`get_packet_hex_dump`
- stream：`follow_stream*`、`export_tcp_stream_bytes`
- decrypt：`decrypt_*`、`recover_*`、`brute_force_*`、`crack_*`
- extract/export：`extract_*`、`export_*`
- tools：`run_tshark`、`run_hashcat`、`run_john`
- protocol config：`decode_as_*`、`set_*_path`
- replay：`replay_payloads`、`replay_streams_bulk`（默认禁用）

接口形式：

```rust
pub struct OperationMeta {
    pub name: &'static str,
    pub authorization_required: bool, // clone 中只表示是否需要用户确认/权限，不实现 license
    pub dangerous: bool,
    pub input_schema: serde_json::Value,
    pub output_kind: OutputKind,
}
```

## 7. 安全边界

- 不实现 license、设备指纹、遥测、吊销、强制更新；
- MCP 默认仅 127.0.0.1 + token；
- replay/shell/python/file write 属高危权限，默认关闭；
- 外部命令禁止 shell 拼接，统一参数数组；
- 导出路径必须显式用户选择或参数指定；
- 路径穿越检查覆盖 archive/USB/SMB/HTTP object 文件名。

## 8. 实施阶段

阶段 A：可运行骨架
- workspace、core/db/pcap/analyzers/app
- PCAP 导入、SQLite、HTTP/DNS/ICMP/FTP/flags、基础查询
- 最小 Vue 界面验证导入/结果

阶段 B：CTF 核心
- stream/hex/display filter/search/base64/file carving
- SQLi、webshell、XOR、secrets、reverse shell、http objects
- JSON/HTML/CSV/artifact 导出
- Python IDE 基础桥

阶段 C：取证增强
- 日志/EVTX 导入和 32 个模块
- YARA/Sigma/Suricata/CRS/MITRE/timeline
- TLS keylog、SMB3/Kerberos、WiFi、RDP 初步

阶段 D：协议全覆盖
- 工控/IoT/USB/车载/医疗/媒体/IM/数据库/隧道等 138 个模块补齐

阶段 E：自动化生态
- MCP、AI agent context、Pinboard、replay、外部工具管理、扩展机制

## 9. 复刻策略

不按 UI 复制，按 capability parity 复制：

- 先建立统一数据模型和 operation 名称；
- 每个 analyzer 有独立测试样本和 golden output；
- 能复用成熟 Rust crate 的协议不手写；
- 特殊 CTF 逻辑按模块独立实现；
- 对暂不支持协议使用 tshark adapter fallback；
- 所有模块先给结构化结果，再补 UI 可视化。
