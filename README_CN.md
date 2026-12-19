# LovelySpark Clone 使用说明

这是一个按 LovelySpark 功能架构重写的离线分析工具。当前实现不包含 license、认证、遥测、设备上报、吊销检查和强制更新，也不会主动连接 LovelySpark/作者服务器。

## 当前组成

- Rust workspace：核心分析、PCAP/PCAPNG 解析、SQLite 缓存、日志/EVTX、解密、导出、MCP、回放、外部工具。
- Tauri v2 桌面壳：最小可用界面，不追求复刻原 UI。
- `ls-cli`：命令行和 MCP stdio 入口。
- analyzer catalog：150 个登记模块；连同 overview/streams/archive_recovery 共 153 个实现，默认运行 149 个（4 个重模块手动）。
- 已实现深化协议：HTTP（含 chunked/gzip/multipart 上传提取、跨连接 `206 Content-Range` 分片对象重组）、FTP/EPSV、DNS、ICMP、SMTP、SMB2/NTLM、MQTT、WebSocket、MySQL、PostgreSQL、Redis、MongoDB、ARP、Kerberos（realm/principal/etype）、USB HID。
- CTF 深解码/跨流量关联：递归 ZIP/TAR/gzip/zlib、base64/base85/base32/hex、quoted-printable、UTF-16、PNG 文本元数据、JSON Base64/排序反转链；PNG/JPEG/BMP RGB LSB 与 bitplane 导出、图片左右/上下/180°变体、PNG 宽高爆破修复、WAV 频率 nibble/LSB/DTMF/Morse/频谱图、RTTY Baudot/ASCII-FSK、BPSK31/QPSK31、SSTV Robot36/Robot8BW/Robot24BW/MartinM1/MartinM2/ScottieS1/ScottieS2/ScottieDX 图像解码、Bell103/FFSK Manchester+Hamming(20,15) modem 解码、PNG/JPEG/BMP QR 自动识别；跨 artifact/UDP/DNS 的 XOR key、三份额 XOR、缺失块 parity、AES-GCM 分片 key 自动关联解密。
- PCAPNG 增强：解析 packet comment 与 Decryption Secrets Block（TLS keylog），支持 classic PCAP 正确 linktype。
- 隧道/隐写检测：IPIP/GRE 统计；DNS 隧道子域名 hex/base32/base64 重组；IPv6-in-IPv6 FlowLabel 双字节 deflate 传输重组；TCP 小 payload 时序比特信道提取，均能落盘 artifact。
- GTP/5G：GTP-U 内层 IPv4/IPv6 流透视与文件 carving（带 IP 长度一致性校验，避免把密文误判为内层 IP）；递归识别多 TEID 畸形包，按时间提取内层攻击 TEID 并生成网鼎杯式十进制拼接 `wdflag{...}` 候选；支持 TEID 大端整数派生 AES-ECB key 和白虎 Misc-01 风格 UDP/2123 transaction-id AES-ECB 自动解密；新增 `fiveg_identity` 模块，从 5G SBI HTTP/2 JSON/URI 和明文 NAS Registration Request 中提取 SUPI/SUCI/IMSI/MSISDN/IMEI，能还原网鼎杯半决赛 Get_supi 类 `flag{IMSI数字}` 候选；新增 `diameter_location` 模块解析 Diameter EPS/MME Location AVP，提取 ECGI/TAI/CGI 及多种 MD5 表示候选；新增 `php_filter_oracle` 离线重放 php://filter oracle，按 HTTP 状态码侧信道逐字节重建任意文件。
- WiFi：802.11/radiotap 解析，beacon/probe SSID、BSSID、信道、deauth 统计，WPA 四次握手 M1-M4 与 Association/EAPOL PMKID 识别；内置弱口令首轮爆破（PMKID 用 HMAC-SHA1 PMK 校验，M1+M2 用 MIC 校验），输出 hashcat 22000 证据，命中握手后自动派生 PTK 解密 CCMP/TKIP 数据帧并落盘明文流；WEP 支持按 BSSID/keyid 分组收集 IV，ARP/IP/WLCCP/STP/CDP 已知明文 PTW+Klein 恢复 40/104-bit key，RC4 解密并用 ICV CRC-32 校验后落盘标准 Ethernet pcap。
- YARA：完整 yara-x 引擎（非子集），`yara_scan` 支持文本/文件/session artifact/payload 扫描。
- 压缩包：ZIP/TAR/TAR.GZ/GZIP/7z/RAR 列表与提取；ZIP 支持密码候选/掩码爆破、伪加密修复、加密残留时导出 bkcrack known-plaintext 工作流；支持数字碎片 `1 2 3` 拼接、缺失 `PK` 头修复、串联 ZIP 分离和 JPG/PNG 内嵌文件 carving。
- NTLM：NTLMSSP type2/3 解析，自动生成 NetNTLMv2 hashcat 5600 格式爆破行。弱口令离线自动爆破（MD4/HMAC-MD5 proof 真实校验）；爆破成功后自动推导 NTLMv2→SMB 3.0/3.1.1 AES-128-CCM 会话密钥，解密 fdSMB transform 包并按 offset 重组传输文件为 smb2_decrypted artifact。
- Kerberos：TCP 88 流按 4 字节长度前缀跨分片重组，ASN.1 DER 解析 TGS-REP/AS-REP，提取 Kerberoast(hashcat 13100)/AS-REP roast(18200) 哈希，etype23 可直接爆破。
- WPA：`export_wifi_handshake` 导出 hashcat 22000 格式；`crack_wpa` 内置离线字典爆破（PBKDF2→PTK→KCK→MIC 验证），已在真实 wpa-Induction 样本上验证（正确解出 Induction）。
- SMB3：`derive_ntlm_keys`/`smb_wireshark_keys` 从密码+NTLM 交换派生 SMB3.0/3.1.1 AES-CCM 会话密钥（NT hash 测试向量验证通过），输出 Wireshark smb2_seskey_list 格式。
- Sigma：简化 Sigma YAML 引擎 `sigma_scan`（contains/startswith/endswith/re 修饰符、关键字、1 of them/all of them）。
- 工业协议：Modbus TCP 完整 MBAP/功能码/寄存器值/异常解析，按功能码+寄存器地址拆分 covert stream，支持寄存器值 0/1 bitstream MSB 打包和 low-byte 通道落盘；S7 ROSCTR/读写任务并拼接 Write Var/读取响应/userdata 数据字节流（逐字节拆散 flag 可重组）；IEC104 ASDU 类型/控制命令并按对象类型解析信息体数据与 IOA 低字节流；CAN SocketCAN linktype 227（CC/FD/XL）和 candump/Vector .asc/PCAN .trc 文本日志直接导入，提取 CAN ID 低字节/LSB bitstream/载荷首字节/整流/时序通道，重组 ISO-TP/UDS 并检测 ECU Reset 与总线泛洪；Zigbee/802.15.4 支持 linktype 195/215/230 与 ethertype 0x809a，解析 MAC/NWK/APS/ZCL，修复单字节 FCS 损坏并提取密钥形字符串，AES-CCM* 解密 NWK/APS、从 Transport Key/Key-Load Hash 派生密钥学习 PAN key，legacy ENC-only 流量只在长文本/文件魔数/合法 ZCL 报告等强证据下恢复，避免随机误解密，ZCL 字符串/属性报告继续进入隐写流重组。
- 压缩包：RAR/ZIP/TAR/TAR.GZ/GZIP/7z。ZIP 支持加密检测与 WinZip AES 解密；`crack_zip` 内置字典爆破（实测：FTP 流量中 flag.zip 用 FTP 密码一次解出 DASCTF flag）。
- USB HID/存储：键盘按键完整重建（boot protocol、边沿检测、shift/符号修饰键），按 bus/device/endpoint 分组并过滤鼠标与 Ctrl/Alt 快捷键噪声；鼠标 dx/dy/按键解析；USB Mass Storage 支持 BOT CBW/CSW 与 UAS tag/sense，按 SCSI READ/WRITE 6/10/12/16 的 LBA 稀疏重组磁盘镜像，解析 FAT12/16/32、exFAT、ext2/3/4（含 MBR/GPT 分区、nested dirs、symlink-follow、截断部分读取）与 NTFS（含 MBR/GPT 分区、目录递归、compressed/sparse/fragmented DATA、ADS 隐藏流）目录并雕刻嵌入文件；ISO9660/Joliet/Rock Ridge 与物理分区 UDF 光盘镜像也可解析；TFTP/HTTP/压缩包等通道恢复的磁盘/光盘镜像也会在 artifact 深扫中提取 FAT/exFAT/ext4/NTFS/ISO9660/UDF 文件；支持 usbmon(189/220) 和 USBPcap(249) 链路层。
- Bluetooth HCI：HCI H4/H4-with-PHDR/Linux Monitor 与 btsnoop(H1/H4/Linux Monitor)、macOS/Frontline .pklg PacketLogger 解析；L2CAP CID/ATT handle 统计，BTHID DATA 与 BLE ATT notification 键盘报告（含紧凑 7 字节报告）自动按键重建并落盘 decoded keys；A2DP RTP/SBC 音频自动重组并解码为 WAV artifact。
- RTP/VoIP：SSLKEYLOGFILE（pcapng DSB 或 FTP/HTTP 诊断包内 tar/gzip）驱动的 TLS 1.3 AES-GCM/ChaCha20 与 TLS 1.2 AES-GCM/ChaCha20/AES-CBC（含 encrypt-then-MAC）记录解密；也能从流量/附件/压缩包中恢复 PEM/DER RSA 私钥，解密 TLS1.0–1.2 static-RSA 握手（EMS、TLS1.1 explicit IV、TLS1.0 implicit IV、CBC EtM/classic、RC4、AES-GCM），明文 SIP/SDP 再进入 SDES `AES_CM_128/256_HMAC_SHA1_80/32` SRTP 自动解密（不输出密钥材料）；统一接入 G.711/G.722 WAV、音频内 DTMF、RFC2833、H264/Opus 和 Bell103 FSK 提取链，多路 SDES key 按 SSRC 认证自动匹配。
- 离线语音识别：`speech_asr` 使用本地 Whisper base.en 量化模型（Candle 纯 Rust 推理，无 Python/外部服务）转写 RTP/PCMU/PCMA/G.722/SRTP 解密后生成的 WAV；自动解析口述字母、NATO phonetic、数字、open/close brace（含 ASR 常见的 race 误识别）、underscore/dash 和大小写提示，生成 transcript artifact 并把候选 flag 送入全局 flags 重扫。模型只在用户显式点击/命令时下载并固定 SHA256，分析过程绝不联网。
- 认证离线爆破全家桶（全部接入内置 4 万 rockyou 字典并行爆破）：NetNTLMv1（DES 三段）/NetNTLMv2（HMAC-MD5）/Kerberos etype23 RC4-HMAC 与 etype17/18 AES-CTS-HMAC-SHA1（自实现 RFC3961 nfold 反码进位+PBKDF2+kerberos 常量派生+CTS 末两块交换，impacket 交叉验证）/HTTP+SIP Digest MD5/PostgreSQL md5/MySQL native sha1-XOR/VNC DES bit-reverse/MSCHAPv2（PPTP+802.1X，sha1 挑战混合）/Cisco LEAP（MSCHAPv1）/IKEv1 aggressive PSK/WPA-PSK/WEP PTW+Klein/PMKID/ZIP/RDP PFX；RADIUS User-Password XOR-MD5 共享密钥爆破直接还原明文密码（可打印+零填充双校验）；MSSQL TDS Login7 密码 XOR0xA5 半字节交换直接解混淆。
- QUIC：RFC9001 v1 Initial 公开派生密钥离线解密（HKDF-SHA256→AES-ECB 头保护解除→AES-GCM 解密→CRYPTO 帧重组，无需 keylog），密钥派生逐字节对照 RFC9001 附录 A 官方测试向量；Handshake/Application 走 TLS1.3 keylog 链。
- 文件传输通道：HTTP 对象、FTP PASV/PORT 数据通道关联（含 RETR/STOR 文件名）、IRC DCC SEND 端口关联、TFTP、明文 SMB2/3 WRITE 按 offset+READ 按 FileId 重组、iSCSI ITT 配对按 LBA 稀疏重组磁盘、USB Mass Storage、RDP/VNC 剪贴板、MAVLink FTP、MIME 邮件附件、git smart-http packfile（纯 Rust delta 链解包+carve+OCR）。
- 持久化合成回归：`tests/synthetic_regression.py` + 28 个考题 fixture（认证爆破/盲注/隐写/webshell/邮件/文件重组/IKE/PMKID/morse/QUIC 等），当前 28/28 通过。
- operation registry：165 个 traffic/CLI/MCP operation 名称注册并可分派。
- 日志模块：25 个通用日志模块；EVTX 按 7 类 Windows 安全/系统事件聚合。

- USB 鼠标轨迹自动重建：`usb_mouse` 识别 boot protocol/report-id、16-bit wide relative 与 u16 absolute/tablet 报告，左键按下轨迹与无按键连续移动轨迹直接生成 PNG artifact（含 y 轴翻转变体）；`render_usb_mouse` 保留手动 SVG 导出（连续绘制模型，点击/跳变自动分段）
- USB 游戏手柄：`gamepad` 解析 Nintendo Switch Pro Controller type-0x30 与 Xbox One/GIP type-0x20 输入报告，按键边沿去抖，自动复现方向键在字符网格上的导航、A 选择、X 重置并落盘按钮序列/网格恢复文本；覆盖 DragonCTF PlayCAP 与 CrySyS 30FPS 题型。
- MAVLink 无人机遥测：`mavlink` 解析 UDP 14550/14580 的 MAVLink v1/v2（含签名帧长度），STATUSTEXT 逐帧/拼接落盘，PARAM、COMMAND/ACK、SYS_STATUS/ATTITUDE 元数据结构化；GPS_RAW_INT/GLOBAL_POSITION_INT 与 MISSION_ITEM/INT 自动生成 CSV 和航迹 PNG（含 north-up 变体），并用高度证据标记空中 disarm/reboot 危险指令；FILE_TRANSFER_PROTOCOL 按 session+路径跟踪 open/create，read/burst/write ack 数据按 offset 稀疏重组（乱序块排序），无人机日志/参数文件还原为 artifact 并进入 flag 扫描。GNSS/NMEA-0183 提取 GGA/RMC/GLL 校验和有效位置，生成 gnss_track.csv 与朝北航迹 PNG，全部原始语句落盘进 flag 扫描。
- VNC/RFB 远程桌面：自动识别服务器方向、ServerInit 与客户端 SetPixelFormat，并可解开 noVNC/websockify WebSocket 二进制帧；Raw、CopyRect、RRE、Hextile、zlib、ZRLE、Tight（copy/palette/gradient/fill/JPEG、连续 zlib stream）屏幕 framebuffer 重建成 PNG，KeyEvent keysym（含 shift/退格/回车）恢复键盘输入并进入全局 flag 扫描。
- 离线图片 OCR：PNG/JPEG/BMP artifact 自动做本地 OCR；优先使用系统 tesseract，未安装时使用显式下载的纯 Rust ocrs ONNX 模型。OCR 结果会修复常见 `{`/`}`、下划线变空格、跨行断行错误，生成严格 flag 候选；对 bitplane/噪点底图还会自动做反色二值化和横向条带 OCR，Spy vs Spy 类视觉 bitplane flag 可直接命中；分析过程不联网，`ls-cli download-ocr-model` 或桌面“OCR 模型”按钮只做一次性 hash 校验下载。
- RDP 远程桌面/剪贴板：TLS record 自动跳过 X.224/CredSSP 前导；PKCS#12/PFX 私钥（含 mimikatz 默认口令、legacy RC2/3DES PBE）纯 Rust 解包后接入 static-RSA TLS 解密；`rdp_clipboard` 解析 TPKT/X.224/MCS 静态虚拟通道，重组 cliprdr 分片、FileGroupDescriptorW 文件列表和 FileContents offset 数据，剪贴板短文本自动进入压缩包密码候选。
- `follow_stream_segments`：双向分段字节流（按 first_packet 时间交错，供前端红蓝渲染）
- `artifact_bytes`/`save_artifact`：artifact 内容读取/存盘
- `crack_zip`：ZipCrypto+WinZip AES 字典爆破，支持 wordlist 文件

## 前端功能（round 11）

- 概览页：协议分布条形图 + flag 自动汇总
- 模块页：折叠式模块结果浏览；Streams 页点击行 follow stream
- Packets 页：Wireshark 风格显示过滤表达式（`icmp.type == 8`、`tcp.port == 80`、`ip.addr contains` 等），点击行查看 hex dump
- Flags 页自动汇总；Artifacts 页列表 + 点击查看内容（文本/hex 自动识别，图片直接预览、WAV 可播放）
- 报告导出：HTML（writeup 级，flags 高亮）/ JSON / Markdown / IOC CSV
- Operation 下拉 + JSON 参数执行器（165 个 operations）

## 构建

Windows 下需要先进入 MSVC 环境：

```bat
"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cd /d C:\Users\Administrator\repos\lovelyspark-clone
cargo build -p ls-cli -p lovelyspark-clone-app
```

## 离线语音模型（一次性可选）

说话类 VoIP/音频题需要本地 Whisper 模型。模型不会随源码提交，也不会在分析时联网；必须显式预置一次。桌面端可点左侧“语音模型”按钮，CLI 可运行：

```bash
ls-cli download-asr-model
# 或指定目录
ls-cli download-asr-model /path/to/whisper-base-en-q5
```

下载器只获取 `config.json`、`tokenizer.json` 和量化 `model.gguf`，逐项校验固定 SHA256 后写入 `~/.local/share/lovelyspark-clone/whisper-base-en-q5`。也可以手工放置兼容的 Candle/llama.cpp 命名 GGUF 并用 `LS_WHISPER_MODEL_DIR=/path` 指定；`LS_ASR=0` 可完全禁用语音识别。默认预算：最多 8 个 WAV、单文件 180 秒、总计 420 秒，可用 `LS_ASR_MAX_FILES` / `LS_ASR_MAX_FILE_SECONDS` / `LS_ASR_MAX_TOTAL_SECONDS` 调整。

## CLI 分析 PCAP

```bat
target\debug\ls-cli.exe C:\path\to\sample.pcapng
```

减少输出、指定缓存：

```bat
target\debug\ls-cli.exe C:\path\to\sample.pcapng --db C:\work\sample.db --summary
```

输出包含：

- `session_id`
- `db_path`
- packet/stream 统计
- 136+ 个默认启用模块的 summary/data

四个重模块默认关闭：`capture_correlation`、`crs`、`attack_timeline`、`suricata`；通过 `analyze_pcap_deep_force` 或后续 UI 选项手动运行。

## 日志/EVTX

```bat
target\debug\ls-cli.exe --log C:\path\to\access.log
target\debug\ls-cli.exe --log C:\path\to\security.evtx
```

程序会按扩展名 `.evtx` 使用 EVTX parser，否则按文本/Web 日志处理。

## 桌面程序

```bat
target\debug\lovelyspark-clone-app.exe
```

当前界面按新手一键流程设计：

1. 拖入流量文件，或点击“选择文件”使用系统文件选择器；选择后会自动开始分析；
2. 粘贴路径时可回车或点击“开始完整分析”，全程无需先手写过滤表达式；
3. “智能结论”优先展示 flag、提取文件、凭据/密码、5G 身份、媒体线索和攻击归因；
4. 提取文件页支持名称/类型搜索、图片缩略图与音频预览、在线查看和存盘；
5. 数据包页可用协议下拉框、IP、端口点选筛选，Wireshark 风格表达式仅作为高级选项；
6. 报告导出会打开系统保存对话框；高级 operation 仍保留在折叠面板中。

界面内嵌中文 subset 字体以避免 Linux/精简环境缺字；字体基于 Noto Sans SC，许可证见 `apps/desktop/dist/assets/LovelySparkSansSC-OFL.txt`。

## MCP stdio

```bat
target\debug\ls-cli.exe --mcp
```

换行 JSON-RPC 示例：

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"decode_text","arguments":{"input":"aGVsbG8=","encoding":"base64"}}}
```

## Operation 调用

```bat
target\debug\ls-cli.exe --op list_operations "{}"
target\debug\ls-cli.exe --op decode_text "{\"input\":\"aGVsbG8=\",\"encoding\":\"base64\"}"
```

常用 operation：

- `open_pcap_file` / `analyze_pcap_deep` / `analyze_pcap_deep_force`
- `query_pcap_packets` / `query_pcap_streams` / `follow_stream_bytes`
- `export_filtered_pcap` / `merge_pcaps_cmd` / `export_pcap_certificates`
- `export_http_objects` / `load_http_object_body`
- `export_tftp_file` / `export_smb_file` / `export_mail_item` / `export_mqtt_payload`
- `compute_archive_analysis` / `extract_archive_entry` / `export_archive_entry`
- `decrypt_webshell_payload` / `brute_force_behinder` / `decrypt_shiro_rememberme`
- `decrypt_cs_beacon_metadata` / `match_cs_beacon_key`
- `generate_kerberos_keytab_file` / `run_kerberos_decryption_preview`
- `decrypt_smb3_with_credentials` / `decrypt_domain_session` / `rdp_decrypt_with_key`
- `decrypt_nintendo_ldn`
- `python_ide_run` / `mysql_playground_run` / `evaluate_condition`
- `run_tshark` / `run_hashcat` / `run_john`
- `yara_scan`（rules/input/path/db_path+session_id，scan_payloads 可选）
- `export_ntlm_hashcat`（db_path+session_id，输出 hashcat -m 5600 NetNTLMv2 格式）

## 已验证样例

### SQLi 盲注样本

`sqltest.pcapng`：

- 9720 packets / 972 streams
- SQLi 模块识别 1457 个命中、92 个盲注位置
- 自动恢复并合入 flags 模块：`flag{47edb8300ed5f9b28fc54b0d09ecdef7}`

### FTP 样本

`ftp.pcapng`：

- 识别 `USER ctf` / `PASS password1234567890` / `RETR flag.zip`
- 正确解析 EPSV 被动端口
- 自动关联数据流并提取 `flag.zip`（246 bytes，SHA256 与文件雕刻结果一致）

## 显示过滤器

桌面端默认用协议下拉框、IP 和端口生成过滤条件，不要求新手手写表达式；`filter_packets` / `export_filtered_pcap` 仍支持简化 Wireshark 风格表达式：`tcp`、`http`、`dns`、`modbus`、`sip`、`ip.addr==1.2.3.4`、`tcp.port==80`、`frame.len>100`、`contains`、`matches`，以及 `&&`/`||`/`!` 组合。

## 重要限制

当前不是严格逐字节/逐 UI 的 1:1 复刻。主要限制：

1. 138 个模块和 160 个 operation 均已注册，但很多专项模块仍是启发式实现，不等价原软件全部协议级细节。
2. SQL playground 使用本地 SQLite session cache 模拟查询体验，不是真实 MySQL/PostgreSQL/MongoDB 服务端引擎。
3. SMB3/域会话解密目前依赖预计算 session key 并调用 Wireshark/tshark；从 NTLM 凭据自动派生密钥还未完成。
4. RDP 解密覆盖 TLS/CredSSP 子集；早期专有 RDP Security 加密未完成。
5. Kerberos 解密依赖 tshark/Wireshark 的 Kerberos 支持；keytab 文件可本地生成。
6. Suricata 模块只有在本机安装/配置 Suricata 后可用，默认关闭。
7. YARA 已接入完整 yara-x 引擎；Sigma 为简化 YAML 引擎（单 selection 条件），完整多条件逻辑尚未实现。
8. MQTT/WebSocket/SMB/ICMP/USB/DNS/FTP/HTTP 等核心协议已经明显深化，但工业协议、无线、游戏/专有协议多数仍是识别和线索级实现。
9. SMB3 完整链路已实现：密钥派生 + SMB2 Transform 消息纯 Rust AES-128-CCM 解密（`decrypt_smb2` operation，含 cargo 单元测试向量验证），可提取解密后的 SMB2 命令流和 CREATE/READ/WRITE 文件数据。
10. Kerberos 票据 enc-part 已做 ASN.1 提取，TCP 88 分片重组已覆盖；游戏/医疗/部分无线协议多数仍是识别级。
11. 已验证 linktype：Ethernet(1)、raw IP(101/228/229)、Linux cooked(113)、BSD loopback(0/108)、802.11/radiotap(105/127)、Bluetooth HCI H4(187)/Linux Monitor(197)/H4-with-PHDR(201)、BLE LL(251/256)、usbmon(189/220)、USBPcap(249)、SocketCAN(227)、IEEE802.15.4 with-FCS/PHY-header/no-FCS(195/215/230)，并识别 Ethernet ethertype 0x809a Zigbee 封装。gzip 压缩 pcap 透明解压、垃圾前缀损坏头修复（版本字节校验防误伤）；另支持 btsnoop(H1/H4/Linux Monitor)、.pklg PacketLogger、Microsoft Network Monitor 1.x/2.x `.cap`、candump 紧凑 `ID#HEX`/`ID##HEX` 日志、candump 终端可读文本、Vector `.asc` 与 PCAN `.trc` CAN 日志。ICMP 隐写支持 echo request/reply 二进制流重组+hex/base64/gzip 嵌套解码+长度隐写通道+周期垃圾字节 decycling+loopback 成对去重+定长包固定 offset/width 切片重组（真实样本自动恢复 flag{5217a99f...}、zip 内 flag{053395a7...}、icmp5 长度通道 flag{a3eb9176...}、ACECTF{p1n6_0f_D347h}；真实 HacktivityCon ICMP PNG、247CTF JPEG、UTCTF base64/gzip 截断 PNG 均已端到端落盘）。
12. 侧信道隐写检测（covert_channel 模块）：IP id/TTL/TCP seq/ack、ICMP checksum/id/timestamp 低位比特通道与 ICMP echo 时序二进制通道，支持 MSB/LSB/反相比较、文件 magic carving 和模块结果自动 flag 提升，带自然噪声过滤（递增计数器/常量字段/长重复串）。
13. DNS 隧道重组支持 hex/base32/base64 编码子域名，自动解码并落盘 artifact。
14. HTTP 提取含 User-Agent/Content-Type/Referer/请求体，gzip 压缩请求体自动解压；数字文件名 `/1 /2 /3` 保留原文件名供碎片拼接；DNS 隧道除 hex/base32/base64 拼接外支持显式序号乱序块重排；协议关键词识别不受标准端口限制。
15. ls-cli 支持 --evtx 子命令（真实 Windows Security.evtx 26867 条记录验证：进程创建/登录失败/账户变更事件提取）。
真实网鼎杯白虎原题端到端验证：Misc-02 `UPF.cap` 命中 `wdflag{3111845611122011}`，Misc-01 `GTP.cap` 命中 `wdflag{d56e780afa0fd2407858228a8cc85d3c}`，Misc-03 `0.pcapng` 从 1172 个 oracle POST 还原 `wdflag{a77cf572-18b2-4135-b018-967bdec02846}`。16. MALOY PCAP 30 题基准（含 easiest/medium/hardest 全难度）release 全量验证：30/30 精确命中预期 flag、0 错误，单个抓包约 2–3 秒；覆盖多层 ZIP/Base85、HTTP Content-Range、PNG RGB LSB、WAV 频率 nibble、三份额 XOR、parity 缺块恢复和 AES-GCM 分片 key。真实网鼎杯白虎 Misc-04 已验证：`1/2/3` 拼接→补缺失 `PK` 与 local usize→拆串联 ZIP→伪加密修复→`!@#QQQ0010flag****` 四位数字掩码命中 `!@#QQQ0010flag8456`→提取 JPG 尾嵌 PNG→CRC/宽高修复 `620x92` 与水平翻转图，两段图像拼出 `wdflag{5fgh576eee739dh7u904bea4860s4eg5}`；真实 HacktivityCon Chess Cheater WAV 自动 Morse 解出 `ARCANGELORICCIARDI`，Spy vs Spy PNG 自动导出 red0 bitplane 图且肉眼可读 `flag{two_MAD_spies}`；RUB-SysSec 真实 5G registration-oneplus/quectel 抓包均提取网络侧 SUPI `001010000044882` 并生成 `flag{001010000044882}`，同时解析空口加密 SUCI（protection scheme/key id/output）与 null-scheme NAS IMSI 合成样本。新增真实 KernelCon Cyberdyne VoIP 样本端到端验证：RTP/G.711 WAV、RFC2833 DTMF `9275`、Bell103 FSK 文本、SIP 号码 `14025905866` 与 XOR key 自动串联，命中 `kernel{bda5f253a372c85d5e537f4998a80417}`；真实 SECCON VoIP 样本自动双向提取 PCMU WAV，离线 Whisper 转写并按语音拼写规则还原 `SECCON{9001IVR}`；AperiCTF Pick up the phone 2 的 G.722 RTP 自动解码语音 DTMF 十进制 ASCII 并还原流量内 token `APRK{PHr34k1n6}`（公开 writeup 末尾写作 `APRK{PHr34k1n6!}`，但音频十进制序列不含 `33/!`），3DSCTF HALP PCMA RTP 自动还原拨号序列 `4952061545946271`，BSides Denominate G.722/RFC2833 自动还原 `19713#`。真实网鼎杯青龙 Misc-03 `c.pcap` 验证 webshell 归因，定位 `hacker.php` 上传者 `39.168.5.60`；Pentathon Last Transmission 类 UDP Base64 AES key/IV + ICMP AES-CBC PNG 题型已用高保真合成样本端到端恢复原始 PNG；SINCON 类明文 SIP/SDP + SDES-SRTP 语音题已双重验证：公开 Linphone SDES/SRTP 样本自动匹配 6 个 crypto 候选并认证解密 1145 个 SRTP 包、双向 PCMU 音频和两条视频流全部标为 SRTP；高保真合成 pcap 975 个 SRTP 包全部认证解密，语音内连续三位十进制 DTMF 自动命中 `flag{srtp_ok}`。新增 DEADFACE 风格高保真链验证：诊断 tar.gz 中 SSLKEYLOGFILE → TLS 1.3 SIP-TLS 解密 → SDES/SRTP 975 包认证解密 → DTMF 命中 `flag{srtp_ok}`；真实 ACTF 2022 FFSK modem.wav 经 FTP 传输样本端到端完成 Bell103→Manchester→Hamming(20,15)→Base64 PNG→QR，命中 `ACTF{wow_h0w_IEEE_U_r}`；真实 Huntress 2025 Bussing Around Modbus 样本按寄存器拆通道、reg0 bitstream 组 ZIP、流量密码自动爆破并命中 `flag{4d2a66c5ed8bb8cd4e4e1ab32c71f7a3}`；真实 picoCTF WPA-ing Out 样本自动破解 `mickeymouse` 并解密 172 个 WPA 数据帧。真实 UIUCTF 2020 RFCland 样本自动只选 evil-bit 包、按连续 Base64 流重组 5 个 JPEG 分片并落盘完整 200x200 flag 图片；离线 OCR 自动修复跨行并全局命中精确 `uiuctf{time_to_take_april_fools_seriously_next_time}`，tesseract 与纯 Rust ocrs fallback 两条路径均已验证。新增真实 OpenSSL TLS 互操作验证：ECDHE-RSA-AES128-GCM-SHA256 与 ECDHE-RSA-AES128-SHA256(encrypt-then-MAC) 均用 CLIENT_RANDOM keylog 自动解密并命中 `flag{tls12_ok}`；static-RSA 私钥链在 TLS1.0/1.1/1.2 的 CBC EtM/classic、AES128/256-GCM、AES256-SHA256 和手工 RC4 样本中均自动命中 `flag{tls_rsa_ok}`，PEM 与 PKCS#8 DER 私钥传输均可恢复；高保真 BOT/UAS USB Mass Storage 样本均重建一致磁盘镜像、提取 FAT 文件 `flag{usb_mass_storage_ok}` 并 carve 出完整 PNG；高保真 exFAT BOT 样本端到端提取 contiguous 文件 `flag{exfat_ok}` 和 FAT-chain 子目录文件；真实 mkfs.ext4 镜像 fixture 验证 direct/MBR/GPT 三种布局均提取 `flag.txt` 与 `sub/inner.bin`，高保真 BOT USB 写入和 4MiB HTTP 磁盘镜像传输均端到端提取 `flag{ext4_ok}`；真实 mkntfs 镜像 fixture 验证 direct/MBR/GPT 三种布局均提取 `flag.txt` 与 `flag.txt:secret` ADS，高保真 BOT USB 写入和 2MiB HTTP 磁盘镜像传输均端到端提取 `flag{ntfs_ok}` 与完整 ADS 数据；USB 鼠标高保真 boot/report-id、16-bit wide relative、u16 absolute 与 report-id absolute 画图样本均自动重建清晰 `FLAG` PNG，无按键连续移动样本也可重建并排除大笔跳移动；VNC/RFB 已用真实 TigerVNC 服务器 Raw 与默认 Tight 屏幕流量端到端验证，自动恢复 640x480 桌面 PNG、KeyEvent 输入 `flag{real_vnc_ok}` 并命中全局 flag，合成矩阵同时覆盖 RRE/Hextile/zlib/ZRLE/Tight copy-palette-gradient-fill-JPEG；真实 DragonCTF PlayCAP 的 5,019 个 Switch Pro 输入报告自动恢复 133 个按键边沿并精确命中 `DrgnS{LetsPlayAGamepad}`，高保真 Xbox One/GIP 30FPS 样本自动恢复精确 `cd20{R_R_R_R_R_R_A_A_D_D_L_L_L_L_A_R_R_R_U_A}`；真实 TG:HACK 2020 Remote Digital Problem 自动完成 HTTP PFX→`mimikatz` 口令解包→TLS static-RSA 解密 1,192 条记录→RDP cliprdr 重组 4,594 字节 `secret.7z`→剪贴板密码 `computersarefun`→提取 1,979,190 字节 `secret.bmp`，图中清晰可读 `TG20{rdp_transfer_is_wicked}`，离线 OCR 进一步把该精确 flag 提升进全局结果；pycdlib 生成的 ISO9660/Joliet/Rock Ridge/UDF 光盘镜像经 HTTP 传输后可递归提取嵌套文件并命中 `flag{iso9660_ok}`；CAN SocketCAN 三类合成样本（逐字节载荷、CAN ID 低字节、ISO-TP 多帧）分别命中 `flag{can_payload_ok}`/`flag{can_id_ok}`/`flag{isotp_ok}`/`flag{can_fd_ok}`，按 H7CTF Kick the CAN 公开真实帧字节重建的 candump 日志端到端命中 `H7CTF{6360cbb3-73fc-4ba5-a9e6-0229a3b1a008}`；真实 Hack.lu ZIGBÄKVÄM 1100 包 Zigbee 抓包自动分组 ZCL 属性并唯一命中 `flag{zigbee_for_smart_home_1s_gr8}`，真实 Wireshark Control4 ethertype 0x809a 样本从明文密钥载体自动学习密钥，认证解密 89 个 NWK 帧并恢复 45 条应用载荷与 Control4/ZCL 字符串，高保真 Transport Key 链可自动学习 PAN key 后命中 `flag{transport_key_ok}`，pCTF 类单字节 FCS 损坏密钥泄露样本可修复密钥并命中 `flag{zigbee_sec_ok}`，legacy ENC-only 样本命中 `flag{zigbee_enc_only_ok}`；PMKID 双形态（EAPOL vendor KDE 与 Association RSN IE）合成样本均自动爆破 `password` 并输出 hashcat 22000 行；HTTP 传输的高保真 Robot36 SSTV WAV 端到端恢复 320x240 PNG 并递归生成 bitplane/方向变体，真实 TCP1P Scottie1 SSTV WAV 自动恢复 320x256 图像且肉眼可读 `w0w_congrats_you_win`（公开题解包装为 `TCF2024{w0w_congrats_you_win}`）；HTTP 传输的高保真 RTTY ASCII-FSK WAV 端到端命中 `flag{rtty_end_to_end_ok}`，非标准 700/870Hz 频移和噪声样本仍可命中，Baudot/ITA2 WAV 端到端落盘 `FLAG 1234` 文本；921KB 大体积 BPSK31 WAV 端到端命中 `flag{psk31_end_to_end_ok}`，QPSK31 WAV 端到端命中 `flag{qpsk31_end_to_end_ok}`；HackTM StrangePCAP 式组合链（USB 磁盘加密 ZIP + 键盘输入密码）已端到端自动解出 ZIP 条目并提升混合前缀 `HackTM{...}` flag；WEP 已用 aircrack-ng 官方 `wep_64_ptw.cap` 验证自动恢复 `1F:1F:1F:1F:1F` 并解密全部 30,630 个数据帧，用真实 EncryptCTF WrEP 50MB 样本验证按目标 BSSID 从 88,650 个唯一 IV 自动恢复 104-bit key `W45_17_R34L?!`、解密 305,349 帧，并把 SSID+key 线索组合提升为精确 `encryptCTF{W45_17_R34L?!}`。
11. 前端已改为面向新手的一键分析/智能结论工作流，但仍不是对 LovelySpark 原页面的逐像素复刻。

## 安全边界

- 不实现原认证/license/设备指纹/遥测/吊销/更新逻辑。
- MCP/CLI 默认只读本地文件；`replay_payloads`/`replay_streams_bulk` 默认 `dry_run=true`，如需真实发包必须显式关闭 dry-run。
- 外部工具（tshark/suricata/hashcat/john/java）只调用本机已安装程序，不自动下载。
