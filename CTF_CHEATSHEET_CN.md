# CTF 流量题速查手册（lovelyspark-clone）

- DNS 子域外带：`<hex/base32/base64 分片>.evil.com` 查询自动按后缀聚合、去重传、重组解码。

## 开工三板斧
```bat
:: 1. 全量分析（几秒到几分钟，大文件用 release）
target\release\ls-cli.exe 题目.pcapng --db out.db

:: 2. 导出 writeup 级报告（flags 自动高亮）
target\release\ls-cli.exe --export-html out.db <session_id> report.html

:: 3. 或开桌面端交互分析
target\release\lovelyspark-clone-app.exe
```

## 按题型对号入座

| 题型特征 | 看哪里 |
|---|---|
| 任何题先看 | `flags` 模块（自动正则全盘扫描）、HTML 报告 Flags 区 |
| ping/ICMP 隐写 | `icmp` 模块：echo request/reply 二进制流重组、hex/base64/gzip 嵌套解码、长度隐写通道、周期垃圾字节 decycling、定长包固定 offset/width 切片重组；`covert_channel` 补充 checksum/时序 |
| DNS/IPv6/时序隧道 | `tunnel` 模块：DNS hex/base32/base64 子域名自动解码；IPv6 FlowLabel deflate 文件/聊天重组；TCP 小包时序比特流与 56-bit VM 指令帧提取落盘 |
| 提取文件 | `artifacts` 页/表：HTTP 对象、FTP 传输、carved 文件全部自动落盘；HTTP `206 Content-Range` 分片对象跨流自动重组 |
| 多层编码/嵌套包 | `flags` 深解码 postpass：ZIP/TAR/gzip/zlib、base64/base85/base32/hex、quoted-printable、UTF-16LE/BE、PNG tEXt/zTXt/iTXt、JSON Base64 值、JSON index/text 排序+反转链自动递归 |
| 图片/音频隐写 | PNG/JPEG/BMP RGB LSB（row-major、MSB/LSB、32-bit length 前缀）自动取 payload；bit0/bit1 R/G/B bitplane、翻转/旋转变体自动落盘；损坏 PNG 按 scanline 结构+IHDR CRC 爆破宽高；WAV 支持频率 nibble、LSB、DTMF、Morse、RTTY Baudot/ITA2（45.45/50/75/100/110 baud、1/1.5/2 stop、正反向）、ASCII 8N1 FSK、BPSK31/QPSK31 自动载波/模式识别、SSTV Robot36/Robot8BW/Robot24BW/MartinM1/MartinM2/ScottieS1/ScottieS2/ScottieDX 自动 VIS 识别并恢复 PNG、Bell103/FFSK Manchester+Hamming(20,15) modem 解码，并导出频谱图 BMP；图片 QR 自动识别，真实 ACTF FFSK modem.wav→QR flag 与真实 TCP1P Scottie1 SSTV 图像恢复均已验证 |
| 跨流量密码题 | `flags` 跨 artifact/UDP/DNS 关联：manifest hex key + Base64 密文 XOR、三份 Base64 shares XOR、缺失块 XOR parity 重建、Base64 key halves 校验 SHA-256 后 AES-GCM 解密 |
| FTP 题 | `ftp` 模块：凭证、传输文件、passive 关联自动提取 |
| TFTP 题 | `tftp_files` 模块：RRQ/WRQ 按块号重组文件自动落盘 |
| RTP/VoIP 语音/调制题 | `rtp` 模块：G.711 自动解码 WAV；MPEG-TS 重组 .ts；SDP `rtpmap` 识别动态 H264/Opus，H264 FU-A/STAP-A 重组 Annex-B `.h264`，Opus 封装 `.ogg`；RFC2833 telephone-event 自动提取按键序列；G.722 宽带音频纯 Rust 解码 WAV，压缩语音内 DTMF 按滑窗音调纯度识别，`65#80#...` 或连续三位十进制（如 `104101108...`）DTMF 字节序列自动转 ASCII flag；Bell103 300 baud FSK 自动解调文本，结合 SIP 电话号码+DTMF access code 自动 XOR 解 flag；明文 SIP/SDP 里的 SDES `inline:` key 自动提取并用 AES_CM_128/256_HMAC_SHA1_80/32 解密 SRTP（认证匹配 key/SSRC，不输出密钥材料），解密后继续走同一 WAV/DTMF/FSK 链，公开 Linphone SDES/SRTP 样本 1145 包认证解密通过；SINCON 类明文信令题适用；SSLKEYLOGFILE（pcapng DSB、诊断 tar.gz 或明文 HTTP 对象）可自动解 TLS 1.3 SIP-TLS 与 TLS1.2 AES-GCM/ChaCha20/AES-CBC（含 encrypt-then-MAC）；流量/附件/压缩包中的 PEM/DER RSA 私钥也可解 TLS1.0–1.2 static-RSA（EMS、TLS1.1 explicit IV、TLS1.0 implicit IV、CBC EtM/classic、RC4、AES-GCM），随后继续 SRTP 链，DEADFACE 类高保真合成链已命中（真实 KernelCon VoIP 命中 `kernel{bda5f253a372c85d5e537f4998a80417}`；AperiCTF Pick up the phone 2 还原流量内 token `APRK{PHr34k1n6}`（公开 writeup 末尾写作 `APRK{PHr34k1n6!}`，但音频十进制序列不含 `33/!`），3DSCTF HALP 还原 `4952061545946271`）；`speech_asr` 对生成的 WAV 做本地 Whisper 离线转写（纯 Rust Candle，无 Python/服务），解析 NATO/字母谐音/数字/open brace/close brace/underscore/大小写提示并生成 spoken flag 候选，真实 SECCON VoIP 可还原 `SECCON{9001IVR}`；模型需通过“语音模型”按钮或 `ls-cli download-asr-model` 显式一次性下载，分析运行时不联网 |
| ICMP/字段藏图/加密传输 | `icmp`：普通拼接、echo reply 二进制、固定 offset/width 切片（如 HacktivityCon `pkt[58:74]` 类）自动多策略评分，PNG/JPEG/ZIP/PDF/EXE 落盘；base64/gzip 截断流也尽量恢复部分图片；UDP 聊天泄露 Base64 AES key/IV + ICMP data AES-CBC 密文（Pentathon Last Transmission 类）自动解密出图片/文本 |
| IP 分片重组 | `ip_defrag` 模块：按 ip_id 自动重组,扫 flag+carve 文件 |
| 文件拼接/假加密/内嵌文件 | 数字 artifact `1,2,3` 自动按序拼接；缺失 `PK`/ZIP local usize 修复；串联 ZIP 拆 prefix/后续嵌入包；JPG 尾嵌 PNG/ZIP/EXE/PDF/7z/RAR carving；真实网鼎杯白虎 Misc-04 已从 `1/2/3` 端到端恢复两段图片 flag |
| 5G/核心网 GTP | `gtp` 模块：隧道内层流量透视、inner hosts、内层 flag/文件提取；多 TEID 畸形包识别，内层攻击 TEID 自动按时间转十进制拼接出 `wdflag{...}` 候选；TEID 派生 AES-ECB key 自动尝试解密并落盘明文；UDP/2123 网鼎杯白虎 Misc-01 风格 GTP-C/echo AES-ECB 命令通道按 transaction-id 自动解密；真实 `UPF.cap` 命中 `wdflag{3111845611122011}`，真实 `GTP.cap` 命中 `wdflag{d56e780afa0fd2407858228a8cc85d3c}` |
| 5G SUPI/SUCI 身份 | `fiveg_identity` 模块：扫描 TCP 重组流/原始包中的 SBI JSON/URI（`supi`、`ueId`、`supiOrSuci`、`gpsi`、`pei`），解析明文 NAS Registration Request 的 5GS mobile identity，输出加密 SUCI 和 null-scheme IMSI；自动生成 `fiveg_identity_candidates.txt` 与 Get_supi 类 `flag{IMSI数字}` 候选 |
| PHP filter 链 oracle | `php_filter_oracle` 模块：离线重建 `php://filter` dechunk/UCS-4 iconv oracle 探测链，按 HTTP 200/500 状态码逐字节恢复任意文件；真实网鼎杯白虎 Misc-03 `0.pcapng` 从 1172 个 POST observation 还原 `wdflag{a77cf572-18b2-4135-b018-967bdec02846}` |
| LTE/EPS Diameter 位置 | `diameter_location` 模块：滑窗识别 Diameter message，递归解析 `EPS-Location-Information(1496)` / `MME-Location-Information(1600)`，提取 `E-UTRAN-Cell-Global-Identity(1602)`、TAI/CGI；输出原始 hex、lower/upper hex text MD5、raw bytes MD5，覆盖网鼎杯青龙 misc01；公开题解的“MD5 加密”实际是 lowercase hex 字符串的 MD5 |
| WiFi 握手/PMKID/WEP | `wifi` 模块自动识别 M1-M4 和 Association/EAPOL PMKID，内置弱口令首轮爆破并输出 hashcat 22000 证据；命中握手后解密 CCMP/TKIP 数据帧；真实 picoCTF WPA-ing Out 自动破解 `mickeymouse` 并解密 172 帧。WEP 按 BSSID/keyid 分组做 ARP/IP/WLCCP/STP/CDP 已知明文 PTW+Klein 攻击，恢复 40/104-bit key 后 RC4 解密、校验 ICV 并导出标准 Ethernet pcap；aircrack 官方 `wep_64_ptw.cap` 与真实 EncryptCTF WrEP 样本均端到端验证；EncryptCTF 会自动把 SSID+key 合成精确 `encryptCTF{W45_17_R34L?!}` |
| 加密压缩包 | `archive_recovery`/`crack_zip`：收割 FTP PASS/HTTP 表单/文件名/注释/`pass****` 掩码候选，四位数字掩码最多 10k 自动爆破；ZIP 伪加密 bit 自动清除，RAR/7z 密码提取；残留 ZipCrypto 导出 bkcrack known-plaintext 工作流 JSON |
| USB 键盘/大容量存储 | `usb_keyboard`：按键自动重建（shift/符号修饰正确），多设备分组并过滤鼠标/Ctrl-Alt 噪声；`usb_mass_storage`：BOT CBW/CSW 与 UAS tag/sense 配对，SCSI READ/WRITE 6/10/12/16 按 LBA 重组磁盘镜像，FAT12/16/32 + exFAT（UTF-16 长文件名、目录递归、FAT-chain/contiguous、删除项）+ ext2/3/4（MBR/GPT 分区、目录递归、symlink-follow、截断部分读取）+ NTFS（MBR/GPT 分区、目录递归、压缩/sparse/fragmented DATA、ADS 隐藏流）文件提取 + ZIP/PNG/JPEG/PDF/压缩包 carving；TFTP/HTTP/压缩包传出的磁盘镜像也会递归提取；HackTM StrangePCAP 类“磁盘镜像+键盘密码”题型可自动串联到加密 ZIP 条目和混合前缀 flag |
| 蓝牙键盘 / btsnoop | `bluetooth` / `bluetooth_le`：HCI+L2CAP+ATT 解析，HID 报告（含紧凑 7 字节报告）自动按键重建；decoded_keys artifact 进 flags 重扫；经典蓝牙 A2DP RTP/SBC 自动解码 WAV |
| USB 鼠标 | `usb_mouse`：boot protocol、report-id、16-bit wide relative 与 u16 absolute/tablet 报告自动识别，左键按下轨迹和无按键连续移动轨迹都自动重建 PNG（含 y 轴翻转变体），artifact 页直接看图识字符；`render_usb_mouse` op 保留 SVG 手动导出 |
| USB 游戏手柄 | `gamepad`：Switch Pro type-0x30 / Xbox One-GIP type-0x20 报告边沿检测，自动模拟字符网格方向移动、A 选择、X 重置并生成 `usb_gamepad_*` 文本；真实 DragonCTF PlayCAP 命中 `DrgnS{LetsPlayAGamepad}`，CrySyS 30FPS 类样本覆盖 `cd20{...}` 自定义前缀 |
| VNC/RFB 远程桌面 | `vnc`：自动识别服务器方向、ServerInit/SetPixelFormat，可解开 noVNC/websockify WebSocket 二进制帧，Raw、CopyRect、RRE、Hextile、zlib、ZRLE、Tight（copy/palette/gradient/fill/JPEG、连续 zlib stream）重建最终屏幕 PNG；KeyEvent 自动恢复输入文本并进入 flag 扫描。真实 TigerVNC Raw、默认 Tight 与 noVNC/websockify 包装流量均已端到端验证 |
| USB/磁盘/光盘镜像文件恢复 | `usb_mass_storage`：BOT/UAS、USBPcap/usbmon、SCSI READ/WRITE 稀疏重组；FAT/exFAT/ext4/NTFS/ADS、ISO9660/Joliet/Rock Ridge、物理分区 UDF 文件提取；HTTP/TFTP/压缩包传出的镜像也会递归展开 |
| 图片中视觉 flag | 离线图片 OCR：PNG/JPEG/BMP artifact 自动 OCR；tesseract 优先、纯 Rust ocrs 模型 fallback；修复空格/下划线、错误花括号和跨行断行，并自动尝试反色二值化/横向条带以读噪点 bitplane 图；UIUCTF RFCland、TG:HACK RDP、HacktivityCon Spy vs Spy 均已自动出精确 flag |
| RDP 剪贴板文件 | `rdp_clipboard`：PFX/PKCS#12 私钥解包 + static-RSA TLS 解密后解析 TPKT/MCS/cliprdr，重组 FileContents 分片文件并收割剪贴板密码；真实 TG:HACK Remote Digital Problem 自动提取 `secret.bmp`，图中可见 `TG20{rdp_transfer_is_wicked}` |
| SQL 盲注 | `sqli` 模块：布尔盲注比特自动重组 flag |
| Webshell/攻击 IP | `webshell`/`decrypt_webshell_payload`：蚁剑/冰蝎识别+解码；命中现在带 client/server IP 与端口归因，真实网鼎杯青龙 Misc-03 `c.pcap` 可定位 `hacker.php` 上传者 `39.168.5.60` |
| SMB 加密 | `derive_smb3_keys` + `decrypt_smb2` |
| Kerberos | `kerberos` 模块：TCP 88 跨分片重组，kerberoast hashcat 格式自动出 |
| NTLM | `export_ntlm_hashcat`：hashcat 5600 直接喂 |
| 工控协议 | `modbus`/`s7`/`iec104`：功能码/寄存器/控制命令解析 |
| 隐写侧信道 | `covert_channel`：IPid/TTL/TCP seq+ack/ICMP checksum+id+timestamp 低位/时序，自动 MSB/LSB/反相解码并 carving 文件；IPv4 reserved/RFC3514 evil bit 自动筛选正确碎片包并重组 JSON/Base64 图片（真实 UIUCTF RFCland 已验证） |
| Windows 日志 | `ls-cli --evtx 日志.evtx` |
| 文本日志 | `ls-cli --log 日志.log` |

## operation 调用方式
```bat
target\release\ls-cli.exe --op <名称> "{\"db_path\":\"out.db\",\"session_id\":\"...\",...参数}"
target\release\ls-cli.exe --catalog   :: 查全部 164 个 op
```

## 中间态思维（重要）
工具负责提取干净，人负责最后一步：
- 加密 zip 破不开 → 68 个 zip 已落盘，上 bkcrack 已知明文攻击
- 冰蝎自定义密钥 → payload 已提取，换密钥手工解
- FLAG[二进制] 前缀 → 通道已提取，中间是密文走密码学
- 鼠标轨迹 SVG → 人眼看图识字

## 性能参考（release 版）
- 小包（几千）：<1 秒
- 9k 包 sqltest：几秒
- 147k 包：~90 秒
- 362k 包：~3.5 分钟

## 工控/OT 题（Dragos、网鼎杯 ICS 类）

| 题型 | 看什么 |
|---|---|
| Modbus 数据外泄（fc15/16/6 写寄存器/线圈藏数据） | `modbus` 模块 `exfil` 节：自动聚合作弊写入、环回去重、`base64_decode` 偏移爆破解码、`deep_decode` 递归多层解码；按功能码+寄存器地址拆分 covert stream，0/1 寄存器值自动 MSB bit-pack，low-byte 通道落盘；真实 Huntress Bussing Around 已自动恢复 ZIP、密码和 flag |
| Modbus 扫描/侦察题 | `modbus` transactions：功能码分布、异常功能码、扫描节奏 |
| CAN/车辆总线隐写 | SocketCAN linktype 227 与 candump `.log`/终端文本直接导入；自动提取 ID 低字节、ID LSB bitstream、载荷首字节/整流、时间差低字节，重组 ISO-TP/UDS；H7CTF Kick the CAN 已自动命中精确 flag |
| Zigbee/802.15.4 | linktype 195/215/230 与 ethertype 0x809a；MAC/NWK/APS/ZCL、ZCL 字符串/属性流、FCS 单字节修复、明文/ZBOSS/Transport Key 密钥学习、AES-CCM* NWK/APS 解密和 legacy ENC-only 强证据验证；Hack.lu ZIGBÄKVÄM 已自动命中精确 flag |
| MAVLink 无人机轨迹/遥测题 | `mavlink`：v1/v2 UDP 帧扫描，STATUSTEXT/参数/命令 ACK 自动落盘，GPS/GLOBAL_POSITION_INT 和 MISSION 航点生成 CSV+航迹 PNG（north-up 变体），空中 disarm/reboot 按高度证据标记；真实 MAVCTF 样本可全局命中 STATUSTEXT flag |
| S7 / IEC104 题 | `s7`/`iec104` 模块：DB 读写数据流、信息体数据/IOA 低字节重组，逐字符拆散 flag 自动拼接 |

**多层编码通用心法**：流量里的外泄数据常见编码链 base64→xor单字节、hex→base64、base64→zlib。`deep_decode` 自动尝试这些链并给出转换链标注（如 `["base64","xor_55"]`），artifact 落盘解码结果；解不出来的多层自定义编码属于题目人工环节——拿 artifact 去 CyberChef 接力。

**Linux `tcpdump -i any` 抓包**（linktype 113/276）已支持——遇到解析为零的先怀疑格式。

**蓝牙题目文件**：直接喂 `.pcap/.pcapng`（linktype 187/197/201）或 `.btsnoop/.snoop/.log`（btsnoop H1/H4/Linux Monitor）。键盘 HID 会自动重建文本；A2DP SBC 会同时落盘 `.sbc` 原始流和解码后的 `.wav`（44.1kHz/立体声参数自动识别）。**NetMon `.cap`** 也直接喂 `ls-cli`，不需要先转 pcap。

## WiFi / WPA 题
- `crack_wpa` 爆破握手密码（内置弱口令字典，可传 passwords 数组或 wordlist 文件）
- `decrypt_wpa`：**不传密码也会自动试内置弱口令**——命中后自动派生 PTK 解密 CCMP/TKIP 数据帧，输出明文预览+flag扫描
- 加 `"out":"路径.pcap"` 参数：解密流量导出为标准 Ethernet pcap，可丢回 ls-cli 二次分析（TCP/UDP 重组、artifact 提取全可用）
- 注意：老抓包工具可能带帧尾 FCS（已自动检测剥离）；组播/广播帧用 GTK 加密解不了（属正常）
