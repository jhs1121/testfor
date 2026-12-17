# LovelySpark 功能调研清单（不含认证体系）

调研对象：LovelySpark 0.4.7。来源：前端静态资源/模块注册表、后端 operation 元数据、实际运行验证。只讨论功能，不讨论 license、设备上报、吊销、强制更新。

## 1. 总体判断

它不是单纯 PCAP 查看器，而是偏 CTF/取证/攻防分析的一体化平台：

1. PCAP/PCAPNG 深度分析：约 **138 个流量分析模块**；
2. 日志/EVTX 分析：约 **25 个通用日志模块 + 7 个 Windows 事件模块**；
3. 协议解密与凭据恢复：TLS、Wi-Fi、SMB3/Kerberos、RDP、SSH、IKE/国密、Nintendo LDN、C2/Webshell；
4. 文件与证据提取：HTTP object、TCP stream、文件雕刻、归档、USB、邮件、媒体、SMB/TFTP、蓝牙音频；
5. 攻击检测与威胁狩猎：Web 攻击、C2、域内横向、MITRE、YARA、Sigma、Suricata、CRS、威胁情报；
6. 自动化/AI/脚本：Python IDE、MCP、AI Agent、Jev 智能解码、Pinboard、MITRE 速查；
7. 外部工具生态：tshark/mergecap、Suricata、hashcat、John、Java、Python、协议扩展 DLL。

严格 1:1 的难点不在 UI，而在这些分析器的数据模型、缓存、异步任务、解密上下文联动和导出细节。

## 2. 输入、导入和数据管理

支持文件类型：

- 流量：`.pcap`、`.pcapng`、`.cap`、`.pklg`、`.trc`、`.asc`
- 日志：`.log`、`.txt`、`.csv`、`.gz`、`.json`、`.jsonl`
- Windows 事件：`.evtx`

导入方式：单文件、拖拽、命令行启动参数、最近文件、多 PCAP `mergecap` 合并、多日志合并、多 EVTX 合并、MCP/AI 同步打开并分析。

数据模型：PCAP 写入 `.pcap.db` SQLite 缓存，日志写入 `.log.db` 或分页缓存；重开文件可命中缓存；大模块支持延迟加载；关闭时可选择保留/删除缓存；有性能保护限制大文件重型分析。

日志类型映射：`web_access` Web 访问日志、`web_error` Web 错误日志、`sysdig` Sysdig 容器事件、`sql_audit` 数据库审计、`evtx` Windows 事件日志、`can` CAN 总线、`generic` 通用日志。

## 3. PCAP 基础分析能力

- 数据包解析、分页、概览、hex dump；
- TCP stream 重组和双向 payload；
- follow stream / decrypted follow stream；
- 会话、端点、协议层级、I/O graph、packet lengths、flow graph、TCP stream graph；
- Wireshark 风格 Expert Info；
- 丢包、重传、缺包、RTP 序号缺失、Ping 无应答；
- 捕获属性、接口信息、名称解析、切片结果、缓存用量；
- 包注释；
- display filter 持久化查询、分页、定位、导出过滤后 PCAP/CSV；
- 全包字符串搜索、Base64 提取；
- 协议字段目录、字段搜索、TShark 字段导出；
- Decode-As 规则增删查；
- repaired PCAP 导出。

## 4. 协议解密、凭据恢复和爆破

### TLS / QUIC / 证书

TLS keylog 汇总、证书导出、session key recovery、X25519 私钥候选验证、NSS keylog、TLS recovery bundle、PFX 转 PEM、PFX 口令爆破、Hello random/handshake/random-public-key reuse 检查、QUIC 解密。

### Windows 域与企业协议

SMB3 凭据解密、NTLM password/hash、Kerberos session key 提取、keytab 生成、Kerberos 解密预览、LDAP seal / SMB / WinRM / RPC 上下文、域会话解密、RDP key 解密。

### 无线和专用链路

Wi-Fi WPA/CCMP 内置解密、tshark 多口令尝试、Zigbee key、Nintendo Switch LDN monitor-mode 解密（prod.keys/Pia/SMM2）、隧道/IP 层重打包后重新分析。

### Webshell / C2 / 专题解密

Cobalt Strike Beacon metadata/config、CS key 匹配、Shiro rememberMe 分析/解密/爆破、冰蝎/蚁剑/哥斯拉/菜刀/内存马解密、冰蝎密码爆破、AES/XOR/Base64/magic/image 变体、Java class 反编译、HTTP 解密规则预览、SQLi 响应校准、本地多层智能解码、Jev/TypeSafe 解码推荐。

## 5. Web、C2、攻防检测能力

### Web 攻击

覆盖 SQLi、XSS、命令注入、路径穿越、文件包含、SSRF、XXE、SSTI、反序列化、越权、上传伪装、Web 暴破、扫描器、敏感信息、reverse shell、clickfix、JNDI/Log4Shell、GraphQL、OWASP CRS。

SQLi 还包括盲注响应差异、二分提取、Base64/URL/Unicode/hex 多层解码、自动提 flag、响应校准。

### Webshell

支持蚁剑、冰蝎、哥斯拉、菜刀、内存马、通用检测；能还原命令执行、文件上传/下载、shell 输出；能导出 binary/payload/decrypted body；反编译 Java payload；回放 finding。

### C2 和隐蔽信道

CS Beacon/Callback/PE 配置、modern C2、银狐、国内 RAT、vshell、fake SMB C2、fake TLS、proxy tunnel、UDP exfil、vxlan/geneve 隧道、reverse shell transcript。

### 域内横向/AD

NTLM、Kerberos、LDAP、LDAP sealing、SMB/SMB3、WinRM；域攻击路径、principal 暴露、源热点；Kerberoast、喷洒、降级等信号；与资产画像和攻击时间线联动。

## 6. 文件、证据和导出能力

通用：HTTP object/body、HTTP range 跨流重组、TCP stream bytes、文件雕刻、统一提取、XOR masked file、PE 分析、entropy、归档分析/条目导出、密码线索、Base64 提取。

专用：SMB 文件/op payload、TFTP、邮件/IMAP、MQTT payload、RTP、视频流、蓝牙音频、UDP exfil、银狐 artifact、reverse shell transcript、USB mass-storage file/stream、USB APDU script、Webshell payload/binary。

报告：模块/全量 JSON、模块/全量 HTML、Markdown/HTML 报告、IOC CSV、field rows、packet CSV/view CSV、filtered/repaired PCAP、cert/keylog/recovery bundle。

## 7. 日志分析能力

支持流式分析、全量导入、预览分页、level/status/event id/text/query 过滤、查询校验、上下文提取、按 ID 抓取、多文件合并、SQLite 后端分页。

## 8. Windows EVTX 能力

支持单文件/多文件合并，另有 `hunt_windows_events` 自定义查询；支持 EventID/Provider/Channel 分布、进程树、认证、RDP、PowerShell、LOLBin、WMI、Defender、防火墙、日志清除、Sigma 命中展示。

## 9. 规则引擎和外部检测

- YARA：扫 HTTP object、文件雕刻、PE、归档（OLE/OOXML/RAR/7z）；
- Sigma：扫 EVTX process_creation/file_event 等；
- Suricata：外部引擎+规则目录；
- OWASP CRS：内置 Web 攻击规则；
- threat intel、MITRE 映射、attack timeline。

## 10. 数据库协议与 SQL 游乐场

把 MySQL/PostgreSQL/MongoDB 流量解析成结构化结果集，支持 SQL 查询、表结构浏览、完整结果集导出 CSV；不是简单协议文本展示。

## 11. Python IDE

独立/吸附窗口、Python 路径检测、执行/停止、文件读写、代码片段；可访问 session、packets、tcp_streams、分析结果、SQLite；支持 `session.report_flag()` 和 `LSPARK_FLAG:` / `LSPARK_STREAM:` / `LSPARK_PACKET:` / `LSPARK_ARTIFACT:` 输出标记；内置 HTTP、可疑对象、stream 暴搜、webshell 回放、SQLite 查询模板。

## 12. AI、MCP 与自动化

MCP 可只在 127.0.0.1 监听，带 token，支持 stdio/HTTP；权限分为本地分析解密、导出文件、修改协议设置、流量重放；默认只读，高危 shell/python/file/network 需单独打开；MCP 可触发打开并分析 PCAP。

AI 相关命令包括 `ai_proxy_request/stream`、`ai_list_models`、`agent_pcap_context`、`agent_pcap_tool_call`、`agent_code_shell_stream`、`agent_web_fetch`、`set_agent_scripts_dir`、`extract_http_for_ai`、`evaluate_condition`、`jev_recommend_decode`。说明它已在向“AI 读上下文并调用本地工具”的 agent 架构演进。

Pinboard/梳理板可收集包、stream、日志证据，独立窗口/吸附、跳转回源、导出。

## 13. 流量重放

存在 `replay_payloads` / `replay_streams_bulk`：支持 TCP/UDP、dry-run、限速、批量 stream、目标 host/port、进度事件；CLI/MCP 要求 dry-run 或显式 allow-network。属于高危主动能力，复刻时应与只读分析隔离。

## 14. 外部工具与扩展

支持 tshark/mergecap、Suricata、hashcat、John、Java、Python、wordlist、OpenSSL；可配置路径、检测、下载。协议扩展包是签名 DLL，状态包括 ready/unsigned/bad_signature/abi_mismatch/license_required；另有 Decode-As、字段目录、字段导出。

## 15. 界面周边但影响功能设计

多标签、拖放、最近文件、主题/壁纸/用户资料、MITRE 速查、HTTP 独立分析窗口、Python IDE 窗口、Pinboard 窗口、媒体控制/托盘、软件更新。复刻做题工具时这些大部分可以不要。

---

# 附录 A：PCAP 分析模块全量清单（138 个）

### 概览与统计（4 个）

|ID|模块|能力说明|
|---|---|---|
|`wireshark_adapter`|Wireshark 适配|用 tshark dissector 盘点未适配协议, 并给出解密/爆破入口|
|`asset_profile`|资产画像|按主机 / 网站 / 网络设备汇总 IP、MAC、主机名、角色、开放端口与活跃时间（关联 ARP、DHCP、NBNS、DNS、HTTP、TLS SNI、NTLM、CDP）|
|`capture_correlation`|多点时钟与会话|按需读取原始捕获接口，拟合分段时钟，关联输入与主机见证，核对 SCTP I-DATA / I-FORWARD-TSN 的 MID、FSN 与回绕证据；默认关闭/需手动勾选|
|`packet_loss`|丢包分析|TCP 重传/缺失与丢包位置（与 Wireshark 专家信息一致）、RTP 序号丢包、Ping 无应答|

### 网络与传输（25 个）

|ID|模块|能力说明|
|---|---|---|
|`arp`|ARP|ARP 欺骗/风暴|
|`icmp`|ICMP|ICMP 消息分析|
|`dhcp`|DHCP|DHCP/BOOTP 设备 + 租约重构 + 流氓服务器/饥饿/主机名注入|
|`dhcpv6`|DHCPv6|RFC 8415 IPv6 DHCP 13 种消息类型, IA_NA/IA_PD/IAADDR 租约 + Client/Server DUID + DNS Servers + Vendor Class|
|`dns`|DNS|DNS 查询与应答|
|`ntp`|NTP|NTP v3/v4 + Mode 6/7 控制包, monlist 放大攻击 (CVE-2013-5211) + 时间偏差|
|`lldp`|LLDP|IEEE 802.1AB L2 邻居发现, Chassis/Port ID + System Name/Description + 管理地址 + LLDP-MED VoIP VLAN|
|`ssdp`|SSDP / UPnP|UDP/1900 多播 UPnP 发现, M-SEARCH/NOTIFY alive/byebye + LOCATION URL + SERVER 固件版本|
|`stun`|STUN / TURN|RFC 5389 magic-cookie 检测（不依赖端口） + Binding/Allocate/Refresh/ChannelBind + XOR-MAPPED-ADDRESS / USERNAME / SOFTWARE / MESSAGE-INTEGRITY|
|`network_control`|路由控制面|STP/LLDP/CDP/LACP/UDLD/DTP/VTP/IS-IS/OSPF/BGP/EIGRP/RIP/HSRP/VRRP/GLBP/PIM/IGMP/BFD/MPLS/GRE/ERSPAN/L2TP/PPPoE 路由与控制面|
|`ospf`|OSPF 路由协议|IP 协议 89 深度解码, 网段网络类型推断(广播/P2P/NBMA/P2MP) + LSDB 重建 + 明文口令与 MD5 摘要提取 + 序列号重放/提前老化/默认路由注入检测|
|`cdp`|CDP 思科发现协议|原生 TLV 解码(不依赖 tshark), 邻居/端口/IOS 版本/平台/管理地址/Native VLAN/VTP 域, 指纹泄露与邻居泛洪、伪造检测|
|`loopback`|以太网环回 (LOOP/MOP)|EtherType 0x9000 自寻址保活清点接口(含不跑 IP 的接口) + 保活中断即链路闪断 + 转发链二层环路放大 + 填充区隐蔽信道; 附带解码 Wireshark 不解的 DEC MOP 0x6001/0x6002|
|`zabbix`|Zabbix 监控|TCP 10050/10051 的 ZBXD 帧解码(含 zlib 压缩与大包变体), 代理配置推送展开成主机/监控项/宏, 并抽出其中的明文凭据(TLS PSK、IPMI 口令、SNMPv3 口令、宏值)与高风险监控项|
|`network_services`|网络服务|SSDP/WS-Discovery/STUN/PCP/OCSP/NetFlow/IPMI/TACACS+/LDP/IPP/LPD/HKP/Zabbix/WHOIS/echo/discard/daytime/chargen/time/Wake-on-LAN|
|`network_facts`|网络设备取证|思科网络设备取证(tshark)— 独立子页签:CDP 邻居 / STP-PVST 根桥与拓扑变化 / HSRP 组 / ICMPv6 邻居发现 / SNMP 接口查询 / TFTP 恢复的设备配置(NVRAM·RADIUS·NTP·SNMP)|
|`radius`|RADIUS|Access-Request/Accept/Reject + EAP, 凭据爆破/PAP/弱共享密钥|
|`ike`|IKE / IPsec|IKEv1/v2 + Aggressive Mode PSK + 弱算法 (DES/3DES/MD5/DH 1-2-5)|
|`udp`|UDP|UDP 流量与异常检测|
|`kcp`|KCP|KCP 协议|
|`lan_naming`|NBNS / LLMNR|NBT-NS / LLMNR 解析 + 投毒 + Responder/Inveigh bait 命中|
|`vpn`|VPN|WireGuard/OpenVPN/IPSec|
|`wireguard`|WireGuard|WireGuard UDP 形态指纹 + 重握手风暴|
|`tunnel_decap`|Geneve / VXLAN 隧道|VXLAN (UDP/4789) + Geneve (UDP/6081) 解包: 外层 5 元组 + VNI + 内层协议 + 内层 IP 样本|
|`port_scan`|端口扫描|端口扫描检测 (SYN/FIN/XMAS/NULL)|

### Web 与应用（14 个）

|ID|模块|能力说明|
|---|---|---|
|`http`|HTTP|HTTP 请求/响应/文件|
|`http_objects`|HTTP 对象|从 HTTP 流提取文件|
|`quic`|QUIC|QUIC/HTTP3|
|`grpc`|gRPC / HTTP2|HTTP/2 gRPC 服务路径、状态码、h2c 明文、消息尺寸与元数据风险|
|`rtsp`|RTSP|IP 摄像头控制平面, 默认凭据 + 401 暴破 + SDP|
|`rtmp`|RTMP|直播推流, AMF0 命令 + Stream Key 提取 + 推流劫持|
|`sip`|SIP|SIP/RTP VoIP|
|`video_streams`|视频流 (MPEG-TS / H.264)|MPEG-TS PAT/PMT, H.264 NAL 单元分类, SPS 解码分辨率与 profile/level|
|`mqtt`|MQTT|MQTT 消息|
|`coap`|CoAP|CoAP IoT 请求/响应, Observe/Blockwise, 代理/写操作/组播扫描|
|`irc`|IRC|IRC 聊天/C2 信道|
|`wechat`|微信 (MMTLS)|微信自有的 MMTLS 协议(443 上跑的不是 TLS, 版本号 0xF104): 记录层拆分、短连接 HTTP 信封(会话号/X-Online-Host/上传下载字节数)、握手里的明文时间戳与 X25519 公钥、客户端内置固定密钥指纹|
|`qq`|腾讯 QQ (QQNT)|QQ 自有 MSF/SSO 长连接帧解析(端口是 80/443/8080, 不是 HTTP 也不是 TLS): 明文 QQ 号、encrypt_type=0x02 的全零密钥 TEA 解密还原登录握手与设备指纹(GUID/QIMEI/客户端与系统版本)、SSO 命令清单、明文 HTTP 头像请求与腾讯服务端点|
|`cms`|CMS 识别|Web 框架指纹|

### 邮件·传输·远程（12 个）

|ID|模块|能力说明|
|---|---|---|
|`smtp`|SMTP|SMTP 邮件与凭证|
|`imap`|IMAP|IMAP 邮件收取|
|`pop3`|POP3|POP3 邮件收取|
|`ftp`|FTP|FTP 传输与凭证|
|`tftp`|TFTP|TFTP 文件传输|
|`ssh`|SSH / 国密 CSSH|SSH 握手、GM/T 0129 协商、SM2/SM4 解密与认证检查|
|`telnet`|Telnet|Telnet 会话与凭证|
|`rdp`|RDP|RDP 远程桌面|
|`vnc`|VNC / RFB|VNC/RFB (5900) 与 noVNC/PVE WebSocket 远程桌面握手、DES 挑战验证、键鼠/剪贴板与操作画面回放|
|`snmp`|SNMP|v1/v2c/v3 BER + Community 提取 + 默认凭据/暴破/敏感 OID/Cisco config-copy 写|
|`syslog`|Syslog|RFC 3164 + 5424 双格式, 日志注入/凭据外泄/级别异常|
|`rmcp`|RMCP+ / IPMI|IPMI 1.5/2.0 RMCP+, RAKP 哈希提取与离线破解 (CVE-2013-4786) + SOL 串口解密|

### 数据库（4 个）

|ID|模块|能力说明|
|---|---|---|
|`mysql`|MySQL|MySQL/MSSQL 查询|
|`postgresql`|PostgreSQL|PostgreSQL 查询, 会话与认证凭据|
|`mongodb`|MongoDB|MongoDB 查询|
|`redis`|Redis|Redis 命令|

### 工控·物联网·行业（27 个）

|ID|模块|能力说明|
|---|---|---|
|`opcua`|OPC UA|opc.tcp 二进制协议解码: 安全通道与 SecurityPolicy 分级(None/已弃用/当前推荐)、服务调用(Read/Write/Call/Browse/订阅)、会话与用户身份令牌(策略为 None 时可直接读出用户名口令)、端点 URL 与证书尺寸|
|`mctp`|MCTP / NVMe-MI|服务器带外管理总线(不走 IP): Linux cooked(0x00FA) 与 I2C/SMBus 两种封装、多包重组、MCTP 控制命令与 NVMe-MI/Admin 命令解码、端点清点, 并标记格式化/Sanitize/固件提交这类破坏性命令与缺失的 SPDM 认证|
|`zigbee`|Zigbee / 802.15.4|智能家居无线抓包(DLT 195/215/230/283, 不走 IP): 802.15.4 MAC 与 Zigbee NWK/APS/ZCL/ZDP 全层解码, 用网络密钥做 AES-CCM* 解密(密钥可手填、自动读取抓包同目录的 key.txt, 或从空中传输的 Transport Key 里恢复), 还原设备清单与角色、开关/亮度/色温/温湿度等属性时间线、门锁 PIN、Touchlink 与帧计数器倒退(重放)痕迹; 同时识别 Thread / 6LoWPAN|
|`modbus`|Modbus|Modbus/ICS 工控协议|
|`iec104`|IEC 60870-5-104|电力 SCADA 协议 (TCP 2404, 含 IOA 自动重组)|
|`cotp`|COTP / TPKT|ISO-on-TCP 传输层, CR/CC/DT、TSAP、TPDU、S7 payload 形态与 CTF 载荷|
|`s7`|S7Comm / 西门子|TPKT+COTP+S7, PLC Stop / Block 下载-上传 / Write Var / SZL CPU 信息|
|`mms`|IEC 61850 MMS|ISO 9506 变电站 MMS (TCP/102): 对象模型(逻辑设备/节点/数据)、getNameList/read/write、文件服务(目录/open/read/close)与「谎报长度藏数据」文件还原|
|`dnp3`|DNP3|DNP3 SCADA 读写/Select/Operate/Restart/Unsolicited Response 检测|
|`bacnet`|BACnet/IP|BACnet 楼宇自控 Who-Is/I-Am、Read/WriteProperty、Reinitialize/DCC 命令|
|`ethernetip`|EtherNet/IP|EtherNet/IP + CIP 会话、ListIdentity、Read/Write Tag、Forward Open|
|`omron_fins`|Omron FINS|欧姆龙 PLC FINS/TCP/FINS/UDP, 控制器型号、内存读写和异常命令|
|`profinet`|PROFINET DCP / RT|EtherType 0x8892, DCP 站名/IP/设备发现 + Set 改名/改 IP + RT cyclic 计数|
|`goose`|IEC 61850 GOOSE|EtherType 0x88B8 变电站事件总线, BER goosePdu + 数据集解码、控制块归组、stNum 回退/重放、伪造发布者、仿真位与数据集结构漂移隐写提取|
|`lte`|LTE / EPC 信令|S1AP / NAS-EPS / Diameter S6a / GTPv2-C 控制面 (MME / HSS / S-GW)|
|`sim_card`|SIM / UICC 卡接口|GSMTAP (UDP/4729) 承载的 ISO 7816 APDU: 3GPP 文件目录与 EF 内容解码 (ICCID/IMSI/SPN/短信中心/紧急号码/PLMN 选择表), 位置上下文 (TMSI/GUTI/LAI/TAI), 卡上密钥 (Kc/CK/IK/K_ASME), PIN 重试计数与卡应用工具箱 (STK) 会话|
|`wifi`|Wi-Fi (802.11)|管理帧 / 数据帧 / EAPOL 4-way handshake / 探针 PNL / Deauth 攻击|
|`bluetooth`|蓝牙|HCI/L2CAP/ATT/GATT/OBEX/SMP 轻量识别, OBEX 文件/PIN/Nordic UART/公钥候选|
|`bluetooth_le`|蓝牙 BLE 广播|btmon 适配器溯源(BD_ADDR/总线/HCI 厂商) + BLE 广播设备清单, 广播字段解码与仿冒识别|
|`can_pcap`|CAN bus (PCAP)|SocketCAN linktype 227-229, UDS/OBD-II + ECU Reset + 总线泛洪|
|`gnss_track`|GNSS / 地图轨迹|NMEA 0183 / 北斗短报文 ($GxGGA/$GxRMC/$GxGLL/$PTXT/$PBDSS) 与 GPX/KML 地图轨迹解码, 自动还原经纬度规则点阵绘制的文字或 Flag|
|`mavlink`|MAVLink 无人机|MAVLink v1/v2 无人机遥测、三维航迹重建、MISSION 航点劫持审计、STATUSTEXT 告警与 FILE_TRANSFER_PROTOCOL (BBX1 黑匣子) 文件重组解压|
|`someip`|SOME/IP 车载以太网|AUTOSAR SOME/IP 服务调用与事件通知、SOME/IP-SD 服务发现 (Offer/StopOffer)、SOME/IP-TP 分片重组、VIN/ECU 提取与幽灵服务劫持检测|
|`dicom`|DICOM|医学影像协议 (CT/MRI/X光)|
|`hl7`|HL7|医疗数据交换 (HL7 v2)|
|`private_protocols`|私有协议|非标准 EtherType / raw data 流量的通用指纹、字符串/JSON/TLV/候选密钥提取|
|`pn_ptcp`|PN-PTCP|PROFINET 精密时钟同步 (IEEE 1588 变体): Sync/Announce/FollowUp/DelayReq/DelayResp + 主从角色 + 子域 UUID + 多主时钟告警|

### 攻击检测（15 个）

|ID|模块|能力说明|
|---|---|---|
|`sqli`|SQL 注入|SQL 注入流量检测与提取|
|`webshell`|Webshell|Webshell 流量检测 (含 sqli/cmdi/xss/xxe/ssrf/upload/ssti/deserialize 子检测)|
|`cmdi`|命令注入|OS command injection 检测（shell metacharacters / RCE payload / response 中的 uid/gid 回显）|
|`var_overwrite`|变量覆盖|PHP 超全局变量覆盖（_SESSION/_COOKIE/GLOBALS 参数注入）—— register_globals / extract() 类漏洞造出的认证态伪造|
|`crs`|OWASP CRS|OWASP ModSecurity Core Rule Set 规则匹配（SQLi/XSS/RCE/LFI/RFI/PHP/Java/扫描器/协议攻击 等规则族, 默认关闭, 需手动勾选）；默认关闭/需手动勾选|
|`web_brute_force`|Web 后台爆破|登录爆破识别 (Basic Auth + Form + JSON), 自动定位成功凭证|
|`secrets`|泄露秘钥扫描|响应里的 API key / cloud cred / DB 串 / PEM 私钥|
|`reverse_shell`|反弹 Shell|明文 bash -i / nc -e + cron/sudoers/authorized_keys 持久化|
|`scanner`|扫描器识别|gobuster/dirb/ffuf/nikto/sqlmap UA + 行为指纹|
|`app_server_abuse`|应用后台滥用|Tomcat Manager / Jenkins Script / WP 插件 上传识别|
|`idor`|IDOR / 越权|JWT 解码 + 跨 tenant 资源访问检测|
|`clickfix`|ClickFix 钓鱼|SmartApeSG / 伪 Cloudflare CAPTCHA → 剪贴板 PowerShell → ZIP loader 链解析 + IOC 命中|
|`upload_spoof`|上传仿冒|声明 .png 实际是 PHP/ZIP/PE 的多态上传|
|`websocket`|WebSocket|RFC 6455 帧分析, CSWSH/credential leak/smuggling/C2 beaconing|
|`graphql`|GraphQL|GraphQL 注入 / introspection 滥用 / nesting DoS|

### 威胁狩猎与取证（30 个）

|ID|模块|能力说明|
|---|---|---|
|`tls`|TLS/SSL|TLS 握手, JA3/JA3S/JA4/JA4S 指纹|
|`cookie`|Cookie|Cookie 分析|
|`flags`|Flag 检测|CTF Flag 多编码检测|
|`c2`|C2 信标|C2 信标行为检测|
|`cs_beacon`|CS Beacon|Cobalt Strike Beacon 解密|
|`cs_callback`|CS Beacon 回调|Cobalt Strike 心跳 + .beacon_keys 解密|
|`modern_c2`|现代 C2 框架|HTTP / TLS / 原始 TCP C2 指纹 + DNS-as-C2 + 云平台 (Discord/Telegram/GitHub) C2 滥用|
|`c2_sessions`|C2 会话解析|NimPlant / Villain / CALDERA / AdaptixC2 / FudgeC2 / Empire / TrevorC2 / Tuoni / SharpC2 / Mythic / Merlin / BRC4 / Havoc 会话深度解析（提取 agent ID、AES 密钥、Authorization 三元组、X-Beacon-Id 等），+ TLS 隧道与原始 TCP 框架元数据|
|`cn_rat`|国产远控分析|国产远控家族分类分析(按家族逐个识别, 记录带家族标注)。当前支持 xy 系(未定名, 与灰鸽子/大灰狼同代): 整条信道被单字节仿射掩码(异或+加法)盖住, 掩码由报文头解出而非预置, 解出后还原上线包(主机名/用户名/版本/木马落地路径)、远程 CMD 会话、聊天、剪贴板窃取与下发的插件 DLL|
|`vshell`|vshell C2|vshell（nps 系国产 C2）任意端口识别：encrypted-stream 帧指纹 + nonce 方向位 + 握手长度签名；抓到植入体下载时解出 XOR 编码的二进制并提取内嵌配置（server / vkey / salt），再用 salt 解密全部会话，还原上线主机、mux 隧道与操作端每条指令|
|`fake_smb_c2`|伪 SMB C2|伪装在 445/139 端口的 C2 信道识别：非真实 SMB（无 \xffSMB/\xfeSMB 头）、假日志行框包装的加密载荷，抽取 blob|
|`fake_tls`|伪 TLS (443)|443 端口上并非 TLS 的流量：首个客户端报文缺少合法 TLS 记录头。识别明文 HTTP 冒充 HTTPS（抽取 Host/URI）与无法识别的非 TLS 二进制协议|
|`xor_payload`|XOR 解混淆|单字节 XOR 混淆载荷：对 TCP/UDP（含 HTTP body）做 0 到 255 全爆破，按字符频率与跨包一致性还原未知密钥并解出明文|
|`proxy_tunnels`|代理隧道|Shadowsocks / VMess / V2Ray / opaque proxy tunnel 指纹|
|`udp_exfil`|UDP 隐通道|高密度等长 UDP 包流（多播 SSDP / mDNS / 自定义端口）：先按载荷长度分类，再剥掉包内 1/2/4 字节序号按号重排（同流的诱饵包因此不会混进来），以及按帧序拼接 + base64/hex 解码 + 尾部 ASCII 提取 + 嵌入文件魔数识别。专治 "一堆 UDP 包藏一个文件 / 密码 / Flag" 的套路。|
|`client_crypto`|客户端加密|页面自带的加密配方：响应头声明的算法、脚本里的密钥/IV 字面量，配上抓包里的密文，直接给出解密后的明文。密钥的 base64 / hex / 原文三种写法都会按合法密钥长度自动判读。|
|`jndi`|JNDI / Log4Shell|Log4Shell ${jndi:...} 注入扫描 (URI/Header/Body), 4 类协议 (LDAP/RMI/DNS/IIOP) + 混淆解码|
|`yinhu`|银狐流量分析|winos 4.0 / gh0st 0.0.1 银狐 RAT 帧识别 + XOR 解密|
|`threat_intel`|威胁情报|IP 信誉, IOC 匹配|
|`k8s`|Kubernetes|K8s API 流量|
|`attack_timeline`|攻击时间线|MITRE ATT&CK 映射 (默认关闭, 需手动勾选)；默认关闭/需手动勾选|
|`suricata`|Suricata IDS|调用外部 Suricata 引擎按规则库检测并汇总告警 (默认关闭, 需手动勾选; 需在设置中配置 Suricata 路径与规则目录)；默认关闭/需手动勾选|
|`ntlm`|NTLM|NTLM 认证|
|`kerberos`|Kerberos|Kerberos 认证|
|`ldap`|LDAP|LDAP 目录操作|
|`ldap_seal`|LDAP/ADWS 解密|LDAP SASL/GSS-API Privacy · NTLMSSP SEAL 解密 · unicodePwd 修改提取|
|`smb`|SMB / SMB2/3|SMB 文件共享、SMB2/SMB3 会话与加密 Transform 识别|
|`smb3`|SMB2/3 解密|SMB2/3 Transform 解密 · PTH 横向移动 · 文件 carve|
|`winrm`|WinRM 解密|NTLMSSP SEAL 解密 · SOAP 命令还原（/wsman POST）|
|`ad_domain`|AD 域攻击|Active Directory 攻击|

### 文件与资产（7 个）

|ID|模块|能力说明|
|---|---|---|
|`tunnel`|隧道检测|VPN/隧道协议检测|
|`usb_keyboard`|USB 键盘|HID 键盘击键还原|
|`usb_mouse`|USB 鼠标|鼠标轨迹重建|
|`usb_hid_reports`|USB HID 通用|数位板 / 触控笔 / 手柄 report 分类与轨迹/axis 提取|
|`gamepad`|游戏手柄|XInput / GIP / DualSense / 蓝牙手柄解码，摇杆轨迹、按键序列与震动信道|
|`file_carving`|文件雕刻|流内文件提取（结果页按需运行）|
|`entropy`|熵分析|数据包熵值分布（结果页按需运行）|

---

# 附录 B：通用日志分析模块（25 个）

### 核心检测（8 个）

|模块|能力说明|
|---|---|
|Flag 检测|CTF Flag 多编码检测与分片重组|
|攻击检测|XSS/命令注入/路径穿越等攻击特征|
|SQL 注入|SQL 注入 payload 深度分析|
|SQL 审计|SQL 审计日志分析|
|取证概览|解析覆盖、认证、系统变更、错误峰值与通用 IOC|
|主机入侵|SSH 认证+防火墙+审计联动，去混淆给出入侵会话候选与佐证|
|命令还原|auditd argv 重组 / Windows CommandLine / Web 注入参数，还原并解码完整命令行|
|安全总览|首攻击/最热 IP/最热时段/类型 Top-N/攻击 vs CC 趋势|

### 行为分析（5 个）

|模块|能力说明|
|---|---|
|暴力破解|登录暴破/目录爆破/撞库检测|
|CC/频率|高频请求/CC 攻击/慢速攻击|
|攻击链|Kill Chain 阶段识别与攻击叙述|
|状态码分析|401→200 突破/403 绕过/500 聚类|
|行为基线|事件量离群、路径扇出、多账号探测、多来源账号与错误集中|

### 安全检测（4 个）

|模块|能力说明|
|---|---|
|敏感泄露|URL 凭据/敏感文件/API 密钥|
|XXE/SSRF|XXE 注入/SSRF 协议/云元数据|
|数据外泄|分片外泄/自动化外泄/突发外泄|
|HTTP 方法|异常方法/PUT/DELETE/方法篡改|

### 情报分析（8 个）

|模块|能力说明|
|---|---|
|IP 分析|IP 频率/地理分布/异常源|
|路径分析|敏感路径/404 扫描/WebShell 路径|
|UA 分析|用户代理分类/扫描器/爬虫识别|
|时间线|请求时间分布/异常时段|
|Referer|外部来源/搜索 Dork/无 Referer|
|综合安全分析|整体日志概览与统计|
|站点概览|PV/UV/带宽/状态码/国家排行/Top 路径/24h 分布|
|CAN 总线|CAN bus 协议分析|

---

# 附录 C：Windows EVTX 模块（7 个）

### 威胁检测（6 个）

|模块|能力说明|
|---|---|
|认证与账户|登录成功/失败、Kerberos、特权、账户变更、锁定、RDP、非工作时段、登录画像|
|Sysmon 行为|进程树重建, lsass 凭据转储, 远程线程注入, 进程篡改, 注册表/WMI 持久化, 可疑外联/命名管道/DNS 隧道|
|进程与脚本|4688 进程创建, 4103/4104 PowerShell, LOLBin, 编码命令, 侦察命令|
|持久化与篡改|服务/计划任务安装, 日志清除, 审计策略, Defender, 防火墙, WMI|
|Defender/防火墙|恶意软件检出(1116/1117, CS/木马), Defender 关闭/篡改, 防火墙规则增删改|
|攻击链叙事|关联各事件, 按 ATT&CK 战术顺序重建攻击时间线(UTC/北京时间)|

### 概览（1 个）

|模块|能力说明|
|---|---|
|事件概览|EventID/Provider/Channel 分布, 时间线, Top 设备与用户|

---

# 附录 D：CLI/MCP/后端 traffic operations（160 个）

以下 operation 名从后端 traffic registry 元数据提取；不完全等同 GUI 按钮，但反映后端能力边界。

|类别|数量|operation|
|---|---|---|
|执行与入口|8|`merge_pcaps_cmd`<br>`open_pcap_file`<br>`prepare_capture`<br>`run_hashcat`<br>`run_john`<br>`run_pcap_extra_analyzers`<br>`run_tshark`<br>`run_tshark_field_export`|
|分析计算|19|`analyze_capture_correlation`<br>`analyze_pcap_deep`<br>`analyze_pcap_deep_force`<br>`analyze_shiro_rememberme`<br>`compute_archive_analysis`<br>`compute_dns_subdomain_decode`<br>`compute_entropy_analysis`<br>`compute_file_carving`<br>`compute_http_range_reassembly`<br>`compute_password_clues`<br>`compute_pe_analysis`<br>`compute_traffic_stats`<br>`compute_unified_extraction`<br>`evaluate_condition`<br>`inspect_tls_key_recovery`<br>`rule_engine_status`<br>`summarize_tls_keylog`<br>`webshell_analyze`<br>`webshell_saved_result`|
|查询读取与状态|41|`check_java`<br>`check_suricata`<br>`check_tshark`<br>`get_analysis_limits`<br>`get_capture_properties`<br>`get_capture_workload`<br>`get_condition_schema`<br>`get_file_size`<br>`get_packet_comment`<br>`get_packet_hex_dump`<br>`get_pcap_cache_usage`<br>`get_pcap_db_stats`<br>`get_pcap_display_filter`<br>`get_pcap_packet_overview`<br>`get_pcap_slice_result`<br>`list_capture_protocols`<br>`list_extension_dirs`<br>`list_extension_packs`<br>`list_packet_comments`<br>`list_protocol_fields`<br>`load_field_catalog`<br>`load_http_object_body`<br>`load_http_request_body`<br>`load_http_response_body`<br>`load_saved_pcap_modules`<br>`load_webshell_full_payload`<br>`locate_pcap_packet_view`<br>`query_extracted_files`<br>`query_pcap_display_filter`<br>`query_pcap_filter_page`<br>`query_pcap_packet_view`<br>`query_pcap_packets`<br>`query_pcap_streams`<br>`query_websocket_session_artifacts`<br>`read_websocket_artifact_chunk`<br>`read_websocket_file_hit_chunk`<br>`resolve_capture_names`<br>`resolve_pcap_cache_path`<br>`search_analysis_results`<br>`search_field_catalog`<br>`search_pcap_strings`|
|流跟踪与解码|13|`decode_as_add`<br>`decode_as_clear`<br>`decode_as_list`<br>`decode_as_remove`<br>`decode_as_supported_protocols`<br>`decode_field_series`<br>`decode_text`<br>`detect_encoding`<br>`follow_stream`<br>`follow_stream_by_index`<br>`follow_stream_bytes`<br>`follow_stream_decrypted`<br>`preview_http_decrypt_rule`|
|解密与爆破|14|`brute_force_behinder`<br>`brute_force_pfx`<br>`crack_shiro_rememberme`<br>`decrypt_cs_beacon_metadata`<br>`decrypt_domain_session`<br>`decrypt_nintendo_ldn`<br>`decrypt_shiro_rememberme`<br>`decrypt_smb3_with_credentials`<br>`decrypt_webshell_payload`<br>`generate_kerberos_keytab_file`<br>`match_cs_beacon_key`<br>`rdp_decrypt_with_key`<br>`recover_tls_session_keys`<br>`run_kerberos_decryption_preview`|
|导出与提取|46|`export_analysis_json`<br>`export_analysis_value`<br>`export_archive_bytes`<br>`export_archive_entry`<br>`export_archive_to_file`<br>`export_bluetooth_audio_stream`<br>`export_decrypted_http_body`<br>`export_field_rows_to_file`<br>`export_filtered_pcap`<br>`export_http_objects`<br>`export_http_range_resource`<br>`export_http_request_body`<br>`export_http_response_body`<br>`export_iocs`<br>`export_mail_item`<br>`export_mqtt_payload`<br>`export_pcap_certificates`<br>`export_pcap_packet_csv`<br>`export_pcap_packet_view_csv`<br>`export_repaired_pcap`<br>`export_reverse_shell_transcript`<br>`export_rtp_media`<br>`export_smb_file`<br>`export_smb_files`<br>`export_smb_op_payload`<br>`export_tcp_stream_bytes`<br>`export_tftp_file`<br>`export_tls_keylog`<br>`export_tls_recovery_bundle`<br>`export_udp_exfil_bytes`<br>`export_usb_apdu_script`<br>`export_usb_msc_file`<br>`export_usb_msc_stream`<br>`export_video_stream`<br>`export_webshell_binary`<br>`export_webshell_binary_full`<br>`export_webshell_full_payload`<br>`export_xor_masked_file`<br>`export_yinhu_artifact`<br>`extract_archive_entry`<br>`extract_base64_strings`<br>`extract_file_bytes`<br>`extract_http_for_ai`<br>`extract_imap_bytes`<br>`extract_kerberos_session_keys`<br>`extract_mms_files`|
|数据库游乐场|7|`mongodb_playground_run`<br>`mongodb_playground_tables`<br>`mysql_full_result_set`<br>`mysql_playground_run`<br>`mysql_playground_tables`<br>`postgresql_playground_run`<br>`postgresql_playground_tables`|
|配置与过滤|7|`set_analysis_limits`<br>`set_java_path`<br>`set_packet_comment`<br>`set_suricata_path`<br>`set_suricata_rules_path`<br>`set_tshark_path`<br>`start_pcap_display_filter`|
|流量重放|2|`replay_payloads`<br>`replay_streams_bulk`|
|其他|3|`archived_packet_comments`<br>`crypto_transform_text`<br>`decompile_java_class`|

---

## 复刻优先级建议

**P0 最小做题版**：PCAP 导入、TCP stream、HTTP/object 提取、DNS/FTP/ICMP/UDP、flags 检测、搜索/过滤/hex、SQLite 缓存、HTML/JSON 导出、Python 脚本接口。

**P1 CTF 强化版**：SQLi 深度分析、webshell 识别解密、file carving、XOR/entropy/编码识别、TLS keylog、SMB/邮件附件、YARA、MITRE/timeline。

**P2 取证平台版**：日志/EVTX 全模块、Windows 攻击链、Kerberos/SMB3/RDP、C2、工控/无线/USB/车载/医疗、SQL playground、MCP/AI、扩展生态。

**P3 严格 1:1**：全部 138 个 PCAP 模块、全部日志/EVTX 模块、全部 160 个 traffic operation、全部导出格式/缓存/权限/异步进度/GUI 联动/边界行为。

结论：做大多数 CTF 题，P0+P1 现实；严格 1:1 是大型商业取证平台级工程。
