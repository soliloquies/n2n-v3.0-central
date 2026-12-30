> 后续批准的变更：自 v3.0-central.3-dev.1 起，原「禁止 P2P」为默认策略；仅可信双端且服务器明确授权的固定 IPv4 直连是可选实验扩展。原中心化中继安全模型仍适用于默认配置及所有下挂网段。详见 [P2P 扩展](docs/central-p2p.md)。

# n2n-v3.0-central — Development Instruction

> 需求状态：FROZEN（2026-12-25）  
> 交付模式：三个主体阶段 + 持续维护。第 14 节定义对外交付节奏，第 13 节为内部实施顺序。

## 1. 项目定义

- Project / Flag：`n2n-v3.0-central`
- Upstream：https://github.com/ntop/n2n
- Fork Repository：https://github.com/soliloquies/n2n-v3.0-central
- Base Branch：`3.0-stable`
- Base Commit：`3d5a88f969450b10e575b942f02e419d5acd6173`
- Development Branch：`central`
- Initial Release：`v3.0-central.1`

### 开发原则

- 已完成 GitHub Fork 及 `central` 开发分支创建，无需重复 Fork。
- 基于 n2n 3.0-stable 原版源码定制，保留 C 语言及原版成熟实现，不从零重写。
- 所有开发工作在 `central` 分支进行。
- 保留 `dev` 和 `3.0-stable` 原有分支，不修改其源码。
- 不混用 n2n 3.1.1 或其他开发版本的源码，必要补丁须经过独立审查及回归测试。
- 遵循原项目开源许可，保留上游版权声明及完整提交历史。
- 所有源码、配置模板、测试、文档及 Workflow 上传至 GitHub。
- 所有正式编译及发布通过 GitHub Actions 完成。
- 优先复用原版网络处理、虚拟网卡、跨平台适配及构建体系。
- 在满足安全性和稳定性要求的前提下实施最小必要改造。

## 2. 命名及运行隔离

所有执行文件必须重新命名，避免与原版 n2n 冲突。

| 原版或对应功能 | 定制版 |
|---|---|
| edge | n2n-central-edge |
| supernode | n2n-central-supernode |
| 密钥生成工具 | n2n-central-keygen |
| 管理工具 | n2n-central-ctl |
| /etc/n2n/ | /etc/n2n-central/ |
| /run/n2n/ | /run/n2n-central/ |
| /var/log/n2n/ | /var/log/n2n-central/ |
| 虚拟网卡 | n2nc0（平台允许时） |
| 默认服务端端口 | 57654 TCP/UDP |
| 默认管理端口 | 57655，仅本地 |

Windows 执行文件使用对应的 `.exe` 后缀。

### Systemd Service

- `n2n-central-supernode.service`
- `n2n-central-edge.service`

### 隔离要求

- PID、Socket、日志、配置目录、安装路径及服务注册信息均须与原版隔离。
- 虚拟网卡、Windows 服务名称及驱动实例不得与原版运行实例冲突。
- 不覆盖原版执行文件、库文件、配置文件及服务。
- 安装、升级及卸载不得影响原版 n2n。
- 不得在卸载过程中删除其他应用正在使用的共享虚拟网卡驱动。
- 审查 CMake、Makefile、安装脚本及源码中的硬编码名称和端口。

所有执行文件通过 `--version` 显示：

```text
Project: n2n-v3.0-central
Version: v3.0-central.1
Architecture: linux-amd64
Git Commit: <commit>
Build Date: <UTC build date>
```

## 3. 核心架构

采用完全中心化的 Hub-Spoke 架构。

- Supernode 统一负责认证、授权、地址分配、会话管理及数据转发。
- 一个 Edge 对应一个独立密钥及一个固定虚拟 IP。
- 客户端仅输入密钥及服务端地址即可自动注册。
- IP、MAC、Community、Subnet 由服务端统一分配。
- 禁止 P2P，所有合法 VPN 流量必须经过 Supernode。
- 禁止向 Edge 下发用于直接建立 P2P 连接的其他 Edge 公网端点信息。
- 支持多个 Community，默认相互隔离。
- 支持 TCP、UDP 及 AUTO 传输模式。
- 支持 TCP 和 UDP Edge 之间互通。
- Supernode 必须能够解密、检查并重新加密转发的数据。
- 不引入数据库、WebUI、REST API 或额外守护进程。

逻辑架构：

```text
                 Central Supernode
                  TCP/UDP :57654
                         |
         Authentication / Authorization
         IP Assignment / Session Control
         Packet Inspection / Source Guard
                         |
             +-----------+-----------+
             |           |           |
           Edge A      Edge B      Edge C
             UDP         TCP        AUTO
         10.10.11.11 10.10.11.12 10.10.11.13
```

Central 网络与原版 n2n 网络不保持协议兼容性，不提供 Legacy Mode。

### 3.1 Supernode Endpoint & Virtual Interface Policy

- 以 IPv4 主机互通为核心，不提供透明二层桥接；MAC 为服务端授权的逻辑绑定，三层接口无需配置物理 MAC。
- Supernode 保持纯中心化认证、授权及用户空间数据转发节点。
- Supernode 本身不属于任何 Community 的虚拟 Endpoint。
- Supernode 不分配虚拟 IP，不创建 TUN/TAP/utun 接口。
- Supernode 不占用 Community 子网内的任何地址。
- Supernode 不依赖操作系统 IP Forwarding、Bridge 或 NAT 完成 Edge 间转发。
- 所有数据转发基于服务端授权表及已认证会话。
- Supernode 应尽可能支持非 root 权限运行。
- 支持在 Supernode 所在主机同时运行独立 Central Edge，作为可选 Local Endpoint。
- Local Edge 使用独立密钥、固定 IP 及标准认证流程，不具有额外权限。
- Local Edge 支持通过 127.0.0.1 连接本机 Supernode。
- 支持基于授权表及在线会话的用户空间 Proxy ARP。
- Proxy ARP 不得绕过 Community Isolation、Source Guard 或 Destination Validation。
- 支持 TAP 二层 Edge 与 TUN/utun 三层 Edge 的 IPv4 互通。
- 不强制保留 .1 地址作为网关，所有合法虚拟主机地址均由管理员分配。
- 默认不提供虚拟网关、互联网出口、NAT 或跨 Community 路由功能。

## 4. Supernode 配置

配置目录：

```text
/etc/n2n-central/
├── supernode.conf
├── edges.conf
└── server.key
```

### supernode.conf

```ini
listen=0.0.0.0
port=57654

edge-config=/etc/n2n-central/edges.conf
server-key-file=/etc/n2n-central/server.key

allow-tcp=true
allow-udp=true
allow-edge-to-edge=true
allow-ipv6=false

single-session=true
session-timeout=120

management-transport=local
# 以下仅在显式启用 TCP 管理接口时使用
# management-bind=127.0.0.1
# management-port=57655
log-level=info
```

### edges.conf

```ini
[community:PrivateVPN]
subnet=10.10.11.0/24

[edge:edge-001]
community=PrivateVPN
ip=10.10.11.11
key=<EDGE_KEY_001>
enabled=true

[edge:edge-002]
community=PrivateVPN
ip=10.10.11.12
key=<EDGE_KEY_002>
enabled=true

[edge:edge-003]
community=PrivateVPN
ip=10.10.11.13
key=<EDGE_KEY_003>
enabled=false
```

### 配置管理要求

- MAC 由服务端自动生成并保持稳定，允许管理员可选指定。
- 自动生成的 MAC 使用合法的本地管理单播地址。
- 检查 IP、MAC、密钥及 Edge ID 冲突。
- 检查 IP 是否属于对应 Community 的合法子网。
- 禁止分配网络地址、广播地址及其他非法地址。
- 不允许未经授权的 Edge 自动创建 Community。
- 支持配置热加载，无需重启 Supernode。
- 热加载采用完整解析、校验及原子替换机制。
- 非法配置不得覆盖当前有效配置。
- 删除、禁用 Edge 或修改其密钥、IP、MAC、Community 后，旧会话必须立即失效。
- 密钥文件及包含密钥的配置文件必须限制访问权限。
- 不在日志或 CLI 输出中显示完整密钥。

以上配置语法为目标设计，可根据实际源码结构合理调整，但必须保持简单、清晰及易于维护。

## 5. Edge 配置及自动注册

### edge.conf

```ini
server=vpn.example.com:57654
key=<EDGE_ENROLLMENT_KEY>
transport=auto
```

仅 `server` 和 `key` 为必填项。

支持：

```bash
n2n-central-edge --config /etc/n2n-central/edge.conf
```

### 自动注册流程

1. 解析 Supernode 地址。
2. 根据指定传输模式建立连接。
3. 验证 Supernode 身份。
4. 使用独立 Edge 密钥进行认证。
5. 建立独立加密会话。
6. 获取授权 IP、MAC、Subnet、Community。
7. 创建并配置虚拟网卡。
8. 建立数据通道。
9. 执行 Keepalive、链路质量检测及断线检测。
10. 在连接异常时自动重连或切换传输模式。

### 客户端限制

- 默认不修改系统默认路由和 DNS。
- 仅添加 VPN 正常通信所需的路由。
- 客户端不得自行决定虚拟 IP、MAC、Subnet 或 Community。
- 不保留能够绕过服务端地址分配的原版启动参数。
- 即使客户端修改源码或手动修改虚拟网卡地址，Supernode 也必须拒绝非法流量。
- 认证失败时不得建立有效数据通道。
- 传输模式切换时尽可能保持虚拟网卡、IP 及路由不变。
- 支持前台运行及平台适用的后台服务运行方式。
- 支持服务端重启、网络切换及系统休眠恢复后的自动重连。

## 6. 密钥及安全机制

通过服务端工具生成独立 Edge 密钥：

```bash
n2n-central-keygen
```

### 密钥要求

- Edge 密钥至少具有 256-bit 随机熵。
- 使用操作系统或成熟密码学库提供的 CSPRNG。
- Enrollment Key 应包含或关联服务端身份验证信息。
- 支持服务端身份验证及客户端身份验证。
- 支持独立会话密钥、认证加密及防重放。
- 禁止明文传输密钥。
- 禁止在日志、错误输出及管理接口中泄露密钥。
- 禁止使用 Community 共享数据加密密钥。
- 一个 Edge 密钥仅允许一个有效数据会话。
- 支持密钥轮换、吊销及强制下线。
- 原版 n2n Edge 不允许接入 Central 网络。

### 密码学实现

- 使用成熟密码学库及标准安全协议，禁止自行设计加密算法。
- 优先评估 TLS 1.3 用于 TCP，DTLS 1.3 或具备等效安全属性的成熟协议用于 UDP。
- 在正式实施前验证密码学库的协议支持、许可证及六种目标架构的构建兼容性。
- 不假设 n2n 3.0 默认加密机制满足 Central 安全要求。
- 安全依赖缺失时必须构建失败，不允许自动降级为不安全模式。
- 禁止使用未经认证的加密数据通道。
- 禁止在认证完成前处理或转发业务数据。
- 禁止使用存在重放风险的 0-RTT 业务数据。

### 安全数据平面

Supernode 必须检查实际解密后的数据包，而非仅检查注册信息或客户端声明的报文头。

必须实现：

- Source IP Guard
- Source MAC Guard
- ARP Spoofing Protection
- Session Validation
- Community Isolation
- Destination Validation
- Replay Protection

数据转发流程：

```text
Receive Packet
      |
Validate Session
      |
Authenticated Decryption
      |
Validate Packet Structure
      |
Validate Source IP / MAC / ARP
      |
Validate Community / Destination
      |
Encrypt For Destination Session
      |
Forward Packet
```

### 数据平面限制

- IPv4 源地址必须与当前会话绑定的授权 IP 一致。
- Ethernet 源 MAC 必须与当前会话绑定的授权 MAC 一致。
- ARP Sender IP、Sender MAC 必须与授权信息一致。
- 不允许 Edge 冒用其他 Edge 的 IP 或 MAC。
- 不允许 Edge 修改服务端维护的地址绑定关系。
- 不允许通过伪造 Community、Session ID 或目的地址绕过隔离。
- 默认禁止 IPv6、非法 EtherType、未授权广播及组播。
- 拒绝未经支持的 VLAN 封装及其他可能绕过源地址检查的封装。
- 保留必要且经过校验的 ARP 通信。
- 对异常长度、畸形报文及未知协议执行安全丢弃。
- `allow-edge-to-edge=false` 时，禁止 Edge 之间的数据转发。

### 会话安全

- 每次重新认证建立新的会话密钥。
- 会话与 Edge ID、授权 IP、MAC、Community 绑定。
- 重复密钥登录默认拒绝新的独立会话。
- 合法重连及传输迁移必须通过安全验证。
- 会话迁移时原子替换旧会话，禁止两个数据会话同时有效。
- 服务端重启后不得接受旧会话的历史加密报文。
- 对未认证连接、握手请求及异常报文实施基本资源限制，避免资源耗尽。

## 7. Transport Mode

支持三种传输模式：

| Mode | Description |
|---|---|
| auto | 自动选择 TCP/UDP，默认 |
| tcp | 强制 TCP Relay |
| udp | 强制 UDP Relay |

### AUTO 模式

必须考虑 ISP 对 UDP 的 QoS、限速、随机丢包及持续性丢包。

- 优先尝试 UDP。
- 根据实际 RTT、丢包率及连接稳定性判断传输质量。
- UDP 不可用时自动切换 TCP。
- UDP 持续严重丢包时自动切换 TCP。
- 不因单次丢包或短时间 RTT 波动频繁切换。
- 支持迟滞、冷却时间及连续采样。
- TCP 稳定运行期间允许低频探测 UDP 恢复情况。
- UDP 恢复稳定后允许自动切换回 UDP。
- 切换传输时保持原有虚拟 IP。
- 会话迁移必须经过安全验证。
- 不允许 AUTO 模式降级至未加密或未认证传输。

### 建议初始参数

以下为初始实现参考值，最终参数通过实际网络测试确定。

| 参数 | 建议初始值 |
|---|---|
| UDP 初始连接超时 | 5 秒 |
| Keepalive Interval | 10 秒 |
| 连续失联判定 | 3 次 |
| 丢包统计窗口 | 30 秒 |
| 严重丢包阈值 | 20% |
| Transport Cooldown | 120 秒 |
| UDP 恢复探测间隔 | 60 秒 |
| UDP 恢复丢包阈值 | 5% |
| UDP 恢复稳定观察 | 60 秒 |
| 重连退避 | 1–30 秒 |

UDP 丢包率应基于实际可测量的序列号或探测结果计算，不得使用单纯 RTT 推断丢包率。

### TCP 要求

- TCP_NODELAY。
- TCP Keepalive。
- 自动重连。
- 非阻塞 I/O。
- 正确处理 TCP 粘包、拆包及部分读写。
- 有界发送队列。
- 合法报文长度限制。
- 慢速客户端不得阻塞其他 Edge。
- 队列拥塞时执行明确的丢包或断开策略。
- 记录必要的队列拥塞及传输异常统计。

### UDP 要求

- 正确处理 NAT 环境及 NAT 映射变化。
- 支持 Keepalive。
- 支持安全的远端地址变化处理。
- 防止历史报文重放。
- 合理设置 MTU，考虑加密及封装开销。
- 避免依赖 IP 分片完成正常通信。

### 混合接入

Supernode 必须同时监听 TCP 和 UDP，并支持：

```text
UDP Edge <-> Supernode <-> UDP Edge
TCP Edge <-> Supernode <-> TCP Edge
UDP Edge <-> Supernode <-> TCP Edge
```

不同传输模式不得影响 Community 隔离、地址分配及安全检查。

## 8. CLI 管理

提供轻量级本地管理工具：

```bash
n2n-central-ctl status
n2n-central-ctl list
n2n-central-ctl show edge-001
n2n-central-ctl disconnect edge-001
n2n-central-ctl reload
n2n-central-ctl statistics
```

### status

显示：

- Supernode 运行状态。
- 软件版本。
- Uptime。
- Community 数量。
- 已配置 Edge 数量。
- 在线 Edge 数量。
- TCP/UDP 在线会话数量。
- 当前配置加载状态。

### list / show

显示：

- Edge ID。
- Community。
- 在线状态。
- 授权 IP。
- 授权 MAC。
- 远端地址。
- 当前传输模式。
- 连接时间。
- 最后活动时间。
- RTT。
- 可测量的丢包率。
- RX/TX 流量。
- 违规丢包统计。

无法测量的指标显示 N/A，不得伪造数据。

### disconnect

- 立即终止指定 Edge 的有效会话。
- 清除对应的转发状态及待发送队列。
- disconnect 仅用于强制下线，不等同于永久吊销。
- 永久禁止接入通过禁用 Edge、删除配置或轮换密钥实现。

### reload

- 重新加载配置文件。
- 完整校验新配置。
- 校验失败时保留旧配置。
- 对发生授权变化的 Edge 立即吊销旧会话。
- 不影响配置未变化的合法会话。

### statistics

至少包含：

- RX/TX Packets。
- RX/TX Bytes。
- Authentication Failures。
- Invalid Sessions。
- Replay Drops。
- Source IP Violations。
- Source MAC Violations。
- ARP Violations。
- Community Isolation Drops。
- Invalid Destination Drops。
- Queue Drops。
- Transport Switches。

### 管理接口安全

- 默认仅允许本地访问。
- Linux/macOS 优先使用带权限控制的 Unix Domain Socket。
- Windows 优先使用具有 ACL 权限控制的 Named Pipe。
- 如使用本地 TCP 管理接口，必须额外进行身份及权限验证。
- 禁止未授权用户执行 reload、disconnect 等管理操作。
- 不提供远程管理 API、WebUI 或额外管理服务。

## 9. 多平台支持

GitHub Actions 必须包含以下构建矩阵：

| Platform | Architecture |
|---|---|
| Linux | AMD64 / x86_64 |
| Linux | i686 / x86 |
| Linux | ARM64 / AArch64 |
| Linux | ARMv7 / ARMHF |
| macOS | Apple Silicon ARM64 |
| Windows 10/11 | x64 |

每个平台均须构建：

```text
n2n-central-edge
n2n-central-supernode
n2n-central-keygen
n2n-central-ctl
```

### Linux

- 优先兼容 Debian 11/12/13 及 Ubuntu LTS。
- 兼容相应架构的 TUN/TAP 实现。
- 优先复用原版 Linux 虚拟网卡代码。
- 提供 systemd Service。
- 提供独立安装、升级及卸载脚本。
- 控制 glibc 及其他运行库依赖，避免在新系统编译后无法运行于 Debian 11。
- 验证 AMD64、i686、ARM64 及 ARMv7 的密码学库兼容性。

### macOS

- 原生支持 Apple Silicon ARM64。
- 优先验证原版 TAP 方案的实际可用性。
- 如果原版 TAP 不可用，采用原生 utun 三层适配方案。
- 在必要的适配层实现与 Linux/Windows Edge 的 IPv4 互通。
- 对 utun 会话仍须实施源 IP 防伪及 Community 隔离。
- 如需合成 Ethernet/ARP 信息，必须由可信适配层处理，不信任客户端自行声明的绑定关系。
- 不得要求用户关闭 SIP 或降低 macOS 系统安全策略。
- 不得依赖未经验证的第三方内核扩展。
- 明确记录签名、公证、系统权限及安装要求。

### Windows

- 支持 Windows 10/11 x64。
- 优先复用兼容的原版 Windows 虚拟网卡适配实现。
- 如采用 Wintun 等三层驱动，须完成相应协议适配。
- 使用合法签名的虚拟网卡驱动。
- 不要求关闭驱动签名验证。
- 提供驱动安装说明及必要的合法可分发组件。
- 支持独立虚拟网卡实例。
- 支持前台运行及 Windows Service。
- 安装及卸载不得影响原版 n2n。

### 兼容性原则

必须明确区分：

- 编译通过。
- 程序启动通过。
- 虚拟网卡创建通过。
- 实际网络互通通过。
- 安全测试通过。
- 尚未验证。

不得将交叉编译成功等同于平台实际运行兼容。

## 10. GitHub Workflow

基于 `3.0-stable` 原有 CMake、Makefile 及测试体系进行改造。

保留有价值的上游回归测试，并建立以下 Central Workflow：

```text
.github/workflows/
├── build.yml
├── test.yml
└── release.yml
```

### build.yml

- 六种目标架构的编译矩阵。
- Push / PR 自动构建。
- 支持 Manual Dispatch。
- 验证四个执行文件均成功生成。
- 验证执行文件名称、版本及架构。
- 上传构建测试产物。
- 记录编译器、依赖库及构建环境版本。

### test.yml

执行：

- 原版可复用的回归测试。
- Central 配置解析测试。
- 认证及会话测试。
- 安全数据平面测试。
- TCP/UDP/AUTO 功能测试。
- Community 隔离测试。
- 配置热加载及吊销测试。
- 异常报文及边界条件测试。
- 资源限制测试。
- Linux 网络命名空间集成测试。
- 可用平台的实际运行测试。
- AddressSanitizer、UndefinedBehaviorSanitizer 等适用的内存安全检查。

使用 Linux `tc netem`、网络命名空间及防火墙规则模拟：

- UDP 完全阻断。
- UDP 随机丢包。
- UDP 持续严重丢包。
- 网络延迟。
- 网络抖动。
- 网络中断及恢复。
- TCP 拥塞。
- 服务端重启。

### release.yml

- 通过 `v3.0-central.*` 版本 Tag 触发。
- 校验发布 Tag 所对应的 Commit 来自 `central` 分支。
- 正式 Release 仅使用 GitHub Actions 生成的产物。
- 所有必需构建及安全测试通过后才允许发布。
- 未满足强制验收要求时禁止正式发布。
- 自动生成六种平台发布包。
- 自动生成 SHA256SUMS。
- 自动生成或读取当前版本 Release Notes。
- 记录 Git Commit、构建日期及依赖版本。

### Workflow 安全

- 使用最小必要 GitHub Token 权限。
- 关键第三方 Actions 固定至可信版本或 Commit SHA。
- 不上传真实密钥及生产配置。
- 不将敏感信息写入 Workflow 日志。
- 测试密钥在测试环境临时生成。
- 不通过跳过测试或忽略构建错误的方式完成正式发布。
- 所有开发成果同步至 GitHub。

## 11. Release 规范

### 初始正式版本

```text
v3.0-central.1
```

### 发布文件

```text
n2n-v3.0-central.1-linux-amd64.tar.gz
n2n-v3.0-central.1-linux-i686.tar.gz
n2n-v3.0-central.1-linux-arm64.tar.gz
n2n-v3.0-central.1-linux-armv7.tar.gz
n2n-v3.0-central.1-macos-arm64.tar.gz
n2n-v3.0-central.1-windows-x64.zip
SHA256SUMS
```

### Linux 发布包结构

```text
n2n-v3.0-central.1-linux-amd64/
├── bin/
│   ├── n2n-central-edge
│   ├── n2n-central-supernode
│   ├── n2n-central-keygen
│   └── n2n-central-ctl
├── config/
│   ├── supernode.conf.example
│   ├── edges.conf.example
│   └── edge.conf.example
├── systemd/
│   ├── n2n-central-supernode.service
│   └── n2n-central-edge.service
├── scripts/
│   ├── install.sh
│   ├── upgrade.sh
│   └── uninstall.sh
├── README.md
├── INSTALL.md
├── VERSION
├── CHANGELOG.md
└── LICENSE
```

macOS 和 Windows 根据平台特性调整安装脚本、驱动及服务文件。

### 安装升级要求

- 安装过程不得覆盖原版 n2n。
- 升级默认保留现有配置及密钥。
- 升级前备份必要文件。
- 提供版本验证及基本运行检查。
- 卸载默认保留用户配置及密钥。
- 仅在明确指定清理选项时删除 Central 配置。
- 提供可执行的回滚说明。

### Release Notes

- 仅记录当前版本新增功能、修复及已知问题。
- 完整历史维护至 `CHANGELOG.md`。
- 明确列出各平台实际测试状态。
- 不得隐瞒未验证的运行兼容性。
- 不得将实验性功能标记为稳定功能。

## 12. 必须通过的验收测试

### A. 自动注册及地址分配

- [ ] Server + Key 自动注册。
- [ ] 服务端强制分配固定 IP。
- [ ] 服务端强制分配 MAC。
- [ ] 客户端无需配置 Community 和 Subnet。
- [ ] 同一 Edge 重连后保持原有 IP。
- [ ] 非法配置及地址冲突被拒绝。
- [ ] 默认不修改系统默认路由和 DNS。

### B. 认证及会话安全

- [ ] 错误密钥拒绝接入。
- [ ] 伪造 Supernode 拒绝接入。
- [ ] 未认证数据拒绝转发。
- [ ] 重放攻击防护。
- [ ] 重复密钥登录限制。
- [ ] 密钥轮换后旧密钥失效。
- [ ] 配置热加载及实时吊销。
- [ ] 原版 Edge 拒绝接入。
- [ ] 服务端重启后旧会话报文失效。

### C. 数据平面安全

- [ ] IP 冒用防护。
- [ ] MAC 冒用防护。
- [ ] ARP 冒用防护。
- [ ] 客户端修改虚拟网卡 IP 后非法流量被拒绝。
- [ ] Community 隔离。
- [ ] 禁止 P2P。
- [ ] Supernode 无虚拟 IP、无虚拟网卡且不依赖内核转发。
- [ ] Local Edge 通过本机地址正常接入且无额外权限。
- [ ] Proxy ARP 仅响应同 Community 内合法在线目标。
- [ ] TAP 与 TUN/utun IPv4 互通。
- [ ] 非法目的地址拒绝转发。
- [ ] 默认禁止 IPv6。
- [ ] 非法 EtherType 拒绝转发。
- [ ] 未授权广播及组播拒绝转发。
- [ ] 畸形报文及异常长度处理。
- [ ] 禁止 Edge 之间通信的配置有效。

### D. Transport

- [ ] TCP 模式正常通信。
- [ ] UDP 模式正常通信。
- [ ] TCP/UDP 混合模式互通。
- [ ] AUTO 模式优先尝试 UDP。
- [ ] UDP 完全阻断时自动切换 TCP。
- [ ] UDP 持续严重丢包时自动切换 TCP。
- [ ] UDP 恢复稳定后能够切换回 UDP。
- [ ] 传输切换保持原有 IP。
- [ ] 传输切换不产生两个同时有效的数据会话。
- [ ] 短时间网络波动不会导致频繁切换。
- [ ] 断线及服务端重启后自动恢复。
- [ ] 慢速 TCP 客户端不会阻塞其他 Edge。
- [ ] 有界队列及资源限制有效。

### E. 管理及配置

- [ ] CLI status 正常。
- [ ] CLI list / show 正常。
- [ ] CLI disconnect 正常。
- [ ] CLI reload 正常。
- [ ] CLI statistics 正常。
- [ ] 非法热加载配置不会覆盖当前配置。
- [ ] 禁用或删除 Edge 后立即失效。
- [ ] 修改地址后旧会话立即失效。
- [ ] 未授权本地用户无法执行管理操作。
- [ ] 日志及管理输出不泄露密钥。

### F. 平台及运行隔离

- [ ] Linux AMD64 编译通过。
- [ ] Linux i686 编译通过。
- [ ] Linux ARM64 编译通过。
- [ ] Linux ARMv7 编译通过。
- [ ] macOS ARM64 编译通过。
- [ ] Windows x64 编译通过。
- [ ] Linux 实际网络互通。
- [ ] macOS 实际网络互通。
- [ ] Windows 实际网络互通。
- [ ] 跨平台 Edge 之间 IPv4 互通。
- [ ] 与原版 n2n 同时安装。
- [ ] 与原版 n2n 同时运行。
- [ ] Central 独立升级。
- [ ] Central 独立卸载。
- [ ] 全部执行文件版本信息正确。
- [ ] Release 文件 SHA256 校验通过。

### 验收报告要求

每项测试必须记录：

- 测试项目。
- 测试平台及架构。
- 测试 Commit。
- 测试方法。
- 预期结果。
- 实际结果。
- PASS / FAIL / NOT TESTED。
- 相关 Workflow Run 或测试日志。

未实际完成的运行测试必须明确标记，不得虚报兼容性。

## 13. 内部工程实施顺序

以下五个 Phase 为内部工作包，不要求独立交付或人工确认；对外交付以第 14 节为准。

### Phase 1 — Source Review & Runtime Isolation

- 核实已完成的 Fork 及 `central` 分支。
- 固定 `3.0-stable` 基线 Commit。
- 完整审查 n2n 3.0 源码。
- 审查 Edge、Supernode、认证、报文格式、数据转发及虚拟网卡实现。
- 审查原有 TCP/UDP 支持及管理接口。
- 审查 CMake、Makefile、安装脚本及现有 Workflow。
- 建立上游源码审查报告。
- 完成执行文件重命名。
- 完成配置、日志、PID、Socket、服务及端口隔离。
- 完成基础构建及原版回归测试。

阶段目标：建立能够与原版 n2n 共存的独立项目基础。

### Phase 2 — Central Authentication & Secure Data Plane

- 实现 Supernode 配置解析。
- 实现 Community 及 Edge 静态授权表。
- 实现独立密钥生成及 Enrollment Key。
- 实现双向认证。
- 实现独立加密会话。
- 实现服务端固定 IP/MAC 分配。
- 实现 Edge 自动注册。
- 实现服务端解密后的数据包检查。
- 实现 Source IP/MAC Guard。
- 实现 ARP Spoofing Protection。
- 实现 Community Isolation。
- 禁用原版 P2P、Federation 及未经授权的转发路径。
- 实现配置热加载及实时吊销。
- 完成核心安全测试。

阶段目标：实现不可由客户端绕过的中心化授权及地址绑定。

### Phase 3 — Transport & Management

- 实现安全 TCP Relay。
- 实现安全 UDP Relay。
- 实现 TCP/UDP 混合接入。
- 实现 AUTO 传输模式。
- 实现 RTT、丢包及链路质量检测。
- 实现安全会话迁移。
- 实现自动重连、Keepalive 及冷却机制。
- 实现有界队列及资源限制。
- 实现本地 CLI 管理。
- 完成网络异常模拟测试。

阶段目标：在 UDP 受 ISP QoS 影响的网络环境中维持稳定通信。

### Phase 4 — Cross-platform & GitHub Actions

- 完成 Linux AMD64 适配。
- 完成 Linux i686 适配。
- 完成 Linux ARM64 适配。
- 完成 Linux ARMv7 适配。
- 完成 macOS Apple Silicon ARM64 适配。
- 完成 Windows 10/11 x64 适配。
- 完成虚拟网卡及驱动兼容性处理。
- 完成跨平台管理接口适配。
- 完成 GitHub Actions 构建矩阵。
- 完成安装、升级、卸载及服务注册。
- 完成自动打包及版本管理。

阶段目标：六种目标架构均可通过 GitHub Actions 生成完整构建产物。

### Phase 5 — Security Review & Release

- 执行全部验收测试。
- 审查认证及密码学实现。
- 审查报文解析及内存安全。
- 审查全部转发路径是否存在授权绕过。
- 执行异常网络及长期稳定性测试。
- 执行原版 n2n 共存测试。
- 执行跨平台实际运行测试。
- 修复测试发现的问题。
- 完善部署及操作文档。
- 生成最终测试报告。
- 在满足正式发布门槛后创建版本 Tag。
- 通过 GitHub Actions 发布 `v3.0-central.1`。

阶段目标：交付具备完整源码、构建体系、安全验证及部署能力的正式版本。

### GitHub 项目文档

至少维护：

```text
README.md
DEVELOPMENT.md
DEVELOPMENT_STATUS.md
ARCHITECTURE.md
SECURITY.md
INSTALL.md
CHANGELOG.md
LICENSE

docs/
├── configuration.md
├── deployment.md
├── transport.md
├── management-cli.md
├── platform-compatibility.md
├── upstream-review.md
└── test-report.md
```

### 开发纪律

- 每个阶段完成后提交代码及测试结果。
- 所有开发提交进入 `central` 分支。
- 不修改 `dev` 和 `3.0-stable` 原有分支。
- 不删除上游版权及许可证。
- 不引入与核心目标无关的功能。
- 不通过关闭安全检查解决兼容性问题。
- 不通过跳过测试完成正式发布。
- 不虚报功能完成状态。
- 不虚报构建或运行测试结果。
- 未完成的功能必须明确记录。
- 重要架构调整必须记录原因及影响。

### 明确不开发的功能

- GUI
- WebUI
- Database
- REST API
- RADIUS
- LDAP
- Federation
- P2P
- 多 Supernode 集群
- 复杂 QoS 管理
- 互联网出口代理
- 自动修改系统默认路由
- 与原版 n2n Edge 的协议兼容模式

### 最终交付

- 完整 GitHub 源码。
- 完整 Git 提交历史。
- GitHub Actions Workflow。
- 六种目标架构 Release。
- 独立配置模板。
- 安装、升级及卸载工具。
- Systemd Service。
- Windows/macOS 部署说明。
- 架构及安全设计文档。
- 功能、安全及兼容性测试报告。
- SHA256SUMS。
- 完整 CHANGELOG。

---

**核心目标：**

**One Supernode + One Edge Key + One Assigned IP + Automatic Registration + Automatic Transport Selection.**

**设计优先级：**

1. Security & Centralized Control
2. Network Stability
3. Deployment Simplicity
4. Cross-platform Compatibility
5. Performance
6. Maintainability





## 14. 三阶段开发执行与持续维护（Consolidated Development Execution Plan）

本节定义最终交付节奏。第 13 节五个 Phase 作为内部实施工作包，不再分别要求人工交付。三个 Stage 不等于三次模型请求；每个 Stage 可包含多次提交、构建、测试与修复。不得为压缩阶段而降低任何安全或验收要求。

### Stage 1 — Initial Implementation & Build

目标版本：`v3.0-central.1-beta.1`

- 完成源码审查、技术选型及运行隔离；第一轮即建立六架构基础 CI，验证密码学依赖与平台适配可行性。
- 完成第 1–13 节规定的全部核心功能，包括四个执行文件、认证、固定地址、纯 Supernode、Local Edge、Proxy ARP、安全数据平面、TCP/UDP/AUTO、CLI 及热加载。
- 完成六种目标架构构建、安装升级卸载、系统服务、配置模板及部署文档。
- 完成自动化功能、安全及异常网络测试；修复阻塞问题后生成完整 Beta 测试包。
- 交付六种架构 GitHub Actions Artifacts、SHA256SUMS、测试报告及人工测试说明。
- 人工验收：安装、Server + Key 注册、固定地址、互通、防冒用、TCP/UDP/AUTO、Local Edge、CLI、配置热加载及平台兼容性。
- 收集用户实际功能状态、复现步骤、平台版本及脱敏日志，作为 Stage 2 输入。

阶段门槛：核心功能完整，必需自动化测试通过；实际未验证的平台明确标记 NOT TESTED。存在安全阻塞时不得交付用于生产环境。

### Stage 2 — Functional Fixes & Stability Build

目标版本：`v3.0-central.1-rc.1`

- 根据 Stage 1 人工反馈集中修复功能、平台兼容性及安全问题。
- 完善虚拟网卡、路由、MTU、异常网络处理、断线重连、NAT 变化、休眠及服务端重启恢复。
- 完善日志、CLI 统计、系统服务及安装升级卸载能力。
- 执行完整自动化回归及安全测试，重新构建全部六种目标架构。
- 交付 RC 测试包及更新后的验收报告，进入真实网络环境长期测试。
- 建议连续运行 7–14 天；实际测试周期根据反馈决定，不以时间经过代替测试结果。

长期测试重点：

- Supernode 连续运行无异常退出，CPU、内存、文件描述符及队列无持续异常增长。
- Edge 长期在线，重连、服务端重启及休眠恢复后固定 IP 保持一致。
- ISP UDP 丢包环境下正确切换 TCP，UDP 恢复后稳定切回，无频繁振荡。
- Linux、macOS、Windows 跨平台互通，Local Edge 正常接入。
- 地址防冒用、Community 隔离、密钥轮换、实时吊销及配置热加载持续有效。
- 与原版 n2n 共存，系统服务、日志及安装升级卸载正常。

阶段门槛：首次人工测试发现的阻塞问题已解决，回归测试通过，具备长期测试条件。未完成的实际测试必须记录。

### Stage 3 — Optimization & Production Release

目标版本：`v3.0-central.1`

- 根据长期运行反馈修复 Bug，优先解决安全及稳定性问题。
- 优化 CPU、内存、数据复制、Network I/O、缓冲区、队列、MTU、吞吐及延迟；以实际测量验证优化效果。
- 优化 AUTO 传输切换、会话管理、异常恢复及资源限制。
- 优化 systemd、Windows Service、macOS utun、路由清理、休眠恢复、日志轮转及最小权限。
- 完成最终安全审查、内存安全检查、全部强制验收及跨平台实际运行验证。
- 完善部署、配置、操作、回滚及测试文档。
- 交付最终候选构建进行回归确认；满足全部正式发布门槛并获得发布确认后，创建 Tag，通过 GitHub Actions 发布正式版本。

阶段门槛：第 12 节所有强制验收项目通过，无未解决的发布阻塞问题。未通过时继续修复及测试，不强制发布。

### Continuous Maintenance

- 持续运行、收集问题、修复 Bug、安全漏洞及稳定性缺陷。
- 通过 `v3.0-central.2`、`v3.0-central.3` 等增量版本交付。
- 每次修复执行相关回归测试；正式版本仍须满足发布门槛。
- 不随意增加超出冻结需求的功能，不进行无必要的架构重构。

### Execution Rules

- 主体开发及常规修复可采用 GPT-6.2 Sol Medium；复杂密码学设计、会话迁移及最终安全审查可提高推理等级。模型配置不构成完成次数或安全质量保证。
- 每个 Stage 允许多次代码提交、构建、测试及修复，不要求每个内部步骤均由用户确认。
- 所有开发成果持续同步至 `central` 分支，不修改 `dev` 和 `3.0-stable`。
- 维护 `DEVELOPMENT_STATUS.md`，记录当前阶段、基线与当前 Commit、已完成功能、待解决问题、测试状态、Workflow Run、下一步任务及阻塞事项。
- 后续会话优先读取状态文档、相关源码及测试结果，避免无必要的完整项目重复分析。
- Beta/RC 默认通过 GitHub Actions Artifacts 交付，不必创建公开 Release；正式 Release 仅使用通过发布门槛的 GitHub Actions 产物。
- 遇到架构性阻塞、安全风险、平台权限或必须由用户完成的实际测试时，明确报告，不虚报完成状态。
- 冻结后仅允许为满足现有需求而实施的技术调整、Bug 修复、安全修复及优化；新增功能或改变核心架构须经用户确认。
- 需求冻结不代表实现完成。当前已完成 Fork 及 central 分支准备；源码全面审查、功能实现、构建及验收仍待执行。
