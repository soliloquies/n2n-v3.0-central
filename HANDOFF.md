# n2n-central 项目交接（Handoff）

更新日期：2026-12-31（Asia/Shanghai）
状态：**现网观察 / 开发冻结；已纳入 P2P 现场验证与 Multi-WAN NAT Traversal 候选需求，不代表已实现或授权启动开发。**

## 1. 当前基线与 References

- Repository: [soliloquies/n2n-v3.0-central](https://github.com/soliloquies/n2n-v3.0-central)
- 主线：`main`；`central` 为开发分支。不得未经验证合并上游 `dev`。
- 当前测试基线：[`v3.0-central.3-dev.1` 源码](https://github.com/soliloquies/n2n-v3.0-central/tree/40b64ae5b39ad7b1a0d0bf3905a01dcdbc729977)。仍为开发测试版，不是生产稳定版。此前的 [v3.0-central.1-dev.12](https://github.com/soliloquies/n2n-v3.0-central/releases/tag/v3.0-central.1-dev.12) 为历史长期测试基线。
- **设计讨论**：2026-12-31 P2P、稳定性复核及后续需求（内部讨论，不公开会话链接）。
- 现有规范：[Development status](DEVELOPMENT_STATUS.md)、[Stage 2.2](docs/central-dev2.2.md)、[Optional P2P](docs/central-p2p.md)、[Wire protocol](docs/central-wire.md)、[README](README.md)、[安装手册](INSTALL.md)。

公开仓库不得包含真实节点标识、网络拓扑、IP/Endpoint、注册凭据、私钥、现场原始日志或未脱敏数据。现场详细数据仅留在授权的原始会话与私有采集文件中。

## 2. 观察阶段与已确认边界（Stage 0）

- 现网测试已经验证：旧/新 Edge 在 Relay 模式下基本通信、Overlay IPv4、指定业务主机 /32 路由及双向 ACL 数据转发能够工作。
- ACL 为无状态访问控制：一个 Community 存在 ACL 时，未命中默认拒绝；Overlay 控制/管理访问与业务子网访问须显式授权，不能为方便测试而绕开认证、地址归属、MAC 或 Community 隔离。
- `online` 和 `health` 是控制面观察，不证明实际端到端可达；路由 `ACTIVE` 仅表示所属 Edge 在线。
- P2P 可在可信、全局 / Community / 双方 Edge 均授权及双向 ACL 允许时尝试；默认 Relay-only。不增加 Base Community，不给 Supernode 增加虚拟 IP。当前实现仅加速符合条件的 Overlay IPv4，ARP、路由子网流量等继续 Relay。
- `DIRECT_READY` 是双向探测报告，而非实际吞吐指标；`RELAY_FALLBACK` 不等同 VPN 故障。现网仍需验证 Direct 的长期稳定性、同机 Edge 回环 Endpoint 与 NAT 场景、UDP 黑洞和恢复。
- 2026-12-31 P2P 现场验证（脱敏摘要）：至少一对获准 Edge 成功注册、互发加密探测、上报 DIRECT_READY，并观察到与测试 ICMP 帧封装长度匹配的双向直连 UDP 数据；另一对双向发送探测但未观察到接收，仍通过 Relay 通信。Loopback Endpoint 被错误通告给远端且远端实际向自身回环地址探测，确认存在设计缺陷。直连端出现少量测试 ICMP 序号缺失；样本不足，不能推算长期丢包率或确认具体丢包原因。多出口/策略路由与 NAT 映射或过滤差异是候选原因，尚无出口侧证据确认具体 NAT 类型。现有代码要求 Rendezvous 源 IP 与控制连接源 IP 一致、接收报文源 IP/port 与授权 Endpoint 完全匹配，且每对仅有一个远端候选。
- 现场曾观察到个别 Edge 离线、集中重连及传输切换；压力测试出现数据队列丢包，控制队列未见丢包。升级、重启、ACL/P2P 调试会改变计数器和会话，不能视为平稳运行期自然故障。
- 至少连续观察约 72 小时，尽可能不重启、不 reload、不改策略；若发生必要维护，标记时间及范围。按进程生命周期分段对比增量，不能跨重启直接减累计值。
- 保留旧版日志；采集状态、会话、版本、在线数、TCP/UDP、P2P 路径、路由、ACL 命中、队列、超时、认证异常与系统资源。区分计划停机、管理操作、网络故障、未观测时间和独立 ICMP/吞吐测试。缺失 RTT/Loss 及版本数据应显示 N/A / UNKNOWN。
- 已有独立采集器基线：[stage collector v1.0.1](scripts/n2n-central-stage-collect.py)，[使用说明与局限](docs/stage-collector.md)。公开版本移除现场专用节点别名；导出仍需人工隐私复核。现有采集器读取历史 monitor 快照，不负责连续采样；新版 P2P、ACL/路由和历史进程边界仍需补齐。
- 后续优先升级独立脱敏采集器，纳入所有 Edge、路径变化、ACL/路由状态及版本/重启分段；采集器不得影响 Supernode 数据平面。原始日志、密钥、配置及敏感真实标识不提交公开仓库。
- 先完成观察复核，再由维护者决定是否启动 Stage 1；本 Handoff 不授权自动启动代码、发布或远程升级。

## 3. Stage 1 — Reliability & 精准配置生效（P0）

目标候选版本：`v3.0-central.3-dev.2`，版本号在立项后确认。

### 稳定性

- 根据现场证据改进 TCP/UDP AUTO 恢复、退避及防抖，避免频繁来回切换；不未经验证盲改心跳、超时、缓冲区。
- 处理同机 Edge 以 loopback 注册的 Endpoint 场景，禁止把不可达回环地址当作远端可达地址，保持保守 Relay 回退；验证不同 underlay、NAT、UDP 黑洞、恢复及加密探测。
- 分离协议故障、网络故障、管理重连和计划停机；补齐直连/中继实际数据计数（按 Edge 本地双向分别计数，中心不能将自报当作逐包审计）、探测失败原因、每条路径状态变化及窗口化队列拥塞统计。
- 将候选路径状态区分为能力未协商、未注册、已注册、等待 grant、探测中、DIRECT_READY、RELAY_FALLBACK、过期/撤销等；实际数据可用性与控制面 readiness 分开展示。拟议命令 `p2p`、`paths --wide`、`paths --json`；增加注册/探测/认证/Endpoint 不匹配/租约失效、Direct/Relay TX/RX、RTT/损失、回退次数/原因、租约时间以及最近变化时间；无数据则 UNKNOWN/N/A。计数定义、重启分段、采样时间及隐私边界明确。检查时钟偏差、租约更新、队列饥饿、探测丢失和长期丢包，避免仅靠延长超时掩盖问题。
- Health 不因历史队列丢包永久 DEGRADED；采用有依据的近期增量与状态，保留累计历史。P2P fallback 不单独视为不可用。

### 精准 Reload / Scoped Reconnect

目标为**最小影响范围**，而非所有节点软重启。拟议 CLI（当前未实现）：`reload --check`、`reload --diff`、`reload` 自动计算影响域、`reconnect EDGE_ID`、`reconnect --community NAME`。

| 变更 | 目标行为 |
| --- | --- |
| 新增 Edge | 原子加载授权，不中断其他节点 |
| 禁用/删除/轮换凭据 | 撤销该 Edge 及相关授权；必要时仅该节点重新认证 |
| IP/MAC/Community/allowed-subnets | 重新验证相关绑定、路由及队列，必要时仅受影响节点重连 |
| ACL 新增/修改/撤销 | 原子切换；只失效有影响的旧转发决定及授权 |
| P2P 授权变更 | 撤销受影响的 Pair/Lease；必要时相关会话重连 |
| 监听地址、端口、服务身份或不可热变更参数 | 明示影响并执行受控 Supernode 重启 |

配置必须完整解析、校验、差异预览、事务化发布并保留最后有效版本；拒绝部分提交。考虑已排队或部分写入的 TLS 记录、旧 generation、目标会话、路由归属和 P2P 短租约，不能让被撤销的权限因热加载继续生效。直连租约的现有延迟撤销边界须显式说明；严谨即时撤销需求默认 Relay，不能承诺不可实现的即时控制。失败必须 fail closed，安全必要时允许相关会话重建。未受影响 Community 的会话尽量保留。

验收：改变一个 Community 的 ACL，不影响其他 Community 的现有会话/流量；验证不合法候选拒绝、回滚、撤销、队列、路由、Direct/Relay 与混合版本。

## 4. Stage 2 — Multi-WAN NAT Traversal & Authenticated Endpoint Roaming（P0）

目标候选版本：`v3.0-central.3-dev.3`；Stage 1 经验证稳定后方可启动。保留独立控制面与 UDP 数据面、中心身份/Community/ACL 授权和 Relay 保底，不引入强制外部 STUN/TURN 或完整 ICE 依赖。借鉴 ICE 候选机制；不声称符合完整 ICE 协议或保证所有 NAT 可穿透。

### 2A — 安全的多出口注册、候选地址与动态 Endpoint

- 将网络定位信息与身份解耦：TCP/UDP 控制连接和 UDP Rendezvous 可以使用不同出口；将现行“控制源 IP 与注册源 IP 相同”限制替换为经过认证且可验证可达性的候选登记，不能仅因持有 enrollment key 就允许任意第三方地址成为候选。
- 多候选地址应区分 host（LAN/直连）、server-reflexive（由服务端观察）、peer-reflexive（从认证探测学习）、可选显式管理员配置/端口映射、Relay。每个候选标记来源、优先级、接口/地址族、验证状态、失效时间与 generation；限制数量、尝试并发、探测频率及生命周期。不得向无授权节点泄漏候选；回环、广播、多播等不可用地址按作用域拒绝，私网候选仅在明确授权且可达时探测。
- 允许同一 Edge 在多出口上注册多个候选，支持显式本地源地址/interface 绑定或路由选择；如多出口由不可控上游策略路由决定，单个 socket 不能保证覆盖所有出口，不声称自动发现全部公网 IP。认证控制通道可为 TCP/UDP，Direct 仍为 UDP。
- 使用认证会话绑定的注册序号、短期挑战/应答及目的地址可达性证明；防重放、配额、节流、防反射/放大及第三方探测。未经验证的候选不可成为 active Endpoint。
- 对来自新 IP/port 的数据，先根据合法 Pair/generation、有效租约、方向密钥、AEAD、序号和授权边界验证，再作为待验证候选；通过绑定挑战/应答及双向可达验证后方可切换 active Endpoint。禁止因单个包自动迁移、重置防重放窗口、信任自报地址或直接取消全部 IP/port 校验。探测状态、高频伪造报文、候选存储和资源消耗均需限制。切换保留经验证的旧路径或 Relay 备用。
- 保留每 Pair 独立方向密钥、租约、权限/Community/绑定、Overlay IP/MAC 及帧校验。旧协议能力协商后仅按原有安全边界使用原路径或 Relay；P2P 默认关闭，可信节点显式允许。明确直连不经中心逐包审计、撤销延迟，不扩大直连权限或承诺即时撤销。

### 2B — NAT 行为探测、路径选择与恢复

- 支持多个受信 Rendezvous 观察目标；根据不同目的地址/端口的映射与过滤行为区分证据，而非仅凭公网端口不变标 NAT1/NAT2。只有单一观察目标或无可控测试端点时显示 UNKNOWN，不猜测 NAT 类型；真实 NAT/CGNAT/出口 ACL 仍可能导致打洞完全失败。
- 协调双方进行有界候选组合探测，区分发送失败、未收包、身份认证失败、Endpoint 不匹配、超时和候选失效；优先验证 LAN、可达公网候选与对端反射候选，按 RTT、损失、可用性与路径稳定性选择。使用滞回/退避/冷却，避免频繁 Direct/Relay 振荡；短时黑洞可能丢包，不承诺零中断或透明可靠传输。
- 活跃出口变化、映射过期、节点重连或会话撤销时重新验证/重新授权，不能沿用失效 generation。失败保留 Relay 并后台有界重试，避免所有闲置 Edge 对无限高频 full-mesh 探测。
- 拟议 CLI：`p2p --wide`、`p2p candidates`、`p2p probe EDGE_ID`（受权、限速、可审计）；输出候选来源/验证状态、控制与 P2P 出口差异、选中路径、最后探测、RTT/loss、回退与迁移原因。不得输出密钥；公开数据只使用脱敏示例。
- IPv6 Direct、UPnP/PCP/NAT-PMP 属后续可选实验项（P2），不作为本阶段强制依赖或承诺；端口映射默认关闭，显式授权、有限租约及清理。三层 routed-subnet P2P 不纳入本轮，保持中心 ACL Relay；若后续立项需独立路由授权、双端策略、撤销和审计设计。

### Stage 2 验收（先实验室再真实网络）

| 场景 | 最低验收要求 |
| --- | --- |
| 单出口 / 原有 Direct | 保持数据面、兼容性、性能及现有 Relay 能力 |
| 多 WAN 控制与注册源 IP 不同 | 通过安全注册与可达性验证后可登记；伪造/第三方候选拒绝 |
| 多 WAN 源 IP/端口切换 | 经认证且可达的候选可迁移；旧地址和重放不能劫持路径 |
| Endpoint-dependent NAT / CGNAT / 双向 UDP 受阻 | 可达则 Direct；不可达稳定 Relay，不保证穿透 |
| 相同 LAN / 同机 Supernode + Edge | 仅正确作用域候选被使用，远端不探测自身 Loopback |
| UDP 黑洞、候选失效、出口故障 | 有界回退、后台恢复、无持续振荡；测量丢包及恢复时间 |
| 权限变更、混合版本、恶意挑战/重放 | 未授权路径拒绝；旧租约和防重放边界保持，旧 Edge Relay 可用 |

使用相同测试矩阵对比 .3-dev.1 / .3-dev.2 / 新版本，记录候选成功率、实际 Direct 数据成功率、建立耗时、回退与恢复、丢包、探测开销、CPU/内存和 Relay 流量。按网络条件及节点对分组；未测场景标 UNKNOWN；不得用单次 DIRECT_READY 或一个成功节点对推算全局成功率。真实网络中无法直连的组合是回归案例，不是必须成功的承诺。至少约 72 小时独立稳定性观察后再决定进入 Stage 3。

## 5. Stage 3 — Edge Version & Health Policy（P1）

目标候选版本：`v3.0-central.4-dev.1`。

- 在已认证控制连接上做向后兼容的可选版本/能力上报：软件版本、协议能力、OS、架构、安装包类型、远程升级支持。自报信息不是包签名或完整性证明。
- `list --wide`、`show`、JSON/CSV 和管理 UI 显示 Edge 版本/能力；保持旧版默认机器输出兼容。旧客户端无上报时为 UNKNOWN，不猜测。版本分布、过滤、兼容性诊断。
- Health 支持 Required（正常考核）、Optional（豁免评分）、Scheduled（明确时区的周期性离线）、Maintenance（有截止时间的临时维护）。
- Health 豁免只影响整体评分和异常离线告警，不取消认证、授权、监控、审计和真实统计；保留 raw/effective availability、原因、覆盖率、过期时间。网络质量差、已知周期性断网可由管理员显式配置豁免，不自动豁免所有异常节点。
- 新增节点管理操作和作用域、结果、权限审计；旧版兼容性和管理命令无损验证。

## 6. Stage 4 — 触发式升级 / 可选自动升级（P1）

目标候选版本：`v3.0-central.4-dev.2`。

默认保持手动或管理员触发式升级；自动升级必须显式启用，限定批准版本、目标节点和维护窗口。所有升级动作需要独立授权，本 Handoff 不授权实际安装。

- 支持单 Edge、按 Community、分批滚动升级；并发受限，金丝雀验证失败立即暂停后续任务。
- 平台匹配已验证的 Debian/Ubuntu DEB、CentOS 7 兼容 RPM 与需要的架构。只允许来自已批准的发布渠道、与版本/架构/包类型一致并经签名与摘要验证的制品；未知、不兼容或未授权包拒绝升级。不要将 HTTPS 或单独哈希等同发布签名。
- 控制通道身份认证不等于升级授权；校验受权任务身份、目标版本、有效期、重复任务/replay，限制下载大小、磁盘和超时；无任意远程命令或任意下载 URL。
- 独立最小权限 Upgrade Helper 执行受限本机软件包安装/服务操作；保留凭据、配置、虚拟接口及回滚所需旧包，考虑版本/配置迁移的回滚兼容性。
- 任务状态可观测：待执行、下载、验证、安装、重连、确认、失败、回滚。升级后验证版本、注册、基本通信与健康；失败本机回滚，即使控制连接断开也能恢复。记录审计，不输出秘密。
- 同一主机多 Edge 实例可能共用一个程序文件/安装包；必须识别宿主级升级影响，合并同一主机任务，验证全部相关实例恢复。不能承诺对共享二进制的单实例独立升级。
- 不支持能力上报/远程升级的旧 Edge 保留手动安装路径。避免自动升级到未经验证的 prerelease。

验收：有效包成功、签名/版本/平台不匹配拒绝、断网中断、重启后不能注册自动回滚、任务重复、安全授权、共享实例、分批暂停及旧版兼容。

## 7. Stage 5 — 可选轻量 Web Management（P2）

目标候选版本：`v3.0-central.4-dev.3`。

沿用 Soliloquies Slate UI v1.1.0 视觉规范。**已由维护者确认 UI 设计基线 v1.0：** [交互式 HTML 原型](docs/webui/n2n-central-WebUI-Design-v1.0.html)。单文件离线预览，含 Overview、Edge nodes、P2P paths、Routes、ACL、Health、Deployment、Upgrades、Events/Audit 与 Settings；使用模拟数据、无真实后端连接或实际管理操作。该原型仅冻结 UI 方向与交互基线，不提前授权 Stage 5 开发、部署或发布；进入开发阶段仍须进行浏览器视觉/响应式验收、真实 API 与安全权限联调。核心 C Supernode / Edge 保持独立；扩展本地管理 Socket/API，独立可选轻量管理服务（Go 为候选，最终技术选型待确认）。优先本地持久化，不强制外部数据库、Redis 或大型框架。管理层停止、升级或数据库不可用不得影响数据转发。

### 页面与操作

- **Dashboard**：Supernode/版本/Uptime、Edge/Community 状态、真实健康与豁免、TCP/UDP/P2P、版本分布、路由、ACL、队列、事件、升级任务。
- **Nodes**：新增/禁用/撤销 Edge、分配 IP、Community、allowed-subnets、P2P、Health 策略、凭据轮换、版本及重连/升级操作。展示多出口候选、Direct/Relay 实际数据统计、探测状态、路径迁移和 NAT 行为诊断（仅授权查看）。
- **ACL**：新增/编辑/撤销规则、优先级、源/目的范围及 Edge 限制、命中统计；预览差异、冲突检查及 `acl-test`（拟议）展示匹配规则、隐式拒绝和实际授权限制。
- **Deployment**：选择 Edge ID、Community、虚拟 IP、平台/架构及策略，生成 DEB/RPM 安装、配置、systemd 启动、自检命令。安全签发和内嵌本次节点限定的 enrollment 凭据，优先一次性或短期凭据、仅授权创建者一次展示；不得在 URL、日志、Shell History、普通节点列表或审计中泄漏秘密。保留传统手工部署。
- **Upgrade**：按节点/Community选择目标版本、展示任务状态及回滚结果。
- **Operations/Audit**：配置差异、最小生效范围、变更确认、任务结果、操作人和时间、失败原因。

### 安全与部署

默认 loopback 监听或本地管理通道；通过管理员配置的 HTTPS 反代访问。独立身份认证、最小权限、读写角色、CSRF 防护、速率限制及安全审计；不直接把 root 或管理 Socket 暴露给公网，也不允许通用远程 Shell。Web/API 与 CLI 实际采用相同授权、校验和事务化 reload。所有配置/网络/升级类高影响操作明确作用范围并要求权限与确认。可选独立 DEB/RPM，不影响现有仅核心部署。

## 8. Stage 6 — 集成验收与发布（候选 central.4-rc.1）

每个阶段先独立实现及验证，前一阶段稳定后才开启下一阶段。最低发布门槛：

- 向后兼容与混合版本验证，不改变旧 enrollment 格式；协议扩展显式能力协商。
- 核心 crypto/TLS/DTLS、会话、ARP、路由、ACL、P2P、队列、Linux TAP 与真实 socket 回归；CentOS 7/Debian 包安装、升级和回滚测试。
- 真实网络持续可达、UDP/TCP 自动切换与恢复、P2P 回退、安全 Endpoint 迁移、多 WAN/NAT 候选与真实数据验证、子网双向路由、精准 reload 影响隔离。
- 管理服务独立运行、异常退出不影响现有转发；升级权限、签名验证、失败回滚、凭据保密、审计及安全测试。
- 长期稳定性观测（至少约 72h，必要时延长）；真实数据不足标 UNKNOWN，不以编译成功或控制面 Online 代替端到端验收。
- 维护者明确确认后再启动各阶段开发、合并 main、构建及发布；默认 prerelease，未经稳定验收不声明生产稳定。

## 9. 实施顺序与暂不承诺

**观察 → 核心稳定性/精准 Reload → Multi-WAN NAT Traversal → 版本与 Health → 触发升级 → Web UI → 统一验收。**

核心、升级和 Web 管理职责独立，具体二进制/软件包命名、协议扩展字段、存储实现、默认阈值、版本号属于候选设计，立项时冻结。Web UI 和自动升级不是核心通信的强制依赖。本次仅同步需求交接文档，不变更代码、配置、现网、任务或发布状态。

## 10. 2027-01-01 — Stage 1–5 开发检查点

维护者已明确要求启动 Stage 1–5 开发。本轮集成开发候选为
`v3.0-central.3-dev.2`，实现和未完成项见
[Stage 1–5 implementation checkpoint](docs/stage-1-5-development.md)。
此检查点不代表 Stage 1–5 已完整验收；保持现网和发布状态不变。

## 11. 2027-01-01 — 全能管控扩展开发检查点

维护者要求继续完善 Stage 1–5，并将 Web 扩展至可操作管理端。
集成候选 `v3.0-central.3-dev.3`；本次实现详见
[开发检查点](docs/stage-1-5-development.md#second-checkpoint--v30-central3-dev3)、
[可选管理组件部署与安全约束](central/management/README.md)。
所有功能仍须按 Stage 6 验收门槛执行；尤其是多 WAN 实网、真实
DEB/RPM 安装/回滚、浏览器及管理权限审查。暂不合并 main 或发布。



### Stage 1–5 continued development (2027-01-01)

Candidate `v3.0-central.3-dev.4` continues the preceding development
branch, see [third checkpoint](docs/stage-1-5-development.md). Automated
delivery is gated on the current branch head, known main base, full
compatibility/package/management/browser suites and artifact checksums.
Management is optional and remains disabled unless configured by an
administrator. No real network/production acceptance or full prototype
feature parity is claimed. Continue physical WAN/soak tests, scoped reload,
signed installer rollback, and restricted management IPC work after the
prerelease gates.

## 2027-01-02 — dev.7 native Edge upgrade candidate

Native authenticated host-level jobs, platform discovery, signed package
repository, same-binary systemd activation and local transaction recovery
have been implemented. Native capability is opt-in. Central task state is
in-memory; actual privileged upgrade and recovery need field acceptance.
Run the build-only dev.7 workflow and review all test results before promotion.
See [native upgrade documentation](docs/native-upgrade.md).

## 2027-01-02 — dev.8 frozen scope and implementation checkpoint

Maintainer authorized development and pre-release following successful
automated acceptance, with deployed-host acceptance explicitly pending.
The amended design supersedes HTTPS mirror: distribute signed target and
rollback packages via the existing authenticated Edge tunnel, stage and verify
both locally, install while Edge services run, verify installation before
restart, locally roll back on failure. No new resident agent or Edge external
download access. First dev.8 migration may need manual install from dev.7.
Older peers retain legacy behavior. Keep independent access and avoid
co-located Supernode upgrades.

Other frozen work: opt-in private routed P2P candidates (RFC1918 prefixes),
durable native task registry, signed immutable repository import and WebUI
task diagnostics. See [native upgrade](docs/native-upgrade.md) and
[P2P](docs/central-p2p.md).

Official signing requires protected GitHub Actions environment secret
N2N_RELEASE_SIGNING_KEY and pinned public repository variables
N2N_RELEASE_PUBLIC_KEY, N2N_RELEASE_KEY_SHA256. No HTTPS URL is needed.
CI builds candidates, runs automated gates and signs only after success.
No test key substitutes for official trust. Release and real deployed-host
acceptance must be separately verified; this checkpoint is not a
published or field-accepted build.
