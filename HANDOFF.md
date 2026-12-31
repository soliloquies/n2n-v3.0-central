# n2n-central 项目交接（Handoff）

更新日期：2026-12-31（Asia/Shanghai）
状态：**现网观察 / 开发冻结；以下新增能力为候选需求，不代表已实现或授权启动开发。**

## 1. 当前基线与 References

- Repository: [soliloquies/n2n-v3.0-central](https://github.com/soliloquies/n2n-v3.0-central)
- 主线：`main`；`central` 为开发分支。不得未经验证合并上游 `dev`。
- 当前测试基线：[`v3.0-central.3-dev.1` 源码](https://github.com/soliloquies/n2n-v3.0-central/tree/40b64ae5b39ad7b1a0d0bf3905a01dcdbc729977)。仍为开发测试版，不是生产稳定版。此前的 [v3.0-central.1-dev.12](https://github.com/soliloquies/n2n-v3.0-central/releases/tag/v3.0-central.1-dev.12) 为历史长期测试基线。
- **本次讨论 / ChatSession Reference**：[排查 n2n P2P 问题、稳定性复核及后续需求（2026-12-31）](https://chatgpt.com/c/6b35aab7-3a7c-83e8-98fc-55515ddb4cc7)。这是原始会话地址，不是公开共享链接；访问遵循原会话权限。
- 现有规范：[Development status](DEVELOPMENT_STATUS.md)、[Stage 2.2](docs/central-dev2.2.md)、[Optional P2P](docs/central-p2p.md)、[Wire protocol](docs/central-wire.md)、[README](README.md)、[安装手册](INSTALL.md)。

公开仓库不得包含真实节点标识、网络拓扑、IP/Endpoint、注册凭据、私钥、现场原始日志或未脱敏数据。现场详细数据仅留在授权的原始会话与私有采集文件中。

## 2. 观察阶段与已确认边界（Stage 0）

- 现网测试已经验证：旧/新 Edge 在 Relay 模式下基本通信、Overlay IPv4、指定业务主机 /32 路由及双向 ACL 数据转发能够工作。
- ACL 为无状态访问控制：一个 Community 存在 ACL 时，未命中默认拒绝；Overlay 控制/管理访问与业务子网访问须显式授权，不能为方便测试而绕开认证、地址归属、MAC 或 Community 隔离。
- `online` 和 `health` 是控制面观察，不证明实际端到端可达；路由 `ACTIVE` 仅表示所属 Edge 在线。
- P2P 可在可信、全局 / Community / 双方 Edge 均授权及双向 ACL 允许时尝试；默认 Relay-only。不增加 Base Community，不给 Supernode 增加虚拟 IP。当前实现仅加速符合条件的 Overlay IPv4，ARP、路由子网流量等继续 Relay。
- `DIRECT_READY` 是双向探测报告，而非实际吞吐指标；`RELAY_FALLBACK` 不等同 VPN 故障。现网仍需验证 Direct 的长期稳定性、同机 Edge 回环 Endpoint 与 NAT 场景、UDP 黑洞和恢复。
- 现场曾观察到个别 Edge 离线、集中重连及传输切换；压力测试出现数据队列丢包，控制队列未见丢包。升级、重启、ACL/P2P 调试会改变计数器和会话，不能视为平稳运行期自然故障。
- 至少连续观察约 72 小时，尽可能不重启、不 reload、不改策略；若发生必要维护，标记时间及范围。按进程生命周期分段对比增量，不能跨重启直接减累计值。
- 保留旧版日志；采集状态、会话、版本、在线数、TCP/UDP、P2P 路径、路由、ACL 命中、队列、超时、认证异常与系统资源。区分计划停机、管理操作、网络故障、未观测时间和独立 ICMP/吞吐测试。缺失 RTT/Loss 及版本数据应显示 N/A / UNKNOWN。
- 后续优先升级独立脱敏采集器，纳入所有 Edge、路径变化、ACL/路由状态及版本/重启分段；采集器不得影响 Supernode 数据平面。原始日志、密钥、配置及敏感真实标识不提交公开仓库。
- 先完成观察复核，再由维护者决定是否启动 Stage 1；本 Handoff 不授权自动启动代码、发布或远程升级。

## 3. Stage 1 — Reliability & 精准配置生效（P0）

目标候选版本：`v3.0-central.3-dev.2`，版本号在立项后确认。

### 稳定性

- 根据现场证据改进 TCP/UDP AUTO 恢复、退避及防抖，避免频繁来回切换；不未经验证盲改心跳、超时、缓冲区。
- 处理同机 Edge 以 loopback 注册的 Endpoint 场景，禁止把不可达回环地址当作远端可达地址，保持保守 Relay 回退；验证不同 underlay、NAT、UDP 黑洞、恢复及加密探测。
- 分离协议故障、网络故障、管理重连和计划停机；补齐直连/中继实际数据计数、探测失败原因、每条路径状态变化及窗口化队列拥塞统计。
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

## 4. Stage 2 — Edge Version & Health Policy（P1）

目标候选版本：`v3.0-central.4-dev.1`。

- 在已认证控制连接上做向后兼容的可选版本/能力上报：软件版本、协议能力、OS、架构、安装包类型、远程升级支持。自报信息不是包签名或完整性证明。
- `list --wide`、`show`、JSON/CSV 和管理 UI 显示 Edge 版本/能力；保持旧版默认机器输出兼容。旧客户端无上报时为 UNKNOWN，不猜测。版本分布、过滤、兼容性诊断。
- Health 支持 Required（正常考核）、Optional（豁免评分）、Scheduled（明确时区的周期性离线）、Maintenance（有截止时间的临时维护）。
- Health 豁免只影响整体评分和异常离线告警，不取消认证、授权、监控、审计和真实统计；保留 raw/effective availability、原因、覆盖率、过期时间。网络质量差、已知周期性断网可由管理员显式配置豁免，不自动豁免所有异常节点。
- 新增节点管理操作和作用域、结果、权限审计；旧版兼容性和管理命令无损验证。

## 5. Stage 3 — 触发式升级 / 可选自动升级（P1）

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

## 6. Stage 4 — 可选轻量 Web Management（P2）

目标候选版本：`v3.0-central.4-dev.3`。

沿用 Soliloquies Slate UI v1.1.0 视觉规范（仅设计方向）。核心 C Supernode / Edge 保持独立；扩展本地管理 Socket/API，独立可选轻量管理服务（Go 为候选，最终技术选型待确认）。优先本地持久化，不强制外部数据库、Redis 或大型框架。管理层停止、升级或数据库不可用不得影响数据转发。

### 页面与操作

- **Dashboard**：Supernode/版本/Uptime、Edge/Community 状态、真实健康与豁免、TCP/UDP/P2P、版本分布、路由、ACL、队列、事件、升级任务。
- **Nodes**：新增/禁用/撤销 Edge、分配 IP、Community、allowed-subnets、P2P、Health 策略、凭据轮换、版本及重连/升级操作。
- **ACL**：新增/编辑/撤销规则、优先级、源/目的范围及 Edge 限制、命中统计；预览差异、冲突检查及 `acl-test`（拟议）展示匹配规则、隐式拒绝和实际授权限制。
- **Deployment**：选择 Edge ID、Community、虚拟 IP、平台/架构及策略，生成 DEB/RPM 安装、配置、systemd 启动、自检命令。安全签发和内嵌本次节点限定的 enrollment 凭据，优先一次性或短期凭据、仅授权创建者一次展示；不得在 URL、日志、Shell History、普通节点列表或审计中泄漏秘密。保留传统手工部署。
- **Upgrade**：按节点/Community选择目标版本、展示任务状态及回滚结果。
- **Operations/Audit**：配置差异、最小生效范围、变更确认、任务结果、操作人和时间、失败原因。

### 安全与部署

默认 loopback 监听或本地管理通道；通过管理员配置的 HTTPS 反代访问。独立身份认证、最小权限、读写角色、CSRF 防护、速率限制及安全审计；不直接把 root 或管理 Socket 暴露给公网，也不允许通用远程 Shell。Web/API 与 CLI 实际采用相同授权、校验和事务化 reload。所有配置/网络/升级类高影响操作明确作用范围并要求权限与确认。可选独立 DEB/RPM，不影响现有仅核心部署。

## 7. Stage 5 — 集成验收与发布（候选 central.4-rc.1）

每个阶段先独立实现及验证，前一阶段稳定后才开启下一阶段。最低发布门槛：

- 向后兼容与混合版本验证，不改变旧 enrollment 格式；协议扩展显式能力协商。
- 核心 crypto/TLS/DTLS、会话、ARP、路由、ACL、P2P、队列、Linux TAP 与真实 socket 回归；CentOS 7/Debian 包安装、升级和回滚测试。
- 真实网络持续可达、UDP/TCP 自动切换与恢复、P2P 回退、子网双向路由、精准 reload 影响隔离。
- 管理服务独立运行、异常退出不影响现有转发；升级权限、签名验证、失败回滚、凭据保密、审计及安全测试。
- 长期稳定性观测（至少约 72h，必要时延长）；真实数据不足标 UNKNOWN，不以编译成功或控制面 Online 代替端到端验收。
- 维护者明确确认后再启动各阶段开发、合并 main、构建及发布；默认 prerelease，未经稳定验收不声明生产稳定。

## 8. 实施顺序与暂不承诺

**观察 → 稳定性/精准 Reload → 版本与 Health → 触发升级 → Web UI → 统一验收。**

核心、升级和 Web 管理职责独立，具体二进制/软件包命名、协议扩展字段、存储实现、默认阈值、版本号属于候选设计，立项时冻结。Web UI 和自动升级不是核心通信的强制依赖。本次仅同步需求交接文档，不变更代码、配置、现网、任务或发布状态。
