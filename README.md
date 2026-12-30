# n2n-v3.0-central

基于 [ntop/n2n](https://github.com/ntop/n2n) 3.0-stable 定制的中心化虚拟网络。Supernode 统一管理 Edge 身份、固定虚拟地址和 Community，并转发节点之间的流量。

> **当前状态：Long-term Testing。** [v3.0-central.1-dev.12](https://github.com/soliloquies/n2n-v3.0-central/releases/tag/v3.0-central.1-dev.12) 是正式版前的 Linux x86-64 预发布测试基线，尚非 Beta 或生产稳定版。实机、真实 ISP 网络及长期稳定性仍需验证。详见 [开发状态](DEVELOPMENT_STATUS.md)。

## 架构与工作方式

```mermaid
flowchart TB
    S["Supernode：认证、授权、地址分配与转发"]
    A["Edge A：固定虚拟 IP"]
    B["Edge B：固定虚拟 IP"]
    C["Edge C：独立 Community"]
    A <-->|"TCP / UDP"| S
    B <-->|"TCP / UDP"| S
    C <-->|"TCP / UDP"| S
```

- **中心化转发**：Edge 不建立 P2P 直连；合法的 Edge 间 VPN 流量经 Supernode 转发。传输链路由 Supernode 解密检查并重新加密，并非 Edge 到 Edge 的端到端加密。
- **统一授权**：每个 Edge 使用独立私有 enrollment key；服务端绑定并分配虚拟 IP、MAC、子网和 Community。不同 Community 在 Supernode 上隔离。
- **传输模式**：支持 `tcp`、`udp` 和 `auto`；AUTO 优先 UDP，必要时切换 TCP，条件允许时尝试恢复。切换可能重建 TAP，不保证无中断。
- **单机多实例**：一台 Linux 主机可运行多个 Edge，使用独立 key、配置和 TAP 接口，连接不同 Community 或 Supernode。宿主机网络栈不因此自动获得 VRF 或网络命名空间隔离。
- **Supernode 不占虚拟 IP**：如服务器本机也需要加入虚拟网，应另运行一个 Edge 并使用独立 key。
- **运行隔离**：程序、配置和服务使用 `n2n-central-*` 命名；不要把上游原版 `edge`、`supernode` 的参数或公用服务器用于 Central。

## 当前支持与下载

本轮构建面向 **CentOS 7、Debian 11/12 x86-64**。发布页提供 RPM、DEB、tar.gz 和 `SHA256SUMS`；其他平台暂不属于本轮交付范围。

- [下载 dev.12 测试版及 SHA256SUMS](https://github.com/soliloquies/n2n-v3.0-central/releases/tag/v3.0-central.1-dev.12)
- [安装入口](INSTALL.md) · [兼容性及验证范围](docs/linux-amd64-compat.md) · [当前测试进度](DEVELOPMENT_STATUS.md)

CentOS 7 的旧内核/systemd 已在虚拟机测试；Debian 11/12 的用户态测试不等同于实机启动验证。部署前请在隔离环境验证，并保留回滚方案。

## 文档目录

| 文档 | 内容 |
| --- | --- |
| [Supernode 部署手册](docs/deploy-supernode.md) | 服务端安装、签发授权、防火墙、管理及回滚 |
| [Edge 部署手册](docs/deploy-edge.md) | 客户端配置、单机多实例、升级和排障 |
| [客户端接入说明](docs/customer-edge.md) | 发给使用者的安装与接入步骤 |
| [安装入口](INSTALL.md) | 安装包和手册索引 |
| [配置说明](docs/configuration.md) | 配置项及约束 |
| [Linux 兼容性](docs/linux-amd64-compat.md) | 系统兼容性及测试限制 |
| [Linux 开发测试](docs/linux-development-test.md) | 开发和测试说明 |
| [安全与认证设计](docs/central-crypto.md) · [通信协议](docs/central-wire.md) | 技术设计 |
| [开发计划](DEVELOPMENT.md) · [开发状态](DEVELOPMENT_STATUS.md) | 需求基线、测试结果及后续工作 |

## 使用示例

以下为配置结构示例，完整安装、密钥签发和权限设置请按上面的部署手册操作。先下载匹配系统的发布包并验证 SHA256；不要使用原版 n2n 安装包。

### 1. Supernode 授权两个 Edge

在 `/etc/n2n-central/edges.conf` 中配置一个 Community。每个 `key` 使用对应 Edge 的完整 **公开 grant**，不是客户端私有 token：

```ini
[community:PrivateVPN]
subnet=10.10.11.0/24

[edge:customer01]
community=PrivateVPN
ip=10.10.11.11
key=<CUSTOMER01_PUBLIC_GRANT>
enabled=true

[edge:customer02]
community=PrivateVPN
ip=10.10.11.12
key=<CUSTOMER02_PUBLIC_GRANT>
enabled=true
```

使用现有服务器身份为每个 Edge 单独签发 grant 和私有 token；仅首次部署时初始化服务器身份。不要覆盖已有 `server.key`，不要分享服务器私钥或 Edge 私有 token。服务监听、文件权限、防火墙和首次签发流程见 [Supernode 手册](docs/deploy-supernode.md)。

### 2. Edge 接入

在 Edge 主机的 `/etc/n2n-central/edge.conf` 中填写管理员提供的服务器和专属私有 token：

```ini
server=vpn.example.com:57654
key=<COMPLETE_PRIVATE_NCE1_TOKEN>
transport=auto
```

配置文件应为 `root:root`、权限 `0600`；使用编辑器填写，避免将真实 token 写入 shell 历史、日志或工单。客户端无需填写虚拟 IP、MAC 或 Community。按需选择 `tcp`、`udp` 或 `auto`。

```bash
systemctl enable n2n-central-edge
systemctl start n2n-central-edge
systemctl status n2n-central-edge
ip -4 addr show dev n2nc0
# 将地址替换为同一 Community 中另一在线 Edge 的授权 IP
ping -c 3 10.10.11.12
```

确保服务器和客户端防火墙允许所选传输及所需的虚拟网业务。多实例配置示例和接口命名规则见 [Edge 手册](docs/deploy-edge.md#单机多-edgedev12)。

## 常用维护命令

以下命令在对应主机以 root 执行；管理命令通过 Supernode 本地管理 socket 使用。

| 位置 | 命令 | 作用 |
| --- | --- | --- |
| Supernode | `n2n-central-ctl status` | 服务状态 |
| Supernode | `n2n-central-ctl list` | 列出 Edge 及连接状态 |
| Supernode | `n2n-central-ctl show customer01` | 查看指定 Edge |
| Supernode | `n2n-central-ctl statistics` | 查看统计信息 |
| Supernode | `n2n-central-ctl reload` | 重载授权配置 |
| Supernode | `n2n-central-ctl disconnect customer01` | 临时断开；客户端可能自动重连 |
| Supernode | `journalctl -u n2n-central-supernode -n 100 --no-pager` | 查看服务日志 |
| Edge | `journalctl -u n2n-central-edge -n 100 --no-pager` | 查看单实例日志 |
| Edge | `systemctl restart n2n-central-edge` | 重启单实例 |
| Edge | `ip -4 addr show dev n2nc0` | 查看虚拟接口地址 |
| 多实例 Edge | `systemctl status n2n-central-edge@management` | 查看指定实例 |
| 多实例 Edge | `journalctl -u n2n-central-edge@management -n 100 --no-pager` | 查看指定实例日志 |

修改 `edges.conf` 后需重载；永久撤销应禁用或删除授权并重载，而不是仅执行 disconnect。更改监听地址、传输许可或服务器身份需重启 Supernode；修改 Edge 配置需重启相应 Edge。升级和回滚前备份配置、密钥与旧安装包，详细步骤见部署手册。

## 分支与上游

- `main`：当前长期测试基线；`central`：Central 开发分支。
- `3.0-stable`：本项目的上游基础分支；`dev` 及原有历史保留。
- 项目基于 [ntop/n2n](https://github.com/ntop/n2n) Fork，保留原项目版权与许可；原版资料仍可在 [doc/](doc/) 中查阅。Central 使用方式以本首页和 `docs/` 为准。

(C) 2007–2021 ntop.org and contributors; Central modifications retain the repository's applicable license.

## Optional direct UDP (experimental)

See [v3.0-central.3-dev.1 P2P design and configuration](docs/central-p2p.md). Relay-only remains the default.
