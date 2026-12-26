# Edge 管理员部署手册（Linux AMD64 测试版）

受支持范围：CentOS 7 / Debian 11 / Debian 12 x86_64。
必须从成功的 CI prerelease 获取包、SHA256SUMS 及管理员提供的唯一
nce1 enrollment token 与服务器地址。不需要自行生成 IP 或 MAC，
不会修改默认路由或 DNS。需要 CAP_NET_ADMIN 和 /dev/net/tun。

## 安装

参见 [Supernode 安装章节](deploy-supernode.md#安装与检查)；
任选 RPM/DEB/tar 方式，安装四个独立程序但只启用 Edge 服务。
若下载完整 SHA256SUMS，未下载的其他包会报缺失；只核对本地包时
从可信发布页复制与文件名匹配的完整校验行交给 sha256sum -c -。

    export PATH=/usr/local/sbin:$PATH
    uname -m
    getconf GNU_LIBC_VERSION
    modprobe tun
    test -c /dev/net/tun
    n2n-central-edge --version
    ldd /usr/local/sbin/n2n-central-edge

## 配置、注册及验证

以 root 创建 /etc/n2n-central/edge.conf，0600，root:root。
同机器可运行 Supernode，此时其他文件仍归 n2n-central 服务用户。

```ini
server=vpn.example.com:57654
key=<PRIVATE NCE1 ENROLLMENT TOKEN>
transport=auto
```

不要把私钥粘贴到 shell history、聊天、日志或工单。
transport=tcp 强制 TCP，udp 强制 UDP，auto 优先 UDP 并在质量恶化时
切 TCP、稳定恢复后切回。改配置需重启。客户端不接受 IP/MAC/Community
参数；服务端强制授权。不得同时在多台设备使用同一 token。

    chown root:root /etc/n2n-central/edge.conf
    chmod 600 /etc/n2n-central/edge.conf
    systemctl enable n2n-central-edge
    systemctl start n2n-central-edge
    systemctl status n2n-central-edge
    journalctl -u n2n-central-edge -n 100 --no-pager
    ip -4 addr show dev n2nc0
    ip route show
    ping -c 3 <OTHER_ASSIGNED_IP>

需允许出站 TCP/UDP 57654 至服务器及相关返回流量；无需开放入站 VPN
监听端口。按需求允许 n2nc0 上的入站业务（例如 ICMP/SSH），限制来源。
不要修改默认路由、关闭防火墙或 SELinux。若已有 n2nc0，确认归属，
不得直接删除其他应用的接口。Supernode 不是真实虚拟 IP endpoint。

## 管理及升级回滚

    systemctl restart n2n-central-edge
    systemctl stop n2n-central-edge
    systemctl disable n2n-central-edge

升级前停止服务、备份 edge.conf 与旧包，验证 SHA 后执行 rpm -Uvh、
dpkg -i 或 tar install.sh upgrade；启动并复核分配 IP。
回滚使用旧包 rpm -Uvh --oldpackage / dpkg -i / 旧 tar upgrade。
卸载使用 rpm -e / dpkg -r / tar uninstall；配置和密钥保留，
需要永久撤销时由 Supernode 管理员禁用该授权。详见 Supernode 手册。

## 人工排障与验收

检查系统时间、DNS、到 server 的 TCP/UDP、端口防火墙、token 是否对应
正确服务器，是否已被撤销/重复登录。日志显示 assigned 后确认 n2nc0。
AUTO 黑洞测试必须在独立测试机或隔离命名空间执行，避免影响生产；
临时阻断目标 UDP，观察 TCP 接入，再恢复 UDP 并等待冷却及探测。
切换会重建 TAP，旧会话超时前可能无法注册，故不承诺无缝切换。
CentOS 7 实机需人工验证 kernel 3.10、systemd 219、SELinux、重启自启及
升级回滚。记录版本、OS、内核、模式、结果、脱敏日志，不上传 token。

## 单机多 Edge（dev.12）

Supernode 无需改变协议或程序逻辑。管理员在现有 edges.conf 追加两个
独立 Community（已有时不要重复定义），分别生成独立 grant/token；
仅将公开 nca1 grant 写入 Supernode 配置，私有 nce1 完整 token 交给对应 Edge。
例如（替换两个公开 grant）：

```ini
[community:Management]
subnet=10.10.11.0/24
[community:Business]
subnet=10.10.12.0/24
[edge:host-management]
community=Management
ip=10.10.11.253
key=<PUBLIC_NCA1_GRANT_A>
enabled=true
[edge:host-business]
community=Business
ip=10.10.12.253
key=<PUBLIC_NCA1_GRANT_B>
enabled=true
```

使用 Supernode 手册的 keygen 流程分别签发两套凭据，保留原有
server.key；编辑完成后执行 n2n-central-ctl reload 并检查 list。
客户端不填写 Community、IP 或 MAC。不同服务器时使用对应服务器签发的
token；两个实例不可共享同一个 token。子网及路由应互不重叠，且不要
与宿主机现有网络冲突。

Edge 主机以 root 操作：

```bash
install -d -m 0700 -o root -g root /etc/n2n-central/edges
umask 077
# 用编辑器新建两个 0600 配置，不在命令历史中输入 token。
vi /etc/n2n-central/edges/management.conf
vi /etc/n2n-central/edges/business.conf
chmod 600 /etc/n2n-central/edges/*.conf
```

management.conf：

```ini
server=SERVER_IP:57654
key=<COMPLETE_NCE1_KEY_A>
interface=n2nc0
transport=tcp
```

business.conf：

```ini
server=SERVER_IP:57654
key=<COMPLETE_NCE1_KEY_B>
interface=n2nc1
transport=auto
```

```bash
# 若从旧单实例迁移且占用 n2nc0，先停用旧服务；保留 edge.conf。
systemctl stop n2n-central-edge
systemctl disable n2n-central-edge
systemctl daemon-reload
systemctl enable n2n-central-edge@management n2n-central-edge@business
systemctl start n2n-central-edge@management n2n-central-edge@business
systemctl status n2n-central-edge@management
systemctl status n2n-central-edge@business
ip -4 addr show dev n2nc0
ip -4 addr show dev n2nc1
journalctl -u n2n-central-edge@business -n 100 --no-pager
systemctl restart n2n-central-edge@business
```

- interface 缺省为 n2nc0（旧配置不变）；显式名称最多 15 个 ASCII 字符，
  以字母或数字开头，可含点、下划线、连字符；all、default 保留。
- `interface=auto` 使用 Linux 内核原子分配空闲 n2ncN，日志 assigned
  显示实际接口名。断线重连或切换协议后可能获得不同名称；需固定防火墙
  规则时选择显式名称。不会接管已有的 TAP 或其他网卡。
- 显式冲突以退出码 2 安全退出，systemd 不自动重试；修改配置后手动启动。
  任何 TAP 创建/配置失败也以 2 退出，不会回退到别的显式接口。
- 旧服务可以和模板服务共存，条件是接口名、密钥、路由互不冲突。
  每个实例独立 Socket、会话、日志、退出和 AUTO 状态。
- 升级前停止所有已运行实例；不删除配置，不自动重启。回滚 dev.11
  前先停止并禁用所有模板实例，移除 interface 配置项（旧版不识别），
  恢复原 edge.conf 单实例运行；不要同时使用同一 token。
- Community 隔离由 Supernode 强制；同一 Linux 主机本地 IP 栈可能直接
  访问自身地址或按已有转发规则路由，因此不能把该方案视作宿主机上的
  VRF/Namespace 安全隔离。不新增跨 Community 路由及任何主机防火墙规则。
- 自启检查：systemctl is-enabled n2n-central-edge@management
  与 business；在计划重启窗口验证重启后两实例重新注册。
