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
