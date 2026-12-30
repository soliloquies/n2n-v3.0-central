# Supernode 管理员部署手册（Linux AMD64 测试版）

仅面向 CentOS 7、Debian 11/12 x86_64 隔离测试环境。下载成功的 CI
对应的 prerelease 安装包及 SHA256SUMS；不要使用失败 run 的 candidate artifact。
不替换系统 OpenSSL、glibc，不安装原版 n2n。Supernode 不创建虚拟网卡、
不占用虚拟 IP、不需要开启 IP forwarding/NAT。

## 安装与检查

下载对应的 RPM 或 DEB 至 /tmp，以下操作以 root 执行，选择一种格式，
不要混用。文件名以实际发布页为准。

    export PATH=/usr/local/sbin:$PATH
    cd /tmp
    sha256sum -c SHA256SUMS
    rpm -Uvh ./n2n-central-*.rpm       # CentOS 7
    dpkg -i ./n2n-central_*.deb        # Debian 11/12

离线 tar 方式：核对发布页 SHA256 后，解压、进入目录执行：

    tar -xzf n2n-central-*-linux-amd64.tar.gz
    cd n2n-central
    sha256sum -c SHA256SUMS
    sh install.sh install

    /usr/local/sbin/n2n-central-supernode --version
    /usr/local/sbin/n2n-central-ctl --version
    ldd /usr/local/sbin/n2n-central-supernode

ldd 不得显示 libssl.so、libcrypto.so 或 not found。安装创建专用系统用户，
不自动启动，不生成真实密钥。示例在 /usr/share/doc/n2n-central。
如从旧手动部署迁移，先备份并核对 /usr/local/sbin、systemd 单元及配置；
旧 /etc/systemd/system 同名单元会覆盖包单元，需人工审查。

## 生成身份与授权

配置目录必须受信任（建议 root:n2n-central 0750）；服务需要读取由
n2n-central 用户拥有的 0600 普通文件（不允许符号链接/硬链接）。
仅初始化一次 server.key，换服务器身份会令旧 enrollment token 失效。
使用独立 0700 临时目录保存密钥，不要在命令行传入真实 token：

    umask 077
    mkdir -m 700 /root/n2n-central-enrollment
    cd /root/n2n-central-enrollment
    n2n-central-keygen --init-server server.key
    n2n-central-keygen --edge server.key customer01.grant customer01.key
    n2n-central-keygen --edge server.key customer02.grant customer02.key
    install -o n2n-central -g n2n-central -m 600 server.key /etc/n2n-central/server.key

若 server.key 已存在，绝不要运行上面的 init 或覆盖 install；改用已有
服务器身份生成新 Edge。每个客户独立生成，grant (nca1) 仅供服务端授权，
key (nce1) 是含私钥的 enrollment token，安全单独分发给对应客户，
不得共享或发送 server.key。备份身份及授权表到加密存储。

    cp /usr/share/doc/n2n-central/supernode.conf.example /etc/n2n-central/supernode.conf

以上仅适用于首次部署；已有配置不要复制覆盖。编辑配置：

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
log-level=info
```

示例 /etc/n2n-central/edges.conf（将占位符替换为对应 .grant 完整单行内容）：

```ini
[community:PrivateVPN]
subnet=10.10.11.0/24
[edge:customer01]
community=PrivateVPN
ip=10.10.11.11
key=<customer01 PUBLIC GRANT>
enabled=true
[edge:customer02]
community=PrivateVPN
ip=10.10.11.12
key=<customer02 PUBLIC GRANT>
enabled=true
```

每个 IP/MAC/key/ID 唯一，IP 属于子网且不是网络/广播地址；选择与各端
已有路由不冲突的网段。MAC 自动稳定生成，不要求预留 .1 网关。
不同 community 隔离；不提供跨 Community 路由。

    chown n2n-central:n2n-central /etc/n2n-central/{supernode.conf,edges.conf,server.key}
    chmod 600 /etc/n2n-central/{supernode.conf,edges.conf,server.key}
    systemctl daemon-reload
    systemctl enable n2n-central-supernode
    systemctl start n2n-central-supernode
    systemctl status n2n-central-supernode
    n2n-central-ctl status
    n2n-central-ctl list

## 防火墙

只开放 Supernode 的 57654/TCP 和 UDP（若改配置则同步修改）。
如果使用 firewalld，在实际对外 zone 执行（示例 public）：

    firewall-cmd --zone=public --permanent --add-port=57654/tcp
    firewall-cmd --zone=public --permanent --add-port=57654/udp
    firewall-cmd --reload

Debian nftables 在现有 input chain 中添加对应 TCP/UDP accept 规则，
置于最终 drop/reject 前，保留防火墙既有规则并持久化。云安全组/NAT
也须允许相应协议。不要开放 57655；管理使用本地 Unix socket。
不为此禁用 SELinux、防火墙或其他安全措施。遇到 AVC 拒绝先检查日志及
文件上下文，并按最小权限配置策略。

## 日常管理

    n2n-central-ctl status
    n2n-central-ctl list
    n2n-central-ctl show customer01
    n2n-central-ctl statistics
    n2n-central-ctl reload
    n2n-central-ctl disconnect customer01
    journalctl -u n2n-central-supernode -n 100 --no-pager

管理限 root 或服务用户。更新 edges.conf 使用同目录临时文件、0600、
正确 owner 后原子 rename，再 reload，失败保留旧有效候选。
撤销把 enabled=false 或删除授权/轮换 grant 后 reload；disconnect 只是
临时下线，不阻止自动重连。listener、允许的传输或 server.key 变化需重启。
Supernode 本机如需虚拟 IP，按 Edge 手册另配独立 key 并使用 127.0.0.1。

## 升级 / 回滚 / 卸载

备份 /etc/n2n-central（含权限/owner）、旧安装包、版本及单元覆盖文件。
计划窗口中停止本机运行的 Central Edge/Supernode，校验新包后 rpm -Uvh /
dpkg -i 或新版 tar 的 sh install.sh upgrade。确认 --version、ldd 后启动
原先启用的服务，检查 ctl/list。包不自动重启，不覆盖配置、密钥。
回滚：停止服务后 rpm -Uvh --oldpackage 旧 RPM，或 dpkg -i 旧 DEB，
或旧 tar 的 install.sh upgrade；必要时恢复备份配置及原权限。
禁止 rm -rf /etc/n2n-central 作为常规回滚。

卸载：rpm -e n2n-central / dpkg -r n2n-central / tar 的 sh install.sh uninstall。
保留配置、密钥和专用用户以防丢失和 UID 重用。确认不再使用后自行安全清理。

## 排障

- 加载 libssl.so.3 失败：检查二进制来源、SHA/版本，换本轮静态产物，不修改系统库。
- 启动失败：journalctl、文件 owner/0600、父目录权限、端口占用（ss -lnptu）、
  systemctl cat。管理 socket /run/n2n-central/control.sock 仅在确认无进程时清除残留。
- 在线但不通：核对绑定 IP、community、allow-edge-to-edge、statistics、客户端防火墙。
- UDP 黑洞：检查 TCP/UDP 放行及 NAT，等待旧 session timeout；
  AUTO 恢复有冷却和探测期，实际会重建 TAP，IP 固定但不保证无中断。
- CentOS 7：收集 uname -r、systemctl --version、getconf GNU_LIBC_VERSION、
  journalctl 及 SELinux 日志；不要上传密钥。容器结果不代表 kernel 3.10/systemd 219 实机通过。

## dev.2.2 candidate features

See [central-dev2.2.md](central-dev2.2.md) for routing, ACL, CLI, history and rollback details. Existing configs and keys remain unchanged.
