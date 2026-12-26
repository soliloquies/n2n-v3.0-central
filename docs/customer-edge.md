# 客户端接入说明（发给 Customer）

适用 CentOS 7、Debian 11/12 x86_64 测试环境。你只需要管理员提供的
安装包及 SHA256、服务器地址、专属 enrollment key。无需自行配置虚拟 IP。
不要转发或共享自己的 key；不要安装原版 n2n。尚未正式生产发布。

## 1. 安装

登录服务器，切换 root，将安装包复制到 /tmp，核对实际文件名及 SHA256
与管理员提供的预期值完全一致：

    export PATH=/usr/local/sbin:$PATH
    cd /tmp
    sha256sum <PACKAGE_FILENAME>

任选一种，与系统匹配，不混装：

    rpm -Uvh ./n2n-central-*.rpm     # CentOS 7
    dpkg -i ./n2n-central_*.deb      # Debian 11/12

若收到 tar.gz：

    tar -xzf n2n-central-*-linux-amd64.tar.gz
    cd n2n-central
    sha256sum -c SHA256SUMS
    sh install.sh install

    modprobe tun
    test -c /dev/net/tun
    n2n-central-edge --version

## 2. 接入

以 root 在 /etc/n2n-central/edge.conf 编辑（先 umask 077，再用编辑器，
不要把 key 放进命令行）。填写管理员给你的实际值：

```ini
server=<SERVER_HOST>:57654
key=<YOUR_PRIVATE_ENROLLMENT_KEY>
transport=auto
```

    chown root:root /etc/n2n-central/edge.conf
    chmod 600 /etc/n2n-central/edge.conf
    systemctl enable n2n-central-edge
    systemctl start n2n-central-edge
    systemctl status n2n-central-edge
    ip -4 addr show dev n2nc0

连接必须允许出站 TCP/UDP 57654。无需对公网开放监听端口。
如 UDP 受限，默认 auto 自动尝试 TCP；管理员要求时可改为 transport=tcp
或 udp 并重启服务。不要手动添加虚拟 IP，不会改变默认路由或 DNS。

## 3. 检查与维护

    journalctl -u n2n-central-edge -n 50 --no-pager
    ip -4 addr show dev n2nc0
    ping -c 3 <AUTHORIZED_PEER_IP>
    systemctl restart n2n-central-edge

如无法上线，请将系统版本、uname -r、--version、脱敏日志提供给管理员，
不得发送 key 或 edge.conf。管理员可确认授权状态；重复使用 key 会被拒绝。

升级先停止 Edge，安全备份配置，校验新包并使用相同安装方式升级，再启动。
出现异常可按管理员指导使用旧包回滚。卸载前停止服务，执行
rpm -e n2n-central（CentOS）、dpkg -r n2n-central（Debian）或原 tar
内 sh install.sh uninstall。密钥及配置保留，需永久注销请联系管理员。
