# 项目交接

## 当前基线

- `main` 是默认分支及长期测试基线；`central` 保留为开发分支。不得未经验证合并上游 `dev`。
- [v3.0-central.1-dev.12](https://github.com/soliloquies/n2n-v3.0-central/releases/tag/v3.0-central.1-dev.12) 为 Linux x86-64 Long-term Testing prerelease，并非正式生产版。完整验证记录及待办见 [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md)。
- 后续重点：实际目标主机、ISP 网络及长期稳定性测试，覆盖 UDP/TCP 切换、多 Edge、重启及回滚；按测试反馈进行缺陷修复。

## 已取消的需求

2026-12-26 曾讨论通过 Supernode 按 Community 和 Edge 控制 Edge 间 P2P 直连；**用户已取消该需求**。未实施直连功能，不作为待开发项目。当前 Edge 间流量仍经 Supernode 转发，`allow-edge-to-edge` 控制的是是否允许节点间转发通信，不是 P2P 直连开关。除非用户重新提出，否则不要启动该功能的设计或开发。

部署与维护参见 [首页](README.md) 和 [安装手册索引](INSTALL.md)。
