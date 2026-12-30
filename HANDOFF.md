# 项目交接

## 当前基线

- `main` 是默认分支及长期测试基线；`central` 保留为开发分支。不得未经验证合并上游 `dev`。
- [v3.0-central.1-dev.12](https://github.com/soliloquies/n2n-v3.0-central/releases/tag/v3.0-central.1-dev.12) 为 Linux x86-64 Long-term Testing prerelease，并非正式生产版。完整验证记录及待办见 [DEVELOPMENT_STATUS.md](DEVELOPMENT_STATUS.md)。
- 后续重点：实际目标主机、ISP 网络及长期稳定性测试，覆盖 UDP/TCP 切换、多 Edge、重启及回滚；按测试反馈进行缺陷修复。

## 已重新启动的可选 P2P 需求

用户已明确重新授权开发、测试通过后并入 main 并发布开发预发行版。
默认保持纯 Supernode 中继。P2P 仅在可信的全局、Community、双方 Edge
均授权时可用；不增加 Base Community，不给 Supernode 增加虚拟 IP。
设计与安全边界见 [Optional P2P](docs/central-p2p.md)。

部署与维护参见 [首页](README.md) 和 [安装手册索引](INSTALL.md)。
