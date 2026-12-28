# 上游来源与许可证

sniproxy 是 [mosajjal/sniproxy](https://github.com/mosajjal/sniproxy) 的独立分支，源码基于上游 v2.5.0。上游项目延续自 [byosh](https://github.com/mosajjal/byosh) 和 [SimpleSNIProxy](https://github.com/ziozzang/SimpleSNIProxy)。

- 项目仓库：`github.com/lunzima/sniproxy`
- Go 模块路径：`github.com/lunzima/sniproxy/v2`
- 上游仓库：`github.com/mosajjal/sniproxy`

## 代码来源

普通模式的 DNS、DoT、DoQ、DoH、HTTP/HTTPS 代理、ACL、配置加载和命令行沿用上游实现。本项目直接使用上游 v2.5.0 的源文件；需要调整时在原文件上修改，不另写一套并行实现。模块依赖保留在 Go 1.23.4 对应的版本集，便于用 Go 1.23.4 及以上工具链构建。

本分支新增透明 TPROXY 模式、DNS46、EDNS Client Subnet 选项、DNS 结果条件缓存和 QUIC Initial 解析。相关行为见 [README.md](README.md)。

兼容上游的边界：普通模式的监听端口、ACL 语义和协议处理与上游保持一致；配置键基本沿用上游，只有 `bind_prometheus` 按默认配置里的键名对齐。透明模式只在 `transparent.enabled: true` 时接管 TCP/UDP 443；TLS/QUIC 代理路径复用同一套 ACL 判断，无法识别为带 SNI 的 TLS ClientHello 的 TCP 流量和非 QUIC Initial 的 UDP 流量默认原样透传到原始目的地址，可分别用 `transparent.tcp_passthrough` 和 `transparent.udp_passthrough` 关闭。`pkg/dns.go` 仍依赖上游作者的独立库 `github.com/mosajjal/doqd`。

## 许可证与版权

本项目沿用上游的 BSD 2-Clause 许可证，正文见 [LICENSE](LICENSE)。

- 原始版权 `Copyright (c) 2014, Jioh L. Jung` 保留。
- 上游 v2.5.0 的版权行只写了年份 `Copyright (c) 2025`，本项目按上游仓库所有者和提交作者补全为 `Ali (mosajjal)`。
- 本分支修改部分版权为 `Modifications Copyright (c) 2026, Lunzima`，同样按 BSD 2-Clause 发布。

带单独许可证的文件保留各自条款：

- `pkg/https_sni.go`：Copyright 2017 Paul Tagliamonte，Apache-2.0；文件头保留原声明，并注明 2026 年由 Lunzima 修改。
- `pkg/doh`：带版权声明的源码为 Copyright (C) 2017-2018 Star Brilliant，MIT。

`sniproxy` 和 `dns46` 链接的第三方 Go 模块均为 MIT、BSD、Apache-2.0、ISC 或同类宽松许可证，完整清单见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 名称与链接

项目仓库、Go 模块、安装脚本、容器镜像和发布产物统一使用 `lunzima/sniproxy`。
