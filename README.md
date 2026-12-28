# sniproxy

本项目是 [mosajjal/sniproxy](https://github.com/mosajjal/sniproxy) 的独立分支，基于上游 v2.5.0，`go.mod` 声明 Go 1.23.4。一个二进制文件同时提供 DNS 服务和 SNI/HTTP 代理；另有透明 TPROXY 模式和配套的 DNS46 辅助程序。

上游来源和许可证说明见 [UPSTREAM.md](UPSTREAM.md) 与 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

## 功能

- DNS 服务支持 UDP、TCP、DoT、DoQ 和 DoH。
- HTTP/HTTPS 代理支持多端口监听，按 SNI 或 Host 头转发。
- ACL 支持域名表、CIDR、MaxMind GeoIP 和按域名覆盖目标地址。
- 可选 SOCKS5 上游代理；支持多出口地址轮换和 IPv4/IPv6 优先级设置。
- Prometheus 指标和 pprof 调试端点。
- `transparent.enabled: true` 时进入透明 TPROXY 模式，不启动普通的 HTTP/HTTPS/DNS 监听。
- `dns46` 命令为只有 AAAA 记录的域名合成 A 记录，让客户端连到透明代理。
- `general.edns_client_subnet` 为上游 DNS 查询附加 RFC 7871 ECS 选项。
- 可选 goroutine 泄漏剖析，需要 Go 1.26 的 `GOEXPERIMENT` 发布构建；普通构建没有该功能。

## 普通模式

1. 客户端向 sniproxy 查询 `example.com`。
2. sniproxy 用 ACL 判断该域名是否走代理。
3. 需要代理时，DNS 回答返回本机的公网地址；客户端随后连接本机 80 或 443 端口。
4. sniproxy 从 TLS ClientHello 读取 SNI，或从 HTTP 请求读取 Host 头，解析真实目标后双向转发。
5. 不需要代理的域名，DNS 查询转给上游并返回真实地址。

`general.sni_dns_aliases` 可以在保持客户端 SNI 不变的前提下，改用另一个域名查目标地址。精确域名优先于通配域名，通配域名按最长后缀匹配；匹配不区分大小写，只应用一次。别名只影响 DNS 查询，不改变 DNS 应答和明文 HTTP；已有的 ACL 目标覆盖优先。

## 透明 TPROXY 模式

透明模式接管原目的端口为 443 的 TCP 和 UDP 流量，通过 Linux TPROXY 转给监听套接字（默认 8443）。TCP 从 TLS ClientHello 读取 SNI；UDP 处理 QUIC v1/v2 的 Initial，支持分片的 ClientHello。目标地址按 SNI 重新解析，不要求与客户端原始目的地址相同。

不是 TLS、没有有效 SNI 的 TCP 流量，以及不是 QUIC v1/v2 Initial 的 UDP 流量，不改写目标，直接透传到客户端连接或发送时的原始目的地址，数据内容保持不变。TCP 最多等待首字节 1 秒，客户端保持静默时按服务端先发的协议处理。已识别为 QUIC Initial 但取不到可用 SNI 或命中 `override` 时，仍按原规则让客户端回退 TCP。`transparent.tcp_passthrough` 和 `transparent.udp_passthrough` 分别控制这两类透传，默认均为 `true`；关闭后对应的不可识别流量按拒绝处理。

- 目标地址由 A/AAAA 查询得到，按 `preferred_version` 交错排列，首选族在前；`ipv4only` / `ipv6only` 不做跨族回退。首选地址不可用时尝试同族和另一族的其他地址。TCP 受并发连接上限和握手期限约束。
- DNS 结果按域名缓存：首次解析只保留约 1 秒；TCP 完成完整 TLS 握手或 UDP 收到合法 QUIC v1/v2 服务端回复后，延长到自确认起 120 秒。已确认的缓存不会因后续连接失败而缩短，同一域名的并发查询会合并。
- ACL、`sni_dns_aliases` 和 `override` 在透明路径的 SNI/QUIC 代理流量上生效。`override` 在 TCP 上使用指定目标，在 QUIC 上让客户端回退到 TCP。原样透传的流量不做 ACL 判定，也不更新 DNS 缓存；透传目标仍检查 `allow_conn_to_local`，本机、私有地址和 `source_addr` 中的地址默认拒绝。
- 透明模式不支持 `upstream_socks5`。

最小透明模式配置：

```yaml
general:
  upstream_dns: udp://1.1.1.1:53
  edns_client_subnet: 203.0.113.10/32
  preferred_version: ipv6
  public_ipv4: 203.0.113.10
  public_ipv6: 2001:db8::10
  allow_conn_to_local: false

transparent:
  enabled: true
  tcp_listen: 0.0.0.0:8443
  udp_listen: 0.0.0.0:8443
  udp_idle_timeout: 90s
  udp_max_sessions: 4096
  tcp_max_connections: 4096
  tcp_passthrough: true
  udp_passthrough: true
```

透明模式需要 Linux 的 TPROXY 支持，以及 `CAP_NET_ADMIN`、`CAP_NET_RAW` 能力。入口重定向、策略路由和 DNS 改投规则需要按实际网络自行配置。

## DNS46

`dns46` 位于客户端和主 DNS 解析器之间，接收 A 查询并转发给主解析器。`-primary` 指定主解析器的地址，默认 `127.0.0.1:53`。`dns46` 不依赖 dnsmasq 的进程、配置或管理接口；任何标准递归 DNS 解析器，只要配置为不返回 AAAA 记录（例如启用 AAAA 过滤的 dnsmasq 或 Unbound），都可以放在这个位置。

默认只监听 `127.0.0.1:5354`，把查询转给 `127.0.0.1:53` 的主解析器，直查 AAAA 时使用 `1.1.1.1:53` 和 `8.8.8.8:53`，不附加 ECS。主解析器返回 `NOERROR` 且回答中没有 A 记录时，`dns46` 才向 `-upstreams` 直接查询 AAAA 并合成 A 记录；已有 A、非 A 查询和其他响应都按主解析器的原回答返回。

- 上游返回 AAAA 时，保留 CNAME 链和原 TTL，按 AAAA 记录名各合成一条 A 记录，地址取 `-synthetic`（默认 `198.19.0.1`）；合成 A 的 TTL 不超过 `-synthetic-ttl`（默认 30 秒），回答的 AD 位清零。
- 查不到 AAAA 时返回主解析器的原回答。非 A 查询、NXDOMAIN 和已有 A 的回答不作改动。
- AAAA 正向回答按记录 TTL 与 `-synthetic-ttl`（默认 30 秒）的较小值缓存，剩余 TTL 同步递减；没有 AAAA 的 `NOERROR` 回答缓存 5 秒。同一域名的并发 AAAA 未命中合并成一次上游查询。
- 向上游直查 AAAA 时附加 EDNS0 和 `-ecs-subnet` 指定的 ECS 选项；转发给主解析器的查询保持原样。
- 不做 DNSSEC 验证；缓存是单进程内存缓存，重启后清空。默认不从 53 端口提供服务。

## 安装

源码仓库为 `github.com/lunzima/sniproxy`，Go 模块路径为 `github.com/lunzima/sniproxy/v2`。可以通过 Go 模块、容器镜像或安装脚本安装，也可以按下一节从源码构建：

```bash
go install github.com/lunzima/sniproxy/v2/cmd/sniproxy@latest
go install github.com/lunzima/sniproxy/v2/cmd/dns46@latest
docker run -d --pull always -p 80:80 -p 443:443 -p 53:53/udp \
  -v "$(pwd)/config.yaml:/tmp/config.yaml" \
  ghcr.io/lunzima/sniproxy:latest --config /tmp/config.yaml
```

`go install` 拉取对应模块版本，容器运行时拉取 `ghcr.io/lunzima/sniproxy:latest`。`install.sh` 安装普通模式，从 `lunzima/sniproxy` 的 Releases 下载二进制，支持 `x86_64` 和 `aarch64` 的 Linux。

## 构建与测试

`go.mod` 声明 Go 1.23.4。本地构建和测试：

```bash
go build ./cmd/sniproxy ./cmd/dns46
go test ./...
```

发布工作流、镜像构建和 goroutine 泄漏剖析使用 Go 1.26，并设置 `GOEXPERIMENT=goroutineleakprofile,jsonv2`。用 Go 1.23.4 至 1.25 构建时，代理和 DNS 功能可以正常使用，但这套泄漏剖析不可用。

命令行示例：

```bash
sniproxy --config config.yaml
sniproxy --defaultconfig > config.yaml

dns46 -listen 127.0.0.1:5354 \
  -primary 127.0.0.1:53 \
  -upstreams 1.1.1.1:53,8.8.8.8:53 \
  -ecs-subnet 203.0.113.10/32
```

部署时可以用命令行参数覆盖监听地址、主解析器、直查上游和 ECS 前缀。不传参数时使用 DNS46 节的默认值，其中 ECS 默认为空。

所有配置项及注释见 [cmd/sniproxy/config.defaults.yaml](cmd/sniproxy/config.defaults.yaml)。普通模式的 80/443/53 端口约定和 DoH/DoT/DoQ 监听、ACL 优先级等与上游一致；`transparent` 和 `edns_client_subnet` 是本分支新增项。环境变量覆盖仍使用 `SNIPROXY_` 前缀，嵌套键之间用两个下划线，例如 `SNIPROXY_GENERAL__BIND_DNS_OVER_UDP=0.0.0.0:5555`。

## 性能剖析

`--prof` 支持 `cpu`、`mem`、`block`、`mutex`、`trace`、`threadcreate`、`goroutine`、`goroutineleak` 和 `clock`。`bind_pprof` 打开 `/debug/pprof/`；`goroutine_leak_interval` 定期输出泄漏数量并记日志。只有用 `GOEXPERIMENT=goroutineleakprofile` 构建时 `goroutineleak` 才可用；未启用时启动打印警告，首个检测周期记录错误日志并停用检测。pprof 监听器能读取堆栈并触发高开销采样，应只绑定回环地址。检测基于可达性：仍被全局变量或其他运行中 goroutine 引用的阻塞 goroutine 不会被报告。

## 已知限制

- 透明模式只处理 TCP/UDP 443；非 TLS 的 TCP 流量和非 QUIC v1/v2 Initial 的 UDP 流量直接透传。QUIC 只代理 v1/v2，无法取得 SNI 或命中 `override` 时会让客户端回退 TCP，个别客户端可能不回退。
- DNS46 所有纯 AAAA 域名共用一个合成地址；不支持 DoH/DoT；AAAA 查询失败时退回主解析器的原回答。
- 透明模式的指标只监听配置的 `bind_prometheus` 地址；日志默认写到标准错误或 journald，不负责轮转。

## 许可证

本项目按 BSD 2-Clause 许可证发布，见 [LICENSE](LICENSE)。原始版权归 Jioh L. Jung（2014）和 Ali (mosajjal)（2025）所有，本分支的修改版权为 Lunzima（2026）。

`pkg/https_sni.go` 使用 Apache-2.0；`pkg/doh` 中带许可头的源码使用 MIT（Copyright (C) 2017-2018 Star Brilliant）。第三方 Go 模块清单见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
