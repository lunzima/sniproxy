# 第三方组件声明

本项目按 BSD 2-Clause 许可证发布，正文见 [LICENSE](LICENSE)：
Copyright (c) 2014, Jioh L. Jung; Copyright (c) 2025, Ali (mosajjal); modifications Copyright (c) 2026, Lunzima。

## 随项目携带的源码

- `pkg/https_sni.go`：Copyright 2017 Paul Tagliamonte，Apache-2.0；2026 年由 Lunzima 修改，许可声明见文件头。
- `pkg/doh`：DNS-over-HTTPS 代码；带 Copyright (C) 2017-2018 Star Brilliant 声明的源文件使用 MIT 许可证。
- 从上游 sniproxy v2.5.0 同步的文件沿用上游 BSD 2-Clause 许可证，来源和许可见 [UPSTREAM.md](UPSTREAM.md)。

## 链接进二进制的 Go 模块

下表是 `go list -deps ./cmd/sniproxy ./cmd/dns46` 在 `linux`、`windows`、`darwin` 下报告的运行时依赖及 `go.mod` 选定的版本，共 62 个模块。Linux 和 macOS 各链接 61 个，Windows 链接 61 个：`github.com/prometheus/procfs` 只用于非 Windows 平台，`github.com/inconshreveable/mousetrap` 只用于 Windows。每个模块的许可全文保留在其源码目录中。

| 模块 | 版本 | 许可证 |
| --- | --- | --- |
| github.com/beorn7/perks | v1.0.1 | MIT |
| github.com/cespare/xxhash/v2 | v2.3.0 | MIT |
| github.com/cisco/go-hpke | v0.0.0-20210215210317-01c430f1f302 | BSD-2-Clause |
| github.com/cisco/go-tls-syntax | v0.0.0-20200617162716-46b0cfb76b9b | BSD-2-Clause |
| github.com/cloudflare/circl | v1.5.0 | BSD-3-Clause |
| github.com/cloudflare/odoh-go | v1.0.0 | MIT |
| github.com/deathowl/go-metrics-prometheus | v0.0.0-20221009205350-f2a1482ba35b | Apache-2.0 |
| github.com/dgryski/go-rendezvous | v0.0.0-20200823014737-9f7001d12a5f | MIT |
| github.com/felixge/fgprof | v0.9.3 | MIT |
| github.com/felixge/httpsnoop | v1.0.4 | MIT |
| github.com/folbricht/routedns | v0.1.87 | BSD-3-Clause |
| github.com/fsnotify/fsnotify | v1.8.0 | BSD-3-Clause |
| github.com/golang-collections/collections | v0.0.0-20130729185459-604e922904d3 | MIT |
| github.com/google/pprof | v0.0.0-20241210010833-40e02aabc2ad | Apache-2.0 |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause |
| github.com/gorilla/handlers | v1.5.2 | BSD-3-Clause |
| github.com/inconshreveable/mousetrap | v1.1.0 | Apache-2.0 |
| github.com/infobloxopen/go-trees | v0.0.0-20221216143356-66ceba885ebc | Apache-2.0 |
| github.com/jtacoma/uritemplates | v1.0.0 | BSD-3-Clause |
| github.com/klauspost/compress | v1.17.11 | BSD-3-Clause |
| github.com/knadh/koanf | v1.5.0 | MIT |
| github.com/m13253/dns-over-https/v2 | v2.3.7 | MIT |
| github.com/mattn/go-colorable | v0.1.13 | MIT |
| github.com/mattn/go-isatty | v0.0.20 | MIT |
| github.com/miekg/dns | v1.1.62 | BSD-3-Clause |
| github.com/mitchellh/copystructure | v1.2.0 | MIT |
| github.com/mitchellh/mapstructure | v1.5.0 | MIT |
| github.com/mitchellh/reflectwalk | v1.0.2 | MIT |
| github.com/mosajjal/doqd | v0.0.0-20230911082614-66fb2db2687f | Apache-2.0 |
| github.com/munnerz/goautoneg | v0.0.0-20191010083416-a7dc8b61c822 | BSD-3-Clause |
| github.com/oschwald/maxminddb-golang | v1.13.1 | ISC |
| github.com/patrickmn/go-cache | v2.1.0+incompatible | MIT |
| github.com/pion/dtls/v2 | v2.2.12 | MIT |
| github.com/pion/logging | v0.2.2 | MIT |
| github.com/pion/transport/v2 | v2.2.10 | MIT |
| github.com/pkg/errors | v0.9.1 | BSD-2-Clause |
| github.com/pkg/profile | v1.7.0 | BSD-2-Clause |
| github.com/prometheus/client_golang | v1.20.5 | Apache-2.0 |
| github.com/prometheus/client_model | v0.6.1 | Apache-2.0 |
| github.com/prometheus/common | v0.61.0 | Apache-2.0 |
| github.com/prometheus/procfs | v0.15.1 | Apache-2.0 |
| github.com/quic-go/qpack | v0.5.1 | MIT |
| github.com/quic-go/quic-go | v0.48.2 | MIT |
| github.com/RackSec/srslog | v0.0.0-20180709174129-a4725f04ec91 | BSD-3-Clause |
| github.com/rcrowley/go-metrics | v0.0.0-20201227073835-cf1acfcdf475 | BSD-2-Clause |
| github.com/redis/go-redis/v9 | v9.7.0 | BSD-2-Clause |
| github.com/rs/zerolog | v1.33.0 | MIT |
| github.com/sirupsen/logrus | v1.9.3 | MIT |
| github.com/spf13/cobra | v1.8.1 | Apache-2.0 |
| github.com/spf13/pflag | v1.0.5 | BSD-3-Clause |
| github.com/txthinking/runnergroup | v0.0.0-20241229123329-7b873ad00768 | MIT |
| github.com/txthinking/socks5 | v0.0.0-20230325130024-4230056ae301 | MIT |
| github.com/yl2chen/cidranger | v1.0.2 | MIT |
| git.schwanenlied.me/yawning/x448.git | v0.0.0-20170617130356-01b048fb03d6 | MIT |
| golang.org/x/crypto | v0.31.0 | BSD-3-Clause |
| golang.org/x/exp | v0.0.0-20241217172543-b2144cdd0a67 | BSD-3-Clause |
| golang.org/x/net | v0.33.0 | BSD-3-Clause |
| golang.org/x/sys | v0.28.0 | BSD-3-Clause |
| golang.org/x/text | v0.21.0 | BSD-3-Clause |
| google.golang.org/protobuf | v1.36.1 | BSD-3-Clause |
| gopkg.in/yaml.v3 | v3.0.1 | MIT/Apache-2.0 (dual) |
| inet.af/tcpproxy | v0.0.0-20231102063150-2862066fc2a9 | Apache-2.0 |

合计：MIT 26 个，BSD-3-Clause 17 个，BSD-2-Clause 6 个，Apache-2.0 11 个，ISC 1 个，MIT/Apache-2.0 双许可 1 个。两个二进制均未链接 GPL、LGPL、AGPL 或 MPL 许可的模块。
