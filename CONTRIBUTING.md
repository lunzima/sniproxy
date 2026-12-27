# 参与贡献

## 准备环境

```bash
git clone https://github.com/lunzima/sniproxy.git
cd sniproxy
go mod download
go build ./cmd/sniproxy ./cmd/dns46
go test ./...
```

`go.mod` 声明 Go 1.23.4，普通构建需要 Go 1.23.4 或更新版本，并另行安装 git。发布构建和容器镜像使用 Go 1.26，并启用 `GOEXPERIMENT=goroutineleakprofile,jsonv2`：goroutine 泄漏剖析依赖前者，`jsonv2` 是新的 JSON 实现。用较旧版本的 Go 构建时没有泄漏剖析功能，代理和 DNS 功能不受影响。

## 修改流程

从主分支新建分支，完成修改和测试后提交 Pull Request。分支名要说明改动，例如 `fix/dns-timeout` 或 `feature/doq-support`。提交信息用祈使句，例如 `Add X`，不要写成 `Added X`；首行不超过 50 个字符，有对应 issue 时注明编号。提交前变基到最新主分支；在 PR 中写清改动与原因，并确认 CI 通过。

## 测试

```bash
go test ./...                                      # 全部测试
go test -cover ./...                               # 统计覆盖率
go test -run TestDNSClient_lookupDomain4 ./pkg/    # 单个测试
```

新增行为要配测试，适合表驱动的地方用表驱动，错误路径也要覆盖。透明代理、DNS46 和缓存相关的改动还应检查对应包的测试：

```bash
go test ./pkg ./pkg/dns46 ./pkg/ecs ./pkg/acl ./pkg/doh
```

## 代码风格

提交前运行 `gofmt`、`go vet ./...` 和 `golangci-lint run`，不要留下警告。代码遵循 [Effective Go](https://go.dev/doc/effective_go)。导出的符号要有 godoc 注释，说明它做什么、有什么约束，不写改动历史。注释用中文或英文都可以，同一个文件内保持一致。

## 报问题与提需求

在 GitHub 提 issue。报缺陷时写清操作步骤、实际结果、预期结果、操作系统和 Go 版本，并附上把 `log_level` 设为 `debug` 后的相关日志。贴日志前删掉公网地址、账号和密钥等敏感信息。
