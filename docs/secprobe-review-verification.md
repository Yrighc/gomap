# secprobe review 修复与验证记录

日期：2026-11-27

范围：通用凭据并发改造 review 的 9 项问题。未提交或发布；不涉及其他扫描实现或共享依赖变更。

## 修复对应关系

| Review 项 | 修复位置 | 回归证据 |
|---|---|---|
| port -weak 跨目标丢失取消 | `cmd/main.go`：资产扫描后建立一次安全阶段 context；后续候选报告 canceled、不调用认证器；保留所有资产/CSV 输出后退出 1 | `TestRunPortWeakCancellationPreservesLaterAssetsAndFlushesBeforeExit`；另以真实 SIGINT + 本地 SSH 静默端口验证 |
| Windows 不支持向自身发送 Interrupt | `cmd/main.go` / `cmd/main_test.go`：注入安全阶段 context 工厂，测试直接取消该 context | `TestRunWeakStopsBeforeSecprobeWhenDiscoveryCanceled`；Windows 测试编译通过，未宣称 Windows 运行验证 |
| 资产隔离验收缺失 | `cmd/weak_isolation_test.go`、`pkg/secprobe/isolation_test.go` | `TestRunPortWeakAssetIsolation`：TCP/UDP、Pn、nf、JSONL、CSV、verbose，paired Scanner 参数/调用次数、资产深比较、weak 参数独立性；SDK Services/资产/凭据输入不变性及连接关闭测试 |
| 文档仍承诺旧兼容入口 | `docs/secprobe-third-party-migration-guide.md` | 移除旧 Register/Lookup/adapter 仍可用、无感升级等声明，明确迁移并发语义和 Status/ErrorCode |
| MongoDB SASL 超时误判为拒绝 | `internal/secprobe/mongodb/auth_once.go` | `TestSASLFailuresPreserveUnderlyingCause`：超时、取消、EOF、网络、未知挑战与明确拒绝分开；`TestSASLTimeoutStopsCredentialLoopAndUnauthorizedFallback` 验证真实 provider 调用链进入 engine 后中止且关闭 client，不继续字典/未授权回退 |
| ZooKeeper 按不可信 count 分配 | `internal/secprobe/zookeeper/unauthorized_once.go` | `TestStringArrayRejectsImpossibleCountBeforeAllocation`、`TestStringArrayBounds`：先按剩余帧字节验证 count，再分配；覆盖最大 count、非法负数与长度边界 |
| provider 调用前超时丢失 | `pkg/secprobe/engine/runner.go` | `TestExpiredOperationBeforeProviderIsInterrupted`：凭据及未授权阶段均 interrupted/timeout，Attempted=false；未授权不加载字典 |
| loader 返回覆盖父取消 | `pkg/secprobe/engine/runner.go` | `TestCancellationDuringCredentialLoadingWins`：空凭据、加载错误、有凭据三种返回均 canceled，不调用 provider |
| 未拒绝旧 per_host scope | `pkg/secprobe/engine/runner.go` | `TestUnsupportedScopeRejectedWithoutLoadingOrCalling`：per_host、未知、空 scope 均配置错误；其他合法 candidate 可继续 |

上述 engine、MongoDB、ZooKeeper 缺陷测试已确认修复前失败、修复后通过；CLI 跨目标取消也完成 red/green 验证。

## 实际验证

- `go test -race -count=1 -timeout 120s -json ./...`：829 个测试事件通过（含子测试），0 失败，20 个测试跳过；42 个有测试包通过，11 个包无测试文件。
- engine 与 MongoDB/ZooKeeper 定向 race 各重复 3 次通过；SDK/CLI 定向 race 通过。
- `go vet ./...`、`git diff --check`、library 示例编译、单文件 root/weak/port help 通过。
- `CGO_ENABLED=0`，Linux/macOS/Windows × amd64/arm64 的全仓测试编译通过，使用 `go test -exec=/usr/bin/true ./...` **仅编译，不执行跨平台测试**。
- 真实 macOS SIGINT 本地复验：`port -ips 127.0.0.1,localhost -Pn -nf -weak ...`，首个认证开始后取消；认证连接数 1，资产记录 2，两个 security 状态均 canceled，第二目标 Attempted=0，退出码 1。
- 受保护源码与 `go.mod` / `go.sum` 无 diff；`go list -deps ./pkg/assetprobe` 不包含 secprobe 依赖。单文件 CLI 的资产扫描 context/参数未改。

## 未运行项与边界

20 个跳过项不是全部“外部集成”：包括未启用的 secprobe/主机发现集成用例、两个不适用的主机发现模式矩阵子测试，以及无法绑定本地 636 端口的 LDAP TLS 用例。不得将跳过项计为通过。

未执行外部设备扫描、容器集成、性能 benchmark 或 Windows/Linux 运行测试；不以本次本地验证宣称这些环境已通过。
