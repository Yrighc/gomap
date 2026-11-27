# secprobe 三方接入升级迁移指南

更新日期：2026-11-27

## 1. 文档目的

本文面向以库形式集成 `secprobe` 的三方调用方和协议扩展方，说明通用凭据并发改造后的接入方式。本次弱口令 API 不保留整批 Prober 或旧结果格式兼容层；该变更不涉及其他扫描能力的兼容契约。

本文重点回答三个问题：

- 这轮 phase 到底改了什么。
- 现有三方调用代码是否需要修改。
- 如果你是协议扩展方，今后应该按什么方式继续接入。

## 2. 本轮调整的本质

本轮不是单纯“又加了几个协议”，而是把 `secprobe` 的运行模型进一步收口成：

`metadata -> planner -> engine -> provider`

也就是：

- `metadata`
  - 负责描述协议静态信息，例如协议名、别名、端口、能力、默认用户与共享密码源
- `planner`
  - 负责把候选目标与运行参数编译成执行计划
- `engine`
  - 负责统一执行顺序、停止条件、错误分类与结果归并
- `provider`
  - 负责单次原子协议动作，例如“一次认证尝试”或“一次未授权确认”

同时弱口令候选侧已经进一步收口成：

`metadata.dictionary -> credential profile -> generator -> engine`

这意味着当前默认内置路径已经不再以“是否存在一个 legacy batch prober”作为主心智模型，而是以：

- 是否有协议元数据
- 是否注册了对应 capability 的 provider
- 候选是否能由 generator 成功生成

来决定协议是否真正可执行。

## 3. 本轮改造核心架构

当前统一执行模型已经收敛为：

- 内置与外部 `credential` / `unauthorized` 协议全部通过 `RegisterAtomicCredential(...)` / `RegisterAtomicUnauthorized(...)` 注册原子能力
- `Run` / `RunWithRegistry` 统一走 `planner -> engine -> atomic provider` 主链路，共享全局并发上限 `Concurrency` 与目标服务额度 `PerTargetConcurrency`
- 旧版整批 `Prober` 接口与 `Registry.Register(...)` 兼容适配器已移除

## 4. 对调用方的影响

### 4.1 直接调用方

使用 `BuildCandidates`、`Run`、`RunWithRegistry`、`DefaultRegistry`、`CredentialProbeOptions` 时：

- `Concurrency` 表示全局在途操作上限（默认 `10`）
- 新增 `PerTargetConcurrency`（`0` 按协议 `lockout_risk` 默认额度 `high=1 / medium=3 / low=10`，正数显式覆盖）
- 返回 `SecurityResult` 直接提供结构化 `Status`（`completed` / `matched` / `interrupted` / `canceled` / `skipped`）与 `ErrorCode`，不再使用旧的隐藏 `Stage` / `SkipReason` / `FailureReason` 字段

### 4.2 协议扩展方

所有扩展方均通过原子接口接入：

- `RegisterAtomicCredential(...)`
- `RegisterAtomicUnauthorized(...)`

并满足实例并发安全、每次调用隔离连接/状态、响应 `ctx` deadline/cancel 与完成资源回收的契约。旧整批 `Registry.Register(Prober)` 接口已移除。

## 5. 两种接入方式与已移除模式

### 5.1 方式一：直接调用型

适用场景：

- 你不扩协议
- 只想直接调用内置能力
- 只关心输出结果，不关心内部执行模型

推荐写法：

```go
package main

import (
    "context"
    "time"

    "github.com/yrighc/gomap/pkg/secprobe"
)

func run(candidates []secprobe.SecurityCandidate) secprobe.RunResult {
    return secprobe.Run(context.Background(), candidates, secprobe.CredentialProbeOptions{
        Timeout:            5 * time.Second,
        Concurrency:        10,
        StopOnSuccess:      true,
        EnableUnauthorized: true,
        EnableEnrichment:   true,
    })
}
```

升级建议：

- `Run` 调用形式保留，但必须更新并发参数含义及 `Status` / `ErrorCode` 的消费逻辑
- 删除对已移除的 `Registry.Lookup(..., kind)` 整批接口的依赖
- 如果你只需要执行结果，优先使用 `Run` / `RunWithRegistry`，不要依赖 registry 内部实现细节

### 5.2 方式二：provider 扩展型

适用场景：

- 你要新增私有协议
- 你要接入自定义认证器
- 你希望和当前 engine 主路径保持一致

这是当前推荐的三方扩展方式。

推荐写法：

```go
package main

import (
    "context"

    "github.com/yrighc/gomap/pkg/secprobe"
    myproto "github.com/your-org/your-project/internal/secprobe/myproto"
)

func run(candidates []secprobe.SecurityCandidate) secprobe.RunResult {
    r := secprobe.NewRegistry()
    secprobe.RegisterDefaultProbers(r)

    r.RegisterAtomicCredential("myproto", myproto.NewAuthenticator(nil))
    r.RegisterAtomicUnauthorized("myproto", myproto.NewUnauthorizedChecker(nil))

    return secprobe.RunWithRegistry(context.Background(), r, candidates, secprobe.CredentialProbeOptions{
        EnableUnauthorized: true,
        StopOnSuccess:      true,
    })
}
```

这条路径的优点是：

- 与当前 builtin 主执行链一致
- 停止条件、错误分类、结果归并统一由 engine 控制
- provider 只需要实现单次动作，职责边界更清晰
- 不会把 loop、重试和停止策略重新散落回协议实现里

适配原则：

- `Credential` provider 只负责一次 `AuthenticateOnce`
- `Unauthorized` provider 只负责一次 `CheckUnauthorizedOnce`
- 字典循环、停止条件、能力顺序由 engine 决定

如果你要参考当前仓库里的真实样板，建议优先看：

- `internal/secprobe/imap/auth_once.go`
- `internal/secprobe/pop3/auth_once.go`
- `internal/secprobe/ldap/auth_once.go`
- `internal/secprobe/kafka/auth_once.go`
- `internal/secprobe/activemq/auth_once.go`
- `internal/secprobe/zabbix/auth_once.go`
- `internal/secprobe/neo4j/auth_once.go`

这些协议分别覆盖了：

- 文本协议显式 TLS 端口
- DN 风格用户名
- 二进制协议最小握手
- 统一错误分类回传

对三方扩展方来说，这比继续参考历史 batch prober 更接近当前推荐模型。

### 5.2.1 P2 HTTP/API Credential 子层

当前 `zabbix`、`neo4j` 通过 `internal/secprobe/httpauth` 复用 HTTP 登录辅助逻辑，
但对外仍然只是普通 `credential` provider。

这意味着三方扩展方如果需要接类似协议，应优先：

1. 保持 `RegisterAtomicCredential(...)`
2. 在 provider 内复用 HTTP helper
3. 由 provider 自己定义固定登录 endpoint 与成功判定
4. 不新增顶层 capability

### 5.3 已移除的整批 Prober 模式

旧的整批 `Registry.Register(Prober)` 接口与适配器已移除；所有外部扩展应直接拆成 `AuthenticateOnce` / `CheckUnauthorizedOnce` 原子 provider 注册。

## 6. 老写法与新写法对照

### 6.1 只调用内置能力

老写法：

```go
out := secprobe.Run(ctx, candidates, opts)
```

新写法：

```go
out := secprobe.Run(ctx, candidates, opts)
```

结论：

- `Run(ctx, candidates, opts)` 调用形式不变，不代表旧 API/JSON 契约兼容
- `Concurrency` 改为全局在途操作上限，`PerTargetConcurrency` 控制目标服务额度
- 按新版 `Status` / `ErrorCode` 区分完成与未完成，不能仅以 `Success=false` 判断无弱口令

### 6.2 注册自定义协议

旧写法（已移除）：

```go
r := secprobe.NewRegistry()
r.Register(myProber)
```

统一写法：

```go
r := secprobe.NewRegistry()
r.RegisterAtomicCredential("myproto", myAuthenticator)
r.RegisterAtomicUnauthorized("myproto", myUnauthorizedChecker)
```

### 6.3 判断协议是否“被支持”

一个协议是否可执行，以 metadata 与原子 provider 注册结果为准，不再存在旧的 `Lookup(..., kind)` 整批查询接口。

## 7. 三方库形式引用时的更新适配方式

如果你是通过 `go get` 方式把 `gomap` 作为依赖集成，建议按下面三类情况处理。

### 7.1 你只是业务调用方

建议：

- 保持原有 `Run` / `RunWithRegistry` 调用
- 升级后重点回归结果是否符合预期
- 不要依赖 `Registry` 的内部查找行为做 capability 推断

重点回归项：

- `EnableUnauthorized` 开关是否仍符合预期
- `StopOnSuccess` 是否仍符合预期
- 命中结果的 `FindingType`、`Evidence`、`Username`、`Password` 是否符合预期
- 未显式传入 `Credentials` 时，默认候选是否来自内置共享密码池

### 7.2 你维护私有协议扩展

建议：

- 新增协议优先直接写 atomic provider
- 在自己的封装层里保留一层 registry 装配函数
- 明确把“协议实现”和“装配入口”分开维护

推荐结构：

- `internal/secprobe/myproto/authenticator.go`
- `internal/secprobe/myproto/unauthorized.go`
- `pkg/yourwrapper/secprobe_registry.go`

装配层示例：

```go
func RegisterMySecprobe(r *secprobe.Registry) {
    if r == nil {
        return
    }
    r.RegisterAtomicCredential("myproto", myproto.NewAuthenticator(nil))
    r.RegisterAtomicUnauthorized("myproto", myproto.NewUnauthorizedChecker(nil))
}
```

如果你的私有协议也需要默认弱口令候选生成能力，当前建议同步维护：

- 一份协议 metadata
- 必要的 `default_users` / `extra_passwords` / `default_pairs`
- 一个 atomic provider

也就是让私有协议尽量和内置协议保持同一条链路：

`metadata -> generator -> engine -> provider`

### 7.3 迁移历史 prober 扩展

直接将旧 prober 拆分为单次原子 `AuthenticateOnce` / `CheckUnauthorizedOnce` provider，通过 `RegisterAtomicCredential` / `RegisterAtomicUnauthorized` 注册，由共享 `engine` 统一负责并发控制、停止策略、超时取消与 `Status`/`ErrorCode` 归约。

## 8. 本轮后默认内置能力的维护方式

当前弱口令引擎建议按下面方式维护：

- 协议静态信息放在 metadata
- 候选生成策略放在 dictionary metadata + generator
- 执行计划由 planner 统一生成
- 执行控制由 engine 统一负责
- 协议单次动作由 provider 负责
- 只有确实无法模板化、必须真实状态交互的协议逻辑，才继续保留 code-backed 特例

当前可以这样理解内置能力：

- `credential`
  - 已基本收口为 atomic provider 执行
- `unauthorized`
  - 简单请求/响应型能力可走 bounded template executor
  - 复杂状态型能力仍保留 code-backed 实现

当前仓库中的典型例子：

- `memcached unauthorized`
  - 已接到 simple template executor
- `zookeeper unauthorized`
  - 仍保留 code-backed 路径

字典侧当前也可以这样理解：

- `inline`
  - 仍然最高优先级，显式传入后只做去重，不做自动扩展
- `builtin shared password source`
  - 未传 inline 时使用 `app/secprobe/dicts/passwords/global.txt`
- `protocol metadata`
  - 只描述默认用户、协议额外密码、精确账号密码对与默认 tier

这意味着默认候选的维护重心不再是多份协议字典，而是一份共享密码池加少量协议差异声明。

## 9. 当前 simple unauthorized template 的边界

为了避免 YAML 继续膨胀成 DSL，当前模板执行器是刻意收边的。

当前边界包括：

- 只支持 `tcp`
- 一次请求
- 一次读回包
- `contains-all` 匹配
- 不支持循环
- 不支持重试
- 不支持分支
- 不支持状态机

如果某协议的未授权确认需要：

- 多轮握手
- 会话维持
- 条件分支
- 复杂状态切换

那么应继续使用代码实现，不应强行塞进模板。

## 10. 当前 scan profile 与字典分层边界

当前 credentials 层内部已经具备：

- `fast`
- `default`
- `full`

三种 scan profile，以及：

- `top`
- `common`
- `extended`

三层 tier 语义。

但对三方调用方需要特别说明两点：

1. 当前公开 `Run` / `RunWithRegistry` / `Scan` 主链路仍固定使用 `default`
2. 当前只有显式写出 `[common]` / `[extended]` 的字典行，tier 过滤才会真正区分层级

这意味着：

- 你现在升级到这版后，不需要额外传 scan profile 参数
- 但如果你维护共享密码池，已经可以开始按 tier 写数据
- 不应再用“取前 N 条”这种隐藏截断方式模拟 `fast/default/full`

## 11. 常见坑

### 11.1 继续调用已移除的 `Lookup(...)`

`Registry.Lookup` 整批查询接口已删除，旧调用无法编译。协议能力以 metadata 与原子 provider 注册为准；调用方通过 `Run` / `RunWithRegistry` 执行并消费结构化结果。

### 11.2 在 provider 里重新实现 loop

atomic provider 的职责是单次动作，不应重新承担：

- 字典循环
- 停止条件
- 重试策略
- 多 capability 调度

这些都应该交给 engine。

### 11.3 试图把复杂未授权逻辑下沉到模板

simple template executor 是受限执行器，不是通用协议 DSL。

如果协议需要多阶段交互，就继续写代码，不要为了“看起来统一”而把逻辑塞进模板。

### 11.4 误以为整批 Prober 仍有兼容层

`Registry.Register(Prober)` 与 public-prober adapter 均已删除。历史扩展必须迁移到原子接口，并满足并发安全、deadline/cancel 与返回前资源回收契约，没有兼容入口或过渡适配器。

### 11.5 继续按协议维护多份默认字典

当前版本已经移除自定义默认字典目录入口，也不再推荐新增 `app/secprobe/dicts/<protocol>.txt`。

推荐做法是：

- 通用密码维护在 `app/secprobe/dicts/passwords/global.txt`
- 协议默认用户维护在 `app/secprobe/protocols/*.yaml`
- 少量协议特征密码写入 `extra_passwords`
- 必须精确保留的账号密码组合写入 `default_pairs`

## 12. 建议的回归测试基线

三方升级后，至少建议覆盖下面几类回归：

1. 内置 credential 命中回归
2. 内置 unauthorized 命中回归
3. unauthorized 正常未命中后进入 credential；检查失败则中止，不回退
4. `StopOnSuccess=true` 时的停止行为
5. `EnableUnauthorized=true/false` 的分支行为
6. 共享密码源缺失时的 `interrupted` / `credentials` 结果及正常空候选语义
7. inline 凭据优先且保持字面语义
8. 如使用 tier-tagged 字典，默认档位过滤行为
9. 自定义 provider 注册后的 capability 命中行为
10. 全局/目标服务额度、同实例并发、取消后不再派发及资源回收

如果你有私有协议扩展，建议额外覆盖：

1. atomic provider 单次成功
2. atomic provider 单次失败分类
3. 超时与取消传播
4. 与 engine 停止条件联动

## 13. 升级 checklist

建议三方升级时按下面顺序核对：

1. 确认你是“直接调用方”还是“协议扩展方”
2. 如果只是调用方，更新并发选项语义与新版结果消费逻辑
3. 如果是扩展方，将所有整批 Prober 迁移到 atomic provider
4. 移除对旧 `Register(Prober)`、`Lookup(..., kind)` 和 adapter 的依赖
5. 检查是否把 loop、重试、停止条件写死在协议实现里
6. 检查是否仍依赖 `DictDir` / `-weak-dict-dir` / 每协议默认字典文件
7. 检查未授权确认是否适合模板化，还是应继续 code-backed
8. 补齐回归测试后再升级生产调用

## 14. 总结

本次是弱口令子系统的非兼容升级：

- 直接调用方必须核对并发语义，并消费新版 `Status` / `ErrorCode`
- 所有扩展只能注册原子 provider，不区分内置与外部来源
- 整批 Prober、旧 registry 接口与 public-prober adapter 已移除
- 唯一执行链为 metadata + planner + engine + atomic provider

其他扫描能力的接口、默认值和结果契约不随本次弱口令改造变化。
