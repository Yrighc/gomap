# 通用弱口令凭据并发与认证生命周期设计

日期：2026-11-27

状态：已批准并实施；本次 review 修复及本地验证已完成，跳过项与未验证环境见 [验证记录](../../secprobe-review-verification.md)。下文实施前表述保留为设计阶段依据，不代表所有集成环境已验收。

代码基线：`9d1ed9ee39e7b1b85de83b141dc9dbe613321666`。

本次修订约束：**用户已明确不需要旧版本兼容。按新版执行模型设计，不保留整批 Prober 兼容路径、旧 candidate 并发语义或 Legacy 结果投影。** 这只针对本次 secprobe 改造，不扩大到其他模块；已有正确的单次协议实现继续复用，不为取消兼容而额外重写。

## 1. 结论与范围

**所有弱口令协议共用一个 engine 调度实现：一次 Run 一个共享执行池，全局限制总调用量，按目标服务限制凭据并发；协议只执行单次认证。** 不做 SSH 专属 worker，不让各协议自行遍历字典。

本次解决三件事：

1. 正常认证串行累积：在全局和目标额度内并行尝试凭据。
2. 单次认证无法退出：将 deadline/cancel 落到底层 I/O，不能只在外层创建 context。
3. 传输异常后继续消耗字典：明确停止与未完成语义，不把异常当密码错误。

不包括：连接复用、目标总时间预算、自动重试、连续异常阈值/动态降速、字典缩减、认证方法探测、新事件系统、libssh/C 依赖、外部设备测试或性能 benchmark。服务端账户锁定、来源限流和认证延迟仍然存在，并发不是规避机制。

复用 [既有 secprobe 设计](2026-04-30-secprobe-engine-metadata-design.md) 的 metadata → strategy → engine → plugin 分层；其中为渐进迁移保留旧 prober 的安排不再作为本次约束。

### 1.1 非弱口令能力不得受影响（硬约束）

**“不兼容旧版本”仅指 secprobe 弱口令接口与执行行为，不授权改变 GoMap 其他扫描能力。**

- 不改变端口扫描、TCP/UDP 服务识别、主机发现、HTTP 页面探测/爬取、Web 应用指纹的算法、默认参数、流量行为、结果结构、错误语义及公开接口。
- 不修改这些能力的并发、限速、超时、重试、取消实现；不向其注入 secprobe 的全局池、目标额度、状态枚举或认证错误码。“全局额度”仅是本次 secprobe Run 的额度，不是 GoMap 进程共享额度。
- `gomap host/web` 等命令以及 `gomap port` 的非弱口令参数、默认值、输出、退出行为保持原样。`cmd/main.go` 虽是共享文件，改动只能落在 weak 命令、port -weak 的安全探测接入及弱口令专用帮助/输出逻辑，不能借机修改公共默认值或公共输出器行为。
- **port -weak 是已有的弱口令入口，不能遗漏。** 仅在显式 -weak 后执行新版 secprobe；允许更新弱口令选项与输出中的 security 部分，不得改变前置端口扫描、服务识别、asset 部分、CSV 资产字段及无 -weak 时的输出。不得为接入弱口令而修改 port 资产扫描阶段的 context 或参数。
- weak 命令前置资产扫描仍调用原有扫描能力，保持原选项与资产结果含义；弱口令策略不反向改变目标发现或服务识别。weak 入口自身的 signal context 只通过已有 context 参数传入，不改扫描器实现或其他命令的取消行为。
- secprobe 只读消费资产扫描结果构建候选，不原地修改资产结果，不向资产扫描结果加入弱口令 Status/ErrorCode。新版结果仅属于 secprobe。
- 不升级/替换 GoMap 共用依赖，不改共享网络基础设施、全局 transport、resolver、日志器或其他模块使用的协议辅助函数。若实现必须跨越这些边界，停止并报告，不能以“弱口令需要”为由直接扩范围。

### 1.2 允许改动的范围

- `pkg/secprobe/`、`internal/secprobe/` 内的调度、原子认证、相关注册与结果模型；确有必要时修改 `app/secprobe/` 的策略声明。
- `cmd/main.go` 的 weak 专属逻辑、port -weak 条件分支与专用参数透传，以及直接调用 secprobe 的示例、测试和说明文档；同文件中的其他扫描逻辑不在授权范围。
- secprobe 内现有未授权检查只做退出旧接口所需的原子接入、结果分类与资源回收，不新增检测项目、不扩大流量，也不改其关联的端口/服务识别实现。补采保留现有能力，不借本次任务重构。
- 所有删除操作先确认引用归属；同名协议代码不等于同一职责。不得因为删除 SSH/Redis 等弱口令旧 prober，就清理其他扫描模块中的同协议识别逻辑。

### 1.3 已核对的调用边界

| 位置 | 当前关系与保护要求 |
|---|---|
| `pkg/secprobe/candidates.go:17–100` | BuildCandidates 读取 assetprobe.ScanResult 并创建新候选，不修改输入资产结果；维持只读方向 |
| `pkg/secprobe/scan.go:14–52` | secprobe.Scan 消费调用方提供的 Services 后调用 Run，不执行资产扫描；不可与 assetprobe.Scanner.Scan 混淆 |
| `cmd/main.go:63–70,627–637` | runPortWeakProbe 与 runWeakProbe 均进入 secprobe.Run；port 仅在 -weak 分支调用 |
| `cmd/main.go:552–603` | port 的 Scanner 配置、ScanTargets 及服务识别选项属于受保护资产扫描逻辑 |
| `cmd/main.go:1252–1262` | marshalPortOutput 在 security=nil 时直接导出资产结果；开启 -weak 时仅 security 子结果允许变化 |
| `cmd/main_test.go:222–262` | 已有 TestMarshalPortOutputWithoutWeakKeepsAssetShape 检查无 -weak 时不调用弱口令且不增加输出包装 |

仓库 Go 源码引用检索显示，非 secprobe 文件直接导入该子系统的仅有 `cmd/main.go`、`cmd/main_test.go`、`examples/library/main.go`；未发现 assetprobe、主机发现或 Web 扫描包反向依赖 secprobe。CLI 复用的 verboseEventWriter 与 app 的资源容器是共享接触点，不因执行入口独立就允许修改它们。

当前基线未检出 DetectApplications 实现，不能把历史分支中的应用指纹功能列为本轮已验证对象；这同样不授权修改其实现。以上是静态边界核对，不是实施后的无回归证明。

## 2. 源码依据与改造落点

| 当前事实 | 基线代码定位 | 本次处理 |
|---|---|---|
| Concurrency 只限制 candidate worker | `pkg/secprobe/run.go:50–130` | 移除外层 candidate worker 池，Concurrency 只表示全局在途操作上限 |
| 单 candidate 内串行遍历凭据 | `pkg/secprobe/engine/runner.go:71–104` | 由共享调度器管理凭据游标与在途尝试 |
| planner 生成 high=1、medium=3、low=10，但 runner 未消费 | `pkg/secprobe/strategy/planner.go:39–44,97–106` | 接入执行，不复制一套 SSH 参数 |
| scope 当前名为 per_host | `pkg/secprobe/strategy/planner.go:41` | 明确改为 per_target，不维持旧名称映射 |
| 内置凭据入口已注册原子认证器 | `pkg/secprobe/default_registry.go:35–59` | 复用已有单次认证实现 |
| MongoDB/ZooKeeper 等未授权能力仍注册旧入口 | `pkg/secprobe/default_registry.go:60–69` | MongoDB/ZooKeeper 改为原子 checker；Redis 删除重复旧注册 |
| public Prober 存在整批凭据路径 | `pkg/secprobe/run.go:154–157,231–298` | 删除该路径，不给它套一层新调度兼容壳 |
| 注册实例复用，接口未明确并发/取消契约 | `pkg/secprobe/registry.go:69–100`；`pkg/secprobe/registry/atomic.go:18–25` | 所有 provider 使用同一新版契约，不按来源分两套待遇 |
| 单次 timeout 包装不保证 provider 能退出 | `pkg/secprobe/run.go:501–528` | worker 开始调用时建立预算；协议负责可取消 I/O |
| SSH 默认直接 gssh.Dial | `internal/secprobe/ssh/auth_once.go:20–38` | 修复 TCP 之后的握手/认证 deadline 与取消绑定 |
| 公开结果缺少执行完成状态，内部 Attempt 还有 Legacy 副本 | `pkg/secprobe/types.go:20–42`；`pkg/secprobe/registry/atomic.go:12–15` | 增加结构化执行状态，删除双份结果与旧格式投影 |

参考工具只提供机制依据，不是整套正确性模板：

- [fscan 固定版本 SSH](https://github.com/shadow1ng/fscan/blob/2ede41d743b87743b11f69e85dd37c634c1c0ef6/plugins/services/ssh.go#L38-L231)：有限凭据并发、socket deadline、取消关闭连接。
- [Nmap 共享 brute 调度](https://github.com/nmap/nmap/blob/4568fbc1b89e0dd6ff12becc9c7743d2a94a8727/nselib/brute.lua#L577-L788)：凭据执行由共享引擎掌控；本次不照搬动态扩缩容。
- [Hydra SSH 驱动](https://github.com/vanhauser-thc/thc-hydra/blob/fd5fc2adb178bc23983b5c50e6558b48fcd75c1b/hydra-ssh.c#L24-L109)：同用户连接复用需要持有未认证会话，与单次认证模型不同，本次不引入。

## 3. 单一接口与共享调度

```text
SDK / CLI
    ↓
metadata → strategy：生成目标 Plan
    ↓
engine：candidate 状态、凭据游标、轮转派发、结果归约
    ↓
本次 Run 唯一执行池：全局额度 C + 目标服务额度 K
    ↓
AuthenticateOnce / CheckUnauthorizedOnce
    ↓
回收全部探测调用 → enrichment → 统一结果
```

### 3.1 职责

- `strategy`：生成目标并发、StopOnSuccess 等策略，不执行网络调用。
- `engine`：统一管理阶段顺序、凭据派发、额度、取消、停止、结果归约。不得按协议名称创建专属 worker。
- `plugin`：一次验证一组凭据，或执行一次未授权检查；管理本次连接，返回标准 Attempt。必要的 TLS/transport 协商属于单次操作，但不能刷新预算或遍历字典。
- `run.go`：装配输入、registry 和执行器，导出统一结果；不再另有 legacy 执行分支。

### 3.2 接口收敛

- 凭据只允许 `AuthenticateOnce(ctx, target, cred)`，未授权只允许 `CheckUnauthorizedOnce(ctx, target)`。
- 删除 `Register(Prober)` 的整批探测接口、`probeCandidateLegacy` 和 public-prober adapters；外部扩展必须迁移到原子接口，不自动转换旧实现。
- 继续使用现有原子注册方式；不增加“可信内置资格”、外部实现默认串行或兼容 opt-in 等机制。
- 内部 Attempt 只保留一份标准结果，不携带 Legacy 副本；各层直接使用统一错误码与 finding type，不再双向翻译旧命名。
- 不保证旧 secprobe SDK 方法签名、结构体、JSON 格式或旧 secprobe engine.Run 调用方式；其他扫描 SDK 的兼容性不在此豁免内。能直接复用的接口不必改名，但不得为了旧弱口令调用习惯增加分支、适配器或双套模型。
- 协议中的底层解析、错误分类和单次连接函数可复用。删除的是旧入口和凭据循环，不是盲目删除整个 prober.go 文件及其中仍被原子认证器调用的辅助函数。

### 3.3 执行规则

1. 运行前生成轻量 Plan、目标键和额度，同键取较小值；不提前展开所有字典和凭据任务。
2. 调度器持有 candidate 状态，不为每个 candidate 创建执行池或阻塞等待子任务的 worker。为约束字典常驻内存，首版最多接纳 C 个活跃 candidate 状态；这是内部资源窗口，不是另一项对外并发承诺。
3. 就绪 candidate 轮转派发，每轮每个候选最多派发一项。单候选就绪时可填满其 K 个额度；公平性覆盖活跃窗口，不承诺所有输入立即参与执行。
4. 全局和目标额度均可用才派发。执行 worker 不负责等待目标额度，也不执行会等待同一池子任务的协调逻辑。
5. 按凭据顺序递增派发，通过游标取下一项；字典在进入凭据阶段时加载，candidate 结束后释放，不为每个密码创建 goroutine。
6. 实际调用返回才释放额度；取消后停止派发并回收全部在途调用，不能让后台认证继续执行却先归还槽位。
7. 调度状态属于本次 Run。单目标也是同一执行路径，不另设旧单 Plan runner 兼容入口，不使用进程级全局池。
8. 未授权先于凭据；未授权命中不加载字典。父 context 已结束时不得进入下一阶段。全部探测回收后再补采，取消后不启动新的补采。

## 4. 并发参数与作用域

| 参数 | 新版语义 |
|---|---|
| `Concurrency` / `-weak-concurrency` | 本次 Run 的全局在途探测操作上限 C，默认 10；不再解释为 candidate worker 数 |
| `PerTargetConcurrency` / `-weak-per-target` | 默认 0 使用协议策略；正数显式覆盖目标服务额度；负数为配置错误 |
| `Timeout` / `-timeout` | 单次原子操作预算，排队不消耗该预算；仍受父 context 约束 |

有效凭据并发为 `min(C, K)`。K 优先取显式 PerTargetConcurrency，否则取 Plan.ConcurrencyValue。风险映射继续使用 high=1、medium=3、low=10，未知风险保守为 1；它们是初始策略，不是防锁定保证。

**SSH、SMB 的 high 风险默认仍为 1。** 新调度不会自动加速其默认串行字典遍历；需要并发时显式设置通用 PerTargetConcurrency，例如 3。覆盖对所有协议生效，调用方需接受提高高风险协议并发的风险。没有协议专属 CLI 参数。

目标服务键为 `规范化地址 + 端口 + 规范化协议名`：

- 优先使用规范化 ResolvedIP，缺失时使用规范化主机名，不额外 DNS 查询；协议名复用已有规范化逻辑。
- 重复 candidate 和协议别名共享额度，但分别保留输入结果，不新增跨输入去重、结果缓存或命中传播。
- 不同端口/协议不共享 K；这不是主机级、账户级、跨 Run 或跨进程的防锁定保障。主机名输入也不能证明两个名称是否指向同一服务。
- Plan 仅支持明确的 per_target；不接受旧 per_host 作为别名，不增加第三层跨端口主机额度。

全局额度覆盖认证和未授权原子调用；不能两类操作各自再开 C 个并发。额度约束的是同步操作调用，不是进程 socket 数。协议或第三方库的内部连接与重试仍需满足单次预算；补采在探测结束后执行，不与未回收认证重叠。

本次不顺带改变默认 Timeout=1 秒：这是因为缺乏跨协议的新默认值依据，不是旧版兼容要求。SSH 内不能强行延长调用方预算。需要更长认证等待时显式设置 Timeout；CLI 当前 -timeout 同时作用于资产发现，帮助说明必须明确。

## 5. 停止与统一结果

### 5.1 凭据阶段停止策略

| 情况 | 行为 |
|---|---|
| authentication：本次凭据被拒绝 | 继续下一组，不重试，不推断整目标认证方法不可用 |
| 成功且 StopOnSuccess=true | 停止该 candidate 后续派发，取消并回收在途尝试 |
| 成功且 StopOnSuccess=false | 保留命中，继续剩余凭据 |
| connection / 单次 timeout / insufficient_confirmation | 停止该 candidate，取消并回收在途尝试，报告未完成 |
| 调用方取消或到期 | 停止整个 Run 新派发，回收在途操作，保留真实命中 |
| 命中停止产生的内部 canceled | 仅作为清理结果，不覆盖命中或伪装成外部取消 |
| provider 返回 canceled，但父 context 有效 | 停止该 candidate，作为 provider 异常报告 |

首版不采用“连续五次异常”作为通用阈值，也不引入自动重试。代价是瞬时连接故障也可能中止该 candidate；结论必须是“未完成”，不是“没有弱口令”。是否复测由调用方决定。

引擎只消费标准码，失败结果的空/未知错误码按 insufficient_confirmation 处理。provider 必须区分普通拒绝和网络错误；不能仅凭 `handshake failed` 推断限流，不能按 `no supported methods remain` 停止整个目标。本次不做认证方法探测。

本表中的认证拒绝规则只作用于凭据阶段。原子未授权检查必须区分三种结果：命中（Success=true）、正常未命中（Success=false 且 Error/ErrorCode 为空）、检查失败（Success=false 且有标准错误码）。正常未命中才继续凭据阶段；检查失败按 interrupted 停止，父取消按 canceled 停止。模板的正常“未匹配”不再使用 insufficient_confirmation，否则无法区分阴性结果与执行失败。

### 5.2 命中归约

- 每个 candidate 返回一份结果，按输入顺序输出，不新增“输出全部有效凭据”功能。
- 两种 StopOnSuccess 模式都保留 engine 首个接收到的真实命中；false 只改变是否继续遍历，不再维持旧实现“最后一个成功”的选取规则。
- 在途调用在中止期间返回真实成功时仍保留命中，后续关闭连接错误不得覆盖它。
- candidate 尚未调用 provider 就取消，仍应报告取消，不能误报 unsupported；入队不算已尝试。

### 5.3 结构化执行状态

不再为了旧结果兼容，把未完成状态塞进 Error 文本。统一结果增加 `Status` 和 `ErrorCode`，`Error` 只用于具体原因说明：

| Status | 含义 |
|---|---|
| completed | 所需检查正常完成；凭据阶段存在时已完成全部凭据 |
| matched | 按命中策略提前结束，包括未授权命中或 StopOnSuccess=true |
| interrupted | 连接、协议、单次超时、凭据加载或配置错误导致无法完成 |
| canceled | 调用方取消/到期，尚未结束的 candidate 被终止 |
| skipped | 协议不支持或请求的能力未启用，未执行检查 |

- `Success` 仅表示存在已确认命中，与 Status 分开。`Success=true + Status=interrupted/canceled` 可以同时成立。
- StopOnSuccess=false 扫完字典时为 completed，是否命中由 Success 表示；普通密码拒绝不是任务执行故障，正常完成无命中时 Error/ErrorCode 为空。
- 命中正常提前停止为 matched，内部取消不产生 Error。未完成或外部取消使用标准 ErrorCode，不要求 SDK 解析文本判断状态。
- 先发生的异常中止不因稍后收到命中被改成“正常完成”；记录命中事实即可。候选已经结束后的父取消不回写其状态；候选尚未回收完成时父取消优先标记 canceled。
- Meta 按 candidate 统计，不按凭据统计。Candidates 为输入数，Attempted 为至少调用过一次 provider 的候选数，Succeeded 为有命中的候选数，Skipped 为跳过数；Failed 为非 skipped 且无命中的候选数。Failed 不等于未完成，任务是否完整结束以 Status 为准。
- 凭据尝试计数留在执行状态内部用于验证，不新增进度事件或逐凭据日志，不打印未命中的候选密码。

## 6. 超时、资源与统一 provider 契约

所有内置与外部原子 provider 使用同一契约：允许注册实例被并发调用，每次调用隔离连接与状态，必须响应 deadline/cancel。外部旧实现需迁移，不新增“只对外部串行”的兼容分支。

1. worker 即将调用 provider 时建立单次 timeout；保留 time.Duration 精度，不通过 Plan.TimeoutSeconds 取整放宽预算。
2. 接纳、派发、取任务和网络调用前检查取消；不能只依靠 channel send 与 ctx.Done 的 select。
3. TCP 建连、TLS/协议握手、认证和读取共用 deadline。直接 socket 协议设置 deadline 并绑定取消关闭；驱动类协议验证其 context 与资源关闭行为。
4. 单次调用内 transport fallback 或库内部重试不得刷新预算。不能因引擎不重试就宣称依赖库也不重试。
5. 成功、失败、取消均回收连接、client、会话及 watcher；provider 返回才算回收完成。
6. 不采用“另起 goroutine，外层超时先返回”的伪超时。Go 无法强制终止不配合取消的第三方调用；此类实现不满足接入契约，不能靠提前释放槽位掩盖。

### 6.1 已知修复点

- SSH 原子认证改为 `DialContext → SetDeadline → NewClientConn`，context 取消关闭所属连接，关闭错误优先还原 context 原因。旧 SSH 整批 prober 退役，不再同时维护两套认证入口。
- `pkg/secprobe/template/unauthorized.go:77–92` 建连前计算剩余时间、建连后重设相对 deadline，读取期间未绑定取消关闭，需修复。
- ZooKeeper 原子 checker 迁移时处理 `internal/secprobe/zookeeper/unauthorized_prober.go:85–87` 的 Children 无 context、关闭仅在调用返回后执行的问题，不能只是更换接口名称。

### 6.2 准入验证

全部内置凭据认证器需验证同实例/同目标并发、认证分类；全部共享池内置操作（含未授权）需验证取消与回收。以源码定位、受控测试和 race 结果为依据，不以“已注册”或库方法名带 Context 代替证明。

本轮只确认了入口和代表实现，未宣称所有协议已验证。实施阶段局部修复缺陷；若依赖限制导致契约无法满足，记录具体文件与阻塞并停报，不能仅降为一并发就声称已解决。所有内置协议通过门禁后才声明完成；第三方实现由提供方满足同一契约，不做旧行为兜底。

## 7. SDK / CLI 与代码清理

- 仅 secprobe SDK、weak CLI 和 port -weak 的安全探测阶段采用新版参数、原子注册和结果结构；更新仓库内直接调用 secprobe 的位置、示例与测试，不保留旧弱口令调用方式映射。其他扫描 SDK/CLI 不改。
- `Concurrency` 只表示全局在途操作；新增通用 PerTargetConcurrency，不保留旧 candidate-worker 参数解释。
- 输出结构化 Status/ErrorCode；删除 Legacy 结果副本、旧结果转换和仅用于兼容的字段/函数。确属领域数据而非兼容负担的字段继续使用。
- MongoDB/ZooKeeper 未授权能力迁入 CheckUnauthorizedOnce；Redis 使用已有原子 checker 并删除重复旧注册。清理旧 prober 前核对内部辅助函数引用，避免丢失现有协议能力。
- weak CLI 的资产发现和 secprobe 使用同一 signal context，取消后不启动下一阶段；不改变扫描器的 context 实现。port -weak 若增加取消处理，仅为安全探测阶段建立 context，不改变原 port 资产扫描阶段。weak stdout 输出新版结果；port -weak 只更新 security 子结果，保留 asset 与原包装；stderr 可作弱口令最终摘要，不新增实时事件系统。
- `go run ./cmd/main.go ...` 仍是项目当前支持的使用方式，不因 secprobe 取消旧版兼容而破坏；无需把已有单文件 CLI 重构成其他形式。

示例（方案批准并实施后可用）：

```bash
gomap weak -target 192.0.2.10 -ports 22,3306,6379 \
  -weak-concurrency 10 -weak-per-target 3 -timeout 3
```

表示全局最多 10 个原子探测调用，每目标服务最多 3 个凭据尝试，每次操作预算 3 秒且服从父 context；这里的 3 秒不是新的默认值。

## 8. 实施顺序

本设计批准前不进入实现。取消兼容不等于获准改生产代码。

### A. 固定新版契约、修复生命周期

- 定义原子调用、停止、结果 Status/ErrorCode、实例并发和资源所有权契约。
- 修复 SSH、模板未授权及其他经核验不满足契约的实现；迁移 MongoDB/ZooKeeper 未授权 checker。
- 建立全部内置操作的验证清单，不把接口迁移当作取消行为已验证。

### B. 接入唯一调度路径、删除旧路径

- `pkg/secprobe/engine/` 实现共享池、活跃状态窗口、目标额度、凭据游标与回收。
- `pkg/secprobe/run.go` 删除 candidate worker 池和 legacy 分支；registry/default_registry 只装配原子能力。
- `pkg/secprobe/strategy/{plan,planner}.go` 接入目标额度覆盖、per_target 与未知风险保守值。
- 删除 public-prober adapters、旧整批接口和双份结果投影；复用仍有用途的协议辅助函数，不另建通用任务平台。

### C. 统一 SDK/CLI、验证完整行为

- 更新 secprobe options、secprobe 结果模型、直接调用 secprobe 的位置、文档、weak CLI 帮助与示例，不做旧版弱口令转换；不得顺带修改其他扫描接口或共用依赖。
- 回归未授权先行、命中停止、补采、取消、JSON 输出与单文件 CLI。
- 执行第 10 节非弱口令隔离验收，确认 port -weak 只改变安全探测部分；不得仅因 secprobe 测试通过就宣布其他扫描未受影响。
- 全部内置协议的并发/分类及全部内置操作的取消/回收通过后才交付；任何实际阻塞明确报告。

## 9. 验收清单

使用确定性 fake provider、同步屏障和本地 loopback 服务，不要求外部服务器或性能 benchmark：

1. 单目标 K>1 时真实并发；认证和未授权合计在途调用始终不超过 C，C=1、K>C 均不死锁。
2. 重复 candidate、协议别名不能绕过目标额度；不同端口/协议按明确的 per_target 执行。
3. 活跃候选轮转，任务队列与常驻字典受控；没有嵌套执行池、逐密码 goroutine 或旧执行旁路。
4. 未授权命中时字典 loader 不执行；未授权正常不匹配可继续凭据阶段；父取消后不进入下一阶段。
5. 普通密码拒绝后仍能命中；连接/单次超时/不确定错误中止并输出 interrupted，而不是完成无命中。
6. StopOnSuccess=true 命中后不再补位；取消的排队任务不调用 provider；全部在途调用和 watcher 真实退出后才返回。
7. 两种 StopOnSuccess 模式均按新规则保留首个成功；成功与中止竞争、父取消保留命中、已结束候选不被追溯改写有受控测试。
8. 每 candidate 一份结果且按输入顺序输出；Success 与 Status 独立；正常拒绝完成不产生执行错误；补采不覆盖执行状态。
9. 排队不侵占单次预算，父 deadline 优先，亚秒 duration 不被 Plan 秒数放宽；库内 fallback 不刷新预算。
10. SSH 阻塞 banner、半包、认证等待及主动取消能退出；未授权模板与 ZooKeeper 迁移后满足同一回收契约。
11. 全部内置认证器的并发/分类、全部内置操作的取消/回收及 race 检查通过；外部原子实现遵守同一契约。
12. 旧整批 Prober、legacy runner、public adapters、Legacy 结果投影及来源特殊待遇均不在运行路径；保留的协议辅助函数引用正确。
13. SDK/CLI 参数、状态枚举、JSON、默认值、显式覆盖、非法负值、Ctrl+C、`go run ./cmd/main.go -h` / `weak -h` 测试通过。

## 10. 非弱口令能力隔离验收（发布门禁）

实施完成后必须同时满足：

1. **改动范围审查**：diff 只涉及第 1.2 节允许位置；其他扫描实现、公共类型、共享默认值、共享网络/日志/资源代码及 go.mod/go.sum 不变。共享文件按具体函数/分支审查，不能仅凭目录判断。若需越界先停报。
2. **无 -weak 的 port 不接入 secprobe**：保留并运行 TestMarshalPortOutputWithoutWeakKeepsAssetShape；覆盖 TCP/UDP、-Pn、-nf、JSONL、CSV 和 verbose，检查原扫描参数、调用次数与资产输出不变。
3. **port -weak 的资产隔离**：使用同一 stub 资产结果，对比接入前后传入 Scanner/ScanTargets 的选项和调用次数；安全探测前后深比较资产对象，验证未被修改，输出 asset 部分一致。弱口令参数（并发、停止等）变化不得反向改变资产参数。
4. **SDK 输入隔离**：BuildCandidates、Run 及 secprobe.Scan 不修改调用方的资产/Services 输入；单独运行 assetprobe 的接口不创建 secprobe 执行器、不发送认证流量。
5. **现有能力回归**：执行 assetprobe、主机发现、页面探测/爬取、服务识别及 CLI 的现有本地测试；代表定位包括 `pkg/assetprobe/scanner_test.go`（服务识别开关、首页、UDP）、`pkg/assetprobe/host_discovery_test.go`、`internal/crawlweb/homepage_timeout_test.go`、`cmd/main_test.go`（Web JSONL）与 `cmd/host_test.go`（单文件入口）。跨平台编译范围不缩减。
6. **资源隔离**：单次 secprobe Run 退出后无遗留 worker/watcher/连接；不会留下全局 limiter、修改默认 transport 或影响下一次其他扫描。使用受控测试验证，不以新的外部 benchmark 为前置条件。

静态引用检查只能确认当前依赖方向；代码实现后仍需实际运行上述门禁。已有测试失败或环境阻塞时如实停报，不得把未运行或失败的项目标成“其他扫描不受影响”。

设计阶段仅交付本文修订。后续实施、review 修复及验证范围见 [验证记录](../../secprobe-review-verification.md)；未执行外部设备扫描或性能测试。
