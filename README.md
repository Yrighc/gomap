# GoMap（精简版资产探测）

[![CI](https://github.com/Yrighc/gomap/actions/workflows/ci.yml/badge.svg)](https://github.com/Yrighc/gomap/actions/workflows/ci.yml)
[![CD Release](https://github.com/Yrighc/gomap/actions/workflows/release.yml/badge.svg)](https://github.com/Yrighc/gomap/actions/workflows/release.yml)

GoMap 是一个基于 Go 实现的资产探测工具库与 CLI。

当前仓库已聚焦在资产探测主链路，保留以下能力：
- 独立主机存活探测（IP/CIDR）
- TCP/UDP 端口扫描
- 服务识别（基于 nmap probes 规则增强）
- 首页识别（标题、状态码、响应特征、favicon hash）
- 可选目录爆破（简单/一般/复杂字典）
- 可选协议账号口令探测（`weak` / `port -weak`）

## 1. 项目定位

适用于以下目标：
- 作为独立扫描 CLI 直接执行
- 作为其他 Go 项目的依赖库，按方法调用
- 作为资产采集阶段的探测引擎，输出结构化结果供后续系统处理

## 2. 目录结构

```text
.
├── app/
│   ├── assetprobe/
│   │   ├── probes/
│   │   │   └── gomap-service-probes  # 服务识别探针规则
│   │   ├── services/
│   │   │   └── gomap-services        # 端口服务映射
│   │   └── dicts/
│   │       ├── simple.txt            # 目录爆破字典（simple）
│   │       ├── normal.txt            # 目录爆破字典（normal）
│   │       └── diff.txt              # 目录爆破字典（diff）
│   └── secprobe/
│       └── dicts/
│           └── *.txt                 # 内置协议口令字典
├── cmd/
│   └── main.go                   # 主 CLI（host/port/web/dir/weak 子命令）
├── pkg/assetprobe/
│   ├── types.go                  # 对外类型定义
│   ├── scanner.go                # 主流程与核心算法
│   └── json.go                   # JSON 序列化辅助
├── pkg/secprobe/
│   ├── types.go                  # 协议安全探测对外类型
│   ├── run.go                    # 协议账号口令探测执行入口
│   ├── candidates.go             # 资产结果转安全探测候选
│   ├── default_registry.go       # 内置协议 prober 注册入口
│   ├── protocol_catalog.go       # 协议元数据目录
│   └── enrichment_router.go      # 命中后补采路由入口
├── internal/
│   ├── tcpservices/              # TCP 服务识别
│   ├── updservices/              # UDP 服务识别
│   ├── crawlweb/                 # 首页识别
│   ├── connect/                  # 协议连接与匹配辅助
│   ├── secprobe/                 # secprobe 协议实现（按协议分目录）
│   ├── separate/                 # 其他协议特定探测
│   └── achieve/                  # 通用工具函数
└── examples/library/main.go      # 依赖调用示例
```

## 3. 核心功能逻辑

### 3.1 扫描主流程（`pkg/assetprobe.Scanner.Scan`）

1. 解析请求参数：目标、端口、协议、超时、并发、是否首页识别、目录爆破配置
2. 目标解析：域名 -> IP（优先 IPv4）
3. 端口归一化：支持 `80,443,1-1024` 形式，过滤非法值并去重
4. 并发扫描：基于 worker pool 对每个端口执行探测
5. TCP 分支：连接建立 -> 服务识别 -> （可选）首页识别 -> （可选）目录爆破
6. UDP 分支：UDP 探针发送与规则匹配识别
7. 汇总结果：按端口排序后返回结构化 `ScanResult`

`Scan` / `ScanTargets` 的端口扫描取消约定：

- 调用方取消 `ctx` 后，停止后续探测，打断在途 TCP 拨号、TLS 握手及连接读写，并等待已启动的探测退出后返回 `ctx.Err()`；不会关闭其他扫描的连接。
- TCP 指纹预算仍为 `max(Timeout * 5, 8s)`。预算到期会取消实际探针并等待退出，而非留下后台识别继续运行；已确认的 TLS 证据保留。单端口预算到期不等同于整批扫描取消。
- 批量接口即使返回部分结果，也必须检查顶层错误，不能将中断批次作为正常完成。
- `OnEvent` 是同步回调，必须及时返回；取消不会抢占调用方回调或正在执行的单次正则匹配，规则循环会在下一次匹配前检查取消。

### 3.2 服务识别策略

- 结合 `app/assetprobe/probes/gomap-service-probes` 规则进行协议探测与匹配
- 结合 `app/assetprobe/services/gomap-services` 做端口服务兜底映射
- 支持常见 TLS/明文服务识别

### 3.3 首页识别与目录爆破

- 首页识别仅在 HTTP 类服务/端口触发
- 目录爆破默认关闭，开启后使用字典并发请求路径
- 目录爆破结果通过独立结果模型返回，不再挂载到端口扫描结果中

## 4. 整体架构

```text
                  +-------------------+
                  |   调用方/业务系统   |
                  +---------+---------+
                            |
                            | 方法调用（Go import）
                            v
                  +-------------------+
                  | pkg/assetprobe    |
                  | Scanner / Types   |
                  +----+---------+----+
                       |         |
              TCP/UDP探测|         |首页识别/目录爆破
                       v         v
              +--------+--+   +--+-----------+
              | tcpservices |   |  crawlweb   |
              | updservices |   +-------------+
              +-----+-------+
                    |
                    v
         +---------------------------+
         | app/assetprobe/probes/   |
         |   gomap-service-probes   |
         | app/assetprobe/services/ |
         |   gomap-services         |
         | app/assetprobe/dicts/*.txt |
         | app/secprobe/dicts/passwords/global.txt |
         +---------------------------+
```

## 5. CLI 使用

### 5.0 主机存活探测（host）

```bash
# 快速查看已确认存活的主机，每行一个 IP
go run ./cmd host -ips 192.168.1.0/24

# 单个 IP，或逗号分隔的 IP/CIDR 列表
go run ./cmd host -target 192.168.1.10
go run ./cmd host -ips 192.168.1.10,192.168.2.0/24 -c 32 -timeout 1 -v

# 所有目标的完整结果，每个目标一行 JSON
go run ./cmd host -ips 192.168.1.0/24 -jl
```

- 仅调用 SDK `DiscoverHosts`，复用既有自动探测策略，不执行正式端口扫描、服务识别、首页识别或弱口令探测；自动策略可能使用 TCP 发现探针，这不等于正式端口扫描。
- 仅接受 IPv4/IPv6 地址及 CIDR，不解析域名；目标展开和去重复用 SDK。
- 同时支持包入口 `go run ./cmd ...` 与原单文件入口 `go run ./cmd/main.go ...`，例如 `go run ./cmd/main.go host -ips 192.168.1.0/24`。
- `-target` 与 `-ips` 可合并使用；`-c`/`-concurrency` 默认 `32`，`-timeout` 默认 `1` 秒，表示单次探针上限，不是整个批次的总超时。
- `-max-targets` 默认 `65536`，展开、去重后超限在探测前报错，不会截断目标。
- TCP 判活默认端口组为 `80,443,22,445,3389,8080,3306,6379`；SDK 可通过 `HostDiscoveryOptions.Ports` 自定义，`host` CLI 暂未提供 `-ports`。
- macOS 若仅发现自身，而系统工具可直连其他目标，需检查启动终端/IDE 的本地网络权限。
- 默认 stdout 只输出已确认存活的 IP；`-jl` 改为输出每个目标的 SDK 结果，包括 `Matched`、`Method`、`Error`，保留未确认和失败结果。
- `-v` 向 stderr 输出存活、未确认及失败数量汇总；错误也写入 stderr，不混入 IP/JSONL 输出。
- 无存活信号仅表示未确认，不代表离线；正常未确认仍退出 `0`，参数/探测失败或取消退出非零，并保留已有存活结果。Ctrl+C 会取消正在执行的探测。

### 5.1 端口扫描（port）

```bash
go run ./cmd \
  port \
  -target example.com \
  -ports 1-1024 \
  -proto tcp \
  -c 200 \
  -rate 3000 \
  -timeout 2 \
  -max-fp 50
```

批量目标也支持 CIDR 输入：

```bash
go run ./cmd port -ips 192.168.1.10,192.168.1.0/30,example.com -ports 80,443
```

默认行为说明：
- 未显式配置 `HostDiscovery.Modes` 时，`port` 模式按目标级自动策略执行；TCP 发现端口为 `80,443,22,445,3389,8080,3306,6379`
- TCP Connect 建连成功或收到明确的连接拒绝都表示目标返回了存活信号；正式端口扫描仍只有建连成功才判定端口开放
- `-Pn` 会跳过 HostDiscovery，直接扫描端口，语义与 Nmap `-Pn` 对齐
- `-nf`（no fingerprint）跳过 TCP 服务识别，仅返回端口发现结果；默认仍执行服务识别，不影响主机发现，可与 `-Pn` 组合
- HostDiscovery 未获取存活信号时：至少一种探针有效执行并正常未命中则该目标未确认、跳过前置端口扫描；所有允许的探针都未能有效执行时经现有错误通道返回原因（如本机无路由），不新增结果字段
- Host Discovery 不再启动 `ping/ping6/nping/arping`：Linux 原生支持 ICMPv4/v6、IPv4 SYN/ACK 和直连以太网 IPv4 ARP；macOS 原生支持 ICMPv4/v6；Windows 本阶段保留 TCP Connect
- 自动策略在 Linux 直连以太网 IPv4 且 ARP 可用时只执行 ARP；其他目标并发执行 ICMP Echo 与 TCP SYN，SYN 不可用时同轮降级 TCP Connect。macOS 为 ICMP + Connect，Windows 为 Connect。ACK 只在调用方显式选择时执行
- 这是默认行为的可观察升级；SDK 调用方如需旧顺序，可显式设置 `Modes: []HostDiscoveryMode{HostDiscoveryICMPEcho, HostDiscoveryTCPConnect}`。`nil` 覆盖继承 Scanner 配置，非 nil 空切片明确选择自动策略
- 授权 Linux/PVE 与隔离网络的实测证据及尚未验证的平台边界见 [docs/host-discovery-network-acceptance-matrix.md](docs/host-discovery-network-acceptance-matrix.md)；编译不等于跨平台运行验证

全端口直扫示例：

```bash
go run ./cmd port -target example.com -ports 1-65535 -Pn
```

仅扫描 TCP 端口，不执行主机发现和服务识别：

```bash
go run ./cmd port -target example.com -ports 1-65535 -Pn -nf
```

### 5.2 首页识别（web）

```bash
go run ./cmd web -url https://example.com -include-headers -max-body 4096
```

如果你要验证 `RedirectChain`，可以先启动本地测试服务：

```bash
go run ./examples/redirect_server
```

再执行：

```bash
go run ./cmd web -url http://127.0.0.1:18080 -include-headers
```

预期返回结果中的 `Response.Header.RedirectChain` 会包含：

```json
[
  "http://127.0.0.1:18080/login",
  "http://127.0.0.1:18080/home"
]
```

### 5.3 目录爆破（dir）

```bash
go run ./cmd \
  dir \
  -url https://example.com \
  -dict=simple \
  -dict-max=500 \
  -dict-concurrency=50
```

### 5.4 协议账号口令探测（weak）

```bash
gomap weak -target example.com -ports 21,22,3306,5432,6379
```

启用未授权探测与补采示例：

```bash
gomap weak -target example.com -ports 6379,27017,11211,2181 -enable-unauth -enable-enrichment
```

常用参数：
- `-target`: 单个目标 IP 或域名
- `-ips`: 多目标输入，逗号分隔，支持 IP/域名/CIDR
- `-ports`: 探测端口范围，默认 `21,22,23,3306,5432,6379`
- `-protocols`: 限定 secprobe 协议，逗号分隔，例如 `ssh,redis,mssql,rdp,vnc,smb,smtp,amqp,oracle,snmp`
- `-timeout`: 资产发现与 secprobe 单次操作超时秒数（`weak` 默认 `1`）；不是整个目标或整本字典的总时限，每次认证独立计时
- `-weak-concurrency`: 弱口令全局并发上限（默认 `10`），所有目标服务共享，不代表每个目标可同时尝试 10 组凭据
- `-weak-per-target`: 单目标服务（`地址+端口+协议`）凭据并发上限；默认 `0` 表示按协议策略 `high=1 / medium=3 / low=10`，不是不限并发。SSH 默认 `1`（串行）；正数显式覆盖，但仍受全局上限限制
- `-up`: 内联凭证，格式 `admin : admin,root : root`
- `-upf`: 凭证文件，一行一个 `username : password`
- `-stop-on-success`: 单目标命中后停止继续尝试
- `-enable-unauth`: 启用 `redis` / `mongodb` / `memcached` / `zookeeper` 未授权访问探测
- `-enable-enrichment`: 对成功 finding 追加详情补采
- `-v`: 输出控制台日志，并在 stderr 实时输出不含凭据的认证耗时、分类及候选级汇总

说明:
- 默认仍只执行 credential 探测
- 当前内置 `credential` 协议列表：`activemq, ftp, ssh, imap, kafka, ldap, pop3, mssql, mysql, postgresql, redis, elasticsearch, zabbix, neo4j, smtp, telnet, amqp, oracle, rdp, vnc, smb, snmp, mongodb`
- `snmp` 第一版按 `v2c community` 接入，内置字典使用兼容现有解析器的 `: community` 行格式
- `weak` 子命令当前发现阶段固定使用 `TCP`，上述 `snmp` 能力不等价于已覆盖常规 `UDP/161` SNMP 发现
- `-enable-enrichment` 仅对成功 finding 生效，补采失败不会改变主 finding 成败
- 凭据并发由共享 `pkg/secprobe/engine` 统一调度，全局受 `-weak-concurrency`（`Concurrency`）限制，单目标服务（`地址+端口+协议`）受 `-weak-per-target`（`PerTargetConcurrency`）或协议策略风险默认额度限制；`ssh`/`smb`（`high`）默认 `1`
- 输出结果直接包含结构化 `Status`（`completed` / `matched` / `interrupted` / `canceled` / `skipped`）与 `ErrorCode`（`authentication` / `connection` / `timeout` / `canceled` / `insufficient_confirmation` / `credentials` / `configuration`），已移除旧版整批 `Prober` 兼容路径与隐藏内部状态字段
- 协议扩展约束、接入步骤与结果语义请参考 [docs/secprobe-protocol-extension-guide.md](docs/secprobe-protocol-extension-guide.md)
- 三方库调用与原子 provider 迁移说明请参考 [docs/secprobe-third-party-migration-guide.md](docs/secprobe-third-party-migration-guide.md)

#### 如何设置单目标 SSH 并发

全局上限与单目标上限同时生效。例如，只扫描一个 SSH 服务时：

| 参数 | 认证并发上限 |
|---|---:|
| 均不指定（全局默认 10，SSH 策略默认 1） | 1 |
| `-weak-concurrency 10 -weak-per-target 3` | 3 |
| `-weak-concurrency 2 -weak-per-target 3` | 2 |

使用内置字典，将单目标 SSH 并发显式设为 3，并将单次操作预算设为 5 秒：

```bash
gomap weak -ips 192.168.1.10 -ports 22 -timeout 5 -weak-per-target 3
```

无需额外指定 `-protocols ssh` 或 `-upf`。上述并发是上限，不保证始终满载或三倍加速；服务端限流和账号锁定策略仍然生效。只对有授权的目标提高并发。

`-timeout 5` 不表示整本字典 5 秒结束。普通密码拒绝会继续下一组，单次超时则中止该目标并返回 `interrupted/timeout`。最终 JSON 仍在整批返回后输出；使用 `-v` 可观察认证过程，不能仅凭没有最终结果认定超时或卡死。

#### 认证耗时诊断

```bash
gomap weak -ips 192.168.1.10 -ports 22 -timeout 5 -weak-per-target 3 -v 2>ssh-diagnostic.log
```

stderr 中 `[secprobe]` 前缀的记录包括：
- `phase_start/phase_end`：独立 `weak` 的资产发现与安全探测阶段耗时（不含 `go run` 编译时间）。
- `credential_list`：该候选加载的去重后凭据数；不是结果中 `Meta.Attempted` 的目标服务数。
- `auth_start/auth_end`：每次认证的编号、耗时 `duration_ms` 和返回分类 `class`。分类只输出固定值，不输出原始错误；`authentication` 表示明确拒绝，`unspecified/other` 表示未给出标准分类，不擅自认作密码错误。
- `auth_summary`：候选最终状态、加载数、实际调用数 `started/finished`、实际调用重叠峰值 `peak`、各分类数量（如 `count_authentication`、`count_timeout`）、平均/最小/最大耗时。
- `auth_wall_ms` 是该候选首次调用开始到最后一次调用结束的时间；`auth_total_ms` 是所有调用耗时之和，并发时可以大于墙钟时间。耗时包含认证器内部建连、握手、认证与资源回收，不含 engine 排队和诊断写入；不提供这些内部阶段的进一步拆分。

`peak` 按每个候选的实际认证调用时间区间计算，不是配置上限或排队数；多个候选时不能把各候选峰值直接相加。诊断仅在启用时保留调用时间用于统计，并同步写入 stderr，会有少量观测开销。SDK 可通过可选的 `CredentialProbeOptions.DiagnosticWriter` 接收相同诊断，nil 时关闭；writer 应及时返回，写入错误不影响认证结果，诊断文本不是稳定的结果 API。

`port -weak -v` 同样提供认证记录及安全阶段耗时；未启用 `-weak` 的端口扫描不受影响。诊断与 stderr 命中提示均不打印用户名、密码、证据或原始认证错误。**最终 JSON 仍保留原有命中凭据，请勿未经脱敏分享结果 JSON；排查时仅提供 `[secprobe]` 诊断行。**

### 5.4.1 secprobe 统一原子调度架构

- `secprobe` 采用“代码驱动原子协议执行 + metadata 驱动静态声明 + 共享 engine 统一调度”的模式，主链路为 `metadata -> planner -> engine -> atomic provider`。
- 弱口令候选生成收口为 `metadata.dictionary -> credential profile -> generator -> engine`，在候选进入活跃执行阶段时按需加载字典。
- 协议握手、认证、未授权确认、补采等交互逻辑落在协议实现代码中；协议名、别名、默认端口、能力、默认用户、风险标签（`lockout_risk`）与共享密码源集中声明在 `app/secprobe/protocols/*.yaml`。
- 全局在途操作受 `Concurrency` 限制，目标服务（`地址+端口+协议`）受 `PerTargetConcurrency` 或协议策略默认额度（`high=1`、`medium=3`、`low=10`）限制。
- 所有内置与三方协议均通过 `RegisterAtomicCredential(...)` / `RegisterAtomicUnauthorized(...)` 注册，统一响应 context deadline / cancel 并回收连接资源；旧整批 `Prober` 接口与兼容转换层已移除。
- `memcached` 使用 `simple template` 执行器，`zookeeper`、`redis`、`mongodb` 的未授权确认使用 code-backed `CheckUnauthorizedOnce` 原子实现。
- 内置弱口令默认只维护一份共享密码池 `app/secprobe/dicts/passwords/global.txt`，通过 `Credentials`、`-up` 或 `-upf` 可显式指定凭据。
- 协议扩展约束、接入步骤与结果语义请参考 [docs/secprobe-protocol-extension-guide.md](docs/secprobe-protocol-extension-guide.md)。
- 三方库调用与原子 provider 接入方式请参考 [docs/secprobe-third-party-migration-guide.md](docs/secprobe-third-party-migration-guide.md)。

### 5.5 端口扫描后附加弱口令探测

```bash
gomap port -target example.com -ports 21,22,3306,5432,6379 -weak
```

启用未授权探测与补采示例：

```bash
gomap port -target example.com -ports 6379,27017,11211,2181 -weak -weak-enable-unauth -weak-enable-enrichment
```

说明：
- `port -weak` 仅支持 `tcp`，不支持 `udp`
- 输出保持最小包裹结构：`{"asset": ..., "security": ...}`
- 弱口令并发规则与 `weak` 相同：全局默认 `10` 不代表单目标并发，SSH 默认 `1`；这些参数仅在启用 `-weak` 时生效，不改变端口扫描的 `-c` / `-concurrency`
- 示例：`gomap port -ips 192.168.1.10 -ports 22 -weak -timeout 5 -weak-per-target 3`（显式设置单目标认证并发；`-timeout` 同时影响前置资产扫描）

参数说明：
- `-proto`: `tcp` 或 `udp`
- `-target`: 单个目标 IP 或域名（与 `-ips` 二选一）
- `-ips`: 多目标，逗号分隔，支持 IP/域名/CIDR（与 `-target` 二选一）
- `-c`, `-concurrency`: 端口扫描并发数
- `-rate`, `-ratelimit`: 端口扫描全局速率限制（每秒）
- `-Pn`: 跳过 HostDiscovery，直接进入端口扫描
- `-include-headers`: `web` 模式返回响应头
- `-max-body`: `web` 模式返回体最大字节数，`0` 表示完整 body
- `-max-fp`: 最多做服务识别的开放端口数（默认 `50`，也支持 `-max-fingerprint-ports`）
- `-honeypot-open-threshold`: 疑似蜜罐判定最小开放端口数（默认 `100`）
- `-honeypot-open-ratio`: 疑似蜜罐判定开放占比阈值（默认 `0.85`，范围 `0~1`）
- `-csv`: 是否写入 CSV 结果文件（默认关闭）
- `-csv-mode`: CSV 写入模式，`append|overwrite`（默认 `append`）
- `-weak`: `port` 模式下附加协议账号口令探测
- `-weak-protocols`: `port` 模式下仅探测指定协议，逗号分隔
- `-weak-concurrency`: 仅 `port -weak` 生效，弱口令全局并发上限（默认 `10`），所有目标服务共享，不是端口扫描并发
- `-weak-per-target`: 仅 `port -weak` 生效，单目标服务（`地址+端口+协议`）凭据并发上限（默认 `0`=按协议策略，SSH 默认 `1`）；与全局上限共同限制实际并发
- `-weak-stop-on-success`: `port` 模式下单目标命中后停止继续尝试
- `-weak-enable-unauth`: `port -weak` 模式下启用未授权访问探测
- `-weak-enable-enrichment`: `port -weak` 模式下对成功 finding 追加详情补采
- `-dict`: `simple|normal|diff`
- `-dict-file`: 自定义字典文件路径
- `-dict-max`: 最大加载字典行数，`0` 表示不限制

兼容说明：
- 旧用法 `go run ./cmd -target ...` 仍可用（自动按 `port` 模式执行）
- 建议逐步迁移到子命令模式（`host/port/web/dir/weak`）

## 6. 依赖形式调用（推荐）

> 当前 `go.mod` 模块名为 `gomap`。如果你在私有仓库发布，请将模块名改为你的仓库地址（如 `github.com/your-org/gomap`），然后在业务项目 `go get` 使用。

### 6.1 端口扫描调用

```go
package main

import (
    "context"
    "fmt"
    "time"

    "github.com/yrighc/gomap/pkg/assetprobe"
)

func main() {
    scanner, err := assetprobe.NewScanner(assetprobe.Options{
        PortConcurrency: 300,
        PortRateLimit:   3000,
        Timeout:         2 * time.Second,
    })
    if err != nil {
        panic(err)
    }

    res, err := scanner.Scan(context.Background(), assetprobe.ScanRequest{
        Target:          "example.com",
        PortSpec:        "80,443,1-1024",
        Protocol:        assetprobe.ProtocolTCP,
        PortConcurrency: 100,
        PortRateLimit:   1000,
    })
    if err != nil {
        panic(err)
    }

    fmt.Println(res.Target, res.ResolvedIP, res.Meta.OpenPorts)
}
```

### 6.2 多目标端口扫描调用

```go
batch, err := scanner.ScanTargets(context.Background(), []string{
    "192.168.1.10",
    "192.168.1.0/30",
    "example.com",
}, assetprobe.ScanCommonOptions{
    PortSpec:        "80,443",
    Protocol:        assetprobe.ProtocolTCP,
    PortConcurrency: 300, // 多目标时表示全局总并发
})
if err != nil {
    panic(err)
}

for _, item := range batch.Results {
    if item.Error != "" {
        fmt.Println(item.Target, "scan failed:", item.Error)
        continue
    }
    fmt.Println(item.Result.Target, item.Result.Meta.OpenPorts)
}
```

`ScanTargets` 会在批量入口展开 CIDR 目标，并保持去重后的输入顺序返回结果。

HostDiscovery 配置语义：
- 有效配置中的空 `Modes` 选择目标级自动策略；非空 `Modes` 严格按调用方给定顺序执行，不会自动增删探针。请求级覆盖中，`nil` 表示继承 Scanner 配置，非 nil 空切片表示显式选择自动策略；旧的 `icmp-echo → tcp-connect` 组合可继续显式配置
- `Timeout` 是一次单目标探针的等待上限：ICMP/ARP 为本轮原生收发预算，TCP Connect/SYN/ACK 为一个端口的一次等待预算
- `Retries` 表示显式模式或自动策略轮最多执行的总轮数，不是额外重试次数；默认 `1` 即只执行一轮
- 自动策略中，直连 ARP 正常无信号只重试 ARP；其他目标每轮并发 ICMP 和 TCP。能力不可用在同轮降级，并在本次目标调用的后续轮次跳过；任一探针确认存活优先，至少一种探针有效执行并正常未命中时返回未确认，仅所有允许的探针都未能有效执行时返回错误
- 一轮 TCP Connect、TCP SYN 或 TCP ACK 会尝试全部配置端口，最多保留 `8` 个在途端口；父 `context` 可以提前终止整个过程
- 自动策略只使用已配置的有效 TCP 发现端口；一轮 IP 探测的 ICMP 与 TCP 预算重叠，不新增 80/443 或其他端口
- Linux SYN/ACK 首版仅支持 IPv4；ARP 只接受内核确认的无网关直连以太网 IPv4 路由。IPv6 SYN/ACK、NDP、macOS/Windows 的 SYN/ACK/ARP 不在 R3 范围
- ARP 没有事务 ID，代理 ARP 也可能代答；命中表示当前接口窗口内收到字段完整关联的回复，不证明目标对应某台唯一物理设备
- 已完成受控单测、Linux 容器与授权 Debian/PVE 网络验收，以及 Linux/macOS/Windows 交叉编译；未实测的平台能力仍按平台矩阵标注，不以编译代替运行验证
- 原生 ICMP/SYN/ACK 通常依赖系统允许 ping socket 或 `CAP_NET_RAW`/root；ARP 依赖 `CAP_NET_RAW`。GoMap 不修改权限、路由、防火墙或 sysctl
- 真实协议集成测试默认关闭。仅在隔离网络中设置 `GOMAP_HOSTDISCOVERY_INTEGRATION=1`，并提供 `GOMAP_HOSTDISCOVERY_ICMP4_TARGET`、`GOMAP_HOSTDISCOVERY_ICMP6_TARGET`；Linux 还需 `GOMAP_HOSTDISCOVERY_TCP_TARGET`、`GOMAP_HOSTDISCOVERY_SYN_PORT`、`GOMAP_HOSTDISCOVERY_ACK_PORT`、`GOMAP_HOSTDISCOVERY_TCP_CLOSED_PORT`、`GOMAP_HOSTDISCOVERY_ARP_TARGET`、`GOMAP_HOSTDISCOVERY_NO_REPLY_TARGET`。无 raw 权限的 Connect 降级场景独立运行，还需 `GOMAP_HOSTDISCOVERY_CONNECT_FALLBACK_TARGET`、`GOMAP_HOSTDISCOVERY_CONNECT_FALLBACK_PORT`；不得与要求 raw 权限的场景混用。显式启用但缺少目标、权限或环境前提会直接失败

Linux 显式 SYN 发现示例（不会自动追加 ICMP、Connect 或其他端口）：

```go
HostDiscovery: assetprobe.HostDiscoveryOptions{
    Modes:   []assetprobe.HostDiscoveryMode{assetprobe.HostDiscoveryTCPSYN},
    Ports:   []int{80, 443},
    Timeout: time.Second,
    Retries: 1,
}
```

### 6.3 独立 Host Discovery 调用

`DiscoverHosts` 仅执行主机发现，不初始化服务识别资产，也不会扫描端口、获取页面或触发 `OnEvent`。它只接受 IP/CIDR；CIDR 会按地址递增展开并按首次出现顺序去重。

```go
var scanner assetprobe.Scanner // 独立发现支持零值 Scanner
batch, err := scanner.DiscoverHosts(context.Background(), []string{
    "192.168.1.10",
    "192.168.1.0/30",
}, assetprobe.DiscoverHostsOptions{
    Concurrency: 32,
    HostDiscovery: assetprobe.HostDiscoveryOptions{
        Modes:   []assetprobe.HostDiscoveryMode{assetprobe.HostDiscoveryICMPEcho, assetprobe.HostDiscoveryTCPConnect},
        Timeout: time.Second,
        Retries: 1,
        Ports:   []int{80, 443, 22, 445, 3389},
    },
})
if err != nil && !errors.Is(err, context.Canceled) {
    panic(err) // 配置、空目标或 MaxTargets 超限会在发包前失败
}
if batch == nil { // 调用在目标展开完成前（包括展开期间）已被取消
    return
}
for _, item := range batch.Results {
    if item.Error != "" {
        fmt.Println(item.Target, "discovery failed:", item.Error)
        continue
    }
    if item.Matched {
        fmt.Println(item.Target, "alive via", item.Method)
    }
}
```

- `Concurrency <= 0` 默认 `32`；`MaxTargets <= 0` 默认最多展开、去重后 `65,536` 个结果。超限会在探测前报错，绝不截断。
- `HostDiscovery.Disabled` 只影响 `Scan`/`ScanTargets` 的扫描前置发现；显式调用 `DiscoverHosts` 时会忽略该字段并执行探测。
- 无存活信号返回 `Matched=false` 且 `Method/Error` 为空，表示未确认而非确认离线。单项无效输入或探测失败写入该项 `Error`。
- 目标展开完成前取消会返回 `nil` 批次和顶层 context 错误；进入探测阶段后取消会保留已完成结果，尚未完成项写入 context 错误，并返回完整结果列表和顶层 context 错误。

### 6.4 首页识别调用

首页默认整体超时 **10 秒**；可通过传入 context 的 deadline 覆盖，所有网络阶段、重定向、兼容重试及 favicon 共用该截止时间，取消会中断实际请求。无需分别配置 DNS、连接或 TLS 超时，端口探测的 `Options.Timeout` 不影响首页。favicon 自身最多 3 秒且受整体剩余时间限制，其独立失败不丢弃主页面；整体到期仍返回超时。错误链和详细约定见 [SDK 说明](pkg/assetprobe/README.md#首页探测超时与错误)。

```go
page, err := scanner.DetectHomepageWithOptions(context.Background(), "https://example.com", assetprobe.HomepageOptions{
    IncludeHeaders: true,
    MaxBodyBytes:   4096,
})
if err != nil {
    panic(err)
}

fmt.Println(page.Title, page.Response.Header.StatusCode, page.Response.Header.Server, len(page.Response.Body))
```

### 6.5 目录爆破调用

```go
dirs, err := scanner.ScanDirectories(context.Background(), "https://example.com", assetprobe.DirBruteOptions{
    Enable:   true,
    Level:    assetprobe.DirBruteSimple,
    MaxPaths: 200,
})
if err != nil {
    panic(err)
}

fmt.Println(dirs.Target, dirs.Port, len(dirs.Paths))
```

### 6.6 协议账号口令探测调用

```go
scanResult, err := scanner.Scan(context.Background(), assetprobe.ScanRequest{
    Target:   "127.0.0.1",
    PortSpec: "21,22,3306,5432,6379",
    Protocol: assetprobe.ProtocolTCP,
})
if err != nil {
    panic(err)
}

security := secprobe.Run(
    context.Background(),
    secprobe.BuildCandidates(scanResult, secprobe.CredentialProbeOptions{}),
    secprobe.CredentialProbeOptions{
        Concurrency:          10,
        PerTargetConcurrency: 3,
    },
)

// 结果直接包含结构化 Status 与 ErrorCode 字段，通过 ToJSON 即可序列化输出。
out, _ := security.ToJSON(true)
fmt.Println(string(out))
```

### 6.7 依赖注入（DI）集成示例

适合在你的业务服务中抽象接口，便于测试替换：

```go
package probe

import (
    "context"
    "github.com/yrighc/gomap/pkg/assetprobe"
)

type PortScanner interface {
    Scan(ctx context.Context, req assetprobe.ScanRequest) (*assetprobe.ScanResult, error)
}

type Service struct {
    scanner PortScanner
}

func NewService(scanner PortScanner) *Service {
    return &Service{scanner: scanner}
}

func (s *Service) Run(ctx context.Context, target string) (*assetprobe.ScanResult, error) {
    return s.scanner.Scan(ctx, assetprobe.ScanRequest{
        Target:   target,
        PortSpec: "80,443",
        Protocol: assetprobe.ProtocolTCP,
    })
}
```

## 7. 返回结果与 JSON 建议

库调用时建议：
- 内部流程：优先使用结构体 `ScanResult`（类型安全、易扩展）
- 对外输出：在边界层转 JSON（HTTP/Kafka/落库）

针对“全端口伪开放/蜜罐”类目标，扫描器默认策略：
- 当开放端口非常多时，仅对前 `50` 个开放端口做服务指纹识别，其余端口仍标记为 `open`
- 当满足 `开放端口数 >= 100` 且 `开放占比 >= 85%` 时，结果中会标记 `Meta.SuspectedHoneypot=true`
- `concurrency` 控制同时运行多少个端口探测任务
- `ratelimit` 控制整个进程内端口探测的起始速率上限

CSV 输出说明：
- `gomap port -csv` -> `logs/port.csv`
- `gomap web -csv` -> `logs/web.csv`
- `gomap dir -csv` -> `logs/dir.csv`

已提供便捷方法：

```go
b, err := res.ToJSON(true) // pretty=true 输出格式化 JSON
```

## 8. 应用场景建议

- 场景 A：资产发现平台
  - 对网段/域名做周期探测，结果入库后做资产画像
- 场景 B：攻防演练前置探测
  - 快速识别暴露端口、协议与 Web 首页特征
- 场景 C：合规检查
  - 对重点 IP 列表做端口开放面基线核查
- 场景 D：研发环境自检
  - CI/CD 或发布后探测关键端口和页面可达性

## 9. 运行与开发

```bash
# 运行测试
go test ./...

# 运行示例
go run ./examples/library

# 主 CLI
go run ./cmd port -target example.com -ports 80,443 -c 200 -rate 3000
```

## 10. 版本发布与 Changelog

- 提交规范：Conventional Commits（`feat/fix/docs/refactor/...`）
- 自动检查：
  - PR 标题语义检查：`.github/workflows/commitlint.yml`
  - 本地提交钩子：`husky + commitlint`
- 自动版本与变更日志：
  - `release-please` 工作流：`.github/workflows/release-please.yml`
  - 自动生成/更新 `CHANGELOG.md`
  - 自动创建 release PR 并管理版本 tag

本地启用提交钩子：

```bash
npm install
```

CD 发布说明（`.github/workflows/release.yml`）：
- 触发条件：推送标签 `v*`（如 `v1.0.0`）
- 自动构建平台：
  - Linux: `amd64` / `386` / `arm64` / `armv7`
  - macOS: `amd64` / `arm64`
  - Windows: `amd64` / `386` / `arm64`
- 自动发布：将二进制与 `checksums.txt` 上传到 GitHub Release

## 11. 注意事项

- 仅在授权范围内进行探测
- 高并发与高探测速率会显著增加目标压力，建议控制 `c/rate/dict-concurrency`
- 字典文件属于可选资源，可按你的场景裁剪或替换
