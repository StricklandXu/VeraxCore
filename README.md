# VeraxCore

基于 Go 的企业资产核查原型。当前版本完成单目标命令行闭环：规则选择 → 顺序执行 Nmap/Nuclei → 结构化解析 → 预期与实测比对 → SQLite 落库 → 摘要输出。

首次运行请看[中文使用手册](docs/VeraxCore使用手册.md)，包含一键验收、双终端演示、退出码解释、报告与数据库查询示例。

毕业设计的任务书对照、环境复验及答辩复跑步骤见[交付核对记录](docs/verification/2026-12-02-delivery-audit.md)。
第 5 条的并发配置、实测数据和复跑命令见[离线复核多档并发实验](docs/verification/2026-12-02-concurrency-experiment.md)。
第 5 条的独立真值、单源与多源对照、实测指标和复跑命令见[带真值的离线裁决实验](docs/verification/2026-12-02-ground-truth-experiment.md)。
毕业设计的[总体架构图、核查与复核流程图和异步复核时序图](docs/diagrams/README.md)提供可编辑 SVG 与 PNG 成图，并标注 P5、P6 与 P7 的实现及验收边界。

## 环境与构建

- Go 1.25 或更新版本。
- Nmap、Nuclei 3.x 可在 PATH 中调用，或通过命令行指定可执行文件路径。
- SQLite 使用 `modernc.org/sqlite`，不需要 CGO、C 编译器或 sqlite3 命令行工具。

在项目根目录执行 PowerShell 命令：

```powershell
go mod download
go build -o bin/veraxcore.exe ./cmd/veraxcore
go build -o bin/demo.exe ./cmd/demo
```

如果 Go 的全局缓存目录不可写，可以先为当前终端指定项目内缓存，再执行构建命令：

```powershell
$env:GOPATH = Join-Path (Get-Location) '.cache/go'
$env:GOMODCACHE = Join-Path (Get-Location) '.cache/gomod'
$env:GOCACHE = Join-Path (Get-Location) '.cache/go-build'
```

## 运行最小闭环

终端一：启动本地演示服务，默认关闭调试页面及 3306 监听。

```powershell
.\bin\demo.exe
```

终端二：执行核查。

```powershell
.\bin\veraxcore.exe -target http://127.0.0.1:8080 -asset-type web
```

程序创建 `data/veraxcore.db`。终端显示任务编号、工具执行状态和各条规则的结论。根页面是演示服务说明，当前产品入口是命令行。

需要演示“不符合预期”时，先在终端一按 Ctrl+C 停止服务，再运行：

```powershell
.\bin\demo.exe -debug -expose-port 3306
```

再次运行相同的核查命令，会观察到 TCP 3306 开放，以及调试页面命中。3306 仅为本地 TCP 监听，不运行 MySQL；调试页面仅返回固定演示标记。

如果本机已有服务监听 3306，默认核查会直接报告该端口不符合预期。此时用 `demo.exe -debug` 即可演示两个不符合项，不必再占用同一端口。需要完全可控的端口演示时，可将 JSON 中的扫描端口、端口规则和名称一起改为一个空闲端口，例如 13306，并使用 `-expose-port 13306`。

工具路径可显式指定：

```powershell
.\bin\veraxcore.exe -target http://127.0.0.1:8080 -nmap 'C:\Program Files (x86)\Nmap\nmap.exe' -nuclei "$env:USERPROFILE\go\bin\nuclei.exe"
```

其他参数可通过 `-h` 查看。`-json` 输出完整结构化报告；`-tool-timeout 45s` 设置每个工具的最大运行时间；`-db` 设置 SQLite 路径。

退出码：`0` 全部符合预期；`1` 参数、配置或持久化错误；`2` 存在不符合预期的项目；`3` 存在无法判定或工具执行不完整。无法判定优先于不符合预期。

## 两条初始规则

`configs/rules.json` 将 `web` 资产映射到 TCP 3306 检查、`veraxcore-demo` 标签以及项目自带模板。

- `port_closed`：明确观察到关闭才符合预期；开放则不符合预期；过滤、未覆盖或工具失败均无法判定。
- `template_not_matched`：模板已加载、请求完成且没有错误时，未命中才符合本条预期；命中则不符合预期。空输出或请求失败不视为通过。

模板路径相对于 JSON 文件所在目录解析。当前使用单请求 HTTP 模板，判定依据包含 Nuclei 的完成统计；后续接入多步骤、工作流等模板时，需要同步审查完成条件。

执行状态 `success / failed / timeout / canceled` 与核查结论 `compliant / non_compliant / unknown` 分别保存。`completed` 表示两个工具都完成了有效扫描；`partial` 表示至少一个工具失败。任务完成不代表资产符合预期，单条检查未命中也不代表资产安全。

## 离线回放演示核查

回放读取本地 JSON，核查同一演示入口的 `GET /debug` 是否返回 HTTP 200 且正文包含 `VERAXCORE_DEMO_DEBUG_ENABLED`。运行时只读取输入文件并输出 JSON。以下两份样本均在文件内标注为合成数据。

```powershell
go run ./cmd/verax-replay -input testdata/replay/confirmed.json
go run ./cmd/verax-replay -input testdata/replay/conflict.json
```

输入对象必须包含 `synthetic` 布尔值和 `records` 数组。每条记录注明来源、唯一证据 ID、原始记录引用、核查项 ID、批次 ID、带时区的 RFC3339 观测时间，以及实际入口的协议、主机、有效端口、方法和路径。用同一批次 ID 标识同一演示实例的同一轮观测。只有核查项、批次、入口一致且观测时间差至多 30 秒的两份证据可比较。

- `nuclei` 存档包含固定模板 `templates/demo-debug.yaml`（`veraxcore-debug-exposure`）的请求计划、执行状态、退出码、stdout 和 stderr。计划入口与观测入口一致，完成统计必须证明该单次请求成功完成。命中的 `matched-at` 也须对应观测入口。
- `http` 存档包含独立 GET 的执行状态、响应状态码、响应正文、正文完整性和是否跟随重定向。完整且未重定向的 200 响应包含标记时为正证。完整且未重定向的 200 或 404 响应缺少标记时为反证。HTTP 存档必须来自独立观测。缺少独立 HTTP 存档的历史运行适用于单源回放。
- 每种来源最多一条。重复来源的记录全部排除，其他可采纳的证据仍会保留。原始引用必须按输入数组的零基下标和来源写为 `#/records/<index>/<source>`，并指向当前记录中的存档。引用错误为 `invalid_raw_ref`，对应存档缺失或为 `null` 时为 `raw_ref_archive_missing`。

两份可比较的正证得出 `CONFIRMED`，一正一反得出 `CONFLICT`，两份反证得出 `NO_FINDING`。一份正证且另一来源缺席时得出 `SUSPECTED`，其余情况得出 `INSUFFICIENT_EVIDENCE`。输出含有稳定的理由代码、可采纳的证据引用及排除原因。任一裁决成功写出 JSON 时退出 0，无法读取输入或输入格式非法时退出 1。

### P3 双源实测验收

在项目根目录的 PowerShell 中运行。Windows 环境需要 Python 3.7 或更新版本，以及 PATH 上的 `go`、`nuclei`、`curl.exe` 和 `netstat.exe`。

```powershell
py -3 scripts/verify_replay.py
```

脚本依次运行标记开启和关闭两个场景。每个场景启动独立的回环演示进程。Nuclei 使用项目的 `templates/demo-debug.yaml`，curl 独立请求同一实例的 `GET /debug`。每路直接写入自己的原件，结束后保存执行状态。采集完成后，脚本按监听 PID 和进程记录核对实例，只结束该批启动的演示进程，再用 `synthetic: false` 的输入调用 `verax-replay`。

每次运行在 `.runtime/acceptance/p3/` 下创建新目录，并为每个场景分配独立批次。控制台打印该批次 `summary.json` 的路径。同目录可复核 `instance.json`、`nuclei.plan.json`、`nuclei.json` 和两条输出流，以及 `http.json`、`http.headers`、`http.body` 和 curl 的原始输出。回放的输入、输出、错误流及含退出码的执行记录分别为 `replay.input.json`、`replay.stdout.json`、`replay.stderr`、`replay.execution.json`。

开启场景须得到 `CONFIRMED / both_positive`，关闭场景须得到 `NO_FINDING / both_negative`。每批摘要同时核对监听进程、请求入口、30 秒窗口及两条证据的引用和原件。两个批次都通过时验收命令退出 `0`。回放退出 `0` 表示成功输出裁决，采集失败、缺档或其他验收检查失败时，验收命令退出 `1`。

故障回归各运行一个标记关闭批次，输入标明 `synthetic: true`，批次目录带 `test-` 前缀。

```powershell
py -3 scripts/verify_replay.py --fault-test http
py -3 scripts/verify_replay.py --fault-test nuclei
```

HTTP 用例在保存响应原件后抛出异常。Nuclei 用例由测试替身写入两条输出流后触发超时。两条命令预期退出 `1`。控制台的 `Fault regression ... PASS` 和摘要中的 `fault_regression.passed` 表示失败原因与原件均已保存，另一来源的证据仍可采纳，且回放排除了失败来源并裁决为 `INSUFFICIENT_EVIDENCE / evidence_excluded`。

## P4 威胁场景离线报告

`configs/demo-threat-model.json` 定义了演示服务、回环 `GET /debug` 入口及调试内容暴露场景。场景配置选择 `web-debug-not-exposed`，归档记录提供实际端口及批次。命令先校验模型关联和各归档记录的入口，再调用离线回放。JSON 报告保留原裁决，并为每条证据补充归档路径和 SHA-256。使用仓库里的合成样本可以直接运行。

```powershell
go run ./cmd/verax-threat-report -model configs/demo-threat-model.json -scenario debug-content-exposure -input testdata/replay/confirmed.json
```

历史实测归档的报告命令、证据核对与拒绝用例见 [P4 验收记录](docs/verification/p4/README.md)。

## P5 威胁场景驱动本地核查

`verax-threat-run` 从双场景模型与规则配置生成观测计划。`plan` 只输出计划，`execute` 顺序运行计划中的回环观测并保存原件和 SQLite 运行记录。调试场景执行两路独立 HTTP 观测，端口场景执行一次本批实验 TCP 端口观测。命令、任务 ID、SQLite 查询和原件见 [P5 实跑验收](docs/verification/p5/README.md)。

```powershell
go run ./cmd/verax-threat-run -mode plan -scenario debug-content-exposure
go run ./cmd/verax-threat-run -mode execute -scenario unexpected-tcp-port-open
```

`report` 按任务 ID 查询已保存的结论；`replay` 只读核对 SQLite 中关联的步骤原件，再离线计算 HTTP 或 TCP 裁决，输出历史结论与重判是否一致。重判不启动演示实例，不调用采集工具，也不修改数据库或原件。可用 `-db` 指定 P5 SQLite 文件。

```powershell
go run ./cmd/verax-threat-run -mode report -task p5-bdnhvxpi7ueuawwdtlz6j6sxo4
go run ./cmd/verax-threat-run -mode replay -task p5-bdnhvxpi7ueuawwdtlz6j6sxo4
go run ./cmd/verax-threat-run -mode replay -task p5-uspniroxvucalscypzidm2syyk
```

新批次用 `decision.provenance` 分别记录本地演示环境、证据来源和故障模式。旧批次保留原有字段，重判将其证据来源标为 `legacy_unspecified`。P4 的 `verax-replay` 仍用于原有 Nuclei 与 HTTP 归档。

用 `list` 从现有 P5 SQLite 只读查询最近任务。默认返回 20 条，`-limit` 可设为 1 到 100。列表按开始时间倒序，包含任务 ID、场景、规则、执行状态及已有裁决。用列表里的任务 ID 可继续查看 `report`。

```powershell
go run ./cmd/verax-threat-run -mode list -limit 10
```

## P6 本地离线复核任务

从项目根目录运行以下命令。`submit` 用 `-db` 选择 P5 库，默认是 `.runtime/acceptance/p5/p5.sqlite`。同一队列的四个操作使用相同的 `-review-db`，默认是 `.runtime/acceptance/p6/p6.sqlite`。以下示例创建一份空队列。P5 库和原件只读，P5 归档中的相对路径按 worker 的工作目录解析。

```powershell
$p5 = '.runtime/acceptance/p5/p5.sqlite'
$p6 = '.runtime/acceptance/p6/review-demo-' + [Guid]::NewGuid().ToString('N') + '.sqlite'
$sourceId = 'p5-bdnhvxpi7ueuawwdtlz6j6sxo4'

$queued = go run ./cmd/verax-threat-run -mode submit -db $p5 -review-db $p6 -task $sourceId | ConvertFrom-Json
go run ./cmd/verax-threat-run -mode status -review-db $p6 -task $queued.task_id
go run ./cmd/verax-threat-run -mode run-next -review-db $p6
go run ./cmd/verax-threat-run -mode status -review-db $p6 -task $queued.task_id

$pending = go run ./cmd/verax-threat-run -mode submit -db $p5 -review-db $p6 -task $sourceId | ConvertFrom-Json
go run ./cmd/verax-threat-run -mode cancel -review-db $p6 -task $pending.task_id
```

`submit` 接受已结束的 P5 任务（`completed`、`partial` 或 `failed`），每次提交返回新的复核 `task_id`。数据库中的 `source_database` 保存 P5 库的绝对路径，`source_task_id` 保存原任务 ID。用复核 ID 执行 `status` 可查看当前状态、已发生的 UTC 时间戳 `queued_at`、`started_at`、`finished_at` 和已有的 `result` 或 `error`。`status` 成功读到记录时退出 `0`，即使该任务状态是 `failed`。

| 状态 | 进入条件 |
| --- | --- |
| `queued` | 提交通过校验，等待领取 |
| `running` | `run-next` 通过 SQLite 条件更新领取一条等待任务 |
| `completed` | P5 的 `Recompute` 成功，`result` 保留同一份重判结构，含 `stored_outcome`、`matches_stored`、`decision`、`verified_originals`。`decision.outcome` 可以是 `INSUFFICIENT_EVIDENCE` |
| `failed` | 读取或重判失败，`error` 保留缺失原件、哈希不符或关联校验失败等原因 |
| `canceled` | 等待中或运行中的复核任务被取消 |

`run-next` 每次处理队列最早提交的一条等待任务，输出最终记录。空队列输出 JSON `null` 并退出 `0`。复核失败时，仍向 stdout 输出已保存的 `failed` 记录，诊断写入 stderr，退出 `1`。

`cancel` 的状态更新提交后即生效。已取消的排队任务不可领取。worker 可能继续完成进行中的原件校验，结果只会写入仍处于 `running` 的记录。如果完成或失败先落库，后续取消返回错误。重复取消 `canceled` 任务返回现有记录。

进程在终态保存前退出时，任务可能保留 `running`。用 `status` 查看 `worker_pid` 和 `started_at`，结合系统中的进程名和启动时间确认该次 worker 是否还在运行。PID 可能被系统复用。确认退出后，可用 `cancel` 关闭遗留记录，再提交同一个 P5 任务生成新的复核 ID。队列只领取 `queued` 任务。

### P6 只读 Web 历史

从项目根目录启动 Web 入口。`-review-db` 选择一份已存在的 P6 库。示例使用本工作区的验收库，也可以传入上节提交任务时使用的库。省略该参数时使用 `.runtime/acceptance/p6/p6.sqlite`。`-listen` 可指定其他回环 IP 和端口，默认是 `127.0.0.1:8766`。

```powershell
$p6 = '.runtime/acceptance/p6/verification-0a0e2ab0a3b343538305df3ee8733d8b/run-_aqlt73u/review.sqlite'
go run ./cmd/verax-threat-review-web -review-db $p6
```

打开 [离线复核历史](http://127.0.0.1:8766/)。列表按提交时间和复核 ID 倒序排列，默认每页 20 条，可通过 `/?page=1&limit=20` 指定页码和每页数量，上限为 100。点击复核 ID 打开 `/review?id=<复核ID>`，可查看时间、状态、已保存的原裁决和重判裁决、一致性、理由及失败诊断。一致性区分一致、不一致和暂无结果。证据引用显示证据 ID、文件名、SHA-256 和 JSON Pointer。

Web 仅从 `p6_reviews` 读取已保存的记录和结果。页面隐藏本机路径，证据文件名作为文本呈现。库不存在或类型错误时，启动命令报错。用 `Ctrl+C` 停止 Web 进程。

示例库同目录的 `summary.json` 记录了正常重判、缺证裁决、不一致对照、失败和取消的复核 ID。浏览对应详情，用 CLI 核对状态、裁决及证据引用。打开 `/?page=2&limit=3` 检查分页，再用不存在的复核 ID 检查 404 页面。

```powershell
$reviewId = 'p6-tneau2ncnzag6fsxdjkszx7fge'
go run ./cmd/verax-threat-run -mode status -review-db $p6 -task $reviewId
go test -count=1 ./internal/threatreview ./internal/threatreviewweb ./cmd/verax-threat-run
go vet ./...
```

在 Web 查询前后用 `Get-FileHash -Algorithm SHA256` 核对该 P6 库、P5 源库和归档文件的哈希。对照 CLI 时，Web 只展示引用中的文件名，CLI 中的完整路径仍可用于在本机找到原件。

### P6 本地 HTTP 异步复核

在项目根目录启动独立的 HTTP 控制服务。`-db` 选择已归档的可信 P5 源库，`-review-db` 选择独立的 P6 队列库。示例使用默认值。源库在启动和复核时通过 P5 只读接口打开，原件仅供离线重判读取。相对原件路径按服务的工作目录解析。队列库可与上面的只读 Web 历史入口共用。

```powershell
$p5 = '.runtime/acceptance/p5/p5.sqlite'
$queue = '.runtime/acceptance/p6/http.sqlite'
go run ./cmd/verax-threat-review-api -db $p5 -review-db $queue -listen 127.0.0.1:8767
```

在另一个 PowerShell 终端提交并查询。提交体只有 `source_task_id`，该 ID 必须对应已结束的 P5 记录。每次提交返回新的复核 `task_id`。`Location` 响应头和 JSON 的 `status_url` 给出同一个相对查询地址。

```powershell
$base = 'http://127.0.0.1:8767'
$body = @{ source_task_id = 'p5-bdnhvxpi7ueuawwdtlz6j6sxo4' } | ConvertTo-Json -Compress
$job = Invoke-RestMethod -Method Post -Uri "$base/api/reviews" -ContentType 'application/json' -Body $body
Invoke-RestMethod -Uri ($base + $job.status_url) | ConvertTo-Json -Depth 20
# 取消仍在等待或运行的复核
Invoke-RestMethod -Method Post -Uri ($base + $job.status_url + '/cancel')
```

查询返回 `status`、已发生的 UTC 时间戳和已有诊断或重判结果。已完成记录的 `result.stored_outcome` 保存历史裁决，`result.decision.outcome` 保存重判裁决，`result.matches_stored` 报告两者是否一致。缺证裁决显示为 `completed / INSUFFICIENT_EVIDENCE`。证据引用保留文件名、证据 ID、SHA-256 和 JSON Pointer，响应隐藏本机绝对路径与数据库位置。

| HTTP 状态 | 含义 |
| --- | --- |
| `202 Accepted` | 提交已持久化，响应包含复核 ID 和查询地址 |
| `200 OK` | 查到复核记录，或取消成功。重复取消返回已取消记录 |
| `400 Bad Request` | ID 无效、JSON 格式或字段不符，或提供了额外查询参数或请求体 |
| `403 Forbidden` | 请求的 Host 或 POST 的 Origin 不符合本地访问要求 |
| `404 Not Found` | P5 源任务、P6 复核任务或 API 路径不存在 |
| `405 Method Not Allowed` | 路径不支持该方法，`Allow` 响应头给出允许的方法 |
| `409 Conflict` | P5 源任务尚未结束，或取消前复核已完成或失败 |
| `413 Content Too Large` | JSON 请求体超过 4 KiB |
| `415 Unsupported Media Type` | 提交的 Content-Type 不是 `application/json` |
| `500 Internal Server Error` | 访问源库或队列失败，服务日志记录详情 |

请求错误返回 `{"error":"错误代码","message":"错误说明"}`。若后台重判失败，查询该记录仍返回 HTTP 200，响应中的 `status` 为 `failed`，`error` 为复核诊断。

服务仅监听显式回环 IP，默认是 `127.0.0.1:8767`。一个后台 worker 在启动时和运行期间领取当前源库的 `queued` 记录，使用队列内已记录的 P5 绝对路径匹配启动配置。用 P6 CLI 预先提交时应使用同一源库路径。提交响应独立于重判，客户端断开后，已入队的任务继续处理。取消先落库时，即便原件校验随后返回，记录仍保持 `canceled`。

用 Ctrl+C 停止服务。worker 停止发起新的领取轮次，并等待本轮处理保存后退出。重启会继续领取 `queued`。异常中断留下的 `running` 保留 `worker_pid` 和 `started_at`，按前文的 P6 恢复约定核对进程，确认退出后取消旧记录并重新提交。

2026-12-01 在 Windows amd64 和 Go 1.26.1 上实跑。`go test -count=1 ./...` 与 `go vet ./...` 均通过。HTTP 测试同步验证了先收到 202、再查询到 `queued → running → completed`，并覆盖无效请求、未知 ID、等待中取消、取消及完成分别先落库、有序停止和重启继续领取。使用两份已有 P5 库的六条归档逐项对照 CLI 重判，HTTP 对应结果全部一致，包含两条 `completed / INSUFFICIENT_EVIDENCE`。临时副本验证了原件缺失与 SHA-256 不符的诊断，两份源库和 20 个归档文件的 SHA-256 前后一致。P6 CLI 操作通过，只读 Web 的历史和六条详情通过、POST 返回 405、队列哈希一致，P7 原归档对照为 60/60。

#### Docker 构建和运行

在 PowerShell 7 中从干净检出构建镜像。构建阶段使用 Go 1.26.1，沿用 Dockerfile 默认的官方 Go 模块代理及 `go.sum` 校验。

```powershell
$dockerSrc = Join-Path ([IO.Path]::GetTempPath()) ('veraxcore-review-api-' + [guid]::NewGuid().ToString('N'))
git clone --branch main --single-branch https://github.com/StricklandXu/VeraxCore.git $dockerSrc
if ($LASTEXITCODE -ne 0) { throw '干净检出失败' }
git -C $dockerSrc status --short
$image = 'veraxcore:review-api'
docker build --no-cache --progress=plain -t $image $dockerSrc
if ($LASTEXITCODE -ne 0) { throw 'HTTP 复核镜像构建失败' }
docker image inspect --format '{{.Id}}' $image
```

以下命令从持有 P5 归档的项目根目录运行。为 API 单独建立可写队列目录，把 P5 库和原件以只读方式挂载到记录所用的 `/work` 相对路径。容器内使用显式的 `-container-listen -listen 0.0.0.0:8767`，宿主端口只发布到 `127.0.0.1`。

```powershell
$queueDir = (New-Item -ItemType Directory -Path (Join-Path '.runtime/acceptance' ('http-queue-' + [guid]::NewGuid().ToString('N')))).FullName
$hostP5 = (Resolve-Path '.runtime/acceptance/p5/p5.sqlite').Path
$originals = (Resolve-Path 'docs/verification/p5/evidence').Path
$apiName = 'verax-review-api-' + [guid]::NewGuid().ToString('N')
docker run --rm -d --name $apiName --publish '127.0.0.1:8767:8767' `
  --mount "type=bind,source=$hostP5,target=/work/.runtime/acceptance/p5/p5.sqlite,readonly" `
  --mount "type=bind,source=$originals,target=/work/docs/verification/p5/evidence,readonly" `
  --mount "type=bind,source=$queueDir,target=/work/queue" $image `
  verax-threat-review-api -container-listen -listen 0.0.0.0:8767 `
  -db /work/.runtime/acceptance/p5/p5.sqlite -review-db /work/queue/review.sqlite

$body = @{ source_task_id = 'p5-bdnhvxpi7ueuawwdtlz6j6sxo4' } | ConvertTo-Json -Compress
$job = Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8767/api/reviews' -ContentType 'application/json' -Body $body
Invoke-RestMethod -Uri ('http://127.0.0.1:8767' + $job.status_url) | ConvertTo-Json -Depth 20
```

用同一镜像单独启动只读 Web，把同一个队列目录只读挂载。待 API 中的任务完成后，可在两个服务中核对同一复核任务。切换 P5 源库时，停止当前 API 容器，将另一份 P5 库和原件挂载到归档记录所用的路径，再使用原队列目录启动 API。

```powershell
$webName = 'verax-review-web-' + [guid]::NewGuid().ToString('N')
docker run --rm -d --name $webName --publish '127.0.0.1:8766:8766' `
  --mount "type=bind,source=$queueDir,target=/work/queue,readonly" $image `
  verax-threat-review-web -container-listen -listen 0.0.0.0:8766 -review-db /work/queue/review.sqlite
docker inspect --format '{{range .Mounts}}{{println .Destination .RW}}{{end}}{{json .NetworkSettings.Ports}}' $apiName $webName
Invoke-WebRequest -Uri ('http://127.0.0.1:8766/review?id=' + $job.task_id)
docker stop $webName $apiName
```

两个容器会在停止后自动删除，队列保留在 `$queueDir`。镜像以 UID/GID `65532:65532` 运行。在只向当前用户开放绑定目录的 Linux 主机上，可用 `--user "$(id -u):$(id -g)"` 启动容器。

复跑两份既有归档的完整验收时，在项目根目录运行以下命令。脚本依次启动两个 API 容器，复用一份队列，随后让只读 Web 与第二个 API 同时运行并核对六条任务。脚本核对实际挂载、宿主回环端口和 SHA-256，以无网络容器执行六条 CLI 重判与 P7 对照，结束时清理它创建的服务容器。

```powershell
$evidence = Join-Path '.runtime/acceptance' ('http-api-docker-' + [guid]::NewGuid().ToString('N'))
py -3 -B scripts/verify_review_api_docker.py --image $image --output $evidence
if ($LASTEXITCODE -ne 0) { throw 'HTTP 容器验收失败' }
```

结果保存在 `summary.json`、`api.json`、`web.json`、`p7.json` 和前后 SHA-256 清单中。每个服务的实际发布端口及挂载权限可在对应的 `*-inspect.json` 中查看。两份输入库及原件的取得方式见下文。

#### HTTP 容器实跑结果

2026-12-01 在 Docker Desktop 4.90.0 上从独立干净检出构建，客户端和 Linux Engine 均为 29.7.2，镜像为 Linux amd64，构建使用 Go 1.26.1。默认 Go 代理无缓存构建通过，总用时 107.1 秒，`go mod download` 用时 72.1 秒。验收镜像为 `veraxcore:review-api-20261201`，ID 为 `sha256:7fe0bea6f44855f784a71aadf7a0d0351c9b49a959afe758495c6aade1713646`。BuildKit 未记录 Git 提交元数据，检出的提交及构建文件另行核对并保存在本地。

两份 P5 库的六次 HTTP 提交均返回 `202`，对应查询均返回 `200`，六份结果与镜像内 CLI 离线重判逐字段一致。两条缺证任务均为 `completed / INSUFFICIENT_EVIDENCE`。API 和只读 Web 同时运行时均可查询这六条记录。Web 历史页和六条详情返回 `200`，10 条证据引用与 API 一致，POST 返回 `405`，查询前后队列 SHA-256 一致。

`docker inspect` 确认两次 API 启动的 P5 库和原件均为只读挂载，队列可写。Web 只读挂载同一队列。三次实际发布的宿主地址均为 `127.0.0.1`。两份 P5 库及 20 个归档文件的 SHA-256 前后一致，镜像内 P7 对照为 `60/60`。宿主 `go test -count=1 ./...` 和 `go vet ./...` 均通过。

本地证据保存在 `.runtime/acceptance/http-api-docker-20261201-92a98a1a/`，构建日志为 `docker-default-build.log`，端到端报告为 `verification/summary.json`。

#### Linux 宿主绑定目录复跑

在运行 Docker Engine 的 Linux 宿主或虚拟机里执行，检出和归档均放在 Linux 文件系统上。以下 Bash 命令使用未启用 `userns-remap` 的 rootful Engine 和 Docker Buildx，执行用户需要能访问本机 Docker socket。

```bash
set -euo pipefail
umask 077
linux_src=$(mktemp -d "$HOME/veraxcore-review-api.XXXXXX")
git clone --branch main --single-branch https://github.com/StricklandXu/VeraxCore.git "$linux_src"
cd "$linux_src"
test -z "$(git status --porcelain)"
mkdir -p .runtime/acceptance
run=$(mktemp -d "$PWD/.runtime/acceptance/http-api-linux.XXXXXX")
image=veraxcore:review-api-linux
git rev-parse HEAD | tee "$run/checkout-commit.txt"
{
  cat /etc/os-release
  uname -srmo
  id
  findmnt -T "$PWD" -o TARGET,SOURCE,FSTYPE
  docker version
  docker buildx version
  docker info --format '{{.OperatingSystem}} {{.DockerRootDir}} {{json .SecurityOptions}}'
} | tee "$run/linux-host.txt"
docker buildx build --no-cache --progress=plain --load -t "$image" . 2>&1 | tee "$run/docker-build.log"
docker image inspect --format '{{.Id}} {{.Config.User}}' "$image" | tee "$run/docker-image-id.txt"
```

按下方 [取得 P5 输入](#取得-p5-输入) 的表恢复两份已验收的 P5 库和六个完整任务目录，保留原相对路径和文件字节。确认两个源库及两处原件目录均位于 Linux 文件系统。容器用户需要读取源库及原件，并对绑定的原件目录有读取和遍历权限。验收脚本在输出目录下新建独立的 `queue/`。上述 `umask 077` 使该目录以 `0700` 创建，当前用户须能在其中创建 SQLite 主文件和日志文件。镜像默认用户为 `65532:65532`，这里将容器 UID/GID 对齐到验收用户。使用 rootless、`userns-remap` 或启用 SELinux 时，按宿主上的实际映射 UID/GID 和挂载标签授予所需权限。

```bash
for path in .runtime/acceptance/p5/p5.sqlite docs/verification/p5/evidence \
    .runtime/acceptance/p5-replay-verification/run-0iubfvlc/{new.sqlite,originals}; do
  findmnt -T "$path" -o TARGET,SOURCE,FSTYPE
done | tee "$run/linux-bind-filesystems.txt"
python3 -B scripts/verify_review_api_docker.py --image "$image" \
  --output "$run/verification" --user "$(id -u):$(id -g)"
```

`verification/*-inspect.json` 记录实际发布地址、端口和绑定挂载，`*-identity.json` 记录服务进程的有效 UID/GID。`p5-permissions.json` 记录两个源库、六个任务目录和原件的属主 UID/GID 及权限，`queue-permissions-*.json` 记录队列创建前后的权限。`sha256-before.json`、`sha256-after.json` 和 `web.json` 分别用于核对原件及队列完整性。`summary.json` 和 `p7.json` 分别记录端到端结果与 `60/60` 对照。

#### 2026-12-01 Linux 虚拟机实跑结果

Ubuntu 24.04.4 LTS（WSL2，`6.18.33.2-microsoft-standard-WSL2`，`linux/amd64`）在 `/dev/sdf` 的 ext4 上运行独立 rootful Docker Engine，客户端和服务端均为 29.10.1。使用 Buildx 0.39.1 从干净的 `d29a42c` 构建镜像 `veraxcore:review-api-linux-d29a42c`，镜像 ID 为 `sha256:4d1188b24d7343869072d9fb0f54f4a8e622e5e5b155831e2a2d2d0f2e93ff1d`。本次临时引擎使用专用网桥，构建时附加 `--network host --allow network.host` 以通过虚拟机网络访问默认 Go 模块代理。旧版构建器复验因 `.dockerignore` 的通配符规则遗漏部分 `internal/` 子目录而失败，BuildKit 无缓存构建通过。

验收用户及两次 API、Web 进程的有效 UID/GID 均为 `1001:1001`。绑定的六个 P5 任务目录和 P6 队列目录均为 `0700`，两份 P5 源库及 20 个原件为 `0600`，API 创建的 `review.sqlite` 为 `0644`，这些路径的属主 UID/GID 均为 `1001:1001`。两次 API 运行各只读绑定一份源库和三个任务目录，并将同一 P6 队列目录以可写方式挂载。Web 将该队列目录只读挂载。`docker inspect` 记录的宿主发布地址依次为 `127.0.0.1:32768`、`127.0.0.1:32769` 和 `127.0.0.1:32770`。

六次提交均为 `202`，六条记录最终均为 `completed`，API 结果与镜像内 CLI 离线重判一致。两条缺证任务均为 `completed / INSUFFICIENT_EVIDENCE`。Web 历史和六个详情均返回 `200`，核对了 10 条证据引用，POST 为 `405`，查询前后队列 SHA-256 一致。22 个 P5 文件在传入虚拟机时匹配既有归档，验收前后 SHA-256 一致，P7 为 `60/60`。更新后的验收脚本也在 Windows Docker Desktop 上通过回归。

本地证据位于 `.runtime/acceptance/http-api-linux-vm-20261201/`。`logs/linux-host.txt`、`logs/docker-build.log` 和 `verification/summary.json` 分别记录宿主环境、构建及端到端结果。物理 Linux 宿主仍待实机复验。

## P7 顺序离线重判与队列复核

在项目根目录的 PowerShell 7 中运行。同一进程按同一份清单执行两组，A 组逐条读取 P5 记录并调用 `Recompute`，B 组提交同一批任务到独立的临时 P6 库，再由一个 worker 按队列顺序调用同一个 `Recompute`。P5 库和归档均以只读方式打开。

```powershell
New-Item -ItemType Directory -Force .runtime/acceptance | Out-Null
go run ./cmd/verax-p7-compare -manifest testdata/p7/acceptance.json -repeat 10 > .runtime/acceptance/p7-comparison.json
$LASTEXITCODE
```

### 取得 P5 输入

固定清单使用两套本地验收归档，每套含正常 HTTP、开放 TCP 和第二路 HTTP 采集故障三个任务。精确复跑需要从 P5 验收工作区或该工作区的离线备份取回以下库及完整任务目录，按项目根目录下的原相对路径放置。SQLite 中记录了原件路径，文件字节需保留，包含原来的换行符。[P5 验收记录](docs/verification/p5/README.md)

| P5 源库 | 源库 SHA-256 | 对应归档目录 |
| --- | --- | --- |
| `.runtime/acceptance/p5/p5.sqlite` | `678a4aaa3a7e1c3bed7ca91fcb428c177abf1e580fa890a6cb41443d27264ffc` | `docs/verification/p5/evidence/<任务 ID>/` |
| `.runtime/acceptance/p5-replay-verification/run-0iubfvlc/new.sqlite` | `fcb3eb2f2b6eaeee9d426acc0f73ec2cc093a02620bc465d92e3904f11b54cd7` | `.runtime/acceptance/p5-replay-verification/run-0iubfvlc/originals/<任务 ID>/` |

手头只有源码时，可在两个新库中各生成同样三种本机回环样本，再用生成的清单运行相同的对照。采集是单独的准备步骤。新样本会有新的任务 ID、端口、时间戳和哈希。

```powershell
$p7 = Join-Path '.runtime/acceptance/p7' ('inputs-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force $p7 | Out-Null
$p5Exe = Join-Path $p7 'verax-threat-run.exe'
go build -o $p5Exe ./cmd/verax-threat-run
if ($LASTEXITCODE -ne 0) { throw 'P5 构建失败' }

$samples = @(
    @{ scenario = 'debug-content-exposure'; outcome = 'CONFIRMED'; exit = 0 }
    @{ scenario = 'unexpected-tcp-port-open'; outcome = 'non_compliant'; exit = 0 }
    @{ scenario = 'debug-content-exposure'; outcome = 'INSUFFICIENT_EVIDENCE'; exit = 1; fault = 'http_wire' }
)
$cases = @(
    foreach ($index in 1..2) {
        $db = Join-Path $p7 "p5-$index.sqlite"
        $archives = Join-Path $p7 "originals-$index"
        foreach ($sample in $samples) {
            $capture = @('-mode', 'execute', '-db', $db, '-archives', $archives, '-scenario', $sample.scenario)
            if ($sample.ContainsKey('fault')) { $capture += @('-fault', $sample.fault) }
            $saved = & $p5Exe @capture 2> (Join-Path $p7 'capture.stderr')
            if ($LASTEXITCODE -ne $sample.exit) { throw "P5 样本执行失败，见 $p7/capture.stderr" }
            $run = $saved | ConvertFrom-Json
            if (!$run.task_id -or $run.decision.outcome -ne $sample.outcome) { throw 'P5 样本裁决或任务 ID 不符' }
            @{ database = $db; task_id = $run.task_id; outcome = $sample.outcome }
        }
    }
)
$manifest = Join-Path $p7 'manifest.json'
@{ cases = $cases } | ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8NoBOM $manifest
go run ./cmd/verax-p7-compare -manifest $manifest -repeat 10 > (Join-Path $p7 'comparison.json')
$LASTEXITCODE
```

### 计时和核对

每轮测量两个批次，各处理六条样本。10 轮交替先跑 A 和先跑 B，各占 5 轮。编译、进程启动、输入清单加载、源文件哈希、结果核对及 JSON 输出在计时边界之外。采样前的完整性核对已读取输入文件，运行期间沿用操作系统文件缓存。

| 指标 | 计时范围 |
| --- | --- |
| 提交耗时（B） | 每次调用 P6 的 `Submit` 到返回，涵盖源任务校验和队列写入 |
| 排队时间（B） | 保存的 `started_at - queued_at`，含后续提交及等待前序任务的时间 |
| 重判执行时间（A、B） | 每条任务调用 `Recompute` 到返回，涵盖原件读取、SHA-256 与指针校验及裁决 |
| 批次总耗时（A） | 从开始读第一条 P5 记录到最后一条重判返回 |
| 批次总耗时（B） | 从打开本轮临时 P6 库到最后一个 `RunNextTimed` 返回，含建表、提交、领取、读取 P5 和保存结果 |

JSON 中计时的单位为纳秒。`summary` 给出 10 轮批次总耗时及每批六条任务的提交、排队、重判耗时之和的最小值、中位数、最大值。各任务的等待时间可重叠，排队时间之和可能超过批次总耗时。

报告逐条输出两组裁决、理由、`stored_outcome`、`matches_stored`、已验证原件及计时。每条的 A 组结果位于 `sequential.result`，B 组位于 `queued.review.result`。两组完整结果逐字段比较，包含证据 ID、SHA-256、JSON Pointer 和采纳或排除记录。B 组用 `Status` 在计时外读回持久化结果，核对终态及复核记录。每轮都核对清单中的预期裁决、原裁决与 `matches_stored`。`sha256_before` 和 `sha256_after` 包含两份源库及对应任务目录的文件哈希。报告列出差异的轮次、任务及字段，比较或输入完整性核对失败时退出非零。

### 本地验收结果

2026-11-26 在 Windows amd64（10.0.26100.0）、Intel Core i5-11260H、Go 1.26.1 上运行，12 个逻辑 CPU，`GOMAXPROCS=12`，队列 1 个 worker。10 轮的 60 次逐条对照全部一致，两组的 `matches_stored` 均为 `true`。2 份 P5 源库和六个归档目录中的 20 个文件在实验前后 SHA-256 完全一致。

| 裁决 | 样本数 | 10 轮核对 | 理由 |
| --- | ---: | ---: | --- |
| `CONFIRMED` | 2 | 20/20 | `both_positive` |
| `non_compliant` | 2 | 20/20 | 已观察到不应开放的端口 |
| `INSUFFICIENT_EVIDENCE` | 2 | 20/20 | `evidence_excluded` |

证据不足的两条 P5 任务为 `partial`，B 组复核状态为 `completed`。每轮两组均核对了 10 份步骤原件引用。

| 指标（ms） | 最小值 | 中位数 | 最大值 |
| --- | ---: | ---: | ---: |
| A 批次总耗时 | 6.290 | 8.447 | 11.512 |
| B 批次总耗时 | 71.805 | 80.836 | 116.274 |
| A 每批重判耗时之和 | 1.173 | 2.789 | 3.357 |
| B 每批重判耗时之和 | 0.521 | 2.877 | 4.095 |
| B 每批提交耗时之和 | 22.782 | 26.768 | 51.417 |
| B 每批排队时间之和 | 181.512 | 203.852 | 340.205 |

耗时描述本机这六条样本在上述计时边界内的观察。逐条结果、原始计时和文件哈希见本地 `.runtime/acceptance/p7-comparison.json`。

`go test -count=1 ./...` 和 `go vet ./...` 均通过。P3 的 4 份历史回放与 P4 的 3 份历史报告均与原输出逐字节一致。P5 六条 CLI 重判、P6 提交、执行、状态查询及只读 Web 检查通过。

### 从干净检出运行主机集成验收

在项目根目录使用 PowerShell 7、Go 和 Python 3.7 或更新版本。脚本在新目录生成两套内置回环演示样本，各有正常 HTTP、开放 TCP 和第二路 HTTP 采集故障。运行目录中的 P5 库和归档由此生成，适合从干净检出复跑。

```powershell
$p7Host = Join-Path $PWD ('.runtime/acceptance/p7-host-' + [guid]::NewGuid().ToString('N'))
$p7Bin = Join-Path $p7Host 'bin'
New-Item -ItemType Directory -Force $p7Bin | Out-Null
go build -o $p7Bin ./cmd/verax-threat-run ./cmd/verax-p7-compare ./cmd/verax-threat-review-web
if ($LASTEXITCODE -ne 0) { throw 'P7 构建失败' }
$p7Runner = Join-Path $p7Bin 'verax-threat-run.exe'
$p7Compare = Join-Path $p7Bin 'verax-p7-compare.exe'
$p7WebExe = Join-Path $p7Bin 'verax-threat-review-web.exe'

py -3 scripts/verify_p7_integration.py prepare --workdir $p7Host --runner $p7Runner
if ($LASTEXITCODE -ne 0) { throw 'P7 样本准备失败' }
py -3 scripts/verify_p7_integration.py verify --workdir $p7Host --runner $p7Runner --compare $p7Compare
if ($LASTEXITCODE -ne 0) { throw 'P7 CLI 对照失败' }

$p7Queue = Join-Path $p7Host 'review/queue.sqlite'
$p7Reviews = Join-Path $p7Host 'review/reviews.json'
py -3 scripts/verify_p7_web.py --reviews $p7Reviews --review-db $p7Queue --web $p7WebExe > (Join-Path $p7Host 'review/web.json')
if ($LASTEXITCODE -ne 0) { throw 'P7 HTTP 对照失败' }
```

`prepare` 保存六条样本、P7 输入清单和初始 SHA-256。`verify` 核对 P5 的 `list/report/replay`，P6 的 `submit/run-next/status` 和 P7 的 60 次双组对照。Web 验收脚本启动本机只读服务，通过 HTTP 浏览历史与详情，将状态、裁决、理由和证据 ID、文件名、SHA-256、JSON Pointer 同 CLI 记录核对，并验证队列文件哈希。证据不足样本在复核中须显示 `completed / INSUFFICIENT_EVIDENCE`。

结果位于本次目录的 `review/summary.json`、`review/comparison.json` 和 `review/web.json`。P5 输入哈希分别保存在 `p5/sha256.json` 和 `review/sha256-after.json`。手动浏览时执行 `& $p7WebExe -review-db $p7Queue`，打开 [复核历史](http://127.0.0.1:8766/)，用 Ctrl+C 停止。清理时删除本次的 `$p7Host` 目录。

2026-11-26 在干净检出的 Windows amd64 工作区实跑，使用 Go 1.26.1 和 Python 3.7.0。六条 P5 记录及 P6 复核核对通过，P7 为 60/60 一致，两份源库和 20 个归档文件的 SHA-256 一致。历史页有六行，历史与六个详情均返回 HTTP 200，页面的 10 条证据引用和 CLI 一致，前后 P6 队列哈希一致。`go test -count=1 ./...` 和 `go vet ./...` 均通过。

### Docker 验收

确认 Docker Engine 正在运行。在项目根目录重新构建镜像。示例使用 Docker Desktop 的 Linux 容器，Go 命令由 `golang:1.26.1-bookworm` 构建阶段编译。运行镜像基于 `python:3.13-slim-bookworm`，工作目录为 `/work`，演示配置位于 `/app/configs`。构建默认使用 `https://proxy.golang.org,direct`。如果该代理在构建网络中不可达，可向构建命令添加 `--build-arg 'GOPROXY=<可达的 Go 模块代理>'`，Go 继续按 `go.sum` 校验依赖。

```powershell
docker version
docker build --no-cache -t veraxcore:p7 .
if ($LASTEXITCODE -ne 0) { throw 'P7 镜像构建失败' }

$p7Docker = Join-Path $PWD ('.runtime/acceptance/p7-docker-' + [guid]::NewGuid().ToString('N'))
$p7P5 = Join-Path $p7Docker 'p5'
$p7Review = Join-Path $p7Docker 'review'
New-Item -ItemType Directory -Force $p7P5, $p7Review | Out-Null

docker run --rm --network none --mount "type=bind,source=$p7P5,target=/work/p5" veraxcore:p7 `
  python /app/scripts/verify_p7_integration.py prepare --workdir /work --configs /app/configs
if ($LASTEXITCODE -ne 0) { throw '容器内样本准备失败' }

docker run --rm --network none `
  --mount "type=bind,source=$p7P5,target=/work/p5,readonly" `
  --mount "type=bind,source=$p7Review,target=/work/review" veraxcore:p7 `
  python /app/scripts/verify_p7_integration.py verify --workdir /work
if ($LASTEXITCODE -ne 0) { throw '容器内 CLI 对照失败' }
```

样本准备仅写入 `p5/`，采集在容器内的回环地址执行。CLI 验收以只读方式挂载 `p5/`，将 P6 队列和验收报告写入独立可写的 `review/`。这两个一次性容器使用 `--network none`。容器默认以 UID/GID `65532:65532` 运行。若 Linux 主机上的绑定目录仅当前用户可写，在 `docker run` 中加上 `--user "$(id -u):$(id -g)"`。

```powershell
$p7WebContainer = 'veraxcore-p7-web-' + [guid]::NewGuid().ToString('N')
docker run --rm -d --name $p7WebContainer -p 127.0.0.1:8766:8766 `
  --mount "type=bind,source=$p7Review,target=/work/review,readonly" veraxcore:p7 `
  verax-threat-review-web -container-listen -listen 0.0.0.0:8766 -review-db /work/review/queue.sqlite
if ($LASTEXITCODE -ne 0) { throw '容器内 Web 启动失败' }

docker inspect --format '{{range .Mounts}}{{println .Destination .RW}}{{end}}' $p7WebContainer
py -3 scripts/verify_p7_web.py --reviews (Join-Path $p7Review 'reviews.json') `
  --review-db (Join-Path $p7Review 'queue.sqlite') --url http://127.0.0.1:8766 > (Join-Path $p7Review 'web.json')
if ($LASTEXITCODE -ne 0) { throw '容器 HTTP 对照失败' }
```

Web 仅挂载只读的 `review/`，`docker inspect` 应显示 `/work/review false`。容器内显式监听 `0.0.0.0:8766`，主机端口只发布到 `127.0.0.1`。打开 [容器复核历史](http://127.0.0.1:8766/)，点击任一复核 ID 查看对应详情。预期有六条已完成复核，涵盖三种裁决。`comparison.json` 应记录 60/60 一致和 P5 输入哈希一致，`web.json` 应记录 HTTP 与 CLI 一致及查询前后队列哈希一致。

结束浏览后运行以下命令停止并自动移除 Web 容器。需保留的验收报告可从 `$p7Docker` 取出，其余本次运行文件可随该目录删除。

```powershell
docker stop $p7WebContainer
```

#### 此前容器验收（临时代理）

2026-11-26 从干净检出完成构建和容器验收。环境使用 Docker Desktop 4.90.0，客户端与 Linux Engine 均为 29.7.2，容器为 Linux amd64、Go 1.26.1 和 Python 3.13.18。官方 Go 代理的一个模块归档下载停滞，实跑从已有公共依赖缓存提供临时只读模块代理，缺少的模块元数据由官方代理提供。Go 依照 `go.sum` 验证依赖。

容器内六条 P5 记录和 P6 复核全部核对通过，P7 对照 60/60 一致。经容器验收和宿主 HTTP 核对，两份 P5 库和 20 个归档文件的 SHA-256 一致。实际 Web 端口仅发布到 `127.0.0.1:28693`，队列绑定挂载为只读。历史与六个详情返回 HTTP 200，共核对 10 条证据引用。POST 返回 HTTP 405，查询前后队列哈希一致。

将 Windows 宿主生成的 P5 输入直接只读挂载到 Linux 容器并新建队列，P7 对照同样达到 60/60，22 个输入文件的哈希一致。本机可用 `docker tag veraxcore:p7-verified veraxcore:p7` 复用此次验收镜像执行上面的容器命令。

### P7 收口：STRIDE 与 ATT&CK 联合筛选

在基线 `4a3da7d`，STRIDE 属于场景说明，规则没有对应分类字段。ATT&CK 会对已映射场景筛选具有共同技术 ID 的规则。现在离线规划先校验显式候选关联、入口和证据要求，再分别评估 STRIDE 和 ATT&CK，并在 `candidates` 中输出每项的判定和两项理由。通过条件的首个候选为 `selected`，其余为 `eligible`。全部排除时，错误列出各候选的理由。

双方声明 STRIDE 分类时，类别需相同且有依据。已分类场景会排除显式 `stride` 缺少类别或依据的规则。未分类场景或完全省略 `rule.stride` 的旧规则会跳过这一项，报告会标明跳过。场景 ATT&CK 为 `unmapped` 时仅跳过 ATT&CK。对已映射场景，规则须有至少一个共同技术 ID，映射和技术依据须通过配置校验。现有两个 `unmapped` 样例继续分别选择 `web-debug-not-exposed` 和 `demo-reserved-tcp-port-closed`，观测计划的步骤一致。

从项目根目录运行以下离线验收。`T9001` 和 `T9002` 是合成测试标签，候选的 STRIDE 和 ATT&CK 关联均为合成数据，适用范围为筛选逻辑验证。测试检查固定的规则、入口和证据要求，在四个场景逐条核对 24 个候选判定的两项理由。

```powershell
go test -count=1 -v ./internal/threatrun -run 'TestBuildPlan(JointScreening|ReportsExcludedCandidateReasons|RejectsMissingTechniqueBasis|UsesModelLinks)'
go run ./cmd/verax-threat-run -mode plan -scenario synthetic-baseline `
  -model testdata/p7/synthetic-screening-model.json -rules testdata/p7/synthetic-screening-rules.json
```

| 固定规则的对照场景 | 首选 | 其余保留 | 淘汰 |
| --- | --- | --- | --- |
| `synthetic-baseline`，`Information Disclosure` 和 `T9001` | `both` | `legacy-no-stride` | `stride-only`、`attack-only`、`unmapped`、`missing-stride-basis` |
| `synthetic-change-stride`，只改为 `Tampering` | `attack-only` | `legacy-no-stride` | `both`、`stride-only`、`unmapped`、`missing-stride-basis` |
| `synthetic-change-attack`，只改为 `T9002` | `stride-only` | 无 | `both`、`attack-only`、`unmapped`、`missing-stride-basis`、`legacy-no-stride` |
| `synthetic-attack-unmapped`，只跳过 ATT&CK | `both` | `stride-only`、`unmapped`、`legacy-no-stride` | `attack-only`、`missing-stride-basis` |

基准场景中，`stride-only` 没有共同技术，`attack-only` 类别不同，`unmapped` 规则没有技术映射，`missing-stride-basis` 缺少分类依据。`legacy-no-stride` 通过 ATT&CK，理由明确指出 STRIDE 跳过。对照另验证全部排除时的逐条诊断，以及技术依据缺失时的配置校验错误。

2026-11-27 的收口回归中，以上四个对照、两个原 P5 计划、`go test -count=1 ./...` 和 `go vet ./...` 均通过。用 `testdata/p7/acceptance.json` 复跑 P5 原六条归档各 10 轮，60/60 一致。两条缺证样本的 20 次复核均为 `completed / INSUFFICIENT_EVIDENCE`，两份源库和 20 个归档文件的 SHA-256 与初始记录一致。逐条筛选和对照分别位于本地 `.runtime/acceptance/p7-close-20261126/model-results/summary.json` 与 `archived-p7-comparison.json`。

### P7 收口：默认 Go 代理无缓存构建复验

#### 前一提交 `4a3da7d`

从 `4a3da7d` 的干净检出运行以下命令，沿用 Dockerfile 的 `GOPROXY=https://proxy.golang.org,direct` 和 `go.sum` 校验。本次实际使用 Docker Desktop 4.90.0、Docker 客户端和引擎 29.7.2、Go 1.26.1 `linux/amd64`。构建前独立确认 Go 基础镜像的 `/go/pkg/mod` 为空。构建未挂载模块缓存，并实际执行了 `RUN go mod download`。

```powershell
docker build --no-cache --progress=plain -t veraxcore:p7-default-20261126 .
```

2026-11-26 至 27 日的复验未通过。宿主在 330.982 秒时因等待超限终止构建客户端。构建日志随后在依赖步骤的 432.7 秒处记录 `modernc.org/sqlite@v1.54.0` 与 `modernc.org/libc@v1.74.1` 的 ZIP 读取都失败，错误为 `unexpected EOF`。该轮未产出可验收镜像。日志和超时记录在本地 `.runtime/acceptance/p7-close-20261126/docker-default-build.log` 和 `docker-default-result.json`。

#### 2026-11-27 正式复验 `238502f`

从 `238502ff5453f83224a281866a66c694fd38f393` 的独立干净检出执行一次构建，时限为 600 秒。Docker Desktop 为 4.90.0，客户端和 Linux Engine 为 29.7.2，构建阶段使用 Go 1.26.1 `linux/amd64`。构建前确认 Go 基础镜像的 `/go/pkg/mod` 为空。构建沿用 Dockerfile 默认的 `GOPROXY=https://proxy.golang.org,direct` 和提交内的 `go.sum`。

```powershell
docker build --no-cache --progress=plain -t veraxcore:p7-default-238502f .
```

构建通过，退出码为 `0`，总耗时 262.576 秒，其中 `RUN go mod download` 用时 234.5 秒。镜像 ID 为 `sha256:c0ecc7299eb0b03c2103680084ce5897c7074763516fb4fc2711ffdaa65fa51e`。构建时 Git 的目录所有权检查阻止 BuildKit 记录提交元数据。已独立核对同一检出的完整 SHA 和干净状态。

新镜像使用 `testdata/p7/acceptance.json` 对原始六条公开离线归档各重跑 10 轮，60/60 一致，三种裁决各 20 次。两份 SQLite 源库与 20 个归档文件的 SHA-256 在运行前后都匹配原始清单。同一批归档生成的只读 Web 队列有六行历史，历史页和六个详情均返回 HTTP 200。正常详情为 `completed / CONFIRMED`，两条缺证详情均为 `completed / INSUFFICIENT_EVIDENCE`，其余两条为 `completed / non_compliant`。共核对 10 条证据引用，POST 返回 HTTP 405。队列以只读方式挂载，查询前后的 SHA-256 均为 `0e56bc9ff765806d9ea810c92a00bdf053c8c31cc76087c1564269f8f7c15f26`。

本地验收目录为 `.runtime/acceptance/p7-default-238502f-20261127/`。其中 `docker-default-build.log` 是完整构建输出，`docker-default-result.json` 记录退出码和耗时，`archived-input/` 保留原始库和归档，`archived-input-sha256.json` 是输入哈希清单，`archived-p7-comparison.json` 记录 60 次对照，`review/` 保留新队列、CLI 复核记录和 `web.json`。在原项目根目录用保留的归档复跑时，使用新建的输出目录。

```powershell
$p7Check = (Resolve-Path '.runtime/acceptance/p7-default-238502f-20261127').Path
$p7Archives = Join-Path $p7Check 'archived-input'
$p7QueueScript = Join-Path $p7Check 'queue-from-archives.py'
$p7Review = Join-Path $p7Check ('rerun-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $p7Review | Out-Null
$p7Image = docker image inspect veraxcore:p7-default-238502f --format '{{.Id}}'
if ($LASTEXITCODE -ne 0) { throw '复验镜像不存在' }

docker run --rm --network none --mount "type=bind,source=$p7Archives,target=/work,readonly" `
  $p7Image verax-p7-compare -manifest testdata/p7/acceptance.json -repeat 10 > (Join-Path $p7Review 'comparison.json')
if ($LASTEXITCODE -ne 0) { throw '原始归档对照失败' }
docker run --rm --network none --mount "type=bind,source=$p7Archives,target=/work,readonly" `
  --mount "type=bind,source=$p7Review,target=/review" `
  --mount "type=bind,source=$p7QueueScript,target=/queue-from-archives.py,readonly" `
  $p7Image python /queue-from-archives.py
if ($LASTEXITCODE -ne 0) { throw '原始归档复核队列生成失败' }
```

对照输出的 `sha256_before` 和 `sha256_after` 都应匹配 `archived-input-sha256.json`。Web 复跑使用上面 Docker 验收的启动、HTTP 检查及停止命令，沿用刚生成的 `$p7Review` 并将镜像换为 `$p7Image`。

## 模块边界

| 模块 | 职责及独立使用方式 |
| --- | --- |
| `internal/model` | 公共 Struct 和状态类型，不依赖业务模块 |
| `internal/executor` | `ToolExecutor` 接口及进程执行实现；不解析工具输出 |
| `internal/scanner` | Nmap/Nuclei 适配；解析函数可直接输入 XML/JSONL；执行器可以替换 |
| `internal/rules` | JSON 加载、验证及资产类型映射；不调用工具或数据库 |
| `internal/check` | `Evaluate` 纯函数，输入规则和事实，输出核查结论 |
| `internal/repository` | `Repository` 接口及 SQLite 实现；可连接临时数据库独立使用 |
| `internal/app` | 主流程；扫描器、Repository 均通过接口注入 |
| `cmd/veraxcore` | 参数、依赖组装、结果展示 |
| `cmd/demo` | 独立的本地演示服务 |
| `cmd/verax-replay` | 读取本地存档并输出演示核查项的离线裁决 |
| `cmd/verax-threat-report` | 将威胁模型与归档路径传给报告包，再输出 JSON |
| `internal/threatreport` | 校验威胁模型与归档入口，复用回放裁决，生成带原始证据引用的报告 |
| `cmd/verax-threat-run` | 生成 P5 计划、运行内置场景、查询或离线重判 P5 任务、操作 P6 复核队列 |
| `internal/threatrun` | 验证模型与规则关联、调度固定观测、保存 P5 运行记录与原件并支持只读重判 |
| `internal/threatreview` | 保存 P6 任务与重判结果，提供队列操作和只读历史查询 |
| `cmd/verax-threat-review-web`、`internal/threatreviewweb` | 通过回环 HTTP 浏览 P6 历史和已保存的复核详情 |
| `cmd/verax-threat-review-api`、`internal/threatreviewapi` | 通过回环 HTTP 提交、查询和取消离线复核，由单 worker 消费 P6 队列 |
| `cmd/verax-p7-compare` | 用同一份本地输入对照顺序离线重判与单 worker 队列复核 |

模块之间传递明确的 Struct。规则模块负责加载规则，判定模块执行纯函数。原顺序核查通过 `internal/repository` 写入数据，P5 通过 `internal/threatrun` 管理演示数据库。`ToolExecutor` 可替换为其他执行后端；未来 SDK 接入也可直接替换主流程注入的扫描器。

## 持久化与运行目录

SQLite 包含 `runs`、`tool_runs`、`port_facts`、`findings`、`check_results` 五张表。一次任务通过单个事务保存。工具原始输出和错误作为证据保留，同时将端口、命中和结论分表保存。业务逻辑使用结构化事实。

Nuclei 子进程使用 `.runtime/nuclei` 下独立的配置、缓存与用户目录，默认关闭自动更新检查及外部交互式检测，仅选择规则文件列出的本地模板、标签和模板 ID。运行目录和数据库均已加入 Git 忽略。

## 验证两条初始规则

在项目根目录运行自动化测试和静态检查。CLI 测试让子进程返回固定的 XML 和 JSONL，经实际入口、解析器和 SQLite 验证退出码与保存结果。它也覆盖端口关闭、过滤、工具超时和不完整输出。

```powershell
go test -count=1 ./...
go vet ./...
```

在 Windows 上使用 Python 3 运行本机验收。脚本使用标准库，并从 PATH 调用 Go、Nmap 和 Nuclei。

```powershell
py -3 scripts/verify_local.py
```

脚本重新构建两个命令，在回环地址启动项目自带的演示服务，分别核对调试页面关闭、开启和服务停止后的结果。TCP 3306 的预期依据独立连接观察；本机已有监听时，端口规则预期为“不符合”。开启调试页面时若 3306 空闲，由演示进程临时监听。端口被过滤时，核查结论为“无法判定”。

每次验收创建独立的 `.runtime/acceptance/run-*` 目录。脚本逐次核对 CLI 退出码、JSON 和 SQLite 中的工具输出、端口事实、页面命中及核查结论。脚本退出 0 表示这些断言全部通过。[2026-11-20 验收记录](docs/verification/2026-11-20.md)
