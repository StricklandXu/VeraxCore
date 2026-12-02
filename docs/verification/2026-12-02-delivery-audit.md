# 毕业设计交付核对 · 2026-12-02

条款依据为作者在历史对话《毕业设计项目的实现 (2)》粘贴的定稿任务书正文。本次在工作区及本机相关材料目录未定位到校方独立任务书原件，条款编号按该正文记录，提交前需补对校方版本。项目实现核对截至 `3159fdd5c944d127dec7013ed7fadba520f27fd5`。

## 开发环境复验

| 项目 | 本次实测 | 验收证据 |
| --- | --- | --- |
| Git | 当前分支为 `main`。复验前工作区和暂存区均干净，`HEAD`、本地 `main`、`origin/main` 和独立查询的 GitHub `refs/heads/main` 均指向 `3159fdd5c944d127dec7013ed7fadba520f27fd5`。独立远端查询使用命令级 OpenSSL 配置。 | `git status --short --branch`、`git diff --cached --stat`、`git rev-parse`、`git -c http.sslBackend=openssl ls-remote --exit-code origin refs/heads/main` |
| Go 与依赖 | Go `1.26.1 windows/amd64`，默认代理 `https://proxy.golang.org,direct`。命令沙箱无法写入全局 Go 缓存，切换到工作区的 `.cache/gomod` 和 `.cache/go-build-http` 后，模块校验、只读依赖解析、HTTP/队列/Web 定向回归、全量 `go test -mod=readonly -count=1 ./...` 和 `go vet -mod=readonly ./...` 均通过。 | `go mod verify`、`go list -mod=readonly ./...`、[回归入口](../../README.md#验证两条初始规则) |
| P5 与本机 P7 | 两份归档库和 20 个归档文件可读。用临时队列完成一次 P7 对照，六条逐字段一致，三种裁决各两条。全部 22 个输入 SHA-256 在运行前后都与历史清单一致。 | [P5 公开记录](p5/README.md)、[P7 清单](../../testdata/p7/acceptance.json)、本地 `p7-comparison.json` |
| Windows Docker Desktop | 当次检查时已运行。Desktop `4.90.0`，context `desktop-linux`，客户端和 Linux amd64 Engine 均为 `29.7.2`。原 P7 镜像为 `sha256:c0ecc7299eb0b03c2103680084ce5897c7074763516fb4fc2711ffdaa65fa51e`，HTTP 验收镜像为 `sha256:7fe0bea6f44855f784a71aadf7a0d0351c9b49a959afe758495c6aade1713646`。用后者新建队列通过容器验收，六次 HTTP 提交和后台重判、六条 Web 详情、10 条证据引用、Web POST `405`、22 个输入哈希和 P7 `60/60` 均符合预期。 | [容器验收脚本](../../scripts/verify_review_api_docker.py)、本次本地 `summary.json`、`api.json`、`web.json`、`p7.json` 和挂载检查记录 |
| WSL2 独立 Engine | Ubuntu 从 `Stopped` 启动，实测 Ubuntu `24.04.4 LTS`、WSL2 内核 `6.18.33.2-microsoft-standard-WSL2`、`/dev/sdf` ext4。通过独立 Unix socket 短时启动已有 rootful Engine，独立客户端和服务端均为 `29.10.1 linux/amd64`。确认原镜像 `sha256:4d1188b24d7343869072d9fb0f54f4a8e622e5e5b155831e2a2d2d0f2e93ff1d` 后关闭临时守护进程。本次 WSL2 复验范围为启动、文件系统、Engine 和镜像查询。 | [既有 WSL2/ext4 端到端实跑](../../README.md#2026-12-01-linux-虚拟机实跑结果)及本地宿主、构建、挂载和验收记录 |

正式默认代理构建、Windows HTTP 容器、2026-12-01 Docker 重启复验和 WSL2/ext4 端到端记录均可读。上一轮重启后用 P7 镜像复跑为 `60/60`。WSL2/ext4 的端到端记录包含只读源库与原件、可写队列、只读 Web 队列、容器 UID/GID 和文件权限核对，P7 同为 `60/60`。物理 Linux 宿主仍待实机验证，任务书正文要求 Docker 部署，未指定物理 Linux。

### 本机六条对照

样本 ID 沿用已发布的 P7 清单。每条队列任务最终均为 `completed`，原裁决、顺序重判与队列重判一致。

| P5 归档 | 清单中的任务 ID | 顺序重判 | 队列复核 |
| --- | --- | --- | --- |
| 第一份 | `p5-bdnhvxpi7ueuawwdtlz6j6sxo4` | `CONFIRMED` | `CONFIRMED` |
| 第一份 | `p5-uspniroxvucalscypzidm2syyk` | `non_compliant` | `non_compliant` |
| 第一份 | `p5-47v5h24r56r7trmq2zl25e5qoc` | `INSUFFICIENT_EVIDENCE` | `INSUFFICIENT_EVIDENCE` |
| 第二份 | `p5-apg6amvgouot74dunppicuuyeb` | `CONFIRMED` | `CONFIRMED` |
| 第二份 | `p5-l6fe2s6zj4fclrfqtpv7t6jodt` | `non_compliant` | `non_compliant` |
| 第二份 | `p5-bdb6cfxybo2av6ssivuwkmm6hy` | `INSUFFICIENT_EVIDENCE` | `INSUFFICIENT_EVIDENCE` |

第一份库的 SHA-256 为 `678a4aaa3a7e1c3bed7ca91fcb428c177abf1e580fa890a6cb41443d27264ffc`，第二份为 `fcb3eb2f2b6eaeee9d426acc0f73ec2cc093a02620bc465d92e3904f11b54cd7`。两份库和 20 个原件的逐文件前后哈希见本地比较报告的 `sha256_before`、`sha256_after`。

## 任务书条款对照

在本表记录的基线核对之后，已补测 HTTP 离线复核的多档客户端和 worker 并发，以及使用独立真值的单源与多源对照。 [第 5 条并发实验](2026-12-02-concurrency-experiment.md) · [第 5 条真值实验](2026-12-02-ground-truth-experiment.md)

| 任务书条款 | 实现位置 | 验收证据 | 当前状态 | 剩余动作 |
| --- | --- | --- | --- | --- |
| 第 1、3 条。Go、Nmap、Nuclei、SQLite，资产输入、事实采集、脆弱性验证、归一化、判定及归档 | [CLI](../../cmd/veraxcore/main.go)、[应用编排](../../internal/app/run.go)、[工具适配](../../internal/scanner/)、[执行器抽象](../../internal/executor/executor.go)、[Repository](../../internal/repository/)、[规则](../../configs/rules.json) | [工具验收](2026-11-20.md)、[P4 证据报告](p4/README.md)、CLI/适配器/归档回归 | 基础核查闭环有实跑。资产由 CLI 和配置输入，已有资产、入口、场景的结构化关联。资产登记后的独立存储和查询尚无专项验收。 | 按第 5 条明确资产登记用例及验收凭证，核对资产管理覆盖。 |
| 主要任务和第 2、3 条。资产与入口、场景及 STRIDE/ATT&CK 联合筛选，说明映射粒度 | [P5 模型](../../configs/p5-demo-threat-model.json)、[P5 规则](../../configs/p5-rules.json)、[规划](../../internal/threatrun/plan.go)、[筛选测试](../../internal/threatrun/screening_test.go) | 四个合成场景每个六个候选，共 24 项判定，逐项核对选中、保留、排除及两个维度的理由。实跑见 [P5 记录](p5/README.md)。 | 合成对照覆盖 STRIDE 类别变化、共同技术 ID 变化、`unmapped` 跳过、旧规则省略 STRIDE 和分类依据缺失。`T9001`、`T9002` 是测试标签。两条实跑均为 `unmapped`，HTTP 调试内容场景验证两个独立来源读取同一回环入口，TCP 场景验证预留入口暴露偏差，两者均验证关联、观测计划、归档和裁决。 | 定稿说明场景级 STRIDE 分类、技术 ID 的映射依据和观测粒度。经校方确认需要已映射实测例时，另补可引用的受控证据。 |
| 第 2、3、5 条。结构化规则校验、多源/冲突感知裁决、证据审计与 P5 独立离线重判 | [回放输入与判定](../../internal/replay/)、[P4 报告](../../internal/threatreport/)、[P5 归档](../../internal/threatrun/store.go)、[重判](../../internal/threatrun/recompute.go) | [P4 正反与拒绝用例](p4/README.md)、[P5 查询、裁决、独立重判](p5/README.md)、本次六条 P7 对照 | 有原件、证据 ID、SHA-256 和 JSON Pointer，独立重判重新校验原件和指针。格式错误、采纳证据不足、来源冲突分别处理。已核对两份归档及三类重判裁决。 | 将原件校验、冲突、缺证及错误用例纳入说明书验收索引。 |
| 第 2、3 条。控制、业务服务、任务调度、工具适配、冲突感知判定、持久化六层与单向依赖 | [命令装配](../../cmd/)、[任务队列](../../internal/threatreview/)、[执行与适配](../../internal/scanner/)、[判定](../../internal/check/)、[持久化](../../internal/repository/) | [模块边界](../../README.md#模块边界)、[开题阶段的图和现状见下节](#说明书设计图实验与答辩) | 现有模块可以追踪至各项职责。初始工具采集、P5 场景和 P6 离线复核有不同入口，实际依赖尚需在交付图逐层标注。 | 以当前代码校对六层职责、接口方向和数据读写边界。 |
| 主要任务和第 3、5 条。任务执行与 HTTP 解耦，覆盖创建、等待、执行、完成、失败、取消及历史回查 | [HTTP 服务与 worker](../../cmd/verax-threat-review-api/main.go)、[HTTP handler](../../internal/threatreviewapi/handler.go)、[队列存储](../../internal/threatreview/store.go)、[只读 Web](../../internal/threatreviewweb/handler.go) | [API 测试](../../cmd/verax-threat-review-api/main_test.go)、[队列测试](../../internal/threatreview/queue_test.go)、[Web 测试](../../internal/threatreviewweb/handler_test.go)、本次 HTTP 与容器复验 | HTTP `202` 表示任务已入队。后台重判，按 ID 查状态，可取消等待或运行任务。Web 只读历史和详情。`completed / INSUFFICIENT_EVIDENCE` 表示重判正常结束且可采纳证据不足；重判遇到原件丢失、哈希不符等错误时任务为 `failed`。现有 HTTP 队列处理已完成采集的归档，P5 实采由独立 CLI 顺序执行。 | 按任务书主要任务确认异步验收是否覆盖完整采集闭环；正式说明书应如实画出此次验收的离线范围。 |
| 第 5 条。顺序与任务队列在不同并发数下的响应时延、承载和状态一致性；分模块时延、裁决分布、检出、误报、证据不足 | [P7 对照](../../cmd/verax-p7-compare/)、[主机集成脚本](../../scripts/verify_p7_integration.py)、[Web 核验脚本](../../scripts/verify_p7_web.py) | 本次 `6/6`；[历史 10 轮 `60/60` 与时延](../../README.md#本地验收结果)；队列测试覆盖并发领取消重及取消竞争 | 同一批输入对照了顺序重判与单 worker 队列的裁决、任务终态、持久化和耗时。已有裁决分布。缺多档并发实验、完整模块时延统计和带真值的检出、误报及证据不足指标。 | 补多档并发、可复现实验数据、原始结果和真值标注。分别记录响应、吞吐、状态及裁决指标，保留已验收的 P7 单 worker 对照。 |
| 主要任务。集成验证、Docker 部署与复跑 | [Dockerfile](../../Dockerfile)、[容器验收脚本](../../scripts/verify_review_api_docker.py)、[主机集成脚本](../../scripts/verify_p7_integration.py) | [默认 Go 代理构建](../../README.md#2026-11-27-正式复验-238502f)、[HTTP 容器](../../README.md#http-容器实跑结果)、[WSL2/ext4](../../README.md#2026-12-01-linux-虚拟机实跑结果)及本次环境复验 | `238502f` 干净检出的默认代理无缓存构建成功，耗时 262.576 秒，下载 234.5 秒。已有主机与容器集成，Docker Desktop 本轮复跑通过。WSL2/ext4 已有独立 Engine 端到端记录，本轮复验 Engine 及原镜像。 | 实机 Linux 可作为可选部署扩展。 |
| 第 4 条。系统架构图、核心核查流程图、多源判定时序图 | 本地 2026-11-25 送审开题稿和独立文件 `VeraxCore-thesis-diagrams.zip` | 逐张检查开题稿，确认独立 ZIP 中每张图的 SVG 和 PNG 可读 | 三张开题图及独立图源齐全。架构图和流程图仍按先前设想连接 HTTP、调度与实采，多源时序图只覆盖实采判定主线。 | 更新为当前实现，归档定稿图源及成图。 |
| 第 6 条。说明书 8000 字以上、内容完整、格式合规 | 本地开题稿、[使用手册](../VeraxCore使用手册.md)、[README](../../README.md)和本对照记录 | 已核对开题稿日期、使用手册版本和仓库实现 | 现有开题稿和材料可用于编写，未找到正式说明书，字数和版式待验收。 | 按校方模板整理定稿，完成正文计数、图表引用与格式验收。 |
| 答辩准备 | [下节演示清单](#答辩演示清单)、[现有容器验收脚本](../../scripts/verify_review_api_docker.py) | 本机实际完成三种裁决的 API 与 Web 检查，容器实际完成六条 | 演示流程可复跑。已检查位置未见成品答辩幻灯片或录屏，备用材料待整理。 | 按清单彩排，固定演示版本和截图。根据学院答辩安排准备幻灯片或录像。 |

### 说明书、设计图、实验与答辩

- **说明书**。本地 2026-11-25 开题稿和工作区同日的开题报告 Markdown 是早期材料。使用手册在基线中的最近变更为 `4e1dfcf`，覆盖旧 CLI、实工具和 SQLite。当前 P5–P7、HTTP、容器及 WSL2 入口以 [README](../../README.md) 为准。
- **系统架构图**。送审开题稿图 1，独立文件名为 `figure-1-architecture`。原图为六层串联。定稿应标明 CLI 实采、HTTP 离线复核、只读 Web 实际各自依赖的服务和存储。
- **核心核查流程图**。送审开题稿图 2，独立文件名为 `figure-2-verification-flow`。原图将顺序/队列分支画在工具采集之前。现行 P5 固定场景归档在先，P6 HTTP 复核与 P7 两路径比较消费归档。
- **多源判定时序图**。送审开题稿图 3，独立文件名为 `figure-3-adjudication-sequence`。可保留执行器、工具适配、判定、Repository 的实采主线。定稿需补清原件保存、哈希和指针校验及其与离线重判的交接。
- **实验材料**。早期单源与双源真值对照计划与 P7 的顺序/队列对照是两个实验。P4 已有多源正反和合成拒绝材料。现有环境证据还覆盖 P5 六样本、P7 单 worker 时延和裁决、Windows 容器、WSL2/ext4 及本机回归。实验章需注明各数据集和指标对应的实验版本。

### 下一轮优先级

1. **P0 · 任务书必交。** 找到校方任务书原件并核对版本，优先定下资产登记、完整采集闭环与异步任务验收范围。补第 5 条多档并发、状态一致性、分模块时延、真值和裁决指标，形成可复跑的实验包。
2. **P0 · 任务书必交。** 以当前实现更新三张设计图，完成至少 8000 字说明书及格式验收。将代码版本、实验清单和证据索引一并冻结。
3. **P1 · 答辩准备。** 彩排下列演示，保存关键状态与证据截图，结合学院安排准备展示材料。
4. **P2 · 可选扩展。** 复验物理 Linux 宿主。已映射受控实例可进一步补充联合筛选的展示覆盖，是否纳入必交以校方要求为准。

## 答辩演示清单

在 Windows 的 PowerShell 7 中，从仓库根目录运行。按 [取得 P5 输入](../../README.md#取得-p5-输入) 确认两份归档在原相对位置。下面用第一份归档现场演示三种 HTTP 裁决，最后用两份归档执行六条 P7 对照。每次演示新建 P6 队列。端口 `8767` 和 `8766` 应空闲，可同时调整监听参数与访问地址。Go 全局缓存不可写时，使用 [工作区缓存设置](../../README.md#环境与构建)。

1. **终端 A · 启动 API。** 记录输出的 `$queue` 绝对路径，供终端 B 和 Web 使用。

   ```powershell
   $root = (Get-Location).Path
   $run = New-Item -ItemType Directory -Path (Join-Path $root ('.runtime/acceptance/defense-' + [guid]::NewGuid().ToString('N')))
   $queue = Join-Path $run.FullName 'queue.sqlite'
   $queue
   go run -mod=readonly ./cmd/verax-threat-review-api -db .runtime/acceptance/p5/p5.sqlite -review-db $queue -listen 127.0.0.1:8767
   ```

2. **终端 B · 提交并查询。** 展示 `202`、`Location`、最终状态、原裁决和重判裁决。后台很快时首次查询可能已完成。任务状态和裁决可在同一条 `completed / INSUFFICIENT_EVIDENCE` 记录上解释。

   ```powershell
   $api = 'http://127.0.0.1:8767'
   $manifest = Get-Content -Raw testdata/p7/acceptance.json | ConvertFrom-Json
   $reviews = foreach ($sample in ($manifest.cases | Select-Object -First 3)) {
       $body = @{ source_task_id = $sample.task_id } | ConvertTo-Json -Compress
       $reply = Invoke-WebRequest -Method Post -Uri "$api/api/reviews" -ContentType application/json -Body $body -TimeoutSec 5
       $job = $reply.Content | ConvertFrom-Json
       if ($reply.StatusCode -ne 202 -or ($reply.Headers.Location -join '') -ne $job.status_url) { throw '提交响应不符' }
       for ($attempt = 0; $attempt -lt 100; $attempt++) {
           $done = Invoke-RestMethod -Uri ($api + $job.status_url) -TimeoutSec 5
           if ($done.status -in @('completed', 'failed', 'canceled')) { break }
           Start-Sleep -Milliseconds 100
       }
       if ($done.status -ne 'completed' -or $done.result.decision.outcome -cne $sample.outcome -or !$done.result.matches_stored) {
           throw "复核结果不符 $($job.task_id)"
       }
       [pscustomobject]@{
           ID = $job.task_id
           SubmitHTTP = $reply.StatusCode
           Location = $job.status_url
           State = $done.status
           Original = $done.result.stored_outcome
           Outcome = $done.result.decision.outcome
           Detail = 'http://127.0.0.1:8766/review?id=' + $job.task_id
       }
   }
   $reviews | Format-List
   ```

3. **终端 A · 浏览已保存结果。** 等三条任务结束，在终端 A 按 `Ctrl+C` 退出 API 并使用原 `$queue` 启动 Web。打开 [历史页](http://127.0.0.1:8766/)，打开终端 B 输出的三个 `Detail` 地址，核对裁决、理由、证据 ID、SHA-256 和 JSON Pointer。若演示取消，使用回归 `go test -mod=readonly -count=1 ./cmd/verax-threat-review-api -run '^TestAsyncReviewAndCancellation$'`，该测试控制 worker 的时序。

   ```powershell
   $before = (Get-FileHash -Algorithm SHA256 -LiteralPath $queue).Hash
   go run -mod=readonly ./cmd/verax-threat-review-web -review-db $queue -listen 127.0.0.1:8766
   ```

   浏览后按 `Ctrl+C`，核对 Web 查询未改变队列。

   ```powershell
   $after = (Get-FileHash -Algorithm SHA256 -LiteralPath $queue).Hash
   if ($before -ne $after) { throw 'Web 查询改变了队列' }
   ```

4. **终端 A · 对照两份 P5 归档。** P7 工具使用独立的临时队列，并在比较前后读取、校验原件。本机冒烟预期 `accepted=true`、`input_integrity=true`、`6/6`，三种裁决各两条。

   ```powershell
   $comparison = Join-Path $run.FullName 'p7-comparison.json'
   go run -mod=readonly ./cmd/verax-p7-compare -manifest testdata/p7/acceptance.json -repeat 1 > $comparison
   if ($LASTEXITCODE -ne 0) { throw 'P7 对照失败' }
   $p7 = Get-Content -Raw -LiteralPath $comparison | ConvertFrom-Json
   $p7 | Select-Object accepted, input_integrity
   $p7.summary | Select-Object comparisons, matched, matched_outcomes | ConvertTo-Json
   ```

   可用已验收的 Docker Desktop 镜像一次复跑两份库的 HTTP、Web 和 P7。脚本新建队列，使用只读输入挂载。

   ```powershell
   $out = Join-Path '.runtime/acceptance' ('defense-docker-' + [guid]::NewGuid().ToString('N'))
   py -3 -B scripts/verify_review_api_docker.py --image veraxcore:review-api-20261201 --output $out
   if ($LASTEXITCODE -ne 0) { throw 'Docker 端到端验收失败' }
   ```
