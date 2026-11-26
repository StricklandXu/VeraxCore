# VeraxCore 使用手册

适用版本：2026-11-20 验证的单目标 CLI 原型。操作环境：Windows PowerShell。本文示例使用本机回环地址和项目自带的两条规则。

**第一次使用，推荐先完成第 1、2 节。** 你会得到三次真实核查的报告和一个可以打开查看的 SQLite 数据库。要准备答辩演示，再按第 3 节手动切换调试页面。第 4 节解释判定，第 5 节教你用任务编号核对证据。

## 1. 运行前准备

打开 PowerShell，进入项目根目录。以下命令按你当前机器的目录编写。

```powershell
Set-Location -LiteralPath 'C:\Users\86180\Documents\ChatGPT\VeraxCore'
Get-Command go, nmap, nuclei, py | Select-Object Name, Source
go version
py -3 --version
```

`Get-Command` 应列出四个程序的位置。Go 用于构建和运行自动化测试；Nmap 观察端口状态；Nuclei 根据随项目提供的模板检查页面；Python 用于一键验收和下文的只读数据库查询。SQLite 随 Go 程序使用，运行 CLI 无需启动数据库服务或安装 `sqlite3.exe`。

上一轮验证使用 Go 1.26.1、Nmap 7.80、Nuclei 3.11.0 和 Python 3.7.0。项目的 `go.mod` 声明 Go 1.25.0。本机已准备好项目内的 Go 缓存，在**运行构建、测试或验收脚本的 PowerShell 窗口**执行：

```powershell
$env:GOPATH = Join-Path $PWD '.cache\go'
$env:GOMODCACHE = Join-Path $PWD '.cache\gomod'
$env:GOCACHE = Join-Path $PWD '.cache\go-build'
```

这些设置仅对当前窗口及其子进程生效。在新机器上，依赖缓存为空时可先执行 `go mod download`；首次下载需要能访问配置的 Go 模块源。依赖已经齐备时可直接继续。

## 2. 第一次运行：一条命令完成本机验收

在**同一窗口**执行：

```powershell
py -3 .\scripts\verify_local.py
$verificationExit = $LASTEXITCODE
"验收脚本退出码 = $verificationExit"
```

**看到什么算成功？** 开头有一行 `Evidence: ...`，结尾有 `debug-off`、`debug-on`、`unreachable` 三行结果，脚本退出码为 `0`。复制 `Evidence:` 后的完整目录，后面用它查看这次的报告。

脚本从当前源码重新构建两个程序，在空闲的本机 HTTP 端口启动演示服务，并完成三个场景。每次都调用真实工具，执行后按任务 ID 对照 CLI 输出与数据库。脚本会停止自己启动的演示进程，无需另开窗口启动 `demo.exe`。

| 场景 | 脚本改变了什么 | 应观察到的页面结论 |
|---|---|---|
| `debug-off` | 启动演示服务，`/debug` 返回 HTTP 404 | 模板完整执行、未命中，页面符合预期 |
| `debug-on` | 开启 `/debug`，返回 HTTP 200 和演示标记 | 模板命中，页面不符合预期 |
| `unreachable` | 停止上一组演示服务，再核查同一 URL | 请求缺少可靠的完成证据，页面无法判定 |

**为什么脚本成功，输出里却有 `exit 2` 或 `exit 3`？** 每行的退出码属于那次 VeraxCore 核查。“页面开启”场景的预期就是发现暴露，“服务停止”场景的预期就是报告无法判定。脚本核实这两种行为都正确，并确认结果已经保存，便会返回 `0`。

TCP 3306 的实际状态取决于机器。如果已有服务监听，脚本保留它；若空闲，脚本会在 `debug-on` 场景让演示进程临时监听 3306。每次验收使用单独目录和数据库，可重复运行并保留各轮记录。

## 3. 手动操作：打开、关闭页面并观察结论变化

手动演示使用两个 PowerShell 窗口。**窗口 A 控制服务，窗口 B 执行核查。** 最终规划的 Web 管理界面尚在后续阶段；本节打开的网页属于被核查的演示服务。

### 第一步：构建并启动演示服务

在窗口 A 进入项目根目录，使用第 1 节的缓存设置，执行：

```powershell
go build -o .\bin\demo.exe ./cmd/demo
go build -o .\bin\veraxcore.exe ./cmd/veraxcore
.\bin\demo.exe
```

看到 `demo http://127.0.0.1:8080 debug=false expose-port=0` 后，让窗口 A 保持运行。`expose-port=0` 表示演示程序没有额外开启 TCP 监听；计算机上的其他程序仍可能正在使用 3306。

### 第二步：在窗口 B 核查一次

```powershell
Set-Location -LiteralPath 'C:\Users\86180\Documents\ChatGPT\VeraxCore'
$targetUrl = 'http://127.0.0.1:8080'
curl.exe --noproxy '*' -sS "$targetUrl/"
curl.exe --noproxy '*' -sS -i "$targetUrl/debug"
.\bin\veraxcore.exe -target $targetUrl -asset-type web
$checkExit = $LASTEXITCODE
"本次核查退出码 = $checkExit"
```

根页面应显示 `VeraxCore local demo service`；此时 `/debug` 返回 404。核查摘要会显示任务编号、目标、执行情况、两个工具的状态、两条规则的结论和数据库路径。记下任务编号。默认数据库为 `data\veraxcore.db`。

**两个端口各管什么？** URL 的 `8080` 指定演示网页的 HTTP 端口；`3306` 来自端口规则。即使两项检查针对同一台计算机，网页可访问与 3306 是否开放仍是两个独立事实。

### 第三步：开启调试页面，重复核查

在窗口 A 按 **Ctrl+C** 停止刚才的演示服务，随后执行：

```powershell
.\bin\demo.exe -debug
```

回到窗口 B，沿用 `$targetUrl`：

```powershell
curl.exe --noproxy '*' -sS -i "$targetUrl/debug"
.\bin\veraxcore.exe -target $targetUrl -asset-type web
$LASTEXITCODE
```

页面应返回 `200`，正文含 `VERAXCORE_DEMO_DEBUG_ENABLED`。对比两次任务，页面规则应从“符合预期”变为“不符合预期”。端口状态可以保持原样。若要手动让两项都不符合，且 **3306 当前空闲**，可在窗口 A 停掉演示服务后用 `.\bin\demo.exe -debug -expose-port 3306` 启动。这只建立本机 TCP 监听，演示端口开放时不需要运行 MySQL。

### 第四步：停止服务，观察“无法判定”

在窗口 A 按 **Ctrl+C**，让服务保持停止。在窗口 B 再执行同一条核查命令，并立即查看 `$LASTEXITCODE`。真实验收中，页面规则变为 `unknown`，任务为 `partial`，CLI 退出 `3`。区别在于：运行着的服务返回 404，可以作为本条模板完整执行后的未命中证据；服务已停止时，程序拿不到页面响应。

## 4. 读懂报告：先看执行情况，再看每条规则

| 所在位置 | 字段或取值 | 解释 |
|---|---|---|
| 整个任务 | `status = completed / partial` | 两个工具都完成了有效检查时为 `completed`；至少一个未成功完成时为 `partial` |
| 单个工具 | `execution.status = success / failed / timeout / canceled` | 分别表示工具完成、失败、超时、取消。失败时看 `execution.error` 和原始输出 |
| 工具进程 | `execution.exit_code` | 操作系统记录的子进程退出码。适配器还会检查输出能否作为证据 |
| 单条规则 | `verdict = compliant / non_compliant / unknown` | 分别表示符合预期、不符合预期、无法判定。一起读 `expected`（预期）、`observed`（实测）、`reason`（原因） |

**端口规则。** Nmap 明确返回 `closed` 才能判“符合”；`open` 判“不符合”。`filtered` 表示现有观察无法确认开放还是关闭。缺少目标端口事实或 Nmap 未成功完成时，同样判“无法判定”。

**页面规则。** 项目模板请求根 URL 下的 `/debug`。HTTP 状态码 `200` 和正文标记 `VERAXCORE_DEMO_DEBUG_ENABLED` **同时满足**才算命中。所选模板已加载、请求完成且没有错误时，未命中表示本条规则符合预期。工具输出为空、请求失败或缺少完成统计时，程序保留“无法判定”。“符合”的范围限于这次实际执行的规则。

**CLI 退出码速查**（在执行 CLI 的窗口立即读 `$LASTEXITCODE`）：

| 退出码 | 当前两条规则下的含义 | 下一步 |
|---:|---|---|
| `0` | 两条规则均符合预期；单独运行 `-h` 显示帮助也返回 0 | 核对目标、任务编号和两条结论 |
| `1` | 命令、配置、运行目录、数据库或输出处理出错 | 先阅读终端中的 `error:` 信息 |
| `2` | 至少一条不符合，其余结论均可判定 | 按规则 ID 查看开放端口或命中页面 |
| `3` | 有无法判定项或检查不完整；若同时有不符合项，未知优先 | 先查工具状态和错误，再逐条读已得到的事实 |

**本机实测参照。** 2026-11-20 的三次核查中，3306 始终有既有服务监听：

| 演示状态 | 任务 | 3306 规则 | 页面规则 | CLI |
|---|---|---|---|---:|
| 页面关闭 | `completed` | 不符合 | 符合 | 2 |
| 页面开启 | `completed` | 不符合 | 不符合 | 2 |
| 服务停止 | `partial` | 不符合 | 无法判定 | 3 |

第三行的 Nuclei **进程**退出码为 `0`，适配器检查请求统计后将该工具标为 `failed`，最终 **CLI** 返回 `3`。“3306 明确关闭且页面规则符合，CLI 返回 0”的组合已通过离线自动化测试，在上述三组真工具记录中没有出现。[原始验收记录](verification/2026-11-20.md)

## 5. 查看 JSON 与 SQLite：用同一个任务编号找证据

### 5.1 打开刚才一键验收的结果

在项目根目录的 PowerShell 中执行。第一行会提示粘贴第 2 节 `Evidence:` 后面的完整目录，只复制目录路径即可。命令会去掉粘贴时带入的首尾空格和外层双引号。

```powershell
$evidenceDir = (Read-Host '本次验收的 Evidence 目录').Trim().Trim('"').Trim()
$summary = Get-Content -LiteralPath (Join-Path $evidenceDir 'summary.json') -Encoding UTF8 -Raw | ConvertFrom-Json
$summary | Select-Object scenario, tcp_3306, cli_exit, db_verified, run_id | Format-Table -AutoSize

$report = Get-Content -LiteralPath (Join-Path $evidenceDir 'debug-on.json') -Encoding UTF8 -Raw | ConvertFrom-Json
$report.checks | Format-List rule_id, expected, observed, verdict, reason
$report.nuclei.findings | Format-List template_id, matched_at
```

`summary.json` 用于比较三种场景；`debug-on.json` 等文件保存每次完整报告。`*-command.json` 记录当次 CLI 的参数与退出码，`input-hashes.json` 可用于比对规则和模板是否发生变化。需要排查工具失败时，打开相应场景的 JSON，查看 `nuclei.execution.error`、`nuclei.execution.stderr` 或相应 Nmap 字段；`*.stderr` 文件单独记录 CLI 自身的标准错误。

### 5.2 从数据库核对这两条结论

继续使用上一步的 `$evidenceDir` 和 `$report`。下列命令使用 Python 标准库以**只读模式**打开本次验收的 `verification.db`，按指定任务编号查询。

```powershell
$dbFile = Join-Path $evidenceDir 'verification.db'
@'
import sqlite3, sys
from contextlib import closing
from pathlib import Path

uri = Path(sys.argv[1]).resolve().as_uri() + "?mode=ro"
run_id = sys.argv[2]
with closing(sqlite3.connect(uri, uri=True)) as db:
    print("Task:", db.execute(
        "SELECT id, target_url, status FROM runs WHERE id=?", (run_id,)
    ).fetchone())
    for row in db.execute(
        "SELECT rule_id, verdict, reason FROM check_results WHERE run_id=? ORDER BY rule_id",
        (run_id,)
    ):
        print(*row, sep=" | ")
'@ | py -3 -X utf8 - "$dbFile" "$($report.id)"
```

应看到一条任务和两条规则结论。摘要里的 `run_id`、完整报告的 `id` 和数据库 `runs.id` 指向同一任务。人工操作第 3 节的结果在 `data\veraxcore.db` 中；查询人工结果时，将 `$dbFile` 改成该路径，并将最后一个参数换成人工核查打印的任务编号。

| SQLite 表 | 可以回答的问题 |
|---|---|
| `runs` | 这次查了哪个目标，什么时候查，任务是否完整？ |
| `tool_runs` | 每个工具返回了什么状态、退出码、错误和原始输出？ |
| `port_facts` | 工具观察到哪个主机、端口和状态？ |
| `findings` | 哪个模板在哪个 URL 命中？此表没有命中行时，还要查看工具是否成功 |
| `check_results` | 每条规则期望什么、实际观察到什么、为什么得出该结论？ |

### 5.3 手动核查时直接查看 JSON

手动操作也可以让 CLI 输出 JSON。下面的命令会**执行并保存一次新任务**。要复查已有任务，使用前两节的文件或数据库查询即可。

```powershell
# CLI 输出 UTF-8。在接收 stdout 之前设置编码，避免中文或相邻的引号被误读。
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$rawReport = .\bin\veraxcore.exe -target $targetUrl -asset-type web -json
$checkExit = $LASTEXITCODE
"CLI 退出码 = $checkExit"
$currentReport = $null
if ($rawReport) {
    $currentReport = ($rawReport -join [Environment]::NewLine) | ConvertFrom-Json -ErrorAction Stop
    $currentReport | Format-List id, status
    $currentReport.checks | Format-Table rule_id, verdict, observed, reason -Wrap -AutoSize
}
```

如果旧命令显示中文乱码并提示 JSON 缺少 `:` 或 `}`，事后修改编码不会修复已经读入的 `$rawReport`。要看这一次的规则结论，按第 5.2 节用报告中的 `id` 查询人工核查数据库；再次执行第 5.3 节会生成新的任务编号。

## 6. 参数与文件速查

| `veraxcore.exe` 参数 | 默认值 | 用途 |
|---|---|---|
| `-target` | 核查时必填 | 单个 HTTP(S) URL。本文使用 `http://127.0.0.1:8080`；URL 不能带凭据或 `#` 片段 |
| `-asset-type` | `web` | 按资产类型选择规则。随项目提供的配置定义了 `web` |
| `-rules` | `configs/rules.json` | 项目规则文件路径。配置中的模板相对路径按**规则文件所在目录**解析 |
| `-db` | `data/veraxcore.db` | 本次任务写入的 SQLite 文件。例如 `-db .\data\manual-demo.db` 可单独保存手动演示记录 |
| `-nmap`、`-nuclei` | `nmap`、`nuclei` | 默认从 PATH 查找。手动核查时可分别指定可执行文件完整路径，含空格的路径用引号包住 |
| `-tool-timeout` | `45s` | 每个工具单独计时，必须为正的时长，如 `30s`。两个工具顺序执行 |
| `-runtime-dir` | `.runtime/nuclei` | Nuclei 子进程的配置、缓存与用户目录 |
| `-json` | 关闭 | 在标准输出打印完整 JSON 报告 |
| `-h` | — | 显示参数帮助 |

| `demo.exe` 参数 | 默认值 | 用途 |
|---|---|---|
| `-listen` | `127.0.0.1:8080` | 指定演示 HTTP 服务的显式回环 IP 和端口，例如 `127.0.0.1:18080` |
| `-debug` | 关闭 | 让 `/debug` 返回固定演示标记 |
| `-expose-port` | `0` | 在 `127.0.0.1` 额外监听一个 TCP 端口；0 表示关闭额外监听 |
| `-h` | — | 显示演示程序的参数帮助 |

理解默认配置时可以对照[规则文件](../configs/rules.json)和[页面模板](../templates/demo-debug.yaml)。前者规定 `web` 资产要检查什么，后者定义页面命中的具体条件。配置中的 `web-tcp-3306-closed` 与 `web-debug-not-exposed` 是报告和数据库里使用的两个规则 ID。

## 7. 常见现象与处理办法

| 现象 | 如何确认或处理 |
|---|---|
| 启动时提示 8080 已占用 | 在窗口 A 执行 `.\bin\demo.exe -listen 127.0.0.1:18080`，在窗口 B 将 `$targetUrl` 改为 `'http://127.0.0.1:18080'`。后续开启调试时继续使用相同的 `-listen` |
| 关闭调试页面后，端口规则仍为“不符合” | 查阅 `nmap.ports` 的 `port` 和 `state`。本机其他服务可以独立占用 3306；切换 `-debug` 只改变演示页面 |
| 工具显示 `success`，任务为 `completed`，CLI 却返回 2 | 说明工具取得了可判定的证据，其中至少一条与规则预期不符。查看该规则的 `observed` |
| 端口显示 `filtered` | 保留“无法判定”。可用离线自动化测试复核明确 `closed` 时的判定逻辑，并在记录中注明证据类型 |
| Nuclei 显示 `failed` 或缺少完成证据 | 在演示服务运行时，用窗口 B 的 `curl.exe` 命令确认根页面和 `/debug`。再看该次核查报告的 `execution.error`、`stderr`，以及是否加载了项目模板 |
| 提示找不到命令、规则或模板 | 用 `Get-Command nmap, nuclei` 检查 PATH，用 `Get-Location` 确认位于项目根目录。核对 `configs\rules.json` 和 `templates\demo-debug.yaml`。一键验收要求工具在 PATH 中 |
| Go 提示缓存不可写 | 在当前 PowerShell 窗口设置第 1 节的三个缓存变量，再重试原命令 |
| 找不到本次报告或 `summary.json` | 人工核查看默认库或 `-db` 指定的库。一键验收看本次打印的 `Evidence:` 目录；脚本只有在三组检查均通过后才写入 `summary.json`，失败时先看报错和已产生的场景文件 |
| `py -3` 不可用 | 若 `python --version` 显示 Python 3.7 或更高，改用 `python .\scripts\verify_local.py`；数据库查询中的 `py -3` 同样可换为 `python` |

## 8. 开发时如何复验

修改程序后，在项目根目录执行：

```powershell
go test -count=1 ./...
go vet ./...
```

第一条命令运行自动化测试，覆盖命令行、规则加载、工具输出解析、判定和保存等行为。CLI 集成测试让替身工具返回固定输出，可重复检查“明确关闭”“过滤”“工具缺失”“超时”等情形。第二条命令进行 Go 静态检查。

需要验证真实工具、操作系统端口状态和本地服务之间的配合时，再执行第 2 节的一键验收。写实验记录时，保留运行日期、工具版本、任务编号、两条结论、退出码及对应报告。这样能从演示中的一行结论回查到当时的规则和原始观察。

[项目说明](../README.md) · [本机验收脚本](../scripts/verify_local.py) · [2026-11-20 验收记录](verification/2026-11-20.md)
