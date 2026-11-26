# P5 威胁场景驱动核查实跑验收

两条对照命令使用同一份模型、规则配置和可执行文件，只切换 `-scenario`。每批启动同样的两个内置回环夹具，开启固定调试标记并预留独立的实验 TCP 监听端口。两个端口均由操作系统分配并由本批持有。计划决定接下来实际调用哪些观测。每批的 `fixture.json` 保存两处实际入口与调试开关。[演示模型](../../../configs/p5-demo-threat-model.json) · [规则配置](../../../configs/p5-rules.json)

| 场景 | 实际观测 | 任务 ID | 任务状态 / 裁决 |
| --- | --- | --- | --- |
| 调试内容暴露 | 仅 `read-debug-http`、`read-debug-http-wire`，分别独立读取 `GET http://127.0.0.1:42839/debug` | `p5-bdnhvxpi7ueuawwdtlz6j6sxo4` | `completed` / `CONFIRMED`，双正证 |
| 非预期 TCP 端口开放 | 仅 `observe-reserved-tcp`，连接一次本批自有的 `127.0.0.1:42844` | `p5-uspniroxvucalscypzidm2syyk` | `completed` / `non_compliant`，端口关闭基线不符合 |

- **HTTP 原件**。两路分别保存状态码、完整正文和实际对端。两个响应均是 HTTP 200，含 `VERAXCORE_DEMO_DEBUG_ENABLED`。`http_wire.json` 还保存线上的响应字节（Base64）。运行表只有两个 HTTP 步骤，批次只有 HTTP 原件。[计划](plan-debug.json) · [执行记录](run-debug.json) · [HTTP 客户端原件](evidence/p5-bdnhvxpi7ueuawwdtlz6j6sxo4/http.json) · [独立连接原件](evidence/p5-bdnhvxpi7ueuawwdtlz6j6sxo4/http_wire.json)
- **TCP 原件**。记录端口 `42844`、实际对端和 `open`。运行表只有一个 TCP 步骤，批次只有 TCP 观测原件。本次结论是端口关闭基线不符合。[计划](plan-tcp.json) · [执行记录](run-tcp.json) · [TCP 原件](evidence/p5-uspniroxvucalscypzidm2syyk/tcp_listener.json)

实际执行前，程序按计划位置登记即将调用的步骤，SQLite 校验其 ID、来源和次序。调用结束后保存原件引用与步骤状态。上表的两个批次中，计划中的步骤与已登记步骤逐项相符，未选中的步骤无登记记录、无观测原件。[SQLite 实查结果](queries.json)

模型为调试内容暴露提供 `Information Disclosure` 分类，为开放端口提供 STRIDE 判定依据。两项 ATT&CK 均为 `unmapped`，计划按模型的显式候选关联匹配规则、入口及证据来源。配置有带依据的技术关联时，计划可按共同技术筛选候选。执行入口由代码在本批内绑定，模型字段只选择内置观测。HTTP 沿用 P4 的双源、同批、同入口、30 秒内以及可审计的采纳与排除策略，P5 的两个来源为 Go HTTP 客户端与独立连接。TCP 复用关闭基线的 `compliant`（符合）、`non_compliant`（不符合）、`unknown`（无法判定）。本批的观测范围为自有回环端口，排除 3306。

## 复现计划和执行

在项目根目录使用 PowerShell。计划命令只读取配置并向标准输出写 JSON，两个计划模式实跑均没有创建 SQLite 或原件目录。执行默认使用独立的 `.runtime/acceptance/p5/p5.sqlite`。每次执行会生成新的任务 ID，原件保存在 `.runtime/acceptance/p5/evidence/<任务 ID>/`。本页验收原件用 `-archives docs/verification/p5/evidence` 保存。[验收原件](evidence/)

```powershell
$p5 = '.runtime/acceptance/p5'
$exe = Join-Path $p5 'verax-threat-run.exe'
New-Item -ItemType Directory -Force $p5 | Out-Null
go build -o $exe ./cmd/verax-threat-run

& $exe -mode plan -scenario debug-content-exposure
& $exe -mode plan -scenario unexpected-tcp-port-open

& $exe -mode execute -scenario debug-content-exposure
& $exe -mode execute -scenario unexpected-tcp-port-open
```

执行退出 `0` 表示任务完成，裁决由 JSON 的 `decision.outcome` 给出。执行退出 `1` 时，已落库的部分完成或失败任务仍输出任务 ID 和完整记录。模型校验失败时只输出错误。

## 按任务 ID 查询历史

本工作区的实跑数据库包含上表两次成功完成的核查及一次故障回归。`report` 以只读方式查询 SQLite，返回当时保存的实际计划、绑定入口、按顺序尝试的步骤、各来源状态、结论、原件路径、SHA-256 和 JSON Pointer。它不会重新计算结论。相对原件路径从工作区根目录解析。以下命令查询本页任务，复跑时使用新输出的 ID。

```powershell
$db = '.runtime/acceptance/p5/p5.sqlite'
$httpId = 'p5-bdnhvxpi7ueuawwdtlz6j6sxo4'
$tcpId = 'p5-uspniroxvucalscypzidm2syyk'
& $exe -mode report -db $db -task $httpId
& $exe -mode report -db $db -task $tcpId
```

也可用 Python 标准库直接查询。第一条 SQL 取任务记录，第二条 SQL 取该任务实际登记的步骤。查询结果中的证据引用均已按原件重新计算 SHA-256 并核对 Pointer。[查询结果](queries.json)

```powershell
@'
import json, sqlite3, sys
from pathlib import Path

with sqlite3.connect(Path(sys.argv[1]).resolve().as_uri() + '?mode=ro', uri=True) as db:
    db.row_factory = sqlite3.Row
    for task in sys.argv[2:]:
        row = db.execute('SELECT task_id, status, outcome, plan_json, endpoint_json, decision_json '
                         'FROM p5_runs WHERE task_id = ?', (task,)).fetchone()
        steps = db.execute('SELECT position, step_id, source, status, error, evidence_json '
                           'FROM p5_steps WHERE task_id = ? ORDER BY position', (task,)).fetchall()
        print(json.dumps({'run': dict(row), 'steps': [dict(step) for step in steps]}, ensure_ascii=False))
'@ | py -3 - $db $httpId $tcpId
```

## 按任务 ID 离线重判

`replay` 从 P5 SQLite 读取任务计划和实际步骤，再按步骤的证据引用读取磁盘原件。程序核对 SHA-256、任务批次、入口和证据指针后，用原有判定逻辑重算双路 HTTP 或预留 TCP 端口的结论。输出同时列出已保存的结论以及重判是否与它一致。重判不会连接观测入口、调用工具或改写数据库和原件。

```powershell
& $exe -mode replay -db $db -task $httpId
& $exe -mode replay -db $db -task $tcpId
& $exe -mode replay -db $db -task p5-47v5h24r56r7trmq2zl25e5qoc
```

重判成功输出裁决时退出 `0`，包括根据可核实原件判为 `INSUFFICIENT_EVIDENCE` 的情况。原件无法读取、哈希不符或关联校验失败时退出 `1`，错误写入 stderr，stdout 不输出裁决。此入口适用于 P5；旧的 `verax-replay` 命令仍处理 P4 的 Nuclei 与 HTTP 证据。

新批次的 `decision.provenance` 分开记录三类信息：`environment: local_demo` 表示演示环境；`evidence_origin` 用 `captured` 表示有采集原件、用 `unavailable` 表示未取得可用原件；可选的 `fault_mode: http_wire` 表示配置了故障注入。故障模式下，实际采集到的原件仍可标为 `captured`。新 HTTP 派生回放归档在正常批次使用 `synthetic: false`，在故障模式下使用 `synthetic: true`。

历史报告和归档保持原样。旧正常 HTTP 批次曾写入 `synthetic: true`；重判时证据来源标为 `legacy_unspecified`，不能仅凭旧标记判断观测是否真实采集。

## 拒绝和故障对照

移除调试场景的 `candidate_rule_ids` 后尝试执行，实跑退出 `1`，标准输出为 0 字节，报 `no associated candidate rules`。数据库文件和原件目录均未创建。入口、未知场景与证据要求的拒绝路径也有自动测试。[拒绝记录](rejection.json)

```powershell
$rejection = Join-Path $p5 ('rejection-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $rejection | Out-Null
$broken = Join-Path $rejection 'model-no-candidate.json'
$model = Get-Content -Raw -Encoding utf8 configs/p5-demo-threat-model.json | ConvertFrom-Json -AsHashtable
($model.scenarios | Where-Object { $_.id -eq 'debug-content-exposure' }).Remove('candidate_rule_ids') | Out-Null
$model | ConvertTo-Json -Depth 20 | Set-Content -Encoding utf8NoBOM $broken
& $exe -mode execute -model $broken -scenario debug-content-exposure `
  -db (Join-Path $rejection 'rejected.sqlite') -archives (Join-Path $rejection 'rejected-evidence')
$LASTEXITCODE
Test-Path (Join-Path $rejection 'rejected.sqlite'), (Join-Path $rejection 'rejected-evidence')
```

任务 `p5-47v5h24r56r7trmq2zl25e5qoc` 在第二路收到响应后注入采集故障，执行退出 `1`。SQLite 中 `http` 为 `success`，`http_wire` 为 `failed`，任务为 `partial`，裁决为 `INSUFFICIENT_EVIDENCE / evidence_excluded`。第一路原件仍被采纳，第二路的原始响应完整保留，裁决以 `http_execution_incomplete` 排除，并可通过 `record_pointer` 和步骤的原件引用定位。[故障执行记录](run-http-wire-failure.json) · [成功来源原件](evidence/p5-47v5h24r56r7trmq2zl25e5qoc/http.json) · [失败来源原件](evidence/p5-47v5h24r56r7trmq2zl25e5qoc/http_wire.json)

```powershell
& $exe -mode execute -scenario debug-content-exposure -fault http_wire
$LASTEXITCODE
& $exe -mode report -db $db -task p5-47v5h24r56r7trmq2zl25e5qoc
```

## 回归验证

P4 双正、双反和缺完成统计的三份报告离线重跑后逐字节一致，原裁决、排除理由、归档哈希及证据指针保持原值。[P4 历史报告](../p4/README.md)

P3 的四个历史批次离线重放结果一致。重新运行 P3 验收也通过，开关标记的两个批次分别得出 `CONFIRMED` 和 `NO_FINDING`。两种 P3 故障回归均报告 `PASS`，验收按预期退出 `1`。

```powershell
go test -count=1 ./...
go vet ./...
py -3 scripts/verify_replay.py
py -3 scripts/verify_replay.py --fault-test http
py -3 scripts/verify_replay.py --fault-test nuclei
```
