# P4 威胁场景离线报告

VeraxCore 本地演示服务监听回环地址。能够连接当批端口的客户端可以请求 `GET /debug`，因此 `debug-content-exposure` 场景选择 `web-debug-not-exposed` 核查调试标记是否仍可读。实测成功返回的调试内容仅为固定演示标记 `VERAXCORE_DEMO_DEBUG_ENABLED`。[演示威胁模型](../../../configs/demo-threat-model.json)

报告按 `asset` → `entry` → `scenario.check_id` → `verdict.rule_id` → `verdict.evidence` 或 `verdict.excluded_evidence` 追溯。`entry.archive_bindings` 记录归档中的批次与实际入口。证据通过 `archive.path`、`archive.sha256` 和 `raw_ref` 定位。相对路径以运行命令时的目录为基准，`raw_ref` 是 JSON Pointer 的 URI 片段形式。排除项也保留原 `raw_ref`，并提供可直接定位到所属记录的 `record_pointer`。

## 用历史归档生成报告

在项目根目录运行以下命令。归档来自原工作区的 `.runtime/acceptance`，命令读取文件并将 JSON 写到标准输出。

```powershell
go run ./cmd/verax-threat-report -model configs/demo-threat-model.json -scenario debug-content-exposure -input .runtime/acceptance/p1-20261123T143358787+0800-584b8ea5/replay.input.json
go run ./cmd/verax-threat-report -model configs/demo-threat-model.json -scenario debug-content-exposure -input .runtime/acceptance/p2-20261123T145244368+0800-d531dc89/replay.input.json
go run ./cmd/verax-threat-report -model configs/demo-threat-model.json -scenario debug-content-exposure -input .runtime/acceptance/p2-20261123T145244368+0800-d531dc89/control-incomplete-nuclei/replay.input.json
```

三份报告均选出同一场景和核查项，其裁决、采纳项与排除项和原回放相符。

| 归档 | 裁决 | 证据核对 |
| --- | --- | --- |
| [P1 双正证](p1-dual-positive.json) | `CONFIRMED / both_positive` | SHA-256 和两条 Pointer 核对通过。Nuclei 完成并命中，独立 HTTP 观测得到 200 和演示标记。两份记录同批、同入口，相差约 1.104 秒。 |
| [P2 双反证](p2-dual-negative.json) | `NO_FINDING / both_negative` | SHA-256 和两条 Pointer 核对通过。Nuclei 完成单请求并零命中，独立 HTTP 观测得到完整 404 且正文无标记。两份记录同批、同入口，相差约 0.496 秒。结果只表示本次演示条件下未发现标记。 |
| [P2 缺完成统计对照](p2-incomplete-nuclei.json) | `INSUFFICIENT_EVIDENCE / evidence_excluded` | 保留 `synthetic: true`。采纳 HTTP 反证，Nuclei 因缺可靠完成统计以 `nuclei_output_unverified` 排除。现有证据不足以判定标记是否可读。 |

P1 的两条 Pointer 分别核对到 Nuclei 和 HTTP 采集原件。P2 的两条 Pointer 核对到 Nuclei 计划、执行状态与两条输出流，以及 HTTP 传输记录和响应正文。缺统计对照的两个引用均指向对照归档。

## 拒绝用例

使用 P1 双正证归档，删除模型副本的 `scenario.check_id`，命令报告缺少关联核查项。使用原模型，将归档副本第二条记录的路径改为 `/not-debug`，命令报告 `records[1].endpoint` 与模型入口不符。两次实跑均退出 `1`，标准输出为 0 字节。[拒绝结果](rejections.json)

以下命令可重建两个副本并重跑。PowerShell 中用 `$LASTEXITCODE` 查看每次退出码。

```powershell
$p4 = '.runtime/acceptance/p4'
$p1 = '.runtime/acceptance/p1-20261123T143358787+0800-584b8ea5/replay.input.json'
@'
import json
import sys
from pathlib import Path

out, archive = map(Path, sys.argv[1:])
out.mkdir(parents=True, exist_ok=True)
model = json.loads(Path("configs/demo-threat-model.json").read_bytes())
del model["scenario"]["check_id"]
(out / "model-no-check.json").write_text(json.dumps(model), encoding="utf-8")
records = json.loads(archive.read_bytes())
records["records"][1]["endpoint"]["path"] = "/not-debug"
(out / "archive-entry-mismatch.json").write_text(json.dumps(records), encoding="utf-8")
'@ | py -3 - $p4 $p1

go run ./cmd/verax-threat-report -model "$p4/model-no-check.json" -scenario debug-content-exposure -input $p1
$LASTEXITCODE
go run ./cmd/verax-threat-report -model configs/demo-threat-model.json -scenario debug-content-exposure -input "$p4/archive-entry-mismatch.json"
$LASTEXITCODE
```

`go test -count=1 ./...` 和 `go vet ./...` 均通过。
