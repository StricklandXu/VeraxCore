# VeraxCore 毕业设计图件

三张图沿用 2026-11-25 开题图的可编辑源件，按 GitHub `main` 的 `6e4084b` 实现修订。SVG 中的文字与图形可编辑，PNG 为 330 dpi 导出。图号沿用开题编号，合并说明书时可统一改为正式章号。

| 图号与名称 | 可编辑源件 | 成图 |
| --- | --- | --- |
| 图 1 系统总体架构图 | [SVG](figure-1-architecture.svg) | [PNG](figure-1-architecture.png) |
| 图 2 核查与复核流程图 | [SVG](figure-2-verification-flow.svg) | [PNG](figure-2-verification-flow.png) |
| 图 3 异步复核时序图 | [SVG](figure-3-async-review-sequence.svg) | [PNG](figure-3-async-review-sequence.png) |

- **图 1** 标出 P5 本地演示、P6 HTTP 控制与后台 worker、P6 只读 Web，以及 P5 归档 SQLite、P6 队列 SQLite 和独立证据文件的读写边界。P7 对照和独立真值实验位于实验路径。 [P5 入口](../../cmd/verax-threat-run/) · [P6 API](../../cmd/verax-threat-review-api/) · [P6 Web](../../cmd/verax-threat-review-web/) · [P7 对照](../../cmd/verax-p7-compare/) · [真值实验入口](../../cmd/verax-truth/)
- **图 2** 从场景与规则选择、演示归档、原件校验串到按已有 P5 任务 ID 提交复核和查看结果。四个合成场景的 24 项判定验证 STRIDE/ATT&CK 联合筛选。两条 `unmapped` 实际演示验证本地场景关联、观测、归档和裁决。 [筛选用例](../../internal/threatrun/screening_test.go) · [P5 验收](../verification/p5/README.md) · [离线重判](../../internal/threatrun/recompute.go)
- **图 3** 记录入队持久化后返回 HTTP `202`、worker 领取、原件只读校验、终态写入和查询。等待或运行中的任务可以取消。重判正常结束但可采纳证据不足时，任务为 `completed`，裁决为 `INSUFFICIENT_EVIDENCE`。原件缺失或哈希不符等执行错误进入 `failed`。只读 Web 展示结果和证据引用。 [HTTP 服务](../../internal/threatreviewapi/) · [队列存储](../../internal/threatreview/) · [只读 Web](../../internal/threatreviewweb/)

实验数据和部署复验见[交付条款对照](../verification/2026-12-02-delivery-audit.md)、[并发实验](../verification/2026-12-02-concurrency-experiment.md)及[带真值的裁决实验](../verification/2026-12-02-ground-truth-experiment.md)。
