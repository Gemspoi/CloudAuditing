# 第 21 轮功能实验与可复现检查

[protocol21.py](protocol21.py) 使用第 20 轮原生 MSM 适配器和第 18 轮公开验证器。归档源码不变。这里的 DO、CSP、TPA、CP 为同一进程内不同对象。委托和回传使用业务会话的来源认证假设，没有实现传输层安全。测试票据、签名密钥、公参及授时量只适合公开合成用例。

## 离线复核与编译

在 `CloudAuditingDraft` 下使用 Python 3.12，不开启 `-O`。重绘需按 [工程说明](../README.md) 安装依赖及中文字体。图 4 来自精确组合数，表 7 来自实际会话。校验 PDF 时需编译产生的 PDF、aux、log，以及 pdftotext 或 pypdfium2。分页随字体变化。检查器按第 22 轮正文核对 36 个编号公式、10 幅图、14 张表和 25 条文献引用。第 21 轮的功能档案不变。

~~~powershell
python -B bench20/check.py
python -B lifecycle21/check.py
python -B lifecycle21/analyze.py
latexmk -xelatex main.tex
python -B lifecycle21/check.py --paper .
~~~

## 从原生环境复跑

在完整仓库中保留历轮源目录，使用 [原生环境说明](../bench20/README.md#从头计时) 开头的安装、blst 编译及 BLST15 设置。只需 blst.dll 和 Python 依赖，无需外部基线辅助库或执行任何计时程序。进入论文目录执行以下命令。

~~~powershell
python -B lifecycle21/check.py --rerun --paper .
~~~

该命令在临时目录中分别调用 [test_lifecycle.py](test_lifecycle.py) 与 [storage.py](storage.py)，逐文件比对 [SHA-256 清单](hashes.json)。也可显式指定单独输出目录，保留复跑文件。

~~~powershell
python -B lifecycle21/test_lifecycle.py ../.build/replay21
python -B lifecycle21/storage.py ../.build/replay21
~~~

原生适配器首次运行可能在本地重建合成块承诺缓存。普通 Overleaf 压缩包包含脚本、附表、图和原始记录，可直接编译及离线复算。原生复跑需要完整仓库。运行位置应保留可写的临时目录。

## 数据字典和对照设计

| 文件 | 内容与判定 |
|---|---|
| [sessions.jsonl](raw/sessions.jsonl) | 2 个后端各 15 次，记录种子、请求、检查点、首轮与最终逐项结果、长度及报告摘要。每行含序号、秩、接收状态、规范修订、槽、凭据、时间窗两端、资格和批号。未赋级位置为 null。 |
| [controls.jsonl](raw/controls.jsonl) | 同一初始文件、相同修改、插入、删除及抽样，保留原政策。与主测试逐版比对发布头摘要、登记根、秩、系数、原批与槽。独立执行两组试验时复用测试随机带，实际会话使用新标识。 |
| [guards.jsonl](raw/guards.jsonl) | 每后端 15 项约束检查的通过清单。涵盖上传内容和记录、重放上传、文件、水位、版本、抽样范围、头、旧前件、目标叶、零系数、错误或重复报告、重复补充、原签发材料保持。 |
| [storage.jsonl](raw/storage.jsonl) | 复用 16,384 块删插布局，逐字段序列化目录、原槽、登记、政策与头。保留长度及摘要。历史增量按原槽独立留存统计，未计重建索引、树缓存、物理副本或运行内存。 |
| [increments.csv](increments.csv) | 从第 20 轮 30 个配对挑战逐项减去仅当前签头基线，再取中位数。各列独立汇总。 |

测试文件初始有 8 个 4096 字节块，种子为 21000 至 21007。每两块一批，连续两组，接任 TPA 抽查 4 块，其余场景覆盖各版本的全部位置。第 0 批签发窗为 [100,102]，第 1 批为 [104,106]。更正时分别将确定失效边界设为 100 与 105。然后替换秩 0，插入秩 1，删除秩 2。旧签发记录和槽不变。各记录的 seed 可恢复抽样与系数。对照只为检查功能，不计入第 20 轮性能样本。

默认 TPA 使用系统随机源。实验显式注入可复现随机源。CSP 有独立的块字典与认证快照，读取不到块时不调用合成数据生成器。TPA 仅向历史验证器传入本地挑战和收到的字节。旧会话匹配旧视图，政策刷新不回写在途结果。程序没有部署独立的可信服务、实际网络时钟或报告签名。原型限固定文件世代、非空等长块、全量认证元数据和连续或按批的非共享模式。其他分组和故障策略保留在历史实验。单次接收核对在用材料，回执不构成持有证明。
