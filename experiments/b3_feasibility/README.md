# B3 可行性预实验

研究基线为 [9264a0c](https://github.com/Gemspoi/CloudAuditing/commit/9264a0c2cdcd8b77f6cbd596c67d13486b334ae5)。本目录只新增实验与分析。原第三章 LaTeX、PDF、旧表格和原始观测均不在写入路径。

**结论 C。** 独立日志复用紧凑编码后，B3-B 不再节省下行。B3-A 在较多批次下能减轻在线验证，但要接受 BB 代验。按更正键增量复核旧样本的收益可供各方案使用。保留第三章的研究问题与实验结果，暂停独立同态标签主张。

- [决策与实测](B3-预实验结果与研究方向决策.md)
- [候选设计及五篇全文对照](B3-技术方案与可行性分析.md)
- [计算、通信和空间推导](B3-理论计算与通信开销对比.md)
- [安全条件与回归测试](B3-安全目标与信任边界对比.md)
- [原批数实验](results/m/) · [更正与复核实验](results/correction/) · [同样本政策配对](results/policy/) · [逐条件汇总](results/summary/) · [矢量和高清图](figures/)

## 实验边界

采用 Python 3.12.16、pyblst 0.3.15、cryptography 51.0.1、同一个本地 blst 动态库和公开测试公参。Windows 10，Intel Core i5-10200H，8 个逻辑处理器。每个进程内部单线程，4 个工作进程分配不同配对重复，各个配对内顺序执行，不并行运行同一对的两条路线。线程和资源竞争会影响绝对墙钟时间，禁止与前轮单进程或其他主机的毫秒数直接相减。所有入口以保留 Python 断言为前提。

[prototype.py](prototype.py) 为 166 行核心，包括两种证明编码、原根恢复、BB 代验收据校验、按键连接和正常/补证验收适配。无需另造群运算库。会话、原生调用、计数、档案和公告板夹具在 [runtime.py](runtime.py)，共用政策更正、缓存与重制对照在 [policy.py](policy.py)。166 行仅指 B3 特有逻辑，不指整个系统。第 18、19、20、21、22 轮的模块按仓库相对路径只读引用。运行原生库时可能需要补建 `.build/bench20/points.bin`，这是已归档实现的确定性点缓存。不要使用真实的审批密钥或生产文件。

## 只检查数据与重绘

从本目录运行，统计在 Python 3.12.16、NumPy 2.3.5 下完成。仅离线绘图使用另一套现有环境 Python 3.8.1、NumPy 1.24.4、Matplotlib 3.7.5 和微软雅黑。可用思源黑体或 Noto Sans CJK SC 重绘。复核不加载群库。各文件 SHA-256 由 [manifest.json](manifest.json) 给出。复算写到独立目录，不修改随附汇总。图的 PDF 为矢量，PNG 为 360 dpi。

~~~powershell
python -B -X utf8 verify.py
python -B -X utf8 theory.py
$out = "../../.build/b3-summary-" + [guid]::NewGuid().ToString("N")
python -B -X utf8 analyze.py --out "$out"
python -B -X utf8 plot_results.py --summary "$out" --out "$out/figures"
~~~

[analyze.py](analyze.py) 逐行检查完整性、同组挑战和报文摘要、运算计数、受影响项及理论长度，输出中位数、线性分位数 Q1/Q3 和先配对后汇总的差。描述性 95% 区间将一条挑战或整条轨迹作为一个重采样单位，在各配置内部对 30 个配对索引有放回抽样 4000 次，种子 230711，取配对中位数的 2.5% 和 97.5% 分位数。各条件、两种凭据映射以及同一轨迹的 R 个前缀相关，不能合并为独立重复。没有预设等效界值或多重比较校正。区间包含零不能证明等速。

## 从头采集

先准备完整仓库、64 位 Python 3.12 与 [原生库](../../CloudAuditingDraft/bench20/README.md#从头计时)。只需 blst.dll，不需要外部方案的 GT 辅助库。若仓库有本机缓存，默认使用 `.build/round10/lib` 和 `.build/round15/native/blst.dll`。其他机器可按自身安装路径显式设置 `BLST15`。两组测试均先预热；预热、配置、初始化、参考计算、摘要和落盘不计入审计时间。新采集目录必须不存在，脚本用独占创建防止覆盖。时间记录不可逐字节复现。

~~~powershell
python -m pip install pyblst==0.3.15 cryptography==51.0.1 numpy matplotlib
python -B -X utf8 test_correctness.py
python -B -X utf8 test_scope.py
python -B -X utf8 benchmark_correction.py --test
$run = "../../.build/b3-run-" + [guid]::NewGuid().ToString("N")
python -B -X utf8 run.py m "$run/m" 4
python -B -X utf8 run.py correction "$run/correction" 4
python -B -X utf8 policy_pair.py "$run/correction" "$run/policy"
python -B -X utf8 analyze.py --raw "$run" --out "$run/summary"
python -B -X utf8 plot_results.py --summary "$run/summary" --out "$run/figures"
~~~

### 试验一

[benchmark_m.py](benchmark_m.py) 用 256 个原批的相同 16384 个 4 KiB 块，秩序随机打散。每组 452 个挑战位置和 452 个非零域权重对所有路线相同。两种凭据映射、5 档命中数、30 个种子、8 条路线，共 2400 条。按配对组轮换并反转起跑次序。各进程在各凭据分布下分别预热 5 个 m，不入表。工作进程分片为 m-0 至 m-3。归档的 tree 和 PP 签包分别绑定不同根和套件，无法共用同一签名字节；同一后端共享原签字节，跨格式共享批准事实并核对输出。B0 是低功能参照。

### 试验二

[benchmark_correction.py](benchmark_correction.py) 采用 200 批、100 个授权版本的合成文件。每个凭据跨两批，前 184 批长 82，余下 16 批长 81。对每个比例取 30 条 50 轮轨迹，记录第 1、5、10、20、50 轮的真实前缀。六个比例合计 9000 次更正，每轮执行 4 条已核样本复核和 4 条完整审计。每轮额外执行按受影响批次重制当前证明的参考步骤。正式开始前每个进程、每个比例预热一轮，并核实丢项及旧缓存请求被拒。任务 A 固定最初挑战，任务 B 每轮重新抽样。所有后端复用相同更正、时间和独立判定程序。第二组只用树型档案，避免混淆原批后端与政策更新。PP 的同功能对照在第一组单独测量。

以全体 100 个凭据版本为分母。每轮选取 k 个键，k 为 1、5、10、20、30、50。在原失效点和首次窗口的中点（偶数键）或起点（奇数键）之间切换，含后续恢复。所有涉及的批等级均发生变化。记录总批数、总块数、固定样本受影响数与新样本受影响数。该分布用于检验边界与变化密度。原始日志保存每个更正键。跨比例同一 rep 和 t 共用随机带，比例不同的会话使用各自视图，不能视为额外独立重复。

[policy_pair.py](policy_pair.py) 只复核任务 A，输入为上述 9000 轮已经记录的更正。第 22 轮验证器重取命中凭据的完整政策多证明，增量验证器只取变更列表。每对固定已核行、BB 应答、政策和更正指令。按重复与轮数交替执行，按分片先预热和检查截短报文，再记录两条路线的耗时。每条轨迹通过独立日志初次验收建立事实缓存。这里测的是所有历史后端共用的查询阶段，两路都核对主实验的政策根与已核样本参考报告摘要。无额外随机挑战，也不重复累计 DO 更正。图 4–7 仍采用主实验的同时配对结果。策略对照单列在 policy.csv 和 policy-paired.csv。

### 本次中断和恢复

第一组已完整结束。第二组在四个进程各写入 433、432、433、432 轮后中断，共 1730 轮。每个分片均以完整换行结束。复用同一 Windows 10.0.19045、处理器、解释器、库、公参与源文件。系统名称后缀从空变为 SP0，恢复脚本仅对这个零服务包标注做规范化。[resumptions.jsonl](results/correction/resumptions.jsonl) 记录原长度、行数、摘要和恢复程序摘要。恢复时跳过每片完整的前八条轨迹，重建第九条的状态，核对种子、政策根、报文摘要、参考报告和计数，舍弃重放耗时。仅追加缺失的 7270 轮。复算还会校验原始字节前缀。跨断点的四条轨迹进入主汇总，按采集时段分析时另行排除。

如自行采集时也发生干净的行间中断，确认原进程已退出、各分片均已创建且保有原文件后，可对自己的目录执行 `python -B -X utf8 resume.py "$run/correction"`。该命令仅用于主更正轨迹，不能用于修复截断行或合并不同配置。完整归档只需上面的只读复核步骤。

### 原始数据字典

- `environment.json` 给出硬件、库版本、库及参数摘要、种子、宽度、工作进程数和采集当时的脚本摘要。各 `reg*.json` 是一次批量建档的离线记录，单位纳秒，不能当作 30 次计时中位数。A 额外构建收据索引，原件和原登记树共用。
- m 文件每行是一条路线。时间 `gen_ns,ver_ns,total_ns` 依次为请求解析至成帧、收件至报告、两者相加。服务与客户端对象分配另记 `init_ns`。BB 的签名响应与取视图验证另记 `bb_ns,pin_ns`。挑战、证明、BB 上下行以字节记。批签和收据摘要包含在 `batch_records` 中，不能重复加。一个目录/内容帧各 38 B，一个历史单元另 38 B。报文与报告保留摘要，实际采集先逐行比对参考事实。
- `ops` 记录发布及历史验签、G1/G2 MSM 调用与输入项、原槽开口 MSM、额外 G1 标量乘、ML 与 FE。验签计数在每个直接验签用公钥创建处拦截，调用点一一对应，正式样本均通过验签；PP 的 `final_verify` 按一次共享 FE 计。完整 P 不与 ML 和 FE 重复计数。BB 应答的 1Σ、1V 另列。没有以理论群项代替计时。
- correction 文件每行是一轮。A、B 各存四条实现，`update` 记录更正和额外重制开销，`bootstrap` 仅首轮出现。一次完整审计前各自取 BB 视图。A 的 `gen_ns` 是从已提交的当轮更正记录封装增量帧，`ver_ns` 包含请求生成、验根与逐项重判。登记、授时、云与独立日志同机模拟，网络、磁盘同步、业务审批等待和生产信任根均未测。
- 汇总 m.csv 与 correction.csv 按条件、路线和量分别给出四分位数与中位数。`*-paired.csv` 记录同次 left 减 right 及其 95% 区间。时间单位毫秒、通信单位字节。`total` 仅 CSP+TPA，`all_ms` 再含取视图，`combined_ms/bytes` 另含本轮 DO 更新和 BB 登记，`with_init_*` 再含一次建立缓存。B1-new 将实跑的按批复签附在同一次 B1-Tree 审计上，不额外生成另一条随机挑战。`cumulative.csv` 给出每次重复的累计量，`effects.csv` 给出每轮更正触及范围。各项按调用顺序相加，不是跨网端到端延迟。初次已核样本的完整审计是任务 A 的共同前提。
- `bounds.csv` 为各形状的解析长度。`growth.csv` 的 change 是同种子 256 批减 4 批的中位数，其余统计量是该增幅相对双树增幅的逐对差。`bandwidth-model.csv` 用两种费用的配对中位数估算串行传输下的等时带宽，positive_pairs 为 PP 较慢且较省流量的配对数。`restart.csv` 按完整轨迹分时段做敏感性分析。`bootstrap.csv` 摘录双树初始化，其他路线费用在各自的原始记录与汇总表。
- policy 文件沿用同号 correction 分片的全部轨迹，用 (rep,r,t) 逐轮连接。两种查询同时保留 BB 计算与一次共同取视图。汇总 `with_init_*` 计入增量方式的缓存初始化，此表两路都未加共同 DO 政策更新。各图时间点的轻微横移只用于分辨重叠标记，横轴按实验档位排列。
