# 第 20 轮统一实验与复核

论文基线为 `8800834`。以下论文图表编号对应第 22 轮稿件。文件名 `fig7.csv` 沿用首次归档的编号，对应现图 8。图 5 与表 8、9 见[同功能对照](../review22/README.md)。图 4 与表 7 由 [生命周期实验](../lifecycle21/README.md) 生成。报告中的数据在 `raw/`，原始文件校验摘要见 [hashes.json](hashes.json)，统计输出在 [summary](summary/)。工作负载、密钥、掩码和公参只用于合成测试。编译稿件无需原生库。单独的 Overleaf 包可离线复算，新采集需要完整研究仓库中第 10–12、15、18、19 轮的源文件与第 18 轮公参。

## 用现有数据复算

在 `CloudAuditingDraft` 内用 Python 3.12 运行。`check.py` 只用标准库，检查随稿原始文件及第 19 轮对照。`analyze.py` 需要 NumPy 和 Matplotlib，绘图选择微软雅黑、思源黑体或 Noto Sans CJK SC 等中文字体。全程保留 Python 断言。

```powershell
python -B bench20/check.py
python -m pip install -r requirements.txt
python -B bench20/analyze.py
latexmk -xelatex main.tex
```

重绘包含图 6–9 和归档的覆盖族图。归档图使用随稿的 [cover19.csv](../data/cover19.csv)，在完整仓库中运行 `python -B bench20/cover.py` 可逐条回查第 19 轮记录。完整仓库还可运行 `python -B comparison/check_units.py` 核对归档表的 150 个挑战和 2851 个单批失效条件。`comparison/check_cost.py` 核对第 18 轮归档的 PP 见证。`analyze.py --no-plots` 只计算统计量和表格。正文中的叙述数字需在重新采集后核对。

| 证据 | 记录数 | 设计与对应位置 |
|---|---:|---|
| [scale.jsonl](raw/scale.jsonl) | 400 | [图 6 上下两排](../figures/bench-scale.pdf)与表 10。六个规模点共 80 个挑战，每次五条路线。两条横轴复用同一主点。图 6 画四条线，表 10 保留全预存参考值 |
| [batches.jsonl](raw/batches.jsonl) | 150 | 图 7 下排。5 档命中数，每档 10 次，每次三条路线 |
| [updates.jsonl](raw/updates.jsonl) | 300 | 图 7 上排。3 类操作、2 个后端、10 对序列，每条序列 5 个前缀测点 |
| [external.jsonl](raw/external.jsonl) | 180 | 表 10 列 Oruta、BBSTA 和殷新春等的归档结果，BBSTA 同时进入图 8。四档共 60 次挑战，每次 3 条路线 |
| [pascd.jsonl](raw/pascd.jsonl) | 60 | 撤销成员经手块的验证，四档共 60 次挑战，预热不计。[运行记录](raw/pascd-machine.json) 保存 GT 长度、撤销秩、主机、源文件与辅助库摘要 |
| [li30.jsonl](raw/li30.jsonl) | 120 | 当前表 10 与图 8。完整五元组响应含整棵随机化树。每档 30 次，[运行记录](raw/li30-machine.json) 含环境、预热摘要、轮换次序和 CPU 占用率 |
| [li.jsonl](raw/li.jsonl) | 60 | 原先分档采集的 Li 等结果及其[环境记录](raw/li-machine.json)。只用于核对共同挑战和比较波动，未与新测量混合 |
| [cover19.csv](../data/cover19.csv) | 150 对 | [归档表](../tables/cover19.tex)和[归档图](../figures/bench-cover.pdf)。从原始出证与补证日志提取，不计入第 20 轮的计时行数 |
| [groups.jsonl](raw/groups.jsonl) | 300 | 图 9，表 11。连续满批档，6 个配置各 10 次、每次 5 个单元数，图 9 展示 h=1、4、16，表 11 保留全部五档与缺批补证结果 |
| [backends.jsonl](raw/backends.jsonl) | 80 | 表 12。4 个档案、每档 10 次、连续四组双后端 |
| [faults.jsonl](raw/faults.jsonl) | 210 | 表 13、14 与第 6.10 节。30 个混合档挑战，四种晚缺批、一个预知子集、两种丢帧恢复 |
| [machine.json](raw/machine.json)、`cache_*.json` | 4 份 | 主机、依赖、库摘要、公参、各规模全预存的磁盘字节、构建时间与分批记录 |

归档共 1860 条计时观测。现稿统计 1800 条，包括原有 1620 条、PASCD 的 60 条和 Li 等的 120 条复测。更新前缀复用同一操作序列，丢帧复用同一首发，行数不表示独立样本量。`summary/metrics.csv` 保留原有配置的四分位数，[pascd.csv](summary/pascd.csv) 和 [li30.csv](summary/li30.csv) 分列各抽样点的生成、验证、合计和下行分位数，更新行的 `m` 列为操作块数。`main-pairs.csv` 给出主点配对差、倍率和区间。`history.csv` 为命中批数控制，`faults.csv` 分列故障上行与下行。`charts.py` 从实测值作图，不补点。图上采用分类横轴，在同档内错开重叠标记，时间单位为 ms，1 KiB 等于 1024 B。图 6、8 及归档覆盖图优先读取编译产物 `main.aux` 和 `main.bbl` 的编号，干净工程沿用随稿编号。修改引文顺序后须先编译，再运行 `python -B bench20/analyze.py` 并复编。表 12 的数据按后端分列，每栏依次为生成、验证、下行。

## 图表口径

- 图 6 的按批 PP 采用 [Pointproofs 第 4.2 节](https://opencryptology.org/2020/419.pdf) 的跨承诺聚合式。`msm15.py` 的 `batch` 分支把外层权重预乘到系数中，每批执行 MSM 并将群元素相加。`joint` 分支先跨批归并同基系数，再做一次 MSM。7.21 倍指相同审计任务中 30 个配对挑战的生成耗时比中位数。两者共用本地代码、数据、报文及验证器。
- [图 8](../figures/bench-D.pdf) 的生成对数轴从 1 ms 起，验证为线性轴，下行采用 0–220 和 960–1,080 KiB 两段线性刻度。每组依次为本文-双树、本文-共同基PP、Li 等 [11]、PASCD [5] 和 BBSTA [7]。三种外部方案画整包，仅标出 Li 等的固定下行与 s = 452 时的 PASCD 下行。本文两柱的底层是仅当前签头的下行中位数，顶层为总下行中位数减底层。[fig7.csv](summary/fig7.csv) 同列这项差值与先逐次相减再取中位数的结果。主点双树两种统计量分别为 98,629 与 98,319.5 B，共同基 PP 为 37,570.5 与 37,656 B。生成时间比按同一普通抽查种子对齐，PASCD 在另一次采集中运行。
- [归档图](../figures/bench-cover.pdf)使用 [Hartung 等的覆盖族思想](https://www.iacr.org/archive/pkc2016/96140236/96140236.pdf)，把列对应到原批，8 个单元中每批选 2 个。在本文的历史证明上比较这种分组和按批独立首发。左图为同挑战正常字节差的中位数，右图为随机缺失三批时原件可得行数减首轮已核行数。另核对连续四组按批补证一次后的实收行数。单批隔离性质来自这组二元组互不包含，三批结果只对应本配置。

## 从头计时

以下命令从 Windows 仓库根目录运行。使用 64 位 Python 3.12 和 Git。`.build/bench20` 为忽略的本地缓存。已有相同版本的 blst 动态库时可直接设置 `BLST15`。本轮使用官方 [blst v0.3.16](https://github.com/supranational/blst/tree/v0.3.16) 提交 `e7f90de551e8df682f3cc99067d204d8b90d27ad` 和 Zig 0.13.0，首次编译可用下列命令。

```powershell
$b = 'CloudAuditingDraft/bench20'
$work = [IO.Path]::GetFullPath('.build/bench20')
New-Item -ItemType Directory -Force -Path $work | Out-Null
python -m pip install -r "$b/requirements.txt"
python -m pip install --no-deps --target "$work/cc" ziglang==0.13.0
git clone --depth 1 --branch v0.3.16 https://github.com/supranational/blst.git "$work/blst"
$env:ZIG_GLOBAL_CACHE_DIR = "$work/zig-global"
$env:ZIG_LOCAL_CACHE_DIR = "$work/zig-cache"
Push-Location $work
& ./cc/ziglang/zig.exe cc -O3 -target x86_64-windows-gnu -D__BLST_PORTABLE__ -fno-builtin -fno-stack-protector -shared blst/src/server.c blst/build/assembly.S blst/build/win64/blst.def -o blst.dll
Pop-Location
& "$work/cc/ziglang/zig.exe" cc -O3 -target x86_64-windows-gnu -shared -I "$work/blst/bindings" "$b/gt_window.c" -o "$work/gt_window.dll"
$env:BLST15 = "$work/blst.dll"
```

采集前退出其他占用处理器的作业。下面选用空目录保护随稿原始数据。先做 G1、G2 与原有逐项计算的等价性检查，再准备全预存。若本机没有第 19 轮内容承诺缓存，会用固定的合成块重建。`run.py` 可分别传 `scale batches groups backends updates external`，默认顺序全部执行。`faults.py` 单独加载原有第 19 轮收件规则。切勿并行启动计时任务。

```powershell
$env:PYTHONUTF8 = '1'
$env:BENCH20_OUT = "$work/repeat-$(Get-Date -Format yyyyMMdd-HHmmss)"
python -B "$b/native.py"
python -B "$b/run.py"
python -B "$b/faults.py"
python -B "$b/pascd.py"
python -B "$b/li_repeat.py"
```

只补测 Li 等时，保留随稿 `raw/`，设置新的 `BENCH20_OUT` 后只运行 `python -B "$b/li_repeat.py"`。该脚本调用原 [li.py](li.py) 的建档、证明生成与验证函数。使用相同的 blst 动态库，无需 gt_window 辅助库。脚本拒绝覆盖既有 Li 数据。它从随稿 `raw/` 读取环境、文件与抽查带的校验值，不读取其他路线的计时来计算结果。单独采集后的目录只含一条路线，完整重绘需在工作副本中配齐其余原始文件。

只补测 PASCD 时，保持原有 `raw/` 完整，按上文构建库并设置新的 `BENCH20_OUT`，只执行 `python -B "$b/pascd.py"`。可用 `--check-gt` 单独做编码与群运算一致性检测。脚本拒绝覆盖既有两份 PASCD 文件。原主机核对 CPU、系统、依赖、blst 动态库、公参及内容缓存。新目录记录实际环境与是否匹配。原生库 `gt_window.dll` 只做四位窗口的控制循环，乘法与循环子群平方均从同一个 `blst.dll` 传入。

仍设有 `BENCH20_OUT` 时，调用 `python -B "$b/analyze.py"` 将根据复测数据覆盖随稿统计表和图，比较新数据时宜在工作副本中进行。移除当前终端的该变量后可从 `raw/` 重绘原版。`check.py` 始终核对本轮归档。不同机器、调度和缓存状态下时间会变化，配对抽样和编码长度可复查。

## Li 等的随机化认证树

核对 [IEEE TCC 作者版](https://doi.org/10.1109/TCC.2026.3759303) 第 5、7–10、14–15 页，使用第 V-A 节第 (6)–(8) 步的挑战、正常证明和验收接口。[li.py](li.py) 同时实现异常分支的递归定位。第 9 页说明增删改需重建认证元数据，权限转移后用新凭据审计。归档测量计入整树构建与传输。

1. **数据与密钥。** 复用 `layout(16384)` 的 512 对删插、4 KiB 内存块和排序挑战。整档 SHA-256 与 PASCD 一致，120 份秩与原始系数带均按种子复核，共有的 60 份还与首测及其他九条路线对齐。采用当前所有者的测试凭据。原文的文件名用 `fid` 表示，原文的块数 n 和抽查量 c 分别记作 N 和 s。每块 SHA-256 摘要转大端整数，对群阶减一取模再加一，得到一个非零域元素。原对称配对的 g、PK、X、Ppub、C1、C2 在 G2，g1、g2、H2、H3 及认证器在 G1。H2 和 H3 分域调用 pyblst 哈希到曲线。Fun 取 blst 目标群 576 B 大端编码的 SHA-256 摘要。测试密钥和随机量只用于复现等式。
2. **挑战。** 离线建标、生成四行盐和四棵参考树。每行每块一个 32 B 非零标量。挑战按秩发送 2 B 的一基索引和 32 B 系数，再发 1 B 行号及整行盐，共 34s + 1 + 32N B。行号用公开种子 2300000 + 1000s + seed 选取。上行公式见表 6，表 10 和图 8 只列下行。
3. **生成与验证。** 两次 Pippenger 分别聚合认证器与 C1。每次重新读 N 块，生成加权标量、N 个叶摘要和 N−1 个内部摘要。叶哈希输入依次为文件名、索引、块标量与该行盐值，内部结点哈希左右子摘要的拼接。按 δ、M_T、TC_j、C1、C2 的顺序编码，M_T 对应原文的加权标量 M_F，满二叉树按层序每结点一次。验方解码，合并同公钥指数，核对左侧一次和右侧四次完整配对所得的两个摘要，并与所选参考树比根。每次停表后比对整树。预热另检验截短、加权值不符及单块、双块异常定位，所有预热均不进入正式采集。
4. **计量。** 表 5 和表 6 均按第 8 页的完整协议展开。原表 III 归纳核心代数项，原表 IV 汇总核心审计通信，另列异常定位路径。实测时云端重新构建随机化树，按层序发送 32,767 个结点摘要共 1,048,544 B。其他字段共 48 + 32 + 96 + 96 = 272 B。整树已含定位所需路径。
5. **轮换。** [li_repeat.py](li_repeat.py) 在连续 3 秒的 CPU 使用率均低于 20% 后开始预热。四档各用种子 95–99 预热 5 次，最后一次另检验异常定位。正式采集用种子 100–129，每轮四档各测一次，由 64、128、256、452 开始，每轮循环左移一位。没有按耗时删样。60 个共有挑战的完整证明摘要及非计时字段逐一与首测相符。其余 60 个挑战用于扩充前三档，每档全部 30 次均进入四分位数和中位数。
6. **统计。** 表 10 的两端合计先逐次相加再求中位数。IQR 按未取整的 75% 分位数减去 25% 分位数，采用线性分位数。[初测分位数](summary/li.csv) 与[复测分位数](summary/li30.csv) 分开保存。

| s | 次数 | 生成中位数 (ms) | 生成 IQR (ms) | 验证中位数 (ms) | 验证 IQR (ms) | 两端合计 (ms) | 下行 (KiB) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 64 | 30 | 73.34 | 1.59 | 8.26 | 0.84 | 81.78 | 1024.23 |
| 128 | 30 | 78.21 | 2.54 | 13.38 | 0.93 | 91.51 | 1024.23 |
| 256 | 30 | 83.86 | 3.51 | 22.66 | 1.30 | 106.47 | 1024.23 |
| 452 | 30 | 92.24 | 2.11 | 36.67 | 1.36 | 129.14 | 1024.23 |

## PASCD 补测

[原文图 4 与式 (1)–(14)](https://ranger.uta.edu/~jiang/publication/Journals/2019/2019-Information%20Sciences%28Hui%20Tian%29.pdf) 对应 [pascd.py](pascd.py) 和 [gt_window.c](gt_window.c)。沿用 `native.layout(16384)` 的删插终态、4 KiB 原块与各次抽查的秩和权重。文件摘要与撤销秩见运行记录。四名成员含管理者、两名在组写者和一名撤销写者。对四个抽查规模分别设置撤销状态，保留相同数据。管理者不签写者块。

1. 普通挑战与原有八路线逐项核对秩及权重带摘要。为使撤销集 D 与所有普通抽查集互斥，从所有正式和预热抽查秩的补集中以种子 22051 无放回固定 22 项。各档取前 r 项，r = max(1, floor(s/20))，即 3、6、12、22。每次核验该档 D 的全体。4 KiB 块按大端整数读取，作为单个指数。建标、撤销认证和挑战预计算在计时外。
2. 版本号与合成时间戳来自终态修订号与块号，按 4 B、8 B 大端编码。标签位于 G1，成员转换因子位于 G2。原文第 115 页式 (5) 印作 IDX，β 仅对 D 定义，此处依据式 (4)、式 (8) 和第 116 页推导对 D 求和，两个数据应答共用同一掩码。
3. 在线按块完成配对和目标群幂。生成执行 s+r+1 次完整配对和同数目标群幂，两个标签连乘共 s+r−2 次乘法，数据应答共 s+r 次乘加。验证先校验撤销认证再核验式 (8)，含一次完整配对、两次 G1 标量乘、四次目标群幂、s+r 次哈希乘加，另有标量合并、G1 相加和两次目标群乘法。预热检查配对、幂、连乘与哈希次数，另核对改动两个标量之一、撤销认证值或报文长度均被拒绝。
4. pyblst 0.3.15 不直接提供目标群编解码，调用同一 blst 0.3.16 的 `blst_bendian_from_fp12`，每个元素为 12 个 48 B 分量。按图 4 的顺序发送 Φ、T、Ω₁、Ω₂、Λ、Θ。验方解析、重编码并检查目标子群，四个元素和两个 32 B 标量共 2368 B。每条记录均由应答实长取得。四档预热种子为 99，计时只含 `prove` 和 `verify`。

## 实验口径与实现

* [native.py](native.py) 在当前 Python 进程复用第 18 轮协议、参数和独立判定器，通过第 15 轮原生引擎及同一 blst 的两个源群 Pippenger 求和，未改写归档模块。`pyblst` 解码输入，验方按批做 G2 MSM。预热验证同时调用旧开口检查。`run.py` 分别用 `perf_counter_ns` 计入生成到完整帧列表、初始化验方到输出报告，排除挑战准备、参考判定和统计。数据驻内存，预存路线的索引和见证读取计入生成。
* 除以上 Li 等复测外，每次用公开种子 100 至 109，规模和外部主点延长至 129，预热种子 99。删插布局初始批数为 N/256，块号对批数取模，种子 41172 执行 N/32 对随机删插，新块使用独立编号和内容，每块另成一批。32768 点需 128 + 1024 个登记槽，超过现有 1024 槽测试配置。仅当前签头验证内容与目录，余下四条路线做联合复核。规模表中三种 PP 的整包摘要逐挑战一致。
* [updates.py](updates.py) 从同一满批状态按操作重置，分别抽取新插入位置和不重复的原块身份。每步更新带秩目录、发布新头，插入和修改另建一项批、重算登记路径，沿用现有票据。计时包含内存顺序表的维护和本地签发，不包括预生成数据、最后的全树重建校验与复核。`elapsed_ns` 为累计时间。每个后端都检查旧签包字节不变。
* 命中数控制使用连续满批，先随机选 m 批再等分配额，余数各加一。对每个挑战取总时间差和字节差。令 ΔT 为 PP 两端毫秒减双树两端毫秒，ΔL 为双树下行字节减 PP 下行字节。样本中两差均正，临界带宽为 0.008 ΔL/ΔT Mbit/s，估算不计传播、并发和超时。各列分开取中位数，不能用列间相减替代配对差。主点用 NumPy 线性分位数和固定种子 20261230 的 4000 次有放回重采样。
* [faults.py](faults.py) 复用混合档 100 至 129 号挑战。`first_up/first_down` 是实际首发字节，`req/supp` 是补证字节，丢失的在途帧仍计入下行。`g0/v0/g1/v1` 为毫秒，其他性能文件中 `gen_ns/ver_ns` 为纳秒。满批分组的 `down` 始终为正常首发，缺批另有 `first_down`。四视图与排序反例继续取 [conditions19.csv](../data/conditions19.csv)，分类配对图用 [measurements.csv](../data/measurements.csv)。
* [external.py](external.py) 对全部 16384 个块预建标签，三种方案均执行真实序列化、解析和配对检查，每个规模预热还改变一个应答分量检查拒绝。以相同抽样秩、数据和测试带复现核心等式，`ranks_hash` 是秩和原始权重带的共同摘要。Oruta 按短系数口径取低 128 位，其他路线用全域系数。BBSTA、殷文采用同一批离线 AES-CTR 合成密文。实验只覆盖核心审计，未执行权限加解密、交易、共识或外部服务。原文未固定的字段编码如下。

| 方案及原文位置 | 审计等式和适配 | 响应字节 |
|---|---|---:|
| [Li 等](https://doi.org/10.1109/TCC.2026.3759303) 第 8 页 | 四行盐，按所选行重建随机化树，五元响应含全树 | 48 + 32 + (2N−1)×32 + 2×96 |
| [Oruta](https://iqua.ece.toronto.edu/papers/boyang-tcc14.pdf) 图 7，式 (4)–(6) | 4 个成员、133 个 31 字节分量（尾段更短）。离线由同一秘密值生成两个源群的对应公钥像。云端逐分量计算掩码和加权应答，按成员聚合环签名，验方按式 (6) 配对。复合标识取虚拟序号 8 字节和摘要 16 字节。按群阶计算掩码应答以满足式 (6)，短域用于挑战与随机掩码取样 | (133+4)×48 + 133×32 + 24s |
| [PASCD](https://doi.org/10.1016/j.ins.2018.09.009) 第 114–117 页 | 4 名成员，每次加验 D 全体，目标群全长编码 | 4×576 + 2×32 |
| [BBSTA](https://doi.org/10.1016/j.ins.2026.124326) 第 4.2 节及算法 1 | 两成员、两个密钥时期，按成员与时期分组，各 133 个分量。以可重放抽样带展开两种子，代替生产环境的 PRP/PRF。验方从预置事件表取标签聚合，核查根签名和各组加权应答。标签不随响应发送 | 4×133×32 + 48 |
| [殷新春等](https://doi.org/10.13328/j.cnki.jos.007216) 第 3.2、4.2 节 | 每个密文块读为大端整数，作为一个标量指数，给出聚合标签 T 和加权和模群阶。单标量投影与按 133 个分量无损编码的语义不同。文件签名用预置身份公钥与 Ed25519 适配 SSig，文件名 32 字节，R 在 G2。验签后核对两侧配对 | 48 + 32 + 32 + 96 + 64 |
