# 硕士论文第三章　支持历史授权更正的共享云数据动态完整性审计方案

[评阅版 PDF](chapter3.pdf) · [独立编译入口](chapter3.tex) · [可嵌入正文](chapter3/body.tex) · [图表与数据核验脚本](chapter3/evidence.py)

在仓库内的 `CloudAuditingDraft/` 目录编译。已提交生成的图表，阅读和编译均无需运行实验。

```sh
latexmk -xelatex chapter3.tex
```

也可使用 `tectonic chapter3.tex`，由 Tectonic 自动运行 XeTeX 和 BibTeX。独立入口使用 `ctexbook` 和章计数器。嵌入学位论文时在第二章后使用 `\input{chapter3/body}`，保留相对于本目录的图表路径、入口中的依赖包、定理环境和 `refs.bib`，由主文件统一编号和排印参考文献。

### 第三章图表与数据来源

在本目录运行 `python -B -X utf8 chapter3/evidence.py` 可重新核对五组证据并生成三张矢量图与三个表格数据文件。随后重新编译章节。脚本需要 NumPy、Matplotlib 和支持中文的字体，实测使用 Python 3.8.1、NumPy 1.24.4、Matplotlib 3.7.5 和微软雅黑。脚本以只读方式打开归档，不调用计时程序。下表的“复算”均指这条 Python 命令。

| 图表 | 源文件与筛选条件 | 计量或生成方式 |
|---|---|---|
| 图 3-1 至图 3-3 | [系统关系](chapter3/figures/model.tex)、[封批发布](chapter3/figures/seal.tex)、[审计委托](chapter3/figures/audit.tex) | TikZ 随正文编译。仅画必要实体与消息 |
| 表 3.1 | [六篇文献](refs.bib)、[原文核对](review22/README.md)、[对照说明](comparison/文献对比与升级裁决.md) | 按正文列出的原文章节核对功能，随正文编译 |
| 表 3.2、3.3 及式 (3.29) 的算例 | [原型接口](bench20/run.py)、[双树存储](lifecycle21/raw/storage.jsonl)，一次完整证明，按原批和凭据分别去重 | 理论式随正文编译。复算检查原槽、登记、政策及当前记录载荷，未含派生结点 |
| 表 3.4 | [功能记录](lifecycle21/raw/sessions.jsonl)，`mode=tree`，两次政策视图、两种内容异常及增删改 | 复算并输出 [cases.tex](chapter3/cases.tex)。原功能试验有两个历史单元，只比较材料齐全时的输出 |
| 表 3.5、图 3-4 | [删插档](bench20/raw/scale.jsonl)，`route=tree/head, h=1`。仅表格另取 [外部三项](bench20/raw/external.jsonl)、[PASCD](bench20/raw/pascd.jsonl)、[Li 等](bench20/raw/li30.jsonl) | 复算 [timings.tex](chapter3/timings.tex) 与 [scale.pdf](chapter3/figures/scale.pdf)。主点 30 次，其余每点 10 次。限在线核心审计，表 3.5 通信只列下行 |
| 图 3-5 | [受控命中](bench20/raw/batches.jsonl)，`tree/head`，64 个连续满批，抽 452 项，实际命中 4、8、16、32、64 批 | 复算 [batches.pdf](chapter3/figures/batches.pdf)。每档 10 次，同一挑战先求差再统计 |
| 图 3-6 | [更新记录](bench20/raw/updates.jsonl)，`route=tree`，每类 10 条序列、每 100 次取点 | 复算 [updates.pdf](chapter3/figures/updates.pdf)。统计写者和发布方本地累计用时，未计云端接收和网络 |
| 表 3.6 | [缓存复核](review22/raw/cached.jsonl) 仅 `mode=tree`，按种子和政策匹配 [索引](review22/raw/pairs.jsonl) 与 [完整参考行](review22/raw/rows.json.gz) | 复算 [policy.tex](chapter3/policy.tex)。16 份样本各复核 3 次，逐项清单摘要与参考值相同。上行、下行、双向分列，用时先按同次求和 |

两端用时先相加再取中位数。图中误差线为第 25 至 75 百分位区间。完整审计与政策复核分别来自 [Windows 11 主机](bench20/raw/machine.json) 和 [Windows 10 主机](review22/raw/machine.json)，二者任务不同。政策复核只取双树的 48 条，双向中位数与原来合并统计相同，服务端、审计端及合计用时分别独立复算。原实现的 416 组独立日志对照包括 296 组 [主记录](review22/raw/pairs.jsonl) 和 120 组 [规模记录](review22/raw/scale.jsonl)，其适用范围见 [原始说明](review22/README.md)。

---

## 原独立论文　支持历史授权更正的共享云数据完整性审计方案

[阅读全文（32 页）](main.pdf) · [LaTeX 入口](main.tex) · [第 22 轮修改总结、原文依据及实验复现](review22/README.md)

本稿研究同一份云端文件在审批期限被追溯更正后的复核。审计员按修订找到原批双签和时间证据，核对当前内容应答，再逐项给出联合签发资格。历史材料不全时保留已核实的结果，对其余项按原批补证一次。

**主要结果。** 本文与传统完整性审计加独立认证历史日志使用相同的档案、分组和证明优化。416 组配对的内容结果、逐项报告、报文和轮次一致，未观察到跨后端稳定的计算优势。混合档缺一批时，一次补证将核实率从 50.00% 提至 65.41%。若无资格修订自身的原件缺失，补证仍有遗漏。详见第 6.3、6.4、6.9 和 6.10 节。

作者和单位暂留空，分别在主文件的 `\paperauthor` 和 `\paperinstitution` 中填写。早期的[生命周期研究记录](第21轮_传统云审计流程与联合复核.md)保留当时的编号。

## 在另一台电脑继续修改

从仓库根目录运行 `git status -sb`。如有未提交的工作，先妥善保留。处于干净的 main 分支时可直接执行以下命令。

```sh
git pull --ff-only origin main
cd CloudAuditingDraft
latexmk -xelatex main.tex
```

首次使用可先用有权限的 GitHub 账号克隆 `https://github.com/Gemspoi/CloudAuditing.git`。本目录可独立编译，正文和图表没有引用仓库外部路径。建议用完整 TeX Live，包含 XeLaTeX、ctex、TikZ、mathpazo、TeX Gyre Pagella 和 BibTeX。中文由 ctex 选择本机字体。字体与发行版差异可能改变分页。`latexmkrc` 将本地默认引擎设为 XeLaTeX。无 latexmk 时在本目录依次执行 XeLaTeX、BibTeX、XeLaTeX、XeLaTeX。

```sh
xelatex main.tex
bibtex main
xelatex main.tex
xelatex main.tex
```

仓库保留整篇 PDF，修改后可同时更新预览。辅助文件、日志和同步缓存由本目录的 .gitignore 排除。

## 上传 Overleaf

在本目录用 Python 3 运行 `python pack_overleaf.py`，上一级会生成 `CloudAuditingDraft-Overleaf.zip`。也可以用 `python pack_overleaf.py paper.zip` 指定另一个 ZIP 名称。上传项目时，确认 `main.tex` 位于压缩包根目录，编译器选 **XeLaTeX**。文献使用 **BibTeX** 和本地 [rta.bst](rta.bst)。图表已经生成，在线编译不需要 Python、外部数据目录或 shell-escape。

本稿沿用所给 Reliability: Theory & Applications 模板的 article 单栏、A4 纸、四边 30 mm 页边距、Palatino 风格数学、居中标题、页眉和文献样式，适配中文。该版式用于撰稿，投稿期刊和作者信息尚未确定。模板的示例图 `placeholder2.png` 与示例文献 `template.bib` 保留在仓库中，论文不读取它们。打包时省略这两项、整篇预览和编译缓存。

## 编辑位置

| 内容 | 源文件 |
|---|---|
| 标题、作者、摘要、关键词、版式 | [main.tex](main.tex) |
| 引言、相关工作与四项基础定义 | [intro.tex](sections/intro.tex)、[related.tex](sections/related.tex)、[功能比较](tables/features.tex) |
| 设计目标、系统模型、四组操作和 3 个安全游戏 | [model.tex](sections/model.tex)、[架构图](figures/system.tex)、[表 2 保存状态](tables/state.tex)、[表 3 主要数学符号](tables/interfaces.tex) |
| 协议构造、联合验证与一次补证 | [protocol.tex](sections/protocol.tex)、[算法 1](tables/verify.tex) |
| 封存与发布、审计与补证时序图 | [图 2](figures/issue-flow.tex)、[图 3](figures/audit-flow.tex)、[共用样式](figures/sequence-style.tex) |
| 完备性、固定视图下的一致性、签发来源和覆盖界 | [analysis.tex](sections/analysis.tex) |
| 成本、实验设置、表头与图注 | [evaluation.tex](sections/evaluation.tex)、[理论开销](tables/cost.tex)、[图 6–9 与表 10–12、14](bench20/README.md) |
| 授权更正与同功能日志对照 | [第 6.4 节](sections/log-comparison.tex)、[表 8](tables/policy22.tex)、[表 9](tables/paired22.tex)、[图 5](figures/bench-paired22.pdf) |
| 结论与参考文献 | [conclusion.tex](sections/conclusion.tex)、[refs.bib](refs.bib) |

第 3.4 节给出威胁模型与外部服务职责。式 (15) 定义文件版本不变时的授权更正，式 (22) 与 (24) 验证内容与原槽，式 (26) 给出资格判定。算法 1 汇总验收及补证。第 5 节包括三个定理、一个引理和一个覆盖界命题。图 4 为抽样命中概率，表 7 来自[功能会话](lifecycle21/raw/)。实验设置见第 6.2 节，适用边界见第 7 节。

## 复算数据与重绘

只编辑正文时直接编译。第 22 轮[配对原始数据](review22/raw/)与[统计](review22/summary.json)单独归档。上一平台的[性能记录](bench20/raw/)和[汇总](bench20/summary/)用于后端选择与外部核心审计比较。两个平台内部分别配对。使用 Python 3.12，可在本目录先离线核对数据。验证已编译 PDF 另需 pdftotext 或 pypdfium2。

```sh
python -B -X utf8 review22/analyze.py
python -B bench20/check.py
python -B lifecycle21/check.py
latexmk -xelatex main.tex
python -B lifecycle21/check.py --paper .
```

要从原始记录重绘，安装依赖和中文字体后再执行以下命令。重新采集需完整仓库和原生动态库，见[同功能实验](review22/README.md)、[后端及外部实验](bench20/README.md)和[功能实验](lifecycle21/README.md)。

```sh
python -m pip install -r requirements.txt
python -B -X utf8 review22/chart.py
python -B bench20/analyze.py
python -B lifecycle21/analyze.py
latexmk -xelatex main.tex
```

### 归档对照与分类图

- [speed18.csv](data/speed18.csv) 含第 18 轮 600 条观测，即四份档案各 30 个挑战、每次五种实现。每个挑战有一个全局单元，下行为云到验方的字节数。配对差和倍率先在同一挑战内计算，再取中位数。区间按挑战重采样 4000 次。
- [measurements.csv](data/measurements.csv) 含第 19 轮 804 条观测，其中规模实验 180 条、正常首发双后端 24 条、最大命中批缺失的分组实验 600 条。规模实验的正常和故障记录共用出证计时，折线只使用正常记录。首轮与补后的累计双向字节数分别为 B0、Bf。
- [conditions19.csv](data/conditions19.csv) 是第 19 轮的另一次筛选，部分记录与前一文件重合。244 条记录包含固定挑战的四个政策视图、容量筛选所用的 120 条、出证前已知缺批的 30 条和丢帧处理的 90 条。DENY_n、DENY_0、DENY_f 分别表示完整参考、首轮与补后核出的无资格数。自身缺件与额外牵连分别记作 intrinsic、extra。

[plot.py](plot.py) 生成图 10 与表 13 所用的旧实验图表，[audit_tables.py](audit_tables.py) 同时核对当时的政策、容量和补证结果。第 6.9 节交叠分组的详细数据来自 [150 个挑战](data/cover19.csv)，[明细表](tables/cover19.tex)与[图](figures/bench-cover.pdf)单独归档。

若本地同时有仓库的原始研究目录，可在与本目录同级的临时副本中运行以下命令。脚本会写入副本中的 CSV 和图表，便于与工作稿逐项核对。第二条命令还检查第 18 轮原始记录中的挑战和证明摘要，以及第 19 轮补充记录的明细。

```sh
python plot.py "../云审计文献调研/19_历史授权复核的分类覆盖与对照/results/summary/observations.csv"
python audit_tables.py --archive "../云审计文献调研"
```

## 文献比较的范围

表 1 比较任务和验证对象，表 5 和表 6 分别比较主要运算和通信量。[Oruta](https://iqua.ece.toronto.edu/papers/boyang-tcc14.pdf) 参见第 5.3、5.6、6.1、6.2 节。[PASCD](https://ranger.uta.edu/~jiang/publication/Journals/2019/2019-Information%20Sciences%28Hui%20Tian%29.pdf) 参见第 114–116 页及表 3。[Wang 等 2025](https://doi.org/10.1002/cpe.70309) 参见第 4.1 节与表 1–2。[BBSTA](https://doi.org/10.1016/j.ins.2026.124326) 参见第 4.2 节、算法 1 和表 4–5。[殷新春等](https://doi.org/10.13328/j.cnki.jos.007216)参见第 3.2、4.2 节。[Li 等](https://doi.org/10.1109/TCC.2026.3759303) 在两张表中各列一行，均按原文第 8 页完整协议展开。[PAGCF](https://doi.org/10.1016/j.csi.2022.103641) 的证明与验证按原文第 4.3 节展开，未做计时。三篇主要对照的原文页码及功能解释见[核查记录](review22/README.md#原始文献核对)。表 10 汇总十条路线的计时与下行，图 8 依次为本文双树、共同基 PP、Li 等、PASCD 和 BBSTA。Oruta 与殷新春等保留在表 10。Li 等使用完整随机化树编码，各档预热 5 次后轮换 30 轮，见[120 条计时记录](bench20/raw/li30.jsonl)、[实现说明](bench20/README.md)与[四档统计量](bench20/summary/li30.csv)。PASCD 的 [60 条正式应答记录](bench20/raw/pascd.jsonl) 单独保存，参数与适配见第 6.2 节。

[归档表](tables/cover19.tex)将[容错聚合签名](https://eprint.iacr.org/2016/052)第 4 节的覆盖族分组和取并集规则应用于原批。表格区分正常首发、单批缺失和三批缺失，数据来自已有的探索性对照。完整研究仓库内的 [check_units.py](comparison/check_units.py) 逐档读取原始记录并检验归档表的数值。在本目录可只读核对该表，以及第 18 轮 120 组 PP 对照的开口、报文摘要与字节拆分。

~~~sh
python -B -X utf8 comparison/check_units.py
python -B -X utf8 comparison/check_cost.py
~~~

[文献对比与升级裁决](comparison/文献对比与升级裁决.md)另列正文引用的证据位置、BLS 聚合与内容隐藏的语义限制、反事实通信估算及复核命令。该目录只供研究查证，Overleaf 打包和论文编译均不依赖它。
