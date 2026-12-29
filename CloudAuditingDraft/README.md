# 共享云数据的内容与历史签发资格联合审计

副标题为「部分证据缺失下的逐项复核与开销」。[main.tex](main.tex) 是唯一编译入口，[main.pdf](main.pdf) 是本地编译预览。作者和单位暂时留空，在主文件的 `\paperauthor` 和 `\paperinstitution` 中填写。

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

| 要修改的部分 | 文件 |
|---|---|
| 标题、作者、摘要、关键词、全局样式 | [main.tex](main.tex) |
| 引言、相关工作 | [sections/intro.tex](sections/intro.tex) |
| 信任边界、历史资格、出证与补证 | [sections/protocol.tex](sections/protocol.tex) |
| 正确性、覆盖界、计算及通信开销 | [sections/analysis.tex](sections/analysis.tex) |
| 实验评价、图注和表头 | [sections/evaluation.tex](sections/evaluation.tex) |
| 结论和局限 | [sections/conclusion.tex](sections/conclusion.tex) |
| 参考文献 | [refs.bib](refs.bib) |
| 架构图 | [figures/system.tex](figures/system.tex)，可编辑 TikZ |
| 功能对照、理论开销 | [tables/features.tex](tables/features.tex)、[tables/cost.tex](tables/cost.tex) |
| 配对差、总块数与抽样数三图 | [paired.pdf](figures/paired.pdf)、[size.pdf](figures/size.pdf)、[sample.pdf](figures/sample.pdf) |
| 案例、单元数、双后端三表的数据行 | [cases.tex](tables/cases.tex)、[units.tex](tables/units.tex)、[backends.tex](tables/backends.tex) |

## 数据与重绘

随稿的 [804 条观测](data/measurements.csv) 来自[第 19 轮归档](https://github.com/Gemspoi/CloudAuditing/commit/6ae8df40df4606154b298ba8cddd3a8490ece4b2) 中的 `云审计文献调研/19_历史授权复核的分类覆盖与对照/results/summary/observations.csv`。本次迁移逐项核对了摘录字段。没有重新计时。仅修改文字、公式、架构图或文献时，无需运行绘图脚本。

```sh
python -m pip install -r requirements.txt
python plot.py
```

[plot.py](plot.py) 会重写图 2–4 的 PDF 和表 3–5 的数据行。可选命令 `python plot.py "../云审计文献调研/19_历史授权复核的分类覆盖与对照/results/summary/observations.csv"` 还会重新筛选并写入摘录。修改数据后需另行检查正文引用的数值。测试重绘环境为 Python 3.12、NumPy 2.3.5、pandas 3.0.1、Matplotlib 3.10.8。

- 规模实验 180 条，6 组 (N, s) 搭配 5 种分组数、3 个种子和 2 种状态。首发正常与故障共用同一组出证计时。图 3 和图 4 仅使用 90 条正常记录，选择 h 为 1、4、16，表 4 展示五档结果。
- 正常首发后端对照 24 条，4 份档案各测双树和 PP，每档 3 个种子。历史档在原档上做了 512 轮删插。
- 分类实验 600 条，5 份档案各 4 种策略和 30 个挑战，按同档同种子配对。图 2 是整批均衡减连续四组。最大命中批缺失属于压力测试，结果不代表真实业务故障率。
- B0、Bf 分别为首轮与补证后累计双向字节。图上的 KiB 为字节除以 1024。g0、v0 是生成和验证毫秒数。DENY_n、DENY_0、DENY_f 是完整参考、首轮和补后的无资格数。intrinsic 与 extra 分别计自身原件缺失和组织方式造成的额外损失。

## 文献比较的范围

功能及开销对照沿用来稿的文献口径。[Oruta](https://iqua.ece.toronto.edu/papers/boyang-tcc14.pdf) 参见第 5.3、5.6、6.1、6.2 节。[PASCD](https://ranger.uta.edu/~jiang/publication/Journals/2019/2019-Information%20Sciences%28Hui%20Tian%29.pdf) 参见第 114–116 页及表 3。[PKISN](https://netsec.ethz.ch/publications/papers/PKISN2016.pdf) 参见第 4.4 节与算法 1，[容错聚合签名](https://www.iacr.org/archive/pkc2016/96140236/96140236.pdf)和[嵌套覆盖族](https://arxiv.org/abs/2208.00371)分别参见第 3、5 节。表中任务对象和运算口径有差别。实测折线仅覆盖本地实现的配置，未加入外部方案的同机计时。
