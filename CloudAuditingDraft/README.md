# 面向历史授权更正的共享云数据联合审计与逐项复核

[main.tex](main.tex) 是编译入口，[main.pdf](main.pdf) 是预览。作者和单位暂时留空，可在主文件的 `\paperauthor` 和 `\paperinstitution` 中填写。本稿以第 17 轮第三章为基础，用第 18 轮的单组配对实验比较生成方法和后端，用第 19 轮的分组实验分析缺证、分类覆盖与补证。文中的时间来自归档观测，本次只复算统计量。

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
| 引言、相关工作与密码学接口 | [intro.tex](sections/intro.tex)、[related.tex](sections/related.tex)、[功能比较](tables/features.tex) |
| 系统模型、算法接口与安全实验 | [model.tex](sections/model.tex)、[架构图](figures/system.tex)、[接口表](tables/interfaces.tex) |
| 协议构造、联合验证与一次补证 | [protocol.tex](sections/protocol.tex)、[算法 1](tables/verify.tex) |
| 完备性、固定视图下的一致性、签发来源和覆盖界 | [analysis.tex](sections/analysis.tex) |
| 成本、实验设置、表头与图注 | [evaluation.tex](sections/evaluation.tex)、[理论开销](tables/cost.tex)、[配对图](figures/comparison.tex) |
| 结论与参考文献 | [conclusion.tex](sections/conclusion.tex)、[refs.bib](refs.bib) |

## 复算数据与重绘

只改文字或公式时直接编译即可。需要重算时，在本目录运行下列命令。重绘环境为 Python 3.12、NumPy 2.3.5、pandas 3.0.1、Matplotlib 3.10.8。若缺少脚本列出的中文字体，绘图标签自动使用英文。

```sh
python -m pip install -r requirements.txt
python plot.py
python audit_tables.py
```

- [speed18.csv](data/speed18.csv) 含第 18 轮 600 条观测，即四份档案各 30 个挑战、每次五种实现。每个挑战有一个全局单元，下行为云到验方的字节数。配对差和倍率先在同一挑战内计算，再取中位数。区间按挑战重采样 4000 次。
- [measurements.csv](data/measurements.csv) 含第 19 轮 804 条观测，其中规模实验 180 条、正常首发双后端 24 条、最大命中批缺失的分组实验 600 条。规模实验的正常和故障记录共用出证计时，折线只使用正常记录。首轮与补后的累计双向字节数分别为 B0、Bf。
- [conditions19.csv](data/conditions19.csv) 是第 19 轮的另一次筛选，部分记录与前一文件重合。244 条记录包含固定挑战的四个政策视图、容量筛选所用的 120 条、出证前已知缺批的 30 条和丢帧处理的 90 条。DENY_n、DENY_0、DENY_f 分别表示完整参考、首轮与补后核出的无资格数。自身缺件与额外牵连分别记作 intrinsic、extra。

[plot.py](plot.py) 生成图 3–5 及表 6–8 的数据行。[audit_tables.py](audit_tables.py) 生成图 2 所用的 [contrasts.tex](figures/contrasts.tex) 和表 4、5、9 的数据行，并检查配对样本、容量筛选和补证结果。正文中的数值与图注需另行核对。第 18 轮使用原生 MSM，第 19 轮使用逐点标量乘，主对照的下行字节不能直接和分组实验的双向字节比较。

若本地同时有仓库的原始研究目录，可选用以下两条命令，重新提取并覆盖上述 CSV 与相应图表。第二条命令还检查第 18 轮原始记录中的挑战和证明摘要，以及第 19 轮补充记录的明细。

```sh
python plot.py "../云审计文献调研/19_历史授权复核的分类覆盖与对照/results/summary/observations.csv"
python audit_tables.py --archive "../云审计文献调研"
```

## 文献比较的范围

表 1 比较任务和验证对象，表 3 比较文献与本文的主要运算和通信量。[Oruta](https://iqua.ece.toronto.edu/papers/boyang-tcc14.pdf) 参见第 5.3、5.6、6.1、6.2 节。[PASCD](https://ranger.uta.edu/~jiang/publication/Journals/2019/2019-Information%20Sciences%28Hui%20Tian%29.pdf) 参见第 114–116 页及表 3。[PKISN](https://netsec.ethz.ch/publications/papers/PKISN2016.pdf) 参见第 4.4 节与算法 1，[容错聚合签名](https://www.iacr.org/archive/pkc2016/96140236/96140236.pdf)和[嵌套覆盖族](https://arxiv.org/abs/2208.00371)分别参见第 3、5 节。表中任务对象和运算口径有差别。实测折线仅覆盖本地实现的配置，未加入外部方案的同机计时。
