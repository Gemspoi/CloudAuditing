# 第 19 轮　历史授权复核的分类覆盖与对照

基于 Gemspoi/CloudAuditing 的 [46389e9](https://github.com/Gemspoi/CloudAuditing/commit/46389e9c3e2fe292b0a10031d921915a06c8a5e7)。本目录只研究第三章。**裁决 B，第三章可以独立成章，建议将小论文定位为安全系统与实验研究，补足真实交接依据再送审。**

两个相同的 226/452，分别交付 35/35 和 0/37 条 DENY。后一份的 37 条原件都在，验方仅按未核行提出一次请求即可恢复。下列交付物把这个例子一直追溯到真实验方和测试报文。

## 阅读顺序

|入口|用途|
|---|---|
|[00　研究贡献与投稿裁决](00_研究贡献与投稿裁决.md)|导师和期刊审稿人的各十项独立判断、已完成与待验证事项|
|[01　背景动机与文献排重](01_背景动机与文献排重.md)|标准、实际产品、业务假设分列，八项近邻十个维度及证据位置|
|[02　分类复核模型与问题定义](02_分类复核模型与问题定义.md)|可用上限、分类分母、依赖、损失与有限预算目标|
|[03　方案构造与安全性证明](03_方案构造与安全性证明.md)|协议接口、收件和补证规则、敌手游戏、归约与外部假设|
|[04　理论复杂度与强对照](04_理论复杂度与强对照.md)|容量上界、按批独立、覆盖族、带宽及计算存储成本|
|[05　实验设计与结果分析](05_实验设计与结果分析.md)|四次复核、五档配对、不可行次数、故障选择和概率敏感性|
|[06　中文论文 Markdown](06_中文小论文修订稿.md) · [PDF](06_中文小论文修订稿.pdf)|14 页独立稿，含六图、六表、21 项参考文献|
|[锁定配置](configs/locked.json) · [交付摘要清单](results/sha256.txt)|先导指纹、核心脚本摘要、种子、环境和归档校验|

## 复现环境

Windows 11 x64，Intel64 Family 6 Model 181，14 个逻辑处理器。原始运行使用 Python 3.12.16，主要依赖版本见[依赖表](configs/requirements.txt)。在仓库根目录用 PowerShell 执行。以下命令使用独立虚拟环境，可将变量 $python 改为已安装对应依赖的 Python 3.12 解释器。禁止使用 -O，验证器和重放都需要断言。不要给这些脚本加 -I，旧模块按相邻路径复用。上轮外部诊断 review18.py 并非本轮依赖。

```powershell
$d = (Resolve-Path '云审计文献调研/19_历史授权复核的分类覆盖与对照').Path
$env:PYTHONUTF8 = '1'
py -3.12 -m venv "$d/local/env"
$python = "$d/local/env/Scripts/python.exe"
& $python -m pip install -r "$d/configs/requirements.txt"
```

本次工作机也可以直接使用下列已验证的解释器与本轮本地库，替代上面的安装步骤。这个选项依赖本机缓存，换机请用环境安装命令。

```powershell
$d = (Resolve-Path '云审计文献调研/19_历史授权复核的分类覆盖与对照').Path
$env:PYTHONUTF8 = '1'
$python = "$env:USERPROFILE/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe"
$env:PYTHONPATH = "$d/local/lib"
```

保留仓库中的第 10、11、12、13、15、18 轮及其原目录名。第 18 轮提供原始协议、独立判定器、公参和旧挑战。未修改其源码。此机没有旧原生 Pippenger 动态库，改用第 12 轮联合开口及 pyblst 逐点运算。连续四组完整报文与以前一致，计时应在相同后端内比较。公开测试钥、公开公参和仿真授时只用于实验。

图使用微软雅黑，PDF 还用微软雅黑粗体和宋体。默认查找 C:/Windows/Fonts 下的 msyh.ttc、msyhbd.ttc 和 simsun.ttc。其他机器可将 FONT19、FONT19_M、FONT19_B、FONT19_S 指向本机有授权的相应字体文件。更换字体或渲染库可能改变文件字节，应检查字形和分页。交付不含外部论文全文或字体安装包。

## 路线一　只核对原始记录和真实报文

```powershell
& $python -B -X utf8 "$d/tests/check.py"
& $python -B -X utf8 "$d/tests/packets.py"
& $python -B -X utf8 "$d/tests/tables.py"
```

第一条只用标准库。校验第 18 轮 379 个文件摘要、本轮清单、实验锁、完整计数、分类损失恒等式、逐行状态、故障枚举与 60 份旧记录。第二条解压[四个报文样本](results/examples)，把请求、主包、请求补证及回答交给第 18 轮原 Session。重放不依赖本机生成的内容点缓存，核对首轮和补后整份验收输出摘要。输出的三列数组依次是首轮、参考、补后，数组内部按 PASS、HOLD、DENY 排列。

```text
100 226 [177, 14, 35] [342, 75, 35] [177, 75, 35]
106 226 [146, 80, 0] [317, 98, 37] [169, 98, 37]
118 226 [148, 78, 0] [323, 92, 37] [172, 92, 37]
123 226 [152, 74, 0] [333, 87, 32] [168, 87, 32]
```

第三条从归档读取四份案例数据及分层统计，核对论文表 3 至表 6、上述重放输出及实验报告的损失和计时表。它面向原始计时环境，不用于核对另一台机器的耗时。

以第 106 号为例，查看[逐行表](results/main/mixed_106_pp_452_3.csv.gz)、[原始验收及计时](results/main/mixed_106_pp_452_3.jsonl)与[逐批计数](results/main/mixed_106_pp_452_3.scan)。在 JSONL 中取 strategy=sorted、h=4、timing=late、fault=max、retry=split。只有这个切片的逐行表对应开篇案例。其他策略实际运行逐项校验，存储统计、返回摘要和错误向量，可按下述命令重新构造。

## 路线二　从记录重算统计表、六图和稿件

```powershell
& $python -B -X utf8 "$d/tests/rebuild.py"
```

脚本用 REPORT19、FIG19、PAPER19 分别指定 recheck/summary、recheck/figures、recheck。依次运行 [stats.py](src/stats.py)、[figures.py](src/figures.py)、[paper.py](src/paper.py)，与归档的 13 个 CSV、6 对 PNG/SVG 及 PDF 比较字节。原始记录不变。统计与图直接由记录计算。PDF 排印以本轮 Markdown 的文字、表格和生成的 PNG 为输入，正文数字是撰稿时摘录的归档值，不会随重新计时自动改写。

## 路线三　独立重新采集

[src/fresh.py](src/fresh.py) 仅向本目录 local 下的新运行目录复制必要脚本、60 份旧挑战、公开参数与论文源。使用新名称 run1，已存在时程序拒绝覆盖。以下步骤生成自己的计时、锁和统计。采集较久，可以在同一 $r 中继续未完成阶段，已有 JSONL 的挑战会跳过。锁只生成一次，继续时跳过已经成功的 freeze.py。

```powershell
$r = & $python -B -X utf8 "$d/src/fresh.py" run1
if ($LASTEXITCODE -ne 0) { throw '创建独立目录失败' }
function Invoke-Round19Script {
    param([string]$ScriptFile, [string[]]$ScriptArguments)
    & $python -B -X utf8 "$r/$ScriptFile" @ScriptArguments
    if ($LASTEXITCODE -ne 0) { throw "执行失败 $ScriptFile" }
}
Invoke-Round19Script 'src/prepare.py'
Invoke-Round19Script 'src/experiment.py' @('pilot','4')
Invoke-Round19Script 'src/freeze.py'
Invoke-Round19Script 'tests/verify19.py'
foreach ($stage in @('main','holdout','controls','scale','drift')) {
    Invoke-Round19Script 'src/experiment.py' @($stage,'4')
}
Invoke-Round19Script 'src/overlap.py'
Invoke-Round19Script 'tests/packets.py' @('create')
Invoke-Round19Script 'src/stats.py'
Invoke-Round19Script 'tests/check.py'
Invoke-Round19Script 'src/figures.py'
Invoke-Round19Script 'src/paper.py'
```

[prepare.py](src/prepare.py) 以五进程创建 16,384 个公开块承诺。正式实验四进程，每挑战内策略串行。先完成三个档案各三种子的预实验和逐批计数。[freeze.py](src/freeze.py) 保存九个先导文件及五个核心脚本的摘要。原归档锁包含实测时长文件的指纹，在重跑中必须根据新先导生成。复现时比较原始挑战、报文、分类、行号及字节。墙钟、由墙钟导出的模型时间、机器信息与锁指纹不要求相同。独立运行目录不含旧轮完整清单，核对该清单请在交付目录执行路线一。

## 数据流和种子

[base.py](src/base.py) 恢复档案和公参，[rules.py](src/rules.py) 负责分组、出证、验收及重传，[experiment.py](src/experiment.py) 构造新档、故障和判定器对照，写入下表各目录。[verify19.py](tests/verify19.py) 另有 48 项 PP 与双树正负向测试。[overlap.py](src/overlap.py) 是检索覆盖族后单独追加的比较，没有参与冻结选型。

|阶段|固定输入|原始情景记录|
|---|---|---|
|[pilot](results/pilot)|mixed、cross、dev，0–2，dev 建档种子 67|486|
|[main](results/main)|mixed、cross，均为 100–129|3,240|
|[holdout](results/holdout)|flat、skew、mirror，分别为 19100–19129、19200–19229、19300–19329，建档种子 671、953、7727|4,140|
|[controls](results/controls)|old、single、mixed、cross，PP 与双树，0–2|96|
|[scale](results/scale)|三种 N、四种 s 的六个组合，每种五个 h，0–2|180|
|[drift](results/drift)|三份新档，四个政策视图，0–2|72|
|[overlap](results/overlap)|主档及保留档对应的 150 个配对挑战，另行计数|450|

故障抽样种子为 19000013 加挑战种子，策略顺序为 411 加挑战种子。配对以档案内同一挑战为单位，重抽种子 192811，4,000 次。三份新档均另签，仍属合成数据。每档挑战不是独立机构样本。实际签名、承诺、报文和墙钟为本机实测，授时、停供及丢帧由驱动控制。未测真实网络。

**记录格式**

- 六个常规阶段按 档案_种子_后端_抽样数_视图 命名。旧档的末位 3 是运行编号，新档 0–3 对应更正次数。每个挑战存一组 JSONL、CSV.GZ 和 SCAN。重叠对照只存 JSONL。
- JSONL 的 ref、before、after、intrinsic、extra 按 P/H/D 排列。first、final 为实际认证的行数，A 为冻结主包位，cy 是内容结果。first_up 加 first_down 为首轮双向，req 加 supp 是补证。planned 是故障注入前的下行。g0、v0、g1、v1 以毫秒计。errors 是两阶段各四类误差。方向和计时细节见[实验第 1 节](05_实验设计与结果分析.md)。
- CSV.GZ 共 104,400 行，均为连续四组最大批持续缺失。row 从 1 起，rank、slot、unit 从 0 起。credential 为凭据版本号。L、U 是第 18 轮原签窗口上下界，文稿将上界改记 V。failed 是失效批，dependency 的 own、shared、ok 分别表示缺自己的原件、受单元牵连和正常。round 的 0、1、2 表示仍未确认、首轮确认及补证确认。
- SCAN 是按行 JSON 数组，依次为种子、策略、假定失效批、命中量、该批等级、首轮可核量和额外损失 P/H/D。用于按真实批分布枚举，固定分组数为 4 的策略在规模阶段也只枚举四组。这里没有为每个反事实掩码另计签名时间。
- sorted、whole、global、batch、cycle、shared、subset 分别表示连续、整批均衡、全局、按批独立、轮转、共享前缀及已知缺件子集。early、late、transport 分别表示出证前、生成后不可发及已发丢失。正常为 normal。split、cache、regen、none 分别是按批补证、缓存重发、原组重建及不补。对 split 同一条记录，预算 0 读首轮，预算 1 读结案。

## 从表回查论文

|[汇总目录](results/summary)中的表|解释与用途|
|---|---|
|observations、metrics、paired|逐情景展平、分层分位数和配对差。paired 的 positive 减 negative。百分比相减为百分点。图 1–5 主要读 observations|
|errors、available|两阶段误差与事后可用分母。7,370,976 次行状态比较包括未重试时的重复检查|
|constraints|按正常首发逐项限定，matched_n 始终为连续与整批的共同可行对数。单项通过不代表同时通过多项|
|enumeration、conditional、risk|逐批枚举的总体条件期望、事后逐类条件期望与各档均值。risk 的区间重抽均值，metrics 和 paired 重抽中位数|
|prior、thresholds、sensitivity|从旧记录独立复核、两状态交点及含丢帧的混合情景。图 6 用假设权重。串行时间是估计值|
|overlap|八个重叠单元的探索比较。用相同种子与按批独立配对|

第 19 轮成果与仓库根目录的 [HANDOFF.md](../../HANDOFF.md) 同批归档。清单覆盖本目录内的 920 个交付文件，不含清单自身、local、tmp、recheck 和临时文件。第 1–18 轮原始文件保持不变。
