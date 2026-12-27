# 联合抽查与逐项复核复现说明

基于 Gemspoi/CloudAuditing 的 `2ad99202a106f9dc34694f0d7a0a5cdd6f25b020`。所有入口在本目录。原始脚本不包含本次修复。建议先看[裁决](00_独立投稿裁决.md)或直接读[独立论文](04_中文小论文初稿.md)，再核[文献](01_相近文献与功能对比.md)、[算法](02_统一算法与安全性分析.md)与[实验](03_实验设计与结果.md)。

## 1　环境

在仓库根执行。需要保留同级第 10–15 轮目录，`src/base.py` 从第 15 轮 compare15、msm15 导入公共接口，再间接使用第 13、12、11、10 轮的原槽方程、计数树、票据及内容模块。第 16、17 轮及两个根目录诊断脚本只用于旧行为核对，不参加新 Verify。旧内容缓存如存在则校验后只读，缺少时新入口在本目录 `local/points.bin` 本地计算 16,384 个公开承诺，首次会较慢。

[采集环境](results/main/environment.json)为 Windows 10 x64、i5-10200H、Python 3.12.16、cryptography 51.0.1、pyblst 0.3.15、blst 0.3.16，单线程。统计用 NumPy 2.3.5。绘图独立使用 Python 3.8.1、NumPy 1.24.4、Matplotlib 3.7.5 和微软雅黑。以下为 PowerShell 示例，已有依赖可直接设置解释器变量。若复现机已有 `.build/round10/lib`，旧模块会将其插入搜索路径，须核对实际加载版本。严禁使用 `-O` 跳过断言。

~~~powershell
$d = '云审计文献调研/18_第三章独立投稿核验'
py -3.12 -m venv "$d/local/env"
$py = "$d/local/env/Scripts/python.exe"
& $py -m pip install cryptography==51.0.1 pyblst==0.3.15 numpy==2.3.5
py -3.8 -m venv "$d/local/plots"
$env:PLOT18 = "$d/local/plots/Scripts/python.exe"
& $env:PLOT18 -m pip install numpy==1.24.4 matplotlib==3.7.5
$env:FONT18 = 'C:/Windows/Fonts/msyh.ttc'
~~~

本机已备环境直接使用以下设置。

~~~powershell
$d = '云审计文献调研/18_第三章独立投稿核验'
$py = 'C:/Users/51787/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe'
$env:PLOT18 = 'E:/python/python.exe'
~~~

原生库缺省位置 `.build/round15/native/blst.dll`，`BLST15` 可改指同 ABI 的绝对路径。采集库 SHA-256 见环境文件。若需另编，在 Visual Studio x64 开发者命令提示符的仓库根用空编译目录执行，已有库跳过。上游 v0.3.16 对应 `e7f90de551e8df682f3cc99067d204d8b90d27ad`。

~~~bat
git clone --depth 1 --branch v0.3.16 https://github.com/supranational/blst.git "云审计文献调研\18_第三章独立投稿核验\local\blst"
pushd "云审计文献调研\18_第三章独立投稿核验\local"
mkdir native
pushd native
call ..\blst\build.bat -shared
popd
popd
~~~

另编后在上述 PowerShell 会话使用 `$env:BLST15 = (Resolve-Path "$d/local/native/blst.dll").Path`。`configs/test_srs.json` 为本轮固定公开测试参数。代码中可复现的 Ed25519 私钥、模拟时标、随机种子及检查点均不得用于真实数据。

## 2　入口与断点

~~~powershell
& $py -B "$d/run.py" test
& $py -B "$d/run.py" replay
& $py -B "$d/run.py" pilot
& $py -B "$d/run.py" main
& $py -B "$d/run.py" tables
& $py -B "$d/run.py" figures
& $py -B "$d/run.py" report
& $py -B "$d/run.py" check
& $py -B "$d/run.py" verify
~~~

- `test` 从真实档案重建 98 个回归用例，写入 `recheck/tests` 并与固定样例逐字节比对。`replay` 只读取公开输入、两政策主包和补证，无需全量明文档案。原型从 `src/protocol.py` 进入，两条路径均使用 `src/base.py` 的三元组取数。参考真值在 `src/oracle.py`。
- `pilot`、`main` 采集缺失的完整种子块。已归档的 76 和 240 个 JSONL 不重复跑。启动时优先依 `sources.csv` 校验完整计数。若有缺块则由 `measure.py` 分阶段恢复，已有文件不重复写入。每块先写 pending，再原子替换。完整性检查不通过应另用副本，不在原目录修补旧计时。环境文件锁定核心代码指纹和 DLL。后加的 `alternative.py`、`controls.py` 为补充对照，所有源码的最终摘要另见[校验清单](results/sha256.txt)。
- `tables`、`figures` 分步复算及作图，`report` 合并两步。只读原始数据，写 `recheck/summary` 和 `recheck/figures`。此三项不需要 blst 或旧目录。`check` 查公开包、摘要和数据断言。`verify` 额外从原始记录重建并逐字节比较六份 CSV 和四对 PNG/SVG。换字体、解释器或绘图库后图片散列可能变化，须分开看数据一致性与渲染差异。脚本同时检本地链接、URL 结构、正文引文编号和关键数字，不代表远端永久可达。
- `src/literature.py` 为可选公开检索脚本，需 pypdf 和网络。只向 `local/` 写入，初次被拒或返回 HTML 的来源按[原文记录](results/references.json)另核。用户提供的两篇 PDF 保留在原位置，不列入重放依赖。

## 3　在独立位置从空数据重新采集

已有记录的普通复核只需 test、verify。若确需重新计时，在本目录的 local 下建一个**未使用的**独立副本，复制本轮代码、配置和依赖模块，保留原始文件。新采集使用自己的毫秒数、原生库、摘要和环境，不拿固定计时断言验新机器。

~~~powershell
$new = "$d/local/fresh"
New-Item -ItemType Directory -Path "$new/云审计文献调研/18_run" -ErrorAction Stop
$job = "$new/云审计文献调研/18_run"
Copy-Item -LiteralPath "$d/src","$d/tests","$d/configs","$d/run.py" -Destination $job -Recurse
Get-ChildItem -LiteralPath '云审计文献调研' -Directory | Where-Object { $_.Name -match '^1[0-5]_' } | ForEach-Object {
    $target = New-Item -ItemType Directory -Path "$new/云审计文献调研/$($_.Name)"
    Get-ChildItem -LiteralPath $_.FullName -File -Filter '*.py' | Copy-Item -Destination $target.FullName
}
if (-not $env:BLST15) { $env:BLST15 = (Resolve-Path '.build/round15/native/blst.dll').Path }
& $py -B "$job/run.py" test
& $py -B "$job/run.py" pilot
& $py -B "$job/run.py" main
& $py -B "$job/run.py" report
~~~

新目录的 `results/` 保存逐种子原始记录和真实点表，`recheck/` 保存新汇总。重新采集不必执行旧命令。原四项对照实际输出已保存于 [old.txt](results/old.txt)，旧版各 6/14，附件 reference 是定位用的临时对照。需要核查旧行为时在保留原附件的工作区另行运行以下只读入口。

~~~powershell
$repo = (Get-Location).Path
$py = (Resolve-Path $py).Path
Push-Location '云审计文献调研/17_第三章独立成稿'
& $py -I -S -B -X utf8 verify_ch3.py
& $py -B -X utf8 verify_ch3.py --example
Pop-Location
& $py -I -S -B -X utf8 check_ch3_coverage.py
& $py -B -X utf8 check_ch3_revisions.py $repo
~~~

## 4　验收记录

新 PP 与双树各 14/14 符合明文参考，各 10/14 主包接受。98 条回归与公开重放均通过。采集按组先预实验再正式，重新调用入口跳过已归档计时。来自 316 个计时文件的 5,793 行进入汇总，四项行级错误均零。单因素探索仅三种子。全链路外部信任、实际网络、线上密钥安全、实际业务频率和提取性未验证。有关实验假设、反例、配对方向及逐表检索键见[实验记录](03_实验设计与结果.md)。
