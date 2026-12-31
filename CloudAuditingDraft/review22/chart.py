"""Draw matched, four-group measurements. Coincident downlink curves shown once."""
from pathlib import Path
import json, sys
import numpy as np

PAPER = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PAPER/"bench20"))
from charts import plt, Line2D, BLUE, TEAL, frame, save

raw = (PAPER/"review22/raw/scale.jsonl").read_text("utf8")
rows = list(map(json.loads, raw.splitlines()))
assert len(rows) == 120
fig, axs = plt.subplots(2, 3, figsize=(8.35, 4.73))
fig.subplots_adjust(left=.068, right=.985, bottom=.096, top=.852, hspace=.74, wspace=.32)
spec = [("tree", BLUE, "双树"), ("pp", TEAL, "共同基 PP")]
style = {"log": dict(ls="--", marker="o", mfc="white", ms=6.3, lw=1.1),
         "joint": dict(ls="-", marker="o", ms=2.7, lw=1.25)}
handles = [Line2D([], [], color=color, **style[alg], label=name+" · "+label)
           for mode, color, name in spec for alg, label in [("joint", "本文"), ("log", "独立日志")]]
fig.legend(handles=handles, loc="upper center", ncol=4, bbox_to_anchor=(.51, 1.005),
           fontsize=9.8, columnspacing=1.65, handletextpad=.45)

for i, xs in enumerate([[4096, 8192, 16384], [64, 128, 256, 452]]):
    for j, (unit, field) in enumerate([("云端生成（ms）", "g"), ("审计方验证（ms）", "v"),
                                       ("证明下行（KiB）", "down")]):
        ax = axs[i, j]
        frame(ax, "("+("abcdef"[i*3+j])+") "+unit, xs,
              "当前有效数据块数 N" if i == 0 else "抽查块数 s")
        for mode, color, name in spec:
            for alg in ("log", "joint"):
                if j == 2 and alg == "log":
                    continue
                groups = []
                for x in xs:
                    n, s = (x, 452) if i == 0 else (16384, x)
                    group = [r for r in rows if (r["N"], r["s"], r["mode"]) == (n, s, mode)]
                    assert len(group) == 10
                    values = [r["down"]/1024 if j == 2 else r[alg][field]/1e6 for r in group]
                    groups.append(np.percentile(values, [25, 50, 75]))
                lo, mid, hi = np.array(groups).T
                xx = np.arange(len(xs))
                if j == 2:
                    ax.plot(xx, mid, color=color, marker="D", ms=4.5, lw=1.25)
                else:
                    ax.plot(xx, mid, color=color, **style[alg])
                ax.fill_between(xx, lo, hi, color=color, alpha=.14 if j == 2 else .085, lw=0)
        ax.set_ylim(bottom=0)
save(fig, PAPER, "paired22")
