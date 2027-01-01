"""Rebuild chapter tables and vector plots from immutable observations. No timing code."""
import gzip
import hashlib
import json
from collections import Counter
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path

import matplotlib as mpl
mpl.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager
import numpy as np

HERE = Path(__file__).resolve().parent
FIG = HERE / "figures"
N, S = 16384, 452
MED = lambda a: np.median(a, axis=0)


def read(folder, name):
    path = HERE.parent / folder / "raw" / (name + ".jsonl")
    with path.open(encoding="utf8") as f:
        return [json.loads(line) for line in f]


def save(name, rows):
    lines = [" & ".join(map(str, row)) + r" \\" for row in rows]
    (HERE / (name + ".tex")).write_bytes(("\n".join(lines) + "\n").encode())


def signature(obj):
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


def lifecycle():
    cases = {r["case"]: r for r in read("lifecycle21", "sessions") if r["mode"] == "tree"}
    labels = {"in-flight": "更正前已受理", "correction": "更正后新委托",
              "wrong-y": "篡改应答", "changed-block": "更改受查块",
              "replace": "修改块号 0", "insert": "插入块号 8", "delete": "删除块号 1"}
    base, new = cases["in-flight"], cases["correction"]
    assert base["J"][:128] == new["J"][:128] and base["J"][128:192] != new["J"][128:192]
    assert [x[:8] for x in base["first"]] == [x[:8] for x in new["first"]]
    assert base["first_counts"] == {"PASS": 8}
    assert new["first_counts"] == {"PASS": 4, "HOLD": 2, "DENY": 2}
    assert cases["normal"]["first"] == base["first"]
    ids = lambda case: [x[3][:3] for x in cases[case]["first"]]
    assert ids("replace") == [[0, 1, 4]] + ids("correction")[1:]
    assert ids("insert") == [[0, 1, 4], [8, 0, 5]] + ids("replace")[1:]
    assert ids("delete") == ids("insert")[:2] + ids("insert")[3:]
    rows = []
    for k, title in labels.items():
        r = cases[k]
        assert r["first"] == r["final"] and all(x[2] == "OK" for x in r["first"])
        assert int(r["req"][98:102], 16) == 2
        c = Counter(x[8] for x in r["first"])
        assert c == r["first_counts"] and len(r["first"]) == r["s"]
        assert r["cy"] == ("REJECT" if k in ("wrong-y", "changed-block") else "PASS")
        assert r["accepted"] == int(c["PASS"] == r["s"] and r["cy"] == "PASS")
        rows.append([title, r["t"], r["s"], "通过" if r["cy"] == "PASS" else "拒绝",
                     c["PASS"], c["HOLD"], c["DENY"], "是" if r["accepted"] else "否"])
    save("cases", rows)
    store, = (r for r in read("lifecycle21", "storage") if r["mode"] == "tree")
    assert store["sizes_B"] == dict(current=72*N, header=337, original=72*16896,
                                    policy=193*64, registry=220*576)
    assert store["history_B"] == 72*16896+193*64+220*576 == 1355584


def series(records, name, n, s, m, count):
    rows = sorted([r for r in records if (r["route"], r["N"], r["s"], r.get("m", 0))
                   == (name, n, s, m)], key=lambda r: r["seed"])
    assert [r["seed"] for r in rows] == list(range(100, 100+count))
    assert all(r["accepted"] and min(r["down"], r["gen_ns"], r["ver_ns"]) > 0 for r in rows)
    if name in ("head", "tree"):
        assert all(r["h"] == 1 and r["content"] == "PASS" and r["up"] == 55+34*s
                   and (not m or r["hits"] == m) for r in rows)
    data = np.array([[r["gen_ns"]/1e6, r["ver_ns"]/1e6,
                      (r["gen_ns"]+r["ver_ns"])/1e6, r["down"]/1024] for r in rows])
    return [r["ranks_hash"] for r in rows], data, [r.get("hits") for r in rows]


def core():
    points = [(4096, S), (8192, S), (N, S), (N, 64), (N, 128), (N, 256)]
    scale, batches = (read("bench20", k) for k in ("scale", "batches"))
    values = {}
    for n, s in points:
        reps = 30 if (n, s) == (N, S) else 10
        a, x, h = series(scale, "head", n, s, 0, reps)
        b, y, hits = series(scale, "tree", n, s, 0, reps)
        assert a == b and h == hits
        values[n, s] = x, y
        print(n, s, "hits", min(h), max(h), "tree", MED(y))
    x, y = values[N, S]
    assert [f"{t:.2f}" for t in MED(y-x)[:3]] == ["2.61", "22.20", "24.65"]
    assert MED(y-x)[3]*1024 == 98319.5
    print("paired differences Q1/median/Q3 (ms, ms, ms, KiB)", np.percentile(y-x, [25, 50, 75], axis=0))
    ref = series(scale, "tree", N, S, 0, 30)[0]
    formatted = lambda name, z: [name] + [f"{t:.2f}" for t in MED(z)]
    rows = [formatted("仅当前签头", x), formatted("本章方案", y)]
    ext = sum((read("bench20", k) for k in ("external", "li30", "pascd")), [])
    for name, title in [("oruta", r"Oruta\cite{oruta}"), ("pascd", r"PASCD\cite{tian}"),
                        ("bbsta", r"BBSTA\cite{bbsta}"), ("yin", r"殷新春等\cite{yin}"),
                        ("li", r"Li 等\cite{lilocal}")]:
        hashes, z, _ = series(ext, name, N, S, 0, 30)
        assert hashes == ref
        rows.append(formatted(title, z))
    save("timings", rows)
    ms = [4, 8, 16, 32, 64]
    delta = []
    for m in ms:
        a, x, _ = series(batches, "head", N, S, m, 10)
        b, y, _ = series(batches, "tree", N, S, m, 10)
        assert a == b
        delta.append(y-x)
        print(m, "paired", MED(y-x))
    return values, ms, delta


def updates():
    raw = read("bench20", "updates")
    sizes = list(range(100, 501, 100))
    curves = []
    for name in ("insert", "replace", "delete"):
        data = []
        for k in sizes:
            rows = sorted([r for r in raw if (r["action"], r["route"], r["count"]) == (name, "tree", k)],
                          key=lambda r: r["seed"])
            assert [r["seed"] for r in rows] == list(range(100, 110))
            assert all(r["verified"] and r["old_records_unchanged"] and r["N"] == N
                       and r["appended"] == (0 if name == "delete" else k) for r in rows)
            data.append([r["elapsed_ns"]/1e6 for r in rows])
        assert np.all(np.diff(data, axis=0) > 0)
        curves.append(np.array(data))
    assert [f"{MED(v[-1]):.2f}" for v in curves] == ["1366.20", "1360.46", "47.83"]
    return sizes, curves


def cached():
    pairs = read("review22", "pairs")
    assert len(pairs) == 296 and len(read("review22", "scale")) == 120
    cache = [r for r in read("review22", "cached") if r["mode"] == "tree"]
    assert len(cache) == 48
    ref = {}
    with gzip.open(HERE.parent / "review22/raw/rows.json.gz", "rt", encoding="utf8") as f:
        for r in pairs:
            line = next(f)
            if r["case"] == "mirror" and r["mode"] == "tree":
                # Use complete reference rows, never the deliberately incomplete reports.
                facts, first, final = json.loads(line)
                assert signature([first, final]) == r["output"]
                ref[r["seed"], r["epoch"]] = r, facts
        assert not f.readline()
    assert {(r["seed"], r["epoch"]) for r in cache} == {(i, j) for i in range(16) for j in (1, 2, 3)}
    for r in cache:
        old, source = ref[r["seed"], 0]
        full, target = ref[r["seed"], r["epoch"]]
        assert old["J"][:128] == r["archive"] == r["J"][:128] and full["J"] == r["J"]
        assert r["challenge"] == old["challenge"] == full["challenge"]
        assert r["before"] == [452, 0, 0] and r["after"] == full["truth"] and r["stale_rejected"]
        assert len(target) == len(source) == S and signature(target) == r["output"]
        assert all(a[:8] == b[:8] and a[9] == b[9] for a, b in zip(source, target))
        a = len(set(row[5] for row in target))
        assert r["credentials"] == a and r["up"] == 50+2*a
        path = r["down"]-38-193*a
        assert path >= 0 and path % 32 == 0
    rows = []
    for e in (1, 2, 3, None):
        group = [r for r in cache if e is None or e == r["epoch"]]
        ns = MED([[r["g"], r["v"], r["g"]+r["v"]] for r in group])
        t = [(Decimal(str(v))/10**6).quantize(Decimal("0.001"), rounding=ROUND_HALF_UP) for v in ns]
        sizes = MED([[r["up"], r["down"], r["up"]+r["down"]] for r in group])
        counts = np.sum([r["after"] for r in group], axis=0)
        print("view", e, "grades", counts, "bytes", sizes, "ms", t)
        rows.append([e or "全部", len(group), *[f"{b:g}" for b in sizes], *[f"{w:.3f}" for w in t]])
    save("policy", rows)


def style():
    names = {f.name for f in font_manager.fontManager.ttflist}
    chinese = next((n for n in ("Microsoft YaHei", "Noto Sans CJK SC", "SimHei", "PingFang SC")
                    if n in names), None)
    if not chinese:
        raise RuntimeError("Install Microsoft YaHei or Noto Sans CJK SC.")
    mpl.rcParams.update({"font.family": chinese, "font.size": 9.5, "axes.unicode_minus": False,
                         "axes.spines.top": False, "axes.spines.right": False, "axes.linewidth": .65,
                         "axes.edgecolor": "#536373", "xtick.labelsize": 9, "ytick.labelsize": 9,
                         "pdf.fonttype": 42, "legend.frameon": False})


def line(ax, x, data, name, kind=0):
    lo, y, hi = np.array([np.percentile(v, [25, 50, 75]) for v in data]).T
    color, marker, ls = [("#175387", "o", "-"), ("#ad5b20", "s", "--"), ("#14736c", "^", "-.")][kind]
    ax.errorbar(x, y, yerr=[y-lo, hi-y], lw=1.45, linestyle=ls, color=color, marker=marker,
                label=name, markersize=4.4, capsize=2.3, elinewidth=.95, markerfacecolor="white")


def axes(ax, x, xlabel, ylabel):
    ax.set_xlabel(xlabel, labelpad=3)
    ax.set_ylabel(ylabel, labelpad=4)
    ax.set_xticks(x)
    ax.set_xlim(x[0]-.09*(x[-1]-x[0]), x[-1]+.11*(x[-1]-x[0]))
    ax.set_ylim(bottom=0, top=ax.get_ylim()[1]*1.09)
    ax.grid(axis="y", lw=.6, color="#dce2e7")
    ax.set_axisbelow(True)
    ax.tick_params(length=3, pad=3)


def finish(fig, name):
    fig.savefig(FIG / (name+".pdf"), metadata={"CreationDate": None, "ModDate": None},
                bbox_inches="tight", pad_inches=.05)
    plt.close(fig)


def plots():
    style()
    values, ms, delta = core()
    fig, panels = plt.subplots(2, 2, figsize=(6.25, 4.65))
    for row, (x, xlabel) in enumerate([([4096, 8192, N], "有效块数 N"), ([64, 128, 256, S], "抽查块数 s")]):
        for ax, j, label in zip(panels[row], [2, 3], ["两端合计 (ms)", "证明下行 (KiB)"]):
            for i, name in [(1, "本章方案"), (0, "仅当前签头")]:
                line(ax, x, [values[(N, k) if row else (k, S)][i][:, j] for k in x], name, 1-i)
            axes(ax, x, xlabel, label)
    fig.subplots_adjust(hspace=.50, wspace=.38, top=.898, bottom=.11, left=.105, right=.98)
    fig.legend(*panels[0, 0].get_legend_handles_labels(), loc="upper center", ncol=2, borderaxespad=0)
    finish(fig, "scale")
    fig, panels = plt.subplots(1, 2, figsize=(6.25, 2.2))
    fig.subplots_adjust(wspace=.37, left=.10, right=.98, bottom=.235, top=.97)
    for ax, j, label in zip(panels, [2, 3], ["两端合计增量 (ms)", "证明下行增量 (KiB)"]):
        x = np.arange(len(ms))
        line(ax, x, [v[:, j] for v in delta], label)
        axes(ax, x, "命中原批数 m", label)
        ax.set_xticks(x, [str(m) for m in ms])
    finish(fig, "batches")
    x, curves = updates()
    # Separate nearly coincident insertion and modification curves without
    # displacing observations. Keep their axis limits identical.
    fig, panels = plt.subplots(1, 3, figsize=(6.25, 2.38))
    fig.subplots_adjust(wspace=.42, left=.12, right=.985, bottom=.22, top=.815)
    for i, (name, v) in enumerate(zip(["插入", "修改", "删除"], curves)):
        ax = panels[i]
        line(ax, x, v, name, i)
        axes(ax, x, "操作次数", "累计时间 (ms)" if i == 0 else "")
        ax.set_xticks(x[::2])
        ax.legend(loc="lower center", bbox_to_anchor=(.5, 1.0), borderaxespad=0)
    same = max(ax.get_ylim()[1] for ax in panels[:2])
    for ax in panels[:2]:
        ax.set_ylim(0, same)
    finish(fig, "updates")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Assertions must be enabled for the checks.")
    lifecycle()
    cached()
    plots()
