"""Offline checks, paired differences, functional table and theoretical curve."""
from collections import Counter
from statistics import median
from pathlib import Path
from math import comb
import json
import sys

HERE = Path(__file__).resolve().parent
PAPER = HERE.parent
RAW = HERE / "raw"
sys.path.insert(0, str(PAPER / "bench20"))


def read(path):
    return [json.loads(s) for s in path.read_text("utf8").splitlines()]


def digest(rows):
    for row in rows:
        for key in ("first", "final"):
            lines = row[key]
            assert len(lines) == row["s"] and row[key+"_counts"] == Counter(
                x[8] or x[2] for x in lines)
        assert all(x == y for x, y in zip(row["first"], row["final"]) if x[2] == "OK")
        assert row["accepted"] == (row["cy"] == "PASS" and row["first_counts"] == {"PASS":row["s"]})
    return {x["case"]:x for x in rows}


def functional():
    sessions = read(RAW / "sessions.jsonl")
    guards, = read(RAW / "guards.jsonl")
    matrix = ["normal", "wrong-y", "changed-block", "missing-block", "directory", "other-session",
              "late-frame", "bad-unit", "missing-batch", "successor", "in-flight", "correction",
              "replace", "insert", "delete"]
    names = ["正常上传", "更改应答向量", "改动被抽中块", "被抽中块不可用", "目录证明不符", "复用旧会话证明",
             "历史单元超时", "历史单元无效", "缺少一批原件", "接任审计员抽查", "在途更正，仍用旧视图",
             "更正后重新委托", "修改并重新封批", "插入新块", "删除旧块"]
    a, b = (digest([x for x in sessions if x["mode"] == key]) for key in ("tree", "pp"))
    assert len(sessions) == 30 and set(a) == set(b) == set(matrix)
    assert len(guards["tree"]) == 15 and guards["tree"] == guards["pp"]
    controls = read(RAW / "controls.jsonl")
    assert len(controls) == 6
    for row in controls:
        ref = (a if row["mode"] == "tree" else b)[row["case"]]
        assert row["J"][:128] == ref["J"][:128] and row["req"][96:] == ref["req"][96:]
        assert row["cy"] == "PASS" and row["accepted"] == 1
        assert [x[:8] for x in row["final"]] == [x[:8] for x in ref["final"]]
        assert all(x[8] == "PASS" for x in row["final"])
    output = []
    for key, name in zip(matrix, names, strict=True):
        row = a[key]
        assert all(row[k] == b[key][k] for k in ("s", "first", "final", "cy", "accepted"))
        cy = {"PASS":"通过", "REJECT":"拒绝", "INCOMPLETE":"未完成"}[row["cy"]]
        ok = [sum(x[2]=="OK" for x in row[k]) for k in ("first", "final")]
        c = row["final_counts"]
        output.append(" & ".join(map(str, [name, row["t"], row["s"], cy, *ok,
            *(c.get(k, 0) for k in ("PASS","HOLD","DENY")), row["accepted"]])) + r" \\")
    (PAPER/"tables"/"life-results.tex").write_bytes(("\n".join(output)+"\n").encode())
    print("Both backends agree on 15 sessions, 3 update controls and 15 checks. Sample report B", a["normal"]["report_B"])


def paired():
    observations = read(PAPER/"bench20"/"raw"/"scale.jsonl")
    index = {(x["route"],x["seed"]):x for x in observations if x["N"] == 16384 and x["s"] == 452}
    stored = {x["mode"]:x["history_B"] for x in read(RAW/"storage.jsonl")}
    output = ["route,n,delta_gen_ms,delta_ver_ms,delta_total_ms,delta_down_B,history_B"]
    for key in ("tree", "joint"):
        pairs = [(index[k,i],index["head",i]) for k,i in index if k == key]
        assert len(pairs) == 30 and all(a["ranks_hash"]==b["ranks_hash"] for a,b in pairs)
        values = [median(fn(a)-fn(b) for a,b in pairs) for fn in (
            lambda r:r["gen_ns"],lambda r:r["ver_ns"],lambda r:r["gen_ns"]+r["ver_ns"],lambda r:r["down"])]
        output.append(",".join(map(str,[key,len(pairs),*[v/1e6 for v in values[:3]],
                                      values[-1],stored["pp" if key=="joint" else key]])))
    (HERE/"increments.csv").write_bytes(("\n".join(output)+"\n").encode())
    print(*output, sep="\n")


def theoretical():
    from charts import plt, BLUE, TEAL, AMBER
    fig, ax = plt.subplots(figsize=(5.25, 2.12))
    n = 16384
    xs = sorted(set([1, 452]+list(range(8, 513, 8))))
    for m, color, style, marker in [(16,BLUE,"-","o"),(82,TEAL,"--","s"),(164,AMBER,"-.","^")]:
        ys = [100*(1-comb(n-m,s)/comb(n,s)) for s in xs]
        ax.plot(xs, ys, style, marker=marker, color=color, markevery=8, ms=3.8, lw=1.5,
                label=f"$m={m}$ ({100*m/n:.2f}%)")
        print("Theoretical",m,452,ys[xs.index(452)])
    ax.set(xlim=(0,518), ylim=(0,104), xlabel="抽查块数 s", ylabel="命中概率（%）",
           xticks=[1,64,128,192,256,320,384,452,512], yticks=range(0,101,20))
    ax.grid(axis="y", color="#d3dce6", lw=.5)
    ax.set_axisbelow(True)
    fig.legend(loc="upper center", ncol=3, fontsize=8.7, columnspacing=1.35)
    fig.subplots_adjust(left=.133,bottom=.23,right=.962,top=.79)
    fig.savefig(PAPER/"figures"/"detection.pdf",metadata={"CreationDate":None,"ModDate":None})
    plt.close(fig)


if __name__ == "__main__":
    functional()
    paired()
    theoretical()
