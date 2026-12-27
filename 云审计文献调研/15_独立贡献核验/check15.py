"""Read-only bookkeeping and report checks. No external packages or measurements."""
import ast
import csv
import json
import re
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
if not __debug__:
    raise SystemExit("Run without -O")


def read(name):
    return (HERE/name).read_text(encoding="utf-8")


for script in HERE.glob("*.py"):
    ast.parse(read(script.name))
for doc in HERE.glob("*.md"):
    raw = read(doc.name)
    assert raw.count("~~~") % 2 == 0 and "\ufffd" not in raw
    assert not re.search(r"[ \t]+$",raw,re.M)
    for link in re.findall(r"\]\(([^)]+)\)",raw):
        if "://" not in link:
            assert (HERE/link.split("#")[0]).exists(), link
    n = 0
    for line in raw.splitlines():
        if line.startswith("|"):
            n = n or line.count("|")
            assert line.count("|") == n and line.endswith("|"), line
        else:
            n = 0

trace = json.loads(read("mapping15.json"))
root = trace["root"]
assert len(root["bytes_per_pair"]) == root["equal_records"] == trace["versions"] == 193
assert sum(root["bytes_per_pair"]) == root["immediate"] == root["delayed"] == 86506
assert root["delayed_before_drain"] == sum(root["bytes_per_pair"][:-64]) == 46077
assert root["drain"] == sum(root["bytes_per_pair"][-64:]) == 40429
for layout in trace["full"]:
    assert [sum(b["terms"].values()) for b in layout["bills"]] == [317,384]
    assert all(t-a==tail<=127 and a<=u<=c<=t for t,a,c,u,tail,_,_ in layout["trace"])

grades = json.loads(read("verdict15.json"))
assert grades["mixed"] == {"PASS":328,"HOLD":86,"DENY":38}
assert grades["clean"] == grades["retained_after_y_error"] == sum(grades["mixed"].values()) == 452
assert grades["windows"]==28*66 and grades["recovered_items"]==113 and grades["pp_merkle_equal"]
assert grades["independent_subsets"]==["OK","REJECT","MISSING","TIMEOUT"]

meta,*cases = map(json.loads,read("measure15.jsonl").splitlines())
labels = dict(old="原样本",long="长批",mixed="混合",single="单项",
              direct="直接",batch="按批 MSM",joint="跨批同基",merkle="双 Merkle")
assert {s["case"] for s in cases} == {"old","long","mixed","single"}
assert len({s["sample_digest"] for s in cases if s["N"]==768})==1
report = read("02_第三章强对照与判定语义.md")
for data in cases:
    a,b,c,m = data["rows"]
    assert data["same_pi_and_wire"] and data["all_pass_same_y"]
    assert a["pi"]==b["pi"]==c["pi"] and len(bytes.fromhex(a["pi"]))==48
    assert a["wire_sha"]==b["wire_sha"]==c["wire_sha"]
    assert a["y_sha"]==b["y_sha"]==c["y_sha"]==m["y_sha"]
    assert a["terms"] == b["terms"] and c["terms"] <= 510
    assert sum(data["sample_by_width"].values())==data["s"]==452
    assert sum(data["hit_widths"].values())==data["batches"]
    assert a["sizes_B"][1]-m["sizes_B"][1]==16*data["batches"]
    if data["case"] == "old":
        assert data["sample_by_width"] == {"256":441,"1":11}
        path = next(HERE.parent.glob("12_*/联合报文.csv"))
        with path.open(encoding="utf-8-sig") as f:
            old = next(r for r in csv.DictReader(f) if [r[k] for k in
                       ("pattern","pairs","batch","s","lanes")]==["uniform","512","1","452","0"])
        assert (int(old["old_B"]),int(old["total_B"]))==(m["sizes_B"][-1],a["sizes_B"][-1])
    for row in data["rows"]:
        d,h,p,total = row["sizes_B"]
        assert d+h+p+442+4256==total
        assert len(row["trials_ms"])==3 and row["proc_before_B"]<=row["proc_peak_B"]
        values = [f"{median(col):.2f}" for col in zip(*row["trials_ms"])]
        peak = f"{row['proc_peak_B']/2**20:.2f}"
        mem = f"{row['gen_alloc_peak_B']/1024:.1f} / {row['verify_alloc_peak_B']/1024:.1f}"
        fields = [labels[data["case"]],labels[row["method"]],*values,f"{total:,}",peak,mem]
        assert "| "+" | ".join(fields)+" |" in report, fields
print("OK: 3 layouts, 193 root witnesses, 1848 windows, 4 snapshots, 16 measurement rows")
