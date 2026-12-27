"""Read round 15 once. Check counts and illustrative plaintext sets, without timing or I/O writes."""
from collections import Counter, defaultdict, namedtuple
from hashlib import sha256
from itertools import combinations_with_replacement, product
import json
from pathlib import Path
from random import Random
from statistics import median
from struct import pack

if not __debug__:
    raise SystemExit("Run without -O")
BASE = Path(__file__).resolve().parents[1] / "15_独立贡献核验"
ORDER = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
# One file. Content is opaque in these metadata checks, uniquely named by (id, rev).
Row = namedtuple("Row", "id rev b j g L U")
WIDTHS = {"old": [256]*64 + [1]*512, "long": [256]*3,
          "mixed": [256,128,64,32,16] + [1]*16 + [256], "single": [1]*768}


def snapshot(case):
    items = [(b,j) for b,n in enumerate(WIDTHS[case]) for j in range(n)]
    if case == "old":
        items[:16384] = [(i % 64, i // 64) for i in range(16384)]
    rows = [Row(i,0,b,j,4*(b % 64),100+4*b,102+4*b) for i,(b,j) in enumerate(items)]
    if case != "old":
        return rows
    live, rng = rows[:16384], Random(41172)
    for row in rows[16384:]:
        live.pop(rng.randrange(16384))
        live.insert(rng.randrange(16384),row)
    return live


def counts(nums):
    return {str(k):v for k,v in Counter(nums).items()}


def check_case(c):
    name = c["case"]
    v, widths = snapshot(name), WIDTHS[name]
    ranks = sorted(Random(90210).sample(range(len(v)),452))
    rng = Random(2449)
    buf = b"".join(pack(">II",k,v[k].id)+rng.randrange(1,ORDER).to_bytes(32,"big") for k in ranks)
    assert sha256(buf).hexdigest() == c["sample_digest"]
    sample = [v[k] for k in ranks]
    hit = defaultdict(list)
    for x in sample:
        hit[x.b].append(x.j)
    assert counts(widths) == c["widths"] and counts(widths[b] for b in hit) == c["hit_widths"]
    assert counts(widths[x.b] for x in sample) == c["sample_by_width"]
    assert (len(v),len(sample),len(hit),len({x.g for x in sample})) == (
        c["N"],c["s"],c["batches"],c["credentials"])
    union, ranges = set(), []
    for b,slots in hit.items():
        n = widths[b]
        assert len(set(slots)) == len(slots)
        offsets = {k-j for j in slots for k in range(n) if k != j}
        left, right = max(slots), n-1-min(slots)
        assert offsets == set(range(-left,right+1)) - {0}
        union.update(offsets)
        if n > 1:
            ranges.append((left,right))
    local = sum(a+b for a,b in ranges)
    left, right = [max(col) for col in zip(*(ranges or [(0,0)]))]
    pairs = sum(widths[x.b]-1 for x in sample)
    d,b,j,m = c["rows"]
    assert [x["method"] for x in c["rows"]] == ["direct","batch","joint","merkle"]
    assert c["same_pi_and_wire"] and c["all_pass_same_y"]
    for field in ("pi","wire_sha","reserved_B","sizes_B"):
        assert d[field] == b[field] == j[field]
    assert len({x["y_sha"] for x in c["rows"]}) == 1
    assert d["terms"] == b["terms"] == local and b["calls"] == len(ranges)
    assert j["terms"] == len(union) == left+right and j["calls"] == int(bool(union))
    print(name, "non-singleton batches/slots, pairs, local, left/right, global:",
          len(ranges),sum(widths[x.b]>1 for x in sample),pairs,local,left,right,len(union))
    for row in c["rows"]:
        assert len(row["trials_ms"]) == 3
        a,h,p,total = row["sizes_B"]
        assert a+h+p+442+4256 == total
        print(row["method"],*(f"{median(col):.2f}" for col in zip(*row["trials_ms"])),total)
    def serial(r):
        return median(g+t for _,g,t in r["trials_ms"])
    saving = m["sizes_B"][-1]-j["sizes_B"][-1]
    cost = serial(j)-serial(m)
    assert saving == m["sizes_B"][2]-500-16*len(hit) and cost > 0
    print("saved B, extra ms, break-even Mbit/s:",saving,round(cost,4),
          round(.008*saving/cost,4) if saving>0 else "none")
    return v,sample


def grade(x, l, cut):
    z,u = cut
    assert x.L <= x.U and l <= z <= u
    if x.U < l or x.L >= u:
        return "DENY"
    return "PASS" if l <= x.L and x.U < z else "HOLD"


def compare(v, old, new, l):
    # Set identities only. List comprehensions stand in for exact authenticated ranges.
    assert old.keys() == new.keys() and len(v) == len({x.id for x in v})
    assert len(v) == len({(x.b,x.j) for x in v})
    changed = {g for g in old if old[g] != new[g]}
    labels = {x:(grade(x,l,old[x.g]),grade(x,l,new[x.g])) for x in v}
    delta = {x for x,(a,b) in labels.items() if a != b}
    todo = {x for x,(_,b) in labels.items() if b != "PASS"}
    buckets = {g:{x for x in v if x.g == g} for g in new}
    assert delta == {x for g in changed for x in buckets[g] if len(set(labels[x]))>1}
    assert todo == {x for g in new for x in buckets[g] if labels[x][1] != "PASS"}
    def between(y,g,i):
        a,b = sorted((old[g][i],new[g][i]))
        return a <= y < b
    zu = {x for x in v if x.g in changed and x.L >= l and between(x.U,x.g,0)}
    ul = {x for x in v if x.g in changed and between(x.L,x.g,1)}
    assert delta == zu | ul
    assert todo == {x for x in v if x.L < l} | {x for x in v if x.L >= l and x.U >= new[x.g][0]}
    return delta,todo,Counter(b for a,b in labels.values()),len(zu & ul)


def cases():
    env,*all_cases = map(json.loads,(BASE/"measure15.jsonl").read_text("utf8").splitlines())
    seen = {c["case"]:check_case(c) for c in all_cases}
    assert len(all_cases)==4 and seen.keys()==WIDTHS.keys()
    v,sample = seen["mixed"]
    old = {x.g:(5000,5000) for x in v}
    new = {x.g:((5000,x.L+1,x.L)[x.b%3],)*2 for x in v}
    raw = json.loads((BASE/"verdict15.json").read_text("utf8"))
    assert len(old)==22 and raw["clean"]==len(sample)
    for rows,n in [(sample,124),(v,219)]:
        delta,todo,dist,_ = compare(rows,old,new,50)
        assert delta == todo and len(todo)==n
        if rows is sample:
            assert dist==raw["mixed"]
        print("mixed",len(rows),dist,"todo",n)
    assert len(delta-set(sample))==95


def edits():
    a,b,c = Row("A",0,0,0,1,3,4),Row("B",0,0,1,1,3,4),Row("C",0,1,0,2,4,5)
    a1,a2,d = Row("A",1,2,0,1,5,6),Row("A",2,3,0,1,7,8),Row("D",0,4,0,1,9,10)
    e,f = Row("E",0,5,0,2,11,12),Row("F",0,6,0,2,13,14)
    v = [a,b,c]
    def policy(z=20,u=20):
        return {1:(z,u),2:(12,13),3:(20,20)}
    ok,hold,deny = policy(),policy(10,12),policy(9,9)
    for t,(i,remove,add) in enumerate([(2,c,None),(0,a,a1),(0,a1,a2),(1,None,d),
                                        (3,None,e),(4,None,f)],1):
        if remove:
            removed = v.pop(i)
            assert removed == remove
        if add:
            v.insert(i,add)
        print("t",t,[x.id+str(x.rev) for x in v])
        for p,q in product([ok,hold,deny,policy(6,12)],repeat=2):
            compare(v,p,q,2)
        if t==4:
            assert v==[a2,d,b]
            assert compare(v,ok,{**ok,3:(3,4)},2)[:2] == (set(),set())
            assert compare(v,ok,hold,2)[:2] == ({d},{d})
            assert compare([v[0],v[2]],ok,hold,2)[:2] == (set(),set())
            assert compare(v,hold,deny,2)[:2] == ({d},{d})
            assert compare(v,deny,ok,2)[:2] == ({d},set())
            assert compare(v,ok,deny,2)[3] == 1
            assert compare(v,ok,policy(6,12),2)[0] == {a2,d}
            assert grade(a1,2,(6,12))=="HOLD" and a1 not in v
            assert grade(a1,2,(7,7))=="PASS" and grade(a2,2,(7,7))=="DENY"
    assert compare(v,hold,deny,2)[:2] == ({d},{d,e,f})
    assert compare(v,hold,hold,2)[:2] == (set(),{d,e,f})
    assert compare(v,deny,ok,2)[:2] == ({d},{e,f})
    for x in v:
        print(*x[:5],grade(x,2,hold[x.g]),grade(x,2,deny[x.g]))


if __name__ == "__main__":
    cases()
    edits()
    cuts = list(combinations_with_replacement(range(2,9),2))
    windows = [Row(i,0,i,0,1,L,U) for i,(L,U) in enumerate(combinations_with_replacement(range(11),2))]
    for p,q in product(cuts,repeat=2):
        compare(windows,{1:p},{1:q},2)
    print("OK: 16 existing rows, 6 edits,",len(windows)*len(cuts)**2,"window/policy pairs")
