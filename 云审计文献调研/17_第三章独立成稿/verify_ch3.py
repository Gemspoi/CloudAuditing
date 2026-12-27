"""Chapter 3: reproduce support counts, archived medians and the two-row case.
Run python -B verify_ch3.py for the tables (standard library only).
Add --example for the signed fixture (cryptography and pyblst).
No new timing, network calls or output files.
"""
from itertools import groupby
import json
from pathlib import Path
from random import Random
from secrets import token_bytes
from statistics import median
from struct import pack
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
if not __debug__:
    raise SystemExit("Run without -O")


def support(slots, width=256):
    edges = [(max(js), width - 1 - min(js)) for js in slots]
    return (len(edges), sum(a+d for a,d in edges),
            max(a for a,_ in edges) + max(d for _,d in edges))


def counts(m=None, n=16384, s=452):
    assert n % 256 == 0
    trials = []
    for seed in range(30):
        rng = Random(seed)
        if m:
            ids = rng.sample(range(n//256), m)
            base, extra = divmod(s, m)
            slots = [rng.sample(range(256), base + (i < extra)) for i,_ in enumerate(ids)]
        else:
            ranks = sorted(rng.sample(range(n), s))
            slots = [[k % 256 for k in ks] for _,ks in groupby(ranks, lambda k:k//256)]
        assert sum(map(len,slots)) == s
        trials.append(support(slots))
    print(n, s, m or "uniform", "batch count, sum of supports, union (min/median/max)",
          [(min(col),median(col),max(col)) for col in zip(*trials)])


def archived():
    folder = next(ROOT.glob("15_*"))
    env,*cases = map(json.loads,(folder/"measure15.jsonl").read_text("utf8").splitlines())
    assert len(cases) == 4 and {c["case"] for c in cases} == {"old","long","mixed","single"}
    for case in cases:
        d,b,j,m = case["rows"]
        assert [r["method"] for r in case["rows"]] == ["direct","batch","joint","merkle"]
        assert case["same_pi_and_wire"] and case["all_pass_same_y"]
        for key in ("pi","wire_sha","sizes_B","reserved_B"):
            assert d[key] == b[key] == j[key]
        assert len({row["y_sha"] for row in case["rows"]}) == 1
        pairs = sum((int(n)-1)*count for n,count in case["sample_by_width"].items())
        print(case["case"], "T, per-batch and combined supports:",pairs,b["terms"],j["terms"])
        for row in case["rows"]:
            assert len(row["trials_ms"]) == 3
            parts = row["sizes_B"]
            assert sum(parts[:3])+442+4256 == parts[-1]
            med = [round(median(col),2) for col in zip(*row["trials_ms"])]
            print(case["case"],row["method"],med,row["sizes_B"],row["terms"])
        saving = m["sizes_B"][-1] - j["sizes_B"][-1]
        assert saving == m["sizes_B"][2]-500-16*case["batches"]
        print("saved B with/without installed parameters",saving,saving-24752)
        def serial(row):
            return median(g+v for _,g,v in row["trials_ms"])
        extra = serial(j) - serial(m)
        assert extra > 0
        print("extra computation (ms), modeled break-even (Mbit/s):",round(extra,4),
              round(.008*saving/extra,4) if saving > 0 else "none")
    report = json.loads((folder/"verdict15.json").read_text("utf8"))
    assert report["mixed"] == dict(PASS=328,HOLD=86,DENY=38)
    print(report)


def example():
    sys.path.insert(0,str(next(ROOT.glob("15_*"))))
    import compare15 as c
    import verdict15 as v
    import admission as a
    from content import commit, block
    from evidence import S, GRANTS, merkle, pin

    def leaf(i, rev, batch):
        return c.rt.leaf(i,rev,batch,commit(block(i,rev)))

    # Live order after C is deleted, A is revised twice, D is inserted.
    # The two challenged entries (D and B) are both revision zero, as required
    # by the archived content source. No old signing keys are used.
    history = {0:[leaf(0,0,0),leaf(1,0,0)],1:[leaf(2,0,1)],2:[leaf(0,1,2)],
               3:[leaf(0,2,3)],4:[leaf(3,0,4)]}
    rows = history[0] + history[1]
    rows.pop(2)
    rows[0] = history[2][0]
    rows[0] = history[3][0]
    rows.insert(1,history[4][0])
    assert rows == [history[3][0],history[4][0],history[0][1]]
    ledger = a.Ledger()
    # Same encoding as Ledger.seal, with the example's clock and only one signing pass.
    key = ledger.signers[1] = a.Issuer(a.identity(1),1,ledger.owner.authority)
    ledger.status[1] = key.ticket + pack(">QQQQ",2,20,20,20)
    for b,(lo,hi) in enumerate([(3,4),(4,5),(5,6),(7,8),(9,10)]):
        vector = ledger.archive[b] = [a.value(item,b"A") for item in history[b]]
        head = (pack(">HHQQ",b,1,lo,hi) + token_bytes(32)
                + a.rt.u(len(vector)) + a.commit(vector).compress())
        msg = a.auth_message(ledger.master,b,head,ledger.status[1])
        first = key.user.sign(b"first"+msg)
        ledger.records[b] = head+first+key.extra.sign(b"second"+msg+first)
    tr = SimpleNamespace(log=ledger,history=history,model=rows,slots={0:0,3:0,1:1},
                         old=c.make(rows),ops=[None]*4,
                         merkle={b:c.make(batch) for b,batch in history.items()})
    ledger.publish(tr.old.root,0,4)
    w = c.merkle_fixture(tr)
    tr.world = w
    fixed = (ledger.head,ledger.log[-1][0],w.head,w.log[-1][0])
    ranks,alpha = [1,2],[3,5]
    packages,trees = [],[]
    for changed in (False,True):
        if changed:
            ledger.status = {1: ledger.status[1][:-16] + pack(">QQ",10,12)}
            ledger.auth = merkle(S,GRANTS,ledger.status)
            ledger.seq += 1
            ledger.trusted = pin(ledger.message,ledger.seq,ledger.log[-1][0],ledger.auth[-1][0])
            w.status, w.seq = ledger.status, ledger.seq
            w.checkpoint()
        assert fixed == (ledger.head,ledger.log[-1][0],w.head,w.log[-1][0])
        packet = c.old.assemble(tr,None,ranks,alpha)[0]
        tree = c.merkle_generate(tr,ranks,alpha)[0]
        result,items = v.decide(tr,ranks,alpha,packet)
        mt = c.merkle_verify(w.master,w.trusted,ranks,alpha,tree)
        assert items == {1:mt[4],2:mt[0]} == v.expected(tr,ranks)
        assert packet[-4256:] == tree[-4256:]
        assert result == ("NOT_ALL_PASS" if changed else "PASS")
        assert items == {1:"HOLD" if changed else "PASS",2:"PASS"}
        print(result,items, "Merkle agrees")
        packages.append(packet)
        trees.append(tree)
    assert packages[0][-4304:] == packages[1][-4304:]
    # Only the view and qualification prefix change. The Merkle opening and y are stable.
    def merkle_tail(wire):
        directory = int.from_bytes(wire[434:438],"big")
        proof = int.from_bytes(wire[438:442],"big")
        return wire[442+directory+proof:]
    assert merkle_tail(trees[0]) == merkle_tail(trees[1])
    def decide(wire,weights=alpha):
        return v.decide(tr,ranks,weights,wire)
    assert decide(packages[0]) == ("REJECT",{})
    assert decide(packet,alpha[::-1]) == ("CONTENT_REJECT",items)
    corrupt_y = packet[:-1]+bytes([packet[-1]^1])
    assert decide(corrupt_y) == ("CONTENT_REJECT",items)
    bad_pi = packet[:-4304]+bytes([packet[-4304]^1])+packet[-4303:]
    assert decide(bad_pi) == ("REJECT",{})
    single = c.old.assemble(tr,None,[2],[5])[0]
    status,part,_ = v.read_evidence(ledger.master,ledger.trusted,[2],single)
    assert (status,part) == ("OK",{2:"PASS"})
    print("Old view, swapped weights, changed response, rejected opening, isolated row: OK")


if __name__ == "__main__":
    archived()
    for m in (2,4,8,16,32,64):
        counts(m)
    for n,s in [(4096,452),(8192,452),(16384,64),(16384,128),(16384,256),(16384,452)]:
        counts(n=n,s=s)
    if "--example" in sys.argv:
        example()
