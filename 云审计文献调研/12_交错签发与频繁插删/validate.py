"""Offline consistency checks for all published round-12 tables, standard library only."""
import csv
from collections import defaultdict
from pathlib import Path
from statistics import mean

if not __debug__:
    raise RuntimeError("run without -O")
HERE = Path(__file__).resolve().parent
counts = {}


def read(name,count,key):
    path = HERE/(name+".csv")
    with path.open(encoding="utf-8-sig",newline="") as f:
        data = list(csv.DictReader(f))
    assert len(data)==count and len({tuple(r[k] for k in key.split()) for r in data})==count,name
    assert all(None not in r and None not in r.values() for r in data)
    counts[name] = count
    return data


def integer(r,names):
    return [int(r[x]) for x in names.split()]


def audit(r):
    s = int(r.get("s",452))
    b,q,p = integer(r,"hit keys pages")
    assert 1<=q<=b<=s and 0<=p<=s
    assert 236*b+160*q==int(r["records_B"])
    assert sum(integer(r,"log_path_B status_path_B records_B"))==int(r["extra_B"])
    assert integer(r,"archive_B body_B")==[s+48,4256]
    assert 442+sum(integer(r,"dir_B extra_B archive_B body_B"))==int(r["total_B"])
    assert 0<int(r["ops"])<=510


joint = read("联合报文",24,"pattern pairs batch s lanes")
ref = {}
for r in joint:
    audit(r)
    assert 442+sum(integer(r,"old_dir_B old_prefix_B old_archive_B body_B"))==int(r["old_B"])
    m,s,p,b = integer(r,"lanes s pairs batch")
    if not m:
        assert r["old_dir_B"]==r["dir_B"]
    assert int(r["extra_B"])-int(r["old_prefix_B"])==16*int(r["hit"])
    if p==512 and b==256:
        ref[m,s] = r
for s in (32,452):
    for m,width in ((1,0),(16,10),(256,32),(257,1),(258,33)):
        row = ref[m,s]
        assert int(row["total_B"])==int(ref[1,s]["total_B"])+width*int(row["pages"])
assert integer(ref[258,452],"old_B total_B")==[186468,66100]
assert int(ref[0,452]["total_B"])==123708

issuer = read("交错凭据",12,"layout s")
for r in issuer:
    audit(r)
    assert int(r["users"])<=int(r["keys"])
    ctrl = next(z for z in joint if z["pairs"]=="8192" and z["s"]==r["s"] and z["lanes"]=="258")
    for k in ("hit","pages","dir_B","log_path_B","archive_B","body_B"):
        assert r[k]==ctrl[k]

adaptive = read("重建报文",12,"pattern lanes")
for r in adaptive:
    audit(r)
    if r["lanes"]=="259":
        ctrl = next(z for z in adaptive if z["pattern"]==r["pattern"] and z["lanes"]=="258")
        assert int(r["total_B"])-int(ctrl["total_B"])==int(r["pages"])-32*int(r["dense"])

long = read("编辑轨迹",180,"pattern seed pairs lanes")
hybrid = read("重建选页",63,"pattern seed pairs lanes")
for r in long+hybrid:
    assert int(r["terms"])==2*int(r["pairs"])*float(r["mean_terms"])
    assert int(r["pages"])==86+int(r["splits"])-int(r["merges"])
    a,b,c = integer(r,"p95_terms p99_terms max_terms")
    assert 0<a<=b<=c<=319
for r in read("更新计时",20,"workload lanes"):
    baseline = next(y for y in long if y["pattern"]==r["workload"] and y["seed"]=="41172"
                    and y["lanes"]==r["lanes"] and y["pairs"]=="512")
    assert all(baseline[k]==r[k] for k in ("terms","p95_terms","p99_terms","max_terms"))
    assert int(r["ops"])==1024 and 0<float(r["p95_ms"])<=float(r["p99_ms"])<=float(r["max_ms"])

base = {(z["pattern"],z["seed"],z["lanes"]):z["terms"] for z in long+hybrid if z["pairs"]=="8192"}
seen = {}
for r in read("合并发布",405,"pattern seed lanes interval"):
    group = (r["pattern"],r["seed"],r["lanes"])
    k,c,n = integer(r,"interval terms snapshots")
    assert k in (1,16,32,64,128,256,512,1024,2048)
    assert int(r["pairs"])==8192 and float(r["mean_terms"])==c/16384
    if k==1:
        assert c==int(base[group]) and n==16384
    else:
        assert n==8192//k and 0<int(r["cheaper_terms"])<=c and int(r["new_pages"])>=0
    seen[group,k]=c
for group,k in seen:
    if k>=32:
        assert seen[group,k]<=seen[group,k//2]

sched = defaultdict(dict)
for r in read("配对调度",52,"case seed method"):
    sched[r["case"],r["seed"]][r["method"]] = r
    assert sum(integer(r,"rows columns"))+2==int(r["loops"])
    assert sum(integer(r,"g1 g2"))==(904 if r["case"].endswith("m258") else 452)
for row in sched.values():
    def cost(x):
        return int(x["loops"])*int(x["pair_ns"])+int(x["g2"])*int(x["diff_ns"])
    assert cost(row["cost"])==min(map(cost,row.values()))
    assert int(row["cover"]["loops"])==min(int(z["loops"]) for z in row.values())
for r in read("临时内存",22,"mode s method"):
    s,m = integer(r,"s mode")
    assert int(r["python_peak_B"])>0
    assert r["wire_B"]==(ref[0,s]["old_B"] if m<0 else ref[m,s]["total_B"])

series = defaultdict(list)
cold = {}
for r in read("复核轨迹",2304,"s round budget kind policy reset"):
    k = r["kind"]
    s,t,m,z,q,b,h,f = integer(r,"s round budget reset gids hits reused memos")
    size,total,wire,common,full = integer(r,"local_B total_B wire_B common_B cold_B")
    assert size<=m and total==wire+common and f<=h<=b
    assert 236*b+160*q+sum(integer(r,"log_B status_B"))==full
    assert int(r["batches"])==64+8*(t-1)
    entry = (full,common,b,r["case0"])
    assert cold.setdefault((s,t),entry)==entry
    assert r["case0"]==("PASS" if t<9 else "HOLD" if t<17 else "DENY") or (
        s==32 and r["case0"]=="ABSENT")
    if k=="status":
        assert size%226==0 and h<=q and wire==full+(q+7)//8-224*h
    elif k=="delta":
        assert wire<=full+1
    else:
        if t in (1,z):
            assert h==0 and wire==full
        assert size>=32
        if k!="mix":
            assert (size-32)%{"raw":238,"memo":142,"hash":34}[k]==0
        saved = h*236 if k=="raw" else h*96+f*140
        assert wire==full-saved
    series[s,m,k,r["policy"],z].append(total)
assert len(cold)==48 and len(series)==96 and all(len(v)==24 for v in series.values())
assert sum(series[452,16384,"mix","expected",0])==1341961
assert sum(series[452,16384,"raw","first",0])==1421345
assert sum(series[452,16384,"memo","first",0])==1355737
assert sum(v[0]+v[1] for (s,t),v in cold.items() if s==452)==1774165
print("OK",len(counts),"tables,",sum(counts.values()),"rows")
for m in (257,258,259):
    a = [float(x["mean_terms"]) for x in hybrid if x["pattern"]=="switch" and
         x["pairs"]=="8192" and int(x["lanes"])==m]
    print("mixed trace",m,round(mean(a),4))
