"""Lossless legacy receipts, prospective segmented challenges, and mixed archives."""
from collections import defaultdict
from secrets import token_bytes
from statistics import median
from struct import pack,unpack
from zlib import compress
from base13 import (rt,Reader,now,output,DOMAIN,qualify,challenge,entries)
from admission import Ledger, auth_message
from evidence import LOG_N,GRANTS,identity
from base12 import Issuer
from wire13 import Trace,view,assemble,inspect,MODE


def groups_of(batches,start,w):
    if w not in (1,4,16,64,256,1024) or not 0<=start<=LOG_N or not batches:
        raise ValueError("chain policy")
    rt.ranks_ok(list(batches),LOG_N)
    groups = defaultdict(list)
    for b in batches:
        groups[(b-start)//w if b>=start else -(b+1)].append(b)
    return list(groups.values())


def previous(master,b,x):
    return rt.digest(b"public-challenge13",DOMAIN,master,rt.u(b),x)


def reference(trusted,start,w):
    if w==1:
        return trusted
    return rt.digest(b"challenge-policy13",rt.u(start),rt.u(w),trusted)


def timing(raw):
    return b"".join(map(rt.varint,unpack(">QQQQ",raw)))


def untiming(r):
    return pack(">QQQQ",*(r.number() for _ in range(4)))


def compact(l,batches,start,w):
    # This codec covers records with slot=b, gid<256, width<=256.
    out = bytearray()
    groups = groups_of(batches,start,w)
    for part in groups:
        out.extend(l.records[part[-1]][20:52])
    ids = set()
    for b in batches:
        z = l.records[b]
        slot,g,lo,hi = unpack(">HHQQ",z[:20])
        if slot!=b or hi<lo:
            raise ValueError("row")
        ids.add(g)
        out.extend(bytes([g,int.from_bytes(z[52:60],"big")-1]))
        out.extend(rt.varint(lo)+rt.varint(hi-lo)+z[60:])
    for g in sorted(ids):
        out.extend(l.status[g][:128]+timing(l.status[g][128:]))
    from evidence import siblings
    out.extend(siblings(l.log,list(batches))+siblings(l.auth,sorted(ids)))
    return bytes(out)


def expand(master,batches,data,start,w):
    r = Reader(data)
    nonce = {}
    for part in groups_of(batches,start,w):
        val = r.get(32)
        want = set(part)
        for b in range(part[-1],part[0]-1,-1):
            if b in want:
                nonce[b] = val
            if b!=part[0]:
                val = previous(master,b,val)
    out = bytearray()
    ids = set()
    for b in batches:
        gid,n = r.get(2)
        lo = r.number()
        hi = lo+r.number()
        ids.add(gid)
        out.extend(pack(">HHQQ",b,gid,lo,hi)+nonce[b]+rt.u(n+1)+r.get(176))
    for g in sorted(ids):
        out.extend(r.get(128)+untiming(r))
    # qualify subsequently parses both paths and requires exact end of input.
    return bytes(out)+data[r.pos:]


def verify(start,w):
    def accept(master,msg,trusted,seq,batches,data):
        from evidence import R,S,rebuild,pin
        from admission import receipt
        raw = expand(master,batches,data,start,w)
        if w==1:
            return qualify(master,msg,trusted,seq,batches,raw)[:2]
        r = Reader(raw)
        rows = {b:r.get(236) for b in batches}
        ids = sorted({int.from_bytes(x[2:4],"big") for x in rows.values()})
        states = {g:r.get(160) for g in ids}
        logs = {b:receipt(b,x) for b,x in rows.items()}
        for b,x in rows.items():
            if b>=start and int.from_bytes(x[4:12],"big")!=100+4*b:
                raise ValueError("release schedule")
        lr = rebuild(R,LOG_N,logs,r)
        sr = rebuild(S,GRANTS,states,r)
        r.end()
        actual = pin(msg,seq,lr,sr)
        if reference(actual,start,w)!=trusted:
            raise ValueError("protocol checkpoint")
        return qualify(master,msg,actual,seq,batches,raw)[:2]
    return accept


def gid(b,q):
    j = b%q
    return 4*j+(j//8)%4


def issue(src,start=0,w=1,q=64,cut=None):
    """Independent synthetic issuance world. No signatures are updated in place."""
    l = Ledger()
    l.owner,l.master,l.archive = src.owner,src.master,src.archive
    n = len(src.records)
    chain = {}
    for part in groups_of(list(range(n)),start,w):
        # The schedule is pre-generated off the verifier's path. Only already
        # released values leave the service in the model.
        v = token_bytes(32)
        for b in reversed(part):
            chain[b] = v
            if b>part[0]:
                v = previous(l.master,b,v)
    for b in range(n):
        g = gid(b,q)
        if g not in l.signers:
            l.signers[g] = src.signers.get(g) or Issuer(identity(g),g,l.owner.authority)
            l.status[g] = l.signers[g].ticket + pack(">QQQQ",50,5000,5000,5000)
        if cut is not None and b<start:
            assert cut.master==l.master and cut.status[g]==l.status[g]
            l.records[b] = cut.records[b]
            continue
        row = pack(">HHQQ",b,g,100+4*b,102+4*b)+chain[b]+src.records[b][52:108]
        key = l.signers[g]
        msg = auth_message(l.master,b,row,l.status[g])
        sig = key.user.sign(b"first"+msg)
        l.records[b] = row+sig+key.extra.sign(b"second"+msg+sig)
    return l


def hits(snap,s):
    return sorted({snap[3][r]>>8 for r in challenge(s)[0]})


def trial(l,ids,start,w):
    raw,rp,sp,u = l.packet(ids)
    t = []
    data = compact(l,ids,start,w)
    assert expand(l.master,ids,data,start,w)==raw
    check = verify(start,w)
    trust = reference(l.trusted,start,w)
    for rep in range(3):
        prev = now()
        a = qualify(l.master,l.message,l.trusted,l.seq,ids,raw)[:2]
        middle = now()
        b = check(l.master,l.message,trust,l.seq,ids,data)
        t.append((middle-prev,now()-middle))
        assert a==b
    parts = groups_of(ids,start,w)
    return dict(hit=len(ids),keys=u,signatures_B=128*len(ids),paths_B=rp+sp,raw_B=len(raw),
                zlib_B=len(compress(raw,9)),packed_B=len(compact(l,ids,0,1)),segments=len(parts),
                steps=sum(z[-1]-z[0] for z in parts),sent_B=len(data),zip_sent_B=len(compress(data,9)),
                raw_ms=median(x for x,y in t),verify_ms=median(y for x,y in t))


if __name__=="__main__":
    pts = entries()
    result = []
    for n,width in ((512,1),(8192,16)):
        snap = view("uniform",n,41172,width,32)
        trace = Trace(pts,"uniform",n,41172,width)
        src = trace.log
        for q in (4,64):
            base = issue(src,0,1,q)
            for start,w in ((0,1),(0,4),(0,16),(0,64),(0,256),(0,1024),(64,64)):
                l = base if w==1 else issue(base,start,w,q,base)
                l.publish(snap[1],MODE+32,n)
                trace.log = l
                for s in (1,32,452):
                    ids = hits(snap,s)
                    fields = trial(l,ids,start,w)
                    total = ""
                    if s==452 and q==64 and w in (1,64,1024):
                        ranks,weights = challenge(s)
                        wire,_ = assemble(trace,snap,ranks,weights,lambda z:compact(l,z,start,w))
                        verdict = inspect(l.master,reference(l.trusted,start,w),ranks,
                                          weights,wire,verify(start,w))
                        assert set(verdict.values())=={"PASS"}
                        total = len(wire)
                    result.append(dict(pairs=n,width=width,q=q,start=start,w=w,s=s,**fields,total_B=total))
            output("冷接任时间挑战",result)
            print(n,q,len(result),flush=True)
