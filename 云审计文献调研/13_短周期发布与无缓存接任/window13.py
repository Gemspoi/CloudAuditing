"""Prospective common signing windows. A functional comparison, not a production suite."""
from secrets import randbelow, token_bytes
from struct import pack,unpack
from statistics import median
from base13 import (entries,now,output,DOMAIN,Reader,rt,ORDER,challenge)
from base12 import Point,Public,credentials
from pyblst import BlstP2Element as G2,miller_loop,final_verify
from wire13 import Trace,view,assemble,inspect,MODE
from evidence import (merkle,siblings,rebuild,pin,identity,LOG_N,GRANTS,classify)
from cold13 import issue,hits,gid,untiming,timing

LAYOUTS = {"Ed":(32,64),"Sig48":(96,48),"Key48":(48,96)}
MANIFEST,SIGS = b"manifest13",b"approval13"
G1 = Point.hash_to_group(b"generator",b"AUDIT13_G1_XMD:SHA-256_SSWU_RO_")
G2BASE = G2.hash_to_group(b"generator",b"AUDIT13_G2_XMD:SHA-256_SSWU_RO_")


def config(kind,w):
    if kind not in LAYOUTS or w not in (1,4,16,64):
        raise ValueError("configuration")
    return rt.digest(b"group13",DOMAIN,kind.encode(),rt.u(w))


def split(batches,w):
    rt.ranks_ok(list(batches),LOG_N)
    groups = {}
    for b in batches:
        groups.setdefault(b//w,[]).append(b%w)
    return groups


def point(T,raw):
    p = T.uncompress(raw)
    if p==T() or p.compress()!=raw:
        raise ValueError("point")
    return p


def mapping(kind,msg):
    if kind=="Sig48":
        return Point.hash_to_group(msg,b"AUDIT13_SIG_G1_XMD:SHA-256_SSWU_RO_")
    return G2.hash_to_group(msg,b"AUDIT13_SIG_G2_XMD:SHA-256_SSWU_RO_")


def issuer_note(kind,g,pubs):
    if kind=="Ed":
        return credentials(identity(g),g,pubs[:32],pubs[32:])
    return b"role-keys13"+DOMAIN+kind.encode()+bytes([identity(g),g])+pubs


def message(cfg,master,number,meta,tree,who,g,cred):
    return (cfg+master+rt.u(number)+meta[:8]+meta[16:]+tree+rt.u(len(who))+
            bytes(who)+bytes([g])+rt.digest(b"credential13",cred[:-16]))


def aggregate(kind,keys,statements,stage):
    if len(set(statements.values()))!=len(statements):
        raise ValueError("messages")
    total = Point() if kind=="Sig48" else G2()
    for g,m in statements.items():
        total = total+mapping(kind,m).scalar_mul(keys[g][stage])
    return total.compress()


def check_aggregate(kind,pubs,statements,sig,stage):
    if len(set(statements.values()))!=len(statements):
        raise ValueError("messages")
    lhs = (miller_loop(point(Point,sig),G2BASE) if kind=="Sig48"
           else miller_loop(G1,point(G2,sig)))
    rhs = None
    for g,m in statements.items():
        h,key = mapping(kind,m),pubs[g][stage]
        pair = miller_loop(h,key) if kind=="Sig48" else miller_loop(key,h)
        rhs = pair if rhs is None else rhs*pair
    if rhs is None or not final_verify(lhs,rhs):
        raise ValueError("aggregate")


def capacity(who):
    return 1<<(len(who)-1).bit_length()


class Windows:
    def __init__(self,l,kind,w):
        t = now()
        self.kind,self.w,self.l = kind,w,l
        self.cfg = cfg = config(kind,w)
        self.states,self.info = {},{}
        rows,keys = {},{}
        for g,z in l.status.items():
            if kind=="Ed":
                self.states[g] = z
            else:
                keys[g] = (randbelow(ORDER-1)+1,randbelow(ORDER-1)+1)
                base = G2BASE if kind=="Sig48" else G1
                pubs = b"".join(base.scalar_mul(k).compress() for k in keys[g])
                ticket = pubs+l.owner.authority.sign(issuer_note(kind,g,pubs))
                self.states[g] = ticket+z[128:]
        for j,slots in split(list(l.records),w).items():
            if len(slots)!=w:
                raise ValueError("use complete windows in this experiment")
            records = [l.records[j*w+i] for i in slots]
            docs = {i:bytes([r[3],int.from_bytes(r[52:60],"big")-1])+r[60:108]
                    for i,r in enumerate(records)}
            who = sorted({v[0] for v in docs.values()})
            mt = merkle(MANIFEST,w,docs)
            root = mt[-1][0]
            meta = pack(">QQ",100+4*j*w,102+4*(j*w+w-1))+token_bytes(32)
            notes = {g:message(cfg,l.master,j,meta,root,who,g,self.states[g]) for g in who}
            ed,st,sigs = {},None,None
            if kind=="Ed":
                for pos,g in enumerate(who):
                    a = l.signers[g].user.sign(b"1"+notes[g])
                    ed[pos] = a+l.signers[g].extra.sign(b"2"+notes[g]+a)
                st = merkle(SIGS,capacity(who),ed)
                fixed = st[-1][0]
            else:
                a = aggregate(kind,keys,{g:b"1"+m for g,m in notes.items()},0)
                b = aggregate(kind,keys,{g:b"2"+m+a for g,m in notes.items()},1)
                sigs = fixed = a+b
            rows[j] = meta+root+rt.u(len(who))+bytes(who)+fixed
            self.info[j] = meta,docs,mt,who,ed,st,sigs
        self.log = merkle(b"R13"+cfg,LOG_N//w,rows)
        self.status = merkle(b"S13"+cfg,GRANTS,self.states)
        self.trust = pin(l.message,l.seq,self.log[-1][0],self.status[-1][0])
        self.ms = now()-t

    def send(self,batches):
        groups = split(batches,self.w)
        out = bytearray()
        ids,touched = set(),set()
        sigs_B,inner_B,count = 0,0,0
        for j,idx in groups.items():
            meta,docs,mt,who,ed,st,sig = self.info[j]
            lo,hi = unpack(">QQ",meta[:16])
            out.extend(rt.varint(lo)+rt.varint(hi-lo)+meta[16:])
            out.extend(b"".join(docs[i] for i in idx))
            hit = sorted({docs[i][0] for i in idx})
            touched.update(hit)
            if self.w>1:
                extra = sorted(set(who)-set(hit))
                out.extend(bytes([len(extra)]+extra))
            mp = siblings(mt,idx)
            out.extend(mp)
            inner_B += len(mp)
            if self.kind=="Ed":
                ids.update(hit)
                selected = [who.index(g) for g in hit]
                out.extend(b"".join(ed[i] for i in selected))
                sp = siblings(st,selected)
                out.extend(sp)
                inner_B += len(sp)
                sigs_B += 128*len(selected)
                count += len(selected)
            else:
                ids.update(who)
                out.extend(sig)
                sigs_B += len(sig)
                count += len(who)
        before = len(out)
        for g in sorted(ids):
            z = self.states[g]
            out.extend(z[:-32]+timing(z[-32:]))
        cert_B = len(out)-before
        rp = siblings(self.log,list(groups))
        sp = siblings(self.status,sorted(ids))
        out.extend(rp+sp)
        return bytes(out),dict(windows=len(groups),keys=len(ids),extra_keys=len(ids-touched),
                               checked_roles=2*count,sigs_B=sigs_B,inner_B=inner_B,cert_B=cert_B,
                               paths_B=len(rp)+len(sp),hist_B=len(out))


def verify_window(kind,w):
    cfg = config(kind,w)
    p,s = LAYOUTS[kind]

    def verify(master,msg,trust,seq,batches,data):
        r = Reader(data)
        groups = split(batches,w)
        ids,rows,details,roots = set(),{},{},{}
        for j,idx in groups.items():
            lo = r.number()
            hi = lo+r.number()
            if lo!=100+4*j*w or hi!=102+4*(j*w+w-1) or hi>seq:
                raise ValueError("time window")
            meta = pack(">QQ",lo,hi)+r.get(32)
            docs = {i:r.get(50) for i in idx}
            hit = sorted({v[0] for v in docs.values()})
            extra = list(r.get(r.get(1)[0])) if w>1 else []
            who = sorted(hit+extra)
            if len(who)>w or extra!=sorted(set(extra)-set(hit)):
                raise ValueError("roster")
            root = rebuild(MANIFEST,w,docs,r)
            for i,z in docs.items():
                roots[j*w+i] = (z[1]+1,z[2:])
            signers = hit if kind=="Ed" else who
            ids.update(signers)
            if kind=="Ed":
                pairs = {g:r.get(128) for g in hit}
                fixed = rebuild(SIGS,capacity(who),{who.index(g):a for g,a in pairs.items()},r)
            else:
                fixed = pairs = r.get(2*s)
            rows[j] = meta+root+rt.u(len(who))+bytes(who)+fixed
            details[j] = meta,docs,root,who,signers,pairs
        states = {g:r.get(2*p+64)+untiming(r) for g in sorted(ids)}
        lr = rebuild(b"R13"+cfg,LOG_N//w,rows,r)
        sr = rebuild(b"S13"+cfg,GRANTS,states,r)
        r.end()
        if pin(msg,seq,lr,sr)!=trust:
            raise ValueError("checkpoint")
        pubs = {}
        for g,v in states.items():
            Public.from_public_bytes(master).verify(v[2*p:-32],issuer_note(kind,g,v[:2*p]))
            if kind=="Ed":
                pubs[g] = (Public.from_public_bytes(v[:p]),Public.from_public_bytes(v[p:2*p]))
            else:
                T = G2 if kind=="Sig48" else Point
                pubs[g] = (point(T,v[:p]),point(T,v[p:2*p]))
        verdicts = {}
        for j,(meta,docs,root,who,signers,pairs) in details.items():
            notes = {g:message(cfg,master,j,meta,root,who,g,states[g]) for g in signers}
            if kind=="Ed":
                for g,m in notes.items():
                    a,b = pairs[g][:64],pairs[g][64:]
                    pubs[g][0].verify(a,b"1"+m)
                    pubs[g][1].verify(b,b"2"+m+a)
            else:
                a,b = pairs[:s],pairs[s:]
                check_aggregate(kind,pubs,{g:b"1"+m for g,m in notes.items()},a,0)
                check_aggregate(kind,pubs,{g:b"2"+m+a for g,m in notes.items()},b,1)
            lo,hi = unpack(">QQ",meta[:16])
            for i,z in docs.items():
                verdicts[j*w+i] = classify(*unpack(">QQQQ",states[z[0]][-32:]),lo,hi)
        return verdicts,roots
    return verify


def evaluate(window,ids,q):
    data,fields = window.send(ids)
    l = window.l
    verify = verify_window(window.kind,window.w)
    times = []
    for _ in range(3):
        t = now()
        verdicts,roots = verify(l.master,l.message,window.trust,l.seq,ids,data)
        times.append(now()-t)
        assert set(verdicts.values())=={"PASS"}
        assert roots=={b:(len(l.archive[b]),l.records[b][60:108]) for b in ids}
    # A sensitivity analysis, with a hypothetical correction per credential.
    def policy(b,w):
        safe = 1153+4*(gid(b,q)//4)
        return classify(50,5000,safe,safe+2,100+4*(b//w*w),102+4*(b//w*w+w-1))
    held = sum(policy(b,window.w)=="HOLD" for b in ids)
    baseline = sum(policy(b,1)=="HOLD" for b in ids)
    assert all(policy(b,window.w) in ("HOLD",policy(b,1)) for b in ids)
    return dict(hit=len(ids),**fields,base_hold=baseline,held=held,
                build_ms=window.ms,verify_ms=median(times))


if __name__=="__main__":
    n,width = 8192,16
    snap = view("uniform",n,41172,width,32)
    trace = Trace(entries(),"uniform",n,41172,width)
    src = trace.log
    rows = []
    for q in (4,64):
        l = trace.log = issue(src,0,1,q)
        l.publish(snap[1],MODE+32,n)
        for kind in LAYOUTS:
            for w in (1,4,16,64):
                window = Windows(l,kind,w)
                for s in (1,32,452):
                    ids = hits(snap,s)
                    fields = evaluate(window,ids,q)
                    total = ""
                    if s==452 and q==64 and w in (1,16):
                        ranks,weights = challenge(s)
                        wire,_ = assemble(trace,snap,ranks,weights,lambda z:window.send(z)[0])
                        verdicts = inspect(l.master,window.trust,ranks,weights,wire,verify_window(kind,w))
                        assert set(verdicts.values())=={"PASS"}
                        total = len(wire)
                    rows.append(dict(q=q,kind=kind,w=w,s=s,delay_ticks=4*(w-1),**fields,total_B=total))
                print(q,kind,w,rows[-1]["hist_B"],flush=True)
                output("同期清单",rows)
