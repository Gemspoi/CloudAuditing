"""Repeat interleaved audits after changes to both the file and the authorization timeline."""
from hashlib import sha256
from random import Random
from struct import pack, unpack
from base12 import N, now, entries, output, block, answer, check_content, rt
from traces import initial, events, add
from paged import Pages, prove_pages, read_pages
from opening import opening, check
from admission import (Ledger, header, qualify, archive_claims, group, save_cache, load_cache,
                       RAW, MEMO, compact)
from bench import challenge
from evidence import restore, patch
from residency import mixed_trial, mixed_state, status_trial

SIZES = (4096,8192,16384,32768)
WIDTH = {"raw":RAW,"memo":MEMO,"hash":32}


def token(b,memo):
    return sha256(b"projection12"+rt.u(b)+memo).digest()


def projected(l,b):
    raw = l.records[b]
    gid = unpack(">H",raw[2:4])[0]
    return compact(b,raw,l.status[gid])


def local_read(master,kind,stored):
    if kind!="hash":
        return load_cache(master,kind,*stored)
    state,tag = stored
    if len(state)%34:
        raise ValueError("hash length")
    d = {int.from_bytes(state[i:i+2],"big"):state[i+2:i+34] for i in range(0,len(state),34)}
    if save_cache(master,kind,d)!=stored:
        raise ValueError("hash cache")
    return d


def hit_wire(l,groups,saved,kind):
    raw = l.packet(groups,saved)[0]
    if kind=="hash":
        raw = b"".join(projected(l,b) for b in groups if b in saved)+raw
    return raw


def local_qualify(l,msg,groups,wire,cache,kind):
    if kind=="hash":
        hits = {}
        for b in groups:
            if b in cache:
                memo,wire = wire[:MEMO], wire[MEMO:]
                if len(memo)!=MEMO or token(b,memo)!=cache[b]:
                    raise ValueError("unverified memo")
                hits[b] = memo
        cache = hits
    return qualify(l.master,msg,l.trusted,l.seq,groups,wire,cache,
                   "raw" if kind=="raw" else "memo")


def rotate(master,kind,policy,cap,d,new):
    for b,rec in new.items():
        d.pop(b,None)
        d[b] = rec if kind!="hash" else token(b,rec)
    max_entries = (cap-32)//(WIDTH[kind]+2)
    order = sorted(d)[:max_entries] if policy=="first" else list(d)[-max_entries:]
    return save_cache(master,kind,{b:d[b] for b in order})


def trial(size,pts):
    rows = initial(pts)
    view = Pages(rows,258)
    l = Ledger()
    for b in range(64):
        l.seal(b,rows[b::64])
    ids = {i:i//64 for i in range(N)}
    history = {}
    changes = events("uniform",128*23,41172)
    data = []
    previous = bytes(32)
    for t in range(1,25):
        if t>1:
            batch = []
            for j in range(128*(t-2),128*(t-1)):
                d,i = next(changes)
                leaf = add(pts,j,16)
                rows.pop(d)
                rows.insert(i,leaf)
                view.edit(d,None)
                view.edit(i,leaf)
                ids[N+j] = j%16
                batch.append(leaf)
                if len(batch)==16:
                    # Never assign new batches to the credential with a later correction.
                    l.seal(64+j//16,batch,4*(1+(j//16)%63))
                    batch = []
        if t in (9,17):
            l.status[0] = l.status[0][:144]+pack(">QQ",*((101,102) if t==9 else (100,100)))
        view.confirm(rows)
        l.publish(view.tree.root,258,t,previous)
        root,msg = header(l.master,l.head,258)
        previous = sha256(msg).digest()
        ranks = sorted(Random(90209+t).sample(range(N),size))
        weights = challenge(size)[1]
        cur,vecs = prove_pages(view,ranks)
        opened,claims = read_pages(root,ranks,cur,258)
        assert [rt.leaf(*x) for x in opened]==[rows[i] for i in ranks]
        groups = group(opened)
        cold,rp,sp,q = l.packet(groups)
        start = now()
        verdict,roots,_ = qualify(l.master,msg,l.trusted,l.seq,groups,cold)
        cold_ms = now()-start
        expect = ("PASS" if t<9 else "HOLD" if t<17 else "DENY")
        if 0 in groups:
            assert verdict[0]==expect
        assert all(v=="PASS" for b,v in verdict.items() if b!=0)
        slots = bytes(ids[x[0]] for part in groups.values() for x in part)
        arc = archive_claims(groups,roots,slots)
        pi,_ = opening(claims+arc,vecs+[l.archive[b] for b in groups])
        check(claims+arc,pi)
        ans = answer([block(x[0]%N) for x in opened],weights,[list(range(size))])
        check_content(opened,weights,ans,False,False)
        common = 442+len(cur)+len(slots)+len(pi)+len(ans)
        params = dict(s=size,round=t,batches=len(l.records),hits=len(groups),gids=q,log_B=rp,
                      status_B=sp,case0=verdict.get(0,"ABSENT"),cold_B=len(cold),
                      common_B=common,cold_ms=cold_ms)
        for cap in SIZES:
            key = cap,"delta"
            prior = history.get(key,b"")
            diff = patch(prior,cold)
            assert restore(prior,diff)==cold
            history[key] = cold if len(cold)<=cap else b""
            data.append(dict(**params,budget=cap,kind="delta",policy="previous",reset=0,
                             reused=0,memos=0,local_B=len(history[key]),wire_B=len(diff),
                             total_B=common+len(diff),qualify_ms=""))
            state = history.get((cap,"mix"),mixed_state(l.master,{}))
            v,rs,nxt,length,hits,mem,ms = mixed_trial(l,msg,groups,state,cap,size,token,projected)
            assert v==verdict and rs==roots and len(nxt[0])+32<=cap
            history[cap,"mix"] = nxt
            data.append(dict(**params,budget=cap,kind="mix",policy="expected",reset=0,
                             reused=hits,memos=mem,local_B=len(nxt[0])+32,wire_B=length,
                             total_B=common+length,qualify_ms=ms))
            st = history.get((cap,"status"),{})
            v,rs,nxt,length,hits,used,ms = status_trial(l,msg,groups,st,cap,cold,rp,sp)
            assert v==verdict and rs==roots and used<=cap
            history[cap,"status"] = nxt
            data.append(dict(**params,budget=cap,kind="status",policy="first",reset=0,
                             reused=hits,memos=0,local_B=used,wire_B=length,
                             total_B=common+length,qualify_ms=ms))
            for kind in WIDTH:
                for policy,reset in (("first",0),("first",13),("lru",0)):
                    key = (kind,cap,policy,reset)
                    if t==1 or t==reset:
                        history[key] = save_cache(l.master,kind,{})
                    stored = history[key]
                    active = local_read(l.master,kind,stored)
                    hits = len(set(groups)&set(active))
                    wire = hit_wire(l,groups,active,kind)
                    start = now()
                    cache = local_read(l.master,kind,stored)
                    result,roots2,fresh = local_qualify(l,msg,groups,wire,cache,kind)
                    duration = now()-start
                    assert result==verdict and roots2==roots and archive_claims(groups,roots2,slots)==arc
                    # All variants use the exact same already verified opening and content answer.
                    nxt = rotate(l.master,kind,policy,cap,cache,fresh)
                    assert len(nxt[0])+32<=cap
                    history[key] = nxt
                    data.append(dict(**params,budget=cap,kind=kind,policy=policy,reset=reset,
                                     reused=hits,memos=hits if kind=='memo' else 0,
                                     local_B=len(nxt[0])+32,wire_B=len(wire),
                                     total_B=common+len(wire),qualify_ms=duration))
        if t in (1,8,9,13,17,24):
            print(size,t,len(groups),len(cold),verdict.get(0,"-"),flush=True)
    return data


if __name__=="__main__":
    pts = entries()
    data = []
    for s in (452,32):
        data.extend(trial(s,pts))
        output("复核轨迹",data)
