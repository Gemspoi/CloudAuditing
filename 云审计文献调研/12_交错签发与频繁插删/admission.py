"""Signed archive batches and an independently pinned latest R/S checkpoint.
The optional memo is LOCAL to a verifier. It never carries a reusable policy verdict.
"""
from hashlib import sha256
from secrets import token_bytes
from struct import pack, unpack
from base12 import (rt, FILE, PARAMS, Public, Issuer, credentials, check_signatures, Context,
                    Reader, now)
from opening import B, PARAM_ID, commit, value
from evidence import (LOG_N, GRANTS, R, S, STATUS, identity, group, payload, siblings,
                      merkle, rebuild, pin, classify)

RAW = 236
MEMO = 140


def stable(raw):
    return sha256(raw[:144]).digest()


def receipt(b, raw):
    return rt.digest(b"receipt12",rt.u(b),raw)


def compact(b,raw,status):
    # slot, gid, L, U, size and commitment, exact receipt hash, immutable permission hash
    data = raw[:20]+raw[52:108]+receipt(b,raw)+stable(status)
    assert len(data)==MEMO
    return data


def auth_message(master,b,raw,cred):
    slot,gid,lo,_ = unpack(">HHQQ",raw[:20])
    begin,end = unpack(">QQ",cred[128:144])
    return b"archive12"+PARAM_ID+payload(master,gid,slot,b,cred[:128],begin,end,
                                          lo,raw[20:52],raw[52:108])


class Ledger:
    def __init__(self):
        self.owner = Issuer(9,GRANTS+1)
        self.master = self.owner.master
        self.signers,self.status,self.records,self.archive = {},{},{},{}
        self.seq = 10001

    def seal(self,b,items,gid=None):
        if b in self.records or b >= LOG_N or not 0 < len(items) <= B:
            raise ValueError("seal")
        slot = b
        if gid is None:
            gid = b%64*4
        if gid not in self.signers:
            self.signers[gid] = Issuer(identity(gid),gid,self.owner.authority)
            self.status[gid] = self.signers[gid].ticket + pack(">QQQQ",50,5000,5000,5000)
        v = [value(x,b"A") for x in items]
        c = commit(v).compress()
        self.archive[b] = v
        signer = self.signers[gid]
        lo = 100+4*slot
        head = pack(">HHQQ",slot,gid,lo,lo+2)+token_bytes(32)+rt.u(len(items))+c
        msg = auth_message(self.master,b,head,self.status[gid])
        u = signer.user.sign(b"first"+msg)
        self.records[b] = head+u+signer.extra.sign(b"second"+msg+u)
        assert len(self.records[b])==RAW

    def publish(self,root,mode,seq,previous=bytes(32)):
        self.seq = 10001+seq
        self.mode = mode
        ctx = self.owner.context(3,seq,previous,rt.digest(b"dir12",PARAM_ID,rt.u(mode)))
        self.head = (pack(">QQQQ",ctx.user,ctx.generation,ctx.period,ctx.seq)+ctx.prev+
                     ctx.operation+ctx.credential+root+self.owner.sign(ctx,root))
        assert len(self.head)==424
        self.message = ctx.message(self.master,root,False)
        self.log = merkle(R,LOG_N,{i:receipt(i,v) for i,v in self.records.items()})
        self.auth = merkle(S,GRANTS,self.status)
        self.trusted = pin(self.message,self.seq,self.log[-1][0],self.auth[-1][0])

    def packet(self,batches,resident=()):
        # Both peers know the previously acknowledged list of batch ids.
        raw = [self.records[b] for b in batches]
        slots,gids = zip(*(unpack(">HH",z[:4]) for z in raw))
        ids = sorted(set(gids))
        rp,sp = siblings(self.log,sorted(slots)),siblings(self.auth,ids)
        data = (b"".join(self.records[b] for b in batches if b not in resident)
                + b"".join(self.status[g] for g in ids)+rp+sp)
        return data,len(rp),len(sp),len(ids)


def header(master,raw,mode):
    if len(raw)!=424:
        raise ValueError("head")
    ctx = Context(*unpack(">QQQQ",raw[:32]),raw[32:64],raw[64:96],raw[96:128])
    if ctx.operation != rt.digest(b"dir12",PARAM_ID,rt.u(mode)):
        raise ValueError("directory type")
    check_signatures(master,ctx,raw[128:168],False,raw[168:])
    return raw[128:168],ctx.message(master,raw[128:168],False)


def save_cache(master,mode,records):
    state = b"".join(pack(">H",b)+v for b,v in records.items())
    # One protected local digest per verifier and file. Includes cache type and policy domain.
    tag = rt.digest(b"memo12-v1",master,PARAM_ID,FILE,PARAMS,mode.encode(),state)
    return state,tag


def load_cache(master,mode,state,protected):
    width = {"raw":RAW,"memo":MEMO}[mode]+2
    if len(state)%width:
        raise ValueError("cache length")
    saved = {int.from_bytes(state[j:j+2],"big"):state[j+2:j+width]
             for j in range(0,len(state),width)}
    if save_cache(master,mode,saved)!=(state,protected):
        raise ValueError("cache tag")
    return saved


def qualify(master,message,trusted,seq,batches,packet,saved=None,kind="raw"):
    # The caller must authenticate memo state before invoking and only persist the
    # next state after checking the whole response. The cloud cannot supply saved.
    r = Reader(packet)
    saved = saved or {}
    items,logs,seen = {},{},set()
    for b in batches:
        raw = saved[b] if b in saved else r.get(RAW)
        cached = b in saved and kind=="memo"
        slot,gid,lo,hi = unpack(">HHQQ",raw[:20])
        if slot in logs or slot>=LOG_N or gid>=GRANTS or hi>seq:
            raise ValueError("admission")
        logs[slot] = raw[76:108] if cached else receipt(b,raw)
        seen.add(gid)
        items[b] = (gid,lo,hi,raw,cached)
    states = {g:r.get(STATUS) for g in sorted(seen)}
    lr = rebuild(R,LOG_N,logs,r)
    sr = rebuild(S,GRANTS,states,r)
    r.end()
    if pin(message,seq,lr,sr)!=trusted:
        raise ValueError("checkpoint")
    for g,t in states.items():
        note = credentials(identity(g),g,t[:32],t[32:64])
        Public.from_public_bytes(master).verify(t[64:128],note)
    results,roots,fresh = {},{},{}
    for b,(g,lo,hi,raw,cached) in items.items():
        t = states[g]
        if cached:
            if stable(t) != raw[108:140]:
                raise ValueError("changed authorization or scope")
            root = raw[20:76]
            fresh[b] = raw
        else:
            msg = auth_message(master,b,raw,t)
            Public.from_public_bytes(t[:32]).verify(raw[108:172],b"first"+msg)
            Public.from_public_bytes(t[32:64]).verify(raw[172:],b"second"+msg+raw[108:172])
            root = raw[52:108]
            fresh[b] = compact(b,raw,t) if kind=="memo" else raw
        n = int.from_bytes(root[:8],"big")
        if not 0 < n <= B:
            raise ValueError("batch size")
        roots[b] = (n,root[8:])
        results[b] = classify(*unpack(">QQQQ",t[128:]),lo,hi)
    return results,roots,fresh


def archive_claims(groups,roots,slots):
    r,claims = Reader(slots),[]
    for b,items in groups.items():
        n,c = roots[b]
        terms = [(r.get(1)[0],value(rt.leaf(*x),b"A")) for x in items]
        rt.ranks_ok([j for j,x in terms],n)
        claims.append((c,terms))
    r.end()
    return claims
