"""Common authenticated policy change and trusted-sample cache controls (task A).
No content or slot result is created by a cache hit. Everything here is portable.
"""
from runtime import *
from prototype import check_ticket

COUNT = 100
GRANTS = list(range(COUNT))
DELTADOMAIN = b'b3/change/'
AUX = b'b3/current-review/'


def change(w, chosen):
    """DO updates z=u atomically. Public checks use the old root and sequence number."""
    t = tick()
    xs = []
    for a in sorted(chosen):
        was = int.from_bytes(w.status[a][-8:], 'big')
        cut = 100+4*a+int(a%2 == 0) if was == 5000 else 5000
        xs.append(pack('>HQQ', a, cut, cut))
    data = pack('>H',len(xs))+b''.join(xs)
    payload = F+w.J[64:]+data
    request = payload+b.authority.sign(DELTADOMAIN+payload)
    issued = tick()
    b.Public.from_public_bytes(p.MASTER).verify(request[-64:],DELTADOMAIN+request[:-64])
    b.require(request[:72] == F+w.J[64:], 'stale policy transition')
    rd = b.Reader(request[72:-64])
    edits = {}
    for _ in range(int.from_bytes(rd.get(2), 'big')):
        a, z, u = unpack('>HQQ', rd.get(18))
        b.require(a in w.status and a not in edits and 50 <= z <= u <= 5000, 'edit')
        edits[a] = z,u
    rd.end()
    # Same archive implementation as the paper. The 256-leaf policy tree is rebuilt.
    w.correct(edits)
    ack = w.J[64:]
    received = tick()
    return request[72:-64], dict(do_ns=issued-t, update_bb_ns=received-issued,
        do_up=len(request), do_down=len(ack), do_sign=1, update_verify=1, signed_batches=0,
        new_tags=0, new_root=w.J[64:96].hex())


def reissue(w, chosen):
    """Explicit new, current co-endorsement per affected batch. No backdating.
    Sorted batch identifiers, content digest and new limits are derived by both sides.
    BB verifies, retains, and returns an authenticated-channel acknowledgement.
    """
    t = tick()
    def msg(k):
        a = int.from_bytes(w.records[k][2:4],'big')
        return AUX+F+pack('>H',k)+H(w.records[k])+w.status[a][-16:]+w.J[64:]
    selected = [k for k in w.records if int.from_bytes(w.records[k][2:4],'big') in chosen]
    package = F+w.J[64:]+pack('>H',len(selected))+b''.join(
        pack('>H',k)+p.sign2(msg(k), b.publisher, b.reviewer) for k in selected)
    t1 = tick()
    b.require(package[:72] == F+w.J[64:], 'attestation view')
    reader = b.Reader(package[72:])
    expected = {k for k in w.records if int.from_bytes(w.records[k][2:4],'big') in chosen}
    for _ in range(int.from_bytes(reader.get(2),'big')):
        k = int.from_bytes(reader.get(2),'big')
        b.require(k in expected, 'extra')
        p.check2(b.PUB, msg(k), reader.get(128))
        expected.remove(k)
    reader.end()
    b.require(not expected, 'omitted')
    ack = H(package)
    end = tick()
    return dict(reissue_do_ns=t1-t,reissue_bb_ns=end-t1,reissue_up=len(package),
                reissue_down=len(ack),reissue_sig=len(selected)*2,reissue_store=len(package))


def bootstrap(v, history, rows, reqid):
    t = tick()
    req = reqid+H(v.J)+pack('>H', COUNT)+b''.join(pack('>H',a) for a in GRANTS)
    ready = tick()
    packet = cached.respond(history,req)
    sent = tick()
    raw = p.unframe(H(req),0,packet)
    r = b.Reader(raw)
    states = {a:r.get(193) for a in GRANTS}
    proof = raw[r.pos:]
    b.require(b.rebuild(b.S,b.GRANTS,states,r) == v.J[64:96], 'cache root')
    r.end()
    # The trusted, already authenticated rows bind hit credentials. Unhit leaves
    # are opaque support for checking future roots. They cannot create new rows.
    sample = b''.join(pack('>HQQQ48sBHQQ', x[1], *x[3][:3], bytes.fromhex(x[3][3]),
                       x[4],x[5],x[6],x[7]) for x in rows)
    b.require(all(x[2]=='OK' and x[5] in states for x in rows),'unverified')
    cache = NS(rows=rows, states=states, frontier=proof, J=v.J)
    end = tick()
    return cache, dict(init_cache_up=len(req), init_cache_down=len(packet),
        cache_bytes=len(sample)+len(v.J)+len(raw)+2, prepare_ns=sent-ready,
        verify_cache_ns=ready-t+end-sent, sample_bytes=len(sample), policy_bytes=len(raw))


def apply_delta(cache, J, req, rep):
    b.require(cache.J[:64] == J[:64] and cache.J[96:] < J[96:], 'policy isolation')
    b.require(len(req)==88 and req[16:56] == cache.J[64:] and req[56:] == H(J), 'mismatch')
    reader = b.Reader(p.unframe(H(req), 0, rep))
    states = cache.states.copy()
    prev = -1
    for _ in range(int.from_bytes(reader.get(2), 'big')):
        a, z, u = unpack('>HQQ', reader.get(18))
        b.require(prev < a and a in states, 'key')
        prev = a
        l, e = unpack('>QQ', states[a][161:177])
        b.require(l <= z <= u <= e, 'bounds')
        states[a] = states[a][:-16]+pack('>QQ', z, u)
    reader.end()
    r = b.Reader(cache.frontier)
    b.require(b.rebuild(b.S,b.GRANTS,states,r) == J[64:96], 'policy proof')
    r.end()
    result = []
    for item in cache.rows:
        a, L, U = item[5:8]
        info = (None,a,L,U,*unpack('>BQQQQ',states[a][160:]))
        result.append((*item[:8],p.grade(info),item[9]))
    cache.J, cache.states = J, states
    return result


def incremental(route,v,cache,seed,delta,w,expected,guard=False):
    J, t0 = pin(v,route,seed,w.seq,w.version)
    start = tick()
    req = H(b'delta'+pack('>Q',seed))[:16]+cache.J[64:]+H(J)
    ready = tick()
    b.require(req[56:]==H(v.J),'view')
    rep = p.frame(H(req),0,delta)
    sent = tick()
    result = apply_delta(cache,J,req,rep)
    end = tick()
    assert result == expected
    if guard:
        from test_correctness import rejected
        rejected(lambda:apply_delta(cache,J,req,rep))
    return dict(t0,gen_ns=sent-ready,ver_ns=end-sent+ready-start,total_ns=end-start,
                up=len(req),down=len(rep),signatures=0,new_tags=0)
