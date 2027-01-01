"""Functional gate, independent of the timing scripts. Run with assertions enabled."""
from runtime import *
from prototype import register
from benchmark_m import elapsed


def rejected(operation):
    try:
        operation()
    except (ValueError, b.InvalidSignature):
        return
    raise AssertionError("accepted bad input")


def flip(x):
    return x[:-1]+bytes([x[-1]^1])


def verify_views(worlds, blobs, seed, extra):
    views = dict(bundle(worlds,blobs))
    w = worlds['tree']
    base = challenge(w, seed)
    truth = oracle.truth(w,base)
    for route,(v,hist) in views.items():
        elapsed(route, (v,hist), w, base, truth)
        q = replace(challenge(w,seed,h=2), J=v.J, mode=v.mode)
        service,client = client_parts(route,v,hist,q)
        packet = service.first(q.wire())
        result = client.main(packet)
        if route == 'B0':
            assert result == ([], 'PASS', 1)
            continue
        oracle.check(result,oracle.expected(truth))
        if not extra:
            continue
        for reason, value in (('MISSING',b''),('TIMEOUT',None),('REJECT',flip(packet[3]))):
            _,client = client_parts(route,v,hist,q)
            changed = packet[:]
            changed[3] = value
            first = client.main(changed)
            affected = old.reference_parts(truth, 'sorted', 2)[0]
            oracle.check(first,oracle.expected(truth,bad=dict.fromkeys(affected,reason)))
            req = client.request()
            final = client.complete(service.retry(req))
            oracle.check(final,oracle.expected(truth,closed=True))
            assert all(x == y for x,y in zip(first[0],final[0]) if x[2] == 'OK')
            rejected(lambda:client.request())
        _, client = client_parts(route,v,hist,q)
        packet_y = packet[:]
        packet_y[1] = flip(packet[1])
        oracle.check(client.main(packet_y),oracle.expected(truth,'REJECT'))
        _, client = client_parts(route,v,hist,q)
        packet_old = packet[:]
        packet_old[0] = flip(packet[0])
        bad = client.main(packet_old)
        assert bad[1:] == ('INCOMPLETE',0) and all(x[8] is None for x in bad[0])
        if route in ('B3-A','B3-B','B1-compact'):
            for j in (0,18,19,52,-2):
                altered = packet[:]
                raw = bytearray(altered[3])
                raw[38+j if j>=0 else j] ^= 1
                altered[3] = bytes(raw)
                result = client_parts(route,v,hist,q)[1].main(altered)
                oracle.check(result,oracle.expected(truth,bad=dict.fromkeys(affected,'REJECT')))
        rejected(lambda:pin(v,route,seed,w.seq+1,w.version))
    return [x[8] for x in truth]


def run():
    count()
    layout, blobs = dataset([2]*4)
    worlds = {m:build(layout,4,m) for m in ('head','tree','pp')}
    for mode in ('tree','pp'):
        register_all(worlds[mode])
    t = worlds['tree']
    rejected(lambda:register(0,flip(t.records[0]),t.status[0],t.reservations[0],102))
    rejected(lambda:register(0,t.records[0],t.status[0],t.reservations[0],101))
    assert set(verify_views(worlds,blobs,91,True)) == {'PASS'}
    initial = dict(bundle(worlds,blobs))
    before = {k:(w.header,w.records.copy(),w.J) for k,w in worlds.items()}
    fresh = {m: protocol21.clone(w) for m,w in worlds.items()}
    for m in ('tree','pp'):
        fresh[m].correct({0:(100,100),1:(105,105)})
        assert before[m][:2] == (fresh[m].header,fresh[m].records)
        assert before[m][2][:64] == fresh[m].J[:64] and before[m][2][64:] != fresh[m].J[64:]
    fresh['head'].seq = fresh['tree'].seq
    fresh['head'].reset()
    assert Counter(verify_views(fresh,blobs,91,True)) == dict(PASS=4,HOLD=2,DENY=2)
    assert set(verify_views(worlds,blobs,92,False)) == {'PASS'}
    for name,(v,h) in bundle(fresh,blobs):
        if name == 'B0':
            continue
        prev,history = initial[name]
        q0 = challenge(worlds[v.mode],91)
        q0 = replace(q0,J=prev.J)
        s0, _ = client_parts(name,prev,history,q0)
        wire = s0.first(q0.wire())
        q1 = replace(q0,J=v.J)
        s1, c1 = client_parts(name,v,h,q1)
        changed = s1.first(q1.wire())
        changed[3] = p.frame(q1.tag,0,wire[3][38:])
        got = c1.main(changed)
        assert all(x[2]=='REJECT' for x in got[0])
        rejected(lambda:s1.first(q0.wire()))
    live = fresh
    for j,(act,k) in enumerate([('replace',1),('replace',1),('insert',0),('delete',4)]):
        for m in ('tree','pp'):
            w = live[m]
            prev = None if act == 'insert' else b.data(w.live[k])
            buf = None if act == 'delete' else content.block(100+j)
            z, add = protocol21.edit(w,w.header,act,k,prev,buf)
            assert all(z.records[x]==y for x,y in w.records.items())
            z.reservations = dict(w.reservations)
            if add:
                bid = max(z.hist)
                g,L,*_ = z.truth[bid]
                z.reservations[bid]=(g,L,z.records[bid][20:52],z.records[bid][52:-128])
            register_all(z)
            live[m] = z
            blobs.update(add)
        new = live['tree']
        head = p.Archive('b3','head',layout_data=(new.hist,new.live,new.tree))
        head.version,head.seq = new.version,new.seq
        head.publish()
        head.reset()
        live['head'] = head
        verify_views(live,blobs,95+j,False)
        if j == 1:
            assert b.data(new.live[1])[1] == 2
    print('PASS: 8 routes, 2 policies, 4 edits, 3 grades, wrong roots/window/signature,')
    print('stale proof, replay, content, compact fields, missing/rejected/timeout, retry retention.')


if __name__ == '__main__':
    run()
