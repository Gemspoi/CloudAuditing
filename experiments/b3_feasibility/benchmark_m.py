"""Experiment 1. Stratified batch counts, both credential maps, paired challenges."""
from runtime import *
from theory import bounds
import gc


def elapsed(route, obj, w, base, truth, *, fields=True):
    v, history = obj
    seed = int.from_bytes(base.sid[:8], 'big')
    J, rec = pin(v, route, seed, w.seq, w.version)
    q = replace(base, J=J, mode=v.mode)
    req = q.wire()
    OPS.clear()
    t = tick()
    service, client = client_parts(route, v, history, q)
    start = tick()
    wire = service.first(req)
    mid = tick()
    result = client.main(wire)
    end = tick()
    if route == 'B0':
        assert result == ([], 'PASS', 1)
    else:
        oracle.check(result, oracle.expected(truth))
    bs = sorted({x[9] for x in truth})
    gs = sorted({x[5] for x in truth})
    m, g = len(bs), len(gs)
    pp = v.mode == 'pp'
    assert OPS['verify'] == 3+(0 if route == 'B0' else g+(0 if route=='B3-A' else 2*m))
    assert OPS['msm1'] == 2 and OPS['msm1_terms'] == len(truth)+133
    assert OPS['ml'] == (m+2 if pp else 0) and OPS['fe'] == OPS['e1'] == int(pp)
    assert OPS['msm2'] == m*pp and OPS['msm2_terms'] == len(truth)*pp
    assert OPS['open_msm'] == int(pp and any(len(w.hist[k]) > 1 for k in bs))
    down = sum(map(len, wire))
    record = dict(rec, route=route, m=m, g=g, up=len(req), down=down,
                  init_ns=start-t, gen_ns=mid-start, ver_ns=end-mid,
                  total_ns=end-start, ok=result[2], cy=result[1],
                  challenge=H(req[55:]).hex(), proof=H(b''.join(wire)).hex(),
                  ops={x:OPS[x] for x in ('verify','msm1','msm1_terms','open_terms',
                      'open_msm','msm2','msm2_terms','e1','ml','fe','pair')})
    if fields:
        h = route != 'B0'
        log = len(b.siblings(history.log, bs)) if h else 0
        pol = len(b.siblings(history.policy, gs)) if h else 0
        one = (51 if route == 'B3-A' else 179 if route in ('B3-B','B1-compact')
               else 236 if pp else 220)
        record.update(directory=len(wire[0])-38-337, y=len(wire[1])-38, head=337,
                      frames=(2+h)*38, receipts=int(route=='B3-A')*32*m,
                      signatures=128*m if h and route != 'B3-A' else 0,
                      batch_records=h*one*m, tickets=h*193*g, log_path=log, policy_path=pol,
                      slots_opening=len(wire[3])-38-one*m-193*g-log-pol if h else 0,
                      report=old.digest(result))
    return record


def rotate(paths, i):
    k = i % len(paths)
    paths = paths[k:] + paths[:k]
    return paths[::-1] if i//len(paths) % 2 else paths


def check_wire(rows, expected):
    d = {r['route']:r for r in rows}
    for r in rows:
        route = r['route']
        t = 'Tree' if 'Tree' in route else 'PP' if 'PP' in route else 'A' if route == 'B3-A' else (
            'B0' if route == 'B0' else 'B')
        assert r['up'] == 15423 and r['down'] == expected[t], (route,r,expected)
        assert r['directory'] == expected['dir'] and r['g'] == expected['g']
        if t == 'PP':
            assert r['ops']['open_terms'] == expected['G']
    for a, z in [('B1-Tree','B2-Tree'),('B1-PP','B2-PP'),('B1-compact','B3-B')]:
        assert d[a]['proof'] == d[z]['proof']
    assert len({x['report'] for x in rows if x['route'] != 'B0'}) == 1


def run(dest, start=0, step=1):
    count()
    layout, blobs = dataset(WIDTHS)
    with (dest/f'm-{start}.jsonl').open('x',encoding='utf8',newline='\n') as fp:
        for grow in (False, True):
            worlds = {mode:build(layout, 256 if grow else 4, mode) for mode in ('head','tree','pp')}
            for mode in ['tree','pp']:
                w = worlds[mode]
                reg = register_all(w)
                if start == 0:
                    (dest/f'reg-{grow}-{mode}.json').write_text(json.dumps(reg,indent=2),'utf8')
                w.correct({a: ((5000,101,100)[a%3],)*2 for a in w.status})
            worlds['head'].seq = worlds['tree'].seq
            worlds['head'].reset()
            objects = dict(bundle(worlds,blobs))
            w = worlds['tree']
            jobs = [(j, m) for j in range(REPS) for m in MS]
            Random(SEED+int(grow)).shuffle(jobs)
            jobs = [(-1, m) for m in MS]+jobs[start::step]
            for i, (j, m) in enumerate(jobs):
                seed = SEED+j
                ranks, slots = allocation(m, seed)
                base = challenge(w, seed, ranks)
                base = replace(base, sid=H(pack('>IHB',seed,m,grow))[:16])
                truth = oracle.truth(w,base)
                expected = bounds(m, seed, grow)
                assert sorted(slots) == sorted({x[9] for x in truth})
                gc.collect()
                gc.disable()
                rows = [dict(elapsed(route,objects[route],w,base,truth),
                             grow=grow,seed=seed,pos=i2,worker=start,Af=expected['Af'])
                        for i2,route in enumerate(rotate(ROUTES, j+MS.index(m)*3+int(grow)))]
                gc.enable()
                check_wire(rows, expected)
                if j >= 0:
                    for row in rows:
                        write(fp,row)
                    fp.flush()
                if i%10 == 0:
                    print('m',start,grow,i,len(jobs),m,round(sum(x['total_ns'] for x in rows)/1e6),flush=True)
            del objects, worlds


if __name__ == '__main__':
    run(Path(sys.argv[1]), *map(int,sys.argv[2:]))
