"""Li [10] only. Five warm-ups per size, then 30 rounds in rotating order.

The timed call boundaries and implementation come from li.py. Preserve the
original split-run files and compare every shared, deterministic proof to them.
"""
import ctypes as ct
import gc
import hashlib
import json
import time
from datetime import datetime, timezone
from types import SimpleNamespace

from li import (Li, fixtures, HERE, RAW, N, GRID, GAMMA, H, b, p, tick, host,
                content, layout, warm_check)

assert __debug__
WARM = range(95, 100)
SEEDS = range(100, 130)


def order(i):
    start = i % len(GRID)
    return GRID[start:] + GRID[:start]


def cpu_sample():
    # GetSystemTimes kernel time includes idle time. Only aggregate counters.
    idle, kernel, user = ct.c_uint64(), ct.c_uint64(), ct.c_uint64()
    if not ct.windll.kernel32.GetSystemTimes(ct.byref(idle), ct.byref(kernel), ct.byref(user)):
        raise ct.WinError()
    return idle.value, kernel.value + user.value


def busy(first, last):
    return 100 * (1 - (last[0]-first[0]) / (last[1]-first[1]))


def quiet_start():
    # Check for a quiet interval before warm-up, never filter a timed result.
    checks = []
    for _ in range(30):
        t = cpu_sample()
        time.sleep(1)
        checks.append(busy(t, cpu_sample()))
        if len(checks) >= 3 and max(checks[-3:]) < 20:
            return checks
    raise RuntimeError(f'Busy before warm-up, no samples taken: {checks}')


def now():
    return datetime.now(timezone.utc).isoformat()


def run():
    out, info = RAW/'li30.jsonl', RAW/'li30-machine.json'
    if out.exists() or info.exists():
        raise FileExistsError('Use a new BENCH20_OUT to repeat this run')
    meta = host()
    prev = json.loads((fixtures/'li-machine.json').read_text('utf8'))
    if RAW.resolve() == fixtures.resolve():
        assert meta['environment'] == prev['environment']
        assert meta['source_sha256'] == prev['source_sha256']
    meta['source_sha256']['li_repeat.py'] = H((HERE/'li_repeat.py').read_bytes()).hex()
    meta.update(start_utc=now(), n=N, block_bytes=4096, gamma=GAMMA, layout_seed=41172,
                encoding=prev['encoding'], paper=prev['paper'], warm_seeds=list(WARM),
                seeds=list(SEEDS), rotation='left by (seed-100) mod 4', warm={})
    live = layout(N)[1]
    blocks = [content.block(*b.data(x)[:2]) for x in live]
    assert len(blocks) == N and all(len(block)==4096 for block in blocks)
    meta['file_sha256'] = hashlib.sha256(b''.join(blocks)).hexdigest()
    assert meta['file_sha256'] == prev['file_sha256']
    w = SimpleNamespace(J=b'', mode='pp', live=live)
    queries = {(s, seed): p.challenge(w, seed, s=s, order='sorted')
               for s in GRID for seed in (*WARM, *SEEDS)}
    old = {(r['s'],r['seed']):r for r in map(json.loads, (fixtures/'li.jsonl').read_text('utf8').splitlines())}
    assert len(old)==60
    for key, r in old.items():
        assert H(queries[key].wire()[55:]).hex() == r['ranks_hash']
    print('Same file and 60 shared tapes. Building the original offline fixture.', flush=True)
    obj = Li(blocks)
    meta['reference_sha256'] = [H(buf).hex() for buf in obj.ref]
    assert meta['reference_sha256'] == prev['reference_sha256']
    meta['pre_warm_cpu_busy_pct'] = quiet_start()
    print('Pre-warm CPU busy, last 3 seconds:', meta['pre_warm_cpu_busy_pct'][-3:], flush=True)
    # Four normal rounds plus the original validation warm-up, all untimed.
    for i, seed in enumerate(WARM):
        for s in order(i):
            req, _ = obj.challenge(queries[s, seed], seed)
            if seed == 99:
                digest = warm_check(obj, req)
                assert digest == prev['warm'][str(s)]
            else:
                msg = obj.prove(req)
                assert obj.verify(req, msg) == (True, ()) and msg[80:-192] == obj.ref[req[2]]
                digest = H(msg).hex()
            meta['warm'].setdefault(str(s), []).append(digest)
    print('5 warm-ups per size passed. Timing 30 rotating rounds.', flush=True)
    results = []
    meta['measurement_start_utc'] = now()
    before = cpu_sample()
    for i, seed in enumerate(SEEDS):
        for position, s in enumerate(order(i)):
            ref = queries[s, seed]
            req, buf = obj.challenge(ref, seed)
            gc.collect()
            start = tick()
            msg = obj.prove(req)
            middle = tick()
            ok, errors = obj.verify(req, msg)
            stop = tick()
            j = req[2]
            tc = msg[80:-192]
            assert ok and not errors and tc == obj.ref[j]
            assert len(buf) == s*34 + 1 + 32*N
            row = dict(case=str(N), N=N, route='li', seed=seed, s=s, row=j,
                       round=i+1, position=position+1,
                       gen_ns=middle-start, ver_ns=stop-middle, accepted=ok,
                       up=len(buf), down=len(msg), tree_B=len(tc), other_B=len(msg)-len(tc),
                       proof_hash=H(msg).hex(), tree_sha256=H(tc).hex(), weight_bits=255,
                       ranks_hash=H(ref.wire()[55:]).hex())
            if (s,seed) in old:
                assert all(row[k]==v for k,v in old[s,seed].items() if k not in ('gen_ns','ver_ns'))
            results.append(row)
    meta['measurement_cpu_busy_pct'] = busy(before, cpu_sample())
    meta['end_utc'] = now()
    assert len(results)==120
    with out.open('x', encoding='utf8', newline='\n') as f:
        f.writelines(b.dump(row)+'\n' for row in results)
    with info.open('x', encoding='utf8', newline='\n') as f:
        f.write(json.dumps(meta, indent=2)+'\n')
    print('120/120 accepted. All 60 shared proof digests match the earlier run.')
    print('CPU busy percent, including this benchmark:', meta['measurement_cpu_busy_pct'])


if __name__ == '__main__':
    run()
