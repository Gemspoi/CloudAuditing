"""Comparison of original-slot proofs and admission evidence. Execute from round 11."""
from statistics import median
from random import Random
from time import perf_counter_ns
from common import N, challenge, entries, output
from evidence import (BATCHES, RECORD, STATUS, World, archive_bytes, classify, current, group,
                      mk_archives, patch, restore, verify_history)


def combinations(points, archives, retention):
    runs = []
    for k in (1, 4, 16, 64):
        for layout in ("near", "spread"):
            w = World(archives, points, k, layout)
            opened, cur = current(w, *challenge(452))
            groups = group(opened)
            assert len(groups) == BATCHES and cur == 91877
            h, slot = archive_bytes(archives, groups, retention)
            packets, measures = {}, {True: [], False: []}
            for single in (True, False):
                prefix, log, state = w.prefix(groups, single)
                packets[single] = (prefix + h, log, state)
            for rep in range(6):
                for single in ((True, False) if rep % 2 else (False, True)):
                    stream = packets[single][0]
                    start = perf_counter_ns()
                    verdicts = verify_history(w.master, w.message, w.trusted, w.seq, opened,
                                              stream, single)
                    elapsed = (perf_counter_ns()-start)/1e6
                    assert set(verdicts.values()) == {"PASS"}
                    if rep:
                        measures[single].append(elapsed)
            for mode, (stream, log, state) in packets.items():
                runs.append(dict(retention=retention, layout=layout, keys=k,
                                 method="individual" if mode else "shared", batches=len(groups),
                                 current_B=cur, seq_B=8, record_B=RECORD*BATCHES,
                                 credential_B=STATUS*k, log_path_B=log, status_path_B=state,
                                 slot_B=slot, archive_path_B=len(h)-slot, extra_B=len(stream)+8,
                                 total_B=cur+len(stream)+8, median_ms=median(measures[mode]),
                                 **{f"run{i+1}_ms": ms for i, ms in enumerate(measures[mode])}))
    return runs


def repeated(points, archives, layout):
    w = World(archives, points, 64, layout)
    saved = b""
    rows = []
    for i in range(1, 25):
        # Reclassifications only. No modification of data or signed history.
        if i == 9:
            w.correct(0, 101, 102)
        if i == 17:
            w.correct(0, 100, 100)
        ranks = sorted(Random(90209 + i).sample(range(N), 452))
        opened, cur = current(w, ranks, challenge(452)[1])
        groups = group(opened)
        assert len(groups) == 64
        prefix, _, _ = w.prefix(groups)
        h, _ = archive_bytes(archives, groups, "alternating")
        wire = patch(saved, prefix)
        candidate = restore(saved, wire)
        assert candidate == prefix
        start = perf_counter_ns()
        result = verify_history(w.master, w.message, w.trusted, w.seq, opened, candidate+h)
        elapsed = (perf_counter_ns()-start)/1e6
        assert result[0] == ("PASS" if i < 9 else "HOLD" if i < 17 else "DENY")
        assert all(v == "PASS" for b, v in result.items() if b != 0)
        saved = candidate
        rows.append(dict(layout=layout, audit=i, seq=w.seq, current_B=cur, cache_B=len(saved),
                         seq_B=8, archived_B=len(h), sent_prefix_B=len(wire),
                         no_cache_B=cur+8+len(prefix)+len(h), cached_B=cur+8+len(wire)+len(h),
                         verdict0=result[0], affected=len(groups[0]), history_ms=elapsed))
    return rows


def windows():
    # Synthetic integer times. An oracle that knows when an incident started is not assumed.
    rows = []
    for uncertain in (0, 8, 32):
        for interval in (1, 4, 16, 64):
            for lag in (0, 2, 8):
                counts = {"PASS": 0, "HOLD": 0, "DENY": 0}
                # Average over all release phases to avoid aligning every cutoff to an issue.
                for trial in range(128*interval):
                    phase, pos = divmod(trial, 128)
                    actual = 64+pos
                    lo, hi = (actual-phase)//interval*interval+phase, actual+lag
                    v = classify(0, 256, 128, 128+uncertain, lo, hi)
                    if v == "PASS":
                        assert actual < 128
                    if v == "DENY":
                        assert actual >= 128+uncertain
                    counts[v] += 1
                rows.append(dict(unknown=uncertain, cadence=interval, lag=lag,
                                 releases=128//interval, phases=interval, **counts))
    return rows


def main():
    points = entries()
    cases, cache = [], []
    for name in ("all", "suffix", "alternating"):
        archive = mk_archives(points, name)
        cases.extend(combinations(points, archive, name))
        print(name, len(cases), cases[-2]["total_B"], cases[-1]["total_B"])
        if name == "alternating":
            for layout in ("near", "spread"):
                cache.extend(repeated(points, archive, layout))
    output("历史复核.csv", cases)
    output("资格缓存.csv", cache)
    output("时间边界.csv", windows())


if __name__ == "__main__":
    main()
