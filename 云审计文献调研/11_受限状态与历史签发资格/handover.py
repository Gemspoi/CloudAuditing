"""Changing subsets under the same 32,896 byte persistent cache budget."""
from random import Random
from common import N, challenge, entries, output
from evidence import (BATCHES, World, archive_bytes, current, group, mk_archives,
                      patch, restore, verify_history)
from positions import prove, verify


def run(w, archives, s):
    cache, previous, all_previous = {}, b"", b""
    for trial in range(1, 25):
        if trial == 9:
            w.correct(0, 101, 102)
        if trial == 17:
            w.correct(0, 100, 100)
        ranks = sorted(Random(90209+trial).sample(range(N), s))
        opened, cur = current(w, ranks, challenge(s)[1])
        groups = group(opened)
        pi, _ = prove(w.tree, ranks, cache, 10)
        assert verify(w.tree.root, ranks, pi, cache, 10) == opened
        h, _ = archive_bytes(archives, groups, "alternating")
        focus, _, _ = w.prefix(groups)
        full, _, _ = w.prefix(range(BATCHES))
        patch1, patch2 = patch(previous, focus), patch(all_previous, full)
        replay1, replay2 = restore(previous, patch1), restore(all_previous, patch2)
        assert replay1 == focus and replay2 == full and max(len(focus), len(full)) <= 32896
        args = (w.master, w.message, w.trusted, w.seq, opened)
        first = verify_history(*args, replay1+h)
        second = verify_history(*args, replay2+h, catalogue=True)
        assert first == second and set(first.keys()) == set(groups)
        previous, all_previous = replay1, replay2
        common = len(h)+8+cur
        yield dict(s=s, audit=trial, hit=len(groups), affected=first.get(0, "unseen"),
                   current_B=cur, archive_seq_B=len(h)+8, on_demand_B=len(focus),
                   last_state_B=len(previous), full_state_B=len(all_previous),
                   on_demand_total_B=common+len(focus), position_total_B=common+len(focus)
                   +len(pi)-(cur-4680), last_total_B=common+len(patch1),
                   full_total_B=common+len(patch2))


if __name__ == "__main__":
    pts = entries()
    history = mk_archives(pts, "alternating")
    data = []
    for s in (1, 32, 128, 452):
        w = World(history, pts, 64, "near")
        cases = list(run(w, history, s))
        data.extend(cases)
        print(s, min(x["hit"] for x in cases), max(x["hit"] for x in cases),
              [sum(x[mode+"_total_B"] for x in cases)
               for mode in ("on_demand", "position", "last", "full")])
    output("抽样变化.csv", data)
