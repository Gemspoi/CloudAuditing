"""Serialize named payloads in the benchmark layout. No audit timing."""
from pathlib import Path
import sys
from protocol21 import b, p, H
from native import layout


def size_record(data, mode):
    w = p.Archive("16384", mode, layout_data=data)
    w.version = 512
    w.publish()
    w.reset()
    items = dict(header=w.header, current=b"".join(x.data for x in w.live),
                 original=b"".join(x.data for batch in w.hist.values() for x in batch),
                 registry=b"".join(w.records.values()), policy=b"".join(w.status.values()))
    extra = sum(len(items[key]) for key in ("original", "registry", "policy"))
    assert len(w.live) == 16384 and len(w.records) == 576 and len(w.status) == 64
    assert extra == 16896*72+576*(220 if mode == "tree" else 236)+64*193
    return dict(mode=mode, N=len(w.live), slots=len(w.positions), batches=len(w.records),
                grants=len(w.status), history_B=extra, sizes_B={k:len(v) for k,v in items.items()},
                sha256={k:H(v).hex() for k,v in items.items()})


if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    image = layout(16384)
    rows = [size_record(image, mode) for mode in ("tree", "pp")]
    (out/"storage.jsonl").write_bytes("".join(b.dump(row)+"\n" for row in rows).encode())
    for row in rows:
        print(row["mode"], row["sizes_B"], row["history_B"], row["history_B"]/1024)
