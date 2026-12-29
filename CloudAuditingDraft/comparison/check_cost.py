"""Reprice public wire fields on the existing 120 PP samples. No crypto timing."""
from pathlib import Path
import argparse
import csv
import io
import json
from statistics import median

HERE = Path(__file__).resolve().parent
ARCHIVE = HERE.parents[1] / "云审计文献调研" / "18_第三章独立投稿核验" / "results" / "main"


def observations():
    with (HERE.parent / "data" / "speed18.csv").open(encoding="utf-8-sig") as f:
        table = {(r["case"], int(r["seed"])): r for r in csv.DictReader(f) if r["route"] == "joint"}
    assert len(table) == 120
    for (case, seed), paper in sorted(table.items()):
        path = ARCHIVE / f"speed_{case}_452_0_{seed}.jsonl"
        lines = [json.loads(line) for line in path.read_text("utf8").splitlines()]
        pp = [z for z in lines if z["route"] in ("batch", "stored", "joint")]
        assert len(pp) == 3 and {z["route"] for z in pp} == {"batch", "stored", "joint"}
        [r] = [z for z in pp if z["route"] == "joint"]
        assert r["seed"] == seed and r["case"] == case and r["h"] == 1 and not r["shared"]
        assert r["s"] == 452 and r["up"] == 15423 and r["down"] == int(paper["down"])
        assert all(not any(z["errors"]) and z["cy"] == "PASS" and z["covered"] == 452 for z in pp)
        assert len({(z["wire"], z["pi"], z["challenge"], z["sample_sha"], z["pin"], z["A"]) for z in pp}) == 1
        m, a = r["hit"], r["g"]
        assert r["counts"] == [m] and 0 < a <= m <= r["s"]
        old = 236*m + 193*a
        residual = r["frames"][3] - 86 - r["s"] - old
        assert residual >= 0 and residual % 32 == 0 and sum(r["frames"]) == r["down"]
        # A positive delta is an application-layer saving in bytes. Each
        # hypothetical archive below includes the extra 80-byte content proof.
        # G1 signatures 48 B, two G2 keys 192 B. The signed header stays Ed.
        full = 204*m + 305*a
        seen = 108*m + 257*a + 48
        first = seen + 48*m
        # Compare against 96 B signatures / 48 B public keys, and an
        # attested-facts control with the original Ed25519 public keys.
        small_pk = 108*m + 161*a + 96
        trust = 108*m + 129*a
        assert old - full == 32*m - 112*a
        assert old - seen == 128*m - 64*a - 48
        assert old - first == 80*m - 64*a - 48
        assert old - small_pk == 128*m + 32*a - 96
        yield dict(case=case, seed=seed, challenge=r["challenge"], m=m, a=a,
                   boundary=residual//32, old_down=r["down"], old_history=r["frames"][3],
                   sig_only=128*m+64*a-48, extra_keys=128*a, mask=80,
                   full=old-full-80, first=old-first-80, seen=old-seen-80,
                   small_pk=old-small_pk-80, trust=old-trust-80,
                   hashes=2*m+a, pp_pairs=m+2, separate_pairs=m+2*a+4,
                   fused_pairs=m+2*a+3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export", type=Path, help="Write to a new CSV. Never replace an existing file.")
    args = parser.parse_args()
    rows = list(observations())
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=rows[0], lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    if args.export:
        with args.export.open("x", newline="", encoding="utf-8") as f:
            f.write(out.getvalue())
    else:
        assert (HERE / "wire_delta.csv").read_text("utf8") == out.getvalue()
        print("120 archived PP samples and wire_delta.csv verified")
    for name in ("old", "cross", "mixed", "single"):
        sample = [r for r in rows if r["case"] == name]
        assert {x["seed"] for x in sample} == set(range(100, 130))
        print(name, {k: median(r[k] for r in sample) for k in sample[0] if k not in ("case","seed","challenge")})
        print("seen % of down (median of paired ratios)", median(100*r["seen"]/r["old_down"] for r in sample))
        for k in ("full", "first", "seen"):
            x = [r[k] for r in sample]
            print(k, min(x), max(x), "positive",sum(v>0 for v in x))


if __name__ == "__main__":
    main()
