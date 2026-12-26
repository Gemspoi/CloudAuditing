"""Reuse the archived, immutable round-12 batches. Keep output local to round 13."""
import csv
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"12_交错签发与频繁插删"))
from base12 import N, rt, Reader, FILE, PARAMS, entries, now, ORDER, block, answer, check_content
from admission import Ledger, header, qualify, group, archive_claims
from opening import PARAM_ID, opening, check
from traces import SEEDS, PATTERNS, events
from adaptive12 import sequence
from bench import challenge

DOMAIN = rt.digest(b"dir13/v1",FILE,PARAMS,PARAM_ID,b"archive12/one-generation")
LIMIT = 1024*256


def output(name,rows):
    with (HERE/(name+".csv")).open("w",encoding="utf-8-sig",newline="") as f:
        w = csv.DictWriter(f,fieldnames=rows[0],lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def initial_refs():
    return [(i%64)*256+i//64 for i in range(N)]


def inserted(j,width=16):
    if not 1<=width<=256:
        raise ValueError("batch size")
    a = (64+j//width)*256+j%width
    if a>=LIMIT:
        raise ValueError("archive capacity")
    return a


def changes(pattern,n,seed=41172,width=16):
    stream = sequence(pattern,seed) if pattern=="switch" else events(pattern,n,seed)
    for j,(d,i) in enumerate(stream):
        if j>=n:
            break
        yield (d,i,inserted(j,width))
