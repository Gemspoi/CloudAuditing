"""Use the same deterministic block and public group fixtures as rounds 10 and 11."""
import sys
import csv
from pathlib import Path
from time import perf_counter_ns

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "11_受限状态与历史签发资格"))
from common import N, rt, small, Reader, read_leaf, entries
from content import ORDER, Point, PARAMS, block
from audit import answer, check_content, Issuer, Context, FILE, Public, credentials, check_signatures
from positions import prove, verify


def now():
    return perf_counter_ns()/1e6


def output(name, data):
    with (HERE / (name+".csv")).open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=data[0], lineterminator="\n")
        w.writeheader()
        w.writerows(data)
