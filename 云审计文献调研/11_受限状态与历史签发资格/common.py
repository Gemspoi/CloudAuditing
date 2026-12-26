"""Shared fixtures. Load round 10 without modifying it."""
from pathlib import Path
import csv
import sys
from struct import unpack

HERE = Path(__file__).resolve().parent
PREV = HERE.parent / "10_公开审计与签发基线"
sys.path.insert(0, str(PREV))
import ranktree as rt
from content import N, entries
from bench import challenge

if not __debug__:
    raise RuntimeError("Run without -O, validation uses asserts")


def output(name, rows):
    with (HERE / name).open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys(), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


class Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0
        self.flags = 0
        self.remain = 0

    def get(self, size):
        self.pos += size
        if size < 0 or self.pos > len(self.data):
            raise ValueError("truncated")
        return self.data[self.pos - size:self.pos]

    def number(self):
        value = 0
        start = self.pos
        for shift in range(0, 63, 7):
            b = self.get(1)[0]
            value |= (b & 127) << shift
            if b < 128:
                if rt.varint(value) != self.data[start:self.pos]:
                    raise ValueError("nonminimal")
                return value
        raise ValueError("out of range")

    def bit(self):
        if not self.remain:
            self.flags = self.get(1)[0]
            self.remain = 8
        self.remain -= 1
        bit = self.flags & 1
        self.flags >>= 1
        return bit

    def end(self):
        if self.pos != len(self.data) or self.flags:
            raise ValueError("trailing data or nonzero padding")


def small(data):
    return b"".join(map(rt.varint, unpack(">QQQ", data[:24]))) + data[24:]


def read_leaf(reader):
    return rt.leaf(reader.number(), reader.number(), reader.number(), reader.get(48))
