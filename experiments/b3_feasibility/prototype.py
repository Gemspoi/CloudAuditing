"""B3 reuses the linear tag and rank proof. No new group, tag, or signing key for B.
Only this module implements the compact archive wire format and receipt check.
"""
from bisect import bisect_left
from struct import pack, unpack
from runtime import old, p, b, F, H

RA = b'B3/receipt/tree/v1'
require = b.require


def register(k, rec, ticket, reservation, now):
    """BB, after checking unique reservation, on the independently trusted clock."""
    bid, a, lo, hi = unpack('>HHQQ', rec[:20])
    require(len(rec) == 220 and bid == k and lo <= hi == now, 'window')
    require((a, lo, rec[20:52], rec[52:92]) == reservation, 'reservation')
    require(1 <= int.from_bytes(rec[52:60], 'big') <= 256, 'batch size')
    check_ticket(a, ticket)
    p.check2(ticket[:64], p.issue('tree', k, rec[:92], ticket), rec[92:])
    # Bind the exact original evidence and the static ticket for offline inspection.
    return rec[:20]+rec[52:92]+H(RA+F+rec+ticket[:-16])


def check_ticket(a, v):
    allow, l, e, z, u = unpack('>BQQQQ', v[160:])
    require(v[128:160] == F and allow in (0, 1) and l <= z <= u <= e, 'policy')
    p.Public.from_public_bytes(p.MASTER).verify(v[64:128],
        p.tickets(a, v[:32], v[32:64], l, e, F, allow))


def encode(v, rows, part, refs, delegated):
    groups = p.group(rows, part)
    batches = list(groups)
    states = sorted({int.from_bytes(v.records[k][2:4], 'big') for k in batches})
    packed = bytearray()
    for k in batches:
        x = v.records[k]
        n = int.from_bytes(x[20:28] if delegated else x[52:60], 'big')
        packed.extend(x[2:20]+bytes([n-1])+(x[60:] if delegated else x[20:52]+x[92:]))
    packed.extend(b''.join(v.status[a] for a in states))
    packed.extend(b.siblings(v.log, batches)+b.siblings(v.policy, states))
    slots = {x[0]: v.positions[x[:2]] for xs in groups.values() for x in xs}
    raw, ref, _, _ = b.c.archive_body(v.trees, groups, slots, refs)
    return bytes(packed)+min(b'0'+raw, b'1'+ref, key=len)


def recover(n, items, r, refs):
    """Authenticate via the outer registry AFTER rebuilding each root."""
    js = [r.number() for _ in items]
    b.rt.ranks_ok(js, n)

    def visit(size, lo, i, j):
        if i == j:
            if refs is not None and r.bit():
                pos = r.number()
                require(pos < len(refs) and refs[pos][:8] == b.rt.u(size), 'reference')
                return refs[pos]
            return b.rt.ref(size, r.get(32))
        if size == 1:
            require(j == i+1 and js[i] == lo, 'slot')
            return b.rt.leaf(*items[i]).root
        half = size//2
        mid = bisect_left(js, lo+half, i, j)
        left = visit(half, lo, i, mid)
        right = visit(size-half, lo+half, mid, j)
        return b.rt.ref(size, b.rt.digest(b'I', left, right))

    return visit(n, 0, 0, len(js)), js


def validate(q, rows, part, refs, raw, delegated):
    require(q.mode == 'tree' and not q.shared, 'suite')
    groups = p.group(rows, part)
    r = b.Reader(raw)
    packed = {k: r.get(51 if delegated else 179) for k in groups}
    aids = {k: int.from_bytes(x[:2], 'big') for k, x in packed.items()}
    states = {a: r.get(193) for a in sorted(set(aids.values()))}
    # Read only the number of sibling hashes dictated by the authenticated keys.
    indices = list(groups)
    count = 0
    b.rt.ranks_ok(indices, b.LOG_N)
    for _ in range(b.LOG_N.bit_length()-1):
        parents = sorted({k >> 1 for k in indices})
        count += 2*len(parents)-len(indices)
        indices = parents
    reg = b.Reader(r.get(32*count))
    require(b.rebuild(b.S, b.GRANTS, states, r) == q.J[64:96], 'policy root')
    for a, v in states.items():
        check_ticket(a, v)
    flag = r.get(1)
    require(flag in (b'0', b'1'), 'mode')
    records, verified = {}, {}
    for k, items in groups.items():
        x = packed[k]
        a, lo, hi = unpack('>HQQ', x[:18])
        require(lo <= hi <= int.from_bytes(q.J[96:], 'big'), 'window')
        root, js = recover(1+x[18], items, r, refs if flag == b'1' else None)
        head = pack('>H', k)+x[:18]
        v = states[a]
        if delegated:
            records[k] = head+root+x[19:]
        else:
            prefix = head+x[19:51]+root
            p.check2(v[:64], p.issue('tree', k, prefix, v), x[51:])
            records[k] = prefix+x[51:]
        info = (root, a, lo, hi, *unpack('>BQQQQ', v[160:]))
        for item, j in zip(items, js, strict=True):
            verified[item] = item, j, info
    require(b.rebuild(RA if delegated else b.R, b.LOG_N, records, reg) == q.J[32:64], 'log')
    r.end()
    reg.end()
    return {i: verified[rows[i]] for i in part}


class Compact(old.Service):
    delegated = False

    def issue(self, parts, tag):
        rows = self.rows
        if self.split:
            hits = {}
            for part in parts:
                for i in part:
                    key = old.key(rows[i])
                    x = self.archive.index.get(key[:3])
                    require(x is not None and old.key(x) == key, 'revision index')
                    hits[i] = x
            rows = hits
        return [p.frame(tag, j, encode(self.archive, rows, part, self.refs, self.delegated))
                if all(rows[i][2] in self.archive.records for i in part) else b''
                for j, part in enumerate(parts)]


class Direct(p.Session):
    delegated = False

    def unit(self, ids, body, num, tag, memo=None):
        if body:
            try:
                facts = validate(self.q, self.rows, ids, self.refs,
                                 p.unframe(tag, num, body), self.delegated)
                self.got.update(facts)
                return
            except (ValueError, b.InvalidSignature) as exc:
                self.reason.append(str(exc))
        for i in ids:
            self.states[i] = p.absence(body)


class Independent(old.LogAudit):
    def collect(self, tag, parts, packets):
        require(len(parts) == len(packets), 'history count')
        for j, (part, raw) in enumerate(zip(parts, packets, strict=True)):
            if raw:
                try:
                    got = validate(self.q, self.rows, part, self.refs, p.unframe(tag, j, raw), False)
                    delta = {old.key(x): (x, slot, fact) for x, slot, fact in got.values()}
                    expected = {old.key(self.rows[i]) for i in part}
                    require(len(delta) == len(part) and expected == delta.keys()
                            and expected.isdisjoint(self.facts), 'join')
                    self.facts.update(delta)
                    continue
                except (ValueError, b.InvalidSignature):
                    pass
            for i in part:
                self.states[i] = p.absence(raw)
