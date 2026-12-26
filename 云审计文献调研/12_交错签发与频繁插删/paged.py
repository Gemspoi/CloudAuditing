"""Order-statistic AVL over bounded pages. In each lane, occupied slots form a prefix."""
from bisect import bisect_left
from struct import unpack
from base12 import rt, small, read_leaf, Reader, now
from opening import B, commit, change, value

from ring import Ring, Hybrid, sequence

LANES = (1, 16, 256, 257, 258)
WIDTHS = {1:0,16:10,256:32,257:1,258:33}


def encode_counts(counts):
    m = len(counts)
    if m == 1:
        return b""
    bits = (B//m).bit_length()
    x = sum(v << (bits*i) for i, v in enumerate(counts))
    return x.to_bytes(bits*m//8, "little")


def positions(size, layout, m):
    if m not in LANES or not 0 < size <= B:
        raise ValueError("size")
    if m == 1:
        return range(size)
    if m in (257,258):
        return sequence(size,layout,m)
    cap = B//m
    bits = cap.bit_length()
    x = int.from_bytes(layout, "little")
    live = []
    for j in range(m):
        n = (x>>(j*bits)) & ((1<<bits)-1)
        if n > cap:
            raise ValueError("count")
        live.extend(range(j*cap,j*cap+n))
    if len(live) != size:
        raise ValueError("occupancy")
    return live


def page_ref(size, m, meta):
    return rt.ref(size,rt.digest(b"page12",rt.u(m),rt.u(size),meta))


class LinearPage:
    def __init__(self, rows, m, timed):
        self.m, self.cap = m, B//m
        self.lanes = [rows[len(rows)*i//m:len(rows)*(i+1)//m] for i in range(m)]
        self.timed = timed
        self.n = len(rows)
        self.vec = [0]*B
        for j, lane in enumerate(self.lanes):
            for k, leaf in enumerate(lane):
                self.vec[j*self.cap+k] = value(leaf,b"P") if timed else leaf.data
        self.c = commit(self.vec) if timed else None

    def rows(self):
        return [x for lane in self.lanes for x in lane]

    def node(self):
        raw = self.c.compress() + encode_counts(list(map(len,self.lanes)))
        return rt.Node(self.n,1,page_ref(self.n,self.m,raw),raw,self,None)

    def edit(self, rank, leaf):
        ins = leaf is not None
        if rank == self.n and ins:
            j, pos = self.m-1, len(self.lanes[-1])
        else:
            j, pos = 0, rank
            while pos >= len(self.lanes[j]):
                pos -= len(self.lanes[j])
                j += 1
        i = j
        if ins:
            self.lanes[j].insert(pos,leaf)
            if len(self.lanes[j]) > self.cap:
                for step in range(1,self.m):
                    if j+step < self.m and len(self.lanes[j+step]) < self.cap:
                        i = j+step
                        break
                    if j-step >= 0 and len(self.lanes[j-step]) < self.cap:
                        i = j-step
                        break
                if i == j:
                    raise ValueError("full page")
                if i > j:
                    for a in range(j,i):
                        self.lanes[a+1].insert(0,self.lanes[a].pop())
                else:
                    for a in range(j,i,-1):
                        self.lanes[a-1].append(self.lanes[a].pop(0))
        else:
            self.lanes[j].pop(pos)
        self.n += 1 if ins else -1
        edits = []
        for a in range(min(i,j),max(i,j)+1):
            for k in range(self.cap):
                at = a*self.cap+k
                v = 0
                if k < len(self.lanes[a]):
                    x = self.lanes[a][k]
                    v = value(x,b"P") if self.timed else x.data
                if self.vec[at] != v:
                    edits.append((at,self.vec[at],v))
                    self.vec[at] = v
        if self.timed:
            self.c = change(self.c,edits)
        return len(edits)


def Page(rows, m, timed, endpoint=False):
    if m==259:
        return Hybrid(rows,257 if endpoint else 258,timed)
    return (Ring if m>256 else LinearPage)(rows,m,timed)


def splice(node, rank, new):
    if node.h == 1:
        assert rank == 0
        return new
    l, r = node.l, node.r
    if rank < l.size:
        l = splice(l,rank,new)
    else:
        r = splice(r,rank-l.size,new)
    return rt.balance(l,r) if l and r else l or r


class Pages:
    def __init__(self, rows, m, timed=True):
        assert m in LANES+(259,)
        self.m, self.timed = m, timed
        count = (len(rows)+191)//192
        self.pages = [Page(rows[len(rows)*i//count:len(rows)*(i+1)//count],m,timed)
                      for i in range(count)]
        if timed:
            def build(a):
                if len(a) == 1:
                    return a[0].node()
                k = len(a)//2
                return rt.join(build(a[:k]),build(a[k:]))
            self.tree = build(self.pages)
        self.splits = self.merges = self.balance = 0
        self.writes = []
        self.times = []

    def edit(self, rank, leaf):
        start = now()
        k, low = 0, 0
        while k+1 < len(self.pages) and rank >= low+self.pages[k].n:
            low += self.pages[k].n
            k += 1
        p = self.pages[k]
        if leaf is not None and p.n == B:
            rows = p.rows()
            rows.insert(rank-low,leaf)
            # Only the outer child at a file end uses a contiguous gap.
            fresh = [Page(rows[:128],self.m,self.timed,rank==0),
                     Page(rows[128:],self.m,self.timed,k==len(self.pages)-1 and rank-low==B)]
            self.pages[k:k+1] = fresh
            if self.timed:
                self.tree = splice(self.tree,low,rt.join(fresh[0].node(),fresh[1].node()))
            changes = B+1
            self.splits += 1
        elif leaf is None and p.n == 64 and len(self.pages)>1:
            if k == len(self.pages)-1:
                k -= 1
                low -= self.pages[k].n
            a, b = self.pages[k:k+2]
            rows = a.rows()+b.rows()
            rows.pop(rank-low)
            if len(rows)<=192:
                fresh = [Page(rows,self.m,self.timed)]
                self.merges += 1
            else:
                mid = len(rows)//2
                fresh = [Page(z,self.m,self.timed) for z in (rows[:mid],rows[mid:])]
                self.balance += 1
            self.pages[k:k+2] = fresh
            if self.timed:
                self.tree = splice(self.tree,low+a.n,None)
                v = fresh[0].node() if len(fresh)==1 else rt.join(fresh[0].node(),fresh[1].node())
                self.tree = splice(self.tree,low,v)
            changes = len(rows)
        else:
            changes = p.edit(rank-low,leaf)
            if self.timed:
                self.tree = splice(self.tree,low,p.node())
        self.writes.append(changes)
        self.times.append(now()-start)

    def confirm(self, model, rebuild=False):
        assert [x for p in self.pages for x in p.rows()] == model
        for page in self.pages:
            if page.m > 256:
                assert positions(page.n,page.layout(),page.m) == page.slots
        assert all(64 <= p.n <= B for p in self.pages) or len(self.pages)==1
        if self.timed:
            def visit(n):
                if n.h == 1:
                    assert n.root == n.l.node().root
                    if rebuild:
                        assert commit(n.l.vec) == n.l.c
                    return [n.l]
                assert abs(n.l.h-n.r.h)<=1 and rt.join(n.l,n.r).root == n.root
                return visit(n.l)+visit(n.r)
            assert visit(self.tree) == self.pages and self.tree.size == len(model)

def prove_pages(view,ranks):
    rt.ranks_ok(ranks,view.tree.size)
    buf, vectors = bytearray(), []

    def walk(node,lo,a,b):
        if a==b:
            buf.extend(node.root[8:])
        elif node.h == 1:
            buf.extend(b"\x00"+node.data)
            items = node.l.rows()
            vectors.append(node.l.vec)
            for rank in ranks[a:b]:
                buf.extend(small(items[rank-lo].data))
        else:
            buf.extend(rt.varint(node.l.size))
            mid = lo+node.l.size
            j = bisect_left(ranks,mid,a,b)
            walk(node.l,lo,a,j)
            walk(node.r,mid,j,b)
    walk(view.tree,0,0,len(ranks))
    return bytes(buf),vectors


def read_pages(root,ranks,packet,m):
    if len(root)!=40 or m not in LANES+(259,):
        raise ValueError("root")
    n = unpack(">Q",root[:8])[0]
    rt.ranks_ok(ranks,n)
    r, opened, claims = Reader(packet), [], []

    def walk(size,lo,a,b,depth):
        if depth > 96:
            raise ValueError("depth")
        if a==b:
            return rt.ref(size,r.get(32))
        left = r.number()
        if not left:
            raw = r.get(48)
            marker = r.get(1) if m==259 else b""
            code = (257+marker[0]) if marker else m
            if code not in WIDTHS:
                raise ValueError("layout marker")
            layout = r.get(WIDTHS[code])
            slots = positions(size,layout,code)
            terms = []
            for rank in ranks[a:b]:
                leaf = read_leaf(r)
                opened.append(unpack(">QQQ48s",leaf.data))
                terms.append((slots[rank-lo],value(leaf,b"P")))
            # Ranks follow the page cursor, the aggregate transcript follows physical coordinates.
            claims.append((raw,sorted(terms)))
            return page_ref(size,m,raw+marker+layout)
        if left>=size:
            raise ValueError("split")
        mid = lo+left
        j = bisect_left(ranks,mid,a,b)
        return rt.ref(size,rt.digest(b"I",walk(left,lo,a,j,depth+1),
                                      walk(size-left,mid,j,b,depth+1)))

    if walk(n,0,0,len(ranks),0)!=root or len(opened)!=len(ranks):
        raise ValueError("page root")
    r.end()
    return opened,claims
