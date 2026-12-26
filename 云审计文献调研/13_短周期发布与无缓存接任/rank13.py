"""Authenticated sequence of immutable (batch,slot) references and update witnesses."""
from bisect import bisect_left
from struct import pack
from base13 import rt, Reader, LIMIT, DOMAIN

HASH, BRANCH, PAGE = 0,1,2


def payload(xs):
    # Canonical raw page. The optional transport codec never changes this commitment.
    return b"".join(x.to_bytes(3,"big") for x in xs)


def stripe(x):
    # Known initial round-robin layout, with a predictable successor for that segment.
    return x+256 if x>>8<63 else (x&255)+1


def encode(xs,codec):
    raw = payload(xs)
    if not codec:
        return raw
    # Fixed 18-bit references or runs of a unit stride or a 64-batch stripe.
    bits = 0
    for x in xs:
        bits = (bits<<18)|x
    dense = bytes([0])+bits.to_bytes((18*len(xs)+7)//8,"big")
    runs = bytearray([1])
    j = 0
    while j<len(xs):
        a = xs[j]
        striped = a<16384 and j+1<len(xs) and xs[j+1]==stripe(a) and a!=16383
        k = j+1
        while k<len(xs) and k-j<128:
            prev = xs[k-1]
            if striped and prev>=16383:
                break
            if xs[k]!=(stripe(prev) if striped else prev+1):
                break
            k += 1
        runs.extend(bytes([128*striped+k-j-1])+a.to_bytes(3,"big"))
        j = k
    return min(dense,bytes(runs),key=len)


def decode(r,n,codec):
    if not 1<=n<=256:
        raise ValueError("leaf length")
    start = r.pos
    xs = []
    if not codec:
        xs = [int.from_bytes(r.get(3),"big") for _ in range(n)]
    else:
        tag = r.get(1)[0]
        if tag==0:
            z = int.from_bytes(r.get((18*n+7)//8),"big")
            xs = [(z>>(18*i))&(LIMIT-1) for i in reversed(range(n))]
        elif tag==1:
            while len(xs)<n:
                ctl = r.get(1)[0]
                y = int.from_bytes(r.get(3),"big")
                if y>=LIMIT or len(xs)+(ctl&127)+1>n:
                    raise ValueError("run")
                xs.append(y)
                for _ in range(ctl&127):
                    y = stripe(y) if ctl&128 else y+1
                    xs.append(y)
        else:
            raise ValueError("codec")
    if len(set(xs))!=n or max(xs)>=LIMIT or r.data[start:r.pos]!=encode(xs,codec):
        raise ValueError("noncanonical page")
    return tuple(xs)


class Node:
    __slots__ = ("n","height","left","right","items","digest")

    def __init__(self,n,h,left=None,right=None,items=None,digest=None):
        self.n,self.height,self.left,self.right,self.items,self.digest = n,h,left,right,items,digest

    def stamp(self,meter=None):
        if self.digest is None:
            raw = b"L13"+payload(self.items) if self.items is not None else (
                b"B13"+self.left.stamp(meter)+self.right.stamp(meter))
            self.digest = rt.digest(raw)
            if meter is not None:
                meter[0] += 1
                meter[1] += len(raw)
        return pack(">IB",self.n,self.height)+self.digest

    def root(self,cap,mark,meter=None):
        return rt.ref(self.n,rt.digest(b"head13",DOMAIN,pack(">HI",cap,mark),self.stamp(meter)))


def page(xs):
    return Node(len(xs),1,items=tuple(xs))


def pair(a,b):
    if abs(a.height-b.height)>1:
        raise ValueError("AVL invariant")
    return Node(a.n+b.n,1+max(a.height,b.height),a,b)


def tree(xs,cap):
    fill = max(1,cap*3//4)
    count = (len(xs)+fill-1)//fill
    nodes = [page(xs[j*len(xs)//count:(j+1)*len(xs)//count]) for j in range(count)]

    def make(lo,hi):
        if hi-lo==1:
            return nodes[lo]
        mid = (lo+hi)//2
        return pair(make(lo,mid),make(mid,hi))
    return make(0,len(nodes))


def items(node):
    if node.height==1:
        return list(node.items)
    return items(node.left)+items(node.right)


def visit(node,seen):
    if node.left is None and node.items is None and hasattr(seen,'expand'):
        seen.expand(node)
    if node.left is None and node.items is None:
        raise ValueError("missing old subtree")
    if seen is not None and node.digest is not None:
        seen.add(node)


def balance(a,b,seen,stats):
    if a.height>b.height+1:
        visit(a,seen)
        stats[2] += 1
        if a.left.height>=a.right.height:
            return pair(a.left,pair(a.right,b))
        t = a.right
        visit(t,seen)
        return pair(pair(a.left,t.left),pair(t.right,b))
    if b.height>a.height+1:
        visit(b,seen)
        stats[2] += 1
        if b.right.height>=b.left.height:
            return pair(pair(a,b.left),b.right)
        t = b.left
        visit(t,seen)
        return pair(pair(a,t.left),pair(t.right,b.right))
    return pair(a,b)


def edit(node,pos,x,cap,seen,stats):
    if pos<0 or pos>=node.n+int(x is not None):
        raise ValueError("edit position")
    visit(node,seen)
    if node.height==1:
        xs = node.items
        if x is None:
            return page(xs[:pos]+xs[pos+1:]) if node.n>1 else None
        ys = xs[:pos]+(x,)+xs[pos:]
        if len(ys)<=cap:
            return page(ys)
        stats[0] += 1
        return pair(page(ys[:cap//2]),page(ys[cap//2:]))
    a,b = node.left,node.right
    if pos<a.n:
        a = edit(a,pos,x,cap,seen,stats)
    else:
        b = edit(b,pos-a.n,x,cap,seen,stats)
    if not a or not b:
        return a or b
    if x is None and node.height==2 and a.height==b.height==1 and a.n+b.n<=cap*3//4:
        visit(a,seen)
        visit(b,seen)
        stats[1] += 1
        return page(a.items+b.items)
    return balance(a,b,seen,stats)


def apply(node,mark,ops,cap,seen=None,eager=False):
    work = [0,0]
    stats = [0,0,0]
    if not ops or not 2<=cap<=256:
        raise ValueError("operations")
    for d,i,x in ops:
        if not mark<x<LIMIT or node.n<=1:
            raise ValueError("receipt allocation")
        node = edit(node,d,None,cap,seen,stats)
        if eager:
            node.stamp(work)
        node = edit(node,i,x,cap,seen,stats)
        if eager:
            node.stamp(work)
        mark = x
    root = node.root(cap,mark,work)
    return node,root,work,stats


def witness(old,seen,codec=True):
    out = bytearray()

    def send(node):
        if node not in seen:
            out.extend(bytes([HASH])+node.stamp())
        elif node.height==1:
            out.extend(bytes([PAGE])+rt.varint(node.n)+encode(node.items,codec))
        else:
            out.append(BRANCH)
            send(node.left)
            send(node.right)
    send(old)
    return bytes(out)


def read_old(r,cap,codec):
    # Parse a single authenticated subtree.

    def get(depth):
        if depth>64:
            raise ValueError("depth")
        tag = r.get(1)[0]
        if tag==HASH:
            n = int.from_bytes(r.get(4),"big")
            h = r.get(1)[0]
            if not 1<=h<=64 or not 1<=n<=LIMIT:
                raise ValueError("old subtree")
            return Node(n,h,digest=r.get(32))
        if tag==BRANCH:
            a,b = get(depth+1),get(depth+1)
            if a.n+b.n>LIMIT:
                raise ValueError("sum")
            return pair(a,b)
        if tag==PAGE:
            n = r.number()
            if n>cap:
                raise ValueError("page")
            return page(decode(r,n,codec))
        raise ValueError("tag")
    return get(0)


def replay(root,mark,ops,cap,proof,codec=True):
    r = Reader(proof)
    old = read_old(r,cap,codec)
    r.end()
    if old.root(cap,mark)!=root:
        raise ValueError("old commitment")
    return apply(old,mark,ops,cap)[1]


def audit(root,ranks,codec=True):
    rt.ranks_ok(ranks,root.n)
    out = bytearray()
    sizes = []

    def send(v,lo,a,b):
        if a==b:
            out.extend(v.stamp()[4:])
        elif v.height==1:
            out.extend(b"\0"+encode(v.items,codec))
            sizes.append(v.n)
        else:
            out.extend(rt.varint(v.left.n))
            j = bisect_left(ranks,lo+v.left.n,a,b)
            send(v.left,lo,a,j)
            send(v.right,lo+v.left.n,j,b)
    send(root,0,0,len(ranks))
    return bytes(out),sizes


def recover(root,cap,mark,ranks,buf,codec=True):
    r = Reader(buf)
    size = int.from_bytes(root[:8],"big")
    if len(root)!=40 or not 2<=cap<=256 or not 1<=size<=LIMIT or not 0<=mark<LIMIT:
        raise ValueError("head")
    rt.ranks_ok(ranks,size)
    result = []

    def get(n,lo,a,b,depth):
        if depth>64:
            raise ValueError("rank depth")
        if a==b:
            h = r.get(1)[0]
            if not 1<=h<=64:
                raise ValueError("rank height")
            return Node(n,h,digest=r.get(32))
        left = r.number()
        if left==0:
            if n>cap:
                raise ValueError("capacity")
            xs = decode(r,n,codec)
            result.extend(xs[k-lo] for k in ranks[a:b])
            return page(xs)
        if left>=n:
            raise ValueError("rank split")
        j = bisect_left(ranks,lo+left,a,b)
        return pair(get(left,lo,a,j,depth+1),get(n-left,lo+left,j,b,depth+1))
    v = get(size,0,0,len(ranks),0)
    r.end()
    if v.root(cap,mark)!=root or len(set(result))!=len(ranks) or max(result)>mark:
        raise ValueError("current references")
    return result


def stub(v):
    return Node(v.n,v.height,digest=v.stamp()[5:])


def delta(old,seen,held,codec=True):
    # The writer already has held. Only refine its opaque subtrees.
    out = bytearray()

    def send(v,h):
        if h.stamp()!=v.stamp():
            raise ValueError("unsynced")
        if h.left is None and h.items is None:
            if v not in seen:
                out.extend(b"\x00")
                return
            out.extend(b"\x01"+witness(v,seen,codec))
        elif h.left is not None:
            send(v.left,h.left)
            send(v.right,h.right)
    send(old,held)
    return bytes(out)


def extend(held,root,cap,mark,ops,data,codec=True):
    if held.root(cap,mark)!=root:
        raise ValueError("held state")
    r = Reader(data)

    def visit_held(v):
        if v.left is not None:
            return pair(visit_held(v.left),visit_held(v.right))
        if v.items is not None:
            return v
        flag = r.get(1)[0]
        if flag==0:
            return v
        if flag!=1:
            raise ValueError("delta flag")
        a = read_old(r,cap,codec)
        if a.stamp()!=v.stamp():
            raise ValueError("refinement")
        return a
    tree0 = visit_held(held)
    r.end()
    tree0.stamp()
    return apply(tree0,mark,ops,cap)[:2]


def retained(v):
    # Canonical serialized cost. Include opaque nodes, reconstruct internal stamps.
    if v.left is not None:
        return 1+retained(v.left)+retained(v.right)
    if v.items is not None:
        return 1+len(rt.varint(v.n))+3*v.n
    return 38


class Provider:
    """Simulation of sender-side planning via the same deterministic traversal."""
    def __init__(self,index,seen):
        self.index,self.seen,self.data = index,seen,bytearray()

    def add(self,node):
        pass

    def expand(self,v):
        self.data.extend(witness(self.index[v.stamp()],self.seen))
        # Fill sender's shadow only with exactly the structure transmitted.
        r = Reader(bytes(self.data[self.offset:]))
        self.offset = len(self.data)
        graft(v,read_old(r,self.cap,True))
        r.end()


class Fetch:
    def __init__(self,frame,cap):
        self.reader,self.cap = Reader(frame),cap

    def add(self,node):
        pass

    def expand(self,v):
        graft(v,read_old(self.reader,self.cap,True))


def graft(v,part):
    if (part.left is None and part.items is None) or part.stamp()!=v.stamp():
        raise ValueError("unverified refinement")
    v.left,v.right,v.items = part.left,part.right,part.items


def demand(held,root,cap,mark,ops,frame):
    if held.root(cap,mark)!=root:
        raise ValueError("held root")
    get = Fetch(frame,cap)
    a,r,_,_ = apply(held,mark,ops,cap,get)
    get.reader.end()
    return a,r


def transmit(old,seen,shadow,cap,mark,ops):
    index = {x.stamp():x for x in seen}
    send = Provider(index,seen)
    send.offset,send.cap = 0,cap
    a,_,_,_ = apply(shadow,mark,ops,cap,send)
    return a,bytes(send.data)
