"""An ephemeral AVL of old consecutive ranks and new singletons.
No rank table is required. Each rewrite replaces a leaf by zero, one or two leaves.
"""
from base13 import N,rt


class Span:
    __slots__ = ("n","h","start","a","b")

    def __init__(self,n,start):
        self.n,self.h,self.start,self.a,self.b = n,1,start,None,None


def link(a,b):
    if not a or not b:
        return a or b
    if abs(a.h-b.h)>1:
        raise ValueError("span height")
    node = Span(a.n+b.n,None)
    node.h,node.a,node.b = max(a.h,b.h)+1,a,b
    return node


def join(a,b):
    if a and b and a.h>b.h+1:
        if a.a.h>=a.b.h:
            return link(a.a,link(a.b,b))
        return link(link(a.a,a.b.a),link(a.b.b,b))
    if a and b and b.h>a.h+1:
        if b.b.h>=b.a.h:
            return link(link(a,b.a),b.b)
        return link(link(a,b.a.a),link(b.a.b,b.b))
    return link(a,b)


def rewrite(v,k,action,ref=None):
    if v.h>1:
        if k<v.a.n:
            return join(rewrite(v.a,k,action,ref),v.b)
        return join(v.a,rewrite(v.b,k-v.a.n,action,ref))
    if action=="insert":
        if k==0:
            return link(Span(1,-1-ref),v)
        if k==v.n:
            return link(v,Span(1,-1-ref))
        raise ValueError("split boundary")
    if action=="split" and k in (0,v.n):
        return v
    j = k+int(action=="delete")
    return link(Span(k,v.start) if k else None,Span(v.n-j,v.start+j) if j<v.n else None)


def spans(ranks,ops):
    rt.ranks_ok(ranks,N)
    v = Span(N,0)
    for d,i,ref in ops:
        if not (0<=d<N and 0<=i<N and 0<=ref<2**18):
            raise ValueError("bounds")
        v = rewrite(v,d,"delete")
        v = rewrite(v,i,"split")
        v = rewrite(v,i,"insert",ref)
    old,new,order = [],[],[]

    def walk(v,lo):
        if len(order)==len(ranks) or ranks[len(order)]>=lo+v.n:
            return
        if v.h>1:
            walk(v.a,lo)
            walk(v.b,lo+v.a.n)
            return
        while len(order)<len(ranks) and ranks[len(order)]<lo+v.n:
            k = ranks[len(order)]
            if v.start<0:
                new.append(-1-v.start)
            else:
                old.append(v.start+k-lo)
            order.append(v.start<0)
    walk(v,0)
    return old,new,order
