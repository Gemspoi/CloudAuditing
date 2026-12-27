"""Truth from complete records. Fault manifests describe what the test delivered.
This module calls no verifier or classification/partition functions under test.
"""
from base import *
from collections import Counter

def truth(w,q):
    ans=[]
    for i,k in enumerate(q.ranks,1):
        x=data(w.live[k])
        b=x[2]
        j=next(t for t,item in enumerate(w.hist[b]) if data(item)==x)
        g,a,d,l,e,allow=w.truth[b]
        z,u=unpack('>QQ',w.status[g][-16:])
        assert l<=z<=u<=e and a<=d
        def side(t):
            if t<l:return -1
            if t>=u:return 1
            return 0 if t<z else 2
        possibilities={side(t) for t in range(a,d+1)}
        result='DENY' if not allow or possibilities in ({-1},{1}) else 'PASS' if possibilities=={0} else 'HOLD'
        ans.append((i,k,'OK',(*x[:3],x[3].hex()),j,g,a,d,result,b))
    return ans

def ref_y(w,q):
    ids=[unpack('>QQ',w.live[k].data[:16]) for k in q.ranks]
    pieces=[block(i%16384,r) for i,r in ids]
    terms=(sum(a*int.from_bytes(buf[j:j+31],'big') for a,buf in zip(q.weights,pieces))
           for j in range(0,4096,31))
    return b''.join((a%ORDER).to_bytes(32,'big') for a in terms)

def units(q,table):
    if q.order=='cycle':return [list(range(j,len(table),q.h)) for j in range(q.h)]
    order=sorted(range(len(table)),key=lambda i:(table[i][9],table[i][4]))
    a,b=divmod(len(table),q.h)
    out=[]
    for j in range(q.h):
        n=a+(j<b)
        out.append(order[:n])
        del order[:n]
    return out

def expected(table,cy='PASS',bad=None,closed=False):
    bad=bad or {}
    rows=[(r[0],r[1],bad[i],*([None]*7)) if i in bad else r for i,r in enumerate(table)]
    return rows,cy,int(not closed and cy=='PASS' and all(r[8]=='PASS' for r in rows))

def check(actual,ref):
    rows,cy,a=actual
    truth,ry,ra=ref
    assert len(rows)==len(truth)
    delta=[0]*4
    for x,y in zip(rows,truth):
        delta[0]+=y[8]!=None and x[8]==None
        delta[1]+=y[8]==None and x[8]!=None
        delta[2]+=x[:2]!=y[:2] or x[3:8]!=y[3:8] or x[9]!=y[9]
        delta[3]+=x[8]!=y[8]
    assert actual==ref,(delta,cy,ry,a,ra,next(((x,y) for x,y in zip(rows,truth) if x!=y),None))
    return delta

def diagnostics(tab,before):
    ordered=sorted(tab,key=lambda r:(r[9],r[4]))
    return dict(s=len(tab),batches=len({x[9] for x in tab}),credentials=len({x[5] for x in tab}),
                shifted=sum(a[0]!=b[0] for a,b in zip(tab,ordered)),
                misplaced_grades=sum(a[8]!=b[8] for a,b in zip(tab,ordered)),
                changed_batches=len({a[9] for a,b in zip(tab,before) if a[8]!=b[8]}),
                transition=dict(Counter(b[8]+'->'+a[8] for a,b in zip(tab,before))),
                levels=dict(Counter(a[8] for a in tab)),nonzero=sum(a[3][1]!=0 for a in tab))
