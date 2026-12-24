"""Additional checks and exact combinatorial verification counts. Run after audit.py."""
from audit import *
from itertools import combinations
from math import comb
def run_edge():
    out=[]
    def test(name,truth):
        out.append({'test':name,'passed':bool(truth)})
        assert truth,name
    a=[issue(j) for j in range(4)]
    t=directory(a);A=head(41,t[-1][0]);c,cs=challenge(a,[0,1,2],41,A[1])
    raw=respond(a,cs)
    altered=[((m+1)%q,s) for m,s in raw]
    rec=list(prepare(a,cs,altered))
    paths=archive(c,rec)
    def ev(ids):return [(j,rec[j],path(paths,j)) for j in ids]
    test('nonpower all bad accepted',check(ticket(c,3,rec),c,ev([0,1,2])))
    bad=ticket(c,3,rec)
    test('empty false report rejected',not check(bad,c,[]))
    test('failure also consumes state',not check(bad,c,ev([0,1,2])))
    test('unsorted list rejected',not check(ticket(c,3,rec),c,ev([1,0,2])))
    test('singleton exact',tree(rec[:1])==([0],[],1))
    test('singleton receipt',check(ticket(c,1,rec[:1]),c,[(0,rec[0],[])]))
    b,u=update(a,[(0,False),(1,True)],t);B=head(42,u[-1][0])
    p=diff(t,u,a,b,0,2)
    def authorize(proposed,proof,old,current):
        d=verifydiff(proof,old,current,(41,42),2)
        if d is None:return False
        # Trusted mapping of two prior failures, 0 and 2.
        need={i for i,m in d.items() if m[3]}
        for j in {0,2}-set(d):
            m=b[j][0]
            if not m[3] or recover(mle(j,m),j,path(u,j),'dir')!=current[1]:return False
            need.add(j)
        return proposed==sorted(need)
    test('exact ordered targets accepted',authorize([1,2],p,A,B))
    for ids in [[1],[2],[0,1,2],[2,1],[1,1,2],[1,2,3]]:
        test('wrong targets '+str(ids),not authorize(ids,p,A,B))
    test('same-root no change',verifydiff(('s',A[1].hex()),A,head(42,A[1]),(41,42),2)=={})
    save('edge.csv',out)
    print(len(out),'additional checks passed')
def counts():
    # For a uniformly chosen k-subset of leaves, expected number of nonempty internal nodes.
    rows=[]
    for n in (8,64,256,1024,4096):
        for k in sorted({0,1,2,4,n//8,n//4,n//2,n}):
            B=comb(n,k)
            touched=sum((n//size)*(1-comb(n-size,k)/B) for size in (1<<i for i in range(1,n.bit_length())))
            if n==8:
                exact=st.mean(sum(len({i>>b for i in ids}) for b in range(1,4)) for ids in combinations(range(n),k))
                assert abs(touched-exact)<1e-8
            rows.append(dict(n=n,k=k,individual=n,expected_binary=round(1+2*touched,3),expected_reuse=round(1+touched,3),
                review_tests=k+1,open_bytes=k*(136+32*(n-1).bit_length()),replay_bytes=n*128))
    save('model.csv',rows)
if __name__=='__main__':run_edge();counts()
