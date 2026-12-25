"""Strong reference controls. No network traffic is exchanged.
The bandwidth columns count application fields, no message framing/proofs."""
from pilot import *
def digest(x):
    return sha256(b''.join(t.to_bytes(32,'big') for t in x)).digest()
def seq(z,b):
    v=[1]
    for _ in range(b-1):v.append(v[-1]*z%P)
    return v
def check_controls():
    M=data(32)
    C=[com(x) for x in M]
    a=vector()
    lines=[]
    for b in (1,4,16,32):
        rows=M[:b]
        saved=[digest(x) for x in rows]
        T=[dot(x,a) for x in rows]
        def recheck():
            return [dot(a,x) for x,h in zip(rows,saved) if digest(x)==h]
        fresh,hm,hr=timer(recheck,31)
        check('tpa-read-'+str(b),fresh==T)
        def fast():
            w=seq(rand(),b)
            y=response(rows,w)
            return vcheck(C[:b],w,y) and dot(w,T)==dot(a,y)
        ok,vm,vr=timer(fast,3)
        check('seeded-'+str(b),ok)
        lines.append([b,32*b*D,32*b*D,32*b,32 if b>1 else 0,32*D,32*b+(32 if b>1 else 0)+32*D,
                      hm,vm,hr,vr])
    save('恢复对照.csv','b cold_reader_B tpa_direct_B proposal_B scalar_B response_B pooled_B tpa_read_project_ms seeded_proof_ms read_runs seed_runs',lines)
    save('对照判例.csv','case actual expected',cases)
def large():
    raw=[rng.randbytes(4096) for i in range(452)]
    M=[tuple(int.from_bytes(x[j:j+31],'big') for j in range(0,len(x),31)) for x in raw]
    d=len(M[0])
    rows=[]
    for s in (32,128,452):
        m=M[:s]
        db=raw[:s]
        H=[sha256(x).digest() for x in db]
        def allhash():
            return all(sha256(x).digest()==h for x,h in zip(db,H))
        ok,ht,hr=timer(allhash,11)
        assert ok
        w=[rand() for i in range(s)]
        a=[rand() for j in range(d)]
        results=[dot(x,a) for x in m]
        y,ct,cr=timer(lambda:response(m,w),11)
        ok,vt,vr=timer(lambda:dot(a,y)==dot(results,w),31)
        assert ok
        rows.append([s,d,4096*s,32*d,ht,ct,vt,hr,cr,vr])
    save('四千字节块.csv','s d sha_read_B scalar_reply_B sha_check_ms cloud_ms tpa_ms sha_runs cloud_runs tpa_runs',rows)
if __name__=='__main__':check_controls();large()
