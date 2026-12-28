"""Positive and negative functional checks for the new reporting modes."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
from experiment import *

def test(mode):
    rows=[]
    def record(label,ok):
        assert ok,label
        rows.append(dict(mode=mode,test=label,pass_check=bool(ok)))
    w=world('mixed',mode)
    original=challenge(w,106)
    tab=oracle.truth(w,original)
    q=plan(original,'subset')
    for targets in [[],[21],[0,21],sorted({r[9] for r in tab})]:
        packet=generate19(w,q,targets,True)
        v=Verify(q)
        result=v.main(packet)
        lost={i:'MISSING' for i,r in enumerate(tab) if r[9] in targets}
        oracle.check(result,oracle.expected(tab,bad=lost))
        record('exact_subset_'+str(len(targets)),len(v.got)==len(tab)-len(lost) and result==v.result(True))
    f=generate19(w,q,[21],True)
    # Mutations must never fill a row from unverified material.
    for title,ids in [('duplicate',[21,21]),('outside',[60000]),('swapped',[21,0]),('expanded',[]),('changed',[0])]:
        z=list(f)
        z[2]=frame(q.tag,65532,pack('>H',len(ids))+b''.join(pack('>H',i) for i in ids))
        # Also recompute the public framing hash so range is checked by evidence.
        z[3]=frame(H(q.tag+z[2]),0,z[3][38:])
        r=Verify(q).main(z)
        record(title,not r[2] and all(x[8] is None for x in r[0]))
    for label,z in [('extra',f+[f[-1]]),('short',f[:-1]),('empty',f[:2]+[b'']+f[3:]),
                    ('truncated',f[:3]+[f[3][:-2]]),('old_session',generate19(w,plan(challenge(w,123),'subset'),[21],True))]:
        r=Verify(q).main(z)
        record(label,not r[2] and all(x[8] is None for x in r[0]))
    # An omitted original record and its vector are actually inaccessible.
    rec=w.records.pop(21)
    repo=w.vectors if mode=='pp' else w.trees
    prior=repo.pop(21)
    record('record_actually_absent',generate19(w,q,[21],True)==f)
    repo[21]=prior
    w.records[21]=rec
    v=Verify(q)
    result=v.main(f)
    req=v.retry_request('split')
    reply=respond(w,q,req,'split',set(),None)
    r=v.finish(reply,'split')
    record('recovered_but_A_frozen',not r[2] and r[0]==tab)
    try:v.finish(reply,'split')
    except ValueError:record('closed',True)
    else:raise AssertionError
    whole=plan(original,'whole')
    a=generate19(w,whole)
    a[3],a[4]=a[4],a[3]
    v=Verify(whole)
    r=v.main(a)
    before=dict(v.got)
    record('frame_order',0<len(before)<len(tab) and not r[2])
    req=v.retry_request('split')
    supply1=respond(w,whole,req,'split',set(),None)
    v.finish([z[:-1] for z in supply1],'split')
    record('bad_retry_preserves',before==v.got)
    # All-PASS archive verifies complete, incomplete, and content independently.
    p=Archive('long',mode)
    u=plan(challenge(p,904,64),'subset')
    full=generate19(p,u,[],True)
    record('all_pass',Verify(u).main(full)[2]==1)
    partial=generate19(p,u,[0],True)
    vv=Verify(u);assert vv.main(partial)[2]==0
    req=vv.retry_request('split')
    closed=vv.finish(respond(p,u,req,'split',set(),None),'split')
    record('A_stays_zero_all_pass',closed[2]==0 and all(r[8]=='PASS' for r in closed[0]))
    full[1]=full[1][:-1]+bytes([full[1][-1]^1])
    z=Verify(u).main(full)
    record('content_error',z[1]=='REJECT' and all(i[8]=='PASS' for i in z[0]) and z[2]==0)
    # No true labels or fault positions accepted by the planner.
    before=groups(whole,[data(w.live[k]) for k in q.ranks])
    w.correct({g:(5000,5000) for g in w.status})
    new=replace(whole,J=w.J)
    record('policy_blind',before==groups(new,[data(w.live[k]) for k in q.ranks]))
    record('stale_view',Verify(new).main(generate19(w,whole))[2]==0)
    return rows
if __name__=='__main__':
    rows=test('pp')+test('tree')
    jsonlines(OUT/'tests.ndjson',rows)
    print(len(rows),'functional checks passed')
