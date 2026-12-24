"""Second series. Reviewer-only costs including root preparation, with verification points ready."""
from audit import *
from secrets import SystemRandom
def run_more():
    out=[]
    for n in [32,64]:
        data=[issue(j) for j in range(n)]
        baseRoot=directory(data)[-1][0]
        for trial in range(1,4):
            c,tasks=challenge(data,list(range(n)),1,baseRoot)
            honest=respond(data,tasks)
            prepared=list(prepare(data,tasks,honest))
            for k in [1,n//8]:
                D=sorted(SystemRandom().sample(range(n),k))
                rec=prepared[:]
                for j in D:
                    mu,s,z=rec[j]
                    rec[j]=((mu+1)%q,s,add(z,U))
                buf=archive(c,rec)
                ev=[(j,rec[j],path(buf,j)) for j in D]
                # Canonical compressed record bytes. Independent paths, no common header.
                packet=b''.join(j.to_bytes(8,'big')+m.to_bytes(32,'big')+bytes.fromhex(comp(s)+comp(z))+b''.join(p)
                             for j,(m,s,z),p in ev)
                replay=b''.join(m.to_bytes(32,'big')+bytes.fromhex(comp(s)+comp(z)) for m,s,z in rec)
                row=dict(n=n,k=k,trial=trial,ids=' '.join(map(str,D)),packet_B=len(packet),replay_B=len(replay))
                def baseline():
                    root,row['root_ms']=timed(lambda:archive(c,rec)[-1][0])
                    passed,row['reread_ms']=timed(lambda:reread(c,rec,set(D),root))
                    assert passed
                    row['full_total_ms']=round(row['root_ms']+row['reread_ms'],2)
                def proposed():
                    t,row['receipt_ms']=timed(lambda:ticket(c,n,rec))
                    ok,row['check_ms']=timed(lambda:check(t,c,ev))
                    assert ok
                    row['two_stage_ms']=round(row['receipt_ms']+row['check_ms'],2)
                actions=[baseline,proposed];SystemRandom().shuffle(actions)
                row['first']=actions[0].__name__
                for fn in actions:fn()
                row['difference_ms']=round(row['two_stage_ms']-row['full_total_ms'],2)
                out.append(row)
                out=[{key:r[key] for key in sorted(r)} for r in out]
                save('scale_trials.csv',out)
                print(n,k,trial,row['difference_ms'],flush=True)
    cols='n k packet_B replay_B root_ms reread_ms full_total_ms receipt_ms check_ms two_stage_ms difference_ms'.split()
    save('scale_median.csv',[{col:st.median([r[col] for r in out if (r['n'],r['k'])==g]) for col in cols}
         for g in sorted(set((r['n'],r['k']) for r in out))])
if __name__=='__main__':run_more()
