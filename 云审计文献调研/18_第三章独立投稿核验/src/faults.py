"""Paired packet replays. Fault positions never enter the verifier's request."""
from protocol import *
import oracle
sys.path.insert(0,str(ROOT/'src'))
from measure import info,issue,views,save,CFG

def inject(frame_list,name,q,tab):
    parts=oracle.units(q,tab)
    fault=list(frame_list)
    bad={}
    cy='PASS'
    target=None
    lost=[]
    if name in ('drop','drop3'):
        for j in range(1 if name=='drop' else min(q.h,3)):
            fault[j+3]=None
            lost.append(j)
            bad.update(dict.fromkeys(parts[j],'TIMEOUT'))
    elif name=='missing':
        # Revoke delivery of the same most populated batch for all strategies.
        # A dependent R/S multiproof cannot be used without that record.
        hits=defaultdict(int)
        for row in tab:hits[row[9]]+=1
        target=min(hits,key=lambda b:(-hits[b],b))
        if q.shared:
            fault[2]=b''
            bad=dict.fromkeys(range(len(tab)),'MISSING')
        else:
            for j,part in enumerate(parts):
                if any(tab[i][9]==target for i in part):
                    fault[j+3]=b''
                    bad.update(dict.fromkeys(part,'MISSING'))
    elif name=='wrong_y':
        fault[1]=fault[1][:-1]+bytes([fault[1][-1]^1])
        cy='REJECT'
    elif name=='directory':
        fault[0]=b''
        cy='INCOMPLETE'
        bad=dict.fromkeys(range(len(tab)),'MISSING')
    elif name=='silent':
        fault=[None]*len(fault)
        cy='INCOMPLETE'
        bad=dict.fromkeys(range(len(tab)),'TIMEOUT')
    elif name!='ok':raise ValueError(name)
    return fault,bad,cy,target,lost

def trial(w,q,tab,seed,route,names):
    frames,stats=issue(w,q,route)
    raw=info(w,q,seed,route)
    raw.update(stats,stage='fault')
    first_size=stats['down']
    out=[]
    for name in names:
        packet,bad,cy,unavailable,lost=inject(frames,name,q,tab)
        v=Session(q)
        t=ms()
        got=v.main(packet)
        ver=ms()-t
        delta=oracle.check(got,oracle.expected(tab,cy,bad))
        assert got==v.result(True)
        n=len(tab)-len(bad)
        rx=sum(len(x) for x in packet if x)
        tx=sum(len(a) for a,b in zip(frames,packet) if b!=b'') if name!='silent' else 0
        common=dict(raw,fault=name,ver=ver,first=n,covered=n,first_rate=n/len(tab),rate=n/len(tab),
                    first_ver=ver,first_down=tx,down=tx,planned=first_size,received=rx,
                    first_up=raw['up'],errors=delta,cy=cy,A=got[2],unavailable=unavailable,
                    lost=lost,retry_down=0,retry_up=0,retry_gen=0,retry_ver=0,retry_frames=[])
        if name=='silent':
            common.update(gen=0,opening=0)
        out.append(common)
        final=dict(common,budget=1)
        if v.rows is not None and len(v.got)<len(tab):
            t=ms()
            req=v.request()
            choose=ms()-t
            t=ms()
            resend=supply(w,q,req,route,unavailable)
            rg=ms()-t
            t=ms()
            complete=v.complete(resend)
            rv=ms()-t+choose
            left={i:'MISSING' for i in bad if tab[i][9]==unavailable}
            exp=oracle.expected(tab,cy,left,True)
            delta=oracle.check(complete,exp)
            assert complete==v.result(True)
            n2=len(tab)-len(left)
            extra=sum(map(len,resend))
            final.update(covered=n2,rate=n2/len(tab),errors=delta,A=complete[2],
                         rounds=2,retry_down=extra,retry_up=len(req),retry_gen=rg,retry_ver=rv,
                         gen=common['gen']+rg,ver=ver+rv,up=common['up']+len(req),
                         down=tx+extra,received=rx+extra,retry_frames=list(map(len,resend)))
        out.append(final)
    return out

def run(stage,path):
    pilot=stage=='pilot'
    # Full scan on 3 seeds. Main comparisons use the same PP and identical objects.
    for case in ('mixed','cross'):
        modes=['pp','tree'] if pilot else ['pp']
        worlds=views(case,['joint','tree'] if pilot else ['joint'])
        for mode in modes:
            w=worlds[mode]
            route='joint' if mode=='pp' else 'tree'
            pilot_q=challenge(w,30,16)
            trial(w,pilot_q,oracle.truth(w,pilot_q),30,route,['drop'])
            for seed in CFG[stage]:
                name=path/f'fault_{case}_{mode}_{seed}.jsonl'
                if name.exists():continue
                q=challenge(w,seed)
                tab=oracle.truth(w,q)
                plans=[(1,'cycle',False)]
                if pilot:
                    plans += [(h,order,shared) for h in (2,4,8) for order in ('cycle','sorted') for shared in (False,True)]
                else:
                    plans+=[(4,'cycle',False),(4,'sorted',False),(4,'sorted',True)]
                if seed%2:plans.reverse()
                rows=[]
                for pos,(h,order,shared) in enumerate(plans):
                    qc=replace(q,h=h,order=order,shared=shared)
                    names=['ok']+CFG['fault_core']
                    if pilot:names+=['silent']+(['drop3'] if h==4 else [])
                    for item in trial(w,qc,tab,seed,route,names):
                        rows.append(dict(item,position=pos))
                save(name,rows)
                print(stage,name.name,len(rows),flush=True)
