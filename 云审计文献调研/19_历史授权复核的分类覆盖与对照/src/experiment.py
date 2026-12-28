"""R19. Replay, paired pilot, locked comparison. Purely synthetic, no network."""
from rules import *
import oracle,random,os,gzip,csv,io,platform,importlib.metadata as md
from concurrent.futures import ProcessPoolExecutor,as_completed
from statistics import median,mean
from functools import lru_cache

LABELS=('PASS','HOLD','DENY')
ARCH={'dev':([24]*32,67,2),'flat':([32]*24,671,3),
      'skew':([220,159,99,77,50,40,31,24,17,13,10,8,7,5,4,2,1,1],953,2),
      'mirror':(WIDTHS['mixed'],7727,1)}
def save(file,buf):
    file.parent.mkdir(parents=True,exist_ok=True)
    tmp=file.with_suffix(file.suffix+'.tmp')
    tmp.write_bytes(buf)
    tmp.replace(file)
def jsonlines(file,rows):
    save(file,''.join(dump(x)+'\n' for x in rows).encode())

def world(name,mode='pp',epoch=3):
    if name not in ARCH:
        w=Archive(name,mode)
        w.changed()
        return w
    widths,salt,reuse=ARCH[name]
    assert sum(widths)==768,sum(widths)
    rng=Random(salt)
    ids=rng.sample(range(16384),768)
    hist={}
    for b,n in enumerate(widths):
        hist[b]=[leaf(i,0,b) for i in sorted(ids[:n])]
        del ids[:n]
    live=sum(hist.values(),[])
    rng.shuffle(live)
    w=Archive(name,mode,reuse,layout_data=(hist,live,c.make(live)))
    gs=sorted(w.status)
    rng.shuffle(gs)
    # Fresh fixture signing and approval keys by archive; same authority and suite.
    for g in gs:
        a,z=key((salt,'s',g)),key((salt,'a',g))
        tab=tickets(g,pk(a),pk(z),50,5000,FILE,1)
        w.status[g]=pk(a)+pk(z)+authority.sign(tab)+w.status[g][128:]
        for b,f in w.truth.items():
            if f[0]!=g:continue
            rec=w.records[b][:-128]
            w.records[b]=rec+sign2(issue(mode,b,rec,w.status[g]),a,z)
    w.log=merkle(R,LOG_N,w.records)
    w.reset()
    for e in range(1,epoch+1):
        changes={}
        for j,g in enumerate(gs):
            times=sorted(f[1] for f in w.truth.values() if f[0]==g)
            cut=(5000,times[(j+salt)%len(times)]+1,times[0])[(j+e)%3]
            changes[g]=cut,cut
        w.correct(changes)
    return w

def reference_parts(table,name,h):
    # Independent from protocol: order by true slot, not identifier.
    indices=list(range(len(table)))
    if name in ('global','subset'):return [indices]
    if name=='cycle':return [indices[k::h] for k in range(h)]
    indices.sort(key=lambda i:(table[i][9],table[i][4]))
    if name in ('batch','whole'):
        batches={}
        for i in indices:batches.setdefault(table[i][9],[]).append(i)
        if name=='batch':return list(batches.values())
        bins=[[] for _ in range(min(h,len(batches)))]
        for b in sorted(batches,key=lambda x:(-len(batches[x]),x)):
            bins[min(range(len(bins)),key=lambda k:(len(bins[k]),k))]+=batches[b]
        return bins
    a,b=divmod(len(indices),h)
    return [indices[j*a+min(j,b):(j+1)*a+min(j+1,b)] for j in range(h)]

def choices(tab,seed):
    hits=Counter(x[9] for x in tab)
    keys=sorted(hits)
    pair=lambda k:(-hits[k],k)
    rng=Random(19000013+seed)
    t={'max':[min(keys,key=pair)],'uniform':[rng.choice(keys)],
       'weighted':[rng.choice(tab)[9]],'multi':sorted(rng.sample(keys,min(3,len(keys))))}
    for label in LABELS:
        bs={x[9] for x in tab if x[8]==label}
        if bs:t[label]=[min(bs,key=pair)]
    return t

def class_n(table,idx):
    n=Counter(table[i][8] for i in idx)
    return [n[g] for g in LABELS]

def census(tab,seed,parts_by):
    hits=Counter(x[9] for x in tab)
    labels={r[9]:r[8] for r in tab}
    for name,parts in parts_by.items():
        deps=[{tab[i][9] for i in p} for p in parts]
        for b in sorted(hits):
            bad=set(i for p,d in zip(parts,deps) if name=='shared' or b in d for i in p)
            extra=[i for i in bad if tab[i][9]!=b]
            yield [seed,name,b,hits[b],labels[b],len(tab)-len(bad),*class_n(tab,extra)]

def run_case(w,q,tab,name,parts,frames,gen,targets,fault,kind='late',retry='split',trace=None):
    packet=list(frames)
    bs=set(targets.get(fault,[]))
    cy='PASS'
    bad={}
    lost=[]
    if name=='subset':
        bad={i:'MISSING' for i,r in enumerate(tab) if r[9] in bs}
    elif bs:
        if q.shared:
            packet[2]=b'';bad=dict.fromkeys(range(len(tab)),'MISSING')
        else:
            for j,ids in enumerate(parts):
                if any(tab[i][9] in bs for i in ids):
                    if kind=='early':assert not packet[3+j]
                    packet[3+j]=b''
                    bad.update(dict.fromkeys(ids,'MISSING'))
    elif fault in ('frame','unit'):
        # The same ordinal at the transport layer or unavailable before delivery.
        lost=[0]
        packet[3]=None if fault=='frame' else b''
        bad=dict.fromkeys(parts[0],'TIMEOUT' if fault=='frame' else 'MISSING')
    elif fault=='prefix':
        assert q.shared
        packet[2]=b''
        bad=dict.fromkeys(range(len(tab)),'MISSING')
    elif fault=='directory':
        packet[0]=b'';cy='INCOMPLETE'
        bad=dict.fromkeys(range(len(tab)),'MISSING')
    elif fault=='wrong_y':
        packet[1]=packet[1][:-1]+bytes([packet[1][-1]^1]);cy='REJECT'
    else:assert fault=='ok'
    v=Verify(q)
    t=ms()
    first=v.main(packet)
    ver=ms()-t
    ok0=oracle.check(first,oracle.expected(tab,cy,bad))
    assert first==v.result(True)
    final=first
    req=b'';supp=[];rg=rv=0.
    intrinsic={i for i,r in enumerate(tab) if r[9] in bs or fault=='directory'}
    assert intrinsic<=bad.keys()
    # Report the no-retry observation and the one-retry branch in the same row.
    if v.rows is not None and len(v.got)<len(tab) and retry!='none':
        t=ms()
        req=v.retry_request(retry)
        rv=ms()-t
        t=ms()
        supp=respond(w,q,req,retry,bs,frames[3:] if retry=='cache' else None)
        rg=ms()-t
        t=ms()
        final=v.finish(supp,retry)
        rv+=ms()-t
        assert final==v.result(True)
        if retry in ('cache','regen'): assert supp==[frames[3]]
    still=intrinsic if req else set(bad)
    ok1=oracle.check(final,oracle.expected(tab,cy,dict.fromkeys(still,'MISSING'),bool(req)))
    assert all(x==y for x,y in zip(first[0],final[0]) if x[2]=='OK')
    chosen=[i for i,x in enumerate(first[0]) if x[2]=='OK']
    done=[i for i,x in enumerate(final[0]) if x[2]=='OK']
    unit={i:j for j,ids in enumerate(parts) for i in ids}
    if trace is not None:
        for i,row in enumerate(tab):
            dep=sorted({tab[k][9] for k in parts[unit[i]]}&bs) if i in bad else []
            trace.writerow([*row[:2],*row[3][:3],row[4],row[5],row[6],row[7],row[8],unit[i],
               '+'.join(map(str,dep)),('own' if i in intrinsic else 'shared' if i in bad else 'ok'),
               first[0][i][2],first[0][i][8],final[0][i][2],final[0][i][8],1 if i not in bad else 2 if i not in still else 0])
    tx=sum(len(f) for f,a in zip(frames,packet) if a!=b'')
    hist=[len(f) for f in frames[3:]]
    sizes=[len(p) for p in parts]
    bsum=sum(len(set(tab[i][9] for i in ids)) for ids in parts)
    return dict(strategy=name,timing=kind,fault=fault,missing=sorted(bs),retry=retry,frames=hist,
        planned=sum(map(len,frames)),first_up=len(q.wire()),first_down=tx,received=sum(len(a) for a in packet if a),
        prefix=len(frames[2]),maxrows=max(sizes,default=0),maxunit=max(hist+[len(frames[2])]),sizes=sizes,
        maxsent=max([len(x) for x in packet[2:] if x]+[0]),unit_count=len(parts),
        copies=len(set(x[9] for x in tab)) if q.shared else bsum,
        cache_B=sum(hist) if retry=='cache' else 0,first=len(chosen),final=len(done),
        ref=class_n(tab,range(len(tab))),before=class_n(tab,chosen),after=class_n(tab,done),
        intrinsic=class_n(tab,intrinsic),extra=class_n(tab,set(bad)-intrinsic),
        req=len(req),supp=sum(map(len,supp)),largest_retry=max(map(len,supp),default=0),
        rounds=1+int(bool(req)),g0=gen,v0=ver,g1=rg,v1=rv,cy=first[1],A=first[2],
        errors=ok0+ok1,first_out=H(dump(first).encode()).hex(),final_out=H(dump(final).encode()).hex(),
        wire=H(b''.join(frames)).hex(),full_retry=H(b''.join(supp)).hex(),tag=q.tag.hex())

def match18(case,seed,q,row):
    path=PRIOR/'results/main'/f'fault_{case}_pp_{seed}.jsonl'
    old=[json.loads(line) for line in path.read_bytes().splitlines()]
    o,=[a for a in old if a['fault']=='missing' and a['budget']==1 and a['h']==4 and
        a['order']=='sorted' and not a['shared']]
    assert o['challenge']==H(q.wire()[55:]).hex() and o['pin']==H(q.J).hex()
    assert row['missing']==[o['unavailable']] and row['wire']==o['wire']
    assert (row['first'],row['final'],row['first_down'],row['supp'],row['req'])==(
        o['first'],o['covered'],o['first_down'],o['retry_down'],o['retry_up'])
    row['matched18']=True

@lru_cache(maxsize=3)
def fixture(case,mode,epoch):
    return world(case,mode,epoch)
def execute(job):
    stage,case,seed,mode,s,epoch=job
    token=f'{case}_{seed}_{mode}_{s}_{epoch}'
    out=OUT/stage/(token+'.jsonl')
    if out.exists():return 'kept '+token
    w=fixture(case,mode,epoch)
    q=challenge(w,seed,s)
    tab=oracle.truth(w,q)
    targets=choices(tab,seed)
    head=dict(case=case,seed=seed,stage=stage,mode=mode,s=s,N=len(w.live),epoch=epoch,
              pin=H(w.J).hex(),log=w.J[32:64].hex(),head=w.J[:32].hex(),policy=w.J[64:96].hex(),
              challenge=H(q.wire()[55:]).hex(),credentials=len(set(x[5] for x in tab)),
              batches=len(set(x[9] for x in tab)),all_g=len(w.status),archive_B=sum(map(len,w.records.values()))+
              sum(map(len,w.status.values())),aux_tree_B=sum(32*len(l) for l in w.log+w.policy))
    raw=[]
    sample=stage in ('pilot','main')
    policies=['sorted','whole','global','batch','cycle','shared'] if sample else ['sorted','whole']
    if stage=='drift':policies=['sorted']
    if stage=='scale':policies=['sorted']
    if stage=='holdout':policies+=['global','batch']
    Random(411+seed).shuffle(policies)
    ref={name:reference_parts(tab,name,4) for name in policies}
    scans=list(census(tab,seed,ref))
    jsonlines(OUT/stage/(token+'.scan'),scans)
    trace=io.StringIO(newline='')
    writer=csv.writer(trace,lineterminator='\n')
    writer.writerow('row rank id revision batch slot credential L U grade unit failed dependency initial initial_grade final final_grade round'.split())
    # One physical generation per query & policy. Reuse identical frame list across loss masks only.
    for pos,name in enumerate(policies):
        for h in ([1,2,4,8,16] if stage=='scale' else [4]):
            qc=plan(q,name)
            if stage=='scale':qc=replace(qc,h=h)
            parts=reference_parts(tab,name,h)
            t=ms()
            frames=generate19(w,qc)
            gen=ms()-t
            assert frames[1][38:]==oracle.ref_y(w,qc)
            faults=['ok','max']
            if stage in ('main','pilot','holdout') and name in ('whole','sorted','global','batch'):
                faults+=list(targets)[1:]+['frame']
            if name=='sorted' and sample:faults+=['wrong_y','directory','unit']
            if name=='shared':faults+=['prefix']
            for f in faults:
                for retry in (['split','cache','regen'] if f=='frame' and name=='sorted' else ['split']):
                    row=run_case(w,qc,tab,name,parts,frames,gen,targets,f,
                        'transport' if f=='frame' else 'normal' if f=='ok' else 'late',retry,
                        writer if name=='sorted' and f=='max' and h==4 else None)
                    if stage=='main' and name=='sorted' and f=='max':match18(case,seed,qc,row)
                    raw.append(dict(head,**row,h=qc.h,order=pos))
            if name in ('global','whole','sorted','batch') and stage in ('main','pilot','holdout'):
                t=ms()
                pre=generate19(w,qc,targets['max'],True)
                g=ms()-t
                row=run_case(w,qc,tab,name,parts,pre,g,targets,'max','early','none')
                raw.append(dict(head,**row,h=qc.h,order=pos))
    if stage in ('main','pilot','holdout'):
        for fault in ('ok','max','uniform','multi'):
            missing=targets.get(fault,[])
            qc=plan(q,'subset')
            t=ms()
            frames=generate19(w,qc,missing,True)
            gen=ms()-t
            part=[[i for i,r in enumerate(tab) if r[9] not in missing]]
            row=run_case(w,qc,tab,'subset',part,frames,gen,targets,fault,'early','none')
            raw.append(dict(head,**row,h=1,order=len(policies)))
    save(OUT/stage/(token+'.csv.gz'),gzip.compress(trace.getvalue().encode(),mtime=0))
    jsonlines(out,raw)
    return f'{token} {len(raw)} OK'

def jobs(stage):
    if stage=='pilot':
        return [(stage,c,i,'pp',452,3) for c in ('mixed','cross','dev') for i in range(3)]
    lock=json.loads((ROOT/'configs/locked.json').read_text('utf8'))
    assert lock['pilot']==fingerprint()
    if stage in ('main','holdout'):
        return [(stage,c,i,'pp',452,3) for c,start in lock[stage].items() for i in range(start,start+30)]
    if stage=='scale':
        return [(stage,'full'+str(n),i,'pp',s,3) for n,s in [(4096,452),(8192,452),(16384,452),(16384,64),(16384,128),(16384,256)] for i in range(3)]
    if stage=='drift':
        return [(stage,c,i,'pp',452,e) for c in ('flat','skew','mirror') for i in range(3) for e in range(4)]
    if stage=='controls':
        return [(stage,c,i,m,452,3) for c in ('old','single','mixed','cross') for m in ['tree','pp'] for i in range(3)]
    raise ValueError(stage)
def fingerprint():
    return {f.name:H(f.read_bytes()).hex() for f in sorted((OUT/'pilot').glob('*.jsonl'))}
if __name__=='__main__':
    items=jobs(sys.argv[1])
    with ProcessPoolExecutor(int(sys.argv[2]) if len(sys.argv)>2 else 4) as pool:
        for f in as_completed([pool.submit(execute,job) for job in items]):
            print(f.result(),flush=True)
