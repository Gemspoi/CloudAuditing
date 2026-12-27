from protocol import *
import oracle as ref
from itertools import combinations
from collections import Counter
from cryptography.exceptions import InvalidSignature

def corrupt(b):
    return b[:-1]+bytes([b[-1]^1])

def serialize(q):
    return dict(J=q.J.hex(),mode=q.mode,sid=q.sid.hex(),ranks=q.ranks,weights=q.weights,
                h=q.h,order=q.order,shared=q.shared)

def restore(obj):
    v=obj.copy()
    for k in ['J','sid']:v[k]=bytes.fromhex(v[k])
    return Query(**v)

def replay(folder=OUT):
    for mode in ['pp','tree']:
        obj=json.loads((folder/('replay_'+mode+'.json')).read_text('utf8'))
        assert obj['master']==MASTER.hex()
        for v in obj['views']:
            q=restore(v['q'])
            s=Session(q)
            assert dump(s.main([bytes.fromhex(b) for b in v['packet']]))==dump(v['truth'])
            assert dump(s.result(True))==dump(v['truth'])
        s=Session(q)
        fault=[bytes.fromhex(b) for b in obj['partial']]
        assert dump(s.main(fault))==dump(obj['first'])
        assert s.request().hex()==obj['request']
        assert dump(s.complete([bytes.fromhex(b) for b in obj['retry']]))==dump(obj['final'])
    print('replayed public fixtures OK')

def run():
    rows=[]
    diag={}
    def case(name,q,packet,exp,y=None):
        s=Session(q)
        got=s.main(packet)
        ordinary=s.result(True)
        good=got==exp==ordinary
        if y is not None:
            good &= packet[1][38:]==y
        rows.append(dict(case=name,q=serialize(q),frame_hash=[H(x).hex() if x else str(x) for x in packet],
                         expected=exp,actual=got,ordinary_equal=got==ordinary,
                         y_ref=H(y).hex() if y else None,ok=good,reason=s.reason))
        if not good:
            print('failed',name,q.mode)
            ref.check(got,exp)
            raise AssertionError(name)
        return s
    for mode in ['pp','tree']:
        a=Archive('v4',mode)
        for node in a.live:
            i,r,b,d=data(node)
            assert commit(source(FILE,i,r))==d
        public=dict(master=MASTER.hex(),views=[])
        for policy in range(2):
            if policy:a.changed()
            for width in range(1,4):
                for rs in combinations(range(3),width):
                    q=Query(a.J,mode,H(bytes(rs)+bytes([policy]))[:16],rs,tuple([2,3,5][k] for k in rs))
                    tab=ref.truth(a,q)
                    assert [r[8] for r in tab]==['HOLD' if policy and k==1 else 'PASS' for k in rs]
                    pkt=generate(a,q)[0]
                    exp=ref.expected(tab)
                    case('subset',q,pkt,exp,ref.ref_y(a,q))
                    if width==3:
                        public['views'].append(dict(q=serialize(q),packet=[x.hex() for x in pkt],truth=exp))
            if not policy:old=pkt
        for name in ['y','missing_y','bad_open','wrong_session','missing_J','wrong_view','repeat_row','truncated','timeout','shared_missing','common_dir']:
            qc=replace(q,h=2,shared=True) if name=='shared_missing' else q
            body=list(generate(a,qc)[0])
            cy='PASS';bad={}
            if name=='y':
                body[1]=corrupt(body[1]);cy='REJECT'
            elif name=='missing_y':
                body[1]=b'';cy='INCOMPLETE'
            elif name=='bad_open':
                body[3]=corrupt(body[3]);bad=dict.fromkeys(range(3),'REJECT')
            elif name=='shared_missing':
                body[2]=b'';bad=dict.fromkeys(range(3),'MISSING')
            elif name=='truncated':
                body[3]=body[3][:-1];bad=dict.fromkeys(range(3),'REJECT')
            elif name=='timeout':
                body[3]=None;bad=dict.fromkeys(range(3),'TIMEOUT')
            else:
                cy='INCOMPLETE'
                code='REJECT'
                if name=='wrong_session':qc=replace(q,sid=bytes(16))
                if name=='missing_J':qc=replace(q,J=b'');code='MISSING'
                if name=='wrong_view':body=old
                if name=='repeat_row':
                    qc=replace(q,ranks=(0,0,2))
                    body[0]=frame(qc.tag,65535,body[0][38:])
                if name=='common_dir':body[0]=corrupt(body[0])
                bad=dict.fromkeys(range(3),code)
            case(name,qc,body,ref.expected(ref.truth(a,qc),cy,bad))
        pair=replace(q,ranks=(1,2),weights=(3,5))
        wire=generate(a,pair)[0]
        wire[1]=frame(pair.tag,65534,ref.ref_y(a,replace(pair,weights=(5,3))))
        case('swapped',pair,wire,ref.expected(ref.truth(a,pair),'REJECT'))
        missing=pkt[:3]+[b'']
        s=case('supplement',q,missing,ref.expected(tab,bad=dict.fromkeys(range(3),'MISSING')))
        request=s.request()
        retry=supply(a,q,request)
        first=s.result()
        got=s.complete(retry)
        assert got==ref.expected(tab,closed=True)==s.result(True)
        try:s.complete(retry)
        except ValueError:pass
        else:raise AssertionError('late retry')
        public.update(partial=[b.hex() for b in missing],request=request.hex(),
                      retry=[b.hex() for b in retry],first=first,final=got)
        (OUT/('replay_'+mode+'.json')).write_text(dump(public),'utf8')
        for wrong in [replace(q,sid=bytes(16)),replace(q,J=bytes(104))]:
            try:supply(a,wrong,request)
            except ValueError:pass
            else:raise AssertionError('retry context')
        for inval in ['before','reverse','action','wrongfile','threshold','U=z','L=u','restored']:
            a=Archive('v4',mode,invalid=inval)
            if inval=='threshold':a.correct({1:(15,10)})
            if inval=='U=z':a.correct({1:(4,4)})
            if inval=='L=u':a.correct({1:(3,3)})
            if inval=='restored':
                a.correct({1:(3,3)});a.correct({1:(20,20)})
            qc=replace(q,J=a.J)
            broken=inval in ('wrongfile','reverse','threshold')
            expect=ref.expected(tab,bad=dict.fromkeys(range(3),'REJECT')) if broken else ref.expected(ref.truth(a,qc))
            case(inval,qc,generate(a,qc)[0],expect)
        for shape in ('mixed','cross'):
            a=Archive(shape,mode)
            q=challenge(a,90210)
            original=(a.header,a.log[-1][0])
            before=ref.truth(a,q)
            case(shape+'-before',q,generate(a,q)[0],ref.expected(before),ref.ref_y(a,q))
            a.changed()
            q=replace(q,J=a.J)
            assert original==(a.header,a.log[-1][0])
            tab=ref.truth(a,q)
            d=ref.diagnostics(tab,before)
            diag[mode+'_'+shape]=d
            if shape=='mixed':
                assert (d['levels'],d['batches'],d['credentials'],d['shifted'])==({'PASS':328,'HOLD':86,'DENY':38},16,16,0)
            else:
                assert d['nonzero'] and d['shifted'] and len(d['levels'])==3 and d['credentials']<d['batches']
            pkt=generate(a,q)[0]
            case(shape,q,pkt,ref.expected(tab),ref.ref_y(a,q))
            # First batch has several hits. Break the second slot in its actual opening.
            bs=sorted({x[9] for x in tab})
            offset=38+len(a.prefix(bs))
            buf=bytearray(pkt[3])
            if mode=='pp':buf[offset+1]=buf[offset]
            else:
                r=Reader(buf[offset+1:])
                pos=r.number();n=r.pos;r.number()
                buf[offset+1+n:offset+1+r.pos]=rt.varint(pos)
            pkt[3]=frame(q.tag,0,bytes(buf[38:]))
            case('duplicate_slot_'+shape,q,pkt,ref.expected(tab,bad=dict.fromkeys(range(len(tab)),'REJECT')))
            for shared in [False,True]:
                qc=replace(q,h=4,shared=shared)
                wire,info=generate(a,qc)
                if shape=='mixed':assert info['counts']==[9,8,8,9]
                ids=ref.units(qc,tab)
                for n in [1,3]:
                    fault=wire[:]
                    for j in range(n):fault[3+j]=fault[3+j][:-1]
                    bad={i:'REJECT' for part in ids[:n] for i in part}
                    s=case(f'cut_{shape}_{n}',qc,fault,ref.expected(tab,bad=bad))
                    req=s.request()
                    assert s.complete(supply(a,qc,req))==ref.expected(tab,closed=True)==s.result(True)
    for shape in ('mixed','cross'):
        assert diag['pp_'+shape]==diag['tree_'+shape]
    (OUT/'diagnostics.json').write_text(dump(diag),'utf8')
    (OUT/'cases.jsonl').write_text(''.join(dump(x)+'\n' for x in rows),'utf8')
    print('PASS',len(rows),Counter(x['q']['mode'] for x in rows if x['case']=='subset'),diag)
    replay()

if __name__=='__main__':run()
