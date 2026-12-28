"""Check the published numbers against the archived run, without reading a regenerated paper."""
from pathlib import Path
import csv,json
from statistics import median
from collections import defaultdict

D=Path(__file__).resolve().parents[1]
R=D/'results'
def rows(n):
    with (R/'summary'/(n+'.csv')).open(encoding='utf-8-sig',newline='') as f:
        yield from csv.DictReader(f)

def cells(doc,lead):
    out,=[s for s in doc.splitlines() if s.startswith('|'+lead+'|')]
    return out.strip('|').split('|')[1+lead.count('|'):]

def approx(txt,v):
    txt=txt.strip().replace('−','-')
    dec=len(txt.split('.')[1]) if '.' in txt else 0
    assert abs(float(txt)-float(v))<=.500001*10**(-dec),(txt,v)

def check():
    if not __debug__:raise SystemExit('Run without -O')
    paper=next(D.glob('06*.md')).read_text('utf8')
    results=next(D.glob('05*.md')).read_text('utf8')
    guide=(D/'README.md').read_text('utf8')
    groups=defaultdict(list)
    for r in rows('observations'):
        if r['stage'] in ('main','holdout'):
            groups[r['case'],r['strategy'],r['fault'],r['timing'],r['retry']].append(r)
    def cell(case,method='sorted',fault='max',timing='late',retry='split'):
        data=groups[case,method,fault,timing,retry]
        assert len(data)==30
        return data
    def med(data,key):
        return median(float(r[key]) for r in data)
    def compare(labels,keys,data):
        assert len(labels)==len(keys)
        for t,k in zip(labels,keys):approx(t,med(data,k))
    for seed in [100,106,118,123]:
        path=R/'main'/f'mixed_{seed}_pp_452_3.jsonl'
        r,=[z for z in map(json.loads,path.read_bytes().splitlines()) if z.get('matched18')]
        msg=' '.join(map(str,[seed,r['first'],r['before'],r['ref'],r['after']]))
        assert msg in guide,msg
        tags=[str(r['missing'][0])]+[f'{b}/{t}' for b,t in zip(r['before'],r['ref'])]
        assert cells(paper,str(seed))==tags+[str(r['first']),str(r['final'])]
        assert cells(results,str(seed))==tags+[str(sum(r['intrinsic'])),'/'.join(map(str,r['extra'])),str(r['final'])]
    for key,f in zip(['最大命中','均匀选批','按行数加权','HOLD 内最大','DENY 内最大','随机三批'],
                     ['max','uniform','weighted','HOLD','DENY','multi']):
        a=cell('mixed',fault=f)
        row=cells(paper.split('### 7.5')[0],key)
        compare(row[:3],['first','HOLD','DENY'],a)
        assert [int(r) for r in row[3:]]==[sum(float(o[k])==0 for o in a) for k in ['HOLD','DENY']]
    budget={(r['case'],r['field'],r['limit'],r['strategy']):r['n'] for r in rows('constraints')}
    pairs={r['case']:r for r in rows('paired') if r['positive']=='whole' and r['negative']=='sorted'
           and r['fault']=='max' and r['metric']=='first'}
    for key,c in zip(['混合','交错','均匀','偏斜','重排'],['mixed','cross','flat','skew','mirror']):
        row=cells(paper.split('### 7.5')[0],key)
        delta=pairs[c]
        for x,k in zip(row[:2]+row[2][1:-1].split(','),['median','iqr','lo','hi']):
            approx(x,delta[k])
        for x,(f,b) in zip(row[3:],[('maxrows','113'),('maxunit','8192'),('reserved','65536')]):
            assert x=='/'.join(budget[c,f,b,m] for m in ['sorted','whole'])
    for key,c in [('混合','mixed'),('交错','cross')]:
        for label,method in [('缓存重发','cache'),('原组重建','regen'),('拆批补证','split')]:
            data=cell(c,fault='frame',timing='transport',retry=method)
            compare(cells(paper,key+'|'+label),['Br','g1','v1','cache_B'],data)
        for label,method in [('全局','global'),('连续','sorted'),('整批','whole'),('按批','batch')]:
            data=cell(c,method)
            values=[x for t in cells(results,key+' '+label) for x in t.split('/')]
            compare(values,['B0','Bf','g0','v0','recovered','Br','g1','v1'],data)
    print('Article tables 3-6, replay summaries and selected loss and timing tables match the archive.')
if __name__=='__main__':check()
