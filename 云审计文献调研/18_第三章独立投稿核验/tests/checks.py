"""Independent integrity and presentation checks. Never reruns a timing condition."""
from pathlib import Path
from collections import Counter,defaultdict
from hashlib import sha256
from statistics import median
from urllib.parse import urlsplit
import json,re,csv
def load(f):
    return json.loads(f.read_text('utf8'))
def sha(f):
    return sha256(f.read_bytes()).hexdigest()
def raw(file):
    return [json.loads(line) for line in file.read_text('utf8').splitlines()]
def check_text(root):
    docs=list(root.glob('*.md'))
    assert len(docs)>=6
    for f in docs:
        text=f.read_text('utf8')
        assert '\ufffd' not in text and '＊＊＊' not in text and text.count('$$')%2==0
        for link in re.findall(r'\]\(([^)]+)\)',text):
            if '://' in link:assert urlsplit(link).netloc and link.startswith(('http://','https://'))
            else:assert (f.parent/link.split('#')[0]).exists(),(f,link)
    paper=next(root.glob('04_*.md')).read_text('utf8')
    body,refs=paper.split('## 参考文献')
    labels=re.findall(r'^\[(\d+)\]',refs,re.M)
    assert labels==[str(i+1) for i in range(len(labels))] and len(labels)>=12
    assert set(labels)==set(re.findall(r'\[(\d+)\]',body)),(labels,set(re.findall(r'\[(\d+)\]',body)))
    for name in ['03_','04_']:
        text=next(root.glob(name+'*.md')).read_text('utf8').replace(',','')
        for k in ['777.57','109.12','104.29','60852','7279','813316','339','296.5','428','31.80','7.12']:
            assert k in text,(name,k)
        for i in range(1,5):assert f'figures/fig{i}.png' in text
    print('Local links, URL syntax, key results, numbered references OK (no live URL test)')
def run(root,compare):
    import regress,sys
    sys.path.insert(0,str(root/'src'))
    import measure
    from stats18 import readset,arm,group_key
    p=root/'results'
    regress.replay()
    cases=raw(p/'cases.jsonl')
    assert len(cases)==98 and all(x['ok'] and x['ordinary_equal'] and x['actual']==x['expected'] for x in cases)
    old=(p/'old.txt').read_text('utf8')
    for mode,name in [('pp','PP'),('tree','Merkle')]:
        assert re.search('repo +'+name+' +correct=6/14',old)
        sub=[x for x in cases if x['case']=='subset' and x['q']['mode']==mode]
        assert len(sub)==14 and sum(x['actual'][2] for x in sub)==10
        assert len({(tuple(x['q']['ranks']),x['q']['J']) for x in sub})==14
    diag=load(p/'diagnostics.json')
    assert diag['pp_cross']['shifted']==449 and diag['pp_cross']['misplaced_grades']==269
    assert diag['tree_mixed']['levels']==dict(PASS=328,HOLD=86,DENY=38)
    assert [r['records'] for r in raw(p/'group_example.jsonl')]==[34,16,19,16,18,16]
    for f in p.glob('slots_*.json'):
        r=load(f);disk=f.with_suffix('.bin')
        assert sha(disk)==r['sha'] and 48*r['points']+r['index']==r['disk']==disk.stat().st_size
        assert r['srs']==measure.op.PARAM_ID.hex() and r['index']==4*(1+len(r['batch_ms']))
    assert load(p/'slots_old.json')['disk']==813316
    print('Regression 98/98, PP and tree 14/14 each, both old controls 6/14. Disk checks OK')
    data=[];seen=set();by=defaultdict(list)
    for run in ['main','pilot']:
        assert load(p/run/'environment.json')['files']==measure.fingerprint()
        assert not list((p/run).glob('*.pending'))
        for x in readset(run):
            k=group_key(x),arm(x),x['seed']
            assert k not in seen
            seen.add(k);data.append(x)
            assert x.get('errors',[0]*4)==[0]*4
            if x['stage']=='cold':continue
            assert x['rounds'] in (1,2) and 0<=x['first']<=x['covered']<=x['s']
            assert x['up']==55+34*x['s']+x.get('retry_up',0)
            if x['stage']=='speed':
                assert sum(x['frames'])==x['down']
                by[run,x['case'],x['s'],x['m'],x['seed']].append(x)
            if x['stage']!='fault':continue
            what=x['fault']
            assert x['A']==0
            if what=='wrong_y':assert x['cy']=='REJECT' and x['covered']==452
            if what in ('silent','directory'):assert x['cy']=='INCOMPLETE' and x['covered']==0
            if what=='missing' and x['shared']:assert x['first']==0
            if what=='drop':assert x['first']==452-(452+x['h']-1)//x['h']
            if what=='drop3':assert x['first']==113
            if what in ('drop','drop3') and x['budget']:assert x['covered']==452
    assert Counter(x['run'] for x in data)=={'main':3450,'pilot':2343}
    for group in by.values():
        assert len({(x['challenge'],x['sample_sha']) for x in group})==1
        assert len({(x['pi'],x['wire']) for x in group if x['route'] not in ('tree','head')})==1
    def rows(case,route):
        return sorted([x for x in data if x['stage']=='speed' and x['run']=='main' and x['case']==case and x['route']==route],key=lambda r:r['seed'])
    t,j,b,v=[rows('old',u) for u in ['tree','joint','batch','stored']]
    assert len(t)==len(j)==len(b)==len(v)==30
    assert [round(median(z['gen'] for z in col),2) for col in (t,j,b,v)]==[58.09,109.12,777.57,104.29]
    assert median(a['down']-c['down'] for a,c in zip(t,j))==60852
    assert round(median(100*(1-c['down']/a['down']) for a,c in zip(t,j)),2)==31.80
    assert round(median(a['gen']/c['gen'] for a,c in zip(b,j)),2)==7.12
    assert all(c['down']-a['down']==7279 for a,c in zip(rows('single','tree'),rows('single','joint')))
    for case,n,m in [('cross',339,428),('mixed',226,296.5)]:
        sel=[x for x in data if x['case']==case and x['run']=='main' and x['stage']=='fault' and
             x['fault']=='missing' and x['budget']==1 and arm(x)=='joint-4sI']
        assert len(sel)==30 and median(x['first'] for x in sel)==n and median(x['covered'] for x in sel)==m
    print(len(seen),'unique records, pairing, windows, outcomes and reported medians OK')
    if compare:
        for sub,expected,n in [('summary',p/'summary',6),('figures',root/'figures',8)]:
            paths=list(expected.glob('*'))
            assert len(paths)==n
            for f in paths:assert sha(f)==sha(root/'recheck'/sub/f.name),f
        print('Rebuilt 6 tables and 8 figures match byte for byte')
    check_text(root)
    manifest=p/'sha256.txt'
    for line in manifest.read_text('utf8').splitlines():
        h,name=line.split('  ',1)
        assert sha(root/name)==h,name
    print('SHA-256 inventory OK')
