"""Check the archived data, summaries and plots using just the standard library.
Use analyze.py to re-check the individual protocol observations and statistics.
"""
import argparse
import csv
import hashlib
import json
import struct
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MANIFEST = ROOT/'manifest.json'


def sha(f):
    return hashlib.sha256(f.read_bytes()).hexdigest()


def verify_inputs():
    counts = {}
    for name, target in [('m',2400),('correction',9000),('policy',9000)]:
        folder = ROOT/'results'/name
        env = json.loads((folder/'environment.json').read_bytes())
        assert env['phase']==name and env['reps']==30
        for key,val in env['source'].items():
            assert sha(ROOT/key)==val, key
        for key,val in env.get('inputs',{}).items():
            assert sha(ROOT/'results/correction'/key)==val
        records = set()
        subs = Counter()
        for i in range(env['workers']):
            f=folder/f'{name}-{i}.jsonl'
            for raw in f.read_bytes().splitlines():
                item=json.loads(raw)
                if name=='m':
                    pair=(item['grow'],item['m'],item['route'])
                    key=(*pair,item['seed'])
                else:
                    pair=(item['r'],item['t'])
                    key=(*pair,item['rep'])
                assert key not in records
                records.add(key)
                subs[pair]+=1
        assert len(records)==target and set(subs.values())=={30}
        counts[name]=len(records)
    for raw in (ROOT/'results/correction/resumptions.jsonl').read_bytes().splitlines():
        log=json.loads(raw)
        assert sha(ROOT/'resume.py')==log['driver']
        for key,expected in log['prefix'].items():
            buf=(ROOT/'results/correction'/key).read_bytes()[:expected['bytes']]
            assert hashlib.sha256(buf).hexdigest()==expected['sha256']
            assert len(buf.splitlines())==expected['rows']
    for f in (ROOT/'results/summary').glob('*.csv'):
        with f.open(encoding='utf8') as src:
            rows=list(csv.DictReader(src))
            assert rows and all(None not in r for r in rows)
            if 'n' in rows[0]:
                assert all(int(r['n'])==30 for r in rows)
    pdfs=sorted((ROOT/'figures').glob('*.pdf'))
    assert len(pdfs)==7
    for f in pdfs:
        data=f.read_bytes()
        assert data.startswith(b'%PDF-') and data.strip().endswith(b'%%EOF')
        png=f.with_suffix('.png').read_bytes()
        assert png[:8]==b'\x89PNG\r\n\x1a\n' and min(struct.unpack('>II',png[16:24]))>=2300
    return counts


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--create',action='store_true',help='only for initial packaging, refuses overwrite')
    args=parser.parse_args()
    assert __debug__
    counts=verify_inputs()
    files=[*ROOT.glob('*.py'),*ROOT.glob('*.md'),ROOT/'.gitattributes']
    for folder in ('figures','results'):
        files.extend(f for f in (ROOT/folder).rglob('*') if f.is_file())
    hashes={f.relative_to(ROOT).as_posix():sha(f) for f in sorted(files)}
    actual=dict(rows=counts,sha256=hashes)
    if args.create:
        with MANIFEST.open('x',encoding='utf8',newline='\n') as fp:
            json.dump(actual,fp,indent=2,ensure_ascii=False)
            fp.write('\n')
    expected=json.loads(MANIFEST.read_bytes())
    if expected!=actual:
        other=expected['sha256']
        raise SystemExit('Changed: '+str(sorted(k for k in hashes.keys()|other.keys()
                                                  if hashes.get(k)!=other.get(k))))
    print('OK',counts,len(hashes),'files, seven PDF/PNG pairs')


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('assertions required')
    main()
