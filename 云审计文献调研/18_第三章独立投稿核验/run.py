"""Run from the repository root. Collection commands resume immutable seed blocks."""
from pathlib import Path
import os,sys,subprocess,argparse,json
root=Path(__file__).resolve().parent
if not __debug__:raise SystemExit('Run without -O')
sys.dont_write_bytecode=True
os.environ.update(PYTHONUTF8='1',PYTHONDONTWRITEBYTECODE='1')
src=root/'src'
sys.path[:0]=[str(src),str(root/'tests')]
def call(module,*args,python=None):
    subprocess.run([python or sys.executable,'-B','-X','utf8',str(src/(module+'.py')),*map(str,args)],check=True)
def graphs(out):
    python=os.environ.get('PLOT18') or ('E:/python/python.exe' if Path('E:/python/python.exe').exists() else sys.executable)
    call('plot18',out/'summary',out/'figures',python=python)
def report(out):
    call('stats18',out/'summary')
    graphs(out)
def regressions():
    import regress
    where=root/'recheck'/'tests'
    where.mkdir(exist_ok=True,parents=True)
    regress.OUT=where
    replay=regress.replay
    regress.replay=lambda: replay(where)
    regress.run()
    for name in ('cases.jsonl','replay_pp.json','replay_tree.json','diagnostics.json'):
        path=where/name
        expected=root/'results'/path.name
        if not expected.exists():expected.write_bytes(path.read_bytes())
        assert expected.read_bytes()==path.read_bytes(),path
    print('Public regression records agree byte for byte')
def collect(run):
    dest=root/'results'/run
    inventory=root/'results/summary/sources.csv'
    if inventory.exists() and (dest/'environment.json').exists():
        import csv
        from collections import Counter
        with inventory.open(encoding='utf-8-sig') as file:
            expected=Counter(r['raw'].split('#')[0] for r in csv.DictReader(file) if r['run']==run)
        if expected and all((dest/f).is_file() for f in expected):
            for f,n in expected.items():
                lines=(dest/f).read_text('utf8').splitlines()
                assert len(lines)==n and all(json.loads(line) for line in lines),f
            print(run,len(expected),'completed files. No measurements repeated.')
            return
    stages=['speed','scan','fault','writes'] if run=='pilot' else ['speed','fault']
    for stage in stages:call('measure',run,stage)
    if run=='pilot':call('controls')
    call('alternative',run)
    print(run,'all blocks collected or already present')
def main():
    p=argparse.ArgumentParser()
    p.add_argument('action',choices=['test','pilot','main','report','tables','figures','verify','replay','check'])
    act=p.parse_args().action
    out=root/'recheck'
    if act=='test':regressions()
    if act=='replay':
        import regress
        regress.replay()
    if act in ('main','pilot'):collect(act)
    if act=='tables':call('stats18',out/'summary')
    if act=='figures':graphs(out)
    if act in ('report','verify'):report(out)
    if act in ('check','verify'):
        import checks
        checks.run(root,compare=act=='verify')
if __name__=='__main__':main()
