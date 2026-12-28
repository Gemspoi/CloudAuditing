"""Make a new, empty measurement directory and copy only the public inputs it uses."""
from pathlib import Path
from shutil import copyfile
import re,sys
D=Path(__file__).resolve().parents[1]
P=D.parent
name=sys.argv[1] if len(sys.argv)>1 else 'run1'
if not re.fullmatch('[a-zA-Z0-9_-]{1,16}',name):
    raise SystemExit('Use a short run identifier')
dest=D/'local'/name
if dest.exists():
    raise SystemExit('Run already exists. Use a new run identifier or resume it in place.')
dest.mkdir(parents=True,exist_ok=False)
def copy(f):
    dst=dest/f.relative_to(P)
    dst.parent.mkdir(exist_ok=True,parents=True)
    copyfile(f,dst)
for k in (10,11,12,13,15):
    old=next(P.glob(str(k)+'_*'))
    for f in old.glob('*.py'):
        copy(f)
prior=next(P.glob('18_*'))
for file in ('src/protocol.py','src/oracle.py','configs/test_srs.json'):
    copy(prior/file)
for case in ('mixed','cross'):
    for seed in range(100,130):
        copy(prior/'results/main'/f'fault_{case}_pp_{seed}.jsonl')
for sub in ['src','tests']:
    for f in (D/sub).glob('*.py'):
        copy(f)
copy(D/'06_中文小论文修订稿.md')
run=dest/D.name
(run/'configs').mkdir()
(run/'local').mkdir()
print(run)
