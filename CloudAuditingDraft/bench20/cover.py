"""Table 10 and its paired chart. Extract only existing R19 responses, never replay an audit."""
from pathlib import Path
from statistics import median
import csv
import json
import io

PAPER = Path(__file__).resolve().parents[1]
CSV = PAPER / 'data' / 'cover19.csv'
NAMES = {'cross':'交错', 'mixed':'混合', 'flat':'均匀', 'skew':'偏斜', 'mirror':'重排'}


def archived():
    root = next((PAPER.parent/'云审计文献调研').glob('19_*'))
    cfg = json.loads((root/'configs/locked.json').read_text('utf8'))
    def rows(name):
        return [json.loads(x) for x in (root/'results'/name).read_text('utf8').splitlines()]
    for case in NAMES:
        stage = 'main' if case in cfg['main'] else 'holdout'
        begin = cfg[stage][case]
        for seed in range(begin, begin+30):
            table = {x['fault']: x for x in rows(f'overlap/{case}_{seed}.jsonl')}
            reg = {(x['strategy'], x['fault']): x for x in rows(f'{stage}/{case}_{seed}_pp_452_3.jsonl')
                   if x['timing'] == ('normal' if x['fault']=='ok' else 'late') and x['retry']=='split'}
            ok, max1, multi = (reg['batch', k] for k in ('ok', 'max', 'multi'))
            retry = reg['sorted', 'multi']
            assert all(x['challenge']==ok['challenge'] for x in [*table.values(),max1,multi,retry])
            assert set(multi['missing']) == set(retry['missing']) == set(table['multi']['missing'])
            assert len(multi['missing']) == 3 and retry['rounds'] == 2  # first response + one retry
            assert all(not any(x['errors']) for x in [ok,max1,multi,retry])
            bound = 452 - table['multi']['intrinsic']
            assert bound == 452 - sum(multi['intrinsic']) == 452 - sum(retry['intrinsic'])
            assert bound - table['multi']['first'] == table['multi']['extra']
            assert table['max']['first'] == max1['first']
            yield dict(case=case, seed=seed, challenge=ok['challenge'],
                       batch_B=ok['first_up']+ok['first_down'], cover_B=table['ok']['cost'],
                       diff1_B=table['max']['cost']-max1['first_up']-max1['first_down'],
                       kept1=max1['first'], available3=bound, batch3=multi['first'],
                       retry3=retry['final'], cover3=table['multi']['first'])


def summary():
    with CSV.open(encoding='utf-8-sig') as f:
        rows = list(csv.DictReader(f))
    assert len(rows)==150 and len({(x['case'],x['seed']) for x in rows})==150
    src = (PAPER/'sections/evaluation.tex').read_text('utf8')
    table = src.split(r'\label{tab:covercontrol}')[1].split(r'\bottomrule')[0]
    reported = {s[0]:list(map(float,s[1:])) for line in table.splitlines()
                if (s:=line.strip().replace('$','').rstrip('\\').split(' & '))[0] in NAMES.values()}
    out = {}
    for case, title in NAMES.items():
        part = [r for r in rows if r['case']==case]
        assert len(part)==30
        assert all(r['available3']==r['batch3']==r['retry3'] for r in part)
        def delta(lhs, rhs=None):
            return median(int(r[lhs]) - (int(r[rhs]) if rhs else 0) for r in part)
        a = delta('cover_B','batch_B')
        z = delta('available3','cover3')
        assert reported[title]==[a,delta('diff1_B'),delta('kept1'),z]
        out[title] = (a, delta('available3','batch3'), z)
    return out


if __name__=='__main__':
    records = list(archived())
    text = io.StringIO()
    writer = csv.DictWriter(text, fieldnames=records[0], lineterminator='\n')
    writer.writeheader()
    writer.writerows(records)
    if CSV.exists():
        assert CSV.read_text('utf8') == text.getvalue()
    else:
        CSV.write_bytes(text.getvalue().encode())
    print('Verified R19 paired rows:',len(records),summary())
