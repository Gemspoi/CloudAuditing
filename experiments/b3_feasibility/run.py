"""Single-threaded trials. Separate repetitions are assigned to independent processes."""
from runtime import *
import subprocess, time, datetime

if __name__ == '__main__':
    phase, folder = sys.argv[1:3]
    assert phase in ('m','correction')
    jobs = int(sys.argv[3]) if len(sys.argv)>3 else 4
    assert 1 <= jobs <= REPS
    out = Path(folder).resolve()
    out.mkdir(exist_ok=False,parents=True)
    info = dict(meta(), phase=phase, workers=jobs,
                start=datetime.datetime.now().isoformat(),
                source={f.name:H(f.read_bytes()).hex() for f in HERE.glob('*.py')})
    (out/'environment.json').write_bytes((json.dumps(info,indent=2)+'\n').encode())
    env = dict(os.environ, OPENBLAS_NUM_THREADS='1', OMP_NUM_THREADS='1', MKL_NUM_THREADS='1')
    procs = [subprocess.Popen([sys.executable,'-B','-X','utf8',str(HERE/f'benchmark_{phase}.py'),
             str(out),str(i),str(jobs)], env=env) for i in range(jobs)]
    while any(p.poll() is None for p in procs):
        time.sleep(1)
    assert all(p.returncode == 0 for p in procs)
    print('Finished', phase,datetime.datetime.now())
