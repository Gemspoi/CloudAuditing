"""Separate signing-batch count from credential count, identity count, and tree layout."""
from base12 import entries, output
from compare12 import Trace, assemble, inspect
from admission import Ledger, group, identity
from bench import challenge
from paged import read_pages


def assignments(b,kind):
    i = b%64
    return {"one":0,"near8":i%8,"far8":33*(i%8),"near64":i,
            "far64":4*i+(i//8)%4,"default":4*i}[kind]


if __name__=="__main__":
    trace = Trace(entries(),"uniform",8192,41172,16)
    view = trace.build(258)
    orig = trace.log
    records = []
    for kind in ("default","one","near8","far8","near64","far64"):
        if kind!="default":
            trace.log = Ledger()
            for b,rows in trace.history.items():
                trace.log.seal(b,rows,assignments(b,kind))
            assert trace.log.archive==orig.archive
        l = trace.log
        l.publish(view.tree.root,258,8192)
        for size in (32,452):
            ranks,w = challenge(size)
            wire,fields,_,_,_ = assemble(trace,view,ranks,w)
            verdict,tm = inspect(l.master,l.trusted,ranks,w,wire)
            assert set(verdict.values())=={"PASS"}
            names = {identity(assignments(b,kind)) for b in verdict}
            records.append(dict(layout=kind,s=size,users=len(names),**fields))
            print(kind,size,len(names),fields["keys"],fields["total_B"],flush=True)
        output("交错凭据",records)
