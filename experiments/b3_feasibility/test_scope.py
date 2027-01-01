"""Small functional control. Same credential, four different messages.
Check the delegated route when the independent original is unavailable.
"""
from runtime import (OPS, H, F, build, bundle, challenge, client_parts, count, dataset,
                     oracle, register_all, replace)
from prototype import RA


def run():
    count()
    layout, blobs = dataset([2]*4)
    world = build(layout,1,'tree')
    register_all(world)
    assert len({r[-128:] for r in world.records.values()})==4
    # Keep the original for the final, offline comparison only.
    original = world.records.pop(0)
    base = challenge(world,9703)
    reference = oracle.truth(world,base)
    for route,(v,h) in bundle({'tree':world},blobs):
        q = replace(base,J=v.J)
        server,client = client_parts(route,v,h,q)
        result = client.main(server.first(q.wire()))
        if route=='B3-A':
            oracle.check(result,oracle.expected(reference))
        else:
            missing = {i:'MISSING' for i in range(len(reference))}
            oracle.check(result,oracle.expected(reference,bad=missing))
    world.records[0] = original
    ticket=world.status[0]
    assert H(RA+F+original+ticket[:-16])==world.receipts[0][-32:]
    for route,(v,h) in bundle({'tree':world},blobs):
        q = replace(base,J=v.J)
        server,client = client_parts(route,v,h,q)
        OPS.clear()
        result = client.main(server.first(q.wire()))
        oracle.check(result,oracle.expected(reference))
        assert OPS['verify']==(4 if route=='B3-A' else 12)
    print('PASS: g=1, m=4. Original absent: only the delegated receipt suffices.')
    print('Original restored: matching digest, all five routes agree, 4 vs 12 verifications.')


if __name__=='__main__':
    run()
