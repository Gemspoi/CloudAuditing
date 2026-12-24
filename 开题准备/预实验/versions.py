"""Local version-binding demo. Reads entire objects. Requires cryptography>=41."""
import csv, hashlib, json, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

def encode(x):
    return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')
def digest(b):
    return hashlib.sha256(b).hexdigest()
def entry(file, rev, data):
    return [file,rev,len(data),digest(data)]

def demo(out):
    owner=Ed25519PrivateKey.generate()
    pk=owner.public_key()
    v7={'A':(7,b'old-a'),'B':(4,b'data-b'),'C':(1,b'data-c')}
    v8={**v7,'A':(8,b'new-a')}
    def publish(epoch,files):
        msg=encode(['inventory-v1','course',epoch,[entry(k,*files[k]) for k in sorted(files)]])
        return (msg,owner.sign(msg))
    old,new=publish(7,v7),publish(8,v8)
    # pin is trusted local state, obtained from the owner before requesting a response.
    pins={7:digest(old[0]),8:digest(new[0])}
    def verify(epoch,manifest,req,rows):
        msg,sig=manifest
        try: pk.verify(sig,msg)
        except InvalidSignature: return 'BAD_SIGNATURE'
        if digest(msg)!=pins[epoch]: return 'WRONG_SNAPSHOT'
        context,inventory,e,records=json.loads(msg)
        if [context,inventory,e]!=['inventory-v1','course',epoch]: return 'WRONG_SCOPE'
        refs={r[0]:r for r in records}
        if not rows: return 'INCOMPLETE'
        names=[x[1] for x in rows]
        if len(set(names))!=len(names): return 'DUPLICATE'
        if set(names)!=set(refs): return 'INCOMPLETE'
        for rid,k,rev,data in rows:
            if req!=rid: return 'REQUEST_MISMATCH'
            if rev!=refs[k][1]: return 'WRONG_VERSION'
            if entry(k,rev,data)!=refs[k]: return 'CONTENT_MISMATCH'
        return 'ACCEPT_'+str(epoch)
    def response(req,files):
        return [(req,k,*v) for k,v in files.items()]
    a=response('r7',v7)
    b=response('r8',v8)
    cases=[
       ('snapshot7_after_commit8',7,old,'r7',a,'ACCEPT_7'),
       ('new_round',8,new,'r8',b,'ACCEPT_8'),
       ('prior_signed_manifest',8,old,'r8',b,'WRONG_SNAPSHOT'),
       ('old_object',8,new,'r8',response('r8',v7),'WRONG_VERSION'),
       ('replace_version_only',8,new,'r8',[('r8','A',8,b'old-a')]+b[1:],'CONTENT_MISMATCH'),
       ('new_object_in_old_round',7,old,'r7',response('r7',v8),'WRONG_VERSION'),
       ('missing',8,new,'r8',b[:-1],'INCOMPLETE'),
       ('duplicate',8,new,'r8',b+b[:1],'DUPLICATE'),
       ('wrong_round',8,new,'r8',response('r7',v8),'REQUEST_MISMATCH'),
       ('damaged_inventory',8,(new[0]+b' ',new[1]),'r8',b,'BAD_SIGNATURE'),
       ('no_reply',8,new,'r8',[],'INCOMPLETE')]
    results=[]
    for name,e,doc,req,rows,expected in cases:
        got=verify(e,doc,req,rows)
        assert got==expected,(name,expected,got)
        results.append((name,e,expected,got))
        print(name,got)
    out.mkdir(exist_ok=True,parents=True)
    with (out/'versions.csv').open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.writer(f);w.writerow(['case','target_epoch','expected','observed']);w.writerows(results)
if __name__=='__main__':
    demo(Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parent)
