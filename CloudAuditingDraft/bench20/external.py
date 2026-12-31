"""Core audits, no transactions or access control. All keys and masks are public test fixtures."""
from native import *
from struct import pack,unpack
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
import gc
from types import SimpleNamespace
N,K,U=16384,133,4
def word(v):return v.to_bytes(32,'big')
def scalar(x):return int.from_bytes(H(x),'big')%P
def h1(domain,msg):
    return G1.hash_to_group(msg,b'BENCH20_'+domain+b'_BLS12381G1_XMD:SHA-256_SSWU_RO_')
g=h1(b'G',b'g')
g2=G2.hash_to_group(b'g',b'BENCH20_BLS12381G2_XMD:SHA-256_SSWU_RO_')
fid=H(b'bench20/public-file')
def point(raw):
    pt=G1.uncompress(raw)
    assert pt.compress()==raw
    return pt
def unpack_fields(data,k):
    assert len(data)==k*32
    vals=[int.from_bytes(data[j:j+32],'big') for j in range(0,len(data),32)]
    assert all(y<P for y in vals)
    return vals
def fields(xs):
    return b''.join(word(x%P) for x in xs)
def linear(blocks,terms):
    y=[0]*K
    for i,v in terms:
        y=[x+v*z for x,z in zip(y,content.encode(blocks[i]),strict=True)]
    return [z%P for z in y]
def pairtest(x,y):
    return final_verify(x,y)
def basis(x):
    return g.scalar_mul(x%P)

class Oruta:
    # Wang et al., Fig. 7 / Eqs. (4)-(6). Paired public images in the tagging fixture only.
    def __init__(self,bodies,live):
        self.bodies=bodies
        self.sk=[scalar(b'OU'+word(i)) for i in range(U)]
        self.pks=[g2.scalar_mul(x) for x in self.sk]
        self.images=[basis(x) for x in self.sk]
        self.ids=[]
        self.cols=[[] for _ in range(U)]
        inv=[pow(x,-1,P) for x in self.sk]
        for i,buf in enumerate(bodies):
            vi=pack('>Q',(i+1)*1024)
            ident=vi+H(buf+vi)[:16]
            self.ids.append(ident)
            # eta is the shared 133-point public basis. The sum is in the checked content cache.
            beta=h1(b'OH',ident)+point(b.data(live[i])[3])
            owner=i%U
            for j in range(U):
                if j!=owner:
                    z=scalar(b'oa'+word(i)+word(j))
                    self.cols[j].append(basis(z))
                    beta=beta+(-self.images[j].scalar_mul(z))
            self.cols[owner].append(beta.scalar_mul(inv[owner]))
    def prove(self,query):
        terms,rng=query
        tau=[rng.getrandbits(128) for _ in range(K)]
        lam=[pt.scalar_mul(x).compress() for pt,x in zip(content.BASIS,tau)]
        mu=fields([x+r*scalar(y) for x,r,y in zip(linear(self.bodies,terms),tau,lam)])
        phi=b''.join(M1([col[i] for i,v in terms],[v for i,v in terms]).compress() for col in self.cols)
        return b''.join(lam)+mu+phi+b''.join(self.ids[i] for i,v in terms)
    def verify(self,query,raw):
        terms,_=query
        assert len(raw)==(K+U)*48+K*32+len(terms)*24
        lambdas=[raw[i:i+48] for i in range(0,K*48,48)]
        mu=unpack_fields(raw[48*K:80*K],K)
        phi=[point(raw[i:i+48]) for i in range(K*80,K*80+U*48,48)]
        ids=[raw[i:i+24] for i in range(K*80+U*48,len(raw),24)]
        lhs=M1([h1(b'OH',x) for x in ids],[v for i,v in terms])+M1.run(BASIS,mu)
        rhs=miller_loop(M1([point(z) for z in lambdas],[scalar(z) for z in lambdas]),g2)
        for x,pk in zip(phi,self.pks):rhs=rhs*miller_loop(x,pk)
        return pairtest(miller_loop(lhs,g2),rhs)

class Yin:
    # §4.2. One scalar exponent per ciphertext, file signature instantiated with a bound Ed25519 key.
    def __init__(self,ciphertexts):
        self.ct=ciphertexts
        x,r=scalar(b'Y-x'),scalar(b'Y-r')
        self.u=h1(b'Yu',b'u')
        R=g2.scalar_mul(r).compress()
        self.Y=g2.scalar_mul(x)
        sig=(r+x*scalar(R))%P
        signing=b.key('Y-file')
        self.pk=signing.public_key()
        self.tag=fid+R+signing.sign(fid+R)
        self.tags=[(h1(b'Y1',fid+pack('>H',i+1))+self.u.scalar_mul(int.from_bytes(buf,'big')%P)).scalar_mul(sig)
                   for i,buf in enumerate(self.ct)]
    def prove(self,terms):
        T=M1([self.tags[i] for i,x in terms],[x for i,x in terms])
        e=sum(x*int.from_bytes(self.ct[i],'big') for i,x in terms)%P
        return T.compress()+word(e)+self.tag
    def verify(self,terms,raw):
        assert len(raw)==272
        self.pk.verify(raw[-64:],raw[80:-64])
        name,R=raw[80:112],raw[112:208]
        assert name==fid
        key=G2.uncompress(R)+self.Y.scalar_mul(scalar(R))
        u=M1([h1(b'Y1',name+pack('>H',i+1)) for i,x in terms],[x for i,x in terms])
        u=u+self.u.scalar_mul(unpack_fields(raw[48:80],1)[0])
        return pairtest(miller_loop(point(raw[:48]),g2),miller_loop(u,key))

def expand(q):
    # Reproducible challenge tapes for both endpoints, in place of a production PRP/PRF.
    s,r1,r2=unpack('>H32s32s',q)
    ranks=sorted(random.Random(int.from_bytes(r1,'big')).sample(range(N),s))
    coins=random.Random(int.from_bytes(r2,'big'))
    groups={}
    for i in ranks:
        t,j=divmod(i,N//2)
        groups.setdefault((t,j%2),[]).append((i,coins.randrange(1,P)))
    return sorted(groups.items())
def omega(i):
    t,j=divmod(i,N//2)
    return fid+pack('>BII',j%2,t+1,j+1)

class BBSTA:
    # Ren et al., §4.2. Two identities, two key epochs. Aggregate tags at Verify on the event side.
    def __init__(self,ciphertexts):
        self.ct=ciphertexts
        m=scalar(b'B.master')
        self.mpk=g2.scalar_mul(m)
        self.pk={}
        self.A={}
        self.events={}
        for t in range(2):
            for user in range(2):
                version=t,user
                key=bytes(version)
                part=h1(b'B1',bytes([user])).scalar_mul(m)
                sk=(scalar(b'B.secret'+key)+scalar(part.compress()))%P
                self.pk[version]=g2.scalar_mul(sk)
                coeffs=[scalar(b'B.a'+key+word(i)) for i in range(K)]
                self.A[version]=M1.affine([basis(x) for x in coeffs])
                for i in range(t*N//2+user,(t+1)*N//2,2):
                    dot=sum(x*y for x,y in zip(coeffs,content.encode(self.ct[i])))
                    self.events[i]=part+(h1(b'B3',omega(i))+basis(dot)).scalar_mul(sk)
        chunks=[h1(b'B3',pack('>I',t+1)+b''.join(self.ct[t*N//2:(t+1)*N//2])) for t in range(2)]
        self.root=h1(b'B3',b''.join(x.compress() for x in chunks))
        c=(scalar(b'CSP')+scalar(h1(b'B1',b'CSP').scalar_mul(m).compress()))%P
        self.sig=self.root.scalar_mul(c).compress()
        self.cpk=g2.scalar_mul(c)
    def prove(self,q):
        return b''.join(fields(linear(self.ct,terms)) for _,terms in expand(q))+self.sig
    def verify(self,q,raw):
        if not pairtest(miller_loop(point(raw[-48:]),g2),miller_loop(self.root,self.cpk)):return False
        groups=expand(q)
        assert len(raw)==len(groups)*K*32+48
        sig,partial=G1(),G1()
        rhs=None
        for j,(v,terms) in enumerate(groups):
            mu=unpack_fields(raw[32*K*j:32*K*(j+1)],K)
            w=[x for i,x in terms]
            sig=sig+M1([self.events[i] for i,x in terms],w)
            partial=partial+h1(b'B1',bytes([v[1]])).scalar_mul(sum(w)%P)
            u=M1([h1(b'B3',omega(i)) for i,x in terms],w)+M1.run(self.A[v],mu)
            pair=miller_loop(u,self.pk[v])
            rhs=pair if rhs is None else rhs*pair
        return pairtest(miller_loop(sig,g2),miller_loop(partial,self.mpk)*rhs)

def run(smoke=False):
    path=RAW/'external.jsonl'
    if path.exists() and not smoke:raise FileExistsError(path)
    print('building external fixtures',flush=True)
    live=layout(N)[1]
    bodies=[content.block(*b.data(x)[:2]) for x in live]
    enc=Cipher(algorithms.AES(H(b'test ciphertext')),modes.CTR(bytes(16))).encryptor()
    ctblocks=[enc.update(x) for x in bodies]
    assert not enc.finalize()
    schemes={'oruta':Oruta(bodies,live),'bbsta':BBSTA(ctblocks),'yin':Yin(ctblocks)}
    for s in ((64,) if smoke else (64,128,256,452)):
        for seed in range(99,100 if smoke else (130 if s==452 else 110)):
            ref=p.challenge(SimpleNamespace(J=b'',mode='pp',live=live),seed,s=s,order='sorted')
            terms=list(zip(ref.ranks,ref.weights))
            query=pack('>H32s32s',s,word(seed),word(seed+1800000))
            groups=expand(query)
            assert sorted(x for v,part in groups for x in part)==terms and len(groups)==4
            short=[(i,x%(1<<128)) for i,x in terms]
            requests={'oruta':(short,random.Random(900000+s*1000+seed)),'bbsta':query,'yin':terms}
            rows=[]
            names=list(schemes)
            j=(seed-100)%3
            names=names[j:]+names[:j]
            gc.collect()
            for name in names:
                obj=schemes[name]
                q=requests[name]
                t=tick()
                raw=obj.prove(q)
                a=tick()
                ok=obj.verify(q,raw)
                end=tick()
                assert ok
                if seed==99:
                    i={'oruta':K*48+31,'yin':79,'bbsta':31}[name]
                    assert not obj.verify(q,raw[:i]+bytes([raw[i]^1])+raw[i+1:])
                rows.append(dict(case=str(N),N=N,route=name,s=s,seed=seed,gen_ns=a-t,ver_ns=end-a,
                                 down=len(raw),proof_hash=H(raw).hex(),accepted=ok,
                                 ranks_hash=H(ref.wire()[55:]).hex(),weight_bits=128 if name=='oruta' else 255))
            if seed==99:print('warm check',s,[(r['route'],r['down']) for r in rows],flush=True)
            else:emit('external.jsonl',rows)
if __name__=='__main__':run('--check' in sys.argv)
