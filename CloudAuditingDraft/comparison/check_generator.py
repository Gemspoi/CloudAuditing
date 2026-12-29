"""Read-only interoperability check for the proposed shared G2 input."""
from pathlib import Path
import os, ctypes as ct, json, hashlib

root = Path(__file__).resolve().parents[2]
libfile = Path(os.environ.get("BLST15",root / ".build" / "round15" / "native" / "blst.dll")).resolve()
lib = ct.CDLL(str(libfile))
lib.blst_p2_generator.restype = ct.c_void_p
lib.blst_p2_generator.argtypes = []
lib.blst_p2_compress.argtypes = [ct.c_void_p,ct.c_void_p]
lib.blst_p2_compress.restype = None
buf = (ct.c_ubyte * 96)()
lib.blst_p2_compress(buf,lib.blst_p2_generator())
bls = bytes(buf)
srs = root / "云审计文献调研" / "18_第三章独立投稿核验" / "configs" / "test_srs.json"
pp = bytes.fromhex(json.loads(srs.read_text("utf-8"))[1][0])
assert len(pp)==len(bls)==96
print("blst sha256", hashlib.sha256(libfile.read_bytes()).hexdigest())
print("BLS P2",bls.hex())
print("PP  Z0",pp.hex())
print("same G2 input:",pp==bls)
