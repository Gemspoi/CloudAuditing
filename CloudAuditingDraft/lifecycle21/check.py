"""Check the archived fixtures, optionally re-run only the lifecycle and storage jobs."""
from pathlib import Path
from tempfile import TemporaryDirectory
from hashlib import sha256
import argparse
import subprocess
import shutil
import json
import re
import sys

HERE = Path(__file__).resolve().parent
PAPER = HERE.parent


def files(folder):
    return {f.name:sha256(f.read_bytes()).hexdigest() for f in sorted(folder.glob("*.jsonl"))}


def check_paper(folder):
    log = (folder/"main.log").read_text("utf8", errors="replace")
    bad = [line for line in log.splitlines() if re.search(
        r"Overfull|Underfull|Missing character|Warning:|undefined|^!|Error:", line)]
    assert not bad, bad
    assert "Output written on" in log
    aux = (folder/"main.aux").read_text("utf8")
    labels = re.findall(r"\\newlabel\{([^}]+)\}\{\{([^}]+)\}\{(\d+)", aux)
    for kind, count in (("fig",10), ("tab",14), ("eq",36), ("alg",1)):
        numbers = sorted(int(num) for key,num,page in labels if key.startswith(kind+":"))
        assert numbers == list(range(1,count+1)), (kind,numbers)
    cites = dict(re.findall(r"\\bibcite\{([^}]+)\}\{(\d+)\}", aux))
    assert sorted(map(int,cites.values())) == list(range(1,26))
    for key,num in dict(oruta=4,tian=5,pagcf=6,bbsta=7,yin=8,wangtransfer=10,lilocal=11,hartung=16,pp=21).items():
        assert cites[key] == str(num)
    if shutil.which("pdftotext"):
        text = subprocess.check_output(["pdftotext","-layout","-enc","UTF-8",
                                        str(folder/"main.pdf"),"-"]).decode("utf8")
        pages = [p for p in text.split("\f") if p.strip()]
    else:
        import pypdfium2 as pdf
        with pdf.PdfDocument(folder/"main.pdf") as doc:
            pages = [page.get_textpage().get_text_range() for page in doc]
        text = "\n".join(pages)
    assert all(len("".join(p.split())) > 180 for p in pages)
    assert not any(x in text for x in ("??","本轮修改","上一轮方案","参考师姐论文","Codex","�"))
    print("PDF:", len(pages), "pages. Numbering, citations, extracted text and log OK.")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--rerun",action="store_true")
    cli.add_argument("--paper", type=Path, help="compiled folder containing PDF, aux and log")
    args = cli.parse_args()
    if not __debug__:
        raise SystemExit("Run without -O")
    manifest = json.loads((HERE/"hashes.json").read_text("utf8"))
    assert files(HERE/"raw") == manifest
    if args.rerun:
        with TemporaryDirectory() as tmp:
            for name in ["test_lifecycle.py","storage.py"]:
                subprocess.run([sys.executable,"-B",str(HERE/name),tmp],check=True)
            assert files(Path(tmp)) == manifest
            print("Fresh records match all archived byte streams.")
    if args.paper:
        check_paper(args.paper)
    print("Verified", len(manifest), "lifecycle files.")
