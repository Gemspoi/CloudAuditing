"""Pack the editable paper for Overleaf from this folder, without a Git checkout or TeX."""
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile
import sys

ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT.parent / "CloudAuditingDraft-Overleaf.zip"

def package(dest):
    names = ["main.tex", "refs.bib", "rta.bst", "latexmkrc", "README.md",
             "第21轮_传统云审计流程与联合复核.md", "plot.py", "audit_tables.py", "requirements.txt", "pack_overleaf.py"]
    for pattern in ("review22/*.py", "review22/*.json", "review22/*.md", "review22/raw/*",
                    "lifecycle21/*.py", "lifecycle21/hashes.json", "lifecycle21/*.md", "lifecycle21/*.csv",
                    "lifecycle21/raw/*.jsonl", "sections/*.tex", "tables/*.tex", "figures/*.tex",
                    "figures/*.pdf", "data/*.csv", "bench20/*.py", "bench20/*.c", "bench20/*.json",
                    "bench20/*.txt", "bench20/*.md", "bench20/raw/*.json*", "bench20/summary/*.csv"):
        names.extend(sorted(f.relative_to(ROOT).as_posix() for f in ROOT.glob(pattern)))
    missing = [n for n in names if not (ROOT / n).is_file()]
    if missing:
        raise FileNotFoundError(", ".join(missing))
    if dest.suffix.lower() != ".zip":
        raise ValueError("The output must be a .zip file")
    with ZipFile(dest, "w", compression=ZIP_DEFLATED, compresslevel=9) as z:
        for name in names:
            z.write(ROOT / name, name)
    with ZipFile(dest) as z:
        if z.testzip() is not None or "main.tex" not in z.namelist():
            raise RuntimeError("ZIP verification failed")
    print(f"{dest} ({len(names)} files)")

if __name__ == "__main__":
    package(Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else OUTPUT)
