"""Optional public-source retrieval. PDFs remain local. No credentials."""
import concurrent.futures as cf,urllib.request as web,urllib.parse as url,json,hashlib
from pathlib import Path
p=Path(__file__).resolve().parents[1]/"local"
p.mkdir(exist_ok=True)
links={
 "halfile":"https://hal.science/hal-03903981v1/file/asiacrypt2022-final314.pdf",
 "pas":"https://ranger.uta.edu/~jiang/publication/Journals/2019/2019-Information%20Sciences%28Hui%20Tian%29.pdf",
 "ndn":"https://conferences.sigcomm.org/acm-icn/2017/proceedings/icn17-10.pdf",
 "etsi":"https://www.etsi.org/deliver/etsi_ts/119100_119199/11910202/01.04.01_60/ts_11910202v010401p.pdf",
 "oruta":"https://iqua.ece.toronto.edu/papers/boyang-tcc14.pdf",
 "wang":"https://onlinelibrary.wiley.com/doi/pdf/10.1002/cpe.70309",
 "wangpage":"https://onlinelibrary.wiley.com/doi/10.1002/cpe.70309",
 "pprev":"https://link.springer.com/content/pdf/10.1007/978-3-031-22972-5_8.pdf",
 "hal":"https://hal.science/hal-03903981/document",
 "halmeta":"https://api.archives-ouvertes.fr/search/?q=halId_s:hal-03903981&fl=title_s,fileMain_s,uri_s&wt=json",
 "ppauthor":"https://perso.ens-lyon.fr/benoit.libert/",
 "dblp":"https://dblp.org/rec/conf/asiacrypt/LibertPR22.html"}
for id,doi in [('wc','10.1002/cpe.70309'),('pc','10.1007/978-3-031-22972-5_8')]:
    for k,a in [('oa','https://api.openalex.org/works/https://doi.org/'),('cr','https://api.crossref.org/works/'),('ss','https://api.semanticscholar.org/graph/v1/paper/DOI:')]:
        links[id+k]=a+doi+('?fields=title,openAccessPdf,authors' if k=='ss' else '')
for i,q in enumerate(["cloud auditing historical authorization revocation shared data","long term digital signature validation revocation timestamp","batch public cloud auditing invalid proof localization","shared data auditing traceability dynamic user revocation"]):
    links[f"oa{i}"]="https://api.openalex.org/works?"+url.urlencode(dict(search=q,filter="from_publication_date:2024-01-01,to_publication_date:2026-12-27",per_page=15))
    links[f"cr{i}"]="https://api.crossref.org/works?"+url.urlencode({"query.bibliographic":q,"filter":"from-pub-date:2024-01-01,until-pub-date:2026-12-27","rows":12})
def fetch(item):
    name,link=item
    try:
        with web.urlopen(web.Request(link,headers={'User-Agent':'Mozilla/5.0 (academic literature check)'}),timeout=60) as resp:
            raw=resp.read()
        kind="pdf" if raw[:4]==b"%PDF" else "json" if raw.lstrip()[:1]==b"{" else "html"
        (p/(name+"."+kind)).write_bytes(raw)
        return [name,link,kind,len(raw),hashlib.sha256(raw).hexdigest()]
    except Exception as e:
        return [name,link,str(e)]
if __name__=="__main__":
    with cf.ThreadPoolExecutor(6) as pool:
        log=list(pool.map(fetch,links.items()))
    (p/'retrieval.json').write_text(json.dumps(log,indent=2),'utf8')
    for row in log:print(row[0],row[2:4])
    from pypdf import PdfReader
    for pdf in p.glob("*.pdf"):
        pdf.with_suffix(".txt").write_text('\f'.join(x.extract_text() for x in PdfReader(pdf).pages),'utf8')
