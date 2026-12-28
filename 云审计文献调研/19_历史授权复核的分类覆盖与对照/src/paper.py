"""Typeset the self-contained Chinese article. No remote fonts, no external content."""
from pathlib import Path
import sys,os,re,functools,math
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'local/lib'))
from reportlab.pdfgen import canvas
from reportlab.pdfbase import pdfmetrics as pm
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.lib.colors import HexColor as colour
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import ImageReader
from PIL import Image
article='06_中文小论文修订稿'
out=Path(os.environ.get('PAPER19',root))
out.mkdir(exist_ok=True,parents=True)
pdf=out/(article+'.pdf')
figdir=Path(os.environ.get('FIG19',root/'figures'))
body=(root/(article+'.md')).read_text('utf8')
fonts={'M':'msyh.ttc','B':'msyhbd.ttc','S':'simsun.ttc'}
for key,file in fonts.items():
    pm.registerFont(TTFont(key,os.environ.get('FONT19_'+key,'C:/Windows/Fonts/'+file),subfontIndex=0))
doc=canvas.Canvas(str(pdf),pagesize=A4,invariant=1,pageCompression=1)
doc.setTitle(body.splitlines()[0][2:])
doc.setAuthor('CloudAuditing')
doc.setSubject('历史签发资格、分级覆盖与可用证据比较')
W,H=A4
L=49
pw=W-2*L
ink='#172F40';blue='#153D59';teal='#08786E';slate='#476270'
missing=set()
def rect(x,y,w,h,fill):
    doc.setFillColor(colour(fill));doc.rect(x,y,w,h,fill=1,stroke=0)
@functools.lru_cache(maxsize=30000)
def width(t,f,fs):
    return pm.stringWidth(t,f,fs)
def plain(x,y,t,f,fs,color=ink,gap=0):
    missing.update(c for c in t if ord(c) not in pm.getFont(f).face.charToGlyph and ord(c)>32)
    doc.setFillColor(colour(color));o=doc.beginText(x,y)
    o.setFont(f,fs);o.setCharSpace(gap);o.textOut(t);o.setCharSpace(0);doc.drawText(o)
sub=re.compile(r'([A-Za-zεπΣ])_(int,c|ext,c|ext|keep|[a-zA-Z]|\([^)]*\))|\bI(0|f)\b')
def draw(x,y,t,f,fs,color=ink,gap=0):
    p=0
    for m in sub.finditer(t):
        lead=t[p:m.start()]+(m[1] or 'I')
        plain(x,y,lead,f,fs,color,gap)
        x+=width(lead,f,fs)+gap*len(lead)
        low=(m[2] or m[3]).strip('()')
        plain(x,y-2.0,low,f,fs*.76,color)
        x+=width(low,f,fs*.76)+.5
        p=m.end()
    if p<len(t):plain(x,y,t[p:],f,fs,color,gap)
def clean(t):
    return re.sub(r'\[([^\]]+)\]\((https?://[^ ]+?)\)(?=[ .，。]|$)',r'\1',t.replace('**',''))
def wrap(t,f,fs,w):
    # Keep words and opening/closing punctuation on their respective sides.
    tokens=re.findall(r'[a-zA-Z0-9_]+(?:[./−–-][a-zA-Z0-9_]+)*|.',t)
    lines=[];line=''
    for item in tokens:
        if width(line+item,f,fs)>w and line:
            if item[0] in '。．，、！：）】％》？：”.,)]%':
                if len(line)>1:
                    lines.append(line[:-1].rstrip());line=line[-1]
            elif line[-1] in '（《【“([、':
                lines.append(line[:-1].rstrip());line=line[-1]
            else:lines.append(line.rstrip());line=''
        line+=item if line else item.lstrip()
    if line:lines.append(line.rstrip())
    return lines
def make(page,scale,show=False):
    lines=[x.strip() for x in page.splitlines() if x.strip()]
    idx=0;top=H-62;ws=None
    def textflow(t,f,fs,leading,space,c=ink,indent=0,justify=False):
        nonlocal top
        chunks=wrap(t,f,fs,pw-indent)
        for j,part in enumerate(chunks):
            gap=(pw-indent-width(part,f,fs))/max(1,len(part)-1) if justify and j+1<len(chunks) else 0
            if show:draw(L+indent,top-fs,part,f,fs,c,min(gap,.55))
            top-=leading
        top-=space
    while idx<len(lines):
        raw=lines[idx];idx+=1
        t=clean(raw)
        if t.startswith('<!-- widths'):
            ws=list(map(float,re.findall(r'\d+',t)));continue
        if t.startswith('!['):
            path=figdir/t.split('/')[-1][:-1]
            with Image.open(path) as im:fw,fh=im.size
            w=pw*min(1,scale**.65);height=w*fh/fw
            top-=5
            if show:doc.drawImage(ImageReader(str(path)),(W-w)/2,top-height,width=w,height=height)
            top-=height+5
        elif t.startswith('# '):
            sz=min(21.3,pw/width(t[2:],'B',1))
            if show:
                draw(L,top-sz,t[2:],'B',sz,blue)
                rect(L,top-sz-12,54,2.4,teal)
            top-=sz+22
        elif t.startswith('## '):
            if idx>1:top-=5*scale
            textflow(t[3:],'B',14.3*scale,21*scale,5*scale,blue)
        elif t.startswith('### '):
            if idx>1:top-=4*scale
            textflow(t[4:],'B',11.4*scale,18.3*scale,4*scale,teal)
        elif t.startswith('> '):
            t=t[2:].replace('　',' ')
            t=re.sub(' +',' ',t)
            if show:
                rect(L,top-23*scale,pw,23*scale,'#ECF4F4')
                rect(L,top-23*scale,2,23*scale,teal)
                draw(L+9,top-15.5*scale,t[:-3].strip(),'M',10.2*scale,blue)
                draw(W-L-25,top-15.5*scale,t[-3:],'M',9.4*scale,teal)
            top-=28*scale
        elif t.startswith('|'):
            arr=[t]
            idx+=1
            while idx<len(lines) and lines[idx].startswith('|'):arr.append(lines[idx]);idx+=1
            assert len(ws)==len(t.split('|'))-2 and sum(ws)==100
            for j,line in enumerate(arr):
                f='B' if j==0 else 'M';fs=8.55*scale
                data=line.strip('|').split('|')
                assert len(data)==len(ws),data
                blocks=[wrap(cell,f,fs,pw*x/100-10) for cell,x in zip(data,ws)]
                h=(max(map(len,blocks))*12.2+7.4)*scale
                if show:
                    rect(L,top-h,pw,h,blue if j==0 else ('#EBF2F4' if j%2==1 else '#F8FAFB'))
                    x=L
                    for k,block in enumerate(blocks):
                        for pos,txt in enumerate(block):
                            assert width(txt,f,fs)<=pw*ws[k]/100-5,(txt,ws[k])
                            draw(x+5,top-(12.2+12.2*pos)*scale,txt,f,fs,'#ffffff' if not j else ink)
                        x+=pw*ws[k]/100
                top-=h
            if show:rect(L,top,pw,.65,'#8DA6B3')
            top-=10*scale
        elif t.startswith('图 '):
            textflow(t,'M',8.55*scale,13.7*scale,9*scale,slate)
        elif t.startswith('表 '):
            textflow(t,'B',9.6*scale,15*scale,3.8*scale,blue)
        elif re.match(r'^\[\d+\]',t):
            y=top
            ref,rest=t.split(' ',1)
            if show:draw(L,y-8.6*scale,ref,'B',8.4*scale,teal)
            textflow(rest,'M',8.65*scale,12.7*scale,5.2*scale,ink,23*scale)
            link=re.search(r'\]\((https?://\S+?)\)(?=[ .，。]|$)',raw)
            if link and show:doc.linkURL(link[1],(L,top,W-L,y),relative=0,thickness=0)
        elif t.startswith('- '):
            if show:rect(L+1,top-9*scale,3.6,3.6,teal)
            textflow(t[2:],'M',9.65*scale,15.1*scale,5.2*scale,ink,11,True)
        elif t.startswith('关键词'):
            textflow(t,'M',9.85*scale,15.2*scale,9.5*scale,teal)
        else:
            textflow(t,'M',10.2*scale,17.4*scale,8.5*scale,ink,0,True)
    return top
pages=body.split('<!-- page -->')
for i,page in enumerate(pages,1):
    top=H-35
    draw(L,top,'共享云数据完整性审计','B',8.5,teal)
    title='历史授权更正与逐项复核    /    研究论文'
    draw(W-L-width(title,'M',8.3),top,title,'M',8.3,slate)
    rect(L,top-10,pw,.65,'#BED0D5')
    rect(L,42,pw,.65,'#BED0D5')
    draw(L,26,'云存储安全研究    ·    修订稿','M',8.2,slate)
    draw(W-L-41,25.5,f'{i:02}   /   {len(pages):02}','B',8.8,blue)
    heading=next((x.strip('# ') for x in page.splitlines() if x.startswith('#')),str(i))
    doc.bookmarkPage('page'+str(i));doc.addOutlineEntry(heading,'page'+str(i))
    scale=1.055
    while make(page,scale)<52 and scale>=.79:scale=round(scale-.005,3)
    bottom=make(page,scale,True)
    print(i,scale,round(bottom),heading)
    assert bottom>49
    doc.showPage()
print('missing glyphs',missing)
doc.save()
