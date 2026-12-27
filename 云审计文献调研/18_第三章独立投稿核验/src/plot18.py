"""Figures from the exported tables only. Tested with Matplotlib 3.7.5."""
import sys,csv,os
from pathlib import Path
from statistics import median
root=Path(__file__).resolve().parents[1]
os.environ['MPLCONFIGDIR']=str(root/'local'/'mpl')
os.environ['MPLBACKEND']='Agg'
import numpy as np
import matplotlib as mpl
import matplotlib.pyplot as plt
from matplotlib import font_manager as fm
from matplotlib.ticker import FuncFormatter
font=Path(os.getenv('FONT18','C:/Windows/Fonts/msyh.ttc'))
if not font.exists():raise SystemExit('set FONT18 to a CJK font file')
fm.fontManager.addfont(str(font))
mpl.rcParams.update({'font.family':fm.FontProperties(fname=str(font)).get_name(),
 'axes.unicode_minus':False,'svg.hashsalt':'paper18','svg.fonttype':'path',
 'font.size':10.5,'axes.titleweight':'bold','axes.titlepad':12,'axes.edgecolor':'#bac7cd',
 'axes.labelcolor':'#203e52','text.color':'#193246','xtick.color':'#284960','ytick.color':'#284960',
 'axes.spines.top':False,'axes.spines.right':False,'axes.axisbelow':True,'lines.linewidth':2.1,
 'grid.color':'#dbe3e8','grid.linewidth':.75,'legend.frameon':False,'legend.fontsize':9})
source=Path(sys.argv[1]) if len(sys.argv)>1 else root/'results/summary'
out=Path(sys.argv[2]) if len(sys.argv)>2 else root/'figures'
out.mkdir(exist_ok=True,parents=True)
def read(name):
    with (source/(name+'.csv')).open(encoding='utf-8-sig') as f:return list(csv.DictReader(f))
keys='run stage case s m fault budget fraction reuse retired arm metric'.split()
table={tuple(r[k] for k in keys):r for r in read('summary')}
life=read('lifetime')
def val(case,arm,metric,run='main',stage='speed',s=452,m=0,fault='ok',budget=0,
        fraction='',reuse='',retired='',field='median'):
    k=tuple(map(str,(run,stage,case,s,m,fault,budget,fraction,reuse,retired,arm,metric)))
    return float(table[k][field])
blue='#24578a';teal='#008779';orange='#ce5b28';purple='#68509b';gray='#afbdc7'
colors=[blue,teal,orange,purple]
names=['共同基 PP','双 Merkle','按批 PP','预存 PP']
arms=['joint','tree','batch','stored']
def panel(title):
    fig,axs=plt.subplots(2,2,figsize=(11.6,7.65))
    fig.subplots_adjust(left=.095,right=.98,top=.87,bottom=.115,wspace=.245,hspace=.52)
    fig.text(.055,.949,title,fontsize=15.5,weight='bold')
    for ax in axs.flat:ax.grid(axis='y')
    return fig,axs.flat
def setup(ax,title,unit,labels):
    ax.set_title(title,loc='left',fontsize=11.5)
    ax.set_ylabel(unit)
    ax.set_xticks(range(len(labels)),labels,fontsize=9.4)
def save(fig,i,note):
    fig.text(.054,.026,note,fontsize=9.2,color='#415c70')
    fig.savefig(out/f'fig{i}.png',dpi=220,metadata={'Software':'plot18'})
    fig.savefig(out/f'fig{i}.svg',metadata={'Date':None,'Creator':'plot18'})
    plt.close(fig)
def curves(ax,vectors,codes=(0,1,2,3),legend=True):
    for v,j in zip(vectors,codes):
        ax.plot(range(len(v)),v,['o-','s--','^-','D:'][j],color=colors[j],label=names[j],ms=5)
    if legend:ax.legend(loc='best',ncol=2)
def compare(ax,labels,a,b,la,lb,title,ylabel,top=None):
    x=np.arange(len(labels))
    bars=[ax.bar(x-.18,a,.35,label=la,color=blue),ax.bar(x+.18,b,.35,label=lb,color=teal)]
    for i,bar in enumerate(bars):
        for j,z in enumerate(bar):
            height=z.get_height()
            lift=11 if i and abs(a[j]-b[j])<=.06*max(a+b) else 1
            ax.annotate('%g'%height,(z.get_x()+.5*z.get_width(),height),xytext=(0,lift),
                        textcoords='offset points',ha='center',va='bottom',fontsize=8.5)
    setup(ax,title,ylabel,labels)
    ax.legend(ncol=2,loc='upper left')
    ax.set_ylim(0,top or max(a+b)*1.32)
def figure1():
    f,(a,b,c,d)=panel('01    哪些资格还能复核？')
    opts=['joint-1cI','joint-4cI','joint-4sI','joint-4sS','by_batch']
    labels=['全局','轮转','连续','共享','按批']
    def fault(case,arm,what,k=0,metric='covered'):
        return val(case,arm,metric,stage='extra' if arm=='by_batch' else 'fault',fault=what,budget=0 if arm=='by_batch' else k)
    for ax,case,title in [(a,'mixed','(a)  混合档'),(b,'cross','(b)  交错档')]:
        v=[[fault(case,o,'missing',k) for o in opts] for k in (0,1)]
        compare(ax,labels,*v,'首轮','结案',title+' · 同一批记录缺失','已核行数',580)
    v=[[val('cross',f'joint-{h}cI','covered','pilot','fault',fault='drop',budget=k) for h in (1,2,4,8)] for k in (0,1)]
    compare(c,['1 组','2 组','4 组','8 组'],*v,'首轮','结案','(c)  交错档 · 各丢一帧，探索组','已核行数',595)
    v=[[round(fault(case,o,'missing',1,'bytes')/1024,1) for o in opts] for case in ('mixed','cross')]
    compare(d,labels,*v,'混合档','交错档','(d)  缺批时结案的总通信','双向 KiB',100)
    save(f,1,'每次抽取 452 行。a、b、d 为 30 个挑战的中位数，按批首轮结案，其余最多补一次。c 为 3 个挑战，丢帧大小随分组改变。')
def figure2():
    f,(a,b,c,d)=panel('02    档案分布如何改变开口与整包成本？')
    ms=[2,4,8,16,32,64]
    setup(a,'(a)  64 满批中控制命中批数，探索组','开口生成 / ms',ms)
    curves(a,[[val('full16384',u,'opening','pilot',m=m) for m in ms] for u in arms])
    a.set_yscale('log');a.set_ylim(.4,1700)
    cases=['old','cross','mixed','single'];labels=['主档','交错','混合','全单项']
    for ax,metric,title in [(b,'gen','(b)  整包生成，含内容取数'),(c,'ver','(c)  整包验证')]:
        setup(ax,title,'时间 / ms',labels)
        for j,u in enumerate(arms):
            def readq(field):return np.array([val(t,u,metric,field=field) for t in cases])
            q=readq('median')
            ax.bar(np.arange(4)+(j-1.5)*.2,q,.19,color=colors[j],label=names[j],yerr=[q-readq('q1'),readq('q3')-q],
                   error_kw={'ecolor':'#283644','elinewidth':.85,'capsize':2})
        ax.legend(ncol=2);ax.set_ylim(0,990 if ax==b else 600)
    compare(d,labels,*[[round(val(t,u,'down')/1024,1) for t in cases] for u in arms[:2]],
            '共同基 PP','双 Merkle','(d)  已装参数时的下行','下行 KiB',250)
    save(f,2,'a 为 3 个挑战的实测中位数，纵轴对数。b–d 各 30 个挑战，误差线为第 25 至 75 百分位。PP 三种生成方式的主包相同。')
def figure3():
    f,(a,b,c,d)=panel('03    目录规模、挑战长度与政策更正')
    ns=['full4096','full8192','full16384'];ticks=['4 096','8 192','16 384']
    setup(a,'(a)  建档 · 复用内容承诺','建档 / ms',ticks)
    curves(a,[[val(t,u,'build','pilot','edit') for t in ns] for u in arms[:2]],(0,1))
    setup(b,'(b)  固定 452 行，改变活块数','生成与验证之和 / ms',ticks)
    curves(b,[[val(t,u,'total','pilot') for t in ns] for u in arms[:2]],(0,1))
    sizes=[64,128,256,452]
    setup(c,'(c)  固定 16 384 块，改变抽样行数','生成与验证之和 / ms',sizes)
    curves(c,[[val(ns[-1],u,'total','pilot',s=s) for s in sizes] for u in arms])
    setup(d,'(d)  更正后复核 · 每份凭据覆盖的批数','整包验证 / ms',['1 批','4 批','16 批'])
    for j,(u,q) in enumerate([('joint',0),('joint',1),('tree',0),('tree',1)]):
        y=[val(ns[0],u,'ver','pilot','policy',reuse=v,fraction=q) for v in (1,4,16)]
        d.bar(np.arange(3)+(j-1.5)*.2,y,.185,color=colors[j],label=('PP' if j<2 else '树')+(' · 全部' if q else ' · 零更正'))
    d.set_ylim(0,395);d.legend(ncol=2,loc='upper left')
    save(f,3,'各点为 3 个挑战的探索性中位数。d 固定 4 096 块、452 行，只改变政策视图。政策根构建和独立检查点获取未计入验证。')
def figure4():
    f,(a,b,c,d)=panel('04    预存何时值得？')
    labels=['无','32 批','64 批','完整']
    opts=['joint','prefix32','prefix64','stored']
    for ax,m,t,unit,k in [(a,'disk','(a)  主档 · 缓存前缀与实际文件','磁盘 KiB',1024),
                           (b,'opening','(b)  主档 · 读取、解码和开口生成','开口 / ms',1)]:
        setup(ax,t,unit,labels)
        v=[val('old',u,m,'pilot','budget')/k for u in opts]
        bars=ax.bar(range(4),v,.55,color=[blue,teal,orange,purple])
        ax.bar_label(bars,fmt='%.1f',padding=3);ax.set_ylim(0,1.22*max(v))
    n=[0,256,768]
    setup(c,'(c)  固定现行混合档，改变额外留存条目','磁盘 KiB',n)
    bars=c.bar(range(3),[val('retain','stored','disk','pilot','retention',retired=r)/1024 for r in n],.45,color=purple)
    c.bar_label(bars,fmt='%.1f',padding=3);c.set_ylim(0,90)
    setup(d,'(d)  主档 · 初建开口表摊到每次复核','生成均摊 / ms',['1 次','10 次','100 次'])
    vals=[[median(float(x['gen_avg']) for x in life if x['run']=='main' and x['case']=='old' and x['arm']==u and int(x['r'])==r) for r in [1,10,100]] for u in arms]
    curves(d,vals,legend=False);d.set_yscale('log');d.set_ylim(22,280000);d.legend(ncol=2,loc='upper right')
    save(f,4,'a–c 采用 3 个探索种子。d 是 30 个挑战的生成中位数加一次实测开口表初建成本除以次数，纵轴对数，不含共同建档及网络。')
if __name__=='__main__':
    for fn in (figure1,figure2,figure3,figure4):fn()
    print('4 PNG + 4 SVG',out)
