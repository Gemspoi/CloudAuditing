"""Publication figures from the archived measurements reduced by analyze.py."""
import re
import numpy as np
import matplotlib as mpl
mpl.use('Agg')
from matplotlib import font_manager
from matplotlib import pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import Patch
from matplotlib.ticker import FuncFormatter, MaxNLocator, NullLocator, FixedLocator

fonts={f.name for f in font_manager.fontManager.ttflist}
cn=next((x for x in ('Microsoft YaHei','Noto Sans CJK SC','Source Han Sans SC','SimHei','SimSun') if x in fonts),None)
if not cn:raise RuntimeError('Install Microsoft YaHei or Noto Sans CJK SC for Chinese plot labels')
mpl.rcParams.update({'font.family':['DejaVu Sans',cn],'axes.spines.right':False,'axes.spines.top':False,
    'axes.edgecolor':'#526a7e','text.color':'#122b40','axes.labelcolor':'#122b40','xtick.color':'#243f54',
    'ytick.color':'#243f54','axes.linewidth':.65,'font.size':9.6,'axes.unicode_minus':False,
    'pdf.fonttype':42,'mathtext.fontset':'dejavusans','legend.frameon':False})
# Stable identifiers across the full set, including the upper and lower halves of C.
BLUE,TEAL,AMBER,SLATE,VIOLET='#165ba7','#00806c','#cc681d','#596578','#92538d'
LINE={'tree':(BLUE,'s','-'),'joint':(TEAL,'D','-'),
      'batch':(AMBER,'^','-.'),'head':(SLATE,'o','--'),'rate':(AMBER,'^','-'),
      1:(BLUE,'s','-'),4:(TEAL,'D','--'),16:(AMBER,'^','-.')}
BAR={'tree':BLUE,'joint':TEAL,'li':'#d1852b','pascd':'#b34146','bbsta':VIOLET}
BIB={'oruta':4,'tian':5,'yin':6,'wangtransfer':8,'bbsta':9,'lilocal':10,'hartung':15,'pp':20}
def reference_numbers(paper):
    # BibTeX uses sequential, unlabelled bibitems for this document. An editor may be
    # rewriting main.aux while the tables are being refreshed, so also accept main.bbl.
    aux,bbl=paper/'main.aux',paper/'main.bbl'
    have=[]
    if aux.exists():
        numbers=dict(re.findall(r'\\bibcite\{([^}]+)\}\{(\d+)\}',aux.read_text('utf8')))
        if BIB.keys()<=numbers.keys():have.append({k:int(numbers[k]) for k in BIB})
    if bbl.exists():
        keys=re.findall(r'\\bibitem\{([^}]+)\}',bbl.read_text('utf8'))
        if BIB.keys()<=set(keys):have.append({k:keys.index(k)+1 for k in BIB})
    if len(have)==2 and have[0]!=have[1]:
        raise ValueError('Bibliography changed. Finish compilation before regenerating figures.')
    return have[0] if have else BIB.copy()  # Clean source bundle, archived citation order.

def style(key):
    color,marker,pattern=LINE[key]
    return dict(marker=marker,color=color,linestyle=pattern,markersize=4.4,
                markerfacecolor='white',markeredgewidth=1.1,
                linewidth=1.65 if key in ('tree','joint') else 1.25)
def legend(fig,labels,keys,y=.995,bars=False):
    handles=([Patch(facecolor=BAR[k]) for k in keys] if bars
             else [Line2D([],[],**style(k)) for k in keys])
    fig.legend(handles,labels,loc='upper center',bbox_to_anchor=(.5,y),ncol=len(keys),
               borderaxespad=0,handlelength=1.3 if bars else 2.0,handletextpad=.42,
               columnspacing=1.10,fontsize=9.6)

def frame(ax,title,xs,xlabel,logticks=None):
    ax.grid(axis='y',lw=.52,color='#d8e0e7')
    ax.set_axisbelow(True)
    ax.set_title(title,fontsize=10.5,pad=7)
    ax.set_xlabel(xlabel,fontsize=9.6,labelpad=2.4)
    ax.set_xticks(range(len(xs)),[str(z) for z in xs])
    ax.set_xlim(-.29,len(xs)-.71)
    ax.tick_params(length=2.8,width=.65,labelsize=8.8,pad=2.7)
    if logticks:
        ax.set_yscale('log')
        ax.yaxis.set_minor_locator(NullLocator())
        ax.yaxis.set_major_locator(FixedLocator(logticks))
        ax.yaxis.set_major_formatter(FuncFormatter(lambda x,_:f'{x:g}'))
    else:ax.yaxis.set_major_locator(MaxNLocator(nbins=5,min_n_ticks=3))
    ax.margins(y=.155)
def quartiles(sets):
    return np.array([np.quantile(z,[.25,.5,.75]) for z in sets]).T
def trace(ax,sets,key,offset=0):
    x=np.arange(len(sets))+offset
    lo,m,hi=quartiles(sets)
    ax.errorbar(x,m,yerr=[m-lo,hi-m],**style(key),capsize=2.0,elinewidth=1,
                zorder=3 if key in ('tree','joint') else 2)
def save(fig,paper,name):
    fig.canvas.draw()
    renderer=fig.canvas.get_renderer()
    boxes=[ax.get_tightbbox(renderer) for ax in fig.axes]
    legends=[]
    for item in fig.legends:
        box=item.get_window_extent(renderer)
        assert not any(box.overlaps(x) for x in legends),('legends overlap',name)
        legends.append(box)
        assert box.x0>=0 and box.x1<=fig.bbox.width and box.y1<=fig.bbox.height
        assert not any(box.overlaps(x) for x in boxes),('legend overlaps',name)
    for i,box in enumerate(boxes):
        assert not any(box.overlaps(x) for x in boxes[:i]),('panels overlap',name)
        assert box.y0>=0 and box.x0>=0 and box.x1<=fig.bbox.width,(name,box)
    fig.savefig(paper/'figures'/('bench-'+name+'.pdf'),metadata={'CreationDate':None,'ModDate':None})
    plt.close(fig)

def panel(rows=1,distinct=False):
    fig,axs=plt.subplots(rows,3,figsize=(7.55,2.72 if rows==1 else (5.63 if distinct else 5.10)),squeeze=False)
    fig.subplots_adjust(left=.074,right=.987,top=.75 if rows==1 else .875,
                        bottom=.190 if rows==1 else .096,wspace=.33,
                        hspace=.86 if distinct else .57)
    return fig,axs

def lines(axs,keys,xs,xname,get,kind):
    for col,(ax,title) in enumerate(zip(axs,['整包生成（ms）','验证（ms）','证明下行（KiB）'])):
        ticks=[4,8,16,32,64,128,256,512] if kind in ('A','B') and col==0 else None
        frame(ax,title,xs,xname,ticks)
        # Offset markers within a category only where the series coincide.
        for key in keys:
            distance=.062 if len(xs)==3 else .080
            if kind=='h':
                delta={1:distance,4:-distance,16:0}[key] if col else 0
            elif col==0:
                delta={'tree':-distance,'head':distance}.get(key,0)
            else:
                delta={'joint':-distance,'batch':distance}.get(key,0)
            trace(ax,[get(key,x)[:,col] for x in xs],key,delta)
        if ticks:ax.set_ylim((18,720) if kind=='A' else (3.5,780))
        elif ax.get_ylim()[0]<0:ax.set_ylim(bottom=0)

def external(paper,ss,names,view,v):
    keys=('tree','joint','li','pascd','bbsta')
    refs=reference_numbers(paper)
    cite={'li':'lilocal','pascd':'tian','bbsta':'bbsta'}
    labels=[names[k]+(' [%s]'%refs[cite[k]] if k in cite else '') for k in keys]
    fig,axs=plt.subplots(1,3,figsize=(7.55,3.90),width_ratios=(1,1,1.26))
    fig.subplots_adjust(left=.060,right=.992,top=.754,bottom=.137,wspace=.32)
    legend(fig,labels,keys,bars=True)
    base_style=dict(facecolor='#e0e8ee',edgecolor='#8096a7',linewidth=.45,hatch='////')
    fig.legend([Patch(facecolor=BLUE),Patch(facecolor=TEAL),Patch(**base_style)],
               ['本文-双树(历史增量)','本文-共同基PP(历史增量)','动态目录与内容底座'],
               loc='upper center',bbox_to_anchor=(.5,.915),borderaxespad=0,ncol=3,
               handlelength=1.3,handletextpad=.42,columnspacing=1.10,fontsize=9.2)
    base=quartiles([v(view('scale',16384,s,'head'))[:,2] for s in ss])[1]
    for col,(ax,title) in enumerate(zip(axs,['(a) 证明生成（ms）','(b) 验证（ms）','(c) 证明下行（KiB）'])):
        lower=1. if col==0 else 0.
        frame(ax,title,ss,'抽查块数 s',[1,4,16,64,256] if col==0 else None)
        ax.set_xlim(-.54,len(ss)-.46)
        ax.spines['bottom'].set_zorder(0)
        for j,k in enumerate(keys):
            data='external' if j>=2 else 'scale'
            lo,mid,hi=quartiles([v(view(data,16384,s,k))[:,col] for s in ss])
            x=np.arange(len(ss))+(j-2)*.181
            bottom=lower
            if col==2 and j<2:
                assert ax.get_yscale()=='linear'
                bottom=base
                ax.bar(x,base,width=.158,**base_style,zorder=2)
            assert np.all(lo>lower) and np.all(mid>bottom)
            bars=ax.bar(x,mid-bottom,bottom=bottom,width=.158,color=BAR[k],linewidth=0,zorder=2)
            np.testing.assert_allclose([r.get_y()+r.get_height() for r in bars],mid)
            if np.any(hi>lo):
                ax.errorbar(x,mid,yerr=[mid-lo,hi-mid],fmt='none',ecolor='#17283c',
                            elinewidth=.65,capsize=1.,capthick=.65,zorder=3)
            if col==2:
                # Fixed-width external responses get a single label each. Keep the
                # complete tree at its measured height on the same unbroken scale.
                if k=='li':
                    assert np.all(mid==mid[0])
                    ax.text(1.5,mid[0]+26,f'{mid[0]:,.2f} KiB',ha='center',va='bottom',
                            fontsize=8.6,color='#915410')
                else:
                    if j>=2:assert np.all(mid==mid[0])
                    for i in (range(len(ss)) if j<2 else [len(ss)-1]):
                        ax.text(x[i],hi[i]+23,f'{mid[i]:.2f}',rotation=90,ha='center',va='bottom',
                                fontsize=7.7,color=BAR[k],bbox=dict(facecolor='white',edgecolor='none',pad=.10))
        ax.set_ylim(lower,[730,160,1170][col])
        if col==2:
            ax.yaxis.set_major_locator(FixedLocator([0,256,512,768,1024]))
        assert len(ax.patches)==(7 if col==2 else 5)*len(ss)
        assert all(p.get_y()>=lower and p.get_height()>0 for p in ax.patches)
        assert all(line.get_segments()[-1][-1,1]<=ax.get_ylim()[1] for line in ax.collections)
    save(fig,paper,'D')


def cover_comparison(paper):
    from cover import summary
    ref=reference_numbers(paper)['hartung']
    data=summary()
    delta,independent,extra=np.asarray(list(data.values())).T
    fig,(left,right)=plt.subplots(1,2,figsize=(7.55,2.57))
    fig.subplots_adjust(left=.082,right=.994,top=.74,bottom=.142,wspace=.205)
    fig.legend([Patch(facecolor=BLUE),Patch(facecolor=AMBER),Patch(facecolor=SLATE)],
               ['本文-按批独立',f'覆盖族 [{ref}]（八单元）','首发差额（覆盖族减按批）'],
               loc='upper center',bbox_to_anchor=(.5,.998),ncol=3,handlelength=1.3,
               handletextpad=.42,columnspacing=1.1,fontsize=9.4,borderaxespad=0)
    for ax,title in zip([left,right],['(a) 正常首发通信差（B）','(b) 三批缺失时的额外牵连（行）']):
        frame(ax,title,list(data),'')
        ax.set_xlim(-.54,len(data)-.46)
        ax.tick_params(axis='x',length=0,pad=5,labelsize=9.7)
    x=np.arange(len(data))
    left.axhline(0,color='#354960',lw=.9)
    left.set_ylim(-3180,7050)
    left.set_yticks([-2000,0,2000,4000,6000])
    left.bar(x,delta,width=.56,color=SLATE)
    right.set_ylim(0,132)
    right.set_yticks([0,30,60,90,120])
    for i,v0 in enumerate(delta):
        left.text(i,v0+190*np.sign(v0),f'{v0:+g}'.replace('-','−'),
                  va='bottom' if v0>=0 else 'top',ha='center',fontsize=8.8,
                  bbox=dict(facecolor='white',edgecolor='none',pad=.15))
    for heights,dx,color in [(independent,-.18,BLUE),(extra,.18,AMBER)]:
        right.bar(x+dx,heights,width=.31,color=color)
        for i,y in enumerate(heights):
            if y==0:
                right.plot([i+dx-.15,i+dx+.15],[0,0],color=color,lw=2,clip_on=False,zorder=4)
            right.text(i+dx,y+2.5,f'{y:g}',ha='center',va='bottom',color=BLUE if y==0 else '#122b40',fontsize=8.9,
                       bbox=dict(facecolor='white',edgecolor='none',pad=.15))
    save(fig,paper,'cover')

def draw(context):
    paper,series,ss,Ns,ds,ms,actions,mcost,update,view,v,names,display=(
        context[k] for k in ['PAPER','series','ss','Ns','ds','ms','actions','mcost','update',
                             'view','v','NAMES','DISPLAY'])
    names=names.copy()
    names['batch']+=f"(文献[{reference_numbers(paper)['pp']}]聚合)"
    cover_comparison(paper)
    for label,xs,xname in [('A',Ns,'当前有效数据块数 N'),('B',ss,'抽查块数 s')]:
        fig,axs=panel()
        legend(fig,[names[k] for k in display],display)
        def load(k,x):
            return v(view('scale',x if label=='A' else 16384,452 if label=='A' else x,k))
        lines(axs[0],display,xs,xname,load,label)
        save(fig,paper,label)
    if 'external' in series:external(paper,ss,names,view,v)
    if 'groups' in series:
        fig,axs=panel(2)
        shown=(1,4,16)
        legend(fig,[f'h={h}' for h in shown],shown)
        lines(axs[0],shown,Ns,'当前有效数据块数 N',lambda h,n:v(view('groups','full'+str(n),452,'joint',h)),'h')
        lines(axs[1],shown,ss,'抽查块数 s',lambda h,s:v(view('groups','full16384',s,'joint',h)),'h')
        save(fig,paper,'h')
    if not update:return
    fig,axs=panel(2,True)
    legend(fig,[names['tree'],'本文-PP'],['tree','joint'])
    for ax,a,title in zip(axs[0],actions,['插入','删除','修改']):
        frame(ax,title+'累计时间（ms）',ds,'操作块数')
        for key,line,off in [('tree','tree',.085),('pp','joint',-.085)]:
            trace(ax,[update[a,key,x] for x in ds],line,off)
        ax.set_ylim(bottom=0)
    keys=('tree','joint','head')
    legend(fig,[names[k] for k in keys]+['临界带宽'],(*keys,'rate'),.481)
    for j,ax in enumerate(axs[1]):
        frame(ax,('两端增量（ms）','下行增量（KiB）','临界带宽（Mbit/s）')[j],ms,'命中原批数')
        if j<2:
            # History arrays are stored in head, tree, joint order regardless of legend order.
            for idx,k in [(1,'tree'),(2,'joint'),(0,'head')]:
                trace(ax,[mcost[x][idx][:,3-j] for x in ms],k)
        else:
            trace(ax,[mcost[x][-1] for x in ms],'rate')
            ax.set_ylim(bottom=0)
    save(fig,paper,'C')
