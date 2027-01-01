"""Figures from verified summaries only. No simulation or resampling here."""
import argparse
import csv
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
from matplotlib import pyplot as plt
from matplotlib.lines import Line2D
from matplotlib import font_manager, ticker
import numpy as np

ROOT = Path(__file__).resolve().parent
fonts = {f.name for f in font_manager.fontManager.ttflist}
font = next(x for x in ['Microsoft YaHei','Noto Sans CJK SC','Source Han Sans SC',
                        'SimHei','SimSun'] if x in fonts)
plt.rcParams.update({'font.family':['DejaVu Sans',font],'font.size':10,'pdf.fonttype':42,
    'axes.spines.top':False,'axes.spines.right':False,'axes.linewidth':.7,
    'axes.edgecolor':'#6a7d8b','axes.labelcolor':'#253e55','text.color':'#142d42',
    'ytick.color':'#304c64','xtick.color':'#304c64','xtick.labelsize':9.2,
    'ytick.labelsize':9.2,'axes.unicode_minus':False,'legend.frameon':False})
styles = {
    'B0':('#738394','x',':'),
    'B1-Tree':('#719ac8','s','--'),
    'B2-Tree':('#194c89','o','-'),
    'B1-PP':('#b490c0','^','--'),
    'B2-PP':('#763f91','D','-'),
    'B3-A':('#c86216','^','-'),
    'B3-B':('#00806c','o','-'),
    'B1-compact':('#846B4D','v','-.'),
    'B1-new':('#9e4c65','s','--')}
M = [4,16,64,128,256]
RATES = [1,5,10,20,30,50]
ROUNDS = [1,5,10,20,50]


def style(name):
    c,m,ls = styles[name]
    return dict(color=c,marker=m,ls=ls,markersize=4.4,markeredgewidth=1.05,
                lw=1.7 if name.startswith('B3') else 1.23,
                markerfacecolor=c if name.startswith('B3') else 'white')


def layout(xs, label, heads, top_labels, low_labels, unit, delta, note):
    fig, axes = plt.subplots(2,2,figsize=(10.3,6.65),gridspec_kw={'height_ratios':[1.25,1]})
    fig.subplots_adjust(left=.089,right=.98,top=.82,bottom=.145,hspace=.62,wspace=.25)
    for col in range(2):
        axes[0,col].set_title(heads[col],size=11.1,weight='bold',pad=9)
        for row in (0,1):
            ax = axes[row,col]
            ax.set_axisbelow(True)
            ax.set_xticks(range(len(xs)),[str(i) for i in xs])
            ax.set_xlim(-.32,len(xs)-.68)
            ax.yaxis.set_major_locator(ticker.MaxNLocator(5))
            ax.grid(axis='y',color='#d9e2e7',lw=.6)
            ax.set_ylabel(unit if row == 0 else delta, labelpad=4)
            ax.tick_params(length=2.4)
            if row:
                ax.axhline(0,color='#6c8799',lw=.86)
                ax.set_xlabel(label)
    for pos,labels in ((.978,top_labels),(.465,low_labels)):
        handles = [Line2D([],[],**style(k),label=v) for k,v in labels]
        fig.legend(handles=handles,loc='upper center',bbox_to_anchor=(.52,pos),
                   ncol=len(handles),borderaxespad=0,fontsize=9.35,handlelength=1.8,
                   columnspacing=1.2,handletextpad=.38)
    fig.text(.53,.025,note,ha='center',fontsize=9.1,color='#465f73')
    return fig,axes


def line(ax,seq,name,den,dx,paired=False):
    vals = np.array([[float(d[k])/den for k in (('low95','median','high95') if paired
                                else ('q1','median','q3'))] for d in seq],dtype=float)
    lo,mid,hi=vals.T
    x=np.arange(len(seq))+dx
    if paired:
        ax.errorbar(x,mid,yerr=np.array([mid-lo,hi-mid]),capsize=2.1,elinewidth=.85,**style(name))
    else:
        ax.plot(x,mid,**style(name))
        ax.fill_between(x,lo,hi,alpha=.092,lw=0,color=styles[name][0])


def write(fig,ax,stem,out,sync=False):
    if sync:
        for pair in ax:
            top = max(a.get_ylim()[1] for a in pair)
            low = min(a.get_ylim()[0] for a in pair)
            for a in pair:
                a.set_ylim(low,top)
    fig.canvas.draw()
    renderer=fig.canvas.get_renderer()
    boxes=[a.get_tightbbox(renderer) for a in [*ax.flat,*fig.legends,*fig.texts]]
    for i,x in enumerate(boxes):
        assert x.x0>=0 and x.y0>=0 and x.x1<=fig.bbox.x1 and x.y1<=fig.bbox.y1,(stem,i,x)
        assert not any(x.overlaps(y) for y in boxes[:i]),(stem,i,[k for k,y in enumerate(boxes[:i]) if x.overlaps(y)])
    fig.savefig(out/(stem+'.pdf'), metadata={'CreationDate':None,'ModDate':None})
    fig.savefig(out/(stem+'.png'),dpi=360)
    plt.close(fig)


def load(folder,filename,dims):
    with (folder/(filename+'.csv')).open(encoding='utf8') as f:
        return {tuple(r[k] for k in dims.split()):r for r in csv.DictReader(f)}


def experiment_m(src,out):
    data=load(src,'m','grow m route metric')
    diff=load(src,'m-paired','grow m left right metric')
    for field,label,den,stem in [('gen','CSP 生成',1,'01-csp'),('ver','TPA 验证',1,'02-tpa'),
                                ('down','证明下行',1024,'03-downlink')]:
        unit='KiB' if field=='down' else 'ms'
        top=[(a,a) for a in list(styles)[:-1]]
        if field=='down':
            top=[('B0','B0'),('B2-Tree','B1 / B2 Tree'),('B2-PP','B1 / B2 PP'),
                 ('B3-A','B3-A'),('B3-B','B3-B / B1-compact')]
        low=[('B3-A','B3-A − B2-Tree'), ('B3-B','B3-B − B2-Tree'),
             ('B1-compact','B3-B − B1-compact')]
        fig,axes=layout(M,'命中原批数 m',['(a) 固定 g = 4','(b) 每批独立凭据，g = m'],top,low,
                        label+' ('+unit+')','配对差 ('+unit+')',
                        '每点 30 次配对，N = 16,384，s = 452。上排为中位数与四分位区间，下排为配对差中位数与 95% 区间。横轴按档位排列。')
        for i in range(2):
            for h,(a,_) in enumerate(top):
                offset=0 if field=='down' else (h-(len(top)-1)/2)*.044
                line(axes[0,i],[data[str(i),str(m),a,field] for m in M],a,den,offset)
            for h,(a,_) in enumerate(low):
                z,w = ('B3-B',a) if a=='B1-compact' else (a,'B2-Tree')
                line(axes[1,i],[diff[str(i),str(m),z,w,field] for m in M],a,den,(h-1)*.09,True)
        write(fig,axes,stem,out,True)


def correction(src,out):
    data=load(src,'correction','task r R route metric')
    diff=load(src,'correction-paired','task r R left right metric')
    for cumulative,xs,xlabel in [(False,RATES,'每轮更正凭据比例 r (%)'),(True,ROUNDS,'累计复核轮数 R')]:
        for wire in (False,True):
            top=[(k,k) for k in ['B1-Tree','B2-Tree','B3-A','B3-B','B1-new']]
            if wire:
                top=[('B2-Tree','B1 / B2 Tree'),('B3-A','B3-A'),('B3-B','B3-B'),('B1-new','B1-new')]
            metric='combined_bytes' if wire else 'combined_ms'
            den=1024 if wire else 1
            unit='KiB' if wire else 'ms'
            if cumulative:
                den*=1024 if wire else 1000
                unit='MiB' if wire else 's'
            low=[('B3-A','B3-A − B2-Tree'),('B3-B','B3-B − B2-Tree'),('B1-new','B1-new − B1-Tree')]
            prefix='每轮更正 10%，' if cumulative else '首轮，'
            label=('累计' if cumulative else '')+('双向通信' if wire else '计算用时')
            left='(a) 已核样本重判'+('，除 B1-new 外等长' if wire else '')
            fig,axes=layout(xs,xlabel,[left,'(b) 新挑战完整审计'],top,low,
                label+' ('+unit+')','配对差 ('+unit+')',prefix+
                '含政策更新和检查点，不含首次建缓存。上排为 30 条轨迹的中位数与四分位区间，下排为配对差与 95% 区间。横轴按档位排列。')
            for i,task in enumerate(('A','B')):
                keys=[(task,'10',str(v)) if cumulative else (task,str(v),'1') for v in xs]
                for h,(a,_) in enumerate(top):
                    dx=(h-(len(top)-1)/2)*.043 if not wire else 0.
                    line(axes[0,i],[data[k+(a,metric)] for k in keys],a,den,dx)
                for h,(a,_) in enumerate(low):
                    ref='B1-Tree' if a=='B1-new' else 'B2-Tree'
                    line(axes[1,i],[diff[k+(a,ref,metric)] for k in keys],a,den,(h-1)*.08,True)
            stem=('06-round-time','07-round-bytes') if cumulative else ('04-rate-time','05-rate-bytes')
            write(fig,axes,stem[int(wire)],out)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--summary',type=Path,default=ROOT/'results/summary')
    parser.add_argument('--out',type=Path,default=ROOT/'figures')
    parser.add_argument('--m-only',action='store_true')
    args=parser.parse_args()
    args.out.mkdir(parents=True,exist_ok=True)
    experiment_m(args.summary,args.out)
    if not args.m_only:
        correction(args.summary,args.out)
