"""Rebuild vector figures from the supplied extract or an original observations.csv."""
from pathlib import Path
import sys
import matplotlib as mpl
from matplotlib import font_manager
mpl.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

root=Path(__file__).resolve().parent
cols="stage case mode s strategy h timing fault retry seed first final B0 Bf g0 v0 DENY_n DENY_0 DENY_f DENY intrinsic extra".split()
df=pd.read_csv(sys.argv[1] if len(sys.argv)>1 else root/'data/measurements.csv',usecols=cols)
scale=df.query("stage=='scale' and strategy=='sorted' and mode=='pp' and retry=='split'").copy()
ctrl=df.query("stage=='controls' and timing=='normal' and fault=='ok' and strategy=='sorted'").copy()
trial=df.query("stage in ['main','holdout'] and timing=='late' and fault=='max' and retry=='split' and strategy in ['sorted','whole','batch','global'] and mode=='pp'").copy()
assert (len(scale),len(ctrl),len(trial))==(180,24,600)
if len(sys.argv)>1:
    pd.concat([scale,ctrl,trial])[cols].to_csv(root/'data/measurements.csv',index=False,lineterminator='\n')
scale["N"]=scale.case.str[4:].astype(int)
normal=scale.query("timing=='normal' and fault=='ok'").copy()
normal['KiB']=normal.B0/1024
assert normal.groupby(['N','s','h']).seed.nunique().eq(3).all() and len(normal)==90
assert np.allclose(trial.DENY,100*trial.DENY_0/trial.DENY_n)
assert (trial['first']+trial.intrinsic+trial.extra==trial.s).all()
assert trial.groupby(['case','strategy']).seed.nunique().eq(30).all()
assert ctrl.groupby(['case','mode']).seed.nunique().eq(3).all()
# Use Chinese labels when rebuilding on a computer with a CJK font.
fonts = {f.name for f in font_manager.fontManager.ttflist}
cjk = next((f for f in ('Microsoft YaHei', 'Noto Sans CJK SC', 'Source Han Sans SC', 'SimHei', 'PingFang SC')
            if f in fonts), None)
def label(zh, en):
    return zh if cjk else en
mpl.rcParams.update({'font.family':['DejaVu Sans', cjk] if cjk else ['DejaVu Sans'],'font.size':9.2,'axes.spines.right':False,
    'axes.spines.top':False,'axes.edgecolor':'#536273','axes.linewidth':.7,
    'xtick.color':'#344659','ytick.color':'#344659','axes.labelcolor':'#172a40',
    'text.color':'#14283e','pdf.fonttype':42,'mathtext.fontset':'dejavusans',
    'xtick.major.size':3,'ytick.major.size':3,'axes.axisbelow':True})
blue,orange,teal='#2159a2','#bd4a18','#007566'
styles=[(1,blue,'o','-'),(4,orange,'s','--'),(16,teal,'^','-.')]
out=root/'figures'
out.mkdir(exist_ok=True)
def save(fig,name):
    fig.savefig(out/(name+'.pdf'),bbox_inches='tight',pad_inches=.045,metadata={'CreationDate':None})
    plt.close(fig)
for var,sub,lab,ylims,name in [
    ('N',normal.query("s==452"),label('活块总数 N', 'Total blocks, $N$'),[(0,1320),(250,405),(75,160)],'size'),
    ('s',normal.query("N==16384"),label('抽查块数 s', 'Challenged blocks, $s$'),[(0,1450),(0,402),(33,160)],'sample')]:
    fig,axes=plt.subplots(1,3,figsize=(7.15,2.70))
    fig.subplots_adjust(left=.085,right=.985,wspace=.42,top=.79,bottom=.22)
    for ax,key,title,lim in zip(axes,['g0','v0','KiB'],label(['(a) 生成时间 (ms)','(b) 验证时间 (ms)','(c) 双向通信 (KiB)'], ['(a) Generation (ms)','(b) Verification (ms)','(c) Traffic (KiB)']),ylims):
        ax.set_title(title,fontsize=10,pad=7)
        ax.set_xlabel(lab,labelpad=4)
        ax.grid(axis='y',color='#d8dfe6',lw=.55)
        for h,col,m,ls in styles:
            stat=sub[sub.h==h].groupby(var)[key].agg(['min','median','max'])
            x=stat.index.to_numpy()
            y=stat['median'].to_numpy()
            ax.vlines(x,stat['min'],stat['max'],color=col,alpha=.55,lw=1)
            ax.plot(x,y,ls,marker=m,color=col,mfc='white',ms=4.8,mew=1.15,lw=1.5,label='$h='+str(h)+'$')
        ax.set_xticks(x,[f'{n:g}' for n in x],fontsize=9.1)
        ax.tick_params(axis='y',labelsize=9.1)
        ax.set_ylim(lim)
        ax.margins(x=.105)
    fig.legend(*axes[0].get_legend_handles_labels(),loc='upper center',ncol=3,frameon=False,bbox_to_anchor=(.5,1.065))
    save(fig,name)
cases=['mixed','cross','flat','skew','mirror']
paired=trial.pivot(index=['case','seed'],columns='strategy',values=['first','DENY'])
diff=paired.xs('whole',axis=1,level=1)-paired.xs('sorted',axis=1,level=1)
assert not diff.isna().any().any()
fig,axes=plt.subplots(1,2,figsize=(6.8,2.8),sharey=True)
fig.subplots_adjust(left=.12,right=.975,bottom=.19,top=.85,wspace=.18)
for ax,k,title,lab,lim,c in zip(axes,['first','DENY'],label(['(a) 首轮已核行数','(b) 无资格项覆盖率'], ['(a) Verified rows','(b) DENY coverage']),label(['配对差 (行)','配对差 (百分点)'], ['Difference (rows)','Difference (percentage points)']),[(-28,140),(-110,110)],[blue,orange]):
    ax.axvline(0,color='#567080',ls='--',lw=1)
    ax.set_xlim(lim)
    ax.set_title(title,fontsize=10,pad=7)
    ax.set_xlabel(lab)
    ax.grid(axis='y',color='#e0e6ea',lw=.65)
    for i,case in enumerate(cases):
        z=diff.loc[case,k].to_numpy()
        y=i+np.random.default_rng(2026+i).uniform(-.165,.165,len(z))
        ax.scatter(z,y,color=c,s=14,alpha=.46,linewidths=0)
        ax.scatter(np.median(z),i,color=c,s=42,edgecolors='white',lw=.75,marker='D',zorder=4)
    ax.set_yticks(range(5),label(['混合','交错','均匀','偏斜','重排'], ['Mixed','Interleaved','Uniform','Skewed','Reordered']))
    ax.set_ylim(4.5,-.5)
    ax.spines['left'].set_visible(False)
    ax.tick_params(axis='y',length=0)
save(fig,'paired')
print(diff.groupby(level=0).median())
print(ctrl.groupby(['case','mode'])[['g0','v0','B0']].median().round(2))
print(normal.groupby(['N','s','h'])[['g0','v0','B0']].median().round(2))
def table(name,rows):
    (root/'tables'/(name+'.tex')).write_text(''.join(' & '.join(map(str,row))+r' \\'+'\n' for row in rows),encoding='utf-8',newline='\n')
cases2=trial.query('case=="mixed" and strategy=="sorted" and seed in (100,106)').sort_values('seed')
assert len(cases2)==2 and cases2['first'].eq(226).all()
table('cases',[[r.seed,r.intrinsic,r.extra,r.first,f'{r.DENY_0}/{r.DENY_n}',r.final,f'{r.DENY_f}/{r.DENY_n}'] for r in cases2.itertuples()])
conditions=scale.query("N==16384 and s==452")
ok=conditions.query("timing=='normal'").groupby('h')[['g0','v0','B0']].median()
late=conditions.query("timing=='late' and fault=='max'").groupby('h')[['first','final']].median()
table('units',[[h,f'{r.g0:.2f}',f'{r.v0:.2f}',int(r.B0),int(late.loc[h,'first']),int(late.loc[h,'final'])] for h,r in ok.iterrows()])
bc=ctrl.groupby(['case','mode'])[['g0','v0','B0']].median()
table('backends',[[label]+[format(bc.loc[(case,mode),key],'.0f' if key=='B0' else '.2f') for key in ['g0','v0','B0'] for mode in ('tree','pp')] for case,label in [('mixed','混合'),('cross','交错'),('old','删插'),('single','单项')]])
