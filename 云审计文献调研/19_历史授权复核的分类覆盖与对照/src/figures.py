"""Six reproducible plots from R19 summary CSVs. No network or new timings."""
from stats import *
os.environ['MPLCONFIGDIR']=str(ROOT/'local/mpl')
import matplotlib as mpl
mpl.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.font_manager import fontManager,FontProperties
from matplotlib.colors import LinearSegmentedColormap
font=os.getenv('FONT19','C:/Windows/Fonts/msyh.ttc')
fontManager.addfont(font)
mpl.rcParams.update({'font.family':FontProperties(fname=font).get_name(),'font.size':10.2,
 'axes.spines.top':False,'axes.spines.right':False,'axes.edgecolor':'#A6B4BF','axes.labelcolor':'#253D4D',
 'text.color':'#193647','xtick.color':'#284759','ytick.color':'#284759','axes.unicode_minus':False,
 'xtick.major.size':0,'ytick.major.size':0,'grid.color':'#dce4e8','grid.linewidth':.72,'axes.axisbelow':True,
 'axes.titlelocation':'left','axes.titlepad':11,'axes.titlesize':11,'svg.fonttype':'path','svg.hashsalt':'cloud19'})
figdir=Path(os.environ.get('FIG19',ROOT/'figures'))
figdir.mkdir(exist_ok=True,parents=True)
navy,teal,orange,slate,red='#264B73','#078579','#D58930','#8298B1','#B34B3F'
colors=[slate,navy,teal,orange]
labels=['混合','交错','均匀','偏斜','重排']
methods=['全局','连续四组','整批均衡','按批独立']
def reader(n):
    with (DST/(n+'.csv')).open(encoding='utf-8-sig') as f:return list(csv.DictReader(f))
data=[r for r in reader('observations') if r['stage'] in ('main','holdout')]
groups=defaultdict(list)
for r in data:groups[r['case'],r['strategy'],r['fault'],r['timing'],r['retry']].append(r)
def col(c,a,k,f='max',t=None,ret='split'):
    t=t or ('normal' if f=='ok' else 'transport' if f=='frame' else 'late')
    return np.array([float(r[k]) for r in groups[c,a,f,t,ret] if r[k]!='NA'])
def med(*args,**kwargs):return np.median(col(*args,**kwargs))
def save(fig,n):
    fig.savefig(figdir/f'fig{n}.png',dpi=310,facecolor='white')
    fig.savefig(figdir/f'fig{n}.svg',metadata={'Date':None})
    plt.close(fig)
def legend(fig,ax,n=4):
    handles,names=ax.get_legend_handles_labels()
    fig.legend(handles,names,loc='upper center',ncol=n,frameon=False,bbox_to_anchor=(.5,1.015),fontsize=10)
def pair(width=9.0,height=3.45):
    f,axs=plt.subplots(1,2,figsize=(width,height))
    f.subplots_adjust(left=.085,right=.977,top=.76,bottom=.18,wspace=.27)
    return f,axs

def figure1():
    f,axs=pair()
    for ax,fault,title in zip(axs,['max','multi'],['a    缺失命中最多的一批','b    缺失三个随机批']):
        x=np.arange(5)
        for j,a in enumerate(routes):
            # Markers distinguish a median of zero from a missing observation.
            y=np.array([med(c,a,'coverage',fault) for c in cases])
            xx=x+(j-1.5)*.177
            ax.bar(xx,y,.16,color=colors[j],label=methods[j])
            ax.scatter(xx,y,s=8,color=colors[j],zorder=4)
        ax.set(xticks=x,xticklabels=labels,ylim=(-2,103),yticks=[0,25,50,75,100],title=title)
        ax.grid(axis='y')
    axs[0].set_ylabel('首轮可核比例中位数（%）')
    legend(f,axs[0]);save(f,1)

def figure2():
    f,axs=pair(height=3.7)
    f.subplots_adjust(top=.81,bottom=.07,wspace=.25,left=.095)
    cmap=LinearSegmentedColormap.from_list('teal',['#f0f5f6','#8bc8bd','#00635d'])
    for ax,a,title in zip(axs,['sorted','whole'],['a    连续四组','b    整批均衡']):
        matrix=np.array([[med(c,a,k) for k in ['coverage',*levels]] for c in cases])
        ax.imshow(matrix,aspect='auto',vmin=0,vmax=100,cmap=cmap)
        ax.set(xticks=range(4),xticklabels=['全部','PASS','HOLD','DENY'],yticks=range(5),yticklabels=labels)
        ax.xaxis.tick_top()
        ax.set_title(title+'  ·  中位数（%）',pad=11)
        for spine in ax.spines.values():spine.set_visible(False)
        for (i,j),v in np.ndenumerate(matrix):
            ax.text(j,i,f'{v:.1f}',ha='center',va='center',color='white' if v>=71 else '#10344B')
    save(f,2)

def figure3():
    f,axs=pair(height=3.48)
    f.subplots_adjust(left=.093,bottom=.19)
    for ax,a,title in zip(axs,['sorted','whole'],['a    连续四组','b    整批均衡']):
        y=np.arange(5);start=np.zeros(5)
        for k,colr,lab in [('first',teal,'已核'),('extra',orange,'组织额外损失'),('intrinsic',slate,'原件固有损失')]:
            values=np.array([col(c,a,k).mean() for c in cases])
            ax.barh(y,values,left=start,color=colr,height=.68,label=lab)
            for i,v in enumerate(values):
                if v>=49:ax.text(start[i]+v/2,i,f'{v:.0f}',va='center',ha='center',color='white',fontsize=9.2)
            start+=values
        assert np.allclose(start,452)
        ax.set(yticks=y,yticklabels=labels,xlim=(0,452),xticks=[0,113,226,339,452],title=title,xlabel='平均行数');ax.invert_yaxis()
    legend(f,axs[0],3);save(f,3)

def figure4():
    f,axs=pair(height=3.68)
    f.subplots_adjust(left=.083,right=.975,bottom=.188,wspace=.23)
    for ax,c,title in zip(axs,['mixed','cross'],['a    混合档','b    交错档']):
        for j,a in enumerate(routes):
            x=col(c,a,'B0')/1024;y=col(c,a,'first')
            ax.scatter(x,y,marker=['o','s','^','D'][j],s=22,color=colors[j],alpha=.68,label=methods[j],edgecolors='none')
            if a!='batch':
                ax.plot([median(x),med(c,a,'Bf')/1024],[median(y),med(c,a,'final')],color=colors[j],ls='--',linewidth=1.5)
                ax.scatter([med(c,a,'Bf')/1024],[med(c,a,'final')],s=44,facecolor='white',edgecolor=colors[j],lw=1.8,zorder=4)
        ax.set(xlabel='双向通信（KiB）',ylim=(-24,470),xlim=(48,72 if c=='mixed' else 82),yticks=[0,113,226,339,452],title=title)
        ax.grid()
    axs[0].set_ylabel('可核行数')
    legend(f,axs[0]);save(f,4)

def figure5():
    f,axs=pair(height=3.65)
    f.subplots_adjust(left=.115,right=.965,wspace=.36,bottom=.18,top=.825)
    a=axs[0];y=np.arange(4)
    for j,k in enumerate(['g0','v0']):
        vals=[med('mixed',n,k,'ok') for n in routes]
        a.barh(y+(j-.5)*.33,vals,.30,color=[navy,teal][j],label=['生成','验证'][j])
        for i,v in enumerate(vals):a.text(v+4,y[i]+(j-.5)*.33,f'{v:.0f}',va='center',fontsize=9)
    a.set(yticks=y,yticklabels=methods,xlim=(0,366),xlabel='时间中位数（ms）',title='a    混合档正常首发');a.invert_yaxis()
    a.legend(loc='lower center',bbox_to_anchor=(.5,1.14),ncol=2,frameon=False)
    b=axs[1]
    for j,k in enumerate(['cache','regen','split']):
        x=[med(c,'sorted','cache_B','frame',ret=k)/1024 for c in cases]
        y=[med(c,'sorted','g1','frame',ret=k) for c in cases]
        b.scatter(x,y,s=53,marker=['o','D','^'][j],edgecolors=[teal,orange,navy][j],facecolors='none' if j==2 else [teal,orange,navy][j],label=['缓存','重建','按批补'][j])
    b.set(xlabel='保留的历史帧（KiB）',ylabel='再发送方计算（ms）',xlim=(-1.5,15),ylim=(-5,91),title='b    连续四组丢首帧，五档中位数')
    b.legend(loc='lower center',bbox_to_anchor=(.47,1.14),ncol=3,frameon=False,columnspacing=.7,handletextpad=.1,fontsize=9.4)
    b.grid();save(f,5)

def figure6():
    f,axs=pair(height=3.73);f.subplots_adjust(left=.09,bottom=.18,wspace=.22,top=.76)
    source=reader('thresholds')
    for ax,c,title in zip(axs,['mixed','cross'],['a    混合档','b    交错档']):
        for j,(fault,budget,label) in enumerate([('max',0,'最大批 · 不补'),('max',1,'最大批 · 补一次'),('uniform',1,'均匀 · 补一次'),('weighted',1,'加权 · 补一次')]):
            row,=[r for r in source if r['case']==c and r['fault']==fault and r['budget']==str(budget)]
            y=np.array([float(row[k]) for k in ('ok','failed')])/1024
            ax.plot([0,100],y,lw=[1.6,2.4,1.8,1.8][j],color=[slate,navy,orange,teal][j],ls=['--','-','-.',':'][j],label=label)
            if j==1:
                u=float(row['equal_pct'])
                ax.scatter(u,0,color=navy,s=28,zorder=4)
                ax.annotate(f'{u:.2f}%',(u,0),xytext=(-8,-22),textcoords='offset points',ha='right',color=navy)
        ax.axhline(0,color='#56727c',lw=.8)
        ax.set(xlabel='缺一批的情景权重（%）',title=title,xlim=(0,100))
        ax.grid(axis='y')
    axs[0].set_ylabel('连续减全局（KiB）')
    legend(f,axs[0]);save(f,6)
if __name__=='__main__':
    for draw in (figure1,figure2,figure3,figure4,figure5,figure6):draw()
    print('6 PNG and SVG pairs')
