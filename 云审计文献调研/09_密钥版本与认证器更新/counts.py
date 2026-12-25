"""Count affected block tags in sequential single operations, not wall-clock timings."""
import csv,math
from pathlib import Path
out=Path(__file__).resolve().parent
def table(file,head,rows):
    with (out/file).open('w',encoding='utf-8-sig',newline='') as h:
        w=csv.writer(h); w.writerow(head.split()); w.writerows(rows)
a=[]
for n in (1024,16384,1048576):
    for pos,j in [('first',1),('middle',n//2+1),('last',n)]:
        a.append([n,pos,j,n,n-j+1,n-j,1,1,0,1])
    a.append([n,'append',n+1,n,0,'NA',1,1,'NA','NA'])
table('原文更新范围.csv','n position j period_old insert_shift_old delete_shift_old fresh_insert stable_insert_new stable_delete_new stable_replace_new',a)
b=[]
for n in (1024,16384,1048576):
    for t in (1,8,64):
        z=n*t
        b.append([n,t,z,z*11,z*11,z+(n//2)+1])
table('全量轮换账目.csv','n rotations cloud_tag_updates exp_s8 mul_s8 plus_mid_insert_including_new',b)
# If K historical effective keys all have n/K blocks, independent of how many owners.
n,c=16384,452
rows=[]
for k in (1,2,4,8,16,32,64,128):
    per=1-math.comb(n-n//k,c)/math.comb(n,c)
    for nret in sorted({0,1,k//2,k}):
        f=1-math.comb(n-n*nret//k,c)/math.comb(n,c)
        y=per*(k-nret)+f
        rows.append([n,c,k,nret,round(per*k,4),round(y,4),round(32*133*y,2),32*133,c*4096])
table('历史来源模型.csv','n c versions retired all_version_groups mixed_groups mixed_B one_group_B read_hash_B',rows)
