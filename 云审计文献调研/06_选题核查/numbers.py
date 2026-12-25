"""复算 05 精读记录中引用的数值。仅用标准库，不生成或加载密码学材料。"""
from math import log1p, expm1

def hit(n,m,c,replace=False):
    if not (0<m<=n and 0<=c and (replace or c<=n)):
        raise ValueError("invalid sample parameters")
    if c==0: return 0.0
    if m==n or (not replace and c>n-m): return 1.0
    return -expm1(sum(log1p(-m/(n if replace else n-i)) for i in range(c)))

def first(n,m,replace):
    c=0
    while hit(n,m,c,replace)<0.99:
        c+=1
    return c

if __name__=="__main__":
    print("K05 表5  本文、SKERA、差值（B）", (64+2*80+2*512)//8,512//8,(64+2*80+512)//8)
    for c in [440,460]:
        print(f"A02  10000 块中 100 块坏，抽 {c} 块，无放回 {hit(10000,100,c):.6%}")
    print("A02  达到 99% 最少抽样数，无放回、有放回",first(10000,100,False),first(10000,100,True))
    for gib in (1,40):
        n=gib*2**30//1024
        print("P07  GiB、块数、固定坏块数、达到 99% 最少抽样数（无放回、有放回）",gib,n,n//100,first(n,n//100,False),first(n,n//100,True))
    print("P07  460 次抽样的范围读次数、净字节",460*2,460*(1024+17))
    print("K03  160 bit 元素口径，转换消息和 n=1000 的挑战随机行（B）",8*160//8,1000*160//8)
