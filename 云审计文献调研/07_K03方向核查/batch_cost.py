"""Exact expectations for single-commit, fixed-length substitutions. No timings."""
from math import comb
from k03_pilot import dump

n=16384
gamma=4
rows=[]
for b in (1,32,64,128,256,512,1024,n):
    s=n//b
    for w in (1,16,64,256,1024):
        # A cyclic contiguous interval starting at a uniform block overlaps a
        # fixed segment for min(n, b+w-1) starts. No repeated block writes.
        run=s*min(n,b+w-1)/n
        rand=s*(1-comb(n-b,w)/comb(n,w))
        rows.append((n,b,w,s,round(b*run,3),round(b*rand,3),round(b*rand*gamma*20),
                     4*s,160*s,n*20))
dump('批改账目.csv','n b 修改块数 段数 连续重建块期望 分散重建块期望 分散矩阵期望B 全段验配对数 全段转换消息估算B 全段随机行B',rows)
