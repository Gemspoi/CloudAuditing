"""离线任务判定的最小回放对照。仅用标准库。输入代表已认证、已按收件时间封存的事实。"""
from dataclasses import dataclass, replace
from pathlib import Path
import csv

# 合成例子。R0 的第 3 项是块 3，删除第 2 项后，R1 的第 3 项变成块 7。
roots = {"R0": (1, 10, 3, 7), "R1": (1, 3, 7)}
def assigned(t):
    return "甲" if t < 6 else "乙"

@dataclass(frozen=True)
class Task:
    key: str = "J"
    opened: int | None = 2
    issuer: str = "甲"
    root: str = "R0"
    position: int = 3
    deadline: int = 10
    change: int | None = None
    switch: bool = False

@dataclass(frozen=True)
class Receipt:
    key: str = "J"
    at: int = 8
    root: str = "R0"
    block: int = 3
    valid: bool = True
    detail: str = "无需定位"

def replay(t, receipts, closed=True):
    """只对授权任务作判决。第一份及时且可归属于本任务的签收占位，包含无效证明。"""
    if t.opened is None:
        return "未启动" if closed else "待启动", "无"
    if t.opened >= t.deadline:
        return "发起过晚", "无"
    if t.issuer != (assigned(t.opened) if t.switch else "甲"):
        return "发起未授权", "无"
    active = "R1" if t.change is not None and t.change <= t.opened else "R0"
    if t.root != active:
        return "发起版本不符", "无"
    if not closed:
        return "收件范围未封存", "不能认定缺席"
    # 列表按可信入口序号排列。重传不重置时限，不产生第二个终局。
    seen = [r for r in receipts if r.key == t.key and r.at >= t.opened]
    if not seen:
        return "截至期限未收件", "无"
    r = seen[0]
    if r.at >= t.deadline:
        return "截至期限未收件", "另有迟到记录"
    if r.root != t.root or r.block != roots[t.root][t.position-1]:
        return "版本或位置不符", "无"
    return ("通过", "无需定位") if r.valid else ("验证失败", r.detail)

def cases():
    t, r = Task(), Receipt()
    u = replace(t, change=4)
    h = replace(u, switch=True)
    bad = replace(r, valid=False, detail="待补分片证据")
    yield "正常", t, [r], True
    yield "恰到截止边界", t, [replace(r,at=10)], True
    yield "先挑战后删除", u, [r], True
    yield "删除后交接，旧回答按时到", h, [r], True
    yield "错用新映射", h, [replace(r,root="R1",block=7)], True
    yield "错误云未补证", h, [bad], True
    yield "重复投递", h, [r,r], True
    yield "同一任务两份不同回答", h, [bad,replace(r,at=9)], True
    yield "无响应", h, [], True
    yield "没有封存记录", h, [], False
    yield "有计划未发起", replace(h,opened=None), [], True
    yield "旧方越权新发", replace(h,opened=7,root="R1"), [], True
    yield "仅有重发任务的回包", h, [replace(r,key="J2",root="R1",block=7)], True
    yield "新方新任务", replace(h,opened=7,issuer="乙",root="R1",key="J2"), [replace(r,key="J2",root="R1",block=7)], True

if __name__ == "__main__":
    with Path(__file__).with_name("事件对照.csv").open("w",encoding="utf-8-sig",newline="") as f:
        writer=csv.writer(f)
        writer.writerow(["情形","计划编号","发起时间","发起人","根","更新时刻","换人时刻","不含截止点","入口记录数","已封存","主状态","补充信息"])
        for label,t,rs,closed in cases():
            result=replay(t, rs, closed)
            writer.writerow([label,t.key,t.opened,t.issuer,t.root,t.change,6 if t.switch else "",t.deadline,len(rs),closed,*result])
            print(label," / ".join(result))
