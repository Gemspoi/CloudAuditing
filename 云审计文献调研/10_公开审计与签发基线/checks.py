"""Correctness and policy tests on synthetic data. No secret leakage is simulated."""
from dataclasses import replace
from hashlib import sha256
import random

from content import N, ORDER, block, commit, entries
from audit import Issuer, answer, check, grouping
from bench import challenge, write_csv
from cryptography.exceptions import InvalidSignature
import ranktree as tree


tests = []


def passed(case, detail):
    tests.append({"case": case, "result": "PASS", "detail": detail})


def reject(case, func):
    try:
        func()
    except (ValueError, InvalidSignature) as e:
        passed(case, str(e) or type(e).__name__)
    else:
        raise AssertionError(case)


def validate(t, model):
    def walk(x, left):
        if x.size == 1:
            assert x == model[left]
            return
        assert x == tree.join(x.l, x.r)
        assert abs(x.l.h - x.r.h) <= 1
        walk(x.l, left)
        walk(x.r, left + x.l.size)

    assert t.size == len(model)
    walk(t, 0)


def sequence(points):
    rng = random.Random(494)
    t = tree.build(points[:32], 4)
    model = [tree.leaf(i, 0, i % 4, points[i]) for i in range(32)]
    ops = [0] * 3
    for step in range(2048):
        action = rng.randrange(3 if len(model) > 1 else 2)
        idx = rng.randrange(len(model) + (action == 1))
        ops[action] += 1
        if action == 0:
            i, r, _, _ = tree.verify(t.root, [idx], tree.prove(t, [idx]))[0]
            model[idx] = tree.leaf(i, r + 1, 10 + step, points[32 + step])
            t = tree.change(t, idx, "replace", model[idx])
        elif action == 1:
            model.insert(idx, tree.leaf(N + step, 0, 10 + step, points[32 + step]))
            t = tree.change(t, idx, "insert", model[idx])
        else:
            model.pop(idx)
            t = tree.change(t, idx, "delete")
        validate(t, model)
        ranks = sorted(rng.sample(range(len(model)), min(9, len(model))))
        opened = tree.verify(t.root, ranks, tree.prove(t, ranks))
        assert [tree.leaf(*x) for x in opened] == [model[i] for i in ranks]
    passed("编辑序列与列表逐步核对", "替换、插入、删除各 %s 次" % ops)

    t = tree.build(points, 64)
    model = [tree.leaf(i, 0, i % 64, points[i]) for i in range(N)]
    height = t.h
    ranks = challenge(452)[0]
    rows = []
    for step in range(2049):
        if step:
            if step <= 1024:
                model.insert(0, tree.leaf(N + step, 0, 64, points[step]))
                t = tree.change(t, 0, "insert", model[0])
            else:
                model.pop(0)
                t = tree.change(t, 0, "delete")
        height = max(t.h, height)
        if step % 128 == 0:
            validate(t, model)
            for target, idx in (("固定秩", ranks),
                                ("固定块号", [i + t.size - N for i in ranks])):
                proof = tree.prove(t, idx)
                opened = tree.verify(t.root, idx, proof)
                assert [tree.leaf(*x) for x in opened] == [model[i] for i in idx]
                rows.append(dict(step=step, n=t.size, height=t.h, target=target,
                                 path_B=len(proof),
                                 old_path_B=len(tree.prove(t, idx, legacy=True))))
    assert [x.data[24:] for x in model] == points
    passed("连续首插和首删", f"各 1024 次，树最高 {height} 层，最后内容顺序保持")
    write_csv("连续编辑.csv", rows)


class Budget:
    """Only a length ledger. No access to the values being accounted for."""
    def __init__(self, cert_limit, user_limit):
        self.cert = cert_limit
        self.limit = user_limit
        self.user = {}

    def charge(self, uid, length, fields):
        if (type(length) is not int or length < 0 or not fields
                or set(fields) - {"a", "b"}):
            raise ValueError("invalid request")
        remaining = self.user.get(uid, self.limit)
        if ("a" in fields and length > remaining) or ("b" in fields and length > self.cert):
            raise ValueError("over budget")
        if "a" in fields:
            self.user[uid] = remaining - length
        if "b" in fields:
            self.cert -= length


def budget_tests():
    meter = Budget(13, 8)
    meter.charge(1, 5, "a")
    meter.charge(1, 3, "ab")
    assert meter.cert == 10 and meter.user == {1: 0}
    passed("联合输出按两侧全长扣账", "仅示范计数，未调用秘密函数")
    reject("编辑或换期不重置身份预算", lambda: meter.charge(1, 1, "a"))
    reject("越界联合请求不扣其他余额", lambda: meter.charge(1, 1, "ab"))
    assert meter.cert == 10
    meter.charge(2, 8, "a")
    meter.charge(2, 10, "b")
    reject("跨身份累计证书预算", lambda: meter.charge(1, 1, "b"))
    reject("拒绝负长度", lambda: meter.charge(2, -1, "a"))


def workflows(points):
    a = Issuer(1, 10)
    b = Issuer(2, 11, a.authority)
    new_b = Issuer(2, 12, a.authority)
    c = Issuer(3, 13, a.authority)
    data = [block(i) for i in range(8)]
    t = tree.build(points[:8], 1)
    # Match the origin labels to the actual handover history.
    for i in range(8):
        t = tree.change(t, i, "replace", tree.leaf(i, 0, 10, points[i]))
    former = bytes(32)
    snapshots = []

    def sign(who, generation, operation):
        nonlocal former
        ctx = who.context(generation, len(snapshots), former, sha256(operation).digest())
        pkt = who.sign(ctx, t.root)
        former = sha256(ctx.message(who.master, t.root, False)).digest()
        snapshots.append((ctx, t, pkt))
        idx = list(range(t.size))
        w = list(range(2, t.size + 2))
        opened = check(who.master, ctx, t.root, pkt, idx, w, tree.prove(t, idx),
                       answer(data, w, [idx]), "one")
        assert len(opened) == t.size
        assert all(item[-1] == commit(data[j]) for j, item in enumerate(opened))

    sign(a, 1, b"create")
    sign(b, 2, b"handover A B")
    data[2] = block(2, 1)
    t = tree.change(t, 2, "replace", tree.leaf(2, 1, 11, commit(data[2])))
    sign(b, 2, b"replace id 2 rev 1")
    sign(new_b, 2, b"rotate B")
    data.insert(1, block(8))
    t = tree.change(t, 1, "insert", tree.leaf(8, 0, 12, commit(data[1])))
    sign(new_b, 2, b"insert id 8 before rank 1")
    # The fixture supplies an independently confirmed checkpoint, no exposure oracle.
    assert snapshots[4][1] is t
    sign(c, 3, b"inherit confirmed checkpoint")
    assert all(snapshots[j][1] is snapshots[j+1][1] for j in (0, 2, 4))
    passed("A 到 B，改第 3 块，换期，插入，C 继承", "6 次签头全秩验证，3 次继承复用原树")

    ctx, t, pkt = snapshots[-1]
    idx, w = [0, 1, 3, 8], [2, 3, 5, 7]
    selected = [data[i] for i in idx]
    proof = tree.prove(t, idx)
    payload = answer(selected, w, [list(range(4))])
    params = dict(master=c.master, ctx=ctx, root=t.root, packet=pkt, ranks=idx, weights=w,
                  proof=proof, payload=payload, mode="one")

    def run(**changes):
        return check(**(params | changes))

    def invalid(label, **changes):
        reject(label, lambda: run(**changes))

    opened = run()
    assert [v[:3] for v in opened] == [(0, 0, 10), (8, 0, 12), (2, 1, 11), (7, 0, 10)]
    passed("继承后按新秩读取原块及最新修订", "秩 3 对应 id 2、修订 1")
    invalid("旧头配当前登记", packet=snapshots[-2][2])
    invalid("错用前件", ctx=replace(ctx, prev=bytes(32)))
    invalid("错用权限代", ctx=replace(ctx, generation=2))
    invalid("错用序号", ctx=replace(ctx, seq=4))
    invalid("错用动作", ctx=replace(ctx, operation=bytes(32)))
    invalid("错用凭据期", ctx=replace(ctx, period=12))
    invalid("根计数不符", root=tree.u(10) + t.root[8:])
    invalid("根摘要不符", root=t.root[:8] + bytes(32))
    for off, name in ((64, "证书"), (128, "用户"), (192, "第二秘密")):
        invalid(name + "签名不匹配", packet=pkt[:off] + bytes(64) + pkt[off+64:])
    invalid("缺公钥", packet=pkt[32:])
    invalid("路径截断", proof=proof[:-1])
    invalid("路径冗余", proof=proof + b"a")
    invalid("左子树大小为零", proof=b"\0" + proof[1:])
    invalid("非最短长度", proof=bytes([proof[0]+128, 0]) + proof[1:])
    invalid("旧目录见证", proof=tree.prove(snapshots[1][1], [0, 1, 3, 7]))
    invalid("重复秩", ranks=[0, 1, 1, 8])
    invalid("错误秩", ranks=[0, 2, 3, 8])
    invalid("越界秩", ranks=[0, 1, 3, 9])
    invalid("零权重", weights=[0] + w[1:])
    invalid("非规范标量", payload=ORDER.to_bytes(32, "big") + payload[32:])
    invalid("旧修订的组合", payload=answer(selected[:2]+[block(2)]+selected[3:], w, [[0,1,2,3]]))
    invalid("少交一组", mode="groups")
    groups = grouping([v[2] for v in opened], True)
    separate = answer(selected, w, groups)
    assert run(mode="batch", payload=separate) == run(mode="groups", payload=separate) == opened
    passed("分组逐验和批验", "相同三组、相同叶")
    invalid("多交一组", mode="batch", payload=separate + payload)
    invalid("分组顺序不符", mode="groups", payload=answer(selected, w, groups[::-1]))
    invalid("不能混用回读头", mode="raw", payload=b"".join(selected))
    raw = tree.build([sha256(x).digest() for x in data], 1)
    rawctx = c.context(3, 0, bytes(32), sha256(b"new raw test snapshot").digest())
    rawparams = dict(ctx=rawctx, root=raw.root, packet=c.sign(rawctx, raw.root, True),
                     proof=tree.prove(raw, idx, raw=True), mode="raw")
    assert len(run(**rawparams, payload=b"".join(selected))) == len(idx)
    invalid("回读字节不符", **rawparams, payload=bytes(4096) + b"".join(selected[1:]))
    # Without current state an older, valid packet still verifies.
    oldctx, _, oldpkt = snapshots[-2]
    assert run(ctx=oldctx, packet=oldpkt) == opened
    passed("边界对照，若登记也退回旧状态", "旧头仍验过，说明须另保当前性")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("run without -O")
    points = entries()
    budget_tests()
    sequence(points)
    workflows(points)
    write_csv("功能核对.csv", tests)
    print(len(tests), "checks passed")
