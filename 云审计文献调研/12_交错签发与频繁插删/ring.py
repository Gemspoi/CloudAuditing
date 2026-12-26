"""A dense and a sparse circular page. The physical order starts at a signed offset."""
from opening import B, value, commit, change


def sequence(size, layout, mode):
    start = layout[0]
    if mode == 257:
        return [(start+j)%B for j in range(size)]
    mask = int.from_bytes(layout[1:],"little")
    slots = [(start+j)%B for j in range(B) if (mask>>((start+j)%B)) & 1]
    if len(slots) != size or slots[0] != start:
        raise ValueError("ring")
    return slots


class Ring:
    def __init__(self, rows, m, timed):
        self.items, self.m, self.timed = list(rows), m, timed
        self.n = len(rows)
        self.slots = [j*B//self.n if m==258 else j for j in range(self.n)]
        self.vec = self.vector()
        self.c = commit(self.vec) if timed else None

    def vector(self):
        out = [0]*B
        for k,x in zip(self.slots,self.items):
            out[k] = value(x,b"P") if self.timed else x.data
        return out

    def rows(self):
        return self.items

    def layout(self):
        buf = bytes([self.slots[0]])
        if self.m == 258:
            buf += sum(1<<i for i in self.slots).to_bytes(32,"little")
        return buf

    def node(self):
        from paged import page_ref, rt
        raw = self.c.compress()+self.layout()
        return rt.Node(self.n,1,page_ref(self.n,self.m,raw),raw,self,None)

    def edit(self, rank, leaf):
        old = self.slots
        n = len(old)
        if self.m == 257:
            start = old[0]
            if leaf is None:
                start += int(rank < n-1-rank)
            else:
                start -= int(rank < n-rank)
            slots = [(start+i)%B for i in range(n+(1 if leaf else -1))]
        elif leaf is None:
            slots = old[:rank]+old[rank+1:]
        else:
            before = old[(rank-1)%n]
            after = old[rank%n]
            gap = (after-before-1)%B
            slots = old[:]
            if gap:
                at = (before+1+(gap-1)//2)%B
            else:
                # Move the shorter run towards a free slot.
                for step in range(1,B):
                    if not self.vec[(after+step)%B]:
                        for k in range(step):
                            ix = (rank+k)%n
                            slots[ix] = (slots[ix]+1)%B
                        at = after
                        break
                    if not self.vec[(before-step)%B]:
                        for k in range(step):
                            ix = (rank-1-k)%n
                            slots[ix] = (slots[ix]-1)%B
                        at = before
                        break
                else:
                    raise ValueError("no space")
            slots.insert(rank,at)
        if leaf is None:
            self.items.pop(rank)
        else:
            self.items.insert(rank,leaf)
        self.slots = slots
        self.n = len(slots)
        after = self.vector()
        edits = [(k,v,after[k]) for k,v in enumerate(self.vec) if v!=after[k]]
        self.vec = after
        if self.timed:
            self.c = change(self.c,edits)
        return len(edits)

class Hybrid(Ring):
    """Reconsider free-space placement only when a page is already being rebuilt."""
    def node(self):
        from paged import page_ref, rt
        raw = self.c.compress()+bytes([self.m-257])+self.layout()
        return rt.Node(self.n,1,page_ref(self.n,259,raw),raw,self,None)
