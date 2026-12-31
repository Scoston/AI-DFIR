"""TraceField controlled checks. No network, model, or field data required."""
from collections import Counter, defaultdict
from heapq import heapify, heappop, heappush
from random import Random
from statistics import mean, median
import json
import math
import sys


def ratio(a, b):
    return round(a / b, 5) if b else None


def metrics(counts):
    tp, fp, fn, tn = counts
    return dict(tp=tp, fp=fp, fn=fn, tn=tn, precision=ratio(tp, tp+fp),
                recall=ratio(tp, tp+fn), fpr=ratio(fp, fp+tn))


def tally(pairs):
    c = Counter((bool(actual), bool(flag)) for actual, flag in pairs)
    return [c[1, 1], c[0, 1], c[1, 0], c[0, 0]]


def register(before, after, masked=(), radius=2, threshold=30):
    """Coordinate keys are (row, column). Mask coordinates refer to after."""
    if radius < 0 or threshold <= 0:
        raise ValueError("invalid radius or threshold")
    masked = set(masked)
    shifts = range(-radius, radius+1)
    def evaluate(dy, dx):
        delta = {k: after[k]-before[y-dy, x-dx] for k in after
                 for y, x in [k] if k not in masked and (y-dy, x-dx) in before}
        if len(delta) < max(8, len(after)*0.5):
            return math.inf, 0, {}
        offset = median(delta.values())
        return median(abs(v-offset) for v in delta.values()), offset, delta
    scores = sorted((evaluate(y, x)[0], y, x) for y in shifts for x in shifts)
    best, y, x = scores[0]
    if not math.isfinite(best) or (len(scores)>1 and scores[1][0] == best):
        raise ValueError("registration uncertain")
    _, offset, delta = evaluate(y, x)
    return (y, x), offset, {k: abs(v-offset)>threshold for k, v in delta.items()}


def imagery(rng):
    trials, hits, held, visible, total, usable = [], 0, 0, 0, 0, 0
    for _ in range(64):
        before = {(y, x): rng.randrange(35, 180) for y in range(28) for x in range(28)}
        dy, dx = rng.randint(-2, 2), rng.randint(-2, 2)
        a, b, c, d = [rng.randrange(3, 17) for i in range(4)]
        sign, offset = rng.choice([-1, 1]), rng.randint(-25, 25)
        after, truth, mask = {}, {}, set()
        for y, x in before:
            if (y-dy, x-dx) not in before:
                continue
            k = y, x
            truth[k] = a <= y < a+6 and b <= x < b+6
            cloud = c <= y < c+8 and d <= x < d+8
            if rng.random() < (0.83 if cloud else 0.02):
                mask.add(k)
            value = before[y-dy, x-dx] + offset + rng.gauss(0, 6)
            if truth[k]:
                value += sign*rng.randrange(20, 55)
            after[k] = 235 if cloud else min(255, max(0, value))
        total += len(after)
        visible += sum(truth.values())
        try:
            shift, _, flags = register(before, after, mask)
        except ValueError:
            held += 1
            continue
        hits += shift == (dy, dx)
        usable += len(flags)
        # Identical pixels for the baseline and method.
        trials.append((tally((truth[k], abs(after[k]-before[k])>30) for k in flags),
                       tally((truth[k], flags[k]) for k in flags)))
    raw, adjusted = [metrics([sum(col) for col in zip(*rows)]) for rows in zip(*trials)]
    return dict(scenes=64, held=held, correct_shifts=hits, pixels=total, scored=usable,
                changed_pixels=visible, raw=raw, registered=adjusted,
                recall_counting_unscored_as_missed=ratio(adjusted['tp'], visible))


def fingerprint(pixels):
    """Horizontal gradients of pre-resampled 9x8 luminance thumbnails."""
    if len(pixels) != 72 or not all(math.isfinite(v) for v in pixels):
        raise ValueError("need 72 finite values")
    return sum(int(pixels[i]>pixels[i+1]) << j
               for j, i in enumerate(i for i in range(72) if i%9!=8))


def nearest(image, archive):
    fp = fingerprint(image)
    return min(((fp ^ candidate).bit_count(), i) for i, candidate in enumerate(archive))


def reuse(rng):
    originals = [[rng.randrange(20, 210) for _ in range(72)] for i in range(100)]
    archive = list(map(fingerprint, originals))
    outcomes = []
    for i, scene in enumerate(originals):
        for kind, query in [
            ("brightness_noise", [v+12+rng.gauss(0, 8) for v in scene]),
            ("shift_one_column", [scene[k if k%9==0 else k-1] for k in range(72)]),
            ("unrelated", [rng.randrange(20, 210) for _ in scene]),
            ("similar_gradients", [v+rng.gauss(0, 24) for v in scene])]:
            distance, match = nearest(query, archive)
            outcomes.append((kind, distance <= 8, match == i))
    return {k: dict(queries=100, flagged=sum(f for kind,f,m in outcomes if kind==k),
                    correct_origin=sum(f and m for kind,f,m in outcomes if kind==k)
                    if k in ("brightness_noise","shift_one_column") else None)
            for k in sorted({v[0] for v in outcomes})}


def event_flags(series, benchmark, sigma=2):
    """Pre-event returns followed by a single target return. Unit exposure."""
    if len(series)!=len(benchmark) or len(series)<11 or sigma<=0:
        raise ValueError("need aligned series")
    residual = [x-y for x,y in zip(series,benchmark)]
    if not all(map(math.isfinite, residual)):
        raise ValueError("invalid return")
    avg = mean(residual[:-1])
    sd = math.sqrt(mean((v-avg)**2 for v in residual[:-1]))
    if sd==0:
        raise ValueError("no variance")
    return abs(residual[-1]-avg)>sigma*sd


def events(rng):
    rows = []
    for i in range(800):
        signal = i%2==0
        market = [rng.gauss(0,1.3) for j in range(41)]
        market[-1] += rng.choice([-3,0,3])
        beta = rng.uniform(.65,1.35)
        prices = [beta*x+rng.gauss(0,1) for x in market]
        if signal:
            prices[-1] += rng.choice([-3,3])
        rows.append((signal, event_flags(prices,[0]*41),event_flags(prices,market)))
    return {name:metrics(tally((r[0],r[i]) for r in rows))
            for i,name in [(1,'unadjusted'),(2,'benchmark_adjusted')]}


def timeline(arrival, edges):
    """Replay by prerequisite constraints. Preserve receipt order on ties."""
    order = {v:i for i,v in enumerate(arrival)}
    if len(order)!=len(arrival):
        raise ValueError("duplicate node")
    links = defaultdict(set)
    degree = Counter()
    for a,b in edges:
        if a not in order or b not in order:
            raise ValueError("missing node")
        if b not in links[a]:
            links[a].add(b)
            degree[b] += 1
    ready = [i for v,i in order.items() if not degree[v]]
    heapify(ready)
    result = []
    while ready:
        v = arrival[heappop(ready)]
        result.append(v)
        for w in links[v]:
            degree[w] -= 1
            if not degree[w]:
                heappush(ready, order[w])
    if len(result)!=len(order):
        raise ValueError("cyclic dependencies")
    return result


def cascade(arrival, edges, unavailable):
    if not set(unavailable).issubset(arrival):
        raise ValueError("unknown dependency")
    affected = set(unavailable)
    ordered = timeline(arrival, edges)
    for v in ordered:
        if any(a in affected and b==v for a,b in edges):
            affected.add(v)
    return [v for v in ordered if v in affected]


def chronology(rng):
    pairs = [(i,j) for i in range(10) for j in range(i+1,10)]
    def correct(seq):
        return sum(seq.index(a)<seq.index(b) for a,b in pairs)
    rows = []
    for _ in range(200):
        arrival = sorted(range(10), key=lambda v:v+rng.expovariate(.25))
        edges = [(a,b) for a,b in pairs if rng.random()<.20]
        noisy = [(b,a) if rng.random()<.12 else (a,b) for a,b in edges]
        try:
            revised = correct(timeline(arrival, noisy))
        except ValueError:
            revised = None
        rows.append((correct(arrival),correct(timeline(arrival,edges)),revised))
    retained = [r for r in rows if r[2] is not None]
    return dict(cases=len(rows),pairs_per_case=45, noisy_holds=len(rows)-len(retained),
                **{name:ratio(sum(r[i] for r in sample),45*len(sample))
                   for name,i,sample in [('arrival',0,rows),('clean',1,rows),
                                         ('matched_arrival',0,retained),('noisy',2,retained)]})


def forecast(rows):
    """List of [issued, target, probability, binary outcome], times numeric UTC."""
    if not rows or any(not all(map(math.isfinite,(a,b,p,y))) or a>=b or
                       not 0<=p<=1 or y not in (0,1) for a,b,p,y in rows):
        raise ValueError("invalid forecast")
    return dict(n=len(rows), brier=round(mean((p-y)**2 for a,b,p,y in rows),6))


def study():
    assert cascade(['port','hub','shop','other'], [('port','hub'),('hub','shop')], ['port']) == ['port','hub','shop']
    assert forecast([[1,2,.75,1],[2,3,.25,0]])['brier']==.0625
    for f,args in [(timeline,([0,1],[(0,1),(1,0)])),(forecast,([[2,1,.3,0]],)),
                   (timeline,([0],[(1,0)])),(event_flags,([0]*41,[0]*41))]:
        try:
            f(*args)
        except ValueError:
            continue
        raise AssertionError(f.__name__)
    return {'scope':'Synthetic sensitivity checks only. No live providers, people or model inference.',
            **{'RQ'+str(i):f(Random(8000+i)) for i,f in
               [(11,imagery),(12,reuse),(13,events),(17,chronology)]}}


if __name__=='__main__':
    if len(sys.argv)==1:
        result=study()
    else:
        command = {'timeline':timeline,'cascade':cascade,'forecast':forecast,
                   'event':event_flags,'nearest':nearest}[sys.argv[1]]
        result=command(**json.load(sys.stdin))
    print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
