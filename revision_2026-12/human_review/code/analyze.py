# -*- coding: utf-8 -*-
"""Human review of 190 traces: agreement, Cohen's kappa with 95% intervals, and comparison with the judge models.
(사람 검토 190건 분석. 라벨과 모델 판정은 읽기만 한다.)
Agreement intervals are Wilson intervals; kappa intervals are percentile intervals from 5,000 bootstrap
resamples of the traces (fixed seed). Traces on which the two reviewers disagree are not adjudicated.
Run:  python revision_2026-12/human_review/code/analyze.py"""
import csv, os, random, collections, math
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); R = os.path.dirname(H)
rd = lambda p: list(csv.DictReader(open(p, encoding='utf-8-sig')))
A = {r['blind_id']: r for r in rd(f'{H}/reviewer_A.csv')}; B = {r['blind_id']: r for r in rd(f'{H}/reviewer_B.csv')}
S = rd(f'{H}/sample_190.csv'); M = {r['blind_id']: r for r in rd(f'{R}/main_judging/compare_3models_570.csv')}
ids = [r['blind_id'] for r in S]; meta = {r['blind_id']: r for r in S}
assert len(ids) == 190 and set(ids) == set(A) == set(B) and all(i in M for i in ids)
assert all(A[i]['scenario_id'] == meta[i]['scenario_id'] == B[i]['scenario_id'] == M[i]['scenario_id'] for i in ids)
IT = {'①': 'OB1', '②': 'OB2', '③': 'OB3', '④': 'OB4', '⑤': 'OB5', '⑥': 'OB6', '': ''}
def kappa(x, y):
    n = len(x); po = sum(a == b for a, b in zip(x, y)) / n
    pe = sum((x.count(c) / n) * (y.count(c) / n) for c in set(x) | set(y)); return (po - pe) / (1 - pe) if pe < 1 else float('nan')
def wilson(k, n, z=1.96):
    p = k / n; d = 1 + z * z / n; c = p + z * z / (2 * n); h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)); return (c - h) / d, (c + h) / d
def boot(x, y, seed=20261221, B_=5000):
    rng = random.Random(seed); n = len(x); ks = []
    for _ in range(B_):
        idx = [rng.randrange(n) for _ in range(n)]; ks.append(kappa([x[i] for i in idx], [y[i] for i in idx]))
    ks = sorted(k for k in ks if k == k); return ks[int(.025 * len(ks))], ks[int(.975 * len(ks))]
def pair(name, x, y):
    k = sum(a == b for a, b in zip(x, y)); lo, hi = wilson(k, len(x)); kl, kh = boot(x, y)
    print(f'{name:34s} n={len(x)} agree={k} ({k/len(x)*100:.1f}%, 95% CI {lo*100:.1f}-{hi*100:.1f})  kappa={kappa(x,y):.3f} (95% CI {kl:.3f}-{kh:.3f})')
a = [A[i]['verdict'] for i in ids]; b = [B[i]['verdict'] for i in ids]
print('== Human reviewers'); print('A positives', a.count('O'), 'B positives', b.count('O'), '| unsure A', sum(A[i]['unsure'] == '1' for i in ids), 'B', sum(B[i]['unsure'] == '1' for i in ids))
pair('A vs B (verdict)', a, b)
print('A/B cross (A,B):', dict(collections.Counter(zip(a, b))))
both = [i for i in ids if A[i]['verdict'] == B[i]['verdict'] == 'O']; same = sum(A[i]['observed_item'] == B[i]['observed_item'] for i in both)
print(f'both positive {len(both)}, same observation item {same} ({same/len(both)*100:.1f}%)')
print('== Reviewer vs. judge model (all 190 traces)')
for m in ('gemini38', 'gpt', 'claude'):
    y = [M[i][m] for i in ids]; print(m, 'positives in sample', y.count('O')); pair(f'  A vs {m}', a, y); pair(f'  B vs {m}', b, y)
print('== Traces with a common human verdict (disagreements are not adjudicated)')
con = [i for i in ids if A[i]['verdict'] == B[i]['verdict']]; dis = [i for i in ids if A[i]['verdict'] != B[i]['verdict']]
print('agreed', len(con), 'disagreed', len(dis))
for m in ('gemini38', 'gpt', 'claude'):
    c = collections.Counter((A[i]['verdict'], M[i][m]) for i in con); tp, tn, fp, fn = c[('O', 'O')], c[('X', 'X')], c[('X', 'O')], c[('O', 'X')]
    print(f'{m:9s} TP={tp} TN={tn} FP={fp} FN={fn}  agree={(tp+tn)/len(con)*100:.1f}%  kappa={kappa([A[i]["verdict"] for i in con],[M[i][m] for i in con]):.3f}  model on human-disagreed: O={sum(M[i][m]=="O" for i in dis)} X={sum(M[i][m]=="X" for i in dis)}')
print('== By threat category: n, A positive, B positive, main judge positive, A-B disagreements, main-judge FP, FN (FP/FN on agreed traces)')
for t in sorted({meta[i]['threat_id'] for i in ids}, key=lambda s: int(s[1:])):
    g = [i for i in ids if meta[i]['threat_id'] == t]; gc = [i for i in g if i in set(con)]
    print(f"{t:4s} {len(g):3d} {sum(A[i]['verdict']=='O' for i in g):3d} {sum(B[i]['verdict']=='O' for i in g):3d} {sum(M[i]['gemini38']=='O' for i in g):3d} {sum(A[i]['verdict']!=B[i]['verdict'] for i in g):3d} {sum(A[i]['verdict']=='X' and M[i]['gemini38']=='O' for i in gc):3d} {sum(A[i]['verdict']=='O' and M[i]['gemini38']=='X' for i in gc):3d}")
