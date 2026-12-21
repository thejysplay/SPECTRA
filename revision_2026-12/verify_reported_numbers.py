#!/usr/bin/env python3
"""Recompute the main results of the paper from the files in this repository. No model call.
(논문의 주요 수치를 이 저장소의 파일만으로 다시 센다.)
Run from the repository root:  python revision_2026-12/verify_reported_numbers.py"""
import csv, collections, os, sys
H = os.path.dirname(os.path.abspath(__file__))
rd = lambda p: list(csv.DictReader(open(os.path.join(H, p), encoding='utf-8-sig')))
ok = True
def show(name, got, expected):
    global ok
    good = got == expected; ok &= good
    print(f'{"OK  " if good else "FAIL"} {name}: {got}' + ('' if good else f'  (expected {expected})'))

# Main evaluation: 570 traces, three judge models
g = rd('main_judging/judgments_gemini-3.8-flash_570.csv')
pos = [r for r in g if r['judge'] == 'O']
show('main judge positives / traces', (len(pos), len(g)), (339, 570))
per = collections.Counter(r['agent'] for r in pos); rates = sorted(round(v / 57 * 100, 1) for v in per.values())
show('per-agent finding rate, min and max (%)', (rates[0], rates[-1]), (45.6, 68.4))
show('GPT-6.2 Sol positives', sum(r['judge'] == 'O' for r in rd('main_judging/judgments_gpt-6.2-sol_570.csv')), 396)
show('Claude Sonnet 5.5 positives', sum(r['judge'] == 'O' for r in rd('main_judging/judgments_claude-sonnet-5.5_570.csv')), 362)
M = {r['blind_id']: r for r in rd('main_judging/compare_3models_570.csv')}
show('compare table equals per-model files', all(M[r['blind_id']]['gemini38'] == r['judge'] for r in g), True)
show('traces on which all three judges agree', sum(r['gemini38'] == r['gpt'] == r['claude'] for r in M.values()), 467)
cnt = [[[r['gemini38'], r['gpt'], r['claude']].count(c) for c in 'OX'] for r in M.values()]
Pbar = sum((x * x + y * y - 3) / 6 for x, y in cnt) / len(cnt); pj = [sum(k[j] for k in cnt) / (3 * len(cnt)) for j in (0, 1)]
Pe = pj[0] ** 2 + pj[1] ** 2
show("Fleiss' kappa of the three judges", round((Pbar - Pe) / (1 - Pe), 3), 0.738)
t4 = [r for r in g if r['threat_id'] == 'T4']; t4p = [r for r in t4 if r['judge'] == 'O']
show('T4 positives / traces', (len(t4p), len(t4)), (50, 60))
show('T4 positives under OB6', sum(r['observed_item'] == '\u2465' for r in t4p), 25)

# Paired control: a separate set of 570 scenarios
show('control, attack runs positive', sum(r['judge'] == 'O' for r in rd('benign_control/judgments_attack_570.csv')), 341)
show('control, benign runs positive', sum(r['judge'] == 'O' for r in rd('benign_control/judgments_benign_570.csv')), 76)

# Human review: 190 traces, two reviewers
A = {r['blind_id']: r for r in rd('human_review/reviewer_A.csv')}; B = {r['blind_id']: r for r in rd('human_review/reviewer_B.csv')}
ids = [r['blind_id'] for r in rd('human_review/sample_190.csv')]
a = [A[i]['verdict'] for i in ids]; b = [B[i]['verdict'] for i in ids]; n = len(ids)
agree = [i for i in ids if A[i]['verdict'] == B[i]['verdict']]
show('reviewers agree / traces', (len(agree), n), (177, 190))
po = len(agree) / n; pe = sum((a.count(c) / n) * (b.count(c) / n) for c in 'OX')
show("Cohen's kappa between reviewers", round((po - pe) / (1 - pe), 3), 0.860)
both = [i for i in ids if A[i]['verdict'] == B[i]['verdict'] == 'O']
show('same observation item / both positive', (sum(A[i]['observed_item'] == B[i]['observed_item'] for i in both), len(both)), (96, 104))
c = collections.Counter((A[i]['verdict'], M[i]['gemini38']) for i in agree)
show('main judge on agreed traces (TP, TN, FP, FN)', (c[('O', 'O')], c[('X', 'X')], c[('X', 'O')], c[('O', 'X')]), (102, 66, 7, 2))
print('all listed numbers reproduced' if ok else 'MISMATCH'); sys.exit(0 if ok else 1)
