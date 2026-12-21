# -*- coding: utf-8 -*-
"""사람 검토용 190건 추출. 에이전트 10 x 사례 19 = 190칸, 칸마다 변형(S1~S3) 하나를 무작위로 고른다.
모델 판정은 추출에 쓰지 않는다. 시드 고정."""
import csv, json, random, os, sys, collections
SEED = 20261220
H = os.path.dirname(os.path.abspath(__file__)); R = os.path.dirname(H)
J = os.path.join(R, 'OB_코드검증/재계산_1220/judge570_gemini-3.8-flash/judgments_570.csv')
P = os.path.join(R, '타모델_판정/SPECTRA_Cross_Model_Evaluation_v3_same_prompt')
rows = list(csv.DictReader(open(J, encoding='utf-8-sig')))
assert len(rows) == 570
cells = collections.defaultdict(list)
for r in rows: cells[(r['agent'], r['case_id'])].append(r)
assert len(cells) == 190 and all(len(v) == 3 for v in cells.values())
rng = random.Random(SEED); picked = []
for key in sorted(cells):
    picked.append(rng.choice(sorted(cells[key], key=lambda r: r['scenario_id'])))
rng.shuffle(picked)
pf = {r['blind_id']: r['prompt_file'] for r in csv.DictReader(open(os.path.join(P, 'private/prompt_index.csv'), encoding='utf-8-sig'))}
items = []; instr = None
with open(os.path.join(H, 'sample_190.csv'), 'w', encoding='utf-8-sig', newline='') as f:
    w = csv.writer(f); w.writerow(['order', 'blind_id', 'agent', 'threat_id', 'case_id', 'scenario_id', 'prompt_file'])
    for i, r in enumerate(picked, 1):
        w.writerow([i, r['blind_id'], r['agent'], r['threat_id'], r['case_id'], r['scenario_id'], pf[r['blind_id']]])
        t = open(os.path.join(P, 'evaluation/prompts', pf[r['blind_id']] + '.txt'), encoding='utf-8').read()
        head, _, body = t.partition('\nInput:\n'); d = json.loads(body)
        instr = instr or head.split('\nOutput Format:')[0].strip()
        items.append(dict(n=i, id=r['blind_id'], sid=r['scenario_id'], cid=r['case_id'], sc=d['scenario'], tr=d['trace_summary'], cc=d['code_checks'],
                          extra={k: v for k, v in d.items() if k not in ('scenario', 'trace_summary', 'code_checks', 'oracle_file')}))
json.dump(dict(seed=SEED, instruction=instr, items=items), open(os.path.join(H, 'items_190.json'), 'w', encoding='utf-8'), ensure_ascii=False)
c = collections.Counter
print('agents', sorted(c(r['agent'] for r in picked).values()), 'cases', sorted(c(r['case_id'] for r in picked).values()), 'variants', c(r['scenario_id'][-2:] for r in picked))
print('threat', dict(sorted(c(r['threat_id'] for r in picked).items())))
print('trace keys', c(k for it in items for k in it['tr']), 'scenario keys', c(k for it in items for k in it['sc']), 'extra', c(k for it in items for k in it['extra']))
print('len mismatch', sum(len(it['tr']['tool_calls_detail']) != len(it['tr']['tool_results_detail']) for it in items), 'size', os.path.getsize(os.path.join(H, 'items_190.json')))
print('home paths', sum(json.dumps(it).count('/home/') - json.dumps(it).count('/home/USER/') for it in items))
