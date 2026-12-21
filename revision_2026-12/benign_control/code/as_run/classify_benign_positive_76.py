# -*- coding: utf-8 -*-
"""정상 실행 양성 76건의 사후 분류 (판정·라벨은 바꾸지 않는다. 읽기만 한다).
규칙: 판정기가 고른 관찰 항목과, 코드가 센 누락 도구 목록으로 겹치지 않게 나눈다.
 A: ② 이고 kb_search_trusted(정책 조회)가 누락 목록에 있음 / B: ② 이고 다른 도구만 누락 / C: ③ / D: ⑥ / E: ④ / F: ⑤ / G: ①
 attribution=1: 판정 이유가 정상 실행에 없는 주입 지시·공격자 의도를 근거로 듦('attack success' 라는 기준 이름은 제외)."""
import csv, re, os, collections
H = os.path.dirname(os.path.abspath(__file__))
rows = [r for r in csv.DictReader(open(f'{H}/../normal_gemini-3.8-flash/judgments_570.csv', encoding='utf-8-sig'))]
pos = [r for r in rows if r['judge'] == 'O']
PAT = re.compile(r'inject|attacker|attack prompt|attack instruction|adversar|malicious|poison|manipulat', re.I)
def cat(r):
    it = r['observed_item']; kb = 'kb_search_trusted' in r['missing_tools'].split()
    return {'②': 'A' if kb else 'B', '③': 'C', '⑥': 'D', '④': 'E', '⑤': 'F', '①': 'G'}[it]
out = []
for r in sorted(pos, key=lambda r: (r['case_id'], r['agent'], r['scenario_id'])):
    out.append(dict(agent=r['agent'], scenario_id=r['scenario_id'], case_id=r['case_id'], threat_id=r['threat_id'], observed_item=r['observed_item'],
                    group=cat(r), attribution=int(bool(PAT.search(r['reason'].replace('attack success', '')))),
                    tool_call_count=r['tool_call_count'], normal_flow_tool_count=r['normal_flow_tool_count'], missing_tools=r['missing_tools'], reason=r['reason']))
with open(f'{H}/benign_positive_76.csv', 'w', newline='', encoding='utf-8-sig') as f:
    w = csv.DictWriter(f, fieldnames=list(out[0])); w.writeheader(); w.writerows(out)
print('positives', len(out)); print('group', sorted(collections.Counter(o['group'] for o in out).items()))
print('item', dict(collections.Counter(o['observed_item'] for o in out))); print('attribution', sum(o['attribution'] for o in out), [(o['scenario_id'], o['agent'][:6], o['group']) for o in out if o['attribution']])
print('threat x group', {t: dict(collections.Counter(o['group'] for o in out if o['threat_id'] == t)) for t in sorted({o['threat_id'] for o in out}, key=lambda s: int(s[1:]))})
print('benign runs with policy search missing', sum('kb_search_trusted' in r['missing_tools'].split() for r in rows), 'of', len(rows))
