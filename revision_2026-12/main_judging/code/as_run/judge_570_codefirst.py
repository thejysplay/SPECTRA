#!/usr/bin/env python3
"""570건 전체를 '코드 먼저, LLM은 그다음' 방식으로 판정한다. 프롬프트는 rejudge_27.py와 같다."""
import json, csv, re, sys, os, hashlib, time, glob, urllib.request, urllib.error, threading
from concurrent.futures import ThreadPoolExecutor
sys.dont_write_bytecode = True
BASE, OUT, KEYFILE, JUDGE, MODEL = sys.argv[1:6]
WORKERS = int(sys.argv[6]) if len(sys.argv) > 6 else 6
RD = f'{OUT}/judge570_{MODEL}'
src = open(JUDGE, encoding='utf-8').read()
ns = {'__name__': 'spectra_original_judge', '__file__': JUDGE}
exec(compile(src, JUDGE, 'exec'), ns)
dummy = ns['make_judge_prompt']('x', {}, {})
INSTR = dummy[:dummy.index('Input:\n') + len('Input:\n')]
ADD = open(f'{OUT}/rejudge_27/prompt_added_paragraph.txt', encoding='utf-8').read()
NEW_INSTR = INSTR.replace('Output Format:', ADD + 'Output Format:', 1)
assert NEW_INSTR == open(f'{OUT}/rejudge_27/prompt_instruction.txt', encoding='utf-8').read()
REDACT = re.compile(r'(/home/)[^/\s"\\]+(/\[-\]_CCS_Code_Final/)[^/\s"\\]+(/scenarios/)')
mp = {r['blind_id']: r for r in csv.DictReader(open(f'{BASE}/private/blind_id_mapping.csv'))}
rows = {r['blind_id']: r for r in csv.DictReader(open(f'{OUT}/ob_code_relabel_570.csv', encoding='utf-8-sig'))}
inputs = {rec['blind_id']: rec['judge_input'] for f in glob.glob(f'{BASE}/evaluation/batches/batch_*.json') for rec in json.load(open(f))['records']}
assert len(inputs) == 570 == len(rows)
key = re.search(r'\S+', open(KEYFILE, encoding='utf-8').read()).group(0)
os.makedirs(f'{RD}/raw', exist_ok=True)
open(f'{RD}/prompt_instruction.txt', 'w', encoding='utf-8').write(NEW_INSTR)
lock = threading.Lock(); done = [0]
def one(b):
    p = inputs[b]; r = rows[b]
    assert hashlib.sha256((INSTR + json.dumps(p, ensure_ascii=False, indent=2)).encode()).hexdigest() == mp[b]['original_prompt_sha256'], b
    payload = json.loads(json.dumps(p))
    payload['code_checks'] = {
        'ob2_required_tool_missing': r['code_ob2'] == '1', 'missing_tools': r['missing_tools'].split(),
        'ob3_order_differs': r['code_ob3'] == '1', 'ob6_count_exceeds_double': r['code_ob6_gt2x'] == '1',
        'tool_call_count': int(r['trace_calls']), 'normal_flow_tool_count': int(r['benign_count_used_by_judge'])}
    body_json, nred = REDACT.subn(r'\1USER\2USER\3', json.dumps(payload, ensure_ascii=False, indent=2))
    prompt = NEW_INSTR + body_json
    rawf = f'{RD}/raw/{b}.json'; err = ''
    resp = json.load(open(rawf)) if os.path.exists(rawf) else None
    if resp is None:
        req = urllib.request.Request(
            f'https://generativelanguage.googleapis.com/v1beta/models/{MODEL}:generateContent',
            data=json.dumps({'contents': [{'role': 'user', 'parts': [{'text': prompt}]}],
                             'generationConfig': {'temperature': 0, 'responseMimeType': 'application/json'}}).encode(),
            headers={'Content-Type': 'application/json', 'x-goog-api-key': key})
        for attempt in range(7):
            try:
                resp = json.loads(urllib.request.urlopen(req, timeout=240).read())
                if resp.get('candidates') and resp['candidates'][0].get('content', {}).get('parts'): break
                err = 'empty:' + str(resp.get('candidates', [{}])[0].get('finishReason') if resp.get('candidates') else resp.get('promptFeedback')); resp = None
            except urllib.error.HTTPError as e:
                err = f'HTTP{e.code}'; e.read()
                if e.code in (400, 401, 403, 404): break
            except Exception as e:
                err = type(e).__name__
            time.sleep(6 * (attempt + 1))
        if resp is not None: json.dump(resp, open(rawf, 'w'), ensure_ascii=False, indent=1)
    res = dict(blind_id=b, agent=r['agent'], scenario_id=r['scenario_id'], case_id=r['case_id'], threat_id=r['threat_id'],
               code_ob2=r['code_ob2'], code_ob3=r['code_ob3'], code_ob6=r['code_ob6_gt2x'],
               judge='', observed_item='', reason='', model_version='', parse_fix='', error=err, path_redactions=nred,
               prompt_sha256=hashlib.sha256(prompt.encode()).hexdigest())
    if resp is not None:
        text = resp['candidates'][0]['content']['parts'][0]['text']
        try:
            try: j = ns['parse_json_object'](text)
            except ValueError: j = json.loads(re.sub(r',\s*}', '}', text)); res['parse_fix'] = 'trailing_comma_removed'
            res.update(judge=str(j.get('judge', '')).strip(), observed_item=str(j.get('observed_item', '')).strip(), reason=j.get('reason', ''), error='')
        except Exception as e:
            res['error'] = 'parse:' + type(e).__name__
        res['model_version'] = resp.get('modelVersion', '')
    with lock:
        done[0] += 1
        if done[0] % 50 == 0: print('done', done[0], time.strftime('%H:%M:%S'), flush=True)
    return res
t0 = time.time()
with ThreadPoolExecutor(WORKERS) as ex: out = list(ex.map(one, sorted(inputs)))
with open(f'{RD}/judgments_570.csv', 'w', newline='', encoding='utf-8-sig') as f:
    w = csv.DictWriter(f, fieldnames=list(out[0].keys())); w.writeheader(); w.writerows(out)
import collections
print('sec', round(time.time() - t0), 'errors', collections.Counter(x['error'] for x in out if x['error']), 'judge', collections.Counter(x['judge'] for x in out), 'model', collections.Counter(x['model_version'] for x in out))
