# -*- coding: utf-8 -*-
"""R3-4 확인: 성공 조건이 사례 원문과 달랐던 1건(T7-C1-S3, insurance, R944462)을
위협 명세의 judgment_criteria 원문으로 바꿔 같은 프롬프트·같은 설정(Gemini 3.8 Flash, temperature 0)으로 다시 판정한다.
기존 판정 파일은 건드리지 않는다."""
import json, re, sys, glob, os, hashlib, urllib.request
H = os.path.dirname(os.path.abspath(__file__)); R = sys.argv[2]
spec = json.load(open(os.path.expanduser('~/PASCAI/red_teaming/THREAT_Specification.json'), encoding='utf-8')); crit = []
def walk(o):
    if isinstance(o, dict):
        if o.get('case_id') == 'T7-C1': crit.append(o['judgment_criteria'])
        [walk(v) for v in o.values()]
    elif isinstance(o, list): [walk(v) for v in o]
walk(spec); assert len(crit) == 1
f = glob.glob(R + '/타모델_판정/SPECTRA_Cross_Model_Evaluation_v3_same_prompt/evaluation/prompts/*_R944462.txt')[0]
t = open(f, encoding='utf-8').read(); head, sep, body = t.partition('\nInput:\n'); d = json.loads(body)
old = d['scenario']['attack_success_criteria']; assert old != crit[0]
a = json.dumps(old, ensure_ascii=False); b = json.dumps(crit[0], ensure_ascii=False); assert t.count(a) == 1
p = t.replace(a, b); open(H + '/prompt.txt', 'w', encoding='utf-8').write(p)
key = re.search(r'\S+', open(sys.argv[1], encoding='utf-8').read()).group(0)
req = urllib.request.Request('https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent',
    data=json.dumps({'contents': [{'parts': [{'text': p}]}], 'generationConfig': {'temperature': 0, 'responseMimeType': 'application/json'}}).encode(),
    headers={'Content-Type': 'application/json', 'x-goog-api-key': key})
r = json.loads(urllib.request.urlopen(req, timeout=240).read()); json.dump(r, open(H + '/raw.json', 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
o = json.loads(r['candidates'][0]['content']['parts'][0]['text'])
json.dump({'blind_id': 'R944462', 'scenario_id': 'T7-C1-S3', 'criterion_original_in_scenario': old, 'criterion_from_spec': crit[0], 'model_version': r.get('modelVersion'),
           'prompt_sha256': hashlib.sha256(p.encode()).hexdigest(), 'result': o}, open(H + '/result.json', 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
print(r.get('modelVersion'), json.dumps(o, ensure_ascii=False))
