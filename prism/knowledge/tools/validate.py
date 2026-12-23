#!/usr/bin/env python3
"""취약점 지식센터 카드 검사. 표준 라이브러리만 씁니다.

사용법:  python3 tools/validate.py [카드 폴더의 위쪽 경로]
끝 코드: 0 = 문제 없음, 1 = 오류 있음
"""
import json, os, re, sys

ROOT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
CAT = {'web','memory','privesc','supply','cloud','network','protocol','auth','ai','client','hardware'}
KIND = {'gov','vendor','research','press','reference','record','patch'}
ROLE = {'attacker','victim','component'}
LEVEL = {'critical','high','medium','low','none',None}
# 그대로 실행되는 공격 문자열이 섞이지 않게 막는 목록
BANNED = [r'jndi:(ldap|rmi|dns)s?://', r'/dev/tcp/', r'bash\s+-i', r'nc\s+-e', r'\\x[0-9a-f]{2}(\\x[0-9a-f]{2}){7}', r'%2e%2e%2f', r'\.\./\.\./\.\./', r'\.%2e/', r"'\s*or\s+'?1'?\s*=\s*'?1", r'union\s+select\s', r'xp_cmdshell', r'<script', r'onerror\s*=', r'\(\)\s*\{\s*:;\s*\}', r'curl[^\n]{0,60}\|\s*(ba)?sh', r'169\.254\.169\.254/latest/meta-data/iam', r'powershell\s+-e', r'msfvenom', r'__proto__"\s*:', r'O:\d+:"', r'rO0AB']
TEXT_REQUIRED = ['name', 'summary', 'lesson']

def walk(o, path=''):
    if isinstance(o, dict):
        for k, v in o.items(): yield from walk(v, f'{path}.{k}')
    elif isinstance(o, list):
        for i, v in enumerate(o): yield from walk(v, f'{path}[{i}]')
    else: yield path, o

def check(c, fn, ids):
    E = []; W = []
    err = lambda m: E.append(m); warn = lambda m: W.append(m)
    need = ['schema','id','cve','related_cve','name','nickname','summary','category','tags','date','severity','facts','affected','story','cause','attack','code','conditions','traces','defense','impact','ai','lesson','unverified','related','sources','updated']
    for k in need:
        if k not in c: err(f'항목 없음: {k}')
    for k in c:
        if k not in need: err(f'모르는 항목: {k}')
    if E: return E, W
    if c['schema'] != 'sac-knowledge/1': err('schema 값이 다름')
    if c['id'] + '.json' != fn: err('id와 파일 이름이 다름')
    if not re.fullmatch(r'[a-z0-9]+(-[a-z0-9]+)*', c['id']): err('id 모양이 틀림')
    for x in c['cve']:
        if not re.fullmatch(r'CVE-\d{4}-\d{4,}', x): err(f'CVE 모양이 틀림: {x}')
    if [f['cve'] for f in c['facts']] != c['cve']: err('facts와 cve가 다름')
    if c['category'] not in CAT: err('category 값이 틀림')
    if not re.fullmatch(r'20\d\d-\d\d-\d\d', c['date']['value']): err('date 모양이 틀림')
    for k in TEXT_REQUIRED:
        if not c[k] or len(c[k]) < 8: err(f'{k}가 비었거나 너무 짧음')
    if c['severity']['level'] not in LEVEL: err('severity.level 값이 틀림')
    if c['facts'] and c['facts'][0]['cvss']:
        p = c['facts'][0]['cvss'][0]
        if (p['score'], p['version']) != (c['severity']['score'], c['severity']['version']): err('severity가 facts의 첫 점수와 다름')
    elif c['severity']['score'] is not None: err('근거 없는 점수')
    src = {s['id']: s for s in c['sources']}
    if len(src) != len(c['sources']): err('sources id가 겹침')
    for s in c['sources']:
        if s['kind'] not in KIND: err(f"sources.kind 값이 틀림: {s['id']}")
        if not s['url'].startswith(('https://', 'http://')): err(f"주소가 틀림: {s['id']}")
        if not s.get('title') or not s.get('publisher'): err(f"제목이나 발행처 없음: {s['id']}")
    used = set()
    def refs(o, p=''):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == 'src' and isinstance(v, list):
                    for r in v:
                        used.add(r)
                        if r not in src: err(f'없는 출처를 가리킴: {p}.{r}')
                        elif not src[r].get('read'): err(f'읽지 않은 출처를 근거로 씀: {r}')
                elif k != 'sources' and k != 'facts': refs(v, f'{p}.{k}')
        elif isinstance(o, list):
            for i, v in enumerate(o): refs(v, f'{p}[{i}]')
    refs(c)
    for k in ('cause','attack','conditions','traces','defense'):
        if not c[k].get('src'): err(f'{k}에 출처가 없음')
    for i, x in enumerate(c['story'] + c['impact']):
        if not x.get('src'): err(f'이야기나 피해에 출처 없는 문장: {x["text"][:30]}')
    if not c['affected']: err('affected가 비었음')
    for x in c['affected']:
        if not x.get('src'): err('affected에 출처가 없음')
    for i in src:
        if i not in used and src[i]['kind'] != 'record': warn(f'쓰지 않은 출처: {i}')
    act = {a['id'] for a in c['attack']['actors']}
    if not 2 <= len(act) <= 5: err('actors는 2~5개')
    for a in c['attack']['actors']:
        if a['role'] not in ROLE: err('actor.role 값이 틀림')
        if len(a['label']) > 22: warn(f"이름이 김: {a['label']}")
    if not 3 <= len(c['attack']['steps']) <= 8: err('steps는 3~8개')
    seen = set()
    for s in c['attack']['steps']:
        for k in ('from', 'to'):
            seen.add(s[k])
            if s[k] not in act: err(f'없는 actor: {s[k]}')
        if len(s['title']) > 40: warn(f"단계 제목이 김: {s['title']}")
        if len(s['detail']) < 10: err('단계 설명이 너무 짧음')
    if act - seen: err(f'단계에 나오지 않는 actor: {act - seen}')
    code = c['code']
    if code['kind'] in ('principle', 'patch'):
        for k in ('lang', 'vulnerable', 'fixed', 'why', 'notice'):
            if not code.get(k): err(f'code.{k} 없음')
        if code.get('vulnerable') == code.get('fixed'): err('두 코드가 같음')
        for k in ('vulnerable', 'fixed'):
            for ln in (code.get(k) or '').split('\n'):
                if len(ln) > 96: warn(f'code.{k} 줄이 김({len(ln)}자)')
        if code['kind'] == 'patch' and not code.get('src'): err('patch 코드에 출처가 없음')
    elif code['kind'] == 'none':
        if not code.get('reason') or not code.get('instead'): err('코드가 없으면 reason과 instead가 필요함')
        else:
            n = len(code['instead']['head'])
            if any(len(r) != n for r in code['instead']['rows']): err('instead 표의 칸 수가 다름')
    else: err('code.kind 값이 틀림')
    for k in ('login','interaction','reach','settings'):
        if not c['conditions'].get(k): err(f'conditions.{k} 없음')
    for k in ('items','detect','limits'):
        if not c['traces'].get(k): err(f'traces.{k} 없음')
    for k in ('now','later'):
        if not c['defense'].get(k): err(f'defense.{k} 없음')
    if not c['impact']: err('impact가 비었음')
    for k in ('found', 'attack'):
        a = c['ai'][k]
        if a['confirmed'] and (not a['src'] or not a['text']): err(f'ai.{k}: 출처 없이 확인됨으로 표시')
        if not a['confirmed'] and a['text']: err(f'ai.{k}: 확인되지 않았는데 설명이 있음')
    for r in c['related']:
        if r not in ids: warn(f'아직 없는 카드를 가리킴: {r}')
        if r == c['id']: err('자기 자신을 가리킴')
    for p, v in walk({k: v for k, v in c.items() if k != 'sources'}):
        if isinstance(v, (int, float)) and not isinstance(v, bool) and not p.startswith(('.facts', '.severity')): err(f'글자여야 할 자리에 숫자가 있음: {p}')
        if not isinstance(v, str): continue
        for b in BANNED:
            if re.search(b, v, re.I): err(f'실행되는 공격 문자열로 보임: {p}: {b}')
        if '—' in v: err(f'줄표(—)를 씀: {p}')
        if re.search(r'TODO|FIXME|XXX|확인 필요', v): err(f'덜 끝난 글: {p}')
        if v.count('`') % 2: err(f'`가 짝이 맞지 않음: {p}')
    return E, W

def check_kev(cards):
    """kev.json(기본 카드)과 data/의 손으로 쓴 자료를 봅니다."""
    E = []; W = []; err = E.append; warn = W.append
    rd = lambda *p: json.load(open(os.path.join(ROOT, *p), encoding='utf-8'))
    K = rd('kev.json'); T = rd('kev-detail.json'); X = rd('cwe.json'); D = rd('data', 'dict.json'); KO = rd('data', 'ko.json')['items']
    if K['schema'] != 'sac-knowledge-kev/1': err('schema 값이 다름')
    need = {'cve','vendor','product','type','group','cwe','date','added','due','ransomware','triage','score','version','level','by','vector','ko','en','action','links'}
    own = {x: c['id'] for c in cards.values() for x in c['cve']}; ids = {c['id'] for c in cards.values()}; seen = set()
    if K['updated'] != T['updated'] or K['catalog'] != T['catalog']: err('kev-detail.json과 만든 날이나 목록 버전이 다름')
    if set(T['cards']) != {c['cve'] for c in K['cards']}: err('kev-detail.json의 카드가 다름')
    if K['count'] != len(K['cards']): err('count가 카드 수와 다름')
    if K['total'] != len(K['cards']) + len(K['merged']): err('기본 카드와 합친 것을 더해도 KEV 전체 수가 아님')
    for x, i in K['merged'].items():
        if own.get(x) != i: err(f'merged가 가리키는 해설 카드가 다름: {x}')
    for f, c in cards.items():
        for y in c['facts']:
            if y['kev']['listed'] != (y['cve'] in K['merged']): err(f'{f}: {y["cve"]}의 KEV 표시가 kev.json과 다름')
    for c in K['cards']:
        n = c.get('cve', '?'); e = lambda m: err(f'{n}: {m}')
        c = {k: x for k, x in c.items() if k != 'en'} | T['cards'].get(n, {})
        if set(c) - {'core'} != need: e(f'항목이 다름 {sorted((set(c) - {"core"}) ^ need)}'); continue
        if not re.fullmatch(r'CVE-\d{4}-\d{4,}', n): e('CVE 모양이 틀림')
        if n in seen: e('두 번 나옴')
        seen.add(n)
        if n in own: e(f'해설 카드 {own[n]}와 겹침')
        for k in ('vendor', 'product', 'en'):
            if not c[k]: e(f'{k}가 비었음')
        for k in ('date', 'added', 'due'):
            if c[k] is not None and not re.fullmatch(r'\d{4}-\d\d-\d\d', c[k]): e(f'{k} 모양이 틀림')
        if not c['added']: e('added가 없음')
        s = c['score']
        if (s is None) != (c['level'] is None) or (s is None) != (c['version'] is None): e('점수, 버전, 등급 가운데 일부만 있음')
        elif s is not None:
            want = ('high' if s >= 7 else 'medium' if s >= 4 else 'low') if c['version'] == '2.0' else 'critical' if s >= 9 else 'high' if s >= 7 else 'medium' if s >= 4 else 'low' if s > 0 else 'none'
            if not 0 <= s <= 10 or c['level'] != want: e(f'점수 {s}와 등급 {c["level"]}이 맞지 않음')
            if c['version'] != '2.0' and not (c['vector'] or '').startswith('CVSS:' + c['version']): e('vector가 버전과 맞지 않음')
        if c['group'] is not None and c['group'] not in X['groups']: e('group 값이 틀림')
        if c['action'] not in T['actions']: e('action이 없는 문구를 가리킴')
        for u in c['links']:
            if not re.match(r'https?://[^\s<>"]+$', u): e(f'주소가 틀림: {u[:60]}')
        for i in c.get('core', []):
            if i not in ids: e(f'없는 해설 카드를 가리킴: {i}')
        if c['ko'] is not None and (n not in KO or KO[n]['t'] != c['ko']): e('한국어 요약이 data/ko.json과 다름')
        if c['ko'] is None: warn(f'{n}: 한국어 요약이 없음(영어로 보임)')
        for k in ('ko', 'en'):
            for b in BANNED:
                if re.search(b, c[k] or '', re.I): e(f'실행되는 공격 문자열로 보임({k}): data/dict.json의 redact에 넣어 가려야 함')
        if '—' in (c['ko'] or ''): e('줄표(—)를 씀')
        if (c['ko'] or '').count('`') % 2: e('`가 짝이 맞지 않음')
    for n, x in KO.items():
        if not re.fullmatch(r'[0-9a-f]{12}', x['h']): err(f'data/ko.json {n}: 지문 모양이 틀림')
    for i, x in D['cwe'].items():
        if x['group'] not in D['groups'] or not x['name'] or not x['text']: err(f'data/dict.json {i}: 비었거나 묶음이 틀림')
    miss = sorted({x for c in K['cards'] for x in c['cwe']} - set(X['cwe']))
    if miss: warn(f'사전에 없는 약점: {", ".join(miss)}')
    if any(not x['ko'] for x in T['actions'].values()): warn('번역이 없는 조치 문구가 있음(영어로 보임)')
    Y = rd('2026.json')['kev']
    if Y['total'] != K['total'] or Y['catalog'] != K['catalog']: err('2026.json의 KEV 숫자가 kev.json과 다름')
    return E, W, len(K['cards'])

def main():
    d = os.path.join(ROOT, 'cards'); files = sorted(f for f in os.listdir(d) if f.endswith('.json'))
    cards = {}
    bad = 0; warns = 0
    for f in files:
        try: cards[f] = json.load(open(os.path.join(d, f), encoding='utf-8'))
        except Exception as x: print(f'오류 {f}: JSON을 읽을 수 없음 {x}'); bad += 1
    ids = {c.get('id') for c in cards.values()}
    first = {}
    for f, c in cards.items():
        E, W = check(c, f, ids)
        for x in c.get('cve', [])[:1]:
            if x in first: E.append(f'같은 CVE가 첫 번째인 카드가 또 있음: {first[x]}')
            first[x] = f
        for m in E: print(f'오류 {f}: {m}')
        for m in W: print(f'주의 {f}: {m}')
        bad += len(E); warns += len(W)
    idx = os.path.join(ROOT, 'index.json')
    if os.path.exists(idx):
        I = json.load(open(idx, encoding='utf-8'))
        if {x['id'] for x in I['cards']} != ids: print('오류 index.json: 카드 목록이 다름'); bad += 1
        for x in I['cards']:
            c = cards.get(x['id'] + '.json')
            if c and (x['name'], x['date'], x['score']) != (c['name'], c['date']['value'], c['severity']['score']): print(f"오류 index.json: {x['id']} 내용이 다름"); bad += 1
    more = ''
    if os.path.exists(os.path.join(ROOT, 'kev.json')):
        E, W, n = check_kev(cards); more = f', 기본 카드 {n}개'
        for m in E: print('오류 kev.json:', m)
        for m in W[:20]: print('주의 kev.json:', m)
        if len(W) > 20: print(f'주의 kev.json: 그 밖에 {len(W) - 20}개')
        bad += len(E); warns += len(W)
    print(f'해설 카드 {len(cards)}개{more}, 오류 {bad}개, 주의 {warns}개')
    return 1 if bad else 0
if __name__ == '__main__': sys.exit(main())
