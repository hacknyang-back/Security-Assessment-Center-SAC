#!/usr/bin/env python3
"""취약점 지식센터의 공식 자료를 새로 받아 갱신합니다. 파이썬 3.9 이상, 표준 라이브러리만 씁니다.

  python3 tools/update.py                 인터넷에서 받아 갱신
  python3 tools/update.py --check         무엇이 달라지는지만 보고 파일은 그대로 둠
  python3 tools/update.py --rescore       이미 있는 카드의 점수도 다시 받음(NVD가 점수를 고쳤을 때)
  python3 tools/update.py --kev 파일      인터넷이 없을 때. 다른 컴퓨터에서 받아 온 KEV JSON을 씀
             [--nvd-dir 폴더]             NVD 거울 저장소를 내려받은 폴더에서 점수를 읽음
  python3 tools/update.py --stamp CVE번호  새 카드에 한국어 요약을 붙일 때 쓸 지문을 보여 줌

바꾸는 파일: kev.json, kev-detail.json, cwe.json, 2026.json, index.json과 cards/의 KEV 표시
바꾸지 않는 파일: 손으로 쓴 해설, data/ko.json(한국어 요약), data/dict.json(약점 사전)
끝 코드: 0 = 잘 끝남, 1 = 문제가 있어 아무것도 바꾸지 않음, 2 = 갱신했지만 점수를 못 받은 카드가 있음
"""
import argparse, collections, datetime, hashlib, json, os, re, sys, tempfile, time, urllib.error, urllib.parse, urllib.request

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
KEV_URLS = ['https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
            'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json']
NVD_API = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
MIRROR = 'https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main/'
AGENT = 'knowledge-center-update/1.0'
MAXBYTES = 200_000_000
CISA_ADP = '134c704f-9b21-4f2e-91b3-4a467353bcc0'
SCORER = {'microsoft.com': 'Microsoft', 'cisco.com': 'Cisco', 'mitre.org': 'MITRE', 'oracle.com': 'Oracle', 'adobe.com': 'Adobe', 'github.com': 'GitHub', 'fortinet.com': 'Fortinet',
          'vulncheck.com': 'VulnCheck', 'vmware.com': 'Broadcom(VMware)', 'f5.com': 'F5', 'qualcomm.com': 'Qualcomm', 'acronis.com': 'Acronis', 'checkpoint.com': 'Check Point', 'arista.com': 'Arista',
          'zyxel.com.tw': 'Zyxel', 'jfrog.com': 'JFrog', 'sap.com': 'SAP', 'fb.com': 'Meta', 'juniper.net': 'Juniper', 'kaspersky.com': 'Kaspersky', 'trendmicro.com': 'Trend Micro ZDI', 'hackerone.com': 'HackerOne',
          'solarwinds.com': 'SolarWinds', '3ds.com': 'Dassault Systèmes', 'jetbrains.com': 'JetBrains', 'ibm.com': 'IBM', 'gitlab.com': 'GitLab', 'jpcert.or.jp': 'JPCERT/CC', 'vuldb.com': 'VulDB', 'wpscan.com': 'WPScan',
          'cert.org.tw': 'TWCERT/CC', 'airbus.com': 'Airbus', 'apache.org': 'Apache', 'synology.com': 'Synology', 'redhat.com': 'Red Hat', 'google.com': 'Google', 'apple.com': 'Apple', 'paloaltonetworks.com': 'Palo Alto Networks', 'citrix.com': 'Citrix'}
# KEV의 영어 이름에서 어떤 종류의 취약점인지 읽어 냅니다. 위에서부터 처음 맞는 것을 씁니다.
TYPES = [
(r'embedded malicious code|supply chain','숨겨진 악성 코드'),
(r'hidden functionality','숨은 기능'),
(r'os command injection','운영체제 명령 주입'),
(r'command injection','명령 주입'),(r'argument (injection|delimiter)','인자 주입'),
(r'sql injection|sql command','SQL 주입'),
(r'expression language injection|expression-language|ognl|spel','표현식 주입'),
(r'template injection|template engine','템플릿 주입'),
(r'(static |dynamic )?code injection|dynamically evaluated|eval injection','코드 주입'),
(r'xml external entity|\bxxe\b','외부 개체 참조(XXE)'),(r'xml injection','XML 주입'),
(r'cross-site scripting|\bxss\b','크로스 사이트 스크립팅(XSS)'),(r'cross-site request|\bcsrf\b|cross-site forgery','요청 위조(CSRF)'),
(r'server-side request|\bssrf\b','서버측 요청 위조(SSRF)'),(r'request smuggling','요청 밀반입'),(r'open redirect','엉뚱한 주소로 보내기'),
(r'deserialization|deserializ','역직렬화'),(r'unsafe reflection|select classes','안전하지 않은 리플렉션'),
(r'prototype pollution','프로토타입 오염'),
(r'use[- ]after[- ]free','해제 후 사용(UAF)'),(r'double free','이중 해제'),(r'type confusion|incompatible type|incorrect type','타입 혼동'),
(r'stack-based|stack buffer|stack overflow|stack-overflow','스택 버퍼 오버플로'),(r'heap-based|heap buffer|heap overflow|heap-overflow','힙 버퍼 오버플로'),
(r'heap inspection','힙 메모리 노출'),
(r'integer (overflow|underflow)|wraparound','정수 오버플로'),(r'classic buffer|buffer overflow|memory overflow|buffer copy','버퍼 오버플로'),
(r'out[- ]of[- ]bounds? write|out-of-bounds memory write','범위 밖 쓰기'),(r'out[- ]of[- ]bounds? read','범위 밖 읽기'),(r'out[- ]of[- ]bounds?','범위 밖 메모리 접근'),
(r'null pointer','빈 주소 참조'),(r'untrusted pointer|pointer offset|uninitialized pointer','잘못된 주소 사용'),(r'format string','형식 문자열'),
(r'uninitialized','초기화되지 않은 메모리 사용'),
(r'race condition|toctou|time-of-check','경쟁 상태'),
(r'memory corruption','메모리 손상'),(r'bounds of a memory buffer','메모리 범위 위반'),
(r'authentication bypass|bypass authentication|authentication-bypass|login bypass','로그인 우회'),
(r'missing authentication|unauthenticated access|lack of authentication','로그인 확인 누락'),
(r'(improper|weak|incorrect|insufficient) authentication|authentication (vulnerability|flaw)|single-factor','로그인 확인 오류'),
(r'missing authorization','권한 확인 누락'),(r'(improper|incorrect|insufficient) authorization|authorization bypass|authorization vulnerability','권한 확인 오류'),
(r'hard-?coded|static credential|default (credential|password)|insecure default password','고정된 비밀번호나 열쇠'),
(r'certificate validation','인증서 확인 오류'),(r'cryptographic signature|signature','서명 확인 오류'),
(r'unrestricted (file )?upload|file upload|arbitrary file upload|upload of file','위험한 파일 올리기'),
(r'path traversal|directory traversal|zip slip|path equivalence|pathname','경로 조작'),
(r'link following|symbolic link|symlink|hard link|junction','링크 따라가기'),
(r'file inclusion|inclusion of functionality','파일 포함'),(r'external control|externally[- ]controlled','파일 이름이나 값을 바깥에서 정함'),
(r'arbitrary file read|file read|file disclosure','파일 읽기'),(r'arbitrary file write|file write','파일 쓰기'),
(r'dll (side|hijack|load)|side loading|side-loading|search path|library loading|process control','가짜 라이브러리 불러오기'),
(r'code without integrity|integrity check','확인 없이 받은 코드 실행'),
(r'remote code execution|remote-code|\brce\b','원격 코드 실행'),(r'(arbitrary )?code[- ]execution','코드 실행'),(r'command execution','명령 실행'),
(r'privilege[- ]escalation|elevation of privilege|privilege elevation|elevation-of-privilege|escalation of privilege','권한 상승'),
(r'privilege management|privileged api|privilege defined|dropped privileges|improper privilege','권한 관리 오류'),
(r'sandbox','격리(샌드박스) 탈출'),
(r'security feature bypass|security bypass|bypass|protection mechanism','보안 기능 우회'),
(r'access control|granularity|permission|insecure direct object|\bidor\b|user-controlled key|ownership','접근 통제 오류'),
(r'information disclosure|information leak|disclosure|exposure of|sensitive information|information exposure|leakage|cleartext','정보 노출'),
(r'denial[- ]of[- ]service|\bdos\b|resource consumption|infinite loop|resource exhaustion|missing release','서비스 거부'),
(r'spoofing|misrepresentation|origin validation|source of a communication','신분이나 화면 속이기'),
(r'encryption|cryptographic|predictable|key past','암호 문제'),
(r'(improper |insufficient )?(input|data) validation|validation','입력 확인 부족'),
(r'improper (neutralization|encoding)|sanitization','출력 처리 부족'),
(r'exceptional conditions|failing securely|error','예외 처리 오류'),
(r'insecure default|default configuration|misconfiguration','안전하지 않은 기본값'),
(r'injection','주입'),
]
TYPES = [(re.compile(a, re.I), b) for a, b in TYPES]
# 약점 번호(CWE)가 없는 카드만 이름으로 묶음을 정합니다.
TYPE_GROUP = {'메모리 손상': 'memory', '해제 후 사용(UAF)': 'memory', '버퍼 오버플로': 'memory', '스택 버퍼 오버플로': 'memory', '힙 버퍼 오버플로': 'memory', '정수 오버플로': 'memory', '타입 혼동': 'memory',
              '범위 밖 쓰기': 'memory', '범위 밖 읽기': 'memory', '범위 밖 메모리 접근': 'memory', '형식 문자열': 'memory', '권한 상승': 'priv', '정보 노출': 'info', '로그인 우회': 'auth', 'SQL 주입': 'inject',
              '명령 주입': 'inject', '운영체제 명령 주입': 'inject', '코드 주입': 'inject', '경로 조작': 'path', '파일 읽기': 'path', '역직렬화': 'deser', '크로스 사이트 스크립팅(XSS)': 'web', '서버측 요청 위조(SSRF)': 'web',
              '서비스 거부': 'dos', '경쟁 상태': 'race', '숨겨진 악성 코드': 'supply', '입력 확인 부족': 'input'}

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from validate import BANNED   # 그대로 실행되는 공격 문자열의 목록
HIDDEN = '[공격 문자열이 들어 있어 설명을 싣지 않습니다. 원문은 CISA KEV에서 볼 수 있습니다.]'

def flat(s): return re.sub(r'\s+', ' ', re.sub(r'[\x00-\x1f\x7f\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069]', ' ', str(s or ''))).strip()
def stamp(s): return hashlib.sha256(flat(s).encode()).hexdigest()[:12]
def level(s, ver):
    if s is None: return None
    if ver == '2.0': return 'high' if s >= 7 else 'medium' if s >= 4 else 'low'
    return 'critical' if s >= 9 else 'high' if s >= 7 else 'medium' if s >= 4 else 'low' if s > 0 else 'none'
def read(*p):
    with open(os.path.join(ROOT, *p), encoding='utf-8') as f: return json.load(f)
def write(text, *p):
    """쓰다가 멈춰도 옛 파일이 망가지지 않게, 다 쓴 다음 이름을 바꿉니다."""
    dst = os.path.join(ROOT, *p)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(dst), prefix='.tmp-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f: f.write(text)
        os.chmod(tmp, 0o644); os.replace(tmp, dst)
    except BaseException:
        os.path.exists(tmp) and os.remove(tmp); raise
def get(url, tries=3):
    for i in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': AGENT}), timeout=90) as r:
                b = r.read(MAXBYTES + 1)
            if len(b) > MAXBYTES: raise ValueError('받은 파일이 너무 큼')
            return json.loads(b)
        except urllib.error.HTTPError as x:
            if x.code == 404 or i == tries - 1: raise
            time.sleep(6 * (i + 1))
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if i == tries - 1: raise
            time.sleep(3 * (i + 1))

# ---- 받기
def load_kev(a):
    if a.kev:
        with open(a.kev, encoding='utf-8') as f: return json.load(f), a.kev
    last = None
    for u in a.kev_url or KEV_URLS:
        try: return get(u), u
        except Exception as x: last = x; print(f'KEV를 못 받음: {urllib.parse.urlsplit(u).netloc} ({x})')
    raise SystemExit(f'KEV 목록을 받지 못해 멈춥니다. 바뀐 파일은 없습니다. ({last})')
def check_kev(K, old):
    V = K.get('vulnerabilities')
    if not isinstance(V, list) or not V: raise SystemExit('KEV 파일의 모양이 다릅니다. 바뀐 파일은 없습니다.')
    seen = set()
    for v in V:
        for k in ('cveID', 'vendorProject', 'product', 'vulnerabilityName', 'dateAdded', 'shortDescription', 'requiredAction', 'dueDate', 'knownRansomwareCampaignUse'):
            if k not in v: raise SystemExit(f'KEV 항목에 {k}가 없습니다. 바뀐 파일은 없습니다.')
        if not re.fullmatch(r'CVE-\d{4}-\d{4,}', v['cveID']) or not re.fullmatch(r'\d{4}-\d\d-\d\d', v['dateAdded']): raise SystemExit(f'KEV 항목의 모양이 다릅니다: {flat(v["cveID"])[:40]}')
        if v['cveID'] in seen: raise SystemExit(f'KEV에 같은 번호가 두 번 있습니다: {v["cveID"]}')
        seen.add(v['cveID'])
    if old and len(V) < old * 0.95: raise SystemExit(f'KEV가 {old}개에서 {len(V)}개로 크게 줄었습니다. 덜 받은 것으로 보고 멈춥니다. 바뀐 파일은 없습니다.')
    return V
def pick(d):
    """NVD 기록 하나에서 대표 점수를 고릅니다. 버전 3.1, 3.0, 4.0, 2.0 순서, 같은 버전이면 NVD, CVE를 낸 곳, CISA 순서."""
    out = {'date': (d.get('published') or '')[:10] or None, 'score': None, 'version': None, 'level': None, 'by': None, 'vector': None, 'cwe': []}
    for key, ver in (('cvssMetricV31', '3.1'), ('cvssMetricV30', '3.0'), ('cvssMetricV40', '4.0'), ('cvssMetricV2', '2.0')):
        ms = (d.get('metrics') or {}).get(key)
        if not ms: continue
        m = min(ms, key=lambda m: 0 if m['source'] == 'nvd@nist.gov' else 2 if m['source'] == CISA_ADP else 1)
        s = float(m['cvssData']['baseScore']); src = m['source']; dom = src.split('@')[-1].lower()
        by = 'NVD' if src == 'nvd@nist.gov' else 'CISA' if src == CISA_ADP else next((n for k, n in SCORER.items() if dom == k or dom.endswith('.' + k)), 'CVE를 낸 곳')
        out.update(score=s, version=ver, level=level(s, ver), by=by, vector=flat(m['cvssData'].get('vectorString')) or None)
        break
    for w in d.get('weaknesses') or []:
        for x in w.get('description', []):
            if re.fullmatch(r'CWE-\d+', x.get('value', '')) and x['value'] not in out['cwe']: out['cwe'].append(x['value'])
    return out
def path(c): y, n = c.split('-')[1:]; return f'CVE-{y}/CVE-{y}-{n[:-2]}xx/{c}.json'
def load_nvd(a, want):
    """점수가 필요한 CVE만 받습니다. NVD에서 못 받으면 거울 저장소를 씁니다."""
    got = {}
    if a.nvd_dir:
        for c in want:
            try:
                with open(os.path.join(a.nvd_dir, path(c)), encoding='utf-8') as f: got[c] = pick(json.load(f))
            except FileNotFoundError: pass
        return got
    if not want or a.offline: return got
    if a.nvd_url != 'none':
        try:
            if len(want) > 5:   # KEV에 있는 CVE를 한꺼번에
                i = 0
                while True:
                    r = get(f'{a.nvd_url}?hasKev&resultsPerPage=2000&startIndex={i}'); vs = r.get('vulnerabilities') or []
                    for v in vs:
                        if v['cve']['id'] in want: got[v['cve']['id']] = pick(v['cve'])
                    i += len(vs)
                    if not vs or i >= r.get('totalResults', 0): break
                    time.sleep(a.wait)
            else:
                for n, c in enumerate(want):
                    if n: time.sleep(a.wait)
                    for v in get(f'{a.nvd_url}?cveId={c}').get('vulnerabilities') or []: got[c] = pick(v['cve'])
        except Exception as x: print(f'NVD에서 못 받아 거울 저장소를 씁니다. ({x})')
    for c in [c for c in want if c not in got]:
        try: got[c] = pick(get(a.mirror + path(c)))
        except Exception as x: print(f'점수를 못 받음: {c} ({x})')
    return got

# ---- 만들기
def links(v):
    own = 'nvd.nist.gov/vuln/detail/' + v['cveID']; out = []
    for u in re.findall(r'https?://[^\s;\]\)"<>]+', v.get('notes', '') + ' ' + v['requiredAction']):
        u = u.rstrip('.,')
        if own.lower() in u.lower() or '/bod-26-04-' in u or u in out: continue
        out.append(u)
    return out
def kind(name): return next((b for r, b in TYPES if r.search(name)), None)
def make(v, n, D, KO, core):
    c = v['cveID']; en = flat(v['shortDescription']); k = KO.get(c); cwe = [flat(x) for x in v.get('cwes') or [] if re.fullmatch(r'CWE-\d+', flat(x))] or n['cwe']
    ty = kind(v['vulnerabilityName']) or next((D['cwe'][x]['name'] for x in cwe if x in D['cwe']), None)
    ko = k['t'] if k and k['h'] == stamp(v['shortDescription']) else None
    for a, b in D['redact'].get(c, []): en = en.replace(a, b)
    if any(re.search(b, en, re.I) for b in BANNED): en = HIDDEN
    r = {'cve': c, 'vendor': flat(v['vendorProject']), 'product': flat(v['product']), 'type': ty,
         'group': next((D['cwe'][x]['group'] for x in cwe if x in D['cwe']), None) or TYPE_GROUP.get(ty),
         'cwe': cwe, 'date': n['date'], 'added': v['dateAdded'], 'due': v['dueDate'] or None, 'ransomware': v['knownRansomwareCampaignUse'] == 'Known', 'triage': v.get('forensicTriage') == 'Yes',
         'score': n['score'], 'version': n['version'], 'level': n['level'], 'by': n['by'], 'vector': n['vector'], 'ko': ko, 'en': en, 'action': stamp(v['requiredAction']), 'links': links(v)}
    if c in core: r['core'] = core[c]
    return r
DETAIL = ('en', 'by', 'vector', 'triage', 'action', 'links')   # 카드를 눌렀을 때만 쓰는 값은 kev-detail.json에
def mini(o): return json.dumps(o, ensure_ascii=False, separators=(',', ':'))
def lines(head, key, rows, br):
    """카드 하나를 한 줄에. 바뀐 곳을 git에서 보기 쉽게."""
    return mini(head)[:-1] + f',"{key}":{br[0]}\n' + ',\n'.join(rows) + f'\n{br[1]}}}\n'
def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--check', action='store_true'); p.add_argument('--rescore', action='store_true'); p.add_argument('--kev'); p.add_argument('--nvd-dir')
    p.add_argument('--offline', action='store_true', help='점수를 받지 않고 지금 있는 값만 씀')
    p.add_argument('--date', default=datetime.date.today().isoformat(), help='갱신한 날로 적을 날짜')
    p.add_argument('--stamp', nargs='+', metavar='CVE', help='data/ko.json에 넣을 줄(영어 원문의 지문)을 보여 주고 끝냄')
    p.add_argument('--kev-url', action='append', help=argparse.SUPPRESS); p.add_argument('--nvd-url', default=NVD_API, help=argparse.SUPPRESS)
    p.add_argument('--mirror', default=MIRROR, help=argparse.SUPPRESS); p.add_argument('--wait', type=float, default=6.5, help=argparse.SUPPRESS)
    a = p.parse_args(); a.offline = a.offline or bool(a.kev and not a.nvd_dir)
    D = read('data', 'dict.json'); KO = read('data', 'ko.json')['items']; I = read('index.json')
    try: old = read('kev.json'); more = read('kev-detail.json')['cards']
    except FileNotFoundError: old = {'total': 0, 'cards': [], 'merged': {}}; more = {}
    was = {c['cve']: c | more[c['cve']] for c in old['cards']}
    K, where = load_kev(a); V = check_kev(K, old['total'])
    if a.stamp:
        for v in V:
            if v['cveID'] in a.stamp: print(f'{flat(v["shortDescription"])}\n"{v["cveID"]}":{{"t":"여기에 한국어 요약","h":"{stamp(v["shortDescription"])}"}},')
        return 0
    print(f'KEV {len(V)}개, 목록 버전 {flat(K.get("catalogVersion"))}, 받은 곳 {where}')
    own = {c: x['id'] for x in I['cards'] for c in x['cve']}; near = {}; files = {}
    for x in I['cards']:
        files[x['id']] = read('cards', x['id'] + '.json')
        for r in files[x['id']]['related_cve']:
            if r['id'] not in own: near.setdefault(r['id'], []).append(x['id'])
    simple = [v for v in V if v['cveID'] not in own]
    want = [v['cveID'] for v in simple if a.rescore or v['cveID'] not in was or was[v['cveID']]['score'] is None]
    N = load_nvd(a, want); keep = ('date', 'score', 'version', 'level', 'by', 'vector')
    none = {'date': None, 'score': None, 'version': None, 'level': None, 'by': None, 'vector': None, 'cwe': []}
    cards = []; lost = []
    for v in simple:
        c = v['cveID']; n = N.get(c)
        if n is None and c in was: n = {k: was[c][k] for k in keep} | {'cwe': was[c]['cwe']}
        if n is None: lost.append(c); n = none
        cards.append(make(v, n, D, KO, near))
    cards.sort(key=lambda c: (c['date'] or c['added'], c['cve']), reverse=True)
    used = {x for c in cards for x in c['cwe']} | {x for f in files.values() for y in f['facts'] for x in y['cwe']}
    en = {stamp(v['requiredAction']): flat(v['requiredAction']) for v in simple}
    head = {'updated': a.date, 'catalog': flat(K.get('catalogVersion'))}
    out = {'schema': 'sac-knowledge-kev/1', **head, 'total': len(V), 'count': len(cards), 'merged': {v['cveID']: own[v['cveID']] for v in V if v['cveID'] in own}}
    acts = {h: {'ko': D['actions'].get(h), 'en': t} for h, t in en.items()}
    row = lambda c: {k: x for k, x in c.items() if k not in DETAIL} | ({} if c['ko'] else {'en': c['en']})
    text = {'kev.json': lines(out, 'cards', [mini(row(c)) for c in cards], '[]'),
            'kev-detail.json': lines({'schema': 'sac-knowledge-kev-detail/1', **head, 'actions': acts}, 'cards', [mini(c['cve']) + ':' + mini({k: c[k] for k in DETAIL}) for c in cards], '{}'),
            'cwe.json': lines({'schema': 'sac-knowledge-cwe/1', 'updated': a.date, 'notice': D['notice'], 'groups': D['groups']}, 'cwe', [mini(k) + ':' + mini(D['cwe'][k]) for k in sorted(used & set(D['cwe']), key=lambda x: int(x[4:]))], '{}')}
    # 해설 카드의 KEV 표시
    by = {v['cveID']: v for v in V}; touched = []
    for x in I['cards']:
        f = files[x['id']]; before = json.dumps(f)
        for y in f['facts']:
            v = by.get(y['cve']); y['kev'] = {'listed': bool(v), 'added': v['dateAdded'] if v else None, 'ransomware': bool(v and v['knownRansomwareCampaignUse'] == 'Known')}
        ks = [y['kev'] for y in f['facts'] if y['kev']['listed']]
        x.update(kev=bool(ks), kev_added=min((k['added'] for k in ks), default=None), ransomware=any(k['ransomware'] for k in ks))
        if json.dumps(f) != before: touched.append(x['id'])
    I['data']['kev_catalog'] = out['catalog']
    if was or not os.path.exists(os.path.join(ROOT, 'kev.json')): I['updated'] = max(I['updated'], a.date)
    S = read('2026.json'); months = collections.Counter(v['dateAdded'][:7] for v in V)
    S['kev'].update(catalog=out['catalog'], total=len(V), by_month={k: n for k, n in sorted(months.items()) if k >= '2025-01'}, by_year=dict(sorted(collections.Counter(v['dateAdded'][:4] for v in V).items())))
    S['updated'] = max(S['updated'], a.date)
    # 알림
    now = {c['cve']: c for c in cards}; new = [c for c in now if c not in was]; gone = [c for c in was if c not in now]; diff = [c for c in now if c in was and now[c] != was[c]]
    print(f'기본 카드 {len(cards)}개, 해설 카드와 합친 것 {len(out["merged"])}개')
    if was:
        print(f'새로 생김 {len(new)}개, 바뀜 {len(diff)}개, 빠짐 {len(gone)}개, 해설 카드의 표시가 바뀜 {len(touched)}개')
        for c in new[:30]: print(f'  새 카드 {c} {now[c]["vendor"]} {now[c]["product"]} ({now[c]["score"] if now[c]["score"] is not None else "점수 없음"})')
        for c in diff[:30]: print('  바뀜', c, ', '.join(k for k in now[c] if now[c].get(k) != was[c].get(k)))
        for c in gone[:30]: print('  빠짐', c)
        for i in touched: print('  해설 카드', i)
    miss = [c['cve'] for c in cards if not c['ko']]; unk = sorted({x for c in cards for x in c['cwe'] if x not in D['cwe']}); act = sum(1 for x in acts.values() if not x['ko'])
    print(f'한국어 요약이 없는 카드 {len(miss)}개' + (': ' + ', '.join(miss[:20]) if miss else '') + (f' / 사전에 없는 약점 {", ".join(unk)}' if unk else '') + (f' / 번역이 없는 조치 문구 {act}개' if act else ''))
    hide = [c['cve'] for c in cards if c['en'] == HIDDEN]
    if hide: print(f'영어 설명을 가린 카드 {len(hide)}개: {", ".join(hide[:20])}. data/dict.json의 redact에 가릴 부분만 적으면 나머지는 보입니다.')
    if lost: print(f'점수를 못 받은 카드 {len(lost)}개: {", ".join(lost[:20])}. 다음에 돌리면 다시 받습니다.')
    if a.check: print('확인만 했습니다. 바뀐 파일은 없습니다.'); return 2 if lost else 0
    for f, x in text.items(): write(x, f)
    for i in touched: write(json.dumps(files[i], ensure_ascii=False, indent=1) + '\n', 'cards', i + '.json')
    write(json.dumps(I, ensure_ascii=False, indent=1) + '\n', 'index.json'); write(json.dumps(S, ensure_ascii=False, indent=1) + '\n', '2026.json')
    print('갱신했습니다. ' + ', '.join(f'{f} {len(x.encode()) / 1e6:.2f}MB' for f, x in text.items())); return 2 if lost else 0
if __name__ == '__main__': sys.exit(main())
