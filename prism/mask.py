"""밖으로 나가는 글(보고서, CSV, AI)과 가져온 글에서 비밀값처럼 보이는 문자열과 내부 경로를 가린다."""
import re

PASS = "(?<=_)" + "".join(rf"(?<!\b{x}_)(?<!_{x}_)" for x in "first second third last next one two single multi proxy low high band by render forward backward".split()) + "pass(?![A-Za-z])"  # first_pass, proxy_pass는 비밀번호가 아니다
NAME = rf"(?:password|passwd|passphrase|pwd|{PASS}|secret|token|api[_-]?key|비밀번호|암호)"
# 이름과 값 사이: 닫는 따옴표(JSON 안의 JSON이면 \"), 자료형(password: str = "…"), 여러 언어의 대입과 비교(= : := => ==)
SIGN = r"\\{0,3}[\"'`]?\]?(?:\??\s{0,5}:\s{0,5}[A-Za-z_][\w.<>\[\]|, ]{0,60}?(?=\s{0,5}=[^=>]))?\s*(?::=|=>|={1,3}|!==?|:)\s*"
VALUE = "(?:" + "|".join(rf"\\{{1,3}}{q}[^{q}\n]{{4,500}}(?:{q}|$)" for q in "\"'") + "|" + "|".join(rf"{q}(?:\\.|[^{q}\\\n]){{4,500}}(?:{q}|$)" for q in "\"'`") + r"|\S{4,})"
# 점검한 코드의 글이 그대로 들어온다. 긴 글에서 시간이 제곱으로 늘지 않게, 겹쳐 시작하거나 끝없이 이어지는 식을 쓰지 않는다
SECRETISH = [re.compile(p) for p in (r"(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}", r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
                                     r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", r"gh[pousr]_[A-Za-z0-9]{30,}",
                                     r"(?<![A-Za-z0-9])(?:glpat|gldt|xox[abeprs]|sk|rk|npm|pypi|shpat|dckr_pat)[-_](?=[A-Za-z_-]{0,40}\d)[A-Za-z0-9_-]{16,}",
                                     rf"(?i){NAME}{SIGN}{VALUE}", rf"(?i)<(?:[\w-]{{0,40}}(?<=[_-]))?{NAME}>[^<\n]{{1,500}}", rf"(?i)--(?:[\w-]{{0,40}}(?<=[_-]))?{NAME}(?:=|\s{{1,5}}){VALUE}",
                                     r"<(?:[\w-]{0,40}[a-z]Pass|[\w-]{0,40}[_-](?:PASS|pass))>[^<\n]{1,500}", rf"--[a-z][\w-]{{0,40}}-pass(?:=|\s{{1,5}}){VALUE}", rf"\b[A-Z][A-Z0-9_]{{0,60}}_PASS{SIGN}{VALUE}",
                                     r"(?i)\bauthorization\\{0,3}[\"'`]?\s*[:=,]\s*\\{0,3}[\"'`]?(?:basic|digest|token|negotiate)\s+[^\s\"'`\\]{4,}", r"(?i)\bbearer\s+\S{8,}",
                                     r"(?<=//)[^/\s:@]{0,100}:(?!\d{1,5}/)[^\s@]{1,200}(?:@[^\s@/]{1,200}){0,3}(?=@)",
                                     rf"(?i){NAME}\\{{0,3}}[\"']\s{{1,5}}value\s{{0,5}}=\s{{0,5}}{VALUE}", r"(?<!\S)(?:-u|--user)[\s=]{1,3}[\"']?[^\s:\"']{1,64}:(?!\d{1,6}\b|(?:(?<=http:)|(?<=https:)|(?<=docker:)|(?<=oci:)|(?<=ssh:)|(?<=file:))//|(?<=-data:)www-data\b)\S{4,}", r"[A-Za-z0-9+/=_-]{32,}")]
PATHISH = re.compile(r"(?:%2F(?:home|root|Users)%2F|/HOME/|\\{2,4}[\w.-]{1,100}\\{1,2}Users\\|/home|/root|/tmp|/var|/Users|(?<![\w.])/(?:opt|srv|mnt|builds|workspace)(?=/)|[A-Za-z]:\\)[^\s\"'<>]*")


def mask(text, name=False):
    """공유본에 비밀값처럼 보이는 문자열과 내부 경로를 남기지 않는다. name이면 규칙이나 파일의 이름이라, 길기만 하고 낱말로 된 것은 남긴다."""
    for p in SECRETISH[:-1]:
        text = p.sub("[가림]", text)
    text = SECRETISH[-1].sub(lambda m: m[0] if name and _words(m[0]) else "[가림]", text)
    return PATHISH.sub("[내부 경로]", text)


def _words(text):
    """낱말을 이어 만든 이름인가. 무작위 글자는 대소문자와 숫자가 자주 바뀌어 낱말의 평균 길이가 짧다."""
    parts = re.findall(r"[A-Z]?[a-z]+|[A-Z]+|[0-9]+", text)
    return bool(parts) and sum(map(len, parts)) / len(parts) >= 4 and sum(p.isdigit() for p in parts) <= 2


def mask_path(p):
    """저장소 안의 파일 위치. 폴더마다 따로 가려서, 긴 경로가 통째로 비밀값으로 보여 지워지지 않게 한다."""
    for q in SECRETISH[:-1]:  # /가 든 비밀번호는 나누면 모양을 잃는다
        p = q.sub("[가림]", p)
    if re.match(r"(?:(?:\./)*(?:\.\./)+|/)(?:home|root|Users)/|/[A-Za-z]:/|\\\\|//|[A-Za-z][\w+.-]*://", p, re.I):  # ../../home/이름, /HOME/이름, /C:/Users/이름, \\서버\이름, vscode-remote://…
        return "[내부 경로]"
    if re.match(r"(?:\./)*\.\./", p) and re.search(r"/(?:home|root|Users)/", p, re.I):  # ../../data/home/이름
        return "[내부 경로]"
    if re.match(r"/|[A-Za-z]:\\", p):
        p = PATHISH.sub("[내부 경로]", p)
    return "/".join(mask(x, True) for x in p.split("/"))
