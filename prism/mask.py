"""밖으로 나가는 글(보고서, CSV, AI)과 가져온 글에서 비밀값처럼 보이는 문자열과 내부 경로를 가린다."""
import re
from functools import lru_cache
from pathlib import Path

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


# ---------------- 명령 한 줄
# 점검한 파일에 적힌 명령은 비밀번호를 이름 없이 넘기기도 한다(sshpass -p X, echo X | sudo -S). 비밀번호 자리의 것은 모양과 상관없이 지우고,
# 나머지 낱말은 비밀번호처럼 보이면(글자와 숫자가 섞이거나 낱말 가운데 기호가 있으면) 지운다. 흔한 이름과 주소, 파일, 버전만 남긴다. 덜 보여 주는 쪽이 낫다
HIDE = "[가림]"
ASKED = r"\$(?:\(|\{?\w+\}?(?=$|[\s\"':@|;&)]))"  # 값이 아니라 변수의 이름. 작은따옴표 안의 $는 글자다
WORD = rf"(?:\"(?!{ASKED})[^\"\n]{{1,2000}}(?:\"|$)|'[^'\n]{{1,2000}}(?:'|$)|(?!{ASKED})(?![\"'<|&;)\[-])[^\s\"'|;&)]+(?:[\"'][^\s\"']*[\"']?)*)"
SECRET_NAME = r"[\w.-]{0,40}(?:pass|pw|pwd|token|secret|key|(?<!un)auth|cred|pin|비밀번호|비번|패스워드|암호|열쇠|토큰)[\w.-]{0,40}"
SPOTS = [(re.compile(p, re.I), r) for p, r in (
    (rf"((?:^|[\s\"'`(])-{{1,2}}{SECRET_NAME}(?:=|\s{{1,5}}))(?!\S*\.(?:pub|pem|json|ya?ml|txt|sh|py)\b|~/){WORD}", rf"\1{HIDE}"),  # --pw X, --db-password=X, -passin X
    (rf"(\bpass:)[^\s\"'|;&]+", rf"\1{HIDE}"),  # openssl -passin pass:X
    (rf"(\b(?:mysql\w*|mariadb[\w-]*|sshpass|7za?|7zr|unrar|rar)\b[^\n|;&]{{0,600}}?\s-p)(?![\s$])(?:{WORD}|\S+)", rf"\1{HIDE}"),  # -pX
    (rf"(\b(?:zip|unzip|zipcloak)\b[^\n|;&]{{0,600}}?\s-P\s{{0,5}}){WORD}", rf"\1{HIDE}"),
    (rf"(\b(?:redis-cli|mongo\w*|cqlsh|ldap\w+)\b[^\n|;&]{{0,600}}?\s-[aw]\s{{1,5}}){WORD}", rf"\1{HIDE}"),
    (rf"(\b(?:echo|printf|print|Write-Output)\s{{1,5}}+(?:-\w+\s{{1,5}}+){{0,4}}+(?:[\"']%s(?:\\n)?[\"']\s{{1,5}}+)?+)(?!\"?{ASKED}\"?\s{{0,5}}\|)(?:\"(?:\\.|[^\"\\\n])*+\"|'[^'\n]*+'|\\.|[^\n|]){{1,1000}}+(\|(?:\s{{0,5}}(?:\S{{1,40}}\s{{1,5}})?(?:sudo\b[^\n|]{{0,60}}\s-\w*S|su\b|passwd\b|chpasswd\b|cryptsetup\b|kinit\b|gpg\b|docker\s+login)|[^\n|]{{1,200}}?(?:-stdin|passphrase-fd|--with-token)))", rf"\1{HIDE} \2"),
    (rf"(\b(?:echo|printf|print|Write-Output)\s{{1,5}}+)(?!\"?{ASKED}\"?\s{{0,5}}\||\[가림\])[^\n|]{{1,1000}}+(\|\s{{0,5}}(?:\S{{1,40}}\s{{1,5}})?(?:sudo\b[^\n|]{{0,60}}\s-\w*S|su\b|passwd\b|chpasswd\b|cryptsetup\b|kinit\b|gpg\b|docker\s+login))", rf"\1{HIDE} \2"),  # 따옴표의 짝이 맞지 않는 것
    (rf"(\b(?:login|user|machine)\s{{1,5}}\S{{1,100}}\s{{1,5}}(?:password|passwd|account)\s{{1,5}}){WORD}", rf"\1{HIDE}"),  # .netrc
    (rf"((?<![\w.-])(?:password|passwd|passphrase|pwd|pw|secret|token|identified\s+by)\s{{1,5}})(?=[\"']|[^\s\"'|;&]{{0,60}}[\d@#$!%^*])(?![~/]|[\"']?[\w./-]{{1,60}}\.[a-z]{{1,5}}\b){WORD}", rf"\1{HIDE}"),  # PASSWORD 'X', pw 20241225
    (rf"(\bset\s{{1,5}}{SECRET_NAME}\s{{1,5}}){WORD}", rf"\1{HIDE}"),  # aws configure set aws_secret_access_key X
    (rf"(\blftp\b[^\n|;&]{{0,200}}?\s-u\s{{0,5}}[^\s,]{{1,64}},)(?!{ASKED})\S+", rf"\1{HIDE}"),
    (rf"(<<<\s{{0,5}}){WORD}", rf"\1{HIDE}"),
    (rf"(\bnet\s+user\s+\S+\s+)(?!/){WORD}", rf"\1{HIDE}"),
    (rf"(?<!\S)(-\w{{0,8}}u|--user|--proxy-user)([\s=]{{0,3}}[\"']?[^\s:\"'$/]{{1,64}}:)(?!\d{{1,6}}(?:[\"'\s]|$)|{ASKED}|//)[^\s\"']+", rf"\1\2{HIDE}"),
    (rf"((?:-H|--header)[\s=]{{0,3}}[\"']?(?!(?:content-|accept|user-agent|host|origin|referer|cache-control|if-|range)[\w-]*:)[\w-]{{1,60}}:\s{{0,5}})(?!\$)[^\"'\n]{{1,2000}}", rf"\1{HIDE}"),
    (rf"((?<![\w.-]){SECRET_NAME}[\"'`]?\]?\s{{0,3}}(?::=|=>|={{1,3}}|:(?=\s|[\"']))\s{{0,3}})(?!(?:[01]|true|false|none|null|yes|no)\b)(?![\w.]+\s?\(){WORD}", rf"\1{HIDE}"),
    (rf"(\b(?:password|passwd|passphrase|pwd|pw|secret|token|pin)[\"'`]?\s{{1,5}}(?:is|was|to|as|=)\s{{1,5}}[\"'`]?)(?!\$)[^\s\"'`]+", rf"\1{HIDE}"),
    (rf"((?:비밀번호|비번|패스워드|암호|토큰|비밀값|열쇠)(?:는|은|를|을|가|이|로)?(?:\s{{1,5}}|\s{{0,3}}[:=]\s{{0,3}})[\"'`]?)(?!{ASKED})[!-~]{{4,}}", rf"\1{HIDE}"))]
PORT = re.compile(r"\d{1,5}(?::\d{1,5}){0,2}(?:/\w{3})?")
LETTER_P = re.compile(rf"((?:^|\s)-p\s{{1,5}})({WORD})")  # -p는 포트, 폴더를 만드는 옵션, AI에게 하는 말이기도 하다
NOT_PASS = re.compile(r"(?:^|[\s;&|(/])(?:mkdir|cp|install|claude|codex|gemini|git|read|jq|tar|touch|rsync|ps|grep|pytest|python[\d.]*|patch|tsc|nx)\s")
KNOWN = re.compile(r"(?i)(?:base(?:16|32|58|64)|md5(?:sum)?|sha(?:1|2|3|224|256|384|512)(?:sum)?|id|rsa\d{0,4}|ed25519|x25519|utf(?:8|16|32)|x86|amd64|arm64|aarch64|i[36]86|win(?:32|64)|h26[45]|mp[34]|oauth2?|http[123]?|ipv[46]|python[23]?|pip[23]?|k8s|i18n|l10n|a11y|log4j|neo4j|web3|b64\w{0,6}|7za?|0x0|"
                   r"auto[0-9]|sqlite3?|boto3?|node\d{1,2}|py\d{1,3}|postgres\d{0,2}|mysql8?|es\d{1,4}|tls\d{0,2}|p12|x509|pkcs\d{1,2}|sonnet\d?|opus\d?|haiku\d?|gpt\d\w?|[a-z]{1,4}\d{1,2}|[A-Z]{1,4}\d{1,2}|step\d{1,2}|part\d{1,2}|v\d+)")
FILE = re.compile(r"(?i)[\w가-힣-]{1,60}(?:\.[\w-]{1,20})?\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|tsx|jsx|rb|pl|php|ps1|bat|go|rs|json|jsonl|md|txt|ya?ml|toml|html?|css|csv|xml|log|conf|cfg|ini|env|zip|tar|gz|tgz|pdf|png|jpg|svg|db|sqlite3?|sql|pub|pem|lock|exe|so|bin)")
VERSION = re.compile(r"[v^~=<>@]{0,3}\d+(?:\.(?:\d+|x|\*))*(?:[-.]?(?:alpha|beta|rc|dev|post|lts)[.-]?\d*)?%?|\d+(?:\.\d+)?(?:ms|s|m|h|d|k|kb|mb|gb|px|x|G|M|K)?|0x[0-9a-f]{1,8}|\d{1,2}:\d{2}(?::\d{2})?", re.I)


JOINED = re.compile(r"(?<![\w@./:$-])(?:[A-Z][A-Za-z]{1,30}[@$]\d{2,}|[a-z]{2,30}[@$]\d{3,}|[A-Za-z]{2,30}\$[A-Za-z]{0,30}\d+)(?![\w.-])")  # Summer@2024. 버전(node@20)과 주소(bob@192.0.2.7)는 남긴다


def _plain(word):
    """비밀번호로 보이지 않는 낱말인가."""
    core = word.strip("-+.,:!?*~#%^\\")
    if re.fullmatch(r"[0-9]{7,}", core):
        return False
    if not core or VERSION.fullmatch(core) or FILE.fullmatch(core) or core.startswith("U+"):
        return True
    if re.search(r"[A-Za-z0-9][#!%^*+~\\]+[A-Za-z0-9]", core) and not re.fullmatch(r"(?:\\[ntrs\"'.dwb]|[a-z.]|\+)*", core):
        return False
    if not re.search(r"[A-Za-z]", core) or not re.search(r"[0-9]", core):
        return True
    parts = [x for x in re.split(r"[_.\-]|(?<=[가-힣])|(?=[가-힣])", core) if re.search(r"[0-9]", x) and re.search(r"[A-Za-z]", x)]
    return len(parts) <= 2 and all(KNOWN.fullmatch(x) for x in parts)


# 평범한 낱말로 된 비밀번호는 모양으로 알 수 없다. 그래서 거꾸로, 흔히 쓰는 낱말(words.txt)로 확인된 것만 남긴다
ABOUT_SECRET = re.compile(rf"(?i)(?<![A-Za-z])(?:password|passwd|passphrase|passcode|pwd|pw|pin|secret|token|credentials?|creds)(?![A-Za-z])|(?<![A-Za-z])pass(?=\s+[a-z]+$)|비밀번호|비번|패스워드|암호")
ABOUT_LOGIN = re.compile(r"(?i)(?<![A-Za-z])(?:log(?:ged)?[ -]?(?:in|on)|sign(?:ed)?[ -]?in|login|signin|authenticat\w+|unlock)(?![A-Za-z])|로그인|접속|계정")
GRAMMAR = ("a an the for to from in into on at of or and is was are be been has have it its this that these those your you my our their his her any all each every no not never without with when if before after as by via then than so but only which "
           "will must should can may do does did ask asks use using used set sets stored store stores file files prompt prompts manager managers field fields value values variable variables required needed missing optional read written passed given "
           "here there again first once same new old same own")
AFTER_SECRET = re.compile(rf"(?i)((?<![A-Za-z])(?:password|passwd|passphrase|passcode|pwd|pw|pass|pin|secret|token)[\"'`]?\s{{1,5}}[\"'`]?)(?!(?:{GRAMMAR.replace(' ', '|')})(?![\w-]))(?![-~/])([A-Za-z][\w-]{{3,}})")
IS_SECRET = re.compile(rf"(?i)((?<![A-Za-z])(?:is|was|are|equals)\s{{1,5}}[\"'`]?)(?!(?:{GRAMMAR.replace(' ', '|')})(?![\w-]))([A-Za-z][\w-]{{3,}})")
WITH_SECRET = re.compile(rf"(?i)((?<![A-Za-z])(?:with|using|use)\s{{1,5}}[\"'`]?)(?!(?:{GRAMMAR.replace(' ', '|')})(?![\w-]))(?![-~/])([A-Za-z][\w-]{{3,}})")
KO_SECRET = re.compile(r"((?:비밀번호|비번|패스워드|암호)(?:는|은|가|이)?\s{0,3}[:=]?\s{0,3}[\"'`]?)[가-힣]{2,20}?(?=[\"'`]?(?:입니다|이다|이고|이며|이에요|예요|임(?![가-힣])|로\s|으로\s))")
HOST = re.compile(r"(?i)(?:[a-z0-9-]{1,63}\.){1,6}(?:com|net|org|io|dev|sh|ai|app|co|kr|jp|cn|ru|me|info|biz|xyz|cloud|gov|edu|example|invalid|test|local|internal)")


@lru_cache(1)
def _words_seen():
    return frozenset(x for row in Path(__file__).with_name("words.txt").read_text("utf-8").splitlines() if not row.startswith("#") for x in row.split())


def _everyday(word, before, after, wary):
    """흔히 쓰는 낱말, 파일, 옵션, 함수, 주소의 이름인가. wary: 비밀번호나 로그인을 말하는 줄이라 이름의 모양만으로는 믿지 않는다."""
    core = word.strip("-+.,:!?*~#%^\\")
    if not re.search(r"[A-Za-z]{4}", core) or word.startswith("--") or FILE.fullmatch(core) or HOST.fullmatch(core) or re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+", core):
        return True
    seen = _words_seen()
    if core.lower() in seen or after == "(" or not wary and "/" in (before, after):
        return True
    parts = [x.lower() for x in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", core)]
    if wary and len(parts) > 1 and "/" not in (before, after) and not any(SAYS.search(x) for x in parts):  # correct-horse-battery
        return False
    return all(len(x) < 4 or x in seen for x in parts)


SAYS = re.compile(r"pass|key|token|secret|auth|cred|login|sign|user|admin|file|config|host|port|name")


def mask_line(text, most=240):
    """점검한 파일에 적힌 명령이나 글 한 줄을, 무엇을 하는지 알 만큼만 남기고 비밀값을 지운 것. 자른 뒤에 가리면 잘린 비밀값을 알아보지 못하므로 자르는 것은 마지막이다."""
    for p, new in SPOTS:
        text = p.sub(new, text)
    text = LETTER_P.sub(lambda m: m[0] if PORT.fullmatch(m[2].strip("\"'")) or NOT_PASS.search(re.split(r"[;&|]", text[max(0, m.start() - 200):m.start() + 1])[-1]) else m[1] + HIDE, text)  # 같은 명령의 이름만 본다
    secret, login = ABOUT_SECRET.search(text), ABOUT_LOGIN.search(text)
    if secret or login:
        text = KO_SECRET.sub(rf"\1{HIDE}", text)
        for p in (AFTER_SECRET, IS_SECRET, WITH_SECRET):
            text = p.sub(rf"\1{HIDE}", text)
    text = JOINED.sub(HIDE, text)
    for p in SECRETISH[:-1]:
        text = p.sub(HIDE, text)
    text = PATHISH.sub("[내부 경로]", text)

    def one(m):
        w = m[0]
        if w.startswith("$") or HIDE in w or "[내부" in w:
            return w
        if not _plain(w):
            return HIDE
        around = m.string[max(0, m.start() - 1):m.start()], m.string[m.end():m.end() + 1]
        if re.search(r"[가-힣]", w):  # springrain으로
            return re.sub(r"[!-~]+", lambda x: x[0] if _everyday(x[0], *around, bool(secret or login)) else HIDE, w)
        return w if _everyday(w, *around, bool(secret or login)) else HIDE

    def rest(x):
        x = SECRETISH[-1].sub(lambda m: m[0] if _words(m[0]) else HIDE, x)
        return re.sub(r"\$\{?\w+\}?|\[(?:가림|내부 경로)\]|[^\s\"'`=,;|&()<>\[\]{}/:@$?]+", one, x)
    # 주소의 서버 이름은 남긴다. 어디로 보내는지가 이 줄의 뜻이다
    out, last = [], 0
    for m in re.finditer(r"://[\w.-]{1,253}(?::\d{1,5})?(?=[/\s\"'`?#)]|$)|\[(?:가림|내부 경로|U\+[0-9A-F]{4,5})\]", text):
        out += [rest(text[last:m.start()]), m[0]]
        last = m.end()
    text = "".join(out) + rest(text[last:])
    return re.sub(r"(?:\[가림\]){2,}", HIDE, text)[:most]
