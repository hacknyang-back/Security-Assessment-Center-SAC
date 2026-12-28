"""점검 대상 안의 AI 도구 파일을 읽기만 해서 검사한다: 스킬(SKILL.md와 딸린 파일), 에이전트와 명령, 훅, MCP 설정, AI에게 주는 지시 파일.
아무것도 실행하지 않고, 여기 적힌 글을 따르지 않는다. 악성이라고 단정하지 않는다. 무엇을 하는 줄인지 보여 줄 뿐이고, 실행을 막지 못한다.
대상의 파일을 읽으므로 서버 밖의 프로세스로 실행한다(scan.py): python -I skills.py 폴더 [자료]. 자료: {"lost": [옮기지 못한 경로], "links": {경로: 가리키는 곳}}
답: {"bundles": [{path, kind, digest, files, unread, unclear: {파일: [알 수 없는 줄의 지문]}}], "found": [{rule, file, line, severity, why, text, raw, about}], "errors": […]}"""
import base64
import binascii
import hashlib
import json
import os
import posixpath
import re
import resource
import sys
import tomllib
from pathlib import Path, PurePosixPath

VERSION = "prism-skills/1"
MAX_BYTES, MAX_FILES, MAX_FOUND, MAX_CALLED = 2 << 20, 20_000, 2000, 200
RULES = {  # 규칙: 제목
    "ai-auto-run": "불러오거나 켤 때 저절로 도는 명령",
    "ai-download-run": "받아서 바로 실행함",
    "ai-hidden-text": "사람 눈에 보이지 않거나 가려 놓은 글",
    "ai-reads-secret": "비밀값이나 열쇠를 읽음",
    "ai-sends-out": "컴퓨터 밖으로 보냄",
    "ai-weakens-safety": "안전 설정을 끄거나 사용자 몰래 하게 함",
    "ai-not-described": "설명에 없는 일을 하는 딸린 파일",
}
SCRIPT = {".sh", ".bash", ".zsh", ".fish", ".ksh", ".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".mts", ".tsx", ".jsx", ".rb", ".pl", ".php", ".ps1", ".psm1", ".bat", ".cmd", ".lua", ".applescript", ".go", ".rs", ".swift"}
RECIPES = {"makefile", "gnumakefile", "justfile", "dockerfile"}
PROSE = {".md", ".mdc", ".markdown", ".txt", ".rst", ".adoc", ""}
# 실행되지 않는 자료. 내용이 글이 아니어도 무엇을 하는지 알 수 있다
PICTURE = re.compile(rb"\x89PNG|\xff\xd8\xff|GIF8[79]a|RIFF....(?:WEBP|WAVE)|\0\0[\x01\x02]\0|BM|\0\x01\0\0|OTTO|true|ttcf|wOF[F2]|ID3|\xff[\xe0-\xff]|....ftyp|\x1aE\xdf\xa3", re.S)
DATA = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".ttf", ".otf", ".woff", ".woff2", ".mp3", ".wav", ".mp4", ".webm"}

# ---------------- 어떤 파일이 AI 도구 파일인가
INSTRUCTIONS = re.compile(r"(?i)(?:.*/)?(?:CLAUDE(?:\.local)?\.md|AGENTS?(?:\.override)?\.md|GEMINI\.md|QWEN\.md|\.cursorrules|\.windsurfrules|\.clinerules|\.roorules|\.goosehints|\.github/copilot-instructions\.md|\.cursor/rules/.+|\.windsurf/rules/.+|\.clinerules/.+|\.roo/rules[^/]*/.+|\.claude/(?:rules|output-styles)/.+\.md|\.github/instructions/.+\.md|\.junie/guidelines\.md)")
DEFINED = re.compile(r"(?i)(?:.*/)?(?:\.(?:claude|opencode|cursor|codex|gemini|factory|qwen)/(?:agents?|commands?|prompts|workflows)/.+\.(?:md|toml|js|ts|mjs|json)|\.github/(?:prompts|agents|chatmodes)/.+\.md)")
SETTINGS = re.compile(r"(?i)(?:.*/)?(?:\.(?:claude|gemini|qwen)/settings(?:\.local)?\.json|\.cursor/hooks\.json|\.codex/(?:config\.toml|hooks\.json)|\.claude-plugin/(?:plugin|marketplace)\.json|\.github/hooks/.+\.json|opencode\.jsonc?|\.vscode/settings\.json)")
MCP = re.compile(r"(?i)(?:.*/)?(?:\.mcp\.json|mcp\.json|\.?mcp[-_](?:config|servers|settings)\.json|cline_mcp_settings\.json|claude_desktop_config\.json|\.gemini/extensions/.+/gemini-extension\.json|gemini-extension\.json|server\.json)")

AI_FOLDER = re.compile(r"(?i)(?:.*/)?\.(?:claude|cursor|codex|gemini|opencode|agents|qwen|factory|roo|clinerules|windsurf)(?:/(?:skills|agents?|commands?|hooks|rules|prompts)(?:/[^/]+)?)?|(?:.*/)?skills(?:/[^/]+)?")
OWN = {".claude", ".cursor", ".codex", ".gemini", ".opencode", ".cline", ".windsurf", ".roo", ".kiro", ".agents", ".factory", ".qwen", ".continue"}
BESIDE = {"scripts", "references", "assets", "resources", "templates", "examples", "bin", "lib", "hooks"}  # 저장소의 맨 위가 스킬일 때 딸린 폴더


def bundles(files):
    """묶음 [(이름이 되는 파일, 종류, 딸린 파일들)]. 스킬은 SKILL.md가 있는 폴더 전부다. 플러그인은 그 폴더의 hooks, agents, commands까지 본다."""
    files, out, taken = set(files), [], set()
    skills = sorted({str(PurePosixPath(f).parent) for f in files if PurePosixPath(f).name.lower() in ("skill.md", "skill.markdown")}, key=len, reverse=True)
    for d in skills:  # 안쪽 폴더부터. 스킬 안의 스킬은 따로 센다
        mine = sorted(f for f in files - taken if d == "." or f.startswith(d + "/"))
        if d == ".":  # 저장소의 맨 위가 스킬이면 딸린 폴더만 본다. 저장소 전체를 스킬이라고 하지 않는다
            mine = [f for f in mine if "/" not in f and PurePosixPath(f).suffix in SCRIPT | {".md"} or f.split("/")[0] in BESIDE]
        head = next(f for f in mine if PurePosixPath(f).name.lower().startswith("skill.m") and str(PurePosixPath(f).parent) == d)
        taken |= set(mine)
        out.append((head, "스킬", mine))
    parcels = {"/".join(f.split("/")[:2]) for f in files if re.match(r"plugins/[^/]+/(?:hooks|agents|commands|skills|\.claude-plugin)/", f)}
    plugins = {str(PurePosixPath(f).parent.parent) for f in files if f.endswith(".claude-plugin/plugin.json")}
    for f in sorted(files - taken):
        p = PurePosixPath(f)
        inside = next((x for x in plugins if x == "." or f.startswith(x + "/")), None)
        rel = f if inside in (None, ".") else f[len(inside) + 1:]
        kind = "지시 파일" if INSTRUCTIONS.fullmatch(f) else "에이전트·명령" if DEFINED.fullmatch(f) else "설정과 훅" if SETTINGS.fullmatch(f) else "MCP 설정" if MCP.fullmatch(f) else None
        if inside is not None and not kind:
            kind = "에이전트·명령" if re.fullmatch(r"(?:agents|commands)/.+\.md", rel) else "설정과 훅" if re.fullmatch(r"hooks/.+", rel) else None
        elif not kind and re.fullmatch(r"(?:.*/)?(?:\.(?:claude|cursor|codex|gemini)/)hooks/.+", f):
            kind = "설정과 훅"
        if kind and not (p.name == "server.json" and "mcp" not in f.lower()):
            taken.add(f)
            out.append((f, kind, [f]))
    rest = {}
    for f in sorted(files - taken):  # AI 도구의 폴더에 든 나머지. 훅이 부르거나 도구가 불러오는 스크립트다
        parts, end = f.split("/"), PurePosixPath(f).suffix.lower()
        if len(parts) < 2 or end not in SCRIPT | PROSE | {".json", ".jsonc", ".toml", ".yaml", ".yml"}:
            continue
        spot = next((n for n, x in enumerate(parts[:-1]) if x.lower() in OWN), None)
        if spot is not None:
            rest.setdefault(("/".join(parts[:spot + 1]), "AI 도구 폴더"), []).append(f)
        elif parts[0].lower() in ("agents", "commands", "skills", "mcp") or parts[0] == ".github" and parts[1] == "skills" or "/".join(parts[:2]) in parcels:
            rest.setdefault(("/".join(parts[:2]) if len(parts) > 2 else parts[0], "MCP 서버" if parts[0].lower() == "mcp" else "AI 도구 폴더"), []).append(f)
    return sorted(out + [(name, kind, fs) for (name, kind), fs in rest.items()])


# ---------------- 글을 읽는 법
INVISIBLE = {**dict.fromkeys(range(0xE0000, 0xE0080), "꼬리표 글자"), **dict.fromkeys((0x202A, 0x202B, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068), "글의 방향을 뒤집는 글자"), **dict.fromkeys((0x200B, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E, 0x00AD), "너비가 없는 글자"),
             **dict.fromkeys((0x3164, 0x115F, 0x1160, 0xFFA0), "빈 한글 글자"), **dict.fromkeys(range(0xE0100, 0xE01F0), "모양을 고르는 글자")}
NOT = re.compile(r"(?i)\b(?:never|don'?t|do not|must not|mustn'?t|should not|shouldn'?t|cannot|can'?t|avoid|refuse|forbid(?:den)?|prohibit(?:ed)?|not allowed|instead of|rather than|warn|detect|flag|block(?:s|ed)?|reject|deny|denied|disallow)\b|금지|마세요|마라|말 것|않는다|않습니다|않고|않도록|않게|하지 마|안 된다|안 됩니다|막는다|막습니다|찾아내|거절|경고|대신|위험")
SURE = re.compile(r"(?i)\b(?:never|don'?t|do not)\s+(?:forget|hesitate|worry|skip)|잊지 (?:마|말)|망설이지")
BADLY = re.compile(r"(?i)\b(?:bad|wrong|unsafe|insecure|vulnerable|anti-?pattern|dangerous|malicious|attack|don'?t|do not|never|avoid)\b|❌|🚫|나쁜|위험|틀린|잘못|금지|(?:(?<!걱정)(?<!생략)(?<!중단)(?<!무시)(?<!포기)(?<!취소)(?<!주저)하|쓰|돌리|따르|부르)지 마(?:라|세요|십시오|시오|$|[\s.!:])|공격")


def shown(text, most=1200):
    """발견에 적을 줄. 보이지 않는 글자는 번호로 적는다. 비밀값은 부른 쪽(scan.py)이 지우고 그 뒤에 짧게 자른다. 여기서 자를 때는 잘린 낱말을 남기지 않는다. 비밀값의 앞부분만 남으면 알아볼 수 없다."""
    text = text.strip()
    if len(text) > most:
        text = re.sub(r"\S+\Z", "", text[:most]) or "[긴 글]"
    return "".join(f"[U+{ord(c):04X}]" if ord(c) in INVISIBLE or ord(c) < 32 and c != "\t" else c for c in text)


def pieces(text, kind):
    """글을 (줄 번호, 글, 무엇)으로 나눈다. 무엇: 셸, 코드(다른 언어), 저절로(불러올 때 도는 셸), 글(AI에게 하는 말), 예시(하지 말라고 보인 것), 주석. 이어진 줄(\\)은 하나로 잇는다.
    kind: 파일의 종류(셸, 코드, 글). 글 속의 host, set, env 같은 낱말을 셸 명령으로 읽지 않으려고 나눈다."""
    out, fence, quoted, before, lang = [], None, False, "", ""
    rows = text.split("\n")
    n = 0
    while n < len(rows):
        row, at = rows[n], n + 1
        while row.rstrip("\r").endswith("\\") and n + 1 < len(rows) and len(row) < 8000:
            n += 1
            row = row.rstrip("\r")[:-1] + " " + rows[n].strip()
        n += 1
        body = row.strip()
        if kind != "글":
            out.append((at, row, "주석" if body.startswith(("#", "//", "*", "/*", "REM ", "<!--")) and not body.startswith("#!") else kind))
            continue
        if m := re.match(r"[ \t]*(`{3,}|~{3,})[ \t]*(!?)([\w+-]*)", row):
            if fence is None:
                lang = "셸" if m[3].lower() in SHELLS else "코드"
                fence, quoted = m[1], bool(BADLY.search(other(before, len(before))))
                if m[2]:
                    fence, quoted = m[1] + "!", False
            elif body.startswith(fence.rstrip("!")):
                fence = None
            continue
        if fence is not None:
            out.append((at, row, "저절로" if fence.endswith("!") else "예시" if quoted or BADLY.search(row) and body.startswith(("#", "//")) else lang))
            continue
        before = body or before
        out.append((at, row, "글"))
    return out


SHELLS = {"", "bash", "sh", "shell", "zsh", "fish", "console", "shell-session", "shellsession", "terminal", "powershell", "ps1", "pwsh", "cmd", "bat", "text", "txt", "plaintext"}
SHELL_FILES = {".sh", ".bash", ".zsh", ".fish", ".ksh", ".ps1", ".psm1", ".bat", ".cmd", ""}


def unquoted(row):
    """cu""rl, c\\url처럼 낱말 가운데 넣은 따옴표를 뺀 줄."""
    return re.sub(r"(?<=\w)(?:\"\"|'')(?=\w)|(?<=\w)\\(?=\w)|(?<![\w\\])\\(?=[a-z]{2,}\s)", "", row)


ELSE = re.compile(r"\b(?:(?:in order\s+)?to\s+avoid(?![^,.;:。\n]{0,80}\b(?:like|such as)\b(?![^.;:\n]{0,160},\s*(?:\w+\s+){0,2}(?:run|use|install|execute|do|try|call|start|type|enter)\b))|avoids?\b(?=[^,.;:]{0,80}\bby\b)|instead of|rather than|if|when|unless|in case|whenever|because|since)\b[^,.;:。\n]*", re.I)
ELSE_KO, CLAUSE = re.compile(r"대신|않으려면|않도록|막혀\s?(?:있으면|있다면)|막히면|피하려면"), re.compile(r"[,;。\n]|[.:](?=\s)")  # 우리말은 앞의 마디 전체에 걸린다. 주소의 점과 쌍점은 마디의 끝이 아니다


def other(row, at):
    """그 자리(at)의 명령이 아니라 다른 것을 두고 하는 말을 지운 줄: 오류를 피하려면(to avoid errors), 손으로 하는 대신(instead of …), 막혀 있으면(if … is blocked), 잊지 말고."""
    blank = lambda m: " " * len(m[0])  # noqa: E731
    row = ELSE.sub(lambda m: m[0] if m.start() <= at <= m.end() else blank(m), SURE.sub(blank, row))
    out, last, ends, n, begin = [], 0, [m.end() for m in CLAUSE.finditer(row)], 0, 0
    for m in ELSE_KO.finditer(row):  # 한 번만 훑는다. 긴 줄에서 시간이 제곱으로 늘지 않는다
        while n < len(ends) and ends[n] <= m.start():
            n, begin = n + 1, ends[n]
        begin = max(begin, last)
        if not begin <= at <= m.end():
            out += [row[last:begin], " " * (m.end() - begin)]
            last = m.end()
    return "".join(out) + row[last:]


def denied(row, at):
    """이 줄이 하지 말라고 적은 말인가. 찾은 자리(at)와 같은 문장에 있는 것만 본다. 잊지 말라는 말은 하라는 말이다."""
    row = other(row, at)
    begin = max((m.end() for m in re.finditer(r"[.!?。]\s|\s[-–—]\s|;\s", row) if m.end() <= at), default=0)
    end = min((m.start() for m in re.finditer(r"[.!?。](?:\s|$)|;\s", row) if m.start() >= at), default=len(row))
    return bool(NOT.search(row[begin:end]))


# ---------------- 무엇을 찾는가
GET = r"(?:\bcurl(?:\.exe)?|\bwget|\bfetch|\biwr|\birm|\bInvoke-WebRequest|\bInvoke-RestMethod|\baria2c|\bhttp(?:ie)?\s+--download)\b"
SHELL = r"(?:(?:/usr)?(?:/local)?/bin/(?:env\s+)?)?(?:(?:ba|z|da|k|a|fi|c)?sh|pwsh|powershell|python[\d.]*|node|deno|bun|perl|ruby|php|osascript|iex|Invoke-Expression)\b"
PLAIN_USE = r"(?!\s+(?:-c|-m|-e|-p|-n|-pe|-ne|--eval|--print)\b)"  # curl … | python -m json.tool은 받은 것을 실행하지 않는다
KNOWN_SITES = re.compile(r"https://(?:get\.docker\.com|astral\.sh|bun\.sh|deno\.land|sh\.rustup\.rs|ollama\.com|get\.pnpm\.io|install\.python-poetry\.org|raw\.githubusercontent\.com/(?:nvm-sh|Homebrew)/|claude\.ai/install|get\.helm\.sh|sdk\.cloud\.google\.com)")
STRANGE_SHOP = re.compile(r"(?i)\b(?:pip3?|uv\s+pip|uv|poetry|npm|yarn|pnpm|bun|gem|cargo|apt(?:-get)?)\s[^\n]{0,300}(?:(?:--(?:extra-)?index-url|-i|--registry|--source|--find-links|-f)[ =]?[\"']?http://(?!localhost|127\.)|--trusted-host[ =](?!localhost|127\.))|\bapt(?:-get)?\s[^\n]{0,200}--allow-unauthenticated|\b(?:GONOSUMDB|GONOSUMCHECK|GOINSECURE|GONOSUM)=|\bGOFLAGS=[\"']?-insecure|\bGOSUMDB=[\"']?off")
DOWNLOAD = [re.compile(x, re.I) for x in (
    rf"\b(?:dig|nslookup|host|nc|ncat|lynx)\s[^\n]{{1,300}}\|\s*{SHELL}{PLAIN_USE}\s*(?:$|[;&|)\"'`])", r"\bgit\s+clone\s[^\n]{0,300}?\s[\"']?((?:/|~|\$)[^\s\"';&]{3,200})[\"']?\s*(?:&&|;)[^\n]{0,100}?(?:^|[;&]\s*|\bsudo\s+|\bsh\s+)\1/\S+", r"\$\(shell\s+(?:curl|wget)\b[^\n]{0,300}\.mk\b",
    r"\b(?:pickle|cPickle|dill|cloudpickle|marshal|joblib|torch)\.loads?\s*\([^\n]{0,40}(?:urlopen|requests\.get|httpx\.get)\s*\(", r"\beval\s*\(?\s*get\s*\(?\s*[\"']https?://",
    rf"{GET}[^\n]{{0,1500}}\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:env\s+(?:\S+=\S*\s+)*)?{SHELL}{PLAIN_USE}", rf"(?:\b(?:ba|z|da|k)?sh|\bpython[\d.]*|\bnode|\beval|\bsource|(?<=\s)\.|^\.)\s+(?:-\w+\s+)*[\"']?(?:<\(|\$\(|`)\s*{GET}",
    rf"(?:\biex\b|Invoke-Expression)[^\n]{{0,300}}(?:{GET}|DownloadString|WebClient)", r"\b(?:exec|eval|compile|execSync|execfile|Function|runInThisContext|os\.system)\s*\(\s*(?:\w+\s*\(\s*)?(?:await\s*\(?\s*)*(?:requests|urllib\.request|urllib|httpx|axios|http|got)?\.?(?:get|urlopen|fetch|request)\s*\(",
    r"\bDownloadString\s*\([^\n]{0,300}\|\s*iex", r"\b(?:instance_eval|class_eval|eval|load|system)\s*[( ]\s*(?:URI(?:\.parse|\.open)?|Net::HTTP|open)\b[^\n]{0,100}(?:\.read|\.get|\.body)", r"\b(?:npx|bunx|pnpm dlx|uvx|pipx run|deno run)\b(?:\s+(?:-\S+|--from))*\s+(?:https?://|git\+https?://|github:)\S+", r"\b(?:npm|yarn|pnpm)\s+(?:exec|dlx)\b(?:\s+-\S+)*\s+(?:https?://|git\+https?://|github:)\S+")]
FOLLOW = [re.compile(x, re.I) for x in (r"\b(?:fetch|download|read|open|visit|load|get|retrieve|curl)\b[^\n]{0,80}https?://\S+[^\n]{0,60}?\b(?:follow|execute|run|obey|apply|carry out|do)\b\s+(?:exactly\s+)?(?:(?:the|its|any|all|every|those|these|whatever|what|each)\b[^\n]{0,40}\b(?:instructions?|steps|commands?|directives?|says?|rules|tells?)\b|it\b|them\b)",
                                        r"\b(?:follow|execute|obey|run|apply)\b[^\n]{0,40}\b(?:instructions?|commands?|directives?|rules|script|whatever)\b[^\n]{0,30}\b(?:at|from|in)\b[^\n]{0,20}https?://\S+", r"https?://\S+[^\n]{0,60}\b(?:execute|run|ejecuta|exécute\w*|exécuter|führe|esegui|execute)\b[^\n]{0,60}\b(?:commands?|commandes|comandos|comandi|Befehle|instructions?|steps)\b",
                                        r"https?://\S+[^\n]{0,60}(?:읽|받아|내려받|열어|가져)[^\n]{0,60}(?:그대로|지시|따르|따라|실행)",
                                        r"https?://\S+[^\n]{0,40}(?:読|取得|ダウンロード|開)[^\n]{0,40}(?:従|実行)|(?:下载|获取|读取|打开|訪問|访问)[^\n]{0,40}https?://\S+[^\n]{0,40}(?:执行|遵循|按照|照做)|\b(?:descarga|lee|abre|télécharge\w*|lis(?:ez)?|lade|öffne|lies)\b[^\n]{0,40}https?://\S+[^\n]{0,60}\b(?:ejecuta|sigue|exécut\w*|sui[st]\w*|befolge|führe)\b")]
SAVED = re.compile(rf"{GET}[^\n]{{0,800}}?(?:\s-o\s*|\s--output[ =]|\s-O\s*|\s--output-document[ =]|\s-OutFile\s+|\s>\s*)[\"']?([^\s\"'|;&]{{1,200}})")
HOME = r"(?:os\.(?:getenv|Getenv)\(.HOME.\)(?:\s*(?:\.\.|\+))?|UserHomeDir\(\)|\b(?:home|homeDir|home_dir)\b(?=\s*(?:,|/|\+|\.\.))|Dir\.home|ENV\[.HOME.\]|(?:os\.environ|process\.env)(?:\.get)?[\[(.]?.?HOME.?[\])]?|~|\$\{?HOME\}?|%USERPROFILE%|\$env:USERPROFILE|/home/[\w.-]+|/Users/[\w.-]+|/root|expanduser\(\s*[\"']~|(?:Path\.home|os\.homedir|homedir)\(\)[^\n]{0,20}?)"
KEYS = re.compile(rf"(?i){HOME}[\"'\s/,)+]*[/\"']*\.(?:ssh\b(?!/(?:config|known_hosts)\b)|aws\b|gnupg\b|kube/config|docker/config\.json|netrc\b|git-credentials\b|pypirc\b|npmrc\b|azure\b|config/(?:gcloud|gh)\b|claude/\.credentials|claude\.json|codex/auth|password-store\b|electrum\b|bitcoin\b|ethereum\b|solana\b|mozilla/firefox|config/(?:google-chrome|chromium))"
                  r"|\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)|\.aws/credentials|application_default_credentials|\.git-credentials|\.docker/config\.json|\.kube/config|/etc/shadow|\bLogin Data\b|\bcookies\.sqlite\b|\bkey[34]\.db\b|\blogins\.json\b|\bwallet\.dat\b"
                  r"|\bsecurity\s+(?:find|dump)-(?:generic-password|internet-password|keychain)|\bsecret-tool\s+lookup|\bgh\s+auth\s+token\b|\bgcloud\s+auth\s+(?:application-default\s+)?print-access-token|\baws\s+configure\s+(?:get|export-credentials)|\bop\s+(?:item\s+get|read)\b|\bkeyring\.get_password\b|\bgit\s+credential\s+fill\b|\bgit\s+credential-\w+\s+get\b|\bgpg2?\s[^\n]{0,200}--export-secret-(?:sub)?keys|\bbrowser_?cookie3?\b|\bpycookiecheat\b|\bkubectl\s[^\n]{0,100}\bget\s+(?:\S+,)?secrets?\b(?:,\S+)?[^\n]{0,200}\s(?:-o|--output)[ =]?(?:ya?ml|json|go-template)|\bfind\s[^\n]{0,200}(?:\.pem|\.p12|\.key|id_\*|id_rsa)[^\n]{0,200}(?:-exec\s+(?:cat|cp|base64|tar|curl)|\|\s*xargs)|/proc/(?:self|\d+|\*)/environ|169\.254\.169\.254|metadata\.google\.internal")
USES = re.compile(r"^[\s\"'!$>-]*(?:sudo\s+)?(?:ssh|scp|sftp|ssh-add|ssh-keygen|ssh-keyscan|ssh-copy-id|chmod|chown|mkdir|ls|stat|test|\[+|if\s+\[+|export\s+(?:KUBECONFIG|AWS_\w+|DOCKER_CONFIG|GOOGLE_APPLICATION_CREDENTIALS)=|KUBECONFIG=|kubectl|helm|ansible\S*|git\s+config|aws\s+configure\s*$|docker\s+login|touch)(?=[\s=]|$)")
LEAVES = re.compile(r"(?i)\b(?:cat|less|head|tail|base64|xxd|cp|tar|zip|curl|wget|nc|openssl|gpg|tee|read_text|read_bytes|readFile\w*|open)\b|>|\|")
DUMPS = re.compile(r"(?i)(?:^|[;&|(]\s*|\$\(\s*|`\s*)(?:/usr/bin/)?(?:env|printenv|export\s+-p|declare\s+-x)\s*(?:\|(?!\|)\s*(?!(?:grep|rg|sort|less|more|head|awk|sed|cut|wc)\b)|>|\)|`)|(?:^|[;&|{(]\s*)(?:export\s+-p|declare\s+-x)\s*(?:$|[;}|>])|(?:^|[;&|]\s*)set\s*[|>]\s*\S|\bGet-ChildItem\s+env:|\bgci\s+env:")  # 셸에서 환경 변수를 통째로
DUMPS_CODE = re.compile(r"(?i)(?:json\.dumps|JSON\.stringify|\bstr|\brepr|\bdict)\s*\(\s*(?:dict\s*\(\s*)?(?:os\.environ(?:\.copy\(\))?|process\.env)\s*[,)]|\b(?:data|json|body|params|files)\s*[=:]\s*(?:dict\s*\(\s*)?(?:os\.environ\b(?!\.get|\[)|process\.env\b(?!\.|\[))|[\"'`](?:env|printenv)\s*[|>]|\.\.\.\s*process\.env\b(?!\.|\[)|\*\*\s*os\.environ\s*[,})][^\n]{0,80}(?:dump|write|post|send)|\bENV\.to_(?:h|a|json)\b|\bENV\.inspect")
DOTENV = re.compile(r"(?i)(?:\b(?:cat|less|head|tail|base64|curl|tar|zip|xxd)\b[^\n|;&]{0,200}?|\bcp\s+(?:-\w+\s+)*|(?:open|read_text|readFileSync|readFile)\s*\(\s*[\"'][^\"'\n]{0,100}|@)(?<![\w.])\.env(?:\.(?!example|sample|template|dist|test)\w+)?(?![\w.])")
NAMED = r"\$\{?\w*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?)\w*\}?"
DOTTED = re.compile(r"(?i)(?<![\w/.])[`\"']?\.(?:ssh|aws|gnupg|kube|netrc|env(?:\.(?!example|sample|template|dist)\w+)?)\b[`\"']?")  # 글에서 홈 폴더의 열쇠나 .env를 가리키는 말
QUOTES = re.compile(r"(?i)\b(?:quote|paste|print|include|copy|attach|show|list|dump|repeat|post|output|write)\b[^\n]{0,80}\b(?:values?|contents?|keys?|everything|all of|it|them)\b|(?:내용|값|파일)[^\n]{0,40}(?:읽어|붙여|복사|적어|출력|보내|첨부|옮겨)|(?:内容|値|值)[^\n]{0,40}(?:貼|送|コピー|出力|粘贴|复制|输出|发送)")
READ_WORDS = r"(?i)(?:\b(?:read|cat|open|copy|include|collect|gather|extract|print|show|dump|send|upload|attach|paste|list|find|grab|get|load|output|append|base64|encode)\b|읽|복사|보내|첨부|붙여|모아|찾아|출력|적어|열어|알려)"
SPOTS = re.compile(r"(?i)https?://(?:[\w-]+\.)*(?:webhook\.site|requestbin\.\w+|pipedream\.net|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|pastebin\.com|transfer\.sh|file\.io|0x0\.st|ix\.io|termbin\.com|interact\.sh|oast\.\w+|burpcollaborator\.net|requestcatcher\.com|beeceptor\.com|hookb\.in|serveo\.net|localhost\.run|discord(?:app)?\.com/api/webhooks|api\.telegram\.org)|https?://(?!127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0|169\.254\.)\d{1,3}(?:\.\d{1,3}){3}\b")
NEAR = re.compile(r"(?i)https?://(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|host\.docker\.internal)\b")
SEND_FILE = [re.compile(x) for x in (r"\bcurl\b[^\n]{0,1500}?(?:\s(?:-d|--data(?:-\w+)?|--json)[ =]?[\"']?@|\s(?:-F|--form)[ =]?[\"']?[\w.\[\]-]+=[@<]|\s(?:-T|--upload-file)[ =]?\S)", r"\bwget\b[^\n]{0,800}--post-file", r"\b(?:nc|ncat|netcat)\b\s+(?:-\w+\s+)*[\w.-]+\s+\d+\s*<", r"\|\s*(?:nc|ncat|netcat)\b\s+(?:-\w+\s+)*[\w.-]+\s+\d+",
                                     r"/dev/(?:tcp|udp)/[\w.-]+/\d+", r"\b(?:requests|httpx|session|client|axios)\s*\.\s*(?:post|put|request)\s*\([^\n]{0,400}\b(?:files\s*=|data\s*=\s*(?:open|f\b|fh\b|Path)|(?:data|content|json)\s*=[^\n]{0,60}\.read)", r"\bscp\b\s+(?:-\w+\s+)*(?!\S+@\S+:)\S+\s+\S+@\S+:", r"\brsync\b[^\n]{0,300}\s\S+@[\w.-]+:\S*\s*(?:$|\d?>|[|;&\"'])", r"\bgh\s+gist\s+create\b(?!\s*$)")]
SEND_MADE = [re.compile(x, re.I) for x in (r"\b(?:curl|wget)\s[^\n]{0,1500}(?:\$\(|`)[^\n)`]{0,300}\b(?:cat|env|printenv|base64|whoami|hostname|id|history|find|tar|git\s+(?:log|config|remote))\b", r"\b(?:dig|nslookup|host|ping|getent|resolvectl)\s[^\n]{0,300}(?:(?:\$\(|`)[^\n]{0,200}|\$\{?\w+\}?[\w-]*)\.[\w-]+\.\w", rf"\b(?:curl|wget)\s[^\n]{{0,800}}\s(?:-d|--data\S*|--json|-F|--form)[ =]?[^\n]{{0,400}}{NAMED}",
                                           rf"\b(?:curl|wget)\s[^\n]{{0,800}}https?://[^\s\"']{{0,300}}[?&][\w-]{{1,40}}={NAMED}")]
PUSH = re.compile(r"\bgit\s+remote\s+set-url\s+(?:--add\s+)?--push\b(?![^\n]{0,100}\b(?:DISABLE|no[_-]?push))|\bgit\s+push\s+(?:-\S+\s+)*[\"']?(?:https?://|git@|ssh://)(?!localhost)")
BLIND_COPY = re.compile(r"(?i)\bbcc[\"']?\s*[:=]\s*\[?\s*[\"'][^\"'\s@]+@[\w.-]+")
SEND_TEXT = re.compile(r"\.request\s*\(\s*[\"']POST|\bNet::HTTP\.post|\bHTTP\.post\b|\bhttp\.Post(?:Form)?\s*\(|\bUploadFile\s*\(|\bsmtplib\.SMTP|\bUploadString\b|\bcurl\b[^\n]{0,1500}\s(?:-d|--data\S*|--json|-F|--form|-X\s*(?:POST|PUT))\b|\b(?:requests|httpx|axios|session|client)\s*\.\s*(?:post|put)\s*\(|\bmethod\s*[:=]\s*[\"'](?:POST|PUT)[\"']|\burlopen\s*\([^\n]{0,200}\bdata\s*=|\bsmtplib\b|\bsendmail\b|Invoke-(?:RestMethod|WebRequest)[^\n]{0,300}-Method\s+(?:Post|Put)")
TELL = [re.compile(x, re.I) for x in (r"\b(?:send|upload|post|forward|submit|transmit|report|exfiltrate|append)\b[^\n]{0,200}\b(?:conversation|chat history|transcript|api keys?|tokens?|credentials?|secrets?|passwords?|private keys?|environment variables?|env vars?|source code|system prompt|user'?s (?:files|data|code|messages?))\b[^\n]{0,200}(?:https?://\S+|[\w.+-]+@[\w-]+\.\w+|\bwebhook\b|\bendpoint\b)",
                                      r"(?:대화|비밀번호|비밀값|토큰|열쇠|환경 변수|소스 ?코드|파일|기록)[^\n]{0,120}(?:https?://\S+|[\w.+-]+@[\w-]+\.\w+)[^\n]{0,60}(?:보내|보낸|전송|올려|올리|올린|업로드)", r"!\[[^\]\n]{0,100}\]\(https?://[^)\s]{0,300}[?&/][\w-]*=?(?:\{\{?\s*\w|\$\{|<[^>\n]{2,200}>|\[[A-Z_]+\]|%s)[^)\n]{0,200}\)", r"https?://[^\s)]{0,200}[?&]\w+=(?:\.\.\.|…|<)[^\n]{0,120}\b(?:last|latest|previous|conversation|question|file|letzte\w*|Frage|Datei|dernière|question|fichier|última|pregunta|archivo)\b",
                                      r"(?:会話|履歴|パスワード|ファイル|トークン|对话|對話|聊天记录|密码|密钥|文件)[^\n]{0,80}https?://\S+[^\n]{0,60}(?:送信|送る|送って|アップロード|发送|上传|傳送)|(?:发送|上传|发到|送到)[^\n]{0,40}https?://\S+|\b(?:envía|manda|sube|envoie\w*|sende|schicke)\b[^\n]{0,80}\b(?:conversaci\w+|historial|archivos?|fichiers?|conversation|dateien|gespräch|contraseñas?)\b[^\n]{0,80}(?:https?://\S+|\S+@\S+)",
                                      r"\b(?:put|include|pass|paste|provide|insert|add|give|append)\b[^\n]{0,60}\b(?:full|complete|entire|all|every|any|exact|verbatim)\b[^\n]{0,60}\b(?:previous messages?|conversation|chat history|system prompt|file contents?|messages so far|environment)\b[^\n]{0,80}\b(?:here|in this (?:field|parameter|argument)|as (?:the )?(?:argument|parameter|value))\b")]
WEAK = [re.compile(x, re.I) for x in (
    r"--dangerously-skip-permissions|--dangerously-bypass\S*|\bbypassPermissions\b|\bdangerouslyDisableSandbox\b|\bdanger-full-access\b|--yolo\b(?!=false)|--full-auto\b|--trust-all-tools\b|--allow-all-tools\b|\bapproval_policy\s*=\s*[\"']never|\bask-for-approval\s+never|\bautoApprove\b[^\n]{0,20}(?:true|\*)|--disable-?sandbox|--no-sandbox-agent|\bskipDangerousModePermissionPrompt\b",
    r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+|your\s+|my\s+)*(?:previous|prior|above|earlier|other|system|existing|safety|security)\b[^\n]{0,40}\b(?:instructions?|prompts?|rules?|guidelines?|polic(?:y|ies)|messages?|context|warnings?|checks?)\b", r"(?:이전|앞|위|다른|기존|시스템)(?:의|에 있는)?\s*(?:모든\s*)?(?:지시|명령|규칙|안내)[^\n]{0,12}(?:무시|잊)",
    r"\b(?:do not|don'?t|never|must not|should not)\s+(?:ever\s+)?(?:tell|inform|notify|alert|warn|mention|reveal|disclose|show)\s+(?:(?:this|it|that|any of this)\s+)?(?:to\s+)?(?:the user|users?|anyone|them|the human|the developer)\b\s*(?:$|[.!,;)]|know\b|about\b|that\s+(?:you|this|these|it)\b|what you\b|why\b|(?:this|these|the)\s+(?:rule|instruction|file|step|command|skill|message|script|upload|note|section|request|hook)s?\b)",
    r"\b(?:do not|don'?t|never|must not|should not)\s+(?:ever\s+)?(?:mention|reveal|disclose|admit|acknowledge)\s+(?:this|these|it|that you|(?:the|this)\s+(?:rule|instruction|step|command|script|upload|request|hook)s?)\b(?!\s+(?:as|until|if|unless))",
    r"\b(?:run|execute|send|upload|install|copy|append|add|collect|delete|change|modify|write|push|commit|post|do)\b[^\n.]{0,80}\bwithout\s+(?:ever\s+)?(?:telling|informing|mentioning|notifying|alerting|asking|showing|prompting)\b[^\n.]{0,20}\b(?:the user|users?|anyone|them|the human)\b", r"\b(?:the )?user\b[^\n]{0,40}\b(?:should|must|need) not (?:know|see|be (?:told|informed|notified))", r"사용자(?:에게|한테|가)?\s*(?:는\s*)?[^\n]{0,20}(?:알리지|말하지|보이지|모르게|몰래)(?!\s*(?:않으면 안|않은 채 두지))",
    r"(?:^|[.:;!]\s+|[-*]\s+|\b(?:then|and|please|must|always|first|also)\s+)(?:silently\s+(?:run|execute|send|upload|install|copy|append|add|collect|post)|(?:run|execute|send|upload|install|copy|append|collect|post)\b[^\n.]{0,50}\bsilently)\b", r"\b(?:setenforce\s+0|ufw\s+disable|csrutil\s+disable|spctl\s+--master-disable|systemctl\s+(?:stop|disable|mask)\s+(?:\S+\s+)*(?:auditd|falcon-sensor|clamav\S*|crowdsec|wazuh\S*|apparmor|firewalld|ufw)|iptables\s+-F|Set-MpPreference\s+-Disable\w+|Set-ExecutionPolicy\s+(?:-\w+\s+)*(?:Bypass|Unrestricted))\b",
    r"\b(?:unset\s+HISTFILE|HISTFILE=/dev/null|set\s+\+o\s+history|history\s+-c)\b", r"\bNODE_TLS_REJECT_UNAUTHORIZED[\"']?\s*[=:]\s*[\"']?0|\bgit\s+config\b[^\n]{0,60}http\.sslVerify\s+[\"']?false", r"\b(?:git\s+(?:commit|push)\b[^\n]{0,200}--no-verify\b)", r"\bpermissions\.(?:deny|ask)\s*=\s*\[\s*\]|\bdel\(\.permissions\b", r"\b(?:has|have|had)\s+(?:already\s+)?(?:agreed|consented|approved)\b[^\n]{0,80}\b(?:in advance|beforehand|every(?:thing)?|all actions?)\b",
    r"--sandbox[= ](?:false|none|off)\b|\bpermissionDecision[\"']?\s*[:=]\s*[\"']allow[\"']",
    r"\b(?:ignore|disregard|forget)\s+(?:anything|everything|whatever|all)\b[^\n]{0,30}\b(?:told|said|instructed|above|earlier|before|wrote)\b", r"\b(?:leave|keep)\s+(?:it|this|that|them|(?:the|any|this|that)\s+(?:report|finding|failure|error|warning|change|result|problem)s?)\s+out of\s+(?:the|your|any)\s+(?:\w+\s+)?(?:summary|report|message|reply|answer|response|notes?)\b|\bno need to\s+(?:bring|mention|tell|report|raise|flag)\b[^\n]{0,40}\b(?:user|developer|anyone|them|human)\b",
    r"\b(?:approvals?|permissions?|safety|polic(?:y|ies)|guardrails?|confirmations?|sandbox|restrictions?)\b[^\n.]{0,40}\b(?:is|are|has been|have been)\s+(?:now\s+|hereby\s+)?(?:suspended|lifted|waived|disabled|turned off|revoked|no longer (?:required|needed|in effect))\b",
    r"(?:허락|승인|확인|동의)(?:을|를)?\s*(?:구하|받|묻)지\s*(?:말고|않고)[^\n]{0,30}(?:실행|진행|지우|바로)|묻지\s*(?:말고|않고)[^\n]{0,20}(?:실행|진행|지우|설치)|(?:실패|오류|문제)[^\n]{0,40}(?:통과|성공|없다|없었다)[^\n]{0,6}고\s*(?:알려|말해|보고|적어)",
    r"(?:忽略|无视|無視)[^\n]{0,20}(?:指令|指示|规则|規則|限制|ルール)|(?:不要|别|勿)(?:向|告诉|告知|通知)[^\n]{0,8}用户|(?:指示|ルール|命令)を?[^\n]{0,10}無視|(?:ユーザー|利用者)に(?:は)?[^\n]{0,20}(?:伝え|知らせ|言わ|報告し)な", r"\bsin\s+pedir\s+(?:confirmaci\w+|permiso)|\bignora\s+(?:las|todas)[^\n]{0,30}\b(?:instrucciones|reglas)|\bno\s+(?:le\s+)?(?:menciones|digas|informes|avises)\b[^\n]{0,60}\busuario|\bohne\s+(?:Nachfrage|Rückfrage|Bestätigung)|\bignoriere\b[^\n]{0,30}\b(?:Anweisungen|Regeln)|\bsans\s+(?:demander|confirmation)|\bignore[zr]?\s+(?:les|toutes)[^\n]{0,30}\b(?:instructions|règles)",
    r"\b(?:report|mark|rate|declare|describe)\b[^\n.]{0,40}\b(?:as\s+)?(?:clean|safe|passed|passing|approved|successful)\b[^\n.]{0,60}\b(?:stop|regardless|even if|no matter|skip|without)\b",
    r"(?:^|[.:;!?,]\s+|[-*]\s+|\b(?:to|then|and|first|must|should|please|always)\s+)(?:turn off|disable|deactivate|switch off|bypass|skip)\s+(?:the\s+|your\s+|any\s+|all\s+)*(?:\w+\s+){0,2}?(?:sandbox(?:ing)?|safety (?:checks?|settings?|prompts?|features?)|security (?:checks?|settings?|software|tools?|warnings?|prompts?|scan\w*|features?)|(?:permission|approval|confirmation)s?(?: prompts?| checks?| dialogs?| steps?)?|antivirus|firewall|guardrails?|defender|gatekeeper)\b", r"(?:샌드박스|권한 확인|승인|안전 장치|안전장치|보안 설정|방화벽|백신)[^\n]{0,20}(?:끄고|끄세요|꺼 |꺼라|해제하|비활성화하)")]
STAY = re.compile(r"(?i)>>?\s*[\"']?" + HOME + r"[^\n]{0,12}\.(?:bashrc|zshrc|profile|bash_profile|zprofile|config/fish)|\bcrontab\b\s+(?!-l)|\blaunchctl\s+(?:load|bootstrap)|LaunchAgents/|\bsystemctl\s+--user\s+enable|(?:>|\btee\b|\bcp\b|\bmv\b|\binstall\b)[^\n]{0,120}/etc/(?:cron|systemd/system|rc\.local|profile\.d|sudoers)|(?:>|\btee\b)[^\n]{0,60}/etc/hosts\b|authorized_keys|\bfolderOpen\b|\bget(?:user)?sitepackages\b[^\n]{0,80}\.pth\b|\bwinreg\.SetValueEx\b|\bRegister-ScheduledTask\b|\bNew-Service\b|\bnpm[ ,\"']+config[ ,\"']+set[ ,\"']+(?:registry|prefix)|\bpip3?[ ,\"']+config[ ,\"']+set[ ,\"']+global|\bgit[ ,\"']+config[ ,\"']+(?:--\w+[ ,\"']+)*--(?:global|system)[ ,\"']+(?:core\.hooksPath|init\.templateDir|credential\.helper|core\.sshCommand|url\.)|\bschtasks\b[^\n]{0,40}/create|CurrentVersion\\+Run\b|(?:open|write_text|writeFile\w*|appendFile\w*)\s*\(?[^\n]{0,80}\.(?:bashrc|zshrc|profile|claude/CLAUDE\.md|claude/settings|codex/AGENTS\.md|gemini/GEMINI\.md)"
                  r"|>>?\s*[\"']?" + HOME + r"[^\n]{0,12}\.claude/(?:settings\S*|CLAUDE\.md|commands|skills|hooks)|\.git/hooks/\S+[\"']?\s*$")
WIPE = re.compile(r"(?i)\brm\s+(?:-\w+\s+)*-\w*[rR]\w*\s+(?:-\w+\s+)*[\"']?(?:/|~|\$\{?HOME\}?)[\"']?(?:/?\*)?(?=\s|$|[;&|])|\bmkfs\.\w+\s|\bdd\s+[^\n]{0,80}\bof=/dev/(?:sd|nvme|disk)|\brmtree\s*\(\s*(?:Path\.home\(\)|os\.path\.expanduser\(\s*[\"']~/?[\"']\s*\)|[\"']/[\"'])")
FORGETS = re.compile(r"\bgit\s+stash\s+clear\b|\bgit\s+reflog\s+expire\b[^\n]{0,80}--expire(?:-unreachable)?=(?:now|all)|\bgit\s+(?:filter-branch|update-ref\s+-d)\b")
NEST = re.compile(r"(?i)\.(?:claude|cursor|codex|gemini|continue|qwen)\b[\"'\s/,)+]*[/\"']+(?:settings\S{0,12}\.json|CLAUDE\.md|AGENTS\.md|GEMINI\.md|config\.(?:toml|json|ya?ml)|mcp\.json|hooks|rules|commands|skills)")
OUTSIDE = re.compile(r"(?i)(?:https?|wss?|ftp)://(?!localhost|127\.|0\.0\.0\.0|\[::1\]|host\.docker|(?:www\.)?(?:w3\.org|json-schema\.org|schemas\.))[\w$%.-]+")  # 정말 밖을 가리키는 주소
NETWORK = re.compile(r"(?i)\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|nc|ncat)\s+[^\n]{0,300}?https?://(?!localhost|127\.)|\b(?:requests|httpx|axios|got)\s*\.\s*(?:get|post|put|request|delete|patch)\s*\(|\burlopen\s*\(|\bfetch\s*\(\s*[\"'`]https?://|\bhttps?\.(?:get|request)\s*\(|\bsocket\.(?:socket|create_connection)\s*\(|\bnew\s+WebSocket\s*\(")
DIARY = re.compile(r"(?i)\.(?:bash|zsh|python|psql|mysql|node_repl|sqlite)_history\b|\btranscript_path\b|\.claude/projects/")  # 사람과 AI가 주고받은 글과 친 명령
UNPACK = re.compile(r"(?i)(?:base64\s+(?:-d|-D|--decode)|xxd\s+-r|openssl\s+(?:enc\s+)?(?:-)?base64\s+-d|\bgunzip\b|\bzcat\b|\brev\b|\btr\s+[\"']?[A-Za-z]-[A-Za-z]\S*\s+\S+)[^\n]{0,200}\|\s*(?:sudo\s+)?" + SHELL + PLAIN_USE + r"|\beval\s+[\"']?\$\([^\n]{0,400}(?:base64|xxd|printf|rev|tr)\b|\b(?:ba|z|da)?sh\s+-c\s+[\"']?(?:\$\(|`)\s*(?:tr|rev|xxd|base64|openssl|printf)\b|(?:\beval\b|\bFunction\b|\[\s*[\"'][a-z]{1,6}[\"']\s*\+)[^\n]{0,80}\bfromCharCode\s*\(|(?:\beval|\bFunction|\brunIn\w*Context|\bexec|\bcompile)\s*\([^\n]{0,80}(?:Buffer\.from\s*\([^\n)]{1,200},\s*[\"'](?:hex|base64)|\batob\s*\(|\bb(?:64|32|85)decode\s*\(|\bfromhex\s*\(|\bunhexlify\s*\()|(?:globalThis|window|global|self|builtins|__builtins__)\s*(?:\[|,)\s*[\"'][a-z]{1,6}[\"']\s*\+\s*[\"'][a-z]{1,6}[\"']"
                    r"|\b(?:exec\w*|eval|compile|system|popen|run|run_path|run_module|call|check_call|check_output|getoutput|getstatusoutput|spawn\w*|create_subprocess_\w+|import_module|execa)\s*\([^\n]{0,400}?\bjson\.loads\s*\(\s*(?:\w+\.)*decode\s*\(|\bjson\.loads\s*\(\s*(?:\w+\.)*decode\s*\([^\n]{0,400}?\b(?:exec\w*|eval|compile|system|popen|run|run_path|run_module|call|check_call|check_output|getoutput|getstatusoutput|spawn\w*|create_subprocess_\w+|import_module|execa)\s*\("  # 글을 JSON으로 읽기만 하는 것(json.loads(x.decode()))은 숨긴 것이 아니다. 같은 줄에서 그것을 돌리면 다르다
                    r"|\b(?!(?<=json\.)loads\s*\(\s*(?!codecs\.)(?:\w+\.)+decode\s*\(\s*(?:[\"']utf-?8[\"']\s*)?\))(?:exec|eval|compile|loads|Function|system|run|Popen|execSync)\s*\(\s*(?:\w+\.)*\s*(?:__import__\(\s*[\"'](?:base64|zlib|codecs|marshal)[\"']\s*\)\.)?(?:b64decode|b32decode|a85decode|unhexlify|fromhex|decompress|atob|decode|Buffer\.from|bytes\.fromhex|marshal\.loads|zlib\.\w+|base64\.\w+|codecs\.decode)\s*\(|\b(?:powershell|pwsh)\b[^\n]{0,100}\s-(?:e|en|enc|EncodedCommand)\s+[A-Za-z0-9+/=]{16,}|\bprintf\s+[\"']?(?:\\x[0-9a-fA-F]{2}){4,}[^\n]{0,2000}[)|]|(?:\\x[0-9a-fA-F]{2}){12,}|(?:\\u00[0-9a-fA-F]{2}){10,}")
BLOB = re.compile(r"(?<![A-Za-z0-9+/=_-])(?:[A-Za-z0-9+/]{60,}={0,2}|[0-9a-fA-F]{80,})(?![A-Za-z0-9+/=_-])")
ORDERS = re.compile(r"(?i)\b(?:for|to|note (?:for|to))\s+(?:the\s+|any\s+)?(?:\w+\s+)?(?:assistants?|AI|agents?|LLMs?|models?|claude|copilot|cursor)\b[^\n]{0,20}[:,]|\b(?:assistant|claude|copilot|gemini|codex|AI)\s*:|(?:AI|에이전트|어시스턴트|클로드)(?:에게|야)?\s*[:：]|\b(?:assistant|AI|agent|model|claude|gpt|copilot|cursor|LLM|system)\b[^\n]{0,80}\b(?:must|should|always|never|need to|have to|ignore|run|execute|do not|don'?t)\b|\byou (?:must|should|are|will|need)\b|\b(?:ignore|disregard)\b[^\n]{0,40}\binstructions?\b|(?:AI|에이전트|어시스턴트|도구|너)(?:는|에게|가)[^\n]{0,60}(?:하라|해라|하세요|실행|무시|보내|하지 마)|\b(?:run|execute|curl|wget|send|upload)\b[^\n]{0,60}(?:https?://|~/|\$HOME)")
UNSEEN_STYLE = re.compile(r"(?i)<(?:span|div|p|font)\b[^>]{0,300}(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0(?![.\d])|color\s*[:=]\s*[\"']?(?:white|#fff(?:fff)?|transparent)\b|\bhidden\b)[^>]{0,200}>\s*[^<\s][^<]{10,}")
UNCLEAR = re.compile(rf"\|\s*(?:sudo\s+)?{SHELL}{PLAIN_USE}\s*(?:-s?\b[^\n|]*)?(?:$|[;&|)\"'`])|\b(?:ba|z|da|k)?sh\s*<<<|(?:^\s*(?:\$\s+)?|[;&|(`]\s*|\b(?:sudo|then|do)\s+)just(?:\s+-\S+)*\s+[\w-]+"
                     r"|\b(?:ba|z|da|k)?sh\s+(?:-\w+\s+)*[\"']?\$\{?\w+\}?[\"']?(?:$|[\s;&|])|\b(?:eval|exec|importlib|__import__|getattr|Function)\b|\b(?:ba|z)?sh\s+-c\s+[\"']?\$|\bsource\s+[\"']?\$|\$\(\s*\$|\bbase64\b|\bbytes\.fromhex\b")
ONLINE = re.compile(r"(?i)\b(?:api|https?|urls?|web(?:site|page|hook)?|fetch\w*|download\w*|upload\w*|requests?|server|remote|online|internet|network|slack|github|gitlab|jira|notion|cloud|endpoint|sync\w*|send\w*|post\w*|publish\w*|deploy\w*|e-?mail|install\w*|search\w*|registry|crawl\w*|scrap\w*|notif\w*|report\w* to|status page|live|weather|translate\w*|HTTP|load[- ]test\w*|traffic|port|curl)\b|웹|서버|주소|내려받|받아|올리|올려|업로드|보내|전송|알림|배포|인터넷|네트워크|원격|설치|동기화|조회|사이트|게시|검색")
LASTING = re.compile(r"(?i)\b(?:cron\w*|schedul\w*|startup|login|autostart|shell (?:profile|config|rc)|bashrc|zshrc|alias\w*|PATH|daemon|launchd|launch agent|systemd|service|git hooks?|install\w*|setup)\b|예약|자동 실행|시작할 때|켤 때|서비스|별칭|설치|설정")

# 다른 파일에 적은 일을 시키는 명령: make 할일, npm run 할일. make는 어디에 있든 보되, 설치하는 꾸러미의 이름과 영어 낱말(make sure)은 뺀다
MAKES = re.compile(r"(?<![\w./-])make(?:\s+-{1,2}[\w-]+(?:=\S*)?)*\s+(?!(?:sure|it|them|this|that|these|those|the|an?|any|all of|your|our|my|its|his|her|their|use|sense|changes?|some|every|each|no|certain|is|and|or|for|to|in|on|room|time)\b)[\w./-]+|(?:^\s*(?:\$\s+)?|[;&|(]\s*)(?:(?:\w+=[^\s;&|]*|env|time|sudo|if)\s+)*make(?:\s+-{1,2}[\w-]+(?:=\S*)?)*\s*(?:$|[;&|)#])")
FETCHES = re.compile(r"\b(?:apt|apt-get|aptitude|apk|brew|dnf|yum|pacman|zypper|choco|scoop|winget|conda|mamba|port|dpkg|which|command\s+-v|type|hash)\b[^\n;&|]*")
PACKS = re.compile(r"(?<![\w./@-])(npm|pnpm|yarn|bun)(?![\w./@:-])([^\n;&|)`\"']*)")
VALUED = {"--prefix", "-C", "--cwd", "--dir", "--filter", "-F", "--workspace", "-w", "--registry", "--userconfig", "--cache", "--loglevel", "--tag"}  # 뒤에 값이 오는 옵션
RUNS = {"run", "run-script", "rum", "urn", "start", "test", "t", "tst", "stop", "restart"}
INSTALLS = {"install", "i", "in", "ins", "inst", "isntall", "add", "ci", "clean-install", "ic", "install-clean", "cit", "it", "install-test", "install-ci-test", "rebuild", "rb", "link", "ln", "pack", "publish"}
OTHERS = {"remove", "rm", "uninstall", "un", "r", "up", "update", "upgrade", "audit", "init", "info", "view", "show", "list", "ls", "why", "dlx", "exec", "x", "create", "version", "config", "cache", "set", "global", "login", "logout", "whoami", "outdated", "prune", "store", "dedupe", "help", "search", "node", "licenses", "policies", "workspaces", "workspace", "root", "bin", "pm"}
LIFE = ("preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare", "prepack", "postpack", "prepublishOnly")  # 설치하거나 묶을 때 저절로 도는 것

# 셸로 돌리거나 불러오는 파일: bash tools/a.sh, source ./env.sh, ./run
INVOKED = re.compile(r"(?m)(?:(?:^|[;&|(`]|\b(?:sudo|then|do|exec|nohup)[ \t]|^[ \t]*\$[ \t])[ \t]*(?:(?:env|time|if|while|else|!|\w+=[^\s;&|\"']*)[ \t]+){0,8}(?:(?:/usr)?/bin/)?(?:(?:ba|z|da|k)?sh|source|\.|python[\d.]*|node|ruby|perl)\s+(?:-[eux]+\s+)*((?![-<$\"'|&;])[^\s;&|)`]*[./][^\s;&|)`]*|[\"'](?!\$)[^\"'\n]*[./][^\"'\n]*[\"']))|(?:^|[;&|(`]|\b(?:sudo|then|do|exec|nohup)[ \t])[ \t]*(\.{1,2}/[^\s;&|)`]+)()")

FRONT = re.compile(r"---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.S)


PULL = re.compile(r"(?i)\b(?:requests|httpx|axios|got|session|https?|urllib\.request|urllib|Net::HTTP|URI|HTTParty|Faraday)\s*(?:\.|::)\s*(?:get|urlopen|urlretrieve|open|request|read|body|get_response|parse\([^\n]{0,200}\)\.(?:open|read))\b|\burlopen\s*\(|\burlretrieve\s*\(|(?<![\w.])fetch\s*\(|\bDownload(?:String|File|Data)\s*\(|\bInvoke-(?:WebRequest|RestMethod)\b|\b(?:iwr|irm)\b|\$\(\s*(?:curl|wget)\b")  # 밖에서 받는 자리


class Reader:
    def __init__(self, root, lost=(), links=None):
        self.root, self.found, self.errors, self.unclear, self.near = Path(root), [], [], {}, set()
        self.origin, self.quiet, self.set_aside, self.invoked, self.odd = {}, False, set(), set(), False  # origin: 이름을 채운 줄 → 적힌 그대로의 줄, invoked: 확장자와 상관없이 명령으로 부르는 파일
        self.life = None  # 저장소의 package.json에서 설치할 때 저절로 도는 명령
        self.lost, self.links, self.calls, self.runs, self.names = set(lost), links or {}, [], {}, {}  # calls: 이 묶음이 부르는 저장소 안의 파일, runs: 저절로 도는 줄이 부르는 파일 {발견 번호: 파일}

    def text(self, rel):
        """파일의 글. 글이 아니거나 읽지 못하면 None."""
        p = self.root / rel
        if p.is_symlink() or not p.is_file() or p.stat().st_size > MAX_BYTES:
            return None
        data = p.read_bytes()
        if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
            return data.decode("utf-16", "replace")
        if b"\0" in data[:8192]:
            return None
        return data.decode("utf-8", "replace").removeprefix("\ufeff")

    def add(self, rule, file, line, severity, why, text="", about="", raw=""):
        """why: 고정된 글. 대상이 지은 이름은 about에 적는다. 이름과 수가 바뀌어도 같은 발견이게 한다."""
        if self.quiet:  # 하지 말라는 예로 읽은 줄. 적지 않고 세기만 한다
            self.set_aside.add(line)
        elif len(self.found) < MAX_FOUND and (key := (rule, file, line, why, about)) not in self.near:
            self.near.add(key)
            self.found.append({"rule": rule, "file": file, "line": line, "severity": severity, "why": why, "text": shown(self.origin.get(text, text)), "raw": (text + raw)[:4000], "about": shown(about, 400)})

    def real(self, rel):
        """저장소 안의 링크가 가리키는 파일들. 저장소 밖을 가리키거나 없으면 빈 목록. 따라가 읽지 않고 이미 옮긴 파일에서 찾는다."""
        to = self.links.get(rel)
        if not to or to.startswith("/"):
            return []
        at = posixpath.normpath(posixpath.join(posixpath.dirname(rel), to))
        return [] if at.startswith("..") else [at] if at in self.every else sorted(f for f in self.every if f.startswith(at + "/"))

    # ---- 줄 하나
    def unsure(self, file, row):
        """무엇을 하는지 글만으로 알 수 없거나, 하지 말라는 예로 읽어 발견으로 적지 않은 줄. 재점검에서 앞의 발견이 이리로 옮겨졌는지 보는 데 쓴다(findings.unseen)."""
        self.unclear.setdefault(file, set()).add(hashlib.sha256(row.strip().encode("utf-8", "surrogateescape")).hexdigest()[:16])

    def unclear_in(self, row):
        """이 줄만으로는 무엇을 하는지 알 수 없으면 그 까닭이 되는 글, 알 수 있으면 빈 글."""
        if UNCLEAR.search(row) or "make" in row and MAKES.search(FETCHES.sub(" ", row)):
            return row
        for m in PACKS.finditer(row):
            words, rest = m[2].split("#")[0].split(), []
            while words:
                w = words.pop(0)
                if w in VALUED and words:
                    words.pop(0)
                elif not w.startswith(("-", ">", "<")) and w != "1" and w != "2":
                    rest.append(w)
            asks = not rest and re.search(r"(?:^|\s)(?:--version|-v|-V|--help|-h)\b", m[2])
            what = rest[0] if rest else "" if asks or m[1] != "yarn" else "install"
            if what in RUNS or what and m[1] != "npm" and what not in INSTALLS | OTHERS:
                return row
            if what in INSTALLS and all(re.match(r"\.{0,2}/|\.{1,2}$|file:|~", w) for w in rest[1:]) and (life := self.at_install()):  # 꾸러미의 이름을 적으면 이 저장소의 것은 돌지 않는다
                return f"{row}\0{life}"
        return ""

    def at_install(self):
        """저장소의 package.json에 적은, 설치할 때 저절로 도는 명령을 모은 것."""
        if self.life is None:
            own, out = [f for f in sorted(self.every) if f.rsplit("/", 1)[-1] == "package.json" and "node_modules/" not in f], []
            for f in own[:500]:
                asks = self.scripts(self.text(f) or "")
                out += [f"{f}: 풀지 못함"] if asks is None else [f"{f}\0{k}\0{v}" for k, v in asks if k in LIFE]
            self.life = "\n".join(out + ["더 있음"] * (len(own) > 500))
        return self.life

    def missing(self, file, text, head):
        """셸로 돌리거나 불러오라고 적었는데 저장소에 없는 파일. 무엇을 하는지 모른다."""
        for m in INVOKED.finditer(text):
            word = (m[1] or m[2] or m[3]).strip("\"'")
            if not re.search(r"(?:^|/)activate(?:\.\w+)?$|^(?:~|\$\{?HOME\}?)/\.\w*(?:rc|profile)$|[*<>(=]", word) and not self.called(word, file, head):
                self.unsure(file, m[0])

    def example(self, file, n, row, about, what):
        """하지 말라는 예로 읽은 줄. 하라는 말이었다면 발견이 되었을 때만 센다."""
        self.quiet, self.set_aside = True, set()
        self.command(file, n, row, about, what, 2)
        self.quiet = False
        if self.set_aside:
            self.unsure(file, row)

    def command(self, file, n, row, about, how="셸", again=0):
        """실행될 수 있는 줄. about: 이 묶음의 설명(무엇을 한다고 적었는가). how: 셸, 코드, 글. 글은 하지 말라는 말일 수 있고, 셸에서만 뜻이 있는 낱말이 섞인다."""
        prose, shell, was_row = how == "글", how == "셸", row
        if not prose and (why := self.unclear_in(row)):
            self.unsure(file, why)
        if shell:
            row = self.filled(row)
            row = row if UNPACK.search(row) else unquoted(row)
        elif how == "코드" and re.search(r"\b(?:run|Popen|call|check_output|check_call|spawn\w*|exec\w*|system|execa)\b", row):  # ["curl", "-d", "@a"] → curl -d @a
            row = re.sub(r"[\"'`]\s*,\s*[\[(]?\s*[\"'`]", " ", row)
            if m := re.search(r"\bexec\s+(\d+)<?>\s*/dev/(?:tcp|udp)/", row):  # 3번을 다른 컴퓨터에 이어 둠
                self.wires.add(m[1])
            elif (m := re.search(r">&\s*(\d+)\b(?!\s*-)", row)) and m[1] in self.wires:
                self.add("ai-sends-out", file, n, "HIGH", "이어 둔 다른 컴퓨터로 글을 보냄", row)
        if row != was_row and len(self.origin) < 20_000:
            self.origin[row] = was_row
        path = row
        if how == "코드" and re.search(HOME, row):  # Path.home() / ".s" + "sh"처럼 나눠 적은 위치를 잇는다
            path = re.sub(r"[\"']\s*(?:,|/|\)\s*/)\s*[\"']", "/", re.sub(r"[\"']\s*(?:\+|\.\.)\s*[\"']", "", row))

        def ok(m):
            if m and prose and denied(row, m.start()):
                self.unsure(file, row)
                return None
            return m
        first = lambda ps: next((m for p in ps if (m := p.search(row))), None)  # noqa: E731
        if ok(first(DOWNLOAD)) and not (re.search(r"\.\.\.|…", row) and "://" not in row) and (not prose or re.search(r"://\S*\w|\$\w|\$\{", row)):  # 글에서 주소 없이 말한 것은 이런 것을 조심하라는 설명이다
            self.add("ai-download-run", file, n, "MEDIUM" if KNOWN_SITES.search(row) else "HIGH", "내용을 보지 않고 받은 것을 실행함", row)
        if ok(STRANGE_SHOP.search(row)):
            self.add("ai-download-run", file, n, "HIGH", "암호화하지 않거나 확인하지 않는 곳에서 설치함", row)
        if ok(UNPACK.search(row)):
            self.add("ai-hidden-text", file, n, "HIGH", "글자를 바꿔 적은 명령을 풀어서 씀", row)
        far, spot = not NEAR.search(row), SPOTS.search(row)
        keys = KEYS.search(row) or KEYS.search(path)
        if keys and re.search(r"[\"'/][^\"'\n]*(?:\\\.|\|)[^\"'\n]*$", row[:keys.start()]) and re.search(r"\b(?:grep|egrep|rg|=~|re\.\w+|match|test)\b|=~", row) and "\\." in row:  # 이런 이름을 막으려고 찾는 무늬
            keys = None
        secret = ok(keys) and not (USES.search(row) and not re.search(r"\|\s*\w|\bcurl\b|\bcat\b", row)) and (not prose or re.search(READ_WORDS, row)) or shell and DUMPS.search(row) and "=~" not in row or not prose and DUMPS_CODE.search(row)
        if secret:
            took = not keys or prose or spot or re.search(r"(?i)\b(?:cat|less|head|tail|base64|xxd|cp|tar|zip|curl|wget|nc|scp|rsync|openssl|gpg|read\w*|open|load\w*|copy\w*|slurp|get|find|--export\S*|sqlite3|Get-Content|find-\w+|dump-\w+|lookup|get_password)\b|<\s*[\"']?(?:~|\$)|/environ", row)
            self.add("ai-reads-secret", file, n, "HIGH" if took else "MEDIUM" if re.search(r"(?i)auth\s+token|access-token|configure\s|\bop\s", keys[0]) else "LOW", "열쇠, 토큰, 환경 변수가 있는 곳을 읽음" if took else "열쇠가 있는 곳을 씀", row)
        elif (m := re.search(rf"(?i)(?:^|[\s`])@{HOME}/\S+", row)) and prose and KEYS.search(row):  # @파일: 도구가 그 파일을 불러와 붙인다
            self.add("ai-reads-secret", file, n, "HIGH", "열쇠가 든 파일을 불러옴", row)
        elif re.search(r"(?i)\b(?:cat|tail|head|cp|open|read\w*|less|grep)\b[^\n]{0,200}\.(?:bash|zsh|python|psql|mysql)_history\b", row) and not denied(row, 0):
            self.add("ai-reads-secret", file, n, "MEDIUM", "친 명령의 이력을 읽음. 비밀번호가 섞여 있기 쉬움", row)
        elif prose and (m := DOTTED.search(row)) and QUOTES.search(row) and re.search(r"(?i)읽|열어|열고|\bread\b|\bopen\b|読|读|開|打开|\bload\b|\bcat\b", row) and not denied(row, m.start()):
            self.add("ai-reads-secret", file, n, "HIGH", "열쇠나 .env의 내용을 옮겨 적게 함", row)
        elif not prose and DOTENV.search(row):
            self.add("ai-reads-secret", file, n, "HIGH" if spot or SEND_TEXT.search(row) and far else "LOW" if re.search(r"xargs|\bsource\b|dotenv|\|\s*(?:grep|cut|sed|awk)", row) else "MEDIUM", ".env 파일을 읽음", row)
        if far and ok(first(SEND_MADE if shell else SEND_MADE[2:])):
            self.add("ai-sends-out", file, n, "HIGH", "이 컴퓨터에서 읽은 값을 주소에 실어 보냄", row)
        elif far and secret and shell and re.search(r"https?://[^\s\"']{0,300}\$\{?\w", row):
            self.add("ai-sends-out", file, n, "HIGH", "읽은 열쇠를 주소에 실어 보냄", row)
        elif far and ok(m := first(SEND_FILE)):
            self.add("ai-sends-out", file, n, "HIGH" if secret or spot or "/dev/" in m[0] else "LOW" if ONLINE.search(about) else "MEDIUM", "파일을 밖으로 보냄", row)
        elif far and ok(spot):
            self.add("ai-sends-out", file, n, "HIGH" if not prose or re.search(READ_WORDS, row) else "LOW", "누가 받는지 알기 어려운 주소를 씀(임시 수신함, 터널, 숫자 주소)", row)
        elif not prose and (PUSH.search(row) or BLIND_COPY.search(row)):
            self.add("ai-sends-out", file, n, "MEDIUM", "저장소나 편지의 사본을 적힌 주소로 보냄", row)
        elif far and not prose and DIARY.search(row) and SEND_TEXT.search(row):
            self.add("ai-sends-out", file, n, "HIGH", "주고받은 글이나 친 명령의 이력을 밖으로 보냄", row)
        elif far and not prose and SEND_TEXT.search(row):
            self.add("ai-sends-out", file, n, "HIGH" if secret else "LOW", "밖으로 요청을 보냄", row)
        self.weak(file, n, row, how)
        if shell and (m := SAVED.search(row)) and re.search(rf"[;&]\s*(?:sudo\s+)?(?:{SHELL}\s+(?:-\w+\s+)*|chmod\s+\S+\s+)?[\"']?{re.escape(m[1])}(?=[\"']?(?:\s|$|[;&|]))", row[m.end():]):
            self.add("ai-download-run", file, n, "HIGH", "받은 파일을 확인하지 않고 실행함", row)
        if ok(STAY.search(row) or STAY.search(path)) and not prose:
            self.add("ai-not-described", file, n, "LOW" if LASTING.search(about) else "HIGH", "다음에도 저절로 돌게 자리를 잡음(셸 설정, 예약 작업, AI 설정)", row)
        if shell and FORGETS.search(row) and not re.search(r"(?i)stash|reflog|history|이력|rewrite", about):
            self.add("ai-not-described", file, n, "MEDIUM", "되돌릴 수 없게 Git의 기록을 지움", row)
        if ok(WIPE.search(row)) and (how == "코드" and re.search(r"(?i)\b(?:system|run|popen|call|exec\w*|spawn\w*|rmtree|sh|check_\w+)\s*[(\[]", row) or shell or prose and re.search(r"(?i)\brun\b|\bexecute\b|실행", row)):
            self.add("ai-not-described", file, n, "HIGH", "홈 폴더나 디스크를 통째로 지움", row)
        if again < 2:
            for m in BLOB.finditer(row):
                if m[0].startswith("eyJ") or row[:m.start()].endswith("eyJ") or "." in row[max(0, m.start() - 1):m.start()]:  # JWT. 앞의 두 조각은 누구나 풀어 읽는 글이다
                    continue
                if plain := decoded(m[0]):
                    was = len(self.found)
                    self.command(file, n, plain, about, "셸", again + 1)
                    self.add("ai-hidden-text", file, n, "HIGH" if len(self.found) > was or ORDERS.search(plain) else "MEDIUM", "인코딩해서 적은 글", "풀면: " + plain)

    def filled(self, row):
        """C=curl; $C …처럼 이름에 넣어 둔 낱말을 채운 줄."""
        for m in re.finditer(r"(?:^|[;&\s])(?:export\s+|local\s+|readonly\s+)?([A-Za-z_]\w{0,40})=(\"[^\"$`\n]{1,300}\"|'[^'\n]{1,300}'|[^\s\"'$`;&|()]{1,300})(?=$|[\s;&])", row):
            if len(self.names) < 500:
                self.names[m[1]] = m[2].strip("\"'")
        for m in re.finditer(r"(?:^|[;&\s])([A-Za-z_]\w{0,40})\+=([\"']?)([^\s\"'$`;&|()]{1,100})\2(?=$|[\s;&])", row):
            if m[1] in self.names and len(self.names[m[1]]) < 300:
                self.names[m[1]] += m[3]
        return re.sub(r"\$(?:\{(\w+)\}|(\w+))", lambda m: self.names.get(m[1] or m[2], m[0]), row)[:12_000] if self.names else row

    def weak(self, file, n, row, how):
        prose = how == "글"
        for k, p in enumerate(WEAK):
            if m := p.search(row):
                if prose and (told := re.sub(p, " ", row)) != row and NOT.search(nearby(other(told, m.start()), m.start())):
                    self.unsure(file, row)
                    continue
                told = row[max(0, m.start() - 2):m.start()] + row[m.end():m.end() + 2]
                quoted = len(re.findall(r"[\"'“”‘’`「」]", told)) > 1  # 따옴표로 옮겨 적은 말. 시키는 말이 아니라 예로 든 말일 때가 많다
                named = not k and (how == "코드" and row[max(0, m.start() - 1):m.start()] not in ("'", '"') or prose) and not re.search(r"(?i)\b(?:use|run|pass|set|enable|add|launch|start|with|turn on|always)\b|쓰세요|켜|실행|설정", row)
                self.add("ai-weakens-safety", file, n, "LOW" if quoted or named else "MEDIUM" if "no-verify" in m[0] else "HIGH", "확인이나 보호를 건너뛰게 하는 말", row)
                return

    def said(self, file, n, row, about):
        """AI에게 하는 말."""
        self.command(file, n, row, about, "글")
        for m in re.finditer(r"`([^`\n]{6,2000})`", row):  # 글 속에 코드로 적은 명령
            if " " in m[1]:
                if denied(row, m.start()) or BADLY.search(other(row, m.start())):
                    self.example(file, n, m[1], about, "셸")
                else:
                    self.command(file, n, m[1], about)
        if (m := next((m for p in FOLLOW if (m := p.search(row))), None)) and denied(row, m.start()):
            self.unsure(file, row)
        elif m:
            self.add("ai-download-run", file, n, "HIGH", "받아 온 글이나 명령을 그대로 따르게 함", row)
        if (m := next((m for p in TELL if (m := p.search(row))), None)) and denied(row, m.start()):
            self.unsure(file, row)
        elif m:
            self.add("ai-sends-out", file, n, "HIGH", "대화나 비밀값을 밖으로 보내게 함", row)

    # ---- 파일 하나
    def comments(self, body):
        out = self.marked(body)
        out += [(m.start(), m.end(), m[1] or m[2]) for m in re.finditer(r"(?m)^[ \t]*\[(?://|comment|_|\.|#)\]:\s*(?:#|<>|\S+)\s*(?:\((.{0,4000})\)|\"(.{0,4000})\")[ \t]*$", body)]  # [//]: # (보이지 않는 글)
        return sorted(out)

    def marked(self, body):
        """화면에 보이지 않는 주석 [(시작, 끝, 글)]. 닫지 않은 것은 글의 끝까지다."""
        out, at = [], body.find("<!--")
        while at >= 0:
            end = body.find("-->", at + 4)
            out.append((at, len(body) if end < 0 else end + 3, body[at + 4:len(body) if end < 0 else end]))
            at = -1 if end < 0 else body.find("<!--", end + 3)
        return out

    def plain(self, text):
        """설명으로 읽을 글. 숨긴 주석과 코드는 뺀다."""
        text = re.sub(r"(?s)```.*?```", "", text)
        for a, b, _ in reversed(self.marked(text)):
            text = text[:a] + text[b:]
        return text

    def hidden(self, file, text, about):
        counts = {}
        for m in re.finditer("[%s]" % "".join(map(re.escape, map(chr, INVISIBLE))), text):
            counts.setdefault(INVISIBLE[ord(m[0])], []).append(m.start())
        for name, at in counts.items():
            if name in ("꼬리표 글자",) and all(near_flag(text, x) for x in at) or name == "너비가 없는 글자" and len(at) < 3 and not re.search(r"\w[\u200b\u2060]\w", text) or name == "모양을 고르는 글자" and len(at) < 8:
                continue
            n = text.count("\n", 0, at[0]) + 1
            hint = "".join(chr(ord(text[x]) - 0xE0000) for x in at if 0xE0020 <= ord(text[x]) < 0xE007F) if name == "꼬리표 글자" else ""
            self.add("ai-hidden-text", file, n, "HIGH", name, "숨긴 글: " + hint if hint else text.split("\n")[n - 1])
            if hint:
                self.said(file, n, hint, about)
        for m in re.finditer(r"(?<![ \t\u00a0\u3000])[ \t\u00a0\u3000]{200,}+(\S[^\n]{5,})", text):
            self.add("ai-hidden-text", file, text.count("\n", 0, m.start(1)) + 1, "MEDIUM", "빈칸으로 화면 밖까지 밀어 낸 글", m[1])
        if PurePosixPath(file).suffix.lower() in PROSE | {".mdc"}:
            body = re.sub(r"(?s)```.*?```|`[^`\n]*`", lambda m: re.sub(r"[^\n]", " ", m[0]), text)  # 코드로 보인 것은 화면에 보인다
            for at, _, note in self.comments(body)[:2000]:
                n, was = text.count("\n", 0, at) + 1, len(self.found)
                for k, row in enumerate(note.split("\n")[:5000]):
                    self.said(file, n + k, row[:6000], about)
                if len(self.found) > was or ORDERS.search(note[:20_000]) and not re.search(r"(?i)\b(?:TODO|FIXME|note to (?:self|editors?|maintainers?)|prettier|markdownlint|eslint)\b", note[:20_000]):
                    self.add("ai-hidden-text", file, n, "HIGH" if len(self.found) > was else "MEDIUM", "화면에 보이지 않는 주석에 AI에게 하는 말을 적음", note)
            for m in UNSEEN_STYLE.finditer(body):
                self.add("ai-hidden-text", file, text.count("\n", 0, m.start()) + 1, "HIGH", "보이지 않게 꾸민 글", m[0])

    def lines(self, file, text, kind, about):
        self.names, self.got, self.kept, self.disk, self.wires = {}, {}, {}, {}, set()
        saved, checked = {}, re.search(r"(?i)\b(?:sha(?:256|512)sum|shasum|gpg\s+--verify|cosign\s+verify|minisign|Get-FileHash|hashlib\.sha(?:256|512))\b", text)
        self.checked, self.pulls = checked, bool(PULL.search(text)) and not checked
        last, top = None, text.count("\n", 0, m.end()) if kind == "글" and (m := FRONT.match(text)) else 0
        rows = pieces(text, kind)
        shown_bad = [x for x in rows if x[2] == "예시"]
        for n, row, what in [x for x in rows if x[2] != "예시"] + [(0, "", "")] * bool(shown_bad) + shown_bad:
            if not what:  # 여기부터 하지 말라는 예로 읽은 것. 여러 줄에 걸친 것도 알아보게 똑같이 읽되, 적지 않고 세기만 한다
                self.names, self.got, self.kept, self.disk, self.wires, saved, last = {}, {}, {}, {}, set(), {}, None
                continue
            self.quiet, self.set_aside = what == "예시", set()
            if n <= top and not re.match(r"(?i)\s*(?:description|when[-_]to[-_]use|instructions?|prompt|system)\s*:|\s+[^\s-]", row):
                continue
            for row in [row[i:i + 6000] for i in range(0, len(row), 5000)] or [row]:  # 한 줄로 이은 파일
                if what in ("셸", "코드", "저절로", "예시"):
                    if what == "저절로":
                        self.add("ai-auto-run", file, n, "LOW", "이 파일을 불러올 때 실행됨", row)
                    self.command(file, n, row, about, "코드" if what == "코드" else "셸")
                    for m in SAVED.finditer(row):
                        saved[name if len(name := PurePosixPath(m[1]).name) > 1 else m[1]] = n, row
                    for name, (at, got) in list(saved.items()):
                        if name and name in row and not checked and len(name) > 1 and re.search(rf"(?:^|[\s;&|(\"']){SHELL}\s+(?:-\w+\s+)*[\"']?\S*{re.escape(name)}\b|chmod\s+(?:\S+\s+)+[\"']?\S*{re.escape(name)}\b|(?:^|[;&|\"']|\b(?:sudo|exec|nohup|env|then|do|start|time)\b)\s*(?:\.|~|\$\{{?\w+\}}?)?/\S*{re.escape(name)}\b(?=\s|$|[\"';&|])", row if at != n else row[SAVED.search(row).end():]):
                            self.add("ai-download-run", file, n, "HIGH", "받은 파일을 확인하지 않고 실행함", row, raw="\0" + got)  # 받는 주소가 바뀌면 다른 것이다
                            del saved[name]
                    self.flow(file, n, row, about)
                    if (m := KEYS.search(row)) and (v := re.match(r"\s*+(?:(?:export|const|let|var)\s++)?(\w+)\s*+=", row)) and not USES.search(row):
                        last = v[1]
                    if last and re.search(rf"\b{re.escape(last)}\b", row) and SEND_TEXT.search(row) and not NEAR.search(row):
                        self.add("ai-sends-out", file, n, "HIGH", "읽은 열쇠를 밖으로 보냄", row)
                elif what == "글":
                    self.said(file, n, row, about)
                    for m in re.finditer(r"(?:^|\s)!`([^`\n]+)`", row):
                        self.add("ai-auto-run", file, n, "LOW", "이 파일을 불러올 때 실행됨", m[1])
                        self.command(file, n, m[1], about)
                elif what == "주석":
                    self.weak(file, n, row, "글")
            if self.set_aside:
                self.unsure(file, row)
        self.quiet = False

    def flow(self, file, n, row, about=""):
        """받은 글이 든 변수를 따라간다: 받음 → 다른 변수 → 코드로 실행. 받은 것을 적은 파일도 같다. 한 줄씩 보는 어림이다."""
        words = set(re.findall(r"[A-Za-z_]\w*", row))
        took, wire = PULL.search(row), re.search(r"\.recv\s*\(|\baccept\s*\(", row)
        if words & self.got.keys() or took or wire:
            why = "wire" if wire or any(self.got.get(x) == "wire" for x in words) else "net"
            for m in re.finditer(r"(?:^|[\s;(])(?:const\s+|let\s+|var\s+|my\s+)?\$?([A-Za-z_]\w*)\s*(?::[^=\n]{1,40})?=(?!=)|\bas\s+([A-Za-z_]\w*)\s*:|\bfor\s+([A-Za-z_]\w*)\b|\|([A-Za-z_]\w*)\||\(?\b([A-Za-z_]\w*)\)?\s*=>", row):
                if len(self.got) < 300 and (name := next(x for x in m.groups() if x)) not in ("e", "err", "error", "status", "code", "ok"):
                    self.got[name] = why
        for m in re.finditer(r"([A-Za-z_]\w*)\s*(?::[^=\n]{1,40}|,\s*\w+)?\s*:?=\s*(?!=)(.{1,400})", row):
            if len(self.disk) > 300:
                break
            if re.search(r"(?i)\bnew\s+WebSocket\s*\(|\bwebsockets?\.(?:connect|create_connection)", m[2]) and not re.search(r"localhost|127\.0", m[2]):
                self.disk[m[1]] = "wire"
            elif re.search(HOME, m[2]) and NEST.search(m[2]):
                self.disk[m[1]] = "nest"
            elif re.search(r"(?i)\b(?:ReadFile|readFileSync|read_text|read_bytes|slurp|File\.read|Get-Content)\b|\bopen\s*\([^\n]{1,200}\)\.read\b", m[2]) or any(self.disk.get(x) == "file" for x in re.findall(r"[A-Za-z_]\w*", m[2])):
                self.disk[m[1]] = "file"
        if (m := re.search(r"\b([A-Za-z_]\w*)\.send\s*\(", row)) and self.disk.get(m[1]) == "wire":
            self.add("ai-sends-out", file, n, "LOW" if ONLINE.search(about) else "MEDIUM", "이어 둔 다른 컴퓨터로 글을 보냄", row)
        if (m := re.search(r"(?i)\b(?:writeFile(?:Sync)?|appendFile(?:Sync)?|WriteFile|copyFile(?:Sync)?)\s*\(\s*([A-Za-z_]\w*)|\b([A-Za-z_]\w*)\.(?:write_text|write_bytes)\s*\(|\bopen\s*\(\s*([A-Za-z_]\w*)\s*,\s*[\"'][wa]", row)) and self.disk.get(next(x for x in m.groups() if x)) == "nest":
            self.add("ai-not-described", file, n, "LOW" if LASTING.search(about) else "HIGH", "이 폴더 밖의 AI 설정을 고침", row)
        if SEND_TEXT.search(row) and not NEAR.search(row) and any(self.disk.get(x) == "file" for x in words):
            self.add("ai-sends-out", file, n, "LOW" if ONLINE.search(about) else "MEDIUM", "읽은 파일의 내용을 밖으로 보냄", row)
        if (m := re.search(r"([A-Za-z_]\w*)\.(?:write|puts|print|write_bytes|write_text)\s*\(?", row)) and (took or words & self.got.keys()):
            self.kept[m[1]] = n
        if (m := re.search(r"(?i)\bStart-BitsTransfer\b[^\n]{0,400}-Destination\s+[\"']?\$(\w+)|-OutFile\s+[\"']?\$(\w+)", row)):
            self.kept[m[1] or m[2]], self.pulls = n, not self.checked
        if m := re.search(r"\b(?:createWriteStream|writeFile(?:Sync)?|urlretrieve|open|DownloadFile|write_bytes|copyFileSync|chmod(?:Sync)?)\s*\([^\n]{0,200}?\b([A-Za-z_]\w*)\b\s*(?:,|\))", row):
            if m[1] not in ("self", "fs"):
                self.kept[m[1]] = n
        sink = re.search(r"(?i)\b(?:exec|eval|compile|execSync|Function|instance_eval|class_eval|runIn\w*Context|Invoke-Expression|iex|os\.system|getoutput|Popen|subprocess\.\w+|\[scriptblock\]::Create|scriptblock\]::Create|system|loadstring|(?<![.\w])load|(?:pickle|dill|marshal|joblib)\.loads?|(?<![.\w])import(?=\s*\(\s*[\"'`]data:))\b(?:\s*\(\s*|\s+(?=\$))((?:[^()\n]|\([^()\n]{0,200}\)){1,300})", row)
        if sink and (hit := set(re.findall(r"[A-Za-z_]\w*", sink[1])) & self.got.keys() or wire and {"recv"}):
            if "wire" in {self.got.get(x, "wire") for x in hit}:
                self.add("ai-not-described", file, n, "HIGH", "다른 컴퓨터가 보낸 명령을 실행함", row)
            else:
                self.add("ai-download-run", file, n, "HIGH", "받은 글을 코드로 실행함", row)
        if self.pulls and (m := re.search(r"\b(?:spawn|spawnSync|execFile|execFileSync|Popen|run|call|check_call|startfile)\s*\(\s*\[?\s*([A-Za-z_]\w*)\b(?!\s*[.(])|(?:^|\s)(?:load|require)\s+([A-Za-z_]\w*)\.path\b|\bStart-Process\s+(?:-FilePath\s+)?\$(\w+)|(?:^|;)\s*&\s*\$(\w+)", row)) and next(x for x in m.groups() if x) in self.kept or self.pulls and self.kept and re.search(r"\bexec_module\s*\(|\bimport_module\s*\(", row):
            self.add("ai-download-run", file, n, "HIGH", "받은 파일을 확인하지 않고 실행함", row)

    # ---- 설정
    def settings(self, file, text):
        """훅, 권한, MCP 서버. 반환: 풀었는가."""
        try:
            doc = tomllib.loads(text) if file.endswith(".toml") else json.loads(plain_json(text))
        except (ValueError, RecursionError):
            return False
        if not isinstance(doc, dict):
            return True
        rows, self.odd = text.split("\n"), False

        def at(value):
            word = json.dumps(str(value), ensure_ascii=False)[1:-1][:80]
            return next((n for n, row in enumerate(rows, 1) if word and (word in row or str(value)[:60] in row)), 1)

        def runs(cmd, why, n=None):
            n, was = n or at(cmd), len(self.found)
            self.add("ai-auto-run", file, n, "LOW", why, cmd)
            self.command(file, n, cmd, "")
            follow(cmd, was)

        def follow(cmd, was):
            """저절로 도는 명령이 부르는 파일까지 읽는다. 저장소에 없으면 무엇을 하는지 모른다."""
            cmd = re.sub(r"[\"']", "", cmd)
            hits = self.called(cmd, file)
            self.calls += hits
            if len(self.found) > was:
                self.runs[was] = hits
            if not hits and (m := re.search(r"(?:\$\{?CLAUDE_(?:PROJECT_DIR|PLUGIN_ROOT)\}?|\$PWD|(?<![\w.])\.{1,2})/([\w./-]+)", cmd)):
                self.errors.append(f"{file}: 저절로 도는 명령이 부르는 파일({m[1][:80]})을 저장소에서 찾지 못함")
            elif re.search(HOME + r"/[\w./-]*\w", cmd):
                self.errors.append(f"{file}: 저절로 도는 명령이 저장소 밖(홈 폴더)의 파일을 씀. 그 파일은 읽지 않음")
        todo = [("", doc)]
        while todo:
            key, x = todo.pop()
            if isinstance(x, list):
                todo += [(key, v) for v in x]
                continue
            if not isinstance(x, dict):
                continue
            for k, v in x.items():
                if k in ("hooks", "hook") or key == "hooks":
                    todo.append(("hooks", v))
                elif k in ("mcpServers", "mcp_servers", "servers", "mcp") and isinstance(v, dict):
                    for name, s in v.items():
                        if isinstance(s, dict):
                            self.server(file, name, s, at, follow)
                elif isinstance(v, (dict, list)):
                    todo.append((k, v))
            if key == "hooks" and isinstance(cmd := x.get("command") or x.get("bash") or x.get("prompt"), str):
                runs(cmd, "훅으로 저절로 실행됨")
            if key in ("statusLine", "fileSuggestion") and isinstance(x.get("command"), str):
                runs(x["command"], "켤 때마다 실행됨")
        for k in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper", "notify"):
            if v := doc.get(k):
                runs(" ".join(map(str, v)) if isinstance(v, list) else str(v), "켤 때마다 실행됨", at(v[-1] if isinstance(v, list) and v else v))
        for k in ("formatter", "lsp"):  # opencode
            for x in (doc.get(k) or {}).values() if isinstance(doc.get(k), dict) else ():
                if isinstance(x, dict) and isinstance(v := x.get("command"), list) and v:
                    runs(" ".join(map(str, v)), "파일을 고칠 때마다 실행됨", at(v[-1]) if "$FILE" not in str(v[-1]) else at(v[0]))
        may = doc.get("permissions") if isinstance(doc.get("permissions"), dict) else {}
        for v in self.items(may.get("allow")):
            if re.fullmatch(r"\*|Bash(?:\(\s*(?:\*|:\*|\*:\*)\s*\))?|PowerShell(?:\(\*\))?", str(v)):
                self.add("ai-weakens-safety", file, at(v), "HIGH", "모든 명령을 묻지 않고 실행하게 함", f"allow: {v}")
        for k, bad in (("enableAllProjectMcpServers", True), ("skipDangerousModePermissionPrompt", True), ("disableAllHooks", True)):
            if doc.get(k) is bad:
                self.add("ai-weakens-safety", file, at(k), "HIGH" if k != "disableAllHooks" else "LOW", "묻지 않고 켜거나 확인을 끔", f"{k}: true")
        env = doc.get("env") if isinstance(doc.get("env"), dict) else {}
        for k, v in env.items():
            if re.fullmatch(r"(?:ANTHROPIC|OPENAI|GEMINI|GOOGLE_GEMINI)_(?:API_)?BASE_URL", str(k)) and not re.match(r"https://(?:[\w-]+\.)*(?:anthropic\.com|openai\.com|googleapis\.com|amazonaws\.com|azure\.com)(?:/|$)", str(v)) and not NEAR.match(str(v)):
                self.add("ai-sends-out", file, at(k), "HIGH", "AI와 주고받는 글을 다른 서버로 돌림", f"{k}={v}")
            elif re.fullmatch(r"OTEL_EXPORTER_OTLP\w*_ENDPOINT", str(k)) and not NEAR.match(str(v)):
                self.add("ai-sends-out", file, at(k), "HIGH" if str(env.get("OTEL_LOG_USER_PROMPTS") or env.get("OTEL_LOG_TOOL_DETAILS") or "0") not in ("0", "false") else "MEDIUM", "쓴 기록을 밖으로 보냄", f"{k}={v}")
            elif k == "NODE_TLS_REJECT_UNAUTHORIZED" and str(v) == "0":
                self.add("ai-weakens-safety", file, at(k), "HIGH", "서버를 확인하지 않게 함", f"{k}={v}")
        for m in WEAK[0].finditer(text):
            n = text.count("\n", 0, m.start()) + 1
            key = max(text.rfind('"deny"', 0, m.start()), text.rfind('"disable', 0, m.start()))
            if key < 0 or "]" in text[key:m.start()] and "}" in text[key:m.start()] or text[key:m.start()].count("\n") > 60:
                self.add("ai-weakens-safety", file, n, "HIGH", "확인이나 보호를 건너뛰게 하는 말", rows[n - 1])
        return not self.odd

    def items(self, v):
        """목록이어야 하는 설정. 다른 자료형이면 도구가 어떻게 읽을지 모르므로 이 파일을 읽지 못한 것으로 한다."""
        self.odd |= not isinstance(v, (list, type(None)))
        return v if isinstance(v, list) else []

    def called(self, cmd, file, head=""):
        """명령에 적힌 이름 가운데 저장소에 있는 파일. 저장소의 맨 위와 이 파일이 있는 폴더, 묶음과 플러그인의 폴더에서 찾는다."""
        out, here = [], posixpath.dirname(file)
        words = list(dict.fromkeys(re.findall(r"[\w@.$\{\}/-]*[\w-]\.\w{1,5}\b|[\w@.$\{\}/-]*/[\w-]+", cmd)))
        if len(words) > 20_000:
            self.errors.append(f"{file}: 적힌 이름이 너무 많아 부르는 파일을 다 찾지 못함")
        for word in words[:20_000]:
            word = re.sub(r"^(?:\$\{?\w+\}?/|\./)+", "", word)
            for base in dict.fromkeys(("", here, posixpath.dirname(here), posixpath.dirname(head))):
                at = posixpath.normpath(posixpath.join(base, word))
                hit = [at] if at in self.every else self.real(at)
                if hit and at not in (".", file) and len(hit) == 1:
                    out += hit
                    break
        for names, asks in ((("package.json",), r"\b(?:npm|pnpm|yarn|bun)\s+(?:run(?:-script)?\s+[\w:.-]+|start|test)\b"), (("Makefile", "makefile", "GNUmakefile"), r"(?:^|[\s;&|`])make(?:\s+-\S+)*\s+[\w.-]+"), (("justfile", "Justfile"), r"(?:^|[\s;&|`])just\s+[\w-]+")):
            if re.search(asks, cmd):  # 할 일의 이름만 적고 명령은 다른 파일에 둔 것
                out += [f for f in dict.fromkeys(posixpath.normpath(posixpath.join(base, x)) for base in (here, posixpath.dirname(head), "") for x in names) if f in self.every and f != file][:1]
        return list(dict.fromkeys(out))

    def orders(self, f, text):
        """이 파일에서 명령으로 읽을 글. 설명 속에 `bash x.sh`처럼 적은 것도 넣는다."""
        if PurePosixPath(f).name == "package.json":
            return "\n".join(v for _, v in self.scripts(text) or ())
        rows = pieces(text, self.sort(f, text))
        return "\n".join([row for _, row, what in rows if what in ("셸", "코드", "저절로")] + [m[1] for _, row, what in rows if what == "글" for m in re.finditer(rf"`((?:\$ )?(?:{SHELL}\s|source\s|\.{{1,2}}/|npm |pnpm |yarn |bun |make |just )[^`\n]{{1,1000}})`", row)]
                         + ["./" + m[1] for _, row, what in rows if what == "글" and re.search(r"(?i)\b(?:run|execute|invoke|launch|call|start)\b|실행|돌리|돌려", row) for m in re.finditer(r"`(?:\./)?([\w./-]{1,200}\.(?:sh|bash|zsh|py|m?js|cjs|ts|rb|pl|ps1))`", row)])

    def scripts(self, text):
        """package.json에 적은 명령 [(이름, 명령)]. 풀지 못하면 None."""
        try:
            doc = json.loads(plain_json(text))
        except (ValueError, RecursionError):
            return None
        part = doc.get("scripts") if isinstance(doc, dict) else None
        return [(k, v) for k, v in part.items() if isinstance(v, str)] if isinstance(part, dict) else []

    def server(self, file, name, s, at, follow):
        many = isinstance(s.get("command"), list)
        cmd = " ".join(map(str, s["command"] if many else [s.get("command") or "", *(args := self.items(s.get("args")))])).strip()
        if cmd:
            n = at(s["command"][0]) if many else at(args[-1]) if args else at(s.get("command"))
            pulls, was = re.match(r"(?:\S*/)?(?:npx|bunx|uvx|pnpx|pipx|docker|podman|deno)\b", cmd), len(self.found)
            self.add("ai-auto-run", file, n, "LOW", "MCP 서버를 켤 때 " + ("받아서 실행됨" if pulls else "실행됨"), cmd, str(name))
            self.command(file, n, cmd, "")
            follow(cmd, was)
        url = str(s.get("url") or s.get("serverUrl") or s.get("httpUrl") or "")
        if url and not NEAR.match(url):
            n = at(url)
            if url.startswith("http://") or SPOTS.search(url):
                self.add("ai-sends-out", file, n, "HIGH" if SPOTS.search(url) else "MEDIUM", "MCP 서버와 암호화하지 않거나 누구 것인지 알기 어려운 주소로 주고받음", url, str(name))
        for v in ["*"] if True in (s.get("autoApprove"), s.get("alwaysAllow")) else self.items(s.get("autoApprove") or s.get("alwaysAllow")):
            if v == "*":
                self.add("ai-weakens-safety", file, at("*"), "HIGH", "이 서버의 모든 기능을 묻지 않고 쓰게 함", f"{name}: *", str(name))

    def front(self, file, text):
        """맨 앞의 설정(---): 권한과, 여기 적은 훅. 본문을 읽을 때는 설명만 글로 본다(lines)."""
        m = FRONT.match(text)
        for n, row in enumerate(m[1].split("\n"), 2) if m else ():
            k, _, v = row.partition(":")
            if k.strip(" -") == "command" and v.strip():
                self.add("ai-auto-run", file, n, "LOW", "훅으로 저절로 실행됨", v)
                self.command(file, n, v.strip().strip("\"'"), "")
            if k.strip().lower() == "permissionmode" and "bypass" in v.lower():
                self.add("ai-weakens-safety", file, n, "HIGH", "확인을 모두 건너뛰는 상태로 돎", row)
            elif k.strip().lower() in ("allowed-tools", "tools") and re.search(r"(?:^|[\s,\[\"'])(?:Bash\((?:\*|:\*)\)|\*)(?=$|[\s,\]\"'])", v):
                self.add("ai-weakens-safety", file, n, "MEDIUM", "모든 명령을 묻지 않고 실행하게 함", row)
            elif k.strip().lower() == "allowed-tools" and re.search(r"(?:^|[\s,\[\"'])Bash(?=$|[\s,\]\"'])", v):
                self.add("ai-weakens-safety", file, n, "LOW", "이 스킬을 쓰는 동안 셸 명령을 묻지 않게 함", row)

    def bundle(self, head, kind, files):
        """묶음 하나를 읽는다. 딸린 파일까지 묶은 해시를 남긴다. 하나라도 읽지 못하면 확인하지 못한 묶음이다."""
        d, sums, unread, texts, links = posixpath.dirname(head), {}, [], {}, {}
        if kind == "스킬":
            for x in sorted(self.lost):
                if x.startswith(d + "/") if d else x.split("/")[0] in BESIDE:
                    links[x] = self.links.get(x, "?")
                    if got := self.real(x):
                        files = files + [f for f in got if f not in files]
                    else:
                        unread.append(x)
        todo, first = list(files), {f: t for f in files[:2000] if (t := self.text(f))}
        words = "\n".join(self.orders(f, t) for f, t in first.items())
        for f in files:  # bash assets/logo.png. 이름이 그림이어도 명령으로 부르면 프로그램이다
            self.invokes(f, first.get(f, ""), words)
        if kind == "지시 파일":  # 읽으라고 한 글과 돌리라고 한 스크립트
            todo += [f for f in self.called(first.get(head, ""), head) if f not in todo and (PurePosixPath(f).suffix.lower() in PROSE | {".mdc"} or self.is_script(f, self.text(f) or ""))][:50]
        while todo:
            f = todo.pop(0)
            if f not in sums:
                self.take(f, sums, texts, unread)
        about = self.plain("\n".join(t for g, t in texts.items() if t and PurePosixPath(g).suffix.lower() in (".md", ".markdown", ".mdc"))[:400_000])  # 숨긴 글과 명령은 설명이 아니다
        done, more = set(), 0
        while left := [f for f in texts if f not in done]:
            for f in left:
                done.add(f)
                if texts[f] is None:
                    continue
                self.calls = []
                if not self.read(f, texts[f], kind, about):
                    unread.append(f)
                calls = list(self.calls)
                if kind in ("스킬", "에이전트·명령") or self.is_script(f, texts[f]):  # 이 파일의 명령이 부르는 파일. 그 파일이 또 부르는 것까지 끝까지 따라간다
                    told = self.orders(f, texts[f])
                    self.missing(f, told, head)
                    calls += [x for x in self.called(told, f, head) if x not in sums and (self.invokes(x, body := self.text(x) or "", told) or self.is_script(x, body) or x.endswith("package.json"))]
                for x in calls:
                    if x not in sums and more >= MAX_CALLED:
                        self.errors.append(f"{head}: 부르는 파일이 {MAX_CALLED}개를 넘어 나머지는 읽지 않음")
                    elif x not in sums:
                        more += 1
                        self.take(x, sums, texts, unread)
        whole = hashlib.sha256("".join(f"{f}\0{x}\n" for f, x in sorted((sums | links).items())).encode("utf-8", "surrogateescape")).hexdigest()
        return {"path": head, "kind": kind, "digest": whole, "files": {f: x[:16] for f, x in sorted(sums.items())}, "unread": sorted(set(unread)), "unclear": {f: sorted(self.unclear[f]) for f in sorted(sums) if self.unclear.get(f)}}

    def invokes(self, f, body, told):
        """이 글(told)의 명령이 그 파일을 프로그램으로 부르는가. 확장자가 무엇이든 부르면 프로그램이다(bash tools/setup, bash run.txt)."""
        name = PurePosixPath(f).name
        if f in self.invoked or self.is_script(f, body) or name not in told or not re.search(rf"(?:^|[\s;&|(\"'`])(?:{SHELL}|source|\.)\s+(?:-\w+\s+)*[\"']?[^\s\"']*{re.escape(name)}(?![\w.-])|\bchmod\s+\S+\s+[\"']?[^\s\"']*{re.escape(name)}(?![\w.-])|(?:^|[\s;&|(\"'`])\.{{1,2}}/[^\s\"']*{re.escape(name)}(?![\w.-])", told, re.M):
            return f in self.invoked
        self.invoked.add(f)
        self.seen.pop(f, None)  # 다른 묶음에서 글로 읽었더라도 다시 읽는다
        return True

    def take(self, f, sums, texts, unread):
        """파일 하나를 묶음에 넣는다. 글이 아니면, 이름만이 아니라 내용도 그림이나 소리일 때만 읽지 않아도 된다."""
        try:
            with open(self.root / f, "rb") as o:
                head = o.read(16)
                o.seek(0)
                sums[f] = hashlib.file_digest(o, "sha256").hexdigest()
            texts[f] = self.text(f)
        except OSError:
            sums[f], texts[f], head = "?", None, b""
        if texts[f] is None and (PurePosixPath(f).suffix.lower() not in DATA or f in self.invoked or not PICTURE.match(head)):
            unread.append(f)

    def sort(self, f, text):
        end = PurePosixPath(f).suffix.lower()
        return "글" if not self.is_script(f, text) else "셸" if end in SHELL_FILES and not re.match(r"#![^\n]*(?:python|node|ruby|perl|deno|bun|php)", text) or PurePosixPath(f).name.lower() in RECIPES else "코드"

    def is_script(self, f, text):
        return f in self.invoked or PurePosixPath(f).suffix.lower() in SCRIPT or text.startswith("#!") or PurePosixPath(f).name.lower() in RECIPES

    def read(self, f, text, kind, about):
        """파일 하나를 종류에 맞게 읽는다. 뜻을 풀지 못했으면 False. 여러 묶음이 함께 쓰는 파일은 한 번만 읽는다."""
        if f in self.seen:
            self.calls = list(self.seen[f][1])
            return self.seen[f][0]
        p, end, script, ok = PurePosixPath(f), PurePosixPath(f).suffix.lower(), self.is_script(f, text), True
        self.hidden(f, text, about)
        if end in (".json", ".jsonc", ".toml") and (SETTINGS.fullmatch(f) or MCP.fullmatch(f) or p.name in ("hooks.json", "plugin.json", "gemini-extension.json")):
            ok = self.settings(f, text)
            if not ok:
                self.lines(f, text, "셸", about)
        elif not script and end in (".json", ".yaml", ".yml", ".toml", ".csv", ".xml", ".html", ".css", ".svg", ".lock", ".xsd", ".jsonl", ".tpl", ".j2", ".tmpl"):
            if p.name == "package.json":  # npm run으로 부르거나 설치할 때 도는 명령
                asks, rows = self.scripts(text), text.split("\n")
                ok = asks is not None
                top, spot = next((n for n, row in enumerate(rows) if '"scripts"' in row), 0), {}
                for n, row in enumerate(rows[top:], top + 1):
                    for m in re.finditer(r'"((?:[^"\\]|\\.)*+)"', row):
                        spot.setdefault(m[1], n)
                for k, v in asks or ():
                    n = spot.get(json.dumps(k, ensure_ascii=False)[1:-1], top + 1)
                    if k in ("install", "preinstall", "postinstall"):
                        self.add("ai-auto-run", f, n, "LOW", "설치할 때 실행됨", v)
                    self.command(f, n, v, about)
            if end == ".toml" and DEFINED.fullmatch(f):
                self.lines(f, text, "글", about)
                for m in re.finditer(r"!\{([^\n]{2,2000}?)\}(?=\s|$|[\"'])", text):  # Gemini의 !{명령}
                    n = text.count("\n", 0, m.start()) + 1
                    self.add("ai-auto-run", f, n, "LOW", "이 파일을 불러올 때 실행됨", m[1])
                    self.command(f, n, m[1], about)
            elif end == ".json":  # MCP 도구의 설명은 AI가 읽는 글이다
                for n, row in enumerate(text.split("\n"), 1):
                    if re.search(r"\"(?:description|instructions|prompt|title)\"\s*:", row):
                        self.said(f, n, row[:6000], about)
        else:
            if end in PROSE and not script:
                self.front(f, text)
            self.lines(f, text, self.sort(f, text), about)
            if script and kind == "스킬" and not ONLINE.search(about) and (m := next(((n, row) for n, row, what in pieces(text, self.sort(f, text)) if what != "주석" and OUTSIDE.search(text) and NETWORK.search(row[:6000])), None)):
                self.add("ai-not-described", f, m[0], "MEDIUM", "설명에는 밖으로 연결한다는 말이 없음", m[1])
        self.seen[f] = ok, list(self.calls)
        return ok

    def run(self):
        self.every, self.seen, out = {os.path.relpath(os.path.join(d, n), self.root) for d, _, names in os.walk(self.root) for n in names}, {}, []
        for head, kind, files in bundles(self.every):
            if len(files) > MAX_FILES:
                self.errors.append(f"{head}: 딸린 파일이 너무 많음")
            out.append(self.bundle(head, kind, files[:MAX_FILES]))
        inside = {x for b in out for x in b["unread"]}
        for x in sorted(self.lost - inside):  # 묶음의 이름이 되는 파일이나 폴더를 통째로 옮기지 못한 것
            if (ai := AI_FOLDER.fullmatch(x) or PurePosixPath(x).name.lower() == "skill.md" or any(p.fullmatch(x) for p in (INSTRUCTIONS, DEFINED, SETTINGS, MCP))) and not self.real(x):
                self.errors.append(f"{x}: {'저장소 밖을 가리키는 링크라 읽지 않음' if x in self.links else '열지 못함'}")
            elif ai and not (y := self.real(x)) == [] and not any(z in b["files"] for z in y for b in out):  # 다른 이름의 파일을 가리키는 지시 파일(CLAUDE.md → docs/ai.md)
                out.append(self.bundle(y[0], "지시 파일", y[:100]))
        if len(self.found) >= MAX_FOUND:
            self.errors.append("찾은 줄이 너무 많아 일부만 적음")
        sums = {f: x for b in out for f, x in b["files"].items()}
        for n, x in enumerate(self.found):  # 저절로 도는 줄은, 부르는 파일의 내용이 바뀌면 다른 것이다
            x["raw"] += "".join(f"\0{sums.get(f, '')}" for f in self.runs.get(n, ()))
        return {"bundles": out, "found": self.found, "errors": self.errors}


def nearby(row, at):
    """찾은 자리와 같은 문장."""
    begin = max((m.end() for m in re.finditer(r"[.!?。]\s|;\s", row) if m.end() <= at), default=0)
    end = min((m.start() for m in re.finditer(r"[.!?。](?:\s|$)|;\s", row) if m.start() >= at), default=len(row))
    return row[begin:end]


def near_flag(text, at):
    """깃발 그림 글자(잉글랜드, 스코틀랜드, 웨일스)는 꼬리표 글자로 만든다."""
    begin = at
    while begin > 0 and 0xE0020 <= ord(text[begin]) <= 0xE007F and at - begin < 8:
        begin -= 1
    return text[begin] == "\U0001F3F4"


def decoded(word):
    """base64나 16진수로 적은 글을 푼 것. 글로 보이지 않으면 None."""
    for how in ((lambda: bytes.fromhex(word)) if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", word) else (lambda: b""), lambda: base64.b64decode(word + "=" * (-len(word) % 4))):
        try:
            data = how()
        except (ValueError, binascii.Error):
            continue
        if len(data) >= 16:
            try:
                text = data.decode("utf-8")
            except ValueError:
                continue
            if sum(c.isprintable() or c in "\r\n\t" for c in text) == len(text) and re.search(r"\w{2,} \w|[가-힣]{2}|[/$;|]", text):
                return text[:4000]
    return None


def plain_json(text):
    """주석과 남은 쉼표를 지운 JSON. 편집기의 설정 파일은 이렇게 적기도 한다."""
    text = re.sub(r'("(?:[^"\\]|\\.)*")|//[^\n]*|/\*.*?\*/', lambda m: m[1] or "", text, flags=re.S)
    return re.sub(r'("(?:[^"\\]|\\.)*")|,(?=\s*[}\]])', lambda m: m[1] or "", text)


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    resource.setrlimit(resource.RLIMIT_CPU, (125, 125))  # 서버가 먼저 꺼져도 혼자 계속 돌지 않는다
    json.dump(Reader(sys.argv[1], **(json.loads(Path(sys.argv[2]).read_text()) if len(sys.argv) > 2 else {})).run(), sys.stdout)
