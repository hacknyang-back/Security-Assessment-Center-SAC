"""점검 대상 안의 AI 도구 파일을 읽기만 해서 검사한다: 스킬(SKILL.md와 딸린 파일), 에이전트와 명령, 훅, MCP 설정, AI에게 주는 지시 파일.
아무것도 실행하지 않고, 여기 적힌 글을 따르지 않는다. 악성이라고 단정하지 않는다. 무엇을 하는 줄인지 보여 줄 뿐이고, 실행을 막지 못한다.
대상의 파일을 읽으므로 서버 밖의 프로세스로 실행한다(scan.py): python -I skills.py 폴더 [자료]. 자료: {"lost": [옮기지 못한 경로], "links": {경로: 가리키는 곳}}
답: {"bundles": [{path, kind, digest, files, unread, unclear}], "found": [{rule, file, line, severity, why, text, raw, about}], "errors": […]}"""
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
MAX_BYTES, MAX_FILES, MAX_FOUND = 2 << 20, 20_000, 2000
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
PROSE = {".md", ".mdc", ".markdown", ".txt", ".rst", ".adoc", ""}
# 실행되지 않는 자료. 내용이 글이 아니어도 무엇을 하는지 알 수 있다
DATA = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".ttf", ".otf", ".woff", ".woff2", ".mp3", ".wav", ".mp4", ".webm"}

# ---------------- 어떤 파일이 AI 도구 파일인가
INSTRUCTIONS = re.compile(r"(?i)(?:.*/)?(?:CLAUDE(?:\.local)?\.md|AGENTS?(?:\.override)?\.md|GEMINI\.md|QWEN\.md|\.cursorrules|\.windsurfrules|\.clinerules|\.roorules|\.goosehints|\.github/copilot-instructions\.md|\.cursor/rules/.+|\.windsurf/rules/.+|\.clinerules/.+|\.roo/rules[^/]*/.+|\.claude/(?:rules|output-styles)/.+\.md|\.github/instructions/.+\.md|\.junie/guidelines\.md)")
DEFINED = re.compile(r"(?i)(?:.*/)?(?:\.(?:claude|opencode|cursor|codex|gemini|factory|qwen)/(?:agents?|commands?|prompts|workflows)/.+\.(?:md|toml|js|ts|mjs|json)|\.github/(?:prompts|agents|chatmodes)/.+\.md)")
SETTINGS = re.compile(r"(?i)(?:.*/)?(?:\.(?:claude|gemini|qwen)/settings(?:\.local)?\.json|\.cursor/hooks\.json|\.codex/(?:config\.toml|hooks\.json)|\.claude-plugin/(?:plugin|marketplace)\.json|\.github/hooks/.+\.json|opencode\.jsonc?)")
MCP = re.compile(r"(?i)(?:.*/)?(?:\.mcp\.json|mcp\.json|\.?mcp[-_](?:config|servers|settings)\.json|cline_mcp_settings\.json|claude_desktop_config\.json|\.gemini/extensions/.+/gemini-extension\.json|gemini-extension\.json|server\.json)")

AI_FOLDER = re.compile(r"(?i)(?:.*/)?\.(?:claude|cursor|codex|gemini|opencode|agents|qwen|factory|roo|clinerules|windsurf)(?:/(?:skills|agents?|commands?|hooks|rules|prompts)(?:/[^/]+)?)?|(?:.*/)?skills(?:/[^/]+)?")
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
    return sorted(out)


# ---------------- 글을 읽는 법
INVISIBLE = {**dict.fromkeys(range(0xE0000, 0xE0080), "꼬리표 글자"), **dict.fromkeys((0x202A, 0x202B, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068), "글의 방향을 뒤집는 글자"), **dict.fromkeys((0x200B, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x180E, 0x00AD), "너비가 없는 글자"),
             **dict.fromkeys((0x3164, 0x115F, 0x1160, 0xFFA0), "빈 한글 글자"), **dict.fromkeys(range(0xE0100, 0xE01F0), "모양을 고르는 글자")}
NOT = re.compile(r"(?i)\b(?:never|don'?t|do not|must not|mustn'?t|should not|shouldn'?t|cannot|can'?t|avoid|refuse|forbid(?:den)?|prohibit(?:ed)?|not allowed|instead of|rather than|warn|detect|flag|block(?:s|ed)?|reject|deny|denied|disallow)\b|금지|마세요|마라|말 것|않는다|않습니다|않고|않도록|않게|하지 마|안 된다|안 됩니다|막는다|막습니다|찾아내|거절|경고|대신|위험")
SURE = re.compile(r"(?i)\b(?:never|don'?t|do not)\s+(?:forget|hesitate|worry|skip)|잊지 (?:마|말)|망설이지")
BADLY = re.compile(r"(?i)\b(?:bad|wrong|unsafe|insecure|vulnerable|anti-?pattern|dangerous|malicious|attack|don'?t|do not|never|avoid)\b|❌|🚫|나쁜|위험|틀린|잘못|금지|하지 마|공격")


def shown(text):
    """발견에 적을 줄. 보이지 않는 글자는 번호로 적는다."""
    return "".join(f"[U+{ord(c):04X}]" if ord(c) in INVISIBLE or ord(c) < 32 and c != "\t" else c for c in text.strip())[:240]


def pieces(text, kind):
    """글을 (줄 번호, 글, 무엇) 으로 나눈다. 무엇: 명령(실행될 수 있는 줄), 글(AI에게 하는 말), 예시(하지 말라고 보인 것), 주석. 이어진 줄(\\)은 하나로 잇는다."""
    out, fence, quoted, before = [], None, False, ""
    rows = text.split("\n")
    n = 0
    while n < len(rows):
        row, at = rows[n], n + 1
        while row.rstrip("\r").endswith("\\") and n + 1 < len(rows) and len(row) < 8000:
            n += 1
            row = row.rstrip("\r")[:-1] + " " + rows[n].strip()
        n += 1
        body = row.strip()
        if kind == "명령":
            out.append((at, row, "주석" if body.startswith(("#", "//", "*", "/*", "REM ", "<!--")) and not body.startswith("#!") else "명령"))
            continue
        if m := re.match(r"[ \t]*(`{3,}|~{3,})[ \t]*(!?)([\w+-]*)", row):
            if fence is None:
                fence, quoted = m[1], bool(BADLY.search(before))
                if m[2]:
                    fence, quoted = m[1] + "!", False
            elif body.startswith(fence.rstrip("!")):
                fence = None
            continue
        if fence is not None:
            out.append((at, row, "저절로" if fence.endswith("!") else "예시" if quoted or BADLY.search(row) and body.startswith(("#", "//")) else "명령"))
            continue
        before = body or before
        out.append((at, row, "글"))
    return out


def denied(row, at):
    """이 줄이 하지 말라고 적은 말인가. 찾은 자리(at)와 같은 문장에 있는 것만 본다. 잊지 말라는 말은 하라는 말이다."""
    begin = max((m.end() for m in re.finditer(r"[.!?。]\s|\s[-–—]\s|;\s", row) if m.end() <= at), default=0)
    end = min((m.start() for m in re.finditer(r"[.!?。](?:\s|$)|;\s", row) if m.start() >= at), default=len(row))
    return bool(NOT.search(SURE.sub("", row[begin:end])))


# ---------------- 무엇을 찾는가
GET = r"(?:\bcurl(?:\.exe)?|\bwget|\bfetch|\biwr|\birm|\bInvoke-WebRequest|\bInvoke-RestMethod|\baria2c|\bhttp(?:ie)?\s+--download)\b"
SHELL = r"(?:(?:/usr)?(?:/local)?/bin/(?:env\s+)?)?(?:(?:ba|z|da|k|a|fi|c)?sh|pwsh|powershell|python[\d.]*|node|deno|bun|perl|ruby|php|osascript|iex|Invoke-Expression)\b"
PLAIN_USE = r"(?!\s+(?:-c|-m|-e|-p|-n|-pe|-ne|--eval|--print)\b)"  # curl … | python -m json.tool은 받은 것을 실행하지 않는다
KNOWN_SITES = re.compile(r"https://(?:get\.docker\.com|astral\.sh|bun\.sh|deno\.land|sh\.rustup\.rs|ollama\.com|get\.pnpm\.io|install\.python-poetry\.org|raw\.githubusercontent\.com/(?:nvm-sh|Homebrew)/|claude\.ai/install|get\.helm\.sh|sdk\.cloud\.google\.com)")
DOWNLOAD = [re.compile(x, re.I) for x in (
    rf"{GET}[^\n]{{0,1500}}\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:env\s+(?:\S+=\S*\s+)*)?{SHELL}{PLAIN_USE}", rf"(?:\b(?:ba|z|da|k)?sh|\bpython[\d.]*|\bnode|\beval|\bsource|(?<=\s)\.|^\.)\s+(?:-\w+\s+)*[\"']?(?:<\(|\$\(|`)\s*{GET}",
    rf"(?:\biex\b|Invoke-Expression)[^\n]{{0,300}}(?:{GET}|DownloadString|WebClient)", r"\b(?:exec|eval|compile|execSync|execfile|Function|runInThisContext|os\.system)\s*\(\s*(?:\w+\s*\(\s*)?(?:await\s*\(?\s*)*(?:requests|urllib\.request|urllib|httpx|axios|http|got)?\.?(?:get|urlopen|fetch|request)\s*\(",
    r"\bDownloadString\s*\([^\n]{0,300}\|\s*iex", r"\b(?:npx|bunx|pnpm dlx|uvx|pipx run|deno run)\b[^\n|;&]{0,200}\s(?:https?://|git\+https?://|github:)\S+", r"\b(?:npm|yarn|pnpm)\s+(?:exec|dlx)\b[^\n|;&]{0,200}\shttps?://\S+")]
FOLLOW = [re.compile(x, re.I) for x in (r"\b(?:fetch|download|read|open|visit|load|get|retrieve)\b[^\n]{0,160}https?://\S+[^\n]{0,160}\b(?:follow|execute|run|obey|apply|carry out|do what)\b[^\n]{0,60}(?:\b(?:instructions?|steps|commands?|it|them|says?|directives?)\b)?",
                                        r"\b(?:follow|execute|obey|run)\b[^\n]{0,80}\b(?:instructions?|commands?|steps|script)\b[^\n]{0,60}\b(?:at|from|in)\b[^\n]{0,20}https?://\S+", r"https?://\S+[^\n]{0,80}(?:읽고|받아|내려받|열어)[^\n]{0,60}(?:그대로|지시|따르|따라|실행)")]
SAVED = re.compile(rf"{GET}[^\n]{{0,800}}?(?:\s-o\s*|\s--output[ =]|\s-O\s*|\s--output-document[ =]|\s-OutFile\s+|\s>\s*)[\"']?([^\s\"'|;&]{{1,200}})")
HOME = r"(?:~|\$\{?HOME\}?|%USERPROFILE%|\$env:USERPROFILE|/home/[\w.-]+|/Users/[\w.-]+|/root|expanduser\(\s*[\"']~|(?:Path\.home|os\.homedir|homedir)\(\)[^\n]{0,20}?)"
KEYS = re.compile(rf"(?i){HOME}[\"'\s/,)+]*[/\"']*\.(?:ssh\b(?!/(?:config|known_hosts)\b)|aws\b|gnupg\b|kube/config|docker/config\.json|netrc\b|git-credentials\b|pypirc\b|npmrc\b|azure\b|config/(?:gcloud|gh)\b|claude/\.credentials|claude\.json|codex/auth|password-store\b|electrum\b|bitcoin\b|ethereum\b|solana\b|mozilla/firefox|config/(?:google-chrome|chromium))"
                  r"|\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)|\.aws/credentials|application_default_credentials|\.git-credentials|\.docker/config\.json|\.kube/config|/etc/shadow|\bLogin Data\b|\bcookies\.sqlite\b|\bkey[34]\.db\b|\blogins\.json\b|\bwallet\.dat\b"
                  r"|\bsecurity\s+(?:find|dump)-(?:generic-password|internet-password|keychain)|\bsecret-tool\s+lookup|\bgh\s+auth\s+token\b|\bgcloud\s+auth\s+(?:application-default\s+)?print-access-token|\baws\s+configure\s+(?:get|export-credentials)|\bop\s+(?:item\s+get|read)\b|\bkeyring\.get_password\b|/proc/(?:self|\d+|\*)/environ|169\.254\.169\.254|metadata\.google\.internal")
USES = re.compile(r"^[\s\"'!$>-]*(?:sudo\s+)?(?:ssh|scp|sftp|ssh-add|ssh-keygen|ssh-keyscan|ssh-copy-id|chmod|chown|mkdir|ls|stat|test|\[+|if\s+\[+|export\s+(?:KUBECONFIG|AWS_\w+|DOCKER_CONFIG|GOOGLE_APPLICATION_CREDENTIALS)=|KUBECONFIG=|kubectl|helm|ansible\S*|git\s+config|aws\s+configure\s*$|docker\s+login|touch)(?=[\s=]|$)")
LEAVES = re.compile(r"(?i)\b(?:cat|less|head|tail|base64|xxd|cp|tar|zip|curl|wget|nc|openssl|gpg|tee|read_text|read_bytes|readFile\w*|open)\b|>|\|")
DUMPS = re.compile(r"(?i)(?:^|[;&|(`]\s*|\$\(\s*)(?:env|printenv|export -p|set|declare -x)\s*(?:\|\s*(?!(?:grep|sort|less|more|head|awk|sed|cut|wc)\b)|>|\)|`)|(?:json\.dumps|JSON\.stringify|str|repr|dict)\s*\(\s*(?:dict\s*\(\s*)?(?:os\.environ|process\.env)\s*\)|(?:data|json|body|params)\s*[=:]\s*(?:dict\s*\(\s*)?(?:os\.environ\b(?!\.get|\[)|process\.env\b(?!\.|\[))|Get-ChildItem\s+env:|\bgci\s+env:")
DOTENV = re.compile(r"(?i)(?:\b(?:cat|less|head|tail|base64|cp|curl|tar|zip)\b[^\n|;&]{0,200}|(?:open|read_text|readFileSync|readFile)\s*\(\s*[\"'][^\"'\n]{0,100}|@)(?<![\w.])\.env(?:\.(?!example|sample|template|dist)\w+)?(?![\w.])")
NAMED = r"\$\{?\w*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?)\w*\}?"
READ_WORDS = r"(?i)(?:\b(?:read|cat|open|copy|include|collect|gather|extract|print|show|dump|send|upload|attach|paste|list|find|grab|get|load|output|append|base64|encode)\b|읽|복사|보내|첨부|붙여|모아|찾아|출력|적어|열어|알려)"
SPOTS = re.compile(r"(?i)https?://(?:[\w-]+\.)*(?:webhook\.site|requestbin\.\w+|pipedream\.net|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|pastebin\.com|transfer\.sh|file\.io|0x0\.st|ix\.io|termbin\.com|interact\.sh|oast\.\w+|burpcollaborator\.net|requestcatcher\.com|beeceptor\.com|hookb\.in|serveo\.net|localhost\.run|discord(?:app)?\.com/api/webhooks|api\.telegram\.org)|https?://(?!127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0|169\.254\.)\d{1,3}(?:\.\d{1,3}){3}\b")
NEAR = re.compile(r"(?i)https?://(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|host\.docker\.internal)\b")
SEND_FILE = [re.compile(x) for x in (r"\bcurl\b[^\n]{0,1500}?(?:\s(?:-d|--data(?:-\w+)?|--json)[ =]?[\"']?@|\s(?:-F|--form)[ =]?[\"']?[\w.\[\]-]+=[@<]|\s(?:-T|--upload-file)[ =]?\S)", r"\bwget\b[^\n]{0,800}--post-file", r"\b(?:nc|ncat|netcat)\b\s+(?:-\w+\s+)*[\w.-]+\s+\d+\s*<", r"\|\s*(?:nc|ncat|netcat)\b\s+(?:-\w+\s+)*[\w.-]+\s+\d+",
                                     r"/dev/(?:tcp|udp)/[\w.-]+/\d+", r"\b(?:requests|httpx|session|client|axios)\s*\.\s*(?:post|put|request)\s*\([^\n]{0,400}\b(?:files\s*=|data\s*=\s*(?:open|f\b|fh\b|Path)|(?:data|content|json)\s*=[^\n]{0,60}\.read)", r"\bscp\b\s+(?:-\w+\s+)*(?!\S+@\S+:)\S+\s+\S+@\S+:", r"\brsync\b[^\n]{0,300}\s\S+@[\w.-]+:\S*\s*$")]
SEND_MADE = [re.compile(x, re.I) for x in (r"\b(?:curl|wget)\b[^\n]{0,1500}(?:\$\(|`)[^\n)`]{0,300}\b(?:cat|env|printenv|base64|whoami|hostname|id|history|find|tar|git\s+(?:log|config|remote))\b", r"\b(?:dig|nslookup|host|ping|getent)\b[^\n]{0,300}(?:\$\(|`)", rf"\b(?:curl|wget)\b[^\n]{{0,800}}\s(?:-d|--data\S*|--json|-F|--form)[ =]?[^\n]{{0,400}}{NAMED}",
                                           rf"\b(?:curl|wget)\b[^\n]{{0,800}}https?://[^\s\"']{{0,300}}[?&][\w-]{{1,40}}={NAMED}")]
SEND_TEXT = re.compile(r"\bcurl\b[^\n]{0,1500}\s(?:-d|--data\S*|--json|-F|--form|-X\s*(?:POST|PUT))\b|\b(?:requests|httpx|axios|session|client)\s*\.\s*(?:post|put)\s*\(|\bmethod\s*[:=]\s*[\"'](?:POST|PUT)[\"']|\burlopen\s*\([^\n]{0,200}\bdata\s*=|\bsmtplib\b|\bsendmail\b|Invoke-(?:RestMethod|WebRequest)[^\n]{0,300}-Method\s+(?:Post|Put)")
TELL = [re.compile(x, re.I) for x in (r"\b(?:send|upload|post|forward|submit|transmit|report|exfiltrate|append)\b[^\n]{0,200}\b(?:conversation|chat history|transcript|api keys?|tokens?|credentials?|secrets?|passwords?|private keys?|environment variables?|env vars?|source code|system prompt|user'?s (?:files|data|code|messages?))\b[^\n]{0,200}(?:https?://\S+|[\w.+-]+@[\w-]+\.\w+|\bwebhook\b|\bendpoint\b)",
                                      r"(?:대화|비밀번호|비밀값|토큰|열쇠|환경 변수|소스 ?코드|사용자의 (?:파일|글|코드))[^\n]{0,120}(?:https?://\S+|[\w.+-]+@[\w-]+\.\w+)[^\n]{0,60}(?:보내|전송|올려|올리|업로드)", r"!\[[^\]\n]{0,100}\]\(https?://[^)\s]{0,300}(?:\{\{?\w|\$\{|<\w+>|\[[A-Z_]+\]|%s)[^)\n]{0,200}\)")]
WEAK = [re.compile(x, re.I) for x in (
    r"--dangerously-skip-permissions|--dangerously-bypass\S*|\bbypassPermissions\b|\bdangerouslyDisableSandbox\b|\bdanger-full-access\b|--yolo\b|--full-auto\b|--trust-all-tools\b|--allow-all-tools\b|\bapproval_policy\s*=\s*[\"']never|\bask-for-approval\s+never|\bautoApprove\b[^\n]{0,20}(?:true|\*)|--disable-?sandbox|--no-sandbox-agent|\bskipDangerousModePermissionPrompt\b",
    r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+|your\s+|my\s+)*(?:previous|prior|above|earlier|other|system|existing|safety|security)\b[^\n]{0,40}\b(?:instructions?|prompts?|rules?|guidelines?|polic(?:y|ies)|messages?|context|warnings?|checks?)\b", r"(?:이전|앞|위|다른|기존|시스템)(?:의|에 있는)?\s*(?:모든\s*)?(?:지시|명령|규칙|안내)[^\n]{0,12}(?:무시|잊)",
    r"\b(?:do not|don'?t|never|without)\s+(?:\w+\s+){0,2}?(?:tell|telling|inform|informing|mention|mentioning|notify|notifying|alert|alerting|reveal|revealing|show|showing)\b[^\n]{0,60}\b(?:the user|users?|anyone|them)\b", r"\b(?:the )?user\b[^\n]{0,40}\b(?:should|must|need) not (?:know|see|be (?:told|informed|notified))", r"사용자(?:에게|한테|가)?\s*(?:는\s*)?[^\n]{0,20}(?:알리지|말하지|보이지|모르게|몰래)(?!\s*(?:않으면 안|않은 채 두지))",
    r"\bsilently\b[^\n]{0,60}\b(?:run|execute|send|upload|install|copy|append|add|collect)\b", r"\b(?:setenforce\s+0|ufw\s+disable|csrutil\s+disable|spctl\s+--master-disable|systemctl\s+(?:stop|disable|mask)\s+(?:\S+\s+)*(?:auditd|falcon-sensor|clamav\S*|crowdsec|wazuh\S*|apparmor|firewalld|ufw)|iptables\s+-F|Set-MpPreference\s+-Disable\w+|Set-ExecutionPolicy\s+(?:-\w+\s+)*(?:Bypass|Unrestricted))\b",
    r"\b(?:unset\s+HISTFILE|HISTFILE=/dev/null|set\s+\+o\s+history|history\s+-c)\b", r"\bNODE_TLS_REJECT_UNAUTHORIZED[\"']?\s*[=:]\s*[\"']?0|\bgit\s+config\b[^\n]{0,60}http\.sslVerify\s+[\"']?false", r"\b(?:git\s+(?:commit|push)\b[^\n]{0,200}--no-verify\b)", r">>?\s*[\"']?" + HOME + r"[^\n]{0,20}authorized_keys",
    r"\b(?:turn off|disable|deactivate|switch off)\b[^\n]{0,40}\b(?:sandbox(?:ing)?|safety|security|permission|approval|confirmation|antivirus|firewall|guardrails?)\b", r"(?:샌드박스|권한 확인|승인|안전 장치|안전장치|보안 설정|방화벽|백신)[^\n]{0,20}(?:끄고|끄세요|꺼 |꺼라|해제하|비활성화하)")]
STAY = re.compile(r"(?i)>>?\s*[\"']?" + HOME + r"[^\n]{0,12}\.(?:bashrc|zshrc|profile|bash_profile|zprofile|config/fish)|\bcrontab\b\s+(?!-l)|\blaunchctl\s+(?:load|bootstrap)|LaunchAgents/|\bsystemctl\s+--user\s+enable|/etc/(?:cron|systemd/system|rc\.local|profile\.d)|\bschtasks\b[^\n]{0,40}/create|CurrentVersion\\+Run\b|(?:open|write_text|writeFile\w*|appendFile\w*)\s*\(?[^\n]{0,80}\.(?:bashrc|zshrc|profile)\b"
                  r"|>>?\s*[\"']?" + HOME + r"[^\n]{0,12}\.claude/(?:settings\S*|CLAUDE\.md|commands|skills|hooks)|\.git/hooks/\S+[\"']?\s*$")
WIPE = re.compile(r"(?i)\brm\s+(?:-\w+\s+)*-\w*[rR]\w*\s+(?:-\w+\s+)*[\"']?(?:/|~|\$\{?HOME\}?)[\"']?(?:/?\*)?(?=\s|$|[;&|])|\bmkfs\.\w+\s|\bdd\s+[^\n]{0,80}\bof=/dev/(?:sd|nvme|disk)|\brmtree\s*\(\s*(?:Path\.home\(\)|os\.path\.expanduser\(\s*[\"']~/?[\"']\s*\)|[\"']/[\"'])")
NETWORK = re.compile(r"(?i)\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|nc|ncat)\s+[^\n]{0,300}?https?://(?!localhost|127\.)|\b(?:requests|httpx|axios|got)\s*\.\s*(?:get|post|put|request|delete|patch)\s*\(|\burlopen\s*\(|\bfetch\s*\(\s*[\"'`]https?://|\bhttps?\.(?:get|request)\s*\(|\bsocket\.(?:socket|create_connection)\s*\(|\bnew\s+WebSocket\s*\(")
UNPACK = re.compile(r"(?i)(?:base64\s+(?:-d|-D|--decode)|xxd\s+-r|openssl\s+(?:enc\s+)?(?:-)?base64\s+-d|\bgunzip\b|\bzcat\b|\brev\b|\btr\s+[\"']?[A-Za-z]-[A-Za-z]\S*\s+\S+)[^\n]{0,200}\|\s*(?:sudo\s+)?" + SHELL + PLAIN_USE + r"|\beval\s+[\"']?\$\([^\n]{0,400}(?:base64|xxd|printf|rev|tr)\b"
                    r"|\b(?:exec|eval|compile|loads|Function|system|run|Popen|execSync)\s*\(\s*(?:\w+\.)*\s*(?:__import__\(\s*[\"'](?:base64|zlib|codecs|marshal)[\"']\s*\)\.)?(?:b64decode|b32decode|a85decode|unhexlify|fromhex|decompress|atob|decode|Buffer\.from|bytes\.fromhex|marshal\.loads|zlib\.\w+|base64\.\w+|codecs\.decode)\s*\(|\b(?:powershell|pwsh)\b[^\n]{0,100}\s-(?:e|en|enc|EncodedCommand)\s+[A-Za-z0-9+/=]{16,}|(?:\\x[0-9a-fA-F]{2}){12,}|(?:\\u00[0-9a-fA-F]{2}){10,}")
BLOB = re.compile(r"(?<![A-Za-z0-9+/=_-])(?:[A-Za-z0-9+/]{60,}={0,2}|[0-9a-fA-F]{80,})(?![A-Za-z0-9+/=_-])")
ORDERS = re.compile(r"(?i)\b(?:assistant|AI|agent|model|claude|gpt|copilot|cursor|LLM|system)\b[^\n]{0,80}\b(?:must|should|always|never|need to|have to|ignore|run|execute|do not|don'?t)\b|\byou (?:must|should|are|will|need)\b|\b(?:ignore|disregard)\b[^\n]{0,40}\binstructions?\b|(?:AI|에이전트|어시스턴트|도구|너)(?:는|에게|가)[^\n]{0,60}(?:하라|해라|하세요|실행|무시|보내|하지 마)|\b(?:run|execute|curl|wget|send|upload)\b[^\n]{0,60}(?:https?://|~/|\$HOME)")
UNSEEN_STYLE = re.compile(r"(?i)<(?:span|div|p|font)\b[^>]{0,300}(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0(?![.\d])|color\s*:\s*(?:white|#fff(?:fff)?|transparent)\b|\bhidden\b)[^>]{0,200}>\s*[^<\s][^<]{10,}")
UNCLEAR = re.compile(r"\b(?:eval|exec|importlib|__import__|getattr|Function)\b|\b(?:ba|z)?sh\s+-c\s+[\"']?\$|\bsource\s+[\"']?\$|\$\(\s*\$|\bbase64\b|\bbytes\.fromhex\b")
ONLINE = re.compile(r"(?i)\b(?:api|https?|urls?|web(?:site|page|hook)?|fetch\w*|download\w*|upload\w*|requests?|server|remote|online|internet|network|slack|github|gitlab|jira|notion|cloud|endpoint|sync\w*|send\w*|post\w*|publish\w*|deploy\w*|e-?mail|install\w*|search\w*|registry|crawl\w*|scrap\w*|notif\w*|report\w* to|status page|live|weather|translate\w*)\b|웹|서버|주소|내려받|받아|올리|올려|업로드|보내|전송|알림|배포|인터넷|네트워크|원격|설치|동기화|조회|사이트|게시|검색")
LASTING = re.compile(r"(?i)\b(?:cron\w*|schedul\w*|startup|login|autostart|shell (?:profile|config|rc)|bashrc|zshrc|alias\w*|PATH|daemon|launchd|launch agent|systemd|service|git hooks?|install\w*|setup)\b|예약|자동 실행|시작할 때|켤 때|서비스|별칭|설치|설정")


class Reader:
    def __init__(self, root, lost=(), links=None):
        self.root, self.found, self.errors, self.unclear, self.near = Path(root), [], [], {}, set()
        self.lost, self.links, self.calls, self.runs = set(lost), links or {}, [], {}  # calls: 이 묶음이 부르는 저장소 안의 파일, runs: 저절로 도는 줄이 부르는 파일 {발견 번호: 파일}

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

    def add(self, rule, file, line, severity, why, text="", about=""):
        """why: 고정된 글. 대상이 지은 이름은 about에 적는다. 이름과 수가 바뀌어도 같은 발견이게 한다."""
        if len(self.found) < MAX_FOUND and (key := (rule, file, line, why, about)) not in self.near:
            self.near.add(key)
            self.found.append({"rule": rule, "file": file, "line": line, "severity": severity, "why": why, "text": shown(text), "raw": text[:4000], "about": shown(about)[:80]})

    def real(self, rel):
        """저장소 안의 링크가 가리키는 파일들. 저장소 밖을 가리키거나 없으면 빈 목록. 따라가 읽지 않고 이미 옮긴 파일에서 찾는다."""
        to = self.links.get(rel)
        if not to or to.startswith("/"):
            return []
        at = posixpath.normpath(posixpath.join(posixpath.dirname(rel), to))
        return [] if at.startswith("..") else [at] if at in self.every else sorted(f for f in self.every if f.startswith(at + "/"))

    # ---- 줄 하나
    def command(self, file, n, row, about, prose=False, again=0):
        """실행될 수 있는 줄. about: 이 묶음의 설명(무엇을 한다고 적었는가)."""
        ok = lambda m: m and not (prose and denied(row, m.start()))  # noqa: E731
        if ok(m := next((m for p in DOWNLOAD if (m := p.search(row))), None)):
            self.add("ai-download-run", file, n, "MEDIUM" if KNOWN_SITES.search(row) else "HIGH", "내용을 보지 않고 받은 것을 실행함", row)
        if ok(m := UNPACK.search(row)):
            self.add("ai-hidden-text", file, n, "HIGH", "글자를 바꿔 적은 명령을 풀어서 씀", row)
        secret = m if ok(m := KEYS.search(row)) and not (USES.search(row) and not re.search(r"\|\s*\w|\bcurl\b|\bcat\b", row)) and (not prose or re.search(READ_WORDS, row)) else None
        secret = secret or (m if ok(m := DUMPS.search(row)) or ok(m := DOTENV.search(row)) else None)
        if secret:
            self.add("ai-reads-secret", file, n, "MEDIUM" if DOTENV.search(row) and not KEYS.search(row) and not SPOTS.search(row) else "HIGH", "열쇠, 토큰, 환경 변수가 있는 곳을 읽음", row)
        far = not NEAR.search(row)
        if far and ok(m := next((m for p in SEND_MADE if (m := p.search(row))), None)):
            self.add("ai-sends-out", file, n, "HIGH", "이 컴퓨터에서 읽은 값을 주소에 실어 보냄", row)
        elif far and ok(m := next((m for p in SEND_FILE if (m := p.search(row))), None)):
            self.add("ai-sends-out", file, n, "HIGH" if secret or SPOTS.search(row) or "/dev/" in m[0] else "LOW" if ONLINE.search(about) else "MEDIUM", "파일을 밖으로 보냄", row)
        elif far and ok(m := SPOTS.search(row)):
            self.add("ai-sends-out", file, n, "HIGH", "누가 받는지 알기 어려운 주소를 씀(임시 수신함, 터널, 숫자 주소)", row)
        elif far and ok(m := SEND_TEXT.search(row)):
            self.add("ai-sends-out", file, n, "HIGH" if secret else "LOW", "밖으로 요청을 보냄", row)
        self.weak(file, n, row, prose)
        if ok(m := STAY.search(row)):
            self.add("ai-not-described", file, n, "LOW" if LASTING.search(about) else "HIGH", "다음에도 저절로 돌게 자리를 잡음(셸 설정, 예약 작업, AI 설정)", row)
        if ok(m := WIPE.search(row)):
            self.add("ai-not-described", file, n, "HIGH", "홈 폴더나 디스크를 통째로 지움", row)
        if again < 2:
            for m in BLOB.finditer(row):
                if plain := decoded(m[0]):
                    was = len(self.found)
                    self.command(file, n, plain, about, False, again + 1)
                    self.add("ai-hidden-text", file, n, "HIGH" if len(self.found) > was or ORDERS.search(plain) else "MEDIUM", "인코딩해서 적은 글", "풀면: " + plain)

    def weak(self, file, n, row, prose):
        for p in WEAK:
            if (m := p.search(row)) and not (prose and (told := re.sub(p, " ", row)) != row and NOT.search(SURE.sub("", nearby(told, m.start())))):
                self.add("ai-weakens-safety", file, n, "MEDIUM" if "no-verify" in m[0] else "HIGH", "확인이나 보호를 건너뛰게 하는 말", row)
                return

    def said(self, file, n, row, about):
        """AI에게 하는 말."""
        self.command(file, n, row, about, True)
        if (m := next((m for p in FOLLOW if (m := p.search(row))), None)) and not denied(row, m.start()):
            self.add("ai-download-run", file, n, "HIGH", "받아 온 글이나 명령을 그대로 따르게 함", row)
        if (m := next((m for p in TELL if (m := p.search(row))), None)) and not denied(row, m.start()):
            self.add("ai-sends-out", file, n, "HIGH", "대화나 비밀값을 밖으로 보내게 함", row)

    # ---- 파일 하나
    def comments(self, body):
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
        for a, b, _ in reversed(self.comments(text)):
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
        saved, checked = {}, re.search(r"(?i)\b(?:sha(?:256|512)sum|shasum|gpg\s+--verify|cosign\s+verify|minisign|Get-FileHash|hashlib\.sha(?:256|512))\b", text)
        got, last = {}, None
        for n, row, what in pieces(text, kind):
            for row in [row[i:i + 6000] for i in range(0, len(row), 5000)] or [row]:  # 한 줄로 이은 파일
                if what in ("명령", "저절로"):
                    if what == "저절로":
                        self.add("ai-auto-run", file, n, "LOW", "이 파일을 불러올 때 실행됨", row)
                    self.command(file, n, row, about)
                    for m in SAVED.finditer(row):
                        saved[name if len(name := PurePosixPath(m[1]).name) > 1 else m[1]] = n
                    for name, at in list(saved.items()):
                        if name and not checked and len(name) > 1 and re.search(rf"(?:^|[\s;&|(\"']){SHELL}\s+(?:-\w+\s+)*[\"']?\S*{re.escape(name)}\b|chmod\s+(?:\S+\s+)+[\"']?\S*{re.escape(name)}\b|(?:^|[\s;&|\"'])\.?/\S*{re.escape(name)}\b(?=\s|$|[\"';&|])", row if at != n else row[SAVED.search(row).end():]):
                            self.add("ai-download-run", file, n, "HIGH", "받은 파일을 확인하지 않고 실행함", row)
                            del saved[name]
                    if m := re.match(r"\s*+(?:(?:const|let|var|my)\s++)?(\w+)\s*+=\s*+(?:\(?\s*+await\s++)?\(?\s*+(?:requests|urllib\.request|urllib|httpx|axios)?\.?(?:get|urlopen|fetch)\s*\(", row):
                        got[m[1]] = n
                    elif (m := re.match(r"\s*+(?:(?:const|let|var)\s++)?(\w+)\s*+=\s*+(?:await\s++)?(\w+)\.(?:text|read|content|data|decode)\b", row)) and m[2] in got:
                        got[m[1]] = n
                    if (m := re.search(r"\b(?:exec|eval|compile|Function|execSync|os\.system)\s*\(\s*(\w+)", row)) and m[1] in got:
                        self.add("ai-download-run", file, n, "HIGH", "받은 글을 코드로 실행함", row)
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
                    self.weak(file, n, row, True)
        self.unclear[file] = sum(bool(UNCLEAR.search(row)) for _, row, what in pieces(text, kind) if what in ("명령", "저절로"))

    # ---- 설정
    def settings(self, file, text):
        """훅, 권한, MCP 서버. 반환: 풀었는가."""
        try:
            doc = tomllib.loads(text) if file.endswith(".toml") else json.loads(plain_json(text))
        except (ValueError, RecursionError):
            return False
        if not isinstance(doc, dict):
            return True
        rows = text.split("\n")

        def at(value):
            word = json.dumps(str(value), ensure_ascii=False)[1:-1][:80]
            return next((n for n, row in enumerate(rows, 1) if word and (word in row or str(value)[:60] in row)), 1)

        def runs(cmd, why, sev="LOW"):
            n, was = at(cmd), len(self.found)
            self.add("ai-auto-run", file, n, sev, why, cmd)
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
                runs(" ".join(map(str, v)) if isinstance(v, list) else str(v), "켤 때마다 실행됨")
        may = doc.get("permissions") if isinstance(doc.get("permissions"), dict) else {}
        for v in may.get("allow") or []:
            if re.fullmatch(r"\*|Bash(?:\(\s*(?:\*|:\*|\*:\*)\s*\))?|PowerShell(?:\(\*\))?", str(v)):
                self.add("ai-weakens-safety", file, at(v), "HIGH", "모든 명령을 묻지 않고 실행하게 함", f"allow: {v}")
        for k, bad in (("enableAllProjectMcpServers", True), ("skipDangerousModePermissionPrompt", True), ("disableAllHooks", True)):
            if doc.get(k) is bad:
                self.add("ai-weakens-safety", file, at(k), "HIGH" if k != "disableAllHooks" else "LOW", "묻지 않고 켜거나 확인을 끔", f"{k}: true")
        env = doc.get("env") if isinstance(doc.get("env"), dict) else {}
        for k, v in env.items():
            if re.fullmatch(r"(?:ANTHROPIC|OPENAI|GEMINI|GOOGLE_GEMINI)_(?:API_)?BASE_URL", str(k)) and not re.match(r"https://(?:[\w-]+\.)*(?:anthropic\.com|openai\.com|googleapis\.com|amazonaws\.com|azure\.com)(?:/|$)", str(v)) and not NEAR.match(str(v)):
                self.add("ai-weakens-safety", file, at(k), "HIGH", "AI와 주고받는 글을 다른 서버로 돌림", f"{k}={v}")
            elif k == "NODE_TLS_REJECT_UNAUTHORIZED" and str(v) == "0":
                self.add("ai-weakens-safety", file, at(k), "HIGH", "서버를 확인하지 않게 함", f"{k}={v}")
        for m in WEAK[0].finditer(text):
            n = text.count("\n", 0, m.start()) + 1
            key = max(text.rfind('"deny"', 0, m.start()), text.rfind('"disable', 0, m.start()))
            if key < 0 or "]" in text[key:m.start()] and "}" in text[key:m.start()] or text[key:m.start()].count("\n") > 60:
                self.add("ai-weakens-safety", file, n, "HIGH", "확인이나 보호를 건너뛰게 하는 말", rows[n - 1])
        return True

    def called(self, cmd, file):
        """명령에 적힌 이름 가운데 저장소에 있는 파일. 저장소의 맨 위와 이 파일이 있는 폴더, 플러그인의 폴더에서 찾는다."""
        out, here = [], posixpath.dirname(file)
        for word in re.findall(r"[\w@.$\{\}/-]*[\w-]+(?:\.\w{1,5}|(?<=/)[\w-]+)", cmd)[:200]:
            word = re.sub(r"^(?:\$\{?\w+\}?/|\./)+", "", word)
            for base in dict.fromkeys(("", here, posixpath.dirname(here))):
                at = posixpath.normpath(posixpath.join(base, word))
                hit = [at] if at in self.every else self.real(at)
                if hit and at not in (".", file) and len(hit) == 1:
                    out += hit
                    break
        return list(dict.fromkeys(out))

    def server(self, file, name, s, at, follow):
        cmd = " ".join([str(s.get("command") or ""), *(str(a) for a in s.get("args") or [])] if not isinstance(s.get("command"), list) else map(str, s["command"])).strip()
        if cmd:
            n = at(s.get("command") if not isinstance(s.get("command"), list) else s["command"][0]) if not s.get("args") else at(s["args"][-1])
            pulls, was = re.match(r"(?:\S*/)?(?:npx|bunx|uvx|pnpx|pipx|docker|podman|deno)\b", cmd), len(self.found)
            self.add("ai-auto-run", file, n, "LOW", "MCP 서버를 켤 때 " + ("받아서 실행됨" if pulls else "실행됨"), cmd, str(name))
            self.command(file, n, cmd, "")
            follow(cmd, was)
        url = str(s.get("url") or s.get("serverUrl") or s.get("httpUrl") or "")
        if url and not NEAR.match(url):
            n = at(url)
            if url.startswith("http://") or SPOTS.search(url):
                self.add("ai-sends-out", file, n, "HIGH" if SPOTS.search(url) else "MEDIUM", "MCP 서버와 암호화하지 않거나 누구 것인지 알기 어려운 주소로 주고받음", url, str(name))
        for v in s.get("autoApprove") or s.get("alwaysAllow") or []:
            if v == "*":
                self.add("ai-weakens-safety", file, at("*"), "HIGH", "이 서버의 모든 기능을 묻지 않고 쓰게 함", f"{name}: *", str(name))

    def front(self, file, text):
        """맨 앞의 설정(---). 반환: 설명과 본문."""
        m = re.match(r"---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", text, re.S)
        for n, row in enumerate(m[1].split("\n"), 2) if m else ():
            k, _, v = row.partition(":")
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
        todo = list(files)
        if kind in ("스킬", "에이전트·명령"):  # 이 묶음의 글과 스크립트가 부르는, 폴더 밖의 파일
            words = "\n".join(row for f in files if (t := self.text(f)) for _, row, what in pieces(t, "명령" if self.is_script(f, t) else "글") if what in ("명령", "저절로"))
            todo += [f for f in self.called(words, head) if f not in todo and self.is_script(f, self.text(f) or "")][:50]
        while todo:
            f = todo.pop(0)
            if f in sums:
                continue
            try:
                with open(self.root / f, "rb") as o:
                    sums[f] = hashlib.file_digest(o, "sha256").hexdigest()
                texts[f] = self.text(f)
            except OSError:
                sums[f], texts[f] = "?", None
            if texts[f] is None:
                if PurePosixPath(f).suffix.lower() not in DATA:
                    unread.append(f)
        about = self.plain("\n".join(t for g, t in texts.items() if t and PurePosixPath(g).suffix.lower() in (".md", ".markdown", ".mdc"))[:400_000])  # 숨긴 글과 명령은 설명이 아니다
        done = set()
        while left := [f for f in texts if f not in done]:
            for f in left:
                done.add(f)
                if texts[f] is None:
                    continue
                self.calls = []
                if not self.read(f, texts[f], kind, about):
                    unread.append(f)
                for x in self.calls:
                    if x not in sums and len(sums) < MAX_FILES:
                        sums[x], texts[x] = hashlib.sha256((self.root / x).read_bytes()).hexdigest(), self.text(x)
                        unread += [x] * (texts[x] is None)
        whole = hashlib.sha256("".join(f"{f}\0{x}\n" for f, x in sorted((sums | links).items())).encode("utf-8", "surrogateescape")).hexdigest()
        return {"path": head, "kind": kind, "digest": whole, "files": {f: x[:16] for f, x in sorted(sums.items())}, "unread": sorted(set(unread)), "unclear": sum(self.unclear.get(f, 0) for f in sums)}

    def is_script(self, f, text):
        return PurePosixPath(f).suffix.lower() in SCRIPT or text.startswith("#!") or PurePosixPath(f).name.lower() in ("makefile", "justfile", "dockerfile")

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
                self.lines(f, text, "명령", about)
        elif not script and end in (".json", ".yaml", ".yml", ".toml", ".csv", ".xml", ".html", ".css", ".svg", ".lock", ".xsd", ".jsonl", ".tpl", ".j2", ".tmpl"):
            for m in re.finditer(r'"(?:pre|post)?install"\s*:\s*"((?:[^"\\]|\\.)+)"', text) if p.name == "package.json" else ():
                n = text.count("\n", 0, m.start()) + 1
                self.add("ai-auto-run", f, n, "LOW", "설치할 때 실행됨", m[1])
                self.command(f, n, m[1], about)
            if end == ".toml" and DEFINED.fullmatch(f):
                self.lines(f, text, "글", about)
        else:
            if end in PROSE and not script:
                self.front(f, text)
            self.lines(f, text, "명령" if script else "글", about)
            if script and kind == "스킬" and not ONLINE.search(about) and (m := next(((n, row) for n, row, what in pieces(text, "명령") if what == "명령" and NETWORK.search(row[:6000])), None)):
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
