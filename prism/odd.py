"""Gitleaks가 말없이 건너뛰는 글 파일을 찾아, 읽을 수 있는 모양으로 바꿔 적는다. 대상의 파일을 읽으므로 서버 밖의 프로세스에서만 부른다.
Gitleaks 8.30.1은 이름에 .tar나 .br 같은 글자가 있거나(Directory.Build.targets, config.branding.json), 첫 글자가 MZ나 %!이거나, UTF-16으로 적힌 파일을
압축 파일이나 실행 파일로 보고 건너뛴다. 오류도 남기지 않아 0건과 구분되지 않는다. 진짜 이진 파일은 여기서도 보지 않는다(docs/TO_VERIFY.md).
부르는 법: python -I odd.py dir 폴더 새폴더 | git 저장소 새폴더. 답: {"files": {번호: [위치, 앞에 넣은 줄 수] 또는 [[커밋, 위치], …]}, "left": 너무 커서 보지 못한 수}"""
import base64
import hashlib
import json
import os
import re
import resource
import shutil
import subprocess
import sys
import tempfile
import time
import unicodedata
from pathlib import Path

PACKED = re.compile(rb"(?i)\.(?=7z|br|bz2|gz|lz|mz|rar|s2|sz|tar|xz|zip|zst|zz)")
HEADS = re.compile(rb"MZ|[CF]WS|%!|%PDF|\{\\rtf|SQLi|Cr24|!<ar|LZIP|Rar!|PK|BZh|\x7fELF|MSCF|ISc\(|wOF[F2]|REGF|dex\n|xar!|\x1f|\xca\xfe\xba\xbe")
LATE = ((257, b"ustar"), (128, b"DICM"), (32769, b"CD001"))  # 첫 글자가 아니라 이 자리의 글자로 알아보는 형식(tar, DICOM, ISO)
HEAD, BIG, ROOM = 33_000, 100_000_000, 1 << 30  # 보는 앞부분, 이력에서 글 파일 하나의 한도, 바꿔 적는 파일 모두의 한도
PIECE, PAD = 100_000, 14_336  # 점검기는 이보다 큰 파일을 나누어 읽는다. 빈 줄이 25KB 넘게 없으면 약 28KB마다 아무 데서나 자르므로, 자르는 자리가 절반씩 어긋나게 앞을 채운 사본을 한 번 더 본다
WORD = 10  # 비밀값으로 볼 낱말의 가장 짧은 길이
WORDS = re.compile(rb"(?<![^\s\"'`,;<>()\[\]{}])[^\s\"'`,;<>()\[\]{}]{10,2000}(?![^\s\"'`,;<>()\[\]{}])")  # 이 글자들로 나눈 낱말


def written(text):
    """사람이 적은 글로 보이는가. 이진 파일을 글로 풀면 조종 글자, 정해지지 않은 글자, 짝이 없는 조각이 섞인다."""
    odd = sum(c < " " and c not in "\t\r\n\f\x1b" or c == "\ufffd" or c > "\x7f" and unicodedata.category(c) in ("Cn", "Co", "Cs") for c in text)
    return odd * 50 <= len(text)


def wide(head):
    """UTF-16이나 UTF-32로 적힌 글인가. 표시(BOM)가 없으면 두 방향으로 풀어 보고, 글로 보이면서 영문이나 줄바꿈이 어느 만큼 있는 쪽으로 정한다."""
    if head[:4] in (b"\xff\xfe\0\0", b"\0\0\xfe\xff"):
        return "utf-32"
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "utf-16"
    if b"\0" not in head or len(head) < 16:
        return None
    head = head[: min(len(head), 8192) // 4 * 4]
    some = lambda *at: all(head[n::4].count(0) * 80 >= len(head) for n in at)  # noqa: E731. 이 자리에 빈 바이트가 어느 만큼은 있는가. 압축한 파일을 모두 풀어 보면 느리다
    for code in ["utf-32-le"] * some(1, 2, 3) + ["utf-32-be"] * some(0, 1, 2) + ["utf-16-le"] * some(1, 3) + ["utf-16-be"] * some(0, 2):
        text = head[:-4].decode(code, "replace")
        if sum(" " <= c < "\x7f" or c in "\r\n\t" for c in text) * 20 >= len(text) and written(text):
            return code
    return None


def long_run(data):
    """빈 줄 없이 25KB 넘게 이어지는 곳이 있는가. 없으면 점검기는 언제나 빈 줄에서 자른다."""
    last = 0
    for m in re.finditer(rb"\n[ \t\r]*\n", data):
        if m.start() - last > 24_000:
            return True
        last = m.end()
    return len(data) - last > 24_000


def folder(root, out):
    files, room, n, left = {}, ROOM, 0, 0
    root = os.fsencode(root)
    for d, _, names in os.walk(root):
        for name in names:
            p = os.path.join(d, name)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            with open(p, "rb") as f:
                head = f.read(HEAD)
                code, marked = wide(head), HEADS.match(head) or any(head[at:].startswith(x) for at, x in LATE)
                if not head or not code and (not marked and not PACKED.search(name) or b"\0" in head and not written(head[:8192].decode("latin-1"))):
                    if os.fstat(f.fileno()).st_size > PIECE and b"\0" not in head and long_run(data := head + f.read()):
                        to = os.path.join(os.fsencode(out), b"s%d" % n)
                        os.mkdir(to)
                        with open(os.path.join(to, name), "wb") as g:
                            g.write(b"\n" * PAD + data)
                        files[f"s{n}"] = [os.fsdecode(os.path.relpath(p, root)), PAD]
                        n += 1
                    continue  # 그대로 읽는 파일이거나 진짜 이진 파일
                if (room := room - os.fstat(f.fileno()).st_size) < 0:
                    left += 1
                    continue
                data = head + f.read()
            shift = int(not code and bool(marked))
            to = os.path.join(os.fsencode(out), str(n).encode())
            os.mkdir(to)
            with open(os.path.join(to, PACKED.sub(b"_", name)), "wb") as f:
                f.write(data.decode(code, "replace").encode("utf-8", "replace") if code else b"\n" * shift + data)
            files[str(n)] = [os.fsdecode(os.path.relpath(p, root)), shift]
            n += 1
    return {"files": files, "left": left}


def history(bare, out):
    """이력의 모든 파일 내용에서 UTF-16으로 적힌 것. Git은 이런 파일을 이진 파일로 보고 내용을 보여 주지 않는다.
    이름(secret.yaml, nuget.config)을 보는 규칙이 있어, 그 내용이 쓰인 이름마다 하나씩 적는다."""
    git = ["git", "--git-dir", bare]
    rows = subprocess.run([*git, "cat-file", "--batch-all-objects", "--unordered", "--batch-check=%(objecttype) %(objectname)"], capture_output=True, check=True).stdout
    odd, room, left = {}, ROOM, 0
    with tempfile.TemporaryFile() as asks:
        asks.write(b"".join(x[5:] + b"\n" for x in rows.split(b"\n") if x.startswith(b"blob ")))
        asks.seek(0)
        with subprocess.Popen([*git, "cat-file", "--batch"], stdin=asks, stdout=subprocess.PIPE, bufsize=1 << 20) as p:
            while line := p.stdout.readline():
                oid, _, size = line.split()
                size = rest = int(size)
                head = p.stdout.read(min(size, HEAD))
                rest -= len(head)
                code = wide(head)
                if code and size <= BIG and room >= size:
                    data, rest, room = head + p.stdout.read(rest), 0, room - size
                    odd[oid.decode()] = str(len(odd))
                    to = Path(out, odd[oid.decode()])
                    to.mkdir()
                    to.joinpath("a").write_bytes(data.decode(code, "replace").encode("utf-8", "replace"))
                else:
                    left += bool(code) or size > BIG and b"\0" not in head
                while rest:
                    rest -= len(p.stdout.read(min(rest, 1 << 20))) or sys.exit(1)
                p.stdout.read(1)
        if p.returncode:
            sys.exit(1)
    files = {}
    if odd:  # 그 내용이 처음 나온 커밋과 위치
        log = subprocess.run([*git, "log", "--all", "--full-history", "-m", "--reverse", "--raw", "-z", "--no-abbrev", "--no-renames", "--format=%x01%H"], capture_output=True, check=True).stdout
        commit, rows, where = "", iter(log.split(b"\0")), {}
        for x in rows:
            x = x.lstrip(b"\n")
            if x.startswith(b"\x01"):
                commit, _, x = x[1:].partition(b"\n")
                x = x.lstrip(b"\n")
            if x.startswith(b":"):
                path, oid = next(rows, b""), x.split(b" ")[3].decode()
                if oid in odd:
                    where.setdefault(odd[oid], {}).setdefault(path, commit.decode())
        for n in odd.values():
            for path, commit in where.get(n, {b"a": None}).items():  # 태그가 바로 가리키는 내용은 커밋도 이름도 없다
                name = PACKED.sub(b"_", path.rpartition(b"/")[2])
                to = os.path.join(os.fsencode(out), n.encode() + b"-" + hashlib.sha256(name).hexdigest()[:16].encode())
                if not os.path.isdir(to):
                    os.mkdir(to)
                    os.link(os.path.join(os.fsencode(out), n.encode(), b"a"), os.path.join(to, name))
                files.setdefault(os.fsdecode(os.path.basename(to)), []).append([commit, os.fsdecode(path) if commit else "(위치를 알 수 없음)"])
            shutil.rmtree(Path(out, n))
    return {"files": files, "left": left}


EDGE = b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"


def spell(data):
    """글에서 비밀값일 수 있는 낱말들을 하나씩. 따옴표 안의 글, 빈칸 등으로 나눈 낱말, 그 낱말을 = : @ / 로 다시 나눈 조각.
    값의 앞뒤에 글자가 붙은 것도 본다: ${DB_PASSWORD:-값}, mysqldump -p값, '비밀번호는 값입니다', 문장 끝의 '값.'"""
    for q in (b'"', b"'", b"`"):
        for m in re.finditer(b"(?=" + q + b"([^" + q + rb"\r\n]{10,500})" + q + b")", data):
            yield m[1]
    for m in WORDS.finditer(data):
        x = m[0]
        parts = {x, x.partition(b"=")[2], x.partition(b":")[2], *re.split(rb"[=:@/&?#|\\]", x), *re.split(rb"[^A-Za-z0-9]+", x), *re.split(rb"[\x80-\xff]+", x)}
        for y in parts | {y.strip(EDGE) for y in parts} | {y[2:] for y in parts if y[:1] == b"-" and y[1:2].isalpha()}:
            if WORD <= len(y) <= 500:
                yield y


GLUE = re.compile(rb"[ \t\r\n]*(?:[+.&~]|\|\||\\)?[ \t\r\n]*")  # 두 글을 하나로 잇는 것: "ab" + "cd", 'ab' . 'cd', "ab" "cd"
VALUE = re.compile(rb"(?m)^[^=:\r\n]{1,80}[=:][ \t]*([^\s\"'`#]{3,490})[ \t]*\r?$")  # .env나 YAML에 따옴표 없이 적은 값
TEXT = re.compile(rb""""[^"\n]{1,500}"|'[^'\n]{1,500}'|`[^`\n]{1,500}`""")
PACK = re.compile(rb"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{14,}={0,2}")
MIX = re.compile(rb"(?<![A-Za-z0-9])(?=[A-Za-z]{0,99}[0-9])(?=[0-9]{0,99}[A-Za-z])[A-Za-z0-9]{11,100}(?![A-Za-z0-9])")
TRIES, WIDEST, SPENT = 30_000_000, 1 << 20, 120  # 앞뒤를 하나씩 떼어 보는 횟수, 나누어 적은 것 등을 보는 파일의 크기, 쓴 시간(초)의 한도. 넘으면 이런 모양만 보지 않는다. 그대로 적힌 값은 끝까지 찾는다
LINE = rb"[ \t]*[A-Za-z0-9+/]{16,}={0,2}[ \t]*"
ENDS = [x + b"PRIVATE KEY-----" for x in (b"", b"RSA ", b"EC ", b"DSA ", b"OPENSSH ", b"ENCRYPTED ")]
BODY = re.compile(rb"(?m)^[ \t]*[A-Za-z0-9+/]{40,}={0,2}[ \t]*(\r?\n)(?:" + LINE + rb"\r?\n|[ \t]*[A-Za-z0-9+/]{1,15}={0,2}[ \t]*\r?\n(?=[ \t]*(?:-----END|[^A-Za-z0-9+/ \t]|\r?\n|\Z)))*([ \t]*-----END [A-Z ]*PRIVATE KEY-----)?")
FLAT = re.compile(rb"[A-Za-z0-9+/]{40,}={0,2}(?:(?:\\r)?\\n[A-Za-z0-9+/]+={0,2})*(\\r\\n|\\n)?(-----END [A-Z ]*PRIVATE KEY-----)?")  # 문자열 한 줄에 \\n으로 적은 것


def body(key):
    """개인키의 본문 줄들. **모두** 있어야 열쇠가 남은 것이다. 첫 줄은 같은 종류의 열쇠가 모두 같을 수 있고(OpenSSH), 앞쪽이나 뒤쪽 몇 줄은 공개키에도 그대로 들어 있다."""
    rows = [x.strip() for x in re.split(rb"\\r|\\n|[\r\n]", key) if re.fullmatch(LINE, x)]
    return set(rows) if any(len(x) >= 40 for x in rows) else set()


def packed(value):
    """이 값을 base64로 적은 글에 언제나 들어 있는 조각들. 앞에 무엇이 붙는가(app:값)에 따라 세 가지다."""
    out = set()
    for n, skip in ((0, 0), (1, 2), (2, 3)):
        x = base64.b64encode(b"\0" * n + value)[skip:(n + len(value)) * 8 // 6]
        out |= {x, x.translate(bytes.maketrans(b"+/", b"-_"))}
    return {x for x in out if len(x) >= 11}


def joined(data):
    """나누어 적은 값을 이은 것과 그 자리: "ab" + "cd", 가까이 있는 두 글(a = "ab", b = "cd"), 이어진 두 줄의 값."""
    for q in (b'"', b"'", b"`"):
        at = [m.start() for m in re.finditer(q, data)]
        part = lambda n: data[at[n] + 1:at[n + 1]] if n + 1 < len(at) and 1 < at[n + 1] - at[n] <= 500 else None  # noqa: E731
        for n in range(len(at) - 3):
            if not (one := part(n)) or b"\n" in one:
                continue
            whole, k = one, n
            while k < n + 12 and k + 2 < len(at) and at[k + 2] - at[k + 1] <= 80 and GLUE.fullmatch(data, at[k + 1] + 1, at[k + 2]) and (more := part(k + 2)) and len(whole) <= 500:
                whole, k = whole + more, k + 2
                yield whole, at[n]
                if re.search(rb"[=:@/ ]", whole):
                    yield from ((x, at[n]) for x in spell(b" " + whole + b" "))
            for k in (2, 4, 6):
                if n + k + 1 < len(at) and at[n + k] - at[n] <= 1000 and (two := part(n + k)) and min(len(one), len(two)) >= 3 and not re.search(rb"\s", one + two):
                    yield one + two, at[n]
                    yield two + one, at[n]
    ends, whole = [(m.start(), m.end(), m[0][1:-1]) for m in TEXT.finditer(data)], b""
    for (_, last, one), (begin, _, two) in zip(ends, ends[1:]):  # 따옴표의 종류가 달라도: "ab" + 'cd'
        whole = (whole or one) + two if begin - last <= 80 and len(whole) <= 500 and GLUE.fullmatch(data, last, begin) else b""
        if whole:
            yield whole, begin
    rows = [(m[1], m.start()) for m in VALUE.finditer(data)]
    for n, (one, at) in enumerate(rows):
        for two, _ in rows[n + 1:n + 4]:
            yield one + two, at
            yield two + one, at


NAMED = re.compile(rb"""(?<![\w.])([A-Za-z_]\w{0,60})["']?[ \t]*(?::[ \t]*\w{1,20}[ \t]*)?(?::=|=>|=|:)[ \t]*[bruf]{0,2}(?:(["'`])([^"'`\r\n]{3,500})\2|([^\s"'`#;,(){}\[\]]{3,500})[ \t]*(?=[\r\n;]|\Z))""")
HOLE = re.compile(rb"""[$#]?\{\{?[ \t]*([A-Za-z_]\w{0,60})(?:![rsa])?[ \t]*\}\}?|\$([A-Za-z_]\w{0,60})|(%s|\{\d?\})""")
GIVEN = re.compile(rb"""[ \t]*(?:%|\.format)[ \t]*\(?([\w \t,]{1,300})""")


def filled(data):
    """변수를 끼워 넣어 만든 글과 그 자리: a = "앞"; f"{a}뒤", "${A}뒤", "%s뒤" % a. 같은 파일에서 정한 변수만 본다."""
    if not HOLE.search(data):
        return
    values, budget = {}, 200_000
    for m in NAMED.finditer(data):
        if len(have := values.setdefault(m[1], [])) < 5:
            have.append(m[3] or m[4])
    lines = [(m.start(), m.end(), m[0].strip().rpartition(b"=")[2]) for m in re.finditer(rb"(?m)^[^\n]{1,500}[$][^\n]{0,500}$", data)]  # 따옴표가 없는 셸과 .env
    for begin, end, body in [*((m.start(), m.end(), m[0][1:-1]) for m in TEXT.finditer(data)), *lines]:
        holes = list(HOLE.finditer(body))[:8]
        if not holes or budget <= 0:
            continue
        given = GIVEN.match(data, end) if any(h[3] for h in holes) else None
        rest = iter(re.findall(rb"[A-Za-z_]\w*", given[1]) if given else ())
        made, last = [b""], 0
        for h in holes:
            name = h[1] or h[2] or next(rest, b"")
            made = [x + body[last:h.start()] + v for x in made for v in values.get(name) or [b""]][:25]
            last = h.end()
        for x in made:
            whole = x + body[last:]
            budget -= len(whole)
            yield whole, begin
            yield from ((y, begin) for y in spell(b" " + whole + b" "))


def unpacked(data):
    """base64로 적은 글을 푼 것. 푼 것이 글이 아니면 값이 아니다."""
    for m in PACK.finditer(data):
        x = m[0].rstrip(b"=").translate(bytes.maketrans(b"-_", b"+/"))
        if len(x) % 4 != 1:
            text = base64.b64decode(x + b"=" * (-len(x) % 4))
            if text.isascii() and re.fullmatch(rb"[\t\r\n -~]+", text):
                yield text, m.start()
                yield text.strip(), m.start()
                yield from ((y, m.start()) for y in spell(b" " + text + b" "))


DASHED = re.compile(rb"(?<![\w.+/=~-])(?=[\w.+/=~-]{0,99}[0-9])(?=[\w.+/=~-]{0,99}[A-Za-z])(?=[A-Za-z0-9]{0,99}[_.+/=~-])[\w.+/=~-]{11,120}(?![\w.+/=~-])")


def trimmed(data, done, left):
    """값의 앞뒤에 영문이나 숫자가 바로 붙은 것: 한쪽이면 얼마든지, 양쪽이면 여덟 글자까지 떼어 본다. 글자와 숫자가 섞인 낱말만 본다."""
    for m in MIX.finditer(data):
        x = m[0]
        if x in done or left[0] <= 0:
            continue
        if len(done) < 500_000:
            done.add(x)
        n = len(x)
        for a in range(n - WORD + 1):
            for b in range(n, a + WORD - 1, -1) if a == 0 else range(n, max(a + WORD - 1, n - 9), -1) if a <= 8 else (n,):
                left[0] -= 1
                yield x[a:b], m.start()
    for m in DASHED.finditer(data):  # -나 _가 든 값. 이런 낱말은 흔하므로 앞뒤로 여덟 글자까지만 뗀다
        if (x := m[0]) in done or left[0] <= 0:
            continue
        if len(done) < 500_000:
            done.add(x)
        for a in range(min(9, len(x) - WORD + 1)):
            for b in range(len(x), max(a + WORD - 1, len(x) - 9), -1):
                left[0] -= 1
                yield x[a:b], m.start()


def rebuilt(data):
    """머리말이나 꼬리말을 지운 개인키를 원래 모양으로 되돌린 것. 어떤 종류였는지 모르므로 여섯 가지를 모두 만들어 본다."""
    for m in [*BODY.finditer(data), *FLAT.finditer(data)] if re.search(rb"[A-Za-z0-9+/]{40}", data) else ():
        end, line = m[2], m[1] or b"\\n"
        text = m[0] if not end else m[0][:-len(end)]
        text, pad = text.rstrip(b"\r\n") if m.re is BODY else text.removesuffix(m[1] or b""), re.match(rb"[ \t]*", text)[0]
        flat = b"".join(re.split(rb"\\r|\\n|\s", text))  # 들여 쓰거나 한 줄로 이었으면 처음의 모양을 모른다. 열쇠를 만드는 도구가 줄을 나누는 길이로 다시 나눈다
        for kind in ENDS if not end else (end.strip()[9:],):
            yield b"-----BEGIN " + kind + line + text + line + pad + b"-----END " + kind, m.start()
            for wide_ in (64, 70):
                yield b"\n".join([b"-----BEGIN " + kind, *(flat[n:n + wide_] for n in range(0, len(flat), wide_)), b"-----END " + kind]), m.start()


def words(ask, roots):
    """앞에서 찾은 비밀값이 다른 모양으로 남아 있는 곳. 원문은 저장하지 않았으므로, 파일의 낱말마다 프로젝트의 키로 지문을 만들어 견준다.
    raw는 원문을 아는 값(이력에 있는 것)이다. 그대로 적힌 것과 base64는 부른 쪽이 grep으로 찾고, 여기서는 나누어 적은 것만 본다."""
    given = json.loads(Path(ask).read_text())
    key, want, out = bytes.fromhex(given["key"]), set(given["tags"]), []
    raw = {x.encode("utf-8", "surrogateescape"): t for x, t in given.get("raw") or ()}
    first, last = (hashlib.sha256(bytes(b ^ n for b in (key if len(key) <= 64 else hashlib.sha256(key).digest()).ljust(64, b"\0"))) for n in (0x36, 0x5C))
    seen, none, done, left = {}, set(), set(), [TRIES]

    def tag(x):  # hmac.digest(key, x, "sha256")와 같다. 열쇠를 한 번만 섞어 두 배 빠르다
        a, b = first.copy(), last.copy()
        a.update(x)
        b.update(a.digest())
        return b.hexdigest()[:16]
    for root in map(os.fsencode, roots):
        for d, _, names in os.walk(root):
            for name in names:
                with open(os.path.join(d, name), "rb") as f:
                    data = f.read()
                if code := wide(data[:HEAD]):
                    data = data.decode(code, "replace").encode("utf-8", "replace")
                here = set()

                def add(t, at):
                    if t not in here:
                        here.add(t)
                        out.append([os.fsdecode(os.path.join(d, name)), data.count(b"\n", 0, at) + 1, t])
                for x in spell(data) if want else ():
                    if x in none:
                        continue
                    if (t := seen.get(x) or tag(x)) not in want:
                        if len(none) < 500_000:
                            none.add(x)
                    elif t not in here:
                        seen[x] = t
                        add(t, data.find(x))
                if b"\0" in data[:8192] or len(data) > WIDEST or time.process_time() > SPENT:
                    continue  # 진짜 이진 파일에는 사람이 나누어 적은 글이 없다
                for x, at in (y for part in (joined(data), filled(data)) for y in part):
                    if WORD <= len(x) <= 500 and (t := raw.get(x) or want and tag(x)) and (x in raw or t in want):
                        add(t, at)
                for x, at in (y for part in (unpacked(data), trimmed(data, done, left), rebuilt(data)) for y in part) if want else ():
                    if len(x) >= WORD and (t := tag(x)) in want:
                        add(t, at)
    return out


if __name__ == "__main__":
    how, source, *to_ = sys.argv[1:]
    resource.setrlimit(resource.RLIMIT_CPU, (600, 600))  # 서버가 먼저 꺼져도 혼자 계속 돌지 않는다
    if how != "git":  # Git은 저장소를 통째로 주소 공간에 올리므로 여기서 묶지 않는다. 쓰는 메모리는 tools.run이 본다
        resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    json.dump(words(source, to_) if how == "words" else folder(source, *to_) if how == "dir" else history(source, *to_), sys.stdout)
