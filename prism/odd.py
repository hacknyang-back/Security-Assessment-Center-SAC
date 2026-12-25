"""Gitleaks가 말없이 건너뛰는 글 파일을 찾아, 읽을 수 있는 모양으로 바꿔 적는다. 대상의 파일을 읽으므로 서버 밖의 프로세스에서만 부른다.
Gitleaks 8.30.1은 이름에 .tar나 .br 같은 글자가 있거나(Directory.Build.targets, config.branding.json), 첫 글자가 MZ나 %!이거나, UTF-16으로 적힌 파일을
압축 파일이나 실행 파일로 보고 건너뛴다. 오류도 남기지 않아 0건과 구분되지 않는다. 진짜 이진 파일은 여기서도 보지 않는다(docs/TO_VERIFY.md).
부르는 법: python -I odd.py dir 폴더 새폴더 | git 저장소 새폴더. 답: {"files": {번호: [위치, 앞에 넣은 줄 수] 또는 [[커밋, 위치], …]}, "left": 너무 커서 보지 못한 수}"""
import hashlib
import hmac
import json
import os
import re
import resource
import shutil
import subprocess
import sys
import tempfile
import unicodedata
from pathlib import Path

PACKED = re.compile(rb"(?i)\.(?=7z|br|bz2|gz|lz|mz|rar|s2|sz|tar|xz|zip|zst|zz)")
HEADS = re.compile(rb"MZ|[CF]WS|%!|%PDF|\{\\rtf|SQLi|Cr24|!<ar|LZIP|Rar!|PK|BZh|\x7fELF|MSCF|ISc\(|wOF[F2]|REGF|dex\n|xar!|\x1f|\xca\xfe\xba\xbe")
LATE = ((257, b"ustar"), (128, b"DICM"), (32769, b"CD001"))  # 첫 글자가 아니라 이 자리의 글자로 알아보는 형식(tar, DICOM, ISO)
HEAD, BIG, ROOM = 33_000, 100_000_000, 1 << 30  # 보는 앞부분, 이력에서 글 파일 하나의 한도, 바꿔 적는 파일 모두의 한도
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


def words(ask, roots):
    """앞에서 찾은 비밀값이 다른 모양으로 남아 있는 곳. 원문은 저장하지 않았으므로, 파일의 낱말마다 프로젝트의 키로 지문을 만들어 견준다."""
    given = json.loads(Path(ask).read_text())
    key, want, out = bytes.fromhex(given["key"]), set(given["tags"]), []
    seen, none = {}, set()
    for root in map(os.fsencode, roots):
        for d, _, names in os.walk(root):
            for name in names:
                with open(os.path.join(d, name), "rb") as f:
                    data = f.read()
                if code := wide(data[:HEAD]):
                    data = data.decode(code, "replace").encode("utf-8", "replace")
                here = set()
                for x in spell(data):
                    if x in none:
                        continue
                    if (t := seen.get(x) or hmac.digest(key, x, "sha256").hex()[:16]) not in want:
                        if len(none) < 500_000:
                            none.add(x)
                    elif t not in here:
                        seen[x] = t
                        here.add(t)
                        out.append([os.fsdecode(os.path.join(d, name)), data.count(b"\n", 0, data.find(x)) + 1, t])
    return out


if __name__ == "__main__":
    how, source, *to_ = sys.argv[1:]
    resource.setrlimit(resource.RLIMIT_CPU, (600, 600))  # 서버가 먼저 꺼져도 혼자 계속 돌지 않는다
    if how != "git":  # Git은 저장소를 통째로 주소 공간에 올리므로 여기서 묶지 않는다. 쓰는 메모리는 tools.run이 본다
        resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    json.dump(words(source, to_) if how == "words" else folder(source, *to_) if how == "dir" else history(source, *to_), sys.stdout)
