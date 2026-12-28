"""점검 실행: 받은 소스, Git 이력, docker save 이미지 파일을 고정된 점검기로 읽기만 한다.
대상은 신뢰하지 않는다. 대상의 코드를 실행·빌드하지 않고, 의존성을 설치하지 않으며, 대상의 점검 설정과 예외 주석을 따르지 않는다.
비밀값 원문은 메모리에서 프로젝트별 키로 HMAC을 만든 뒤 버린다. 저장·출력·로그에 원문이 없다."""
import base64
import functools
import hashlib
import hmac
import io
import itertools
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
import threading
import time
import zipfile
from bisect import bisect_right
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from . import config, context, deps, image, odd, places, rules, skills, tools
from .image import bad_name  # noqa: F401 - service.py와 outside.py도 여기서 가져간다
from .mask import mask, mask_line, mask_path

EXCLUDE_DIRS = {"node_modules", "__pycache__", "dist", "build", ".next", ".nuxt", "target", ".tox",
                ".mypy_cache", ".pytest_cache", ".gradle", ".cache"}
MINE = {"dist", "build", "target", ".next", ".nuxt"}  # 그 가운데 내 코드가 옮겨질 수 있는 폴더
MADE = (".d", ".o", ".so", ".a", ".rlib", ".rmeta", ".class", ".map", ".pyc", ".bin", ".pack")  # 빌드가 만드는 파일
IGNORED_CONFIG = {".bandit"}  # 대상이 넣은 점검 설정. 따르지 않고 지운다
MAX_FILES, MAX_TOTAL, MAX_FILE = 100_000, 2 << 30, 50 << 20
MAX_UPLOAD_RATIO = 200
CRITICAL = ("aws", "gcp", "google", "azure", "private-key", "github", "gitlab", "slack", "stripe", "openai",
            "anthropic", "twilio", "sendgrid", "npm", "pypi", "heroku", "digitalocean", "hashicorp", "jwt")
LANG = {".py": "Python", ".js": "JavaScript·TypeScript", ".jsx": "JavaScript·TypeScript", ".ts": "JavaScript·TypeScript",
        ".tsx": "JavaScript·TypeScript", **dict.fromkeys((".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte"), "JavaScript·TypeScript"),
        **dict.fromkeys((".go", ".java", ".rb", ".php", ".cs", ".rs", ".kt", ".c", ".cc", ".cpp", ".h", ".swift", ".scala", ".lua", ".ps1", ".sh", ".bash"), "그 밖의 언어")}
JS_LOCKS = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}
PIP_FILES = [x for p in deps.PATTERNS for x in ("--file-patterns", "pip:" + p)]
HASHES = {32: "md5", 40: "sha1", 64: "sha256", 96: "sha384", 128: "sha512"}  # 16진수 글자 수로 본 해시의 종류
JS_CODE = re.compile(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+=(?:void|function|new|typeof|null|this|class|async|true|false)")
PROVE = 60  # 비밀값이 아님을 증명하는 데 쓰는 시간(초). 넘으면 비밀값으로 남긴다
REMERGE = (2, 35)  # git log --diff-merges=remerge가 생긴 Git 버전. Ubuntu 22.04의 Git은 2.34다
TIMEOUT = {"rules": 120, "image": 900, "git": 300, "gitleaks": 600, "trivy": 900, "bandit": 600, "context": 120, "deps": 60, "places": 60, "odd": 600, "skills": 120}


# 대상의 .gitattributes가 파일을 빼거나(export-ignore) 바꾸거나(filter 등) 이력에서 감추지(-diff) 못하게 덮는다. info/attributes가 가장 우선한다.
# diff를 켜서 NUL이 섞인 글자 파일도 이력에서 본다. Gitleaks가 원래 보지 않는 이진 형식만 뺀다.
ATTRIBUTES = "* -export-ignore -export-subst diff !text !eol !ident !filter !working-tree-encoding\n" + "".join(
    f"*.{x} !diff\n" for x in ("png jpg jpeg gif bmp tif tiff ico webp pdf zip gz tgz bz2 xz zst 7z rar jar war class so o a dll exe bin "
                               "wasm pyc woff woff2 ttf otf eot mp3 mp4 mov avi webm doc docx xls xlsx ppt pptx").split())
MAX_REFS = 200_000  # 브랜치와 태그 파일의 수


def long_list(path, most):
    """파일 목록이 most개보다 많거나, 그 수에 비해 너무 긴 zip인가. 이런 zip은 여는 것만으로 메모리를 다 쓴다. 목록을 읽기 전에 끝에 적힌 크기만 본다."""
    with open(path, "rb") as f:
        try:
            end = zipfile._EndRecData(f)  # 표준 라이브러리가 zip을 열 때 쓰는 함수
        except (OSError, zipfile.BadZipFile):
            return False  # 여는 쪽에서 손상으로 알린다
    return bool(end) and (end[zipfile._ECD_ENTRIES_TOTAL] > most or end[zipfile._ECD_SIZE] > most * 400)


class Stop(Exception):
    """한도를 넘었거나 입력이 잘못됨. 그 영역은 '확인 못 함'이 된다."""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def tag(key, value):
    return hmac.new(key, value.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()[:16]


LONE = re.compile("[\ud800-\udc7f\udd00-\udfff]")  # 짝이 없는 유니코드 조각. 파일 이름의 깨진 바이트(\udc80~\udcff)는 아래에서 따로 푼다
IGNORE_KEY = re.compile(rb":ignore(?=:)")  # Trivy 0.77.0은 trivy:나 tfsec: 뒤의 키:값 쌍 어디에 있든 ignore를 받는다(pkg/iac/ignore/parse.go)


def mark(f):
    """원문을 모르는 발견(다른 점검기의 가린 결과)을 가리키는 표시. 비밀값의 지문이 아니다."""
    return "m:" + hashlib.sha256(f["key"].encode()).hexdigest()[:14]


def reason(e):
    """점검하지 못한 이유를 사람이 읽을 말로."""
    if isinstance(e, Stop):
        return str(e.args[0])
    if isinstance(e, PermissionError):
        return "읽을 권한이 없음"
    return f"점검하지 못함({type(e).__name__}): 파일이 손상되었거나 지원하지 않는 형식"


def unbase(value):
    """값 안의 base64를 모두 푼 글. 쿠버네티스의 Secret은 규칙이 여러 줄을 한 값으로 적기도 한다."""
    out = []
    for word in re.findall(r"[A-Za-z0-9+/]{12,}={0,2}", str(value or ""))[:200]:
        try:
            out.append(base64.b64decode(word + "=" * (-len(word) % 4)).decode("utf-8", "ignore"))
        except ValueError:
            continue
    return "\n".join(out)


def safe_step(text):
    """이미지를 만든 명령. 빌드 인자와 환경 변수, 따옴표 안, 인증 옵션의 값은 지우고 어느 단계인지 알 만큼만 남긴다."""
    if m := re.search(r"(?:^|#\(nop\)\s+)(ENV|ARG|LABEL)\s", text):
        return f"{m[1]} " + " ".join(f"{k}=***" for k in re.findall(r"([\w.-]+)=", text[m.end():])[:20])
    if len(text) > 2000:  # 적는 것은 300자뿐이다. 긴 글을 통째로 바꾸면 서버가 오래 멈춘다. 잘린 낱말과 닫히지 않은 따옴표 뒤는 버린다
        text = re.sub(r"\S{1,2000}\Z", "", text[:2000])
        text = re.sub(r"\"[^\"]*(\"|\Z)|'[^']*('|\Z)", lambda m: m[0] if m[1] or m[2] else "", text)
    text = re.sub(r"\|\d+ .*?(?=/bin/\S*sh |/usr/bin/\S+ |$)", lambda m: "".join(f"{k}=*** " for k in re.findall(r"([\w.-]+)=", m[0])), text)
    for pat, new in ((r"\"[^\"]*\"|'[^']*'", "'***'"), (r"([\w.-]+)=(?!\*\*\*)\S+", r"\1=***"), (r"//[^/\s@]+@", "//***@"),
                     (r"(?i)(\s-[up]|\s--?[\w-]*(?:pass|token|secret|key|user|auth|cred)[\w-]*)\s+\S+", r"\1 ***"),
                     (r"(?<![\w+/=-])(?=[\w+/=-]*\d)[\w+/=-]{20,}", "***")):
        text = re.sub(pat, new, text)
    return text[:300]


GO_SUM = re.compile(rb"[^\s]+ v[^\s]+ h1:([A-Za-z0-9+/]{43}=)\r?")
OF_GO = "파일 전체가 Go 모듈의 체크섬 목록(go.sum)이고 이 값은 그 SHA-256임. 비밀값이 아님"


def go_sum(data):
    """go.sum에 적힌 체크섬들. 줄마다 '모듈 버전 h1:해시'뿐이고, 다른 줄이 하나라도 있으면 Go가 읽지 않는다. 파일 전체가 그 모양이 아니면 없다고 답한다.
    모듈의 이름과 버전 자리에 적은 값은 체크섬이 아니다."""
    out = set()
    for row in data.split(b"\n") if data and len(data) <= 5 << 20 else ():
        if row.strip():
            if not (m := GO_SUM.fullmatch(row)):
                return set()
            out.add(m[1].decode())
    return out


def outside_git(git):
    """.git이 폴더 밖을 읽게 하는가: 다른 저장소의 객체(alternates, commondir)나 링크. 훅은 읽지 않으므로 보지 않는다."""
    if os.path.islink(git):
        return "링크 .git"
    for name in ("commondir", "objects/info/alternates"):
        if os.path.lexists(git / name):
            return name
    for d, dirs, names in os.walk(git):
        if Path(d) == git and "hooks" in dirs:
            dirs.remove("hooks")
        if hit := next((n for n in dirs + names if os.path.islink(os.path.join(d, n))), None):
            return f"링크 {hit}"
    return None


def spots(rows):
    """값을 알 수 없는 자리를 글 하나로. 너무 많으면 코드의 자리는 규칙마다 합친다. 다 버리면 설정에서 정말 고친 것까지 확인하지 못한다."""
    text = lambda xs: lines("\t".join(map(str, x)) for x in xs)  # noqa: E731
    if (out := text(rows)) is not None:
        return out
    many = Counter()
    for kind, _, _, n, about in (x for x in rows if x[0] == "code"):
        many[about] += n
    return text([x for x in rows if x[0] != "code"] + [["code", "*.py", "너무 많아 규칙마다 합쳐 셈", n, about] for about, n in many.items()])


class OddGit(Exception):
    """대상의 .git을 읽을 수 없다. 이력만 확인하지 못하고 작업 폴더는 점검한다."""


def opened(path, most):
    """대상의 .git에 든 작은 파일을 연다. 링크나 파이프이거나 너무 크면 OddGit. 파이프를 그냥 열면 누가 쓸 때까지 서버가 멈춘다."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise OddGit(f"{path.name}: {reason(e)}") from e
    if not stat.S_ISREG((st := os.fstat(fd)).st_mode) or st.st_size > most:
        os.close(fd)
        raise OddGit(f"{path.name}의 모양이 이상함")
    return os.fdopen(fd, "rb")


def refs(git):
    """브랜치와 태그의 파일. Git이 브랜치로 보지 않는 이름(.DS_Store, x.lock)은 넘어간다."""
    return (p for p in (git / "refs").rglob("*") if not p.name.startswith(".") and not p.name.endswith(".lock") and not p.is_symlink() and not p.is_dir())


def object_format(git):
    """저장소가 쓰는 해시의 종류. 대상의 설정은 믿지 않고 브랜치에 적힌 커밋 번호의 길이로 정한다."""
    texts = []
    for p in (git / "HEAD", git / "packed-refs", *itertools.islice(refs(git), 50)):
        try:
            with opened(p, 200 << 20) or io.BytesIO() as f:
                texts += f.read(500).decode("ascii", "replace").split("\n")
        except OddGit:
            continue
    return "sha256" if any(re.match(r"[0-9a-f]{64}\b", x) for x in texts) else "sha1"


def lines(names, most=90_000):
    """이름 여럿을 글 하나로. 목록으로 두면 점검마다 쌓여 백업이 무거워진다. 너무 길면 None."""
    text = "\n".join(sorted(names))
    return text if len(text) <= most else None


def sketch(tree, key):
    """Git이 아닌 자료가 같은 프로젝트인지 견줄 견본: 파일 위치의 지문과 내용까지 넣은 지문에서 가장 작은 것들. 프로젝트의 키로 만들어, 비밀번호 한 줄뿐인 파일의 내용을 맞혀 볼 수 없다."""
    mark = lambda data: hmac.new(key, b"sketch\0" + data, hashlib.sha256).hexdigest()[:10]  # noqa: E731
    paths, same = [], []
    for rel, p in tree.walk():
        paths.append(mark(rel.encode("utf-8", "surrogateescape")))
        if 0 < p.stat().st_size <= 1 << 20:
            same.append(mark(rel.encode("utf-8", "surrogateescape") + b"\0" + p.read_bytes()))
    return {"paths": " ".join(sorted(paths)[:200]), "same": " ".join(sorted(same)[:200])}


def inside(top, path):
    """점검한 폴더 안의 위치. 한 단계 위에서 부른 점검기는 앞에 그 폴더의 이름을 붙인다."""
    return "." if path == top else str(path or "").removeprefix(f"{top}/")


def unquoted(text):
    """점검기가 기록에 적은 이름. 따옴표와 보이지 않는 글자는 \\를 붙여 적는다. 풀지 못하면 이름을 모르는 것으로 둔다."""
    try:
        return json.loads(f'"{text}"')
    except ValueError:
        return "?"


def where(f):
    """설정 발견이 가리키는 것의 이름. 줄 번호는 위에 주석 한 줄만 넣어도 바뀌고, 앞의 것을 지우면 뒤의 것이 그 줄에 온다."""
    return f.get("resource") or re.sub(r"\s+", " ", f.get("message") or f.get("title") or "")


def asked(tree, results):
    """Bandit의 발견마다 [번호, 규칙, 파일, 줄, 칸]."""
    return [[n, x["test_id"], Path(x["filename"]).relative_to(tree.root).as_posix(), x["line_number"], x["col_offset"]] for n, x in enumerate(results)]


def number(found):
    """이름이 같은 발견에 번호를 붙이고 모두 몇 개인지 적는다. 수가 달라지면 어느 것이 남았는지 알 수 없다(service.persist).
    점검기가 적는 순서는 돌릴 때마다 다를 수 있어(Trivy의 쿠버네티스 규칙) 파일에 나온 순서로 붙인다."""
    found = sorted(found, key=lambda f: (f["file"] or "", f["line"] or 0, f["key"], f["detail"] or ""))
    many, seen = Counter(f["key"] for f in found), Counter()
    for f in found:
        key = f["key"]
        seen[key] += 1
        f["twins"], f["key"] = many[key], key + (f"|{seen[key]}" if seen[key] > 1 else "")
    return found


class Tree:
    """대상 파일을 새 폴더에 안전하게 옮긴다. 링크·장치 파일은 버리고, 뺀 것과 건너뛴 것을 남긴다."""

    def __init__(self, root, keep_git=False, drop=EXCLUDE_DIRS):
        self.root, self.files, self.total, self.keep_git, self.drop = Path(root), 0, 0, keep_git, drop
        self.excluded, self.skipped, self.ignored = [], [], []
        self.blocked = []  # 열 수 없는 폴더와 파일. 그 안에 무엇이 있는지 모른다
        self.lost, self.hidden, self.more = set(), set(), False  # 건너뛴 곳 모두, 빼고 본 폴더에 든 파일의 이름, 너무 많아 다 적지 못했는가
        self.made = {self.root}  # 만든 폴더. 빈 파일 하나를 깊은 폴더에 두면 파일의 수만 세어서는 디스크를 다 쓴다
        self.links = {}  # 따라가지 않은 링크가 가리키는 곳(위치 → 적힌 글). 읽지는 않는다. 같은 저장소 안을 가리키는지 볼 때만 쓴다
        self.side = {}  # 사본에 넣지 않은 점검기 설정 파일(위치 → 따로 둔 사본). 비밀값은 여기서도 찾는다
        self.unseen = 0  # 내용을 보지 못한 파일 수(링크는 내용이 다른 곳에 있어 세지 않는다)
        self.root.mkdir(parents=True, exist_ok=True)

    def skip(self, rel, why):
        self.unseen += not why.startswith("링크")
        self.lost.add(rel)
        if len(self.skipped) < 500:
            self.skipped.append({"path": rel, "why": why})

    def link(self, rel, to):
        if len(self.links) < 5000:
            self.links[rel] = to[:1000]

    def hide(self, folder, name):
        """빼고 본 폴더에 든 파일. 앞에서 문제가 있던 파일이 이리로 옮겨졌으면 고친 것이 아니다. 남의 코드가 드는 폴더(node_modules 등)는 세지 않는다."""
        if folder in MINE and not name.endswith(MADE):
            self.hidden.add(name[:200])
            self.more |= len(self.hidden) > 5000

    def blind(self):
        """이번에 보지 못한 곳. 다음에 앞의 발견이 사라졌을 때, 정말 보고도 없었는지 가린다(findings.unseen)."""
        paths, names = lines(self.lost | set(self.excluded)), lines(self.hidden)
        return {"paths": paths or "", "names": names or "", "more": self.more or paths is None or names is None}

    def allow(self, rel, size):
        """이 파일을 넣어도 되는가. 개수·크기 한도를 넘으면 전체를 멈춘다."""
        parts = PurePosixPath(rel).parts
        if any(bad_name(p) for p in parts):
            self.skip(rel, "이상한 파일 이름")
            return None
        in_git = self.keep_git and ".git" in parts[:-1]  # 업로드한 zip의 .git은 새 복제본을 만드는 데만 쓰므로 그대로 둔다(브랜치 이름이 build/…일 수 있다)
        for i, p in enumerate(() if in_git else parts[:-1]):
            if p in self.drop or p == ".git":
                top = "/".join(parts[: i + 1])
                if p != ".git" and top not in self.excluded:
                    self.excluded.append(top)
                if p != ".git":
                    self.hide(p, parts[-1])
                return None
        if size > MAX_FILE and not in_git:
            self.skip(rel, f"파일이 {MAX_FILE >> 20}MB보다 큼")
            return None
        aside = parts[-1] in IGNORED_CONFIG and not in_git
        self.files += not aside
        self.total += size
        if self.files + len(self.side) > MAX_FILES or self.total > MAX_TOTAL:
            raise Stop("파일 수나 전체 크기 한도를 넘어 중단함")
        if aside:
            self.ignored.append(rel)
            self.side[rel] = self.root.parent.with_name(self.root.parent.name + "-side") / str(len(self.side))
            self.side[rel].parent.mkdir(parents=True, exist_ok=True)
            return self.side[rel]
        out = self.root.joinpath(*parts)
        up = out.parent
        while up not in self.made:
            self.made.add(up)
            up = up.parent
        if len(self.made) > MAX_FILES:
            raise Stop("폴더 수 한도를 넘어 중단함")
        out.parent.mkdir(parents=True, exist_ok=True)
        return out

    def copy_folder(self, src):
        """허용 폴더의 프로젝트를 복사한다. 링크를 따라가지 않으므로 폴더 밖을 읽지 않는다."""
        src = Path(src)
        stack = [""]
        while stack:
            rel_dir = stack.pop()
            try:
                it = os.scandir(src / rel_dir if rel_dir else src)
            except OSError as e:
                if not rel_dir:
                    raise
                self.skip(rel_dir, reason(e))
                self.blocked.append(rel_dir)
                continue
            with it:
                for e in sorted(it, key=lambda e: e.name):
                    rel = f"{rel_dir}/{e.name}" if rel_dir else e.name
                    if bad_name(e.name):
                        self.skip(rel, "이상한 파일 이름")
                    elif e.is_symlink():
                        self.skip(rel, "링크(따라가지 않음)")
                        self.link(rel, os.readlink(e.path))
                    elif e.is_dir(follow_symlinks=False):
                        if e.name == ".git":
                            continue
                        if e.name in EXCLUDE_DIRS or os.path.exists(os.path.join(e.path, "pyvenv.cfg")):
                            self.excluded.append(rel)
                            for n, (_, dirs, names) in enumerate(os.walk(e.path) if e.name in MINE else ()):
                                for x in names:
                                    self.hide(e.name, x)
                                if n > 5000 or self.more:
                                    self.more = True
                                    break
                        else:
                            stack.append(rel)
                    elif e.is_file(follow_symlinks=False):
                        try:
                            fd = os.open(e.path, os.O_RDONLY | os.O_NOFOLLOW)
                        except OSError as err:
                            self.skip(rel, reason(err))
                            self.blocked.append(rel)
                            continue
                        with os.fdopen(fd, "rb") as f:
                            if out := self.allow(rel, e.stat(follow_symlinks=False).st_size):
                                with open(out, "xb") as o:
                                    shutil.copyfileobj(f, o)
                    else:
                        self.skip(rel, "특수 파일")

    def add_zip(self, zpath):
        """업로드한 zip을 푼다. 절대 경로, '..', 링크, 압축 폭탄을 막는다."""
        if long_list(zpath, MAX_FILES):
            raise Stop("zip 안의 파일 수가 한도를 넘음")
        try:
            z = zipfile.ZipFile(zpath)
        except zipfile.BadZipFile as e:
            raise Stop("zip 파일이 아니거나 손상됨") from e
        with z:
            infos = z.infolist()
            if len(infos) > MAX_FILES:
                raise Stop("zip 안의 파일 수가 한도를 넘음")
            for i in infos:
                rel = i.filename
                p = PurePosixPath(rel)
                if p.is_absolute() or ".." in p.parts or re.match(r"^[A-Za-z]:", rel) or "\\" in rel:
                    self.skip(rel[:200], "폴더 밖을 가리키는 경로")
                    continue
                if i.is_dir():
                    continue
                if stat.S_ISLNK(i.external_attr >> 16):
                    self.skip(rel, "링크(따라가지 않음)")
                    continue
                if i.compress_size and i.file_size / i.compress_size > MAX_UPLOAD_RATIO and i.file_size > 10 << 20:
                    raise Stop("압축 비율이 비정상적으로 큼(압축 폭탄으로 보임)")
                out = self.allow(rel, i.file_size)
                if out:
                    with z.open(i) as f, open(out, "xb") as o:
                        left = i.file_size + 1
                        while chunk := f.read(min(1 << 20, left)):
                            left -= len(chunk)
                            if left <= 0:
                                raise Stop("압축을 푼 크기가 적힌 크기보다 큼")
                            o.write(chunk)

    def add_tar(self, path):
        """git archive 결과(tar)를 푼다. 일반 파일만 넣는다."""
        with tarfile.open(path, mode="r:") as t:
            for m in t:
                p = PurePosixPath(m.name)
                if p.is_absolute() or ".." in p.parts:
                    self.skip(m.name[:200], "폴더 밖을 가리키는 경로")
                elif m.issym() or m.islnk():
                    self.skip(m.name, "링크(따라가지 않음)")
                    self.link(m.name, m.linkname if m.issym() else "/")
                elif m.isfile():
                    out = self.allow(m.name, m.size)
                    if out:
                        with t.extractfile(m) as f, open(out, "xb") as o:
                            shutil.copyfileobj(f, o)

    def walk(self):
        for dirpath, _, names in os.walk(self.root):
            for n in names:
                p = Path(dirpath, n)
                yield p.relative_to(self.root).as_posix(), p

    def summary(self):
        return {"files": self.files, "bytes": self.total, "excluded": sorted(self.excluded),
                "skipped": self.skipped, "ignored_config": self.ignored}


class Scan:
    """한 번의 점검. areas에 영역별 상태를, findings에 정규화한 발견을 모은다."""

    def __init__(self, key, cancel=None, progress=None, work=None, before=None, packages=None):
        self.key, self.cancel = key, cancel or threading.Event()
        self.packages = packages  # 앞 점검에서 문제가 나온 패키지의 이름. None이면 모름
        self.before, self.sha = before or {}, "sha1"  # 앞 점검에서 찾은 비밀값의 지문 → (규칙, 중요한가). 원문이 이력에 없는 자료에서 모양만 바뀐 것을 찾는다
        self.progress = progress or (lambda step, state: None)
        base = Path(work or config.path("tmp"))
        base.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.ws = Path(tempfile.mkdtemp(prefix="scan-", dir=base))
        self.empty = self.ws / "empty"
        self.empty.mkdir()
        self.env = tools.clean_env(self.ws)
        self.areas, self.findings, self.review, self.secrets, self.critical, self.declared = {}, [], [], {}, set(), None
        self.trouble = ""  # Gitleaks가 끝까지 돌았지만 일부를 읽지 못했을 때의 이유
        self.kept = set()  # 이번에도 있는 설정 파일, 자원, 서비스의 표시(places.note)
        self.vague = []  # 읽었지만 값을 알 수 없는 설정(places.py, rules.py). 끝까지 세지 못했으면 None
        self.known = {}  # 찾은 원문 → (규칙, 중요한가). 이력의 값이 지금의 소스에 다른 모양으로 남아 있는지 볼 때 쓰고 저장하지 않는다
        self.remade = {}  # 바꿔 적은 파일이 든 폴더 → 원래 위치와 앞에 넣은 줄 수. 지금의 소스에 남은 값을 찾을 때 함께 본다
        self.raw = set()  # 찾은 원문. 다른 점검기의 설명에 섞인 것을 지우는 데만 쓰고 저장하지 않는다
        self.input = {}

    # ---- 실행 도우미
    def area(self, name, status, reason="", **info):
        self.areas[name] = {"status": status, "reason": reason, **info}
        self.progress(name, status)

    def tool(self, name):
        c = tools.check(name)
        if c["status"] != "ok":
            raise Stop({"missing": f"{name} 없음", "hash_mismatch": f"{name} 해시 불일치: 실행 거부"}[c["status"]])
        return c

    def run(self, argv, kind, **more):
        if self.cancel.is_set():
            raise Stop("사용자가 취소함")
        return tools.run(argv, timeout=TIMEOUT[kind], cancel=self.cancel, cwd=self.ws, env=self.env, **more)

    def git(self, *args, git_dir=None, **more):
        base = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "protocol.file.allow=always",
                "-c", "transfer.fsckObjects=true", "-c", "safe.directory=*"]
        return self.run(base + (["--git-dir", str(git_dir)] if git_dir else []) + list(args), "git", **more)

    def outline(self, git):
        """대상의 .git을 그대로 부르지 않고, 우리가 만든 빈 저장소에 브랜치와 태그만 옮기고 커밋과 파일의 내용은 대상의 objects 폴더에서 읽기만 한다.
        대상의 설정(config)에는 명령을 실행하거나 폴더 밖의 파일을 읽게 하는 줄(core.sshCommand, remote.*.uploadpack, include.path 등)을 적을 수 있다. Git은 저장소를 여는 것만으로 이것을 읽는다."""
        mine = self.ws / "outline.git"
        if self.git("init", "-q", "--bare", "--template=", f"--object-format={object_format(git)}", str(mine)).code != 0:
            raise Stop("Git을 실행하지 못함")
        (mine / "objects/info").mkdir(parents=True, exist_ok=True)
        where = os.fsencode((git / "objects").resolve())
        (mine / "objects/info/alternates").write_bytes((b'"' + re.sub(rb'["\\]', rb"\\\g<0>", where) + b'"' if re.search(rb'["\\]|^#', where) else where) + b"\n")
        names = ["HEAD", "packed-refs", "shallow", *(p.relative_to(git).as_posix() for p in itertools.islice(refs(git), MAX_REFS + 1))]
        if len(names) > MAX_REFS:
            raise OddGit("브랜치와 태그가 너무 많음")
        for n in names:
            f = opened(git / n, 4096 if n == "HEAD" or n.startswith("refs/") else 200 << 20)
            if f is None:
                continue
            with f:
                (mine / n).parent.mkdir(parents=True, exist_ok=True)
                with open(mine / n, "wb") as o:
                    shutil.copyfileobj(f, o)
        return mine

    # ---- 입력 준비
    def prepare_source(self, kind, path):
        """kind: folder | zip | bundle. 현재 소스(트리)와, 있으면 Git 저장소의 새 복제본을 만든다."""
        work, origin = Tree(self.ws / "work" / "t"), None
        if kind == "folder":
            work.copy_folder(path)
            if (Path(path) / ".git").is_dir():
                origin = str(path)
            elif (Path(path) / ".git").exists():
                self.input["git_note"] = ".git이 폴더가 아님(작업 트리 연결 파일): 이력은 확인 못 함"
        elif kind == "zip":
            raw = Tree(self.ws / "unzip" / "t", keep_git=True)
            raw.add_zip(path)
            tops = [p for p in raw.root.iterdir()]
            root = tops[0] if len(tops) == 1 and tops[0].is_dir() else raw.root
            work.copy_folder(root)
            top = "" if root == raw.root else root.name + "/"  # 찾은 위치는 zip의 맨 위 폴더를 뺀 것이다
            work.skipped += [{**x, "path": x["path"].removeprefix(top)} for x in raw.skipped]
            work.excluded += [x.removeprefix(top) for x in raw.excluded]
            work.ignored += [x.removeprefix(top) for x in raw.ignored]
            work.side |= {x.removeprefix(top): p for x, p in raw.side.items()}
            work.lost |= {x.removeprefix(top) for x in raw.lost}
            work.hidden, work.more = work.hidden | raw.hidden, work.more or raw.more
            work.unseen += raw.unseen
            if (root / ".git").is_dir():
                origin = str(root)
        elif kind == "bundle":
            with open(path, "rb") as f:
                if not f.read(16).startswith((b"# v2 git bundle", b"# v3 git bundle")):
                    raise Stop("git bundle 파일이 아님")
            origin = str(path)
        self.input["source"] = {"kind": kind, "name": Path(path).name}
        bare = None
        if origin and kind != "bundle" and (hit := outside_git(Path(origin) / ".git")):
            self.input["git_note"] = f".git이 이 폴더 밖을 가리킴({hit}): 이력은 확인 못 함. git bundle create shop.bundle --all 로 올리세요"
            origin = None
        if origin and kind != "bundle":
            try:
                origin = str(self.outline(Path(origin) / ".git"))
            except OddGit as e:
                self.input["git_note"], origin = f"Git 저장소를 읽지 못함({e}): 이력은 확인 못 함", None
        if origin:
            bare = self.ws / "repo.git"
            r = self.git("clone", "--bare", "--no-local", "--template=", "-q", "--", origin, str(bare))
            head = self.git("rev-parse", "--verify", "-q", "HEAD^{commit}", git_dir=bare) if r.code == 0 else None
            if r.code != 0 or not head or head.code != 0 or not re.fullmatch(rb"[0-9a-f]{40,64}", head.out.strip()):  # 답이 커밋의 이름이 아니면 읽지 못한 것이다
                self.input["git_note"] = "Git 저장소를 읽지 못함(커밋 없음 또는 손상): 이력은 확인 못 함"
                bare = None
            else:
                self.input["commit"] = head.out.decode().strip()
                (bare / "info").mkdir(exist_ok=True)
                (bare / "info/attributes").write_text(ATTRIBUTES)
                # 복제는 브랜치와 태그만 가져온다. 원격 추적 브랜치와 stash에만 남은 커밋도 본다(refs/replace가 듣지 않는 이름으로)
                rest = self.git("fetch", "-q", "--no-tags", "--update-shallow", "--", origin, "+refs/*:refs/prism/*", git_dir=bare)
                self.input["refs_missing"] = rest.status != "ok" or rest.code != 0
                count = self.git("rev-list", "--all", "--count", git_dir=bare)
                self.input["commits"] = int(count.out or 0) if count.code == 0 else None
                self.sha = self.git("rev-parse", "--show-object-format", git_dir=bare).out.decode().strip() or "sha1"
                cut = self.git("rev-parse", "--is-shallow-repository", git_dir=bare)
                self.input["shallow"] = cut.out.strip() != b"false"  # 확인하지 못했을 때도 잘린 것으로 본다
                first = self.git("rev-list", "--max-parents=0", "HEAD", git_dir=bare)
                self.input["root"] = first.out.decode().split()[-1] if first.code == 0 and first.out.strip() else None  # 같은 저장소인지 볼 때
        if bare:
            sizes = self.git("ls-tree", "-r", "-l", "-z", "HEAD", git_dir=bare)  # --format은 Git 2.36부터라 쓰지 않는다
            rows = sizes.out.split(b"\0")
            # 같은 폴더를 겹쳐 적으면 1KB짜리 커밋이 파일 몇억 개가 된다. 끝까지 센 뒤에만 꺼낸다
            if sizes.note == tools.TOO_LONG or len(rows) > MAX_FILES + 1:
                raise Stop(f"커밋의 파일이 {MAX_FILES:,}개 한도를 넘음")
            if sizes.status != "ok" or sizes.code != 0:
                raise Stop("커밋의 파일 목록을 끝까지 읽지 못함")
            if sum(int(x) for row in rows for x in row.partition(b"\t")[0].split()[3:] if x.isdigit()) > MAX_TOTAL:
                raise Stop(f"커밋의 파일 합계가 {MAX_TOTAL >> 30}GB 한도를 넘음")
            tar = self.ws / "commit.tar"
            arc = self.git("archive", "--format=tar", "-o", str(tar), "HEAD", git_dir=bare, largest=MAX_TOTAL + (512 << 20))
            if arc.status != "ok" or arc.code != 0:
                raise Stop("커밋의 파일을 꺼내지 못함")
            tree = Tree(self.ws / "commit" / "t", drop=())  # 커밋된 파일은 dist·node_modules에 있어도 목표 소스다
            tree.add_tar(tar)
            tar.unlink()
            for row in rows:
                if row.startswith(b"160000 "):
                    tree.skip(row.partition(b"\t")[2].decode("utf-8", "replace"), "하위 저장소(submodule): 따로 점검하세요")
            if kind != "bundle":
                self.uncommitted(work, tree)
        elif kind == "bundle":
            raise Stop("git bundle을 읽지 못함(손상되었거나 HEAD가 없음). git bundle create shop.bundle --all 로 다시 만드세요")
        elif not work.files:
            raise Stop("점검할 파일이 없음")
        else:
            tree = work
        self.uncommitted_from, self.input["blind"] = work, {"tree": tree.blind(), "work": work.blind()}
        summary = tree.summary()
        if tree is not work:  # 커밋 트리를 점검해도 작업 폴더에서 뺀 것과 건너뛴 것을 보여 준다
            summary["skipped"] = work.skipped + summary["skipped"]
            summary["excluded"] = sorted(set(work.excluded + summary["excluded"]))
            summary["ignored_config"] = sorted(set(work.ignored + summary["ignored_config"]))
        self.input["source"] |= summary | {"commit": self.input.get("commit"), "commits": self.input.get("commits"), "root": self.input.get("root"),
                                                  "git": bool(bare), "note": self.input.get("git_note"), "sketch": None if bare else sketch(tree, self.key)}
        return tree, bare

    def uncommitted(self, work, tree):
        """작업 폴더에서 커밋과 다른 파일. 비밀값만 따로 점검하고 C1 판정에는 쓰지 않는다."""
        committed = {rel: hashlib.sha256(p.read_bytes()).digest() for rel, p in (*tree.walk(), *tree.side.items())}
        extra = Tree(self.ws / "uncommitted" / "t")
        changed = []
        for rel, p in (*work.walk(), *work.side.items()):
            if committed.get(rel) != hashlib.sha256(p.read_bytes()).digest():
                changed.append(rel)
                out = extra.allow(rel, p.stat().st_size)
                if out:
                    shutil.copyfile(p, out)
        self.input["uncommitted"] = changed[:200]
        self.uncommitted_tree = extra if changed else None

    # ---- 비밀값
    def gitleaks(self, mode, target, merges="remerge"):
        """Gitleaks 결과를 표준 출력으로 받아 원문을 HMAC으로 바꾼다. 비밀값이 있으면 종료 코드 3(실행 실패 1과 구분).
        Gitleaks는 git이나 파일 읽기가 실패해도 오류를 글로만 적고 0건, 종료 코드 0으로 끝난다. 그래서 오류 글이 있으면 trouble을 남긴다."""
        gl = self.tool("gitleaks")
        rules_ = self.ws / "gitleaks.toml"
        rules_.write_text(tools.secret_rules(gl["path"], gl["sha256"]))
        argv = [gl["path"], mode, str(target), "-c", str(rules_), "--no-banner", "--ignore-gitleaks-allow", "-i", str(self.empty),
                "-f", "json", "-r", "-", "--exit-code", "3", "-l", "error", "--max-target-megabytes", str(odd.BIG // 1_000_000 if mode == "git" else 300)]  # 폴더의 파일은 이미 크기를 보고 담았다
        if mode == "git":  # 기본값은 병합 커밋을 건너뛴다. 병합하면서 새로 넣은 값과 stash를 보려면 remerge가 필요하다
            argv += ["--log-opts", f"--full-history --all --diff-merges={merges} --diff-filter=uxdb"]  # 링크를 파일로 바꾼 것(t)도 본다
        r = self.run(argv, "gitleaks")
        info = {"tool": "gitleaks", "version": gl["version"], "sha256": gl["sha256"], "exit_code": r.code, "seconds": r.seconds}
        if r.status != "ok":
            return None, {**info, "status": r.status, "reason": f"Gitleaks {r.note}"}
        try:
            found = json.loads(r.out)  # 찾은 것이 없으면 []를 적는다. 아무 말도 없으면 점검하지 않은 것이다
        except ValueError:
            found = None
        if r.code not in (0, 3) or found is None or (r.code == 3) != bool(found):
            return None, {**info, "status": "failed", "reason": f"Gitleaks 실행 실패(종료 코드 {r.code})"}
        plain = {(x.get("File"), x.get("Commit"), x.get("StartLine")) for x in found if x.get("RuleID") == "prism-url-password" and "decoded:percent" not in (x.get("Tags") or ())}
        found = [x for x in found if x.get("RuleID") != "prism-url-password" or "decoded:percent" not in (x.get("Tags") or ()) or (x.get("File"), x.get("Commit"), x.get("StartLine")) not in plain]  # 비밀번호의 %40을 @로 풀면 같은 것이 잘린 채 한 번 더 나온다. 풀어야만 보이는 것은 남긴다
        held = defaultdict(list)  # 쿠버네티스의 Secret처럼 통째로 base64인 값은 이미 다른 규칙이 찾았다. 그 안의 비밀번호를 한 번 더 세지 않는다
        for x in found:
            if x.get("RuleID") != "prism-url-password":
                held[x.get("File"), x.get("Commit")].append((x.get("StartLine") or 0, x.get("EndLine") or 0, unbase(x.get("Secret"))))  # 같은 자리의 것만
        self.raw |= {str(x["Secret"]) for x in found if x.get("RuleID") == "prism-url-password" and x.get("Secret")}  # 세지 않아도 가리기는 한다
        found = [x for x in found if x.get("RuleID") != "prism-url-password" or "decoded:base64" not in (x.get("Tags") or ()) or not any(a <= (x.get("StartLine") or 0) <= b and str(x.get("Secret")) in v for a, b, v in held[x.get("File"), x.get("Commit")])]
        out, blank = [], self.wholes(mode, target, [x for x in found if not x.get("Secret")])
        for x in found:
            secret = x.pop("Secret", "") or blank[id(x)]
            self.raw.add(secret)
            around = (x.get("Match") or "").replace(secret, "", 1)
            for k in ("Match", "Line", "Email", "Message", "Fingerprint"):
                x.pop(k, None)
            t = tag(self.key, secret)
            crit = any(c in x.get("RuleID", "").lower() for c in CRITICAL)
            if crit:
                self.critical.add(t)
            self.known.setdefault(secret, (x.get("RuleID"), crit))
            out.append({"rule": x.get("RuleID"), "file": x.get("File"), "line": x.get("StartLine"),
                        "commit": x.get("Commit") or None, "secret": t, "critical": crit, "aside": None,
                        "raw": secret if len(secret) in HASHES and re.fullmatch(r"[0-9a-fA-F]+", secret) or PurePosixPath(str(x.get("File"))).name == "go.sum" else None})  # 해시와 견준 뒤 버린다
            if str(x.get("File")).endswith((".js", ".mjs", ".cjs")) and JS_CODE.fullmatch(secret) and not re.search(r"[\"'`]", around):
                out[-1]["aside"] = "따옴표 안의 글자가 아니라 JavaScript의 식(이름에 값을 넣는 코드)임"
            if re.fullmatch(r"pk_(?:live|test)_[A-Za-z0-9]+", secret):  # 뒤에 다른 값이 붙어 있으면 그 값이 비밀일 수 있다
                out[-1]["aside"] = "Stripe의 공개용(publishable) 키. 브라우저에 내려보내라고 만든 값이라 비밀이 아님"
        others = {(x["file"], x["commit"], x["line"], x["secret"]) for x in out if not x["rule"].startswith("prism-")}
        out = [x for x in out if not x["rule"].startswith("prism-") or (x["file"], x["commit"], x["line"], x["secret"]) not in others]  # 기본 규칙이 이미 찾은 값은 한 번만 적는다
        self.trouble = "Gitleaks가 일부를 읽지 못함(찾은 것은 보이지만 '없음'은 말할 수 없음)" if r.err.strip() else ""
        return out, info

    def wholes(self, mode, target, found):
        """경로만 보는 규칙(.p12, .pfx)은 찾은 값을 비워 둔다. 그대로 두면 모든 인증서 파일이 같은 값이 되어, 하나를 오탐으로 하면 모두 오탐이 된다.
        파일의 내용으로 만든 Git의 번호를 값으로 쓴다. 이력에서는 파일이 몇만 개여도 한 번에 묻는다."""
        names = {}
        if mode == "dir":
            for x in found:
                try:
                    data = Path(x["File"]).read_bytes()
                    names[id(x)] = hashlib.new(self.sha, b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()
                except OSError:
                    pass
        elif found := [x for x in found if "\n" not in x["File"]]:
            asks = self.ws / "asks"
            asks.write_bytes(b"".join(f"{x['Commit']}:{x['File']}\n".encode("utf-8", "surrogateescape") for x in found))
            rows = self.git("cat-file", "--batch-check=%(objectname)", git_dir=target, given=asks).out.decode("utf-8", "replace").splitlines()
            names = {id(x): r for x, r in zip(found, rows) if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", r)} if len(rows) == len(found) else {}
        return defaultdict(lambda: "파일:알 수 없음", {k: "파일:" + v for k, v in names.items()})

    def gitleaks_odd(self, mode, target, found, extra=(), keep=False):
        """Gitleaks가 이름, 첫 글자, UTF-16만 보고 말없이 건너뛴 글 파일을 바꿔 적어 다시 본다(odd.py). found에 없는 것만 답한다. extra: 따로 둔 파일 (위치, 사본). keep: 바꿔 적은 것을 남긴다."""
        said, alt = self.trouble, self.ws / f"odd{len(list(self.ws.iterdir()))}"
        alt.mkdir()
        r = self.run([sys.executable, "-I", odd.__file__, mode, str(target), str(alt)], "odd")
        try:
            made = json.loads(r.out) if r.status == "ok" and r.code == 0 else None
        except ValueError:
            made = None
        if made is None:
            self.trouble = said or f"이름이나 글자의 모양이 특이한 파일을 끝까지 읽지 못함({r.note or '실행 실패'})"
            return []
        back = {n: [[None, str(Path(target, x[0])), x[1]]] if mode == "dir" else [[c, f, 0] for c, f in x] for n, x in made["files"].items()}
        for n, (rel, p) in enumerate(extra):
            (alt / f"x{n}").mkdir()
            shutil.copyfile(p, alt / f"x{n}" / "a")
            back[f"x{n}"] = [[None, rel, 0]]
        more, info = self.gitleaks("dir", alt) if back else ([], {})
        self.trouble = said or (f"이름이나 글자의 모양이 특이한 파일을 읽지 못함({info['reason']})" if more is None else back and self.trouble) or (f"너무 커서 보지 못한 글 파일 {made['left']}개" if made["left"] else "")
        out, seen = [], {(x["rule"], x["file"], x["line"], x["secret"]) for x in found}
        for x in more or []:
            for commit, file, shift in back[Path(x["file"]).relative_to(alt).parts[0]]:
                one = {**x, "file": file, "commit": commit, "line": max(1, (x["line"] or 1) - shift)}
                key = (x["rule"], file, None if commit else one["line"], x["secret"])  # 이력에서는 파일이 바뀔 때마다 통째로 나온다. 처음 넣은 커밋만 적는다
                if key not in seen:
                    seen.add(key)
                    out.append(one)
        if keep:
            for n in [n for n in back if n[0] == "s"]:  # 자리만 옮긴 사본. 남은 값은 원래의 파일에서 찾는다
                shutil.rmtree(alt / n, ignore_errors=True)
                del back[n]
            self.remade[alt] = back
        else:
            shutil.rmtree(alt, ignore_errors=True)
        return out

    def named_hash(self, value, x, read, until):
        """찾은 값이 저장소에 있는 파일의 해시인가(잠금 파일, 체크섬 목록). 값과 같은 줄에 이름이 적힌 파일을 읽어 직접 계산하고, 똑같을 때만 그 파일을 답한다."""
        at = PurePosixPath(x["file"])
        rows = [r for r in (read(x["file"]) or b"").split(b"\n") if value and value.encode() in r][:3]
        for word in [w for r in rows for w in re.findall(r"[^\s\"'`,:=()*]+", r[:2000].decode("utf-8", "replace")) if w != value and "\0" not in w and len(w) <= 200][:12]:
            for base in list(at.parents)[:8]:
                if self.cancel.is_set() or time.monotonic() > until:
                    return None
                rel = os.path.normpath(base / word)
                if not word.startswith("/") and not rel.startswith("..") and rel != x["file"] and (data := read(rel)) is not None \
                        and hashlib.new(HASHES[len(value)], data, usedforsecurity=False).hexdigest() == value.lower():
                    return f"저장소에 있는 파일 {rel}의 {HASHES[len(value)].upper()}와 같음(직접 계산해 확인함). 비밀값이 아님"
        return None

    def sort_out(self, found, reader):
        """비밀값이 아님을 증명한 것에 까닭을 붙인다. 남은 값만 판정에 쓴다. reader(커밋)은 그 시점의 파일을 읽는 함수다.
        증명하지 못했거나, 읽다가 오류가 나거나, 시간이 모자라면 비밀값으로 남긴다. 값 하나 때문에 나머지를 잃지 않는다."""
        until, hashed, sums = time.monotonic() + PROVE, 0, {}
        for x in found:
            value = x.pop("raw", None)
            if not value or x["aside"] or time.monotonic() > until:
                continue
            try:
                if PurePosixPath(x["file"]).name == "go.sum":
                    if (at := (x["commit"], x["file"])) not in sums:
                        sums[at] = go_sum(reader(x["commit"])(x["file"]))
                    x["aside"] = OF_GO if value in sums[at] else None
                elif hashed < 500:
                    hashed += 1
                    x["aside"] = self.named_hash(value, x, reader(x["commit"]), until)
            except (OSError, ValueError):
                pass
        return sorted({x["secret"] for x in found if not x["aside"]})

    def secret_finding(self, area, x, **extra):
        f = {"tool": "gitleaks", "rule": x["rule"], "area": area, "category": "secret", "severity": "HIGH",
             "severity_raw": None, "target": "artifact", "grade": "measured", "file": x["file"], "line": x["line"],
             "commit": x.get("commit"), "secret": x["secret"], "critical": x["critical"], "test": context.is_test(x["file"]), "aside": x.get("aside"), **extra}
        f["key"] = "|".join(str(v or "") for v in ("gitleaks", f["rule"], area, f["file"], f["commit"], f.get("layer_file"), f["secret"]))
        self.findings.append(f)

    def scan_dir_secrets(self, area, tree, label):
        found, info = self.gitleaks("dir", tree.root.parent)
        if found is None:
            self.area(area, info.pop("status"), info.pop("reason"), **info)
            return
        found += self.gitleaks_odd("dir", tree.root.parent, found, [(str(tree.root / rel), p) for rel, p in tree.side.items()], keep=True)
        for x in found:
            x["file"] = Path(x["file"]).relative_to(tree.root).as_posix()

        def read(rel):
            p = tree.root / rel
            try:
                return p.read_bytes() if p.is_file() else None
            except (OSError, ValueError):  # 파일 이름이 될 수 없는 글자
                return None
        self.secrets[area] = self.sort_out(found, lambda commit: read)
        for x in found:
            self.secret_finding(area, x)
        self.area(area, "partial" if self.trouble else "ok", self.trouble, **info, coverage={"files": tree.files, "skipped": tree.unseen, "excluded": sorted(tree.excluded)[:20], "what": label})

    def leftover(self, area, tree):
        """앞이나 이력, 이미지에서 찾은 비밀값이 지금의 파일에 다른 모양으로 남아 있는가. db_password = "값"을 connect("값")으로 바꾸면 규칙에는 걸리지 않지만 값은 그대로 있다.
        이력에 원문이 있으면 글자 그대로 찾고, 지문만 있으면(커밋하지 않은 파일, Git이 아닌 폴더) 낱말마다 지문을 만들어 견준다(odd.words)."""
        have = set(self.secrets.get(area, []))
        real = {t for a, ts in self.secrets.items() if a != area for t in ts} - have
        words = {v.encode("utf-8", "surrogateescape"): v for v in self.known if len(v) >= odd.WORD and not re.search(r"[\r\n]", v) and not v.startswith("파일:") and tag(self.key, v) in real}
        tags = {t: x for t, x in self.before.items() if t not in have and t not in {tag(self.key, v) for v in self.known}}
        shapes, keys = {}, {}  # 원문은 그대로 없지만 이것이 있으면 값이 남아 있는 것: base64로 적은 조각 하나, 개인키의 본문 줄 모두
        for v in self.known:
            if tag(self.key, v) in real:
                x = v.encode("utf-8", "surrogateescape")
                if "PRIVATE KEY-----" in v:
                    keys |= {v: need} if (need := odd.body(x)) else {}
                elif x in words:
                    shapes |= {y: v for y in odd.packed(x)}
        roots, asks, hits, short = [tree.root, *(d for d, back in self.remade.items() if any(Path(x[1]).is_relative_to(tree.root) for y in back.values() for x in y))], self.ws / "words", [], False
        parts, had = {y for need in keys.values() for y in need}, {}
        if words or shapes or parts:
            asks.write_bytes(b"\n".join([*words, *shapes, *parts]) + b"\n")
            r = self.run(["env", "LC_ALL=C", "grep", "-rnoaFZ", "-f", str(asks), "--", *map(str, roots)], "odd", max_output=20 << 20)
            short = r.status != "ok" or r.code not in (0, 1)
            for row in r.out.split(b"\n"):
                path, _, rest = row.partition(b"\0")
                line, _, word = rest.partition(b":")
                if v := words.get(word) or shapes.get(word):
                    hits.append((os.fsdecode(path), int(line), tag(self.key, v), self.known[v]))
                elif word in parts:
                    had.setdefault(path, {}).setdefault(word, int(line))
            hits += [(os.fsdecode(path), min(got[y] for y in need), tag(self.key, v), self.known[v]) for path, got in had.items() for v, need in keys.items() if need <= got.keys()]
        if tags or words:
            tags |= {tag(self.key, v): self.known[v] for v in words.values()}
            asks.write_text(json.dumps({"key": self.key.hex(), "tags": sorted(tags.keys() - {tag(self.key, v) for v in words.values()}), "raw": [[v, tag(self.key, v)] for v in words.values()]}))
            r = self.run([sys.executable, "-I", odd.__file__, "words", str(asks), *map(str, roots)], "odd", max_output=20 << 20)
            short |= r.status != "ok" or r.code != 0
            hits += [(path, line, t, tags[t]) for path, line, t in json.loads(r.out)] if r.status == "ok" and r.code == 0 else []
        asks.unlink(missing_ok=True)
        if short:
            self.areas[area] |= {"status": "partial", "reason": self.areas[area].get("reason") or "앞에서 찾은 값이 지금의 파일에 남아 있는지 끝까지 보지 못함"}
        seen, many = set(), Counter()
        for path, line, t, (rule, crit) in hits:
            if alt := next((d for d in self.remade if Path(path).is_relative_to(d)), None):
                _, path, shift = self.remade[alt][Path(path).relative_to(alt).parts[0]][0]
                line = max(1, line - shift)
            spot = (rel := Path(path).relative_to(tree.root).as_posix(), line, t)
            if spot not in seen and many[t] < 200:  # 값 하나가 자리를 다 쓰지 않게 한다
                seen.add(spot)
                many[t] += 1
                self.critical |= {t} if crit else set()
                self.secret_finding(area, {"rule": rule, "critical": crit, "file": rel, "line": line, "secret": t})
        self.secrets[area] = sorted(have | set(many))

    def scan_history(self, bare):
        m = re.search(rb"(\d+)\.(\d+)", self.git("version").out)
        remerge = bool(m) and (int(m[1]), int(m[2])) >= REMERGE
        found, info = self.gitleaks("git", bare, "remerge" if remerge else "separate")
        if found is None:
            self.area("history", info.pop("status"), info.pop("reason"), **info)
            return
        if not remerge:  # 옛 Git은 병합 커밋에서 합친 브랜치의 내용까지 다시 보인다. 다른 커밋에서 이미 찾은 것은 빼고 병합하면서 넣은 값만 남긴다
            merged = set(self.git("rev-list", "--all", "--merges", git_dir=bare).out.decode().split())
            same = lambda x: (x["rule"], x["file"], x["secret"])  # noqa: E731
            before = {same(x) for x in found if x["commit"] not in merged}
            found = list({(x["commit"], x["line"], *same(x)): x for x in found if x["commit"] not in merged or same(x) not in before}.values())
        found += self.gitleaks_odd("git", bare, found)

        @functools.lru_cache(maxsize=4)
        def reader(commit):
            names = set() if not commit else set(self.git("ls-tree", "-r", "-z", "--name-only", commit, git_dir=bare).out.decode("utf-8", "surrogateescape").split("\0"))

            @functools.lru_cache(maxsize=2)
            def read(rel):  # 줄에 적힌 낱말마다 git을 부르면 오래 걸린다. 그 커밋에 있는 파일만 읽는다. 큰 파일은 메모리에 올리지 않는다
                size = self.git("cat-file", "-s", f"{commit}:{rel}", git_dir=bare).out.strip() if rel in names else b""
                r = self.git("cat-file", "blob", f"{commit}:{rel}", git_dir=bare) if size.isdigit() and int(size) <= MAX_FILE else None
                return r.out if r and r.status == "ok" and r.code == 0 else None
            return read
        self.secrets["history"] = self.sort_out(found, reader)
        for x in found:
            self.secret_finding("history", x)
        why = ("일부 커밋만 있는 저장소(shallow clone): 예전 커밋은 확인 못 함(0건이 아님). git fetch --unshallow 뒤 다시 점검하세요" if self.input.get("shallow")
               else "원격 추적 브랜치나 stash의 커밋을 읽지 못함(0건이 아님)" if self.input.get("refs_missing") else self.trouble)
        self.area("history", "partial" if why else "ok", why, **info,
                  coverage={"commits": self.input.get("commits"), "what": "모든 브랜치·태그·원격 추적 브랜치·stash의 커밋"})

    # ---- 이미지
    def scan_image(self, path):
        """docker save 파일의 모든 층을 직접 풀어 점검한다. 지운 파일도 아래층에 남아 있으면 찾는다."""
        root = self.ws / "img" / "t"
        root.mkdir(parents=True)
        r = self.run([sys.executable, "-I", image.__file__, str(path), str(root)], "image")
        try:
            got = json.loads(r.out) if r.status == "ok" and r.code == 0 else {"stop": f"이미지를 풀지 못함({r.note or '실행 실패'})"}
        except ValueError:
            got = {"stop": "이미지를 풀지 못함(실행 실패)"}
        if "stop" in got:
            raise Stop("사용자가 취소함" if self.cancel.is_set() else "시간 한도를 넘어 중단함" if r.status == "timeout" else got["stop"])
        steps = [safe_step(x) for x in got["steps"]]
        self.input["image"] = {"name": Path(path).name, **got, "steps": steps}
        found, info = self.gitleaks("dir", root.parent)
        if found is None:
            self.area("image", info.pop("status"), info.pop("reason"), **info)
            return
        found += self.gitleaks_odd("dir", root.parent, found)
        for x in found:
            rel = Path(x["file"]).relative_to(root)
            layer = int(rel.parts[0]) if rel.parts[0].isdigit() else None
            x["file"] = "/" + "/".join(rel.parts[1:]) if layer is not None else "이미지 설정"
            step = steps[layer][:120] if layer is not None and layer < len(steps) else None
            self.secret_finding("image", x, layer=layer, step=step, layer_file=x["file"])
        self.secrets["image"] = sorted({x["secret"] for x in found if not x["aside"]})
        self.area("image", "partial" if self.trouble else "ok", self.trouble, **info, coverage={"layers": got["layers"], "files": got["files"], "skipped": got["skipped"],
                                                       "what": "모든 층(지운 파일 포함)과 이미지 설정"})

    # ---- Trivy
    def trivy(self, area, argv_tail, scanners):
        tv = self.tool("trivy")
        db = tools.trivy_db()
        if "vuln" in scanners and db["status"] == "missing":
            scanners = [s for s in scanners if s != "vuln"]
        if not scanners:
            return None, {"tool": "trivy", "version": tv["version"], "db": db}
        argv = [tv["path"], *argv_tail[:1], "--scanners", ",".join(scanners), "--format", "json",
                "--cache-dir", str(config.path("trivy-cache")), "--skip-db-update", "--skip-java-db-update",
                "--skip-check-update", "--offline-scan", "--skip-version-check", "--disable-telemetry",
                "--no-progress", "--timeout", "15m", *argv_tail[1:]]
        r = self.run(argv, "trivy")
        info = {"tool": "trivy", "version": tv["version"], "sha256": tv["sha256"], "exit_code": r.code, "seconds": r.seconds, "db": db}
        # 깨진 Terraform 파일은 결과에 나오지 않고 오류 글에만 있다. 글에는 대상의 코드가 섞여 있어 위치만 쓴다
        self.broken = {unquoted(x) for x in re.findall(r'Error parsing file\t.*?\bfile_path="((?:[^"\\\n]|\\.)*)"', r.err.decode("utf-8", "replace"))}
        if r.status != "ok" or r.code != 0:
            return False, {**info, "status": r.status if r.status != "ok" else "failed",
                           "reason": f"Trivy {r.note or '실행 실패'}(종료 코드 {r.code})"}
        try:
            return json.loads(r.out), {**info, "scanners": scanners}
        except ValueError:
            return False, {**info, "status": "failed", "reason": "Trivy 결과를 읽지 못함"}

    def vuln_findings(self, area, doc):
        for res in doc.get("Results") or []:
            dev = {(p.get("Name"), p.get("Version")) for p in res.get("Packages") or [] if p.get("Dev")}
            for v in res.get("Vulnerabilities") or []:
                f = {"tool": "trivy", "rule": v.get("VulnerabilityID"), "area": area, "category": "vuln",
                     "severity": v.get("Severity", "UNKNOWN"), "severity_raw": v.get("Severity"), "target": "artifact",
                     "grade": "measured", "file": res.get("Target"), "line": None, "package": v.get("PkgName"),
                     "installed": v.get("InstalledVersion"), "fixed": v.get("FixedVersion") or None,
                     "title": (v.get("Title") or "")[:200], "dev": (v.get("PkgName"), v.get("InstalledVersion")) in dev}
                f["key"] = "|".join(str(x or "") for x in ("trivy", f["rule"], area, f["file"], f["package"], f["installed"]))
                self.findings.append(f)

    def scan_deps_config(self, tree):
        files = {rel for rel, _ in tree.walk()}
        for rel, p in tree.walk():  # 대상이 주석으로 결과를 숨기지 못하게 사본의 표시만 바꾼다. 길이와 행은 그대로다
            data = p.read_bytes()
            if b"trivy:" in data or b"tfsec:" in data:
                p.write_bytes(IGNORE_KEY.sub(b":ignor_", data))
        top = tree.root.name  # 한 단계 위에서 부른다. Trivy는 맨 위의 dev, sys, proc 폴더를 말없이 건너뛴다
        more = [f"pip:^{top}/{re.escape(f)}$" for f in self.unread_deps(tree) or []] + [f"dockerfile:^{top}/{re.escape(f)}$" for f in sorted(files) if places.DOCKERFILE.fullmatch(PurePosixPath(f).name) and not {",", '"'} & set(f)][:200]
        doc, info = self.trivy("deps", ["fs", "--list-all-pkgs", "--include-dev-deps", *PIP_FILES, *(x for f in more for x in ("--file-patterns", f)), str(tree.root.parent)], ["vuln", "misconfig"])
        for res in (doc or {}).get("Results") or []:
            res["Target"] = inside(top, res.get("Target"))
        db = info.get("db", {})
        if doc is False:
            for a in ("deps", "config"):
                self.area(a, info["status"], info["reason"], **{k: v for k, v in info.items() if k not in ("status", "reason")})
            return
        self.vuln_findings("deps", doc)
        spans = {}
        for res in doc.get("Results") or []:
            for c in res.get("Misconfigurations") or []:
                if c.get("Status") != "FAIL":
                    continue
                meta = c.get("CauseMetadata") or {}
                f = {"tool": "trivy", "rule": c.get("ID"), "area": "config", "category": "config",
                     "severity": c.get("Severity", "UNKNOWN"), "severity_raw": c.get("Severity"), "target": "declaration",
                     "grade": "measured", "file": res.get("Target"), "line": meta.get("StartLine"),
                     "resource": meta.get("Resource"), "title": (c.get("Title") or "")[:200],
                     "message": (c.get("Message") or "")[:300]}
                f["at"] = where(f)
                around = next((o.get("Location") or {} for o in meta.get("Occurrences") or [] if inside(top, o.get("Filename")) == f["file"]), {})  # 이 줄을 둘러싼 덩어리(ingress { … })
                spans[id(f)] = [f["file"], meta.get("StartLine"), meta.get("EndLine"), around.get("StartLine"), around.get("EndLine")]
                f["key"] = "|".join(str(x or "") for x in ("trivy", f["rule"], "config", f["file"], f["at"]))
                self.findings.append(f)
        base = {k: v for k, v in info.items() if k not in ("scanners",)}
        packs = {r["Target"]: r.get("Packages") or [] for r in doc.get("Results") or [] if r.get("Class") == "lang-pkgs"}
        names = {f: {(p["Name"], p["Version"] if deps.VERSION.fullmatch(p["Version"]) else "?") for p in ps if p.get("Version") and deps.name_like(p.get("Name"))} for f, ps in packs.items()}
        read, room = [], 600_000  # 이름을 모두 적을 자리. 넘으면 그 파일은 무엇을 읽었는지 모르는 것으로 적는다(deps.unread)
        for f, ps in packs.items():
            text = lines({" ".join(x) for x in names[f]}, room)
            room -= len(text or "")
            read.append({"file": f, "packages": len(ps), "dev": sum(bool(p.get("Dev")) for p in ps), "names": text})
        seen = {r["Target"] for r in doc.get("Results") or [] if r.get("Class") == "config"}
        tf = {r["Target"] for r in doc.get("Results") or [] if r.get("Class") == "config" and str(r.get("Type")).startswith("terraform")}  # 깨끗한 .tf는 파일이 아니라 폴더로 적힌다
        gaps = self.unread_deps(tree, {f: sorted({n for n, _ in x}) for f, x in names.items()})
        for g in gaps or ():  # 가리키는 파일의 위치에 이 컴퓨터의 사용자 이름이 들어 있을 수 있다(-r /home/이름/base.txt)
            g["why"] = re.sub(r"\(([^()]*)\)$", lambda m: f"({mask_path(m[1])})", g["why"])
            if (maybe := g.pop("maybe", None)) is not None:  # 스크립트에서 뽑은 낱말. 안내문이나 옵션에 적힌 비밀번호일 수 있어, 이미 패키지로 아는 이름만 남긴다
                known = {deps.norm(x) for xs in (*names.values(), [(p, "") for p in self.packages or ()]) for n, _ in xs for x in (n, n.rpartition(":")[2])}
                sure, odd_ = [n for n in g["names"] or () if deps.norm(n) in known], [n for n in maybe if deps.norm(n) in known]
                g["why"] += f"(이름을 적지 않은 것 {n}개)" if (n := len(g["names"] or ()) - len(sure)) else ""
                g["names"] = None if g["names"] is None or self.packages is None else list(dict.fromkeys(sure + odd_))
        if gaps is None:
            gaps = [{"file": ".", "why": "의존성 파일이 너무 크거나 복잡해 빠진 것이 있는지 확인하지 못함", "names": None}]
        if db.get("status") == "missing":
            self.area("deps", "not_checked", "취약점 DB 없음: 설정에서 DB를 받은 뒤 다시 점검하세요", **base)
        elif db.get("status") == "stale":
            self.area("deps", "stale", f"취약점 DB가 오래됨({db['updated_at'][:10]}): 찾은 것은 보이지만 '없음'은 말할 수 없음", **base, read=read, gaps=gaps)
        else:
            none = not read and not gaps
            self.area("deps", "not_applicable" if none else "ok", "의존성을 적은 파일 없음" if none else "", **base, read=read, gaps=gaps, coverage={"what": "잠금·의존성 파일(Trivy 지원 형식)"})
        mine = [f for f in self.findings if f["area"] == "config"]
        look = self.ask(places, "places", tree, {"seen": sorted(seen), "tf": sorted(tf), "broken": sorted(inside(top, x) for x in self.broken), "late": str(late.root) if (late := getattr(self, "uncommitted_tree", None)) else None, "at": [spans[id(f)] for f in mine]})
        for f, name in zip(mine, look["names"] if look else [["", "", ""]] * len(mine)):
            f["detail"], f["was"] = (tag(self.key, f"{f['message']}\0{name[1]}\0{x}") if x else None for x in (name[0], name[-1]))
            f["block"] = name[1]
        number(mine)
        missed = look["missed"] + ["이름을 알 수 없는 Terraform 파일"] * ("?" in self.broken) if look else ["어떤 파일을 읽었는지 끝까지 확인하지 못함"]
        rows = [[kind, file, name + (f" #{tag(self.key, mark)[:8]}" if mark else ""), n, about] for kind, file, (name, _, mark), n, about in ((k, f, x.partition("\x1f"), n, a) for k, f, x, n, a in (look["vague"] if look else ()))]
        self.vague, self.kept = look and self.vague + rows, self.kept | set(look["kept"] if look else ())
        st = "partial" if missed else "ok" if seen else "not_applicable"
        self.area("config", st, f"읽지 못한 설정 파일 {len(missed)}개: {', '.join(missed[:5])}" if missed else "" if seen else "Dockerfile, Terraform, Kubernetes YAML 파일 없음",
                  **base, coverage={"files": len(seen), "what": "Dockerfile, Terraform, Kubernetes YAML(Trivy 내장 규칙)"})

    def unread_deps(self, tree, read=None):
        """점검기가 건너뛴 의존성(deps.py). read가 없으면 점검기에게 더 읽게 할 파일의 목록. 끝내지 못하면 None."""
        return self.ask(deps, "deps", tree, read)

    def ask(self, module, kind, tree, given=None):
        """대상의 파일을 읽는 일은 서버 밖의 프로세스에 맡긴다. 끝내지 못하면 None."""
        note = self.ws / f"{kind}.json"
        note.write_text(json.dumps(given))
        r = self.run([sys.executable, "-I", module.__file__, str(tree.root), *([str(note)] if given is not None else [])], kind)
        try:
            return json.loads(r.out) if r.status == "ok" and r.code == 0 else None
        except ValueError:
            return None

    def scan_image_packages(self, path):
        doc, info = self.trivy("image_vuln", ["image", "--input", str(path)], ["vuln", "secret"])
        if doc is False:
            self.area("image_vuln", info["status"], info["reason"], **{k: v for k, v in info.items() if k not in ("status", "reason")})
            return
        self.vuln_findings("image_vuln", doc)
        n = 0
        for res in doc.get("Results") or []:
            for s in res.get("Secrets") or []:
                n += 1  # Trivy는 원문을 가려서 준다. 직접 찾은 값과 같은지 알 수 없다(A28)
                f = {"tool": "trivy", "rule": s.get("RuleID"), "area": "image_vuln", "category": "secret",
                     "severity": s.get("Severity", "UNKNOWN"), "severity_raw": s.get("Severity"), "target": "artifact",
                     "grade": "measured", "file": res.get("Target"), "line": s.get("StartLine"),
                     "layer_digest": (s.get("Layer") or {}).get("DiffID"), "secret": None, "identity": "unknown",
                     "title": (s.get("Title") or "")[:200]}
                f["key"] = "|".join(str(x or "") for x in ("trivy", f["rule"], "image_vuln", f["file"], f["layer_digest"], f["line"]))
                self.findings.append(f)
        db = info.get("db", {})
        base = {k: v for k, v in info.items() if k != "scanners"}
        st = "not_checked" if db.get("status") == "missing" else "stale" if db.get("status") == "stale" else "ok"
        self.area("image_vuln", st, "" if st == "ok" else "취약점 DB 없음 또는 오래됨", **base, trivy_secrets=n,
                  coverage={"what": "이미지의 OS·언어 패키지, Trivy 비밀값 규칙(원문 가림)"})

    # ---- Bandit, Prism 규칙, 검토 안내
    def scan_code(self, tree):
        self.vague = self.vague if self.vague is None else self.vague + self.notebooks(tree)
        c, py, plain = self.tool("bandit"), {rel for rel, _ in tree.walk() if rel.endswith((".py", ".pyw"))}, []
        for rel, p in tree.walk():  # 이름에 .py가 없는 실행 파일
            if "." not in p.name:
                with open(p, "rb") as f:
                    if re.match(rb"#![^\n]*\bpython", f.read(200)):
                        plain.append(rel)
        if not py and not plain:
            self.area("code", "not_applicable", "Python 파일 없음", tool="bandit", version=c["version"])
            return
        # -x를 비우면 Bandit은 .git을 뺀다. 이름의 일부만 같아도 빼므로 .github의 코드를 말없이 건너뛴다. 파일 이름에 있을 수 없는 글자를 준다
        r = self.run([sys.executable, "-m", "bandit", "-r", str(tree.root), *(str(tree.root / x) for x in sorted(plain)[:1000]), "-f", "json", "-q", "--ignore-nosec", "-x", "\x01"], "bandit")
        info = {"tool": "bandit", "version": c["version"], "exit_code": r.code, "seconds": r.seconds}
        try:
            doc = json.loads(r.out) if r.status == "ok" and r.code in (0, 1) else None
        except ValueError:
            doc = None
        if doc is None:
            self.area("code", r.status if r.status != "ok" else "failed", f"Bandit {r.note or '실행 실패'}(종료 코드 {r.code})", **info)
            return
        why, at = self.code_context(tree, doc.get("results", [])), self.ask(places, "places", tree, asked(tree, doc.get("results", [])))
        rows, nowhere = [], at is None  # 자리를 끝까지 읽지 못해도 찾은 것은 버리지 않는다. 앞 점검과 견주지 못할 뿐이다
        at = at or {}
        for n, x in enumerate(doc.get("results", [])):
            rel = Path(x["filename"]).relative_to(tree.root).as_posix()
            f = {"tool": "bandit", "rule": x["test_id"], "area": "code", "category": "code", "severity": x["issue_severity"],
                 "severity_raw": x["issue_severity"], "confidence": x["issue_confidence"], "target": "artifact",
                 "grade": "measured", "file": rel, "line": x["line_number"], "title": (x["issue_text"].split(":")[0] if x["test_id"] in ("B105", "B106", "B107") else x["issue_text"])[:200],  # 이 셋은 비밀번호를 적는다
                 "test": context.is_test(rel), "aside": why.get(str(n)), "at": at.get(str(n), ["", "", ""]), "cwe": (x.get("issue_cwe") or {}).get("id")}  # code 필드는 비밀값이 들어갈 수 있어 버린다
            f["was"] = tag(self.key, f["at"][2])
            f["at"], f["detail"] = f["at"][0], tag(self.key, f["at"][1])  # 상수가 바뀐 것은 이름이 아니라 내용(detail)에 남긴다
            f["key"] = f"bandit|{f['rule']}|{rel}|{f['at']}"
            rows.append(f)
        self.findings += number(rows)
        lost = {str(x.get("filename")) for x in doc.get("errors", [])} | {str(tree.root / x) for x in py | set(plain)} - set(doc.get("metrics") or {})
        lost = sorted(x.removeprefix(f"{tree.root}/") for x in lost)
        self.area("code", "partial" if lost or nowhere else "ok", f"읽지 못한 Python 파일 {len(lost)}개: {', '.join(lost[:5])}" if lost else "파일이 너무 많거나 커서, 찾은 것이 앞 점검의 것과 같은지는 확인 못 함" if nowhere else "", **info,
                  coverage={"files": len(py) + len(plain), "what": "Python 코드"})

    def notebooks(self, tree):
        """노트북의 코드는 발견으로 적지 않는다. 다만 파이썬 파일에 있던 문제가 노트북으로 옮겨졌는지 알 수 있게, 규칙마다 걸리는 수를 값을 알 수 없는 자리로 센다. 풀지 못한 칸이나 노트북은 ?로 적어 모든 규칙을 의심하게 한다."""
        books, to, name = [rel for rel, _ in tree.walk() if rel.endswith(".ipynb")], self.ws / "books", "노트북의 코드는 점검하지 않음"
        if not books:
            return []
        to.mkdir()
        odd_ = self.ask(places, "places", tree, {"books": books, "to": str(to)})
        r = self.run([sys.executable, "-m", "bandit", "-r", str(to), "-f", "json", "-q", "--ignore-nosec", "-x", "\x01"], "bandit") if odd_ is not None and any(to.iterdir()) else None
        try:
            doc = {"results": []} if odd_ is not None and r is None else json.loads(r.out) if r and r.status == "ok" and r.code in (0, 1) else None
        except ValueError:
            doc = None
        shutil.rmtree(to, ignore_errors=True)
        rows = Counter((books[int(Path(x["filename"]).stem)], x["test_id"]) for x in doc["results"]) if doc else Counter()
        rows.update({(books[n], "?"): k for n, k in odd_} if doc else {(rel, "?"): 1 for rel in books})
        rows.update((books[int(Path(x["filename"]).stem)], "?") for x in (doc or {}).get("errors") or [])
        if len(rows) > 300:  # 노트북이 수백 개면 규칙마다 한 줄로. 자리를 다 쓰면 다른 설정까지 견주지 못한다
            few = Counter()
            for (_, rule), n in rows.items():
                few["*.ipynb", rule] += n
            rows = few
        return [["code", rel, name, 1, ""] for rel in books] + [["code", rel, name, n, "rule:" + rule] for (rel, rule), n in sorted(rows.items())]

    def code_context(self, tree, results):
        """발견마다 그 자리의 앞뒤를 다시 읽어, 규칙이 맞지 않음이 증명되면 까닭을 붙인다(context.py). 실패하면 까닭 없이 그대로 둔다."""
        asks = self.ws / "asks.json"
        asks.write_text(json.dumps(asked(tree, results)))
        r = self.run([sys.executable, "-I", context.__file__, str(tree.root), str(asks)], "context")
        try:
            return json.loads(r.out) if r.status == "ok" and r.code == 0 else {}
        except ValueError:
            return {}

    def scan_rules(self, tree):
        r = self.run([sys.executable, "-I", rules.__file__, str(tree.root)], "rules")
        if r.status != "ok" or r.code != 0:
            self.vague = None  # 값을 모르는 자리를 세지 못했다. 다른 점검기의 발견이 사라져도 그리로 옮겼는지 알 수 없다
            self.area("rules", r.status if r.status != "ok" else "failed", f"Prism 규칙 {r.note or '실행 실패'}", tool="prism-rules", version=rules.VERSION)
            return
        out = json.loads(r.out)
        found, errors, self.review, self.declared = out["found"], out["errors"], out["review"], out["declared"]
        self.vague, self.kept = None if self.vague is None else self.vague + out["vague"], self.kept | {places.note(*x) for x in out["kept"]}
        rows = []
        for x in found:
            f = {"tool": "prism", "rule": x["rule"], "area": "rules", "category": x["category"], "severity": x["severity"],
                 "severity_raw": None, "target": "declaration", "grade": "measured", "file": x["file"], "line": None,
                 "resource": x["resource"], "title": x["title"], "detail": tag(self.key, x["detail"]), "was": tag(self.key, x["was"]), "block": x["block"]}
            f["key"] = f"prism|{x['rule']}|{x['file']}|{x['resource']}"
            rows.append(f)
        self.findings += number(rows)
        self.area("rules", "partial" if errors else "ok" if out["files"] else "not_applicable", "; ".join(errors[:5]) or ("" if out["files"] else "Compose, Terraform 파일 없음"), tool="prism-rules", version=rules.VERSION,
                  coverage={"what": "Compose, Terraform 보안 그룹(Prism 규칙 %d개)" % len(rules.RULES)})

    def scan_skills(self, tree):
        """AI 도구가 읽는 파일(skills.py). 실행하지 않고, 적힌 글을 따르지 않는다."""
        out = self.ask(skills, "skills", tree, {"lost": sorted(tree.lost | set(tree.excluded)), "links": tree.links})
        if out is None:
            self.area("skills", "failed", "AI 도구 파일을 끝까지 읽지 못함", tool="prism-skills", version=skills.VERSION)
            return
        rows, swap, until = [], self.swapper(), time.monotonic() + 20
        ours = {f for b in out["bundles"] for f in (b["files"] if b["kind"] != "지시 파일" else [b["path"]])}  # AI 도구가 읽거나 부르는 파일. 지시 파일이 돌리라고 적은 저장소의 시험은 여기에 들지 않는다
        for x in out["found"]:
            text = mask_line(swap(x["text"])) if time.monotonic() < until else "[줄이 많아 여기에는 보이지 않음. 파일에서 확인]"  # 서버가 쓰는 시간의 한도
            f = {"tool": "prism", "rule": x["rule"], "area": "skills", "category": "ai", "severity": x["severity"], "severity_raw": None, "target": "declaration", "grade": "measured",
                 "file": x["file"], "line": x["line"], "resource": mask_line(swap(x["about"]), 80) or None, "title": f"{skills.RULES[x['rule']]}: {x['why']}", "test": x["file"] not in ours and context.is_test(x["file"]), "message": text, "detail": tag(self.key, x["raw"])}
            f["key"] = f"prism|{x['rule']}|{x['file']}|{x['why']}" + (f"|{tag(self.key, x['about'])[:16]}" if x["about"] else "")
            rows.append(f)
        self.findings += number(rows)
        self.input["skills"] = [b | {"digest": tag(self.key, b["digest"]), "files": lines(f"{f}\t{tag(self.key, x)[:12]}" for f, x in b["files"].items()), "unread": lines(b["unread"]), "unclear": lines(f"{f}\t{tag(self.key, x)[:12]}" for f, xs in b["unclear"].items() for x in xs), "many": len(b["files"])} for b in out["bundles"]]
        shut = [x for b in out["bundles"] for x in b["unread"]]
        why = [f"읽지 못한 파일 {len(shut)}개: {', '.join(shut[:5])}"] * bool(shut) + [mask(x) for x in out["errors"][:5]]
        self.input["skills_unsure"] = len(out["errors"]) + len(tree.blocked)  # 열 수 없는 폴더로 옮겼을 수 있다
        self.area("skills", "partial" if why else "ok" if out["bundles"] else "not_applicable", "; ".join(why) or ("" if out["bundles"] else "AI 도구 파일 없음"), tool="prism-skills", version=skills.VERSION,
                  coverage={"files": sum(len(b["files"]) for b in out["bundles"]), "what": "AI 스킬, 에이전트, 명령, 훅, MCP 설정, 지시 파일"})

    def languages(self, tree):
        count, names = Counter(), set()
        for rel, _ in tree.walk():
            name = PurePosixPath(rel).name
            names.add(name)
            if lang := LANG.get(PurePosixPath(rel).suffix.lower()):
                count[lang] += 1
            if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", rel):
                count["GitHub Actions"] += 1
            if name == "Dockerfile" or name.endswith(".tf") or re.match(r"(docker-)?compose.*\.ya?ml$", name):
                count["Dockerfile·Terraform·Compose"] += 1
        return {"files": dict(count), "js_lockfile": bool(JS_LOCKS & names)}

    def scrub(self):
        """찾은 원문이 다른 점검기의 설명, 파일 이름, 만든 단계에 섞여 있으면 지운다. 저장할 수 없는 글자도 바꾼다."""
        swap = self.swapper()

        def clean(x):  # 이름을 UTF-8로 적을 수 없는 파일이 하나 있다고 점검 전체를 저장하지 못하면 안 된다
            return swap(x if x.isascii() else LONE.sub("\ufffd", x).encode("utf-8", "surrogateescape").decode("utf-8", "replace")) if isinstance(x, str) else [clean(v) for v in x] if isinstance(x, list) else \
                {k: clean(v) for k, v in x.items()} if isinstance(x, dict) else x
        self.findings, self.review, self.input, self.areas, self.declared = map(clean, (self.findings, self.review, self.input, self.areas, self.declared))

    def swapper(self):
        """글에서 지금까지 찾은 원문을 ***로 바꾸는 함수를 만든다."""
        raws = sorted(x for x in self.raw if len(x) >= 6)
        heads, up, widest, open_ = {x[:6] for x in raws}, {}, max(map(len, raws), default=0), []
        for x in raws:  # 원문마다, 그것의 앞부분인 다른 원문(가장 긴 것)
            while open_ and not x.startswith(open_[-1]):
                open_.pop()
            up[x] = open_[-1] if open_ else None
            open_.append(x)

        def longest(x, i):
            """x의 i번째 자리에서 시작하는 가장 긴 원문의 길이. 차례로 늘어놓으면 바로 앞의 것이거나 그것의 앞부분이다. 앞 글자가 같은 원문이 몇천 개여도 하나씩 대 보지 않는다."""
            at = x[i:i + widest]
            n = bisect_right(raws, at)
            one = raws[n - 1] if n else None
            while one and not at.startswith(one):
                one = up[one]
            return len(one or "")

        def swap(x):
            out, last, i = [], 0, 0
            while heads and i <= len(x) - 6:
                n = longest(x, i) if x[i:i + 6] in heads else 0
                if n:
                    out += [x[last:i], "***"]
                    last = i + n
                i += n or 1
            return "".join(out) + x[last:] if out else x
        return swap

    # ---- 전체
    def guard(self, area, fn, *args):
        """한 영역이 실패해도 나머지는 계속한다. 실패한 영역은 '확인 못 함'이다."""
        if self.cancel.is_set():
            self.area(area, "aborted", "사용자가 취소함")
            return
        self.progress(area, "running")
        try:
            fn(*args)
        except Exception as e:  # 대상의 파일 하나 때문에 나머지 결과를 버리지 않는다
            self.area(area, "aborted" if self.cancel.is_set() else "failed", reason(e))

    def run_all(self, source=None, image=None):
        """source: (kind, path) 또는 None. image: docker save 파일 경로 또는 None."""
        started = now()
        tree = bare = None
        try:
            if source:
                self.progress("prepare", "running")
                try:
                    tree, bare = self.prepare_source(*source)
                except Exception as e:
                    for a in ("prepare", "source", "history", "deps", "config", "code", "rules", "skills"):
                        self.area(a, "aborted" if self.cancel.is_set() else "failed", reason(e))
            if tree:
                self.guard("source", self.scan_dir_secrets, "source", tree,
                           "커밋 " + self.input["commit"][:12] if self.input.get("commit") else "작업 폴더")
                if getattr(self, "uncommitted_tree", None):
                    self.guard("uncommitted", self.scan_dir_secrets, "uncommitted", self.uncommitted_tree, "커밋하지 않은 파일")
                elif bare and source[0] != "bundle":  # 견줘 보니 다른 파일이 없었다. 적지 않으면 앞에서 찾은 것이 지워도 계속 열려 있다
                    self.guard("uncommitted", lambda: self.area("uncommitted", "not_applicable", "커밋하지 않은 파일 없음", tool="gitleaks", version=self.tool("gitleaks")["version"]))
                if bare:
                    self.guard("history", self.scan_history, bare)
                else:
                    self.area("history", "not_checked", self.input.get("git_note") or ".git이 없어 이력은 확인 못 함(0건이 아님). git bundle create shop.bundle --all 로 올리세요")
                self.guard("deps", self.scan_deps_config, tree)
                self.guard("code", self.scan_code, tree)
                self.guard("rules", self.scan_rules, tree)
                self.guard("skills", self.scan_skills, tree)
                self.input["languages"] = self.languages(tree)
                code = {places.note(rel) for rel, _ in tree.walk() if rel.endswith((".py", ".pyw"))}
                self.input["kept"], self.input["counted"] = lines(self.kept) or lines(self.kept - code), 3  # 파이썬 파일이 아주 많으면 설정의 표시만 남긴다
                self.input["vague"] = self.vague if self.vague is None else spots(self.vague)
                for a in ("source", "uncommitted", "deps", "config", "code", "rules", "skills"):
                    shut = (self.uncommitted_from if a == "uncommitted" else tree).blocked if a != "uncommitted" or bare else []
                    if shut and self.areas.get(a, {} if a != "uncommitted" else {"status": "ok"}).get("status") in ("ok", "not_applicable"):
                        self.areas[a] = self.areas.get(a, {}) | {"status": "partial", "reason": f"열 수 없는 폴더나 파일 {len(shut)}개: {', '.join(shut[:3])}. 그 안에 무엇이 있는지 모름"}
            elif not source:
                for a in ("source", "history", "deps", "config", "code", "rules", "skills"):
                    self.area(a, "not_checked", "소스를 넣지 않음")
            if image:
                self.guard("image", self.scan_image, image)
                if self.areas.get("image", {}).get("status") != "failed":
                    self.guard("image_vuln", self.scan_image_packages, image)
            else:
                self.area("image", "not_checked", "이미지 파일을 넣지 않음")
                self.area("image_vuln", "not_checked", "이미지 파일을 넣지 않음")
            for a, t in (("source", tree), ("uncommitted", getattr(self, "uncommitted_tree", None))):
                if t and self.areas.get(a, {}).get("status") in ("ok", "partial"):
                    self.guard(a, self.leftover, a, t)
                    self.progress(a, self.areas[a]["status"])
            for a in ("deps", "config"):
                self.areas.setdefault(a, {"status": "failed", "reason": "점검하지 못함"})
        finally:
            shutil.rmtree(self.ws, ignore_errors=True)
        states = {a["status"] for a in self.areas.values()}
        self.scrub()
        status = "aborted" if self.cancel.is_set() else "ok" if states <= {"ok", "not_applicable", "not_checked"} else "partial"
        return {"format": "prism.scan/1", "started_at": started, "finished_at": now(), "status": status,
                "input": self.input, "areas": self.areas, "findings": self.findings, "secrets": self.secrets,
                "critical": sorted(self.critical), "review": self.review, "declared": self.declared, "rules_version": rules.VERSION}


def observations(report, run_id, project=None):
    """점검 결과를 판정 입력(측정 등급)으로 바꾼다. 실패한 영역은 status로 남겨 미충족이 아니라 '확인 못 함'이 되게 한다."""
    at, crit, a, inp = report["finished_at"], set(report["critical"]), report["areas"], report["input"]
    base = {"grade": "measured", "at": at, "project": project}
    out = []

    def status(area):
        s = a.get(area, {}).get("status")
        return s if s in ("ok", "timeout", "aborted", "partial") else "failed"

    def secrets(area):
        s = report["secrets"].get(area, [])
        return {"secrets": s, "critical": sorted(set(s) & crit)}

    if inp.get("source") and a.get("source", {}).get("status") not in (None, "not_checked"):
        out.append({"id": f"{run_id}:source", "kind": "source_scan", "commit": inp.get("commit"), "status": status("source"),
                    **secrets("source"), "coverage": a["source"].get("coverage"), **base})
    if a.get("history", {}).get("status") not in (None, "not_checked"):
        out.append({"id": f"{run_id}:history", "kind": "history_scan", "commit": inp.get("commit"), "status": status("history"),
                    **secrets("history"), "coverage": a["history"].get("coverage"), **base})
    if inp.get("image"):
        masked = {mark(f): any(c in (f["rule"] or "").lower() for c in CRITICAL) for f in report["findings"]
                  if f["category"] == "secret" and f["area"] == "image_vuln" and not f.get("secret")}
        got = secrets("image")
        got["critical"] = sorted({*got["critical"], *(m for m, hot in masked.items() if hot)})
        out.append({"id": f"{run_id}:image", "kind": "image_scan", "image": inp["image"]["ids"], "revision": inp["image"]["revision"],
                    "status": status("image"), **got, "masked": sorted(masked), "coverage": a.get("image", {}).get("coverage"), **base})
    return out
