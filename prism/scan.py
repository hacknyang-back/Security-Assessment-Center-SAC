"""점검 실행: 받은 소스, Git 이력, docker save 이미지 파일을 고정된 점검기로 읽기만 한다.
대상은 신뢰하지 않는다. 대상의 코드를 실행·빌드하지 않고, 의존성을 설치하지 않으며, 대상의 점검 설정과 예외 주석을 따르지 않는다.
비밀값 원문은 메모리에서 프로젝트별 키로 HMAC을 만든 뒤 버린다. 저장·출력·로그에 원문이 없다."""
import hashlib
import hmac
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
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from . import config, rules, tools

EXCLUDE_DIRS = {"node_modules", "__pycache__", "dist", "build", ".next", ".nuxt", "target", ".tox",
                ".mypy_cache", ".pytest_cache", ".gradle", ".cache"}
IGNORED_CONFIG = {".bandit"}  # 대상이 넣은 점검 설정. 따르지 않고 지운다
MAX_FILES, MAX_TOTAL, MAX_FILE = 100_000, 2 << 30, 50 << 20
MAX_META = 10 << 20
MAX_UPLOAD_RATIO = 200
CRITICAL = ("aws", "gcp", "google", "azure", "private-key", "github", "gitlab", "slack", "stripe", "openai",
            "anthropic", "twilio", "sendgrid", "npm", "pypi", "heroku", "digitalocean", "hashicorp", "jwt")
LANG = {".py": "Python", ".js": "JavaScript·TypeScript", ".jsx": "JavaScript·TypeScript", ".ts": "JavaScript·TypeScript",
        ".tsx": "JavaScript·TypeScript", ".mjs": "JavaScript·TypeScript", ".go": "그 밖의 언어", ".java": "그 밖의 언어",
        ".rb": "그 밖의 언어", ".php": "그 밖의 언어", ".cs": "그 밖의 언어", ".rs": "그 밖의 언어", ".kt": "그 밖의 언어"}
JS_LOCKS = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}
TIMEOUT = {"rules": 120, "image": 900, "git": 300, "gitleaks": 600, "trivy": 900, "bandit": 600}


# 대상의 .gitattributes가 파일을 빼거나(export-ignore) 바꾸거나(filter 등) 이력에서 감추지(-diff) 못하게 덮는다. info/attributes가 가장 우선한다.
# diff를 켜서 NUL이 섞인 글자 파일도 이력에서 본다. Gitleaks가 원래 보지 않는 이진 형식만 뺀다.
ATTRIBUTES = "* -export-ignore -export-subst diff !text !eol !ident !filter !working-tree-encoding\n" + "".join(
    f"*.{x} !diff\n" for x in ("png jpg jpeg gif bmp tif tiff ico webp pdf zip gz tgz bz2 xz zst 7z rar jar war class so o a dll exe bin "
                               "wasm pyc woff woff2 ttf otf eot mp3 mp4 mov avi webm doc docx xls xlsx ppt pptx").split())
# 대상의 Git 설정(hideRefs)으로 브랜치를 숨기지 못하게 한다
UPLOAD_PACK = "git -c transfer.hideRefs=!refs -c uploadpack.hideRefs=!refs upload-pack"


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
    return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()[:16]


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


def safe_step(text):
    """이미지를 만든 명령. 빌드 인자와 환경 변수, 따옴표 안, 인증 옵션의 값은 지우고 어느 단계인지 알 만큼만 남긴다."""
    if m := re.search(r"(?:^|#\(nop\)\s+)(ENV|ARG|LABEL)\s", text):
        return f"{m[1]} " + " ".join(f"{k}=***" for k in re.findall(r"([\w.-]+)=", text[m.end():])[:20])
    text = re.sub(r"\|\d+ .*?(?=/bin/\S*sh |/usr/bin/\S+ |$)", lambda m: "".join(f"{k}=*** " for k in re.findall(r"([\w.-]+)=", m[0])), text)
    for pat, new in ((r"\"[^\"]*\"|'[^']*'", "'***'"), (r"([\w.-]+)=(?!\*\*\*)\S+", r"\1=***"), (r"//[^/\s@]+@", "//***@"),
                     (r"(?i)(\s-[up]|\s--?[\w-]*(?:pass|token|secret|key|user|auth|cred)[\w-]*)\s+\S+", r"\1 ***"),
                     (r"(?<![\w+/=-])(?=[\w+/=-]*\d)[\w+/=-]{20,}", "***")):
        text = re.sub(pat, new, text)
    return text[:300]


class Watched:
    """압축된 층을 읽는 동안에도 취소와 시간 한도를 본다. 작은 파일이 몇 GB로 풀려도 멈출 수 있다."""

    def __init__(self, raw, cancel, until):
        self.raw, self.cancel, self.until = raw, cancel, until

    def read(self, n):
        if self.cancel.is_set():
            raise Stop("사용자가 취소함")
        if time.monotonic() > self.until:
            raise Stop("시간 한도를 넘어 중단함")
        return self.raw.read(n)


def bad_name(name):
    return (not name or len(name.encode("utf-8", "surrogateescape")) > 255 or any(ord(c) < 32 for c in name)
            or "\\" in name or name in (".", "..") or any(0xD800 <= ord(c) <= 0xDFFF for c in name))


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


class Tree:
    """대상 파일을 새 폴더에 안전하게 옮긴다. 링크·장치 파일은 버리고, 뺀 것과 건너뛴 것을 남긴다."""

    def __init__(self, root, keep_git=False, drop=EXCLUDE_DIRS):
        self.root, self.files, self.total, self.keep_git, self.drop = Path(root), 0, 0, keep_git, drop
        self.excluded, self.skipped, self.ignored = [], [], []
        self.unseen = 0  # 내용을 보지 못한 파일 수(링크는 내용이 다른 곳에 있어 세지 않는다)
        self.root.mkdir(parents=True, exist_ok=True)

    def skip(self, rel, why):
        self.unseen += not why.startswith("링크")
        if len(self.skipped) < 500:
            self.skipped.append({"path": rel, "why": why})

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
                return None
        if parts[-1] in IGNORED_CONFIG and not in_git:
            self.ignored.append(rel)
            return None
        if size > MAX_FILE and not in_git:
            self.skip(rel, f"파일이 {MAX_FILE >> 20}MB보다 큼")
            return None
        self.files += 1
        self.total += size
        if self.files > MAX_FILES or self.total > MAX_TOTAL:
            raise Stop("파일 수나 전체 크기 한도를 넘어 중단함")
        out = self.root.joinpath(*parts)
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
                continue
            with it:
                for e in sorted(it, key=lambda e: e.name):
                    rel = f"{rel_dir}/{e.name}" if rel_dir else e.name
                    if bad_name(e.name):
                        self.skip(rel, "이상한 파일 이름")
                    elif e.is_symlink():
                        self.skip(rel, "링크(따라가지 않음)")
                    elif e.is_dir(follow_symlinks=False):
                        if e.name == ".git":
                            continue
                        if e.name in EXCLUDE_DIRS or os.path.exists(os.path.join(e.path, "pyvenv.cfg")):
                            self.excluded.append(rel)
                        else:
                            stack.append(rel)
                    elif e.is_file(follow_symlinks=False):
                        try:
                            fd = os.open(e.path, os.O_RDONLY | os.O_NOFOLLOW)
                        except OSError as err:
                            self.skip(rel, reason(err))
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

    def __init__(self, key, cancel=None, progress=None, work=None):
        self.key, self.cancel = key, cancel or threading.Event()
        self.progress = progress or (lambda step, state: None)
        base = Path(work or config.path("tmp"))
        base.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.ws = Path(tempfile.mkdtemp(prefix="scan-", dir=base))
        self.empty = self.ws / "empty"
        self.empty.mkdir()
        self.env = tools.clean_env(self.ws)
        self.areas, self.findings, self.review, self.secrets, self.critical, self.declared = {}, [], [], {}, set(), None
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

    def run(self, argv, kind, cwd=None):
        if self.cancel.is_set():
            raise Stop("사용자가 취소함")
        return tools.run(argv, timeout=TIMEOUT[kind], cancel=self.cancel, cwd=cwd or self.ws, env=self.env)

    def git(self, *args, git_dir=None):
        base = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "protocol.file.allow=always",
                "-c", "transfer.fsckObjects=true", "-c", "safe.directory=*"]
        return self.run(base + (["--git-dir", str(git_dir)] if git_dir else []) + list(args), "git")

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
            work.skipped += raw.skipped
            work.excluded += raw.excluded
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
        if origin:
            bare = self.ws / "repo.git"
            r = self.git("clone", "--bare", "--no-local", "--template=", "--upload-pack", UPLOAD_PACK, "-q", "--", origin, str(bare))
            head = self.git("rev-parse", "--verify", "-q", "HEAD^{commit}", git_dir=bare) if r.code == 0 else None
            if r.code != 0 or not head or head.code != 0:
                self.input["git_note"] = "Git 저장소를 읽지 못함(커밋 없음 또는 손상): 이력은 확인 못 함"
                bare = None
            else:
                self.input["commit"] = head.out.decode().strip()
                (bare / "info").mkdir(exist_ok=True)
                (bare / "info/attributes").write_text(ATTRIBUTES)
                # 복제는 브랜치와 태그만 가져온다. 원격 추적 브랜치와 stash에만 남은 커밋도 본다(refs/replace가 듣지 않는 이름으로)
                rest = self.git("fetch", "-q", "--no-tags", "--update-shallow", "--upload-pack", UPLOAD_PACK, "--", origin, "+refs/*:refs/prism/*", git_dir=bare)
                self.input["refs_missing"] = rest.status != "ok" or rest.code != 0
                count = self.git("rev-list", "--all", "--count", git_dir=bare)
                self.input["commits"] = int(count.out or 0) if count.code == 0 else None
                cut = self.git("rev-parse", "--is-shallow-repository", git_dir=bare)
                self.input["shallow"] = cut.out.strip() != b"false"  # 확인하지 못했을 때도 잘린 것으로 본다
                first = self.git("rev-list", "--max-parents=0", "HEAD", git_dir=bare)
                self.input["root"] = first.out.decode().split()[-1] if first.code == 0 and first.out.strip() else None  # 같은 저장소인지 볼 때
        if bare:
            sizes = self.git("ls-tree", "-r", "--format=%(objectsize)", "HEAD", git_dir=bare)
            if sum(int(x) for x in sizes.out.split() if x.isdigit()) > MAX_TOTAL:
                raise Stop(f"커밋의 파일 합계가 {MAX_TOTAL >> 30}GB 한도를 넘음")
            tar = self.ws / "commit.tar"
            arc = self.git("archive", "--format=tar", "-o", str(tar), "HEAD", git_dir=bare)
            if sizes.code != 0 or arc.status != "ok" or arc.code != 0:
                raise Stop("커밋의 파일을 꺼내지 못함")
            tree = Tree(self.ws / "commit" / "t", drop=())  # 커밋된 파일은 dist·node_modules에 있어도 목표 소스다
            tree.add_tar(tar)
            tar.unlink()
            if kind != "bundle":
                self.uncommitted(work, tree)
        elif kind == "bundle":
            raise Stop("git bundle을 읽지 못함(손상되었거나 HEAD가 없음). git bundle create shop.bundle --all 로 다시 만드세요")
        elif not work.files:
            raise Stop("점검할 파일이 없음")
        else:
            tree = work
        summary = tree.summary()
        if tree is not work:  # 커밋 트리를 점검해도 작업 폴더에서 뺀 것과 건너뛴 것을 보여 준다
            summary["skipped"] = work.skipped + summary["skipped"]
            summary["excluded"] = sorted(set(work.excluded + summary["excluded"]))
            summary["ignored_config"] = sorted(set(work.ignored + summary["ignored_config"]))
        self.input["source"] |= summary | {"commit": self.input.get("commit"), "commits": self.input.get("commits"), "root": self.input.get("root"),
                                                  "git": bool(bare), "note": self.input.get("git_note")}
        return tree, bare

    def uncommitted(self, work, tree):
        """작업 폴더에서 커밋과 다른 파일. 비밀값만 따로 점검하고 C1 판정에는 쓰지 않는다."""
        committed = {rel: hashlib.sha256(p.read_bytes()).digest() for rel, p in tree.walk()}
        extra = Tree(self.ws / "uncommitted" / "t")
        changed = []
        for rel, p in work.walk():
            if committed.get(rel) != hashlib.sha256(p.read_bytes()).digest():
                changed.append(rel)
                out = extra.allow(rel, p.stat().st_size)
                if out:
                    shutil.copyfile(p, out)
        self.input["uncommitted"] = changed[:200]
        self.uncommitted_tree = extra if changed else None

    # ---- 비밀값
    def gitleaks(self, mode, target, area):
        """Gitleaks 결과를 표준 출력으로 받아 원문을 HMAC으로 바꾼다. 비밀값이 있으면 종료 코드 3(실행 실패 1과 구분)."""
        gl = self.tool("gitleaks")
        argv = [gl["path"], mode, str(target), "--no-banner", "--ignore-gitleaks-allow", "-i", str(self.empty),
                "-f", "json", "-r", "-", "--exit-code", "3", "-l", "error", "--max-target-megabytes", str(MAX_FILE >> 20)]
        if mode == "git":  # 기본값은 병합 커밋을 건너뛴다. 병합하면서 새로 넣은 값과 stash를 보려면 remerge가 필요하다
            argv += ["--log-opts", "--full-history --all --diff-merges=remerge --diff-filter=tuxdb"]
        r = self.run(argv, "gitleaks")
        info = {"tool": "gitleaks", "version": gl["version"], "sha256": gl["sha256"], "exit_code": r.code, "seconds": r.seconds}
        if r.status != "ok":
            return None, {**info, "status": r.status, "reason": f"Gitleaks {r.note}"}
        try:
            found = json.loads(r.out or b"[]")
        except ValueError:
            found = None
        if r.code not in (0, 3) or found is None or (r.code == 3) != bool(found):
            return None, {**info, "status": "failed", "reason": f"Gitleaks 실행 실패(종료 코드 {r.code})"}
        out = []
        for x in found:
            secret = x.pop("Secret", "")
            self.raw.add(secret)
            for k in ("Match", "Line", "Email", "Message", "Fingerprint"):
                x.pop(k, None)
            t = tag(self.key, secret)
            crit = any(c in x.get("RuleID", "").lower() for c in CRITICAL)
            if crit:
                self.critical.add(t)
            out.append({"rule": x.get("RuleID"), "file": x.get("File"), "line": x.get("StartLine"),
                        "commit": x.get("Commit") or None, "secret": t, "critical": crit})
        return out, info

    def secret_finding(self, area, x, **extra):
        f = {"tool": "gitleaks", "rule": x["rule"], "area": area, "category": "secret", "severity": "HIGH",
             "severity_raw": None, "target": "artifact", "grade": "measured", "file": x["file"], "line": x["line"],
             "commit": x.get("commit"), "secret": x["secret"], "critical": x["critical"], **extra}
        f["key"] = "|".join(str(v or "") for v in ("gitleaks", f["rule"], area, f["file"], f["commit"], f.get("layer_file"), f["secret"]))
        self.findings.append(f)

    def scan_dir_secrets(self, area, tree, label):
        found, info = self.gitleaks("dir", tree.root.parent, area)
        if found is None:
            self.area(area, info.pop("status"), info.pop("reason"), **info)
            return
        for x in found:
            x["file"] = Path(x["file"]).relative_to(tree.root).as_posix()
            self.secret_finding(area, x)
        self.secrets[area] = sorted({x["secret"] for x in found})
        self.area(area, "ok", "", **info, coverage={"files": tree.files, "skipped": tree.unseen, "excluded": sorted(tree.excluded)[:20], "what": label})

    def scan_history(self, bare):
        found, info = self.gitleaks("git", bare, "history")
        if found is None:
            self.area("history", info.pop("status"), info.pop("reason"), **info)
            return
        for x in found:
            self.secret_finding("history", x)
        self.secrets["history"] = sorted({x["secret"] for x in found})
        why = ("일부 커밋만 있는 저장소(shallow clone): 예전 커밋은 확인 못 함(0건이 아님). git fetch --unshallow 뒤 다시 점검하세요" if self.input.get("shallow")
               else "원격 추적 브랜치나 stash의 커밋을 읽지 못함(0건이 아님)" if self.input.get("refs_missing") else "")
        self.area("history", "partial" if why else "ok", why, **info,
                  coverage={"commits": self.input.get("commits"), "what": "모든 브랜치·태그·원격 추적 브랜치·stash의 커밋"})

    # ---- 이미지
    def scan_image(self, path):
        """docker save 파일의 모든 층을 직접 풀어 점검한다. 지운 파일도 아래층에 남아 있으면 찾는다."""
        root = self.ws / "img" / "t"
        root.mkdir(parents=True)
        files = skipped = total = 0
        try:
            t = tarfile.open(path, mode="r:")  # 바깥 파일이 압축되어 있으면 풀지 않는다(작은 파일이 몇 GB로 풀릴 수 있다)
        except (tarfile.TarError, OSError) as e:
            raise Stop("압축하지 않은 docker save tar가 아님") from e

        def meta(name):
            """이미지 설명 파일. 층과 달리 통째로 메모리에 읽으므로 크기를 제한한다."""
            data = t.extractfile(name).read(MAX_META + 1)  # 적힌 크기를 믿지 않는다. 링크는 0으로 적혀 있어도 큰 파일로 이어진다
            if len(data) > MAX_META:
                raise Stop(f"이미지 설명 파일이 너무 큼: {name[:80]}")
            return data
        with t:
            names = set(t.getnames())
            if "manifest.json" not in names:
                raise Stop("docker save 형식이 아님(manifest.json 없음)")
            saved = json.loads(meta("manifest.json"))
            if len(saved) != 1:
                raise Stop(f"이미지가 {len(saved)}개 들어 있음. 점검할 이미지 하나만 docker save로 저장하세요")
            m = saved[0]
            raw = meta(m["Config"])
            cfg = json.loads(raw)
            ids = {"config": "sha256:" + hashlib.sha256(raw).hexdigest()}
            if "index.json" in names:
                def blob(digest):
                    b = "blobs/" + digest.replace(":", "/")
                    return json.loads(meta(b)) if b in names else {}

                # 실제로 점검한 이미지(config)로 이어지는 index와 manifest만 이 이미지의 식별자로 남긴다
                tops, mans = [], []
                for top in [x["digest"] for x in json.loads(meta("index.json"))["manifests"]]:
                    listed = blob(top).get("manifests")
                    mine = [d for d in ([top] if listed is None else [x["digest"] for x in listed])
                            if (blob(d).get("config") or {}).get("digest") == ids["config"]]
                    if mine:
                        tops.append(top)
                        mans += mine
                if tops:
                    ids |= {"index": tops[0] if len(tops) == 1 else tops, "manifest": mans}
            until = time.monotonic() + TIMEOUT["image"]
            steps = [safe_step(str(h.get("created_by") or "")) for h in cfg.get("history", []) if not h.get("empty_layer")]
            for n, name in enumerate(m["Layers"]):
                if name not in names:
                    raise Stop(f"층 파일이 없음: {name}")
                base = root / str(n)
                base.mkdir()
                try:
                    layer = tarfile.open(fileobj=Watched(t.extractfile(name), self.cancel, until), mode="r|*")
                except tarfile.TarError as e:
                    raise Stop(f"이미지 층 {n + 1}을 읽지 못함(손상되었거나 zstd처럼 지원하지 않는 압축)") from e
                with layer:
                    for f in layer:
                        p = PurePosixPath(f.name)
                        if not f.isfile():
                            continue
                        if p.is_absolute() or ".." in p.parts or any(bad_name(x) for x in p.parts) or f.size > MAX_FILE:
                            skipped += 1
                            continue
                        files, total = files + 1, total + f.size
                        if total > MAX_TOTAL or files > MAX_FILES:
                            raise Stop("이미지가 한도를 넘어 중단함")
                        out = base.joinpath(*p.parts)
                        try:
                            out.parent.mkdir(parents=True, exist_ok=True)
                            with layer.extractfile(f) as src, open(out, "wb") as o:
                                shutil.copyfileobj(src, o)
                        except OSError:
                            skipped += 1
        (root / "config.json").write_text(json.dumps(cfg))
        revision = (cfg.get("config", {}).get("Labels") or {}).get("org.opencontainers.image.revision")
        self.input["image"] = {"name": Path(path).name, "ids": ids, "revision": revision, "layers": len(m["Layers"]),
                               "files": files, "skipped": skipped, "tags": m.get("RepoTags") or [], "steps": steps}
        found, info = self.gitleaks("dir", root.parent, "image")
        if found is None:
            self.area("image", info.pop("status"), info.pop("reason"), **info)
            return
        for x in found:
            rel = Path(x["file"]).relative_to(root)
            layer = int(rel.parts[0]) if rel.parts[0].isdigit() else None
            x["file"] = "/" + "/".join(rel.parts[1:]) if layer is not None else "이미지 설정"
            step = steps[layer][:120] if layer is not None and layer < len(steps) else None
            self.secret_finding("image", x, layer=layer, step=step, layer_file=x["file"])
        self.secrets["image"] = sorted({x["secret"] for x in found})
        self.area("image", "ok", "", **info, coverage={"layers": len(m["Layers"]), "files": files, "skipped": skipped,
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
                "--no-progress", "-q", "--timeout", "15m", *argv_tail[1:]]
        r = self.run(argv, "trivy")
        info = {"tool": "trivy", "version": tv["version"], "sha256": tv["sha256"], "exit_code": r.code, "seconds": r.seconds, "db": db}
        if r.status != "ok" or r.code != 0:
            return False, {**info, "status": r.status if r.status != "ok" else "failed",
                           "reason": f"Trivy {r.note or '실행 실패'}(종료 코드 {r.code})"}
        try:
            return json.loads(r.out), {**info, "scanners": scanners}
        except ValueError:
            return False, {**info, "status": "failed", "reason": "Trivy 결과를 읽지 못함"}

    def vuln_findings(self, area, doc):
        for res in doc.get("Results") or []:
            for v in res.get("Vulnerabilities") or []:
                f = {"tool": "trivy", "rule": v.get("VulnerabilityID"), "area": area, "category": "vuln",
                     "severity": v.get("Severity", "UNKNOWN"), "severity_raw": v.get("Severity"), "target": "artifact",
                     "grade": "measured", "file": res.get("Target"), "line": None, "package": v.get("PkgName"),
                     "installed": v.get("InstalledVersion"), "fixed": v.get("FixedVersion") or None,
                     "title": (v.get("Title") or "")[:200]}
                f["key"] = "|".join(str(x or "") for x in ("trivy", f["rule"], area, f["file"], f["package"], f["installed"]))
                self.findings.append(f)

    def scan_deps_config(self, tree):
        for _, p in tree.walk():  # 대상이 주석으로 결과를 숨기지 못하게 사본의 표시만 바꾼다. 길이와 행은 그대로다
            data = p.read_bytes()
            if b"trivy:" in data or b"tfsec:" in data:
                p.write_bytes(IGNORE_KEY.sub(b":ignor_", data))
        doc, info = self.trivy("deps", ["fs", str(tree.root)], ["vuln", "misconfig"])
        db = info.get("db", {})
        if doc is False:
            for a in ("deps", "config"):
                self.area(a, info["status"], info["reason"], **{k: v for k, v in info.items() if k not in ("status", "reason")})
            return
        self.vuln_findings("deps", doc)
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
                f["key"] = "|".join(str(x or "") for x in ("trivy", f["rule"], "config", f["file"], f["resource"] or f["line"]))
                self.findings.append(f)
        base = {k: v for k, v in info.items() if k not in ("scanners",)}
        if db.get("status") == "missing":
            self.area("deps", "not_checked", "취약점 DB 없음: 설정에서 DB를 받은 뒤 다시 점검하세요", **base)
        elif db.get("status") == "stale":
            self.area("deps", "stale", f"취약점 DB가 오래됨({db['updated_at'][:10]}): 찾은 것은 보이지만 '없음'은 말할 수 없음", **base)
        else:
            self.area("deps", "ok", "", **base, coverage={"what": "잠금·의존성 파일(Trivy 지원 형식)"})
        self.area("config", "ok", "", **base, coverage={"what": "Dockerfile, Terraform, Kubernetes YAML(Trivy 내장 규칙)"})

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
        py = [rel for rel, _ in tree.walk() if rel.endswith(".py")]
        if not py:
            self.area("code", "not_applicable", "Python 파일 없음")
            return
        c = self.tool("bandit")
        r = self.run([sys.executable, "-m", "bandit", "-r", str(tree.root), "-f", "json", "-q", "--ignore-nosec"], "bandit")
        info = {"tool": "bandit", "version": c["version"], "exit_code": r.code, "seconds": r.seconds}
        try:
            doc = json.loads(r.out) if r.status == "ok" and r.code in (0, 1) else None
        except ValueError:
            doc = None
        if doc is None:
            self.area("code", r.status if r.status != "ok" else "failed", f"Bandit 실행 실패(종료 코드 {r.code})", **info)
            return
        seen = Counter()
        for x in doc.get("results", []):
            rel = Path(x["filename"]).relative_to(tree.root).as_posix()
            seen[(x["test_id"], rel)] += 1
            f = {"tool": "bandit", "rule": x["test_id"], "area": "code", "category": "code", "severity": x["issue_severity"],
                 "severity_raw": x["issue_severity"], "confidence": x["issue_confidence"], "target": "artifact",
                 "grade": "measured", "file": rel, "line": x["line_number"], "title": (x["issue_text"].split(":")[0] if x["test_id"] in ("B105", "B106", "B107") else x["issue_text"])[:200],  # 이 셋은 비밀번호를 적는다
                 "cwe": (x.get("issue_cwe") or {}).get("id")}  # code 필드는 비밀값이 들어갈 수 있어 버린다
            f["key"] = f"bandit|{f['rule']}|{rel}|{seen[(x['test_id'], rel)]}"
            self.findings.append(f)
        errors = len(doc.get("errors", []))
        self.area("code", "ok" if not errors else "partial", f"파싱하지 못한 파일 {errors}개" if errors else "", **info,
                  coverage={"files": len(py), "what": "Python 코드"})

    def scan_rules(self, tree):
        r = self.run([sys.executable, "-I", rules.__file__, str(tree.root)], "rules")
        if r.status != "ok" or r.code != 0:
            self.area("rules", r.status if r.status != "ok" else "failed", f"Prism 규칙 {r.note or '실행 실패'}", tool="prism-rules", version=rules.VERSION)
            return
        out = json.loads(r.out)
        found, errors, self.review, self.declared = out["found"], out["errors"], out["review"], out["declared"]
        for x in found:
            f = {"tool": "prism", "rule": x["rule"], "area": "rules", "category": x["category"], "severity": x["severity"],
                 "severity_raw": None, "target": "declaration", "grade": "measured", "file": x["file"], "line": None,
                 "resource": x["resource"], "title": x["title"]}
            f["key"] = f"prism|{x['rule']}|{x['file']}|{x['resource']}"
            self.findings.append(f)
        self.area("rules", "ok" if not errors else "partial", "; ".join(errors[:5]), tool="prism-rules", version=rules.VERSION,
                  coverage={"what": "Compose, Terraform 보안 그룹(Prism 규칙 %d개)" % len(rules.RULES)})

    def languages(self, tree):
        count, names = Counter(), set()
        for rel, _ in tree.walk():
            name = PurePosixPath(rel).name
            names.add(name)
            if lang := LANG.get(PurePosixPath(rel).suffix.lower()):
                count[lang] += 1
            if name == "Dockerfile" or name.endswith(".tf") or re.match(r"(docker-)?compose.*\.ya?ml$", name):
                count["Dockerfile·Terraform·Compose"] += 1
        return {"files": dict(count), "js_lockfile": bool(JS_LOCKS & names)}

    def scrub(self):
        """찾은 원문이 다른 점검기의 설명, 파일 이름, 만든 단계에 섞여 있으면 지운다."""
        raws = sorted((x for x in self.raw if len(x) >= 6), key=len, reverse=True)
        if not raws:
            return
        pat = re.compile("|".join(map(re.escape, raws)))

        def clean(x):
            return pat.sub("***", x) if isinstance(x, str) else [clean(v) for v in x] if isinstance(x, list) else \
                {k: clean(v) for k, v in x.items()} if isinstance(x, dict) else x
        self.findings, self.review, self.input, self.areas, self.declared = map(clean, (self.findings, self.review, self.input, self.areas, self.declared))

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
                    for a in ("prepare", "source", "history", "deps", "config", "code", "rules"):
                        self.area(a, "aborted" if self.cancel.is_set() else "failed", reason(e))
            if tree:
                self.guard("source", self.scan_dir_secrets, "source", tree,
                           "커밋 " + self.input["commit"][:12] if self.input.get("commit") else "작업 폴더")
                if getattr(self, "uncommitted_tree", None):
                    self.guard("uncommitted", self.scan_dir_secrets, "uncommitted", self.uncommitted_tree, "커밋하지 않은 파일")
                if bare:
                    self.guard("history", self.scan_history, bare)
                else:
                    self.area("history", "not_checked", self.input.get("git_note") or ".git이 없어 이력은 확인 못 함(0건이 아님). git bundle create shop.bundle --all 로 올리세요")
                self.guard("deps", self.scan_deps_config, tree)
                self.guard("code", self.scan_code, tree)
                self.guard("rules", self.scan_rules, tree)
                self.input["languages"] = self.languages(tree)
            elif not source:
                for a in ("source", "history", "deps", "config", "code", "rules"):
                    self.area(a, "not_checked", "소스를 넣지 않음")
            if image:
                self.guard("image", self.scan_image, image)
                if self.areas.get("image", {}).get("status") != "failed":
                    self.guard("image_vuln", self.scan_image_packages, image)
            else:
                self.area("image", "not_checked", "이미지 파일을 넣지 않음")
                self.area("image_vuln", "not_checked", "이미지 파일을 넣지 않음")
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
