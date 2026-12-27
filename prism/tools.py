"""점검기의 고정 버전, 설치, 실행. 버전과 SHA-256이 다르면 실행하지 않는다(GHSA-69fq-xp46-6x23: 2026년 3월 Trivy 배포본 변조).
설치와 DB 갱신은 사용자가 요청할 때만 한다. 점검 중에는 네트워크를 쓰지 않는다."""
import functools
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path

from . import config

TOOLS = {
    "gitleaks": {
        "version": "8.30.1", "license": "MIT", "size_mb": 21, "member": "gitleaks",
        "url": "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz",
        "archive_sha256": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
        "sha256": "88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509",
    },
    "trivy": {
        "version": "0.77.0", "license": "Apache-2.0", "size_mb": 170, "member": "trivy",
        "url": "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz",
        "archive_sha256": "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6",
        "sha256": "ced1c210b96d6c27142c6d08b2abcd5a818cc3248c9d98deb23e8f93ed39ac37",
    },
}
BANDIT = "1.9.4"  # requirements.lock에 해시로 고정
DB_MB = 1900  # Trivy 취약점 DB를 푼 크기의 대략값. Java DB는 받지 않는다(docs/DECISIONS.md D-T2)
DB_STALE_DAYS = 7
_SLOTS = threading.BoundedSemaphore(2)  # 동시에 도는 점검기 프로세스 수
MEMORY = min(3 << 30, os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") * 35 // 100)  # 점검기 하나가 쓰는 메모리의 한도. 둘이 함께 돌아도 컴퓨터를 다 쓰지 않는다


def tool_path(name):
    t = TOOLS[name]
    return config.path("tools", f"{name}-{t['version']}", t["member"])


def sha256(p, chunk=1 << 20):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while b := f.read(chunk):
            h.update(b)
    return h.hexdigest()


def check(name):
    """점검기 상태: ok | missing | hash_mismatch. 실행할 때마다 다시 확인한다."""
    if name == "bandit":
        try:
            v = metadata.version("bandit")
        except metadata.PackageNotFoundError:
            return {"name": name, "status": "missing", "version": BANDIT}
        return {"name": name, "status": "ok" if v == BANDIT else "hash_mismatch", "version": v, "expected": BANDIT, "license": "Apache-2.0"}
    t, p = TOOLS[name], tool_path(name)
    if not p.is_file():
        return {"name": name, "status": "missing", "version": t["version"], "size_mb": t["size_mb"]}
    got = sha256(p)
    return {"name": name, "status": "ok" if got == t["sha256"] else "hash_mismatch", "version": t["version"],
            "sha256": got, "path": str(p), "license": t["license"]}


LOOSE = "(?i)^true|false|null$"  # 값이 true·false·null인 것을 빼려던 줄. 괄호가 없어 null로 끝나거나 안에 false가 든 진짜 비밀값도 버린다


# Gitleaks의 기본 규칙(generic-api-key)이 보지 않는 비밀번호: 기호가 든 것과 접속 주소(postgres://이름:값@주소)에 적은 것. 기본 규칙이 보는 모양은 빼서 같은 것을 두 번 적지 않는다
_NAMED = r"""[\w.-]{0,40}(?:passw(?:or)?d|passphrase|pwd|(?:[_.-]|\b)pass|비밀번호)(?:[_.-]?[\w-]{0,12})"""
_NOT_PASSWORDS = r"""
  '^\D+$', '^[^A-Za-z]+$', '^[\w.=-]+$', '^[A-Za-z0-9][A-Za-z0-9+/]{11,}={0,3}$',
  '\$[\{\(A-Za-z_]|\{\{|\{\w*\}|<[^>]*>|%[({]|%[A-Z_]+%|\*\*\*|\.\.\.|xxxx',
  '^[&*!|>]|^[\[({].*|^(?:/|\.{1,2}/|~/)|://|^\w+(?:\.\w+)*[(\[]|\)$|\(\?|\\[dws]|\[\^?[a-z0]-[z9]',
  '(?i)change.?me|example|placeholder|your[_-]|^\$(?:2[abxy]|5|6|argon2\w*|pbkdf2[\w-]*)\$|^\{\w+\}|^(?:ENC|vault|sha\d+|arn)[(\[:]',
  '^[\w.+-]+@[\w-]+(?:\.[\w-]+)+$', '^\w+=[^=]*[,;&]\w+=',
"""
OWN_RULES = rf"""

[[rules]]
id = "prism-password"
description = "기호가 든 비밀번호"
regex = """ + "\'\'\'" + rf"""(?i){_NAMED}\\?["'\x60]?\s*(?::=|=>|[:=])\s*(?:\\?"([^"\s\\]{{8,100}})\\?"|\\?'([^'\s\\]{{8,100}})\\?'|\x60([^\x60\s]{{8,100}})\x60)""" + "\'\'\'" + rf"""
entropy = 2.9
keywords = ["pass", "pwd", "비밀번호"]
[[rules.allowlists]]
regexes = [{_NOT_PASSWORDS}]

[[rules]]
id = "prism-password-plain"
description = "기호가 든 비밀번호(설정 파일)"
path = '(?i)(?:^|[/.])env(?:\.[\w-]+)?$|\.(?:ya?ml|properties|ini|cfg|conf|cnf|toml)$'
regex = """ + "\'\'\'" + rf"""(?im)^[ \t]*(?:export[ \t]+|-[ \t]+)?{_NAMED}[ \t]*[:=][ \t]*([^\s"'\x60#]\S{{7,99}})[ \t]*(?:[ \t]#.*)?\r?$""" + "\'\'\'" + rf"""
entropy = 2.9
keywords = ["pass", "pwd", "비밀번호"]
[[rules.allowlists]]
regexes = [{_NOT_PASSWORDS}]

[[rules]]
id = "prism-connection-password"
description = "접속 문자열에 적은 비밀번호"
regex = """ + "\'\'\'" + r"""(?i)(?:server|host|data source|user id|uid|database|username)=[^\r\n]{0,300}?;\s*(?:password|pwd)=([^\s"'\x60;&<>{}$\\]{6,100})(?:[;"'\\]|$)|\b(?:password|pwd)=([^\s"'\x60;&<>{}$\\]{6,100});\s*(?:server|host|data source|user id|uid|database|username)=""" + "\'\'\'" + r"""
entropy = 2.5
keywords = ["password=", "pwd="]
[[rules.allowlists]]
regexes = ['^\D+$', '(?i)change.?me|example|placeholder|your[_-]|xxxx|\*\*\*|\.\.\.|^passw(?:or)?d\d{0,4}$', '%[({s]']

[[rules]]
id = "prism-netrc-password"
description = ".netrc에 적은 비밀번호"
path = '(?i)(?:^|/)[._]netrc$'
regex = """ + "\'\'\'" + r"""\bpassword\s+([^\s<>{}$]{4,200})(?:\s|$)""" + "\'\'\'" + r"""
keywords = ["password"]
[[rules.allowlists]]
regexes = ['(?i)change.?me|example|placeholder|your[_-]|xxxx|\*\*\*|\.\.\.|^password$']

[[rules]]
id = "prism-url-password"
description = "접속 주소에 적은 비밀번호"
regex = """ + "\'\'\'" + r"""(?i)\b[a-z][a-z0-9+.-]{1,30}://[^\s"'\x60:/@<>{}$%]{0,64}:([^\s"'\x60/@<>{}$]{8,100})@[\w\[]""" + "\'\'\'" + r"""
entropy = 2.9
keywords = ["://"]
[[rules.allowlists]]
regexes = ['^\D+$', '^\d+$', '^\d{2,5},', '(?i)change.?me|example|placeholder|your[_-]|xxxx|\*\*\*|\.\.\.|^passw(?:or)?d\d{0,4}$', '%[({s]']
"""

ESCAPED = ((r"""|\\[nr]|$)""", r"""|\\[nrt"\x27\x60]|$)"""), (r"""[\x60'"\s=]{0,5}""", r"""(?:[\x60'"\s=]|\\["\x27\x60]){0,5}"""), (r"""[\s'"]{0,3}""", r"""(?:[\s'"]|\\["\x27\x60]){0,3}"""))  # 노트북이나 JSON 안의 코드에서는 따옴표가 \"로 적힌다. 기본 규칙은 그것을 값의 처음과 끝으로 보지 않는다


@functools.lru_cache(maxsize=1)
def secret_rules(path, _sha256):
    """Gitleaks의 기본 규칙에서 '이 경로는 보지 않는다'는 목록을 빼고, 너무 넓은 허용 줄 하나(LOOSE)를 바로잡은 설정. 기본 목록은 node_modules, vendor, 잠금 파일, .svg, .pdf 이름의 파일을 말없이 건너뛴다.
    그 자리에 넣은 비밀값도 커밋된 것이다. 규칙은 해시를 확인한 실행 파일 안에 글로 들어 있어 거기서 꺼낸다. 규칙이 온전하지 않으면 점검하지 않는다."""
    data = Path(path).read_bytes()
    text = data[data.rindex(b"# Allowlists instruct gitleaks", 0, data.index(b'title = "gitleaks config"')):]
    text = text[:re.search(rb"[^\t\n\x20-\x7e\x80-\xff]", text).start()].decode()
    paths = r"paths = \[\n(?:[ \t]+[^\n]*\n)+\]\n"
    out = re.sub(rf"\[\[rules\.allowlists\]\]\n{paths}(?=\n|\[|$)", "", re.sub(rf"(\[allowlist\]\n(?:\w+ = \"[^\n]*\n)?){paths}", r"\1", text, count=1))
    out = out.replace(f"'''{LOOSE}'''", "'''(?i)^(?:true|false|null)$'''", 1)
    for was, new in ESCAPED:
        if out.count(was) < 100:
            raise RuntimeError("Gitleaks의 규칙을 읽지 못함")
        out = out.replace(was, new)
    doc = tomllib.loads(out)
    if len(doc["rules"]) != len(tomllib.loads(text)["rules"]) or "paths" in doc["allowlist"] or LOOSE in doc["allowlist"]["regexes"] or "(?i)^(?:true|false|null)$" not in doc["allowlist"]["regexes"] or any(set(a) == {"paths"} for r in doc["rules"] for a in r.get("allowlists", [])):
        raise RuntimeError("Gitleaks의 규칙을 읽지 못함")
    return out + OWN_RULES


def trivy_db():
    """Trivy DB 날짜. 없거나 오래됐으면 취약점은 '확인 못 함'이다."""
    meta = config.path("trivy-cache", "db", "metadata.json")
    if not meta.exists():
        return {"status": "missing", "need_mb": DB_MB}
    m = json.loads(meta.read_text())
    updated = datetime.fromisoformat(m["UpdatedAt"].replace("Z", "+00:00"))
    age = (datetime.now(timezone.utc) - updated).days
    return {"status": "stale" if age > DB_STALE_DAYS else "ok", "updated_at": updated.isoformat(), "age_days": age,
            "downloaded_at": m.get("DownloadedAt"), "version": m.get("Version")}


_shown = {}


def _look(name):
    """화면에 보일 상태. 실행 파일이 그대로면(크기, 바뀐 시각) 다시 해시하지 않는다. 점검을 시작할 때는 check()가 늘 새로 해시한다."""
    try:
        st = tool_path(name).stat()
    except (KeyError, OSError):
        return check(name)
    key = (name, str(tool_path(name)), st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    if _shown.get(name, (None,))[0] != key:
        _shown[name] = (key, check(name))
    return dict(_shown[name][1])


def status():
    return {"tools": [_look("gitleaks"), _look("trivy"), check("bandit")], "db": trivy_db(),
            "disk_free_mb": shutil.disk_usage(config.HOME if config.HOME.exists() else Path.home()).free >> 20}


def _download(url, dest, limit_mb):
    with urllib.request.urlopen(url, timeout=60) as r, open(dest, "wb") as f:
        total = 0
        while chunk := r.read(1 << 20):
            total += len(chunk)
            if total > limit_mb << 20:
                raise RuntimeError("다운로드 크기가 예상보다 큼")
            f.write(chunk)


def install(name):
    """배포본과 실행 파일의 해시를 모두 확인한 뒤에만 설치한다."""
    t = TOOLS[name]
    dest = tool_path(name)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        arc = Path(tmp, "a.tar.gz")
        try:
            _download(t["url"], arc, t["size_mb"] * 2)
        except OSError as e:  # URLError, 시간 초과, 연결 끊김
            raise RuntimeError(f"{name}을 내려받지 못했습니다. 인터넷 연결을 확인하세요({type(e).__name__})") from None
        if sha256(arc) != t["archive_sha256"]:
            raise RuntimeError(f"{name} 배포본 해시 불일치: 설치하지 않음")
        with tarfile.open(arc) as tf:
            m = tf.getmember(t["member"])
            if not m.isfile():
                raise RuntimeError("배포본 구성이 예상과 다름")
            with tf.extractfile(m) as src, open(Path(tmp, "bin"), "wb") as out:
                shutil.copyfileobj(src, out)
        if sha256(Path(tmp, "bin")) != t["sha256"]:
            raise RuntimeError(f"{name} 실행 파일 해시 불일치: 설치하지 않음")
        os.chmod(Path(tmp, "bin"), 0o755)
        Path(tmp, "bin").replace(dest)
    return check(name)


def update_db(cancel=None):
    """사용자가 누를 때만 네트워크로 Trivy DB를 받는다."""
    c = check("trivy")
    if c["status"] != "ok":
        raise RuntimeError("Trivy가 설치되지 않았거나 해시가 다름")
    r = run([c["path"], "image", "--download-db-only", "--cache-dir", str(config.path("trivy-cache")), "--no-progress",
             "--skip-version-check", "--disable-telemetry", "-q"], timeout=1800, cancel=cancel)
    if r.status != "ok" or r.code != 0:
        raise RuntimeError(f"DB 받기 실패({r.status}, 종료 코드 {r.code})")
    return trivy_db()


@dataclass
class Run:
    status: str  # ok(끝까지 실행됨) | timeout | aborted | error
    code: int | None
    out: bytes = b""
    err: bytes = b""
    seconds: float = 0.0
    note: str = field(default="")


def clean_env(home):
    """점검기에 넘기는 최소 환경. 사용자의 Git·점검기 설정과 비밀 환경 변수를 넘기지 않는다."""
    return {"PATH": "/usr/bin:/bin", "HOME": str(home), "LANG": "C.UTF-8", "TMPDIR": str(home),
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": "file", "TRIVY_DISABLE_TELEMETRY": "true", "GOMEMLIMIT": str(MEMORY * 3 // 4)}


def _used(pid):
    """프로세스와 그 자식이 쓰는 메모리. 파일을 비춘 것은 언제든 비울 수 있어 빼고, 스왑으로 밀려난 것은 넣는다."""
    total, todo = 0, [str(pid)]
    while todo:
        p = Path("/proc", todo.pop())
        try:
            total += sum(int(n) for n in re.findall(r"(?m)^(?:RssAnon|VmSwap):\s*(\d+) kB", (p / "status").read_text())) << 10
            todo += [x for t in (p / "task").iterdir() for x in (t / "children").read_text().split()]  # Go 프로그램은 어느 스레드에서나 자식을 만든다
        except OSError:  # 그 사이에 끝남
            pass
    return total


def _kill(p):
    """프로세스 그룹 전체를 끝낸다. 정상 종료한 뒤에도 남은 자식이 있으면 정리한다."""
    for sig, wait in ((signal.SIGTERM, 2), (signal.SIGKILL, None)):
        try:
            os.killpg(p.pid, sig)
        except ProcessLookupError:
            pass
        try:
            p.wait(wait)
        except subprocess.TimeoutExpired:
            pass


DIES_WITH_US = ["/usr/bin/setpriv", "--pdeathsig", "KILL"] if os.path.exists("/usr/bin/setpriv") else []  # 서버가 강제로 꺼져도(kill -9) 점검기가 혼자 남지 않는다
TOO_LONG = "출력 한도 초과"


def run(argv, *, timeout, cancel=None, cwd=None, env=None, max_output=256 << 20, given=None, largest=None):
    """셸 없이 고정된 인자 배열로 실행한다. given: 표준 입력으로 줄 파일. largest: 이 프로세스가 쓸 수 있는 가장 큰 파일(바이트). 시간·출력·메모리 한도와 취소가 있고, 끝나면 프로세스 그룹 전체를 정리한다."""
    cancel = cancel or threading.Event()
    argv = [*(["/usr/bin/prlimit", f"--fsize={largest}"] if largest else []), *DIES_WITH_US, *argv]
    with _SLOTS:
        t0 = time.monotonic()
        try:
            with open(given or os.devnull, "rb") as stdin:
                p = subprocess.Popen(argv, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd, env=env, start_new_session=True)
        except OSError as e:
            return Run("error", None, err=str(e).encode(), note="실행할 수 없음")
        bufs, over = [bytearray(), bytearray()], threading.Event()

        def pump(stream, buf):
            while chunk := stream.read(65536):
                if len(buf) + len(chunk) > max_output:
                    over.set()
                    return
                buf += chunk

        threads = [threading.Thread(target=pump, args=(s, b), daemon=True) for s, b in zip((p.stdout, p.stderr), bufs)]
        for t in threads:
            t.start()
        state, note = "ok", ""
        while p.poll() is None and state == "ok":
            if cancel.wait(min(0.1, max(0.002, (time.monotonic() - t0) / 8))):  # 처음에는 자주, 오래 걸리면 0.1초마다 본다. 짧은 git 명령이 끝난 뒤 0.1초를 채워 기다리지 않게
                state, note = "aborted", "사용자가 취소함"
            elif time.monotonic() - t0 > timeout:
                state, note = "timeout", f"{timeout}초 한도 초과"
            elif over.is_set():
                state, note = "error", TOO_LONG
            elif _used(p.pid) > MEMORY:  # 작은 파일 하나로도 점검기가 몇 GB를 쓰게 할 수 있다. 그대로 두면 같은 컴퓨터의 다른 서비스가 죽는다
                state, note = "error", f"메모리 한도({MEMORY >> 20:,}MB) 초과"
        _kill(p)
        for t in threads:
            t.join(5)
        if over.is_set() and state == "ok":
            state, note = "error", TOO_LONG
        return Run(state, p.returncode if state == "ok" else None, bytes(bufs[0]), bytes(bufs[1]),
                   round(time.monotonic() - t0, 2), note)


if __name__ == "__main__":  # python -m prism.tools install | db | status
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if cmd == "install":
        for n in TOOLS:
            print(json.dumps(install(n), ensure_ascii=False))
    elif cmd == "db":
        print(json.dumps(update_db(), ensure_ascii=False))
    else:
        print(json.dumps(status(), ensure_ascii=False, indent=1))
