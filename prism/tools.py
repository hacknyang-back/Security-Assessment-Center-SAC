"""점검기의 고정 버전, 설치, 실행. 버전과 SHA-256이 다르면 실행하지 않는다(GHSA-69fq-xp46-6x23: 2026년 3월 Trivy 배포본 변조).
설치와 DB 갱신은 사용자가 요청할 때만 한다. 점검 중에는 네트워크를 쓰지 않는다."""
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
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
            "GIT_ALLOW_PROTOCOL": "file", "TRIVY_DISABLE_TELEMETRY": "true"}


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


def run(argv, *, timeout, cancel=None, cwd=None, env=None, max_output=256 << 20):
    """셸 없이 고정된 인자 배열로 실행한다. 시간·출력 한도와 취소가 있고, 끝나면 프로세스 그룹 전체를 정리한다."""
    cancel = cancel or threading.Event()
    with _SLOTS:
        t0 = time.monotonic()
        try:
            p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 cwd=cwd, env=env, start_new_session=True)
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
            if cancel.wait(0.1):
                state, note = "aborted", "사용자가 취소함"
            elif time.monotonic() - t0 > timeout:
                state, note = "timeout", f"{timeout}초 한도 초과"
            elif over.is_set():
                state, note = "error", "출력 한도 초과"
        _kill(p)
        for t in threads:
            t.join(5)
        if over.is_set() and state == "ok":
            state, note = "error", "출력 한도 초과"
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
