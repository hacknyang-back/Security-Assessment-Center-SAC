"""설치·시작·종료 명령을 실제 프로세스로 시험한다. 실제 데이터 폴더와 기본 포트는 쓰지 않는다."""
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import httpx
import pytest

from .helpers import ROOT


@pytest.fixture
def cli(tmp_path):
    home = tmp_path / "home"
    with socket.socket() as sk:
        sk.bind(("127.0.0.1", 0))
        port = sk.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"} | {"PRISM_HOME": str(home)}

    def run(*a, stdin="", cwd=ROOT):
        return subprocess.run([sys.executable, "-m", "prism", *a], input=stdin, capture_output=True, text=True, env=env, cwd=cwd, timeout=90)

    run.home, run.port, run.tmp = home, port, tmp_path
    yield run
    run("stop")


def test_setup_start_status_restart_stop(cli):
    proj = cli.tmp / "projects"
    proj.mkdir()
    assert cli("setup", "--allow", str(cli.tmp.home() if hasattr(cli.tmp, "home") else "/")).returncode == 2  # 홈 전체는 거부
    r = cli("setup", "--allow", str(proj), "--port", str(cli.port), "--admin", "kim", "--password-stdin", stdin="short\n")
    assert r.returncode == 2 and "10자" in r.stderr
    r = cli("setup", "--allow", str(proj), "--port", str(cli.port), "--admin", "kim", "--password-stdin", stdin="correct-horse-9\n")
    assert r.returncode == 0, r.stderr
    assert cli("setup", "--admin", "lee", "--password-stdin", stdin="correct-horse-9\n").returncode == 2  # 관리자는 한 번만
    assert oct(cli.home.stat().st_mode & 0o777) == "0o700"
    r = cli("start")
    assert r.returncode == 0 and f"http://127.0.0.1:{cli.port}" in r.stdout and f"ssh -L {cli.port}:127.0.0.1:{cli.port}" in r.stdout, r.stdout + r.stderr
    st = json.loads(cli("status").stdout)
    assert st["running"] and st["allowed_roots"] == [str(proj)]
    listen = subprocess.run(["ss", "-ltnH", f"sport = :{cli.port}"], capture_output=True, text=True).stdout
    assert f"127.0.0.1:{cli.port}" in listen and "0.0.0.0" not in listen.split()[3]
    req = urllib.request.Request(f"http://127.0.0.1:{cli.port}/api/auth/login", data=json.dumps({"username": "kim", "password": "correct-horse-9"}).encode(),
                                 headers={"Content-Type": "application/json"})
    assert json.load(urllib.request.urlopen(req))["user"]["admin"] is True
    assert "이미 실행 중" in cli("start").stdout
    pid = st["pid"]
    assert cli("restart").returncode == 0 and json.loads(cli("status").stdout)["pid"] != pid
    assert "멈췄습니다" in cli("stop").stdout and not json.loads(cli("status").stdout)["running"]
    assert "correct-horse-9" not in (cli.home / "prism.log").read_text()


def test_start_does_not_touch_other_process_on_port(cli):
    cli("setup", "--port", str(cli.port))
    with socket.socket() as other:
        other.bind(("127.0.0.1", cli.port))
        other.listen()
        r = cli("start")
        assert r.returncode == 2 and "--port" in r.stderr
        with socket.create_connection(("127.0.0.1", cli.port), 2):
            pass


def _procs(text):
    """명령줄에 text가 있는 프로세스."""
    out = []
    for p in Path("/proc").glob("[0-9]*/cmdline"):
        try:
            if text.encode() in p.read_bytes():
                out.append(p.parent.name)
        except OSError:
            pass
    return out


def test_status_and_restart_follow_the_port_in_use_and_one_server_per_data_folder(cli):
    cli("setup", "--port", "1")  # 설정의 포트와 다른 포트로 켠다
    assert cli("start", "--port", str(cli.port)).returncode == 0
    assert json.loads(cli("status").stdout)["url"].endswith(f":{cli.port}")
    r = cli("restart")
    assert r.returncode == 0 and f":{cli.port}" in r.stdout, r.stdout + r.stderr
    r = cli("serve", "--port", str(cli.port + 1 if cli.port < 65535 else cli.port - 1))
    assert r.returncode == 2 and "이미 실행 중" in r.stderr
    assert json.loads(cli("status").stdout)["running"]


def test_stop_ends_a_running_scan_and_leaves_no_copy(cli):
    proj = cli.tmp / "projects"
    (proj / "big").mkdir(parents=True)
    for n in range(40):
        (proj / "big" / f"{n}.txt").write_text(f"token_{n} = value key secret password api\n" * 120_000)
    cli("setup", "--allow", str(proj), "--port", str(cli.port), "--admin", "kim", "--password-stdin", stdin="correct-horse-9\n")
    src = Path(os.environ.get("PRISM_HOME") or Path.home() / ".local/share/prism")
    (cli.home / "tools").symlink_to(src / "tools")
    assert cli("start").returncode == 0
    base = f"http://127.0.0.1:{cli.port}/api"
    with httpx.Client() as c:
        h = {"X-CSRF-Token": c.post(f"{base}/auth/login", json={"username": "kim", "password": "correct-horse-9"}).json()["csrf"]}
        pid = c.post(f"{base}/projects", json={"name": "big"}, headers=h).json()["id"]
        assert c.post(f"{base}/projects/{pid}/scans", data={"mode": "folder", "path": str(proj / "big")}, headers=h).status_code == 200
    until = time.monotonic() + 60
    while not _procs(f"{cli.home}/tmp") and time.monotonic() < until:
        time.sleep(0.05)
    assert _procs(f"{cli.home}/tmp")  # 점검기가 돌고 있다
    t0 = time.monotonic()
    assert "멈췄습니다" in cli("stop").stdout and time.monotonic() - t0 < 10
    assert not _procs(f"{cli.home}/tmp") and not list((cli.home / "tmp").iterdir())
