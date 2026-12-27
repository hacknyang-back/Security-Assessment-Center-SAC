"""배포 묶음으로 새로 설치, 앞 버전에서 올리기, 되돌리기를 빈 폴더에서 끝까지 해 본다.
부르는 법: python tests/install_check.py --new 새묶음.tar.gz --old 앞묶음.tar.gz --tools 점검기를_받아_둔_데이터_폴더
이미 쓰는 프리즘의 데이터 폴더와 포트는 건드리지 않는다. 하나라도 다르면 멈추고 1로 끝난다."""
import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path

PW = "correct-horse-9"
BAD = {"app/main.py": "import pickle\n\n\ndef read(a):\n    return pickle.loads(a)\n", "compose.yaml": "services:\n  web:\n    image: a:1\n    privileged: true\n  db:\n    image: mariadb:11.4\n    ports: ['3306:3306']\n",
       "Dockerfile": "FROM python:3.12\nCMD python main.py\n"}
GOOD = {"app/main.py": "import json\n\n\ndef read(a):\n    return json.loads(a)\n", "compose.yaml": "services:\n  web:\n    image: a:1\n  db:\n    image: mariadb:11.4\n",
        "Dockerfile": "FROM python:3.12\nUSER 1000\nCMD python main.py\n"}


def say(text):
    print(time.strftime("%H:%M:%S"), text, flush=True)


def need(ok, text):
    if not ok:
        sys.exit(f"틀림: {text}")
    say(f"맞음: {text}")


class Prism:
    """묶음 하나로 설치한 프로그램 폴더."""
    def __init__(self, bundle, to):
        with tarfile.open(bundle) as t:
            t.extractall(to, filter="data")
        self.at = next(Path(to).iterdir())
        subprocess.run([sys.executable, "-m", "venv", self.at / ".venv"], check=True)
        subprocess.run([self.at / ".venv/bin/pip", "install", "-q", "--require-hashes", "-r", self.at / "requirements.lock"], check=True)

    def cli(self, home, *a, **k):
        env = {x: v for x, v in os.environ.items() if not x.startswith("PYTHON")} | {"PRISM_HOME": str(home)}
        r = subprocess.run([self.at / ".venv/bin/python", "-m", "prism", *a], cwd=self.at, env=env, capture_output=True, text=True, **k)
        if r.returncode:
            sys.exit(f"틀림: prism {a[0]} → {r.returncode}\n{r.stdout[-800:]}\n{r.stderr[-1500:]}")
        return r.stdout


class Web:
    def __init__(self, port):
        self.base, self.csrf = f"http://127.0.0.1:{port}", ""
        self.open = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(CookieJar()))
        self.csrf = self("POST", "/api/auth/login", {"username": "owner", "password": PW})["csrf"]

    def __call__(self, method, url, body=None, form=None):
        head = {"Origin": self.base, "X-CSRF-Token": self.csrf}
        data = json.dumps(body).encode() if body is not None else None
        if form is not None:
            data, head["Content-Type"] = urllib.parse.urlencode(form).encode(), "application/x-www-form-urlencoded"
        elif data is not None:
            head["Content-Type"] = "application/json"
        with self.open.open(urllib.request.Request(self.base + url, data=data, headers=head, method=method), timeout=60) as r:
            raw = r.read()
            return json.loads(raw) if "json" in r.headers.get("Content-Type", "") else raw.decode()


def home(to, tools):
    to.mkdir(mode=0o700)
    for n in ("tools", "trivy-cache"):
        (to / n).symlink_to(Path(tools, n).resolve())
    return to


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def put(root, files, text):
    git = lambda *a: subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], check=True, capture_output=True)  # noqa: E731
    root.mkdir(parents=True, exist_ok=True)
    if not (root / ".git").exists():
        git("init", "-q")
    for n, x in files.items():
        (root / n).parent.mkdir(parents=True, exist_ok=True)
        (root / n).write_text(x)
    git("add", "-A")
    git("commit", "-qm", text)


def scan(web, p, root):
    run = web("POST", f"/api/projects/{p}/scans", form={"mode": "folder", "path": str(root)})["id"]
    until = time.monotonic() + 600
    while (x := next(r for r in web("GET", f"/api/projects/{p}/scans") if r["id"] == run))["status"] in ("queued", "running"):
        if time.monotonic() > until:
            sys.exit("틀림: 점검이 10분 안에 끝나지 않음")
        time.sleep(0.5)
    return x["status"], run


def found(web, p):
    return {(f["rule"], f["file"]): f["status"] for f in web("GET", f"/api/projects/{p}/findings?size=200")["rows"] if f["area"] in ("code", "config", "rules")}


def main():
    ap = argparse.ArgumentParser()
    for x in ("--new", "--old", "--tools"):
        ap.add_argument(x, required=True)
    args = ap.parse_args()
    names = {}
    for x in (args.old, args.new):
        with tarfile.open(x) as t:
            names[x] = {m.name.partition("/")[2] for m in t.getmembers() if m.isfile()}
    hashed = lambda xs: {x for x in xs if not x.startswith("prism/static/app/assets/")}  # noqa: E731  화면 파일은 빌드할 때마다 이름의 해시가 바뀐다
    say(f"묶음의 파일: 앞 {len(names[args.old])}개, 새것 {len(names[args.new])}개")
    say(f"새로 들어감: {sorted(hashed(names[args.new]) - hashed(names[args.old]))}")
    say(f"빠짐: {sorted(hashed(names[args.old]) - hashed(names[args.new]))}")
    with tempfile.TemporaryDirectory(prefix="prism-install-") as tmp:
        tmp = Path(tmp)
        new, old = Prism(args.new, tmp / "new"), Prism(args.old, tmp / "old")
        shop = tmp / "allowed/shop"
        put(shop, BAD, "처음")

        # 새로 설치
        a, at = home(tmp / "home-a", args.tools), port()
        new.cli(a, "setup", "--allow", str(tmp / "allowed"), "--port", str(at), "--admin", "owner", "--password-stdin", input=PW + "\n")
        new.cli(a, "start")
        try:
            web = Web(at)
            page = web("GET", "/")
            assets = [x.split('"')[0] for x in page.split('src="')[1:] + page.split('href="')[1:] if x.startswith("/")]
            need(assets and all(web("GET", x) is not None for x in assets if not x.endswith((".png", ".woff2", ".ico"))), f"새로 설치한 화면이 열림(딸린 파일 {len(assets)}개)")
            p = web("POST", "/api/projects", {"name": "shop", "kind": "real"})["id"]
            status, _ = scan(web, p, shop)
            fresh = found(web, p)
            need(status in ("ok", "partial") and {("B301", "app/main.py"), ("compose-privileged", "compose.yaml"), ("compose-db-port-published", "compose.yaml"), ("DS-0002", "Dockerfile")} <= set(fresh), f"새로 설치하고 점검함({status}, 발견 {len(fresh)}건)")
        finally:
            new.cli(a, "stop")

        # 앞 버전에서 올리기
        b, at = home(tmp / "home-b", args.tools), port()
        old.cli(b, "setup", "--allow", str(tmp / "allowed"), "--port", str(at), "--admin", "owner", "--password-stdin", input=PW + "\n")
        old.cli(b, "start")
        try:
            web = Web(at)
            p = web("POST", "/api/projects", {"name": "shop", "kind": "real"})["id"]
            scan(web, p, shop)
            one = next(f for f in web("GET", f"/api/projects/{p}/findings?size=200")["rows"] if f["rule"] == "DS-0026")
            web("POST", f"/api/projects/{p}/findings/{one['id']}/status", {"status": "accepted", "reason": "시험에서 받아들임", "until": "2099-01-01"})
            before = found(web, p)
        finally:
            old.cli(b, "stop")
        shutil.copytree(b, tmp / "backup", symlinks=True)
        new.cli(b, "start")
        try:
            web = Web(at)
            need(found(web, p) == before and before[("DS-0026", "Dockerfile")] == "accepted", f"올린 직후의 발견과 결정이 같음({len(before)}건)")
            scan(web, p, shop)
            again = found(web, p)
            need({k: v for k, v in again.items() if k in before} == before, "같은 커밋을 다시 점검해도 같음")
            put(shop, GOOD, "고침")
            scan(web, p, shop)
            after = found(web, p)
            fixed = [("B301", "app/main.py"), ("compose-privileged", "compose.yaml"), ("compose-db-port-published", "compose.yaml"), ("DS-0002", "Dockerfile")]
            need(all(after[k] == "verified" for k in fixed) and after[("DS-0026", "Dockerfile")] == "accepted", f"넷을 고치니 모두 재점검으로 확인됨: {[after[k] for k in fixed]}")
        finally:
            new.cli(b, "stop")

        # 되돌리기: README의 방법(백업한 폴더를 제자리에 두고 앞 버전을 켬)
        b.rename(tmp / "home-b-new")
        shutil.copytree(tmp / "backup", b, symlinks=True)
        old.cli(b, "start")
        try:
            need(found(Web(at), p) == before, "백업으로 되돌리니 올리기 전과 같음")
        finally:
            old.cli(b, "stop")
        b.rename(tmp / "home-b-old")
        (tmp / "home-b-new").rename(b)
        old.cli(b, "start")
        try:
            need(found(Web(at), p) == after, "백업 없이 앞 버전을 켜도 새 버전에서 만든 자료가 열림")
        finally:
            old.cli(b, "stop")
    say("모두 맞음")


if __name__ == "__main__":
    import urllib.parse
    main()
