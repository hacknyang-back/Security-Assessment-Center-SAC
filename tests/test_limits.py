"""v0.7.0: 남이 만든 자료 하나로 서버의 메모리, 디스크, 시간을 다 쓰게 하지 못한다. 막는 시험마다 되어야 하는 경우를 함께 둔다."""
import asyncio
import hashlib
import io
import json
import os
import subprocess
import tarfile
import threading
import time
from pathlib import Path

import pytest

from prism import api, scan as S, tools
from prism.scan import Scan
from tests.helpers import make_image, word
from tests.test_api import BASE, Web, home, project, web  # noqa: F401
from tests.test_review import git, new_repo
from tests.test_scan import KEY, need_tools

MB = 1 << 20


# ---- 1. 로그인하기 전에 본문을 다 읽지 않는다
def send(path, parts, headers=(), method="POST"):
    """서버에 본문을 1MB씩 보낸다. 반환: (답의 번호, 서버가 읽은 MB, 답)."""
    read, said = [0], {}

    async def receive():
        if read[0] >= parts:
            return {"type": "http.request", "body": b"", "more_body": False}
        read[0] += 1
        return {"type": "http.request", "body": b"a" * MB, "more_body": True}

    async def reply(m):
        said["status"] = m.get("status", said.get("status"))
        said["body"] = said.get("body", b"") + m.get("body", b"")
    head = [(b"host", b"127.0.0.1:18730"), *((k.encode(), v.encode()) for k, v in headers)]
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
             "scheme": "http", "headers": head, "client": ("127.0.0.1", 5), "server": ("127.0.0.1", 18730), "state": {}}
    asyncio.run(api.app(scope, receive, reply))
    return said["status"], read[0], said["body"]


FORM = ("content-type", "multipart/form-data; boundary=x")
JSON = ("content-type", "application/json")


@pytest.mark.parametrize("path,kind", [("/api/auth/login", JSON), ("/api/restore", FORM), ("/api/projects/x/scans", FORM), ("/api/projects", JSON), ("/api/projects/x/cloud", FORM), ("/api/users", ("content-type", "text/plain"))])
def test_a_large_body_is_refused_before_it_is_read(home, path, kind):  # noqa: F811
    status, read, _ = send(path, 300, [kind])
    assert status in (401, 413) and read <= 5, (status, read)
    status, read, _ = send(path, 300, [kind, ("content-length", str(300 * MB))])
    assert status in (401, 413) and read <= 5, (status, read)


@pytest.mark.parametrize("path", ["/api/auth/login", "/api/restore", "/api/projects"])
def test_another_site_is_refused_before_its_body_is_read(home, path):  # noqa: F811
    status, read, _ = send(path, 50, [FORM, ("origin", "http://evil.test")])
    assert status == 403 and read <= 1


def test_an_error_does_not_repeat_what_was_sent(web):  # noqa: F811
    r = web.c.post("/api/auth/login", json={"username": "owner", "password": ["비밀" * 5]}, headers=web.h)
    assert r.status_code == 422 and "비밀" not in r.text and r.json()["detail"][0]["loc"] == ["body", "password"]
    assert web.c.post("/api/auth/login", json={"username": "owner", "password": "x" * 400}, headers=web.h).status_code == 422


def test_a_signed_in_user_can_still_send_large_files(web):  # noqa: F811
    P = project(web)
    r = web.c.post(f"{P}/scans", data={"mode": "zip"}, files={"file": ("a.zip", b"PK" + b"\0" * (30 * MB))}, headers=web.h)
    assert r.status_code == 200, r.text
    r = web.c.post("/api/restore", files={"file": ("a.txt", b"\0" * (3 * MB))}, headers=web.h)
    assert r.status_code == 400 and "파일 이름이나 형식" in r.text  # 읽은 뒤에 까닭을 말한다
    assert Web("owner")("GET", "/api/projects")


def test_a_request_without_the_token_is_refused_before_its_body_is_read(web):  # noqa: F811
    cookie = "; ".join(f"{k}={v}" for k, v in web.c.cookies.items())
    assert send("/api/restore", 200, [FORM, ("cookie", cookie)])[:2] == (403, 0)
    status, read, _ = send("/api/restore", 3, [FORM, ("cookie", cookie), ("x-csrf-token", web.h["X-CSRF-Token"])])
    assert read == 3 and status in (400, 422)


# ---- 2. 이미지 파일
def peak(fn):
    """fn이 도는 동안 이 프로세스의 메모리가 얼마나 늘었는가(MB)."""
    rss = lambda: int(next(x for x in Path("/proc/self/status").read_text().splitlines() if x.startswith("RssAnon")).split()[1]) >> 10  # noqa: E731
    first, top, done = rss(), [0], threading.Event()

    def look():
        while not done.wait(0.02):
            top[0] = max(top[0], rss() - first)
    t = threading.Thread(target=look)
    t.start()
    try:
        return fn(), top
    finally:
        done.set()
        t.join()


def long_names(dest, size, count):
    """이름 하나가 size바이트인 tar 항목 count개. 압축하지 않는 tar지만 층 안에서는 gzip으로 아주 작아진다."""
    with tarfile.open(dest, "w:gz" if str(dest).endswith("gz") else "w", format=tarfile.GNU_FORMAT) as t:
        for n in range(count):
            i = tarfile.TarInfo(f"{n}" + "a" * size)
            t.addfile(i)


@need_tools
def test_long_names_in_an_image_do_not_fill_the_server(tmp_path):
    long_names(tmp_path / "l.tar.gz", 30 * MB, 12)
    layer = (tmp_path / "l.tar.gz").read_bytes()
    assert len(layer) < 2 * MB
    cfg = json.dumps({"rootfs": {}, "config": {}}).encode()
    files = {"manifest.json": json.dumps([{"Config": "c.json", "RepoTags": ["a:1"], "Layers": ["l"]}]).encode(), "c.json": cfg, "l": layer}
    with tarfile.open(tmp_path / "i.tar", "w") as t:
        for n, d in files.items():
            i = tarfile.TarInfo(n)
            i.size = len(d)
            t.addfile(i, io.BytesIO(d))
    out, top = peak(lambda: Scan(KEY).run_all(None, str(tmp_path / "i.tar")))
    assert top[0] < 150, top
    assert out["areas"]["image"]["status"] not in ("ok", "not_applicable") or out["input"]["image"]["skipped"]


@need_tools
def test_a_long_list_in_an_image_does_not_fill_the_server(tmp_path):
    long_names(tmp_path / "i.tar", 20 * MB, 20)
    try:
        out, top = peak(lambda: Scan(KEY).run_all(None, str(tmp_path / "i.tar")))
    finally:
        (tmp_path / "i.tar").unlink()
    assert top[0] < 150 and out["areas"]["image"]["status"] == "failed", (top, out["areas"]["image"])


@need_tools
def test_an_ordinary_image_is_read_as_before(tmp_path):
    key = "db_password = \"" + word() + "\"\n"
    ids = make_image(tmp_path / "i.tar", [{"srv/.env": key.encode()}, {"srv/a.txt": b"1\n"}], revision="a" * 40, history=[{"created_by": "COPY .env"}, {"created_by": "ENV A=b", "empty_layer": True}, {"created_by": "RUN x --password zzzz"}], oci=True)
    out = Scan(KEY).run_all(None, str(tmp_path / "i.tar"))
    image = out["input"]["image"]
    assert out["areas"]["image"]["status"] == "ok" and image["ids"]["config"] == ids["config"] and image["ids"]["index"] == ids["index"] and image["revision"] == "a" * 40
    assert image["steps"] == ["COPY .env", "RUN x --password ***"] and image["files"] == 2 and image["skipped"] == 0 and image["layers"] == 2
    assert {(f["file"], f["layer"], f["step"]) for f in out["findings"] if f["area"] == "image"} == {("/srv/.env", 0, "COPY .env")}


# ---- 3. 폴더를 겹쳐 부풀린 커밋
def folded(path, deep, wide):
    """같은 폴더를 wide개씩 deep번 겹친 커밋. 파일은 하나뿐이지만 꺼내면 wide**deep개가 된다."""
    repo = new_repo(path, {"a": "x\n"})
    run = lambda *a, given=None: subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], input=given, capture_output=True, check=True).stdout.decode().strip()  # noqa: E731
    blob = run("hash-object", "-w", "--stdin", given=b"y" * 20_000)
    tree = run("mktree", given=f"100644 blob {blob}\tf\n".encode())
    for _ in range(deep):
        tree = run("mktree", given="".join(f"040000 tree {tree}\t{n:03}\n" for n in range(wide)).encode())
    commit = run("commit-tree", tree, "-m", "x")
    run("update-ref", "HEAD", commit)
    subprocess.run(["git", "-C", str(repo), "bundle", "create", "-q", str(path) + ".bundle", "HEAD", "--all"], check=True, capture_output=True)
    return Path(str(path) + ".bundle")


def size_of(folder):
    return sum(os.lstat(os.path.join(d, n)).st_size for d, _, names in os.walk(folder) for n in names if os.path.lexists(os.path.join(d, n)))


@need_tools
@pytest.mark.parametrize("deep,wide", [(3, 60), (6, 60)])
def test_a_folded_commit_does_not_fill_the_disk(tmp_path, deep, wide):
    bundle, work, top, done = folded(tmp_path / "r", deep, wide), tmp_path / "work", [0], threading.Event()
    assert bundle.stat().st_size < 100_000

    def look():
        while not done.wait(0.1):
            top[0] = max(top[0], size_of(work))
    t = threading.Thread(target=look)
    t.start()
    try:
        out = Scan(KEY, work=work).run_all(("bundle", str(bundle)), None)
    finally:
        done.set()
        t.join()
    assert out["areas"]["source"]["status"] == "failed" and "한도" in out["areas"]["source"]["reason"], out["areas"]["source"]
    assert top[0] < 50 * MB, top


@need_tools
def test_a_small_folded_commit_is_still_read(tmp_path):
    out = Scan(KEY).run_all(("bundle", str(folded(tmp_path / "r", 2, 10))), None)
    assert out["areas"]["source"]["status"] == "ok" and out["input"]["source"]["files"] == 100


# ---- 4. 점검 대상의 Git 설정은 읽지도 않는다
@need_tools
@pytest.mark.parametrize("text", [
    "[include]\n\tpath = {outside}\n",
    "[extensions]\n\tpartialClone = o\n[remote \"o\"]\n\tpromisor = true\n\turl = file:///nowhere\n\tuploadpack = touch {proof};\n",
    "[core]\n\tfsmonitor = touch {proof}\n\tsshCommand = touch {proof}\n\thooksPath = {hooks}\n[uploadpack]\n\tpackObjectsHook = touch {proof};\n",
    "[core]\n\trepositoryformatversion = 1\n[extensions]\n\tunknownThing = 1\n",
    "이것은 설정이 아님\n"])
def test_the_config_of_the_target_is_not_read(tmp_path, text):
    repo, proof, hooks = new_repo(tmp_path / "r", {"a.py": "x = 1\n"}), tmp_path / "proof", tmp_path / "hooks"
    (tmp_path / "outside").write_text("이 파일을 읽으면 Git이 설정이 틀렸다고 한다\n")
    git(repo, "commit", "-q", "--allow-empty", "-m", "둘")
    git(repo, "branch", "other")
    git(repo, "pack-refs", "--all")
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    hooks.mkdir()
    for n in ("post-checkout", "reference-transaction", "pre-auto-gc"):
        (hooks / n).write_text(f"#!/bin/sh\ntouch {proof}\n")
        (hooks / n).chmod(0o755)
        (repo / ".git/hooks" / n).parent.mkdir(exist_ok=True)
        (repo / ".git/hooks" / n).write_text(f"#!/bin/sh\ntouch {proof}\n")
        (repo / ".git/hooks" / n).chmod(0o755)
    with open(repo / ".git/config", "a") as f:
        f.write(text.format(outside=tmp_path / "outside", proof=proof, hooks=hooks))
    before = {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in repo.rglob("*") if p.is_file()}
    out = Scan(KEY).run_all(("folder", str(repo)), None)
    assert out["input"].get("commit") == head and out["areas"]["history"]["status"] == "ok" and out["input"]["commits"] == 2, (out["input"].get("git_note"), out["areas"]["history"])
    assert not proof.exists() and before == {p: hashlib.sha256(p.read_bytes()).hexdigest() for p in repo.rglob("*") if p.is_file()}


@need_tools
def test_a_repo_with_missing_objects_is_not_clean(tmp_path):
    """일부만 받은 저장소(partial clone)는 빠진 것을 받으러 가지 않고 '확인 못 함'이다."""
    repo = new_repo(tmp_path / "r", {"a.py": "x = 1\n", "b.py": "y = 2\n"})
    blob = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD:b.py"], capture_output=True, text=True, check=True).stdout.strip()
    (repo / ".git/objects" / blob[:2] / blob[2:]).unlink()
    out = Scan(KEY).run_all(("folder", str(repo)), None)
    assert out["areas"]["history"]["status"] == "not_checked"


@need_tools
def test_sha256_repositories_are_read(tmp_path):
    subprocess.run(["git", "init", "-q", "--object-format=sha256", str(tmp_path / "r")], check=True)
    (tmp_path / "r/a.py").write_text("x = 1\n")
    git(tmp_path / "r", "add", "-A")
    git(tmp_path / "r", "commit", "-qm", "a")
    out = Scan(KEY).run_all(("folder", str(tmp_path / "r")), None)
    assert len(out["input"]["commit"]) == 64 and out["areas"]["history"]["status"] == "ok"
