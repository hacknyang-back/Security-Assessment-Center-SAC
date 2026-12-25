"""릴리스 전 독립 검토(2026-12-23)에서 나온 결함의 회귀 시험."""
import io
import json
import os
import random
import subprocess
import tarfile
import threading
import time
import zipfile
from pathlib import Path

import pytest

from prism import config, service as svc, tools
from prism.judge import judge
from prism.scan import Scan

from .helpers import ROOT, make_image
from .test_api import C2, IMG, Web, bring, ev, full_evidence, home, inspect, project, report, run_scan, states, upload, wait, web  # noqa: F401
from .test_judge import AS, SCOPE, good
from .test_review import OLD, ago, everything, fake_key, git, new_repo, raw, ready
from .test_scan import KEY

LEAK = lambda: f'AWS_ACCESS_KEY_ID = "{fake_key()}"\n'  # noqa: E731


@pytest.fixture
def real(home):  # noqa: F811
    """설치된 점검기를 시험용 데이터 폴더에 잇는다."""
    src = Path(os.environ.get("PRISM_HOME") or Path.home() / ".local/share/prism")
    for d in ("tools", "trivy-cache"):
        (home / d).symlink_to(src / d)
    return Path(config.load()["allowed_roots"][0])


def scan_folder(web, P, path, image=None):
    data = {"mode": "folder", "path": str(path)} | ({"image_mode": "folder", "image_path": str(image)} if image else {})
    return wait(web, P, web("POST", f"{P}/scans", data=data)["id"])


def ids_of(web, P):
    return {o["kind"]: o for o in web("GET", f"{P}/observations")["rows"]}


# ---- 1. 저장소만 받아도 화면이 빌드된다
def test_ui_foundation_is_tracked_by_git():
    if not (ROOT / ".git").exists():
        pytest.skip("Git 저장소가 아님")
    for f in (ROOT / "web/public").rglob("*"):
        if f.is_file():
            assert subprocess.run(["git", "-C", str(ROOT), "check-ignore", "-q", str(f)]).returncode == 1, f


# ---- 2. 다른 점검기의 설명과 이미지 만든 단계에 원문이 남지 않는다
def test_values_in_tool_messages_and_build_steps_are_not_kept(web, real, home):  # noqa: F811
    P = project(web)
    repo = new_repo(real / "app", {"app.py": 'DB_PASSWORD = "Fake-Plain-901"\ndef f(password="Fake-Plain-902"):\n    return password\n\n\nf(password="Fake-Plain-903")\n'})
    token = "npm_" + "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=36))
    steps = [f"RUN |2 NPM_TOKEN={token} NOTE=Fake Plain-904 /bin/sh -c npm ci # buildkit", "ENV DB_PASSWORD=Fake-Plain-905",
             "RUN /bin/sh -c curl -u admin:Fake-Plain-906 -H 'Authorization: Bearer Fake-Plain-907' https://x.invalid --password Fake-Plain-908 # buildkit"]
    make_image(real / "app.tar", [{f"srv/{n}.txt": f"{n} {LEAK()}".encode()} for n in range(3)], history=[{"created_by": x} for x in steps])
    r = scan_folder(web, P, repo, real / "app.tar")
    assert {f["rule"] for f in web("GET", f"{P}/findings")["rows"]} >= {"B105", "B106", "B107"}
    shown = json.dumps([r, web("GET", f"{P}/findings"), web("GET", f"{P}/scans/{r['id']}/results")], ensure_ascii=False).encode()
    kept = b"".join(f.read_bytes() for f in home.iterdir() if f.is_file())
    for value in (token.encode(), b"Plain-90"):
        assert value not in shown and value not in kept
    assert "npm ci" in shown.decode() and "NPM_TOKEN" in shown.decode()  # 어느 단계인지는 알 수 있어야 한다


# ---- 3. 나중에 들어온 같은 ID가 지난 참조를 바꾸지 않는다
def one_server(web, monkeypatch):
    P = project(web)
    run = run_scan(web, P, monkeypatch, report(history=["s1" * 8], image=[]))
    web("POST", f"{P}/scopes", json={"image_from_run": run["id"], "instances": ["app-a"]})
    web("POST", f"{P}/observations", json={"kind": "rotation", "secret": "s1" * 8})
    web("POST", f"{P}/observations", json={"kind": "exposure", "secrets": ["s1" * 8]})
    put_deploy(web, P, "register", "app-a")
    return P


def put_deploy(web, P, source, instance, **k):
    return bring(web, P, "d.json", ev(P, web, source, [{"id": "d1", "at": svc.now(), "kind": "deploy", "instance": instance, "image": IMG}], **k))


def put_verify(web, P, source, rid, refs, status="ok"):
    return bring(web, P, "v.json", ev(P, web, source, [{"id": rid, "at": svc.now(), "kind": "verify", "refs": refs, "status": status}]))


def test_same_source_id_added_later_does_not_change_the_past(web, monkeypatch):
    P = one_server(web, monkeypatch)
    put_verify(web, P, "ci", "v1", ["d1"])
    assert ready(web, P)[0]
    put_deploy(web, P, "ci", "other")
    assert ready(web, P)[0]
    assert all(web("GET", f"{P}/judgments/{x['id']}")["recomputed_same"] for x in web("GET", f"{P}/judgments"))


@pytest.mark.parametrize("env", ["production", "staging"])
def test_unmet_verification_is_not_erased_by_an_unrelated_row(web, monkeypatch, env):
    P = one_server(web, monkeypatch)
    put_verify(web, P, "ci-old", "v1", ["d1"])
    put_verify(web, P, "ci", "v2", ["d1"], "unmet")
    assert ready(web, P)[1][5] == "FAIL"
    put_deploy(web, P, "ci", "other" if env == "production" else "app-a", env=env)
    ok, st = ready(web, P)
    assert not ok and st[5] == "FAIL"


def test_ambiguous_reference_is_not_guessed(web, monkeypatch):
    P = one_server(web, monkeypatch)
    put_deploy(web, P, "register-b", "other")
    put_verify(web, P, "ci", "v1", ["d1"])
    j = web("GET", f"{P}/judgment")
    assert not j["eligible"] and "출처" in j["invalid"][0]["reason"]
    put_verify(web, P, "ci", "v2", web("GET", f"{P}/judgment")["checks"]["C5"]["evidence"])  # 화면이 주는 틀은 출처까지 적는다
    assert ready(web, P)[0]


# ---- 4. 멈춘 서버
@pytest.mark.parametrize("how", ["ID 없음", "같은 이름의 새 컨테이너", "이름이 다른 옛 컨테이너"])
def test_stopped_server_is_not_ready(web, monkeypatch, how):
    P = project(web)
    started = ago(minutes=5)
    monkeypatch.setattr("tests.test_api.inspect", lambda cid, *a, **k: inspect(cid, *a, **{**k, "started": started}))
    full_evidence(web, P, monkeypatch)
    if how == "ID 없음":
        bring(web, P, "s.json", ev(P, web, "ops", [{"id": "s1", "at": svc.now(), "kind": "deploy", "instance": "app-b", "image": IMG, "running": False}]))
    else:
        name = "web" if how.startswith("같은") else "web-old"
        bring(web, P, "s.json", raw(inspect("cc", OLD, started=ago(minutes=1), running=False, name=name)), instance="app-b")
    ok, st = ready(web, P)
    assert (ok, st[4]) == ((True, "PASS") if name_is_other(how) else (False, "PARTIAL"))


def name_is_other(how):
    return how.startswith("이름이 다른")


# ---- 5. 이력 전체를 본다
def leaky(path, branch):
    repo = new_repo(path, {"a.py": LEAK()})
    (repo / "a.py").write_text("x = 1\n")
    git(repo, "commit", "-qam", "fix")
    git(repo, "checkout", "-qb", branch)
    (repo / "b.py").write_text(LEAK())
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "leak")
    git(repo, "checkout", "-q", "main")
    return repo


def zipped(repo, dest):
    with zipfile.ZipFile(dest, "w") as z:
        for f in repo.rglob("*"):
            if f.is_file():
                z.write(f, f.relative_to(repo.parent).as_posix())
    return dest


def test_zip_keeps_every_branch_and_names_excluded_folders(tmp_path):
    repo = leaky(tmp_path / "r", "build/ci")
    (repo / "node_modules").mkdir()
    (repo / "node_modules/x.js").write_text("1")
    for src in (("folder", str(repo)), ("zip", str(zipped(repo, tmp_path / "r.zip")))):
        r = Scan(KEY).run_all(src, None)
        assert len(r["secrets"]["history"]) == 2, src[0]
        assert any(x.endswith("node_modules") for x in r["input"]["source"]["excluded"]), src[0]


@pytest.mark.parametrize("key", ["transfer", "uploadpack"])
def test_scanned_repo_config_cannot_hide_branches(tmp_path, key):
    repo = leaky(tmp_path / "r", "leaky")
    git(repo, "config", f"{key}.hideRefs", "refs/heads/leaky")
    r = Scan(KEY).run_all(("folder", str(repo)), None)
    assert len(r["secrets"]["history"]) == 2


# ---- 6. 비교할 수 없는 발견은 해결된 것이 아니다
def test_scanning_another_repo_does_not_close_findings(web, real):
    P = project(web)
    bad = new_repo(real / "api", {"app.py": "import subprocess\nsubprocess.call('ls', shell=True)\n"})
    good_ = new_repo(real / "web", {"app.py": "print(1)\n"})
    scan_folder(web, P, bad)
    n = sum(f["status"] == "open" for f in web("GET", f"{P}/findings")["rows"])
    assert n
    scan_folder(web, P, good_)
    code = next(a for a in web("GET", f"{P}/trust")["areas"] if a["key"] == "code")
    assert code["state"] == "action" and f"열림 {n}건" in web("GET", f"{P}/report").text
    (bad / "app.py").write_text("print(1)\n")
    git(bad, "commit", "-qam", "fix")
    scan_folder(web, P, bad)
    assert {f["status"] for f in web("GET", f"{P}/findings")["rows"]} == {"verified"}


# ---- 8. 다른 사람의 검토를 지울 수 없다
def test_review_cannot_be_withdrawn(web, monkeypatch):
    P = project(web, members=[("second", "owner")])
    run_scan(web, P, monkeypatch, report(history=["k" * 16], critical=["k" * 16]))
    web("POST", f"{P}/findings/{web('GET', f'{P}/findings')['rows'][0]['id']}/status", json={"status": "false_positive", "reason": "x"})
    oid = ids_of(web, P)["dismiss"]["oid"]
    for d in ("confirm", "reject"):
        Web("second")("POST", f"{P}/dismissals/{oid}/review", json={"decision": d, "reason": "x"})
    r = web("POST", f"{P}/observations/{ids_of(web, P)['dismiss_review']['oid']}/withdraw", 400, json={"reason": "혼자 취소"})
    assert "다시 검토" in r["detail"]


# ---- 9. 커밋된 파일은 어느 폴더에 있어도 보고, 뺀 폴더는 점검 범위에 적는다
def checks_of(r):
    from prism.scan import observations
    return judge({"rev": "S1", "commit": r["input"]["commit"] or "x", "image": IMG, "instances": ["a"]}, observations(r, "scan:x"), svc.now())["checks"]


def test_committed_build_folder_is_scanned_and_left_out_folders_are_named(tmp_path):
    repo = new_repo(tmp_path / "r", {"main.py": "x = 1\n", "dist/config.js": LEAK()})
    r = Scan(KEY).run_all(("folder", str(repo)), None)
    assert checks_of(r)["C1"]["state"] == "FAIL"
    git(repo, "rm", "-qr", "dist")
    git(repo, "commit", "-qm", "fix")
    (repo / "dist").mkdir()
    (repo / "dist/config.js").write_text(LEAK())  # 커밋하지 않은 산출물은 빼고, 뺐다고 적는다
    r = Scan(KEY).run_all(("folder", str(repo)), None)
    assert checks_of(r)["C1"]["state"] == "PASS" and r["input"]["source"]["excluded"] == ["dist"]
    plain = tmp_path / "plain"  # Git이 없는 폴더는 뺀 폴더를 점검 범위에 적는다
    (plain / "dist").mkdir(parents=True)
    (plain / "main.py").write_text("x = 1\n")
    (plain / "dist/config.js").write_text(LEAK())
    from prism.judge import _covered
    assert "뺀 폴더 dist" in _covered(Scan(KEY).run_all(("folder", str(plain)), None)["areas"]["source"]["coverage"])


# ---- 10. 다른 점검기가 이미지에서 찾은 값
def test_masked_secret_in_target_image_is_not_clean(web, monkeypatch):
    P = project(web)
    rep = report(image=[])
    rep["findings"].append({"tool": "trivy", "rule": "jwt-token", "area": "image_vuln", "category": "secret", "severity": "MEDIUM", "target": "artifact",
                            "grade": "measured", "file": "/srv/a.txt", "line": 1, "secret": None, "identity": "unknown", "key": "trivy|jwt-token|x"})
    run = run_scan(web, P, monkeypatch, rep)
    web("POST", f"{P}/scopes", json={"image_from_run": run["id"], "instances": ["app-a"]})
    c4 = web("GET", f"{P}/judgment")["checks"]["C4"]
    assert c4["state"] == "PARTIAL" and "1건" in c4["reason"]


# ---- 11·12·13. 보지 못한 것은 0건이 아니다
def test_nul_byte_does_not_hide_history(tmp_path):
    repo = new_repo(tmp_path / "r", {".env": LEAK() + "\x00\n"})
    git(repo, "rm", "-q", ".env")
    (repo / "a.py").write_text("x = 1\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "c2")
    assert len(Scan(KEY).run_all(("folder", str(repo)), None)["secrets"]["history"]) == 1


def test_unreadable_bundle_is_not_a_clean_source(tmp_path):
    (tmp_path / "x.bundle").write_bytes(b"# v2 git bundle\n" + b"0" * 40 + b" refs/heads/main\n\nbroken")
    r = Scan(KEY).run_all(("bundle", str(tmp_path / "x.bundle")), None)
    assert {r["areas"][a]["status"] for a in ("source", "history", "code", "deps", "config", "rules")} == {"failed"} and "bundle" in r["areas"]["source"]["reason"]


def test_unreadable_folder_and_deep_code_do_not_stop_the_scan(tmp_path):
    (tmp_path / "r/db").mkdir(parents=True)
    (tmp_path / "r/a.py").write_text(LEAK())
    (tmp_path / "r/deep.py").write_text("x = " + "(" * 5000 + "1" + ")" * 5000 + "\n" + "y = " + "-" * 60000 + "1\n")
    (tmp_path / "r/db").chmod(0)
    try:
        r = Scan(KEY).run_all(("folder", str(tmp_path / "r")), None)
    finally:
        (tmp_path / "r/db").chmod(0o700)
    assert r["areas"]["source"]["status"] == "partial" and "db" in r["areas"]["source"]["reason"] and len(r["secrets"]["source"]) == 1  # 0.5.0부터 열지 못한 폴더가 있으면 "확인함"이 아니다
    assert {"path": "db", "why": "읽을 권한이 없음"} in r["input"]["source"]["skipped"] and r["areas"]["source"]["coverage"]["skipped"] == 1


def test_broken_image_layer_does_not_stop_the_scan(tmp_path):
    repo = new_repo(tmp_path / "r", {"a.py": LEAK()})
    make_image(tmp_path / "i.tar", [{"srv/a.txt": b"a"}])
    files = {}
    with tarfile.open(tmp_path / "i.tar") as t:
        files = {m.name: t.extractfile(m).read() for m in t.getmembers()}
    layer = json.loads(files["manifest.json"])[0]["Layers"][0]
    files[layer] = b"\x28\xb5\x2f\xfd" + b"zstd" * 50
    from .test_review import layer_tar
    (tmp_path / "i.tar").write_bytes(layer_tar(files.items()))
    r = Scan(KEY).run_all(("folder", str(repo)), tmp_path / "i.tar")
    assert r["areas"]["image"]["status"] == "failed" and "층" in r["areas"]["image"]["reason"]
    assert len(r["secrets"]["source"]) == 1


# ---- 14. 작은 입력으로 서버를 멈추지 못한다
def test_yaml_alias_bomb_only_fails_that_file(tmp_path):
    bomb = "a0: &a0 [x,x,x,x,x,x,x,x]\n" + "".join(f"a{n}: &a{n} [{','.join([f'*a{n - 1}'] * 8)}]\n" for n in range(1, 12))
    (tmp_path / "r").mkdir()
    (tmp_path / "r/compose.yaml").write_text(bomb + "services:\n  web:\n    ports: *a11\n    environment: *a11\n")
    (tmp_path / "r/docker-compose.yml").write_text("services:\n  db:\n    ports: ['3306:3306']\n")
    t0 = time.monotonic()
    r = Scan(KEY).run_all(("folder", str(tmp_path / "r")), None)
    assert r["areas"]["rules"]["status"] == "partial" and "compose.yaml" in r["areas"]["rules"]["reason"]
    assert any(f["rule"] == "compose-db-port-published" for f in r["findings"]) and time.monotonic() - t0 < 60


def test_cancel_stops_inside_a_huge_layer(tmp_path):
    big = tmp_path / "big"
    with open(big, "wb") as f:
        f.truncate(3 << 30)
    layer = tmp_path / "layer.tar.gz"
    subprocess.run(f"tar -C {tmp_path} -cf - big | gzip -1 > {layer}", shell=True, check=True)
    big.unlink()
    make_image(tmp_path / "i.tar", [{"a": b"a"}])
    with tarfile.open(tmp_path / "i.tar") as t:
        files = {m.name: t.extractfile(m).read() for m in t.getmembers()}
    files[json.loads(files["manifest.json"])[0]["Layers"][0]] = layer.read_bytes()
    from .test_review import layer_tar
    (tmp_path / "i.tar").write_bytes(layer_tar(files.items()))
    stop = threading.Event()
    threading.Timer(1, stop.set).start()
    t0 = time.monotonic()
    r = Scan(KEY, cancel=stop).run_all(None, tmp_path / "i.tar")
    assert r["areas"]["image"]["status"] == "aborted" and time.monotonic() - t0 < 5


# ---- 15. 큰 저장소
def test_committed_files_larger_than_the_output_limit(tmp_path, monkeypatch):
    monkeypatch.setitem(tools.run.__kwdefaults__, "max_output", 1 << 20)
    repo = new_repo(tmp_path / "r", {"a.py": LEAK(), "big.txt": "x\n" * (1 << 20)})
    r = Scan(KEY).run_all(("folder", str(repo)), None)
    assert r["areas"]["source"]["status"] == "ok" and len(r["secrets"]["source"]) == 1


# ---- 경미한 것
def test_last_owner_stays_owner(web):
    P = project(web)
    assert "소유자" in web("POST", f"{P}/members", 400, json={"username": "owner", "role": "viewer"})["detail"]
    web("POST", f"{P}/members", json={"username": "second", "role": "owner"})
    web("POST", f"{P}/members", json={"username": "owner", "role": "viewer"})


def test_inspect_labels_are_not_kept(web, home):  # noqa: F811
    P = project(web)
    c = inspect("a1")
    c["Config"]["Labels"] = {"traefik.basicauth": "admin:Fake-Plain-950", "org.opencontainers.image.revision": C2}
    bring(web, P, "i.json", raw(c), instance="a")
    kept = everything(home)
    assert b"Fake-Plain-950" not in kept and C2.encode() in kept


def test_odd_requests_get_an_explanation(web):
    P = project(web)
    text = f"id,at,kind,instance,image,detail\n1,{svc.now()},deploy,a,config:{IMG['config']},{'x' * 200_000}\n"
    assert upload(web, P, "a.csv", text.encode(), 400, source="s")["detail"]
    r = web.c.request("POST", f"{P}/scopes", json={}, headers={**web.h, "X-CSRF-Token": "한글".encode()})
    assert r.status_code == 403


def test_scopes_made_at_the_same_time_get_their_own_number(web):
    P, out = project(web), []
    make = lambda: out.append(web.c.request("POST", f"{P}/scopes", json={"commit": C2, "instances": ["a"]}, headers=web.h).status_code)  # noqa: E731
    ts = [threading.Thread(target=make) for _ in range(6)]
    [t.start() for t in ts], [t.join() for t in ts]
    assert set(out) == {200} and len({x["rev"] for x in web("GET", f"{P}/scopes")}) == 6


def test_outdated_ready_judgment_cannot_be_approved(web, monkeypatch):
    P = project(web)
    full_evidence(web, P, monkeypatch)
    jid = web("GET", f"{P}/judgments")[0]["id"]
    bring(web, P, "i.json", raw(inspect("bb", OLD)), instance="app-b")
    assert "바뀌" in web("POST", f"{P}/judgments/{jid}/decisions", 400, json={"kind": "approve", "comment": "x"})["detail"]
    web("POST", f"{P}/judgments/{jid}/decisions", json={"kind": "comment", "comment": "x"})


# ---- 커밋 보안 검토에서 나온 것
def test_git_folder_that_is_a_link_is_not_followed(tmp_path):
    other = leaky(tmp_path / "other", "x")
    (tmp_path / "r").mkdir()
    (tmp_path / "r/a.py").write_text("x = 1\n")
    (tmp_path / "r/.git").symlink_to(other / ".git")
    r = Scan(KEY).run_all(("folder", str(tmp_path / "r")), None)
    assert not r["secrets"].get("history") and r["areas"]["history"]["status"] != "ok" and r["input"].get("commit") is None


def test_image_file_cannot_exhaust_memory(tmp_path):
    from .test_review import layer_tar
    subprocess.run(["gzip", "-k", str(make_image(tmp_path / "ok.tar", [{"a": b"a"}]) and tmp_path / "ok.tar")], check=True)
    r = Scan(KEY).run_all(None, tmp_path / "ok.tar.gz")  # 바깥 파일의 압축은 풀지 않는다
    assert r["areas"]["image"]["status"] == "failed" and "docker save" in r["areas"]["image"]["reason"]
    with tarfile.open(tmp_path / "ok.tar") as t:
        files = {m.name: t.extractfile(m).read() for m in t.getmembers()}
    cfg = json.loads(files["manifest.json"])[0]["Config"]
    (tmp_path / "big.tar").write_bytes(layer_tar((files | {cfg: b" " * (20 << 20)}).items()))
    with tarfile.open(tmp_path / "link.tar", "w") as t:  # 크기가 0으로 적힌 링크로 큰 파일을 가리킨다
        for n, data in (files | {"big": b" " * (20 << 20)}).items():
            m = tarfile.TarInfo(n)
            if n == cfg:
                continue
            m.size = len(data)
            t.addfile(m, io.BytesIO(data))
        m = tarfile.TarInfo(cfg)
        m.type, m.linkname = tarfile.LNKTYPE, "big"
        t.addfile(m)
    for name in ("big.tar", "link.tar"):
        r = Scan(KEY).run_all(None, tmp_path / name)
        assert r["areas"]["image"]["status"] == "failed" and "너무 큼" in r["areas"]["image"]["reason"], name


def test_ignore_comments_in_config_files_do_not_hide_findings(tmp_path):
    files = {"Dockerfile": "FROM alpine:3.20\n{0}RUN echo hi\n",
             "main.tf": '{0}resource "aws_db_instance" "d" {{\n  engine = "mysql"\n  publicly_accessible = true\n  storage_encrypted = false\n}}\n',
             "pod.yaml": "{0}apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      image: nginx:1\n      securityContext:\n        privileged: true\n"}
    found = []
    for note in ("", "# trivy:ignore:*\n#tfsec:ignore:*\n", "# trivy:exp:2099-01-01:ignore:*\n", "# trivy:ws:ignore:ignore:*\n"):
        d = tmp_path / f"r{len(found)}"
        d.mkdir()
        for n, text in files.items():
            (d / n).write_text(text.format(note))
        r = Scan(KEY).run_all(("folder", str(d)), None)
        found.append({(f["rule"], f["file"]) for f in r["findings"] if f["area"] == "config"})
    assert {f for _, f in found[0]} == set(files) and all(x == found[0] for x in found)
