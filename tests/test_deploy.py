"""배포된 3티어의 서비스와 API(Phase 3A): 승인 버전과 취소, 외부 확인 실행, 서버 수집기, 세 자료의 비교.
사이트는 tests/shop3.py의 프로세스이고, Docker는 정해진 답을 하는 가짜 명령이다. 실제 Docker로 확인할 것은 docs/TO_VERIFY.md에 있다."""
import copy
import json
import os
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone

import pytest

from prism import collect_host, config, db, deploy, rules, service as svc, site

from .helpers import ROOT
from .shop3 import ENV_FILE, Shop, free
from .test_api import CFG, C2, IDX, Web, home, project, report, run_scan, web  # noqa: F401
from .test_site import local_only  # noqa: F401

MAN = "sha256:" + "e" * 64
SECRET = "real-looking-db-pass-91"


def body(url, **k):
    now = datetime.now(timezone.utc)
    return {"url": url, "owner": "가상 학생", "approved_by": "가상 교수", "contact": "lab-101", "valid_from": (now - timedelta(hours=1)).isoformat(),
            "valid_until": (now + timedelta(days=1)).isoformat(), "checks": ["https", "headers", "cookies", "files", "db_ports"], "max_requests": 30,
            "provider": "own", "proof": "file", "private_ip": "127.0.0.2"} | k


def approve(web, P, url, **k):
    web("POST", f"{P}/site/approvals", json=body(url, **k))
    return web("GET", f"{P}/site")["approvals"][0]


def check(web, P, rev, confirmed=True):
    rid = web("POST", f"{P}/site/runs", json={"approval": rev, "policy_confirmed": confirmed})["id"]
    return finished(web, P, rid)


def finished(web, P, rid):
    until = time.time() + 60
    while time.time() < until:
        r = next(x for x in web("GET", f"{P}/site")["runs"] if x["id"] == rid)
        if r["status"] not in ("queued", "running"):
            return r
        time.sleep(0.05)
    raise AssertionError("외부 확인이 끝나지 않음")


def tier(web, P, key):
    return next(t for t in web("GET", f"{P}/tiers")["tiers"] if t["key"] == key)


def texts(cell, state=None):
    return [i["text"] for i in cell["items"] if state in (None, i["state"])]


def diffs(web, P, key, level=None):
    return " / ".join(d["text"] for d in tier(web, P, key)["differences"] if level in (None, d["level"]))


# ---------------- 승인
@pytest.mark.parametrize("field", list(site.FIELDS))
def test_approval_needs_every_field(web, field):
    P = project(web)
    b = body("http://127.0.0.2/")
    del b[field]
    assert site.FIELDS[field] in web("POST", f"{P}/site/approvals", 400, json=b)["detail"]
    assert web("GET", f"{P}/site")["approvals"] == []
    web("POST", f"{P}/site/runs", 400, json={"approval": 1, "policy_confirmed": True})  # 승인이 없으면 시작할 것도 없다


@pytest.mark.parametrize("k,why", [({"provider": "naver"}, "사전 협의"), ({"provider": "aws"}, "AWS"), ({"provider": "other"}, "기록"), ({"max_requests": 31}, "30회"),
                                   ({"private_ip": "169.254.169.254"}, "내부 IP"), ({"private_ip": "10.0.0.0/8"}, "내부 IP"), ({"private_ip": "8.8.8.8"}, "내부 IP"),
                                   ({"valid_until": "2020-01-01T00:00:00+09:00", "valid_from": "2019-01-01T00:00:00+09:00"}, "끝났습니다"), ({"checks": ["login"]}, "모르는 항목"),
                                   ({"proof": "dns", "url": "http://shop.test/"}, "포트 확인은 파일")])
def test_wrong_approval_is_not_saved(web, k, why):
    P = project(web)
    assert why in web("POST", f"{P}/site/approvals", 400, json=body("http://127.0.0.2/") | k)["detail"]
    assert web("GET", f"{P}/site")["approvals"] == []


def test_user_cannot_choose_the_token_or_unknown_fields(web):
    P = project(web)
    web("POST", f"{P}/site/approvals", 422, json=body("http://127.0.0.2/") | {"token": "0" * 32})
    web("POST", f"{P}/site/approvals", 422, json=body("http://127.0.0.2/", max_requests="30"))
    web("POST", f"{P}/site/runs", 422, json={"approval": 1, "policy_confirmed": "true"})


def test_new_version_new_token_and_only_the_latest_runs(web):
    P = project(web, members=[("viewer", "viewer")])
    with Shop(config.HOME) as shop:
        one = approve(web, P, shop.url)
        two = approve(web, P, shop.url, max_requests=20)
        assert (one["rev"], two["rev"]) == (1, 2) and one["proof_file"]["body"] != two["proof_file"]["body"]
        web("POST", f"{P}/site/runs", 400, json={"approval": 1, "policy_confirmed": True})
        old = web("GET", f"{P}/site")["approvals"][1]
        assert old["max_requests"] == 30 and not old["current"]  # 앞 버전은 그대로 남는다
        seen = Web("viewer")("GET", f"{P}/site")["approvals"][0]
        assert "proof_file" not in seen and one["proof_file"]["body"] not in json.dumps(seen)
        assert shop.seen() == []


def test_lesson_project_has_no_external_check(web):
    P = project(web, kind="lesson")
    web("POST", f"{P}/site/approvals", 400, json=body("http://127.0.0.2/"))
    web("POST", f"{P}/hosts", 400, files={"file": ("h.json", b"{}")}, data={"server": "a"})


# ---------------- 실행
def shop_for(web, P, tmp, **k):
    """승인을 만들고, 소유자가 확인 값을 올린 가상 상점을 띄운다."""
    shop = Shop(tmp, **k)
    more = {"app_port": shop.app_port, "checks": [*body("")["checks"], "app_port"]} if shop.app_port else {}
    ap = approve(web, P, shop.url, **more)
    shop.put(ap["proof_file"]["body"])
    return shop, ap


def test_run_from_approval_to_tiers(web, tmp_path):
    P = project(web)
    shop, ap = shop_for(web, P, tmp_path, db_port=3306, app=True, routes={"/.env": {"body": ENV_FILE}})
    with shop:
        r = check(web, P, ap["rev"], confirmed=False)
        assert r["status"] == "refused" and [g["state"] for g in r["gates"]] == ["pass", "not_reached", "fail", "not_reached"] and shop.seen() == []
        assert tier(web, P, "db")["columns"]["external"]["state"] == "unchecked"  # 시작하지 않은 확인은 아무것도 채우지 않는다
        r = check(web, P, ap["rev"])
        assert r["status"] == "ok" and r["requests"] == 11 and all(g["state"] == "pass" for g in r["gates"])
    t = {x["key"]: x["columns"]["external"] for x in web("GET", f"{P}/tiers")["tiers"]}
    assert [t[k]["state"] for k in ("web", "app", "db")] == ["action"] * 3
    assert any("3306" in x for x in texts(t["db"], "problem")) and any("5432" in x for x in texts(t["db"], "ok")) and any(".env" in x for x in texts(t["web"], "problem"))
    raw = b"".join(p.read_bytes() for p in config.HOME.glob("prism.db*"))
    assert ENV_FILE.split("=")[1].split()[0].encode() not in raw and b"virtual-session-value" not in raw
    assert "가상 교수" in json.dumps(web("GET", f"{P}/audit"), ensure_ascii=False)


def test_stored_approval_is_checked_again_at_run_time(web, tmp_path):
    """저장한 뒤에 기간이 끝나거나 기록이 바뀐 승인으로는 시작하지 않는다."""
    P = project(web)
    shop, ap = shop_for(web, P, tmp_path)
    with shop:
        for change, gate in (({"valid_until": "2020-01-01T00:00:00+00:00"}, "approval"), ({"approved_by": ""}, "approval"), ({"max_requests": 500}, "approval"),
                             ({"provider": "naver"}, "policy"), ({"private_ip": None}, "address"), ({"url": "http://169.254.169.254/"}, "address")):
            s = db.SessionLocal()
            row = s.query(db.SiteApproval).one()
            keep = dict(row.data)
            row.data = {**keep, **change}
            s.commit()
            r = check(web, P, ap["rev"])
            assert r["status"] == "refused" and next(g for g in r["gates"] if g["key"] == gate)["state"] == "fail", change
            row.data = keep
            s.commit()
            s.close()
        assert shop.seen() == []
        assert check(web, P, ap["rev"])["status"] == "ok"


def test_revoked_approval_cannot_start_and_stops_a_running_check(web, tmp_path, monkeypatch):
    P = project(web)
    shop, ap = shop_for(web, P, tmp_path)
    with shop:
        monkeypatch.setattr(site, "GAP", 0.4)
        rid = web("POST", f"{P}/site/runs", json={"approval": 1, "policy_confirmed": True})["id"]
        assert "이미 진행 중" in web("POST", f"{P}/site/runs", 400, json={"approval": 1, "policy_confirmed": True})["detail"]
        time.sleep(0.6)
        web("POST", f"{P}/site/approvals/{ap['id']}/revoke")
        r = finished(web, P, rid)
        n = len(shop.seen())
        assert r["status"] == "aborted" and n < 6
        assert check(web, P, 1)["status"] == "refused" and len(shop.seen()) == n
        assert web("GET", f"{P}/site")["approvals"][0]["problem"] == "승인을 취소함"


def test_new_approval_and_archive_stop_a_running_check(web, tmp_path, monkeypatch):
    P = project(web)
    shop, ap = shop_for(web, P, tmp_path)
    with shop:
        monkeypatch.setattr(site, "GAP", 0.4)
        for act in (lambda: approve(web, P, shop.url), lambda: web("POST", f"{P}/archive")):
            rev = web("GET", f"{P}/site")["approvals"][0]["rev"]
            rid = web("POST", f"{P}/site/runs", json={"approval": rev, "policy_confirmed": True})["id"]
            act()
            assert finished(web, P, rid)["status"] in ("aborted", "refused")


def test_cancel_and_restart_mark_runs(web, tmp_path, monkeypatch):
    P = project(web)
    shop, ap = shop_for(web, P, tmp_path)
    with shop:
        monkeypatch.setattr(site, "GAP", 0.4)
        rid = web("POST", f"{P}/site/runs", json={"approval": 1, "policy_confirmed": True})["id"]
        assert web("POST", f"{P}/site/runs/{rid}/cancel")["cancelled"] and finished(web, P, rid)["status"] == "aborted"
    s = db.SessionLocal()
    s.query(db.SiteRun).one().status = "running"
    s.commit()
    s.close()
    svc.recover()
    assert "다시 시작" in web("GET", f"{P}/site")["runs"][0]["error"]


def test_same_run_id_does_not_cross_projects(web, tmp_path):
    A, B = project(web, "a"), project(web, "b")
    shop, ap = shop_for(web, A, tmp_path)
    with shop:
        r = check(web, A, 1)
    web("POST", f"{B}/site/runs/{r['id']}/cancel", 404)
    web("POST", f"{B}/site/approvals/{ap['id']}/revoke", 400)
    web("POST", f"{B}/site/runs", 400, json={"approval": 1, "policy_confirmed": True})


# ---------------- 서버 수집기
def container(name, image="shop:1", ports=None, env=(), nets=("shop_default",), user="app", image_id=IDX, manifest=MAN, revision=None, **host):
    """docker inspect 한 건. 수집기가 버려야 할 칸(환경 변수 값, 라벨, 실행 인자)을 함께 넣는다."""
    return {"Id": name.encode().hex().ljust(64, "0")[:64], "Name": f"/{name}", "Image": image_id, "ImageManifestDescriptor": {"digest": manifest} if manifest else None,
            "Args": ["--password", SECRET], "Path": "run", "State": {"StartedAt": "2026-12-22T01:02:03.123456789Z", "Running": True},
            "Config": {"Image": image, "User": user, "Env": [*env, f"DB_PASSWORD={SECRET}", SECRET], "Cmd": ["sh", "-c", SECRET],
                       "Labels": {"memo": SECRET, **({"org.opencontainers.image.revision": revision} if revision else {})}},
            "HostConfig": {"Privileged": False, "NetworkMode": "shop_default", "CapAdd": None, "Binds": None, **host},
            "Mounts": [], "NetworkSettings": {"Networks": {n: {} for n in nets}, "Ports": {inner: [{"HostIp": ip, "HostPort": p}] for inner, (ip, p) in (ports or {}).items()} | {"9/tcp": None}}}


def collect(tmp, boxes, listening="LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n", docker_fails=False):
    """가짜 docker와 ss를 앞에 두고 실제 수집기를 실행한다. 무엇을 실행했는지도 기록한다."""
    d = tmp / f"bin-{time.time_ns()}"
    d.mkdir()
    (d / "inspect.json").write_text(json.dumps(boxes))
    (d / "ss.txt").write_text(listening)
    ids = " ".join(b["Id"] for b in boxes)
    docker = f'#!/bin/sh\necho "docker $*" >> {d}/calls\n' + ("exit 1\n" if docker_fails else f'case "$1" in ps) for i in {ids or "$NONE"}; do echo $i; done;; inspect) cat {d}/inspect.json;; *) exit 9;; esac\n')
    for name, text in (("docker", docker), ("ss", f'#!/bin/sh\necho "ss $*" >> {d}/calls\ncat {d}/ss.txt\n')):
        (d / name).write_text(text)
        (d / name).chmod(0o755)
    r = subprocess.run([sys.executable, "-I", collect_host.__file__], capture_output=True, text=True, env={"PATH": f"{d}:/usr/bin:/bin"}, timeout=60)
    assert r.returncode == 0, r.stderr
    return r.stdout.encode(), (d / "calls").read_text().splitlines()


def put_host(web, P, raw, server="vm-1", want=200, save=True):
    return web("POST", f"{P}/hosts", want, files={"file": ("host.json", raw)}, data={"server": server, "save": str(save).lower()})


THREE = [container("web", "nginx:1.27", {"80/tcp": ("0.0.0.0", "80")}), container("app", revision=C2), container("db", "mysql:8", {"3306/tcp": ("0.0.0.0", "3306")}, user="")]


def test_collector_runs_three_read_only_commands_and_keeps_no_values(tmp_path):
    raw, calls = collect(tmp_path, THREE)
    doc = json.loads(raw)
    assert [c.split()[:2] for c in calls] == [["ss", "-H"], ["docker", "ps"], ["docker", "inspect"]]
    assert SECRET.encode() not in raw and doc["containers"][2]["env_names"] == ["DB_PASSWORD"]
    assert [c["published"] for c in doc["containers"]] == [["0.0.0.0:80->80/tcp"], [], ["0.0.0.0:3306->3306/tcp"]]
    assert doc["containers"][1]["revision"] == C2 and doc["containers"][0]["manifest"] == MAN and doc["listening"] == ["0.0.0.0:22"]


def test_collector_without_docker_permission_says_so(tmp_path, web):
    raw, _ = collect(tmp_path, [], docker_fails=True)
    doc = json.loads(raw)
    assert doc["containers"] is None and doc["not_collected"]  # 빈 목록이 아니다
    P = project(web)
    put_host(web, P, raw)
    web("POST", f"{P}/tiers", json={"links": {"server:vm-1": "db"}})
    raw2, _ = collect(tmp_path, [])
    assert json.loads(raw2)["containers"] == [] and not json.loads(raw2)["not_collected"]


def test_collector_runs_for_real_on_this_machine():
    r = subprocess.run([sys.executable, "-I", collect_host.__file__], capture_output=True, text=True, timeout=60)
    at, data = deploy.parse_host(r.stdout.encode())
    assert data["listening"] and (data["containers"] is not None or data["not_collected"])


def test_host_file_preview_save_duplicate_and_withdraw(web, tmp_path):
    P = project(web)
    raw, _ = collect(tmp_path, THREE)
    assert put_host(web, P, raw, save=False)["saved"] is False and web("GET", f"{P}/hosts") == []
    put_host(web, P, raw)
    assert "이미 넣은" in put_host(web, P, raw, want=400)["detail"]
    h = web("GET", f"{P}/hosts")[0]
    assert h["server"] == "vm-1" and len(h["containers"]) == 3
    assert [a["name"] for a in web("GET", f"{P}/assets")["rows"]] == ["vm-1"]
    web("POST", f"{P}/hosts/{h['id']}/withdraw", 400, json={"reason": " "})
    web("POST", f"{P}/hosts/{h['id']}/withdraw", json={"reason": "다른 서버의 자료"})
    assert not [x for x in web("GET", f"{P}/tiers")["links"] if x["key"].startswith("server:")]
    put_host(web, P, raw, server="", want=400)
    put_host(web, P, raw, server="a/b", want=400)
    web("POST", f"{P}/hosts", 400, data={"server": "vm-1"})


def edit(**k):
    return lambda d: d.update(k)


def box(**k):
    return lambda d: d["containers"][0].update(k)


TAMPERED = {
    "다른 형식": edit(schema="prism.host/2"), "모르는 칸": edit(extra=SECRET), "환경 변수 값": box(env_names=[f"DB_PASSWORD={SECRET}"]), "컨테이너의 모르는 칸": box(Env=[SECRET]),
    "시간대 없는 시각": edit(at="2026-12-22T00:00:00"), "미래 시각": edit(at="2999-01-01T00:00:00+00:00"), "틀린 시각": edit(at=5),
    "모르는 명령": edit(commands=["cat /etc/shadow"]), "명령이 글자": edit(commands="ss -H -lnt"), "이유에 다른 글": edit(not_collected={"ss -H -lnt": "password=abc"}),
    "포트 형식": edit(listening=["0.0.0.0:22 " + SECRET]), "포트가 글자": edit(listening="0.0.0.0:22"), "컨테이너가 객체": edit(containers={}), "컨테이너가 글자 목록": edit(containers=["x"]),
    "공개 포트 형식": box(published=["0.0.0.0:80"]), "권한이 글자": box(privileged="false"), "이름 없음": box(name=None), "이름에 태그": box(name="<b>x</b>"),
    "이미지 식별자": box(image_id="latest"), "커밋 형식": box(revision="main"), "이름이 목록": box(name=["web"]),
}


@pytest.mark.parametrize("name", list(TAMPERED))
def test_tampered_host_file_is_refused(web, tmp_path, name):
    P = project(web)
    doc = json.loads(collect(tmp_path, THREE)[0])
    TAMPERED[name](doc)
    assert SECRET not in put_host(web, P, json.dumps(doc).encode(), want=400)["detail"]
    assert web("GET", f"{P}/hosts") == []


def test_broken_host_files(web, tmp_path):
    P = project(web)
    raw, _ = collect(tmp_path, THREE)
    for bad in (b"", b"[]", b"{", b"\xff\xfe", raw.replace(b'"schema"', b'"schema": "x", "schema"', 1), b"[" * 100_000, b'"' + b"x" * (6 << 20) + b'"'):
        put_host(web, P, bad, want=400)
    twice = json.loads(raw)
    twice["containers"].append(copy.deepcopy(twice["containers"][0]))
    put_host(web, P, json.dumps(twice).encode(), want=400)


def test_collector_download_needs_login(web):
    assert "prism.host/1" in web("GET", "/api/collector").text
    Web()("GET", "/api/collector", 401)


# ---------------- 비교
COMPOSE = """services:
  web: {image: "nginx:1.27", ports: ["80:80"]}
  app: {image: "shop:1", user: app}
  db: {image: "mysql:8", ports: ["127.0.0.1:3306:3306"]}
"""


def declared(tmp, compose=COMPOSE, tf=None):
    d = tmp / f"src-{time.time_ns()}"
    d.mkdir()
    (d / "docker-compose.yml").write_text(compose)
    if tf:
        (d / "main.tf").write_text(tf)
    return rules.declared(d)


def linked(web, P, **more):
    """이름대로 web, app, db를 연결한다."""
    links = {x["key"]: x["guess"] or "" for x in web("GET", f"{P}/tiers")["links"]} | more
    return web("POST", f"{P}/tiers", json={"links": links})


def scan_with(web, P, monkeypatch, inv, **k):
    return run_scan(web, P, monkeypatch, report(**k) | {"declared": inv})


def test_empty_project_says_not_checked(web):
    P = project(web)
    t = web("GET", f"{P}/tiers")
    cells = [c for x in t["tiers"] for c in x["columns"].values()]
    assert len(cells) == 9 and all(c["state"] == "unchecked" and c["label"] == "확인 안 함" and c["note"] and c["items"] == [] for c in cells)
    assert "확인 안 함" in web("GET", f"{P}/report").text


def test_nothing_is_linked_until_a_person_says_so(web, tmp_path, monkeypatch):
    P = project(web)
    scan_with(web, P, monkeypatch, declared(tmp_path))
    put_host(web, P, collect(tmp_path, THREE)[0])
    t = web("GET", f"{P}/tiers")
    assert {x["key"]: x["guess"] for x in t["links"]} == {"declared:docker-compose.yml#web": "web", "declared:docker-compose.yml#app": "app", "declared:docker-compose.yml#db": "db",
                                                          "server:vm-1/web": "web", "server:vm-1/app": "app", "server:vm-1/db": "db", "server:vm-1": "other"}
    assert all(c["state"] == "unchecked" for x in t["tiers"] for k, c in x["columns"].items()) and all(x["tier"] is None for x in t["links"])
    assert all(x["tier"] == x["guess"] for x in linked(web, P)["links"])
    for bad in ({"server:nope": "web"}, {"server:vm-1": "root"}):
        web("POST", f"{P}/tiers", 400, json={"links": bad})


def test_differences_between_declared_external_and_server(web, tmp_path, monkeypatch):
    """선언은 DB를 이 서버 안에만 두었는데 서버와 외부에서는 열려 있다. 가장 먼저 보여야 하는 차이다."""
    P = project(web)
    run = scan_with(web, P, monkeypatch, declared(tmp_path), image=[])
    web("POST", f"{P}/scopes", json={"image_from_run": run["id"], "instances": ["vm-1"]})
    boxes = [THREE[0], container("app", image_id="sha256:" + "9" * 64, manifest="sha256:" + "8" * 64, revision="1" * 40, user="", Privileged=True), THREE[2]]
    put_host(web, P, collect(tmp_path, boxes)[0])
    shop, ap = shop_for(web, P, tmp_path, db_port=3306, app=True)
    with shop:
        check(web, P, 1)
    linked(web, P)
    d = tier(web, P, "db")
    assert d["columns"]["declared"]["state"] == "seen" and d["columns"]["external"]["state"] == d["columns"]["server"]["state"] == "action"
    risk = diffs(web, P, "db", "risk")
    assert "선언(Compose)에는 3306 포트를 열지 않는데 외부에서 연결됩니다" in risk and "Compose에는 없는 공개 포트 3306" in risk
    assert any("web도 같은 네트워크" in x for x in texts(d["columns"]["server"], "problem"))
    a = tier(web, P, "app")
    risk = diffs(web, P, "app", "risk")
    assert a["differences"][0]["text"].startswith("검토 범위의 목표와 다른 버전") and "privileged" in risk and "root로 실행" in risk and str(shop.app_port) in risk
    assert any("목표 이미지와 다른" in x for x in texts(a["columns"]["server"], "problem")) and any("라벨의 커밋" in x for x in texts(a["columns"]["server"], "problem"))
    html = web("GET", f"{P}/report").text
    assert "배포된 3티어 비교" in html and "선언(Compose)에는 3306" in html and SECRET not in html


def test_matching_views_have_no_differences(web, tmp_path, monkeypatch):
    P = project(web)
    run = scan_with(web, P, monkeypatch, declared(tmp_path), image=[], ids={"index": IDX})
    web("POST", f"{P}/scopes", json={"image_from_run": run["id"], "instances": ["vm-1"]})
    boxes = [container("web", "nginx:1.27", {"80/tcp": ("0.0.0.0", "80")}, nets=("front",)), container("app", revision=C2, nets=("front", "back")),
             container("db", "mysql:8", {"3306/tcp": ("127.0.0.1", "3306")}, nets=("back",))]
    put_host(web, P, collect(tmp_path, boxes)[0])
    linked(web, P)
    assert [t["differences"] for t in web("GET", f"{P}/tiers")["tiers"]] == [[], [], []]
    a, d = tier(web, P, "app")["columns"]["server"], tier(web, P, "db")["columns"]["server"]
    assert a["state"] == d["state"] == "seen" and any("목표 이미지와 같은" in x for x in texts(a, "ok")) and any("app만 있음" in x for x in texts(d, "ok"))


def test_firewall_hides_what_is_still_open(web, tmp_path, monkeypatch):
    """선언과 서버는 열려 있는데 외부에서 연결되지 않으면, 막고 있는 것이 무엇인지 확인하라고 알린다."""
    P = project(web)
    scan_with(web, P, monkeypatch, declared(tmp_path, COMPOSE.replace("127.0.0.1:3306", "3306")))
    put_host(web, P, collect(tmp_path, THREE)[0])
    shop, ap = shop_for(web, P, tmp_path)
    with shop:
        check(web, P, 1)
    linked(web, P)
    assert "Compose, 서버에는 3306 포트가 열려 있는데 외부에서는 연결되지 않았습니다" in diffs(web, P, "db", "check") and not diffs(web, P, "db", "risk")


def test_terraform_declaration(web, tmp_path, monkeypatch):
    tf = """resource "aws_security_group" "db" {
      ingress {
        from_port = 3306
        to_port = 3306
        protocol = "tcp"
        cidr_blocks = ["0.0.0.0/0"]
      }
    }
    resource "aws_db_instance" "shop" { publicly_accessible = var.open }"""
    P = project(web)
    scan_with(web, P, monkeypatch, declared(tmp_path, tf=tf))
    linked(web, P)
    c = tier(web, P, "db")["columns"]["declared"]
    assert c["state"] == "action" and any("aws_security_group.db" in x and "3306" in x for x in texts(c, "problem")) and any("변수" in x for x in texts(c, "unknown"))


def test_unknown_parts_do_not_look_fine(web, tmp_path, monkeypatch):
    """읽지 못한 선언, 모으지 못한 서버 자료, 한도에 걸린 외부 확인은 '확인 못 함'이다."""
    P = project(web)
    rep = report() | {"declared": declared(tmp_path, COMPOSE.replace('"80:80"', '"${PORT}:80"'))}
    rep["areas"]["rules"] = {"tool": "prism-rules", "version": "prism-rules/1", "status": "partial", "reason": "x"}
    run_scan(web, P, monkeypatch, rep)
    raw, _ = collect(tmp_path, THREE)
    put_host(web, P, raw)
    linked(web, P)
    lost = json.loads(collect(tmp_path, THREE, docker_fails=True)[0]) | {"listening": None}
    lost["not_collected"]["ss -H -lnt"] = "명령이 없음"
    put_host(web, P, json.dumps(lost).encode())  # 같은 서버의 더 새로운 자료
    shop, ap = shop_for(web, P, tmp_path)
    web("POST", f"{P}/site/approvals", json=body(shop.url, max_requests=3, checks=["files", "db_ports"]))
    shop.put(web("GET", f"{P}/site")["approvals"][0]["proof_file"]["body"])
    with shop:
        assert check(web, P, 2)["status"] == "partial"
    t = {x["key"]: x["columns"] for x in web("GET", f"{P}/tiers")["tiers"]}
    assert t["web"]["declared"]["state"] == "partial" and "공개한 포트 없음" not in " ".join(texts(t["web"]["declared"]))
    assert t["db"]["declared"]["state"] == "partial"
    assert [t[k]["server"]["state"] for k in t] == ["unknown"] * 3 and t["web"]["server"]["label"] == "확인 못 함"
    assert t["db"]["external"]["state"] == "unknown" and t["web"]["external"]["state"] == "partial" and "승인 항목에 없어" in t["web"]["external"]["note"]
    assert t["app"]["external"]["state"] == "unchecked"
    assert not any("열지 않는데" in d["text"] or "없는 공개 포트" in d["text"] for x in web("GET", f"{P}/tiers")["tiers"] for d in x["differences"])  # 다 읽지 못한 선언으로 단정하지 않는다


def test_old_scan_without_inventory_asks_for_a_new_scan(web, monkeypatch):
    P = project(web)
    run_scan(web, P, monkeypatch, report())  # v0.1.0의 점검 결과에는 declared가 없다
    c = tier(web, P, "web")["columns"]["declared"]
    assert c["state"] == "unknown" and "다시 점검" in c["items"][0]["text"]


def test_changed_approval_marks_old_result(web, tmp_path):
    P = project(web)
    shop, ap = shop_for(web, P, tmp_path)
    with shop:
        check(web, P, 1)
        approve(web, P, shop.url)
        c = tier(web, P, "db")["columns"]["external"]
        assert c["state"] == "partial" and any("승인 범위가 바뀐 뒤" in x for x in texts(c, "unknown"))
        check(web, P, 2)  # 새 확인 값을 올리지 않아 시작하지 못함: 앞 결과를 새 결과처럼 보이지 않는다
        assert any("이 뒤의 시도는" in x for x in texts(tier(web, P, "db")["columns"]["external"], "unknown"))


def test_whole_server_without_containers(web, tmp_path):
    """Docker가 없는 서버: 듣고 있는 포트로 본다."""
    P = project(web)
    ss = "LISTEN 0 1 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 1 *:3306 *:*\nLISTEN 0 1 10.0.0.5:5432 0.0.0.0:*\nLISTEN 0 1 127.0.0.53%lo:53 0.0.0.0:*\nLISTEN 0 1 [::1]:6379 [::]:*\n"
    put_host(web, P, collect(tmp_path, [], ss)[0], server="db-1")
    web("POST", f"{P}/assets", json={"name": "db-1", "tier": "db"})
    assert next(x for x in web("GET", f"{P}/tiers")["links"])["guess"] == "db"
    linked(web, P)
    c = tier(web, P, "db")["columns"]["server"]
    assert any("DB 포트 3306" in x for x in texts(c, "problem")) and any("5432" in x for x in texts(c, "info")) and "6379" not in " ".join(texts(c))


def test_newest_host_file_wins_even_if_uploaded_first(web, tmp_path):
    P = project(web)
    new = json.loads(collect(tmp_path, THREE)[0])
    old = copy.deepcopy(new) | {"at": "2026-12-01T00:00:00+00:00", "containers": []}
    put_host(web, P, json.dumps(new).encode())
    put_host(web, P, json.dumps(old).encode())
    assert any(x["key"] == "server:vm-1/db" for x in web("GET", f"{P}/tiers")["links"])


# ---------------- 올리기
def test_upgrade_from_v010_keeps_data(tmp_path, monkeypatch):
    """v0.1.0의 데이터베이스(마이그레이션 0001)에 자료가 있는 채로 올린다."""
    from alembic import command
    from alembic.config import Config
    monkeypatch.setattr(config, "HOME", tmp_path)
    db.reset()
    cfg = Config()
    cfg.set_main_option("script_location", str(ROOT / "prism/migrations"))
    with db.engine().begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "0001")
    c = sqlite3.connect(tmp_path / "prism.db")
    c.execute("INSERT INTO users(id, username, pw_hash, is_admin, created_at) VALUES (1, 'kim', 'x', 1, '2026-12-23T00:00:00+00:00')")
    c.execute("INSERT INTO projects(id, uuid, name, kind, rule, environment, created_at, created_by) VALUES (1, 'u', '기존', 'real', 'credential-review/2', 'production', '2026-12-23T00:00:00+00:00', 1)")
    c.commit()
    db.migrate()
    db.migrate()  # 두 번 실행해도 같다
    s = db.SessionLocal()
    p = s.query(db.Project).one()
    assert p.name == "기존" and deploy.tiers(s, p)["tiers"][0]["columns"]["external"]["state"] == "unchecked"
    from alembic.autogenerate import compare_metadata
    from alembic.migration import MigrationContext
    assert compare_metadata(MigrationContext.configure(s.connection()), db.Base.metadata) == []
    s.close()
    db.reset()


@pytest.mark.parametrize("source,want", [("/", True), ("/var/run/", True), ("/run", True), ("/var/run/docker.sock", True), ("/srv/shop", False), ("/runner", False)])
def test_a_folder_that_holds_the_docker_socket_counts(source, want):
    """소켓 파일을 바로 연결하지 않고 그것이 든 폴더를 통째로 연결해도 서버를 다룰 수 있다."""
    for c in ({"HostConfig": {"Binds": [f"{source}:/host:ro"]}}, {"Mounts": [{"Type": "bind", "Source": source, "Destination": "/host"}]}):
        assert collect_host.container(c, [])["docker_socket"] is want
