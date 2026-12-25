"""API 시험: 로그인·권한(A07), 범위(A01·A08), 반입(A02·A03·A06·A09), 판정 이력, 오탐, 배포 기록.
점검기는 합성 결과로 바꿔 끼운다. 실제 점검기를 쓰는 흐름은 tests/test_e2e.py에 있다."""
import copy
import io
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient

from prism import api, auth, config, db, importer, scan as S, service as svc, views

from .helpers import FX, ROOT

PW = "correct-horse-9"
BASE = "http://127.0.0.1:18730"
CFG, IDX = "sha256:" + "c" * 64, "sha256:" + "d" * 64
IMG = {"config": CFG, "index": IDX}
C2 = "2" * 40


class Web:
    """브라우저 하나. 쿠키를 따로 갖고, 바꾸는 요청에 CSRF 헤더를 붙인다."""

    def __init__(self, user=None):
        self.c = TestClient(api.app, base_url=BASE)
        self.h = {"Origin": BASE}
        if user:
            r = self.c.post("/api/auth/login", json={"username": user, "password": PW})
            assert r.status_code == 200, r.text
            self.h["X-CSRF-Token"] = r.json()["csrf"]

    def __call__(self, method, url, want=200, **k):
        r = self.c.request(method, url, headers=self.h | k.pop("headers", {}), **k)
        assert r.status_code == want, f"{method} {url} → {r.status_code} {r.text[:300]}"
        return r.json() if "json" in r.headers.get("content-type", "") else r


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "prism-home"
    h.mkdir()
    monkeypatch.setattr(config, "HOME", h)
    monkeypatch.setattr(auth, "PH", PasswordHasher(time_cost=1, memory_cost=8, parallelism=1))  # 시험 속도용
    monkeypatch.setattr(auth, "_DUMMY", auth.PH.hash("x" * 12))
    db.reset()
    allowed = tmp_path / "projects"
    (allowed / "shop").mkdir(parents=True)
    config.save({"allowed_roots": [str(allowed)], "port": 18730})
    api.startup()
    s = db.SessionLocal()
    for name, admin in (("owner", True), ("second", False), ("viewer", False), ("outsider", False)):
        auth.create_user(s, name, PW, admin)
    s.commit()
    s.close()
    yield h
    db.reset()


@pytest.fixture
def web(home):
    return Web("owner")


def project(web, name="shop", kind="real", members=(), **k):
    pid = web("POST", "/api/projects", json={"name": name, "kind": kind, **k})["id"]
    for user, role in members:
        web("POST", f"/api/projects/{pid}/members", json={"username": user, "role": role})
    return f"/api/projects/{pid}"


def report(commit=C2, source=(), history=(), image=None, ids=None, revision=C2, critical=(), findings=()):
    """점검 결과(prism.scan/1)와 같은 모양의 합성 결과. image=None이면 이미지를 넣지 않은 점검."""
    at = svc.now()
    tool = {"tool": "gitleaks", "version": "8.30.1", "status": "ok", "reason": ""}
    off = {"status": "not_checked", "reason": "넣지 않음"}
    r = {"format": "prism.scan/1", "started_at": at, "finished_at": at, "status": "ok", "rules_version": "prism-rules/1",
         "input": {"commit": commit, "source": {"kind": "folder", "name": "shop", "root": "r" * 40, "commits": 2},
                   "languages": {"files": {"Python": 1}, "js_lockfile": False}},
         "areas": {"source": dict(tool), "history": dict(tool), "image": dict(tool) if image is not None else dict(off),
                   "image_vuln": dict(off), "deps": {"tool": "trivy", "version": "0.77.0", "status": "ok"},
                   "config": {"tool": "trivy", "version": "0.77.0", "status": "ok"}, "code": {"tool": "bandit", "version": "1.9.4", "status": "ok"},
                   "rules": {"tool": "prism-rules", "version": "prism-rules/1", "status": "ok"}},
         "secrets": {"source": list(source), "history": list(history), **({"image": list(image)} if image is not None else {})},
         "critical": sorted(critical), "review": [], "findings": list(findings)}
    if image is not None:
        r["input"]["image"] = {"name": "img.tar", "ids": ids or IMG, "revision": revision, "layers": 1, "files": 1, "skipped": 0, "tags": [], "steps": []}
    for area in ("source", "history", "image"):
        for t in r["secrets"].get(area, []):
            f = {"tool": "gitleaks", "rule": "aws-access-token" if t in critical else "generic-api-key", "area": area, "category": "secret",
                 "severity": "HIGH", "target": "artifact", "grade": "measured", "file": "app/main.py", "line": 1, "secret": t, "critical": t in critical}
            r["findings"].append({**f, "key": f"gitleaks|{f['rule']}|{area}|app/main.py|{t}"})
    return r


def run_scan(web, P, monkeypatch, rep):
    monkeypatch.setattr(S.Scan, "run_all", lambda self, source=None, image=None: copy.deepcopy(rep))
    path = Path(config.load()["allowed_roots"][0]) / "shop"
    rid = web("POST", f"{P}/scans", data={"mode": "folder", "path": str(path)})["id"]
    return wait(web, P, rid)


def wait(web, P, rid, limit=120):
    end = time.time() + limit
    while time.time() < end:
        r = web("GET", f"{P}/scans/{rid}")
        if r["status"] not in ("queued", "running"):
            return r
        time.sleep(0.05)
    raise AssertionError("점검이 끝나지 않음")


def states(j):
    return [j["checks"][c]["state"] for c in ("C1", "C2", "C3", "C4", "C5", "C6")]


def upload(web, P, name, raw, want=200, **form):
    if raw.lstrip().startswith(b"["):  # docker inspect 결과: 따로 적지 않으면 지금 실행한 것
        form.setdefault("observed_at", svc.now())
    return web("POST", f"{P}/imports/preview", want, files={"file": (name, raw)}, data=form)


def bring(web, P, name, raw, **form):
    p = upload(web, P, name, raw, **form)
    return p, web("POST", f"{P}/imports/{p['token']}/commit")


def inspect(cid, image=None, started=None, running=True, name="web", env=()):
    st = started or datetime.now(timezone.utc).isoformat()
    return {"Id": cid * 32, "Name": f"/{name}", "Image": (image or IMG)["index"], "ImageManifestDescriptor": {"digest": "sha256:" + ("f" if image else "e") * 64},
            "State": {"StartedAt": st, "Running": running, "Status": "running" if running else "exited"},
            "Config": {"Image": "shop:latest", "Labels": {}, "Env": list(env)}}


# ---------------- 로그인과 권한
def test_product_uses_argon2id_with_library_defaults():
    h = auth.PH.hash("some-password-1")
    assert h.startswith("$argon2id$") and auth.PH.memory_cost == PasswordHasher().memory_cost >= 19456


def test_login_cookies_csrf_origin_logout(home):
    w = Web()
    w("GET", "/api/projects", 401)
    r = w.c.post("/api/auth/login", json={"username": "owner", "password": PW})
    ck = "; ".join(r.headers.get_list("set-cookie"))
    assert "prism_session=" in ck and "HttpOnly" in ck and "SameSite=strict" in ck and "Secure" not in ck
    body = {"name": "x"}
    assert w.c.post("/api/projects", json=body).status_code == 403  # CSRF 헤더 없음
    tok = {"X-CSRF-Token": r.json()["csrf"]}
    assert w.c.post("/api/projects", json=body, headers=tok | {"Origin": "http://evil.example"}).status_code == 403
    assert w.c.post("/api/projects", json=body, headers=tok | {"Origin": BASE}).status_code == 200
    old = dict(w.c.cookies)
    assert w.c.post("/api/auth/logout", headers=tok).status_code == 200
    assert TestClient(api.app, base_url=BASE, cookies=old).get("/api/projects").status_code == 401  # 폐기한 세션은 다시 쓸 수 없다


def test_login_lock_and_same_message(home):
    w = Web()
    bad = [w.c.post("/api/auth/login", json={"username": u, "password": "wrong-password"}) for u in ("owner", "nobody")]
    assert bad[0].status_code == bad[1].status_code == 401 and bad[0].json() == bad[1].json()
    for _ in range(4):
        w.c.post("/api/auth/login", json={"username": "owner", "password": "wrong-password"})
    assert w.c.post("/api/auth/login", json={"username": "owner", "password": PW}).status_code == 429
    assert Web("second")  # 다른 사용자는 잠기지 않는다


def test_expired_session_and_password_change(home):
    a, b = Web("owner"), Web("owner")
    a("POST", "/api/auth/password", json={"old": PW, "new": "another-horse-77"})
    b("GET", "/api/projects", 401)  # 다른 곳의 세션은 끝난다
    a("GET", "/api/auth/me")
    s = db.SessionLocal()
    for x in s.query(db.Session):
        x.expires_at = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
    s.commit()
    s.close()
    a("GET", "/api/projects", 401)


def test_foreign_host_header_is_refused(home):
    assert TestClient(api.app, base_url="http://evil.example").get("/api/auth/me").status_code == 400


def every_project_route():
    for r in api.app.routes:
        if "{pid}" in getattr(r, "path", ""):
            for m in r.methods - {"HEAD"}:
                yield m, re.sub(r"\{(jid|fid|oid)\}", "1", re.sub(r"\{(rid|token)\}", "a" * 20, r.path))


BODY = {"/assets": {"name": "x"}, "/members": {"username": "viewer", "role": "viewer"}, "/scopes": {}, "/status": {"status": "open"}, "/observations": {"kind": "deploy"},
        "/withdraw": {"reason": "x"}, "/review": {"decision": "confirm", "reason": "x"}, "/decisions": {"kind": "comment", "comment": "x"}}


def test_a07_every_route_checks_membership(web):
    """프로젝트 경로 전부를 돈다. 새 경로를 더해도 이 시험이 자동으로 확인한다."""
    P = project(web, members=[("viewer", "viewer")])
    pid = P.rsplit("/", 1)[1]
    out, view, anon = Web("outsider"), Web("viewer"), Web()
    n = 0
    for m, path in every_project_route():
        url = path.replace("{pid}", pid)
        k = {"json": next(v for e, v in BODY.items() if url.endswith(e))} if any(url.endswith(e) for e in BODY) and m == "POST" else {}
        if url.endswith("/preview"):
            k = {"files": {"file": ("a.json", b"{}")}}
        q = {"a": "x", "b": "y", "node": "check:C1"} if m == "GET" else None
        assert anon.c.request(m, url, params=q, **k).status_code == 401, url
        out(m, url, 404, params=q, **k)
        if m != "GET":
            view(m, url, 403, **k)
        n += 1
    assert n > 25


def test_a07_same_ids_do_not_cross_projects(web, monkeypatch):
    A, B = project(web, "a"), project(web, "b")
    run = run_scan(web, A, monkeypatch, report(history=["s1"]))
    fid = web("GET", f"{A}/findings")["rows"][0]["id"]
    oid = web("GET", f"{A}/observations")["rows"][0]["oid"]
    web("POST", f"{A}/scopes", json={"commit": C2, "instances": ["app-a"]})
    jid = web("GET", f"{A}/judgments")[0]["id"]
    web("GET", f"{B}/scans/{run['id']}", 404)
    web("GET", f"{B}/scans/{run['id']}/results", 404)
    web("GET", f"{B}/compare?a={run['id']}&b={run['id']}", 404)
    web("POST", f"{B}/findings/{fid}/status", 400, json={"status": "fixed"})
    web("POST", f"{B}/observations/{oid}/withdraw", 400, json={"reason": "x"})
    web("GET", f"{B}/judgments/{jid}", 404)
    web("POST", f"{B}/judgments/{jid}/decisions", 404, json={"kind": "comment", "comment": "x"})
    assert web("GET", f"{B}/findings")["total"] == 0


def test_archived_project_is_read_only(web):
    P = project(web)
    web("POST", f"{P}/archive")
    web("POST", f"{P}/scopes", 409, json={"commit": C2})
    web("GET", f"{P}/trust")
    assert web("POST", f"{P}/archive")["archived"] is False


# ---------------- 범위
def test_a01_no_scope_is_undefined(web, monkeypatch):
    P = project(web)
    run_scan(web, P, monkeypatch, report())
    j = web("GET", f"{P}/judgment")
    assert j["undefined"] and not j["eligible"] and "checks" not in j
    t = web("GET", f"{P}/trust")
    assert next(a for a in t["areas"] if a["key"] == "credential")["state"] == "unchecked"
    web("GET", f"{P}/graph")
    assert "범위 미정" in web("GET", f"{P}/report").text


def full_evidence(web, P, monkeypatch, servers=("app-a", "app-b"), tags=("s1" * 8, "s2" * 8)):
    """3.3의 '필요한 근거가 모두 일치'. 재검증까지 넣고 마지막 배포 ID들을 돌려준다."""
    run = run_scan(web, P, monkeypatch, report(history=tags, image=[]))
    web("POST", f"{P}/scopes", json={"image_from_run": run["id"], "instances": list(servers)})
    for t in tags:
        web("POST", f"{P}/observations", json={"kind": "rotation", "secret": t})
    web("POST", f"{P}/observations", json={"kind": "exposure", "secrets": list(tags)})
    ids = []
    for n, name in enumerate(servers):
        p, _ = bring(web, P, "i.json", json.dumps([inspect(f"a{n}")]).encode(), instance=name)
        ids.append(p["rows"][0]["id"])
    verify(web, P, ids)
    return ids


def verify(web, P, ids, status="ok", rid=None, want=200):
    doc = {"schema": "prism.evidence/1", "project": web("GET", P)["name"], "environment": "production", "source": "recheck",
           "records": [{"id": rid or f"v-{time.time_ns()}", "at": svc.now(), "kind": "verify", "refs": ids, "status": status}]}
    return bring(web, P, "verify.json", json.dumps(doc).encode())


def test_chain_complete_rollback_recover_over_api(web, monkeypatch):
    P = project(web)
    ids = full_evidence(web, P, monkeypatch)
    j = web("GET", f"{P}/judgment")
    assert states(j) == ["PASS"] * 6 and j["eligible"], j["checks"]
    jid = web("GET", f"{P}/judgments")[0]["id"]
    web("POST", f"{P}/judgments/{jid}/decisions", json={"kind": "approve", "comment": "근거를 확인함"})
    old = {"config": "sha256:" + "0" * 64, "index": "sha256:" + "1" * 64}
    bring(web, P, "i.json", json.dumps([inspect("bb", old)]).encode(), instance="app-b")
    j = web("GET", f"{P}/judgment")
    assert states(j) == ["PASS"] * 4 + ["FAIL", "NOT_TESTED"] and j["checks"]["C6"]["stale"]
    assert "app-b" in j["notice"]["message"] and j["notice"]["affected"] == ["C5", "C6"]
    past = web("GET", f"{P}/judgments/{jid}")
    assert past["result"]["eligible"] and past["recomputed_same"] and past["decisions"][0]["comment"] == "근거를 확인함"
    node = web("GET", f"{P}/graph/node", params={"node": "server:app-b"})
    assert {c["check"] for c in node["checks"]} == {"C5", "C6"} and all(c["need"] for c in node["checks"])
    p, _ = bring(web, P, "i.json", json.dumps([inspect("cc")]).encode(), instance="app-b")
    verify(web, P, [ids[0], p["rows"][0]["id"]])
    assert web("GET", f"{P}/judgment")["eligible"]


def test_a08_new_scope_keeps_old_judgment(web, monkeypatch):
    P = project(web, "이름을 바꾼 서비스")
    full_evidence(web, P, monkeypatch, servers=("web-1", "web-2", "batch"))
    jid = web("GET", f"{P}/judgments")[0]["id"]
    assert web("GET", f"{P}/judgment")["eligible"]
    web("POST", f"{P}/scopes", json={"commit": C2, "image": IMG, "instances": ["web-1", "web-2", "batch", "web-3"]})
    j = web("GET", f"{P}/judgment")
    assert j["scope"] == "S2" and j["checks"]["C5"]["state"] == "PARTIAL" and "web-3" in j["checks"]["C5"]["reason"]
    past = web("GET", f"{P}/judgments/{jid}")
    assert past["result"]["scope"] == "S1" and past["recomputed_same"] and past["result"]["eligible"]


# ---------------- 항목 1: 시각
def test_every_snapshot_recomputes_the_same(web, monkeypatch):
    """빠르게 잇따라 넣어도(같은 초) 뒤의 기록이 앞 시점의 판정을 바꾸지 않는다."""
    P = project(web)
    full_evidence(web, P, monkeypatch)
    snaps = web("GET", f"{P}/judgments")
    assert len(snaps) >= 7 and len({x["as_of"] for x in snaps}) == len(snaps)
    for x in snaps:
        assert web("GET", f"{P}/judgments/{x['id']}")["recomputed_same"], x


# ---------------- 항목 4: 출처와 참조
def ev(P, web, source, records, env="production", project_name=None):
    return json.dumps({"schema": "prism.evidence/1", "project": project_name or web("GET", P)["name"], "environment": env, "source": source, "records": records}).encode()


def test_same_id_in_two_sources_is_not_a_conflict(web, monkeypatch):
    """기록 ID는 출처 안에서만 고유하다(5.1). 서버마다 1번부터 매긴 파일 두 개가 서로 충돌하면 안 된다."""
    P = project(web)
    run = run_scan(web, P, monkeypatch, report(history=["s1" * 8], image=[]))
    web("POST", f"{P}/scopes", json={"image_from_run": run["id"], "instances": ["app-a", "app-b"]})
    web("POST", f"{P}/observations", json={"kind": "rotation", "secret": "s1" * 8})
    web("POST", f"{P}/observations", json={"kind": "exposure", "secrets": ["s1" * 8]})
    for name in ("app-a", "app-b"):
        t0 = svc.now()
        rows = [{"id": "1", "at": t0, "kind": "deploy", "instance": name, "image": IMG}]
        p, done = bring(web, P, "d.json", ev(P, web, f"host-{name}", rows))
        assert done["counts"] == {"new": 1, "dup": 0, "conflict": 0, "error": 0}
    j = web("GET", f"{P}/judgment")
    assert not j["conflict"] and j["checks"]["C5"]["state"] == "PASS"
    verify(web, P, j["checks"]["C5"]["evidence"])
    assert web("GET", f"{P}/judgment")["eligible"]


def test_other_project_file_is_refused_and_unknown_ref_holds(web, monkeypatch):
    P = project(web)
    ids = full_evidence(web, P, monkeypatch)
    upload(web, P, "x.json", ev(P, web, "s", [], project_name="다른 프로젝트"), 400)
    verify(web, P, [*ids, "없는-기록"])
    j = web("GET", f"{P}/judgment")
    assert j["checks"]["C6"]["state"] == "NOT_TESTED" and any("없는-기록" in i["reason"] for i in j["invalid"])


# ---------------- 항목 8, 9: 찾은 노출 없음, 오탐
def test_nothing_found_is_shown_with_limits(web, monkeypatch):
    P = project(web)
    run = run_scan(web, P, monkeypatch, report(image=[]))
    web("POST", f"{P}/scopes", json={"image_from_run": run["id"], "instances": ["app-a"]})
    p, _ = bring(web, P, "i.json", json.dumps([inspect("aa")]).encode(), instance="app-a")
    verify(web, P, [p["rows"][0]["id"]])
    j = web("GET", f"{P}/judgment")
    assert j["outcome"] == "none_found" and not j["eligible"] and j["checks"]["C1"]["limits"]
    area = next(a for a in web("GET", f"{P}/trust")["areas"] if a["key"] == "credential")
    assert "찾은 노출 없음" in area["note"] and "조치 완료" in area["note"]
    jid = web("GET", f"{P}/judgments")[0]["id"]
    web("POST", f"{P}/judgments/{jid}/decisions", 400, json={"kind": "approve", "comment": "x"})


def secret_row(web, P, tag):
    s = db.SessionLocal()
    try:
        return next(f.id for f in s.query(db.Finding) if f.data.get("secret") == tag)
    finally:
        s.close()


def test_false_positive_records_who_when_why_and_can_be_reopened(web, monkeypatch):
    P, tag = project(web), "g1" * 8
    run = run_scan(web, P, monkeypatch, report(image=[tag]))
    web("POST", f"{P}/scopes", json={"image_from_run": run["id"], "instances": ["app-a"]})
    assert web("GET", f"{P}/judgment")["checks"]["C4"]["state"] == "FAIL"
    fid = secret_row(web, P, tag)
    web("POST", f"{P}/findings/{fid}/status", 400, json={"status": "false_positive", "reason": " "})
    web("POST", f"{P}/findings/{fid}/status", json={"status": "false_positive", "reason": "python 이미지의 공개 GPG_KEY"})
    j = web("GET", f"{P}/judgment")
    d = j["dismissals"][0]
    assert j["checks"]["C4"]["state"] == "PASS" and j["dismissed"] == 1
    assert d["by"] == "owner" and d["at"] and "GPG_KEY" in d["reason"] and d["effective"]
    assert web("GET", f"{P}/scans/{run['id']}/results")["dismissed"] == 1
    web("POST", f"{P}/findings/{fid}/status", json={"status": "open", "reason": "다시 보니 실제 값"})
    j = web("GET", f"{P}/judgment")
    assert j["checks"]["C4"]["state"] == "FAIL" and j["dismissed"] == 0  # 목록은 열림인데 판정만 통과하면 안 된다


def test_critical_false_positive_stays_open_until_other_person_reviews(web, monkeypatch):
    P, tag = project(web, members=[("second", "owner")]), "k1" * 8
    run = run_scan(web, P, monkeypatch, report(image=[tag], critical=[tag]))
    web("POST", f"{P}/scopes", json={"image_from_run": run["id"], "instances": ["app-a"]})
    fid = secret_row(web, P, tag)
    web("POST", f"{P}/findings/{fid}/status", json={"status": "false_positive", "reason": "문서 예시 값"})
    row = next(r for r in web("GET", f"{P}/findings")["rows"] if r["id"] == fid)
    assert row["status"] == "fp_review"
    assert web("GET", f"{P}/scans/{run['id']}/results")["tasks"][0]["class"] == 1  # 검토 전에는 먼저 할 일에 남는다
    assert web("GET", f"{P}/judgment")["checks"]["C4"]["state"] == "FAIL"
    oid = next(o["oid"] for o in web("GET", f"{P}/observations")["rows"] if o["kind"] == "dismiss")
    web("POST", f"{P}/dismissals/{oid}/review", 400, json={"decision": "confirm", "reason": "맞음"})  # 같은 사람
    other = Web("second")
    other("POST", f"{P}/dismissals/{oid}/review", json={"decision": "reject", "reason": "실제 키 형식"})
    assert web("GET", f"{P}/findings")["rows"][0]["status"] == "open"
    web("POST", f"{P}/findings/{fid}/status", json={"status": "false_positive", "reason": "AWS 문서의 예시 키"})
    oid = max(o["oid"] for o in web("GET", f"{P}/observations")["rows"] if o["kind"] == "dismiss")
    other("POST", f"{P}/dismissals/{oid}/review", json={"decision": "confirm", "reason": "문서에서 확인"})
    j = web("GET", f"{P}/judgment")
    assert j["checks"]["C4"]["state"] == "PASS" and j["dismissals"][-1]["reviewed_by"] == "second"
    assert web("GET", f"{P}/findings")["rows"][0]["status"] == "false_positive"


def test_same_value_is_not_asked_again_after_rescan(web, monkeypatch):
    P, tag = project(web), "g1" * 8
    run_scan(web, P, monkeypatch, report(image=[tag]))
    web("POST", f"{P}/findings/{secret_row(web, P, tag)}/status", json={"status": "false_positive", "reason": "공개 값"})
    rep = report(image=[tag], history=[tag])  # 같은 값이 다른 곳(이력)에서도 나옴
    run = run_scan(web, P, monkeypatch, rep)
    assert {r["status"] for r in web("GET", f"{P}/findings")["rows"]} == {"false_positive"}
    assert web("GET", f"{P}/scans/{run['id']}/results")["tasks"] == []


# ---------------- 발견 상태와 재점검
def code_finding(rule="B608", file="app/main.py"):
    return {"key": f"bandit|{rule}|{file}|1", "tool": "bandit", "rule": rule, "area": "code", "category": "code", "severity": "MEDIUM",
            "severity_raw": "MEDIUM", "target": "artifact", "grade": "measured", "file": file, "line": 3, "title": "SQL"}


def test_rescan_marks_verified_or_incomparable(web, monkeypatch):
    P = project(web)
    a = run_scan(web, P, monkeypatch, report(findings=[code_finding(), code_finding("B201")]))
    b = run_scan(web, P, monkeypatch, report(findings=[code_finding()]))
    st = {r["rule"]: r["status"] for r in web("GET", f"{P}/findings")["rows"]}
    assert st == {"B608": "open", "B201": "verified"}
    cmp_ = web("GET", f"{P}/compare?a={a['id']}&b={b['id']}")
    assert cmp_["counts"]["verified"] == 1 and cmp_["counts"]["remains"] == 1
    newer = report()
    newer["areas"]["code"]["version"] = "9.9.9"
    c = run_scan(web, P, monkeypatch, newer)
    st = {r["rule"]: r["status"] for r in web("GET", f"{P}/findings")["rows"]}
    assert st == {"B608": "incomparable", "B201": "verified"}
    assert web("GET", f"{P}/compare?a={b['id']}&b={c['id']}")["counts"]["incomparable"] == 1


def test_accepted_risk_needs_reason_and_future_date(web, monkeypatch):
    P = project(web)
    run_scan(web, P, monkeypatch, report(findings=[code_finding()]))
    fid = web("GET", f"{P}/findings")["rows"][0]["id"]
    url = f"{P}/findings/{fid}/status"
    web("POST", url, 400, json={"status": "accepted", "reason": "내부망", "until": "2020-01-01"})
    web("POST", url, 400, json={"status": "accepted", "reason": "내부망"})
    web("POST", url, 400, json={"status": "verified", "reason": "내가 확인"})  # Prism만 붙이는 상태
    web("POST", url, json={"status": "accepted", "reason": "내부망", "until": "2099-01-01"})
    s = db.SessionLocal()
    s.get(db.Finding, fid).accept_until = "2020-01-01"
    s.commit()
    s.close()
    assert web("GET", f"{P}/findings")["rows"][0]["status"] == "open"  # 만료되면 다시 열림


def test_a25_credential_ready_while_critical_vuln_open(web, monkeypatch):
    P = project(web)
    full_evidence(web, P, monkeypatch)
    vuln = {"key": "trivy|CVE-1|deps", "tool": "trivy", "rule": "CVE-1", "area": "deps", "category": "vuln", "severity": "CRITICAL",
            "severity_raw": "CRITICAL", "target": "artifact", "grade": "measured", "file": "requirements.txt", "package": "flask",
            "installed": "1", "fixed": "2", "title": "RCE"}
    run_scan(web, P, monkeypatch, report(history=["s1" * 8, "s2" * 8], image=[], findings=[vuln]))
    t = web("GET", f"{P}/trust")
    by = {a["key"]: a["state"] for a in t["areas"]}
    assert t["judgment"]["eligible"] and by["credential"] == "ready" and by["deps"] == "action"
    assert "합격 표시는 없습니다" in t["statement"]


# ---------------- docker inspect
def test_docker_inspect_ignores_stopped_containers_and_hides_env(web, monkeypatch):
    P = project(web)
    run = run_scan(web, P, monkeypatch, report(image=[]))
    web("POST", f"{P}/scopes", json={"image_from_run": run["id"], "instances": ["app-a"]})
    raw = json.dumps([inspect("aa", running=False, env=["DB_PASSWORD=Zx9-plain-secret"])]).encode()
    p = upload(web, P, "i.json", raw, instance="app-a")
    assert p["rows"][0]["status"] == "new" and "컨테이너가 멈춰 있음" in p["rows"][0]["summary"]  # 버리지 않고 '멈춤'으로 남긴다(D-J18)
    web("POST", f"{P}/imports/{p['token']}/commit")
    assert web("GET", f"{P}/judgment")["checks"]["C5"]["state"] == "NOT_TESTED"  # 멈춘 컨테이너는 배포 근거가 아니다
    blob = b"".join(f.read_bytes() for f in config.HOME.rglob("*") if f.is_file())
    assert b"Zx9-plain-secret" not in blob


def test_docker_inspect_two_containers_do_not_hide_old_image(web, monkeypatch):
    """한 서버에서 예전 이미지가 아직 돌고 있으면, 나중에 시작한 새 컨테이너만 보고 통과시키지 않는다."""
    P = project(web)
    run = run_scan(web, P, monkeypatch, report(image=[]))
    web("POST", f"{P}/scopes", json={"image_from_run": run["id"], "instances": ["app-a"]})
    t0 = datetime.now(timezone.utc) - timedelta(minutes=5)
    old = {"config": "sha256:" + "0" * 64, "index": "sha256:" + "1" * 64}
    both = [inspect("aa", old, t0.isoformat(), name="old"), inspect("bb", None, (t0 + timedelta(minutes=1)).isoformat(), name="new")]
    r = upload(web, P, "i.json", json.dumps(both).encode(), 400, instance="app-a")
    assert "컨테이너가 2개" in r["detail"]
    bring(web, P, "i.json", json.dumps(both).encode(), instance="app-a", container="old")
    assert web("GET", f"{P}/judgment")["checks"]["C5"]["state"] == "FAIL"


# ---------------- 반입
def lesson_project(web):
    P = project(web, "shop-demo", "lesson", environment="production-example")
    web("POST", f"{P}/scopes", json={"commit": "c2", "image": "img2", "instances": ["app-a", "app-b"]})
    return P


def lesson_file(n):
    return (FX / f"lesson/{n}").read_bytes()


def test_a02_a03_lesson_flow_over_api(web):
    P = lesson_project(web)
    want = json.loads(lesson_file("expected.json"))
    j = {}
    for n in range(3):
        bring(web, P, f"0{n + 1}.json", lesson_file(f"0{n + 1}.json"))
        j[n] = web("GET", f"{P}/judgment")
        assert states(j[n]) == want[n]["states"] and j[n]["unique"] == want[n]["unique"] and j[n]["eligible"] == want[n]["eligible"]
        assert [c for c in j[n]["checks"] if j[n]["checks"][c]["stale"]] == want[n]["stale"]
        if n == 0:
            bring(web, P, "01.json", lesson_file("01.json"))
            _, done = bring(web, P, "01.csv", lesson_file("01.csv"), source="lab-register")
            assert done["counts"]["new"] == 0 and done["unique"] == 5
        if n == 1:
            jid = web("GET", f"{P}/judgments")[0]["id"]
            web("POST", f"{P}/judgments/{jid}/decisions", json={"kind": "approve", "comment": "T2 근거 확인"})
    assert j[2]["notice"]["message"] == "app-b 배포 변경으로 기존 검증을 다시 확인해야 합니다"
    assert j[2]["notice"]["affected"] == ["C5", "C6"] and j[2]["notice"]["kept"] == ["C1", "C2", "C3", "C4"]
    past = web("GET", f"{P}/judgments/{jid}")
    assert past["records"] == 9 and past["recomputed_same"] and past["decisions"][0]["comment"] == "T2 근거 확인"
    _, again = bring(web, P, "01.json", lesson_file("01.json"))  # T3 뒤에 T1을 다시 반입
    assert again["counts"]["new"] == 0 and again["unique"] == 10
    assert states(web("GET", f"{P}/judgment")) == want[2]["states"]


def test_lesson_and_real_data_do_not_mix(web):
    real, lesson = project(web, "shop-demo"), lesson_project(web)
    upload(web, real, "01.json", lesson_file("01.json"), 400)
    upload(web, lesson, "e.json", ev(lesson, web, "s", []), 400)


def test_a06_conflict_is_kept_and_withdrawal_resolves(web):
    P = lesson_project(web)
    bring(web, P, "02.json", lesson_file("02.json"))
    assert web("GET", f"{P}/judgment")["eligible"]
    doc = json.loads(lesson_file("02.json"))
    doc["records"] = [{**r, "result": "FAIL"} for r in doc["records"] if r["id"] == "E08"]
    p, done = bring(web, P, "bad.json", json.dumps(doc).encode())
    assert p["counts"]["conflict"] == 1 and done["counts"]["conflict"] == 1
    j = web("GET", f"{P}/judgment")
    assert j["conflicts"] == ["E08"] and not j["eligible"]
    rows = [o for o in web("GET", f"{P}/observations")["rows"] if o["id"] == "E08"]
    assert len(rows) == 2 and all(o["conflict"] for o in rows)
    wrong = next(o for o in rows if o["body"]["result"] == "FAIL")
    web("POST", f"{P}/observations/{wrong['oid']}/withdraw", json={"reason": "잘못 적은 행"})
    assert web("GET", f"{P}/judgment")["eligible"]


BAD_ROWS = [({"id": "r1", "at": "2026-12-22T09:00:00", "kind": "deploy", "instance": "a", "image": IMG}, "시간대"),
            ({"id": "r2", "at": "2026-12-22T09:00:00Z", "kind": "deploy", "instance": "a", "image": {"index": 5}}, "이미지"),
            ({"id": "r3", "at": "2026-12-22T09:00:00Z", "kind": "verify", "refs": [["x"]], "status": "ok"}, "refs"),
            ({"id": "r4", "at": "2026-12-22T09:00:00Z", "kind": "verify", "refs": 5, "status": "ok"}, "refs"),
            ({"id": "r5", "at": "2026-12-22T09:00:00Z", "kind": "source_scan", "commit": C2, "secrets": [], "status": "ok"}, "반입으로"),
            ({"id": "r6", "at": "2026-12-22T09:00:00Z", "kind": ["deploy"]}, "종류"),
            ({"id": "r7", "at": "2026-12-22T09:00:00Z", "kind": "deploy", "instance": {"a": 1}, "image": IMG}, "instance"),
            ({"id": "r8", "at": "0001-01-01T00:00:00+09:00", "kind": "deploy", "instance": "a", "image": IMG}, "시간대"),
            ({"id": "r9", "at": "2099-01-01T00:00:00Z", "kind": "deploy", "instance": "a", "image": IMG}, "미래"),
            ("글자", "형식")]


def test_a09_bad_rows_are_reported_per_row_and_never_break_judgment(web, monkeypatch):
    P = project(web)
    run = run_scan(web, P, monkeypatch, report(image=[]))
    web("POST", f"{P}/scopes", json={"image_from_run": run["id"], "instances": ["app-a"]})
    good = {"id": "ok", "at": svc.now(), "kind": "deploy", "instance": "app-a", "image": IMG}
    p = upload(web, P, "mix.json", ev(P, web, "s", [r for r, _ in BAD_ROWS] + [good]))
    for row, (_, word) in zip(p["rows"], BAD_ROWS):
        assert row["status"] == "error" and word in row["message"], (row, word)
    done = web("POST", f"{P}/imports/{p['token']}/commit")
    assert done["counts"] == {"new": 1, "dup": 0, "conflict": 0, "error": len(BAD_ROWS)}
    assert web("GET", f"{P}/judgment")["checks"]["C5"]["state"] == "PASS"
    web("POST", f"{P}/scopes", 400, json={"commit": C2, "image": {"index": 5}, "instances": ["app-a"]})


@pytest.mark.parametrize("name,raw", [("a.json", b"\xff\xfe"), ("a.json", b"{"), ("a.json", b"[1]"), ("a.json", b'"x"'), ("a.json", b"[]"),
                                      ("a.json", b'{"schema":"prism.evidence/1","project":"shop","records":5}'), ("a.exe", b"x"),
                                      ("a.csv", b"foo,bar\n1,2\n"), ("a.json", b"[" * 100000)])
def test_a09_broken_files_get_an_explanation(web, name, raw):
    P = project(web)
    assert upload(web, P, name, raw, 400, source="s", instance="app-a")["detail"]


def test_a09_cancel_and_crash_leave_nothing(web, home, monkeypatch):
    P = lesson_project(web)
    p = upload(web, P, "01.json", lesson_file("01.json"))
    assert web("GET", f"{P}/observations")["rows"] == []  # 미리보기는 저장하지 않는다
    web("POST", f"{P}/imports/{p['token']}/cancel")
    web("POST", f"{P}/imports/{p['token']}/commit", 400)
    p = upload(web, P, "01.json", lesson_file("01.json"))
    real, n = svc.add_observation, []

    def crash(*a, **k):
        n.append(1)
        if len(n) == 3:
            raise RuntimeError("반입 중 강제 종료")
        return real(*a, **k)

    monkeypatch.setattr(svc, "add_observation", crash)
    with pytest.raises(RuntimeError):
        web("POST", f"{P}/imports/{p['token']}/commit")
    assert web("GET", f"{P}/observations")["rows"] == [] and web("GET", f"{P}/imports") == []
    assert not list((home / "imports").glob("*"))
    monkeypatch.setattr(svc, "add_observation", real)
    assert web("POST", f"{P}/imports/{p['token']}/commit")["counts"]["new"] == 5
    assert not list((home / "pending").glob("*"))


def test_import_preview_belongs_to_project_and_user(web):
    A = lesson_project(web)
    B = project(web, "shop-demo", "lesson", members=[("second", "owner")])
    p = upload(web, A, "01.json", lesson_file("01.json"))
    web("POST", f"{B}/imports/{p['token']}/commit", 400)
    Web("second")("POST", f"{B}/imports/{p['token']}/cancel", 400)  # 남의 미리보기를 지울 수 없다
    assert web("POST", f"{A}/imports/{p['token']}/commit")["counts"]["new"] == 5


def test_statement_rows_never_become_tool_grade(web, monkeypatch):
    """A19: 직접 입력한 배포·재검증만으로는 C5·C6를 통과시키지 않는다."""
    P = project(web)
    run = run_scan(web, P, monkeypatch, report(image=[]))
    web("POST", f"{P}/scopes", json={"image_from_run": run["id"], "instances": ["app-a"]})
    d = web("POST", f"{P}/observations", json={"kind": "deploy", "instance": "app-a", "image": IMG})
    web("POST", f"{P}/observations", json={"kind": "verify", "refs": [d["id"]], "status": "ok"})
    j = web("GET", f"{P}/judgment")
    assert j["checks"]["C5"]["state"] == j["checks"]["C6"]["state"] == "NOT_TESTED" and "진술만" in j["checks"]["C5"]["reason"]


# ---------------- 업로드, 내보내기, 재시작
def test_scan_input_limits(web, home):
    P = project(web)
    web("POST", f"{P}/scans", 400, data={"mode": "folder", "path": "/etc"})
    web("POST", f"{P}/scans", 400, data={"mode": "folder", "path": str(Path.home() / ".ssh")})
    root = Path(config.load()["allowed_roots"][0])
    (root / "link").symlink_to("/etc")
    web("POST", f"{P}/scans", 400, data={"mode": "folder", "path": str(root / "link")})
    web("POST", f"{P}/scans", 400, data={"mode": "zip"}, files={"file": ("a.txt", b"x")})
    web("POST", f"{P}/scans", 400, data={"mode": "zip", "image_mode": "upload"}, files={"file": ("a.zip", b"PK"), "image": ("b.exe", b"x")})
    web("POST", f"{P}/scans", 400, data={"mode": "none"})
    assert not list((home / "uploads").glob("*/*"))


def test_upload_over_limit_is_removed(web, home, monkeypatch):
    P = project(web)
    monkeypatch.setitem(svc.UPLOAD_LIMIT, "zip", 1 << 20)
    web("POST", f"{P}/scans", 400, data={"mode": "zip"}, files={"file": ("a.zip", io.BytesIO(b"0" * (3 << 20)))})
    assert not list((home / "uploads").glob("*"))


def test_failed_scan_is_not_a_clean_result(web, monkeypatch):
    P = project(web)

    def boom(self, source=None, image=None):
        raise OSError("disk full")

    monkeypatch.setattr(S.Scan, "run_all", boom)
    path = Path(config.load()["allowed_roots"][0]) / "shop"
    r = wait(web, P, web("POST", f"{P}/scans", data={"mode": "folder", "path": str(path)})["id"])
    assert r["status"] == "failed" and r["error"] and "disk full" not in r["error"]
    web("GET", f"{P}/scans/{r['id']}/results", 409)
    assert {a["state"] for a in web("GET", f"{P}/trust")["areas"]} == {"unchecked"}


def test_restart_marks_unfinished_scan_and_cleans(web, home):
    P = project(web)
    s = db.SessionLocal()
    p = s.query(db.Project).first()
    s.add(db.ScanRun(uuid="u" * 36, project_id=p.id, requested_by=1, status="running", request={}, progress={}))
    s.commit()
    s.close()
    for d in ("tmp", "uploads", "pending"):
        (home / d / "x").mkdir(parents=True)
    api.startup()
    assert web("GET", f"{P}/scans")[0]["status"] == "aborted"
    assert not any((home / d).exists() for d in ("tmp", "uploads", "pending"))


def test_csv_export_neutralizes_formulas_and_report_is_masked(web, monkeypatch):
    P = project(web, "<script>alert(1)</script>")
    f = code_finding(file="=HYPERLINK(1)") | {"title": "password=Hunter2Hunter2 /home/kim/app"}
    run_scan(web, P, monkeypatch, report(history=["ab" * 8], findings=[f]))
    out = web("GET", f"{P}/findings.csv").text
    assert ",=HYPERLINK" not in out and "'=HYPERLINK" in out and "Hunter2" not in out
    html = web("GET", f"{P}/report").text
    assert "<script>" not in html and "Hunter2" not in html and "/home/kim" not in html and "abab" not in html


def test_masking_keeps_ordinary_text():
    assert views.mask("aws_access_key AKIA" + "Z2" * 8) == "aws_access_key [가림]"
    assert views.mask("Flask 앱의 debug 설정") == "Flask 앱의 debug 설정"


@pytest.mark.parametrize("text,want", [("Possible hardcoded password: 'correct horse battery staple' in a.py", "Possible hardcoded [가림] in a.py"), ("passphrase = \"aa bb cc\"", "[가림]"),
                                       ("postgres://app:Pa/ss12word@db/x", "postgres://[가림]@db/x"), ("http://127.0.0.1:18730/users/@me", "http://127.0.0.1:18730/users/@me")])
def test_masking_of_quoted_and_url_passwords(text, want):
    assert views.mask(text) == want


@pytest.mark.parametrize("piece", ["eyJ", "eyJaaaaaaaa.", "password ", "password='", "//a:", "bearer ", "a", "A1", "/home", " "])
def test_masking_time_grows_with_length_only(piece):
    """점검한 코드의 글이 그대로 들어온다. 긴 글 하나가 서버 전체를 멈추면 안 된다. 제곱으로 늘면 이 길이에서 1분이 넘는다."""
    t = time.process_time()
    views.mask((piece * 200_000)[:200_000])
    assert time.process_time() - t < 5


def test_responses_carry_security_headers(web):
    r = web.c.get("/api/auth/me")
    assert "default-src 'self'" in r.headers["content-security-policy"] and r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store" and "unsafe-eval" not in r.headers["content-security-policy"]
    assert importer.MAX_ROWS and web.c.get("/../../etc/passwd").status_code in (200, 404, 503)


def test_raw_secret_in_import_is_never_stored(web, monkeypatch):
    """값 지문 대신 원문을 적은 파일: 행은 거부하고 보관본에서도 지운다."""
    P, tag = project(web), "ab12cd34" * 2
    run_scan(web, P, monkeypatch, report(history=[tag]))
    rows = [{"id": "r1", "at": svc.now(), "kind": "rotation", "secret": "Zx9-plain-secret", "by": "kim"},
            {"id": "r2", "at": svc.now(), "kind": "rotation", "secret": tag[:8] + "…", "by": "kim"},
            {"id": "r3", "at": svc.now(), "kind": "exposure", "secrets": [tag[:8], "Zx9-plain-secret"], "by": "kim"}]
    p, done = bring(web, P, "r.json", ev(P, web, "ticket", rows))
    assert [r["status"] for r in p["rows"]] == ["error", "new", "error"] and done["counts"]["new"] == 1
    web("POST", f"{P}/observations", 400, json={"kind": "rotation", "secret": "Zx9-plain-secret"})
    assert b"Zx9-plain-secret" not in b"".join(f.read_bytes() for f in config.HOME.rglob("*") if f.is_file())
    web("POST", f"{P}/scopes", json={"commit": C2, "instances": ["app-a"]})
    assert web("GET", f"{P}/judgment")["checks"]["C2"]["state"] == "PASS"  # 지문 8자로 적은 교체 기록이 연결됨


def test_evidence_csv_deploy(web, monkeypatch):
    P = project(web)
    run = run_scan(web, P, monkeypatch, report(image=[]))
    web("POST", f"{P}/scopes", json={"image_from_run": run["id"], "instances": ["app-a"]})
    text = ",".join(importer.EVIDENCE_COLS) + f"\nd1,{svc.now()},deploy,app-a,index:{IDX},,,,,,=1+1\n"
    upload(web, P, "d.csv", text.encode(), 400)  # 출처를 고르지 않음
    bring(web, P, "d.csv", text.encode(), source="host")
    assert web("GET", f"{P}/judgment")["checks"]["C5"]["state"] == "PASS"


def test_past_time_uses_scope_of_that_time(web, monkeypatch):
    """지난 시점을 고르면 그때의 범위로 계산한다. 나중에 만든 범위 버전이 과거 화면을 바꾸지 않는다."""
    P = project(web)
    full_evidence(web, P, monkeypatch)
    t = web("GET", f"{P}/judgments")[0]["as_of"]
    web("POST", f"{P}/scopes", json={"commit": C2, "image": IMG, "instances": ["app-a", "app-b", "app-c"]})
    past = web("GET", f"{P}/judgment", params={"as_of": t})
    assert past["scope"] == "S1" and past["eligible"]
    g = web("GET", f"{P}/graph", params={"compare": t})
    assert "check:C5" in g["changed_nodes"] and any(n["id"] == "server:app-c" and n["dashed"] for n in g["nodes"])
    was, now = (web("GET", f"{P}/graph/node", params={"node": "check:C5", **q})["checks"][0] for q in ({"as_of": t}, {}))
    assert was["state"] == "PASS" and now["state"] != "PASS" and now["previous"]["state"] == "PASS"  # 오른쪽 패널도 고른 시점으로 보인다
    assert web("GET", f"{P}/judgment", params={"as_of": "2020-01-01T00:00:00Z"})["undefined"]


def test_node_detail_finds_evidence_from_same_named_records(web, monkeypatch):
    P = project(web)
    run = run_scan(web, P, monkeypatch, report(image=[]))
    web("POST", f"{P}/scopes", json={"image_from_run": run["id"], "instances": ["app-a", "app-b"]})
    for name in ("app-a", "app-b"):
        bring(web, P, "d.json", ev(P, web, f"host-{name}", [{"id": "1", "at": svc.now(), "kind": "deploy", "instance": name, "image": IMG}]))
    n = web("GET", f"{P}/graph/node", params={"node": "server:app-b"})
    assert [(e["id"], e["source"]) for e in n["evidence"]] == [("host-app-b/1", "host-app-b")] and "records[0]" in n["evidence"][0]["where"][0]


def test_withdrawn_action_leaves_the_graph(web, monkeypatch):
    P, tag = project(web), "s1" * 8
    run_scan(web, P, monkeypatch, report(history=[tag]))
    web("POST", f"{P}/scopes", json={"commit": C2, "instances": ["app-a"]})
    web("POST", f"{P}/observations", json={"kind": "rotation", "secret": tag})
    assert any(n["kind"] == "action" for n in web("GET", f"{P}/graph")["nodes"])
    oid = next(o["oid"] for o in web("GET", f"{P}/observations")["rows"] if o["kind"] == "rotation")
    web("POST", f"{P}/observations/{oid}/withdraw", json={"reason": "잘못 적음"})
    assert not any(n["kind"] == "action" for n in web("GET", f"{P}/graph")["nodes"])


def test_folder_picker_stays_inside_allowed_roots(web):
    root = Path(config.load()["allowed_roots"][0])
    (root / "shop" / ".git").mkdir()
    (root / "img.tar").write_bytes(b"x")
    (root / "out").symlink_to("/etc")
    r = web("GET", "/api/folders")
    assert r["folders"] == [{"path": str(root), "name": str(root), "git": False}] and r["parent"] is None
    r = web("GET", "/api/folders", params={"path": str(root)})
    assert r["folders"] == [{"path": str(root / "shop"), "name": "shop", "git": True}] and [i["name"] for i in r["images"]] == ["img.tar"]
    web("GET", "/api/folders", 400, params={"path": "/etc"})
    Web()("GET", "/api/folders", 401)


def test_secret_values_show_which_records_are_missing(web, monkeypatch):
    P, tags = project(web), ["s1" * 8, "s2" * 8]
    run_scan(web, P, monkeypatch, report(history=tags, image=[tags[0]]))
    web("POST", f"{P}/observations", json={"kind": "rotation", "secret": tags[0][:8]})
    web("POST", f"{P}/observations", json={"kind": "exposure", "secrets": [t[:8] for t in tags]})
    r = {v["tag"]: v for v in web("GET", f"{P}/secrets")}
    assert (r["s1s1s1s1"]["rotated"], r["s2s2s2s2"]["rotated"]) == (True, False) and all(v["reviewed"] for v in r.values())
    assert "이미지 층" in r["s1s1s1s1"]["where"] and tags[0] not in str(r)  # 화면에는 지문 앞부분만


def test_graph_shows_each_record_once_with_readable_names(web, monkeypatch):
    P = project(web)
    full_evidence(web, P, monkeypatch)
    g = web("GET", f"{P}/graph")
    ids = [n["id"].split(":", 1)[1] for n in g["nodes"] if n["kind"] in ("evidence", "action")]
    assert len(ids) == len(set(ids))  # 교체·노출 범위 기록이 근거와 조치에 두 번 나오면 안 된다
    names = {n["label"] for n in g["nodes"]}
    assert {"배포 app-a", "배포 app-b", "소스 점검", "이미지 점검", "재검증", "C5 충족"} <= names
    assert any(e["source"].startswith("act:") and e["target"] == "check:C2" for e in g["edges"])


def test_me_without_login_is_not_an_error(home):
    assert Web()("GET", "/api/auth/me") == {"user": None}
    assert Web("owner")("GET", "/api/auth/me")["user"]["name"] == "owner"


def test_graph_shows_which_server_left_the_target_image(web, monkeypatch):
    """되돌아간 서버는 이미지와의 연결이 끊어져 보이고, 확인하지 않은 서버와의 연결은 점선이다."""
    P = project(web)
    full_evidence(web, P, monkeypatch)
    edge = lambda g, name: next((e for e in g["edges"] if e["target"] == f"server:{name}" and e["source"].startswith("image:")), None)  # noqa: E731
    g = web("GET", f"{P}/graph")
    assert edge(g, "app-b") and not edge(g, "app-b")["dashed"]
    t = web("GET", f"{P}/judgments")[0]["as_of"]
    bring(web, P, "back.json", json.dumps([inspect("bb", {"index": "sha256:" + "0" * 64})]).encode(), instance="app-b")
    g = web("GET", f"{P}/graph", params={"compare": t})
    assert edge(g, "app-a") and edge(g, "app-b") is None
    assert any(r.endswith("->server:app-b") and r.startswith("image:") for r in g["removed"]) and "server:app-b" in g["changed_nodes"]
    web("POST", f"{P}/scopes", json={"commit": C2, "image": IMG, "instances": ["app-a", "app-new"]})
    assert edge(web("GET", f"{P}/graph"), "app-new")["dashed"]


def test_same_address_services_are_not_merged_and_missing_server_is_named(web, monkeypatch):
    """A04: 같은 IP의 다른 서비스를 합치지 않고, 근거가 없는 서버를 이름으로 알린다."""
    P = project(web)
    run = run_scan(web, P, monkeypatch, report(image=[]))
    web("POST", f"{P}/scopes", json={"image_from_run": run["id"], "instances": ["web-1", "db-1"]})
    for name, tier in (("web-1", "web"), ("db-1", "db")):
        web("POST", f"{P}/assets", json={"name": name, "tier": tier, "address": "10.0.0.5"})
    web("POST", f"{P}/assets", json={"name": "web-1", "tier": "web", "address": "10.0.0.5"})  # 다시 저장해도 늘지 않는다
    r = web("GET", f"{P}/assets", params={"q": "10.0.0.5"})
    assert r["total"] == 2 and [(a["name"], a["tier"]) for a in r["rows"]] == [("db-1", "db"), ("web-1", "web")]
    bring(web, P, "i.json", json.dumps([inspect("aa")]).encode(), instance="web-1")
    c5 = web("GET", f"{P}/judgment")["checks"]["C5"]
    assert c5["state"] == "PARTIAL" and "db-1" in c5["reason"] and "web-1" not in c5["reason"]
    web("POST", f"{P}/assets", 400, json={"name": "x", "tier": "처음 보는 계층"})


def test_kill_during_import_leaves_no_half_import(web, monkeypatch):
    """A09: 반입을 반영하던 중 서버가 죽어도 기록·원본 사본·미리보기가 남지 않고, 이미 끝난 반입은 그대로다."""
    P = project(web)
    kept, _ = bring(web, P, "ok.json", ev(P, web, "s", [{"id": "1", "at": svc.now(), "kind": "deploy", "instance": "a", "image": IMG}]))
    p = upload(web, P, "die.json", ev(P, web, "s", [{"id": str(n), "at": svc.now(), "kind": "deploy", "instance": "a", "image": IMG} for n in range(2, 6)]))
    r = subprocess.run([sys.executable, "-c", """
import os, sys
from prism import auth, config, db, importer, service as svc
from pathlib import Path
config.HOME = Path(sys.argv[1])
db.engine()
real, n = svc.add_observation, [0]
def dying(*a, **k):
    n[0] += 1
    if n[0] == 3: os._exit(9)
    return real(*a, **k)
svc.add_observation = dying
s = db.SessionLocal()
proj = s.query(db.Project).one(); user = s.query(db.User).filter_by(username="owner").one()
importer.commit(s, proj, user, sys.argv[2])
""", str(config.HOME), p["token"]], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 9, r.stderr
    assert len(list((config.HOME / "imports").glob("*"))) == 2  # 죽는 순간에는 사본이 남아 있다
    api.startup()
    assert len(web("GET", f"{P}/imports")) == 1 and web("GET", f"{P}/observations")["unique"] == 1
    assert [f.stem for f in (config.HOME / "imports").glob("*")] == [web("GET", f"{P}/imports")[0]["id"]]
    assert not list((config.HOME / "pending").glob("*")) if (config.HOME / "pending").exists() else True


def test_declared_and_observed_are_both_shown(web, monkeypatch):
    """A26: 이름(선언)과 진술은 같다고 하는데 실제 이미지(운영)가 다르면 둘 다 보이고 차이를 말한다."""
    P = project(web)
    full_evidence(web, P, monkeypatch)
    web("POST", f"{P}/observations", json={"kind": "deploy", "instance": "app-b", "image": IMG})
    bring(web, P, "back.json", json.dumps([inspect("bb", {"index": "sha256:" + "0" * 64})]).encode(), instance="app-b")
    n = web("GET", f"{P}/graph/node", params={"node": "server:app-b"})
    text = " ".join(n["differences"])
    assert "shop:latest" in text and "app-a" in text and "진술" in text and n["checks"][0]["state"] == "FAIL"
    assert web("GET", f"{P}/graph/node", params={"node": "server:app-a"})["differences"] == []


def test_conflict_mark_disappears_after_one_side_is_withdrawn(web):
    P = project(web)
    for text in ("a", "b"):
        bring(web, P, f"{text}.json", ev(P, web, "s", [{"id": "same", "at": "2026-12-01T00:00:00Z", "kind": "deploy", "instance": text, "image": IMG}]))
    rows = web("GET", f"{P}/observations")["rows"]
    assert [r["conflict"] for r in rows] == [True, True]
    web("POST", f"{P}/observations/{rows[0]['oid']}/withdraw", json={"reason": "잘못 적음"})
    rows = web("GET", f"{P}/observations")["rows"]
    assert len(rows) == 2 and not any(r["conflict"] for r in rows)


def test_big_graph_keeps_checks_and_the_server_that_left_the_target(web):
    """100개를 넘어 묶을 때도 판정과 문제가 있는 서버는 묶음 속에 숨기지 않는다."""
    P = project(web)
    names = [f"srv-{n:03d}" for n in range(150)] + ["z-bad"]
    web("POST", f"{P}/scopes", json={"commit": C2, "image": IMG, "instances": names})
    other = {"index": "sha256:" + "0" * 64}
    bring(web, P, "all.json", ev(P, web, "s", [{"id": n, "at": svc.now(), "kind": "deploy", "instance": n, "image": other if n == "z-bad" else IMG} for n in names]))
    g = web("GET", f"{P}/graph")
    ids = {n["id"] for n in g["nodes"]}
    assert len(ids) <= views.MAX_NODES and g["grouped"] > 0
    assert {f"check:C{n}" for n in range(1, 7)} | {"server:z-bad"} <= ids
    assert any(n["id"].startswith("more:") for n in g["nodes"])


def test_cli_scan_of_missing_path_says_so(capsys):
    from prism import cli
    assert cli.main(["scan", "--source", "/없는/폴더"]) == 2 and "찾을 수 없음: /없는/폴더" in capsys.readouterr().err


def test_offline_install_says_why_and_changes_nothing(web, home, monkeypatch, capsys):
    """인터넷이 없을 때 설치 버튼은 이유를 말하고, 설치된 것처럼 보이지 않는다."""
    import urllib.error

    from prism import cli, tools

    def down(*a, **k):
        raise urllib.error.URLError("unreachable")
    monkeypatch.setattr(tools.urllib.request, "urlopen", down)
    r = web.c.post("/api/system/tools/install", headers=web.h)
    assert r.status_code == 502 and "내려받지 못" in r.json()["detail"]
    assert tools.check("gitleaks")["status"] == "missing"
    assert cli.main(["tools", "install"]) == 2 and "내려받지 못" in capsys.readouterr().err


def test_text_that_cannot_be_read_back_is_not_stored(web):
    """짝이 없는 유니코드 조각이 JSON 칸에 들어가면 그 뒤로 목록이 계속 열리지 않았다."""
    P = project(web)
    before = web("GET", f"{P}/scopes")
    for part in ('"instances":["z"],"not_applicable":{"C6":{"reason":"\\ud800x"}}', '"instances":["\\ud800"]', '"instances":["z"],"note":"\\ud800"'):
        web("POST", f"{P}/scopes", 400, content=('{"commit":"%s",%s}' % ("3" * 40, part)).encode(), headers={"content-type": "application/json"})
        assert web("GET", f"{P}/scopes") == before


def test_screen_files_are_safe_and_fresh_after_an_upgrade(web, tmp_path, monkeypatch):
    """화면 파일은 정해진 폴더의 것만 준다. 이름이 그대로인 파일은 늘 새것인지 물어보게 해서, 올린 뒤에 옛 화면이 남지 않게 한다."""
    app_ = tmp_path / "app"
    (app_ / "assets").mkdir(parents=True)
    (tmp_path / "secret.txt").write_text("TOP-SECRET")
    (app_ / "index.html").write_text("<p>1</p>")
    (app_ / "assets/index-a1.js").write_text("1")
    monkeypatch.setattr(api, "STATIC", tmp_path)
    get = lambda p, **h: web.c.get(p, headers=h)  # noqa: E731
    r = get("/")
    assert r.text == "<p>1</p>" and r.headers["cache-control"] == "no-cache" and "script-src 'self'" in r.headers["content-security-policy"] and r.headers["x-content-type-options"] == "nosniff"
    same = get("/", **{"If-None-Match": r.headers["etag"]})
    assert same.status_code == 304 and same.content == b"" and "content-security-policy" in same.headers
    js = get("/assets/index-a1.js")
    assert "immutable" in js.headers["cache-control"] and js.headers["content-type"].startswith("text/javascript")
    (app_ / "index.html").write_text("<p>22</p>")
    os.utime(app_ / "index.html", ns=(1, 1))
    assert get("/", **{"If-None-Match": r.headers["etag"]}).text == "<p>22</p>"
    for bad in ("/..%2fsecret.txt", "/assets/..%2f..%2fsecret.txt", "/%2e%2e/secret.txt", "/a%00b", "/assets"):
        assert "TOP-SECRET" not in get(bad).text and get(bad).status_code == 200
    assert get("/api/nothing").status_code == 404 and get("/api/nothing").headers["cache-control"] == "no-store"
