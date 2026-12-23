"""독립 검토(2026-12-23)에서 나온 결함의 회귀 시험. 앞의 시험이 놓친, 근거 없이 완료가 되는 경로를 하나씩 막는다."""
import io
import json
import shutil
import subprocess
import tarfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from prism import config, db, service as svc
from prism.judge import judge
from prism.scan import Scan

from .helpers import make_image
from .test_api import C2, IMG, Web, bring, ev, full_evidence, home, inspect, project, report, run_scan, states, upload, verify, web  # noqa: F401
from .test_judge import AS, SCOPE, T, good
from .test_judge import states as js
from .test_scan import KEY

OLD = {"index": "sha256:" + "0" * 64}
ago = lambda **k: (datetime.now(timezone.utc) - timedelta(**k)).isoformat()  # noqa: E731
raw = lambda *c: json.dumps(list(c)).encode()  # noqa: E731


def ready(web, P):
    j = web("GET", f"{P}/judgment")
    return j["eligible"], states(j)


# ---- 1. docker inspect의 관측 시각은 컨테이너가 시작한 시각이 아니라 inspect를 실행한 시각이다
def test_rollback_to_a_container_started_earlier_is_seen(web, monkeypatch):
    P = project(web)
    full_evidence(web, P, monkeypatch)
    assert ready(web, P)[0]
    bring(web, P, "blue.json", raw(inspect("bb", OLD, started=ago(hours=3))), instance="app-b")
    ok, st = ready(web, P)
    assert not ok and st[4:] == ["FAIL", "NOT_TESTED"]


def test_inspecting_the_same_container_again_keeps_the_verification(web, monkeypatch):
    P = project(web)
    started = ago(minutes=5)
    monkeypatch.setattr("tests.test_api.inspect", lambda cid, *a, **k: inspect(cid, *a, **{**k, "started": started}))
    full_evidence(web, P, monkeypatch)
    n = len(web("GET", f"{P}/observations")["rows"])
    bring(web, P, "again.json", raw(inspect("a0", started=started)), instance="app-a")
    assert len(web("GET", f"{P}/observations")["rows"]) == n + 1  # 새 관측으로 남지만
    assert ready(web, P) == (True, ["PASS"] * 6)  # 같은 컨테이너가 그대로 돌고 있으므로 재검증은 유효하다


def test_restarted_container_needs_a_new_verification(web, monkeypatch):
    P = project(web)
    full_evidence(web, P, monkeypatch)
    bring(web, P, "restart.json", raw(inspect("a0")), instance="app-a")  # 같은 컨테이너지만 시작 시각이 새것
    ok, st = ready(web, P)
    assert not ok and st[4:] == ["PASS", "NOT_TESTED"]


def test_old_inspect_uploaded_later_does_not_reverse(web, monkeypatch):
    P = project(web)
    full_evidence(web, P, monkeypatch)
    bring(web, P, "yesterday.json", raw(inspect("bb", OLD, started=ago(hours=30))), instance="app-b", observed_at=ago(hours=24))
    assert ready(web, P) == (True, ["PASS"] * 6)


def test_stopped_target_container_is_not_running_evidence(web, monkeypatch):
    P = project(web)
    started = ago(minutes=5)
    monkeypatch.setattr("tests.test_api.inspect", lambda cid, *a, **k: inspect(cid, *a, **{**k, "started": started}))
    full_evidence(web, P, monkeypatch)
    bring(web, P, "down.json", raw(inspect("a1", started=started, running=False)), instance="app-b")
    j = web("GET", f"{P}/judgment")
    assert not j["eligible"] and j["checks"]["C5"]["state"] != "PASS" and "멈" in j["checks"]["C5"]["reason"]


def test_inspect_needs_the_time_it_was_run(web):
    P = project(web)
    f = {"file": ("a.json", raw(inspect("aa")))}
    r = web("POST", f"{P}/imports/preview", 400, files=f, data={"instance": "app-a"})
    assert "실행한 시각" in r["detail"]
    r = upload(web, P, "a.json", raw(inspect("aa")), instance="app-a", observed_at=ago(hours=1))  # 시작보다 이른 관측은 있을 수 없다
    assert r["rows"][0]["status"] == "error"


# ---- 2. 대상을 알 수 없는 재검증을 버리지 않는다
@pytest.mark.parametrize("refs", [["O4"], ["O3"], ["O9"], ["O4", "없는-ID"]])
def test_unmet_verify_without_deploy_refs_is_not_ignored(refs):
    r = judge(SCOPE, good() + [{"id": "V2", "at": T(30), "kind": "verify", "grade": "tool", "refs": refs, "status": "unmet"}], AS)
    assert not r["eligible"] and r["checks"]["C6"]["state"] != "PASS"


# ---- 3. 점검한 이미지와 배포된 이미지를 서로 대조한다
def test_deployed_image_must_be_the_scanned_image():
    X = "sha256:idx3"
    obs = good()
    obs[2]["image"] = {"index": X, "manifest": ["sha256:amd"]}
    for o in obs[6:8]:
        o["image"] = {"index": X, "manifest": "sha256:arm"}
    r = judge({**SCOPE, "image": {"index": X}}, obs, AS)
    assert not r["eligible"] and r["checks"]["C5"]["state"] == "FAIL" and "점검한 이미지" in r["checks"]["C5"]["reason"]


# ---- 4. 행에 적힌 환경과 프로젝트
def test_row_of_other_environment_or_project_is_refused(web):
    P = project(web)
    row = {"at": svc.now(), "kind": "deploy", "instance": "app-a", "image": IMG}
    p = upload(web, P, "x.json", ev(P, web, "s", [{**row, "id": "1", "environment": "staging"}, {**row, "id": "2", "project": "other"},
                                                  {**row, "id": "3", "environment": "production", "project": "shop"}]))
    assert [r["status"] for r in p["rows"]] == ["error", "error", "new"]
    text = "id,at,kind,instance,image,environment\n9," + svc.now() + ",deploy,app-a,config:sha256:" + "c" * 64 + ",staging\n"
    assert upload(web, P, "x.csv", text.encode(), source="s")["rows"][0]["status"] == "error"


# ---- 5. 일부만 본 점검에서 찾은 값도 노출이다
@pytest.mark.parametrize("status", ["partial", "aborted", "timeout"])
def test_value_found_by_incomplete_scan_still_needs_rotation(status):
    first = {"id": "O0", "at": T(0), "kind": "history_scan", "grade": "measured", "commit": "c1", "status": status, "secrets": ["s9"], "critical": []}
    r = judge(SCOPE, [first, *good()], AS)
    assert not r["eligible"] and r["checks"]["C2"]["state"] == "PARTIAL" and "2/3" in r["checks"]["C2"]["reason"]


# ---- 6. 보지 못한 파일이 있으면 말한다
def test_skipped_files_are_named_in_the_reason():
    obs = good()
    obs[0]["coverage"] = {"files": 3, "skipped": 2}
    obs[2]["coverage"] = {"files": 9, "skipped": 7}
    r = judge(SCOPE, obs, AS)
    assert "보지 못한 파일 7개" in r["checks"]["C4"]["reason"] and "보지 못한 파일 2개" in r["checks"]["C1"]["reason"]


def layer_tar(files):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        for name, data in files:
            i = tarfile.TarInfo(name)
            i.size = len(data)
            t.addfile(i, io.BytesIO(data))
    return b.getvalue()


def fake_key():
    import random
    return "AKIA" + "".join(random.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", k=16))


def test_large_layer_file_is_scanned(tmp_path):
    line = f'AWS_ACCESS_KEY_ID = "{fake_key()}"\n'.encode()
    ids = make_image(tmp_path / "big.tar", [{"srv/dump.sql": b"-- x\n" * (1200 << 10) + line}])  # 6MB
    r = Scan(KEY).run_all(None, tmp_path / "big.tar")
    assert r["input"]["image"]["ids"]["config"] == ids["config"]
    assert r["areas"]["image"]["coverage"]["skipped"] == 0 and len(r["secrets"]["image"]) == 1


# ---- 7. 비밀값이 측정된 점검은 제외로 지울 수 없다
def test_scan_with_found_values_cannot_be_withdrawn(web, monkeypatch):
    P = project(web)
    run_scan(web, P, monkeypatch, report(commit="1" * 40, history=["k" * 16], critical=["k" * 16]))
    rows = {o["kind"]: o for o in web("GET", f"{P}/observations")["rows"]}
    r = web("POST", f"{P}/observations/{rows['history_scan']['oid']}/withdraw", 400, json={"reason": "x"})
    assert "오탐" in r["detail"]
    web("POST", f"{P}/observations/{rows['source_scan']['oid']}/withdraw", json={"reason": "찾은 값이 없는 점검"})
    web("POST", f"{P}/scopes", json={"commit": C2, "image": IMG, "instances": ["app-a"]})
    assert "제외한 기록" in web("GET", f"{P}/report").text


# ---- 8·9. 나중 자료가 지난 판정을 바꾸지 않는다
def test_same_id_from_later_source_does_not_change_the_past(web, monkeypatch):
    P = project(web)
    full_evidence(web, P, monkeypatch, servers=("app-a",))
    verify(web, P, ["d1"], rid="v-early")  # 아직 없는 기록을 먼저 참조한다
    dep = {"at": svc.now(), "kind": "deploy", "instance": "app-a", "image": IMG}
    bring(web, P, "a.json", ev(P, web, "host-a", [{**dep, "id": "d1"}]))
    verify(web, P, ["d1"], rid="v-late")
    before = web("GET", f"{P}/judgment")
    t = web("GET", f"{P}/judgments")[0]
    bring(web, P, "z.json", ev(P, web, "host-z", [{**dep, "id": "d1", "at": svc.now(), "instance": "other"}]))
    for x in web("GET", f"{P}/judgments"):
        assert web("GET", f"{P}/judgments/{x['id']}")["recomputed_same"], x["trigger"]
    past = web("GET", f"{P}/judgment", params={"as_of": t["as_of"]})
    assert states(past) == states(before) and past["eligible"] == before["eligible"]
    assert past["checks"]["C5"]["evidence"] == before["checks"]["C5"]["evidence"]  # 이름도 바뀌지 않는다


def test_record_waiting_for_the_lock_gets_the_time_after_it(web, monkeypatch):
    P = project(web)
    full_evidence(web, P, monkeypatch)
    s = db.SessionLocal()
    p, u = s.query(db.Project).one(), s.query(db.User).filter_by(username="owner").one()
    svc.audit(s, p, u, "test.lock")
    s.flush()  # 다른 연결이 쓰기 잠금을 쥔 상태
    t = threading.Thread(target=lambda: web("POST", f"{P}/observations", json={"kind": "rotation", "secret": "s1" * 8}))
    t.start()
    time.sleep(1)
    svc.snapshot(s, p, "잠금을 쥔 쪽의 판정")
    s.commit()
    s.close()
    t.join(30)
    for x in web("GET", f"{P}/judgments"):
        assert web("GET", f"{P}/judgments/{x['id']}")["recomputed_same"], x["trigger"]


# ---- 10·11. 원문은 어떤 모양으로 들어와도 남지 않는다
def everything(home):
    return b"".join(f.read_bytes() for f in Path(home).rglob("*") if f.is_file())


@pytest.mark.parametrize("fmt", ["json", "csv"])
def test_escaped_raw_value_is_not_kept(web, home, fmt):  # noqa: F811
    P = project(web)
    value = 'Fak3"pw\\한글-9'
    if fmt == "json":
        body = ev(P, web, "s", [{"id": "r", "at": svc.now(), "kind": "rotation", "secret": value, "by": "kim"}])
        form = {}
    else:
        body = f'id,at,kind,secret,by\nr,{svc.now()},rotation,"{value.replace(chr(34), chr(34) * 2)}",kim\n'.encode()
        form = {"source": "s"}
    p, _ = bring(web, P, f"r.{fmt}", body, **form)
    assert p["rows"][0]["status"] == "error"
    kept = everything(home)
    for part in (b"Fak3", "한글-9".encode(), b"\\ud55c"):
        assert part not in kept


def test_raw_value_outside_known_places_is_not_kept(web, home):  # noqa: F811
    P = project(web)
    row = {"id": "1", "at": svc.now(), "kind": "deploy", "instance": "app-a", "image": IMG}
    doc = {"schema": "prism.evidence/1", "project": "shop", "source": "s", "records": [row, "Fake-Plain-111"], "memo": "Fake-Plain-222"}
    p, _ = bring(web, P, "top.json", json.dumps(doc).encode())
    assert [r["status"] for r in p["rows"]] == ["new", "error"]
    text = f"id,at,kind,instance,image,\n2,{svc.now()},deploy,app-a,config:{IMG['config']},Fake-Plain-333\n3,{svc.now()},deploy,app-a,config:{IMG['config']},,Fake-Plain-444\n"
    p, _ = bring(web, P, "extra.csv", text.encode(), source="s")
    assert [r["status"] for r in p["rows"]] == ["error", "error"]
    kept = everything(home)
    assert not [n for n in (b"111", b"222", b"333", b"444") if b"Fake-Plain-" + n in kept]
    upload(web, P, "twice.json", b'{"schema":"prism.evidence/1","project":"shop","source":"s","records":[{"secret":"Fake-Plain-555","secret":"a1a1a1a1"}]}', 400)


def test_unknown_fields_are_refused_and_not_kept(web, home, monkeypatch):  # noqa: F811
    P = project(web)
    run_scan(web, P, monkeypatch, report(history=["a1" * 8]))
    base = {"at": svc.now(), "kind": "rotation", "secret": "a1a1a1a1", "by": "kim"}
    p, _ = bring(web, P, "r.json", ev(P, web, "s", [{**base, "id": "1", "old_value": "Fake-Plain-777"}, {**base, "id": "2", "secrets": ["Fake-Plain-888"]},
                                                    {**base, "id": "3"}]))
    assert [r["status"] for r in p["rows"]] == ["error", "error", "new"] and "old_value" in p["rows"][0]["message"]
    kept = everything(home)
    assert b"Fake-Plain-777" not in kept and b"Fake-Plain-888" not in kept


# ---- 12. 다른 이미지를 점검한 것은 재점검이 아니다
def test_scanning_another_image_does_not_verify_findings(web, monkeypatch):
    P = project(web)
    shop, redis = report(image=["k" * 16]), report(image=[], ids={"config": "sha256:" + "7" * 64})
    shop["input"]["image"]["tags"], redis["input"]["image"]["tags"] = ["shop:1"], ["redis:8"]
    run_scan(web, P, monkeypatch, shop)
    run_scan(web, P, monkeypatch, redis)
    image = lambda: next(f for f in web("GET", f"{P}/findings")["rows"] if f["area"] == "image")  # noqa: E731
    assert image()["status"] != "verified"
    P = project(web, "again")
    fixed = report(image=[], ids={"config": "sha256:" + "8" * 64})
    fixed["input"]["image"]["tags"] = ["shop:2"]
    run_scan(web, P, monkeypatch, shop)
    run_scan(web, P, monkeypatch, fixed)
    assert image()["status"] == "verified"  # 같은 이름의 새 태그는 다시 만든 이미지다


# ---- 13. 범위의 환경이 프로젝트 환경과 달라도 판정할 수 있다
def test_scope_in_another_environment_can_be_judged(web, monkeypatch):
    P = project(web)
    run = run_scan(web, P, monkeypatch, report(history=["s1" * 8], image=[]))
    web("POST", f"{P}/scopes", json={"image_from_run": run["id"], "instances": ["app-a"], "environment": "staging"})
    web("POST", f"{P}/observations", json={"kind": "rotation", "secret": "s1" * 8})
    web("POST", f"{P}/observations", json={"kind": "exposure", "secrets": ["s1" * 8]})
    p, _ = bring(web, P, "i.json", raw(inspect("a0")), instance="app-a")
    assert p["environment"] == "staging"
    doc = {"schema": "prism.evidence/1", "project": "shop", "environment": "staging", "source": "recheck",
           "records": [{"id": "v", "at": svc.now(), "kind": "verify", "refs": [p["rows"][0]["id"]], "status": "ok"}]}
    bring(web, P, "v.json", json.dumps(doc).encode())
    assert ready(web, P) == (True, ["PASS"] * 6)


# ---- 14. 태그는 비교에 쓰지 않는다
def test_tag_is_not_an_image_identity(web):
    P = project(web)
    web("POST", f"{P}/scopes", 400, json={"commit": C2, "image": "shop:latest", "instances": ["app-a"]})
    p = upload(web, P, "d.json", ev(P, web, "s", [{"id": "1", "at": svc.now(), "kind": "deploy", "instance": "app-a", "image": "shop:latest"}]))
    assert p["rows"][0]["status"] == "error"


# ---- 15. 빈칸과 없는 칸, 이유 없는 적용 제외
def test_blank_field_equals_missing_field(web):
    P = project(web)
    at = svc.now()
    d = "config:sha256:" + "c" * 64
    bring(web, P, "a.json", ev(P, web, "s", [{"id": "1", "at": at, "kind": "deploy", "instance": "app-a", "image": d, "detail": ""}]))
    p = upload(web, P, "a.csv", f"id,at,kind,instance,image,detail\n1,{at},deploy,app-a,{d},\n".encode(), source="s")
    assert p["rows"][0]["status"] == "dup"


def test_lesson_not_applicable_needs_a_reason():
    from prism.judge import judge_lesson
    rec = {"id": "N", "at": T(1), "check": "C1", "subject": "x", "result": "NOT_APPLICABLE", "version": "c2", "refs": ""}
    scope = {"rev": "S1", "commit": "c2", "image": "img2", "instances": []}
    assert judge_lesson(scope, [rec], AS)["checks"]["C1"]["state"] == "NOT_TESTED"
    assert judge_lesson(scope, [{**rec, "detail": "소스가 없는 서비스"}], AS)["checks"]["C1"]["state"] == "NOT_APPLICABLE"


# ---- 점검 대상이 스스로 결과를 숨길 수 없다
def git(repo, *a):
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], check=True, capture_output=True)


def new_repo(path, files):
    path.mkdir()
    git(path, "init", "-q", "-b", "main")
    for name, text in files.items():
        (path / name).parent.mkdir(parents=True, exist_ok=True)
        (path / name).write_text(text)
    git(path, "add", "-A")
    git(path, "commit", "-qm", "c1")
    return path


@pytest.mark.parametrize("attr", ["app.py export-ignore\nconf export-ignore", "*.py working-tree-encoding=UTF-16", "* -diff", "* binary", "*.py filter=x ident export-subst"])
def test_gitattributes_cannot_hide_secrets(tmp_path, attr):
    key, key2 = (f'AWS_ACCESS_KEY_ID = "{fake_key()}"\n' for _ in range(2))
    repo = new_repo(tmp_path / "r", {"app.py": key, "conf/a.py": key2})
    (repo / ".gitattributes").write_text(attr + "\n")
    git(repo, "add", ".gitattributes")
    git(repo, "commit", "-qm", "c2")
    r = Scan(KEY).run_all(("folder", str(repo)), None)
    assert len(r["secrets"].get("source", [])) == 2, r["areas"]["source"]
    assert len(r["secrets"].get("history", [])) == 2, r["areas"]["history"]


def test_remote_branches_and_stash_are_part_of_history(tmp_path):
    repo = new_repo(tmp_path / "r", {"a.py": "x = 1\n"})
    git(repo, "checkout", "-qb", "feature")
    (repo / "b.py").write_text(f'AWS_ACCESS_KEY_ID = "{fake_key()}"\n')
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "c2")
    git(repo, "update-ref", "refs/remotes/origin/feature", "feature")
    git(repo, "checkout", "-q", "main")
    git(repo, "branch", "-qD", "feature")
    (repo / "a.py").write_text(f'AWS_ACCESS_KEY_ID = "{fake_key()}"\n')
    git(repo, "stash", "-q")
    subprocess.run(["git", "-C", str(repo), "bundle", "create", "-q", str(tmp_path / "r.bundle"), "--all"], check=True, capture_output=True)
    for src in (("folder", str(repo)), ("bundle", str(tmp_path / "r.bundle"))):
        r = Scan(KEY).run_all(src, None)
        assert len(r["secrets"]["history"]) == 2 and r["secrets"]["source"] == [], src[0]


def test_bundle_with_only_head_is_complete(tmp_path):
    repo = new_repo(tmp_path / "r", {"a.py": f'AWS_ACCESS_KEY_ID = "{fake_key()}"\n'})
    subprocess.run(["git", "-C", str(repo), "bundle", "create", "-q", str(tmp_path / "h.bundle"), "HEAD"], check=True, capture_output=True)
    r = Scan(KEY).run_all(("bundle", str(tmp_path / "h.bundle")), None)
    assert r["areas"]["history"]["status"] == "ok" and len(r["secrets"]["history"]) == 1


def test_value_added_while_merging_is_found(tmp_path):
    repo = new_repo(tmp_path / "r", {"a.py": "x = 1\n"})
    git(repo, "checkout", "-qb", "feature")
    (repo / "b.py").write_text("y = 1\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "c2")
    git(repo, "checkout", "-q", "main")
    (repo / "c.py").write_text("z = 1\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "c3")
    git(repo, "merge", "-q", "--no-ff", "--no-commit", "feature")
    (repo / "d.py").write_text(f'AWS_ACCESS_KEY_ID = "{fake_key()}"\n')  # 어느 브랜치에도 없던 값
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "merge")
    git(repo, "rm", "-q", "d.py")
    git(repo, "commit", "-qm", "c4")
    r = Scan(KEY).run_all(("folder", str(repo)), None)
    assert len(r["secrets"]["history"]) == 1 and r["secrets"]["source"] == []


def test_docker_save_with_several_images_is_refused(tmp_path):
    make_image(tmp_path / "a.tar", [{"srv/a.txt": b"a"}])
    make_image(tmp_path / "b.tar", [{"srv/b.py": f'AWS_ACCESS_KEY_ID = "{fake_key()}"\n'.encode()}])
    files, mans = {}, []
    for n in ("a.tar", "b.tar"):
        with tarfile.open(tmp_path / n) as t:
            for m in t.getmembers():
                data = t.extractfile(m).read()
                if m.name == "manifest.json":
                    mans += json.loads(data)
                else:
                    files[m.name] = data
    (tmp_path / "two.tar").write_bytes(layer_tar([*files.items(), ("manifest.json", json.dumps(mans).encode())]))
    r = Scan(KEY).run_all(None, tmp_path / "two.tar")
    assert r["areas"]["image"]["status"] == "failed" and "2개" in r["areas"]["image"]["reason"]


def test_index_of_another_image_is_not_attached(tmp_path):
    ids = make_image(tmp_path / "a.tar", [{"srv/a.txt": b"a"}], oci=True)
    make_image(tmp_path / "b.tar", [{"srv/b.txt": b"b"}], oci=True)
    files = {}
    for n in ("b.tar", "a.tar"):
        with tarfile.open(tmp_path / n) as t:
            got = {m.name: t.extractfile(m).read() for m in t.getmembers()}
        first = files.get("index.json")
        files |= got
        if first:  # index.json에는 다른 이미지가 먼저 적혀 있다
            files["index.json"] = json.dumps({"manifests": json.loads(first)["manifests"] + json.loads(got["index.json"])["manifests"]}).encode()
    (tmp_path / "mix.tar").write_bytes(layer_tar(files.items()))
    got = Scan(KEY).run_all(None, tmp_path / "mix.tar")["input"]["image"]["ids"]
    assert got["config"] == ids["config"] and got["index"] == ids["index"] and got["manifest"] == ids["manifest"]


# ---- 찾은 것이 없으면 무엇을 보았는지와 탐지 한계를 함께 보인다(교차 검토 8)
def test_clean_result_says_what_was_covered(web, monkeypatch):
    P = project(web)
    rep = report(image=[])
    rep["areas"]["source"]["coverage"] = {"files": 12, "skipped": 0, "what": "커밋 222222222222"}
    rep["areas"]["history"]["coverage"] = {"commits": 7, "what": "모든 브랜치의 커밋"}
    rep["areas"]["image"]["coverage"] = {"layers": 3, "files": 40, "skipped": 0, "what": "모든 층"}
    run = run_scan(web, P, monkeypatch, rep)
    web("POST", f"{P}/scopes", json={"image_from_run": run["id"], "instances": ["app-a"]})
    c = web("GET", f"{P}/judgment")["checks"]
    assert c["C1"]["covered"] == "커밋 222222222222, 파일 12개" and c["C4"]["covered"] == "모든 층, 파일 40개, 층 3개"
    assert c["C2"]["covered"] == c["C3"]["covered"] == "모든 브랜치의 커밋, 커밋 7개"
    text = web("GET", f"{P}/report").text
    assert "점검 범위: 커밋 222222222222, 파일 12개" in text and "탐지 한계" in text


@pytest.mark.parametrize("way", ["alternates", "commondir", "링크"])
def test_scanned_repo_cannot_read_another_repo(tmp_path, way):
    """.git의 설정이나 링크로 허용 폴더 밖 저장소의 커밋을 끌어오지 못한다."""
    other = new_repo(tmp_path / "other", {"s.py": f'AWS_ACCESS_KEY_ID = "{fake_key()}"\n'})
    head = subprocess.run(["git", "-C", str(other), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout
    repo = new_repo(tmp_path / "r", {"a.py": "x = 1\n"})
    if way == "alternates":
        (repo / ".git/objects/info/alternates").write_text(f"{other}/.git/objects\n")
        (repo / ".git/refs/heads/stolen").write_text(head)
    elif way == "commondir":
        (repo / ".git/commondir").write_text(f"{other}/.git\n")
    else:
        shutil.rmtree(repo / ".git/objects")
        (repo / ".git/objects").symlink_to(other / ".git/objects")
        (repo / ".git/refs/heads/main").write_text(head)
    r = Scan(KEY).run_all(("folder", str(repo)), None)
    assert not r["secrets"].get("history") and r["areas"]["history"]["status"] == "not_checked" and way in r["areas"]["history"]["reason"]
