"""백업과 복원(A10): 원본과 분리된 새 프로젝트, 참조 id와 근거의 연결과 판정이 원본과 같음. 손상되거나 고친 백업은 거부하고 아무것도 남기지 않는다."""
import hashlib
import io
import json
import sqlite3
import zipfile

import pytest

from prism import backup, config, db

from .test_ai import Agent, connect
from .test_api import C2, Web, full_evidence, home, project, report, run_scan, states, web  # noqa: F401
from .test_deploy import approve, check
from .test_outside import doc, put, result, rows

T1, T2 = "s1" * 8, "s2" * 8


@pytest.fixture
def P(web, monkeypatch):
    """점검, 판정, 승인, 가져온 결과, AI 의견, 그래프 배치까지 있는 프로젝트."""
    P = project(web, members=[("viewer", "viewer")])
    full_evidence(web, P, monkeypatch)
    f = web("GET", f"{P}/findings")["rows"][0]
    web("POST", f"{P}/findings/{f['id']}/status", json={"status": "false_positive", "reason": "시험용"})
    put(web, P, doc(result()))
    web("POST", f"{P}/outside/findings/{rows(web, P)[0]['id']}/review", json={"decision": "confirmed", "reason": "읽음"})
    e = web("GET", f"{P}/observations")["rows"][0]["oid"]
    assert not Agent(connect(web, P)["token"]).tool("save_opinion", text="근거 셋을 읽고 남긴 의견입니다.", evidence=[f"f{f['id']}", f"e{e}", f"x{rows(web, P)[0]['id']}"])[0]
    node = web("GET", f"{P}/graph")["nodes"][0]["id"]
    web("POST", f"{P}/graph/layout", json={"positions": {node: [10.5, -3]}})
    j = web("GET", f"{P}/judgments")[0]
    web("POST", f"{P}/judgments/{j['id']}/decisions", json={"kind": "comment", "comment": "확인함"})
    return P


def bring(web, raw, want=200, save=True, name=""):
    return web("POST", "/api/restore", want, files={"file": ("b.zip", raw)}, data={"save": "true" if save else "false", "name": name})


def edit(raw, change=None, files=None, fix=True):
    """백업의 내용을 고쳐 다시 묶는다. fix면 해시 목록도 맞게 고친다."""
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        parts = {n: z.read(n) for n in z.namelist()}
    head, data = json.loads(parts["manifest.json"]), json.loads(parts["data.json"])
    if change:
        change(head, data)
    parts |= {"data.json": json.dumps(data).encode(), **(files or {})}
    if fix:
        head["files"] = {n: {"sha256": hashlib.sha256(b).hexdigest(), "size": len(b)} for n, b in parts.items() if n != "manifest.json"}
    parts["manifest.json"] = json.dumps(head).encode()
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for n, b in parts.items():
            z.writestr(n, b)
    return out.getvalue()


def shape(web, P):
    """id를 뺀 프로젝트의 모습."""
    j, g, t = web("GET", f"{P}/judgment"), web("GET", f"{P}/graph"), web("GET", f"{P}/trust")
    fs = web("GET", f"{P}/findings")["rows"]
    return {"states": states(j), "eligible": j["eligible"], "reasons": [c["reason"] for c in j["checks"].values()], "evidence": {c: x["evidence"] for c, x in j["checks"].items()},
            "nodes": [(n["id"], n["label"]) for n in g["nodes"]], "edges": len(g["edges"]), "layout": g["layout"], "areas": [(a["key"], a["state"], a["note"]) for a in t["areas"]],
            "findings": sorted((f["rule"], f["file"], f["status"], f["status_reason"] or "") for f in fs), "outside": [(x["rule"], x["state"], x["review"]) for x in rows(web, P)],
            "opinions": [(o["text"], [(r["label"], r["changed"]) for r in o["evidence"]]) for o in web("GET", f"{P}/ai")["opinions"]],
            "observations": [(o["id"], o["kind"], o["at"]) for o in web("GET", f"{P}/observations")["rows"]], "scopes": len(web("GET", f"{P}/scopes")),
            "judgments": [(x["as_of"], x["trigger"]) for x in web("GET", f"{P}/judgments")]}


def test_a10_restore_is_a_separate_identical_project(web, P):
    raw = web("GET", f"{P}/backup").content
    seen = bring(web, raw, save=False)
    assert seen["counts"]["findings"] == 2 and not seen["saved"] and len(web("GET", "/api/projects")) == 1
    before = shape(web, P)
    r = bring(web, raw)
    assert r["same_judgment"] is True and r["name"] == "shop (복원)"
    Q = f"/api/projects/{r['id']}"
    assert shape(web, Q) == before
    q = web("GET", Q)
    assert q["restored"]["made_by"] == "owner" and web("GET", P)["restored"] is None
    Web("viewer")("GET", Q, 404)  # 멤버는 따라오지 않는다
    web("POST", f"{Q}/findings/{web('GET', f'{Q}/findings')['rows'][0]['id']}/status", json={"status": "open", "reason": ""})
    web("POST", f"{Q}/scopes", json={"commit": "3" * 40, "instances": ["z"]})
    web("POST", f"{Q}/outside/{web('GET', f'{Q}/outside')['files'][0]['id']}/withdraw", json={"reason": "x"})
    assert shape(web, P) == before
    again = bring(web, web("GET", f"{Q}/backup").content, name="두 번째")  # 복원한 것을 다시 백업해도 된다
    assert again["name"] == "두 번째" and again["same_judgment"]


def test_raw_imports_and_history_follow(web, P):
    raw = web("GET", f"{P}/backup").content
    n = len(list(config.path("imports").glob("*.raw")))
    Q = f"/api/projects/{bring(web, raw)['id']}"
    assert n and len(list(config.path("imports").glob("*.raw"))) == 2 * n
    j = web("GET", f"{Q}/judgments")[-1]
    assert web("GET", f"{Q}/judgments/{j['id']}")["recomputed_same"] is True


def test_no_accounts_keys_tokens_in_the_file(web, P, home):
    raw = web("GET", f"{P}/backup").content
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        text = b"".join(z.read(n) for n in z.namelist())
    s = db.SessionLocal()
    secrets_ = [u.pw_hash for u in s.query(db.User)] + [x.token_hash for x in s.query(db.Session)] + [x.token_hash for x in s.query(db.AiLink)]
    s.close()
    keys = [p.read_bytes() for p in (home / "keys").rglob("*") if p.is_file()] if (home / "keys").exists() else []
    assert len(secrets_) > 5
    for bad in [x.encode() for x in secrets_] + keys + [str(home).encode()]:
        assert bad not in text
    assert not {"users", "sessions", "members", "ai_links", "ai_calls"} & set(json.loads(edit_read(raw))["tables"])


def edit_read(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        return z.read("data.json")


def test_only_owner_and_archived_is_allowed(web, P):
    Web("viewer")("GET", f"{P}/backup", 403)
    Web("outsider")("GET", f"{P}/backup", 404)
    web("POST", f"{P}/archive")
    assert bring(web, web("GET", f"{P}/backup").content)["same_judgment"]


def test_restored_secret_is_not_called_fixed(web, P, monkeypatch):
    """새 프로젝트는 비밀값 지문의 키가 다르다. 같은 값이 다른 이름으로 나와도 옛 발견을 고쳤다고 하지 않는다."""
    Q = f"/api/projects/{bring(web, web('GET', f'{P}/backup').content)['id']}"
    r = run_scan(web, Q, monkeypatch, report(history=["n1" * 8, "n2" * 8], image=[]))
    got = {f["status"] for f in web("GET", f"{Q}/findings")["rows"]}
    assert "resolved" not in got, got
    cmp_ = web("GET", f"{Q}/scans/{r['id']}/results")
    assert cmp_["run"]["status"] == "ok"


BREAK = {
    "모르는 표": lambda h, d: d["tables"].update(users=[]),
    "모르는 칸": lambda h, d: d["tables"]["findings"][0].update(evil=1),
    "칸의 형식": lambda h, d: d["tables"]["findings"][0].update(status={"a": 1}),
    "없는 id를 가리킴": lambda h, d: d["tables"]["findings"][0].update(last_run_id=99999),
    "근거가 없는 의견": lambda h, d: d["tables"]["ai_opinions"][0].update(evidence={"f99999": "x"}),
    "점검 결과의 모양": lambda h, d: d["tables"]["scan_runs"][0].update(report=[1]),
    "발견의 모양": lambda h, d: d["tables"]["findings"][0].update(data=[]),
    "관측의 모양": lambda h, d: d["tables"]["observations"][0].update(body="x"),
    "시각": lambda h, d: h.update(made_at="어제"),
    "형식 버전": lambda h, d: h.update(format="prism.backup/9"),
    "판정 규칙": lambda h, d: d["project"].update(rule="my-rule/1"),
    "실행 번호": lambda h, d: d["tables"]["scan_runs"][0].update(uuid="../../etc/passwd"),
    "표가 목록이 아님": lambda h, d: d["tables"].update(findings={"a": 1}),
    "숫자가 아닌 값": lambda h, d: d["tables"]["graph_layouts"][0].update(positions={"a": [float("nan"), 1]}),
    "무한대": lambda h, d: d["tables"]["scan_runs"][0].update(progress={"n": float("inf")}),
    "짝 없는 유니코드": lambda h, d: h.update(made_by="\ud800"),
    "자료 안의 짝 없는 유니코드": lambda h, d: d["tables"]["scopes"][0].update(not_applicable={"C6": {"reason": "\ud800", "by": "owner"}}),
    "서버 이름의 모양": lambda h, d: d["tables"]["scopes"][0].update(instances={"a": 1}),
    "해당 없음의 모양": lambda h, d: d["tables"]["scopes"][0].update(not_applicable={"C6": "x"}),
    "배치의 모양": lambda h, d: d["tables"]["graph_layouts"][0].update(positions={"a": [1]}),
    "감사 기록의 모양": lambda h, d: d["tables"]["audit"][0].update(detail="x"),
    "원본 파일의 위치": lambda h, d: d["tables"]["imports"][0].update(raw_path="../outside.txt"),
    "판정 결과의 모양": lambda h, d: d["tables"]["judgments"][0].update(result={}),
    "판정 항목의 모양": lambda h, d: d["tables"]["judgments"][0]["result"]["checks"]["C3"].update(evidence="x"),
    "판정 시각": lambda h, d: d["tables"]["judgments"][0].update(as_of="zz"),
    "넣은 시각": lambda h, d: d["tables"]["ext_runs"][0].update(imported_at="zz"),
    "의견의 시각": lambda h, d: d["tables"]["ai_opinions"][0].update(at="2026-12-24"),
    "발견의 제목": lambda h, d: d["tables"]["findings"][0]["data"].update(title={"a": 1}),
    "발견의 줄": lambda h, d: d["tables"]["findings"][0]["data"].update(line="12"),
    "다른 도구 결과의 제목": lambda h, d: d["tables"]["ext_findings"][0]["data"].update(title={"a": 1}),
    "다른 도구 결과의 빠진 칸": lambda h, d: d["tables"]["ext_sightings"][0]["data"].pop("count"),
    "다른 도구의 파일에 이음": lambda h, d: d["tables"]["ext_runs"][0].update(tool="other"),
    "점검 요청의 모양": lambda h, d: d["tables"]["scan_runs"][0].update(request={"name": {"a": 1}}),
    "자료 안의 아주 긴 글": lambda h, d: d["tables"]["findings"][0]["data"].update(note="a" * 100_001),
    "사이트 확인 값": lambda h, d: d["tables"].update(site_approvals=[{"id": 1, "token": "a" * 32}]),
}


@pytest.mark.parametrize("why", BREAK)
def test_changed_backup_is_refused_and_leaves_nothing(web, P, why):
    raw, files = web("GET", f"{P}/backup").content, sorted([*config.path("imports").iterdir(), *config.path("tmp").iterdir()])
    bring(web, edit(raw, BREAK[why]), 400)
    assert len(web("GET", "/api/projects")) == 1 and sorted([*config.path("imports").iterdir(), *config.path("tmp").iterdir()]) == files


def test_preview_tries_everything_and_writes_nothing(web, P):
    """미리보기에서 된다고 한 백업은 복원된다. 미리보기도 끝까지 복원해 보되 메모리에만 한다."""
    raw = web("GET", f"{P}/backup").content
    long = edit(raw, lambda h, d: (d["tables"]["observations"][0].update(author="가" * 90), d["tables"]["findings"][0].update(key="k" * 700)))  # 표에 적은 길이보다 길어도 DB는 막지 않는다
    seen = bring(web, long, save=False)
    assert seen["same_judgment"] and "id" not in seen and len(web("GET", "/api/projects")) == 1
    bring(web, edit(raw, BREAK["판정 결과의 모양"]), 400, save=False)
    assert bring(web, long)["same_judgment"]


def test_huge_and_parallel_restores_are_refused(web, P, monkeypatch):
    raw = web("GET", f"{P}/backup").content
    assert "한도" in bring(web, edit(raw, lambda h, d: d.update(pad=[[]] * backup.MAX_NODES)), 400, save=False)["detail"]
    with backup.ONE:
        assert "복원하는 중" in bring(web, raw, 400)["detail"]
    monkeypatch.setattr(backup, "MAX_ROWS", 10)
    assert "한도" in bring(web, raw, 400)["detail"] and "너무 커서" in web("GET", f"{P}/backup", 400)["detail"]


def test_one_original_file_is_written_once(web, P):
    """같은 번호의 반입 기록을 늘려, 작은 백업으로 원본 파일을 수없이 쓰게 하지 못한다."""
    raw = web("GET", f"{P}/backup").content
    twin = edit(raw, lambda h, d: d["tables"]["imports"].append(d["tables"]["imports"][0] | {"uuid": "0" * 8 + d["tables"]["imports"][0]["uuid"][8:]}))
    before = sorted(config.path("imports").iterdir())
    assert "번호" in bring(web, twin, 400, save=False)["detail"] and "번호" in bring(web, twin, 400)["detail"]
    assert sorted(config.path("imports").iterdir()) == before


def test_other_people_can_save_while_a_backup_is_checked(web, P, monkeypatch):
    """검사하는 동안에는 실제 DB의 쓰기 잠금을 잡지 않는다."""
    raw, real, saved = web("GET", f"{P}/backup").content, backup.views.report_html, []

    def slow(s, p):
        c = sqlite3.connect(config.path("prism.db"), timeout=0.2)
        with c:
            c.execute("UPDATE projects SET name = 'saved meanwhile' WHERE id = 1")
        c.close()
        saved.append(1)
        return real(s, p)

    monkeypatch.setattr(backup.views, "report_html", slow)
    bring(web, raw)
    assert saved == [1] and "saved meanwhile" in {p["name"] for p in web("GET", "/api/projects")}


def test_export_reads_only_its_own_files(web, P, home):
    """DB에 엉뚱한 위치가 적혀 있어도 imports 폴더 밖의 파일은 백업에 들어가지 않는다."""
    (home / "outside.txt").write_text("TOP-SECRET")
    s = db.SessionLocal()
    for i, bad in zip(s.query(db.Import), ("../outside.txt", str(home / "outside.txt"))):
        i.raw_path = bad
    s.commit()
    s.close()
    with zipfile.ZipFile(io.BytesIO(web("GET", f"{P}/backup").content)) as z:
        assert b"TOP-SECRET" not in b"".join(z.read(n) for n in z.namelist()) and not {"imports/1.raw", "imports/2.raw"} & set(z.namelist())


def test_damaged_files_are_refused(web, P):
    raw = web("GET", f"{P}/backup").content
    assert "손상" in bring(web, edit(raw, lambda h, d: d["project"].update(name="x"), fix=False), 400)["detail"]
    for bad in (b"", b"PK", raw[:len(raw) // 2], edit(raw, files={"../../x": b"1"}), edit(raw, files={"imports/1.raw/../../a": b"1"}), edit(raw, files={"extra.txt": b"1"}, fix=False)):
        bring(web, bad, 400)


def test_compressed_bomb_is_refused(web, P, monkeypatch):
    raw = web("GET", f"{P}/backup").content
    monkeypatch.setattr(backup, "MAX_DATA", 1 << 20)
    monkeypatch.setattr(backup, "MAX_TOTAL", 2 << 20)
    assert "한도" in bring(web, edit(raw, files={"imports/1.raw": b"0" * (4 << 20)}), 400)["detail"]
    assert "한도" in bring(web, edit(raw, lambda h, d: d.update(pad="0" * (2 << 20))), 400)["detail"]


def test_zip_with_an_endless_list_is_not_opened(tmp_path, monkeypatch):
    """내용 없이 목록만 긴 zip은 여는 것만으로 메모리를 다 쓴다. 적힌 개수를 속여도 목록의 크기로 막는다."""
    one = b"PK\x01\x02" + b"\x14\0\x14\0" + b"\0" * 20 + (4).to_bytes(2, "little") + b"\0" * 16
    body = b"".join(one + b"%04x" % (i & 0xffff) for i in range(200_000))
    monkeypatch.setattr(zipfile, "ZipFile", lambda *a, **k: pytest.fail("목록을 읽음"))
    for told in (200_000 & 0xffff, 3):
        f = tmp_path / "x.zip"
        f.write_bytes(body + b"PK\x05\x06" + b"\0" * 4 + told.to_bytes(2, "little") * 2 + len(body).to_bytes(4, "little") + b"\0" * 6)
        with pytest.raises(backup.Problem):
            backup.read(f)


def test_restored_site_approval_is_revoked(web, P):
    """복원한 승인으로는 외부 사이트를 점검하지 못한다. 소유 확인 값도 새로 만든다."""
    a = approve(web, P, "http://127.0.0.2/")
    raw = web("GET", f"{P}/backup").content
    assert not a["revoked_at"]
    Q = f"/api/projects/{bring(web, raw)['id']}"
    b = web("GET", f"{Q}/site")["approvals"][0]
    assert b["revoked_at"] and b["proof_file"]["body"] != a["proof_file"]["body"] and a["proof_file"]["body"].encode() not in edit_read(raw)
    assert check(web, Q, b["rev"])["status"] == "refused"
