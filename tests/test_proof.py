"""고쳤다는 말과 확인된 것의 구분, 회귀 시험의 전후 결과(근거 종류 regression)."""
import json
import random

import pytest

from tests.test_api import C2, bring, home, project, report, run_scan, upload, web  # noqa: F401
from tests.test_outside import TOOL, doc, put, result, rows, trust

OLD, NEW = "a" * 40, "b" * 40
T = "tests/test_orders.py::test_only_the_owner_reads_an_order"


# ---------------- 고쳤다는 말과 확인된 것
def side(outcome, commit, message="", **k):
    return {"commit": commit, "digest": "1" * 64, "outcome": outcome, **({"message": message} if message else {}), **k}


def record(before, after, **k):
    return {"id": "t1", "at": "2026-12-27T10:00:00+09:00", "kind": "regression", "tool": TOOL, "rule": "access-control", "file": "src/orders/[id].py", "test": T, "before": before, "after": after, **k}


GOOD = record(side("failed", OLD, "AssertionError: assert 200 == 403"), side("passed", NEW))


def evidence(*records):
    return json.dumps({"schema": "prism.evidence/1", "project": "shop", "source": "ci", "records": records}).encode()


def claimed(web, commit=NEW):
    """사람이 고쳤다고 적었고, 같은 도구의 다음 결과에는 없다."""
    P = project(web)
    put(web, P, doc(result()), commit=OLD)
    web("POST", f"{P}/outside/findings/{rows(web, P)[0]['id']}/review", json={"decision": "resolved", "reason": "고침"})
    put(web, P, doc(), commit=commit)
    assert rows(web, P)[0]["state"] == "gone"
    return P


def test_word_and_silence_are_not_a_confirmation(web):
    P = claimed(web)
    t = trust(web, P)
    assert t["state"] == "partial" and "1건" in t["note"] and "근거가 없음" in t["note"]
    assert rows(web, P)[0]["proof"]["key"] == "none" and "시험 근거 없음" in web("GET", f"{P}/report").text


def test_prism_says_its_own_scan_cannot_close_an_outside_problem(web, monkeypatch):
    P = project(web)
    put(web, P, doc(result()), commit=OLD)
    web("POST", f"{P}/outside/findings/{rows(web, P)[0]['id']}/review", json={"decision": "confirmed", "reason": "읽음"})
    before = trust(web, P)
    run_scan(web, P, monkeypatch, report())
    assert trust(web, P) == before and before["state"] == "action" and "Prism의 점검으로는 확인할 수 없음" in before["note"]


def test_a_real_fix_with_its_test_is_ready_and_says_what_that_means(web):
    P = claimed(web)
    bring(web, P, "ci.json", evidence(GOOD))
    x, t = rows(web, P)[0], trust(web, P)
    assert x["proof"]["key"] == "proven" and x["proof"]["test"] == T and (x["proof"]["before"], x["proof"]["after"]) == (OLD, NEW)
    assert t["state"] == "ready" and "시험으로 확인됨 1건" in t["note"] and "안전" in t["note"]
    assert "시험으로 확인됨" in web("GET", f"{P}/report").text
    put(web, P, doc(result("other", "다른 문제", "src/b.py")), commit="c" * 40)  # 그 뒤의 다른 버전을 보았다. 시험은 그 버전에서 돌지 않았다
    y = next(y for y in rows(web, P) if y["rule"] == "other")
    web("POST", f"{P}/outside/findings/{y['id']}/review", json={"decision": "dismissed", "reason": "예제"})
    p = next(x for x in rows(web, P) if x["rule"] == "access-control")["proof"]
    assert (p["key"], p["current"]) == ("proven", False) and "다른 버전" in p["label"] and trust(web, P)["state"] == "partial"


CASES = {
    "기대 조건에서 실패": (side("failed", OLD, "assert ('--host 127.0.0.1' in '--host 0.0.0.0')"), side("passed", NEW), "proven"),
    "실패해야 하는데 안 함": (side("failed", OLD, "Failed: DID NOT RAISE <class 'ValueError'>"), side("passed", NEW), "proven"),
    "함수 없음": (side("failed", OLD, "AttributeError: module 'shop' has no attribute 'owner'"), side("passed", NEW), "absent"),
    "없는 인자": (side("failed", OLD, "TypeError: read() got an unexpected keyword argument 'user'"), side("passed", NEW), "absent"),
    "인자 수": (side("failed", OLD, "TypeError: read() takes from 2 to 3 positional arguments but 4 were given"), side("passed", NEW), "absent"),
    "불러오지 못함": (side("failed", OLD, "ImportError: cannot import name 'x' from 'shop'"), side("passed", NEW), "absent"),
    "없는 함수(Node)": (side("failed", OLD, "TypeError: m.owner is not a function m.owner is not a function"), side("passed", NEW), "absent"),
    "기대가 다름(Node)": (side("failed", OLD, "AssertionError [ERR_ASSERTION]: Expected values to be strictly equal: 420 !== 384"), side("passed", NEW), "proven"),
    "준비 실패": (side("error", OLD, 'failed on setup with "AssertionError: assert 1 == 2"'), side("passed", NEW), "not_run"),
    "없는 주소": (side("failed", OLD, "assert 404 == 200"), side("passed", NEW), "unsure"),
    "화면을 기다리다 끝남": (side("failed", OLD, "AssertionError: Locator expected to be visible\nError: element(s) not found"), side("passed", NEW), "unsure"),
    "다른 오류": (side("failed", OLD, "UnicodeEncodeError: 'utf-8' codec can't encode"), side("passed", NEW), "unsure"),
    "까닭 없음": (side("failed", OLD), side("passed", NEW), "unsure"),
    "시간 초과": (side("timeout", OLD), side("passed", NEW), "not_run"),
    "시간 초과라고 적은 실패": (side("failed", OLD, "Failed: Timeout >10.0s"), side("passed", NEW), "not_run"),
    "건너뜀": (side("skipped", OLD), side("passed", NEW), "not_run"),
    "고친 뒤 건너뜀": (side("failed", OLD, "assert 1 == 2"), side("skipped", NEW), "not_run"),
    "둘 다 통과": (side("passed", OLD), side("passed", NEW), "same"),
    "둘 다 실패": (side("failed", OLD, "assert 1 == 2"), side("failed", NEW, "assert 1 == 2"), "open"),
    "고친 뒤에만 실패": (side("passed", OLD), side("failed", NEW, "assert 1 == 2"), "open"),
    "같은 버전": (side("failed", OLD, "assert 1 == 2"), side("passed", OLD), "mismatch"),
    "다른 시험": (side("failed", OLD, "assert 1 == 2"), side("passed", NEW, digest="2" * 64), "mismatch"),
    "다른 환경": (side("failed", OLD, "assert 1 == 2", env="py3.10"), side("passed", NEW, env="py3.12"), "unsure"),
}


@pytest.mark.parametrize("name", CASES)
def test_only_a_failed_expectation_that_later_passes_is_proof(web, name):
    before, after, want = CASES[name]
    P = claimed(web)
    bring(web, P, "ci.json", evidence(record(before, after)))
    p = rows(web, P)[0]["proof"]
    assert p["key"] == want and p["label"] and (want == "proven" or p["why"])
    assert (trust(web, P)["state"] == "ready") is (want == "proven")


def test_the_same_test_body_in_a_changed_file_is_said_so(web):
    P = claimed(web)
    bring(web, P, "ci.json", evidence(record(side("failed", OLD, "assert 1 == 2", file_digest="3" * 64), side("passed", NEW, file_digest="4" * 64))))
    p = rows(web, P)[0]["proof"]
    assert p["key"] == "proven" and any("파일의 다른 부분" in n for n in p["notes"]) and any("실행 환경" in n for n in p["notes"])


def test_a_statement_or_a_contradiction_proves_nothing(web):
    P = claimed(web)
    bring(web, P, "ci.json", evidence(GOOD), grade="statement")
    assert rows(web, P)[0]["proof"]["key"] == "unsure"
    P = claimed(web)
    bring(web, P, "a.json", evidence(GOOD))
    bring(web, P, "b.json", evidence(record(GOOD["before"], side("failed", NEW, "assert 1 == 2"))))
    assert rows(web, P)[0]["proof"]["key"] == "unsure" and "서로 다름" in rows(web, P)[0]["proof"]["why"]


def test_a_test_result_never_touches_the_credential_judgment(web, monkeypatch):
    P = project(web)
    put(web, P, doc(result()), commit=OLD)
    run_scan(web, P, monkeypatch, report(history=["s1"]))
    web("POST", f"{P}/scopes", json={"commit": C2, "instances": ["app-a"]})
    look = lambda: {k: v for k, v in web("GET", f"{P}/judgment").items() if k not in ("as_of", "unique")}  # noqa: E731  unique는 모든 기록의 수
    before = look()
    bring(web, P, "a.json", evidence(GOOD))
    bring(web, P, "b.json", evidence(record(GOOD["before"], side("skipped", NEW))))
    assert look() == before


@pytest.mark.parametrize("change", [{"tool": "없는 도구"}, {"file": "src/none.py"}, {"test": ""}, {"before": "x"}, {"after": {"commit": "abc", "digest": "1" * 64, "outcome": "passed"}},
                                    {"after": side("proven", NEW)}, {"after": side("passed", NEW, password="hunter2-zz")}, {"after": {"outcome": "passed"}}])
def test_a_row_that_does_not_fit_is_refused(web, home, change):
    P = project(web)
    put(web, P, doc(result()), commit=OLD)
    seen = upload(web, P, "ci.json", evidence({**GOOD, **change}))
    assert seen["counts"]["error"] == 1 and seen["rows"][0]["message"]
    assert b"hunter2-zz" not in b"".join(p.read_bytes() for p in home.rglob("*") if p.is_file())


def test_a_secret_in_a_failure_message_is_not_kept(web, home):
    P, word = claimed(web), "ghp_" + "".join(random.choices("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789", k=36))
    bring(web, P, "ci.json", evidence(record(side("failed", OLD, f"assert '{word}' == ''"), side("passed", NEW))))
    assert rows(web, P)[0]["proof"]["key"] == "proven"
    assert word.encode() not in b"".join(p.read_bytes() for p in home.rglob("*") if p.is_file())


def test_a_backup_keeps_the_proof(web):
    P = claimed(web)
    bring(web, P, "ci.json", evidence(GOOD))
    raw = web("GET", f"{P}/backup").content
    new = web("POST", "/api/restore", files={"file": ("b.zip", raw)}, data={"name": "되돌림", "save": "true"})
    assert rows(web, f"/api/projects/{new['id']}")[0]["proof"]["key"] == "proven"


def test_two_real_pytest_runs_become_one_record(web, tmp_path, capsys):
    """진짜 pytest를 두 번 돌려 바꾼 파일이 그대로 들어가고, 시험 글이 달라지면 근거가 되지 않는다."""
    import subprocess
    import sys

    from scripts import regression_evidence as R
    name, xml = "tests/test_orders.py", lambda d: str(tmp_path / f"{d}.xml")
    body = "from shop import read\n\n\ndef test_owner():\n    assert read('kim', 'lee') == 403\n"
    for d, code in (("old", 200), ("new", 403)):
        (tmp_path / d / "tests").mkdir(parents=True)
        (tmp_path / d / "shop.py").write_text(f"def read(owner, user):\n    return 200 if owner == user else {code}\n")
        (tmp_path / d / name).write_text(body)
        subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", name, f"--junitxml={xml(d)}"], cwd=tmp_path / d, env={"PYTHONPATH": ".", "PYTHONDONTWRITEBYTECODE": "1"}, capture_output=True)
    args = ["--project", "shop", "--tool", TOOL, "--rule", "access-control", "--test", name + "::test_owner", "--env", "Python", "--before", xml("old"), OLD, str(tmp_path / "old" / name), "--after", xml("new"), NEW]
    R.main([*args, str(tmp_path / "new" / name)])
    P = claimed(web)
    bring(web, P, "e.json", capsys.readouterr().out.encode())
    p = rows(web, P)[0]["proof"]
    assert (p["key"], p["notes"]) == ("proven", []) and "assert 200 == 403" in p["said"]
    (tmp_path / "new" / name).write_text(body.replace("== 403", "> 0"))
    R.main([*args, str(tmp_path / "new" / name)])
    P = claimed(web)
    bring(web, P, "e.json", capsys.readouterr().out.encode())
    assert rows(web, P)[0]["proof"]["key"] == "mismatch"


def test_a_rotation_record_is_not_called_a_checked_revocation(web, monkeypatch):
    """교체했다는 기록은 사람의 말이다. 옛 값이 정말 폐기됐는지 확인한 것처럼 보이면 안 된다."""
    P = project(web)
    run_scan(web, P, monkeypatch, report(history=["s1" * 8]))
    web("POST", f"{P}/scopes", json={"commit": C2, "instances": ["app-a"]})
    said = "정말 폐기됐는지는 확인하지 않았습니다"
    assert said not in web("GET", f"{P}/report").text
    web("POST", f"{P}/observations", json={"kind": "rotation", "secret": "s1" * 8})
    assert web("GET", f"{P}/judgment")["checks"]["C2"]["basis"] == "rotated" and said in web("GET", f"{P}/report").text


def test_a_fix_that_fails_its_test_is_a_task_but_not_called_confirmed(web, monkeypatch):
    """고쳤다고 적었지만 시험이 실패한 것도 할 일이다. 사람이 실제 문제로 확인한 것과 섞어 세지 않는다(화면의 링크가 여는 목록과 수가 맞아야 한다)."""
    P = claimed(web)
    bring(web, P, "ci.json", evidence(record(side("failed", OLD, "assert 200 == 403"), side("failed", NEW, "assert 200 == 403"))))
    put(web, P, doc(result("other", "다른 문제", "src/b.py")), commit=NEW)
    y = next(y for y in rows(web, P) if y["rule"] == "other")
    web("POST", f"{P}/outside/findings/{y['id']}/review", json={"decision": "confirmed", "reason": "읽음"})
    run = run_scan(web, P, monkeypatch, report())
    got = web("GET", f"{P}/scans/{run['id']}/results")
    by = {("other" in t["title"]): t for t in got["tasks"] if "access-control" in t["title"] or "other" in t["title"]}
    assert len(by) == 2 and by[True]["confirmed"] and not by[False]["confirmed"]
    assert "고친 버전에서" in by[False]["reason"] and "사람이" not in by[False]["reason"] + by[False]["title"]
    assert got["confirmed"] == {"all": 1, "below": 0}


def convert(tmp_path, capsys, test, texts, run=None, code=(200, 403)):
    """진짜 pytest를 고치기 전과 뒤에 돌려 그 시험의 기록 하나를 만든다. texts: {시험 파일: 글}이나 (앞, 뒤), run: 돌릴 파일(없으면 모두)."""
    import subprocess
    import sys

    from scripts import regression_evidence as R
    args = ["--project", "shop", "--tool", TOOL, "--rule", "access-control", "--test", test]
    both = texts if isinstance(texts, tuple) else (texts, texts)
    for d, c, commit, flag, texts in zip(("old", "new"), code, (OLD, NEW), ("--before", "--after"), both):
        for name, text in texts.items():
            (tmp_path / d / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / d / name).write_text(text)
        (tmp_path / d / "shop.py").write_text(f"def read():\n    return {c}\n")
        subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *(run or texts), f"--junitxml={tmp_path / d}.xml"], cwd=tmp_path / d, env={"PYTHONPATH": ".", "PYTHONDONTWRITEBYTECODE": "1"}, capture_output=True)
        args += [flag, f"{tmp_path / d}.xml", commit, str(tmp_path / d / test.split("::")[0])]
    R.main(args)
    return json.loads(capsys.readouterr().out)["records"][0]


TWO = "from shop import read\n\n\nclass TestA:\n    def test_x(self):\n        assert read() > 0\n\n\nclass TestB:\n    def test_x(self):\n        assert read() == 403\n"


def test_the_result_of_another_class_is_not_borrowed(tmp_path, capsys):
    """이름이 같은 다른 클래스의 실패를 가져오면 아무것도 증명하지 않는 시험이 증명이 된다."""
    from prism import proof
    a = convert(tmp_path, capsys, "tests/test_o.py::TestA::test_x", {"tests/test_o.py": TWO})
    assert a["before"]["outcome"] == "passed" and proof.sort(a)[0] == "same"
    b = convert(tmp_path, capsys, "tests/test_o.py::TestB::test_x", {"tests/test_o.py": TWO})
    assert proof.sort(b)[0] == "proven" and a["before"]["digest"] != b["before"]["digest"]


def test_the_result_of_another_folder_or_an_unclear_name_is_refused(tmp_path, capsys):
    body = "from shop import read\n\n\ndef test_x():\n    assert read() == 403\n"
    with pytest.raises(SystemExit, match="결과가 없음"):  # a의 시험은 돌리지 않았고, 이름이 같은 b의 것만 돌렸다
        convert(tmp_path, capsys, "a/test_o.py::test_x", {"a/test_o.py": body, "b/test_o.py": body}, run=["b/test_o.py"])
    with pytest.raises(SystemExit, match="하나가 아님"):  # 같은 이름을 두 번 적은 파일
        convert(tmp_path, capsys, "c/test_o.py::test_x", {"c/test_o.py": body + body[23:]})


@pytest.mark.parametrize("how", ["list", "file"])
def test_a_failing_value_that_was_not_run_again_is_refused(tmp_path, capsys, how):
    """여러 값으로 도는 시험에서 실패하던 값이 고친 뒤에 빠졌으면, 고치지 않았어도 통과로 보인다. 제품은 앞뒤가 같다."""
    head = "import json\nimport pathlib\n\nimport pytest\n\nfrom shop import read\n\n"
    text = lambda v: head + (f"WANT = {v}\n" if how == "list" else "WANT = json.loads(pathlib.Path('c.json').read_text())\n") + "\n\n@pytest.mark.parametrize('want', WANT)\ndef test_x(want):\n    assert read() == want\n"  # noqa: E731
    for d, v in (("old", "[200, 403]"), ("new", "[200]")):
        (tmp_path / d).mkdir()
        (tmp_path / d / "c.json").write_text(v)
    with pytest.raises(SystemExit, match="다시 돌지 않은"):
        convert(tmp_path, capsys, "tests/test_o.py::test_x", ({"tests/test_o.py": text("[200, 403]")}, {"tests/test_o.py": text("[200]")}), code=(200, 200))


def test_all_values_run_again_is_still_proof(tmp_path, capsys):
    from prism import proof
    body = "import pytest\n\nfrom shop import read\n\n\n@pytest.mark.parametrize('low', [0, 403])\ndef test_x(low):\n    assert read() >= low\n"
    assert proof.sort(convert(tmp_path, capsys, "tests/test_o.py::test_x", {"tests/test_o.py": body}))[0] == "proven"


def test_a_result_that_does_not_name_its_file_is_refused(tmp_path):
    """node:test의 JUnit은 통과한 시험이 어느 파일의 것인지 적지 않는다. 다른 파일의 결과인지 알 수 없으면 바꾸지 않는다."""
    from scripts import regression_evidence as R
    (tmp_path / "a.test.js").write_text("test('owner', () => {})\n")
    for d, mark in (("old", '<failure message="Expected 200 to equal 403">at b.test.js:3</failure>'), ("new", "")):
        (tmp_path / f"{d}.xml").write_text(f'<testsuites><testcase name="owner" classname="test">{mark}</testcase></testsuites>')
    with pytest.raises(SystemExit, match="pytest"):
        R.main(["--project", "shop", "--tool", TOOL, "--rule", "access-control", "--test", "a.test.js::owner", "--before", str(tmp_path / "old.xml"), OLD, str(tmp_path / "a.test.js"),
                "--after", str(tmp_path / "new.xml"), NEW, str(tmp_path / "a.test.js")])
