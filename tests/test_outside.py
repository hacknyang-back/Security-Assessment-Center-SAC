"""다른 도구의 결과(SARIF): A20과 묶기, 전후 비교, 사람의 확인. 견본은 Cloudflare security-audit 스킬의 gate.cjs가 쓰는 모양을 따라 만들었다."""
import hashlib
import json
from urllib.parse import quote

import pytest

from prism import outside, sarif

from .test_api import C2, Web, home, project, report, run_scan, web  # noqa: F401

TOOL = "security-audit-unit-review"


def result(rule="access-control", title="Order lookup skips the owner check", file="src/orders/[id].py", line=12, sev="high", **k):
    """gate.cjs renderSarif의 결과 하나."""
    fp = hashlib.sha256(f"{file}\n{rule}\n{title.lower()}".encode()).hexdigest()[:32]
    return {"ruleId": rule, "level": {"critical": "error", "high": "error", "medium": "warning", "low": "note"}[sev],
            "message": {"text": f"{title}. Any signed-in user can read another order. Missing control: owner check. Fix: compare the owner."},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(file)}, "region": {"startLine": line}}}],
            "partialFingerprints": {"primaryLocationLineHash": fp},
            "properties": {"severity": sev, "confidence": "high", "change": "new", "blocking": True, "security-severity": {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}[sev]}, **k}


def doc(*results, tool=TOOL, **run):
    rules = [{"id": r, "name": r, "shortDescription": {"text": r}} for r in dict.fromkeys(x["ruleId"] for x in results if isinstance(x, dict) and isinstance(x.get("ruleId"), str))]
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool, "rules": rules}}, "results": list(results), **run}]}


def put(web, P, d, want=200, save=True, **form):
    raw = d if isinstance(d, bytes) else json.dumps(d).encode()
    return web("POST", f"{P}/outside", want, files={"file": ("audit.sarif", raw)}, data={"save": "true" if save else "false", **form})


def rows(web, P, q=""):
    return web("GET", f"{P}/outside/findings{q}")["rows"]


def test_cloudflare_shape_preview_then_save(web):
    P = project(web)
    d = doc(result(), result(line=40), result("injection", "Raw SQL", "src/db.py", 7, "critical"))
    seen = put(web, P, d, save=False)
    assert not seen["saved"] and rows(web, P) == []
    t = seen["tools"][0]
    assert (t["results"], t["found"], t["ai"], t["first"]) == (3, 2, True, True) and t["counts"]["new"] == 2
    put(web, P, d)
    a, b = rows(web, P)
    assert (a["rule"], a["severity"], a["file"], a["lines"], a["state"], a["review"]) == ("injection", "CRITICAL", "src/db.py", [7], "new", None)
    assert b["file"] == "src/orders/[id].py" and b["lines"] == [12, 40] and b["title"] == "Order lookup skips the owner check." and b["ai"]
    assert TOOL == a["tool"] and web("GET", f"{P}/outside")["tools"][0]["wait"] == 2


def test_a20_same_file_twice_does_not_grow(web):
    P = project(web)
    put(web, P, doc(result()))
    assert "같은 파일" in put(web, P, doc(result()), 400)["detail"]
    put(web, P, doc(result(line=90)))  # 줄만 바뀐 같은 문제
    assert [(x["state"], x["lines"]) for x in rows(web, P)] == [("remains", [90])]


@pytest.mark.parametrize("raw", [b"", b"{", b"[]", b'{"version":"2.1.0"}', b'{"version":"2.0.0","runs":[]}', b'{"version":"2.1.0","runs":[]}', b'{"version":"2.1.0","runs":[1]}',
                                 b'{"version":"2.1.0","runs":[{"tool":{}}]}', b'{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":{}}]}',
                                 b'{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"x"}},"results":[1]}]}', b"[" * 200_000, b"\xff\xfe\x00", b"PK\x03\x04"])
def test_a20_broken_files_are_refused(web, raw):
    P = project(web)
    assert put(web, P, raw, 400)["detail"]
    assert web("GET", f"{P}/outside")["files"] == []


def test_a20_limits(web, monkeypatch):
    P = project(web)
    many = doc(*({"ruleId": "r", "message": {"text": str(i)}} for i in range(sarif.MAX_RESULTS + 1)))
    assert "10,001" in put(web, P, many, 400)["detail"]
    assert "20" in put(web, P, {**doc(), "runs": doc()["runs"] * 21}, 400)["detail"]
    monkeypatch.setattr(outside, "LIMIT", 100)
    assert "이하" in put(web, P, doc(result()), 400)["detail"]


def test_a20_memory_bomb_stays_outside_the_server(web):
    """작은 글자로 큰 메모리를 쓰게 하는 파일. 서버 밖의 프로세스가 한도에서 멈춘다."""
    P = project(web)
    assert "복잡" in put(web, P, b'{"version":"2.1.0","runs":[' + b"[]," * 16_000_000 + b"[]]}", 400)["detail"]
    web("GET", f"{P}/outside")


def test_a20_odd_types_do_not_break(web):
    """칸의 형식이 틀린 결과. 버리거나 빈 값으로 두고, 화면과 보고서가 멈추지 않는다."""
    P = project(web)
    odd = [[], {}, None, 1, "x", True, 1e999, "\ud800", "\u202egnp.exe"]
    results = [{"ruleId": o, "level": o, "kind": "fail", "message": o, "locations": o, "partialFingerprints": o, "properties": o, "rule": o, "ruleIndex": o, "suppressions": o} for o in odd]
    results += [{"message": {"text": o, "id": o, "arguments": o}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": o}, "region": {"startLine": o}}}], "properties": {"security-severity": o, "severity": o}} for o in odd]
    put(web, P, doc(*results), made_by_ai="true")
    text = json.dumps(rows(web, P), ensure_ascii=False)
    assert "\u202e" not in text
    for x in rows(web, P):
        web("POST", f"{P}/outside/findings/{x['id']}/review", json={"decision": "confirmed", "reason": "확인"})
    web("GET", f"{P}/trust"), web("GET", f"{P}/report")


def test_a20_html_message_is_plain_text(web):
    P = project(web)
    put(web, P, doc(result(title="<img src=x onerror=alert(1)>")))
    x = rows(web, P)[0]
    web("POST", f"{P}/outside/findings/{x['id']}/review", json={"decision": "confirmed", "reason": "<script>1</script>"})
    assert "<img src=x" in x["message"]  # 자료는 글자 그대로 두고 화면이 글자로만 그린다(test_browser.py)
    assert "<img src=x" not in web("GET", f"{P}/report").text


def test_secrets_and_snippets_are_not_kept(web, home):
    P = project(web)
    key = "AKIA" + "Z2" * 8
    r = result(title=f"Hardcoded key {key}", file="/home/kim/shop/a.py")
    r["locations"][0]["physicalLocation"]["region"]["snippet"] = {"text": f"SNIP = '{key}'"}
    put(web, P, doc(r, invocations=[{"executionSuccessful": True, "commandLine": "scan --token hunter2hunter2", "environmentVariables": {"PW": "hunter2hunter2"}}]))
    x = rows(web, P)[0]
    assert "[가림]" in x["message"] and x["file"] == "[내부 경로]"
    everything = b"".join(p.read_bytes() for p in home.rglob("*") if p.is_file())
    for bad in (key, "SNIP", "hunter2", "/home/kim"):
        assert bad.encode() not in everything, bad


def test_masked_message_without_fingerprint_is_not_merged(web):
    """값이 가려져 같은 글로 보이는 두 문제를 하나로 묶지 않는다."""
    P = project(web)
    two = [{"ruleId": "key", "message": {"text": f"found AKIA{c * 16}"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": n}}}]} for c, n in (("A", 1), ("B", 2))]
    put(web, P, doc(*two, tool="other"))
    assert [(x["lines"], x["unsure"]) for x in rows(web, P)] == [([1], True), ([2], True)]


def test_compare_new_remains_gone_back(web):
    P = project(web)
    a, b, c = result(), result("injection", "Raw SQL", "db.py"), result("xss", "Raw HTML", "page.py")
    put(web, P, doc(a, b))
    counts = put(web, P, doc(b, c))["tools"][0]["counts"]
    assert counts == {"new": 1, "remains": 1, "back": 0, "gone": 1, "unknown": 0}
    assert {x["rule"]: x["state"] for x in rows(web, P)} == {"access-control": "gone", "injection": "remains", "xss": "new"}
    assert put(web, P, doc(a), save=False)["tools"][0]["counts"] == {"new": 0, "remains": 0, "back": 1, "gone": 2, "unknown": 0}
    put(web, P, doc(a, invocations=[{"executionSuccessful": False}]))  # 끝까지 실행되지 않은 결과에서는 없어졌다고 하지 않는다
    assert {x["rule"]: x["state"] for x in rows(web, P)} == {"access-control": "back", "injection": "unknown", "xss": "unknown"}
    last = web("GET", f"{P}/outside")["files"][0]
    web("POST", f"{P}/outside/{last['id']}/withdraw", json={"reason": "다른 프로젝트의 파일"})
    assert {x["rule"]: x["state"] for x in rows(web, P)} == {"access-control": "gone", "injection": "remains", "xss": "new"}


def test_suppressed_absent_and_pass_are_counted_not_shown(web):
    P = project(web)
    put(web, P, doc(result(), result("a", suppressions=[{"kind": "inSource"}]), result("b", suppressions=[{"kind": "external", "status": "rejected"}]), result("c", baselineState="absent"),
                    result("d", kind="pass")))
    assert {x["rule"] for x in rows(web, P)} == {"access-control", "b"}
    assert web("GET", f"{P}/outside")["files"][0]["skipped"] == {"suppressed": 1, "absent": 1, "not_a_problem": 1}


def test_only_confirmed_results_reach_the_todo_list(web, monkeypatch):
    """사람이 확인하기 전에는 판정, 발견의 상태, 먼저 할 일이 바뀌지 않는다."""
    P = project(web)
    rid = run_scan(web, P, monkeypatch, report(history=["s1"]))["id"]
    web("POST", f"{P}/scopes", json={"commit": C2, "instances": ["app-a"]})
    look = lambda: [web("GET", f"{P}/judgment"), web("GET", f"{P}/findings"), {k: v for k, v in web("GET", f"{P}/scans/{rid}/results").items() if k != "provisional"}]  # noqa: E731
    before = look()
    put(web, P, doc(result(sev="critical")))
    after = look()
    assert before[0]["checks"] == after[0]["checks"] and before[1:] == after[1:]
    area = lambda: next(a for a in web("GET", f"{P}/trust")["areas"] if a["key"] == "outside")  # noqa: E731
    assert area()["state"] == "partial"
    x = rows(web, P)[0]
    web("POST", f"{P}/outside/findings/{x['id']}/review", 400, json={"decision": "confirmed", "reason": " "})
    web("POST", f"{P}/outside/findings/{x['id']}/review", json={"decision": "confirmed", "reason": "코드를 읽음"})
    now = web("GET", f"{P}/scans/{rid}/results")["tasks"]
    assert len(now) == len(before[2]["tasks"]) + 1 and now[0] == before[2]["tasks"][0] and TOOL in now[-1]["title"]
    assert area()["state"] == "action" and web("GET", f"{P}/judgment")["checks"] == before[0]["checks"]
    web("POST", f"{P}/outside/findings/{x['id']}/review", json={"decision": "resolved", "reason": "고침"})
    assert web("GET", f"{P}/scans/{rid}/results")["tasks"] == before[2]["tasks"]
    put(web, P, doc(result(sev="critical", line=99)))
    y = rows(web, P)[0]
    assert (y["review"], y["review_by"]) == ("confirmed", "Prism")


def trust(web, P):
    return next(a for a in web("GET", f"{P}/trust")["areas"] if a["key"] == "outside")


def test_fixed_or_failed_is_not_called_ready(web):
    """고쳤다고 적은 것은 다음 결과에서 없어진 것을 본 뒤에야 끝난다. 도구가 실패한 결과의 0건도 문제없음이 아니다."""
    P = project(web)
    put(web, P, doc(invocations=[{"executionSuccessful": False}]))
    assert trust(web, P)["state"] == "partial"
    put(web, P, doc(result()))
    web("POST", f"{P}/outside/findings/{rows(web, P)[0]['id']}/review", json={"decision": "resolved", "reason": "고침"})
    assert trust(web, P)["state"] == "progress"
    put(web, P, doc())
    assert trust(web, P)["state"] == "partial" and "독립된 근거가 없음" in trust(web, P)["note"]  # 말과 침묵뿐이다. 시험으로 확인되면 ready가 되는 것은 test_proof가 본다


def test_incomplete_run_does_not_reset_the_comparison(web):
    """끝까지 실행되지 않은 결과에 없던 것을 '없어졌다가 다시 나옴'이라고 하지 않고, 이미 없어진 것을 '확인 못 함'으로 되돌리지 않는다."""
    P, half = project(web), {"invocations": [{"executionSuccessful": False}]}
    a, b = result(), result("xss", "Raw HTML", "page.py")
    put(web, P, doc(a, b))
    put(web, P, doc(a, tool=TOOL, version=2) | {"n": 1})
    counts = put(web, P, doc(**half))["tools"][0]["counts"]
    assert counts == {"new": 0, "remains": 0, "back": 0, "gone": 0, "unknown": 1}
    assert {x["rule"]: x["state"] for x in rows(web, P)} == {"access-control": "unknown", "xss": "gone"}
    assert put(web, P, doc(a, x=1))["tools"][0]["counts"]["remains"] == 1
    assert {x["rule"]: x["state"] for x in rows(web, P)} == {"access-control": "remains", "xss": "gone"}


def bare(line, file="a.py", rule="python.lang.security.audit.dangerous-subprocess-use-audit", **k):
    return {"ruleId": rule, "message": {"text": "Detected subprocess function."}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": file}, "region": {"startLine": line}}}], **k}


def test_dismissed_group_that_grows_is_asked_again(web):
    """지문이 없으면 같은 규칙과 파일을 묶는다. 문제 아님으로 적은 뒤 하나 더 생기면 숨기지 않고 다시 묻는다."""
    P, fp = project(web), {"fingerprints": {"matchBasedId/v1": "requires login"}}  # 로그인하지 않은 Semgrep
    put(web, P, doc(bare(3, **fp), bare(3, "b.py", **fp), tool="Semgrep OSS"))
    assert [x["file"] for x in rows(web, P)] == ["a.py", "b.py"]
    x = rows(web, P)[0]
    say = lambda: web("POST", f"{P}/outside/findings/{x['id']}/review", json={"decision": "dismissed", "reason": "입력이 고정값"})  # noqa: E731
    say()
    put(web, P, doc(bare(9, **fp), bare(3, "b.py", **fp), tool="Semgrep OSS"))
    now = lambda: next(y for y in rows(web, P) if y["id"] == x["id"])  # noqa: E731
    assert now()["review"] == "dismissed"
    put(web, P, doc(bare(9, **fp), bare(40, **fp), tool="Semgrep OSS"))
    assert now()["review"] is None and "1곳에서 2곳" in now()["review_reason"]
    web("POST", f"{P}/outside/{web('GET', f'{P}/outside')['files'][0]['id']}/withdraw", json={"reason": "잘못 넣음"})
    assert (now()["review"], now()["review_reason"], now()["lines"]) == ("dismissed", "입력이 고정값", [9])


def test_withdrawing_a_wrong_file_restores_what_it_changed(web):
    P = project(web)
    put(web, P, doc(result(line=10, sev="low")))
    x = rows(web, P)[0]
    web("POST", f"{P}/outside/findings/{x['id']}/review", json={"decision": "resolved", "reason": "고침"})
    put(web, P, doc(result(line=77, sev="critical")))
    y = rows(web, P)[0]
    assert (y["lines"], y["severity"], y["review"], y["review_by"]) == ([77], "CRITICAL", "confirmed", "Prism")
    web("POST", f"{P}/outside/{web('GET', f'{P}/outside')['files'][0]['id']}/withdraw", json={"reason": "다른 저장소의 파일"})
    z = rows(web, P)[0]
    assert (z["lines"], z["severity"], z["review"], z["review_by"], z["review_reason"]) == ([10], "LOW", "resolved", "owner", "고침")


def test_withdrawing_one_file_does_not_hide_what_a_later_file_shows(web):
    """제외한 파일이 다시 연 문제가 그 뒤의 다른 파일에도 있으면 다시 연 채로 둔다."""
    P, twice = project(web), lambda *n: doc(*(bare(x, "a.py", "r") for x in n), tool="t")
    drop = lambda i: web("POST", f"{P}/outside/{web('GET', f'{P}/outside')['files'][i]['id']}/withdraw", json={"reason": "잘못 넣음"})  # noqa: E731  0이 가장 늦은 파일
    see = lambda: (lambda x: (x["review"], x["review_by"]))(rows(web, P)[0])  # noqa: E731
    say = lambda d: web("POST", f"{P}/outside/findings/{rows(web, P)[0]['id']}/review", json={"decision": d, "reason": "봄"})  # noqa: E731
    put(web, P, twice(1)), say("resolved"), put(web, P, twice(2)), put(web, P, twice(3))
    drop(1)
    assert see() == ("confirmed", "Prism")
    drop(0)
    assert see() == ("resolved", "owner")
    say("dismissed"), put(web, P, twice(1, 2, 3)), put(web, P, twice(4, 5)), put(web, P, twice(6))
    drop(2)
    assert see() == (None, "Prism") and "1곳에서 2곳" in rows(web, P)[0]["review_reason"]
    drop(1)
    assert see() == ("dismissed", "owner")
    # 사람이 다시 본 뒤에 또 열린 문제는, 그 전 파일을 제외해도 옛 확인으로 돌아가지 않는다
    put(web, P, twice(1, 2)), say("dismissed"), put(web, P, twice(1, 2, 3))
    drop(1)
    assert see() == (None, "Prism")


def test_secrets_in_file_places_are_masked(web, home):
    """비밀번호에 /가 들어 있으면 폴더로 나누기 전에 가려야 한다."""
    P, places = project(web), ("https://bob:Hunter2/Winter9@git.example.com/a.py", "/srv/app/ghp_" + "Ab1" * 12 + "/b.py", "src/password=Hunter2/Winter9")
    put(web, P, doc(*(bare(1, p, f"r{n}") for n, p in enumerate(places)), tool="t"))
    seen = json.dumps(rows(web, P))
    assert "Hunter2" not in seen and "Winter9" not in seen and "ghp_" not in seen


def test_rules_kept_in_extensions(web):
    """CodeQL은 규칙을 tool.extensions에 두고 결과에서 번호로 가리킨다. 언어마다 만든 파일은 서로 비교하지 않는다."""
    P = project(web)
    ext = [{"name": "codeql/py", "rules": [{"id": "py/a", "shortDescription": {"text": "Wrong"}}, {"id": "py/sql", "shortDescription": {"text": "SQL query built from user input"}, "properties": {"security-severity": "8.8"}}]}]
    r = bare(4, rule="py/sql") | {"ruleIndex": 0, "rule": {"id": "py/sql", "index": 1, "toolComponent": {"index": 0}}}
    d = doc(r, tool="CodeQL", automationDetails={"id": "/language:python/2026-12-24"})
    d["runs"][0]["tool"] = {"driver": {"name": "CodeQL", "rules": [{"id": "x", "shortDescription": {"text": "Driver rule"}}]}, "extensions": ext}
    put(web, P, d)
    x = rows(web, P)[0]
    assert (x["title"], x["severity"], x["tool"]) == ("SQL query built from user input", "HIGH", "CodeQL (language:python)")
    put(web, P, doc(bare(1, "a.js", "js/xss"), tool="CodeQL", automationDetails={"id": "/language:javascript/1"}))
    assert {y["rule"]: y["state"] for y in rows(web, P)} == {"py/sql": "new", "js/xss": "new"}


def test_long_names_stay_apart(web):
    """길기만 한 규칙과 파일의 이름은 비밀값이 아니다. 가려서 하나로 묶지 않는다."""
    P = project(web)
    put(web, P, doc(bare(1, "src/CustomerOrderPaymentServiceImplTest.java"), bare(1, "src/CustomerOrderRefundServiceImplementation.java", "python.lang.security.audit.insecure-transport-ftplib-again"), tool="t"))
    got = rows(web, P)
    assert {x["file"] for x in got} == {"src/CustomerOrderPaymentServiceImplTest.java", "src/CustomerOrderRefundServiceImplementation.java"} and all("[가림]" not in x["rule"] for x in got)


@pytest.mark.parametrize("pad", [150, 180, 190, 1960, 1990, 3985])
def test_a_secret_is_masked_before_the_text_is_cut(web, home, pad):
    """자른 자리에 걸친 비밀값은 앞부분만 남아 비밀값의 모양을 잃는다. 자르기 전에 가린다."""
    P, key, tok = project(web), "AKIA" + "QWERTYUPASDFGHJK", "ghp_" + "Ab1" * 12
    for n, v in enumerate((key, tok)):
        text = "x " * (pad // 2) + v
        put(web, P, doc({"ruleId": f"r{n}", "message": {"text": text}}, {"ruleId": f"arg{n}", "message": {"id": "m", "arguments": [text]}}, tool=f"t{n}"))
    seen = json.dumps(rows(web, P))
    assert key[:12] not in seen and tok[:12] not in seen


def test_last_page_is_never_empty(web):
    P = project(web)
    put(web, P, doc(*(bare(1, f"f{n}.py") for n in range(51)), tool="t"))
    q = f"{P}/outside/findings?page=2&review=wait"
    last = web("GET", q)
    assert last["page"] == 2 and len(last["rows"]) == 1
    web("POST", f"{P}/outside/findings/{last['rows'][0]['id']}/review", json={"decision": "dismissed", "reason": "아님"})
    again = web("GET", q)
    assert again["page"] == 1 and len(again["rows"]) == 50


def test_near_lines_are_linked_not_merged(web):
    P = project(web)
    put(web, P, doc(result(line=10)))
    put(web, P, doc(result(line=12), tool="other"))
    put(web, P, doc(result(line=30), tool="third"))
    got = {x["tool"]: [m["tool"] for m in x["maybe"]] for x in rows(web, P)}
    assert got == {TOOL: ["other"], "other": [TOOL], "third": []}


def test_other_project_and_viewer(web):
    A, B = project(web, "a", members=[("viewer", "viewer")]), project(web, "b")
    put(web, A, doc(result()))
    x, f = rows(web, A)[0], web("GET", f"{A}/outside")["files"][0]
    web("POST", f"{B}/outside/findings/{x['id']}/review", 400, json={"decision": "confirmed", "reason": "x"})
    web("POST", f"{B}/outside/{f['id']}/withdraw", 400, json={"reason": "x"})
    assert Web("viewer")("GET", f"{A}/outside/findings")["total"] == 1
    put(Web("viewer"), A, doc(result("z")), 403)


def test_lesson_project_refuses(web):
    put(web, project(web, kind="lesson"), doc(result()), 400)
