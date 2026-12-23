"""취약점 지식센터 시험: 자료가 서로 맞는지, 로그인해야 열리는지, 점검에서 나온 CVE가 맞는 카드로 이어지는지, 판정을 바꾸지 않는지.
화면에서 쓰는 흐름은 tests/test_browser.py에 있다."""
import gzip
import json
import shutil
import subprocess
import sys

import pytest

from prism import findings as F, learn

from .helpers import ROOT
from .test_api import Web, home, project, report, run_scan, web  # noqa: F401

DATA = ROOT / "prism/knowledge"
VALIDATE = [sys.executable, "-I", str(DATA / "tools/validate.py"), str(DATA)]


def vuln(cve, package="log4j-core", severity="CRITICAL", fixed="2.17.1"):
    return {"tool": "trivy", "rule": cve, "area": "deps", "category": "vuln", "severity": severity, "target": "artifact", "grade": "measured", "file": "pom.xml", "line": None,
            "package": package, "installed": "2.14.1", "fixed": fixed, "title": cve, "key": f"trivy|{cve}|deps|{package}|pom.xml"}


# ---------------- 자료
def test_data_passes_its_own_check():
    """빠진 항목, 근거 없는 점수, 그대로 실행되는 공격 문자열, http(s)가 아닌 주소가 있으면 실패한다."""
    r = subprocess.run(VALIDATE, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "오류 0개" in r.stdout, r.stdout + r.stderr


def test_lists_and_details_agree():
    book = json.loads(learn.listing()[0])
    core, kev = book["core"]["cards"], book["kev"]
    assert len(core) == book["core"]["count"] == 100 and len({c["id"] for c in core}) == 100
    assert len(kev["cards"]) == kev["count"] and kev["count"] + len(kev["merged"]) == kev["total"]  # KEV 전체가 빠짐없이 어느 한쪽에 있다
    assert not {c["cve"] for c in kev["cards"]} & set(kev["merged"])
    assert set(kev["merged"].values()) <= {c["id"] for c in core}
    for c in core:
        full = learn.card(c["id"])
        assert (full["name"], full["severity"]["score"], full["date"]["value"]) == (c["name"], c["score"], c["date"])
        assert set(full["related"]) <= {x["id"] for x in core} and set(c["cwe"]) <= set(book["cwe"]["cwe"])
    for c in kev["cards"]:
        more = learn.kev(c["cve"])
        assert more["en"] and more["action"]["en"] and set(c["cwe"]) <= set(book["cwe"]["cwe"]) and (c["group"] is None or c["group"] in book["cwe"]["groups"])
        assert all(u.startswith(("https://", "http://")) for u in more["links"])
    # 점수가 없는 것은 0점이 아니라 비어 있다. 화면은 "점수 없음"으로 보여 준다
    none = [c["id"] for c in core if c["score"] is None]
    assert none and all(c["score"] != 0 for c in core) and all(learn.card(i)["facts"] == [] or not learn.card(i)["facts"][0]["cvss"] for i in none)
    # 이용 조건이 화면에 넣으라고 한 문구
    assert any("NVD API" in c for c in book["core"]["credits"]) and any("MITRE" in c for c in book["core"]["credits"])
    assert sum(book["y2026"]["kev"]["by_year"].values()) == kev["total"]


def test_ai_marks_have_a_source():
    for c in json.loads(learn.listing()[0])["core"]["cards"]:
        ai = learn.card(c["id"])["ai"]
        assert (c["ai_found"], c["ai_attack"]) == (ai["found"]["confirmed"], ai["attack"]["confirmed"])
        assert all(a["src"] for a in ai.values() if a["confirmed"]), c["id"]


def test_update_refuses_a_truncated_list(tmp_path):
    """덜 받은 목록으로 카드를 지우지 않는다."""
    copy = tmp_path / "knowledge"
    shutil.copytree(DATA, copy)
    before = {f: f.read_bytes() for f in copy.rglob("*.json")}
    few = [{"cveID": f"CVE-2026-{n:04}", "vendorProject": "a", "product": "b", "vulnerabilityName": "c", "dateAdded": "2026-01-01", "shortDescription": "d", "requiredAction": "e",
            "dueDate": "2026-01-02", "knownRansomwareCampaignUse": "Unknown", "notes": ""} for n in range(5)]
    (tmp_path / "few.json").write_text(json.dumps({"catalogVersion": "2026.12.31", "vulnerabilities": few}))
    r = subprocess.run([sys.executable, str(copy / "tools/update.py"), "--kev", str(tmp_path / "few.json")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 1 and "바뀐 파일은 없습니다" in r.stderr and {f: f.read_bytes() for f in copy.rglob("*.json")} == before


# ---------------- 주소
def test_login_is_required(home):  # noqa: F811
    w = Web()
    for url in ("/api/knowledge", "/api/knowledge/cards/log4shell", "/api/knowledge/kev/CVE-2020-1938"):
        w("GET", url, 401)


def test_listing_is_compressed_and_not_sent_twice(web):  # noqa: F811
    r = web.c.get("/api/knowledge")
    assert r.status_code == 200 and r.headers["content-encoding"] == "gzip" and r.headers["cache-control"] == "private, no-cache" and r.json()["core"]["count"] == 100
    assert int(r.headers["content-length"]) < 300_000  # 처음 한 번에 받는 양
    again = web.c.get("/api/knowledge", headers={"If-None-Match": r.headers["etag"]})
    assert again.status_code == 304 and not again.content
    plain = web.c.get("/api/knowledge", headers={"Accept-Encoding": "identity"})
    assert "content-encoding" not in plain.headers and plain.content == gzip.decompress(learn.listing()[1])
    assert web.c.get("/api/projects").headers["cache-control"] == "no-store"  # 다른 API는 그대로 남기지 않는다


def test_cards_and_unknown_names(web):  # noqa: F811
    c = web("GET", "/api/knowledge/cards/log4shell")
    assert c["attack"]["steps"] and c["code"]["vulnerable"] and c["sources"]
    assert web("GET", "/api/knowledge/kev/CVE-2020-1938")["action"]["ko"]
    for url in ("cards/none", "cards/..%2Findex", "cards/%2e%2e%2f%2e%2e%2fapi", "kev/CVE-1999-0001", "kev/..%2F..%2Fapi.py"):
        web("GET", f"/api/knowledge/{url}", 404)


# ---------------- 점검에서 나온 CVE를 카드에 잇기
@pytest.mark.parametrize("cve,want", [
    ("CVE-2021-44228", {"kind": "core", "card": "log4shell", "exploited": True, "ransomware": True}),
    ("CVE-2020-1938", {"kind": "kev", "card": None, "exploited": True}),
    ("CVE-2021-45046", {"kind": "kev", "card": None, "exploited": True}),  # 해설에서 함께 다뤘지만 제 기록이 있으면 그것이 먼저
])
def test_a_finding_goes_to_the_right_card(cve, want):
    got = learn.for_finding(vuln(cve))
    assert got["cve"] == cve and got["name"] and {k: got[k] for k in want} == want


def test_related_and_no_card():
    book = json.loads(learn.listing()[0])
    kev = {c["cve"] for c in book["kev"]["cards"]} | set(book["kev"]["merged"])
    own = {v for c in book["core"]["cards"] for v in c["cve"]}
    cid, other = next((c["id"], r["id"]) for c in book["core"]["cards"] for r in learn.card(c["id"])["related_cve"] if r["id"] not in kev | own)
    assert learn.for_finding(vuln(other)) == {"cve": other, "kind": "related", "card": cid, "name": learn.card(cid)["nickname"], "exploited": False, "ransomware": False}
    assert learn.for_finding(vuln("CVE-1999-0001")) is None and learn.for_finding(vuln("GHSA-aaaa-bbbb-cccc")) is None
    assert learn.for_finding({"category": "secret", "rule": "CVE-2021-44228"}) is None  # 취약점이 아닌 발견의 규칙 이름은 잇지 않는다


def test_scan_links_cards_without_changing_the_order(web, monkeypatch):  # noqa: F811
    found = [vuln("CVE-2021-44228"), vuln("CVE-1999-0001", "old", "MEDIUM"), vuln("CVE-2020-1938", "tomcat"), vuln("CVE-1999-0002", "quiet", fixed=None)]
    P = project(web, members=[("viewer", "viewer")])
    run = run_scan(web, P, monkeypatch, report(findings=found))
    res = web("GET", f"{P}/scans/{run['id']}/results")
    plain = F.tasks(found)
    assert [{k: v for k, v in t.items() if k != "learn"} for t in res["tasks"]] == json.loads(json.dumps(plain))  # 카드를 이어도 먼저 할 일의 순서와 내용은 같다
    assert {t["title"].split()[0]: [c["cve"] for c in t["learn"]] for t in res["tasks"]}["log4j-core"] == ["CVE-2021-44228"]
    rows = web("GET", f"{P}/findings")["rows"]
    assert {r["rule"]: (r["learn"] or {}).get("card") for r in rows} == {"CVE-2021-44228": "log4shell", "CVE-1999-0001": None, "CVE-2020-1938": None, "CVE-1999-0002": None}
    only = web("GET", f"{P}/findings?exploited=true")
    assert only["total"] == 2 and {r["rule"] for r in only["rows"]} == {"CVE-2021-44228", "CVE-2020-1938"}

    mine = web("GET", f"{P}/knowledge")["rows"]
    assert [(r["cve"], r["open"], r["total"], r["packages"]) for r in mine] == [("CVE-2021-44228", 1, 1, ["log4j-core"]), ("CVE-2020-1938", 1, 1, ["tomcat"])]
    fid = next(r["id"] for r in rows if r["rule"] == "CVE-2021-44228")
    web("POST", f"{P}/findings/{fid}/status", json={"status": "accepted", "reason": "다음 배포에서 올림", "until": "2099-01-01"})
    assert [(r["cve"], r["open"]) for r in web("GET", f"{P}/knowledge")["rows"]] == [("CVE-2020-1938", 1), ("CVE-2021-44228", 0)]
    assert Web("viewer")("GET", f"{P}/knowledge")["rows"]
    Web("outsider")("GET", f"{P}/knowledge", 404)
