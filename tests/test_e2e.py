"""진짜 점검기로 3.1과 3.3을 API에서 끝까지 확인한다(A10 재시작, A11·A15 원문 없음, A16 재점검, Phase 1 통과 조건)."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from prism import api, config, db, tools

from .helpers import clean_image, make_shop
from .test_api import Web, bring, inspect, states, upload, verify, wait
from .test_api import home as home  # noqa: F401
from .test_scan import raw_secrets

REAL = Path(os.environ.get("PRISM_HOME") or Path.home() / ".local/share/prism")
need_tools = pytest.mark.skipif(any(tools.check(n)["status"] != "ok" for n in ("gitleaks", "trivy")), reason="점검기 미설치")


def summary(res):
    """입력 방법과 상관없이 같아야 하는 것. 비밀값 태그는 프로젝트마다 키가 달라 개수만 본다."""
    keys = ("tool", "rule", "area", "severity", "file", "line", "commit", "package", "installed", "fixed", "resource")
    return {"findings": sorted(str([f.get(k) for k in keys]) for f in res["findings"]), "counts": res["counts"],
            "tasks": [(t["class"], t["title"], t["count"]) for t in res["tasks"]], "table": [(r["where"], r["result"]) for r in res["table"]],
            "unchecked": sorted(str(u) for u in res["unchecked"])}


@need_tools
def test_shop_full_story(home, tmp_path):  # noqa: F811
    for d in ("tools", "trivy-cache"):
        (home / d).symlink_to(REAL / d)
    allowed = Path(config.load()["allowed_roots"][0])
    repo, img = make_shop(tmp_path / "out", tools.tool_path("gitleaks"))
    shutil.copytree(repo, allowed / "real-shop")
    shutil.copy(img, allowed / "shop-img2.tar")
    web = Web("owner")
    new = lambda name: f"/api/projects/{web('POST', '/api/projects', json={'name': name})['id']}"  # noqa: E731
    P = new("shop")

    # 3.1 허용 폴더
    rid = web("POST", f"{P}/scans", data={"mode": "folder", "path": str(allowed / "real-shop"), "image_mode": "folder", "image_path": str(allowed / "shop-img2.tar")})["id"]
    assert wait(web, P, rid)["status"] == "ok"
    first = web("GET", f"{P}/scans/{rid}/results")
    assert first["counts"] == {"source": 0, "history": 3, "image": 3}
    assert first["tasks"][0]["class"] == 1 and len(first["tasks"]) == 5
    assert {"GET /orders/<int:order_id>", "POST /admin/price"} <= {u["reason"].split(":")[0] if "/orders" not in u["reason"] else "GET /orders/<int:order_id>" for u in first["unchecked"]}

    # Phase 1 통과 조건: 업로드(zip + 이미지, bundle)의 결과가 같다
    shutil.make_archive(str(tmp_path / "shop"), "zip", repo.parent, "shop")
    subprocess.run(["git", "-C", str(repo), "bundle", "create", "-q", str(tmp_path / "shop.bundle"), "--all"], check=True)
    for mode in ("zip", "bundle"):
        Q = new(f"shop-{mode}")
        with open(tmp_path / f"shop.{mode}", "rb") as f, open(img, "rb") as g:
            r = web("POST", f"{Q}/scans", data={"mode": mode, "image_mode": "upload"}, files={"file": (f"shop.{mode}", f), "image": ("shop-img2.tar", g)})["id"]
        assert wait(web, Q, r)["status"] == "ok"
        assert summary(web("GET", f"{Q}/scans/{r}/results")) == summary(first), mode
    assert not list((home / "uploads").glob("*")) and not list((home / "tmp").glob("*"))

    # 범위 S1: 아직 고치지 않은 이미지
    web("POST", f"{P}/scopes", json={"image_from_run": rid, "instances": ["app-a", "app-b"]})
    assert states(web("GET", f"{P}/judgment")) == ["PASS", "NOT_TESTED", "PARTIAL", "FAIL", "NOT_TESTED", "NOT_TESTED"]

    # 3.1 뒤쪽: 이미지를 깨끗하게 다시 만들고 재점검
    ids, head = clean_image(repo, allowed / "shop-img3.tar", oci=True)
    rid2 = web("POST", f"{P}/scans", data={"mode": "folder", "path": str(allowed / "real-shop"), "image_mode": "folder", "image_path": str(allowed / "shop-img3.tar")})["id"]
    assert wait(web, P, rid2)["status"] == "ok"
    cmp_ = web("GET", f"{P}/compare?a={rid}&b={rid2}")
    assert cmp_["before"]["image"] == 3 and cmp_["after"]["image"] == 0
    assert sum(r["change"] == "verified" and r["area"] == "image" for r in cmp_["rows"]) == 3
    web("POST", f"{P}/scopes", json={"image_from_run": rid2, "instances": ["app-a", "app-b"]})
    j = web("GET", f"{P}/judgment")
    assert states(j)[:4] == ["PASS", "NOT_TESTED", "PARTIAL", "PASS"]  # C2는 교체 기록이 올 때까지 미검증

    # 3.3 교체 → 배포 → 재검증 → 되돌아감 → 정상
    tags = sorted({f["secret"] for f in web("GET", f"{P}/scans/{rid2}/results")["findings"] if f["secret"]})
    for t in tags:
        web("POST", f"{P}/observations", json={"kind": "rotation", "secret": t})
    web("POST", f"{P}/observations", json={"kind": "exposure", "secrets": tags})
    now_ids = {}
    for n, name in enumerate(("app-a", "app-b")):
        doc = inspect(f"a{n}", ids)
        doc["ImageManifestDescriptor"]["digest"] = ids["manifest"][0]
        p, _ = bring(web, P, "i.json", json.dumps([doc]).encode(), instance=name)
        now_ids[name] = p["rows"][0]["id"]
    assert states(web("GET", f"{P}/judgment")) == ["PASS"] * 5 + ["NOT_TESTED"]
    verify(web, P, list(now_ids.values()))
    j = web("GET", f"{P}/judgment")
    assert j["eligible"] and j["outcome"] == "review_ready", j["checks"]
    jid = web("GET", f"{P}/judgments")[0]["id"]
    web("POST", f"{P}/judgments/{jid}/decisions", json={"kind": "approve", "comment": "확인"})
    old = {"index": first["run"]["input"]["image"]["ids"].get("index") or "sha256:" + "1" * 64}
    back = inspect("bb", old)
    bring(web, P, "i.json", json.dumps([back]).encode(), instance="app-b")
    j = web("GET", f"{P}/judgment")
    assert states(j) == ["PASS"] * 4 + ["FAIL", "NOT_TESTED"] and "app-b" in j["notice"]["message"]
    again = inspect("cc", ids)
    again["ImageManifestDescriptor"]["digest"] = ids["manifest"][0]
    p, _ = bring(web, P, "i.json", json.dumps([again]).encode(), instance="app-b")
    verify(web, P, [now_ids["app-a"], p["rows"][0]["id"]])
    j = web("GET", f"{P}/judgment")
    assert j["eligible"]

    # A10 재시작 뒤 같은 결과
    before = [web("GET", f"{P}/{x}") for x in (f"scans/{rid}/results", "trust", "graph")]
    db.reset()
    api.startup()
    web = Web("owner")
    after = [web("GET", f"{P}/{x}") for x in (f"scans/{rid}/results", "trust", "graph")]
    assert summary(before[0]) == summary(after[0]) and [a["state"] for a in before[1]["areas"]] == [a["state"] for a in after[1]["areas"]]
    assert before[2]["nodes"] == after[2]["nodes"]
    for x in web("GET", f"{P}/judgments"):
        assert web("GET", f"{P}/judgments/{x['id']}")["recomputed_same"]

    # A11, A15: 비밀값 원문이 DB·저장 파일·응답·보고서 어디에도 없다
    raw = raw_secrets(repo)
    assert len(raw) == 3
    disk = b"".join(f.read_bytes() for d in home.iterdir() if d.name not in ("tools", "trivy-cache") for f in ([d] if d.is_file() else d.rglob("*")) if f.is_file())
    text = web("GET", f"{P}/report").text + web("GET", f"{P}/findings.csv").text + json.dumps(after, ensure_ascii=False)
    assert all(x.encode() not in disk and x not in text for x in raw)
    html = web("GET", f"{P}/report").text
    assert all(t.rstrip("…") not in html for t in tags) and str(allowed) not in html
    upload(web, P, "x.json", b"{}", 400)
