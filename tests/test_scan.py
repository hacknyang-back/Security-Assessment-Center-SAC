"""점검 실행기 시험: A15, A16, A17, A18, A22, A24, A27, A28. 설치된 점검기와 Trivy DB가 필요하다(prism tools install, prism tools db)."""
import json
import os
import secrets
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from prism import config, findings as F, judge as J, scan as S, tools
from prism.cli import provisional
from prism.scan import Scan, observations

from .helpers import FX, ROOT, clean_image, make_image, make_shop

need_tools = pytest.mark.skipif(any(tools.check(n)["status"] != "ok" for n in ("gitleaks", "trivy")), reason="점검기 미설치")
KEY = secrets.token_bytes(32)


@pytest.fixture(scope="module")
def shop(tmp_path_factory):
    repo, img = make_shop(tmp_path_factory.mktemp("shop") / "out", tools.tool_path("gitleaks"))
    report = Scan(KEY).run_all(("folder", repo), img)
    return repo, img, report


def raw_secrets(repo):
    """make_shop.sh가 c1에 넣은 가짜 비밀값 원문(누출 검사용)."""
    old = subprocess.run(["git", "-C", str(repo), "show", "HEAD~1:app/main.py"], capture_output=True, text=True).stdout
    return [line.split('"')[1] for line in old.splitlines() if line.startswith(("DB_PASSWORD", "AWS_"))]


@need_tools
def test_a15_matches_expected_scan(shop):
    repo, _, r = shop
    want = json.loads((FX / "scan/expected_scan.json").read_text())
    c = F.counts(r)
    assert c["source"] == want["gitleaks_dir_current"]
    assert c["history"] == want["gitleaks_git_history"]
    assert c["image"] == want["prism_image_secrets"]
    rules = {f["rule"] for f in r["findings"]}
    assert set(want["trivy_must_include"]) <= rules
    assert set(want["prism_rules_must_include"]) <= rules
    assert set(want["bandit_must_include"]) <= rules
    places = [[f["rule"], f["file"], str(f.get("line") or 0)] for f in r["findings"] if f["area"] in ("code", "config", "rules")]
    assert sorted(places) == sorted(want["places"])  # 규칙 하나가 어디서든 나오면 통과하는 것이 아니라, 줄까지 모두 맞고 다른 것이 없어야 한다
    assert r["areas"]["image_vuln"]["trivy_secrets"] == want["trivy_image_secrets"]
    hints = " ".join(x["route"] for x in r["review"])
    assert "GET /orders/<int:order_id>" in hints and "POST /admin/price" in hints
    blob = json.dumps(r, ensure_ascii=False)
    assert all(s not in blob for s in raw_secrets(repo))  # 원문이 결과 어디에도 없다


@need_tools
def test_a15_table_and_tasks(shop):
    _, _, r = shop
    j = provisional(r)
    assert [j["checks"][c]["state"] for c in ("C1", "C3", "C4")] == ["PASS", "PARTIAL", "FAIL"]
    table = {row["where"]: row for row in F.scan_table(r, j)}
    assert table["현재 소스"]["result"].startswith("찾은 노출 없음") and "C1 충족" in table["현재 소스"]["note"]
    assert "C3 일부 충족" in table["Git 이력"]["note"] and "C4 미충족" in table["이미지"]["note"]
    t = F.tasks(r["findings"])
    assert len(t) == 5 and [x["class"] for x in t] == sorted(x["class"] for x in t) and t[0]["class"] == 1
    assert "1층" in table["이미지"]["result"]
    steps = {f["step"] for f in r["findings"] if f["area"] == "image"}
    assert steps == {"COPY . /srv"}  # A23의 '어느 빌드 단계' 표시(합성 이미지)


@need_tools
def test_a16_rebuilt_image_rescan(shop, tmp_path):
    repo, _, before = shop
    clean_image(repo, tmp_path / "img3.tar")
    after = Scan(KEY).run_all(("folder", repo), tmp_path / "img3.tar")
    rows = F.compare(before, after)
    img = [x for x in rows if x["finding"]["area"] == "image"]
    assert img and all(x["change"] == "verified" for x in img)
    assert all(x["change"] == "remains" for x in rows if x["finding"]["area"] == "history")
    j = provisional(after)
    assert j["checks"]["C4"]["state"] == "PASS" and j["checks"]["C2"]["state"] == "NOT_TESTED"
    changed = json.loads(json.dumps(after))
    changed["areas"]["image"]["version"] = "9.9.9"
    assert all(x["change"] == "incomparable" for x in F.compare(before, changed) if x["finding"]["area"] == "image")


@need_tools
def test_a17_tool_missing_or_tampered(tmp_path, monkeypatch, shop):
    repo, img, _ = shop
    monkeypatch.setattr(config, "HOME", tmp_path)
    r = Scan(KEY).run_all(("folder", repo), img)
    assert {r["areas"][a]["status"] for a in ("source", "history", "image")} == {"failed"}
    assert "없음" in r["areas"]["source"]["reason"] and F.counts(r)["source"] is None
    bad = S.tools.tool_path("gitleaks")
    bad.parent.mkdir(parents=True)
    real = Path.home() / ".local/share/prism/tools/gitleaks-8.30.1/gitleaks"
    shutil.copy(real, bad)
    with open(bad, "ab") as f:
        f.write(b"\0")
    r = Scan(KEY).run_all(("folder", repo), None)
    assert r["areas"]["source"]["status"] == "failed" and "해시 불일치" in r["areas"]["source"]["reason"]
    j = provisional(r)
    assert j["checks"]["C1"]["state"] == "NOT_TESTED" and not j["eligible"]


@need_tools
def test_a17_db_missing_and_stale(tmp_path, monkeypatch, shop):
    repo, _, _ = shop
    real = config.HOME
    monkeypatch.setattr(config, "HOME", tmp_path)
    (tmp_path / "tools").symlink_to(real / "tools")
    r = Scan(KEY).run_all(("folder", repo), None)
    assert r["areas"]["deps"]["status"] == "not_checked" and "DB 없음" in r["areas"]["deps"]["reason"]
    assert not [f for f in r["findings"] if f["category"] == "vuln"] and r["areas"]["config"]["status"] == "ok"
    db = tmp_path / "trivy-cache/db"
    db.mkdir(parents=True)
    (db / "trivy.db").symlink_to(real / "trivy-cache/db/trivy.db")
    meta = json.loads((real / "trivy-cache/db/metadata.json").read_text())
    meta["UpdatedAt"] = "2026-01-01T00:00:00Z"
    (db / "metadata.json").write_text(json.dumps(meta))
    r = Scan(KEY).run_all(("folder", repo), None)
    assert r["areas"]["deps"]["status"] == "stale" and "오래됨" in r["areas"]["deps"]["reason"]
    assert r["status"] == "partial"


@need_tools
def test_a17_timeout_is_not_zero(monkeypatch, shop):
    repo, _, _ = shop
    monkeypatch.setitem(S.TIMEOUT, "gitleaks", 0)
    r = Scan(KEY).run_all(("folder", repo), None)
    assert r["areas"]["history"]["status"] == "timeout" and F.counts(r)["history"] is None
    obs = observations(r, "t")
    assert {o["status"] for o in obs if o["kind"] == "history_scan"} == {"timeout"}


def test_runner_cancel_and_group_kill(tmp_path):
    import threading
    ev = threading.Event()
    threading.Timer(0.3, ev.set).start()
    marker = tmp_path / "child-alive"
    r = tools.run(["/bin/sh", "-c", f"(sleep 3; touch {marker}) & sleep 30"], timeout=20, cancel=ev)
    assert r.status == "aborted" and r.code is None
    import time
    time.sleep(3.5)
    assert not marker.exists()  # 자식 프로세스까지 끝남
    r = tools.run(["/bin/sh", "-c", "head -c 5000000 /dev/zero"], timeout=20, max_output=1000)
    assert r.status == "error" and "출력" in r.note


@need_tools
def test_a18_malicious_repo(tmp_path):
    proj = tmp_path / "evil"
    (proj / "app").mkdir(parents=True)
    run = lambda *a: subprocess.run(["git", "-C", str(proj), *a], check=True, capture_output=True)  # noqa: E731
    run("init", "-q", "-b", "main")
    pwned = tmp_path / "PWNED"
    hook = f"#!/bin/sh\ntouch {pwned}\n"
    for h in ("post-checkout", "pre-commit", "post-merge", "pre-push", "reference-transaction"):
        (proj / ".git/hooks" / h).write_text(hook)
        (proj / ".git/hooks" / h).chmod(0o755)
    key = "AKIA" + "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
    (proj / "app/conf.py").write_text(f'AWS_ACCESS_KEY_ID = "{key}"  # gitleaks:allow\n')
    (proj / ".gitleaks.toml").write_text('[allowlist]\npaths = [".*"]\n')
    (proj / ".bandit").write_text("[bandit]\nexclude = app\n")
    run("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.hooksPath=/dev/null", "add", "-A")
    run("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "x")
    pwned.unlink(missing_ok=True)
    with open(proj / ".git/config", "a") as f:
        f.write(f'[core]\n\tfsmonitor = "touch {pwned}"\n\tsshCommand = "touch {pwned}"\n[diff]\n\texternal = "touch {pwned}"\n'
                f'[uploadpack]\n\tpackObjectsHook = "touch {pwned}"\n')
    outside = tmp_path / "outside.env"
    outside.write_text('DB_PASSWORD = "' + secrets.token_urlsafe(18) + '"\n')
    (proj / "link.env").symlink_to(outside)
    (proj / "linkdir").symlink_to(tmp_path)
    (proj / "bad\nname.txt").write_text("x")
    r = Scan(KEY).run_all(("folder", proj), None)
    assert not pwned.exists(), "대상의 훅이나 설정이 실행됨"
    assert r["areas"]["source"]["status"] == "ok" and len(r["secrets"]["source"]) == 1  # 예외 주석과 대상 설정을 따르지 않음
    assert len(r["secrets"]["history"]) == 1
    src = r["input"]["source"]
    assert {"link.env", "linkdir"} <= {s["path"] for s in src["skipped"]}
    assert any("이상한" in s["why"] for s in src["skipped"]) and src["ignored_config"] == [".bandit"]
    files = {f["file"] for f in r["findings"] if f["area"] == "source"}
    assert files == {"app/conf.py"}  # 링크가 가리키는 밖의 파일은 읽지 않음


def test_a18_zip_bomb_and_paths(tmp_path):
    z = tmp_path / "bomb.zip"
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f:
        f.writestr("ok.txt", "hello")
        f.writestr("../escape.txt", "x")
        f.writestr("/abs.txt", "x")
        f.writestr("big.bin", b"\0" * (64 << 20))
    t = S.Tree(tmp_path / "t")
    with pytest.raises(S.Stop, match="압축"):
        t.add_zip(z)
    assert not (tmp_path / "escape.txt").exists()
    z2 = tmp_path / "paths.zip"
    with zipfile.ZipFile(z2, "w") as f:
        f.writestr("../escape.txt", "x")
        f.writestr("C:/win.txt", "x")
        info = zipfile.ZipInfo("link")
        info.external_attr = 0o120777 << 16
        f.writestr(info, "/etc/passwd")
        f.writestr("node_modules/a.js", "x")
        f.writestr("src/a.py", "print(1)")
    t = S.Tree(tmp_path / "t2")
    t.add_zip(z2)
    assert [rel for rel, _ in t.walk()] == ["src/a.py"] and t.excluded == ["node_modules"]
    assert {s["why"] for s in t.skipped} >= {"폴더 밖을 가리키는 경로", "링크(따라가지 않음)"}


@need_tools
def test_a27_zip_without_git_and_other_language(tmp_path, shop):
    repo, _, _ = shop
    z = tmp_path / "shop.zip"
    with zipfile.ZipFile(z, "w") as f:
        for p in repo.rglob("*"):
            if p.is_file() and ".git" not in p.parts:
                f.write(p, "shop/" + p.relative_to(repo).as_posix())
        f.writestr("shop/svc/main.go", "package main\n")
    r = Scan(KEY).run_all(("zip", z), None)
    assert r["areas"]["history"]["status"] == "not_checked" and F.counts(r)["history"] is None
    assert any(u["area"] == "그 밖의 언어 코드" for u in F.unchecked(r))
    j = provisional(r)
    assert j["checks"]["C1"]["state"] == "NOT_TESTED" and j["checks"]["C3"]["state"] == "NOT_TESTED"


@need_tools
def test_shallow_clone_history_is_not_reported_as_clean(tmp_path, shop):
    """git clone --depth 1은 옛 커밋이 없다. 0건이나 이력 확인으로 표시하지 않는다."""
    repo = shop[0]
    subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{repo}", str(tmp_path / "shallow")], check=True)
    r = Scan(KEY).run_all(("folder", tmp_path / "shallow"))
    assert r["areas"]["history"]["status"] == "partial" and "--unshallow" in r["areas"]["history"]["reason"]
    assert F.counts(r)["history"] is None and r["status"] == "partial"
    j = provisional(r)
    assert j["checks"]["C1"]["state"] == "PASS"
    assert j["checks"]["C2"]["state"] == j["checks"]["C3"]["state"] == "NOT_TESTED" and "일부만" in j["checks"]["C3"]["reason"]


@need_tools
def test_multi_platform_index_keeps_only_scanned_manifest(tmp_path):
    arm = "sha256:" + "a" * 64
    want = make_image(tmp_path / "multi.tar", [{"srv/a.txt": b"hello"}], oci=True, other_platform=arm)
    ids = Scan(KEY).run_all(None, tmp_path / "multi.tar")["input"]["image"]["ids"]
    assert ids == want and arm not in ids["manifest"]  # 점검하지 않은 플랫폼을 같은 이미지로 보지 않는다
    assert J.image_match({"index": want["index"], "manifest": arm}, ids) is False


@need_tools
def test_phase1_folder_zip_bundle_same_result(tmp_path, shop):
    repo, _, a = shop
    z = tmp_path / "shop.zip"
    with zipfile.ZipFile(z, "w") as f:
        for p in repo.rglob("*"):
            if p.is_file():
                f.write(p, "shop/" + p.relative_to(repo).as_posix())
    subprocess.run(["git", "-C", str(repo), "bundle", "create", str(tmp_path / "shop.bundle"), "--all"], check=True, capture_output=True)
    keys = lambda r: sorted(f["key"] for f in r["findings"] if f["area"] != "image" and f["area"] != "image_vuln")  # noqa: E731
    b = Scan(KEY).run_all(("zip", z), None)
    c = Scan(KEY).run_all(("bundle", tmp_path / "shop.bundle"), None)
    assert keys(a) == keys(b) == keys(c)
    assert a["input"]["commit"] == b["input"]["commit"] == c["input"]["commit"]


@need_tools
def test_a24_a28_oci_image_identity(tmp_path, shop):
    repo, _, _ = shop
    ids, head = clean_image(repo, tmp_path / "oci.tar", oci=True)
    r = Scan(KEY).run_all(None, tmp_path / "oci.tar")
    got = r["input"]["image"]["ids"]
    assert got["config"] == ids["config"] and got["index"] == ids["index"] and got["config"] != got["index"]
    deploy = {"index": ids["index"]}  # docker inspect(containerd 저장소)는 index 다이제스트를 준다
    assert J.image_match(got, deploy) is True and J.image_match({"config": got["config"]}, deploy) is None


@need_tools
def test_a28_masked_external_secret_identity_unknown(shop):
    _, _, r = shop
    masked = [f for f in r["findings"] if f["tool"] == "trivy" and f["category"] == "secret"]
    assert masked and all(f["secret"] is None and f["identity"] == "unknown" for f in masked)
    assert "가려진" in F.tasks(r["findings"])[0]["title"]


@need_tools
def test_a22_chain_with_product_judge():
    p = subprocess.run([sys.executable, str(ROOT / "tests/run_chain_product.py"), str(tools.tool_path("gitleaks"))],
                       capture_output=True, text=True, timeout=600)
    lines = p.stdout.splitlines()
    assert p.returncode == 0, p.stdout + p.stderr
    assert sum(line.startswith("PASS") for line in lines) == 24 and not any(line.startswith("FAIL") for line in lines)
