"""공통 디자인(HSF 1.3.0)과 프리즘 그림이 정한 방법대로 들어 있는지 본다(v0.6.0). 화면에서 고르는 시험은 test_browser.py에 있다."""
import ast
import hashlib
import json
import re
import struct

import pytest

from .helpers import ROOT

PUBLIC = ROOT / "web/public"
SKINS = "/hn/dist/skins/{}.css"


def test_the_foundation_is_the_released_copy():
    """HSF의 파일은 고치지 않는다. 고칠 것은 web/src/prism.css에 쓴다."""
    lock = json.loads((PUBLIC / "hn/hn-foundation.lock.json").read_text())
    assert lock["version"] == "1.3.0" and re.fullmatch("[0-9a-f]{40}", lock["commit"])
    for name, digest in lock["files"].items():
        assert hashlib.sha256((PUBLIC / "hn" / name).read_bytes()).hexdigest() == digest, name
    assert {f"dist/skins/{n}.css" for n in ("arena", "dense")} <= set(lock["files"])


def test_both_script_tags_offer_the_same_four_designs():
    html = (ROOT / "web/index.html").read_text()
    tags = re.findall(r"<script[^>]*/hn/dist/[^>]*>", html)
    assert len(tags) == 2 and "hn-boot.js" in tags[0] and "hn-foundation.js" in tags[1] and html.index(tags[0]) < html.index("</head>") < html.index(tags[1])
    own = [set(re.findall(r'data-hn-(?!auto)[\w-]+="[^"]*"', t)) for t in tags]
    assert own[0] == own[1] == {'data-hn-prefix="sac-prism"', 'data-hn-design="classic"', f'data-hn-skins="{SKINS}"'}


def test_brand_file_sets_only_the_five_colours():
    css = re.sub(r"/\*.*?\*/", "", (PUBLIC / "prism.brand.css").read_text(), flags=re.S)
    assert set(re.findall(r"(--[\w-]+)\s*:", css)) == {f"--hn-brand{x}" for x in ("", "-strong", "-soft", "-text", "-ring")}


def size(path):
    head = path.read_bytes()[:33]
    assert head[:8] == b"\x89PNG\r\n\x1a\n"
    return struct.unpack(">II", head[16:24])


def test_pictures_come_from_the_recorded_source():
    """원본과 만든 그림의 SHA-256이 출처 글에 적힌 것과 같다. 그림만 바꾸고 출처를 그대로 두면 실패한다."""
    said = dict(re.findall(r"`((?:docs|web)/[\w./-]+)` \|[^\n]*?`([0-9a-f]{64})`", (ROOT / "docs/brand/PROVENANCE.md").read_text()))
    there = {str(p.relative_to(ROOT)) for d in ("docs/brand", "web/public/img") for p in (ROOT / d).iterdir() if p.suffix in (".png", ".webp")}
    assert set(said) == there
    for name, digest in said.items():
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == digest, name
    assert said["docs/brand/prism-card.webp"] == "f54effb6196b20317c16842359a6cc2f9742afcb3509ffacf888a5593afcdd85"  # 홈페이지의 파일 그대로
    for n in (96, 176):
        assert size(PUBLIC / f"img/prism-{n}.png") == (n, n)


def test_the_tab_crop_stays_inside_the_source():
    """자르는 네모가 원본(300x300) 밖으로 나가면 그 자리가 검은 띠가 된다."""
    tree = ast.parse((ROOT / "scripts/brand_crop.py").read_text())
    x0, y0, x1, y1 = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "FACE")
    assert 0 <= x0 < x1 <= 300 and 0 <= y0 < y1 <= 300 and x1 - x0 == y1 - y0


@pytest.mark.parametrize("name", ["web/index.html", "web/src/main.tsx", "web/src/prism.css", "README.md"])
def test_the_old_mark_is_gone(name):
    assert "prism.svg" not in (ROOT / name).read_text() and not (PUBLIC / "prism.svg").exists()
