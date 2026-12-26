"""라이선스(v0.6.0): 우리 것은 Apache-2.0, 남의 것은 무엇의 무슨 라이선스인지 적는다. GPL에서 온 인용은 없다."""
import hashlib
import json
import re

from .helpers import ROOT

CARDS = {p.stem: json.loads(p.read_text()) for p in (ROOT / "prism/knowledge/cards").glob("*.json")}
NEW = "cgroup-escape copy-fail dirty-cow dirty-frag dirty-pipe spectre drupalgeddon wp2shell mysql-memcmp hfs-random libssh-auth mongobleed goto-fail proxylogon".split()
OK = r"\((?:Apache-2\.0|MIT|BSD-[23]-Clause|BSD 계열|PHP License 3\.01|OpenSSL License와 SSLeay License)\)를 따릅니다|퍼블릭 도메인"


def test_the_license_is_the_original_apache_text():
    assert hashlib.sha256((ROOT / "LICENSE").read_bytes()).hexdigest() == "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
    notice, brand = (ROOT / "NOTICE").read_text(), (ROOT / "BRAND.md").read_text()
    assert "are not licensed under the Apache License" in notice and "그 라이선스에 들어 있지 않습니다" in brand


def test_every_quoted_fix_says_whose_it_is():
    """우리가 쓰지 않은 인용에는 그 프로젝트의 라이선스를 적고, 전체에 같은 라이선스를 요구하는 것(GPL, LGPL, SSPL)은 인용하지 않는다."""
    quoted = {i for i, c in CARDS.items() if c["code"]["kind"] == "patch"}
    table = (ROOT / "prism/knowledge/SOURCES.md").read_text().partition("| 라이선스 | 카드 |")[2].partition("##")[0]
    assert set(re.findall(r"`([\w-]+)`", table)) == quoted and "GPL" not in table and f"excerpts of public fixes in {len(quoted)} " in (ROOT / "NOTICE").read_text()
    for i in quoted:
        assert re.search(OK, CARDS[i]["code"]["notice"]), i


def test_examples_that_replaced_a_quote_point_to_the_original():
    for i in NEW:
        code, urls = CARDS[i]["code"], {s["id"]: s["url"] for s in CARDS[i]["sources"]}
        assert code["kind"] == "principle" and "새로 쓴" in code["notice"] and "원래 수정 내용은 링크에서" in code["notice"], i
        assert code["src"] and all(urls[s].startswith("https://") for s in code["src"]), i
