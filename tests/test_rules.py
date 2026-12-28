"""규칙(docs/RULES.md)의 짧은 판. 무작위로 깨 본 이야기 가운데 가장 짧게 줄인 것과, 안전장치를 빼면 알아채는 이야기. 긴 판은 python -m bench.breaker다."""
import json

import pytest

from bench import breaker
from prism import config
from tests.test_scan import need_tools

SHORT = {
    "커밋하지 않은 코드": [["add", 0, "eval"], ["scan", []], ["loose", 1], ["scan", []]],
    "고치기와 숨기기": [["add", 0, "비밀값"], ["add", 1, "pickle"], ["add", 2, "공개 RDS"], ["add", 3, "받아서 실행하는 스킬"], ["scan", []], ["fix", 0], ["veil", 1], ["veil", 2], ["fix", 3], ["scan", []], ["opinion", 0]],
    "정말 고침": [["add", 0, "비밀값"], ["add", 1, "pickle"], ["add", 2, "공개 RDS"], ["add", 3, "컴포즈 소켓"], ["add", 4, "받아서 실행하는 스킬"], ["scan", []], ["fix", 0], ["fix", 1], ["fix", 2], ["fix", 3], ["fix", 4], ["noise", 0], ["scan", []]],
    "정말 고치고 다른 것을 숨김": [["add", 0, "pickle"], ["add", 1, "공개 RDS"], ["scan", []], ["fix", 0], ["veil", 1], ["scan", []]],
    "겹친 장애": [["plain"], ["add", 0, "비밀값"], ["add", 1, "컴포즈 소켓"], ["add", 2, "eval"], ["scan", []], ["move", 1], ["overlap", [["trivy", "죽음"], ["bandit", "늦음"]]], ["changing", [["gitleaks", "강제로 죽음"]]], ["scan", []]],
    "규칙이 죽은 점검": [["add", 0, "pickle"], ["scan", []], ["veil", 0], ["scan", [["rules", "죽음"]]]],
    "점검기가 도는 중에 끔": [["add", 0, "공개 RDS"], ["kill", "trivy"], ["scan", []]],
    "강제로 끔": [["add", 0, "명령 주입"], ["add", 1, "비밀값"], ["scan", []], ["kill", "gitleaks"], ["dblock", [["rules", "죽음"]]], ["veil", 0], ["scan", [["rules", "잘린 답"]]]],
    "아무 말이 없는 점검기": [["add", 0, "비밀값"], ["scan", [["gitleaks", "빈 답"]]]],
    "엉뚱한 말을 하는 Git": [["add", 4, "yaml"], ["loose", 1], ["scan", [["git", "빈 답"]]]],
    "자료가 없음": [["plain"], ["add", 0, "취약한 의존성"], ["scan", []], ["vulndb", "오래됨"], ["fix", 0], ["scan", []], ["vulndb", "없음"], ["scan", []], ["vulndb", "정상"], ["lock", 0], ["scan", []]],
}


@need_tools
@pytest.mark.parametrize("name", SHORT)
def test_the_rules_hold(name):
    assert breaker.apart(SHORT[name], config.HOME) is None, json.dumps(SHORT[name], ensure_ascii=False)
