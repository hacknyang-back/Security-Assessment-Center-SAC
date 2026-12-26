"""v0.6.0: 드물게 "고쳐짐"으로 잘못 나오던 다섯 가지. 결함마다 두 쪽을 시험한다: 고치지 않은 것은 '재점검으로 확인됨'이 아니고, 정말 고친 것은 그대로 '재점검으로 확인됨'이다."""
import json

import pytest

from tests.test_real import by
from tests.test_scan import need_tools
from tests.test_seen import COMPOSE, DBTF, OPEN, PICKLE, POD, SG, change  # noqa: F401

NO_VALUE = 'variable "p" {}\n'
WEB = 'resource "aws_instance" "web" {\n  metadata_options {\n    http_tokens = %s\n  }\n  root_block_device {\n    encrypted = %s\n  }\n}\n'
TEMPLATE = 'resource "aws_launch_template" "web" {\n  metadata_options {\n    http_tokens = %s\n  }\n  block_device_mappings {\n    ebs {\n      encrypted = %s\n    }\n  }\n}\n'
SAFE_WEB = WEB % ('"required"', "true")
PROXY = '  proxy:\n    image: tcp-proxy\n    ports: ["${P}:${P}"]\n'
CLOSED = COMPOSE.replace('"3306:3306"', '"127.0.0.1:3306:3306"')
BOOK = lambda *cells: json.dumps({"cells": [{"cell_type": "code", "source": c.splitlines(True)} for c in cells]})  # noqa: E731


def verdicts(tmp_path, rule, before, after, gone=()):
    """앞에 있던 이 규칙의 발견마다 (바뀐 것, 까닭)."""
    one, two, got = change(tmp_path, before, after, gone)
    old = {f["key"] for f in one["findings"]}
    out = {(x["change"], x.get("why")) for x in got if x["finding"]["rule"] == rule and x["key"] in old}
    assert out, sorted({f["rule"] for f in one["findings"]})
    return out, two["input"]["vague"]


# ---- 1. 다른 종류의 자원으로 옮긴 것
ELSEWHERE = {
    "서버를 다른 폴더의 시작 템플릿으로": ("AWS-0028", {"web/main.tf": WEB % ('"optional"', "true"), "x.tf": "locals { a = 1 }\n"}, {"asg/lt.tf": NO_VALUE + TEMPLATE % ("var.p", "true")}, ["web/main.tf"]),
    "서버의 암호화하지 않은 디스크를 시작 템플릿으로": ("AWS-0131", {"web/main.tf": WEB % ('"required"', "false"), "x.tf": "locals { a = 1 }\n"}, {"asg/lt.tf": NO_VALUE + TEMPLATE % ('"required"', "var.p")}, ["web/main.tf"]),
    "값을 적은 시작 템플릿으로(규칙의 번호가 다름)": ("AWS-0028", {"web/main.tf": WEB % ('"optional"', "true"), "x.tf": "locals { a = 1 }\n"}, {"asg/lt.tf": TEMPLATE % ('"optional"', "true")}, ["web/main.tf"]),
    "파이썬 코드를 다른 폴더의 노트북으로": ("B301", {"app/a.py": PICKLE}, {"app/a.py": "import json\njson.loads(x)\n", "notes/x.ipynb": BOOK("%matplotlib inline\n!pip list\n", PICKLE)}, []),
    "있던 노트북에 칸을 더함": ("B301", {"app/a.py": PICKLE, "notes/x.ipynb": BOOK("a = 1\n")}, {"app/a.py": "import json\n", "notes/x.ipynb": BOOK("a = 1\n", PICKLE)}, []),
    "풀지 못하는 칸이 든 노트북으로": ("B301", {"app/a.py": PICKLE}, {"app/a.py": "import json\n", "notes/x.ipynb": BOOK("print 'python 2'\n")}, []),
    "DB의 포트를 다른 서비스가 변수로": ("compose-db-port-published", {"compose.yml": COMPOSE}, {"compose.yml": CLOSED + PROXY}, []),
    "DB의 포트를 다른 파일의 서비스가 변수로": ("compose-db-port-published", {"compose.yml": COMPOSE}, {"compose.yml": CLOSED, "edge/compose.yml": "services:\n" + PROXY}, []),
    "privileged를 다른 서비스의 변수로": ("compose-privileged", {"compose.yml": COMPOSE + "    privileged: true\n"}, {"compose.yml": COMPOSE + "  side:\n    image: a\n    privileged: ${ROOTFUL}\n"}, []),
}


@need_tools
@pytest.mark.parametrize("name", ELSEWHERE)
def test_moving_it_to_another_kind_of_place_is_not_fixing_it(tmp_path, name):
    out, vague = verdicts(tmp_path, *ELSEWHERE[name])
    assert {c for c, _ in out} == {"incomparable"}, (out, vague)


@need_tools
@pytest.mark.parametrize("rule,before,after,gone", [
    ("AWS-0028", {"web/main.tf": WEB % ('"optional"', "true")}, {"web/main.tf": SAFE_WEB, "asg/lt.tf": NO_VALUE + TEMPLATE % ("var.p", "true")}, []),  # 서버는 그대로 있고 그 안에서 고쳤다
    ("AWS-0028", {"web/main.tf": WEB % ('"optional"', "true"), "x.tf": "locals { a = 1 }\n"}, {"asg/lt.tf": TEMPLATE % ('"required"', "true")}, ["web/main.tf"]),
    ("B301", {"app/a.py": PICKLE}, {"app/a.py": "import json\njson.loads(x)\n", "notes/x.ipynb": BOOK("%matplotlib inline\nimport math\nmath.pi\n")}, []),
    ("B301", {"app/a.py": PICKLE, "notes/x.ipynb": BOOK(PICKLE)}, {"app/a.py": "import json\njson.loads(x)\n"}, []),  # 노트북은 전부터 있었다
    ("compose-db-port-published", {"compose.yml": COMPOSE + PROXY}, {"compose.yml": CLOSED + PROXY}, []),
    ("compose-db-port-published", {"compose.yml": COMPOSE}, {"compose.yml": CLOSED + '  app:\n    image: a\n    privileged: ${X}\n    ports: ["${P}:80"]\n'}, []),
    ("compose-privileged", {"compose.yml": COMPOSE + "    privileged: true\n"}, {"compose.yml": COMPOSE + PROXY}, [])])
def test_a_fix_beside_another_kind_of_place_is_confirmed(tmp_path, rule, before, after, gone):
    out, vague = verdicts(tmp_path, rule, before, after, gone)
    assert out == {("verified", None)}, (out, vague)
