"""v0.6.0: 드물게 "고쳐짐"으로 잘못 나오던 다섯 가지. 결함마다 두 쪽을 시험한다: 고치지 않은 것은 '재점검으로 확인됨'이 아니고, 정말 고친 것은 그대로 '재점검으로 확인됨'이다."""
import json
import time

import pytest

from prism import places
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


# ---- 2. 배포하는 명령에서 바로 주는 값
BY_VAR = 'variable "p" {\n  default = %s\n}\n' + DBTF.replace("true", "var.p")
CHART = {"c/Chart.yaml": "apiVersion: v2\nname: a\nversion: 0.1.0\n", "c/values.yaml": "pod:\n  priv: %s\n", "c/templates/p.yaml": POD.format("a").replace("privileged: true", "privileged: {{ .Values.pod.priv }}")}
SAM = "AWSTemplateFormatVersion: '2010-09-09'\nTransform: AWS::Serverless-2016-10-31\nParameters:\n  C:\n    Type: String\n    Default: %s\nResources:\n  G:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      GroupDescription: x\n" \
    "      SecurityGroupIngress:\n      - IpProtocol: tcp\n        FromPort: 22\n        ToPort: 22\n        CidrIp: !Ref C\n"
TF, HELM, STACK = ("AWS-0180", {"main.tf": BY_VAR}, "true", "false"), ("KSV-0017", CHART, "true", "false"), ("AWS-0107", {"t.yaml": SAM}, "0.0.0.0/0", "10.0.0.0/8")
COMMANDS = {  # 이름: (무엇, 명령을 적은 파일, 그 내용). 기본값만 고치고 명령은 그대로 두면 배포되는 값은 그대로다
    "-var": (TF, "Makefile", "deploy:\n\tterraform apply -auto-approve -var='p=%s'\n"),
    "-var(줄을 나눔, 다른 값과 함께)": (TF, "deploy.sh", '#!/bin/sh\nterraform apply \\\n  -var "region=x" \\\n  -var "p=%s"\n'),
    "TF_VAR_(셸)": (TF, "scripts/env.sh", "export TF_VAR_p=%s\n"),
    "TF_VAR_(GitHub Actions)": (TF, ".github/workflows/d.yml", "on: push\njobs:\n  d:\n    env:\n      TF_VAR_p: '%s'\n    steps: []\n"),
    "--set": (HELM, "deploy.sh", "helm upgrade --install a ./c --set image.tag=1,pod.priv=%s --wait\n"),
    "--set-string": (HELM, ".gitlab-ci.yml", 'd:\n  script:\n    - helm upgrade a c --set-string "pod.priv=%s"\n'),
    "samconfig.toml": (STACK, "samconfig.toml", 'version = 0.1\n[prod.deploy.parameters]\nstack_name = "a"\nparameter_overrides = "Stage=\\"prod\\" C=\\"%s\\""\n'),
    "samconfig.toml의 목록": (STACK, "samconfig.toml", 'version = 0.1\n[default.deploy.parameters]\nparameter_overrides = ["Stage=prod", "C=%s"]\n'),
    "--parameter-overrides": (STACK, "deploy.sh", "aws cloudformation deploy --stack-name a \\\n  --parameter-overrides Stage=prod C=%s\n"),
    "ParameterKey=": (STACK, "Makefile", "d:\n\taws cloudformation create-stack --parameters ParameterKey=C,ParameterValue=%s\n"),
}


@need_tools
@pytest.mark.parametrize("both", [False, True])
@pytest.mark.parametrize("name", COMMANDS)
def test_a_value_given_by_the_command_is_not_fixed_by_the_default(tmp_path, name, both):
    """명령에 적은 값까지 고쳤을 때만 고친 것이다."""
    (rule, files, bad, good), where, text = COMMANDS[name]
    fill = lambda v: {k: x.replace("%s", v) for k, x in files.items()}  # noqa: E731
    out, vague = verdicts(tmp_path, rule, fill(bad) | {where: text % bad}, fill(good) | ({where: text % good} if both else {}))
    assert {c for c, _ in out} == {"verified" if both else "incomparable"}, (out, vague)


@need_tools
@pytest.mark.parametrize("rule,before,after", [
    ("AWS-0180", {"main.tf": DBTF}, {"main.tf": BY_VAR % "false", "ci.sh": "terraform apply -var p=$PUBLIC\n"}),  # 셸의 변수가 주는 값은 알 수 없다
    ("AWS-0180", {"main.tf": DBTF, "ci.sh": "terraform apply -var='p=true'\n"}, {"main.tf": BY_VAR % "false"})])
def test_a_value_moved_into_the_command_is_not_fixed(tmp_path, rule, before, after):
    out, vague = verdicts(tmp_path, rule, before, after)
    assert {c for c, _ in out} == {"incomparable"}, (out, vague)


@need_tools
@pytest.mark.parametrize("rule,before,after", [
    ("AWS-0180", {"main.tf": BY_VAR % "true", "ci.sh": "terraform apply -var='region=x'\n"}, {"main.tf": BY_VAR % "false"}),  # 다른 변수
    ("AWS-0180", {"main.tf": DBTF, "ci.sh": "terraform apply -var='p=true'\n"}, {"main.tf": DBTF.replace("true", "false")}),  # 그 변수를 쓰지 않는다
    ("AWS-0180", {"main.tf": BY_VAR % "true"}, {"main.tf": BY_VAR % "false", "ci.sh": "my-tool --set p=true\nprintf 'a-var p=true'\n"}),
    ("KSV-0017", {k: v.replace("%s", "true") for k, v in CHART.items()} | {"d.sh": "helm upgrade a c --set replicas=3\n"}, {"c/values.yaml": "pod:\n  priv: false\n"})])
def test_other_commands_do_not_hide_a_fix(tmp_path, rule, before, after):
    out, vague = verdicts(tmp_path, rule, before, after)
    assert out == {("verified", None)}, (out, vague)


def test_commands_are_read_word_by_word():
    read = lambda name, body: places.orders([name], lambda f: body)  # noqa: E731
    assert read("a.sh", "terraform plan -var-file=x.tfvars -var a=1 --var='b=[\"x\", \"y\"]' -var=\"c=\\\"z\\\"\"\nexport TF_VAR_d='4'; echo $TF_VAR_e\n")[0] == {"a": {"1"}, "b": {"[xy]"}, "c": {"z"}, "d": {"4"}}
    assert read("run.py", 'run(["terraform", "apply", "-var", "p=true"])\n')[0] == {"p": {"true"}}
    assert read("b.sh", "helm install a . --set a.b=1,c={x,y},ports[0]=22 --set 'd.e=f\\,g'\n")[1] == {"b": {"1"}, "c": {"{xy}"}, "ports": {"22"}, "e": {"fg"}}
    assert read("c.sh", "sam deploy --parameter-overrides 'ParameterKey=A,ParameterValue=1 ParameterKey=B,ParameterValue=2' --region x=y\n")[2] == {"A": {"1"}, "B": {"2"}}
    assert read("samconfig.yaml", "default:\n  deploy:\n    parameters:\n      parameter_overrides:\n        - A=1\n        - B=2\n      region: x\n")[2] == {"A": {"1"}, "B": {"2"}}
    t = time.monotonic()
    for body in ("-var " * 300_000, "-var '" * 200_000, "--set helm " * 100_000, "-var a=" + '\\"' * 400_000, "TF_VAR_a=" * 200_000, "parameter_overrides " * 100_000, "parameter_overrides" + " A=1" * 200_000, '" ,' * 300_000):
        read("a.sh", body)
    assert time.monotonic() - t < 30
