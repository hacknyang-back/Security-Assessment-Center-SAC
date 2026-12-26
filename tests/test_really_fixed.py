"""v0.6.0: 드물게 "고쳐짐"으로 잘못 나오던 다섯 가지. 결함마다 두 쪽을 시험한다: 고치지 않은 것은 '재점검으로 확인됨'이 아니고, 정말 고친 것은 그대로 '재점검으로 확인됨'이다."""
import base64
import json
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

from prism import findings as F, places
from prism.scan import Scan
from tests.helpers import word as WORD
from tests.test_review import git, new_repo
from tests.test_scan import KEY, need_tools
from tests.test_seen import COMPOSE, DBTF, PICKLE, POD, change, scan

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
    assert read("b.sh", "helm install a . --set a.b=1,c={x,y},ports[0]=22 --set 'd.e=f\\,g'\n")[1] == {"b": {(("a", "b"), "1")}, "c": {(("c",), "{xy}")}, "ports": {(("ports",), "22")}, "e": {(("d", "e"), "fg")}}
    assert read("c.sh", "sam deploy --parameter-overrides 'ParameterKey=A,ParameterValue=1 ParameterKey=B,ParameterValue=2' --region x=y\n")[2] == {"A": {"1"}, "B": {"2"}}
    assert read("samconfig.yaml", "default:\n  deploy:\n    parameters:\n      parameter_overrides:\n        - A=1\n        - B=2\n      region: x\n")[2] == {"A": {"1"}, "B": {"2"}}
    assert places.preset("a:\n  b:\n    c: 1\n    d: 2\nb:\n  c: 3\nl:\n- c: 4\n", ("a", "b", "c")) == ["c: 1"] and places.preset("b:\n  c: 3\n", ("sub", "b", "c")) == ["c: 3"] and places.preset("a:\n  c: 1\n", ("a", "b", "c")) == []
    t = time.monotonic()
    for body in ("helm --set a" + "," * 900_000, "TF_VAR_a-" * 100_000, "helm --set " + "{" * 300_000 + "a," * 300_000, "-var " * 300_000, "-var '" * 200_000, "--set helm " * 100_000, "-var a=" + '\\"' * 400_000, "TF_VAR_a=" * 200_000, "parameter_overrides " * 100_000, "parameter_overrides" + " A=1" * 200_000, '" ,' * 300_000):
        read("a.sh", body)
    assert time.monotonic() - t < 30


# ---- 3. 머리말만 지운 개인키, 4. 모양을 바꾼 비밀값
def made(kind):
    """시험할 때 새로 만드는 열쇠. 저장소에는 넣지 않는다."""
    if kind == "openssh":
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", f"{d}/k"], check=True)
            return Path(d, "k").read_text()
    return subprocess.run(["openssl", "genpkey", "-algorithm", *(["RSA", "-pkeyopt", "rsa_keygen_bits:2048"] if kind == "rsa" else ["EC", "-pkeyopt", "ec_paramgen_curve:P-256"])], check=True, capture_output=True, text=True).stdout


BARE = {  # 열쇠를 다시 적는 법. 본문이 남아 있으면 열쇠는 그대로다
    "머리말만 지움": lambda k: k.partition("\n")[2],
    "머리말과 꼬리말을 지움": lambda k: "\n".join(x for x in k.splitlines() if "-----" not in x) + "\n",
    "YAML 안에서 머리말만 지움": lambda k: "key: |\n" + "".join(f"  {x}\n" for x in k.splitlines()[1:]),
}


def secrets_of(tmp_path, how, first, then, before=True):
    """값이 든 파일을 점검하고, 다르게 적은 뒤 다시 점검한다. how: Git 저장소(이력에 원문이 있다) 또는 폴더(지문만 있다). 반환: 소스에 있던 비밀값마다 바뀐 것."""
    r = new_repo(tmp_path / "r", first) if how == "Git" else tmp_path / "r"
    for n in range(4):
        (r / f"m{n}").mkdir(parents=True, exist_ok=True)
        (r / f"m{n}/a.txt").write_text(f"{n}\n")
    for f, text in first.items():
        (r / f).write_text(text)
    one = scan(r)
    old = {f["key"] for f in one["findings"] if f["category"] == "secret" and f["area"] == "source"}
    assert old and one["secrets"]["source"]
    for f, text in then.items():
        (r / f).write_text(text) if text is not None else (r / f).unlink()
    if how == "Git":
        git(r, "add", "-A")
        git(r, "commit", "-qm", "c2")
    given = {f["secret"]: (f["rule"], f["critical"]) for f in one["findings"] if f["category"] == "secret"} if before else {}
    two = Scan(KEY, before=given).run_all(("folder", str(r)), None)
    assert not any(v.strip() and v.strip() in json.dumps(two, ensure_ascii=False) for v in then.values() if v and len(v) > 40)
    return {x["change"] for x in F.compare(one, two) if x["key"] in old}, one, two


@need_tools
@pytest.mark.parametrize("how", ["Git", "폴더"])
@pytest.mark.parametrize("kind", ["rsa", "ec", "openssh"])
@pytest.mark.parametrize("name", BARE)
def test_a_key_without_its_first_line_is_still_a_key(tmp_path, name, kind, how):
    key = made(kind)
    first = "key: |\n" + "".join(f"  {x}\n" for x in key.splitlines()) if name.startswith("YAML") else key
    got, one, two = secrets_of(tmp_path, how, {"id.txt": first}, {"id.txt": BARE[name](key)})
    assert "verified" not in got and two["secrets"]["source"] == one["secrets"]["source"], got


@need_tools
@pytest.mark.parametrize("how", ["Git", "폴더"])
def test_a_key_that_is_gone_or_replaced_by_its_public_half_is_confirmed(tmp_path, how):
    key = made("rsa")
    public = subprocess.run(["openssl", "pkey", "-pubout"], input=key, check=True, capture_output=True, text=True).stdout
    got, _, two = secrets_of(tmp_path, how, {"id.txt": key}, {"id.txt": public})
    assert got == {"verified"} and two["secrets"]["source"] == []


@need_tools
def test_a_new_key_of_the_same_kind_is_not_the_old_one(tmp_path):
    """OpenSSH 열쇠의 첫 줄은 모두 같다. 그 줄만 보고 같은 열쇠라고 하면 안 된다."""
    first, other = made("openssh"), made("openssh")
    got, one, two = secrets_of(tmp_path, "Git", {"id.txt": first}, {"id.txt": other.partition("\n")[2]})
    assert got == {"verified"} and one["secrets"]["source"][0] not in two["secrets"]["source"]


SHAPES = {  # {a}{b}가 원래 값
    "둘로 나눠 더함": 'token = "{a}" + "{b}"\n', "줄을 나눠 이어 적음": 'token = ("{a}"\n         "{b}")\n', "점으로 이음": "$t = '{a}' . '{b}';\n", "두 변수로": 'first = "{a}"\nlast = "{b}"\nuse(first + last)\n',
    "목록으로": 'token = "".join(["{a}", "{b}"])\n', "base64": 'data:\n  password: {b64}\n', "이름과 함께 base64": "Authorization: Basic {basic}\n", "줄바꿈까지 base64": "password: {b64n}\n",
    "앞에 영문을 붙임": "x = 'zq{a}{b}'\n", "뒤에 영문을 붙임": "x = '{a}{b}zq'\n", "앞뒤에 붙임": "x = 'zq{a}{b}qz'\n"}


@need_tools
@pytest.mark.parametrize("how", ["Git", "폴더"])
@pytest.mark.parametrize("name", SHAPES)
def test_a_value_written_another_way_is_still_there(tmp_path, name, how):
    w = WORD()
    b64 = lambda x: base64.b64encode(x.encode()).decode()  # noqa: E731
    text = SHAPES[name].format(a=w[:9], b=w[9:], b64=b64(w), basic=b64(f"app:{w}"), b64n=b64(w + "\n"))
    got, one, two = secrets_of(tmp_path, how, {"conf.py": f'db_password = "{w}"\n'}, {"conf.py": text})
    assert "verified" not in got and set(one["secrets"]["source"]) <= set(two["secrets"]["source"]), got
    assert w not in json.dumps(two)


@need_tools
@pytest.mark.parametrize("how", ["Git", "폴더"])
def test_a_value_that_is_really_gone_is_confirmed(tmp_path, how):
    w, other = WORD(), WORD()
    text = f'import os\ndb_password = os.environ["DB"]\nname = "{other[:9]}" + "{other[9:]}"\nicon = "{base64.b64encode(other.encode()).decode()}"\nhalf = "{w[:9]}"\n'
    got, _, _ = secrets_of(tmp_path, how, {"conf.py": f'db_password = "{w}"\n'}, {"conf.py": text})
    assert got == {"verified"}


# ---- 5. JSON으로 적은 CloudFormation
def stack(groups, params=(), indent=1, **more):
    """보안 그룹 {이름: 주소}이 든 JSON. 주소가 $로 시작하면 파라미터."""
    group = lambda c: {"Type": "AWS::EC2::SecurityGroup", "Properties": {"GroupDescription": "x", "SecurityGroupIngress": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIp": {"Ref": c[1:]} if c[0] == "$" else c}]}}  # noqa: E731
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", **({"Parameters": {p: {"Type": "String"} for p in params}} if params else {}), "Resources": {n: group(c) for n, c in groups.items()}, **more}, indent=indent)


WORLD, INNER = "0.0.0.0/0", "10.0.0.0/8"


@need_tools
@pytest.mark.parametrize("name,indent", [("t.json", 1), ("t.json", 4), ("t.json", None)])
def test_one_resource_moved_out_of_a_json_stack_is_not_fixed(tmp_path, name, indent):
    out, vague = verdicts(tmp_path, "AWS-0107", {name: stack({"A": WORLD, "B": INNER}, indent=indent)}, {name: stack({"B": INNER}, indent=indent), "net/sg.json": stack({"A": "$C"}, ["C"])})
    assert {c for c, _ in out} == {"incomparable"}, (out, vague)


@need_tools
@pytest.mark.parametrize("indent", [1, None])
@pytest.mark.parametrize("after", [
    {"t.json": {"A": INNER, "B": INNER}},  # 그 자리에서 고침
    {"t.json": {"A": INNER, "B": INNER}, "net/sg.json": {"N": "$C"}}])  # 그 자리에서 고치고, 상관없는 자원을 더함
def test_a_fix_inside_a_json_stack_is_confirmed(tmp_path, after, indent):
    out, vague = verdicts(tmp_path, "AWS-0107", {"t.json": stack({"A": WORLD, "B": INNER}, indent=indent)}, {k: stack(v, ["C"] if "$C" in v.values() else (), indent=indent) for k, v in after.items()})
    assert out == {("verified", None)}, (out, vague)


# ---- 6. 검토에서 나온 것: 위를 고치며 정말 고친 것까지 의심하게 된 자리(앞쪽), 비슷한데 아직 놓치던 모양(뒤쪽)
def sh(*args, given=None):
    return subprocess.run(args, input=given, capture_output=True, text=True, check=True).stdout


def halves(kind):
    """(개인키, 같은 열쇠의 공개키). 개인키의 본문에는 공개키와 같은 줄이 들어 있을 수 있다."""
    with tempfile.TemporaryDirectory() as d:
        if kind == "ec":
            key = sh("openssl", "ecparam", "-genkey", "-name", "prime256v1", "-noout")
            return key, sh("openssl", "ec", "-pubout", given=key)
        if kind == "pkcs8":
            key = sh("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048")
            (p := Path(d, "k")).write_text(key)
            p.chmod(0o600)
            return key, sh("ssh-keygen", "-y", "-f", str(p))
        sh("ssh-keygen", "-q", "-t", kind, *(["-b", "2048"] if kind == "rsa" else []), "-N", "", "-C", "deploy", "-f", d + "/k")
        return Path(d, "k").read_text(), Path(d, "k.pub").read_text()


@need_tools
@pytest.mark.parametrize("kind", ["rsa", "ed25519", "ec", "pkcs8"])
def test_the_public_half_is_not_a_leftover_of_the_private_key(tmp_path, kind):
    key, public = halves(kind)
    one, two, got = change(tmp_path, {"keys/id": key, "keys/id.pub": public, "a.txt": "x\n"}, {"a.txt": "y\n"}, ["keys/id"])
    assert two["secrets"]["source"] == [] and {x["change"] for x in got if x["finding"]["area"] == "source"} == {"verified"}


CI = {"c/Chart.yaml": CHART["c/Chart.yaml"], "c/templates/p.yaml": CHART["c/templates/p.yaml"].replace("image: x:1", "image: x:{{ .Values.image.tag }}") + "---\n{{ if .Values.ingress.enabled }}\napiVersion: v1\nkind: Service\nmetadata:\n  name: s\nspec:\n  ports: [{port: 80}]\n{{ end }}\n"}
VALUES = "image:\n  tag: \"%s\"\npod:\n  priv: %s\ningress:\n  enabled: true\n%s"
SOCK = "services:\n  proxy:\n    image: traefik:3\n%s"
RUN = "on: push\njobs:\n  d:\n    steps:\n    - run: %s\n"
STILL = {
    "노트북이 수백 개": ("B301", {"app/a.py": PICKLE, **{f"course/week{i:03d}/lecture_{i:03d}_exercise.ipynb": BOOK("import pickle, random\n", "pickle.load(open('f','rb'))\nrandom.random()\n", "assert 1\n") for i in range(350)}}, {"app/a.py": "import json\n"}),
    "명령은 이미지의 판만 바꿈": ("KSV-0017", {**CI, "c/values.yaml": VALUES % ("1.0", "true", ""), "deploy.sh": "helm upgrade a ./c --set image.tag=$GIT_SHA\n"}, {"c/values.yaml": VALUES % ("1.1", "false", "")}),
    "명령이 주는 값이 기본값과 같고, 이름만 같은 다른 값을 더함": ("KSV-0017", {**CI, "c/values.yaml": VALUES % ("1.0", "true", ""), "deploy.sh": "helm upgrade a ./c --set ingress.enabled=true\n"}, {"c/values.yaml": VALUES % ("1.0", "false", "metrics:\n  enabled: false\n")}),
    "따옴표 안의 TF_VAR": ("AWS-0180", {"main.tf": BY_VAR % "true", "ci.yml": RUN % 'echo "TF_VAR_p=true" >> "$GITHUB_ENV"'}, {"main.tf": BY_VAR % "false", "ci.yml": RUN % 'echo "TF_VAR_p=false" >> "$GITHUB_ENV"'}),
    "소켓을 지우고, 자료 폴더만 변수인 서비스를 더함": ("compose-docker-socket", {"compose.yml": SOCK % '    volumes: ["/var/run/docker.sock:/var/run/docker.sock"]\n'}, {"compose.yml": SOCK % '  db:\n    image: mysql:8\n    volumes: ["${DATA_DIR}:/var/lib/mysql"]\n'}),
    "TF_VAR_가 끝없이 이어진 파일": ("AWS-0180", {"main.tf": DBTF, "x.sh": "TF_VAR_a-" * 17_000}, {"main.tf": DBTF.replace("true", "false")}),
    "쉼표가 끝없이 이어진 파일": ("AWS-0180", {"main.tf": DBTF, "x.sh": "helm --set a" + "," * 900_000}, {"main.tf": DBTF.replace("true", "false")}),
}


@need_tools
@pytest.mark.parametrize("name", STILL)
def test_a_real_fix_is_still_confirmed(tmp_path, name):
    out, vague = verdicts(tmp_path, *STILL[name])
    assert out == {("verified", None)}, (out, str(vague)[:500])


def test_looking_for_leftovers_does_not_take_minutes(tmp_path):
    (tmp_path / "r").mkdir()
    row = "".join(f'"{WORD()}","{i}","x y"\n' for i in range(2000))
    for n in range(3):
        (tmp_path / "r" / f"{n}.csv").write_text(row * 200)  # 7MB씩
    (tmp_path / "ask").write_text(json.dumps({"key": "00" * 32, "tags": [], "raw": [[WORD(), "t"]]}))
    begin = time.monotonic()
    r = subprocess.run(["python3", "-I", str(Path(places.__file__).with_name("odd.py")), "words", str(tmp_path / "ask"), str(tmp_path / "r")], capture_output=True, text=True)
    assert r.returncode == 0 and time.monotonic() - begin < 8, (r.stderr[-300:], time.monotonic() - begin)


GH = "on: push\njobs:\n  d:\n    steps:\n    - uses: aws-actions/aws-cloudformation-github-deploy@v1\n      with:\n        name: a\n        template: t.yaml\n        parameter-overrides: %s\n"
NOT_YET = {
    "GitHub Actions에서 쉼표로 이어 준 값": ("AWS-0107", {"t.yaml": SAM % "0.0.0.0/0", ".github/workflows/d.yml": GH % '"Stage=prod,C=0.0.0.0/0"'}, {"t.yaml": SAM % "10.0.0.0/8"}),
    "앞에 ${{ }}가 있는 값": ("AWS-0107", {"t.yaml": SAM % "0.0.0.0/0", ".github/workflows/d.yml": GH % "Stage=${{ env.STAGE }},C=0.0.0.0/0"}, {"t.yaml": SAM % "10.0.0.0/8"}),
    "앞에 $(명령)이 있는 값": ("AWS-0107", {"t.yaml": SAM % "0.0.0.0/0", "deploy.sh": "aws cloudformation deploy --parameter-overrides Tag=$(git rev-parse HEAD) C=0.0.0.0/0\n"}, {"t.yaml": SAM % "10.0.0.0/8"}),
    "이름과 값을 두 줄로 적은 TF_VAR": ("AWS-0180", {"main.tf": BY_VAR % "true", "job.yaml": 'steps:\n- env:\n  - name: TF_VAR_p\n    value: "true"\n'}, {"main.tf": BY_VAR % "false"}),
    "디스크를 적지 않은 시작 템플릿으로": ("AWS-0131", {"web/main.tf": 'resource "aws_instance" "web" {\n  ami = "ami-1"\n}\n', "x.tf": "locals { a = 1 }\n"}, {"asg/lt.tf": 'resource "aws_launch_template" "web" {\n  image_id = "ami-1"\n}\n'}, ["web/main.tf"]),
    "%time 뒤의 코드": ("B301", {"app/a.py": PICKLE}, {"app/a.py": "import json\n", "notes/x.ipynb": BOOK("import pickle\n", "%time m = pickle.loads(x)\n")}),
    "?로 끝나는 주석이 붙은 코드": ("B301", {"app/a.py": PICKLE}, {"app/a.py": "import json\n", "notes/x.ipynb": BOOK("import pickle\n", "m = pickle.loads(x)  # safe?\n")}),
}


@need_tools
@pytest.mark.parametrize("name", NOT_YET)
def test_close_relatives_are_not_called_fixed(tmp_path, name):
    out, vague = verdicts(tmp_path, *NOT_YET[name])
    assert {c for c, _ in out} == {"incomparable"}, (out, vague)


@need_tools
@pytest.mark.parametrize("how", ["Git", "폴더"])
@pytest.mark.parametrize("shape", ["한 줄로", "들여 씀"])
def test_a_key_body_in_another_layout_is_still_a_key(tmp_path, shape, how):
    key = made("rsa")
    rows = key.splitlines()[1:]
    then = "KEY=" + "".join(rows[:-1]) + "\n" if shape == "한 줄로" else "key: |\n" + "".join(f"  {x}\n" for x in rows)
    got, _, _ = secrets_of(tmp_path, how, {"id.txt": key}, {"id.txt": then})
    assert "verified" not in got


@need_tools
@pytest.mark.parametrize("how", ["Git", "폴더"])
def test_a_value_split_with_two_kinds_of_quotes_is_still_there(tmp_path, how):
    w = WORD()
    got, _, _ = secrets_of(tmp_path, how, {"conf.py": f'db_password = "{w}"\n'}, {"conf.py": f"""t = "{w[:9]}" + '{w[9:]}'\n"""})
    assert "verified" not in got
