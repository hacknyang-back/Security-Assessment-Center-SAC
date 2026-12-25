"""네 번째 검토에서 나온 결함. 문제가 있던 자원이나 서비스가 그대로 있으면 그 안에서 고친 것으로 보고, 사라졌으면 옮긴 것이 아닌지 넓게 의심한다."""
import base64
import json
import os
import random
import subprocess
import time
import zipfile

import pytest
import yaml

from prism import findings as F, odd, places, scan as S, tools
from prism.mask import mask
from prism.scan import Scan
from tests.helpers import word as WORD
from tests.test_api import home, project, run_scan, wait, web  # noqa: F401
from tests.test_backup import bring
from tests.test_moved import states
from tests.test_outside import put, rows
from tests.test_real import by, semgrep
from tests.test_review import fake_key, git, new_repo
from tests.test_scan import KEY, need_tools
from tests.test_seen import COMPOSE, DBTF, OPEN, POD, SG, change, decide, real, scan  # noqa: F401

NO_VALUE, CALL = 'variable "p" {}\n', 'module "db" {\n  source = "./m"\n}\n'
PASSED = 'variable "public" {}\nmodule "db" {\n  source = "../../modules/db"\n  p      = var.public\n}\n'
REGISTRY = 'module "rds" {\n  source              = "terraform-aws-modules/rds/aws"\n  publicly_accessible = true\n}\n'
CFN = "AWSTemplateFormatVersion: '2010-09-09'\n%sResources:\n  G:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      GroupDescription: x\n      SecurityGroupIngress:\n      - IpProtocol: tcp\n        FromPort: 22\n        ToPort: 22\n        CidrIp: %s\n"
RUN = Scan.run_all  # run_scan이 시험 동안 바꿔 놓기 전의 것


@need_tools
@pytest.mark.parametrize("rule,before,after,gone", [
    ("AWS-0180", {"envs/prod/main.tf": PASSED.replace("  p      = var.public\n", ""), "modules/db/main.tf": DBTF}, {"envs/prod/main.tf": PASSED, "envs/prod/prod.tfvars": "public = true\n", "modules/db/main.tf": NO_VALUE + DBTF.replace("true", "var.p")}, []),
    ("AWS-0180", {"main.tf": CALL, "m/main.tf": DBTF}, {"m/main.tf": DBTF.replace("true", "data.aws_ssm_parameter.p.value")}, []),
    ("AWS-0180", {"main.tf": CALL, "m/main.tf": DBTF}, {"m/main.tf": DBTF.replace("true", 'yamldecode(file("c.yaml")).p'), "m/c.yaml": "p: true\n"}, []),
    ("AWS-0180", {"main.tf": CALL, "m/main.tf": DBTF}, {"main.tf": NO_VALUE + DBTF.replace("true", "var.p")}, ["m/main.tf"]),
    ("AWS-0180", {"infra/rds.tf": DBTF}, {"terraform/prod/rds.tf": REGISTRY}, ["infra/rds.tf"]),
    ("AWS-0080", {"main.tf": DBTF}, {"main.tf": 'variable "e" {}\nresource "aws_rds_cluster" "d" {\n  storage_encrypted = var.e\n}\n'}, []),
    ("DS-0001", {"Dockerfile": "FROM python:latest\nUSER a\n"}, {"docker/Dockerfile": "ARG BASE\nFROM ${BASE}\nUSER a\n"}, ["Dockerfile"]),
    ("AWS-0107", {"t.yaml": CFN % ("", "0.0.0.0/0")}, {"t.yaml": CFN % ("Parameters:\n  C:\n    Type: String\n", "!Ref C")}, []),
    ("AWS-0107", {"t.yaml": CFN % ("", "0.0.0.0/0")}, {"t.yaml": CFN % ("Parameters:\n  C:\n    Type: String\n    Default: 10.0.0.0/8\n", "!Ref C"), "params/prod.json": '[{"ParameterKey": "C", "ParameterValue": "0.0.0.0/0"}]\n'}, []),
    ("compose-db-port-published", {"compose.yml": COMPOSE}, {"compose.yml": COMPOSE.replace("  db:", "  mysql:").replace('"3306:3306"', '"${P}:3306"')}, [])])
def test_a_value_moved_far_away_is_not_fixed(tmp_path, rule, before, after, gone):
    one, _, got = change(tmp_path, before, after, gone)
    assert {x["change"] for x in got if x["finding"]["rule"] == rule and x["key"] in {f["key"] for f in one["findings"]}} == {"incomparable"}, [(x["change"], x.get("why")) for x in got]


VALUES = {  # 배포할 때 쓰는 값을 적은 파일. 점검기는 읽지 않고 기본값으로 본다: (규칙, 기본값을 적은 파일, 그 내용, 배포용 파일, 그 내용, 나쁜 값, 좋은 값, 나머지 파일)
    "tfvars": ("AWS-0180", "main.tf", 'variable "p" {\n  default = %s\n}\n' + DBTF.replace("true", "var.p"), "prod.tfvars", "p = %s\n", "true", "false", {}),
    "tfvars.json": ("AWS-0180", "main.tf", 'variable "p" {\n  default = %s\n}\n' + DBTF.replace("true", "var.p"), "prod.tfvars.json", '{"a": 1, "p": %s}', "true", "false", {}),
    "Terragrunt": ("AWS-0180", "db/main.tf", 'variable "p" {\n  default = %s\n}\n' + DBTF.replace("true", "var.p"), "live/prod/terragrunt.hcl", 'inputs = {\n  n = "a"\n  p = %s\n}\n', "true", "false", {}),
    "보안 그룹": ("AWS-0107", "main.tf", 'variable "c" {\n  default = ["%s"]\n}\n' + SG % "var.c", "prod.tfvars", 'c = ["%s"]\n', "0.0.0.0/0", "10.0.0.0/8", {}),
    "CloudFormation": ("AWS-0107", "t.yaml", CFN % ("Parameters:\n  C:\n    Type: String\n    Default: %s\n", "!Ref C"), "params/prod.json", '[{"ParameterKey": "C", "ParameterValue": "%s"}]\n', "0.0.0.0/0", "10.0.0.0/8", {}),
    "차트": ("KSV-0017", "c/values.yaml", "pod:\n  priv: %s\n", "envs/values-prod.yaml", "pod:\n  priv: %s\n", "true", "false",
           {"c/Chart.yaml": "apiVersion: v2\nname: a\nversion: 0.1.0\n", "c/templates/p.yaml": POD.format("a").replace("privileged: true", "privileged: {{ .Values.pod.priv }}")}),
}


@need_tools
@pytest.mark.parametrize("both", [False, True])
@pytest.mark.parametrize("name", VALUES)
def test_changing_only_the_default_is_not_fixing_it(tmp_path, name, both):
    """기본값만 고치고 배포할 때 쓰는 값은 그대로 두었다. 둘 다 고쳤을 때만 고친 것이다."""
    rule, a, base, b, real_, bad, good, rest = VALUES[name]
    _, two, got = change(tmp_path, rest | {a: base % bad, b: real_ % bad}, {a: base % good} | ({b: real_ % good} if both else {}))
    assert {x["change"] for x in got if x["finding"]["rule"] == rule} == {"verified" if both else "incomparable"}, two["input"]["vague"]


@need_tools
def test_a_chart_whose_real_values_are_elsewhere_is_not_a_fix(tmp_path):
    chart = {"c/Chart.yaml": "apiVersion: v2\nname: a\nversion: 0.1.0\n", "c/values.yaml": "priv: false\n", "c/values-prod.yaml": "priv: true\n", "c/templates/p.yaml": POD.format("a").replace("privileged: true", "privileged: {{ .Values.priv }}")}
    _, _, got = change(tmp_path, {"k8s/pod.yaml": POD.format("a")}, chart, ["k8s/pod.yaml"])
    assert {x["change"] for x in got if x["finding"]["rule"] == "KSV-0017"} == {"incomparable"}


@need_tools
def test_a_decision_inside_a_module_stays_with_its_resource(web, real, monkeypatch, tmp_path):  # noqa: F811
    """점검기는 모듈의 이름만 적는다. 첫째 DB를 지우면 둘째가 첫째의 자리에 온다."""
    two = lambda *names: "".join(DBTF.replace('"d"', f'"{n}"') for n in names)  # noqa: E731
    P, (one, after, _) = project(web), change(tmp_path, {"main.tf": CALL, "m/main.tf": two("dev", "prod")}, {"m/main.tf": two("prod", "stage")})
    run_scan(web, P, monkeypatch, one)
    decide(web, P, min((x for x in web("GET", f"{P}/findings?size=200")["rows"] if x["rule"] == "AWS-0180"), key=lambda x: x["line"]), "accepted")
    run_scan(web, P, monkeypatch, after)
    assert [s for _, s in states(web, P, "AWS-0180")] == ["open", "open"]


@need_tools
@pytest.mark.parametrize("rule,before,after", [
    ("AWS-0180", {"main.tf": DBTF}, {"main.tf": DBTF.replace("true", "false"), "provider.tf": 'variable "region" {}\nprovider "aws" {\n  region = var.region\n}\n'}),
    ("AWS-0180", {"main.tf": DBTF}, {"main.tf": DBTF.replace("true", "false"), "vpc.tf": 'module "vpc" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n'}),
    ("AWS-0180", {"main.tf": CALL, "m/main.tf": DBTF}, {"m/main.tf": DBTF.replace("true", "false"), "web/main.tf": NO_VALUE + 'resource "aws_instance" "w" {\n  monitoring = var.p\n}\n'}),
    ("compose-db-port-published", {"compose.yml": COMPOSE}, {"compose.yml": COMPOSE.replace('"3306:3306"', '"127.0.0.1:3306:3306"'), "sg.tf": (SG % "[aws_vpc.v.cidr_block]")}),
    ("sg-admin-open-to-world", {"main.tf": OPEN}, {"main.tf": SG % '["10.0.0.0/8"]', "alb.tf": (SG % "[var.office]").replace('"g"', '"alb"').replace("22", "443") + 'variable "office" {}\n'})])
def test_a_fix_in_place_is_confirmed(tmp_path, rule, before, after):
    _, _, got = change(tmp_path, before, after)
    assert {(x["change"], x.get("why")) for x in got if x["finding"]["rule"] == rule} == {("verified", None)}


@need_tools
def test_a_secret_that_was_only_committed_is_not_gone(web, real, monkeypatch, tmp_path):  # noqa: F811
    P, repo = project(web), new_repo(tmp_path / "r", {"README.md": "x"})
    (repo / ".env").write_text(f'aws_key = "{fake_key()}"\n')
    one = scan(repo)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "c")
    for r in (one, scan(repo)):
        run_scan(web, P, monkeypatch, r)
    assert {(x["area"], x["status"]) for x in web("GET", f"{P}/findings?size=200")["rows"]} == {("uncommitted", "incomparable"), ("source", "open"), ("history", "open")}


@need_tools
@pytest.mark.parametrize("kind", ["폴더", "zip", "커밋하지 않은 파일"])
@pytest.mark.parametrize("text", ['connect("db", "{}")\n', "url = 'mysql://app:{}@db/shop'\n", "# {}\n"])
def test_a_value_without_history_is_looked_for(web, real, monkeypatch, tmp_path, kind, text):  # noqa: F811
    """이력이 없는 자료에는 앞의 원문이 없다. 낱말마다 지문을 만들어 견준다. 정말 지웠을 때만 고친 것이다."""
    P, w, r, area = project(web), WORD(), tmp_path / "r", "uncommitted" if kind == "커밋하지 않은 파일" else "source"
    new_repo(r, {"README.md": "x"}) if area == "uncommitted" else r.mkdir()
    for n in range(4):
        (r / f"m{n}.py").write_text(f"x = {n}\n")

    def look(body, before):
        (r / "conf.py").write_text(body)
        if kind == "zip":
            with zipfile.ZipFile(tmp_path / "a.zip", "w") as z:
                for p in r.iterdir():
                    z.write(p, p.name)
        got = RUN(Scan(KEY, before=before), ("zip", str(tmp_path / "a.zip")) if kind == "zip" else ("folder", str(r)), None)
        run_scan(web, P, monkeypatch, got)
        return got
    one = look(f'db_password = "{w}"\n', {})
    before = {t: ("generic-api-key", False) for t in one["secrets"][area]}
    two = look(text.format(w), before)
    assert before and two["secrets"][area] == one["secrets"][area] and w not in json.dumps(two)
    look("import os\n", before)
    assert {x["status"] for x in web("GET", f"{P}/findings?size=200")["rows"] if x["category"] == "secret"} == {"verified"}


def old_way(report):
    """0.4.0이 만든 것과 같은 모양의 결과."""
    report = json.loads(json.dumps(report))
    for f in report["findings"]:
        f["key"] = f"trivy|{f['rule']}|config|{f['file']}|{f['line'] or ''}" if f["area"] == "config" else f["key"]
        for k in ("at", "twins", "detail", "block"):
            f.pop(k, None)
    for k in ("vague", "kept", "blind"):
        report["input"].pop(k, None)
    return report


HOST = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: a\nspec:\n  containers:\n  - name: a\n    image: x:1\n  volumes:\n  - name: v\n    hostPath:\n      path: {}\n"
PORT, BY_VAR = 'variable "port" {\n  default = %s\n}\n', (SG % '["0.0.0.0/0"]').replace("22", "var.port")
IAM = 'data "aws_iam_policy_document" "d" {\n  statement {\n    actions   = ["s3:*"]\n    resources = ["%s"]\n  }\n}\nresource "aws_iam_policy" "p" {\n  name   = "p"\n  policy = data.aws_iam_policy_document.d.json\n}\n'
CHART = {"c/Chart.yaml": "apiVersion: v2\nname: a\nversion: 0.1.0\n", "c/values.yaml": "dir: /data\n", "c/templates/p.yaml": HOST.replace("{}", "{{ .Values.dir }}")}


@need_tools
@pytest.mark.parametrize("rule,before,after,old", [
    ("KSV-0023", {"p.yaml": HOST.format("/data")}, {"p.yaml": HOST.format("/var/run/docker.sock")}, True),
    ("KSV-0023", {"p.json": json.dumps(yaml.safe_load(HOST.format("/data")), indent=1)}, {"p.json": json.dumps(yaml.safe_load(HOST.format("/var/run/docker.sock")), indent=1)}, False),
    ("AWS-0107", {"main.tf": PORT % 22 + BY_VAR}, {"main.tf": PORT % 3389 + BY_VAR}, False),
    ("AWS-0107", {"main.tf": PORT % 22 + BY_VAR, "terraform.tfvars": "port = 22\n"}, {"terraform.tfvars": "port = 3389\n"}, False),
    ("AWS-0107", {"main.tf": "locals {\n  port = 22\n}\n" + BY_VAR.replace("var.", "local.")}, {"main.tf": "locals {\n  port = 3389\n}\n" + BY_VAR.replace("var.", "local.")}, False),
    ("AWS-0107", {"main.tf": 'module "s" {\n  source = "./m"\n  port   = 22\n}\n', "m/main.tf": 'variable "port" {}\n' + BY_VAR}, {"main.tf": 'module "s" {\n  source = "./m"\n  port   = 3389\n}\n'}, False),
    ("AWS-0345", {"main.tf": IAM % "arn:aws:s3:::logs/*"}, {"main.tf": IAM % "*"}, False),
    ("KSV-0023", CHART, {"c/values.yaml": "dir: /var/run/docker.sock\n"}, False),
    ("compose-db-port-published", {"compose.yml": COMPOSE.replace('"3306:3306"', '"10.0.0.5:3306:3306"')}, {"compose.yml": COMPOSE}, False)])
def test_a_decision_is_asked_again_when_the_value_elsewhere_gets_worse(web, real, monkeypatch, tmp_path, rule, before, after, old):  # noqa: F811
    P, (one, two, _) = project(web), change(tmp_path, before, after)
    run_scan(web, P, monkeypatch, old_way(one) if old else one)
    mine = [x for x in web("GET", f"{P}/findings?size=200")["rows"] if x["rule"] == rule]
    assert mine
    for x in mine:
        decide(web, P, x, "accepted")
    run_scan(web, P, monkeypatch, two)
    assert {s for _, s in states(web, P, rule)} == {"open"}


PROBE = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n      - name: web\n        image: x:1\n        resources:\n          limits:\n            memory: 1Gi\n        ports:\n        - containerPort: 8080\n        readinessProbe:\n          httpGet:\n            path: /health\n            port: 8080\n"


@need_tools
@pytest.mark.parametrize("before,after", [
    ({"k.yaml": PROBE}, {"k.yaml": PROBE.replace("/health", "/healthz").replace("1Gi", "2Gi").replace("Port: 8080\n", "Port: 8080\n        - containerPort: 9090\n          name: m\n")}),
    ({"s3.tf": 'resource "aws_s3_bucket" "b" {\n  tags = {\n    a = "b"\n  }\n}\n'}, {"s3.tf": 'resource "aws_s3_bucket" "b" {\n  tags = {\n    a       = "b"\n    support = "team"\n  }\n}\n'}),
    ({"s.py": 'D = {\n    "password": "abc123",\n    "b": "x",\n}\n'}, {"s.py": 'D = {\n    "a": 1,\n    "password": "abc123",\n    "b": "y",\n}\n'})])
def test_a_decision_stays_when_something_else_changed(web, real, monkeypatch, tmp_path, before, after):  # noqa: F811
    P, (one, two, _) = project(web), change(tmp_path, before, after)
    run_scan(web, P, monkeypatch, one)
    mine = [x for x in web("GET", f"{P}/findings?size=200")["rows"] if x["area"] in ("config", "code")]
    for x in mine:
        decide(web, P, x, "accepted")
    run_scan(web, P, monkeypatch, two)
    left = [x["status"] for x in web("GET", f"{P}/findings?size=200")["rows"] if x["area"] in ("config", "code")]
    assert mine and left == ["accepted"] * len(mine)


def based(doc, uri):
    doc["runs"][0]["originalUriBaseIds"] = {"%SRCROOT%": {"uri": uri}}
    return doc


def told(web, P):  # noqa: F811
    return {x["file"]: (x["state"], x["review"]) for x in rows(web, P)}


def test_a_tool_run_in_the_same_folder_can_say_gone(web):  # noqa: F811
    """위치를 적지 않는 도구. 겹치는 것이 없으면 다른 폴더에서 돌린 것일 수 있어 앞의 것은 모른다고 하고, 이어지는 결과부터는 그 자리의 것을 없어졌다고 한다."""
    P = project(web)
    put(web, P, semgrep((0, "src/a.js", 3, False)))
    put(web, P, semgrep((1, "lib/b.js", 9, False)))
    assert told(web, P) == {"src/a.js": ("unknown", None), "lib/b.js": ("new", None)}
    put(web, P, semgrep((1, "lib/c.js", 2, False)))
    assert told(web, P)["lib/b.js"][0] == "gone"
    put(web, P, semgrep())
    assert {k: x for k, (x, _) in told(web, P).items()} == {"src/a.js": "unknown", "lib/b.js": "gone", "lib/c.js": "gone"}


def test_one_shared_line_does_not_make_two_services_one(web):  # noqa: F811
    P = project(web)
    put(web, P, based(semgrep((0, "src/server.js", 12, False), (1, "src/upload.js", 40, False), (2, "src/db.js", 7, False)), "file:///home/kim/orders/"))
    x = next(x for x in rows(web, P) if x["file"] == "src/server.js")
    web("POST", f"{P}/outside/findings/{x['id']}/review", json={"decision": "dismissed", "reason": "봄"})
    put(web, P, based(semgrep((0, "src/server.js", 12, False)), "file:///home/kim/payments/"))
    assert told(web, P) == {"src/server.js": ("remains", None), "src/upload.js": ("unknown", None), "src/db.js": ("unknown", None)}


def test_places_do_not_meet_after_a_restore(web):  # noqa: F811
    """자리의 이름이 실행 번호였을 때, 복원한 프로젝트의 자리가 그 뒤에 생긴 실행의 자리와 같아졌다."""
    P = project(web)
    put(web, P, based(semgrep((0, "src/app.js", 3, False), (1, "src/db.js", 9, False)), "file:///w/svc-a/"))
    put(web, P, based(semgrep((2, "lib/x.js", 5, False)), "file:///w/svc-b/"))
    from prism import db
    s = db.SessionLocal()
    homes = [r.home for r in s.query(db.ExtRun)]
    s.close()
    assert len(set(homes)) == 2 and all(len(h) == 16 for h in homes)
    Q = f"/api/projects/{bring(web, web('GET', f'{P}/backup').content)['id']}"
    for line in (1, 2):
        put(web, Q, based(semgrep((2, "cmd/y.js", line, False)), "file:///w/svc-c/"))
    assert told(web, Q)["src/app.js"][0] == told(web, Q)["src/db.js"][0] == "unknown"


@need_tools
def test_a_key_written_as_a_go_module_is_found(tmp_path):
    h = lambda: base64.b64encode(os.urandom(32)).decode()  # noqa: E731
    text = "".join(f"cloud.google.com/go/m{n} v1.{n}.0 h1:{h()}\n" for n in range(700))
    for name in ("go.sum", "backup.go.sum"):
        r = scan(new_repo(tmp_path / name, {name: text + f"example.com/{fake_key()} v1.0.0 h1:{h()}\n"}))
        assert len(r["secrets"]["source"]) >= 1 and len(r["secrets"]["history"]) >= 1
        if name == "go.sum":  # 체크섬은 몇 건이든 비밀값이 아니다
            assert len(r["secrets"]["source"]) == len(r["secrets"]["history"]) == 1 and {f["rule"] for f in by(r, "source") if not f["aside"]} == {"aws-access-token"}


@pytest.mark.parametrize("name", ["postgres_pass", "RABBITMQ_DEFAULT_PASS", "wp_pass", "service_pass", "new_pass"])
def test_passwords_are_masked_whatever_comes_before(name):
    assert "Winter2026" not in mask(f"{name} = 'Winter2026!shop'")
    assert mask("first_pass = compute_all()") == "first_pass = compute_all()"


@need_tools
@pytest.mark.parametrize("code", ["utf-8", "utf-16", "utf-16-le", "utf-16-be"])
def test_a_deleted_secret_file_is_found_in_history_by_its_name(tmp_path, code):
    """Windows의 PowerShell에서 kubectl … > secret.yaml로 만든 파일. 이름을 보는 규칙은 이력에서도 원래 이름이 있어야 걸린다."""
    value = base64.b64encode(f"mysql://app:{WORD()}@db/shop".encode()).decode()
    repo = new_repo(tmp_path / "r", {"a.py": "x = 1\n"})
    (repo / "secret.yaml").write_bytes(f"# 가게\napiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ndata:\n  DATABASE_URL: {value}\n".encode(code))
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "1")
    one = scan(repo)
    git(repo, "rm", "-q", "secret.yaml")
    git(repo, "commit", "-qm", "2")
    two = scan(repo)
    assert [len(r["secrets"][a]) for r in (one, two) for a in ("source", "history")] == [1, 1, 0, 1]


def test_ten_thousand_vanished_findings_are_compared_quickly():
    spots = "\n".join(f"tf\tb.tf\tvar.v{n} (x_y)\t1\tis:x_y.b{n}" for n in range(3300))
    base = {"areas": {"config": {"status": "ok", "tool": "trivy", "version": "1"}}, "secrets": {}, "rules_version": "1"}
    old = base | {"findings": [{"key": f"k{n}", "rule": "AWS-0180", "area": "config", "category": "config", "file": "a.tf", "resource": f"aws_db_instance.d{n}"} for n in range(10_000)], "input": {"vague": "", "source": {"root": "a"}}}
    t = time.monotonic()
    got = F.compare(old, base | {"findings": [], "input": {"vague": spots, "kept": places.note("b.tf"), "source": {"root": "a"}}})
    assert time.monotonic() - t < 3 and {x["change"] for x in got} == {"incomparable"}  # 같은 폴더의 새 자원으로 옮겼을 수 있다


def test_memory_of_a_child_made_by_another_thread_is_counted(tmp_path):
    code = "import subprocess, sys, threading, time\nt = threading.Thread(target=lambda: subprocess.run([sys.executable, '-c', 'import time; x = bytearray(200 << 20); time.sleep(20)']))\nt.start()\ntime.sleep(20)\n"
    p = subprocess.Popen([os.sys.executable, "-c", code], start_new_session=True)
    try:
        until = time.monotonic() + 15
        while tools._used(p.pid) < 200 << 20 and time.monotonic() < until:
            time.sleep(0.1)
        assert tools._used(p.pid) >= 200 << 20
    finally:
        tools._kill(p)


def test_scanner_settings_count_toward_the_limits(tmp_path, monkeypatch):
    monkeypatch.setattr(S, "MAX_TOTAL", 1 << 20)
    tree = S.Tree(tmp_path / "t" / "t")
    assert tree.allow("a/.bandit", 600_000)
    with pytest.raises(S.Stop):
        tree.allow("b/.bandit", 600_000)
    assert S.Tree(tmp_path / "u" / "t").allow(".bandit", S.MAX_FILE + 1) is None


@need_tools
def test_scanner_settings_inside_a_zip_are_read(tmp_path):
    with zipfile.ZipFile(tmp_path / "a.zip", "w") as z:
        z.writestr("shop/a.py", "x = 1\n")
        z.writestr("shop/.bandit", f'key = "{fake_key()}"\n')
    r = Scan(KEY).run_all(("zip", str(tmp_path / "a.zip")), None)
    assert len(r["secrets"]["source"]) == 1 and r["input"]["source"]["ignored_config"] == [".bandit"]


@pytest.mark.parametrize("text,code", [("# 가게\nkey = 1\n" * 9, "utf-16-le"), ("# 一\nkey = 1\n" * 9, "utf-16-be"), ("key = 1\n" * 9, "utf-32-le")])
def test_wide_text_without_a_mark_is_recognised(text, code):
    assert odd.wide(text.encode(code)) == code and odd.wide(random.Random(1).randbytes(8192)) is None and odd.wide(b"\x7fELF" + bytes(900) + b"abc\0" * 50) is None


@need_tools
def test_asking_again_after_a_restore_is_only_for_changed_code(web, real, monkeypatch, tmp_path):  # noqa: F811
    """내용의 표시는 프로젝트의 키로 만든다. 복원하면 키가 달라져, 바뀐 것이 없는데도 모든 결정을 다시 물었다."""
    P, repo = project(web), new_repo(tmp_path / "r", {"p.yaml": HOST.format("/data")})
    run_scan(web, P, monkeypatch, scan(repo))
    for x in web("GET", f"{P}/findings?size=200")["rows"]:
        decide(web, P, x, "accepted")
    Q = f"/api/projects/{bring(web, web('GET', f'{P}/backup').content)['id']}"
    other = json.loads(json.dumps(scan(repo)))
    for f in other["findings"]:
        f["detail"] = "f" * 16
    run_scan(web, Q, monkeypatch, other)
    assert {x["status"] for x in web("GET", f"{Q}/findings?size=200")["rows"]} == {"accepted"}


@pytest.mark.parametrize("uri", ["file:///src/", "file:///github/workspace"])
def test_a_place_everyone_uses_is_not_the_same_place(web, uri):  # noqa: F811
    """컨테이너 안의 위치는 어느 저장소든 /src다. 다른 서비스의 결과를 넣었다고 앞 서비스의 문제가 없어진 것은 아니다."""
    P = project(web)
    put(web, P, based(semgrep((0, "api/a.js", 3, False), (1, "api/b.js", 9, False)), uri))
    put(web, P, based(semgrep((2, "web/c.js", 5, False)), uri))
    assert told(web, P) == {"api/a.js": ("unknown", None), "api/b.js": ("unknown", None), "web/c.js": ("new", None)}
    Q = project(web, "둘")  # 겹치는 것이 있으면 같은 자리다
    put(web, Q, based(semgrep((0, "api/a.js", 3, False), (1, "api/b.js", 9, False), (2, "api/c.js", 5, False)), uri))
    put(web, Q, based(semgrep((0, "api/a.js", 3, False), (1, "api/b.js", 9, False)), uri))
    assert told(web, Q)["api/c.js"][0] == "gone"


ELSEWHERE = {
    "ci.yml": (".github/workflows/ci.yml", "jobs:\n  t:\n    steps:\n      - run: pip install flask==2.0.0\n"), "셸": ("setup.sh", "#!/bin/sh\npip3 install --quiet 'flask==2.0.0'\n"), "Makefile": ("Makefile", "dev:\n\tpip install flask==2.0.0\n"),
    "Ansible": ("site.yml", "- hosts: all\n  tasks:\n    - name: x\n      ansible.builtin.pip:\n        name: flask==2.0.0\n"), "Ansible 목록": ("site.yml", "- hosts: all\n  tasks:\n    - pip:\n        name:\n          - six\n          - flask==2.0.0\n"),
    "tox": ("tox.ini", "[testenv]\ndeps =\n    pytest\n    py312: flask==2.0.0\n"), "nox": ("noxfile.py", "import nox\n@nox.session\ndef t(s):\n    s.install('flask==2.0.0')\n"),
    "PEP 723": ("run.py", "# /// script\n# dependencies = [\n#   \"flask==2.0.0\",\n# ]\n# ///\nimport flask\n")}


@need_tools
@pytest.mark.parametrize("name", ELSEWHERE)
def test_a_dependency_moved_into_a_script_is_not_fixed(tmp_path, name):
    rel, body = ELSEWHERE[name]
    _, two, got = change(tmp_path, {"requirements.txt": "flask==2.0.0\nidna==3.7\n"}, {"requirements.txt": "idna==3.7\n", rel: body})
    mine = [x for x in got if x["finding"]["area"] == "deps" and x["finding"].get("package") == "flask"]
    assert mine and {x["change"] for x in mine} == {"incomparable"}, two["areas"]["deps"]["gaps"]


def test_scripts_without_packages_leave_no_gap():
    from prism import deps
    for rel, body in {"a.sh": "pip install -r requirements.txt\napt-get install nginx\n", "d.sh": "pip install pip  # Node 25+는 corepack이 없음\n", "b.yml": "steps:\n  - run: pip install --upgrade pip\n  - run: npm ci\n", "tox.ini": "[testenv]\ndeps = -r requirements.txt\n", "k.yaml": "pip: x\nname: y\n",
                      "c.py": "def install(x):\n    return x\n"}.items():
        assert deps.scattered(rel, body) == [], rel
    t = time.monotonic()
    for body in (" " * 200_000 + "x", "pip:\n" * 50_000, "  pip:\n   name:\n    - a\n" * 30_000, "pip install " + "-a " * 100_000, "# /// script\n" * 50_000):
        for rel in ("a.yml", "tox.ini", "noxfile.py", "a.sh"):
            deps.scattered(rel, body)
    assert time.monotonic() - t < 20


@need_tools
@pytest.mark.parametrize("name,rule", [("terraform.tfvars", "AWS-0180"), ("c/values-prod.yaml", "KSV-0017")])
def test_a_value_that_is_not_committed_is_noticed(tmp_path, name, rule):
    """비밀값이 든 tfvars는 커밋하지 않는 일이 많다. 점검기는 커밋한 것만 보므로 기본값이 안전하면 문제가 없다고 한다."""
    chart = {"c/Chart.yaml": "apiVersion: v2\nname: a\nversion: 0.1.0\n", "c/templates/p.yaml": POD.format("a").replace("privileged: true", "privileged: {{ .Values.p }}")}
    files = {"main.tf": 'variable "p" {\n  default = %s\n}\n' + DBTF.replace("true", "var.p")} if rule == "AWS-0180" else {**chart, "c/values.yaml": "p: %s\n"}
    repo = new_repo(tmp_path / "r", {k: v.replace("%s", "true") for k, v in files.items()})
    (repo / name).write_text("p = true\n" if rule == "AWS-0180" else "p: true\n")
    one = scan(repo)
    for k, v in files.items():
        (repo / k).write_text(v.replace("%s", "false"))
    git(repo, "add", *files)
    git(repo, "commit", "-qm", "2")
    two = scan(repo)
    assert {x["change"] for x in F.compare(one, two) if x["finding"]["rule"] == rule} == {"incomparable"}
    (repo / name).write_text("p = false\n" if rule == "AWS-0180" else "p: false\n")
    assert {x["change"] for x in F.compare(one, scan(repo)) if x["finding"]["rule"] == rule} == {"verified"}


@need_tools
def test_the_server_gives_the_scan_what_was_found_before(web, home, real):  # noqa: F811
    """앞의 시험은 앞에서 찾은 값의 지문을 손으로 넘긴다. 서버가 정말 넘기는지는 처음부터 끝까지 돌려 본다."""
    P, w, d = project(web), WORD(), home.parent / "projects/shop"
    for text, want in ((f'db_password = "{w}"\n', "open"), (f'connect("db", "{w}")\n', "open"), (f'connect("db", "{w}")\n', "open"), ("import os\n", "verified")):
        (d / "conf.py").write_text(text)
        assert wait(web, P, web("POST", f"{P}/scans", data={"mode": "folder", "path": str(d)})["id"])["status"] in ("ok", "partial")
        got = {x["rule"]: x["status"] for x in web("GET", f"{P}/findings?size=200")["rows"] if x["category"] == "secret" and x["area"] == "source" and x["file"] == "conf.py"}
        assert set(got.values()) == {want}, (text[:12], got)


# 다섯 번째 검토: 자원은 그대로 있는데, 값이 그 자원의 밖에서 "모름"이 된 경우
SSM = 'data "aws_ssm_parameter" "p" {\n  name = "x"\n}\n'
DB = lambda p: DBTF.replace("true", p)  # noqa: E731
CHART = {"c/Chart.yaml": "apiVersion: v2\nname: a\nversion: 0.1.0\n", "c/values-prod.yaml": "priv: true\n"}
TWO_CFN = "AWSTemplateFormatVersion: '2010-09-09'\n{}Resources:\n{}"
GROUP = "  {}:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      GroupDescription: x\n      SecurityGroupIngress:\n      - IpProtocol: tcp\n        FromPort: 22\n        ToPort: 22\n        CidrIp: {}\n"
DB_CFN = "  D:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      PubliclyAccessible: {}\n"
STILL = {
    "보안 그룹 변수의 기본값을 지움": ("AWS-0107", {"main.tf": 'variable "c" {\n  default = ["0.0.0.0/0"]\n}\n' + SG % "var.c"}, {"main.tf": 'variable "c" {}\n' + SG % "var.c"}),
    "locals를 변수로": ("AWS-0107", {"main.tf": 'locals {\n  c = ["0.0.0.0/0"]\n}\n' + SG % "local.c"}, {"main.tf": 'variable "c" {}\nlocals {\n  c = var.c\n}\n' + SG % "local.c"}),
    ".tofu의 변수로": ("AWS-0107", {"main.tofu": OPEN}, {"main.tofu": 'variable "c" {}\n' + SG % "var.c"}),
    "모듈에 넘기는 locals": ("AWS-0180", {"main.tf": 'locals {\n  p = true\n}\nmodule "db" {\n  source = "./m"\n  p = local.p\n}\n', "m/main.tf": NO_VALUE + DB("var.p")}, {"main.tf": SSM + 'locals {\n  p = data.aws_ssm_parameter.p.value\n}\nmodule "db" {\n  source = "./m"\n  p = local.p\n}\n'}),
    "모듈의 output": ("AWS-0180", {"main.tf": DBTF}, {"main.tf": 'module "cfg" {\n  source = "./cfg"\n}\n' + DB("module.cfg.p"), "cfg/main.tf": SSM + 'output "p" {\n  value = data.aws_ssm_parameter.p.value\n}\n'}),
    "모르는 환경 이름으로 고름": ("AWS-0180", {"main.tf": 'variable "environment" {}\nlocals {\n  environment = var.environment\n}\n' + DBTF}, {"main.tf": 'variable "environment" {}\nlocals {\n  environment = var.environment\n}\n' + DB('local.environment != "prod"')}),
    "heredoc 안의 /* 뒤": ("AWS-0180", {"main.tf": 'resource "aws_instance" "w" {\n  user_data = <<-EOF\n    ls /var/lib/apt/lists/*\n  EOF\n}\n' + DBTF}, {"main.tf": NO_VALUE + 'resource "aws_instance" "w" {\n  user_data = <<-EOF\n    ls /var/lib/apt/lists/*\n  EOF\n}\n' + DB("var.p")}),
    "문자열 안의 }": ("AWS-0180", {"main.tf": DBTF.replace("  pub", '  parameter_group_name = "a}"\n  pub')}, {"main.tf": NO_VALUE + DB("var.p").replace("  pub", '  parameter_group_name = "a}"\n  pub')}),
    "규칙만 모듈로": ("AWS-0104", {"main.tf": OPEN.replace("ingress", "egress")}, {"main.tf": 'variable "c" {}\nresource "aws_security_group" "g" {\n  description = "x"\n}\nmodule "r" {\n  source = "./r"\n  c = var.c\n}\n', "r/main.tf": 'variable "c" {}\nresource "aws_security_group_rule" "e" {\n  type = "egress"\n  from_port = 0\n  to_port = 0\n  protocol = "-1"\n  cidr_blocks = var.c\n}\n'}),
    "포트만 다른 Compose 파일로": ("compose-db-port-published", {"compose.yml": COMPOSE}, {"compose.yml": COMPOSE.replace('    ports: ["3306:3306"]\n', ""), "compose.override.yml": 'services:\n  db:\n    ports: ["3306:${P}"]\n'}),
    "포트만 이름이 다른 파일로": ("compose-db-port-published", {"compose.yml": COMPOSE}, {"compose.yml": COMPOSE.replace('    ports: ["3306:3306"]\n', ""), "deploy/prod.yml": COMPOSE}),
    "문서 하나만 차트로": ("KSV-0017", {"k.yaml": POD.format("a") + "---\n" + POD.format("b").replace("true", "false")}, {"k.yaml": POD.format("b").replace("true", "false"), **CHART, "c/values.yaml": "priv: false\n", "c/templates/p.yaml": POD.format("a").replace("true", "{{ .Values.priv }}")}),
    "차트의 도우미": ("KSV-0017", {**CHART, "c/values.yaml": "priv: true\n", "c/templates/p.yaml": POD.format("a").replace("true", '{{ include "a.priv" . }}'), "c/templates/_helpers.tpl": '{{- define "a.priv" -}}\n{{ .Values.priv }}\n{{- end -}}\n'}, {"c/values.yaml": "priv: false\n"}),
    "CloudFormation 자원 하나만": ("AWS-0107", {"t.yaml": TWO_CFN.format("", GROUP.format("A", "0.0.0.0/0") + GROUP.format("B", "10.0.0.0/8"))}, {"t.yaml": TWO_CFN.format("", GROUP.format("B", "10.0.0.0/8")), "net/sg.yaml": TWO_CFN.format("Parameters:\n  C:\n    Type: String\n", GROUP.format("A", "!Ref C"))}),
    "CloudFormation의 표": ("AWS-0180", {"t.yaml": TWO_CFN.format("", DB_CFN.format("true"))}, {"t.yaml": TWO_CFN.format("Mappings:\n  M:\n    prod:\n      p: true\n", DB_CFN.format("!FindInMap [M, prod, p]"))}),
    "kustomization에 바로 적은 조각": ("KSV-0017", {"base/p.yaml": POD.format("a")}, {"base/p.yaml": POD.format("a").replace("true", "false"), "prod/kustomization.yaml": "resources: [../base]\npatches:\n- patch: |-\n    apiVersion: v1\n    kind: Pod\n    metadata:\n      name: a\n    spec:\n      containers:\n      - name: a\n        securityContext:\n          privileged: true\n"}),
}


@need_tools
@pytest.mark.parametrize("name", STILL)
def test_a_value_that_became_unknown_outside_the_resource_is_not_fixed(tmp_path, name):
    rule, before, after = STILL[name]
    one, two, got = change(tmp_path, before, after)
    old = {f["key"] for f in one["findings"]}
    assert {x["change"] for x in got if x["finding"]["rule"] == rule and x["key"] in old} == {"incomparable"}, two["input"]["vague"]


@need_tools
@pytest.mark.parametrize("before,after", [
    ('locals {\n  c = ["0.0.0.0/0"]\n}\n' + SG % "local.c", 'locals {\n  c = ["10.0.0.0/8"]\n}\n' + SG % "local.c"),
    ('variable "c" {\n  default = ["0.0.0.0/0"]\n}\n' + SG % "var.c", 'variable "c" {\n  default = ["10.0.0.0/8"]\n}\n' + SG % "var.c"),
    (OPEN, 'variable "env" {}\nlocals {\n  tags = { env = var.env }\n}\n' + SG.replace("  ingress {", "  tags = local.tags\n  ingress {") % '["10.0.0.0/8"]'),
    (OPEN, 'variable "office" {}\n' + (SG % "[var.office]").replace("22", "443"))])
def test_a_security_group_that_is_really_fixed_is_confirmed(tmp_path, before, after):
    _, two, got = change(tmp_path, {"main.tf": before}, {"main.tf": after})
    assert {x["change"] for x in got if x["finding"]["rule"] == "AWS-0107"} == {"verified"}, two["input"]["vague"]


def test_terraform_text_is_read_without_its_comments():
    for text, want in {'a = "x # y" # z\n': 'a = "x # y" \n', 'a = "${replace(b, "https://", "")}" // c\nd = 1\n': 'a = "${replace(b, "https://", "")}" \nd = 1\n', "a = <<-EOF\n  # keep /*\n  EOF\nb = 1 # c\n": "a = <<-EOF\n  # keep /*\n  EOF\nb = 1 \n",
                       "/* a\nb */ c = 1\n": "\n c = 1\n", "a = 1 /* b\nc = 2\n": "a = 1 /* b\nc = 2\n", 'a = "}"\n': 'a = ""\n', 'a = "{}"\n': 'a = "{}"\n', "a = <<EOF\nb = 1 # c\n": "a = <<EOF\nb = 1 \n"}.items():
        assert places.plain(text) == want
    t = time.monotonic()
    for text in ("/*" * 500_000, '"{' * 500_000, '"${' * 300_000, "".join(f"a = <<E{i}\n" for i in range(80_000)), '"' * 1_000_000):
        places.plain(text)
    assert time.monotonic() - t < 15


@need_tools
def test_a_resource_is_named_right_below_long_comments(tmp_path):
    """자원의 위치를 주석을 뺀 글에서 세고 원문의 줄과 견주면, 다른 자원의 이름이 붙는다."""
    r = scan(new_repo(tmp_path / "r", {"main.tf": "# 설명\n" * 60 + DBTF + "# 설명\n" * 60 + OPEN}))
    assert {f["rule"]: f["block"] for f in r["findings"] if f["rule"] in ("AWS-0180", "AWS-0107")} == {"AWS-0180": "aws_db_instance.d", "AWS-0107": "aws_security_group.g"}


@need_tools
@pytest.mark.parametrize("shape", ['P: ${{P:-{}}}\n', "mysqldump -uapp -p{} shop\n", "비밀번호는 {}입니다\n", "The login is app and {}.\n", 'h = "Basic-{}"\n'])
@pytest.mark.parametrize("commit", [False, True])
def test_a_value_with_letters_around_it_is_still_there(tmp_path, shape, commit):
    w, r = WORD(), new_repo(tmp_path / "r", {"m.py": "x = 1\n"}) if commit else tmp_path / "r"
    r.mkdir(exist_ok=True)
    (r / "a.txt").write_text(f'db_password = "{w}"\n')
    one = scan(r)
    area = "uncommitted" if commit else "source"
    assert one["secrets"][area] == [S.tag(KEY, w)]
    (r / "a.txt").write_text(shape.format(w))
    two = Scan(KEY, before={S.tag(KEY, w): ("generic-api-key", False)}).run_all(("folder", str(r)), None)
    assert two["secrets"][area] == [S.tag(KEY, w)]
    assert "verified" not in {x["change"] for x in F.compare(one, two) if x["finding"]["category"] == "secret"}


@need_tools
def test_every_leftover_value_in_one_file_is_found(tmp_path):
    """한 파일에서 200줄까지만 찾으면, 그 뒤에 남은 값이 '고쳐짐'이 된다."""
    many, last = [WORD() for _ in range(230)], WORD()
    _, two, got = change(tmp_path, {"a.py": "".join(f'api_token = "{w}"\n' for w in [*many, last])}, {"a.py": "".join(f'add("u", "{w}")\n' for w in [*many, last])})
    assert S.tag(KEY, last) in two["secrets"]["source"]
    assert "verified" not in {x["change"] for x in got if x["finding"]["category"] == "secret" and x["finding"]["area"] == "source"}


ASIDE = {"setup.sh": "sudo -S pip install flask <<< {}\necho 'pip install flask' then log in with {}\n", "noxfile.py": "import nox\ndef t(s):\n    s.install('flask', env={{'TWINE_PASS': '{}'}})\n", "site.yml": "- pip:\n    name: flask --proxy-pass {}\n",
         "ci.yml": 'run: {{run: "npm install flask", env: {{PW: "{}"}}}}\n', "Dockerfile": "FROM x:1\nUSER a\nRUN pip install -qU flask <<< {}\n"}


def test_words_beside_an_install_command_are_never_kept(web, home, real):  # noqa: F811
    """설치 명령 옆의 낱말은 패키지가 아니라 비밀번호일 수 있다. 앞에서 패키지로 알려진 이름만 남긴다."""
    P, w, d = project(web), WORD(), home.parent / "projects/shop"
    (d / "requirements.txt").write_text("flask==2.0.0\nidna==3.7\n")
    for f, text in ASIDE.items():
        (d / f).write_text(text.format(w, w))
    for pins in ("flask==2.0.0\nidna==3.7\n", "idna==3.7\n"):
        (d / "requirements.txt").write_text(pins)
        assert wait(web, P, web("POST", f"{P}/scans", data={"mode": "folder", "path": str(d)})["id"])["status"] in ("ok", "partial")
    kept = b"".join(p.read_bytes() for p in home.rglob("*") if p.is_file())
    assert w.encode() not in kept
    assert {x["status"] for x in web("GET", f"{P}/findings?size=200")["rows"] if x["area"] == "deps" and x.get("package") == "flask"} == {"incomparable"}


def test_a_hash_inside_quotes_is_not_a_comment():
    from prism import deps
    assert deps.installs("FROM x\nRUN sed -i 's/ #deb/deb/' /etc/apt/a && pip install flask # six\n") == ["flask"]


@pytest.mark.parametrize("uri", ["file:///home/vsts/work/1/s/", "file:///D:/a/1/s/"])
def test_the_folder_of_a_build_service_is_not_the_same_place(web, uri):  # noqa: F811
    P = project(web)
    put(web, P, based(semgrep((0, "api/a.js", 3, False), (1, "api/b.js", 9, False)), uri))
    put(web, P, based(semgrep((2, "web/c.js", 5, False)), uri))
    assert told(web, P) == {"api/a.js": ("unknown", None), "api/b.js": ("unknown", None), "web/c.js": ("new", None)}
