"""사라진 발견은 그 자리를 정말 다시 보았을 때만 '재점검으로 확인됨'이다(v0.5.0의 재검토에서 나온 결함).
고치지 않고 옮기거나 다르게 적기만 한 것을 고쳤다고 하면, 위험이 남은 채 할 일에서 사라진다."""
import json
import os
import re
import secrets
import time
import zipfile

import pytest

from prism import cloud, collect_cloud, deps, outside, tools
from prism import findings as F
from prism.mask import mask, mask_path
from prism.scan import Scan
from tests.test_api import home, project, run_scan, web  # noqa: F401
from tests.test_e2e import REAL
from tests.test_outside import put, rows
from tests.test_real import BAD, RULES, by, outside_trust, places, semgrep
from tests.test_review import KEY, fake_key, git, new_repo
from tests.test_scan import need_tools


@pytest.fixture
def real(home):  # noqa: F811
    """웹의 시험은 빈 데이터 폴더를 쓴다. 진짜 점검기를 이어 준다."""
    for d in ("tools", "trivy-cache"):
        (home / d).symlink_to(REAL / d)


def scan(root):
    return Scan(KEY).run_all(("folder", str(root)), None)


def change(tmp_path, before, after, gone=()):
    """저장소를 점검하고, 바꾸고, 다시 점검한다. 반환: (앞, 뒤, {(파일, 규칙): 바뀐 것})."""
    repo = new_repo(tmp_path / "r", before)
    one = scan(repo)
    for f in gone:
        (repo / f).unlink()
    for f, text in after.items():
        (repo / f).parent.mkdir(parents=True, exist_ok=True)
        (repo / f).write_text(text)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "c2")
    two = scan(repo)
    return one, two, F.compare(one, two)


DBTF = 'resource "aws_db_instance" "d" {\n  publicly_accessible = true\n}\n'
SG = 'resource "aws_security_group" "g" {\n  description = "x"\n  ingress {\n    description = "x"\n    from_port   = 22\n    to_port     = 22\n    protocol    = "tcp"\n    cidr_blocks = %s\n  }\n}\n'
OPEN = SG % '["0.0.0.0/0"]'
PICKLE = "import pickle\npickle.loads(x)\n"
PINS = "flask==2.0.0\njinja2==2.0\n"
POM = "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>p</artifactId><version>1</version>%s<dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId>" \
    "<version>%s</version></dependency></dependencies></project>"
SPRING = "<parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>2.5.0</version></parent>"
POD = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {0}\nspec:\n  containers:\n  - name: {0}\n    image: x:1\n    securityContext:\n      privileged: true\n"
COMPOSE = "services:\n  db:\n    image: mysql:8\n    ports: [\"3306:3306\"]\n    environment:\n      MYSQL_ROOT_PASSWORD: root1234\n"
MOVED = {  # 이름: (영역, 앞, 뒤, 지운 파일). 어느 것도 고친 것이 아니다
    "맨 위의 dev 폴더로": ("config", {"main.tf": "locals { a = 1 }\n", "infra/main.tf": DBTF}, {"dev/main.tf": DBTF}, ["infra/main.tf"]),
    ".github 폴더로": ("code", {"a.py": "x = 1\n", "scripts/x.py": PICKLE}, {".github/scripts/x.py": PICKLE}, ["scripts/x.py"]),
    "이름에 .py가 없는 실행 파일로": ("code", {"a.py": "x = 1\n", "x.py": PICKLE}, {"bin/x": "#!/usr/bin/env python3\n" + PICKLE}, ["x.py"]),
    "노트북으로": ("code", {"a.py": "x = 1\n", "x.py": PICKLE}, {"x.ipynb": '{"cells": []}'}, ["x.py"]),
    "requirements의 이름을 바꿈": ("deps", {"requirements.txt": PINS}, {"requirements.lock": PINS}, ["requirements.txt"]),
    "다른 이름의 목록으로": ("deps", {"requirements.txt": PINS}, {"reqs.txt": PINS}, ["requirements.txt"]),
    "Dockerfile에서 바로 설치": ("deps", {"requirements.txt": PINS}, {"Dockerfile": "FROM python:3.12\nRUN pip install --no-cache-dir 'flask==2.0.0' \\\n  jinja2\n"}, ["requirements.txt"]),
    "맨 위의 패키지만 범위로": ("deps", {"requirements.txt": PINS}, {"requirements.txt": "flask>=2.0.0\n"}, []),
    "받지 않는 pom에 맡김": ("deps", {"pom.xml": POM % ("", "2.14.1")}, {"pom.xml": POM % (SPRING, "${log4j2.version}")}, []),
    "버전 범위": ("deps", {"pom.xml": POM % ("", "2.14.1")}, {"pom.xml": POM % ("", "[2.14,2.15)")}, []),
    "받지 않는 모듈로": ("config", {"main.tf": DBTF}, {"main.tf": 'module "db" {\n  source  = "terraform-aws-modules/rds/aws"\n  version = "5.0"\n}\n'}, []),
    "값을 모르는 변수로": ("config", {"main.tf": OPEN}, {"main.tf": 'variable "c" {}\n' + SG % "var.c"}, []),
    "배포할 때 고르는 값으로": ("rules", {"main.tf": OPEN}, {"main.tf": 'variable "c" {\n  default = ["10.0.0.0/8"]\n}\n' + SG % "var.c", "prod.tfvars": 'c = ["0.0.0.0/0"]\n'}, []),
    "Dockerfile의 이름을 바꿈": ("config", {"Dockerfile": "FROM python:latest\n", "b/Dockerfile": "FROM alpine:3.20\n"}, {"Dockerfile-prod": "FROM python:latest\n"}, ["Dockerfile"]),
    "차트 밖의 파일이 깨짐": ("config", {"Chart.yaml": "apiVersion: v2\nname: a\nversion: 0.1.0\n", "templates/a.yaml": POD.format("a"), "deploy/b.yaml": POD.format("b")}, {"deploy/b.yaml": POD.format("b") + "<<<<<<< HEAD\n - [\n"}, []),
    "Compose의 이름을 바꿈": ("rules", {"compose.yml": COMPOSE}, {"stack.yml": COMPOSE}, ["compose.yml"]),
    "포트를 변수로": ("rules", {"compose.yml": COMPOSE}, {"compose.yml": COMPOSE.replace("3306:3306", "3306:${P}")}, []),
    "다른 파일을 이어 씀": ("rules", {"compose.yml": COMPOSE}, {"compose.yml": "services:\n  db:\n    extends: {file: base.yml, service: db}\n"}, []),
    "변수의 기본값으로": ("rules", {"compose.yml": COMPOSE}, {"compose.yml": COMPOSE.replace("root1234", "${PW:-root1234}")}, []),
}


@need_tools
@pytest.mark.parametrize("name", MOVED)
def test_moving_it_is_not_fixing_it(tmp_path, name):
    area, before, after, gone = MOVED[name]
    one, two, got = change(tmp_path, before, after, gone)
    was = {f["key"] for f in by(one, area) if f["file"] in gone or f["file"] in after}
    assert was
    left = {x["finding"]["rule"]: (x["change"], x.get("why")) for x in got if x["key"] in was}
    assert "verified" not in {c for c, _ in left.values()}, left
    assert "incomparable" in {c for c, _ in left.values()}, left


@need_tools
@pytest.mark.parametrize("area,before,after,gone", [
    ("config", {"main.tf": DBTF}, {"main.tf": DBTF.replace("true", "false")}, []), ("config", {"main.tf": 'module "a" {\n  source = "./m"\n}\n', "m/x.tf": DBTF}, {"m/x.tf": DBTF.replace("true", "false")}, []),
    ("rules", {"main.tf": 'variable "c" {}\n' + OPEN + 'locals { b = var.c }\n'}, {"main.tf": 'variable "c" {}\n' + SG % '["10.0.0.0/8"]' + 'locals { b = var.c }\n'}, []),  # 모르는 변수가 전부터 있었다
    ("rules", {"compose.yml": COMPOSE}, {"compose.yml": COMPOSE.replace('"3306:3306"', '"127.0.0.1:3306:3306"').replace("root1234", "${PW}")}, []),
    ("code", {"a.py": PICKLE}, {"a.py": "import json\njson.loads(x)\n"}, []), ("deps", {"requirements.txt": PINS}, {"requirements.txt": "flask==99.0\n"}, []),
    ("deps", {"pom.xml": POM % ("", "2.14.1")}, {"pom.xml": POM % ("", "2.99.0")}, []), ("config", {"a.yaml": POD.format("a"), "kind.yaml": "apiVersion: kind.x-k8s.io/v1alpha4\nkind: Cluster\nnodes: []\n"}, {"a.yaml": POD.format("a").replace("true", "false")}, [])])
def test_what_was_really_fixed_is_confirmed(tmp_path, area, before, after, gone):
    """조심한다고 고친 것까지 '비교 불가'로 두면 아무도 믿지 않는다."""
    one, two, got = change(tmp_path, before, after, gone)
    watch = {"config": ("AWS-0180", "KSV-0017"), "rules": ("sg-admin-open-to-world", "compose-db-port-published", "compose-default-password"), "code": ("B301",), "deps": tuple(f["rule"] for f in by(one, "deps"))}[area]
    left = {x["finding"]["rule"]: (x["change"], x.get("why")) for x in got if x["finding"]["area"] == area and x["finding"]["rule"] in watch}
    assert left and {c for c, _ in left.values()} == {"verified"}, left


@need_tools
def test_the_first_scan_reads_folders_that_tools_skip(tmp_path):
    r = scan(new_repo(tmp_path / "r", {"dev/main.tf": DBTF, "dev/requirements.txt": "flask==2.0.0\n", ".github/x.py": PICKLE, "Dockerfile_prod": "FROM python:latest\n",
                                       "k.json": '{"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "a"}, "spec": [}'}))
    assert {(f["area"], f["file"]) for f in r["findings"]} == {("config", "dev/main.tf"), ("deps", "dev/requirements.txt"), ("code", ".github/x.py"), ("config", "Dockerfile_prod")}
    assert r["areas"]["config"]["status"] == "partial" and "k.json" in r["areas"]["config"]["reason"]


# ---------------- 발견의 이름: 줄 번호나 순서가 바뀌어도 사람의 결정이 다른 발견으로 옮겨 가지 않는다
SQL = 'def report(c, table):\n    c.execute("SELECT * FROM %s" % table)\n\n'
FIND = 'def search(c, request):\n    c.execute("SELECT * FROM t WHERE x=\'%s\'" % request.args["q"])\n'


def decide(web, P, x, status="false_positive"):
    web("POST", f"{P}/findings/{x['id']}/status", json={"status": status, "reason": "봄", **({"until": "2099-01-01"} if status == "accepted" else {})})


def listed(web, P, rule):
    return {x["line"]: x for x in web("GET", f"{P}/findings?size=200")["rows"] if x["rule"] == rule and x["status"] not in ("verified", "incomparable")}


@need_tools
@pytest.mark.parametrize("rule,before,after,first,left", [
    ("B608", {"app.py": SQL + FIND}, {"app.py": FIND}, 2, 2), ("KSV-0017", {"k.yaml": POD.format("debug") + "---\n" + POD.format("web")}, {"k.yaml": POD.format("web")}, 7, 7),
    ("B608", {"app.py": "def f(c, a, b):\n    c.execute(\"SELECT * FROM %s\" % a)\n    c.execute(\"DELETE FROM %s\" % a)\n"}, {"app.py": "def f(c, a, b):\n    c.execute(\"DELETE FROM %s\" % a)\n"}, 2, 2)])
def test_a_decision_does_not_move_to_the_next_finding(web, real, monkeypatch, tmp_path, rule, before, after, first, left):
    P, (one, two, _) = project(web), change(tmp_path, before, after)
    run_scan(web, P, monkeypatch, one)
    was = listed(web, P, rule)
    assert len(was) == 2 and first in was
    decide(web, P, was[first])
    run_scan(web, P, monkeypatch, two)
    now = [x for x in web("GET", f"{P}/findings?size=200")["rows"] if x["rule"] == rule and x["status"] == "open"]
    assert [x["line"] for x in now] == [left]


@need_tools
@pytest.mark.parametrize("rule,text", [("DS-0001", "FROM python:latest\nUSER a\n"), ("B608", SQL)])
def test_a_line_above_changes_nothing(web, real, monkeypatch, tmp_path, rule, text):
    name = "app.py" if rule == "B608" else "Dockerfile"
    P, (one, two, got) = project(web), change(tmp_path, {name: text}, {name: "# 설명\n" + text})
    assert {x["change"] for x in got if x["finding"]["rule"] == rule} == {"remains"}
    # 0.4.0이 지은 이름(줄 번호, 순서)의 발견과 사람의 결정도 이어진다
    old = json.loads(json.dumps(one))
    for f in old["findings"]:
        if f["area"] in ("code", "config"):
            f["key"] = f"bandit|{f['rule']}|{f['file']}|1" if f["area"] == "code" else f"trivy|{f['rule']}|config|{f['file']}|{f['line'] or ''}"
            f.pop("at"), f.pop("twins")
    run_scan(web, P, monkeypatch, old)
    decide(web, P, next(iter(listed(web, P, rule).values())))
    run_scan(web, P, monkeypatch, one)
    rows_ = [x for x in web("GET", f"{P}/findings?size=200")["rows"] if x["rule"] == rule]
    assert [x["status"] for x in rows_] == ["false_positive"]
    run_scan(web, P, monkeypatch, two)
    assert [(x["status"], x["line"]) for x in web("GET", f"{P}/findings?size=200")["rows"] if x["rule"] == rule] == [("false_positive", rows_[0]["line"] + 1)]


# ---------------- 읽지 못한 파일, 다른 프로젝트, 취약점 자료의 변화
@need_tools
@pytest.mark.skipif(os.geteuid() == 0, reason="관리자는 모든 파일을 읽는다")
@pytest.mark.parametrize("repo", [False, True])
def test_files_without_permission_are_not_zero(tmp_path, repo):
    src = new_repo(tmp_path / "r", {"a.py": "x = 1\n", ".gitignore": ".env\n"}) if repo else tmp_path / "r"
    src.mkdir(exist_ok=True)
    (src / "a.py").write_text("x = 1\n")
    (src / ".env").write_text("A=1\n")
    (src / ".env").chmod(0)
    r = scan(src)
    area = "uncommitted" if repo else "source"
    assert r["areas"][area]["status"] == "partial" and ".env" in r["areas"][area]["reason"] and r["status"] == "partial" and F.counts(r)[area] is None
    table = {x["where"]: x for x in F.scan_table(r, None)}
    assert "지워졌다" not in table["현재 소스"]["note"]


@need_tools
def test_two_zips_are_compared_by_what_is_in_them(tmp_path):
    def pack(name, files):
        with zipfile.ZipFile(tmp_path / name, "w") as z:
            for f, text in files.items():
                z.writestr(f, text)
        return Scan(KEY).run_all(("zip", str(tmp_path / name)), None)
    shop = {"shop/a.py": PICKLE, "shop/b.py": "y = 2\n", "shop/c.py": "z = 3\n"}
    one = pack("app.zip", shop)
    fixed = {**shop, "shop/a.py": "x = 1\n"}
    for name, files, want in (("app.zip", {"web/m.py": "x = 1\n", "web/n.py": "y = 1\n"}, "incomparable"), ("app.zip", fixed, "verified"), ("shop-1.1.zip", {k.replace("shop/", "shop-1.1/"): v for k, v in fixed.items()}, "verified")):
        assert {x["change"] for x in F.compare(one, pack(name, files)) if x["finding"]["area"] == "code"} == {want}, name


def test_an_advisory_that_went_away_is_not_a_fix():
    area = {"gaps": [], "read": [{"file": "requirements.txt", "names": "flask 2.0.0\njinja2 3.1.6", "packages": 2}]}
    f = {"file": "requirements.txt", "package": "Flask", "installed": "2.0.0"}
    assert "취약점 자료" in deps.unread(area)(f) and deps.unread(area)({**f, "installed": "1.0"}) is None
    many = {"gaps": [], "read": [{"file": "requirements.txt", "names": None, "packages": 9}]}
    assert "너무 많아" in deps.unread(many)(f)


# ---------------- 다른 도구의 결과
def resolve(web, P, decision="resolved"):
    for x in rows(web, P):
        web("POST", f"{P}/outside/findings/{x['id']}/review", json={"decision": decision, "reason": "봄"})


def test_services_that_look_alike_do_not_share_decisions(web):
    P = project(web)
    put(web, P, semgrep((0, "svc-a/src/app.py", 3, False), (1, "svc-a/src/db.py", 4, False), (1, "svc-a/src/x.py", 4, False)))
    resolve(web, P, "dismissed")
    put(web, P, semgrep((0, "src/app.py", 30, False), (1, "src/db.py", 40, False)))
    assert places(web, P) == {"svc-a/src/app.py": ("remains", None), "svc-a/src/db.py": ("remains", None), "svc-a/src/x.py": ("unknown", "dismissed")}
    assert outside_trust(web, P)["state"] == "partial"


@pytest.mark.parametrize("path", ["pages/api/[id].ts", "app/(shop)/page.tsx", "my app/x.ts", "docs/내 문서.ts", "src/a,b.ts", "src/a'b.ts"])
def test_unread_files_with_odd_names_are_not_gone(web, path):
    P = project(web)
    put(web, P, semgrep((0, "src/a.py", 3, False), (1, path, 4, False)))
    put(web, P, semgrep((0, "src/a.py", 3, False), notes=[("warning", f"Syntax error at line {path}:90:\n `'agent01', 'GET',` was unexpected")]))
    assert places(web, P)[path][0] == "unknown"


@pytest.mark.parametrize("level,text", [("warning", "Could not read directory legacy/: permission denied"), ("note", "Skipped legacy/b.py: exceeds max target bytes")])
def test_unread_folders_and_skipped_files_are_not_gone(web, level, text):
    P = project(web)
    put(web, P, semgrep((0, "src/a.py", 3, False), (1, "legacy/b.py", 4, False)))
    put(web, P, semgrep((0, "src/a.py", 3, False), notes=[(level, text)]))
    assert places(web, P)["legacy/b.py"][0] == "unknown"


def test_paths_that_were_hidden_or_never_matched_are_not_gone(web):
    P, kim = project(web), "/home/kim/shop/"
    put(web, P, semgrep((0, "src/a.py", 3, False), (1, "src/b.py", 4, False), head=kim))
    put(web, P, semgrep((0, "src/a.py", 3, False), head=kim, notes=[("warning", f"Syntax error at line {kim}src/b.py:90:\n `x` was unexpected")]))
    assert {x["rule"].split(".")[-1]: x["state"] for x in rows(web, P)}[TAR_RULE] == "unknown"
    P = project(web, "둘")
    put(web, P, semgrep((0, "api/a.py", 3, False), (1, "web/b.py", 4, False)))
    put(web, P, semgrep((0, "c.py", 3, False)))  # api 폴더에서 돌린 결과. web은 보지 않았다
    assert places(web, P) == {"api/a.py": ("unknown", None), "web/b.py": ("unknown", None), "c.py": ("new", None)}


TAR_RULE = RULES[1].split(".")[-1]


def test_the_same_root_is_remembered_without_its_name(web, home):
    P, root = project(web), "/home/kim/shop/"
    put(web, P, semgrep((0, "src/a.js", 3, False), (0, "lib/b.js", 4, False), (1, "lib/b.js", 9, False), head=root))
    put(web, P, semgrep((1, "lib/b.js", 9, False), head=root))  # 저장소의 위치를 적지 않는 도구다. lib 안에서만 돌렸을 수도 있다
    assert {(x["file"], x["state"]) for x in rows(web, P)} == {("lib/b.js", "remains"), ("lib/b.js", "gone"), ("src/a.js", "unknown")}
    put(web, P, semgrep((1, "lib/b.js", 9, False), (2, "web/c.js", 9, False), head=root))  # 이번에는 위 폴더까지 본 것이 분명하다
    assert {(x["file"], x["state"]) for x in rows(web, P)} == {("lib/b.js", "remains"), ("lib/b.js", "gone"), ("src/a.js", "gone"), ("web/c.js", "new")}
    assert b"kim" not in b"".join(p.read_bytes() for p in home.rglob("*") if p.is_file())


def test_windows_paths_and_withdrawn_files(web):
    P = project(web)
    put(web, P, semgrep((0, "src\\a.py", 3, False), (1, "src\\b.py", 4, False)))
    put(web, P, semgrep((0, "src/a.py", 3, False)))
    assert places(web, P) == {"src/a.py": ("remains", None), "src/b.py": ("gone", None)}
    P = project(web, "둘")
    put(web, P, semgrep((0, "src/x.py", 3, False), (1, "src/y.py", 4, False)))
    resolve(web, P, "dismissed")
    web("POST", f"{P}/outside/{web('GET', f'{P}/outside')['files'][0]['id']}/withdraw", json={"reason": "다른 폴더의 결과"})
    put(web, P, semgrep((0, "web/src/x.py", 3, False), (1, "web/src/y.py", 4, False)))
    assert places(web, P) == {"web/src/x.py": ("new", None), "web/src/y.py": ("new", None)}


def test_a_stricter_mask_keeps_the_same_problem(web, monkeypatch):
    """가리는 규칙이 바뀌면 설명 글로 지은 이름도 바뀐다. 앞에서 정한 것을 잃지 않는다."""
    P, d = project(web), semgrep((0, BAD, 3, False))
    d["runs"][0]["results"][0]["message"]["text"] = "Path /opt/app/run is open"
    put(web, P, d)
    resolve(web, P, "dismissed")
    s = outside.db.SessionLocal()
    f = s.scalars(outside.select(outside.db.ExtFinding)).one()
    raw = next(iter(outside.sarif.read(json.dumps(d).encode())[0]["results"]))
    f.data = {**f.data, "message": "Path /opt/app/run is open"}  # 0.4.0은 이 글을 가리지 않았다
    f.key = outside.key_of({**raw, "message": f.data["message"]})[0]
    s.commit(), s.close()
    for line in (4, 5):
        d["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] = line
        put(web, P, d)
        assert places(web, P) == {BAD: ("remains", "dismissed")}
    assert "/opt" not in rows(web, P)[0]["message"]


# ---------------- 비밀값: 커밋된 파일은 이름과 위치에 상관없이 모두 본다. 찾은 것과 남의 글은 남기지 않는다
@need_tools
def test_no_path_is_left_out_of_the_secret_scan(tmp_path):
    names = ["gitleaks.toml", "vendor/github.com/shop/c.go", "node_modules/shop/c.js", "assets/logo.svg", "package-lock.json", "poetry.lock", "gradlew", "docs/a.pdf", "lib/python3.9/site-packages/s/c.py", "static/jquery.js"]
    r = scan(new_repo(tmp_path / "r", {n: f'aws_key = "{fake_key()}"\n' for n in names}))
    for area in ("source", "history"):
        assert {f["file"] for f in by(r, area)} == set(names) and len(r["secrets"][area]) == len(names)


@need_tools
def test_a_changed_scanner_without_its_rules_does_not_run(tmp_path):
    good = tools.check("gitleaks")
    text = tools.secret_rules(good["path"], good["sha256"])
    assert "node_modules" not in text and text.count("[[rules]]") > 200
    (tmp_path / "x").write_bytes(b"nothing")
    with pytest.raises(ValueError):
        tools.secret_rules(str(tmp_path / "x"), "-")


@need_tools
def test_a_list_of_words_is_not_copied_into_the_results(tmp_path):
    words = "summer2024\nSuperFake_Pass1\n010-9999-1234\nhong.gildong\n"
    r = scan(new_repo(tmp_path / "r", {"docs/requirements/accounts.txt": words, "requirements.txt": "flask\nrequests>=2\n",
                                       "yarn.lock": '# yarn lockfile v1\n\n"x@https://bot:summer2025@npm.example/x.tgz":\n  version "1.0.0"\n  resolved "https://bot:summer2025@npm.example/x.tgz"\n'}))
    assert not re.search(r"summer202|SuperFake|9999|gildong", json.dumps(r))
    assert {g["file"]: g["names"] for g in r["areas"]["deps"]["gaps"]}["requirements.txt"] == ["flask", "requests"]
    assert "docs/requirements/accounts.txt" in {g["file"] for g in r["areas"]["deps"]["gaps"]}


@need_tools
def test_odd_file_names_do_not_lose_the_scan(web, real, tmp_path, monkeypatch):
    src = tmp_path / "r"
    (src / "build").mkdir(parents=True)
    for d in (src, src / "build"):
        with open(os.path.join(os.fsencode(d), "한글.py".encode("cp949")), "wb") as f:
            f.write(b"x = 1\n")
    (src / "requirements.txt").write_text('flask==2.0.0\n-r a"b.txt\n')
    (src / 'a"b.txt').write_text("jinja2==2.0\n")
    (src / "Dockerfile").write_text("FROM python:latest\n")
    r = scan(src)
    json.dumps(r, ensure_ascii=False).encode()
    assert {a: r["areas"][a]["status"] for a in ("source", "deps", "config")} == dict.fromkeys(("source", "deps", "config"), "ok") and by(r, "deps") and by(r, "config")
    assert run_scan(web, project(web), monkeypatch, r)["status"] == "ok"


def test_many_secrets_are_removed_quickly(tmp_path):
    s = Scan(KEY, work=tmp_path)
    s.raw = {secrets.token_hex(20) for _ in range(40_000)} | {"hunter2-long", "hunter2-longer"}
    some = sorted(s.raw)[:20_000]
    s.findings = [{"title": f"값 {x} 끝", "file": "a"} for x in some] + [{"title": "xhunter2-longerx"}]
    t = time.monotonic()
    s.scrub()
    assert time.monotonic() - t < 10 and s.findings[0]["title"] == "값 *** 끝" and s.findings[-1]["title"] == "x***x"


def test_more_shapes_are_masked():
    for text in ("https://u:p@summer2024@h/x", "DB_PASS=summer2024", "os.environ['DB_PASSWORD'] = 'summer2024'", "curl -u admin:summer2024 http://a", '<add key="Password" value="summer2024"/>'):
        assert "summer2024" not in mask(text), text
    assert mask("docker run -u 1000:1000 x") == "docker run -u 1000:1000 x" and mask("bypass = off, compass: north") == "bypass = off, compass: north"
    for path in ("../../home/kim/j.py", "/HOME/kim/a.py", "vscode-remote://wsl/home/kim/a.py", "\\\\srv\\Users\\kim\\a.py", "/C:/Users/kim/a.js"):
        assert "kim" not in mask_path(path) and (path.startswith(("/C", "../..", "vscode")) or "kim" not in mask(f"see {path}")), path
    assert mask_path("home/a.py") == "home/a.py" and mask_path("src/root/a.py") == "src/root/a.py"


# ---------------- 클라우드: 옛 수집기가 덜 가린 이름
def test_names_from_the_old_collector_match_the_new_one():
    found = {"workloads": [{"ns": "shop", "name": "agent-123456789012", "host_paths": []}], "bindings": [{"ns": None, "name": "x", "role": "admin", "accounts": ["shop/bot-123456789012"]}]}
    data = cloud.tidied({"found": found})
    assert data["found"]["workloads"][0]["name"] == "agent-xxxxxxxx9012" == cloud.tidied(data)["found"]["workloads"][0]["name"]
    assert data["found"]["bindings"][0]["accounts"] == ["shop/bot-xxxxxxxx9012"]


def test_many_network_policies_are_read_quickly():
    pods = [{"metadata": {"namespace": "a", "name": f"p{i}", "labels": {"app": "x"}}, "spec": {"containers": [{"name": "c"}]}, "status": {"podIP": f"10.0.{i // 250}.{i % 250}"}} for i in range(1500)]
    rules = [{"metadata": {"namespace": "a", "name": f"q{j}"}, "spec": {"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [
        {"from": [{"ipBlock": {"cidr": f"10.{j}.{x}.0/24", "except": [f"10.{j}.{x}.128/25"]}} for x in range(10)]}]}} for j in range(100)]
    t = time.monotonic()
    collect_cloud.workloads(pods, rules, collect_cloud.crowd(pods))
    assert time.monotonic() - t < 12
