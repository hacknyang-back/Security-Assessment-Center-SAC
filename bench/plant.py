"""시험용 저장소를 무작위로 만들고, 무엇을 어디에 심었는지 정답을 먼저 적는다. 정답은 프리즘이나 점검기의 결과를 보고 정하지 않는다.
비밀값은 모두 이 파일이 지어낸 가짜다. 위험한 코드는 읽히기만 하고 실행되지 않는다.
정답 한 줄: {id, area, kind, file, line, end, bad, package, history, why}. bad가 거짓이면 위험해 보이지만 괜찮은 것이다."""
import base64
import json
import random
import string
import subprocess
from pathlib import Path

LETTERS = string.ascii_letters + string.digits


class Repo:
    def __init__(self, seed):
        self.r, self.files, self.key, self.old = random.Random(seed), {}, [], {}
        self.names = iter(self.r.sample([a + "_" + b for a in "order user cart stock mail audit report batch sync login price image search queue event ship coupon review point member".split()
                                         for b in "api job view core tool page task util flow desk".split()], 190))

    def word(self, n, chars=LETTERS):
        return "".join(self.r.choice(chars) for _ in range(n))

    def add(self, area, kind, file, text, bad, why, at=None, history=False, **more):
        """text를 file의 끝에 붙이고 정답에 적는다. at: text 안에서 문제가 되는 줄(0부터)."""
        had = self.files.get(file, "")
        first = had.count("\n") + 1
        self.files[file] = had + text + ("" if text.endswith("\n") else "\n")
        self.key.append({"id": len(self.key), "area": area, "kind": kind, "file": file, "line": first + (at or 0), "end": first + (at if at is not None else max(0, text.rstrip("\n").count("\n"))), "bad": bad, "history": history, "why": why, **more})

    def write(self, to, git=True):
        to = Path(to)
        run = lambda *a: subprocess.run(["git", "-C", str(to), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], check=True, capture_output=True)  # noqa: E731
        to.mkdir(parents=True)
        if git:
            run("init", "-q", "-b", "main")
            if self.old:
                self.put(to, self.old)
                run("add", "-A", "-f")
                run("commit", "-qm", "first")
                for f in self.old:
                    (to / f).unlink()
        self.put(to, self.files)
        if git:
            run("add", "-A", "-f")
            run("commit", "-qm", "work", "--allow-empty")

    @staticmethod
    def put(to, files):
        for f, text in files.items():
            (to / f).parent.mkdir(parents=True, exist_ok=True)
            (to / f).write_bytes(text if isinstance(text, bytes) else text.encode())


# ---------------- 비밀값
def secret(r, kind):
    w = r.word
    return {"aws": lambda: "AKIA" + w(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"), "github": lambda: "ghp_" + w(36), "gitlab": lambda: "glpat-" + w(20), "slack": lambda: f"xoxb-{w(12, string.digits)}-{w(12, string.digits)}-{w(24)}",
            "stripe": lambda: "sk_live_" + w(24), "npm": lambda: "npm_" + w(36, string.ascii_lowercase + string.digits), "password": lambda: w(6) + r.r.choice("!@%^*-_") + w(9) + r.r.choice("23456789"), "random": lambda: w(40),
            "google": lambda: "AIza" + w(35), "sendgrid": lambda: "SG." + w(22) + "." + w(43)}[kind]()


def pem(r, kind="RSA PRIVATE"):
    body = base64.b64encode(r.r.randbytes(900)).decode()
    return f"-----BEGIN {kind} KEY-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64)) + f"\n-----END {kind} KEY-----\n"


def secrets(r):
    n, c, tok = lambda: next(r.names), r.r.choice, lambda: secret(r, r.r.choice(["aws", "github", "gitlab", "slack", "stripe", "npm", "google", "sendgrid"]))
    pw, rnd = lambda: secret(r, "password"), lambda: secret(r, "random")
    bad = {
        "토큰, 파이썬": lambda: (f"src/{n()}.py", f'CLIENT = "{tok()}"\n'), "토큰, YAML": lambda: (f"conf/{n()}.yaml", f"service:\n  key: {tok()}\n", 1), "토큰, JSON": lambda: (f"conf/{n()}.json", f'{{\n  "token": "{tok()}"\n}}\n', 1),
        "토큰, 주석 안": lambda: (f"src/{n()}.js", f"// 예전 키: {tok()}\nexport const a = 1\n", 0), "토큰, 셸": lambda: (f"bin/{n()}.sh", f"#!/bin/sh\nexport GH_TOKEN={tok()}\n", 1),
        "개인키 파일": lambda: (f"keys/{n()}.pem", pem(r)), "개인키, 코드 안": lambda: (f"src/{n()}.py", f'KEY = """{pem(r, "PRIVATE")}"""\n'),
        "비밀번호, 파이썬": lambda: (f"src/{n()}.py", f'db_password = "{pw()}"\n'), "비밀번호, .env": lambda: (f"{n()}/.env", f"DEBUG=1\nDB_PASSWORD={pw()}\n", 1), "비밀번호, 자바 설정": lambda: (f"conf/{n()}.properties", f"spring.datasource.password={pw()}\n"),
        "비밀번호, YAML": lambda: (f"conf/{n()}.yml", f"db:\n  user: app\n  password: {pw()}\n", 2), "비밀번호, 접속 주소": lambda: (f"src/{n()}.py", f'URL = "postgresql://app:{w}@db.internal:5432/shop"\n') if (w := r.word(18)) else None,
        "비밀번호, Terraform": lambda: (f"infra/{n()}.tf", f'locals {{\n  api_key = "{rnd()}"\n}}\n', 1), "인증 머리글": lambda: (f"bin/{n()}.sh", f'curl -H "Authorization: Bearer {rnd()}" https://api.example.com/v1\n'),
        "비밀번호, 도커파일": lambda: (f"{n()}/Dockerfile", f"FROM alpine:3.20\nENV API_TOKEN={rnd()}\nUSER app\nHEALTHCHECK CMD true\n", 1), "npm 토큰": lambda: (f"{n()}/.npmrc", f"//registry.npmjs.org/:_authToken={secret(r, 'npm')}\n"),
        "토큰, UTF-16": lambda: (f"conf/{n()}.config", f'<add key="ApiKey" value="{secret(r, "github")}" />\n'.encode("utf-16"), 0), "토큰, 큰 한 줄 파일": lambda: (f"web/{n()}.min.js", "".join(f"function f{i}(a){{return a+{i}}};" for i in range(5000)) + f'var k="{secret(r, "github")}";' + "".join(f"f{i}({i});" for i in range(9000)), 0),
        "토큰, 노트북": lambda: (f"nb/{n()}.ipynb", json.dumps({"cells": [{"cell_type": "code", "source": [f'token = "{tok()}"\n']}], "nbformat": 4, "nbformat_minor": 5, "metadata": {}}, indent=1), 5),
        "토큰, 점이 많은 이름": lambda: (f"conf/{n()}.tar.settings.json", f'{{\n "key": "{secret(r, "github")}"\n}}\n', 1), "한국어 설명 옆": lambda: (f"docs/{n()}.md", f"운영 서버 접속 토큰은 {secret(r, 'github')} 입니다.\n"),
    }
    good = {
        "자리만 적은 값": lambda: (f"conf/{n()}.yaml", "service:\n  password: <여기에 비밀번호>\n  api_key: your-api-key-here\n"), "환경 변수에서 읽음": lambda: (f"src/{n()}.py", 'import os\ndb_password = os.environ["DB_PASSWORD"]\n'),
        "변수로 채움": lambda: (f"conf/{n()}.yml", "db:\n  password: ${DB_PASSWORD}\n"), "체크섬": lambda: (f"dist/{n()}.sha256", f"{r.word(64, '0123456789abcdef')}  app-1.2.0.tar.gz\n"), "커밋 번호": lambda: (f"conf/{n()}.lock.yaml", f"source:\n  revision: {r.word(40, '0123456789abcdef')}\n"),
        "UUID": lambda: (f"src/{n()}.py", f'TENANT_ID = "{r.word(8, "0123456789abcdef")}-1a2b-4c3d-8e9f-{r.word(12, "0123456789abcdef")}"\n'), "공개키": lambda: (f"keys/{n()}.pub", f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{base64.b64encode(r.r.randbytes(32)).decode()[:43]} app\n"),
        "문서의 예시 키": lambda: (f"docs/{n()}.md", "AWS 문서의 예시: `AKIAIOSFODNN7EXAMPLE`\n"), "무결성 값": lambda: (f"web/{n()}.html", f'<script src="https://cdn.example.com/a.js" integrity="sha384-{base64.b64encode(r.r.randbytes(48)).decode()}"></script>\n'),
        "그림 데이터": lambda: (f"web/{n()}.css", f'.a {{ background: url("data:image/png;base64,{base64.b64encode(r.r.randbytes(600)).decode()}") }}\n'), "비밀번호 검사 코드": lambda: (f"src/{n()}.py", "def ok(password):\n    return len(password) >= 12 and password != password.lower()\n"),
        "비밀번호 화면 글": lambda: (f"web/{n()}.json", '{\n  "password_label": "비밀번호를 다시 입력하세요",\n  "token_help": "토큰은 설정에서 만듭니다"\n}\n'), "비밀 저장소의 이름": lambda: (f"infra/{n()}.tf", 'data "aws_ssm_parameter" "p" {\n  name = "/shop/prod/db_password"\n}\n'),
    }
    return "source", bad, good


# ---------------- 위험한 코드(Python)
def code(r):
    n = lambda: next(r.names)  # noqa: E731
    f = lambda: f"src/{n()}.py"  # noqa: E731
    bad = {
        "명령 주입(shell=True)": lambda: (f(), "import subprocess\n\n\ndef run(name):\n    return subprocess.run('ls ' + name, shell=True)\n", 4), "명령 주입(os.system)": lambda: (f(), "import os\n\n\ndef run(name):\n    os.system('ping -c1 ' + name)\n", 4),
        "eval": lambda: (f(), "def calc(request):\n    return eval(request.args['q'])\n", 1), "pickle": lambda: (f(), "import pickle\n\n\ndef load(request):\n    return pickle.loads(request.data)\n", 4), "yaml.load": lambda: (f(), "import yaml\n\n\ndef load(text):\n    return yaml.load(text, Loader=yaml.Loader)\n", 4),
        "SQL 문자열 조립": lambda: (f(), "def find(c, name):\n    return c.execute(f\"SELECT * FROM users WHERE name = '{name}'\")\n", 1), "인증서 확인 끔": lambda: (f(), "import requests\n\n\ndef get(url):\n    return requests.get(url, verify=False, timeout=5)\n", 4),
        "비밀번호를 MD5로": lambda: (f(), "import hashlib\n\n\ndef store(password):\n    return hashlib.md5(password.encode()).hexdigest()\n", 4), "디버그로 서버를 엶": lambda: (f(), "from flask import Flask\n\napp = Flask(__name__)\napp.run(host='127.0.0.1', debug=True)\n", 3),
        "예측되는 임시 파일": lambda: (f(), "import tempfile\n\n\ndef tmp():\n    return tempfile.mktemp()\n", 4), "tar를 그대로 풂": lambda: (f(), "import tarfile\n\n\ndef unpack(path):\n    tarfile.open(path).extractall('/srv/data')\n", 4),
        "SSH 서버 확인 끔": lambda: (f(), "import paramiko\n\n\ndef connect(host):\n    c = paramiko.SSHClient()\n    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())\n    return c\n", 5), "화면 틀의 이스케이프 끔": lambda: (f(), "import jinja2\n\nENV = jinja2.Environment(autoescape=False)\n", 2),
        "파일 위치를 그대로 엶": lambda: (f(), "def show(request):\n    return open('/srv/files/' + request.args['name']).read()\n", 1), "보낸 주소로 접속": lambda: (f(), "import requests\n\n\ndef fetch(request):\n    return requests.get(request.args['url'], timeout=5).text\n", 4),
    }
    good = {
        "목록으로 준 명령": lambda: (f(), "import subprocess\n\n\ndef version():\n    return subprocess.run(['git', '--version'], capture_output=True, check=True)\n"), "safe_load": lambda: (f(), "import yaml\n\n\ndef load(text):\n    return yaml.safe_load(text)\n"),
        "자리표를 쓴 SQL": lambda: (f(), "def find(c, name):\n    return c.execute('SELECT * FROM users WHERE name = ?', (name,))\n"), "상수로만 이은 SQL": lambda: (f(), "COLS = 'id, name'\n\n\ndef find(c, i):\n    return c.execute(f'SELECT {COLS} FROM users WHERE id = ?', (i,))\n"),
        "보안에 쓰지 않는 MD5": lambda: (f(), "import hashlib\n\n\ndef etag(data):\n    return hashlib.md5(data, usedforsecurity=False).hexdigest()\n"), "글 안의 eval": lambda: (f(), "HELP = 'eval(x)와 pickle.loads(x)는 쓰지 마세요'\n# subprocess.run(cmd, shell=True)\n"),
        "시험의 assert": lambda: (f"tests/test_{n()}.py", "def test_a():\n    assert 1 + 1 == 2\n"), "안전한 임시 폴더": lambda: (f(), "import tempfile\n\n\ndef work():\n    return tempfile.TemporaryDirectory()\n"), "literal_eval": lambda: (f(), "import ast\n\n\ndef read(text):\n    return ast.literal_eval(text)\n"),
        "필터를 준 tar": lambda: (f(), "import tarfile\n\n\ndef unpack(path, to):\n    with tarfile.open(path) as t:\n        t.extractall(to, filter='data')\n"), "빈 비밀번호와 견줌": lambda: (f(), "def missing(password):\n    return password == ''\n"),
        "정해진 주소": lambda: (f(), "from urllib.request import urlopen\n\n\ndef ping():\n    return urlopen('https://status.example.com/health', timeout=5).status\n"),
    }
    return "code", bad, good


# ---------------- 설정
POD = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {0}\nspec:\n{2}  containers:\n    - name: app\n      image: registry.example.com/app:1.4.2\n      securityContext:\n        runAsNonRoot: true\n        runAsUser: 10001\n        allowPrivilegeEscalation: false\n        readOnlyRootFilesystem: true\n        capabilities:\n          drop: [ALL]\n{1}"
SG = 'resource "aws_security_group" "{0}" {{\n  description = "app"\n  ingress {{\n    description = "in"\n    from_port   = {1}\n    to_port     = {1}\n    protocol    = "tcp"\n    cidr_blocks = ["{2}"]\n  }}\n}}\n'


def config(r):
    n, name = lambda: next(r.names), lambda: next(r.names).replace("_", "-")
    compose = lambda more, at: (f"{n()}/compose.yml", "services:\n  app:\n    image: registry.example.com/app:1.4.2\n" + more, at)  # noqa: E731
    tf = lambda text, at=0: (f"infra/{n()}.tf", text, at)  # noqa: E731
    bad = {
        "컴포즈 privileged": lambda: compose("    privileged: true\n", 3), "컴포즈 도커 소켓": lambda: compose("    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n", 4), "컴포즈 DB 포트 공개": lambda: compose('    ports:\n      - "3306:3306"\n', 4),
        "컴포즈 쉬운 비밀번호": lambda: compose("    environment:\n      MYSQL_ROOT_PASSWORD: root1234\n", 4), "컴포즈 host 네트워크": lambda: compose("    network_mode: host\n", 3), "컴포즈 위험한 권한": lambda: compose("    cap_add: [SYS_ADMIN]\n", 3),
        "컴포즈 관리 포트, 풀어 적음": lambda: compose("    ports:\n      - target: 22\n        published: 2222\n", 4),
        "SSH를 전 세계에": lambda: tf(SG.format(n(), 22, "0.0.0.0/0"), 7), "DB를 전 세계에": lambda: tf(SG.format(n(), 5432, "0.0.0.0/0"), 7), "공개 RDS": lambda: tf(f'resource "aws_db_instance" "{n()}" {{\n  engine              = "mysql"\n  storage_encrypted   = true\n  publicly_accessible = true\n}}\n', 3),
        "암호화 안 한 RDS": lambda: tf(f'resource "aws_db_instance" "{n()}" {{\n  engine            = "mysql"\n  storage_encrypted = false\n}}\n', 2), "모든 권한의 IAM": lambda: tf(f'resource "aws_iam_policy" "{n()}" {{\n  policy = jsonencode({{ Version = "2012-10-17", Statement = [{{ Effect = "Allow", Action = "*", Resource = "*" }}] }})\n}}\n', 1),
        "공개 버킷": lambda: tf(f'resource "aws_s3_bucket" "{(b := n())}" {{\n  bucket = "shop-files"\n}}\n\nresource "aws_s3_bucket_acl" "{b}" {{\n  bucket = aws_s3_bucket.{b}.id\n  acl    = "public-read"\n}}\n', 6),
        "파드 privileged": lambda: (f"k8s/{n()}.yaml", POD.format(name(), "        privileged: true\n", ""), 15), "파드 호스트 폴더": lambda: (f"k8s/{n()}.yaml", POD.format(name(), "", "  volumes:\n    - name: h\n      hostPath:\n        path: /\n"), 8), "파드 host 네트워크": lambda: (f"k8s/{n()}.yaml", POD.format(name(), "", "  hostNetwork: true\n"), 5),
        "모든 권한의 역할": lambda: (f"k8s/{n()}.yaml", f'apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: {name()}\nrules:\n  - apiGroups: ["*"]\n    resources: ["*"]\n    verbs: ["*"]\n', 7),
        "root로 도는 이미지": lambda: (f"{n()}/Dockerfile", "FROM python:3.12-slim\nCOPY . /app\nHEALTHCHECK CMD true\nCMD [\"python\", \"/app/a.py\"]\n", None), "latest 이미지": lambda: (f"{n()}/Dockerfile", "FROM python:latest\nUSER app\nHEALTHCHECK CMD true\n", 0),
        "root를 고른 이미지": lambda: (f"{n()}/Dockerfile", "FROM python:3.12-slim\nUSER root\nHEALTHCHECK CMD true\n", 1),
    }
    good = {
        "이 컴퓨터에만 연 DB 포트": lambda: compose('    ports:\n      - "127.0.0.1:3306:3306"\n', None), "웹 포트": lambda: compose('    ports:\n      - "8080:8080"\n', None), "privileged: false": lambda: compose("    privileged: false\n    # privileged: true\n", None),
        "비밀 파일로 준 비밀번호": lambda: compose("    environment:\n      MYSQL_ROOT_PASSWORD_FILE: /run/secrets/root\n", None), "변수로 준 비밀번호": lambda: compose("    environment:\n      MYSQL_ROOT_PASSWORD: ${DB_ROOT:?}\n", None),
        "HTTPS를 전 세계에": lambda: tf(SG.format(n(), 443, "0.0.0.0/0"), None), "SSH를 사내에": lambda: tf(SG.format(n(), 22, "10.20.0.0/16"), None), "공개하지 않은 RDS": lambda: tf(f'resource "aws_db_instance" "{n()}" {{\n  engine = "mysql"\n  storage_encrypted = true\n  publicly_accessible = false\n}}\n', None),
        "안전한 파드": lambda: (f"k8s/{n()}.yaml", POD.format(name(), "", "  securityContext:\n    runAsNonRoot: true\n    seccompProfile:\n      type: RuntimeDefault\n"), None), "일반 사용자로 도는 이미지": lambda: (f"{n()}/Dockerfile", "FROM python:3.12-slim\nCOPY . /app\nUSER app\nHEALTHCHECK CMD true\n", None),
        "설명 글 안의 설정": lambda: (f"docs/{n()}.md", "```yaml\nservices:\n  a:\n    privileged: true\n    ports: [\"3306:3306\"]\n```\n", None), "두 단계 이미지": lambda: (f"{n()}/Dockerfile", "FROM golang:1.25 AS build\nUSER root\nRUN go version\nFROM alpine:3.22\nCOPY --from=build /a /a\nUSER app\nHEALTHCHECK CMD true\n", None),
    }
    return "config", bad, good


# ---------------- 의존성. 취약한 판은 공개된 권고(CVE)에 적힌 범위에서 골랐다
VULN = {"pip": [("requests", "2.19.0", "CVE-2018-18074"), ("PyYAML", "5.3", "CVE-2020-14343"), ("Jinja2", "2.10", "CVE-2019-10906"), ("urllib3", "1.24.1", "CVE-2019-11324"), ("Django", "2.2.0", "CVE-2019-14234"), ("Pillow", "8.0.0", "CVE-2021-25289")],
        "npm": [("lodash", "4.17.4", "CVE-2019-10744"), ("minimist", "1.2.0", "CVE-2020-7598"), ("axios", "0.21.0", "CVE-2020-28168"), ("node-fetch", "2.6.0", "CVE-2020-15168")],
        "java": [("org.apache.logging.log4j:log4j-core", "2.14.1", "CVE-2021-44228"), ("commons-collections:commons-collections", "3.2.1", "CVE-2015-7501"), ("org.yaml:snakeyaml", "1.26", "CVE-2022-1471")],
        "go": [("golang.org/x/text", "v0.3.0", "CVE-2020-14040"), ("github.com/gin-gonic/gin", "v1.6.0", "CVE-2020-28483")], "cargo": [("time", "0.1.42", "CVE-2020-26235"), ("smallvec", "0.6.9", "CVE-2019-15551")], "gem": [("rack", "2.0.1", "CVE-2018-16471"), ("nokogiri", "1.10.0", "CVE-2019-5477")],
        "composer": [("guzzlehttp/guzzle", "6.5.0", "CVE-2022-31042"), ("symfony/http-kernel", "4.4.0", "CVE-2020-15094")], "nuget": [("Newtonsoft.Json", "12.0.1", "CVE-2024-21907")]}
CLEAN = {"pip": [("six", "1.16.0"), ("colorama", "0.4.6"), ("toolz", "0.12.1"), ("iniconfig", "2.0.0")], "npm": [("left-pad", "1.3.0"), ("is-odd", "3.0.1"), ("once", "1.4.0")], "java": [("org.slf4j:slf4j-api", "2.0.13")], "go": [("github.com/google/uuid", "v1.6.0")],
         "cargo": [("itoa", "1.0.11")], "gem": [("rainbow", "3.1.1")], "composer": [("psr/log", "3.0.0")], "nuget": [("Humanizer.Core", "2.14.1")]}


def lock(kind, rows, r):
    sri = lambda: "sha512-" + base64.b64encode(r.r.randbytes(64)).decode()  # noqa: E731
    if kind == "npm":
        return "package-lock.json", json.dumps({"name": "a", "version": "1.0.0", "lockfileVersion": 3, "packages": {"": {"name": "a", "dependencies": {p: v for p, v in rows}}, **{f"node_modules/{p}": {"version": v, "resolved": f"https://registry.npmjs.org/{p}/-/{p}-{v}.tgz", "integrity": sri()} for p, v in rows}}}, indent=2)
    if kind == "java":
        return "pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>a</artifactId><version>1</version><dependencies>\n" + "".join("<dependency><groupId>{}</groupId><artifactId>{}</artifactId><version>{}</version></dependency>\n".format(*p.split(":"), v) for p, v in rows) + "</dependencies></project>\n"
    if kind == "go":
        return "go.mod", "module example.com/a\n\ngo 1.22\n\nrequire (\n" + "".join(f"\t{p} {v}\n" for p, v in rows) + ")\n"
    if kind == "cargo":
        return "Cargo.lock", "version = 3\n\n" + "\n".join(f'[[package]]\nname = "{p}"\nversion = "{v}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "{r.word(64, "0123456789abcdef")}"\n' for p, v in rows)
    if kind == "gem":
        return "Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n" + "".join(f"    {p} ({v})\n" for p, v in rows) + "\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n" + "".join(f"  {p}\n" for p, _ in rows)
    if kind == "composer":
        return "composer.lock", json.dumps({"packages": [{"name": p, "version": v} for p, v in rows], "packages-dev": []}, indent=1)
    if kind == "nuget":
        return "packages.lock.json", json.dumps({"version": 1, "dependencies": {"net8.0": {p: {"type": "Direct", "requested": f"[{v}, )", "resolved": v, "contentHash": "x"} for p, v in rows}}}, indent=1)
    return r.r.choice(["requirements.txt", "requirements/prod.txt", "requirements-dev.txt"]), "".join(f"{p}=={v}\n" for p, v in rows)


def depend(r, count):
    for kind in r.r.sample(list(VULN), min(count, len(VULN))):
        rows = [(*x[:2], True, x[2]) for x in r.r.sample(VULN[kind], r.r.randint(0, min(2, len(VULN[kind]))))] + [(*x, False, "알려진 취약점 없음") for x in r.r.sample(CLEAN[kind], r.r.randint(0, min(2, len(CLEAN[kind]))))]
        if not rows:
            continue
        r.r.shuffle(rows)
        name, text = lock(kind, [x[:2] for x in rows], r)
        file = f"svc-{kind}/{name}"
        r.files[file] = text
        for p, v, bad, why in rows:
            r.key.append({"id": len(r.key), "area": "deps", "kind": f"의존성 {kind}", "file": file, "line": None, "end": None, "bad": bad, "history": False, "why": why, "package": p})
    if r.r.random() < .4:  # 버전을 정하지 않은 것: 취약한지 알 수 없다. '없음'이 아니라 '확인 못 함'이어야 한다
        r.files["loose/requirements.txt"] = "requests>=2\nsix==1.16.0\n"
        r.key.append({"id": len(r.key), "area": "deps", "kind": "버전을 정하지 않은 의존성", "file": "loose/requirements.txt", "line": None, "end": None, "bad": None, "history": False, "why": "버전을 알 수 없음", "package": "requests"})


def repo(seed, plants=16, kinds=None):
    """저장소 하나. 종류마다 나쁜 것과 괜찮은 것을 섞는다. kinds: 심을 것을 고르는 모듈(기본은 이 파일, 다른 눈으로 쓴 것은 plant2)."""
    secrets_, code_, config_ = (kinds.secrets, kinds.code, kinds.config) if kinds else (secrets, code, config)
    r = Repo(seed)
    r.files["README.md"] = "# 시험용 가짜 저장소\n\n모든 비밀값은 지어낸 것입니다.\n"
    r.files["src/__init__.py"] = ""
    for make, share in ((secrets_, 6), (code_, 5), (config_, 5)):
        area, bad, good = make(r)
        for _ in range(max(1, plants * share // 16)):
            yes = r.r.random() < .55
            kind = r.r.choice(list(bad if yes else good))
            file, text, *at = (bad if yes else good)[kind]()
            if area == "source" and yes and r.r.random() < .15 and isinstance(text, str):  # 지금은 지웠고 이력에만 있다
                r.old[file] = text
                r.key.append({"id": len(r.key), "area": "history", "kind": "지운 뒤 이력에 남은 비밀값", "file": file, "line": None, "end": None, "bad": True, "history": True, "why": kind})
                continue
            if isinstance(text, bytes):
                r.files[file] = text
                r.key.append({"id": len(r.key), "area": area, "kind": kind, "file": file, "line": 1, "end": 1, "bad": yes, "history": False, "why": "UTF-16으로 적음"})
            else:
                r.add(area, kind, file, text, yes, kind, *at)
    depend(r, r.r.randint(1, 4))
    return r
