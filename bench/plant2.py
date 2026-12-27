"""plant.py의 정답지에 보태는 것. 도구를 모르는 눈으로, 공개된 상식(OWASP, CIS, 공식 문서)만 보고 정했다.
비밀값은 모두 그때그때 지어낸 가짜다. 위험한 코드는 읽히기만 하고 실행되지 않는다.
여러 줄에 걸친 호출은 호출이 시작하는 줄을 정답으로 적는다. 문제의 값이 따로 한 줄인 설정과 비밀값은 그 값의 줄을 적는다."""
import base64
import json
from textwrap import indent

from .plant import pem, secret

HEX = "0123456789abcdef"


def lines(*rows):
    return "\n".join(rows) + "\n"


def hit(file, text, mark):
    """mark가 든 단 한 줄을 정답 줄로 적는다. 없거나 둘 이상이면 정답지가 틀린 것이므로 멈춘다."""
    at = [i for i, row in enumerate(text.splitlines()) if mark in row]
    if len(at) != 1:
        raise ValueError(f"{file}: {mark!r}가 든 줄이 {len(at)}개")
    return file, text, at[0]


def b64(data):
    return base64.b64encode(data.encode() if isinstance(data, str) else data).decode()


# ---------------- 비밀값
def secrets(r):
    n = lambda: next(r.names)  # noqa: E731
    pw, rnd = lambda: secret(r, "password"), lambda: secret(r, "random")
    bad = {
        "도커 로그인 파일": lambda: hit(f"{n()}/.docker/config.json", json.dumps({"auths": {"registry.example.com": {"auth": b64("deploy:" + pw())}}}, indent=2) + "\n", '"auth":'),
        ".netrc 비밀번호": lambda: hit(f"{n()}/.netrc", lines("machine git.example.com", "  login deploy", f"  password {pw()}"), "  password "),
        "쿠버네티스 Secret의 base64": lambda: hit(f"k8s/{n()}.yaml", lines("apiVersion: v1", "kind: Secret", "metadata:", "  name: shop-db", "  namespace: shop", "type: Opaque", "data:", f"  password: {b64(pw())}"), "  password: "),
        "kubeconfig의 토큰": lambda: hit(f"conf/{n()}.kubeconfig", lines("apiVersion: v1", "kind: Config", "clusters:", "  - name: shop", "    cluster:", "      server: https://k8s.example.com:6443", "users:", "  - name: ci", "    user:", f"      token: {rnd()}"), "      token: "),
        "AWS 비밀 키, 여러 줄 호출": lambda: hit(f"src/{n()}.py", lines("import os", "", "import boto3", "", "s3 = boto3.client(", '    "s3",', '    region_name="ap-northeast-2",', '    aws_access_key_id=os.environ["AWS_ACCESS_KEY_ID"],', f'    aws_secret_access_key="{rnd()}",', ")"), "aws_secret_access_key="),
        "슬랙 웹훅 주소": lambda: hit(f"src/{n()}.js", lines("const axios = require('axios')", "", f"const HOOK = 'https://hooks.slack.com/services/T{r.word(8, 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789')}/B{r.word(8, 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789')}/{r.word(24)}'", "module.exports = (text) => axios.post(HOOK, { text })"), "const HOOK"),
        "pip 저장소 주소의 비밀번호": lambda: hit(f"{n()}/pip.conf", lines("[global]", "timeout = 30", f"index-url = https://deploy:{r.word(20)}@pypi.internal.example.com/simple"), "index-url"),
        "GCP 서비스 계정 JSON": lambda: hit(f"conf/{n()}.json", json.dumps({"type": "service_account", "project_id": "shop-prod", "private_key": pem(r, "PRIVATE"), "client_email": "ci@shop-prod.iam.gserviceaccount.com"}, indent=2) + "\n", '"private_key":'),
        "CI 설정에 적은 비밀번호": lambda: hit(f".github/workflows/{n()}.yml", lines("name: deploy", "on: push", "permissions:", "  contents: read", "jobs:", "  deploy:", "    runs-on: ubuntu-24.04", "    env:", f"      DEPLOY_PASSWORD: '{pw()}'", "    steps:", "      - run: ./deploy.sh"), "DEPLOY_PASSWORD"),
        "비밀번호, 자바 상수": lambda: hit(f"src/{n()}.java", lines("final class Db {", '    static final String URL = "jdbc:mysql://db.internal:3306/shop";', f'    private static final String DB_PASSWORD = "{pw()}";', "}"), "DB_PASSWORD"),
        "비밀번호, .NET 접속 문자열": lambda: hit(f"{n()}/appsettings.json", lines("{", '  "ConnectionStrings": {', f'    "Shop": "Server=db.internal;Database=shop;User Id=app;Password={pw()};Encrypt=True"', "  }", "}"), "Password="),
        "비밀번호, tfvars": lambda: hit(f"infra/{n()}.tfvars", lines('region      = "ap-northeast-2"', 'db_username = "app"', f'db_password = "{pw()}"'), "db_password"),
        "장고 SECRET_KEY": lambda: hit(f"src/{n()}_settings.py", lines("DEBUG = False", 'ALLOWED_HOSTS = ["shop.example.com"]', f'SECRET_KEY = "{r.word(50)}"'), "SECRET_KEY"),
        "확장자 없는 SSH 개인키": lambda: hit(f"deploy/{n()}/id_ed25519", pem(r, "OPENSSH PRIVATE"), "-----BEGIN"),
    }
    good = {
        "go.sum의 해시": lambda: (f"{n()}/go.sum", lines(f"github.com/google/uuid v1.6.0 h1:{b64(r.r.randbytes(32))}", f"github.com/google/uuid v1.6.0/go.mod h1:{b64(r.r.randbytes(32))}")),
        "이미지 다이제스트": lambda: (f"conf/{n()}.json", json.dumps({"image": f"registry.example.com/app@sha256:{r.word(64, HEX)}"}, indent=2) + "\n"),
        "웹 분석 측정 ID": lambda: (f"web/{n()}.js", lines("window.dataLayer = window.dataLayer || []", f"window.dataLayer.push(['config', 'G-{r.word(10, 'ABCDEFGHJKLMNPQRSTUVWXYZ0123456789')}'])")),
        "CI의 비밀 저장소에서 읽음": lambda: (f".github/workflows/{n()}.yml", lines("name: deploy", "on: push", "permissions:", "  contents: read", "jobs:", "  deploy:", "    runs-on: ubuntu-24.04", "    env:", "      DEPLOY_TOKEN: ${{ secrets.DEPLOY_TOKEN }}", "    steps:", "      - run: ./deploy.sh")),
        "공개해도 되는 결제 키": lambda: (f"web/{n()}.js", lines("// 브라우저에 내려보내는 공개용(publishable) 키", f"export const STRIPE_PUBLISHABLE_KEY = 'pk_live_{r.word(24)}'")),
        "TLS 인증서(공개 부분)": lambda: (f"certs/{n()}.crt", pem(r, "PUBLIC").replace("PUBLIC KEY", "CERTIFICATE")),
        "공개키 PEM": lambda: (f"keys/{n()}_public.pem", pem(r, "PUBLIC")),
        "시험에 쓰는 틀린 비밀번호": lambda: (f"tests/test_{n()}.py", lines("def test_login_fails(client):", '    res = client.post("/login", data={"user": "alice", "password": "wrong-password"})', "    assert res.status_code == 401")),
        "예시 .env": lambda: (f"{n()}/.env.example", lines("# .env로 복사한 뒤 채우세요", "DB_HOST=localhost", "DB_PASSWORD=changeme", "API_TOKEN=")),
        "sops로 암호화한 값": lambda: (f"conf/{n()}.enc.yaml", lines(f"db_password: ENC[AES256_GCM,data:{b64(r.r.randbytes(16))},iv:{b64(r.r.randbytes(32))},tag:{b64(r.r.randbytes(16))},type:str]")),
        "ansible-vault로 암호화한 파일": lambda: (f"group_vars/{n()}/vault.yml", lines("$ANSIBLE_VAULT;1.1;AES256", *[r.word(80, "3456") for _ in range(6)])),
        "사람에게 물어봄": lambda: (f"src/{n()}.py", lines("import getpass", "", "", "def ask():", '    password = getpass.getpass("비밀번호: ")', "    return password")),
        "이름만 비밀 같은 상수": lambda: (f"src/{n()}.py", lines('TOKEN_HEADER = "X-CSRF-Token"', 'PASSWORD_RESET_PATH = "/account/password/reset"', 'SECRET_NAME = "shop/prod/db"')),
        "가린 토큰을 적은 문서": lambda: (f"docs/{n()}.md", lines("토큰은 이렇게 생겼습니다.", "", "    GITHUB_TOKEN=ghp_" + "x" * 36)),
        "스프링 설정에서 주입": lambda: (f"src/{n()}.java", lines("class Db {", '    @Value("${spring.datasource.password}")', "    private String password;", "}")),
        "변수로 채운 접속 주소": lambda: (f"src/{n()}.py", lines("def url(user, password, host):", '    return f"postgresql://{user}:{password}@{host}:5432/shop"')),
        "JWKS 공개키": lambda: (f"web/{n()}.jwks.json", json.dumps({"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "2026-01", "n": base64.urlsafe_b64encode(b"\xc1" + r.r.randbytes(255)).decode().rstrip("="), "e": "AQAB"}]}, indent=2) + "\n"),
    }
    return "source", bad, good


# ---------------- 위험한 코드(Python)
def code(r):
    f = lambda: f"src/{next(r.names)}.py"  # noqa: E731
    bad = {
        "여러 줄에 걸친 shell=True": lambda: hit(f(), lines("import subprocess", "", "", "def archive(request):", '    name = request.args["name"]', "    return subprocess.run(", '        f"tar czf /backup/{name}.tgz /srv/{name}",', "        shell=True,", "        check=True,", "    )"), "subprocess.run("),
        "다른 이름으로 들여온 check_output": lambda: hit(f(), lines("from subprocess import check_output as sh", "", "", "def search(request):", '    return sh("grep " + request.args["q"] + " /var/log/app.log", shell=True)'), "return sh("),
        "비동기 셸 명령": lambda: hit(f(), lines("import asyncio", "", "", "async def convert(request):", '    name = request.query_params["name"]', '    p = await asyncio.create_subprocess_shell("ffmpeg -i " + name + " /tmp/out.mp4")', "    return await p.wait()"), "create_subprocess_shell"),
        "클래스 안의 SQL, % 조립": lambda: hit(f(), lines("class Users:", "    def __init__(self, db):", "        self.db = db", "", "    def by_email(self, email):", "        cur = self.db.cursor()", "        cur.execute(\"SELECT id FROM users WHERE email = '%s'\" % email)", "        return cur.fetchone()"), "cur.execute"),
        "SQLAlchemy text에 f 문자열": lambda: hit(f(), lines("from sqlalchemy import text", "", "", "def orders(session, status):", "    return session.execute(text(f\"SELECT * FROM orders WHERE status = '{status}'\")).all()"), "session.execute"),
        "받은 글을 화면 틀로 씀": lambda: hit(f(), lines("from flask import Flask, render_template_string, request", "", "app = Flask(__name__)", "", "", '@app.get("/hello")', "def hello():", '    return render_template_string("<h1>" + request.args["name"] + "</h1>")'), "return render_template_string"),
        "httpx 인증서 확인 끔, 비동기": lambda: hit(f(), lines("import httpx", "", "", "async def health():", "    async with httpx.AsyncClient(verify=False, timeout=5) as client:", '        return (await client.get("https://api.example.com/health")).json()'), "AsyncClient"),
        "확인하지 않는 SSL 문맥": lambda: hit(f(), lines("import ssl", "from urllib.request import urlopen", "", "", "def health():", "    ctx = ssl._create_unverified_context()", '    return urlopen("https://api.example.com/health", timeout=5, context=ctx).status'), "_create_unverified_context"),
        "받은 주소로 넘김": lambda: hit(f(), lines("from flask import Flask, redirect, request", "", "app = Flask(__name__)", "", "", '@app.get("/after-login")', "def after_login():", '    return redirect(request.args["next"])'), "return redirect"),
        "다른 이름으로 들여온 pickle": lambda: hit(f(), lines("from pickle import loads as restore", "", "", "class Cart:", "    def read(self, request):", '        return restore(request.cookies["cart"].encode("latin-1"))'), "return restore"),
        "FastAPI에서 파일 위치를 이음": lambda: hit(f(), lines("import os", "", "from fastapi import FastAPI", "from fastapi.responses import FileResponse", "", "app = FastAPI()", "", "", '@app.get("/download")', "async def download(name: str):", '    return FileResponse(os.path.join("/srv/files", name))'), "return FileResponse"),
        "비밀번호를 hashlib.new로": lambda: hit(f(), lines("import hashlib", "", "", "class Account:", "    def set_password(self, password):", '        self.password_hash = hashlib.new("sha1", password.encode()).hexdigest()'), "hashlib.new"),
        "예측되는 재설정 토큰": lambda: hit(f(), lines("import random", "import string", "", "", "def reset_token():", '    return "".join(random.choice(string.ascii_letters) for _ in range(32))'), "random.choice"),
        "서명을 안 보는 JWT": lambda: hit(f(), lines("import jwt", "", "", "def current_user(request):", '    token = request.headers["Authorization"].removeprefix("Bearer ")', '    return jwt.decode(token, options={"verify_signature": False})["sub"]'), "jwt.decode"),
        "외부 엔티티를 푸는 XML": lambda: hit(f(), lines("from lxml import etree", "", "", "def read(request):", "    parser = etree.XMLParser(resolve_entities=True, load_dtd=True, no_network=False)", "    return etree.fromstring(request.data, parser)"), "etree.XMLParser"),
        "ECB로 암호화": lambda: hit(f(), lines("from Crypto.Cipher import AES", "from Crypto.Util.Padding import pad", "", "", "def seal(key, data):", "    return AES.new(key, AES.MODE_ECB).encrypt(pad(data, 16))"), "MODE_ECB"),
    }
    good = {
        "여러 줄, shell=False": lambda: (f(), lines("import subprocess as sp", "", "", "def active():", "    return sp.run(", '        ["/usr/bin/systemctl", "is-active", "nginx"],', "        shell=False,", "        check=False,", "        timeout=10,", "    ).returncode == 0")),
        "비동기, 목록으로 준 명령": lambda: (f(), lines("import asyncio", "", "", "async def version():", '    p = await asyncio.create_subprocess_exec("/usr/bin/git", "--version")', "    return await p.wait()")),
        "SQLAlchemy 묶은 값": lambda: (f(), lines("from sqlalchemy import text", "", "", "def orders(session, status):", '    return session.execute(text("SELECT * FROM orders WHERE status = :s"), {"s": status}).all()')),
        "물음표 수만 조립한 SQL": lambda: (f(), lines("class Users:", "    def __init__(self, db):", "        self.db = db", "", "    def many(self, ids):", '        marks = ",".join("?" * len(ids))', '        return self.db.execute(f"SELECT id, name FROM users WHERE id IN ({marks})", list(ids)).fetchall()')),
        "허용 목록에서 고른 정렬": lambda: (f(), lines('ORDER = {"name": "name", "date": "created_at"}', "", "", "def listing(db, key):", '    column = ORDER.get(key, "name")', '    return db.execute(f"SELECT id, name FROM users ORDER BY {column}").fetchall()')),
        "인증서를 확인하는 httpx": lambda: (f(), lines("import ssl", "", "import httpx", "", "", "async def health():", '    ctx = ssl.create_default_context(cafile="/etc/ssl/internal-ca.pem")', "    async with httpx.AsyncClient(verify=ctx, timeout=5) as client:", '        return (await client.get("https://api.example.com/health")).json()')),
        "secrets로 만든 토큰": lambda: (f(), lines("import secrets", "", "", "def reset_token():", "    return secrets.token_urlsafe(32)")),
        "다시 시도하는 간격의 난수": lambda: (f(), lines("import random", "import time", "", "", "def wait(attempt):", "    time.sleep(min(30, 2 ** attempt) + random.uniform(0, 1))")),
        "모델의 eval 메서드": lambda: (f(), lines("def predict(model, batch):", "    model.eval()", "    return model(batch)")),
        "받은 JSON 읽기": lambda: (f(), lines("import json", "", "", "def load(request):", "    return json.loads(request.data)")),
        "PBKDF2로 저장한 비밀번호": lambda: (f(), lines("import hashlib", "import os", "", "", "def store(password):", "    salt = os.urandom(16)", '    return salt + hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)')),
        "서명과 대상을 보는 JWT": lambda: (f(), lines("import jwt", "", "", "def claims(token, public_key):", '    return jwt.decode(token, public_key, algorithms=["RS256"], audience="shop")')),
        "폴더 안에서만 내려줌": lambda: (f(), lines("from flask import Flask, request, send_from_directory", "", "app = Flask(__name__)", "", "", '@app.get("/download")', "def download():", '    return send_from_directory("/srv/files", request.args["name"])')),
        "틀 파일에 값으로 넘김": lambda: (f(), lines("from flask import Flask, render_template, request", "", "app = Flask(__name__)", "", "", '@app.get("/hello")', "def hello():", '    return render_template("hello.html", name=request.args.get("name", ""))')),
        "AES-GCM": lambda: (f(), lines("import os", "", "from cryptography.hazmat.primitives.ciphers.aead import AESGCM", "", "", "def seal(key, data):", "    nonce = os.urandom(12)", "    return nonce + AESGCM(key).encrypt(nonce, data, None)")),
        "정해진 화면으로 넘김": lambda: (f(), lines("from flask import redirect, url_for", "", "", "def done():", '    return redirect(url_for("home"))')),
        "defusedxml로 읽음": lambda: (f(), lines("from defusedxml.ElementTree import fromstring", "", "", "def read(request):", "    return fromstring(request.data)")),
    }
    return "code", bad, good


# ---------------- 설정
SAFE = lines("automountServiceAccountToken: false", "securityContext:", "  runAsNonRoot: true", "  seccompProfile:", "    type: RuntimeDefault", "containers:", "  - name: app", "    image: registry.example.com/app:1.4.2", "    resources:", "      requests: {cpu: 100m, memory: 128Mi}",
             "      limits: {cpu: 500m, memory: 256Mi}", "    securityContext:", "      runAsNonRoot: true", "      runAsUser: 10001", "      runAsGroup: 10001", "      allowPrivilegeEscalation: false", "      readOnlyRootFilesystem: true", "      capabilities:", "        drop: [ALL]")
PROBES = lines("    livenessProbe:", "      httpGet: {path: /live, port: 8080}", "    readinessProbe:", "      httpGet: {path: /ready, port: 8080}")


def deployment(name, pod):
    return lines("apiVersion: apps/v1", "kind: Deployment", "metadata:", f"  name: {name}", "  namespace: shop", "spec:", "  replicas: 2", "  selector:", "    matchLabels:", f"      app: {name}", "  template:", "    metadata:", "      labels:", f"        app: {name}", "    spec:") + indent(pod, " " * 6)


def cronjob(name, pod):
    return lines("apiVersion: batch/v1", "kind: CronJob", "metadata:", f"  name: {name}", "  namespace: shop", "spec:", '  schedule: "0 3 * * *"', "  concurrencyPolicy: Forbid", "  jobTemplate:", "    spec:", "      template:", "        spec:", "          restartPolicy: Never") + indent(pod, " " * 10)


def config(r):
    n, name = lambda: next(r.names), lambda: next(r.names).replace("_", "-")
    docker = lambda *rows: (f"{n()}/Dockerfile", lines(*rows))  # noqa: E731
    compose = lambda *rows: (f"{n()}/compose.yml", lines("services:", "  app:", "    image: registry.example.com/app:1.4.2", *rows))  # noqa: E731
    tf = lambda *rows: (f"infra/{n()}.tf", lines(*rows))  # noqa: E731
    k8s = lambda text: (f"k8s/{n()}.yaml", text)  # noqa: E731
    server = lambda tokens: tf(f'resource "aws_instance" "{n()}" {{', f'  ami                         = "ami-0{r.word(16, HEX)}"', '  instance_type               = "t3.small"', "  associate_public_ip_address = false", "  ebs_optimized               = true", "  monitoring                  = true", "", "  metadata_options {",  # noqa: E731
                               '    http_endpoint = "enabled"', f'    http_tokens   = "{tokens}"', "  }", "", "  root_block_device {", "    encrypted = true", "  }", "}")
    configmap = lines("apiVersion: v1", "kind: ConfigMap", "metadata:", "  name: shop-config", "  namespace: shop", "data:", "  LOG_LEVEL: info")
    bad = {
        "마지막 단계만 root인 이미지": lambda: hit(*docker("FROM node:22-alpine AS build", "WORKDIR /src", "COPY . .", "USER node", "RUN npm run build", "", "FROM nginx:1.28-alpine", "COPY --from=build /src/dist /usr/share/nginx/html", "HEALTHCHECK CMD wget -qO- http://127.0.0.1/ || exit 1"), "FROM nginx"),
        "일반 사용자 뒤에 다시 USER 0": lambda: hit(*docker("FROM python:3.12-slim", "RUN useradd --uid 10001 app", "USER app", "COPY . /app", "USER 0:0", "HEALTHCHECK CMD true", 'CMD ["python", "/app/a.py"]'), "USER 0:0"),
        "태그가 없는 이미지": lambda: hit(*docker("FROM node", "WORKDIR /app", "COPY . .", "USER node", "HEALTHCHECK CMD true", 'CMD ["node", "a.js"]'), "FROM node"),
        "컴포즈 seccomp 끔": lambda: hit(*compose("    security_opt:", "      - seccomp:unconfined"), "seccomp:unconfined"),
        "컴포즈 호스트 전체 폴더, 풀어 적음": lambda: hit(*compose("    volumes:", "      - type: bind", "        source: /", "        target: /host"), "source: /"),
        "컴포즈 둘째 서비스의 Redis 공개": lambda: hit(*compose("  cache:", "    image: redis:7.4-alpine", "    ports:", '      - "0.0.0.0:6379:6379"'), "6379"),
        "컴포즈 쉬운 비밀번호, 목록": lambda: hit(*compose("  db:", "    image: postgres:17.2", "    environment:", "      - POSTGRES_USER=app", "      - POSTGRES_PASSWORD=postgres"), "POSTGRES_PASSWORD"),
        "모든 포트를 전 세계에": lambda: hit(*tf(f'resource "aws_security_group" "{n()}" {{', '  description = "app"', "", "  ingress {", '    description = "all"', "    from_port   = 0", "    to_port     = 0", '    protocol    = "-1"', '    cidr_blocks = ["0.0.0.0/0"]', "  }", "}"), "cidr_blocks"),
        "SSH를 IPv6 전체에": lambda: hit(*tf(f'resource "aws_security_group" "{n()}" {{', '  description = "admin"', "", "  ingress {", '    description      = "ssh"', "    from_port        = 22", "    to_port          = 22", '    protocol         = "tcp"', '    ipv6_cidr_blocks = ["::/0"]', "  }", "}"), "ipv6_cidr_blocks"),
        "원격 데스크톱을 전 세계에, 따로 적은 규칙": lambda: hit(*tf(f'resource "aws_security_group_rule" "{n()}" {{', '  description       = "rdp"', '  type              = "ingress"', "  from_port         = 3389", "  to_port           = 3389", '  protocol          = "tcp"', '  cidr_blocks       = ["0.0.0.0/0"]', "  security_group_id = aws_security_group.admin.id", "}"), "cidr_blocks"),
        "IMDSv1을 허용한 서버": lambda: hit(*server("optional"), "http_tokens"),
        "누구나 맡을 수 있는 IAM 역할": lambda: hit(*tf(f'resource "aws_iam_role" "{n()}" {{', "  assume_role_policy = jsonencode({", '    Version = "2012-10-17"', "    Statement = [{", '      Effect    = "Allow"', '      Principal = { AWS = "*" }', '      Action    = "sts:AssumeRole"', "    }]", "  })", "}"), "Principal"),
        "GCP 방화벽 SSH를 전 세계에": lambda: hit(*tf(f'resource "google_compute_firewall" "{n()}" {{', '  name    = "allow-ssh"', '  network = "shop"', "", "  allow {", '    protocol = "tcp"', '    ports    = ["22"]', "  }", "", '  source_ranges = ["0.0.0.0/0"]', "}"), "source_ranges"),
        # privileged와 allowPrivilegeEscalation: false는 쿠버네티스가 함께 받아 주지 않아 바꿔 적는다
        "디플로이먼트 privileged": lambda: hit(*k8s(deployment(name(), SAFE.replace("allowPrivilegeEscalation: false", "privileged: true") + PROBES)), "privileged: true"),
        "크론잡 도커 소켓": lambda: hit(*k8s(cronjob(name(), SAFE + lines("    volumeMounts:", "      - name: sock", "        mountPath: /var/run/docker.sock", "volumes:", "  - name: sock", "    hostPath:", "      path: /var/run/docker.sock"))), " path: /var/run/docker.sock"),
        "여러 문서 가운데 hostPID": lambda: hit(*k8s(configmap + "---\n" + deployment(name(), "hostPID: true\n" + SAFE + PROBES)), "hostPID: true"),
        "목록 안의 cluster-admin": lambda: hit(*k8s(lines("apiVersion: v1", "kind: List", "items:", "  - apiVersion: rbac.authorization.k8s.io/v1", "    kind: ClusterRoleBinding", "    metadata:", f"      name: {name()}", "    roleRef:", "      apiGroup: rbac.authorization.k8s.io", "      kind: ClusterRole", "      name: cluster-admin", "    subjects:", "      - kind: ServiceAccount", "        name: default", "        namespace: shop")), "name: cluster-admin"),
        "초기 컨테이너만 root": lambda: hit(*k8s(deployment(name(), SAFE + PROBES + lines("initContainers:", "  - name: init", "    image: registry.example.com/init:1.4.2", "    resources:", "      limits: {cpu: 100m, memory: 64Mi}", "    securityContext:", "      runAsNonRoot: false", "      runAsUser: 0", "      allowPrivilegeEscalation: false", "      readOnlyRootFilesystem: true", "      capabilities:", "        drop: [ALL]"))), "runAsUser: 0"),
    }
    good_raw = {
        "번호로 적은 일반 사용자": lambda: docker("FROM python:3.12-slim", "COPY . /app", "USER 10001:10001", "HEALTHCHECK CMD true", 'CMD ["python", "/app/a.py"]'),
        "ARG로 정한 이미지 판": lambda: docker("ARG PYTHON=3.12.8", "FROM python:${PYTHON}-slim", "RUN useradd --uid 10001 app", "COPY . /app", "USER app", "HEALTHCHECK CMD true"),
        "다이제스트로 고정한 이미지": lambda: docker(f"FROM alpine:3.22@sha256:{r.word(64, HEX)}", "RUN adduser -D -u 10001 app", "USER app", "HEALTHCHECK CMD true"),
        "앞 단계를 이어 쓴 이미지": lambda: docker("FROM python:3.12-slim AS base", "RUN useradd --uid 10001 app", "", "FROM base AS final", "COPY . /app", "USER app", "HEALTHCHECK CMD true"),
        "잠깐 root였다가 돌아옴": lambda: docker("FROM node:22-alpine", "USER root", "RUN mkdir -p /data && chown node:node /data", "USER node", "HEALTHCHECK CMD true", 'CMD ["node", "/app/a.js"]'),
        "컴포즈 안에서만 연 DB": lambda: compose("    expose:", '      - "5432"'),
        "컴포즈 이 컴퓨터에만, 풀어 적음": lambda: compose("    ports:", "      - target: 5432", "        published: 5432", "        host_ip: 127.0.0.1"),
        "컴포즈 권한을 줄임": lambda: compose('    user: "10001:10001"', "    read_only: true", "    cap_drop: [ALL]", "    cap_add: [NET_BIND_SERVICE]", "    security_opt:", "      - no-new-privileges:true"),
        "컴포즈 이름 붙인 볼륨": lambda: compose("    volumes:", "      - data:/var/lib/app", "volumes:", "  data: {}"),
        "공개를 막은 버킷": lambda: tf(f'resource "aws_s3_bucket_public_access_block" "{n()}" {{', "  bucket                  = aws_s3_bucket.files.id", "  block_public_acls       = true", "  block_public_policy     = true", "  ignore_public_acls      = true", "  restrict_public_buckets = true", "}"),
        "IMDSv2만 받는 서버": lambda: server("required"),
        "한 버킷만 읽는 IAM": lambda: tf(f'resource "aws_iam_policy" "{n()}" {{', "  policy = jsonencode({", '    Version = "2012-10-17"', '    Statement = [{ Effect = "Allow", Action = ["s3:GetObject"], Resource = "arn:aws:s3:::shop-files/public/*" }]', "  })", "}"),
        "모두 막는 IAM(Deny)": lambda: tf(f'resource "aws_iam_policy" "{n()}" {{', "  policy = jsonencode({", '    Version = "2012-10-17"', '    Statement = [{ Effect = "Deny", Action = "*", Resource = "*" }]', "  })", "}"),
        "SSH를 다른 보안 그룹에만": lambda: tf(f'resource "aws_security_group" "{n()}" {{', '  description = "app"', "", "  ingress {", '    description     = "ssh from bastion"', "    from_port       = 22", "    to_port         = 22", '    protocol        = "tcp"', "    security_groups = [aws_security_group.bastion.id]", "  }", "}"),
        "안전한 디플로이먼트": lambda: k8s(deployment(name(), "hostNetwork: false\nhostPID: false\nhostIPC: false\n" + SAFE + PROBES)),
        "안전한 크론잡": lambda: k8s(cronjob(name(), SAFE)),
        "여러 문서, Secret은 이름으로만": lambda: k8s(configmap + "---\n" + deployment(name(), SAFE + PROBES + lines("    env:", "      - name: DB_PASSWORD", "        valueFrom:", "          secretKeyRef:", "            name: shop-db", "            key: password"))),
        "목록 안의 좁은 역할": lambda: k8s(lines("apiVersion: v1", "kind: List", "items:", "  - apiVersion: rbac.authorization.k8s.io/v1", "    kind: Role", "    metadata:", f"      name: {name()}", "      namespace: shop", "    rules:", '      - apiGroups: [""]', '        resources: ["configmaps"]', '        resourceNames: ["shop-config"]', '        verbs: ["get"]')),
        "컨피그맵 글 안의 설정": lambda: k8s(configmap + lines("  README: |", "    아래처럼 쓰지 마세요.", "    privileged: true", "    hostNetwork: true")),
    }
    good = {kind: (lambda make=make: (*make(), None)) for kind, make in good_raw.items()}
    return "config", bad, good
