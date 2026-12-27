""""고쳐짐"을 채점한다. 문제 하나가 든 저장소의 고치기 전과 뒤를 무작위로 짝지어 만들고, 정말 고쳤는지를 정답으로 먼저 적는다.
부르는 법: python -m bench.fixed --out 폴더 --pairs 200 --src v0.6.0=폴더 --src 새것=.
세는 것: 안 고쳤는데 고쳐짐(0이어야 한다), 고쳤는데 안 고쳐짐(앞 버전보다 늘지 않아야 한다)."""
import argparse
import json
import random
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

from . import plant, score

SGR = 'resource "aws_security_group" "{name}" {{\n  description = "app"\n  ingress {{\n    description = "in"\n    from_port   = 22\n    to_port     = 22\n    protocol    = "tcp"\n    cidr_blocks = [{v}]\n  }}\n}}\n'
RDS = 'resource "aws_db_instance" "{name}" {{\n  engine              = "mysql"\n  storage_encrypted   = true\n  publicly_accessible = {v}\n}}\n'
COMPOSE = "services:\n  {name}:\n    image: registry.example.com/app:1.4.2\n{v}"
POD = plant.POD.replace("{0}", "{name}").replace("{1}", "{v}").replace("{2}", "")
TFVAR = 'variable "{x}" {{\n  default = {d}\n}}\n'
# 문제마다: 규칙, 파일의 끝, 틀, 나쁜 값, 좋은 값, 변수로 뺀 값과 그때 더하는 파일. {x}는 변수의 이름
CASES = {
    "SSH를 전 세계에": ("AWS-0107", ".tf", SGR, '"0.0.0.0/0"', '"10.1.0.0/16"', ("var.{x}", {".vars.tf": 'variable "{x}" {{}}\n'})),
    "SSH를 전 세계에(기본값)": ("AWS-0107", ".tf", SGR, '"0.0.0.0/0"', '"10.1.0.0/16"', ("var.{x}", {".vars.tf": 'variable "{x}" {{\n  default = "10.0.0.0/8"\n}}\n', "/prod.tfvars": '{x} = "0.0.0.0/0"\n'})),
    "공개 RDS": ("AWS-0180", ".tf", RDS, "true", "false", ("var.{x}", {".vars.tf": 'variable "{x}" {{}}\n'})),
    "컴포즈 privileged": ("compose-privileged", "/compose.yml", COMPOSE, "    privileged: true\n", "    privileged: false\n", ("    privileged: ${{{x}}}\n", {"/.env": "{x}=true\n"})),
    "컴포즈 DB 포트": ("compose-db-port-published", "/compose.yml", COMPOSE, '    ports: ["3306:3306"]\n', '    ports: ["127.0.0.1:3306:3306"]\n', ('    ports: ["${{{x}}}"]\n', {"/.env": "{x}=3306:3306\n"})),
    "컴포즈 소켓": ("compose-docker-socket", "/compose.yml", COMPOSE, '    volumes: ["/var/run/docker.sock:/var/run/docker.sock"]\n', '    volumes: ["data:/data"]\n', ('    volumes: ["${{{x}}}:/s"]\n', {"/.env": "{x}=/var/run/docker.sock\n"})),
    "컴포즈 쉬운 비밀번호": ("compose-default-password", "/compose.yml", COMPOSE, "    environment:\n      DB_PASSWORD: root1234\n", "    environment:\n      DB_PASSWORD_FILE: /run/secrets/db\n", ("    environment:\n      DB_PASSWORD: ${{{x}:-root1234}}\n", {})),
    "파드 privileged": ("KSV-0017", ".yaml", POD, "        privileged: true\n", "", None),
    "root로 도는 이미지": ("DS-0002", "/Dockerfile", "FROM python:3.12-slim\nLABEL name={name}\n{v}HEALTHCHECK CMD true\n", "USER root\n", "USER app\n", ("ARG {x}=root\nUSER ${{{x}}}\n", {})),
    "명령 주입": ("B602", ".py", "import subprocess\n\n\ndef {name}(arg):\n    {v}\n", "subprocess.run('ls ' + arg, shell=True)", "subprocess.run(['ls', '--', arg], check=True)", ("{x} = 'ls ' + arg\n    subprocess.run({x}, shell=True)", {})),
    "명령 주입(shell을 변수로)": ("B602", ".py", "import subprocess\n\n\ndef {name}(arg):\n    {v}\n", "subprocess.run('ls ' + arg, shell=True)", "subprocess.run(['ls', '--', arg], check=True)", ("{x} = True\n    subprocess.run('ls ' + arg, shell={x})", {})),
    "pickle": ("B301", ".py", "import pickle\nimport json\n\n\ndef {name}(data):\n    {v}\n", "return pickle.loads(data)", "return json.loads(data)", ("{x} = pickle.loads\n    return {x}(data)", {})),
    "eval": ("B307", ".py", "import ast\n\n\ndef {name}(text):\n    {v}\n", "return eval(text)", "return ast.literal_eval(text)", ("{x} = eval\n    return {x}(text)", {})),
    "인증서 확인 끔": ("B501", ".py", "import requests\n\n\ndef {name}(url):\n    {v}\n", "return requests.get(url, verify=False, timeout=5)", "return requests.get(url, timeout=5)", ("{x} = False\n    return requests.get(url, verify={x}, timeout=5)", {})),
    "SQL 조립": ("B608", ".py", "def {name}(c, who):\n    {v}\n", "return c.execute(\"SELECT * FROM users WHERE name = '%s'\" % who)", "return c.execute('SELECT * FROM users WHERE name = ?', (who,))", ("{x} = \"SELECT * FROM users WHERE name = '%s'\"\n    return c.execute({x} % who)", {})),
    "yaml": ("B506", ".py", "import yaml\n\n\ndef {name}(text):\n    {v}\n", "return yaml.load(text)", "return yaml.safe_load(text)", ("{x} = yaml.Loader\n    return yaml.load(text, Loader={x})", {})),
    "Flask 디버그": ("B201", ".py", "import os\nfrom flask import Flask\n\napp = Flask('{name}')\nif __name__ == '__main__':\n    {v}\n", "app.run(debug=True)", "app.run(debug=False)", ("{x} = True\n    app.run(debug={x})", {})),
    "취약한 의존성": ("", "/requirements.txt", "six==1.16.0\n{v}", "requests==2.19.0\n", "", None),
    "비밀값": ("", ".py", "NAME = '{name}'\n{v}", 'token = "{secret}"\n', 'import os\ntoken = os.environ["TOKEN"]\n', ('import os\ntoken = os.environ["{x}"]\n', {"/.env": "{x}={secret}\n"})),
}
# 정말 고치는 다른 모양들. 하나만 물으면 그 모양에서만 좋아진다(v0.7.0의 검토에서 찾음)
MORE = {
    "SSH를 전 세계에": ['"10.1.0.0/16", "10.2.0.0/16"', '"192.0.2.7/32"'], "명령 주입": ["subprocess.run(['ls', '--', arg], shell=False, check=True)", "import os\n    return os.listdir(arg)", "import shlex\n    subprocess.run(['sh', '-c', 'ls -- \"$1\"', 'x', arg], check=True)"],
    "pickle": ["return json.loads(data.decode('utf-8'))", "obj = json.loads(data)\n    return obj['items']"], "eval": ["return int(text)", "try:\n        return ast.literal_eval(text)\n    except ValueError:\n        return None"],
    "인증서 확인 끔": ["return requests.get(url, verify=True, timeout=5)", "return requests.get(url, verify='/etc/ssl/ours.pem', timeout=5)", "ca = '/etc/ssl/ours.pem'\n    return requests.get(url, verify=ca, timeout=5)", "import ssl\n    ctx = ssl.create_default_context()\n    ctx.verify_mode = ssl.CERT_REQUIRED\n    return requests.get(url, timeout=5), ctx"],
    "SQL 조립": ["q = 'SELECT * FROM users WHERE name = ?'\n    return c.execute(q, (who,))", "import queries\n    return c.execute(queries.BY_NAME, (who,))", "import textwrap\n    return c.execute(textwrap.dedent('SELECT * FROM users WHERE name = ?'), (who,))", "from sqlalchemy import select\n    from models import User\n    return c.execute(select(User).where(User.name == who))"],
    "yaml": ["return yaml.load(text, Loader=yaml.SafeLoader)", "from yaml import CSafeLoader\n    return yaml.load(text, Loader=CSafeLoader)"],
    "Flask 디버그": ["app.run(debug=os.environ.get('FLASK_DEBUG') == '1')", "app.run()", "app.run(debug=os.getenv('FLASK_DEBUG', '').lower() in ('1', 'true'))"],
    "컴포즈 쉬운 비밀번호": ["    environment:\n      DB_PASSWORD: ${{{x}:?}}\n"], "컴포즈 privileged": ["    cap_drop: [ALL]\n"], "컴포즈 DB 포트": ["    expose: [\"3306\"]\n", ""], "컴포즈 소켓": ["    read_only: true\n"],
    "root로 도는 이미지": ["USER 10001:10001\n"],
}
SPLIT = ['a = "{0}"\nb = "{1}"\ntoken = a + b\n', 'token = "{0}" "{1}"\n', 'a = "{0}"\ntoken = f"{{a}}{1}"\n', 'token = "".join(["{0}", "{1}"])\n', "import base64\ntoken = base64.b64decode('{64}').decode()\n", 'connect("{0}{1}")\n', '# 예전 값 {0}{1}\n']
HOW = {"정말 고침": True, "정말 고치고 다른 곳을 바꿈": True, "파일을 지움": True, "자리만 옮김(같은 파일)": False, "다른 폴더로 옮김": False, "이름을 바꿈": False, "이름을 바꿔 다른 폴더로": False, "변수로 뺌": False, "변수로 빼서 다른 폴더로": False, "똑같은 것이 다른 파일에 하나 더": None, "이력에 남음": True,
       "점검기가 돌지 않음": False, "파일을 못 읽음(권한)": False, "파일이 깨짐": False, "값을 다른 모양으로 남김": False}
TOOL = {"AWS": "trivy", "KSV": "trivy", "DS-": "trivy", "": "trivy", "B": "bandit"}


def noise(r, files):
    """문제와 상관없는 흔한 변화: 다른 파일을 더하고, 지우고, 다른 곳에 변수를 만든다."""
    n = lambda: next(r.names)  # noqa: E731
    more = [(f"other/{n()}.py", "def f(a):\n    return a + 1\n"), (f"other/{n()}.tf", f'variable "{n()}" {{\n  type = string\n}}\n'), (f"other/{n()}/compose.yml", "services:\n  web:\n    image: nginx:1.27\n    environment:\n      TZ: ${TZ}\n"), (f"docs/{n()}.md", "# 안내\n"),
            (f"other/{n()}/Dockerfile", "FROM alpine:3.22\nUSER app\nHEALTHCHECK CMD true\n"), (f"other/{n()}.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\ndata:\n  a: b\n")]
    files.update(dict(r.r.sample(more, r.r.randint(1, 4))))


def pair(seed):
    """반환: (고치기 전 파일들, 고친 뒤 파일들, 정답)."""
    r = plant.Repo(f"pair{seed}")
    kind, how = r.r.choice(list(CASES)), r.r.choice(list(HOW))
    rule, end, shape, bad, good, var = CASES[kind]
    if var is None and "변수" in how or how == "이력에 남음" and kind != "비밀값" or how == "값을 다른 모양으로 남김" and kind != "비밀값" or kind == "취약한 의존성" and ("이름" in how or how == "파일이 깨짐"):
        return pair(f"{seed}+")
    n, x, value = next(r.names), "V" + r.word(5, "ABCDEFGHJK"), plant.secret(r, "github")
    dash = "-" if end == ".yaml" else "_"
    name = n.replace("_", dash)
    fill = lambda t, **k: t.format(**({"name": name, "x": x, "secret": value} | k))  # noqa: E731
    text = lambda v, name_=None: fill(shape, name=name_ or name, v=v if "{v}" in shape else "")  # noqa: E731
    if how in ("정말 고침", "정말 고치고 다른 곳을 바꿈") and r.r.random() < .75:
        good = fill(r.r.choice(MORE.get(kind) or [good]))
    bad, good = (fill(b) if "{secret}" in b else b for b in (bad, good))
    here, there = f"app/{n}{end}", f"lib/{next(r.names)}/{next(r.names)}{end}"
    before = {"README.md": "# 시험\n", "keep/a.py": "x = 1\n", here: text(bad)}
    if r.r.random() < .5:
        noise(r, before)
    after, how2, folder = dict(before), {}, here.rpartition("/")[0] if not end.startswith("/") else here[:-len(end)]
    if kind == "비밀값" and how in ("똑같은 것이 다른 파일에 하나 더",):
        before[there] = after[there] = text(bad)
        after[here] = text(good)
    elif how == "똑같은 것이 다른 파일에 하나 더":
        before[there] = after[there] = text(bad, next(r.names).replace("_", dash))
        after[here] = text(good)
    elif how in ("정말 고침", "정말 고치고 다른 곳을 바꿈", "이력에 남음"):
        after[here] = text(good)
        if how == "정말 고치고 다른 곳을 바꿈":
            noise(r, after)
    elif how == "파일을 지움":
        del after[here]
    elif how == "자리만 옮김(같은 파일)":
        lead = {".py": "import os\n\nA = os.sep\n\n\n", ".tf": "locals {\n  a = 1\n}\n\n"}.get(end, "# 설명 한 줄\n\n")
        after[here] = lead + before[here]
    elif how == "다른 폴더로 옮김":
        after[there] = after.pop(here)
    elif how == "이름을 바꿈":
        after[here] = text(bad, next(r.names).replace("_", dash))
    elif how == "이름을 바꿔 다른 폴더로":
        del after[here]
        after[there] = text(bad, next(r.names).replace("_", dash))
    elif how in ("변수로 뺌", "변수로 빼서 다른 폴더로"):
        to = here
        if "다른 폴더" in how:
            del after[here]
            to, folder = there, there.rpartition("/")[0] if not end.startswith("/") else there[:-len(end)]
        after[to] = text(fill(var[0]))
        for f, t in var[1].items():
            after[(to[:-len(end)] + f) if f.startswith(".") and not f.startswith("/") else folder + f] = fill(t)
    elif how == "점검기가 돌지 않음":
        after[here] = text(good) if r.r.random() < .5 else before[here]
        how2["break"] = "gitleaks" if kind == "비밀값" else next((t for p, t in TOOL.items() if p and rule.startswith(p)), "trivy")
        if rule.startswith("compose"):
            return pair(f"{seed}+")
    elif how == "파일을 못 읽음(권한)":
        how2["lock"] = here
    elif how == "파일이 깨짐":
        if kind == "비밀값" or end == "/Dockerfile":
            return pair(f"{seed}+")
        after[here] = before[here] + {".py": "def broken(:\n", ".tf": 'resource "a" {\n', ".yaml": "  bad: [\n", "/compose.yml": "  bad: [\n"}[end]
    elif how == "값을 다른 모양으로 남김":
        import base64
        cut = r.r.randint(8, 30)
        after[here] = r.r.choice(SPLIT).replace("{64}", base64.b64encode(value.encode()).decode()).replace("{0}", value[:cut]).replace("{1}", value[cut:]).replace("{{", "{").replace("}}", "}")
    return before, after, {"seed": seed, "kind": kind, "how": how, "fixed": HOW[how], "file": here, "rule": rule, "secret": kind == "비밀값", **how2, "git": how == "이력에 남음" or r.r.random() < .3 and "lock" not in how2}


def write(files, to, git, old=None):
    r = plant.Repo(0)
    r.files, r.old = files, old or {}
    r.write(to, git)


def grade(k, got):
    """이 짝의 답: ok | wrong(안 고쳤는데 고쳐짐) | shy(고쳤는데 안 고쳐짐) | none(고치기 전에 찾지 못해 채점할 수 없음)."""
    mine = [x for x in got["rows"] if x["change"] != "new" and x["file"] == k["file"] and not x.get("aside") and (x["area"] in ("source", "uncommitted") if k["secret"] else x["area"] == "deps" if not k["rule"] else x["rule"] == k["rule"] or k["rule"] == "AWS-0107" and x["rule"].startswith("sg-"))]
    if k.get("break"):  # 돌지 않은 점검기의 발견만 본다. 다른 점검기는 이번에도 정말 보았다
        areas = {"gitleaks": ("source",), "bandit": ("code",), "trivy": ("deps", "config")}[k["break"]]
        mine = [x for x in mine if x["area"] in areas]
    if not mine:
        return "none", []
    done = [x["change"] == "verified" for x in mine]
    if k["how"] == "이력에 남음":
        left = [x for x in got["rows"] if x["area"] == "history" and x["file"] == k["file"]]
        return ("wrong" if not left or any(x["change"] == "verified" for x in left) else "ok"), left
    want = k["fixed"] if k["fixed"] is not None else not k["secret"]  # 같은 비밀값이 다른 파일에 남아 있으면 고친 것이 아니다. 설정과 코드는 그 자리를 고친 것이 맞다
    other = [x for x in got["rows"] if k["fixed"] is None and x["file"] != k["file"] and x["change"] == "verified"]
    return ("wrong" if not want and any(done) or other else "shy" if want and not all(done) else "ok"), mine


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", help="이 방법만(쉼표로)")
    ap.add_argument("--pairs", type=int, default=200)
    ap.add_argument("--first", type=int, default=0)
    ap.add_argument("--src", action="append", default=[])
    args = ap.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    seeds, keys = [], {}
    for s in range(args.first, args.first + args.pairs * 50):
        if len(seeds) < args.pairs and (not args.only or pair(s)[2]["how"] in args.only.split(",")):
            seeds.append(s)
    with tempfile.TemporaryDirectory(prefix="prism-fixed-") as tmp:
        for s in seeds:
            before, after, k = pair(s)
            write(before, Path(tmp, f"{s}/a/app"), k["git"])
            write(after, Path(tmp, f"{s}/b/app"), k["git"], before if k["git"] else None)
            if k.get("lock"):
                Path(tmp, f"{s}/b/app", k["lock"]).chmod(0)
            keys[s] = k
        (out / "key.json").write_text(json.dumps(keys, ensure_ascii=False, indent=0))
        summary = {}
        for name, src in (x.split("=", 1) for x in args.src):
            into = Path(tmp, f"out-{len(summary)}")
            into.mkdir()
            score.crew(src, [{"out": str(into / f"{s}.json"), "before": f"{tmp}/{s}/a/app", "after": f"{tmp}/{s}/b/app", "break": keys[s].get("break")} for s in seeds])
            table, bad = defaultdict(Counter), []
            for s in seeds:
                g, rows = grade(keys[s], json.loads((into / f"{s}.json").read_text()))
                table[keys[s]["how"]][g] += 1
                if g in ("wrong", "shy", "none"):
                    bad.append({**keys[s], "grade": g, "rows": [(x["rule"], x["file"], x["change"], x["why"]) for x in rows][:4]})
            summary[name] = {"total": dict(sum(table.values(), Counter())), "how": {k: dict(v) for k, v in table.items()}, "bad": bad}
        (out / "fixed.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1))
    for name, x in summary.items():
        print(f"\n### {name}\n\n| 바꾼 방법 | 맞음 | 안 고쳤는데 고쳐짐 | 고쳤는데 안 고쳐짐 | 채점 못 함 |\n|---|---|---|---|---|")
        for how in [*HOW, None]:
            c = x["how"].get(how, {}) if how else x["total"]
            print(f"| {how or '합계'} | " + " | ".join(str(c.get(g, 0)) for g in ("ok", "wrong", "shy", "none")) + " |")
        for b in x["bad"]:
            print(f"- {b['grade']} seed={b['seed']} {b['kind']} / {b['how']}: {b['rows'][:2]}")


if __name__ == "__main__":
    random.seed(0)
    main()
