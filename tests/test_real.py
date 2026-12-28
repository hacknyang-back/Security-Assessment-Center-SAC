"""진짜 저장소와 진짜 도구에서 나온 결함(v0.5.0). 견본에는 없던 모양이며, 제품 이름과 약점은 적지 않는다."""
import hashlib
import json
import os
import shutil
import sqlite3
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from prism import api, backup, config, db, deps, judge, outside
from prism import findings as F
from prism import scan as S
from prism.cli import provisional
from prism.mask import mask
from prism.scan import Scan
from tests.test_ai import connect
from tests.test_api import BASE, C2, Web, home, project, report, run_scan, web  # noqa: F401
from tests.test_backup import bring, edit
from tests.test_outside import put, rows
from tests.test_review import KEY, fake_key, git, new_repo
from tests.test_scan import need_tools


def merged(path):
    """브랜치에 비밀값이 하나, 병합하면서 넣은 비밀값이 하나 있고 지금은 둘 다 지운 저장소."""
    repo = new_repo(path, {"a.py": "x = 1\n"})
    git(repo, "checkout", "-qb", "feature")
    (repo / "b.py").write_text(f'AWS_ACCESS_KEY_ID = "{fake_key()}"\n')
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "c2")
    git(repo, "checkout", "-q", "main")
    (repo / "c.py").write_text("z = 1\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "c3")
    git(repo, "merge", "-q", "--no-ff", "--no-commit", "feature")
    (repo / "d.py").write_text(f'AWS_ACCESS_KEY_ID = "{fake_key()}"\n')
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "merge")
    git(repo, "rm", "-q", "b.py", "d.py")
    git(repo, "commit", "-qm", "c4")
    return repo


@need_tools
@pytest.mark.parametrize("since", [S.REMERGE, (99, 0)])
def test_merges_are_read_with_old_git_and_nothing_is_counted_twice(tmp_path, monkeypatch, since):
    """Git 2.34(Ubuntu 22.04)에는 remerge가 없다. 다른 방법으로 보고, 합친 브랜치의 값을 두 번 적지 않는다."""
    monkeypatch.setattr(S, "REMERGE", since)
    r = Scan(KEY).run_all(("folder", str(merged(tmp_path / "r"))), None)
    assert r["areas"]["history"]["status"] == "ok"
    assert sorted(f["file"] for f in r["findings"] if f["area"] == "history") == ["b.py", "d.py"]


@need_tools
def test_git_error_inside_gitleaks_is_not_zero(tmp_path, monkeypatch):
    """Gitleaks는 git이 실패해도 0건, 종료 코드 0으로 끝난다. 이것을 '찾은 노출 없음'으로 읽지 않는다."""
    real = Scan.gitleaks
    monkeypatch.setattr(Scan, "gitleaks", lambda self, mode, target, merges="": real(self, mode, target, "no-such-way"))
    r = Scan(KEY).run_all(("folder", str(merged(tmp_path / "r"))), None)
    assert r["areas"]["history"]["status"] == "partial" and "읽지 못함" in r["areas"]["history"]["reason"]
    assert F.counts(r)["history"] is None and r["status"] == "partial"
    assert provisional(r)["checks"]["C3"]["state"] == "NOT_TESTED"
    assert r["areas"]["source"]["status"] == "ok"


# ---------------- 오탐의 까닭: 비밀값
def by(r, area, rule=None):
    return [f for f in r["findings"] if f["area"] == area and rule in (None, f["rule"])]


@need_tools
def test_checksums_of_files_in_the_repo_are_not_secrets(tmp_path):
    """잠금 파일의 `"dist/x-tokens.css": "<해시>"`는 이름에 token이 있어 키처럼 보인다. 직접 계산해 같을 때만 뺀다."""
    css, other = b":root{--a:1}\n", hashlib.sha256(b"not a file").hexdigest()
    lock = lambda a, b: json.dumps({"files": {"dist/x-tokens.css": a, "dist/y-tokens.css": b}}, indent=1)  # noqa: E731
    repo = new_repo(tmp_path / "r", {"kit/dist/x-tokens.css": css.decode(), "kit/x.lock.json": lock(hashlib.sha256(css).hexdigest(), other)})
    r = Scan(KEY).run_all(("folder", str(repo)), None)
    for area in ("source", "history"):
        got = {bool(f["aside"]) for f in by(r, area)}
        assert got == {True, False} and len(by(r, area)) == 2 and len(r["secrets"][area]) == 1  # 파일이 없는 해시는 그대로 비밀값으로 센다
    assert "kit/dist/x-tokens.css의 SHA256" in next(f["aside"] for f in by(r, "source") if f["aside"])
    assert hashlib.sha256(css).hexdigest() not in json.dumps(r) and other not in json.dumps(r)
    (repo / "kit/dist/x-tokens.css").write_text("changed")
    git(repo, "commit", "-qam", "c2")
    r = Scan(KEY).run_all(("folder", str(repo)), None)
    assert not any(f["aside"] for f in by(r, "source")) and len(r["secrets"]["source"]) == 2  # 지금 파일과 다르면 증명되지 않는다


@need_tools
def test_minified_javascript_code_is_not_a_secret(tmp_path):
    repo = new_repo(tmp_path / "r", {"v.js": "t.FourKeyMap=t.TwoKeyMap=void 0;\n", "w.js": 'const apiKeyMap = "t.TwoKeyMap=void";\n'})
    r = Scan(KEY).run_all(("folder", str(repo)), None)
    got = {f["file"]: bool(f["aside"]) for f in by(r, "source")}
    assert got["v.js"] is True and got.get("w.js", False) is False
    assert len(r["secrets"]["source"]) == len([f for f in by(r, "source") if not f["aside"]])


# ---------------- 오탐의 까닭: 코드
TEST = "def test_a():\n    assert 1\n"
CODE = {  # 이름: (규칙, 까닭이 붙는 코드, 붙으면 안 되는 비슷한 코드들)
    "견주기": ("B104", 'def f(h):\n    return h in ("0.0.0.0", "::")\n', ['def f(s):\n    s.bind(("0.0.0.0", 80))\n', 'H = "0.0.0.0"\n']),
    "고정된 명령": ("B603", 'import subprocess\nA = "ls"\nsubprocess.run([A, "-l"], check=True)\n', [
        'import subprocess\ndef f(x):\n    subprocess.run(["ls", x])\n', 'import subprocess\nA = "ls"\nA = input()\nsubprocess.run([A, "-l"])\n',
        'import subprocess\nsubprocess.run(["ls"], -1, input())\n', 'import subprocess\ndef f(**k):\n    subprocess.run(["ls"], **k)\n',
        'import subprocess\ndef f(x):\n    return subprocess.check_output(x).decode().startswith(("a", "b"))\n',  # 자리가 같은 바깥 호출의 인자로 증명하지 않는다
        'import subprocess\ndef f(x):\n    subprocess.run(["/bin/sh", "-s"], input=x, text=True)\n', 'import subprocess\ndef f(x):\n    subprocess.run(["/usr/bin/make"], cwd=x)\n']),
    "고정된 SQL": ("B608", 'T = "a"\ndef f(c, ids):\n    c.execute("SELECT x FROM %s WHERE i IN (%s)" % (T, ",".join("?" for _ in ids)), ids)\n', [
        'def f(c, t):\n    c.execute("SELECT x FROM %s" % t)\n', 'T = ["a"]\nT.append(input())\ndef f(c):\n    c.execute("SELECT x FROM %s" % ",".join(T))\n',
        'T = "a"\ndef f(c, u):\n    q = "SELECT x FROM %s WHERE a = " % T\n    c.execute(q + u)\n',
        'T = "a"\nclass R:\n    Q = "SELECT x FROM " + T + " WHERE a = \'%s\'"\n    def f(self, c, u):\n        c.execute(self.Q % u)\n', 'T = "a"\nQ = "SELECT x FROM " + T + " WHERE a = \'%s\'"\n',
        'T = "a"\ndef f(c, u):\n    q = []\n    q.append("SELECT x FROM " + T)\n    q.append(u)\n    c.execute("".join(q))\n', 'T = "a"\ndef f(c, u, more):\n    c.execute(more("SELECT x FROM " + T, u))\n']),
    "한 번만 정한 이름": ("B608", 'def f(c, ids):\n    marks = ",".join("?" * len(ids))\n    c.execute(f"SELECT x FROM t WHERE i IN ({marks})", ids)\n', [
        'def f(c, u):\n    m = "a"\n    m += u\n    c.execute(f"SELECT x FROM {m}")\n', 'def f(c, m="a"):\n    c.execute(f"SELECT x FROM {m}")\n', 'def f(c, u):\n    for m in u:\n        c.execute(f"SELECT x FROM {m}")\n',
        'def f(c, u):\n    m = ["a"]\n    m.append(u)\n    k = ",".join(m)\n    c.execute(f"SELECT x FROM {k}")\n', 'def f(c, u):\n    m = u\n    c.execute(f"SELECT x FROM {m}")\n']),
    "정해 둔 표에서 고른 이름": ("B608", 'BY = {"name": "name", "date": "made"}\ndef f(c, k):\n    o = BY.get(k, "name")\n    c.execute(f"SELECT x FROM t ORDER BY {o} {BY[k]}")\n', [
        'BY = {"name": "name"}\ndef f(c, k):\n    o = BY.get(k, k)\n    c.execute(f"SELECT x FROM t ORDER BY {o}")\n', 'BY = {"name": "name"}\ndef g(k, v):\n    BY[k] = v\ndef f(c, k):\n    c.execute(f"SELECT x FROM t ORDER BY {BY[k]}")\n',
        'BY = {"name": "name"}\ndef g(more):\n    BY.update(more)\ndef f(c, k):\n    c.execute(f"SELECT x FROM t ORDER BY {BY[k]}")\n', 'BY = {"name": "name"}\ndef g(h):\n    h(BY)\ndef f(c, k):\n    c.execute(f"SELECT x FROM t ORDER BY {BY[k]}")\n',
        'BY = {"name": "name", "x": input()}\ndef f(c, k):\n    c.execute(f"SELECT x FROM t ORDER BY {BY[k]}")\n', 'def f(c, k, BY):\n    c.execute(f"SELECT x FROM t ORDER BY {BY[k]}")\n']),
    "고정된 코드": ("B102", 'S = "x = 1"\nexec(compile(S, "a", "exec"))\n', ['exec(input())\n', 'def compile(*a):\n    return input()\nexec(compile("x", "a", "exec"))\n',
        'S = "x = 1"\ndef f(x):\n    globals()["S"] = x\nexec(S)\n', 'S = "x = 1"\nsetattr(M, "S", input())\nexec(S)\n']),
    "빈 비밀번호 칸": ("B105", 'D = {"password": None, "a": 1}\n', ['D = {"password": "hunter2-hunter2"}\n', 'D = {"password": ""}\n']),
    "고정된 주소": ("B310", 'from urllib.request import urlopen\ndef f(x):\n    urlopen("https://a.example/" + x)\n', ['from urllib.request import urlopen\ndef f(x):\n    urlopen(x + "https://")\n',
        'from urllib.request import urlopen\ndef f(x):\n    return urlopen(x).read().decode().replace("http://", "https://")\n']),
    "임시 이름": ("B108", 'import subprocess\nsubprocess.run(["mktemp", "-d", "/tmp/x.XXXXXX"])\n', ['import subprocess\nsubprocess.run(["mktemp", "-u", "/tmp/x.XXXXXX"])\n', 'open("/tmp/x", "w")\n']),
    "불러오기": ("B404", 'import subprocess\ndef f(x):\n    subprocess.run(x)\n', ['import subprocess\nsubprocess.run(["ls"])\ng = subprocess\n', 'import subprocess\ndef f(x):\n    subprocess.getoutput(x)\n    map(subprocess.run, x)\n']),
}


@need_tools
def test_code_context_only_says_what_the_file_proves(tmp_path):
    """규칙을 끄지 않는다. 파일 안에서 맞지 않음이 증명되면 까닭을 붙이고, 비슷하지만 증명되지 않는 것은 그대로 둔다."""
    files = {}
    for n, (_, good_, bad) in enumerate(CODE.values()):
        files |= {f"g{n}.py": good_, **{f"b{n}_{m}.py": x for m, x in enumerate(bad)}}
    r = Scan(KEY).run_all(("folder", str(new_repo(tmp_path / "r", files | {"tests/test_a.py": TEST, "app.py": TEST, "app/ab_test.py": "def allow(u):\n    assert u.admin\n"}))), None)
    for n, (name, (rule, _, bad)) in enumerate(CODE.items()):
        assert [bool(f["aside"]) for f in by(r, "code", rule) if f["file"] == f"g{n}.py"] == [True], name
        for m in range(len(bad)):
            assert [bool(f["aside"]) for f in by(r, "code", rule) if f["file"] == f"b{n}_{m}.py"] == [False], (name, m)
    assert {f["file"]: (f["test"], bool(f["aside"])) for f in by(r, "code", "B101")} == {"tests/test_a.py": (True, True), "app.py": (False, False), "app/ab_test.py": (True, False)}


@need_tools
def test_context_failure_leaves_every_finding_open(tmp_path, monkeypatch):
    monkeypatch.setattr(S.context, "__file__", str(tmp_path / "none.py"))
    r = Scan(KEY).run_all(("folder", str(new_repo(tmp_path / "r", {"tests/test_a.py": TEST}))), None)
    assert [f["aside"] for f in by(r, "code")] == [None] and r["areas"]["code"]["status"] == "ok"


def finding(rule="B105", **k):
    return {"tool": "bandit", "rule": rule, "area": "code", "category": "code", "severity": "LOW", "file": "a.py", "line": 1, "title": rule, "key": f"bandit|{rule}|{k.get('file', 'a.py')}|1", **k}


def test_product_code_comes_before_test_code_and_proven_ones_are_left_out():
    fs = [finding("B105", file="tests/a.py", test=True, severity="HIGH"), finding("B608", severity="MEDIUM"), finding("B101", file="tests/b.py", test=True, aside="시험의 assert")]
    t = F.tasks(fs)
    assert [x["title"].split("(")[1][:4] for x in t] == ["B608", "B105"] and t[1]["title"].endswith("시험 코드")
    assert F.tasks([{**fs[2], "status": "open"}])  # 사람이 다시 열면 할 일이 된다


# ---------------- 놓침: 읽지 않은 것을 읽었다고 하지 않는다
@need_tools
def test_dependencies_that_were_not_read_are_named(tmp_path):
    files = {"requirements.txt": "flask==2.0.0\nrequests>=2  # 범위\n", "requirements-dev.txt": "jinja2==2.0\n", "web/package.json": '{"dependencies": {"lodash": "^4"}}',
             "lib/package.json": '{"name": "x"}'}
    r = Scan(KEY).run_all(("folder", str(new_repo(tmp_path / "r", files))), None)
    a = r["areas"]["deps"]
    assert {x["file"] for x in a["read"]} == {"requirements.txt", "requirements-dev.txt"}  # 이름이 다른 requirements 파일도 읽는다
    assert {f["package"].lower() for f in by(r, "deps")} >= {"flask", "jinja2"}
    assert {(g["file"], tuple(g["names"] or ())) for g in a["gaps"]} == {("requirements.txt", ("requests",)), ("web/package.json", ())}
    assert {u["where"] for u in F.unchecked(r) if u["area"] == "의존성"} == {"requirements.txt", "web/package.json"}


@need_tools
@pytest.mark.parametrize("after,change", [("flask>=2.0.0\n", "incomparable"), ("flask==99.0\n", "verified"), ("", "verified")])
def test_removing_the_version_is_not_a_fix(tmp_path, after, change):
    """버전을 지우면 점검기는 그 줄을 말없이 건너뛴다. 사라진 취약점을 '재점검으로 확인됨'이라고 하면 안 된다."""
    repo = new_repo(tmp_path / "r", {"requirements.txt": "flask==2.0.0\n", "a.py": "x = 1\n"})
    one = Scan(KEY).run_all(("folder", str(repo)), None)
    (repo / "requirements.txt").write_text(after)
    git(repo, "commit", "-qam", "c2")
    two = Scan(KEY).run_all(("folder", str(repo)), None)
    rows = [x for x in F.compare(one, two) if x["finding"]["area"] == "deps"]
    assert rows and {x["change"] for x in rows} == {change}


@pytest.mark.parametrize("line,want", [  # 버전이 정해진 것, 정해지지 않은 것, 가리키는 파일, 바로 설치하는 줄
    ("a==1.0", ("a", "", "", 0)), ("a[x]==1.0 ; python_version>'3'", ("a", "", "", 0)), ("a==1.0 --hash=sha256:aa", ("a", "", "", 0)), ("a==1.0 \\\n  --hash=sha256:aa", ("a", "", "", 0)), ("a == 1.*", ("", "a", "", 0)),
    ("a", ("", "a", "", 0)), ("a~=1.0", ("", "a", "", 0)), ("a>=1,==1.2", ("", "a", "", 0)), ("a @ https://x.example/a.whl", ("", "a", "", 0)), ("-r other.txt", ("", "", "other.txt", 0)), ("# a", ("", "", "", 0)),
    ("-e ./lib", ("", "", "", 1)), ("-e .[dev]", ("", "", "", 0)), ("git+https://u:hunter2-pw@x.example/a.git#egg=a", ("", "", "", 1)), ("vendor/a", ("", "", "", 1)), ("<<<<<<< HEAD", ("", "읽을 수 없는 줄", "", 0))])
def test_requirement_lines(line, want):
    pinned, loose, refs, direct, _ = deps.required(line + "\n")
    assert (" ".join(pinned), " ".join(loose), " ".join(refs), direct) == want


NPM = '{"dependencies": {"lodash": "^4"}}'
LOCK = '{"lockfileVersion": 3, "packages": {"": {}, "node_modules/lodash": {"version": "4.17.15"}%s}}'
LEFT = [  # 이름, 두 번째 점검의 파일, 점검기가 읽은 것, 사라진 취약점의 파일, 남는 까닭이 있는가
    ("아래 폴더의 잠금만 지움", {"package.json": NPM, "package-lock.json": LOCK % "", "web/package.json": NPM}, {"package-lock.json": ["lodash"]}, "web/package-lock.json", True),
    ("workspace는 위의 잠금이 정함", {"package.json": NPM, "package-lock.json": LOCK % ', "web": {}', "web/package.json": NPM}, {"package-lock.json": ["lodash"]}, "web/package-lock.json", False),
    ("workspace의 잠금을 지움", {"package.json": '{"workspaces": ["packages/*"]}', "packages/a/package.json": NPM}, {}, "package-lock.json", True),
    ("잠금 파일이 깨짐", {"package.json": NPM, "package-lock.json": "<<<<<<< HEAD\n" + LOCK % ""}, {}, "package-lock.json", True),
    ("다른 파일을 가리킴", {"requirements.txt": "-r deps/common\n"}, {}, "requirements.txt", True),
    ("저장소에서 바로 설치", {"requirements.txt": "a==1\ngit+https://x.example/lodash.git\n"}, {"requirements.txt": ["a"]}, "requirements.txt", True),
    ("점검기가 모르는 ==", {"requirements.txt": "lodash===4.17.15\n"}, {}, "requirements.txt", True),
    ("setup.py로 옮김", {"setup.py": "setup(install_requires=['lodash==4'])"}, {}, "requirements.txt", True),
    ("깨진 go.mod", {"go.mod": "<<<<<<< HEAD\nrequire lodash v1\n"}, {}, "go.mod", True),
    ("conda의 pip 목록", {"environment.yml": "dependencies:\n  - python=3.12\n  - pip:\n    - lodash==4\n"}, {"environment.yml": ["python"]}, "requirements.txt", True),
    ("같은 파일에서 다른 버전으로 읽음", {"requirements.txt": "lodash==5\n", "setup.py": "setup(install_requires=['x'])"}, {"requirements.txt": ["lodash"]}, "requirements.txt", False),
    ("정말 지움", {"requirements.txt": "a==1\n", "go.mod": "module x\n"}, {"requirements.txt": ["a"]}, "requirements.txt", False),
    ("다른 언어의 빈틈", {"requirements.txt": "a==1\n", "web/package.json": NPM}, {"requirements.txt": ["a"]}, "requirements.txt", False),
]


@pytest.mark.parametrize("name,files,read,was,left", LEFT, ids=[x[0] for x in LEFT])
def test_a_package_that_disappeared_is_fixed_only_if_it_was_looked_for(name, files, read, was, left):
    gaps = deps.gaps(files, files.get, read)
    why = deps.unread({"gaps": gaps, "read": [{"file": f, "names": "\n".join(n)} for f, n in read.items()]})({"file": was, "package": "lodash"})
    assert bool(why) == left, (gaps, why)
    assert "hunter2" not in json.dumps(gaps)


@need_tools
def test_a_file_that_makes_the_check_slow_does_not_stop_the_server(tmp_path, monkeypatch):
    """의존성 파일은 서버 밖에서 시간 한도 안에서 읽는다. 끝내지 못하면 '확인 못 함'이다."""
    assert deps.required("a==1" + " " * 200_000 + "x")[1] == ["a"]
    monkeypatch.setitem(S.TIMEOUT, "deps", 0)
    a = Scan(KEY).run_all(("folder", str(new_repo(tmp_path / "r", {"requirements.txt": "flask==2.0.0\n"}))), None)["areas"]["deps"]
    assert a["gaps"][0]["names"] is None


@need_tools
def test_places_that_were_not_read_this_time_are_not_fixed(tmp_path):
    """폴더의 권한을 막거나, 링크로 바꾸거나, 빼고 보는 폴더로 옮긴 것은 고친 것이 아니다."""
    src = tmp_path / "shop"
    files = {"README.md": "x\n", "app/a.py": "import pickle\npickle.loads(x)\n", "app/requirements.txt": "flask==2.0.0\n", "app/Dockerfile": "FROM x:latest\n", "app/k.conf": f'aws_key = "{fake_key()}"\n'}
    for f, text in files.items():
        (src / f).parent.mkdir(parents=True, exist_ok=True)
        (src / f).write_text(text)
    one, app = Scan(KEY).run_all(("folder", str(src)), None), src / "app"
    assert {f["area"] for f in one["findings"]} == {"source", "deps", "config", "code"}

    def change(do, undo):
        do()
        two = Scan(KEY).run_all(("folder", str(src)), None)
        undo()
        return two, {x["change"] for x in F.compare(one, two)}
    two, got = change(lambda: app.chmod(0), lambda: app.chmod(0o755))
    assert got == {"incomparable"} and {two["areas"][a]["status"] for a in ("source", "deps", "config", "code")} == {"partial"}
    real = tmp_path / "real"
    assert change(lambda: (app.rename(real), app.symlink_to(real)), lambda: (app.unlink(), real.rename(app)))[1] == {"incomparable"}
    (src / "build").mkdir()
    assert change(lambda: app.rename(src / "build/app"), lambda: (src / "build/app").rename(app))[1] == {"incomparable"}
    shutil.rmtree(app)
    assert {x["change"] for x in F.compare(one, Scan(KEY).run_all(("folder", str(src)), None))} == {"verified"}  # 정말 지웠다


@need_tools
@pytest.mark.parametrize("name,text", [("main.tf", 'resource "aws_security_group" "a" {\n  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'),
                                       ("k.yaml", "apiVersion: v1\nkind: Pod\nmetadata:\n  name: a\nspec:\n  hostNetwork: true\n  containers:\n  - {name: a, image: x}\n")])
def test_a_broken_config_file_is_not_fixed(tmp_path, name, text):
    repo = new_repo(tmp_path / "r", {name: text, "ok.tf": "locals { a = 1 }\n"})
    one = Scan(KEY).run_all(("folder", str(repo)), None)
    (repo / name).write_text(text + "<<<<<<< HEAD\n  - bad: [\n")
    git(repo, "commit", "-qam", "c2")
    two = Scan(KEY).run_all(("folder", str(repo)), None)
    assert two["areas"]["config"]["status"] == "partial" and name in two["areas"]["config"]["reason"]
    assert {x["change"] for x in F.compare(one, two) if x["finding"]["area"] == "config"} == {"incomparable"}


@need_tools
def test_one_odd_line_does_not_hide_the_other_secrets(tmp_path):
    """해시인지 견주다가 파일 이름이 될 수 없는 글자를 만나도, 나머지 비밀값을 잃지 않는다."""
    word, value = "A1b2" * 100, os.urandom(32).hex()
    repo = new_repo(tmp_path / "r", {"a.json": f'{{"api_key": "{value}", "blob": "{word}"}}\n', "x.dat": "y" * 9000 + f'\napi_key = "{os.urandom(32).hex()}" \0 b\0c.txt\n', "k.conf": f'aws_key = "{fake_key()}"\n'})
    r = Scan(KEY).run_all(("folder", str(repo)), None)
    assert {r["areas"][a]["status"] for a in ("source", "history")} == {"ok"}
    assert {f["file"] for f in by(r, "source")} == {f["file"] for f in by(r, "history")} == {"a.json", "x.dat", "k.conf"}


@need_tools
def test_no_files_to_look_at_is_not_a_clean_result(tmp_path):
    """Dockerfile이 하나도 없는 저장소에 '설정: 확인함, 0건'이라고 하지 않는다. 있던 파일을 지운 것은 재점검으로 확인된다."""
    repo = new_repo(tmp_path / "r", {"a.py": "x = 1\n", "Dockerfile": "FROM alpine:3.20\n", "infra/main.tf": "locals { a = 1 }\n"})
    one = Scan(KEY).run_all(("folder", str(repo)), None)
    assert one["areas"]["config"]["status"] == one["areas"]["rules"]["status"] == "ok" and by(one, "config")
    git(repo, "rm", "-q", "Dockerfile", "infra/main.tf")
    git(repo, "commit", "-qm", "c2")
    two = Scan(KEY).run_all(("folder", str(repo)), None)
    assert {two["areas"][a]["status"] for a in ("config", "rules", "deps")} == {"not_applicable"} and two["status"] == "ok"
    assert {x["change"] for x in F.compare(one, two) if x["finding"]["area"] == "config"} == {"verified"}
    table = {x["where"]: x["result"] for x in F.scan_table(two, provisional(two))}
    assert table["의존성·Dockerfile·Terraform"] == "파일 없음, 파일 없음" and table["Compose·보안 그룹"] == "파일 없음"


# ---------------- 서버: 상태와 화면이 같은 말을 한다
def vuln(**k):
    return {"tool": "trivy", "rule": "CVE-2023-30861", "area": "deps", "category": "vuln", "severity": "HIGH", "file": "requirements.txt", "line": None, "package": "Flask",
            "installed": "2.0.0", "fixed": "2.2.5", "title": "x", "key": "trivy|CVE-2023-30861|deps|requirements.txt|Flask|2.0.0", **k}


def test_proven_findings_are_set_aside_but_a_person_can_reopen_them(web, monkeypatch):
    P = project(web)
    rep = report(findings=[finding("B101", file="tests/a.py", test=True, aside="시험의 assert")])
    rid = run_scan(web, P, monkeypatch, rep)["id"]
    row = web("GET", f"{P}/findings")["rows"][0]
    assert (row["status"], row["status_label"], row["status_reason"]) == ("aside", "이 자리에는 해당 없음", "시험의 assert")
    assert web("GET", f"{P}/scans/{rid}/results")["tasks"] == []
    code = lambda: next(a for a in web("GET", f"{P}/trust")["areas"] if a["key"] == "code")  # noqa: E731
    assert code()["state"] == "ready" and "1건은 발견 목록에 따로" in code()["note"]
    web("POST", f"{P}/findings/{row['id']}/status", json={"status": "open", "reason": "제품에서도 씀"})
    assert web("GET", f"{P}/findings")["rows"][0]["status"] == "open" and code()["state"] == "action"
    rid = run_scan(web, P, monkeypatch, rep)["id"]
    assert web("GET", f"{P}/findings")["rows"][0]["status"] == "open" and len(web("GET", f"{P}/scans/{rid}/results")["tasks"]) == 1  # 다시 점검해도 사람의 결정이 남는다
    run_scan(web, P, monkeypatch, report())
    assert web("GET", f"{P}/findings")["rows"][0]["status"] == "verified"


def test_old_findings_do_not_become_fixed_when_they_are_set_aside(web, monkeypatch):
    """0.4.0에서 열려 있던 발견은 올린 뒤에도 '재점검으로 확인됨'이 아니라 까닭과 함께 남는다."""
    P = project(web)
    before = report(source=["t" * 16])
    f = before["findings"][0]
    run_scan(web, P, monkeypatch, before)
    assert web("GET", f"{P}/findings")["rows"][0]["status"] == "open" and len(web("GET", f"{P}/secrets")) == 1
    run_scan(web, P, monkeypatch, report(findings=[{**f, "aside": "파일의 해시"}]))
    row = web("GET", f"{P}/findings")["rows"][0]
    assert row["status"] == "aside" and web("GET", f"{P}/secrets") == []
    r = web("POST", f"{P}/findings/{row['id']}/status", json={"status": "open", "reason": "x"}, want=400)
    assert "비밀값으로 세지 않습니다" in str(r)  # 판정은 빼고 목록만 여는 일이 없게 한다


@pytest.mark.parametrize("gaps,status", [([], "verified"), ([{"file": "requirements.txt", "why": "버전이 정해지지 않음", "names": ["flask"]}], "incomparable"),
                                         ([{"file": "package.json", "why": "잠금 파일이 없음", "names": None}], "incomparable"), ([{"file": "web/package.json", "why": "잠금 파일이 없음", "names": None}], "verified")])
def test_a_vulnerability_whose_version_was_not_read_is_not_fixed(web, monkeypatch, gaps, status):
    P = project(web)
    run_scan(web, P, monkeypatch, report(findings=[vuln()]))
    rep = report()
    rep["areas"]["deps"]["gaps"] = gaps
    run_scan(web, P, monkeypatch, rep)
    row = web("GET", f"{P}/findings")["rows"][0]
    assert row["status"] == status and (status == "verified" or gaps[0]["file"] in row["status_reason"])
    deps = next(a for a in web("GET", f"{P}/trust")["areas"] if a["key"] == "deps")
    assert deps["state"] == ("action" if status == "incomparable" else "partial" if gaps else "ready")


def test_secrets_only_in_test_code_say_so_but_stay_first():
    f = {**finding("generic-api-key", file="tests/a.py", test=True), "category": "secret", "area": "source", "secret": "t" * 16}
    t = F.tasks([finding("B608"), f])[0]
    assert t["class"] == 1 and "모두 시험 코드에 있음" in t["title"]
    assert "시험 코드" not in F.tasks([f, {**f, "test": False, "key": "x"}])[0]["title"]


# ---------------- 진짜 SARIF(Semgrep OSS 1.190.0이 쓰는 모양). 견본과 달랐던 칸만 옮겼다
RULES = ("python.lang.security.audit.exec-detected.exec-detected", "trailofbits.python.tarfile-extractall-traversal.tarfile-extractall-traversal", "python.lang.never-fired.never-fired")
TAR, BAD = "scripts/ctl.py", "core/text.py"


def semgrep(*found, rules=RULES, notes=(), ok=True, head=""):
    """found: (규칙 번호, 파일, 줄, 무시 주석이 있는가). Semgrep은 돌린 규칙을 모두 적고, 지문 자리에는 'requires login'을 적는다."""
    results = [{"fingerprints": {"matchBasedId/v1": "requires login"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": head + f, "uriBaseId": "%SRCROOT%"}, "region": {"startLine": n}}}],
                "message": {"text": f"Detected {RULES[i].split('.')[-1]}. This can be dangerous."}, "properties": {}, "ruleId": RULES[i], **({"suppressions": [{"kind": "inSource"}]} if off else {})} for i, f, n, off in found]
    listed = [{"id": r, "name": r, "defaultConfiguration": {"level": "error" if "tarfile" in r else "warning"}, "shortDescription": {"text": f"Semgrep Finding: {r}"},
               "properties": {"precision": "very-high", "tags": ["CWE-95: x", "LOW CONFIDENCE", "security"]}} for r in rules]
    warn = [{"descriptor": {"id": "Syntax error"}, "level": level, "message": {"text": t}} for level, t in notes]
    return {"version": "2.1.0", "runs": [{"invocations": [{"executionSuccessful": ok, "toolExecutionNotifications": warn}], "results": results,
                                          "tool": {"driver": {"name": "Semgrep OSS", "semanticVersion": "1.190.0", "rules": listed}}}]}


ONE_, TWO = (0, BAD, 274, False), (1, TAR, 233, False)


def outside_trust(web, P):
    return next(a for a in web("GET", f"{P}/trust")["areas"] if a["key"] == "outside")


def test_semgrep_title_and_confidence_say_what_is_wrong(web):
    P = project(web)
    put(web, P, semgrep(ONE_, TWO))
    a, b = rows(web, P)
    assert (a["title"], a["severity"], a["confidence"]) == ("Detected tarfile-extractall-traversal.", "HIGH", "LOW") and b["title"] == "Detected exec-detected."


@pytest.mark.parametrize("second,why", [
    (semgrep(ONE_, (1, TAR, 233, True)), "무시 주석"), (semgrep(ONE_, rules=(RULES[0], RULES[2])), "규칙을 돌리지 않음"),
    (semgrep(ONE_, notes=[("warning", f"Syntax error at line {TAR}:90:\n `x` was unexpected")]), "끝까지 읽지 못함"), (semgrep(ONE_, notes=[("error", "Timeout")]), "")])
def test_missing_is_not_gone_when_the_tool_could_not_see_it(web, second, why):
    """진짜 Semgrep은 무시 주석, 다른 규칙 묶음, 문법 오류가 있어도 '끝까지 실행함'이라고 적는다. 고쳤다고 적은 것이 저절로 끝난 일이 되면 안 된다."""
    P = project(web)
    put(web, P, semgrep(ONE_, TWO))
    for x in rows(web, P):
        web("POST", f"{P}/outside/findings/{x['id']}/review", json={"decision": "resolved" if "tarfile" in x["rule"] else "dismissed", "reason": "봄"})
    put(web, P, second)
    x = next(x for x in rows(web, P) if "tarfile" in x["rule"])
    assert x["state"] == "unknown" and why in x["state_why"]
    assert outside_trust(web, P)["state"] == "progress"
    put(web, P, semgrep((0, BAD, 280, False)))  # 같은 규칙으로 끝까지 본 결과에 없으면 그때 없어진 것이다
    assert next(x for x in rows(web, P) if "tarfile" in x["rule"])["state"] == "gone" and outside_trust(web, P)["state"] == "partial" and "독립된 근거가 없음" in outside_trust(web, P)["note"]


def test_hidden_or_unread_is_not_no_problem(web):
    P = project(web)
    put(web, P, semgrep((1, TAR, 233, True)))
    assert rows(web, P) == [] and outside_trust(web, P)["state"] == "partial" and "숨긴 결과 1건" in outside_trust(web, P)["note"]
    put(web, P, semgrep(notes=[("warning", "Syntax error at line a.ts:1")]))
    assert outside_trust(web, P)["state"] == "partial" and "읽지 못한 곳 1곳" in outside_trust(web, P)["note"]
    put(web, P, semgrep())
    assert outside_trust(web, P)["state"] == "ready"


@pytest.mark.parametrize("heads", [("", "/home/kim/shop/"), ("", "shop/"), ("shop/", ""), ("/home/kim/shop/", "/builds/x/"), ("/home/kim/shop/", "")])
def test_running_the_tool_from_another_folder_is_the_same_problem(web, home, heads):
    P = project(web)
    more = (0, "core/more.py", 9, False)
    put(web, P, semgrep(ONE_, TWO, more, head=heads[0]))
    assert put(web, P, semgrep(TWO, more, head=heads[1]))["tools"][0]["counts"] == {"new": 0, "remains": 2, "back": 0, "gone": 1, "unknown": 0}
    files = {x["file"] for x in rows(web, P)}
    assert files == {("shop/" if heads[0] == "shop/" else "") + x for x in (TAR, BAD, more[1])}
    assert b"kim" not in b"".join(p.read_bytes() for p in home.rglob("*") if p.is_file())  # 사용자 이름이 든 경로는 저장하지 않는다


def places(web, P):
    return {x["file"]: (x["state"], x["review"]) for x in rows(web, P)}


def test_another_folder_with_the_same_file_name_is_not_the_same_problem(web):
    """앞에서 '문제 아님'으로 적은 파일과 이름만 같은 다른 파일의 문제가 조용히 묻히면 안 된다."""
    P = project(web)
    put(web, P, semgrep((0, "packages/a/index.js", 3, False)))
    web("POST", f"{P}/outside/findings/{rows(web, P)[0]['id']}/review", json={"decision": "dismissed", "reason": "예제"})
    put(web, P, semgrep((0, "index.js", 90, False)))
    assert places(web, P) == {"packages/a/index.js": ("unknown", "dismissed"), "index.js": ("new", None)} and outside_trust(web, P)["state"] == "partial"
    P = project(web, "둘")
    put(web, P, semgrep((0, "a/src/index.js", 3, False), ONE_))
    for x in rows(web, P):
        web("POST", f"{P}/outside/findings/{x['id']}/review", json={"decision": "dismissed", "reason": "예제"})
    put(web, P, semgrep((0, "src/index.js", 90, False)))  # 폴더까지 맞아 잇지만 하나뿐이라 사람이 다시 본다. 다른 폴더의 것은 보지 않았다
    assert places(web, P) == {"a/src/index.js": ("remains", None), BAD: ("unknown", "dismissed")}


def test_a_run_in_one_folder_does_not_clear_the_others(web):
    P = project(web)
    put(web, P, semgrep((0, "api/x.py", 3, False), (0, "web/a.py", 3, False), (1, "web/b.py", 3, False), (1, "web/c.py", 3, False)))
    put(web, P, semgrep((0, "a.py", 3, False), (1, "b.py", 3, False)))
    assert {f: s for f, (s, _) in places(web, P).items()} == {"api/x.py": "unknown", "web/a.py": "remains", "web/b.py": "remains", "web/c.py": "gone"}
    P = project(web, "둘")
    put(web, P, semgrep((0, "api/index.js", 3, False), (0, "web/index.js", 3, False)))
    put(web, P, semgrep((0, "index.js", 3, False)))  # 어느 폴더인지 정할 수 없다
    assert {f: s for f, (s, _) in places(web, P).items()} == {"api/index.js": "unknown", "web/index.js": "unknown", "index.js": "new"}


def test_unknown_reasons_that_real_files_can_have(web):
    say = lambda P: {x["file"]: (x["state"], x["state_why"][:18]) for x in rows(web, P)}  # noqa: E731
    P = project(web, "알림")
    put(web, P, semgrep(ONE_, (1, "app/my file.py", 3, False), (1, "app/z.py", 3, False)))
    put(web, P, semgrep(notes=[("warning", f"Timeout x{i}.py") for i in range(1500)] + [("warning", 'Syntax error in "my file.py"'), ("warning", "Timeout at /tmp/ci/app/z.py:3")]))
    assert say(P)["app/my file.py"][0] == say(P)["app/z.py"][0] == "unknown" and say(P)[BAD][0] == "gone"
    P = project(web, "규칙")
    put(web, P, semgrep(ONE_, TWO))
    put(web, P, semgrep(TWO, rules=(RULES[1],)))  # 돌린 규칙이 하나뿐이고 그 규칙이 나왔다
    assert say(P)[BAD] == ("unknown", "이번에는 이 규칙을 돌리지 않음"[:18])
    P = project(web, "숨김")
    put(web, P, semgrep(ONE_, TWO))
    put(web, P, semgrep(ONE_))
    assert say(P)[TAR][0] == "gone"
    put(web, P, semgrep(ONE_, (1, TAR, 233, True)))
    assert say(P)[TAR][0] == "unknown"
    P = project(web, "글자")
    put(web, P, semgrep((0, "my%20app/%EC%95%B1.py", 3, False)))
    assert put(web, P, semgrep((0, "file:///home/kim/shop/my%20app/%EC%95%B1.py", 3, False)))["tools"][0]["counts"]["remains"] == 1


def test_many_results_and_long_notices_stay_quick(web):
    """작은 파일 하나가 서버와 다른 사람의 저장을 붙잡지 못한다."""
    P = project(web)
    put(web, P, semgrep(*((0, "a" * 280 + f"{i}.py", 1, False) for i in range(2000))))
    t0 = time.monotonic()
    put(web, P, semgrep(notes=[("warning", "a" * 1999)] * 200))
    assert time.monotonic() - t0 < 5


def test_a_busy_reader_refuses_at_once(web):
    P = project(web)
    outside.ONE.acquire()
    try:
        assert "읽는 중" in put(web, P, semgrep(), want=400)["detail"]
    finally:
        outside.ONE.release()


def test_upgrade_masks_what_the_ai_log_kept(tmp_path, monkeypatch):
    """0.4.0에서 만든 DB: AI가 보낸 인자의 비밀번호가 기록에 남아 있다. 올리면서 가리고, 넣어 둔 결과는 그대로 이어진다."""
    from alembic import command
    from alembic.config import Config
    monkeypatch.setattr(config, "HOME", tmp_path)
    db.reset()
    cfg = Config()
    cfg.set_main_option("script_location", str(Path(db.__file__).parent / "migrations"))
    with db.engine().begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "0004")
    c, at = sqlite3.connect(tmp_path / "prism.db"), "2026-12-24T00:00:00+00:00"
    c.execute("INSERT INTO users(id, username, pw_hash, is_admin, created_at) VALUES (1, 'kim', 'x', 1, ?)", (at,))
    c.execute("INSERT INTO projects(id, uuid, name, kind, rule, environment, created_at, created_by) VALUES (1, 'u', 'a', 'real', 'credential-review/2', 'production', ?, 1)", (at,))
    c.execute("INSERT INTO ai_links(id, project_id, user_id, token_hash, client, can_write, created_at, expires_at) VALUES (1, 1, 1, 'h', 'c', 1, ?, ?)", (at, at))
    c.execute("INSERT INTO ai_calls(id, link_id, at, what, target) VALUES (1, 1, ?, 'save_opinion', ?)", (at, json.dumps({"claim": '"password": "hunter2-Zq9"'})))
    c.execute("INSERT INTO ext_runs(id, project_id, tool, version, ai, complete, filename, sha256, skipped, imported_at, by) VALUES (1, 1, 't', '', 0, 1, 'a', 'b', '{}', ?, 'kim')", (at,))
    c.commit()
    db.migrate()
    s = db.SessionLocal()
    assert "hunter2" not in s.query(db.AiCall).one().target and s.query(db.ExtRun).one().blind == {}
    s.close()
    db.reset()


# ---------------- 보안 검토(v0.4.0 때 받지 못한 자동 검토를 다시 한 것)
def test_comparison_needs_the_same_repository_and_key():
    """다른 저장소의 점검이나, 비밀값 지문의 키가 다른 점검을 견주어 '재점검으로 확인됨'이라고 하지 않는다."""
    base = report(source=["a" * 16])
    other = json.loads(json.dumps(report(source=["b" * 16])))
    assert {r["change"] for r in F.compare(base, other)} == {"verified", "new"}
    other["input"]["source"]["root"] = "f" * 40
    assert {r["change"] for r in F.compare(base, other)} == {"incomparable", "new"}
    one, two = ({**report(source=[c * 16]), "restored": c} for c in "ab")
    assert {r["change"] for r in F.compare(one, two)} == {"incomparable", "new"}


def test_restoring_twice_keeps_the_keys_apart(web, monkeypatch):
    """복원 → 점검 → 백업 → 복원. 두 점검은 서로 다른 키로 만든 지문을 갖고 있다."""
    P = project(web)
    run_scan(web, P, monkeypatch, report(source=["a" * 16]))
    for tag in ("b", "c"):
        raw = web("GET", f"{P}/backup").content
        P = f"/api/projects/{web('POST', '/api/restore', files={'file': ('b.zip', raw)}, data={'save': 'true'})['id']}"
        run_scan(web, P, monkeypatch, report(source=[tag * 16]))
    runs = [r["id"] for r in web("GET", f"{P}/scans")]
    for a, b in ((2, 1), (1, 0), (2, 0)):
        c = web("GET", f"{P}/compare?a={runs[a]}&b={runs[b]}")["counts"]
        assert (c["verified"], c["incomparable"], c["new"]) == (0, 1, 1), (a, b)


def test_restore_checks_every_record_and_has_a_time_limit(web, monkeypatch):
    P = project(web)
    run_scan(web, P, monkeypatch, report(source=["a" * 16]))
    raw = web("GET", f"{P}/backup").content
    bad = edit(raw, lambda h, d: d["tables"]["observations"][0]["body"].update(secrets=5))
    assert "목록" in web("POST", "/api/restore", 400, files={"file": ("b.zip", bad)}, data={"save": "true"})["detail"]
    monkeypatch.setattr(backup, "SECONDS", 0.01)
    assert "시간 안에" in web("POST", "/api/restore", 400, files={"file": ("b.zip", raw)})["detail"]


def test_heavy_but_valid_records_are_quick():
    """기록 수천 건으로 화면과 복원을 몇 분씩 묶지 못한다."""
    at, n = "2026-12-25T00:00:00+00:00", 4000
    obs = [{"id": f"d{i}", "kind": "dismiss", "secret": "s", "reason": "r", "by": "a", "at": at} for i in range(n)] + \
        [{"id": f"r{i}", "kind": "dismiss_review", "dismiss": f"d{i}", "decision": "confirm", "reason": "r", "by": "b", "at": at} for i in range(n)]
    t0 = time.monotonic()
    out, effective = judge._dismissals([{**o, "at": o["at"]} for o in obs])
    assert effective == {"s"} and len(out) == n and time.monotonic() - t0 < 2


def test_near_lines_stay_quick_with_thousands_of_results(web, monkeypatch):
    P = project(web)
    run_scan(web, P, monkeypatch, report(findings=[finding("B608", key=f"k{i}", line=i % 60 + 1) for i in range(3000)]))
    put(web, P, semgrep(*[(0, "a.py", i + 1, False) for i in range(50)], (1, "a.py", 5, False)))
    t0 = time.monotonic()
    got = rows(web, P)
    assert len(got) == 2 and all(len(x["maybe"]) == 5 for x in got) and time.monotonic() - t0 < 3


@pytest.mark.parametrize("text", ['password := "{}"', 'password: str = "{}"', "'password' => '{}'", 'password == "{}"', '{{\\"password\\": \\"{}\\"}}', "<password>{}</password>", "--password {}",
                                  'password="a\\"b {}"', "Authorization: Basic {}aa=="])
def test_usual_ways_to_write_a_password_are_masked(text):
    assert "hunter2-Zq9" not in mask(text.format("hunter2-Zq9"))


def test_masking_leaves_ordinary_sentences_alone():
    for t in ("The password is stored in clear text.", "Use basic authentication over TLS", "src/opt/a.py", "sk-cube-grid-animation-long"):
        assert mask(t) == t
    assert mask("see /opt/shop/app.py and /srv/x/y") == "see [내부 경로] and [내부 경로]"


# ---------------- 독립 검토에서 나온 것
def test_a_repo_with_very_many_secrets_is_still_recorded(web, monkeypatch):
    """1,000개가 넘으면 점검 전체를 버려, 가장 나쁜 저장소가 '점검하지 않음'으로 남았다."""
    P = project(web)
    r = run_scan(web, P, monkeypatch, report(source=[f"{i:016x}" for i in range(1500)]))
    web("POST", f"{P}/scopes", json={"commit": C2, "instances": ["app-a"]})
    assert r["status"] == "ok" and web("GET", f"{P}/findings")["total"] == 1500 and web("GET", f"{P}/judgment")["checks"]["C1"]["state"] == "FAIL"
    assert bring(web, web("GET", f"{P}/backup").content)["same_judgment"]


def test_a_wrong_dismissal_of_a_checksum_can_be_taken_back(web, monkeypatch):
    rep = report(source=["ab" * 8])
    rep["findings"][0]["aside"], rep["secrets"]["source"] = "해시", []
    P = project(web)
    run_scan(web, P, monkeypatch, rep)
    one = lambda: web("GET", f"{P}/findings")["rows"][0]  # noqa: E731
    assert one()["status"] == "aside"
    web("POST", f"{P}/findings/{one()['id']}/status", 400, json={"status": "open", "reason": ""})  # 비밀값으로 세지는 않는다
    web("POST", f"{P}/findings/{one()['id']}/status", json={"status": "false_positive", "reason": "잘못 누름"})
    web("POST", f"{P}/findings/{one()['id']}/status", json={"status": "open", "reason": "되돌림"})
    web("POST", f"{P}/scopes", json={"commit": C2, "instances": ["app-a"]})
    assert one()["status"] == "aside" and not web("GET", f"{P}/judgment")["dismissed"]


def test_a_backup_cannot_say_that_the_key_is_the_same(web, monkeypatch):
    """백업에 "restored": null이라고 적으면, 다른 키로 만든 지문끼리 견주어 '고쳐짐'이 될 수 있었다."""
    P = project(web)
    run_scan(web, P, monkeypatch, report(source=["s1" * 8]))
    raw = edit(web("GET", f"{P}/backup").content, lambda head, data: [r["report"].update(restored=None) for r in data["tables"]["scan_runs"]])
    Q = f"/api/projects/{bring(web, raw)['id']}"
    run_scan(web, Q, monkeypatch, report())
    assert web("GET", f"{Q}/findings")["rows"][0]["status"] == "incomparable"


def test_the_table_says_when_only_a_part_was_read():
    rep = report()
    rep["areas"]["deps"]["status"], rep["areas"]["code"]["status"], rep["areas"]["source"]["status"] = "stale", "partial", "partial"
    said = {x["where"]: x["result"] for x in F.scan_table(rep, {})}
    assert "취약점 0건(취약점 DB가 오래됨)" in said["의존성·Dockerfile·Terraform"] and said["Python 코드"] == "찾은 것 없음(일부만 확인)" and said["현재 소스"] == "확인 못 함"


def test_a_refused_deep_call_is_recorded(web):
    P = project(web)
    c = TestClient(api.app, base_url=BASE, client=("127.0.0.1", 50000))
    deep = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"overview","arguments":{"x":' + "[" * 900 + "]" * 900 + "}}}"
    r = c.post("/mcp", content=deep, headers={"Authorization": f"Bearer {connect(web, P)['token']}", "Content-Type": "application/json"})
    with db.SessionLocal() as s:
        calls = s.scalars(select(db.AiCall)).all()
    assert r.status_code == 200 and r.json()["result"]["isError"] and [bool(x.refused) for x in calls] == [True]


def test_errors_carry_the_same_headers(web, monkeypatch):
    c = TestClient(api.app, base_url=BASE, raise_server_exceptions=False)
    assert c.get("/" + "a" * 5000).status_code == 200 and c.get("/%00").status_code == 200  # 화면의 주소로 보고 첫 화면을 준다
    monkeypatch.setattr(api.auth, "login", lambda *a: 1 / 0)
    r = c.post("/api/auth/login", json={"username": "a", "password": "b"}, headers={"Origin": BASE})
    assert r.status_code == 500 and "ZeroDivision" not in r.text and {"content-security-policy", "x-content-type-options", "referrer-policy", "x-frame-options"} <= set(r.headers) and r.headers["cache-control"] == "no-store"


def test_someone_removed_while_the_file_is_read_cannot_save_it(web, monkeypatch):
    P, real = project(web, members=[("viewer", "owner")]), outside.read

    def slow(file):
        out = real(file)
        with db.SessionLocal() as s:
            who = s.scalar(select(db.User.id).where(db.User.username == "viewer"))
            s.delete(s.scalar(select(db.Member).where(db.Member.user_id == who)))
            s.commit()
        return out
    monkeypatch.setattr(outside, "read", slow)
    Web("viewer")("POST", f"{P}/outside", 404, files={"file": ("a.sarif", json.dumps(semgrep(ONE_)))}, data={"save": "true"})
    assert rows(web, P) == []


@pytest.mark.parametrize("text", [r"""config = "{\"password\": \"Tr0ub'dor3xyz\"}" """, r"""payload = '{\'token\': \'a1b2"c3d4e5\'}' """])
def test_a_password_with_the_other_quote_is_masked_whole(text):
    assert not any(x in mask(text) for x in ("Tr0ub", "dor3xyz", "a1b2", "c3d4e5"))
