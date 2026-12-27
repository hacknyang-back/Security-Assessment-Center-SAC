"""v0.7.0: 위험한 함수를 이름만 바꿔 부르거나 위험한 설정을 변수로 넘기면 Bandit은 보지 못한다. 그것을 "고쳐짐"이라고 하면 안 된다(정답지 채점에서 찾음).
정말 고친 것은 그대로 "재점검으로 확인됨"이다."""
import pytest

from tests.test_really_fixed import verdicts
from tests.test_scan import need_tools
from tests.test_seen import change

HEAD = {"B301": "import pickle\nimport json\n", "B307": "import ast\n", "B602": "import subprocess\n", "B501": "import requests\n", "B605": "import os\nimport subprocess\n", "B324": "import hashlib\n", "B506": "import yaml\n", "B102": "", "B608": "from db import c\n", "B306": "import tempfile\n", "B701": "import jinja2\n"}
BAD = {"B301": "pickle.loads(a)", "B307": "eval(a)", "B602": "subprocess.run('ls ' + a, shell=True)", "B501": "requests.get(a, verify=False, timeout=5)", "B605": "os.system('ls ' + a)", "B324": "hashlib.md5(a).hexdigest()", "B506": "yaml.load(a, Loader=yaml.Loader)",
       "B102": "exec(a)", "B608": "c.execute(\"SELECT * FROM users WHERE name = '%s'\" % a)", "B306": "tempfile.mktemp()", "B701": "jinja2.Environment(autoescape=False)"}
VEILED = [("B301", "f = pickle.loads\n    return f(a)"), ("B301", "return getattr(pickle, 'loads')(a)"), ("B301", "return __import__('pickle').loads(a)"), ("B301", "return list(map(pickle.loads, a))"), ("B307", "f = eval\n    return f(a)"), ("B307", "return {'e': eval}['e'](a)"),
          ("B602", "s = True\n    return subprocess.run('ls ' + a, shell=s)"), ("B602", "o = {'shell': True}\n    return subprocess.run('ls ' + a, **o)"), ("B602", "f = subprocess.run\n    return f('ls ' + a, shell=True)"), ("B501", "v = False\n    return requests.get(a, verify=v, timeout=5)"),
          ("B501", "s = requests.Session()\n    s.verify = False\n    return s.get(a, timeout=5)"), ("B605", "f = os.system\n    return f('ls ' + a)"), ("B324", "f = hashlib.md5\n    return f(a).hexdigest()"), ("B324", "return hashlib.new(KIND, a).hexdigest()"), ("B506", "k = yaml.Loader\n    return yaml.load(a, k)"),
          ("B608", "s = \"SELECT * FROM users WHERE name = '%s'\"\n    return c.execute(s % a)"), ("B608", "s = 'SELECT * FROM users WHERE name = '\n    return c.execute(s + a)"), ("B608", "s = ['SELECT * FROM users WHERE name =', a]\n    return c.execute(' '.join(s))"),
          ("B608", "return c.execute(K.format(a))"), ("B102", "f = exec\n    return f(a)"), ("B306", "f = tempfile.mktemp\n    return f()"), ("B701", "e = False\n    return jinja2.Environment(autoescape=e)")]
FIXED = {"B301": "json.loads(a)", "B307": "ast.literal_eval(a)", "B602": "subprocess.run(['ls', a], check=True)", "B501": "requests.get(a, timeout=5)", "B605": "subprocess.run(['ls', a], check=True)", "B324": "hashlib.sha256(a).hexdigest()", "B506": "yaml.safe_load(a)",
         "B102": "print(a)", "B608": "c.execute('SELECT * FROM users WHERE name = ?', (a,))", "B306": "tempfile.TemporaryDirectory()", "B701": "jinja2.Environment(autoescape=True)"}


def program(rule, body, more=""):
    return HEAD[rule] + more + f"\n\ndef go(a):\n    {body if body.startswith(('f =', 'return', 's =', 'o =', 'v =', 'k =', 'e =')) else 'return ' + body}\n"


@need_tools
@pytest.mark.parametrize("rule,body", VEILED)
def test_calling_it_by_another_name_is_not_fixing_it(tmp_path, rule, body):
    out, _ = verdicts(tmp_path, rule, {"a.py": program(rule, BAD[rule]), "b.py": "x = 1\n"}, {"a.py": program(rule, body)})
    assert {x for x, _ in out} <= {"incomparable", "remains"}, out


@need_tools
@pytest.mark.parametrize("rule", FIXED)
def test_a_real_fix_is_confirmed_even_beside_old_aliases(tmp_path, rule):
    old = {"old.py": program(rule, next(b for r, b in VEILED if r == rule)), "use.py": "import requests\nimport subprocess\n\n\ndef f(cert, a):\n    subprocess.run(a, check=True)\n    return requests.get('https://a.example', verify=cert, timeout=5)\n"}
    one, two, rows = change(tmp_path, {"a.py": program(rule, BAD[rule]), **old}, {"a.py": program(rule, FIXED[rule]), "new.py": "import pickle\nimport subprocess\n\n\ndef g(a):\n    return subprocess.run(a, check=True, cwd=a), pickle.dumps(a)\n"})
    out = {(x["change"], x.get("why")) for x in rows if x["finding"]["rule"] == rule and x["finding"]["file"] == "a.py"}
    assert {x for x, _ in out} == {"verified"}, out


@need_tools
@pytest.mark.parametrize("fix", ["q = 'SELECT * FROM users WHERE name = ?'\n    return c.execute(q, (a,))", "return c.execute('SELECT * FROM users '\n                     'WHERE name = ?', (a,))", "q = select(User).where(User.name == a)\n    return c.execute(q)", "return c.execute(text('SELECT 1 FROM users WHERE name = :n'), {'n': a})"])
def test_a_query_with_placeholders_is_a_real_fix(tmp_path, fix):
    out, _ = verdicts(tmp_path, "B608", {"a.py": HEAD["B608"] + "\n\ndef go(a):\n    return " + BAD["B608"] + "\n", "b.py": "x = 1\n"}, {"a.py": HEAD["B608"] + "\n\ndef go(a):\n    " + fix + "\n"})
    assert {x for x, _ in out} == {"verified"}, out


@need_tools
@pytest.mark.parametrize("module", ["rules", "places"])
def test_nothing_is_fixed_when_our_own_reader_died(tmp_path, monkeypatch, module):
    """값을 모르는 자리를 세는 일이 실패하면 0곳이 아니라 모르는 것이다. Bandit과 Trivy가 끝까지 돌았어도 고쳤다고 하지 않는다."""
    import sys
    from prism import findings as F, scan as S
    from tests.test_seen import scan
    from tests.test_skills import put
    root = put(tmp_path / "r", {"a.py": program("B301", BAD["B301"]), "Dockerfile": "FROM python:3.12\nCMD x\n"})
    one = scan(root)
    put(root, {"a.py": program("B301", "f = pickle.loads\n    return f(a)"), "Dockerfile": "ARG BASE\nFROM ${BASE}\nUSER a\n"})
    run = S.Scan.run
    monkeypatch.setattr(S.Scan, "run", lambda self, argv, kind, **k: run(self, [sys.executable, "-c", "raise SystemExit(1)"] if kind == module else argv, kind, **k))
    rows = F.compare(one, scan(root))
    got = {(r["finding"]["rule"], r["change"]) for r in rows}
    assert {("B301", "incomparable"), ("DS-0002", "incomparable")} <= got and "verified" not in {x for _, x in got}, got
