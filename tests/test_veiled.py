"""v0.7.0: 위험한 함수를 이름만 바꿔 부르거나 위험한 설정을 변수로 넘기면 Bandit은 보지 못한다. 그것을 "고쳐짐"이라고 하면 안 된다(정답지 채점에서 찾음).
정말 고친 것은 그대로 "재점검으로 확인됨"이다."""
import pytest

from tests.test_really_fixed import verdicts
from tests.test_scan import need_tools
from tests.test_seen import change

HEAD = {"B301": "import pickle\nimport json\n", "B307": "import ast\n", "B602": "import subprocess\n", "B501": "import requests\n", "B605": "import os\nimport subprocess\n", "B324": "import hashlib\n", "B506": "import yaml\n", "B102": "", "B306": "import tempfile\n", "B701": "import jinja2\n"}
BAD = {"B301": "pickle.loads(a)", "B307": "eval(a)", "B602": "subprocess.run('ls ' + a, shell=True)", "B501": "requests.get(a, verify=False, timeout=5)", "B605": "os.system('ls ' + a)", "B324": "hashlib.md5(a).hexdigest()", "B506": "yaml.load(a, Loader=yaml.Loader)",
       "B102": "exec(a)", "B306": "tempfile.mktemp()", "B701": "jinja2.Environment(autoescape=False)"}
VEILED = [("B301", "f = pickle.loads\n    return f(a)"), ("B301", "return getattr(pickle, 'loads')(a)"), ("B301", "return __import__('pickle').loads(a)"), ("B301", "return list(map(pickle.loads, a))"), ("B307", "f = eval\n    return f(a)"), ("B307", "return {'e': eval}['e'](a)"),
          ("B602", "s = True\n    return subprocess.run('ls ' + a, shell=s)"), ("B602", "o = {'shell': True}\n    return subprocess.run('ls ' + a, **o)"), ("B602", "f = subprocess.run\n    return f('ls ' + a, shell=True)"), ("B501", "v = False\n    return requests.get(a, verify=v, timeout=5)"),
          ("B501", "s = requests.Session()\n    s.verify = False\n    return s.get(a, timeout=5)"), ("B605", "f = os.system\n    return f('ls ' + a)"), ("B324", "f = hashlib.md5\n    return f(a).hexdigest()"), ("B324", "return hashlib.new(KIND, a).hexdigest()"), ("B506", "k = yaml.Loader\n    return yaml.load(a, k)"),
          ("B102", "f = exec\n    return f(a)"), ("B306", "f = tempfile.mktemp\n    return f()"), ("B701", "e = False\n    return jinja2.Environment(autoescape=e)")]
FIXED = {"B301": "json.loads(a)", "B307": "ast.literal_eval(a)", "B602": "subprocess.run(['ls', a], check=True)", "B501": "requests.get(a, timeout=5)", "B605": "subprocess.run(['ls', a], check=True)", "B324": "hashlib.sha256(a).hexdigest()", "B506": "yaml.safe_load(a)",
         "B102": "print(a)", "B306": "tempfile.TemporaryDirectory()", "B701": "jinja2.Environment(autoescape=True)"}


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
