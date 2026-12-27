"""코드 발견의 앞뒤를 다시 읽는다. Bandit은 글자 하나, 부르는 줄 하나만 보고 적으므로, 그 규칙이 걱정하는 일이 이 자리에서는 일어날 수 없는 경우가 많다.
맞지 않음이 이 파일 안에서 증명되는 것에만 까닭을 붙인다. 짐작이면 붙이지 않는다. 발견을 지우지 않으며, 사람이 다시 열 수 있다.
대상의 파일을 읽으므로 서버 밖의 프로세스로 실행한다(scan.py). 실행하거나 불러오지 않고 AST로만 읽는다."""
import ast
import json
import os
import re
import resource
import sys
from pathlib import Path

MAX_BYTES = 2 << 20
TEST_DIRS = {"test", "tests", "__tests__", "e2e"}
TEST_FILE = re.compile(r"(?:test_.*|.*_test|conftest)\.py|.*_test\.go|.*\.(?:test|spec)\.[cm]?[jt]sx?")
RUNNERS = {"run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput"}
# 부르는 결과나 실행되는 것을 바꾸지 않는 칸. 나머지(input, cwd, env, stdin 등)는 값도 고정되어 있어야 한다
QUIET = {"check", "capture_output", "text", "universal_newlines", "encoding", "errors", "timeout", "stdout", "stderr", "bufsize", "close_fds", "start_new_session"}
SAFE_TEMP = {"mkdtemp", "mkstemp", "TemporaryDirectory", "NamedTemporaryFile", "TemporaryFile", "SpooledTemporaryFile"}


def is_test(path):
    """시험 코드의 파일인가. 이름과 폴더로만 본다."""
    *dirs, name = str(path or "").lower().split("/")
    return bool(TEST_DIRS & set(dirs) or TEST_FILE.fullmatch(name))


class Repo:
    """제품 코드의 다른 파일이 하는 일: 불러오는 이름, 다른 모듈의 이름을 바꾸는 곳, pytest를 쓰는 저장소인가."""

    def __init__(self, root):
        self.imported, self.rebound, self.attrs, self.pytest = set(), set(), set(), False  # attrs: 어느 파일에서든 점 뒤에 쓰는 이름
        for d, _, names in os.walk(root):
            for n in names:
                p = Path(d, n)
                rel = p.relative_to(root).as_posix()
                try:
                    if n in ("conftest.py", "pytest.ini") or n in ("pyproject.toml", "setup.cfg", "tox.ini") and p.stat().st_size <= MAX_BYTES and re.search(rb"(?m)^\[(?:tool[.:])?pytest", p.read_bytes()):
                        self.pytest = True
                    if n.endswith((".py", ".pyw")) and not is_test(rel):
                        self.add(ast.parse(p.read_bytes()))
                    elif n.endswith((".py", ".pyw", ".ipynb")) or not p.suffix and p.is_file() and re.match(rb"#![^\n]*python", p.open("rb").read(100)):
                        self.words(p)
                except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
                    self.words(p)  # 읽지 못한 파일은 Bandit도 읽지 못해 따로 적힌다

    def words(self, p):
        """제품 코드로 세지 않거나 풀지 못한 파이썬(시험, 노트북, 확장자 없는 실행 파일). 여기 나온 이름은 다른 파일의 표를 바꿀 수 있다고만 본다."""
        try:
            if p.is_file() and p.stat().st_size <= MAX_BYTES:
                self.attrs.update(re.findall(r"[A-Za-z_]\w*", p.read_text(errors="replace")))
        except OSError:
            pass

    def add(self, tree):
        mods, sets, held, own = {}, [], set(), set()  # 이 파일에서 쓰는 이름 → 불러온 모듈의 이름, 바꾸는 곳, import_module로 얻은 이름, 이 파일이 정한 이름
        loads = lambda x: any(isinstance(y, ast.Call) and called(y) in ("import_module", "__import__") or isinstance(y, ast.Attribute) and y.attr == "modules" for y in ast.walk(x))  # noqa: E731
        for x in ast.walk(tree):
            if isinstance(x, ast.Attribute):
                self.attrs.add(x.attr)
            elif isinstance(x, ast.Constant) and isinstance(x.value, str) and x.value.isidentifier():  # getattr(repo, "COLS")
                self.attrs.add(x.value)
            if isinstance(x, (ast.Import, ast.ImportFrom)):
                self.imported.update([w for a in x.names for w in a.name.split(".")] + (getattr(x, "module", None) or "").split("."))
                mods |= {a.asname or a.name.partition(".")[0]: a.name.rpartition(".")[2] if a.asname or isinstance(x, ast.ImportFrom) else a.name.partition(".")[0] for a in x.names}
            elif isinstance(x, ast.Constant) and isinstance(x.value, str) and "." in x.value and re.fullmatch(r"[A-Za-z_][\w.]*(?::\w+)?", x.value):
                self.imported.update(re.split(r"[.:]", x.value))  # import_module("exp.ab_test"), uvicorn.run("app.main:app")
            elif isinstance(x, ast.Attribute) and (x.attr == "__dict__" or not isinstance(x.ctx, ast.Load)):
                sets.append((x.value, None if x.attr == "__dict__" else x.attr))
            elif isinstance(x, ast.Call) and x.args and (called(x) == "vars" or called(x) == "setattr" and len(x.args) > 1):
                sets.append((x.args[0], str(x.args[1].value) if len(x.args) > 1 and isinstance(x.args[1], ast.Constant) else None))
            elif isinstance(x, ast.arg):
                own.add(x.arg)
            elif isinstance(x, ast.Name) and isinstance(x.ctx, ast.Store):
                own.add(x.id)
            elif isinstance(x, (ast.Assign, ast.NamedExpr)) and loads(x.value):
                held |= {y.id for t in (x.targets if isinstance(x, ast.Assign) else [x.target]) for y in ast.walk(t) if isinstance(y, ast.Name)}
        for where, name in sets:  # repo.TABLE = …, a.repo.TABLE = …, setattr(repo, "TABLE", …). 어느 파일인지 모르면(None) 모든 파일의 그 이름을, 이름도 모르면 모든 이름을 바꾼다고 본다
            root = next((y.id for y in ast.walk(where) if isinstance(y, ast.Name)), None)
            if root in held or loads(where):
                self.rebound.add((None, name))
            elif root in mods:
                self.rebound.add((where.attr if isinstance(where, ast.Attribute) else mods[root], name))
            elif root in own - {"self", "cls"} and name:  # 넘겨받은 것이 모듈일 수 있다
                self.rebound.add((None, name))


class File:
    def __init__(self, text, repo, path):
        name = Path(path).parent.name if path.endswith("__init__.py") else Path(path).stem
        self.repo, taken = repo, {what for to, what in repo.rebound if to in (None, name)}  # 다른 파일이 바꾸는 이 파일의 이름. None은 무엇이든
        self.tree = ast.parse(text)
        self.up, self.at, bound = {}, {}, {}
        self.calls = set()  # 명령을 부르는 자리로 따로 적힌 곳(줄, 칸). run이 채운다
        self.star, self.imports = False, ...

        def bind(name, n=1):
            bound[name] = bound.get(name, 0) + n

        for node in ast.walk(self.tree):
            for kid in ast.iter_child_nodes(node):
                self.up[kid] = node
            if hasattr(node, "lineno"):
                self.at.setdefault((node.lineno, node.col_offset), []).append(node)
            if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
                bind(node.id)
            elif isinstance(node, ast.arg):
                bind(node.arg)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                bind(node.name)
            elif isinstance(node, ast.alias):
                self.star |= node.name == "*"
                bind(node.asname or node.name.partition(".")[0])
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                for n in node.names:
                    bind(n, 2)
            elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
                bind(node.name)
            elif isinstance(node, ast.MatchMapping) and node.rest:
                bind(node.rest)
        self.bound = bound
        self.consts, self.tables = {}, set()
        # 이름을 거치지 않고 바깥의 이름을 바꿀 수 있는 파일에서는 어떤 이름도 고정되었다고 보지 않는다
        self.star |= None in taken or any(isinstance(n, ast.Name) and n.id in ("globals", "vars", "locals", "setattr", "eval") or isinstance(n, ast.Attribute) and n.attr in ("modules", "__dict__", "__setattr__", "f_globals") for n in ast.walk(self.tree))
        for node in self.tree.body:  # 파일의 맨 바깥에서 한 번만 정하고 어디에서도(다른 파일의 repo.TABLE = …에서도) 다시 정하지 않는 이름
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and bound[node.targets[0].id] == 1 and node.targets[0].id not in taken and not self.star \
                    and self.fixed(node.value) and not any(isinstance(x, (ast.List, ast.ListComp)) for x in ast.walk(node.value)):  # 목록은 나중에 append로 바뀔 수 있다
                self.consts[node.targets[0].id] = node.value
        renamed = any(isinstance(n, ast.Name) and n.id in ("exec", "compile") and not (isinstance(c := self.up.get(n), ast.Call) and c.func is n) for n in ast.walk(self.tree))  # run = exec
        if not self.star and not renamed and not {"__globals__", "getmembers", "f_globals"} & repo.attrs:
            shut = lambda k: k not in taken | repo.imported | repo.attrs and "*" not in repo.imported  # noqa: E731. 다른 파일이 이 이름에 닿을 수 없는가
            for node in self.tree.body:  # 고르는 데만 쓰는 표: {"name": "name", …}. 내용이 모두 글자이고, 이 파일에서 읽기만 하며, 다른 파일이 닿지 않는다
                if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and bound[k := node.targets[0].id] == 1 and isinstance(node.value, ast.Dict) and shut(k) \
                        and all(isinstance(x, ast.Constant) for x in (*node.value.keys, *node.value.values)) and all(self.reads(x) for x in ast.walk(self.tree) if isinstance(x, ast.Name) and x.id == k and isinstance(x.ctx, ast.Load)):
                    self.tables.add(k)
            for node in ast.walk(self.tree):  # 함수 안에서, 이 파일에 한 번만 나오는 이름을 한 번만 정한 것
                if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and bound[k := node.targets[0].id] == 1 and k not in taken and k not in self.consts \
                        and self.inside(node) and self.fixed(node.value) and not any(isinstance(x, (ast.List, ast.ListComp)) for x in ast.walk(node.value)):
                    self.consts[k] = node.value
        if renamed or any(isinstance(n, ast.Call) and called(n) == "exec" and not self.fixed(self.code(n)) for n in ast.walk(self.tree)):
            self.consts, self.tables = {}, set()

    def reads(self, x):
        """이 자리에서 표를 읽기만 하는가: T[…], T.get(…), … in T."""
        up = self.up.get(x)
        return isinstance(up, ast.Subscript) and x is up.value and isinstance(up.ctx, ast.Load) or isinstance(up, ast.Compare) and all(isinstance(o, (ast.In, ast.NotIn)) for o in up.ops) \
            or isinstance(up, ast.Attribute) and up.attr == "get" and isinstance(c := self.up.get(up), ast.Call) and c.func is up

    def inside(self, x):
        while x is not None and not isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            x = self.up.get(x)
        return isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef))

    def fixed(self, n):
        """값이 모두 이 파일에 적힌 글자로만 만들어지는가. 고르는 조건과 되풀이하는 횟수는 밖에서 와도 된다."""
        if isinstance(n, ast.Constant):
            return True
        if isinstance(n, ast.Name):
            return n.id in self.consts
        if isinstance(n, ast.JoinedStr):
            return all(self.fixed(v) for v in n.values)
        if isinstance(n, ast.FormattedValue):
            return self.fixed(n.value) and (n.format_spec is None or self.fixed(n.format_spec))
        if isinstance(n, ast.BinOp):
            return self.fixed(n.left) and self.fixed(n.right) or isinstance(n.op, ast.Mult) and any(isinstance(x, (ast.Constant, ast.List)) and self.fixed(x) and not isinstance(getattr(x, "value", ""), (int, float)) for x in (n.left, n.right))
        if isinstance(n, ast.IfExp):
            return self.fixed(n.body) and self.fixed(n.orelse)
        if isinstance(n, (ast.Tuple, ast.List)):
            return all(self.fixed(x) for x in n.elts)
        if isinstance(n, (ast.GeneratorExp, ast.ListComp)):
            return self.fixed(n.elt)
        if isinstance(n, ast.Subscript):
            return isinstance(n.value, ast.Name) and n.value.id in self.tables
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get" and isinstance(n.func.value, ast.Name) and n.func.value.id in self.tables:
            return len(n.args) in (1, 2) and all(self.fixed(a) for a in n.args[1:]) and not n.keywords
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("join", "format"):
            return self.fixed(n.func.value) and all(self.fixed(a) for a in n.args) and all(k.arg and self.fixed(k.value) for k in n.keywords)
        return False

    def find(self, line, col, kinds):
        return next((n for n in self.at.get((line, col), []) if isinstance(n, kinds)), None)

    def code(self, c):
        """exec이 실행하는 것. exec(compile(글자, …))이면 그 글자."""
        code = c.args[0] if c.args else None
        if isinstance(code, ast.Call) and isinstance(code.func, ast.Name) and code.func.id == "compile" and "compile" not in self.bound and code.args:
            code = code.args[0]
        return code

    def call(self, line, col, names):
        """규칙이 적은 호출. a(x).b().c(y)는 세 호출의 자리가 모두 같으므로 가장 안쪽을 고르고, 부르는 이름까지 맞아야 한다."""
        c = next((n for n in reversed(self.at.get((line, col), [])) if isinstance(n, ast.Call)), None)
        return c if c and called(c) in names else None

    def compared(self, n):
        """글자를 견주는 데만 쓰는가: ==, in, startswith."""
        while isinstance(self.up.get(n), (ast.Tuple, ast.List, ast.Set, ast.JoinedStr)):
            n = self.up[n]
        up = self.up.get(n)
        return isinstance(up, ast.Compare) or isinstance(up, ast.Call) and n in up.args and isinstance(up.func, ast.Attribute) and up.func.attr in ("startswith", "endswith")

    def command(self, call):
        """프로그램과 인자가 모두 코드에 적혀 있고 셸을 거치지 않는가."""
        kw = {k.arg: k.value for k in call.keywords}
        argv = call.args[0] if call.args else kw.get("args")
        shell = kw.pop("shell", None)
        return isinstance(argv, (ast.List, ast.Tuple)) and len(call.args) <= 1 and self.fixed(argv) and (shell is None or isinstance(shell, ast.Constant) and shell.value is False) \
            and all(k in QUIET or k in ("args", "input", "cwd", "env", "stdin") and self.fixed(v) for k, v in kw.items())


def called(c):
    """부르는 이름의 끝: subprocess.run(…)이면 run."""
    return c.func.attr if isinstance(c.func, ast.Attribute) else c.func.id if isinstance(c.func, ast.Name) else None


def b101(f, line, col, path):
    """이름만으로는 정하지 않는다. ab_test.py는 제품 코드일 수 있다. 시험 도구를 불러오거나, pytest가 찾아 실행하는 이름의 파일에 시험 함수가 있어야 한다. 제품 코드가 불러오는 파일이면 제품에서도 실행된다."""
    name = Path(path).stem
    if name in f.repo.imported:
        return None
    tool = lambda n: isinstance(n, ast.Import) and any(a.name.partition(".")[0] in ("pytest", "unittest") for a in n.names) or \
        isinstance(n, ast.ImportFrom) and (n.module or "").partition(".")[0] in ("pytest", "unittest") or \
        (name.startswith("test_") and f.repo.pytest or re.fullmatch(r"test_.*|.*_test|conftest", name) and TEST_DIRS & set(path.lower().split("/")[:-1])) and (isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_") or isinstance(n, ast.ClassDef) and n.name.startswith("Test"))  # noqa: E731
    return "시험 코드의 assert는 시험 도구(pytest)가 확인에 쓰는 방법이고 제품에서 실행되지 않음" if is_test(path) and any(map(tool, f.tree.body)) else None


def b102(f, line, col, path):
    c = f.call(line, col, {"exec"})
    code = f.code(c) if c else None
    return "실행하는 코드가 이 파일에 적힌 고정된 글자임" if code is not None and f.fixed(code) else None


def b104(f, line, col, path):
    n = f.find(line, col, ast.Constant)
    return "주소를 여는 곳이 아니라 글자를 견주는 곳임" if n and f.compared(n) else None


def b105(f, line, col, path):
    n = f.find(line, col, ast.Constant)
    d = f.up.get(n)
    if isinstance(d, ast.Dict) and n in d.keys:
        v = d.values[d.keys.index(n)]
        return "적힌 값이 비밀번호가 아님(None, 참·거짓)" if isinstance(v, ast.Constant) and (v.value is None or isinstance(v.value, bool)) else None  # 빈칸은 빈 비밀번호로 접속하는 것일 수 있다
    return None


def b108(f, line, col, path):
    n = f.find(line, col, (ast.Constant, ast.JoinedStr))
    if not n:
        return None
    if f.compared(n):
        return "임시 폴더에 쓰는 곳이 아니라 위치의 글자를 견주는 곳임"
    up = f.up.get(n)
    if isinstance(up, ast.List) and isinstance(n, ast.Constant) and re.search(r"XXXXXX", str(n.value)):
        words = [e.value if isinstance(e, ast.Constant) else None for e in up.elts]
        if words[0] == "mktemp" and all(w == n.value or w in ("mktemp", "-d", "-p", "-t", "--") for w in words):  # -u는 이름만 만들고 파일은 만들지 않는다
            return "mktemp가 짐작할 수 없는 이름으로 새로 만듦"
    call = f.up.get(up) if isinstance(up, ast.keyword) and up.arg == "dir" else None
    name = call.func.attr if f.bound.get("tempfile") == 1 and isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name) and call.func.value.id == "tempfile" else None
    return "tempfile이 짐작할 수 없는 이름을 만듦" if name in SAFE_TEMP else None


def b310(f, line, col, path):
    c = f.call(line, col, {"urlopen", "urlretrieve"})
    u = c.args[0] if c and c.args else None
    while isinstance(u, ast.BinOp) and isinstance(u.op, ast.Add):
        u = u.left
    if isinstance(u, ast.JoinedStr) and u.values:
        u = u.values[0]
    return "여는 주소가 http나 https로 고정되어 있어 파일(file:)을 열 수 없음" if isinstance(u, ast.Constant) and re.match(r"https?://", str(u.value)) else None


def b404(f, line, col, path):
    if f.imports is ...:
        f.imports = imports(f)  # 파일마다 한 번만 본다
    return f.imports


def imports(f):
    """불러온 것만으로는 약점이 아니다. 이 파일에서 부르는 곳이 모두 고정된 명령이거나 따로 적혀 있을 때만 까닭을 붙인다."""
    names, funcs, n, own = set(), set(), 0, 0
    for x in ast.walk(f.tree):
        if isinstance(x, ast.Import):
            names |= {a.asname or a.name for a in x.names if a.name == "subprocess"}
        elif isinstance(x, ast.ImportFrom) and x.module == "subprocess":
            funcs |= {a.asname or a.name for a in x.names if a.name in RUNNERS or a.name == "*"}
    if "*" in funcs or any(f.bound.get(x, 0) != 1 for x in names | funcs):
        return None
    for x in ast.walk(f.tree):
        ref = isinstance(x, ast.Name) and isinstance(x.ctx, ast.Load) and x.id in names | funcs
        if not ref:
            continue
        up, used = f.up.get(x), x
        if x.id in names:
            if not isinstance(up, ast.Attribute):
                return None  # 모듈을 통째로 넘긴다
            if up.attr not in RUNNERS:
                continue  # PIPE, TimeoutExpired 등
            used, up = up, f.up.get(up)
        if not (isinstance(up, ast.Call) and up.func is used):
            return None
        if (up.lineno, up.col_offset) in f.calls:
            own += 1
        elif not f.command(up):
            return None
        n += 1
    return (f"불러오는 줄 자체는 하는 일이 없음. 부르는 곳 {n}곳" + (f" 가운데 {own}곳은 따로 적혀 있고 나머지는 고정된 명령임" if own < n else "은 모두 따로 적혀 있음")) if n else None


def b603(f, line, col, path):
    c = f.call(line, col, RUNNERS)
    return "명령과 인자가 모두 코드에 적혀 있어 바깥의 값이 섞일 수 없음" if c and f.command(c) else None


def b608(f, line, col, path):
    n = f.find(line, col, (ast.Constant, ast.JoinedStr, ast.BinOp, ast.Call))
    while n is not None and (isinstance(up := f.up.get(n), (ast.BinOp, ast.JoinedStr, ast.FormattedValue, ast.IfExp)) or isinstance(up, ast.Attribute) and up.attr == "format" or isinstance(up, ast.Call) and n is up.func):
        n = up
    if n is None or not f.fixed(n):
        return None
    def passed(x):
        """그대로 DB에 넘기는가. 다른 함수에 넘기면 그 안에서 이어 붙일 수 있다."""
        c = f.up.get(x)
        name = called(c) if isinstance(c, ast.Call) and c.args and x is c.args[0] else None
        return name in ("execute", "executemany", "executescript") and name not in f.bound or name == "text" and passed(c)

    def kept(a):
        """변수에 담았으면 뒤에서 더 이어 붙일 수 있다. 함수 안에서 한 번만 정하고, 쓰는 곳마다 그대로 DB에 넘기는 이름만 본다. 파일의 바깥이나 클래스에 둔 이름은 다른 파일도 쓴다."""
        if not (isinstance(a, ast.Assign) and len(a.targets) == 1 and isinstance(a.targets[0], ast.Name) and f.bound[a.targets[0].id] == 1):
            return False
        home = f.up.get(a)
        while home is not None and not isinstance(home, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            home = f.up.get(home)
        used = [x for x in ast.walk(f.tree) if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Load) and x.id == a.targets[0].id]
        return isinstance(home, (ast.FunctionDef, ast.AsyncFunctionDef)) and bool(used) and all(map(passed, used))

    return "이 자리에서 만드는 SQL의 글자가 모두 코드에 적혀 있어 바깥의 값이 섞일 수 없음" if passed(n) or kept(f.up.get(n)) else None


RULES = {"B101": b101, "B102": b102, "B104": b104, "B105": b105, "B108": b108, "B310": b310, "B404": b404, "B603": b603, "B608": b608}


def run(root, asks):
    """asks: [번호, 규칙, 파일, 줄, 칸]. 반환: {번호: 까닭}."""
    files, out, repo = {}, {}, Repo(root) if any(a[1] in RULES for a in asks) else None
    for i, rule, rel, line, col in asks:
        if rule not in RULES:
            continue
        if rel not in files:
            p = Path(root, rel)
            try:
                files[rel] = File(p.read_bytes(), repo, rel) if p.stat().st_size <= MAX_BYTES else None
            except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
                files[rel] = None
            if files[rel]:
                files[rel].calls = {(a[3], a[4]) for a in asks if a[2] == rel and a[1] in ("B602", "B603")}
        try:
            why = files[rel] and RULES[rule](files[rel], line, col, rel)
        except (RecursionError, AttributeError, IndexError):  # 뜻밖의 모양이면 까닭을 붙이지 않는다
            why = None
        if why:
            out[i] = why
    return out


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    resource.setrlimit(resource.RLIMIT_CPU, (305, 305))  # 서버가 먼저 꺼져도 혼자 계속 돌지 않는다
    json.dump(run(sys.argv[1], json.load(open(sys.argv[2], encoding="utf-8"))), sys.stdout)
