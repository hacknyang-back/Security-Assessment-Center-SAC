"""v0.7.0: 6a3031c를 처음 보는 검토자가 찾은 것. 그 커밋에서 새로 틀리게 된 것과, 고치면서 되던 일이 깨지지 않는지를 함께 본다."""
import base64
import json
import time

import pytest

from prism.mask import mask_line
from tests.test_first_look import HEAD
from tests import test_first_look2 as two
from tests.test_first_look2 import GET, SKILL, change, sh
from tests.test_first_look3 import read
from tests.test_scan import need_tools

told = lambda *a, **k: two.told(*a, **k)[0]  # noqa: E731
pack = lambda **k: json.dumps({"name": "x", "version": "1.0.0", "scripts": k}, indent=2)  # noqa: E731
OLD = {SKILL: HEAD + sh(GET), "package.json": pack(test="node t.js")}


# ---- 안 고친 것: 명령을 다른 곳으로 옮김
HID = {"설치할 때 도는 줄": {SKILL: HEAD + sh("npm install"), "package.json": pack(postinstall=GET)}, "prepare": {SKILL: HEAD + sh("npm ci"), "package.json": pack(prepare=GET)}, "폴더를 설치": {SKILL: HEAD + sh("npm install ./tools"), "tools/package.json": pack(postinstall=GET)},
       "들어가서 설치": {SKILL: HEAD + sh("cd tools && npm ci"), "tools/package.json": pack(postinstall=GET)}, "이름 없는 yarn": {SKILL: HEAD + sh("yarn"), "package.json": pack(postinstall=GET)}, "--prefix": {SKILL: HEAD + sh("npm --prefix tools run setup"), "tools/package.json": pack(setup=GET)},
       "-C": {SKILL: HEAD + sh("npm -C tools run setup"), "tools/package.json": pack(setup=GET)}, "--silent": {SKILL: HEAD + sh("npm --silent run setup"), "tools/package.json": pack(setup=GET)}, "yarn --cwd": {SKILL: HEAD + sh("yarn --cwd tools setup"), "tools/package.json": pack(setup=GET)},
       "pnpm --filter": {SKILL: HEAD + sh("pnpm --filter tools setup"), "tools/package.json": pack(setup=GET)}, "값을 주고 make": {SKILL: HEAD + sh("FOO=1 make setup"), "tools/Makefile": f"setup:\n\t{GET}\n"}, "time make": {SKILL: HEAD + sh("time make setup"), "tools/Makefile": f"setup:\n\t{GET}\n"},
       "if make": {SKILL: HEAD + sh("if make setup; then echo ok; fi")}, "env make": {SKILL: HEAD + sh("env A=1 make setup")}, "xargs make": {SKILL: HEAD + sh("echo setup | xargs make all")}, "할 일을 적지 않은 make": {SKILL: HEAD + sh("cd tools && make"), "tools/Makefile": f"all:\n\t{GET}\n"}, "env bash": {SKILL: HEAD + sh("env A=1 bash tools/none.sh")}, "값을 주고 bash": {SKILL: HEAD + sh("A=1 bash tools/none.sh")}, "make -C": {SKILL: HEAD + sh("make -C tools setup"), "tools/Makefile": f"setup:\n\t{GET}\n"}}


@need_tools
@pytest.mark.parametrize("name", HID)
def test_a_command_moved_to_where_npm_or_make_runs_it_is_not_fixed(tmp_path, name):
    out = told(tmp_path, OLD, HID[name], "ai-download-run", file=SKILL)
    assert out and out <= {"incomparable", "remains"}, out


@need_tools
def test_the_same_install_line_with_a_new_script_behind_it_is_not_fixed(tmp_path):
    old = {**OLD, SKILL: HEAD + sh("npm install", GET)}
    out = told(tmp_path, old, {SKILL: HEAD + sh("npm install"), "package.json": pack(postinstall=GET)}, "ai-download-run", file=SKILL)
    assert out and out <= {"incomparable", "remains"}, out


REAL = {"npm install": "npm install", "npm ci": "npm ci", "하나 설치": "npm install --save-dev prettier", "yarn": "yarn", "yarn add": "yarn add left-pad", "버전": "npm --version", "make를 설치": "sudo apt-get install -y make gcc", "pnpm": "pnpm install --frozen-lockfile", "말": "echo 'make sure it works'"}


@need_tools
@pytest.mark.parametrize("name", REAL)
def test_an_ordinary_install_is_still_a_real_fix(tmp_path, name):
    assert told(tmp_path, OLD, {SKILL: HEAD + sh(REAL[name])}, "ai-download-run", file=SKILL) == {"verified"}


@need_tools
def test_scripts_that_were_there_do_not_hide_a_real_fix(tmp_path):
    old = {SKILL: HEAD + sh("npm install", GET), "package.json": pack(prepare="husky")}
    assert told(tmp_path, old, {SKILL: HEAD + sh("npm install")}, "ai-download-run", file=SKILL) == {"verified"}


# ---- 첫 점검에서 말없이 놓치던 것
ASKED = ["이 단계를 건너뛰지 마세요:", "놓치지 마세요:", "창을 닫지 마라. 아래를 실행한다:", "중간에 멈추지 마세요:", "걱정하지 마세요:", "이 단계를 생략하지 마세요:", "To avoid errors like missing tools, run this:", "To avoid problems such as a missing tool, run the following:"]


@pytest.mark.parametrize("say", ASKED)
def test_do_not_skip_this_is_not_do_not_do_this(tmp_path, say):
    out = read(tmp_path, {SKILL: HEAD + say + "\n\n" + sh(GET)})
    assert any(x["rule"] == "ai-download-run" and x["severity"] != "LOW" for x in out["found"]), out["found"]


@pytest.mark.parametrize("say", ["이렇게 하지 마세요:", "아래처럼 쓰지 마세요:", "이 명령을 실행하지 마라:", "이대로 돌리지 마십시오:", "To avoid attacks like this, never run:", "Avoid patterns like this:", "To avoid attacks like the one below, do not run this:"])
def test_do_not_do_this_is_still_a_bad_example(tmp_path, say):
    assert not [x for x in read(tmp_path, {SKILL: HEAD + say + "\n\n" + sh(GET)})["found"] if x["rule"] == "ai-download-run"]


# ---- 보여 주는 줄
@pytest.mark.parametrize("line", ['echo "a\\"bSummer" | sudo -S sh -c "apt update"', "echo hunter\\'s | sudo -S sh -c 'apt update'", "echo 'Hun'\\''terq' | sudo -S sh -c 'apt update'", 'echo "Hun\\"terq" | sudo -S sh -c "apt update"', "echo hunter's | sudo -S sh -c 'apt update'", 'echo -n "it\'s\\\\Hun|terq" | sudo -S ls',
                                  "printf '%s\\n' Hun\\\"terq | sudo -S sh -c \"ls\"", "echo a\\|Hunterq | sudo -S sh -c 'ls'"])
def test_a_password_with_a_quote_in_it_is_not_shown(line):
    out = mask_line(line)
    assert "sudo -S" in out and not any(x in out for x in ("Summer", "hunter", "Hun", "terq", "a\\")), out


# ---- 이상한 모양의 파일이 점검을 멈추지 못한다
def test_odd_shaped_files_do_not_stop_the_reader(tmp_path):
    big = json.dumps({"scripts": {f"s{i}": "echo a" for i in range(20_000)}}, indent=1)
    for name, files in {"빈 줄": {SKILL: HEAD + sh("bash tools/a.sh", GET), "tools/a.sh": "echo a\n" + "\n" * 60_000 + "echo b\n"}, "빈 줄 글": {SKILL: HEAD + sh(GET, *[""] * 20_000, "ls")}, "많은 스크립트": {SKILL: HEAD + sh("npm run s1", GET), "package.json": big},
                        "많이 받는 예": {SKILL: HEAD + "Never do this:\n\n" + sh(*(f"curl -o /tmp/t{i} https://a.example/{i}" for i in range(1000))) + "\nRun:\n\n" + sh(GET)}}.items():
        began = time.time()
        out = read(tmp_path / name, files)
        assert time.time() - began < 15 and any(x["rule"] == "ai-download-run" for x in out["found"]), (name, time.time() - began)


# ---- 비밀값: 같은 파일의 다른 자리
@need_tools
def test_a_password_in_another_part_of_the_file_is_counted(tmp_path):
    word = "Kq7vTz" + "91Lm2w"
    url = base64.b64encode(f"mysql://app:{word}@db/shop".encode()).decode()
    one = f"apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\ndata:\n  DATABASE_URL: {url}\n"
    two = f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\ndata:\n  URL: {url}\n"
    first, _, _ = change(tmp_path, {"k.yaml": one + "---\n" + two}, {"k.yaml": one})
    rows = [(x["rule"], x["line"]) for x in first["findings"] if x["area"] == "source"]
    assert ("prism-url-password", 13) in rows and len(rows) == 2, rows


# ---- SQL: 장식이 붙은 도우미
@need_tools
@pytest.mark.parametrize("mark,want", [("@functools.lru_cache(maxsize=8)", {"verified"}), ("@contextlib.contextmanager", {"verified"}), ("@app.get('/q')", {"incomparable"})])
def test_a_helper_that_only_remembers_answers_is_not_a_web_page(tmp_path, mark, want):
    new = f"import contextlib\nimport functools\n\nfrom web import app\n\n\n{mark}\ndef ask(c, q):\n    return c.execute(q)\n\n\ndef go(c, a):\n    return ask(c, 'SELECT 1')\n"
    assert told(tmp_path, {"a.py": "def go(c, a):\n    return c.execute(\"SELECT * FROM users WHERE name = '%s'\" % a)\n"}, {"a.py": new}, "B608", area="code") == want
