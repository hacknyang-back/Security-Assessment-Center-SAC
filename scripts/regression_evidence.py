#!/usr/bin/env python3
"""같은 시험을 고치기 전과 고친 뒤에 돌린 pytest의 JUnit 결과 두 개를 프리즘이 읽는 근거 파일(prism.evidence/1)로 바꾼다. 시험은 돌리지 않는다.

    git worktree add ../before <고치기 전 커밋>             (앞뒤를 서로 다른 폴더에 둔다)
    rm -r ../before/tests && cp -r tests ../before/        (고친 뒤의 시험 폴더를 통째로. 맨 위의 conftest.py와 pytest 설정도 고쳤으면 함께)
    pytest tests/test_orders.py --junitxml=before.xml      (고치기 전 폴더에서)
    pytest tests/test_orders.py --junitxml=after.xml       (고친 폴더에서)
    python scripts/regression_evidence.py --project shop --tool 감사 --rule owner-check --test tests/test_orders.py::test_owner \\
        --before ../before/before.xml <커밋> ../before/tests/test_orders.py --after after.xml <커밋> tests/test_orders.py --env "Python 3.12" > evidence.json

시험 폴더(tests, testing, api_tests처럼 이름이 시험 폴더인 맨 위 폴더, 없으면 돌린 자리 바로 아래의 폴더), 그 위의 conftest.py, 맨 위의 pytest 설정이 앞뒤로 다르면
"시험으로 확인됨"이 되지 않는다. 그 밖에서 불러오는 것은 견주지 않는다. 결과 파일(--junitxml)은 시험 폴더 밖에 둔다.
"""
import argparse
import ast
import configparser
import hashlib
import json
import os
import re
import sys
import tomllib
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

KINDS = ("failure", "error", "skipped")
OUTCOME = {"failure": "failed", "error": "error", "skipped": "skipped", None: "passed"}
sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731


def body(path, name):
    """시험 함수의 글."""
    raw = Path(path).read_bytes()
    here = [ast.parse(raw)]
    for part in name.split("::"):  # 클래스 안의 시험은 그 클래스 안에서만 찾는다. 이름이 같은 다른 시험을 고르지 않게
        here = [n for h in here for n in h.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == part]
    if len(here) != 1:
        sys.exit(f"{path}에 {name}이(가) {len(here)}개: 하나가 아님")
    top = min([here[0].lineno, *(d.lineno for d in here[0].decorator_list)])
    return b"\n".join(raw.splitlines()[top - 1:here[0].end_lineno])


def place_of(path, file):
    """시험을 돌린 폴더. 시험 파일의 자리에서 --test에 적은 자리를 뺀 것."""
    path, parts = Path(path).absolute(), Path(file).parts
    if path.parts[-len(parts):] != parts:
        sys.exit(f"{path}은(는) 돌린 폴더 안의 {file}이 아님: 시험 파일만 따로 옮겨 두면 옆에 있던 도우미와 conftest를 볼 수 없음")
    return path.parents[len(parts) - 1]


def digest(p):
    try:
        return sha(p.read_bytes())
    except OSError:  # 같은 사람이 돌린 pytest도 읽지 못한 파일이다
        return "못 읽음"


def settings(root):
    """pytest가 읽는 설정. 다른 도구와 함께 쓰는 파일에서는 pytest의 칸만 본다. 버전을 올린 것이 시험을 바꾼 것으로 보이지 않게."""
    out = {n: digest(root / n) for n in ("pytest.ini", ".pytest.ini", "pytest.toml", ".pytest.toml") if (root / n).is_file()}
    for n, part in (("pyproject.toml", None), ("tox.ini", "pytest"), ("setup.cfg", "tool:pytest")):
        if not (root / n).is_file():
            continue
        try:
            text = (root / n).read_bytes().decode("utf-8-sig")
            if part:
                ini = configparser.RawConfigParser(strict=False, allow_no_value=True)
                ini.read_string(text)
                mine = ini.has_section(part) and ini.items(part)
            else:
                mine = tomllib.loads(text).get("tool", {}).get("pytest")
        except (OSError, ValueError, configparser.Error):  # 칸을 가를 수 없으면 통째로 본다
            out[n] = digest(root / n)
        else:
            if mine:
                out[n] = sha(json.dumps(mine, sort_keys=True, default=str).encode())
    return out


FOLDER = re.compile(r"(?:.*[_-])?(?:unit|py)?(?:tests?|testing)", re.I)  # tests, testing, unittests, api_tests
LOOSE = re.compile(r"(?:.*[_-])?tests?(?:[_-].*)?", re.I)  # test_suite. test-service처럼 제품의 이름일 수도 있어 위의 것이 없을 때만 본다


def support(root, file):
    """시험이 부를 수 있는 것의 {자리: SHA-256}. 무엇을 불렀는지는 결과에 없으므로 시험 폴더를 통째로 본다. 제품과 가를 수 없으면 빈 것."""
    here = [root, *(root / p for p in list(Path(file).parents)[-2::-1])]  # 돌린 폴더부터 시험 파일이 든 폴더까지
    while re.fullmatch(r"(?:unit|py)?(?:tests?|testing)", here[0].name, re.I) and not (here[0] / ".git").exists():  # 시험 폴더 안에서 돌렸다
        here.insert(0, here[0].parent)
    root, *up = here
    if not up:  # 시험이 맨 위에 제품과 섞여 있다
        return {}
    top = next((d for kind in (FOLDER, LOOSE) for d in up if kind.fullmatch(d.name)), up[0])
    out, seen = {}, set()
    shut = lambda e: out.update({Path(e.filename).relative_to(root).as_posix(): "못 읽음"})  # noqa: E731
    for d, dirs, names in os.walk(top, followlinks=True, onerror=shut):
        if (real := os.path.realpath(d)) in seen:  # 자기를 가리키는 링크에서 돌지 않게
            dirs.clear()
            continue
        seen.add(real)
        dirs[:] = sorted({*dirs} - {"__pycache__", ".pytest_cache"})
        out |= {p.relative_to(root).as_posix(): digest(p) for n in names if (p := Path(d, n)).is_file()}
    out |= {p.relative_to(root).as_posix(): digest(p) for d in [root, *up[:up.index(top)]] if (p := d / "conftest.py").is_file()}
    return out | settings(root)


def side(xml, commit, path, test, env):
    file, _, full = test.partition("::")
    if not file.endswith(".py"):  # node:test의 결과는 통과한 시험이 어느 파일의 것인지 적지 않는다. 다른 파일의 결과를 가져와도 알 수 없다
        sys.exit("pytest의 결과만 바꿀 수 있음. 다른 도구의 결과는 어느 시험의 것인지 직접 확인하고 docs/CONTRACT.md의 형식으로 적으세요")
    root = ET.parse(xml).getroot()
    *classes, name = full.split("::")
    place = ".".join([*Path(file).with_suffix("").parts, *classes])  # pytest가 classname에 적는 모양. 폴더나 클래스가 다르면 이름이 같아도 다른 시험이다
    cases = [c for c in root.iter("testcase") if c.get("classname") == place and c.get("name", "").split("[")[0] == name]
    if not cases:
        sys.exit(f"{xml}에 {test}의 결과가 없음")
    marks = [(k, c.find(k)) for k in KINDS for c in cases if c.find(k) is not None]
    kind, mark = marks[0] if marks else (None, None)  # 여러 값으로 도는 시험은 가장 나쁜 것 하나로 본다
    said = "" if mark is None else mark.get("message") or ""
    near = support(place_of(path, file), file)
    return {"commit": commit, "digest": sha(body(path, full)), "file_digest": sha(Path(path).read_bytes()), **({"support_digest": sha(json.dumps(near, sort_keys=True).encode())} if near else {}), "outcome": OUTCOME[kind], **({"message": said[:2000]} if said else {}), **({"env": env} if env else {})}, root, {c.get("name") for c in cases}, near


def when(xml, root):
    stamp = next((s.get("timestamp") for s in root.iter("testsuite") if s.get("timestamp")), None)
    t = datetime.fromisoformat(stamp) if stamp else datetime.fromtimestamp(Path(xml).stat().st_mtime)
    return (t if t.tzinfo else t.astimezone()).isoformat(timespec="seconds")


def main(argv=None):
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for k in ("project", "tool", "rule", "test"):
        a.add_argument(f"--{k}", required=True)
    for k in ("before", "after"):
        a.add_argument(f"--{k}", nargs=3, required=True, metavar=("결과.xml", "커밋", "시험파일"))
    a.add_argument("--file", help="같은 규칙의 결과가 여럿일 때 그 결과의 파일")
    a.add_argument("--env", default="", help="두 번을 돌린 환경")
    a.add_argument("--source", default="ci")
    a = a.parse_args(argv)
    (before, _, ran, old), (after, root, again, new) = (side(*x, a.test, a.env) for x in (a.before, a.after))
    if Path(a.before[2]).samefile(a.after[2]):  # 한 폴더에서 커밋만 바꿔 돌렸으면 앞에서 쓴 시험이 남아 있지 않다. 언제나 같다고 나온다
        sys.exit("앞뒤의 시험 파일이 같은 폴더의 같은 파일임: 앞에서 쓴 도우미와 견줄 수 없음. 고치기 전과 뒤를 서로 다른 폴더(git worktree add)에서 돌리세요")
    if gone := sorted(ran - again):  # 실패하던 값이 빠지면 고치지 않았어도 통과로 보인다
        sys.exit(f"고친 뒤에 다시 돌지 않은 것이 {len(gone)}개: {', '.join(gone[:3])[:200]}")
    if differ := sorted(n for n in {*old, *new} if old.get(n) != new.get(n)):
        print(f"앞뒤로 다른 시험 파일이나 설정 {len(differ)}개: {', '.join(differ[:10])}. '시험으로 확인됨'이 되지 않음. 고친 뒤의 시험 폴더를 통째로 고치기 전 폴더에 놓고 다시 돌리세요", file=sys.stderr)
    elif not new:
        print("시험이 제품과 같은 맨 위 폴더에 있어 도우미를 가를 수 없음. '시험으로 확인됨'이 되지 않음", file=sys.stderr)
    # id의 #2: v0.7.1이 만든 기록과 이름이 같으면 다시 만들어 넣을 때 충돌이라고 한다
    rec = {"id": f"{a.rule}:{a.test}"[:158] + "#2", "at": when(a.after[0], root), "kind": "regression", "tool": a.tool, "rule": a.rule, **({"file": a.file} if a.file else {}), "test": a.test, "before": before, "after": after}
    print(json.dumps({"schema": "prism.evidence/1", "project": a.project, "source": a.source, "records": [rec]}, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
