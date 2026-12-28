#!/usr/bin/env python3
"""같은 시험을 고치기 전과 고친 뒤에 돌린 JUnit 결과 두 개를 프리즘이 읽는 근거 파일(prism.evidence/1)로 바꾼다. 시험은 돌리지 않는다.

    pytest tests/test_orders.py --junitxml=before.xml      (고치기 전 커밋에, 고친 뒤의 시험 파일만 가져다 놓고)
    pytest tests/test_orders.py --junitxml=after.xml       (고친 커밋에서)
    python scripts/regression_evidence.py --project shop --tool 감사 --rule owner-check --test tests/test_orders.py::test_owner \\
        --before before.xml <커밋> <그때 돌린 시험 파일> --after after.xml <커밋> <그때 돌린 시험 파일> --env "Python 3.12" > evidence.json
"""
import argparse
import ast
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

KINDS = ("failure", "error", "skipped")
OUTCOME = {"failure": "failed", "error": "error", "skipped": "skipped", None: "passed"}
sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731


def body(path, name):
    """시험 함수의 글. Python이 아니면 파일 전체로 견준다."""
    raw = Path(path).read_bytes()
    if Path(path).suffix != ".py":
        return raw
    here = [ast.parse(raw)]
    for part in name.split("::"):  # 클래스 안의 시험은 그 클래스 안에서만 찾는다. 이름이 같은 다른 시험을 고르지 않게
        here = [n for h in here for n in h.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == part]
    if len(here) != 1:
        sys.exit(f"{path}에 {name}이(가) {len(here)}개: 하나가 아님")
    top = min([here[0].lineno, *(d.lineno for d in here[0].decorator_list)])
    return b"\n".join(raw.splitlines()[top - 1:here[0].end_lineno])


def side(xml, commit, path, test, env):
    file, _, full = test.partition("::")
    root, py = ET.parse(xml).getroot(), file.endswith(".py")
    *classes, name = full.split("::") if py else [full]
    place = ".".join([*Path(file).with_suffix("").parts, *classes])  # pytest가 classname에 적는 모양. 폴더나 클래스가 다르면 이름이 같아도 다른 시험이다
    cases = [c for c in root.iter("testcase") if (c.get("classname") == place and c.get("name", "").split("[")[0] == name if py else c.get("name") == name)]
    if not cases:
        sys.exit(f"{xml}에 {test}의 결과가 없음")
    if not py and len(cases) > 1:
        sys.exit(f"{xml}에 이름이 {test}인 결과가 {len(cases)}개: 하나가 아님")
    marks = [(k, c.find(k)) for k in KINDS for c in cases if c.find(k) is not None]
    kind, mark = marks[0] if marks else (None, None)  # 여러 값으로 도는 시험은 가장 나쁜 것 하나로 본다
    said = ""
    if mark is not None:
        said = mark.get("message") or ""
        if m := re.search(r"^\s*cause: ((?:\w+Error)\b.*)", mark.text or "", re.M):  # node:test는 오류의 종류를 글 안에만 적는다
            said = f"{m[1]} {said}"
    return {"commit": commit, "digest": sha(body(path, full)), "file_digest": sha(Path(path).read_bytes()), "outcome": OUTCOME[kind], **({"message": said[:2000]} if said else {}), **({"env": env} if env else {})}, root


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
    (before, _), (after, root) = (side(*x, a.test, a.env) for x in (a.before, a.after))
    rec = {"id": f"{a.rule}:{a.test}"[:160], "at": when(a.after[0], root), "kind": "regression", "tool": a.tool, "rule": a.rule, **({"file": a.file} if a.file else {}), "test": a.test, "before": before, "after": after}
    print(json.dumps({"schema": "prism.evidence/1", "project": a.project, "source": a.source, "records": [rec]}, ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
