"""prism 명령. 화면 없이도 점검과 판정을 확인할 수 있다."""
import argparse
import json
import secrets
import sys
from pathlib import Path

from . import findings as F
from . import judge as J
from .scan import Scan, Stop, observations


def provisional(report):
    """범위를 정하기 전의 임시 판정: 이번 점검의 커밋과 이미지를 목표로 본다. 정식 판정은 범위를 만든 뒤다."""
    inp = report["input"]
    scope = {"rev": "임시", "commit": inp.get("commit"), "image": (inp.get("image") or {}).get("ids"), "instances": []}
    return J.judge(scope, observations(report, "scan"), report["finished_at"])


def cmd_scan(a):
    src = ("folder", a.source) if a.source else ("zip", a.zip) if a.zip else ("bundle", a.bundle) if a.bundle else None
    for p in filter(None, (src and src[1], a.image)):
        if not Path(p).exists():
            print(f"찾을 수 없음: {p}", file=sys.stderr)
            return 2

    def show(step, state):
        print(f"  … {F.AREAS.get(step, step)}: {F.STATUS.get(state, state) if state != 'running' else '점검 중'}", file=sys.stderr)
    report = Scan(secrets.token_bytes(32), progress=show).run_all(src, a.image)  # 명령줄 점검은 한 번 쓰는 키
    if a.json:
        json.dump(report, sys.stdout, ensure_ascii=False, indent=1)
        return 0
    j = provisional(report)
    print("\n점검한 곳 | 결과 | 설명")
    for r in F.scan_table(report, j):
        print(f"{r['where']} | {r['result']} | {r['note']}")
    print("\n먼저 할 일")
    for n, t in enumerate(F.tasks(report["findings"]), 1):
        print(f"{n}. {t['title']}  [{t['reason']}]")
    print("\n확인하지 못한 것")
    for u in F.unchecked(report):
        print(f"- {u['area']}: {u['status']} — {u['reason']}")
    print(f"\n임시 판정(범위 미정, 인증정보 조치만): {' '.join(c + '=' + j['checks'][c]['state'] for c in J.CHECKS)}")
    return 0


def cmd_lesson(a):
    """수업용 예제 파일을 차례로 넣어 각 시점의 판정을 보인다. 정답 파일은 읽지 않는다."""
    records = {}
    for f in a.files:
        doc = json.loads(Path(f).read_text())
        scope = {"rev": doc["scope_revision"], "commit": doc["expected_commit"], "image": doc["expected_image"],
                 "instances": doc["required_instances"]}
        for r in doc["records"]:
            records.setdefault(r["id"], r)
        r = J.judge_lesson(scope, list(records.values()), a.as_of)
        print(Path(f).name, r["unique"], " ".join(r["checks"][c]["state"] for c in J.CHECKS),
              "재검토:" + ",".join(c for c in J.CHECKS if r["checks"][c]["stale"]), "→",
              "인증정보 조치: 최종 검토 가능" if r["eligible"] else "보류")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="prism", description="HackNyang SAC Prism")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="폴더·zip·git bundle과 이미지 파일을 점검")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--source", help="프로젝트 폴더")
    g.add_argument("--zip")
    g.add_argument("--bundle")
    s.add_argument("--image", help="docker save 파일")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_scan)
    s = sub.add_parser("lesson", help="수업용 예제(prism.demo/1)를 순서대로 판정")
    s.add_argument("files", nargs="+")
    s.add_argument("--as-of", default="2026-12-22T12:00:00+09:00")
    s.set_defaults(fn=cmd_lesson)
    try:
        from . import server  # Phase 1 명령(설치·시작·종료)
        server.add_commands(sub)
    except ImportError:
        pass
    a = p.parse_args(argv)
    try:
        return a.fn(a)
    except Stop as e:
        print(f"중단: {e.args[0]}", file=sys.stderr)
        return 2
