"""한 버전의 프리즘으로 점검을 돌리는 자식 프로세스. 부르는 쪽이 PYTHONPATH로 버전을 고른다. 표준 입력으로 일을 한 줄씩 받아 결과를 파일에 적는다.
일: {"out": 파일, "root": 폴더} 또는 {"out", "before": 폴더, "after": 폴더, "break": 점검기 또는 null}. 재는 값: 점검기마다 쓴 시간, 전체 시간."""
import json
import os
import sys
import threading
import time
from pathlib import Path

from prism import findings as F, scan as S, tools

KEY = b"k" * 32
spent, plain_run, plain_check = {}, tools.run, tools.check


def kind_of(argv):
    words = [os.path.basename(str(x)) for x in argv]
    return next((k for k in ("gitleaks", "trivy", "bandit") if k in words[:6]), "git" if words[0] in ("git", "env") and "grep" not in words else "우리 코드(자식)")


def timed(argv, **k):
    t = time.monotonic()
    try:
        return plain_run(argv, **k)
    finally:
        kind = kind_of(argv)
        spent[kind] = spent.get(kind, 0) + time.monotonic() - t


def memory(stop, top):
    """이 프로세스와 자식들이 함께 쓰는 메모리(PSS가 아니라 RSS의 합)의 가장 높은 값과, 이 프로세스만의 값(MB)."""
    page = os.sysconf("SC_PAGE_SIZE") / (1 << 20)
    while not stop.wait(0.05):
        mine, sums, todo = 0, 0, [os.getpid()]
        while todo:
            pid = todo.pop()
            try:
                rss = int(Path(f"/proc/{pid}/statm").read_text().split()[1]) * page
                for t in os.listdir(f"/proc/{pid}/task"):
                    todo += map(int, Path(f"/proc/{pid}/task/{t}/children").read_text().split())
            except (OSError, ValueError, IndexError):
                continue
            sums += rss
            mine = rss if pid == os.getpid() else mine
        top[0], top[1] = max(top[0], sums), max(top[1], mine)


def scan(root, broken=None, before=None):
    """broken: 이번에는 실행되지 않는 점검기."""
    tools.check = (lambda n: {"status": "missing", "version": None, "path": None, "reason": "시험: 없음"} if n == broken else plain_check(n)) if broken else plain_check
    spent.clear()
    stop, top = threading.Event(), [0, 0]
    t = threading.Thread(target=memory, args=(stop, top))
    t.start()
    began = time.monotonic()
    try:
        out = S.Scan(KEY, **({"before": before} if before else {})).run_all(("folder", str(root)), None)
    finally:
        took = time.monotonic() - began
        stop.set()
        t.join()
        tools.check = plain_check
    return out, {"seconds": round(took, 3), "tools": {k: round(v, 3) for k, v in spent.items()}, "peak_mb": round(top[0]), "server_peak_mb": round(top[1])}


def slim(out):
    keep = ("key", "tool", "rule", "area", "severity", "file", "line", "resource", "title", "package", "aside", "secret", "id", "cve", "block", "kind", "digest")
    return {"findings": [{k: f[k] for k in keep if k in f} for f in out["findings"]], "areas": {a: {"status": x["status"], "reason": x.get("reason"), "gaps": x.get("gaps"), "skills": x.get("skills")} for a, x in out["areas"].items()}, "blind": out["input"].get("blind")}


def main():
    tools.run = S.tools.run = timed
    for line in sys.stdin:
        job = json.loads(line)
        if "root" in job:
            out, cost = scan(job["root"])
            answer = slim(out) | {"cost": cost}
        else:
            one, _ = scan(job["before"])
            had = {f["secret"]: (f["rule"], bool(f.get("critical"))) for f in one["findings"] if f.get("secret") and f["area"] in ("source", "uncommitted")}
            two, cost = scan(job["after"], job.get("break"), had)
            for r in (one, two):  # 같은 자리의 폴더를 다시 점검한 것과 같게 한다
                for k in ("root",):
                    (r["input"].get("source") or {})[k] = "bench"
            rows = F.compare(one, two)
            answer = {"rows": [{"key": x["key"], "change": x["change"], "why": x.get("why"), **{k: x["finding"].get(k) for k in ("area", "rule", "file", "line", "resource", "package", "aside")}} for x in rows], "areas": slim(two)["areas"], "cost": cost}
        Path(job["out"]).write_text(json.dumps(answer, ensure_ascii=False))
        print(job["out"], flush=True)


if __name__ == "__main__":
    main()
