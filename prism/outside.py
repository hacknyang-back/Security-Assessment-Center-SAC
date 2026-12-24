"""다른 도구의 결과(SARIF): 미리보기와 저장, 같은 문제 묶기, 앞 결과와의 비교, 사람의 확인.
가져온 결과는 '그 도구의 말'이다. Prism이 측정한 발견과 합치거나 섞어 세지 않고, 사람이 실제 문제라고 확인한 것만 할 일에 나온다."""
import hashlib
import json
import re
import subprocess
import sys

from sqlalchemy import select

from . import db, findings as F, sarif, scan as S, service as svc
from .mask import mask, mask_path

LIMIT, SECONDS = 50 << 20, 60
REVIEW = {"confirmed": "실제 문제로 확인함", "dismissed": "문제 아님", "resolved": "고쳤다고 적음"}
STATE = {"new": "처음 나옴", "remains": "남아 있음", "back": "없어졌다가 다시 나옴", "gone": "이번 결과에 없음", "unknown": "이번에 확인 못 함"}
HIDDEN = re.compile(r"\*{3}|REDACTED|\[가림\]", re.I)
NEAR = 3  # 줄 번호가 이만큼 가까우면 '같은 문제일 수 있음'으로 잇는다. 합치지는 않는다
Problem = svc.Problem


def read(raw):
    if len(raw) > LIMIT:
        raise Problem(f"{LIMIT >> 20}MB 이하의 파일만 받습니다")
    try:
        r = subprocess.run([sys.executable, "-I", sarif.__file__], input=raw, capture_output=True, timeout=SECONDS)
        out = json.loads(r.stdout)
    except (subprocess.TimeoutExpired, ValueError) as e:
        raise Problem("파일이 너무 크거나 복잡해서 읽지 못했습니다") from e
    if "error" in out:
        raise Problem(out["error"])
    return out["runs"]


def group(results):
    """같은 문제를 하나로 묶는다: 규칙, 파일, 도구가 준 지문. 지문이 없으면 설명 글을 쓴다. 줄 번호는 다른 곳을 고쳐도 바뀌므로 쓰지 않는다.
    설명에서 비밀값이 가려졌으면 서로 다른 값이 같은 글로 보인다. 이때는 줄 번호까지 같아야 묶고 '같은 문제인지 알 수 없음'으로 적는다."""
    out = {}
    for r in results:
        msg = mask(r["message"])
        unsure = not r["fp"] and bool(msg != r["message"] or HIDDEN.search(msg))
        key = hashlib.sha256(json.dumps([r["rule"], r["file"], r["fp"] or [msg, r["line"] if unsure else None]]).encode()).hexdigest()
        x = out.setdefault(key, {"rule": mask(r["rule"]), "severity": r["severity"], "severity_raw": r["severity_raw"], "title": mask(r["title"]), "message": msg,
                                 "file": mask_path(r["file"]), "confidence": r["confidence"], "unsure": unsure, "lines": []})
        if r["line"] and r["line"] not in x["lines"]:
            x["lines"] = sorted([*x["lines"], r["line"]])[:50]
    return out


def live(s, project):
    """제외하지 않은 실행을 도구마다 오래된 것부터."""
    out = {}
    for r in s.scalars(select(db.ExtRun).where(db.ExtRun.project_id == project.id, db.ExtRun.withdrawn_at.is_(None)).order_by(db.ExtRun.id)):
        out.setdefault(r.tool, []).append(r)
    return out


def sightings(s, project):
    out = {}
    for f, r in s.execute(select(db.ExtSighting.finding_id, db.ExtSighting.run_id).join(db.ExtRun).where(db.ExtRun.project_id == project.id, db.ExtRun.withdrawn_at.is_(None))):
        out.setdefault(f, set()).add(r)
    return out


def state(ids, runs):
    """마지막 결과를 바로 앞 결과와 견준다. 도구가 끝까지 실행되지 않았으면 없어진 것인지 알 수 없다."""
    last, before = runs[-1], runs[-2] if len(runs) > 1 else None
    if last.id in ids:
        return "new" if ids == {last.id} else "remains" if before.id in ids else "back"
    return "gone" if last.complete else "unknown"


def add(s, project, user, raw, filename, ai, commit, save):
    """save가 아니면 무엇이 어떻게 저장될지만 보여 준다."""
    if project.kind != "real":
        raise Problem("수업용 예제 프로젝트에는 실제 도구의 결과를 넣지 않습니다")
    if not filename or len(filename) > 200 or S.bad_name(filename):
        raise Problem("파일 이름이 없거나 형식이 틀립니다")
    commit = (commit or "").strip()
    if commit and not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
        raise Problem("커밋은 전체 해시(git rev-parse HEAD의 40자리)로 적으세요")
    tools, sha, out = {}, hashlib.sha256(raw).hexdigest(), []
    for r in read(raw):  # 언어마다 실행을 나누는 도구가 있다. 도구가 같으면 한 결과로 본다
        t = tools.setdefault(r["tool"], {**r, "results": [], "skipped": {}})
        t["results"] += r["results"]
        t["complete"] &= r["complete"]
        t["skipped"] = {k: t["skipped"].get(k, 0) + n for k, n in r["skipped"].items()}
    if save:
        db.lock(s)
    runs, seen = live(s, project), sightings(s, project)
    for name, t in tools.items():
        old, last = runs.get(name, []), (runs.get(name) or [None])[-1]
        if last and last.sha256 == sha:
            raise Problem("바로 앞에 넣은 것과 같은 파일입니다. 같은 결과를 두 번 세지 않도록 넣지 않았습니다")
        found = group(t["results"])
        rows = {f.key: f for f in s.scalars(select(db.ExtFinding).where(db.ExtFinding.project_id == project.id, db.ExtFinding.tool == name))}
        had = {k: seen[f.id] for k, f in rows.items() if f.id in seen}
        prev = {k for k, ids in had.items() if last and last.id in ids}
        lost = prev - set(found)
        counts = {"new": len(set(found) - set(had)), "remains": len(set(found) & prev), "back": len(set(found) & set(had) - prev),
                  "gone": len(lost) if t["complete"] else 0, "unknown": 0 if t["complete"] else len(lost)}
        view = {"tool": name, "version": t["version"], "ai": bool(t["ai"] or ai), "commit": t["commit"] or commit or None, "complete": t["complete"], "skipped": t["skipped"],
                "results": len(t["results"]), "found": len(found), "first": not old, "counts": counts}
        if save:
            run = db.ExtRun(project_id=project.id, tool=name, version=view["version"], ai=view["ai"], commit=view["commit"], complete=view["complete"], filename=filename,
                            sha256=sha, skipped=view["skipped"], by=user.username)
            s.add(run)
            s.flush()
            for k, x in found.items():
                f = rows.get(k)
                if not f:
                    f = rows[k] = db.ExtFinding(project_id=project.id, tool=name, key=k, data=x)
                    s.add(f)
                f.data = x
                if f.review == "resolved":
                    f.review, f.review_reason, f.review_by, f.review_at = "confirmed", "고쳤다고 적은 뒤에 넣은 결과에 또 나옴", "Prism", svc.now()
            s.flush()
            s.add_all(db.ExtSighting(finding_id=rows[k].id, run_id=run.id) for k in found)
            svc.audit(s, project, user, "outside.add", tool=name, file=filename, found=len(found))
        out.append(view | {"rows": [_place(x) for x in list(found.values())[:100]]})
    return {"saved": bool(save), "tools": out}


def withdraw(s, project, user, run_id, reason):
    """잘못 넣은 파일을 비교에서 뺀다. 기록은 지우지 않는다."""
    r = s.get(db.ExtRun, run_id)
    if not r or r.project_id != project.id:
        raise Problem("넣은 결과를 찾을 수 없음")
    if not (reason or "").strip():
        raise Problem("제외 이유를 적어야 합니다")
    if not r.withdrawn_at:
        r.withdrawn_at, r.withdrawn_note = svc.now(), f"{reason.strip()[:500]} ({user.username})"
        svc.audit(s, project, user, "outside.withdraw", tool=r.tool, file=r.filename, reason=reason[:500])


def review(s, project, user, finding_id, decision, reason):
    f = s.get(db.ExtFinding, finding_id)
    if not f or f.project_id != project.id:
        raise Problem("가져온 결과를 찾을 수 없음")
    reason = (reason or "").strip()
    if decision not in (*REVIEW, "reset"):
        raise Problem("확인 결과는 실제 문제, 문제 아님, 고침, 되돌리기 중 하나입니다")
    if decision != "reset" and not reason:
        raise Problem("무엇을 보고 확인했는지 적어야 합니다")
    f.review, f.review_reason = (None if decision == "reset" else decision), reason[:1000] or None
    f.review_by, f.review_at = user.username, svc.now()
    svc.audit(s, project, user, "outside.review", finding=f.id, decision=decision, reason=reason[:1000])


def _place(x):
    return x | {"where": x["file"] + (f":{', '.join(map(str, x['lines'][:5]))}" + (" 등" if len(x["lines"]) > 5 else "") if x["lines"] else "")}


def rows(s, project):
    runs, seen = live(s, project), sightings(s, project)
    for f in s.scalars(select(db.ExtFinding).where(db.ExtFinding.project_id == project.id).order_by(db.ExtFinding.id)):
        if f.id in seen:
            st = state(seen[f.id], runs[f.tool])
            yield {"id": f.id, "tool": f.tool, "ai": runs[f.tool][-1].ai, **_place(f.data), "state": st, "state_label": STATE[st], "review": f.review, "review_label": REVIEW.get(f.review, "사람의 확인을 기다림"),
                   "review_reason": f.review_reason, "review_by": f.review_by, "review_at": f.review_at}


def related(s, project, page, everything):
    """같은 파일의 가까운 줄을 적은 다른 결과. 합치지 않고 '같은 문제일 수 있음'으로 잇기만 한다."""
    near = {}
    for f in s.scalars(select(db.Finding).where(db.Finding.project_id == project.id)):
        if f.data.get("file") and f.data.get("line"):
            near.setdefault(mask_path(f.data["file"]), []).append(("prism", f.id, f.tool, f.rule, [f.data["line"]]))
    for x in everything:
        near.setdefault(x["file"], []).append(("outside", x["id"], x["tool"], x["rule"], x["lines"]))
    for x in page:
        hits = [h for h in near.get(x["file"], []) if h[:2] != ("outside", x["id"]) and any(abs(a - b) <= NEAR for a in x["lines"] for b in h[4])]
        x["maybe"] = [{"kind": k, "id": i, "tool": t, "rule": r, "line": ls[0]} for k, i, t, r, ls in hits[:5]]
    return page


def confirmed(s, project):
    """사람이 실제 문제라고 확인한 것을 '먼저 할 일'이 읽는 모양으로."""
    return [{"key": f"outside|{x['id']}", "tool": x["tool"], "rule": x["rule"], "area": "outside", "category": "outside", "severity": x["severity"], "title": x["title"],
             "file": x["file"], "line": x["lines"][0] if x["lines"] else None, "status": "open"} for x in rows(s, project) if x["review"] == "confirmed"]


def trust(s, project):
    """Trust Center의 한 줄. 넣은 결과가 없으면 None."""
    xs = list(rows(s, project))
    if not live(s, project):
        return None
    sure, wait = sum(x["review"] == "confirmed" for x in xs), sum(x["review"] is None for x in xs)
    if sure:
        return {"state": "action", "note": f"사람이 실제 문제로 확인한 것 {sure}건" + (f", 확인을 기다리는 것 {wait}건" if wait else "")}
    if wait:
        return {"state": "partial", "note": f"사람의 확인을 기다리는 것 {wait}건. 확인하기 전에는 판정과 할 일에 쓰지 않음"}
    return {"state": "ready", "note": "넣은 결과를 사람이 모두 확인함(그 도구가 본 범위 안에서)" if xs else "그 도구가 적은 문제 없음(그 도구가 본 범위 안에서)"}


def overview(s, project):
    """넣은 파일의 목록과 도구마다의 전후 비교."""
    xs, runs = list(rows(s, project)), live(s, project)
    tools = [{"tool": t, "ai": rs[-1].ai, "runs": len(rs), "complete": rs[-1].complete, "states": {k: sum(x["tool"] == t and x["state"] == k for x in xs) for k in STATE},
              "wait": sum(x["tool"] == t and x["review"] is None for x in xs)} for t, rs in runs.items()]
    files = [{"id": r.id, "tool": r.tool, "version": r.version, "ai": r.ai, "commit": r.commit, "complete": r.complete, "filename": r.filename, "imported_at": r.imported_at, "by": r.by, "skipped": r.skipped,
              "withdrawn": {"at": r.withdrawn_at, "note": r.withdrawn_note} if r.withdrawn_at else None}
             for r in s.scalars(select(db.ExtRun).where(db.ExtRun.project_id == project.id).order_by(db.ExtRun.id.desc()).limit(100))]
    return {"tools": tools, "files": files, "labels": {"state": STATE, "review": REVIEW}}


def page(s, project, tool="", state_="", review_="", n=1, size=50):
    everything = list(rows(s, project))
    xs = [x for x in everything if (not tool or x["tool"] == tool) and (not state_ or x["state"] == state_) and (not review_ or (x["review"] or "wait") == review_)]
    xs.sort(key=lambda x: (x["review"] in ("dismissed", "resolved"), x["state"] in ("gone", "unknown"), -F.SEV.get(x["severity"], 0), x["file"], x["id"]))
    n = max(n, 1)
    return {"total": len(xs), "page": n, "rows": related(s, project, xs[(n - 1) * size: n * size], everything)}
