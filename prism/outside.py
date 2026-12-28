"""다른 도구의 결과(SARIF): 미리보기와 저장, 같은 문제 묶기, 앞 결과와의 비교, 사람의 확인.
가져온 결과는 '그 도구의 말'이다. Prism이 측정한 발견과 합치거나 섞어 세지 않고, 사람이 실제 문제라고 확인한 것만 할 일에 나온다."""
import hashlib
import hmac
import json
import re
import secrets
import subprocess
import sys
import threading
from bisect import bisect_left
from collections import Counter
from functools import lru_cache
from os.path import commonprefix, normpath
from types import SimpleNamespace
from urllib.parse import quote

from sqlalchemy import select

from . import db, findings as F, proof, sarif, scan as S, service as svc
from .mask import mask, mask_path as hide

LIMIT, SECONDS = 50 << 20, 60
REVIEW = {"confirmed": "실제 문제로 확인함", "dismissed": "문제 아님", "resolved": "고쳤다고 적음"}
# 도구가 끝까지 돌았어도 이번 결과에 없는 것을 '없어짐'으로 볼 수 없는 까닭(ext_runs.blind)
BLIND = {"suppressed": "코드에 넣은 무시 주석 때문에 도구가 숨김. 문제는 그대로 있음", "rule": "이번에는 이 규칙을 돌리지 않음", "place": "파일 위치가 앞 결과와 다르게 적혀 있어 이 파일을 보았는지 알 수 없음. 앞과 같은 폴더에서 돌려 넣으세요. 고친 것이 맞으면 까닭을 적고 직접 닫으세요", "folder": "이번에는 다른 폴더에서만 돌려 이 파일을 보지 않음",
         "file": "도구가 이번에 이 파일을 끝까지 읽지 못함"}
STATE = {"new": "처음 나옴", "remains": "남아 있음", "back": "없어졌다가 다시 나옴", "gone": "이번 결과에 없음", "unknown": "이번에 확인 못 함"}
INNER = "[내부 경로]"
HIDDEN = re.compile(r"\*{3}|REDACTED|\[가림\]", re.I)
# 저장하는 내용의 모양. 백업에서 복원할 때 이 모양이 아니면 받지 않는다
DATA = {"rule": r"(?s).{1,200}", "severity": (None, "CRITICAL|HIGH|MEDIUM|LOW"), "severity_raw": r"(?s).{0,40}", "title": r"(?s).{0,400}", "message": r"(?s).{0,4000}", "file": r"(?s).{0,600}",
        "confidence": r"(?s).{0,40}", "unsure": bool, "lines": [10 ** 8], "count": sarif.MAX_RESULTS}
REVIEWED = {"review": "|".join(REVIEW), "review_reason": (None, r"(?s).{0,1000}"), "review_by": (None, r"(?s).{0,64}"), "review_at": (None, r"(?s).{0,40}")}
WAS = REVIEWED | {"count": sarif.MAX_RESULTS}  # 다시 열기 전에 사람이 확인한 내용과 그때의 개수
NEAR = 3  # 줄 번호가 이만큼 가까우면 '같은 문제일 수 있음'으로 잇는다. 합치지는 않는다
ONE = threading.Lock()  # 파일 하나가 1GB까지 쓸 수 있어 한 번에 하나만 읽는다
Problem = svc.Problem
mask_path = lru_cache(15_000)(hide)  # 저장할 때는 쓰기를 잠그므로, 그 전에 한 번 맞춰 보며 셈을 마쳐 둔다


def read(file):
    """file: 올린 파일. 차례를 얻은 뒤에만 메모리로 읽는다. 기다리게 하면 여러 명이 함께 넣을 때 서버의 일손이 모두 묶인다."""
    if not ONE.acquire(blocking=False):
        raise Problem("다른 결과 파일을 읽는 중입니다. 잠시 뒤에 다시 넣으세요")
    try:
        raw = file.read(LIMIT + 1)
        out = {"error": f"{LIMIT >> 20}MB 이하의 파일만 받습니다"} if len(raw) > LIMIT else json.loads(
            subprocess.run([sys.executable, "-I", sarif.__file__], input=raw, capture_output=True, timeout=SECONDS).stdout)
    except (subprocess.TimeoutExpired, ValueError) as e:
        raise Problem("파일이 너무 크거나 복잡해서 읽지 못했습니다") from e
    finally:
        ONE.release()
    if "error" in out:
        raise Problem(out["error"])
    return out["runs"], hashlib.sha256(raw).hexdigest()


def key_of(r, same=None):
    """묶음의 이름. 규칙, 파일, 도구가 준 지문(same)에, 지문이 없으면 설명 글을 더한다."""
    said = r.get("said") or r["message"]
    unsure = not r["fp"] and bool(HIDDEN.search(said))
    return hashlib.sha256(json.dumps([same or r["same"], None if r["fp"] else [said, r["line"] if unsure else None]]).encode()).hexdigest(), unsure


def place(move, p):
    """도구를 부른 폴더가 달라진 만큼 옮긴 위치. cut은 위 폴더에서, add는 아래 폴더에서 부른 것이다."""
    how, head = move
    return p if how == "same" or how == "add" and p.startswith("/") or how == "cut" and head.startswith("/") and not p.startswith("/") else normpath(head + p) if how == "add" else p[len(head):] if p.startswith(head) else p if p.startswith("/") else "../" * head.count("/") + p


def common(folder):
    """컨테이너나 CI에서 누구나 쓰는 위치인가(/src, /app, /github/workspace). 서로 다른 저장소가 같은 위치에 놓이므로 같은 폴더라는 증거가 되지 않는다."""
    return folder.count("/") == 1 or bool(re.fullmatch(r".*/(?:_?work|a)/[0-9]+/s", folder)) or folder in {"/github/workspace", "/usr/src/app", "/usr/src", "/usr/local/src", "/opt/app", "/drone/src", "/var/task", "/workspace/source", "/root/project", "/home/circleci/project", "/home/node/app",
                                                "/opt/atlassian/pipelines/agent/build", "/home/runner/work", "/var/www/html", "/home/app"}


PLAIN_NAMES = set("src app lib test tests server client web api backend frontend cmd pkg internal scripts config public main core common utils src/main src/lib src/app src/components src/api src/utils".split())  # 어느 저장소에나 있는 폴더. 이름만으로는 같은 서비스라는 증거가 되지 않아, 같은 규칙까지 나왔을 때만 센다


def settle(t, rows, homes, roots, last, mark):
    """파일 위치를 앞 결과와 같은 자리로 맞춘다. 같은 도구도 부른 폴더에 따라 a/b.py, repo/a/b.py, /home/…/a/b.py로 다르게 적는다.
    맞추지 않으면 모든 문제가 '없어짐'과 '처음 나옴'으로 갈리고, 잘못 맞추면 다른 파일의 문제가 하나로 합쳐진다. 그래서 가장 잘 맞는 자리가 하나뿐일 때만 옮긴다.
    폴더 이름만 다른 두 서비스(svc-a/src, svc-b/src)도 잘 맞는다. 그래서 줄까지 맞는 것이 둘 이상이고 절반은 되어야 같은 폴더라고 본다.
    겹치는 것이 없고 어디서 돌렸는지도 적혀 있지 않으면 같은 자리라고 하지 않는다. 앞의 문제는 '확인 못 함'으로 두고, 고친 것이 맞으면 사람이 닫는다. 0건은 바로 앞 결과와 같은 자리로 본다.
    rows: 이 도구의 앞 결과(key → ExtFinding). homes: {key: 그 결과가 나온 자리들}, roots: {도구를 부른 폴더의 지문: 자리}, last: 바로 앞 결과의 자리, mark(폴더): 지문.
    반환: (옮긴 것, 자리, 이 폴더 밖은 보지 않았을 수 있음). 자리는 같은 폴더에서 돌린 결과끼리 같은 이름이다. 알 수 없으면 새 이름을 짓는다. '없어짐'은 같은 자리의 결과끼리만 말한다."""
    every, veiled = [*t["results"], *t["hidden"]], {}
    for f in rows.values():  # 앞의 설명을 지금의 규칙으로 가린 글 → 앞의 설명
        if (now := mask(f.data["message"])) != f.data["message"]:
            veiled.setdefault((f.data["rule"], f.data["file"], now), []).append(f.data["message"])
    for r in every:
        said = [r["message"]] + ([] if r["fp"] else veiled.get((r["rule"], r["file"], r["message"]), []))
        for same in (r["same"], sarif.identity(*r["raw"])):  # 0.4.0은 풀지 않은 위치와 덜 가린 설명으로 이름을 지었다
            if hit := next((x for x in said if key_of({**r, "message": x}, same)[0] in rows), None):
                r["same"], r["said"] = same, hit
                break
    far, by_rule = {r["at"] for r in every if r["at"].startswith("/")}, {}
    for f in rows.values():
        by_rule.setdefault(f.data["rule"], set()).add(f.data["file"])
    known = {(rule, x) for rule, xs in by_rule.items() for x in xs if INNER not in x}  # 가린 절대 경로는 서로 달라도 같아 보인다
    ends = {(rule, x.rpartition("/")[2]) for rule, x in known}
    some = list({(r["rule"], r["at"]): 1 for r in every if r["at"]})[:100]
    direct = {(r["rule"], r["at"]) for r in every if key_of(r)[0] in rows}
    base = {h for p in list(far)[:20] for n in range(1, min(p.count("/"), 40)) if mark(h := "/".join(p.split("/")[:n + 1])) in roots and not common(h)}  # 앞에서도 이 폴더를 떼었다
    base = max((h for h in base if all(p.startswith(h + "/") for p in far)), key=len, default="")
    if t["base"] and mark(t["base"]) not in roots and all(p.startswith(t["base"] + "/") for p in far):
        base = ""  # 도구가 저장소의 위치를 적었고 앞과 다르다. 다른 서비스일 수 있으므로 이어지는 문제로 확인한다
    heads, deep = Counter(), {}
    for rule, p in some if not base else ():
        parts = p.split("/")
        if (rule, mask_path(parts[-1][:300])) in ends:
            for n in range(1, min(len(parts), 40)):
                if len(rest := "/".join(parts[n:])) <= 300 and (rule, mask_path(rest)) in known:
                    move = "cut", "/".join(parts[:n]) + "/"
                    heads[move], deep[move] = heads[move] + 1, max(deep.get(move, 0), len(parts) - n)
        for old in by_rule.get(rule, ()):
            if old.endswith("/" + p):
                move = "add", old[: -len(p)]
                heads[move], deep[move] = heads[move] + 1, max(deep.get(move, 0), len(parts))
    fits = lambda move: {(rule, x) for rule, p in some if (rule, x := mask_path(place(move, p)[:1000])[:300]) in known or move[0] == "same" and (rule, p) in direct}  # noqa: E731
    same, score = len(fits(("same", ""))), {m: len(fits(m)) for m, _ in heads.most_common(20)}
    top = max(score.values(), default=0)
    best = [m for m, n in score.items() if n == top]
    folders = {(f.data["rule"], f.data["file"].rpartition("/")[0]) for k, f in rows.items() if "/" in f.data["file"] and last in homes.get(k, ())}
    near = any((rule, d := p.rpartition("/")[0]) in folders or d not in PLAIN_NAMES and d in {x for _, x in folders} for rule, p in some)  # 맞는 것이 하나도 없어도 바로 앞 결과와 같은 폴더의 파일이면 같은 자리에서 돌린 것이다
    chosen, stated = set(some), bool(t["base"]) and mark(t["base"]) not in roots and not common(t["base"])

    def agree(move):
        """이 자리로 옮기면 앞 결과와 줄까지 맞는 (규칙, 파일)과, 그 결과가 나온 자리."""
        at = {(rule, mask_path(place(move, p)[:1000])[:300]) for rule, p in some} | ({x for x in some if x in direct} if move[0] == "same" else set())
        now = {(r["rule"], mask_path(place(move, r["at"])[:1000])[:300], r["line"]) for r in every if (r["rule"], r["at"]) in chosen}
        hit, where = set(), Counter()
        for k, f in rows.items():
            if (two := (f.data["rule"], f.data["file"])) in at:
                exact = any((*two, n) in now for n in f.data["lines"])
                hit |= {two} if exact else set()
                where.update({h: 1000 if exact else 1 for h in homes.get(k, ())})
        return len(hit), where.most_common(1)[0][0] if where else None
    move, home, only = ("same", ""), None, ""
    places = {h for hs in homes.values() for h in hs}
    if base:
        move, home = ("cut", base + "/"), roots[mark(base)]
        if t["base"] != base:  # 도구가 저장소의 위치를 적지 않았다. 그 안의 한 폴더에서만 돌렸을 수 있다
            only = commonprefix([p[len(base) + 1:].rpartition("/")[0] + "/" for p in far]).rpartition("/")[0]
    elif top > same and len(best) == 1 and (top > 1 or deep[best[0]] > 1):
        (hits, where), move = agree(best[0]), best[0]
        home = where if hits > 1 and not same and 2 * hits >= top else None
    elif far and not same and not (top and rows):  # 앞 결과와 이어지지 않는 절대 경로. 도구가 적은 저장소 위치나, 여러 폴더를 모두 담은 폴더를 떼고 보인다
        root = t["base"] if t["base"] and all(p.startswith(t["base"] + "/") for p in far) else re.sub(r"[^/]*$", "", commonprefix(list(far))).rstrip("/") if len({p.rpartition("/")[0] for p in far}) > 1 else ""
        move = ("cut", root + "/") if root else move
    elif t["base"] and not stated and not common(t["base"]) and same >= top:  # 도구가 적은 저장소의 위치가 앞과 같다
        home = roots[mark(t["base"])]
    elif same > top:
        hits, where = agree(move)
        home = where if not stated or hits > 1 and 2 * hits >= same else None
    elif rows and not stated and (not some or not top and near and not (far or any(INNER in x for xs in by_rule.values() for x in xs))):
        home = last if len(places) == 1 or not roots else None  # 위치를 적은 자리가 섞여 있으면 어디서 돌린 것인지 알 수 없다
    if move[0] != "same":
        for r in every:
            if r["at"]:
                new, (rule, _, fp) = place(move, r["at"])[:4000], r["raw"]
                r["file"] = mask_path(new[:1000])[:300]
                r["same"] = next((x for u in (quote(new), new) if key_of(r, x := sarif.identity(rule, u, fp))[0] in rows), sarif.identity(rule, new, fp))
    return move, home, only


def tails(path):
    """a/b/c.py의 끝부분들: a/b/c.py, b/c.py, c.py."""
    parts = path.strip("/")[-600:].split("/")[-12:]
    return {"/".join(parts[n:]) for n in range(len(parts))}


ODD = re.compile(r"[\s\"'`,;()<>\[\]]")  # 알림의 글을 낱말로 나누는 글자(sarif.notices). 파일 이름에 있으면 이름도 나뉜다


def blind(t, hidden, move, home, only, homes):
    """이번 결과에 없는 f를 '없어짐'으로 볼 수 없는 까닭을 답하는 함수를 만든다. home, only: settle이 답한 자리와, 이번에 본 폴더."""
    spots, ends = {x.strip("/") for x in t["spots"]}, {y for x in t["spots"] for y in tails(x)}

    def unread(at):
        """도구가 읽지 못했다고 적은 파일이거나, 그런 폴더에 있는가. 이름을 알 수 없으면 그렇다고 본다."""
        if INNER in at:
            return bool(spots)
        parts = at.strip("/").split("/")
        last = [x for x in ODD.split(parts[-1]) if x][-1:] if ODD.search(at) else []
        return at.strip("/") in ends or not spots.isdisjoint(tails(at)) or any("/".join(parts[:n]) in ends for n in range(1, len(parts))) or any(x in ends for x in last)

    def why(f):
        at = f.data["file"]
        return "suppressed" if f.key in hidden else "rule" if t["rules"] is not None and f.data["rule"] not in t["rules"] else "file" if at and unread(at) else \
            "folder" if move[0] == "add" and not at.startswith(move[1]) or only and not at.startswith(only + "/") else "place" if home is None or home not in homes.get(f.key, ()) else None
    return why


def group(results):
    """같은 문제를 하나로 묶는다: 규칙, 파일, 도구가 준 지문. 지문이 없으면 설명 글을 쓴다. 줄 번호는 다른 곳을 고쳐도 바뀌므로 쓰지 않는다.
    설명에서 비밀값이 가려졌으면 서로 다른 값이 같은 글로 보인다. 이때는 줄 번호까지 같아야 묶고 '같은 문제인지 알 수 없음'으로 적는다."""
    out = {}
    for r in results:
        key, unsure = key_of(r)
        x = out.setdefault(key, {"rule": r["rule"], "severity": r["severity"], "severity_raw": r["severity_raw"], "title": r["title"], "message": r["message"],
                                 "file": r["file"], "confidence": r["confidence"], "unsure": unsure, "lines": [], "count": 0})
        x["count"] += 1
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


def where(runs, rows, seen):
    """앞 결과(rows)마다 나온 자리들과, 도구를 부른 폴더의 지문마다의 자리(오래된 것부터), 바로 앞 결과의 자리."""
    at = {r.id: r.home or "" for r in runs}
    return {k: [at[i] for i in sorted(seen[f.id]) if i in at] for k, f in rows.items() if f.id in seen}, {r.root: r.home or "" for r in runs if r.root}, runs[-1].home or "" if runs else None


def state(ids, runs, key):
    """마지막 결과를 앞 결과와 견준다. 도구가 끝까지 실행되지 않았거나 이 문제를 볼 수 없었던 결과에 없다고 없어진 것으로 보지 않는다.
    다른 폴더(자리)에서 돌린 결과에 없는 것도 마찬가지다. 여러 자리에서 나온 것은 그 자리마다 다시 돌려 없어야 없어진 것이다."""
    *older, last = runs
    if last.id in ids:
        homes = {r.home or "" for r in runs if r.id in ids}
        before = next((r for r in reversed(older) if r.id in ids or r.complete and key not in r.blind and (r.home or "") in homes), None)
        return "new" if ids == {last.id} else "remains" if before.id in ids else "back"
    if last.blind.get(key) == "suppressed":  # 없어졌던 것이 무시 주석과 함께 다시 나타났다
        return "unknown"
    seen = {r.home or "": i for i, r in enumerate(runs) if r.id in ids}
    return "gone" if all(any(r.complete and key not in r.blind and (r.home or "") == home for r in runs[i + 1:]) for home, i in seen.items()) else "unknown"


def add(s, project, user, file, filename, ai, commit, save, check=lambda: None):
    """save가 아니면 무엇이 어떻게 저장될지만 보여 준다. check: 파일을 읽는 동안 멤버에서 빠졌거나 프로젝트를 보관했는지 다시 본다."""
    if project.kind != "real":
        raise Problem("수업용 예제 프로젝트에는 실제 도구의 결과를 넣지 않습니다")
    if not filename or len(filename) > 200 or S.bad_name(filename):
        raise Problem("파일 이름이 없거나 형식이 틀립니다")
    commit = (commit or "").strip()
    if commit and not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
        raise Problem("커밋은 전체 해시(git rev-parse HEAD의 40자리)로 적으세요")
    s.commit()  # 파일을 읽는 동안 DB 연결을 쥐고 있지 않는다. 쥐고 있으면 다른 사람의 화면이 멈춘다
    tools, out = {}, []
    got, sha = read(file)
    for r in got:  # 언어마다 실행을 나누는 도구가 있다. 도구가 같으면 한 결과로 본다
        t = tools.setdefault(r["tool"], {**r, "results": [], "hidden": [], "spots": [], "rules": [], "skipped": {}})
        for k in ("results", "hidden", "spots", "rules"):
            t[k] += r[k]
        t["base"] = t["base"] if t["base"] == r["base"] else ""  # 언어마다 다른 폴더에서 돌렸으면 한 자리라고 할 수 없다
        t["lists"] &= r["lists"]
        t["complete"] &= r["complete"]
        t["skipped"] = {k: t["skipped"].get(k, 0) + n for k, n in r["skipped"].items()}
    mark = lambda p: hmac.new(svc.key_for(project), p.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:32]  # noqa: E731
    known = lambda name: {f.key: f for f in s.scalars(select(db.ExtFinding).where(db.ExtFinding.project_id == project.id, db.ExtFinding.tool == name))}  # noqa: E731
    if save:
        runs, got = live(s, project), sightings(s, project)
        for name, t in tools.items():
            rows = {k: f for k, f in known(name).items() if f.id in got}
            settle({**t, "results": [dict(r) for r in t["results"]], "hidden": [dict(r) for r in t["hidden"]]}, rows, *where(runs.get(name, []), rows, got), mark)
        s.rollback()  # 읽은 것은 버리고, 잠근 뒤에 다시 읽는다
        db.lock(s)
    check()
    runs, seen = live(s, project), sightings(s, project)
    for name, t in tools.items():
        old, last = runs.get(name, []), (runs.get(name) or [None])[-1]
        if last and last.sha256 == sha:
            raise Problem("바로 앞에 넣은 것과 같은 파일입니다. 같은 결과를 두 번 세지 않도록 넣지 않았습니다")
        rows = known(name)
        homes, roots, before = where(old, rows, seen)
        t["rules"] = set(t["rules"]) if t["lists"] or any(r.lists for r in old) else None  # 앞에서 돌린 규칙을 모두 적던 도구라면 이번 목록도 그렇게 읽는다
        move, home, only = settle(t, {k: f for k, f in rows.items() if f.id in seen}, homes, roots, before, mark)  # 제외한 파일의 결과에는 맞추지 않는다
        root = next((mark(x) for x in [move[1].rstrip("/") if move[0] == "cut" and move[1].startswith("/") else t["base"] if move[0] == "same" else ""] if x and not common(x)), None)
        found, hidden = group(t["results"]), group(t["hidden"])
        because = blind(t, hidden, move, home, only, homes)
        why = {k: b for k, f in rows.items() if k not in found and (b := because(f))}
        had, this = {k: seen[f.id] for k, f in rows.items() if f.id in seen}, SimpleNamespace(id=0, complete=t["complete"], blind=why, home="새 자리" if home is None else home)
        now = [state(had.get(k, set()) | {0}, [*old, this], k) for k in found] + [st for k, ids in had.items() if k not in found and ((st := state(ids, [*old, this], k)) != "gone" or state(ids, old, k) != "gone")]  # 전에 이미 없어진 것은 세지 않는다
        counts = {k: now.count(k) for k in STATE}
        view = {"tool": name, "version": t["version"], "ai": bool(t["ai"] or ai), "commit": t["commit"] or commit or None, "complete": t["complete"], "skipped": t["skipped"],
                "results": len(t["results"]), "found": len(found), "first": not old, "counts": counts}
        if save:
            run = db.ExtRun(project_id=project.id, tool=name, version=view["version"], ai=view["ai"], commit=view["commit"], complete=view["complete"], filename=filename,
                            sha256=sha, skipped=view["skipped"], blind=why, lists=t["lists"], root=root, by=user.username)
            s.add(run)
            s.flush()
            run.home = secrets.token_hex(8) if home is None else home  # 실행 번호를 쓰면 백업을 복원한 뒤 새 실행의 번호와 겹친다
            marks, had_ids = [], set(seen)
            for r in (*t["results"], *t["hidden"]):  # 0.4.0이 지은 이름을 지금의 이름으로 바꾼다
                if r.get("said", r["message"]) != r["message"] and (k := key_of(r)[0]) in rows and (new := key_of({**r, "said": None})[0]) not in rows:
                    rows[new] = f = rows.pop(k)
                    homes[new] = homes.pop(k, [])
                    f.key = new
                    found = {new if x == k else x: v for x, v in found.items()}
                    for o in (*old, run):
                        if k in o.blind:
                            o.blind = {new if x == k else x: v for x, v in o.blind.items()}
            for k, x in found.items():
                f = rows.get(k)
                if not f:
                    f = rows[k] = db.ExtFinding(project_id=project.id, tool=name, key=k, data=x)
                    s.add(f)
                was = {c: getattr(f, c) for c in REVIEWED} | {"count": f.data["count"]}
                apart = f.id in had_ids and (home is None or home not in homes.get(k, ()))
                again = _again(was, x, "앞과 다른 폴더에서 돌린 결과라 같은 문제인지 확실하지 않아" if apart else "제외한 파일을 보고 정한 것이라" if f.id not in had_ids else "")
                marks.append((f, x, was if again else None))
                if again:
                    f.review, f.review_reason, f.review_by, f.review_at = *again, "Prism", svc.now()
                f.data = x
            s.flush()
            s.add_all(db.ExtSighting(finding_id=f.id, run_id=run.id, data=x, was=was) for f, x, was in marks)
            svc.audit(s, project, user, "outside.add", tool=name, file=filename, found=len(found))
        out.append(view | {"rows": [_place(x) for x in list(found.values())[:100]]})
    return {"saved": bool(save), "tools": out}


def _again(was, x, weak=""):
    """사람이 확인한 뒤에 나온 결과 x 때문에 다시 열어야 하면 (새 확인, 까닭). weak: 그때 본 것과 같은 문제인지 확실하지 않은 까닭."""
    if weak and was["review"] in ("dismissed", "resolved"):
        return None, f"{weak} 다시 확인해야 함"
    if was["review"] == "resolved":
        return "confirmed", "고쳤다고 적은 뒤에 넣은 결과에 또 나옴"
    if was["review"] == "dismissed" and x["count"] > was["count"]:  # 줄 번호로는 어느 것이 늘었는지 알 수 없어 다시 보게 한다
        return None, f"문제 아님으로 적은 뒤 같은 것이 {was['count']}곳에서 {x['count']}곳으로 늘어 다시 확인해야 함"
    return None


def withdraw(s, project, user, run_id, reason):
    """잘못 넣은 파일을 비교에서 뺀다. 기록은 지우지 않는다."""
    r = s.get(db.ExtRun, run_id)
    if not r or r.project_id != project.id:
        raise Problem("넣은 결과를 찾을 수 없음")
    if not (reason or "").strip():
        raise Problem("제외 이유를 적어야 합니다")
    if not r.withdrawn_at:
        r.withdrawn_at, r.withdrawn_note = svc.now(), f"{reason.strip()[:500]} ({user.username})"
        s.flush()
        left, later = {}, {}  # 제외하지 않은 파일이 마지막으로 적은 내용, 이 파일보다 뒤에 넣은 것
        for x, gone in s.execute(select(db.ExtSighting, db.ExtRun.withdrawn_at).join(db.ExtRun).where(db.ExtRun.project_id == project.id, db.ExtRun.tool == r.tool).order_by(db.ExtSighting.run_id)):
            if not gone:
                left[x.finding_id] = x.data
            if x.run_id > r.id:
                later.setdefault(x.finding_id, []).append((x, gone))
        for x, f in s.execute(select(db.ExtSighting, db.ExtFinding).join(db.ExtFinding, db.ExtFinding.id == db.ExtSighting.finding_id).where(db.ExtSighting.run_id == r.id)):
            f.data, after = left.get(f.id, f.data), later.get(f.id, [])
            if not x.was or f.review_by != "Prism" or any(y.was for y, _ in after):
                continue  # 그 뒤에 사람이 다시 확인했으면 그대로 둔다
            y = next((y for y, gone in after if not gone and _again(x.was, y.data)), None)
            if y:  # 뒤에 넣은 파일에도 있다. 다시 연 채로 두고, 그 파일도 제외하면 그때 되돌린다
                y.was, (f.review, f.review_reason) = x.was, _again(x.was, y.data)
            else:
                for c in REVIEWED:
                    setattr(f, c, x.was[c])
            x.was = None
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


def proofs(s, project):
    """회귀 시험의 기록을 가리키는 결과의 이름으로 묶은 것. 사람이 제외한 기록은 뺀다."""
    out = {}
    for o, name in s.execute(select(db.Observation, db.Source.name).join(db.Source, db.Source.id == db.Observation.source_id).where(
            db.Observation.project_id == project.id, db.Observation.kind == "regression", ~db.Observation.id.in_(select(db.Withdrawal.observation_id)))):
        out.setdefault(o.body.get("finding"), []).append({**o.body, "at": o.at, "grade": o.grade, "source": name})
    return out


def rows(s, project):
    """가져온 결과마다 앞 결과와의 비교. state_why는 '이번에 확인 못 함'의 까닭, proof는 회귀 시험이 말해 주는 것."""
    runs, seen, tested = live(s, project), sightings(s, project), proofs(s, project)
    for f in s.scalars(select(db.ExtFinding).where(db.ExtFinding.project_id == project.id).order_by(db.ExtFinding.id)):
        if f.id in seen:
            st = state(seen[f.id], runs[f.tool], f.key)
            why = BLIND.get(runs[f.tool][-1].blind.get(f.key), "") if st == "unknown" else ""
            yield {"id": f.id, "key": f.key, "proof": proof.view(tested.get(f.key), runs[f.tool][-1].commit), "tool": f.tool, "ai": runs[f.tool][-1].ai, **_place(f.data), "state": st, "state_label": STATE[st], "state_why": why, "review": f.review, "review_label": REVIEW.get(f.review, "사람의 확인을 기다림"),
                   "review_reason": f.review_reason, "review_by": f.review_by, "review_at": f.review_at}


def related(s, project, page, everything):
    """같은 파일의 가까운 줄을 적은 다른 결과. 합치지 않고 '같은 문제일 수 있음'으로 잇기만 한다."""
    near, files = {}, {x["file"] for x in page}
    for f in s.scalars(select(db.Finding).where(db.Finding.project_id == project.id)):
        if f.data.get("file") and f.data.get("line") and (at := mask_path(f.data["file"])) in files:
            near.setdefault(at, []).append((f.data["line"], 0, f.id, f.tool, f.rule, f.data["line"]))
    for x in everything:
        if x["file"] in files:
            near.setdefault(x["file"], []).extend((n, 1, x["id"], x["tool"], x["rule"], x["lines"][0]) for n in x["lines"])
    for hits in near.values():
        hits.sort()
    for x in page:
        hits, found = near.get(x["file"], []), {}
        for a in x["lines"]:
            for h in hits[bisect_left(hits, (a - NEAR,)):][:200]:  # 한 줄에 수천 건이 몰린 파일에서 멈추지 않게 가까운 것만 본다
                if h[0] > a + NEAR:
                    break
                if h[1:3] != (1, x["id"]):
                    found[h[1:]] = 1
        x["maybe"] = [{"kind": ("prism", "outside")[k], "id": i, "tool": t, "rule": r, "line": n} for k, i, t, r, n in sorted(found)[:5]]
    return page


def confirmed(s, project):
    """사람이 실제 문제라고 확인한 것을 '먼저 할 일'이 읽는 모양으로. 고쳤다고 적었어도 시험이 고친 버전에서 실패하면 아직 할 일이다."""
    return [{"key": f"outside|{x['id']}", "tool": x["tool"], "rule": x["rule"], "area": "outside", "category": "outside", "severity": x["severity"], "title": x["title"],
             "file": x["file"], "line": x["lines"][0] if x["lines"] else None, "status": "open", "broke": x["review"] == "resolved"} for x in rows(s, project) if _left(x)]


def _left(x):
    return x["review"] == "confirmed" or x["review"] == "resolved" and x["proof"]["key"] == "open"


def trust(s, project):
    """Trust Center의 한 줄. 넣은 결과가 없으면 None."""
    xs = list(rows(s, project))
    if not live(s, project):
        return None
    sure, wait, said = sum(x["review"] == "confirmed" for x in xs), sum(x["review"] is None for x in xs), sum(x["review"] == "resolved" and x["state"] != "gone" for x in xs)
    last = {t: rs[-1] for t, rs in live(s, project).items()}
    half = [t for t, r in last.items() if not r.complete]
    hidden, unread = (sum(r.skipped.get(k, 0) for r in last.values()) for k in ("suppressed", "unread"))
    fixed = [x for x in xs if x["review"] == "resolved"]
    broke, tested = sum(x["proof"]["key"] == "open" for x in fixed), sum(x["proof"]["current"] for x in fixed)
    if sure:
        return {"state": "action", "note": f"사람이 실제 문제로 확인한 것 {sure}건. Prism의 점검으로는 확인할 수 없음: 고친 뒤 그 도구의 결과를 넣으세요" + (f", 확인을 기다리는 것 {wait}건" if wait else "")}
    if broke:
        return {"state": "action", "note": f"고쳤다고 적었지만 회귀 시험이 고친 버전에서도 실패한 것 {broke}건"}
    if said:
        return {"state": "progress", "note": f"고쳤다고 적은 것 {said}건: 고친 뒤의 결과를 넣어 없어졌는지 확인하세요" + (f". 확인을 기다리는 것 {wait}건" if wait else "")}
    if wait:
        return {"state": "partial", "note": f"사람의 확인을 기다리는 것 {wait}건. 확인하기 전에는 판정과 할 일에 쓰지 않음"}
    if half:
        return {"state": "partial", "note": f"도구가 끝까지 실행되지 않은 결과가 있음: {', '.join(half)[:200]}. 다시 실행해 넣으세요"}
    if hidden or unread:  # 도구가 못 봤거나 보이지 않은 것이 있으면 '문제 없음'이 아니다
        return {"state": "partial", "note": "사람의 확인을 기다리는 것은 없지만 " + ", ".join(
            ([f"코드의 무시 주석으로 도구가 숨긴 결과 {hidden}건은 보지 못함(무시 주석을 따르지 않게 돌려 넣으면 볼 수 있음)"] if hidden else []) + ([f"도구가 끝까지 읽지 못한 곳 {unread}곳"] if unread else []))}
    if tested < len(fixed):
        return {"state": "partial", "note": f"고쳤다고 적은 것 {len(fixed)}건 가운데 {len(fixed) - tested}건은 마지막 결과의 버전에서 고쳐졌다는 독립된 근거가 없음: 사람의 말과, 도구가 이번에 적지 않았다는 것뿐"}
    return {"state": "ready", "note": ("넣은 결과를 사람이 모두 확인함(그 도구가 본 범위 안에서)" + (f". 고쳤다고 적은 것 {tested}건은 시험으로 확인됨 {tested}건" if tested else "") if xs else
                                       "그 도구가 적은 문제 없음(그 도구가 본 범위 안에서)") + ". 안전하다는 뜻이나 승인이 아님"}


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
    n = min(max(n, 1), max(1, -(-len(xs) // size)))  # 마지막 쪽을 다 확인해 비면 앞 쪽을 보인다
    return {"total": len(xs), "page": n, "rows": related(s, project, xs[(n - 1) * size: n * size], everything)}
