"""판정 엔진: credential-review/2(제품 기본)와 credential-review/1(수업용).

순수 함수다. 파일, 네트워크, 현재 시각을 읽지 않는다. '노출된 인증정보의 조치'만 판정하며 서비스 전체의 안전을 뜻하지 않는다.
입출력 계약의 원본은 tests/fixtures/chain/reference_judge.py이고, 다르게 정한 점은 docs/DECISIONS.md의 D-J1~D-J29이다.

관측 공통: id, at(관측 시각, 시간대 필수), kind, grade(measured 측정 | tool 도구 결과 | statement 진술)
  선택: imported_at(반입 시각), withdrawn_at(사람이 이유를 적어 제외한 시각), project, environment
  source_scan / history_scan  commit, status, secrets[], critical[], coverage
  image_scan                  image, revision, status, secrets[], critical[], coverage, masked[](원문을 모르는 발견의 표시)
  rotation  secret, by       exposure  secrets[], by       dismiss  secret, reason, by
  dismiss_review  dismiss(오탐 처리 ID), by, reason, decision(confirm | reject)
  deploy  instance, image, 선택 container_id, started_at(컨테이너 시작), running(False면 멈춤)
  verify  refs[], status(ok | unmet | timeout | aborted | error)
image는 문자열이거나 {"config"|"manifest"|"index": 값 또는 [값…]}이다.
secrets는 원문이 아니라 프로젝트별 키로 만든 HMAC 태그다.
"""
import json
from datetime import datetime, timezone

RULE, LESSON_RULE = "credential-review/2", "credential-review/1"
CHECKS = ("C1", "C2", "C3", "C4", "C5", "C6")
STATES = ("PASS", "FAIL", "PARTIAL", "NOT_TESTED", "NOT_APPLICABLE")
RUN = {"failed": "실행 실패", "error": "실행 실패", "timeout": "시간 초과", "aborted": "중단", "partial": "일부만 확인"}
META = ("id", "oid", "imported_at", "withdrawn_at", "withdrawn_note")  # 같은 기록인지 볼 때 빼는 필드
LIMITS = "규칙에 없는 형식, 인코딩·암호화된 값, 이진 파일(DB·압축 파일 등) 속의 값, 점검하지 않은 위치의 값은 찾지 못한다"


def _covered(c):
    """점검 범위를 한 줄로. '찾은 것 없음'은 무엇을 보았는지와 함께 읽어야 한다."""
    c = c or {}
    counts = (f"{label} {c[k]}개" for k, label in (("files", "파일"), ("commits", "커밋"), ("layers", "층")) if c.get(k) is not None)
    out = c.get("excluded") or []
    left = f"뺀 폴더 {', '.join(out[:5])}" + (f" 외 {len(out) - 5}개" if len(out) > 5 else "") if out else None
    return ", ".join(filter(None, (c.get("what"), *counts, left))) or "기록 없음"


def when(value):
    """시간대가 있는 ISO 8601만 받아 UTC로 맞춘다. 표기만 다른 같은 시각은 같은 값이 된다."""
    if not isinstance(value, str):
        return None
    try:
        t = datetime.fromisoformat(value)
        return t.astimezone(timezone.utc) if t.tzinfo else None
    except (ValueError, OverflowError):  # 1년이나 9999년은 UTC로 옮기다 범위를 넘을 수 있다
        return None


def _kinds(x):
    if isinstance(x, str):
        return {"id": {x}}  # 종류를 모르는 식별자. 같은 모름끼리만 비교한다
    if not isinstance(x, dict):
        return {}
    return {k: {v} if isinstance(v, str) else set(v) for k, v in x.items() if v}


def image_match(a, b):
    """같은 종류의 다이제스트끼리만 비교한다. True 같음, False 다름, None 대조 불가(공통 종류 없음).
    공통 종류가 여럿이면 가장 구체적인 것으로 정한다. index 하나에 여러 플랫폼의 서로 다른 이미지가 묶일 수 있다."""
    ka, kb = _kinds(a), _kinds(b)
    for k in ("config", "manifest", "index", "id"):
        if k in ka and k in kb:
            return bool(ka[k] & kb[k])
    return None


def _body(o):
    return json.dumps({k: v for k, v in o.items() if k != "id"}, sort_keys=True, ensure_ascii=False, default=str)


def _prepare(scope, observations, as_of):
    """판정 시점에 알 수 있었던 기록만 남긴다. 반환: (기록, 충돌 ID, 무효, 제외, 시점)."""
    now = when(as_of)
    if now is None:
        raise ValueError("판정 시점에 시간대가 없음")
    versions, invalid, excluded = {}, [], []
    for o in observations:
        imported, withdrawn = when(o.get("imported_at")), when(o.get("withdrawn_at"))
        if imported and imported > now:
            continue
        if withdrawn and withdrawn <= now:
            excluded.append({"id": o.get("id"), "reason": f"사람이 제외함: {o.get('withdrawn_note') or '이유 없음'}", "withdrawn": True})
            continue
        if not o.get("id"):
            invalid.append({"id": None, "reason": "기록 ID가 없음"})
            continue
        t = when(o.get("at"))
        if t is None:
            invalid.append({"id": o["id"], "reason": "관측 시각에 시간대가 없거나 형식이 틀림"})
            continue
        if t > now:
            continue
        if scope.get("project") and o.get("project") not in (None, scope["project"]):
            invalid.append({"id": o["id"], "reason": "다른 프로젝트의 근거"})
            continue
        if scope.get("environment") and o.get("environment") not in (None, scope["environment"]):
            excluded.append({"id": o["id"], "reason": "다른 환경의 기록"})
            continue
        row = {k: v for k, v in o.items() if k not in META} | {"id": o["id"], "at": t.isoformat()}
        versions.setdefault(o["id"], {})[_body(row)] = row
    conflicts = {i for i, v in versions.items() if len(v) > 1}
    rows = [next(iter(v.values())) for i, v in versions.items() if i not in conflicts]
    return rows, conflicts, invalid, excluded, now


def _latest(rows):
    """가장 늦은 관측. 같은 시각에 내용이 다르면 고르지 않고 충돌로 돌려준다."""
    if not rows:
        return None, False
    top = max(when(o["at"]) for o in rows)
    last = [o for o in rows if when(o["at"]) == top]
    return last[0], any(_body(o) != _body(last[0]) for o in last)


def _stops(r, o):
    """r이 '배포 o가 멈췄다'는 기록인가. 같은 컨테이너이거나, 같은 이름으로 새로 만든 컨테이너이거나, 어느 것인지 말하지 않은 기록이다."""
    if r.get("running") is not False or when(r["at"]) < when(o["at"]):
        return False
    both = [k for k in ("container_id", "container") if r.get(k) and o.get(k)]
    return not both or any(r[k] == o[k] for k in both)


def _run(o, rows):
    """지금 배포가 이 서버에서 돌기 시작한 때와, 같은 배포를 본 기록들의 ID.
    같은 컨테이너를 다시 inspect한 것은 새 배포가 아니다. 사이에 다른 컨테이너가 보였다면 돌아온 때부터 센다."""
    key = lambda r: (r.get("container_id"), r.get("started_at"), json.dumps(r.get("image"), sort_keys=True))  # noqa: E731
    mine = [r for r in rows if r["id"] == o["id"] or (o.get("container_id") and key(r) == key(o))]
    start = when(o.get("started_at")) or when(o["at"])
    away = [when(r["at"]) for r in rows if r not in mine and start <= when(r["at"]) <= when(o["at"])]
    if away:
        start = min((when(r["at"]) for r in mine if when(r["at"]) >= max(away)), default=when(o["at"]))
    return start, {r["id"] for r in mine}


def _dismissals(rows):
    """오탐 처리를 모두 기록으로 남기고, 반영할 값만 고른다. 중요 인증정보는 다른 사람의 검토가 있어야 반영한다."""
    critical = {s for o in rows if o["kind"].endswith("_scan") for s in o.get("critical") or []}
    items = sorted((o for o in rows if o["kind"] == "dismiss"), key=lambda o: (when(o["at"]), o["id"]))
    reviews, votes = {}, {}  # 처리 기록의 이름 → 그 검토들. 값 → 다른 사람이 한 유효한 검토. 같은 값의 오탐 처리가 여럿이면 가장 늦은 검토가 정한다
    for r in rows:
        if r["kind"] == "dismiss_review":
            reviews.setdefault(r.get("dismiss"), []).append(r)
    for d in items:
        for r in reviews.get(d["id"], []):
            if r.get("by") and r.get("reason") and r["by"] != d.get("by") and when(r["at"]) >= when(d["at"]):
                votes.setdefault(d.get("secret"), []).append(r)
    for secret, cast in votes.items():
        top = max(when(x["at"]) for x in cast)
        votes[secret] = [r for r in cast if when(r["at"]) == top]
    out, effective = [], set()
    for d in items:
        e = {"id": d["id"], "secret": d.get("secret"), "reason": d.get("reason"), "by": d.get("by"), "at": d["at"],
             "critical": d.get("secret") in critical, "effective": False, "note": ""}
        last = votes.get(e["secret"], [])
        if not (d.get("by") and d.get("reason")):
            e["note"] = "이유나 처리자가 없어 반영하지 않음"
        elif not e["critical"]:
            e["effective"] = True
        elif not last:
            same = any(r.get("by") == d["by"] for r in reviews.get(d["id"], []))
            e["note"] = ("같은 사람의 검토는 별도 검토로 보지 않음" if same
                         else "중요 인증정보로 보이는 값: 다른 사람의 별도 검토가 필요함")
        else:
            e["reviewed_by"] = ", ".join(sorted({r["by"] for r in last}))
            e["effective"] = all(r.get("decision") == "confirm" for r in last)  # 같은 시각에 의견이 갈리면 반영하지 않는다
            e["note"] = "별도 검토로 오탐 확인" if e["effective"] else "별도 검토에서 오탐이 아니라고 봄"
        if e["effective"]:
            effective.add(e["secret"])
        out.append(e)
    return out, effective


def dismissals(scope, observations, as_of):
    """오탐 처리 기록과 지금 반영되는지. 발견 목록의 상태도 이 결과를 따라 판정과 어긋나지 않게 한다."""
    return _dismissals(_prepare(scope, observations, as_of)[0])[0]


def _apply_na(scope, out, measured=()):
    """사람이 이유와 작성자를 적은 적용 제외만 NOT_APPLICABLE로 바꾼다. 계산한 상태는 남긴다.
    그 항목이 적용된다는 근거가 이미 있으면(미충족, 일부 충족, 재검토, 측정된 노출) 진술로 덮지 못한다."""
    for c, na in (scope.get("not_applicable") or {}).items():
        if c not in out or not (na.get("reason") and na.get("by")):
            continue
        if out[c]["state"] in ("FAIL", "PARTIAL") or out[c]["stale"] or (c in measured and out[c]["state"] != "PASS"):
            out[c] = {**out[c], "reason": out[c]["reason"] + " · 적용 제외를 받아들이지 않음: 이 항목이 적용된다는 근거가 있음"}
        else:
            out[c] = {**out[c], "computed": out[c]["state"], "state": "NOT_APPLICABLE",
                      "reason": f"적용 제외: {na['reason']} ({na['by']})", "need": ""}


def _summary(rule, scope, now, out, clash, conflicts, invalid, excluded, extra, exposed=None):
    applicable = [c for c in CHECKS if out[c]["state"] != "NOT_APPLICABLE"]
    all_pass = bool(applicable) and all(out[c]["state"] == "PASS" for c in applicable)
    clean = all_pass and not clash and not invalid
    eligible = clean and (exposed is None or exposed > 0)
    outcome = "review_ready" if eligible else "none_found" if clean else "hold"
    return {"rule": rule, "scope": scope.get("rev"), "as_of": now.isoformat(), "checks": {c: out[c] for c in CHECKS},
            "conflict": clash, "conflicts": sorted(conflicts), "invalid": invalid, "excluded": excluded,
            "not_applicable": [c for c in CHECKS if out[c]["state"] == "NOT_APPLICABLE"],
            "eligible": eligible, "outcome": outcome, **extra}


def judge(scope, observations, as_of):
    """credential-review/2. scope: {"rev", "commit", "image", "instances": [...], 선택 "project", "environment", "not_applicable"}."""
    rows, conflicts, invalid, excluded, now = _prepare(scope, observations, as_of)
    known = {o["id"] for o in rows} | conflicts
    dismissals, dismissed = _dismissals(rows)
    # 찾았지만 오탐으로 뺀 값은 '찾은 것 없음'과 다르다. 이유 문장에 건수를 남긴다.
    found = {s for o in rows if o["kind"].endswith("_scan") for s in o.get("secrets") or []}
    minus = lambda values: f"(오탐으로 뺀 값 {len(dismissed & set(values))}건 제외)" if dismissed & set(values) else ""  # noqa: E731
    before = {o["id"]: o.get("secrets") or [] for o in rows}
    rows = [{**o, "secrets": [s for s in o["secrets"] if s not in dismissed]} if "secrets" in o else o for o in rows]
    out, clash = {}, bool(conflicts)

    def pick(kind, grades, match=lambda o: True):
        nonlocal clash
        o, bad = _latest([o for o in rows if o["kind"] == kind and o.get("grade") in grades and match(o)])
        clash |= bad
        return (None, True) if bad else (o, False)

    def put(check, state, reason, need="", evidence=(), stale=False, **extra):
        out[check] = {"state": state, "reason": reason, "need": "" if state == "PASS" else need,
                      "evidence": sorted(set(evidence)), "stale": stale, **extra}

    def scan(check, kind, match, what, unmatched=None):
        """점검 결과를 돌려주거나, 쓸 수 없으면 이유를 적고 None. 실행 실패는 미충족이 아니다."""
        o, bad = pick(kind, {"measured"}, match)
        if bad:
            put(check, "NOT_TESTED", "같은 시각의 점검 결과가 서로 다름", "충돌한 점검 결과 하나를 이유를 적어 제외하거나 다시 점검하세요.")
        elif not o:
            put(check, "NOT_TESTED", unmatched or "Prism이 측정한 결과 없음", f"Prism으로 {what}을 점검하세요.")
        elif o.get("status") != "ok":
            put(check, "NOT_TESTED", f"점검 {RUN.get(o.get('status'), '상태를 알 수 없음')}",
                "점검기 상태를 확인하고 같은 대상을 다시 점검하세요.", [o["id"]])
        else:
            return o
        return None

    # 지금까지 어디서든 측정된 비밀값. 새 값이 노출되면 교체와 검토를 다시 요구한다. 일부만 본 점검에서 찾은 값도 노출이다.
    exposed = {s for o in rows if o["kind"].endswith("_scan") and o.get("grade") == "measured" for s in o.get("secrets") or []}
    # 크기나 이름 때문에 열지 못한 파일은 통과 문장에 건수를 적는다
    gap = lambda o: f". 보지 못한 파일 {n}개" if (n := (o.get("coverage") or {}).get("skipped")) else ""  # noqa: E731

    if o := scan("C1", "source_scan", lambda o: bool(scope.get("commit")) and o.get("commit") == scope["commit"], "목표 커밋의 소스"):
        if o["secrets"]:
            put("C1", "FAIL", f"목표 소스에 비밀값 {len(o['secrets'])}건", "소스에서 값을 지우고 환경 변수 등으로 옮긴 뒤 다시 점검하세요.", [o["id"]])
        else:
            put("C1", "PASS", "목표 소스에서 찾은 노출 없음" + minus(before[o["id"]]) + gap(o), evidence=[o["id"]], coverage=o.get("coverage"), covered=_covered(o.get("coverage")), limits=LIMITS)

    history = scan("C3", "history_scan", lambda o: bool(scope.get("commit")) and o.get("commit") == scope["commit"], "목표 커밋의 Git 이력")
    if history:
        reviews = [o for o in rows if o["kind"] == "exposure" and o.get("by")]
        reviewed = {s for o in reviews for s in o.get("secrets") or []}
        ev = [history["id"], *(o["id"] for o in reviews)]
        if not exposed:
            put("C3", "PASS", "측정한 범위에서 찾은 노출 없음" + minus(found), evidence=ev, basis="none_found", coverage=history.get("coverage"), covered=_covered(history.get("coverage")), limits=LIMITS)
        elif exposed <= reviewed:
            put("C3", "PASS", "이력 측정과 노출 범위 기록이 있음", evidence=ev, basis="reviewed")
        else:
            put("C3", "PARTIAL", f"이력은 측정했으나 노출 범위 기록 {len(exposed & reviewed)}/{len(exposed)}",
                "노출된 값마다 누가 언제부터 볼 수 있었는지 노출 범위를 기록하세요.", ev)

    # 교체 기록은 지금 노출된 값의 것만 쓴다. 관련 없는 교체가 재검증 시각 비교를 흔들지 않게 한다.
    rotations = [o for o in rows if o["kind"] == "rotation" and o.get("by") and o.get("secret") in exposed]
    rotated = {o["secret"] for o in rotations}
    if not history:
        put("C2", "NOT_TESTED", "무엇을 교체해야 하는지 아직 측정하지 않음", "Git 이력을 포함해 점검하세요(git bundle 또는 .git이 있는 폴더).")
    elif not exposed:
        put("C2", "PASS", "찾은 노출 없음: 교체할 값이 측정되지 않음" + minus(found), evidence=[history["id"]], basis="none_found", coverage=history.get("coverage"), covered=_covered(history.get("coverage")), limits=LIMITS)
    elif exposed <= rotated:
        put("C2", "PASS", "노출된 값마다 교체 기록이 있음", evidence=[o["id"] for o in rotations], basis="rotated")
    else:
        put("C2", "PARTIAL" if rotated else "NOT_TESTED", f"교체 기록 {len(rotated)}/{len(exposed)}",
            "노출된 값마다 폐기·교체 기록(처리자, 날짜)을 남기세요.", [o["id"] for o in rotations])

    target = scope.get("image")
    images = [o for o in rows if o["kind"] == "image_scan" and o.get("grade") == "measured"]
    incomparable = any(image_match(o.get("image"), target) is None for o in images)
    scanned = None
    if o := scan("C4", "image_scan", lambda o: image_match(o.get("image"), target) is True, "목표 이미지 파일",
                 "이미지 식별자 종류가 달라 대조 불가" if incomparable else None):
        scanned = o.get("image")
        if o["secrets"]:
            put("C4", "FAIL", f"이미지 층에 비밀값 {len(o['secrets'])}건이 남음", "비밀값이 들어간 층이 없도록 이미지를 다시 만들고 점검하세요.", [o["id"]])
        elif masked := [m for m in o.get("masked") or [] if m not in dismissed]:
            put("C4", "PARTIAL", f"다른 점검기가 이미지에서 비밀값으로 보이는 것 {len(masked)}건을 찾음(원문을 가려서 줌)",
                "발견 목록에서 그 파일을 확인하세요. 비밀값이면 이미지를 다시 만들고, 아니면 이유를 적어 오탐으로 처리하세요.", [o["id"]])
        elif not o.get("revision"):
            put("C4", "PARTIAL", "이미지를 만든 커밋 라벨이 없음", "docker build --label org.opencontainers.image.revision=$(git rev-parse HEAD) . 로 다시 만드세요.", [o["id"]])
        elif o["revision"] != scope.get("commit"):
            put("C4", "PARTIAL", "이미지 라벨의 커밋이 목표 커밋과 다름(라벨은 선언)", "목표 커밋에서 라벨을 붙여 이미지를 다시 만드세요.", [o["id"]])
        else:
            put("C4", "PASS", f"이미지에서 찾은 노출 없음{minus(before[o['id']])}, 목표 커밋 라벨(선언)과 연결됨{gap(o)}", evidence=[o["id"]], coverage=o.get("coverage"), covered=_covered(o.get("coverage")), limits=LIMITS)

    current, wrong, missing, said, blind, bad_any, deploys = {}, [], [], [], [], False, set()
    unscanned, down, begun, same_ids = [], [], {}, {}
    by_server = {}
    for r in rows:
        if r["kind"] == "deploy":
            by_server.setdefault(r.get("instance"), []).append(r)
    for name in scope.get("instances") or []:
        mine = by_server.get(name, [])
        deploys |= {r["id"] for r in mine}
        seen = [r for r in mine if r.get("grade") in ("measured", "tool")]
        o, bad = _latest([r for r in seen if r.get("running") is not False])
        bad_any |= bad
        clash |= bad
        if bad or not o:
            (down if seen and not bad else said if mine else missing).append(name)
            continue
        current[name] = o
        begun[name], same_ids[name] = _run(o, [r for r in seen if r.get("running") is not False])
        if any(_stops(r, o) for r in seen):
            down.append(name)
            continue
        same = image_match(o.get("image"), target)
        if same is False:
            wrong.append(name)
        elif scanned and image_match(o.get("image"), scanned) is False:  # index가 같아도 점검한 것과 다른 플랫폼 이미지일 수 있다
            wrong.append(name)
            unscanned.append(name)
        elif same is None:
            blind.append(name)
    matched = [n for n in current if n not in wrong + blind + down]
    ev = [o["id"] for o in current.values()]
    unseen = missing + said + [f"{n}(컨테이너가 멈춤)" for n in down] + [f"{n}(식별자 종류가 달라 대조 불가)" for n in blind]
    if bad_any:
        put("C5", "NOT_TESTED", "같은 시각의 배포 기록이 서로 다름", "충돌한 배포 기록 하나를 이유를 적어 제외하세요.", ev)
    elif wrong:
        put("C5", "FAIL", " · ".join(f"{t}: {', '.join(v)}" for t, v in (("목표와 다른 이미지", [n for n in wrong if n not in unscanned]),
                                                                        ("점검한 이미지와 다른 이미지", unscanned)) if v), "해당 서버에 목표 이미지를 배포하고 docker inspect 결과를 올리세요.", ev)
    elif not matched:
        why = ("컨테이너가 멈춰 있음: " + ", ".join(down)) if down else ("대조 불가: " + ", ".join(blind)) if blind else "진술만 있음" if said else "배포 기록 없음"
        put("C5", "NOT_TESTED", why, "필수 서버마다 docker inspect 결과(같은 종류의 다이제스트 포함)를 올리세요.", ev)
    elif unseen:
        put("C5", "PARTIAL", "확인할 수 없는 서버: " + ", ".join(unseen), "빠진 서버의 docker inspect 결과를 올리세요.", ev)
    else:
        put("C5", "PASS", "필수 서버가 모두 목표 이미지", evidence=ev)

    # 다른 서버나 다른 환경의 기록을 가리키는 재검증만 다른 대상으로 보고 뺀다.
    # 어느 배포를 확인했는지 말하지 않는 재검증(교체·점검만 참조, 없는 ID)은 다른 대상이라고 말할 수 없으므로 버리지 않고 본다.
    others = {r["id"] for r in rows if r["kind"] == "deploy"} - deploys | {x["id"] for x in excluded if not x.get("withdrawn")}
    related = [o for o in rows if o["kind"] == "verify" and o.get("grade") in ("measured", "tool")
               and (set(o.get("refs") or []) & deploys or not set(o.get("refs") or []) & others)]
    v, bad = _latest(related)
    clash |= bad
    if bad:
        put("C6", "NOT_TESTED", "같은 시각의 재검증 결과가 서로 다름", "충돌한 재검증 결과 하나를 이유를 적어 제외하세요.")
    elif not v:
        put("C6", "NOT_TESTED", "현재 배포를 확인한 재검증 없음", "교체와 배포가 끝난 뒤 현재 배포 기록을 참조하는 재검증 결과를 올리세요.")
    else:
        refs = set(v.get("refs") or [])
        dangling = sorted(refs - known)
        if dangling:
            invalid.append({"id": v["id"], "reason": "존재하지 않거나 이 범위 밖인 근거 참조: " + ", ".join(dangling)})
        late = [t for t in [*begun.values(), *(when(o["at"]) for o in rotations)] if t >= when(v["at"])]
        absent = [n for n in current if not same_ids[n] & refs]
        redo = "현재 배포와 교체가 끝난 뒤 재검증을 다시 하세요."
        status = v.get("status")
        if out["C5"]["state"] != "PASS":
            put("C6", "NOT_TESTED", "배포 일치(C5)가 충족되지 않아 기존 재검증을 인정하지 않음", redo, [v["id"]], stale=True)
        elif absent:
            put("C6", "NOT_TESTED", "재검증이 현재 배포를 참조하지 않음: " + ", ".join(absent), redo, [v["id"]], stale=True)
        elif late:
            put("C6", "NOT_TESTED", "재검증 뒤에 배포나 교체가 바뀜", redo, [v["id"]], stale=True)
        elif dangling:
            put("C6", "NOT_TESTED", "재검증이 존재하지 않는 근거를 참조함", "참조를 바로잡은 재검증 결과를 올리세요.", [v["id"]])
        elif status == "ok":
            put("C6", "PASS", "현재 배포와 교체 이후에 재검증함", evidence=[v["id"], *ev])
        elif status == "unmet":
            put("C6", "FAIL", "재검증에서 요건 미충족을 확인함", "원인을 고치고 다시 배포한 뒤 재검증하세요.", [v["id"]])
        else:
            put("C6", "NOT_TESTED", f"재검증 {RUN.get(status, '상태를 알 수 없음')}", "재검증을 다시 실행하고 결과를 올리세요.", [v["id"]])

    if out["C1"]["state"] == "FAIL":  # 목표 커밋이 다시 노출되면 그 커밋의 이미지와 이를 전제로 한 배포·재검증도 다시 본다
        for c in ("C4", "C5", "C6"):
            if out[c]["state"] == "PASS":
                put(c, "NOT_TESTED", "목표 커밋에 비밀값이 다시 있어(C1 미충족) 재검토가 필요함",
                    "소스를 고친 새 커밋으로 이미지를 다시 만들고 배포·재검증한 뒤 새 범위로 판정하세요.", out[c]["evidence"], stale=True)

    out["C5"]["servers"] = {"match": matched, "other": wrong}  # 그래프가 서버마다 같은 결과를 그리게 한다
    _apply_na(scope, out, ("C2", "C3") if exposed else ())
    return _summary(RULE, scope, now, out, clash, conflicts, invalid, excluded,
                    {"dismissed": len(dismissed), "dismissals": dismissals, "exposed": len(exposed)}, exposed=len(exposed))


def lesson_rows(records):
    """prism.demo/1의 기록(JSON·CSV 공통)을 판정 입력으로 바꾼다. refs는 |로 나눈 ID다."""
    rows = []
    for r in records:
        refs = r.get("refs") or []
        rows.append({**r, "kind": "record", "grade": "statement",
                     "refs": [x for x in refs.split("|") if x] if isinstance(refs, str) else list(refs)})
    return rows


def judge_lesson(scope, records, as_of):
    """credential-review/1: 사람이 적은 진술만으로 판정하는 교육용 규칙. 실제 프로젝트에는 쓰지 않는다.
    scope: {"rev", "commit", "image", "instances"}. 기록: id, at, check, subject, result, version, refs."""
    rows, conflicts, invalid, excluded, now = _prepare(scope, lesson_rows(records), as_of)
    known = {o["id"] for o in rows} | conflicts
    out, clash = {}, bool(conflicts)

    def latest(check, subject=None):
        nonlocal clash
        o, bad = _latest([r for r in rows if r.get("check") == check and (subject is None or r.get("subject") == subject)])
        clash |= bad
        return o, bad

    def put(check, state, reason, need="", evidence=(), stale=False):
        out[check] = {"state": state, "reason": reason, "need": "" if state == "PASS" else need,
                      "evidence": sorted(set(evidence)), "stale": stale}

    def stated(check, o, bad, need, version=None):
        """기록이 말한 결과. 충돌, 없음, 다른 버전, 모르는 결과는 NOT_TESTED."""
        if bad:
            put(check, "NOT_TESTED", "같은 시각의 기록이 서로 다름", "충돌한 기록 하나를 이유를 적어 제외하세요.")
        elif not o:
            put(check, "NOT_TESTED", "기록 없음", need)
        elif version is not None and o.get("version") != version:
            put(check, "NOT_TESTED", f"목표 버전 {version}의 기록이 아님", need, [o["id"]])
        elif o.get("result") == "NOT_APPLICABLE" and not o.get("detail"):
            put(check, "NOT_TESTED", "이유 없는 적용 제외", "적용하지 않는 이유를 detail에 적으세요.", [o["id"]])
        elif o.get("result") not in STATES:
            put(check, "NOT_TESTED", "알 수 없는 결과 값", need, [o["id"]])
        else:
            put(check, o["result"], o.get("detail") or "기록된 결과", need, [o["id"]])
            return True
        return False

    for o in rows:
        dangling = sorted(set(o["refs"]) - known)
        if dangling:
            invalid.append({"id": o["id"], "reason": "존재하지 않는 근거 참조: " + ", ".join(dangling)})

    c1, bad = latest("C1")
    stated("C1", c1, bad, "목표 소스에서 해당 인증정보 참조를 지웠다는 검토 기록을 넣으세요.", scope.get("commit"))
    c2, bad = latest("C2")
    stated("C2", c2, bad, "노출된 기존 인증정보의 폐기·교체 확인 기록을 넣으세요.")
    c3, bad = latest("C3")
    stated("C3", c3, bad, "정해 둔 과거 노출 범위의 검토 기록을 넣으세요.")
    c4, bad = latest("C4")
    if stated("C4", c4, bad, "C1과 연결된 목표 이미지 검토 기록을 넣으세요.", scope.get("image")) and out["C4"]["state"] == "PASS":
        if not (c1 and c1["id"] in c4["refs"]):
            put("C4", "PARTIAL", "현재 C1 기록과 연결되지 않음", "현재 C1 기록을 참조하도록 이미지 검토 기록을 넣으세요.", [c4["id"]])

    current, wrong, missing, loose, bad_any = {}, [], [], [], False
    for name in scope.get("instances") or []:
        o, bad = latest("C5", name)
        bad_any |= bad
        if not o:
            missing.append(name)
            continue
        current[name] = o
        if o.get("version") != scope.get("image") or o.get("result") == "FAIL":
            wrong.append(name)
        elif o.get("result") != "PASS" or not (c4 and c4["id"] in o["refs"]):
            loose.append(name)
    ev = [o["id"] for o in current.values()]
    if bad_any:
        put("C5", "NOT_TESTED", "같은 시각의 배포 기록이 서로 다름", "충돌한 기록 하나를 이유를 적어 제외하세요.", ev)
    elif wrong:
        put("C5", "FAIL", "목표와 다른 버전: " + ", ".join(wrong), "해당 서버에 목표 이미지를 배포한 기록을 넣으세요.", ev)
    elif not current:
        put("C5", "NOT_TESTED", "배포 기록 없음", "필수 서버마다 배포 기록을 넣으세요.")
    elif missing or loose:
        put("C5", "PARTIAL", "확인할 수 없는 서버: " + ", ".join(missing + loose), "빠진 서버의 배포 기록을 C4와 연결해 넣으세요.", ev)
    else:
        put("C5", "PASS", "필수 서버가 모두 목표 이미지", evidence=ev)

    c6, bad = latest("C6")
    needed = [*current.values(), *([c2] if c2 else [])]
    redo = "현재 배포와 교체를 참조하는 재검증 기록을 그 뒤에 넣으세요."
    if bad:
        put("C6", "NOT_TESTED", "같은 시각의 기록이 서로 다름", "충돌한 기록 하나를 이유를 적어 제외하세요.")
    elif not c6:
        put("C6", "NOT_TESTED", "재검증 기록 없음", redo)
    elif (out["C5"]["state"] != "PASS" or not {o["id"] for o in needed} <= set(c6["refs"])
          or any(when(o["at"]) >= when(c6["at"]) for o in needed)):
        put("C6", "NOT_TESTED", "현재 배포를 확인한 재검증이 아님: 기존 검증을 다시 확인해야 함", redo, [c6["id"]], stale=True)
    elif set(c6["refs"]) - known:
        put("C6", "NOT_TESTED", "재검증이 존재하지 않는 근거를 참조함", "참조를 바로잡은 재검증 기록을 넣으세요.", [c6["id"]])
    elif not c2:
        put("C6", "NOT_TESTED", "교체 확인 기록이 없어 재검증을 인정하지 않음", "교체 확인 기록을 넣고 그 뒤의 재검증 기록을 넣으세요.", [c6["id"]])
    else:
        stated("C6", c6, False, redo)

    out["C5"]["servers"] = {"match": [n for n in current if n not in wrong and n not in loose], "other": wrong}
    _apply_na(scope, out)
    return _summary(LESSON_RULE, scope, now, out, clash, conflicts, invalid, excluded,
                    {"unique": len({o["id"] for o in rows} | conflicts)})
