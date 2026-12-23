"""credential-review/2 참고 구현. 순수 함수이며 파일, 네트워크, 현재 시각을 읽지 않는다.
이 규칙은 '노출된 인증정보의 조치'만 판정한다. 서비스 전체의 안전을 뜻하지 않는다.

scope: {"rev", "commit", "image", "instances": [...]}
관측: {"id","at","kind","grade", ...}   grade = measured(측정) | tool(도구 결과) | statement(진술)
  source_scan  commit, status, secrets[]            현재 소스 점검
  history_scan commit, status, secrets[]            Git 이력 점검
  image_scan   image, revision, status, secrets[]   이미지 점검(모든 층)
  rotation     secret, by                           기존 값 폐기·교체
  exposure     secrets[], by                        노출 범위 검토
  dismiss      secret, reason, by                   오탐으로 판단함(이유가 없으면 무시)
  deploy       instance, image                      서버의 실제 이미지
  verify       refs[], status                       배포 뒤 재검증
secrets는 원문이 아니라 프로젝트별 키로 만든 HMAC이다. at은 시간대가 있는 ISO 8601이다.
"""
from datetime import datetime

CHECKS = ("C1", "C2", "C3", "C4", "C5", "C6")


def _t(o):
    t = datetime.fromisoformat(o["at"])
    if t.tzinfo is None:
        raise ValueError(f"시간대 없음: {o['id']}")
    return t


def _latest(rows):
    """가장 늦은 관측. 같은 시각에 내용이 다르면 고르지 않고 충돌로 돌려준다."""
    if not rows:
        return None, False
    top = max(map(_t, rows))
    last = [o for o in rows if _t(o) == top]
    body = [{k: v for k, v in o.items() if k != "id"} for o in last]
    return last[0], any(b != body[0] for b in body)


def judge(scope, observations, as_of):
    by_id, conflicts = {}, set()
    for o in observations:
        if o["id"] in by_id and by_id[o["id"]] != o:
            conflicts.add(o["id"])
        by_id.setdefault(o["id"], o)
    now = datetime.fromisoformat(as_of)
    rows = [o for o in by_id.values() if _t(o) <= now and o["id"] not in conflicts]
    # 사람이 이유를 적어 오탐으로 본 값만 뺀다. 화면과 보고서에는 몇 건을 뺐는지 늘 표시한다.
    dismissed = {o["secret"] for o in rows if o["kind"] == "dismiss" and o.get("by") and o.get("reason")}
    rows = [{**o, "secrets": [s for s in o["secrets"] if s not in dismissed]} if "secrets" in o else o for o in rows]
    out, clash = {}, bool(conflicts)

    def pick(kind, grades, **match):
        nonlocal clash
        o, bad = _latest([o for o in rows if o["kind"] == kind and o["grade"] in grades
                          and all(o.get(k) == v for k, v in match.items())])
        clash |= bad
        return (None, True) if bad else (o, False)

    def put(check, state, reason, stale=False):
        out[check] = {"state": state, "reason": reason, "stale": stale}

    def scan(check, kind, **match):
        """점검 결과를 (관측, 판정이 끝났는가)로 돌려준다. 실행 실패는 미충족이 아니다."""
        o, bad = pick(kind, {"measured"}, **match)
        if bad:
            put(check, "NOT_TESTED", "같은 시각의 점검 결과가 서로 다름")
        elif not o:
            put(check, "NOT_TESTED", "Prism이 측정한 결과 없음")
        elif o["status"] != "ok":
            put(check, "NOT_TESTED", "점검 실행 실패")
        else:
            return o
        return None

    # 지금까지 어디서든 측정된 비밀값. 새 값이 노출되면 교체와 검토를 다시 요구한다.
    exposed = {s for o in rows if o["kind"].endswith("_scan") and o["grade"] == "measured"
               and o["status"] == "ok" for s in o["secrets"]}

    if o := scan("C1", "source_scan", commit=scope["commit"]):
        put("C1", *(("FAIL", "목표 소스에 비밀값이 있음") if o["secrets"] else ("PASS", "목표 소스에서 0건")))

    history = scan("C3", "history_scan", commit=scope["commit"])
    if history:
        reviewed = {s for o in rows if o["kind"] == "exposure" and o.get("by") for s in o["secrets"]}
        put("C3", *(("PASS", "이력 측정과 노출 범위 기록이 있음") if exposed <= reviewed
                    else ("PARTIAL", "이력은 측정했으나 노출 범위 기록이 부족함")))

    rotations = [o for o in rows if o["kind"] == "rotation" and o.get("by")]
    rotated = {o["secret"] for o in rotations} & exposed
    if not history:
        put("C2", "NOT_TESTED", "무엇을 교체해야 하는지 아직 측정하지 않음")
    elif exposed <= rotated:
        put("C2", "PASS", "노출된 값마다 교체 기록이 있음" if exposed else "노출된 값이 측정되지 않음")
    else:
        put("C2", "PARTIAL" if rotated else "NOT_TESTED", f"교체 기록 {len(rotated)}/{len(exposed)}")

    if o := scan("C4", "image_scan", image=scope["image"]):
        if o["secrets"]:
            put("C4", "FAIL", "이미지 층에 비밀값이 남음")
        elif o.get("revision") != scope["commit"]:
            put("C4", "PARTIAL", "이 이미지를 만든 커밋을 확인할 수 없음")
        else:
            put("C4", "PASS", "이미지 0건, 목표 커밋과 연결됨")

    current, wrong, missing, said, bad_any = {}, [], [], [], False
    for name in scope["instances"]:
        o, bad = pick("deploy", {"measured", "tool"}, instance=name)
        bad_any |= bad
        if not o:
            stated = any(r["kind"] == "deploy" and r["instance"] == name for r in rows)
            (said if stated else missing).append(name)
        else:
            current[name] = o
            if o["image"] != scope["image"]:
                wrong.append(name)
    if bad_any:
        put("C5", "NOT_TESTED", "같은 시각의 배포 기록이 서로 다름")
    elif wrong:
        put("C5", "FAIL", "목표와 다른 이미지: " + ", ".join(wrong))
    elif not current:
        put("C5", "NOT_TESTED", "진술만 있음" if said else "배포 기록 없음")
    elif missing or said:
        put("C5", "PARTIAL", "확인할 수 없는 서버: " + ", ".join(missing + said))
    else:
        put("C5", "PASS", "필수 서버가 모두 목표 이미지")

    seen = [o for o in rows if o["kind"] == "verify" and o["grade"] != "statement"]
    v, bad = pick("verify", {"measured", "tool"})
    fresh = (v and out["C5"]["state"] == "PASS"
             and {o["id"] for o in current.values()} <= set(v["refs"])
             and all(_t(o) < _t(v) for o in [*current.values(), *rotations]))
    if bad:
        put("C6", "NOT_TESTED", "같은 시각의 재검증 결과가 서로 다름")
    elif fresh:
        put("C6", *(("PASS", "현재 배포와 교체 이후에 재검증함") if v["status"] == "ok"
                    else ("FAIL", "재검증이 실패함")))
    else:
        put("C6", "NOT_TESTED", "현재 배포를 확인한 재검증 없음", stale=bool(seen))

    return {"checks": {c: out[c] for c in CHECKS}, "conflict": clash, "dismissed": len(dismissed),
            "eligible": not clash and all(out[c]["state"] == "PASS" for c in CHECKS)}
