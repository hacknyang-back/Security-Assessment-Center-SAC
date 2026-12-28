"""Trust Center, 기본 관계 그래프, 공유용 보고서. 모두 service.judgment()의 같은 결과에서 만든다.
프로젝트 전체의 합격 표시는 만들지 않는다. 영역마다 따로 상태를 보인다."""
import html

from sqlalchemy import select

from . import cloud, db, deploy, findings as F, judge as J, outside, service as svc
from .mask import mask

TRUST = {"unchecked": "확인 안 함", "partial": "일부 확인", "action": "조치 필요", "progress": "조치 중", "ready": "검토 가능"}
OPEN = ("open", "fp_review", "incomparable")  # 비교할 수 없게 된 발견은 해결된 것이 아니다
MAX_NODES = 300


def latest_run(s, project):
    return s.scalar(select(db.ScanRun).where(db.ScanRun.project_id == project.id, db.ScanRun.status.in_(("ok", "partial")))
                    .order_by(db.ScanRun.id.desc()))


def _findings(s, project):
    return [svc.finding_view(f) for f in s.scalars(select(db.Finding).where(db.Finding.project_id == project.id))]


def _area(report, areas, fs, unchecked_extra=False, note=""):
    sts = [report["areas"][a]["status"] for a in areas if report and a in report["areas"]]
    empty = bool(sts) and all(st == "not_applicable" for st in sts)
    if not report or not empty and not any(st in ("ok", "partial", "stale") for st in sts):
        return {"state": "unchecked", "note": note or "아직 점검하지 않음"}
    open_ = [f for f in fs if f["status"] in OPEN]
    done = [f for f in fs if f["status"] in ("fixed", "verified") and f["status_reason"] != F.NOT_FIXED]
    lost = sum(f["status"] == "incomparable" for f in fs)
    count = f"{len(open_)}건" + (f"(지난 점검에서 나왔고 이번 점검으로는 비교할 수 없는 {lost}건 포함)" if lost else "")
    off = sum(f["status"] == "aside" for f in fs)
    gaps = [F.AREAS.get(a, a) for a in areas if a in report["areas"] and report["areas"][a]["status"] not in ("ok", "not_applicable")]
    if open_ and done:
        return {"state": "progress", "note": f"열림 {count}, 조치·확인 {len(done)}건"}
    if open_:
        return {"state": "action", "note": f"열린 발견 {count}" + (f" · 확인 못 한 곳: {', '.join(gaps)}" if gaps else "")}
    if any(f["status"] == "fixed" for f in fs):
        return {"state": "progress", "note": "조치함으로 표시됨: 재점검으로 확인하세요"}
    if empty:
        return {"state": "unchecked", "note": note if unchecked_extra else "이 저장소에는 점검할 파일이 없음"}
    if gaps or unchecked_extra:
        return {"state": "partial", "note": "발견은 없지만 확인하지 못한 곳이 있음: " + (", ".join(gaps) or note)}
    return {"state": "ready", "note": "열린 발견 없음(점검한 범위 안에서)" + (f". 이 자리에는 해당 없다고 확인한 {off}건은 발견 목록에 따로 있음" if off else "")}


def trust(s, project):
    run = latest_run(s, project)
    rep = run.report if run else None
    j = svc.judgment(s, project)
    fs = _findings(s, project)
    lang = ((rep or {}).get("input") or {}).get("languages", {}).get("files", {})
    areas = {}
    if j.get("undefined"):
        areas["credential"] = {"state": "unchecked", "note": "범위 미정: 범위를 정해야 판정합니다"}
    else:
        st = {c: j["checks"][c]["state"] for c in J.CHECKS}
        if j["outcome"] == "review_ready":
            areas["credential"] = {"state": "ready", "note": "인증정보 조치: 최종 검토 가능(최종 결정은 사람이 함)"}
        elif j["outcome"] == "none_found":
            areas["credential"] = {"state": "ready", "note": "찾은 노출 없음: 점검한 범위와 탐지 한계 안에서. 조치 완료 판정과 다름"}
        elif "FAIL" in st.values():
            areas["credential"] = {"state": "action", "note": "미충족 항목: " + ", ".join(c for c in J.CHECKS if st[c] == "FAIL")}
        elif any(v in ("PASS", "PARTIAL") for v in st.values()):
            areas["credential"] = {"state": "progress", "note": "보류: " + ", ".join(c for c in J.CHECKS if st[c] not in ("PASS", "NOT_APPLICABLE"))}
        else:
            areas["credential"] = {"state": "unchecked", "note": "측정한 근거 없음"}
    areas["code"] = _area(rep, ["code"], [f for f in fs if f["area"] == "code"], bool(lang.get("JavaScript·TypeScript") or lang.get("그 밖의 언어")),
                          "JavaScript·그 밖의 언어 코드는 확인하지 않음")
    blind = ((rep or {}).get("areas") or {}).get("deps", {}).get("gaps") or []
    areas["deps"] = _area(rep, ["deps"], [f for f in fs if f["area"] == "deps"], bool(blind), f"버전을 알 수 없는 의존성 파일 {len(blind)}개")
    areas["container"] = _area(rep, ["image", "image_vuln", "config", "rules"],
                               [f for f in fs if f["area"] == "image_vuln" or (f["area"] == "config" and (f["rule"] or "").startswith("DS"))
                                or (f["rule"] or "").startswith("compose-")])
    real = cloud.trust(s, project)
    areas["cloud"] = _area(rep, ["config", "rules"], [f for f in fs if (f["rule"] or "").startswith(("AWS-", "sg-"))],
                           not real, "" if real else "실제 클라우드 계정은 확인하지 않음(선언만). 배포된 모습은 3티어 비교에서 봅니다")
    if real:  # 선언과 실제는 다른 사실이다. 더 나쁜 쪽의 상태를 쓰고 둘 다 적는다
        worst = min((areas["cloud"], real), key=lambda a: ("action", "progress", "partial", "unchecked", "ready").index(a["state"]))["state"]
        areas["cloud"] = {"state": "partial" if worst == "unchecked" else worst, "note": f"{real['note']}. 선언(Terraform): {areas['cloud']['note']}"}
    for key, c in (("deploy", "C5"), ("recheck", "C6")):
        if j.get("undefined"):
            areas[key] = {"state": "unchecked", "note": "범위 미정"}
            continue
        x = j["checks"][c]
        state = {"PASS": "ready", "FAIL": "action", "PARTIAL": "partial"}.get(x["state"], "unchecked")
        if x["stale"]:
            state = "action"
        areas[key] = {"state": state, "note": ("재검토 필요: " if x["stale"] else "") + x["reason"], "need": x.get("need")}
    if other := outside.trust(s, project):
        areas["outside"] = other
    names = {"outside": "다른 도구의 결과", "credential": "인증정보 조치", "code": "애플리케이션 코드", "deps": "의존성", "container": "컨테이너",
             "cloud": "클라우드 구성", "deploy": "배포 일치", "recheck": "변경 뒤 재검증"}
    return {"areas": [{"key": k, "name": names[k], **v, "label": TRUST[v["state"]],
                       "auto": k in ("credential", "deploy", "recheck")} for k, v in areas.items()],
            "judgment": j, "run": run.uuid if run else None, "notice": svc.review_notice(s, project, j),
            "dismissed": sum(f["status"] == "false_positive" for f in fs),
            "statement": "프로젝트 전체의 합격 표시는 없습니다. 자동 판정은 인증정보 조치와 배포 일치(재검증 포함)뿐입니다. '검토 가능'은 사람이 마지막으로 볼 준비가 됐다는 뜻이며, 안전하다는 뜻이나 승인이 아닙니다."}


def secret_values(s, project):
    """찾은 값마다 어디에 있었고 교체·노출 범위 기록이 있는지. 판정은 하지 않고 기록 유무만 보인다."""
    out = {}
    for f in s.scalars(select(db.Finding).where(db.Finding.project_id == project.id, db.Finding.category == "secret")):
        if (tag := f.data.get("secret")) and svc.finding_view(f)["status"] != "aside":
            v = out.setdefault(tag, {"tag": tag[:8], "rules": set(), "where": set(), "status": svc.finding_view(f)["status_label"]})
            v["rules"].add(f.rule)
            v["where"].add(F.AREAS.get(f.area, f.area))
    obs = [o for o in svc.judge_input(s, project) if not o["withdrawn_at"]]
    rotated = {o.get("secret") for o in obs if o["kind"] == "rotation"}
    reviewed = {t for o in obs if o["kind"] == "exposure" for t in o.get("secrets") or []}
    return [{**v, "rules": sorted(v["rules"]), "where": sorted(v["where"]), "rotated": t in rotated, "reviewed": t in reviewed} for t, v in out.items()]


# ---------------- 그래프
ACTIONS = ("rotation", "exposure", "dismiss")
STAGES = ["소스 커밋", "이미지", "서버", "판정", "근거", "조치", "발견"]


def _short(v):
    if isinstance(v, dict):
        k = next(iter(v))
        x = v[k][0] if isinstance(v[k], list) else v[k]
        return f"{k}:{str(x).split(':')[-1][:10]}"
    return str(v)[:24]


def _known(s, project, as_of):
    """그 시점까지 들어와 있고 제외되지 않은 기록."""
    now = J.when(as_of)
    return [o for o in svc.judge_input(s, project, as_of) if max(J.when(o["imported_at"]), J.when(o["at"])) <= now
            and not (o["withdrawn_at"] and J.when(o["withdrawn_at"]) <= now)]


def _differences(sc, obs, name):
    """선언·진술과 운영 관측이 다르면 한쪽으로 덮지 않고 둘 다 적는다(A26)."""
    seen, said = {}, None
    for o in sorted((o for o in obs if o["kind"] == "deploy"), key=lambda o: J.when(o["at"])):
        if o["grade"] != "statement":
            seen[o.get("instance")] = o
        elif o.get("instance") == name:
            said = o
    mine, out = seen.get(name), []
    if not mine:
        return out
    ref, rev = mine.get("image_ref"), mine.get("revision")
    alike = [n for n, o in seen.items() if n != name and ref and o.get("image_ref") == ref and J.image_match(o.get("image"), mine.get("image")) is False]
    if alike and J.image_match(mine.get("image"), sc.image) is False:
        out.append(f"이름(선언)은 {ref}로 {', '.join(alike)}와 같지만 실제로 도는 이미지(운영)는 다릅니다: {_short(mine['image'])}")
    if said and J.image_match(said.get("image"), mine.get("image")) is False:
        out.append(f"사람이 적은 기록(진술)은 {_short(said['image'])}, docker inspect(운영)는 {_short(mine['image'])}입니다")
    if rev and sc.commit and rev != sc.commit:
        out.append(f"이미지 라벨의 커밋(선언)은 {rev[:10]}, 목표 커밋은 {sc.commit[:10]}입니다")
    return out


def graph(s, project, as_of=None):
    """원본 자료에서 다시 계산하는 그래프. 정해진 단계 배치이며, 확인하지 않은 대상과 연결은 점선이다."""
    j = svc.judgment(s, project, as_of=as_of)
    nodes, edges = {}, []
    obs = _known(s, project, j["as_of"])
    byid = {o["id"]: o for o in obs}

    def node(nid, label, stage, kind, dashed=False, **detail):
        nodes.setdefault(nid, {"id": nid, "label": label, "stage": stage, "kind": kind, "dashed": dashed, "detail": detail})
        return nid

    def edge(a, b, label="", dashed=False):
        if a in nodes and b in nodes:
            edges.append({"id": f"{a}->{b}", "source": a, "target": b, "label": label, "dashed": dashed})

    if j.get("undefined"):
        return {"nodes": [], "edges": [], "judgment": j, "grouped": 0, "table": []}
    sc = svc.latest_scope(s, project, as_of)
    commit = node(f"commit:{sc.commit}", f"커밋 {str(sc.commit)[:10]}", 0, "commit", dashed=not any(
        o.get("commit") == sc.commit for o in obs), target="산출물")
    image = node(f"image:{_short(sc.image)}", f"이미지 {sc.image_label or _short(sc.image)}", 1, "image", dashed=not any(
        o["kind"] == "image_scan" for o in obs) and project.kind != "lesson", target="산출물")
    edge(commit, image, "라벨(선언)" if project.kind != "lesson" else "목표", dashed=True)
    checks = j["checks"]
    ran = checks["C5"].get("servers", {})
    for name in sc.instances:
        state = "PASS" if name in ran.get("match", ()) else "FAIL" if name in ran.get("other", ()) else "NOT_TESTED"
        nid = node(f"server:{name}", name + (" 다른 이미지" if state == "FAIL" else ""), 2, "server", dashed=state == "NOT_TESTED", target="운영", state=state)
        if state != "FAIL":
            edge(image, nid, "실행" if state == "PASS" else "확인 안 함", dashed=state != "PASS" or project.kind == "lesson")
    for c in J.CHECKS:
        x = checks[c]
        node(f"check:{c}", f"{c} {F.CHECK_STATE[x['state']]}" + (" · 재검토" if x["stale"] else ""), 3, "check", state=x["state"], stale=x["stale"], reason=x["reason"], need=x.get("need"))
    for c in J.CHECKS:
        for e in checks[c]["evidence"]:
            o = byid.get(e)
            if not o or o["kind"] in ACTIONS:  # 교체·노출 범위·오탐은 아래에서 '조치'로 그린다
                continue
            name = f"{e} {o.get('check')}" if o["kind"] == "record" else " ".join(filter(None, [F.KIND.get(o["kind"], o["kind"]), o.get("instance")]))
            nid = node(f"obs:{e}", name, 4, "evidence", dashed=o["grade"] == "statement",
                       grade=F.GRADE.get(o["grade"]), kind_=o["kind"], at=o["at"])
            edge(f"check:{c}", nid, "근거")
            inst = o.get("instance") or (o.get("subject") if o.get("check") == "C5" else None)
            if inst:
                edge(nid, f"server:{inst}", "배포", dashed=o["grade"] == "statement")
            if o["kind"] in ("source_scan", "history_scan") or o.get("check") in ("C1", "C3"):
                edge(nid, commit, "점검")
            if o["kind"] == "image_scan" or o.get("check") == "C4":
                edge(nid, image, "점검")
            for r in o.get("refs") or []:
                if f"obs:{r}" in nodes:
                    edge(nid, f"obs:{r}", "참조")
    for o in obs:
        if o["kind"] in ACTIONS:
            label = F.KIND[o["kind"]]
            nid = node(f"act:{o['id']}", f"{label} {(o.get('secret') or '')[:6] or o.get('by', '')}", 5, "action", dashed=True, by=o.get("by"), at=o["at"])
            edge(nid, "check:C2" if o["kind"] == "rotation" else "check:C3", label)
    groups = {}
    for f in s.scalars(select(db.Finding).where(db.Finding.project_id == project.id, db.Finding.status.in_(OPEN))):
        groups.setdefault(f.area, []).append(f)
    for area, fs in groups.items():
        nid = node(f"find:{area}", f"{F.AREAS.get(area, area)} {len(fs)}건", 6, "finding", count=len(fs))
        edge(nid, image if area in ("image", "image_vuln") else commit, "발견")
    order = sorted(nodes.values(), key=lambda n: (n["stage"], n["id"]))
    grouped = 0
    if len(order) > MAX_NODES:  # 이만큼만 그리고 나머지는 단계별로 묶는다
        # 판정과 문제가 있는 대상은 묶음 속에 숨기지 않는다
        first = sorted(order, key=lambda n: (n["kind"] not in ("commit", "image", "check"),
                                             {"FAIL": 0, "NOT_TESTED": 1}.get(n["detail"].get("state"), 2), n["stage"], n["id"]))
        top = {n["id"] for n in first[: MAX_NODES - len(STAGES)]}
        keep, rest = [n for n in order if n["id"] in top], [n for n in order if n["id"] not in top]
        grouped = len(rest)
        kept = {n["id"] for n in keep}
        for st in sorted({n["stage"] for n in rest}):
            n = sum(x["stage"] == st for x in rest)
            keep.append({"id": f"more:{st}", "label": f"{STAGES[st]} 외 {n}개", "stage": st, "kind": "group", "dashed": False, "detail": {}})
            kept.add(f"more:{st}")
        order = keep
        edges = [e for e in edges if e["source"] in kept and e["target"] in kept]
    table = [{"from": nodes.get(e["source"], {}).get("label", e["source"]), "relation": e["label"],
              "to": nodes.get(e["target"], {}).get("label", e["target"]), "confirmed": not e["dashed"]} for e in edges]
    return {"nodes": order, "edges": edges, "judgment": j, "grouped": grouped, "table": table, "stages": STAGES}


def node_detail(s, project, node_id, as_of=None):
    """그래프에서 고른 대상의 현재 판정, 이전 판정, 근거 원문 위치, 부족한 자료."""
    j = svc.judgment(s, project, as_of=as_of)
    if j.get("undefined"):
        return {"message": j["message"]}
    snaps = [x for x in s.scalars(select(db.Judgment).where(db.Judgment.project_id == project.id).order_by(db.Judgment.id.desc()))
             if J.when(x.as_of) <= J.when(j["as_of"])]
    kind, _, key = node_id.partition(":")
    checks = list(J.CHECKS) if kind in ("commit", "image") else ["C5", "C6"] if kind == "server" else [key] if kind == "check" else []
    if kind == "commit":
        checks = ["C1", "C2", "C3"]
    elif kind == "image":
        checks = ["C4"]
    out = {"node": node_id, "checks": [], "differences":
           _differences(svc.latest_scope(s, project, as_of), _known(s, project, j["as_of"]), key) if kind == "server" else []}
    for c in checks:
        cur = j["checks"][c]
        prev = next((x for x in snaps if x.result["checks"][c]["state"] != cur["state"] or x.result["checks"][c]["stale"] != cur["stale"]), None)
        out["checks"].append({"check": c, "state": cur["state"], "stale": cur["stale"], "reason": cur["reason"], "need": cur.get("need"), "covered": cur.get("covered"), "limits": cur.get("limits"),
                              "evidence": cur["evidence"],
                              "previous": {"state": prev.result["checks"][c]["state"], "as_of": prev.as_of, "trigger": prev.trigger} if prev else None})
    ids = {e for c in out["checks"] for e in c["evidence"]} | ({key} if kind in ("obs", "act") else set())
    # 서버를 골랐으면 다른 서버의 배포 기록은 빼고 보여 준다
    other = lambda o: kind == "server" and key != (o.get("instance") or o.get("subject") or key) and (o["kind"] == "deploy" or o.get("check") == "C5")  # noqa: E731
    oids = {o["oid"]: o["id"] for o in svc.judge_input(s, project, j["as_of"]) if o["id"] in ids and not other(o)}
    names = {x.id: x.name for x in s.scalars(select(db.Source).where(db.Source.project_id == project.id))}
    out["evidence"] = [{"id": oids[o.id], "kind": o.kind, "source": names.get(o.source_id), "grade": F.GRADE.get(o.grade), "target": F.TARGET.get(o.target),
                        "at": o.at, "imported_at": o.imported_at, "author": o.author, "detail": mask(str(o.body.get("detail") or "")),
                        "where": [p.location for p in s.scalars(select(db.Provenance).where(db.Provenance.observation_id == o.id))]}
                       for o in s.scalars(select(db.Observation).where(db.Observation.id.in_(oids)).order_by(db.Observation.at))] if oids else []
    if kind == "find":
        out["findings"] = [{k: f.get(k) for k in ("rule", "title", "file", "line", "status_label")} for f in _findings(s, project)
                           if f["area"] == key and f["status"] in OPEN][:20]
    return out


# ---------------- 보고서
ITEM = {"problem": "문제", "unknown": "확인 못 함", "ok": "확인", "info": "사실"}
def _bounds(check, e):
    return f"<br><small>점검 범위: {e(check.get('covered'))}<br>탐지 한계: {e(check['limits'])}</small>" if check.get("limits") else f"<br><small>{e(F.STATED[check['basis']])}</small>" if check.get("basis") in F.STATED else ""


def _tier_rows(s, project, e):
    """배포된 3티어 비교. 보지 않은 칸도 '확인 안 함'으로 적어 빠진 것이 문제없음으로 읽히지 않게 한다."""
    t, out = deploy.tiers(s, project), []
    for x in t["tiers"]:
        cells = "".join(f"<td><b>{e(c['label'])}</b>" + (f" <small>{e(c['at'][:16].replace('T', ' '))} UTC</small>" if c["at"] else "")
                        + "".join(f"<br>{e(ITEM[i['state']])}: {e(i['text'])}" for i in c["items"]) + (f"<br><small>{e(c['note'])}</small>" if c["note"] else "") + "</td>"
                        for c in x["columns"].values())
        diff = "".join(f"<li>{e(d['text'])}</li>" for d in x["differences"])
        out.append(f"<tr><td>{x['key']}<br><small>{e(x['question'])}</small></td>{cells}</tr>" + (f"<tr><td>서로 다른 점</td><td colspan=3><ul>{diff}</ul></td></tr>" if diff else ""))
    return ("<h2>배포된 3티어 비교</h2><p class=muted>세 칸은 서로 다른 사실입니다. 외부에서 연결되지 않은 것은 그 시각, 그 위치에서 본 결과입니다."
            + (" 이 결과는 내부망에서 본 것이며 인터넷에서 보이는 모습과 다를 수 있습니다." if t["private"] else "")
            + f"</p><table><tr><th>계층</th><th>선언</th><th>외부에서 본 것</th><th>서버에서 본 것</th></tr>{''.join(out)}</table>")


def report_html(s, project):
    e = lambda v: html.escape(mask(str(v if v is not None else "")))  # noqa: E731
    t, run = trust(s, project), latest_run(s, project)
    j, rep = t["judgment"], run.report if run else {}
    fs = sorted(_findings(s, project), key=lambda f: (f["status"] == "aside", f["class"], f["status"] != "open", F.rank(f)))
    sc = svc.latest_scope(s, project)
    rows = []
    rows.append(f"<h1>{e(project.name)} 점검 보고서</h1><p class=muted>HackNyang SAC Prism · 작성 {e(svc.now()[:16].replace("T", " "))} UTC · "
                f"{'수업용 예제(합성 자료)' if project.kind == 'lesson' else '실제 프로젝트'}</p>")
    rows.append("<p class=warn>이 보고서는 '전체 시스템 안전'이나 '인증 완료'를 뜻하지 않습니다. 본 것과 보지 못한 것을 함께 적습니다. "
                "비밀값과 내부 경로는 가렸고, 값의 지문(HMAC)도 넣지 않았습니다.</p>")
    if r := project.restored:
        rows.append(f"<p class=warn>백업에서 복원한 프로젝트입니다(원래 이름 {e(r.get('name'))}, 백업한 시각 {e(r.get('made_at'))}). 백업 파일이 원본 그대로인지는 Prism이 확인할 수 없습니다.</p>")
    rows.append("<h2>범위</h2>" + (f"<p>S{sc.rev} · 환경 {e(sc.environment)} · 목표 커밋 {e(str(sc.commit)[:12])} · 목표 이미지 "
                                 f"{e(sc.image_label or _short(sc.image))} · 필수 서버 {e(', '.join(sc.instances) or '없음')}</p>" if sc else "<p>범위 미정</p>"))
    tl = "".join(f"<tr><td>{e(a['name'])}</td><td>{e(a['label'])}</td><td>{e(a['note'])}</td></tr>" for a in t["areas"])
    rows.append(f"<h2>영역별 상태</h2><table><tr><th>영역</th><th>상태</th><th>설명</th></tr>{tl}</table><p class=muted>{e(t['statement'])}</p>")
    if not j.get("undefined"):
        cl = "".join(f"<tr><td>{c} {e(F.CHECK[c])}</td><td>{e(F.CHECK_STATE[j['checks'][c]['state']])}{' · 재검토' if j['checks'][c]['stale'] else ''}</td>"
                     f"<td>{e(j['checks'][c]['reason'])}{_bounds(j['checks'][c], e)}</td><td>{e(j['checks'][c].get('need'))}</td></tr>" for c in J.CHECKS)
        rows.append(f"<h2>인증정보 조치 판정 ({e(j['rule'])}, {e(j['as_of'])})</h2><table><tr><th>항목</th><th>상태</th><th>이유</th>"
                    f"<th>풀리려면</th></tr>{cl}</table><p>오탐으로 뺀 값 {j.get('dismissed', 0)}건</p>")
        gone = [x for x in j["excluded"] if x.get("withdrawn")]
        if gone:
            rows.append(f"<p>사람이 판정에서 제외한 기록 {len(gone)}건</p><ul>" + "".join(f"<li>{e(x['id'])}: {e(x['reason'])}</li>" for x in gone) + "</ul>")
    if project.kind == "real":
        rows.append(_tier_rows(s, project, e))
    for a in cloud.accounts(s, project, True):
        cl = "".join(f"<tr><td>{e(x['severity'])}</td><td>{e(x['title'])}</td><td>{e(x['resource'])}</td><td>{e(x['detail'])}</td><td>{e({'new': '처음 나옴', 'remains': '남아 있음', 'unseen': '앞 자료에서 확인 못 함'}.get(x['state'], '비교할 앞 자료 없음'))}</td></tr>" for x in a["problems"])
        dl = "".join(f"<li>{e(d['declared'] or '선언 없음')} / {e(d['real'] or '이름 모름')}: {e(d['text'])}</li>" for d in a["drift"] or [] if d["level"] != "same")
        lost = [f"{k}: {v}" for k, v in a["not_collected"].items()] + [f"{x['title']} ({x['resource']}): {x['detail'] or '값을 읽지 못함'}" for x in a["unknown"]] + [f"{k}: 다 보지 못함" for k in a["cut"]] + [f"{k}: 자료에 없음" for k in a["unread"] if not a["not_collected"]]
        rows.append(f"<h2>실제 클라우드: {e(a['provider_label'])} {e(a['name'])}</h2><p>{e(a['place'])} · 소유자가 모은 시각 {e(a['at'])} · 문제 {len(a['problems'])}건, 앞 자료 뒤로 고쳐진 것을 확인함 {sum(not x['gone'] for x in a['fixed'])}건, 자원이 없어짐 {sum(x['gone'] for x in a['fixed'])}건</p>{''.join(f'<p>{e(n)}</p>' for n in a['notes'])}"
                    f"<table><tr><th>심각도</th><th>문제</th><th>자원</th><th>본 것</th><th>앞 자료와 비교</th></tr>{cl}</table>"
                    + (f"<h3>선언과 다른 곳</h3><ul>{dl}</ul>" if dl else "") + (f"<h3>확인하지 못한 것</h3><ul>{''.join(f'<li>{e(x)}</li>' for x in lost)}</ul>" if lost else "") + f"<p class=muted>{e(a['unseen'])}</p>")
    tools_ = "".join(f"<li>{e(a)}: {e(v.get('tool'))} {e(v.get('version'))}" + (f" · DB {e((v.get('db') or {}).get('updated_at', '')[:10])}" if v.get("db") else "")
                     + "</li>" for a, v in (rep.get("areas") or {}).items() if v.get("tool"))
    rows.append(f"<h2>점검기 버전</h2><ul>{tools_ or '<li>점검 기록 없음</li>'}</ul>")
    fl = "".join(f"<tr><td>{e(f['class_label'])}</td><td>{e(f['area_label'])}</td><td>{e(f['tool'])} {e(f['rule'])}</td>"
                 f"<td>{e(f.get('file'))}{':' + e(f['line']) if f.get('line') else ''}</td><td>{e(f['severity_raw'] or f['severity'])}</td>"
                 f"<td>{e(f['status_label'])}"
                 f"{' · ' + e(f['status_reason']) if f.get('status_reason') else ''}</td></tr>" for f in fs)
    rows.append(f"<h2>발견과 조치</h2><table><tr><th>순서</th><th>영역</th><th>규칙</th><th>위치</th><th>심각도(원문)</th><th>상태</th></tr>{fl}</table>")
    if xs := sorted(outside.rows(s, project), key=lambda x: (x["review"] != "confirmed", x["id"])):
        ol = "".join(f"<tr><td>{e(x['tool'])}{' (AI가 만든 결과)' if x['ai'] else ''}</td><td>{e(x['rule'])}</td><td>{e(x['where'])}</td><td>{e(x['state_label'])}</td>"
                     f"<td>{e(x['review_label'])}{' · ' + e(x['review_reason']) if x['review_reason'] else ''}</td>"
                     f"<td>{e(x['proof']['label'])}{': ' + e(x['proof']['why']) + ' · ' + e(x['proof']['test']) + ' · ' + e(x['proof']['before'][:12]) + ' → ' + e(x['proof']['after'][:12]) if x['proof']['why'] else ''}</td></tr>" for x in xs[:500])
        rows.append(f"<h2>다른 도구의 결과</h2><p class=muted>그 도구가 적은 내용이며 Prism이 측정한 것이 아닙니다. 판정에 쓰지 않습니다. 사람의 확인, 도구가 다시 적지 않음, 시험의 통과, 운영 반영은 서로 다른 사실입니다. 시험의 결과는 넣은 파일이 말하는 것이며 Prism이 돌리지 않았습니다. 모두 {len(xs)}건"
                    f"{', 500건까지 적음' if len(xs) > 500 else ''}</p><table><tr><th>도구</th><th>규칙</th><th>위치</th><th>앞 결과와 비교</th><th>사람의 확인</th><th>수정 근거(회귀 시험)</th></tr>{ol}</table>")
    risky = [f for f in fs if f["status"] in (*OPEN, "accepted")]
    rows.append(f"<h2>남은 위험</h2><p>열림 {sum(f['status'] in OPEN for f in risky)}건, 위험 수용 {sum(f['status'] == 'accepted' for f in risky)}건"
                f"(만료일이 지나면 다시 열림)</p>")
    un = "".join(f"<li>{e(u['area'])}: {e(u['status'])} — {e(u['reason'])}</li>" for u in (F.unchecked({**rep, "findings": []}) if rep else []))
    rows.append(f"<h2>확인하지 못한 것</h2><ul>{un or '<li>점검 기록 없음</li>'}</ul>")
    css = ("body{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;color:#14213d;line-height:1.5}"
           "table{border-collapse:collapse;width:100%;font-size:.9rem}td,th{border:1px solid #c9d1e0;padding:.3rem .5rem;text-align:left;vertical-align:top}"
           ".muted{color:#5a6478}.warn{background:#fff7e0;border-left:4px solid #b7791f;padding:.5rem .8rem}h2{color:#0f766e;margin-top:2rem}")
    return ("<!doctype html><html lang=ko><head><meta charset=utf-8><meta name=viewport content='width=device-width'>"
            "<meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<title>{e(project.name)} 보고서</title><style>{css}</style></head><body>{''.join(rows)}</body></html>")
