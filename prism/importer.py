"""자료 반입: 미리보기 → 행별 오류·중복·충돌 표시 → 확인 또는 취소 → 한 트랜잭션으로 반영.
지원 형식: prism.demo/1(수업용 JSON·CSV), prism.evidence/1(근거 JSON·CSV), docker inspect 결과(JSON).
입력 파일은 신뢰하지 않는다. 값은 평문으로만 다루고, CSV 수식은 해석하지 않는다."""
import csv
import hashlib
import io
import itertools
import json
import re
import secrets
import shutil
import uuid as uuidlib

from sqlalchemy import select

from . import config, db, judge as J, outside, proof, service as svc

LESSON_COLS = ["id", "at", "check", "subject", "result", "version", "refs", "detail"]
EVIDENCE_COLS = ["id", "at", "kind", "instance", "image", "refs", "status", "secret", "secrets", "by", "detail"]
# 저장하는 칸. 그 밖의 칸은 비밀값 원문일 수 있어 저장하지 않고 오류로 알린다
ROW_COLS = {"id", "at", "kind", "grade", "project", "environment"}
FIELDS = (ROW_COLS | set(EVIDENCE_COLS) | {"container", "container_id", "image_ref", "revision", "started_at", "running", "reason", "version"}) - {"secret", "secrets"}
TOP = {"schema", "project", "environment", "source", "records"}
VALUE = {"rotation": {"secret"}, "exposure": {"secrets"}}
MAX_ROWS, NONAME = 20_000, "제목 없는 칸"
REVISION = "org.opencontainers.image.revision"  # 저장하는 유일한 라벨 값


def _text(raw):
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        raise svc.Problem("UTF-8 파일만 받습니다") from e


def _split(v):
    return [x for x in re.split(r"[|,]", v) if x] if isinstance(v, str) else v


def _image(v):
    """이미지 식별자: JSON 객체 문자열, 'config:sha256:…' 같은 종류 표기, 또는 종류를 모르는 값. 형식은 저장 전에 확인한다."""
    if not isinstance(v, str):
        return v or None
    v = v.strip()
    if v.startswith("{"):
        try:
            return json.loads(v)
        except (ValueError, RecursionError):
            return v
    m = re.fullmatch(r"(config|manifest|index):(.+)", v)
    return {m.group(1): m.group(2)} if m else v


def _once(pairs):
    """같은 이름의 칸이 두 번 있으면 앞의 값이 검사 없이 원본에 남는다."""
    if len({k for k, _ in pairs}) != len(pairs):
        raise svc.Problem("같은 이름의 칸이 두 번 있는 JSON은 받지 않습니다")
    return dict(pairs)


def _row(project, meta, r, lesson):
    """행 하나를 판정 입력으로. 반환: (기록, 보관본에서 가릴 칸)."""
    test = not lesson and r.get("kind") == "regression"
    known = {*ROW_COLS, *LESSON_COLS} if lesson else ROW_COLS | proof.FIELDS if test else FIELDS | VALUE.get(r.get("kind") if isinstance(r.get("kind"), str) else "", set())
    odd = {k for k, v in r.items() if k not in known and v not in (None, "", [])}
    rec = {k: v for k, v in r.items() if k in known}
    env, name = rec.pop("environment", None), rec.pop("project", None)
    if odd:
        rec["_error"] = f"이 종류에 쓰지 않는 칸: {', '.join(sorted(map(str, odd)))[:120]}. 비밀값 원문일 수 있어 저장하지 않습니다"
    elif env not in (None, "", meta["environment"]):
        rec["_error"] = f"행의 환경({str(env)[:60]})이 이 반입의 환경({meta['environment']})과 다름"
    elif name not in (None, "", project.name, project.uuid):
        rec["_error"] = f"행의 프로젝트({str(name)[:60]})가 이 프로젝트와 다름"
    if test and (rec.get("_error") or (err := proof.tidy(rec))):  # 틀린 기록의 실패 글은 가리지 않은 채이므로 하나도 남기지 않는다
        odd |= {"before", "after", "test"}
        rec = {k: v for k, v in rec.items() if k not in odd} | {"_error": rec.get("_error") or err}
    if "refs" in rec:
        rec["refs"] = _split(rec["refs"])
    if "secrets" in rec:
        rec["secrets"] = _split(rec["secrets"])
    if "image" in rec:
        rec["image"] = _image(rec["image"])
    return ({**rec, "kind": "record"} if lesson else rec), odd


def _hide(fmt, raw, hide):
    """보관할 원본에서 저장하지 않기로 한 칸을 지운다. 글자 바꾸기는 이스케이프된 값을 놓치므로 풀어서 다시 쓴다."""
    if not any(hide.values()):
        return raw
    if fmt.endswith("CSV"):
        table = [r for r in csv.reader(io.StringIO(_text(raw))) if r]
        names = [c or NONAME for c in table[0]]
        for n, cols in hide.items():
            row = table[n + 1]
            table[n + 1] = ["***" if i >= len(names) or names[i] in cols else v for i, v in enumerate(row)]
        out = io.StringIO()
        csv.writer(out).writerows(table)
        return out.getvalue().encode()
    doc = json.loads(_text(raw))
    doc |= dict.fromkeys(hide.pop("top", ()), "***")
    for n, cols in hide.items():
        r = doc["records"][n]
        doc["records"][n] = {k: "***" if k in cols else v for k, v in r.items()} if isinstance(r, dict) else "***"
    return json.dumps(doc, ensure_ascii=False, indent=1).encode()


def _docker(doc, instance, container, observed_at):
    """docker inspect 결과에서 배포 기록만 뽑는다. 환경 변수 값 등은 저장하지 않는다.
    반환: (행, 가린 원본, 안내). 결과에는 실행한 시각이 없으므로 따로 받는다. 컨테이너가 시작한 시각을 관측 시각으로 쓰면
    전부터 돌던 이전 이미지로 되돌린 것을 놓친다."""
    if not instance:
        raise svc.Problem("docker inspect 결과는 어느 서버의 것인지(서버 이름)를 함께 골라야 합니다")
    seen_at = J.when(observed_at)
    if not seen_at:
        raise svc.Problem("docker inspect를 실행한 시각을 시간대와 함께 적어야 합니다. 결과에는 그 시각이 들어 있지 않습니다")
    if not doc or not all(isinstance(c, dict) and isinstance(c.get("Id"), str) and isinstance(c.get("Image"), str)
                          and isinstance(c.get("State"), dict) for c in doc):
        raise svc.Problem("docker inspect <컨테이너> 결과가 아님")
    label = lambda c: str(c.get("Name") or c["Id"][:12]).lstrip("/")[:120]  # noqa: E731
    live = [c for c in doc if c["State"].get("Running") is True]
    if container:
        doc = [c for c in doc if label(c) == container]
        if not doc:
            raise svc.Problem(f"이름이 {container}인 컨테이너가 결과에 없습니다")
    elif len(live) > 1:
        raise svc.Problem(f"실행 중인 컨테이너가 {len(live)}개입니다: {', '.join(label(c) for c in live)}. 점검한 이미지를 쓰는 컨테이너 이름 하나를 고르세요")
    others = [c for c in live if c not in doc]
    note = "환경 변수와 라벨의 값을 지워 보관합니다." + (f" 고르지 않은 실행 중 컨테이너: {', '.join(label(c) for c in others)}. "
                                    "예전 이미지가 아직 돌고 있지 않은지 확인하세요." if others else "")
    rows, clean = [], []
    for n, c in enumerate(doc):
        cfg = c.get("Config") if isinstance(c.get("Config"), dict) else {}
        labels = cfg.get("Labels") if isinstance(cfg.get("Labels"), dict) else {}
        desc = c.get("ImageManifestDescriptor") if isinstance(c.get("ImageManifestDescriptor"), dict) else {}
        # containerd 저장소(Docker 29 새 설치)는 Image가 index 다이제스트, 예전 저장소는 config 다이제스트다
        image = {"index": c["Image"], "manifest": desc["digest"]} if desc.get("digest") else {"config": c["Image"]}
        started = re.sub(r"(\.\d{6})\d+", r"\1", str(c["State"].get("StartedAt") or ""))
        at = seen_at.isoformat(timespec="seconds" if not seen_at.microsecond else "microseconds")
        rec = {"id": f"docker:{instance}:{c['Id'][:12]}:{at}", "at": at, "kind": "deploy", "instance": instance, "image": image,
               "container": label(c), "container_id": c["Id"], "started_at": started, "running": c["State"].get("Running") is True,
               "image_ref": str(cfg.get("Image"))[:200], "revision": labels.get(REVISION)}
        rows.append((rec, f"[{n}] {label(c)}"))
        clean.append({"Id": c["Id"], "Name": c.get("Name"), "Image": c["Image"], "ImageManifestDescriptor": desc or None,
                      "State": {k: c["State"].get(k) for k in ("StartedAt", "Running", "Status")},
                      "Config": {"Image": cfg.get("Image"), "Labels": {k: v if k == REVISION else "***" for k, v in labels.items()},
                                 "Env": [str(e).split("=", 1)[0] + "=***" for e in (cfg.get("Env") if isinstance(cfg.get("Env"), list) else [])]}})
    return rows, json.dumps(clean, ensure_ascii=False, indent=1).encode(), note


def parse(project, raw, filename, form):
    """반환: (형식, [(기록, 위치)], 파일 정보, 보관할 원본, {행: 가릴 칸}). 파일 전체가 틀리면 Problem."""
    lesson = project.kind == "lesson"
    meta = {"environment": form.get("environment") or project.environment, "source": form.get("source") or "upload"}
    if filename.lower().endswith(".csv"):
        text = _text(raw)
        reader = csv.DictReader(io.StringIO(text))
        try:
            cols, table = reader.fieldnames or [], list(itertools.islice(reader, MAX_ROWS + 1))
        except csv.Error as e:
            raise svc.Problem("CSV를 읽지 못함: 한 칸이 너무 길거나 따옴표의 짝이 맞지 않음") from e
        if len(set(cols)) != len(cols):
            raise svc.Problem("CSV에 같은 이름의 열이 두 번 있음")
        want = LESSON_COLS if lesson else EVIDENCE_COLS
        if cols[: len(want)] != want and not (not lesson and set(cols) >= {"id", "at", "kind"}):
            raise svc.Problem(f"CSV 열이 맞지 않음. 필요한 열: {', '.join(want)}")
        if not form.get("source"):
            raise svc.Problem("CSV는 출처를 골라야 합니다")
        if len(table) > MAX_ROWS:
            raise svc.Problem(f"행이 {MAX_ROWS}개를 넘음")
        rows, hide = [], {}
        for n, r in enumerate(table):
            r = {k or NONAME: v for k, v in r.items() if v}
            rec, hide[n] = _row(project, meta, {**dict.fromkeys(LESSON_COLS, ""), **r} if lesson else r, lesson)
            rows.append((rec, f"{filename} {n + 2}행"))
        return ("prism.demo/1 CSV" if lesson else "prism.evidence/1 CSV"), rows, meta, raw, hide
    try:
        doc = json.loads(_text(raw), object_pairs_hook=_once)
    except (ValueError, RecursionError) as e:
        raise svc.Problem("JSON 형식이 아님") from e
    if isinstance(doc, list):
        if lesson:
            raise svc.Problem("수업용 프로젝트에는 docker inspect 결과를 넣지 않습니다")
        rows, clean, note = _docker(doc, form.get("instance"), form.get("container"), form.get("observed_at"))
        return "docker inspect", rows, meta | {"source": form.get("source") or "docker-inspect", "note": note}, clean, {}
    schema = doc.get("schema") if isinstance(doc, dict) else None
    if schema == "prism.demo/1":
        if not lesson or doc.get("synthetic") is not True:
            raise svc.Problem("수업용 예제 자료(prism.demo/1)는 수업용 프로젝트에만 넣습니다")
    elif schema == "prism.evidence/1":
        if lesson:
            raise svc.Problem("수업용 프로젝트에는 실제 근거 자료를 넣지 않습니다")
    else:
        raise svc.Problem("모르는 형식. prism.demo/1, prism.evidence/1, docker inspect 결과만 받습니다")
    if doc.get("project") not in (project.name, project.uuid):
        raise svc.Problem(f"파일의 프로젝트({str(doc.get('project'))[:60]})가 이 프로젝트({project.name})와 다릅니다. 넣지 않았습니다")
    meta = {"environment": doc.get("environment") or meta["environment"], "source": doc.get("source") or meta["source"]}
    if schema == "prism.demo/1":
        meta["scope_hint"] = {"commit": doc.get("expected_commit"), "image": doc.get("expected_image"),
                              "instances": doc.get("required_instances"), "revision": doc.get("scope_revision")}
    if not isinstance(doc.get("records"), list) or not all(isinstance(meta[k], str) and len(meta[k]) <= 80 for k in ("environment", "source")):
        raise svc.Problem("records는 목록, environment와 source는 80자 이내 글자여야 합니다")
    rows, hide, tidied = [], {"top": set() if lesson else set(doc) - TOP}, False
    for n, r in enumerate(doc["records"]):
        rec, hide[n] = _row(project, meta, r, lesson) if isinstance(r, dict) else ({"_error": "행의 형식이 객체가 아님"}, {"행"})
        rows.append((rec, f"{filename} records[{n}]"))
        if rec.get("kind") == "regression" and "_error" not in rec:  # 보관하는 원본에도 가린 글만 남긴다
            doc["records"][n], tidied = r | {k: rec[k] for k in ("before", "after", "test")}, True
    raw = json.dumps(doc, ensure_ascii=False, indent=1).encode() if tidied else raw
    if len(rows) > MAX_ROWS:
        raise svc.Problem(f"기록이 {MAX_ROWS}개를 넘음")
    return schema, rows, meta, raw, hide


def _check(rec, lesson):
    if rec.get("kind") in ("source_scan", "history_scan", "image_scan", "dismiss", "dismiss_review"):
        return "점검 결과와 오탐 처리는 반입으로 넣을 수 없음(Prism이 직접 만든다)"
    if rec.get("_error"):
        return rec["_error"]
    if not lesson and not isinstance(rec.get("kind"), str):
        return "종류(kind)가 없거나 글자가 아님"
    if lesson:
        if rec.get("check") not in ("C1", "C2", "C3", "C4", "C5", "C6"):
            return "check는 C1~C6"
        if rec.get("result") not in ("PASS", "FAIL", "PARTIAL", "NOT_TESTED", "NOT_APPLICABLE"):
            return "result는 PASS·FAIL·PARTIAL·NOT_TESTED·NOT_APPLICABLE"
    elif rec.get("kind") == "deploy" and not (rec.get("instance") and rec.get("image")):
        return "배포 기록은 instance와 image가 필요"
    elif rec.get("kind") == "verify" and not (rec.get("refs") and rec.get("status")):
        return "재검증 기록은 refs와 status가 필요"
    elif rec.get("kind") in ("rotation", "exposure") and not rec.get("by"):
        return "교체·노출 범위 기록은 작성자(by)가 필요"
    return None


def _match_values(s, project, rows, hide):
    """교체·노출 범위 기록의 값은 화면에 보이는 지문이어야 한다. 맞지 않는 값은 원문일 수 있어 저장본에서도 지운다."""
    for n, (rec, _) in enumerate(rows):
        if rec.get("kind") not in tuple(VALUE):
            continue
        given = rec.get("secrets") if rec["kind"] == "exposure" else [rec.get("secret")]
        given = given if isinstance(given, list) else [given]
        tags = [svc.expand_tag(s, project, x) if isinstance(x, str) else None for x in given]
        if given and all(tags):
            rec |= {"secrets": tags} if rec["kind"] == "exposure" else {"secret": tags[0]}
            continue
        rec["_error"] = rec.get("_error") or "값은 발견 목록에 보이는 지문(8자)으로 적으세요. 비밀값 원문은 넣지 마세요"
        rec.pop("secret", None), rec.pop("secrets", None)
        hide[n] = hide[n] | VALUE[rec["kind"]]


def _match_findings(s, project, rows):
    """회귀 시험 기록이 가리키는 '다른 도구의 결과' 하나를 찾는다. 없거나 여럿이면 짐작하지 않는다."""
    if not any(r.get("kind") == "regression" for r, _ in rows):
        return
    known = list(outside.rows(s, project))
    for rec, _ in rows:
        if rec.get("kind") != "regression" or rec.get("_error"):
            continue
        hit = [x for x in known if (x["tool"], x["rule"]) == (rec["tool"], rec["rule"]) and rec.get("file") in (None, "", x["file"]) and x["key"].startswith(rec.get("finding") or "")]
        if len(hit) == 1:
            rec["finding"] = hit[0]["key"]
        else:
            rec["_error"] = f"같은 도구와 규칙의 결과가 {len(hit)}건: file이나 finding(문제 번호 {', '.join(x['key'][:12] for x in hit[:5])})으로 하나를 고르세요" if hit else "이 도구, 규칙, 파일의 결과가 '다른 도구의 결과'에 없음"


def preview(s, project, user, raw, filename, form):
    """DB를 바꾸지 않고 결과를 보여 준다. 확인할 때 쓸 토큰을 돌려준다."""
    fmt, rows, meta, keep, hide = parse(project, raw, filename, {**form, "environment": form.get("environment") or svc.current_env(s, project)})
    _match_values(s, project, rows, hide)
    _match_findings(s, project, rows)
    keep = _hide(fmt, keep, hide)
    lesson = project.kind == "lesson"
    grade = "statement" if lesson or form.get("grade") == "statement" else "tool"
    src = s.scalar(select(db.Source).where(db.Source.project_id == project.id, db.Source.name == meta["source"]))
    seen, out = {}, []
    for n, (rec, where) in enumerate(rows):
        row = {"n": n, "location": where} | {k: str(rec[k])[:160] if rec.get(k) is not None else None for k in ("id", "kind", "at")}
        try:
            if err := _check(rec, lesson):
                raise svc.Problem(err)
            rid, kind, g, at, body = svc.normalize(rec, grade)
            h = svc._canon(kind, g, at, body)
            if rid in seen:
                row["status"] = "dup_in_file" if seen[rid] == h else "conflict"
            else:
                seen[rid] = h
                old = s.scalars(select(db.Observation.content_hash).where(
                    db.Observation.project_id == project.id, db.Observation.environment == meta["environment"],
                    db.Observation.source_id == src.id, db.Observation.record_id == rid)).all() if src else []
                row["status"] = "dup" if h in old else "conflict" if old else "new"
            row["summary"] = " · ".join(str(rec.get(k)) for k in ("check", "subject", "result", "version", "instance", "status", "rule", "test") if rec.get(k))[:160]
            if rec.get("running") is False:
                row["summary"] += " · 컨테이너가 멈춰 있음(배포된 이미지로 세지 않음)"
        except (svc.Problem, ValueError) as e:
            row["status"], row["message"] = "error", str(e)
        out.append(row)
    counts = {k: sum(r["status"] == k for r in out) for k in ("new", "dup", "dup_in_file", "conflict", "error")}
    token = secrets.token_urlsafe(16)
    pend = config.path("pending")
    pend.mkdir(parents=True, exist_ok=True, mode=0o700)
    (pend / f"{token}.raw").write_bytes(keep)
    (pend / f"{token}.json").write_text(json.dumps({"project": project.uuid, "user": user.id, "format": fmt, "filename": filename,
                                                    "meta": meta, "grade": grade, "rows": [r for r, _ in rows], "where": [w for _, w in rows],
                                                    "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}, ensure_ascii=False))
    return {"token": token, "format": fmt, "environment": meta["environment"], "source": meta["source"], "grade": grade,
            "rows": out, "counts": counts, "scope_hint": meta.get("scope_hint"),
            "note": meta.get("note")}


def _pending(token):
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", token or ""):
        raise svc.Problem("미리보기를 찾을 수 없음")
    p = config.path("pending", f"{token}.json")
    if not p.exists():
        raise svc.Problem("미리보기가 없거나 이미 끝났습니다. 파일을 다시 올리세요")
    return p


def cancel(project, user, token):
    p, _ = _owned(project, user, token)
    p.unlink(missing_ok=True)
    p.with_suffix(".raw").unlink(missing_ok=True)


def _owned(project, user, token):
    p = _pending(token)
    pend = json.loads(p.read_text())
    if pend["project"] != project.uuid or pend["user"] != user.id:
        raise svc.Problem("다른 프로젝트나 사용자의 미리보기입니다")
    return p, pend


def commit(s, project, user, token):
    """미리보기를 한 트랜잭션으로 반영한다. 오류가 있는 행은 넣지 않는다. 실패하면 아무것도 남기지 않는다."""
    p, pend = _owned(project, user, token)
    imp_uuid = str(uuidlib.uuid4())
    dest = config.path("imports", f"{imp_uuid}.raw")
    dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    shutil.copyfile(p.with_suffix(".raw"), dest)
    dest.chmod(0o600)
    try:
        src = svc.source_id(s, project, pend["meta"]["source"])
        imp = db.Import(uuid=imp_uuid, project_id=project.id, source_id=src, filename=pend["filename"][:255], sha256=pend["sha256"],
                        size=pend["size"], format=pend["format"], by=user.id, raw_path=dest.name)
        s.add(imp)
        s.flush()
        counts = {"new": 0, "dup": 0, "conflict": 0, "error": 0}
        lesson = project.kind == "lesson"
        for rec, where in zip(pend["rows"], pend["where"]):
            try:
                if err := _check(rec, lesson):
                    raise svc.Problem(err)
                state, _ = svc.add_observation(s, project, src, {**rec, "grade": pend["grade"]}, user, where, import_id=imp.id,
                                               environment=pend["meta"]["environment"])
                counts[state] += 1
            except (svc.Problem, ValueError):
                counts["error"] += 1
        imp.counts = counts
        svc.audit(s, project, user, "import.commit", file=pend["filename"], **counts)
        svc.snapshot(s, project, f"반입 {pend['filename'][:60]}")
        s.commit()
    except BaseException:
        s.rollback()
        dest.unlink(missing_ok=True)
        raise
    cancel(project, user, token)
    return {"import": imp_uuid, "counts": counts, "unique": svc.unique_count(s, project)}
