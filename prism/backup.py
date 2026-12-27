"""프로젝트 하나의 백업과 복원. 백업은 형식 버전과 파일마다의 해시 목록이 있는 zip이고, 복원은 언제나 새 프로젝트를 만든다.
계정, 로그인, 비밀값 지문의 키, AI 연결, 사이트 소유 확인 값은 넣지 않는다. 백업 파일은 신뢰하지 않는다: 칸마다 형식을 보고, 복원한 뒤 화면이 쓰는 계산을 모두 돌려 본다.
복원은 메모리 안의 빈 DB에 먼저 해 본다. 검사하는 동안 다른 사람의 저장을 막지 않고, 미리보기는 실제 DB에 아무것도 쓰지 않는다.
해 보는 일은 서버 밖의 프로세스에서 한다. 작은 파일도 계산을 아주 오래 시킬 수 있어 시간과 메모리에 한도를 둔다.
해시는 손상을 찾을 뿐이다. 누가 고쳐서 다시 만든 백업인지는 알 수 없으므로 복원한 프로젝트에 그 표시를 남긴다."""
import hashlib
import json
import os
import re
import resource
import secrets
import subprocess
import sys
import threading
import uuid as uuidlib
import zipfile
import zlib
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

from sqlalchemy import JSON, Boolean, Integer, create_engine, event, func, select
from sqlalchemy.orm import Session

from . import __version__, ai, cloud, config, db, deploy, findings as F, judge as J, outside, scan, service as svc, site, views

FORMAT = "prism.backup/1"
MAX_DATA, MAX_TOTAL, MAX_FILES = 32 << 20, 200 << 20, 2000
MAX_NODES, MAX_ROWS = 2_000_000, 100_000  # 압축하면 아주 작은 파일도 펼치면 값이 수백만 개일 수 있다. 값 하나가 메모리를 100바이트쯤 쓴다
SECONDS, MEMORY = 60, 3 << 30  # 해 보는 데 쓸 수 있는 시간과 메모리
ONE = threading.Lock()  # 한 번에 하나만 복원한다
# 부모가 먼저 온다. 두 번째 값은 프로젝트 번호가 없는 표가 기대는 표
TABLES = ((db.Scope, None), (db.Asset, None), (db.ScanRun, None), (db.Finding, None), (db.Sighting, db.Finding), (db.Source, None), (db.Import, None), (db.Observation, None),
          (db.Provenance, db.Observation), (db.Withdrawal, db.Observation), (db.Judgment, None), (db.Decision, None), (db.SiteApproval, None), (db.SiteRun, None), (db.HostReport, None),
          (db.CloudReport, None), (db.TierMap, None), (db.ExtRun, None), (db.ExtFinding, None), (db.ExtSighting, db.ExtFinding), (db.AiOpinion, None), (db.GraphLayout, None), (db.Audit, None))
NAMES = {m.__tablename__: m for m, _ in TABLES}
PROJECT = ("name", "kind", "rule", "environment")
KEPT = {db.SiteApproval: "token", db.Import: "raw_path"}  # 백업에 넣지 않고, 백업에 적혀 있어도 받지 않는 칸. 서버가 새로 정한다
SHAPE = {"instances": list, "image": (dict, str)}  # JSON 칸의 모양. 적지 않은 것은 dict
S, N = (None, str), (None, int)
CHECKED = {"state": tuple(F.CHECK_STATE), "reason": str, "stale": bool, "need": S, "evidence": [str], "covered": S, "limits": S}
AREA = {"status": str, "tool": S, "version": S, "reason": S, "gaps": (None, [{"file": str, "why": str, "names": (None, [str])}]), "read": (None, [{"file": S, "packages": int, "dev": int, "names": S}])}
# 화면과 계산이 쓰는 칸의 형식(like). 적지 않은 칸은 보지 않는다. 복원한 뒤 한 화면이 계속 열리지 않는 일을 막는다
INSIDE = {
    "findings.data": {**dict.fromkeys(("severity", "severity_raw", "file", "commit", "step", "package", "installed", "fixed", "title", "resource", "identity", "target", "grade", "message", "secret", "confidence", "aside", "at"), S),
                      **dict.fromkeys(("tool", "rule", "category", "key"), str), "detail": S, "block": S, "area": tuple(F.AREAS), "line": N, "layer": N, "twins": N, **dict.fromkeys(("critical", "test", "dev"), (None, bool))},
    "judgments.result": {"eligible": bool, "conflict": bool, "scope": S, "scope_label": S, "as_of": str, "outcome": S, "rule": S, "checks": {c: CHECKED for c in J.CHECKS}, "conflicts": (None, [str]),
                         "invalid": (None, [{"id": S, "reason": str}]), "excluded": (None, [{"id": S, "reason": S}]), "dismissed": N,
                         "dismissals": (None, [{"id": str, "secret": S, "reason": S, "by": S, "at": str, "critical": bool, "effective": bool, "note": S, "reviewed_by": S}])},
    "scan_runs.request": {"source": S, "name": S, "image": S}, "scan_runs.progress": {...: str},
    "scan_runs.report": {"areas": {...: AREA}, "secrets": (None, {...: [str]}), "input": {"commit": S, "vague": S, "kept": S, "skills": (None, [{"path": str, "kind": str, "digest": str, "files": S, "unread": S, "many": int, "unclear": int}]), "source": (None, {"kind": S, "name": S, "root": S, "sketch": (None, {"paths": str, "same": str})}), "blind": (None, {...: {"paths": S, "names": S, "more": (None, bool)}}), "languages": (None, {"files": (None, {...: int})}), "image": (None, {"name": S, "ids": (None, {...: (str, [str])})})},
                         "review": [{"text": str, "where": S, "route": S}]},
    "scopes.image": (str, {...: (str, [str])}), "scopes.not_applicable": {...: {"reason": str, "by": S}}, "imports.counts": {...: int}, "ext_runs.skipped": {...: int}, "ext_runs.blind": {...: str},
    "site_approvals.data": {**dict.fromkeys(("url", "owner", "approved_by", "contact", "valid_from", "valid_until", "provider", "provider_service", "provider_record", "proof", "private_ip"), S), "checks": [str], "max_requests": N},
    "site_runs.report": {"url": S, "ip": S, "network": S, "limit": N, "requests": N, "gates": (None, {g: {"state": str, "detail": str} for g in site.GATES}),
                         "results": (None, [{"check": str, "state": str, "text": str, "detail": S, "tier": S}])},
}
CHECK = {"instances": lambda v: all(isinstance(x, str) and len(x) <= 120 for x in v), "not_applicable": lambda v: all(isinstance(x, dict) and isinstance(x.get("reason"), str) for x in v.values()),
         "positions": lambda v: all(isinstance(xy, list) and len(xy) == 2 and all(type(n) in (int, float) and abs(n) <= 100_000 for n in xy) for xy in v.values())}
Problem = svc.Problem


def _target(col):
    """이 칸이 가리키는 표의 이름."""
    return next((f.column.table.name for f in col.foreign_keys), None)


def _raw(name):
    """원본 사본의 위치. 서버가 지은 이름만 받는다. 다른 이름이면 imports 폴더 밖의 파일일 수 있다."""
    return p if re.fullmatch(r"[0-9a-f-]{36}\.raw", name or "") and (p := config.path("imports", name)).is_file() and not p.is_symlink() else None


def _states(s, project, at):
    j = svc.judgment(s, project, as_of=at)
    return None if j.get("undefined") else {c: j["checks"][c]["state"] for c in J.CHECKS} | {"eligible": j["eligible"]}


def export(s, project, user, dest):
    """쓰기를 잠근 채 한 시점의 자료를 읽는다. 읽는 동안 들어온 기록이 표마다 다르게 섞이지 않는다."""
    db.lock(s)
    made, names = svc.now(), dict(s.execute(select(db.User.id, db.User.username)).all())
    data, raws, big = {}, {}, Problem("프로젝트가 너무 커서 한 파일로 백업하지 못합니다. 서버의 데이터 폴더를 통째로 백업하세요(README의 백업)")
    kept = [p for i in s.scalars(select(db.Import.raw_path).where(db.Import.project_id == project.id)) if (p := _raw(i))]
    if sum(p.stat().st_size for p in kept) > MAX_TOTAL:
        raise big
    for model, parent in TABLES:
        q = select(model).where(model.project_id == project.id) if not parent else select(model).join(parent).where(parent.project_id == project.id)
        rows = []
        for row in s.scalars(q.order_by(*model.__table__.primary_key)):
            out = {c.name: getattr(row, c.name) for c in model.__table__.columns if _target(c) != "projects"}
            for c in model.__table__.columns:
                if _target(c) == "users":
                    out[c.name] = names.get(out[c.name])
            own = out.pop(KEPT[model]) if model in KEPT else None
            if model is db.Import and (p := _raw(own)):
                raws[f"imports/{row.id}.raw"] = p.read_bytes()
            rows.append(out)
        data[model.__tablename__] = rows
    body = json.dumps({"project": {k: getattr(project, k) for k in PROJECT}, "tables": data}, ensure_ascii=False).encode()
    files = {"data.json": body, **raws}
    if len(body) > MAX_DATA or _heavy(body) or sum(map(len, data.values())) > MAX_ROWS or sum(map(len, files.values())) > MAX_TOTAL or len(files) > MAX_FILES:
        raise big
    head = {"format": FORMAT, "app": __version__, "made_at": made, "made_by": user.username, "project": {"name": project.name, "id": project.uuid}, "judgment": _states(s, project, made),
            "counts": {k: len(v) for k, v in data.items()}, "files": {n: {"sha256": hashlib.sha256(b).hexdigest(), "size": len(b)} for n, b in files.items()}}
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps(head, ensure_ascii=False, indent=1))
        for n, b in files.items():
            z.writestr(n, b)
    svc.audit(s, project, user, "backup.export", made_at=made)
    s.commit()
    return head


def _heavy(raw):
    return sum(raw.count(c) for c in (b",", b"[", b"{")) > MAX_NODES


def like(v, spec):
    """값이 이 형식인가. 형식: 자료형, 정해진 글자, [목록], {칸: 형식}(...는 모든 칸), (여럿 가운데 하나). 모르는 칸은 괜찮다."""
    if isinstance(spec, tuple):
        return any(like(v, x) for x in spec)
    if isinstance(spec, list):
        return isinstance(v, list) and all(like(x, spec[0]) for x in v)
    if isinstance(spec, dict):
        return isinstance(v, dict) and (all(like(x, spec[...]) for x in v.values()) if ... in spec else all(like(v.get(k), x) for k, x in spec.items()))
    return type(v) is spec if isinstance(spec, type) else v is None if spec is None else v == spec


def _short(v, most=100_000):
    """JSON 안의 글도 다른 칸과 같은 길이까지만 받는다."""
    if isinstance(v, str):
        return len(v) <= most
    return all(_short(x, most) for x in (v if isinstance(v, list) else [*v, *v.values()])) if isinstance(v, (list, dict)) else True


def _json(raw):
    if _heavy(raw):
        raise Problem("백업에 든 자료가 한도보다 많습니다")
    try:
        out = json.loads(raw)
        db.dump(out)  # NaN, 무한대, 짝 없는 유니코드 조각은 저장해도 다시 읽을 수 없다
        return out
    except (ValueError, RecursionError) as e:
        raise Problem("백업 파일이 손상되었습니다: JSON을 읽지 못함") from e


def read(path):
    """목록과 해시가 맞는 파일만 메모리로 읽는다. 폴더에 풀지 않는다."""
    try:
        if scan.long_list(path, MAX_FILES + 1):
            raise Problem("Prism 백업 파일이 아닙니다")
        with zipfile.ZipFile(path) as z:
            infos = {i.filename: i for i in z.infolist()}
            if len(infos) != len(z.infolist()) or len(infos) > MAX_FILES + 1 or "manifest.json" not in infos or any(i.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) for i in infos.values()):
                raise Problem("Prism 백업 파일이 아닙니다")

            def take(name, limit):
                with z.open(infos[name]) as f:
                    b = f.read(limit + 1)
                if len(b) > limit:
                    raise Problem("백업 파일이 한도보다 큽니다")
                return b

            head = _json(take("manifest.json", 1 << 20))
            files = head.get("files") if isinstance(head, dict) and head.get("format") == FORMAT else None
            if not isinstance(files, dict) or "data.json" not in files or not all(isinstance(v, dict) for v in files.values()):
                raise Problem(f"이 버전의 Prism이 아는 백업 형식({FORMAT})이 아닙니다")
            if set(files) != set(infos) - {"manifest.json"} or not all(re.fullmatch(r"data\.json|imports/\d{1,12}\.raw", n) for n in files):
                raise Problem("백업의 파일 목록과 실제 파일이 다릅니다")
            left, out = MAX_TOTAL, {}
            for n in files:
                out[n] = take(n, min(left, MAX_DATA) if n == "data.json" else left)
                left -= len(out[n])
                if hashlib.sha256(out[n]).hexdigest() != files[n].get("sha256"):
                    raise Problem(f"백업 파일이 손상되었습니다: {n}의 해시가 목록과 다름")
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, EOFError, zlib.error) as e:
        raise Problem("백업 파일을 읽지 못했습니다. 손상되었거나 zip이 아닙니다") from e
    data = _json(out.pop("data.json"))
    if not isinstance(data, dict) or not isinstance(data.get("project"), dict) or not isinstance(data.get("tables"), dict):
        raise Problem("백업의 내용이 정해진 모양이 아닙니다")
    if odd := set(data["tables"]) - set(NAMES):
        raise Problem(f"이 Prism이 모르는 자료가 들어 있습니다({sorted(odd)[0][:40]}). 더 새로운 Prism에서 만든 백업일 수 있습니다")
    return head, data, out


def _value(col, v):
    """칸의 형식이 DB의 모양과 맞는지 본다."""
    if v is None:
        ok = col.nullable
    elif isinstance(col.type, JSON):
        ok = isinstance(v, SHAPE.get(col.name, dict)) and CHECK.get(col.name, lambda x: True)(v) and like(v, INSIDE.get(f"{col.table.name}.{col.name}", (dict, list, str))) \
            and _short(v, 700_000 if (col.table.name, col.name) == ("scan_runs", "report") else 100_000)  # 점검 결과에는 읽은 패키지의 이름이 60만 글자까지 들어간다(scan.py의 room). 스스로 만든 백업을 거부하지 않는다
    elif isinstance(col.type, Boolean):
        ok = isinstance(v, bool)
    elif isinstance(col.type, Integer):
        ok = type(v) is int and abs(v) < 1 << 53
    elif col.name in ("at", "as_of") or col.name.endswith("_at"):
        ok = J.when(v) is not None
    elif col.name == "accept_until":
        ok = isinstance(v, str) and bool(re.fullmatch(r"\d{4}-\d\d-\d\d", v))
    else:
        ok = isinstance(v, str) and len(v) <= 100_000 and "\x00" not in v  # DB가 길이를 막지 않아 표에 적은 길이보다 긴 값도 들어 있다. 그런 백업도 복원되어야 한다
    if not ok:
        raise Problem(f"백업의 {col.table.name}.{col.name} 값이 정해진 모양이 아닙니다")
    return v


def restore(s, user, path, name, save):
    """save가 아니면 메모리에만 복원해 보고, 무엇이 들어 있고 복원이 되는지만 보여 준다. 실패하면 아무것도 남기지 않는다."""
    if not ONE.acquire(blocking=False):
        raise Problem("다른 백업을 복원하는 중입니다. 끝난 뒤에 다시 하세요")
    try:
        who = SimpleNamespace(id=user.id, username=user.username)
        s.commit()  # 해 보는 동안 DB 연결을 쥐고 있지 않는다
        view = _trial(who, path, name)
        return view | (_restore(s, user, path, name, view["same_judgment"]) if save else {})
    finally:
        ONE.release()


def _trial(user, path, name):
    """서버 밖의 프로세스에서 메모리에 복원해 보고, 화면이 쓰는 계산을 모두 돌려 본다. 모양이 틀리거나 너무 무거운 자료가 나중에 화면을 멈추지 않게 한다."""
    try:
        r = subprocess.run([sys.executable, "-m", "prism.backup", str(path)], input=json.dumps({"id": user.id, "username": user.username, "name": name}).encode(), capture_output=True, timeout=SECONDS,
                           cwd=Path(__file__).resolve().parents[1], env=os.environ | {"PRISM_HOME": str(config.HOME)})
        out = json.loads(r.stdout)
    except (subprocess.TimeoutExpired, ValueError) as e:
        raise Problem("백업이 너무 크거나 복잡해서 정해진 시간 안에 확인하지 못했습니다. 복원하지 않았습니다") from e
    if "error" in out:
        raise Problem(out["error"])
    return out


def _restore(s, user, path, name, same=None):
    """same이 None이면 해 보기만 한다(_trial). 아니면 s에 저장한다."""
    head, data, raws = read(path)
    src = data["project"]
    made, by, was = (str(head.get(k) or "")[:64] for k in ("made_at", "made_by", "app"))
    if not J.when(made) or src.get("kind") not in ("real", "lesson") or src.get("rule") != (J.LESSON_RULE if src["kind"] == "lesson" else J.RULE) or not isinstance(src.get("name"), str):
        raise Problem("백업의 프로젝트 정보가 정해진 모양이 아닙니다")
    rows = {t: v if isinstance(v, list) and all(isinstance(r, dict) for r in v) else None for t, v in data["tables"].items()}
    if None in rows.values():
        raise Problem("백업의 내용이 정해진 모양이 아닙니다")
    if sum(map(len, rows.values())) > MAX_ROWS:
        raise Problem("백업에 든 자료가 한도보다 많습니다")
    view = {"name": src["name"][:120], "kind": src["kind"], "made_at": made, "made_by": by, "app": was, "counts": {k: len(v) for k, v in rows.items()}, "saved": same is not None}
    env = _value(db.Project.__table__.c.environment, src.get("environment"))

    def fill(s, raws, written):
        p = svc.create_project(s, user, name or f"{src['name'][:113]} (복원)", src["kind"], env)
        p.restored = {"name": view["name"], "made_at": made, "made_by": by, "app": was}
        s.flush()
        ids = {}
        for model, _ in TABLES:
            _load(s, p, user, model, rows.get(model.__tablename__, []), ids, raws, written)
        f, r = db.ExtFinding, db.ExtRun
        if s.scalar(select(func.count()).select_from(db.ExtSighting).join(f, f.id == db.ExtSighting.finding_id).join(r, r.id == db.ExtSighting.run_id).where(f.project_id == p.id, f.tool != r.tool)):
            raise Problem("백업에 든 다른 도구의 결과가 정해진 모양이 아닙니다")
        svc.audit(s, p, user, "backup.restore", made_at=made, made_by=by, original=view["name"])
        s.flush()
        return p

    written = []
    try:
        if same is None:
            with _empty(user) as t:
                p = fill(t, {}, [])
                views.trust(t, p), views.graph(t, p), views.report_html(t, p), deploy.tiers(t, p), cloud.page(t, p), outside.page(t, p), ai.opinions(t, p), views.secret_values(t, p)
                return view | {"same_judgment": _states(t, p, made) == head.get("judgment")}
        p = fill(s, raws, written)
        s.commit()
    except BaseException as e:
        if s is not None:
            s.rollback()
        for f in written:
            f.unlink(missing_ok=True)
        if isinstance(e, Exception) and not isinstance(e, Problem):
            raise Problem("백업의 내용이 서로 맞지 않아 복원하지 않았습니다") from e
        raise
    return view | {"id": p.uuid, "name": p.name, "same_judgment": same}


@contextmanager
def _empty(user):
    """메모리 안의 빈 DB. 복원하는 사람만 들어 있다."""
    e = create_engine("sqlite://", json_serializer=db.dump, hide_parameters=True)
    event.listen(e, "connect", lambda c, _: c.execute("PRAGMA foreign_keys=ON"))
    try:
        db.Base.metadata.create_all(e)
        with Session(e, expire_on_commit=False) as t:
            t.add(db.User(id=user.id, username=user.username, pw_hash="-"))
            t.flush()
            yield t
    finally:
        e.dispose()


def _load(s, p, user, model, rows, ids, raws, written):
    table, made = model.__table__, []
    known = {c.name for c in table.columns if _target(c) != "projects"} - {KEPT.get(model)}
    if "id" in table.columns and len({r["id"] for r in rows if type(r.get("id")) is int}) != len(rows):  # 번호가 겹치면 원본 파일 하나를 여러 번 쓰게 할 수 있다
        raise Problem("백업에 든 기록의 번호가 없거나 겹칩니다")
    for r in rows:
        if odd := set(r) - known:
            raise Problem(f"이 Prism이 모르는 칸이 들어 있습니다({table.name}.{sorted(odd)[0][:40]}). 더 새로운 Prism에서 만든 백업일 수 있습니다")
        out = {}
        for c in table.columns:
            to = _target(c)
            if c.name == "id" or c.name not in r and to not in ("projects", "users"):
                continue  # 빠진 칸은 DB의 기본값을 쓰고, 꼭 필요한 칸이면 저장할 때 걸린다
            if to == "projects":
                out[c.name] = p.id
            elif to == "users":
                out[c.name] = user.id  # 원래 계정은 이곳에 없다. 이름은 감사 기록에 남아 있다
            elif to:
                out[c.name] = None if r[c.name] is None and c.nullable else ids[to][r[c.name]]
            else:
                out[c.name] = _value(c, r[c.name])
        if "uuid" in out:  # 기록 이름(scan:앞 8자리)이 그대로 이어지게 앞자리는 남긴다
            if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f-]{27}", out["uuid"]):
                raise Problem("백업의 실행 번호가 정해진 모양이 아닙니다")
            out["uuid"] = out["uuid"][:8] + str(uuidlib.uuid4())[8:]
        if model is db.Import and (raw := raws.get(f"imports/{r['id']}.raw")) is not None:
            f = config.path("imports", f"{out['uuid']}.raw")
            f.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            f.write_bytes(raw)
            f.chmod(0o600)
            written.append(f)
            out["raw_path"] = f.name
        if model in (db.ScanRun, db.SiteRun) and out["status"] in ("queued", "running"):
            out |= {"status": "aborted", "error": "백업할 때 끝나지 않은 실행"}
        if model is db.ScanRun and out.get("report"):
            # 비밀값 지문의 키가 달라졌다(findings.KEYED). 복원마다 다른 이름을 붙이고, 앞에서 붙인 이름은 남긴다: 두 번 복원하면 키가 셋이 된다
            before = out["report"].get("restored") if isinstance(out["report"], dict) else None
            out["report"] = out["report"] | {"restored": before if before is True or before and isinstance(before, str) else p.uuid}
        if model is db.SiteApproval:  # 복원한 승인으로는 사이트를 점검하지 못한다. 소유 확인도 다시 해야 한다
            out |= {"token": secrets.token_hex(16)} | ({} if out.get("revoked_at") else {"revoked_at": svc.now(), "revoked_by": "복원"})
        if model in (db.HostReport, db.CloudReport):  # 화면에서 올릴 때와 같은 검사를 지난다: 모르는 칸, 미래의 시각, 이름
            head, check, name = ({"schema": "prism.host/1"}, deploy.parse_host, out.get("server")) if model is db.HostReport else ({"schema": "prism.cloud/1", "provider": out.get("provider")}, cloud.parse, out.get("name"))
            if not isinstance(out.get("data"), dict) or not re.fullmatch(deploy.LABEL, name or ""):
                raise Problem("백업의 서버나 클라우드 자료가 정해진 모양이 아닙니다")
            got = check(json.dumps({**out["data"], **head, "at": out.get("at"), "commands": []}).encode())
            if got[-1] != (out["data"] if model is db.HostReport else cloud.tidied(out["data"])):  # 검사하려고 덮어쓴 칸(at, commands 등)이 자료 안에 따로 들어 있었다
                raise Problem("백업의 서버나 클라우드 자료에 모르는 칸이 있습니다")
            out["at"] = got[0]
        if model is db.Observation:
            svc.check_types(out.get("body") or {}, svc.OWN if out.get("run_id") else 1000)
        if model in (db.ExtFinding, db.ExtSighting) and not (cloud.fits(out.get("data"), outside.DATA) and cloud.fits(out.get("was"), (None, outside.WAS))):
            raise Problem("백업에 든 다른 도구의 결과가 정해진 모양이 아닙니다")
        if model is db.Judgment and isinstance(out.get("result"), dict):
            out["result"] = out["result"] | {"scope_id": out["scope_id"]}
        if model is db.AiOpinion:
            out["evidence"] = {k[0] + str(ids[{"f": "findings", "x": "ext_findings", "e": "observations"}[k[0]]][int(k[1:])]): str(v)[:16] for k, v in out["evidence"].items()}
        made.append((r.get("id"), model(**out)))
    s.add_all(x for _, x in made)
    s.flush()
    if "id" in table.columns:
        ids[table.name] = {old: x.id for old, x in made}


if __name__ == "__main__":  # _trial이 부른다
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))
    resource.setrlimit(resource.RLIMIT_CPU, (SECONDS + 5, SECONDS + 5))  # 서버가 먼저 꺼져도 혼자 계속 돌지 않는다
    who = json.load(sys.stdin)
    try:
        result = _restore(None, SimpleNamespace(id=who["id"], username=who["username"]), Path(sys.argv[1]), who["name"])
    except Problem as e:
        result = {"error": str(e)}
    except MemoryError:
        result = {"error": "백업이 너무 크거나 복잡해서 확인하지 못했습니다. 복원하지 않았습니다"}
    json.dump(result, sys.stdout)
