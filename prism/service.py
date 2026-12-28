"""업무 규칙: 프로젝트, 업로드, 점검 실행과 저장, 관측 저장(중복·충돌), 판정 스냅숏, 발견 상태.
API·화면·보고서·그래프는 모두 여기의 judgment()를 쓴다. 화면에 판정식을 복제하지 않는다."""
import functools
import hashlib
import json
import re
import secrets
import shutil
import threading
import time
import uuid as uuidlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sqlalchemy import func, select

from . import config, db, findings as F, judge as J, learn, proof, scan as S, tools

UPLOAD_LIMIT = {"backup": 200 << 20, "zip": 512 << 20, "bundle": 512 << 20, "image": 4 << 30, "evidence": 20 << 20}
EXT = {"backup": (".zip",), "zip": (".zip",), "bundle": (".bundle", ".pack"), "image": (".tar",), "evidence": (".json", ".csv")}
POOL = ThreadPoolExecutor(max_workers=1, thread_name_prefix="scan")
CANCEL: dict[str, threading.Event] = {}
STATEMENT_KINDS = {"rotation", "exposure", "dismiss", "dismiss_review", "record"}
TARGET = {"regression": "artifact", "source_scan": "artifact", "history_scan": "artifact", "image_scan": "artifact", "deploy": "runtime",
          "verify": "runtime"}


class Problem(ValueError):
    """사용자에게 그대로 보여 줄 입력 오류."""


now = db.utcnow


def audit(s, project, user, action, **detail):
    s.add(db.Audit(project_id=project.id if project else None, user=user.username if user else None, action=action, detail=detail))


# ---------------- 프로젝트
def create_project(s, user, name, kind="real", environment="production"):
    name = (name or "").strip()
    if not 1 <= len(name) <= 120:
        raise Problem("프로젝트 이름은 1~120자")
    if kind not in ("real", "lesson"):
        raise Problem("종류는 real 또는 lesson")
    p = db.Project(uuid=str(uuidlib.uuid4()), name=name, kind=kind, environment=environment or "production",
                   rule=J.LESSON_RULE if kind == "lesson" else J.RULE, created_by=user.id)
    s.add(p)
    s.flush()
    s.add(db.Member(project_id=p.id, user_id=user.id, role="owner"))
    audit(s, p, user, "project.create", name=name, kind=kind)
    return p


def key_for(project):
    """프로젝트별 HMAC 키. DB와 다른 곳(keys/)에 두고 공유본에 넣지 않는다."""
    d = config.path("keys")
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    p = d / f"{project.uuid}.key"
    if not p.exists():
        p.write_bytes(secrets.token_bytes(32))
        p.chmod(0o600)
    return p.read_bytes()


def source_id(s, project, name):
    src = s.scalar(select(db.Source).where(db.Source.project_id == project.id, db.Source.name == name))
    if not src:
        src = db.Source(project_id=project.id, name=name)
        s.add(src)
        s.flush()
    return src.id


# ---------------- 업로드
def save_upload(upload, kind):
    """웹 루트 밖에 서버가 정한 이름으로 저장한다. 이름·크기를 확인하고 실패하면 지운다."""
    name = Path(upload.filename or "").name
    if not name or len(name) > 200 or S.bad_name(name) or not name.lower().endswith(EXT[kind]):
        raise Problem(f"파일 이름이나 형식이 맞지 않음(허용: {', '.join(EXT[kind])})")
    folder = config.path("uploads", str(uuidlib.uuid4()))
    folder.mkdir(parents=True, mode=0o700)
    dest = folder / f"{kind}{Path(name).suffix.lower()}"
    size = 0
    try:
        with open(dest, "xb") as out:
            while chunk := upload.file.read(1 << 20):
                size += len(chunk)
                if size > UPLOAD_LIMIT[kind]:
                    raise Problem(f"파일이 {UPLOAD_LIMIT[kind] >> 20}MB 한도를 넘음")
                out.write(chunk)
        dest.chmod(0o600)
    except BaseException:
        shutil.rmtree(folder, ignore_errors=True)
        raise
    return dest, name, size


def allowed_path(path, want_file=False):
    roots = config.load()["allowed_roots"]
    p = config.inside_allowed(path, roots) if path else None
    if not p or not p.exists() or (p.is_file() if not want_file else not p.is_file()):
        raise Problem("허용 폴더 밖이거나 없는 경로입니다(허용 폴더: " + ", ".join(roots or ["설정 안 됨"]) + ")")
    if want_file and not p.name.endswith(".tar"):
        raise Problem("이미지는 docker save로 만든 .tar 파일만 받습니다")
    return p


# ---------------- 점검
TIERS = ("web", "app", "db", "other")


def save_asset(s, project, user, name, environment, tier, address):
    """서버는 환경과 이름으로만 구분한다. 주소가 같아도 합치지 않는다."""
    name, environment = name.strip(), (environment or "").strip() or current_env(s, project)
    if not name or tier not in (None, "", *TIERS):
        raise Problem("서버 이름이 없거나 계층이 틀립니다(web, app, db, other)")
    a = s.scalar(select(db.Asset).where(db.Asset.project_id == project.id, db.Asset.environment == environment, db.Asset.name == name))
    if not a:
        a = db.Asset(project_id=project.id, environment=environment, name=name)
        s.add(a)
    a.tier, a.address = tier or None, (address or "").strip() or None
    audit(s, project, user, "asset.save", name=name)


def folders(path):
    """허용 폴더 안의 하위 폴더와 .tar 파일. 링크와 숨김 폴더는 보여 주지 않는다."""
    roots = config.load()["allowed_roots"]
    entry = lambda p, name: {"path": str(p), "name": name, "git": (p / ".git").exists()}  # noqa: E731
    if not path:
        return {"path": None, "parent": None, "folders": [entry(Path(r), r) for r in roots if Path(r).is_dir()], "images": []}
    here = allowed_path(path)
    try:
        items = sorted((p for p in here.iterdir() if not p.is_symlink() and not p.name.startswith(".") and not S.bad_name(p.name)), key=lambda p: p.name.lower())[:500]
    except OSError as e:
        raise Problem("폴더를 읽을 권한이 없습니다") from e
    up = here.parent if config.inside_allowed(here.parent, roots) else None
    return {"path": str(here), "parent": str(up) if up else "", "folders": [entry(p, p.name) for p in items if p.is_dir()],
            "images": [{"path": str(p), "name": p.name, "mb": p.stat().st_size >> 20} for p in items if p.is_file() and p.suffix == ".tar"]}


def start_scan(s, project, user, source, image, request):
    run = db.ScanRun(uuid=str(uuidlib.uuid4()), project_id=project.id, requested_by=user.id, request=request,
                     progress={})
    s.add(run)
    audit(s, project, user, "scan.start", run=run.uuid, **{k: v for k, v in request.items() if k != "paths"})
    s.commit()
    CANCEL[run.uuid] = threading.Event()
    POOL.submit(_worker, run.uuid, source, image)
    return run


def cancel_scan(run):
    ev = CANCEL.get(run.uuid)
    if ev:
        ev.set()
    return bool(ev)


def cancel_all():
    """서버가 끝날 때 진행 중인 점검을 멈춘다. 점검기 프로세스와 임시 사본을 남기지 않는다."""
    for ev in list(CANCEL.values()):
        ev.set()
    until = time.monotonic() + 8  # uvicorn은 이 뒤에 바로 프로세스를 끝낸다. stop 명령이 강제로 끝내는 10초보다 짧게 기다린다
    while CANCEL and time.monotonic() < until:
        time.sleep(0.1)


def _cleanup(paths):
    for p in paths:
        if p and config.path("uploads") in Path(p).parents:
            shutil.rmtree(Path(p).parent, ignore_errors=True)


def _worker(run_uuid, source, image):
    s = db.SessionLocal()
    try:
        run = s.scalar(select(db.ScanRun).where(db.ScanRun.uuid == run_uuid))
        project = s.get(db.Project, run.project_id)
        run.status = "running"
        s.commit()

        def progress(step, state):
            run.progress = {**run.progress, step: state}
            s.commit()

        try:
            found = s.scalars(select(db.Finding).where(db.Finding.project_id == project.id, db.Finding.area.in_(("source", "uncommitted")), db.Finding.category == "secret"))
            before = {f.data["secret"]: (f.rule, bool(f.data.get("critical"))) for f in found if f.data.get("secret")}
            packages = {str(f.data["package"]) for f in s.scalars(select(db.Finding).where(db.Finding.project_id == project.id, db.Finding.area == "deps")) if f.data.get("package")}
            s.commit()
            report = S.Scan(key_for(project), cancel=CANCEL[run_uuid], progress=progress, before=before, packages=packages).run_all(source, image)
            persist(s, project, run, report)
        except Exception as e:  # 점검기 밖의 실패도 '확인 못 함'으로 남긴다
            s.rollback()
            run = s.scalar(select(db.ScanRun).where(db.ScanRun.uuid == run_uuid))
            run.status, run.error, run.finished_at = "failed", f"{type(e).__name__}: 점검을 끝내지 못함", now()
            s.commit()
    finally:
        _cleanup([source[1] if source else None, image])  # 점검용 업로드는 결과만 남기고 지운다(원문 비밀값 보관 최소화)
        CANCEL.pop(run_uuid, None)
        s.close()


def again(row, why):
    """사람이 오탐이나 수용으로 정한 것을 다시 묻는다."""
    if row.status in ("false_positive", "accepted", "fp_review"):
        row.status, row.status_reason, row.status_by, row.status_at = "open", f"{why}. 다시 확인하세요", "Prism", now()


def rename(rows, findings, key, unchanged):
    """0.4.0은 발견의 이름을 줄 번호나 순서로 지었다. 그때의 발견(at이 없음)을 새 이름의 같은 발견에 잇는다.
    같은 줄, 같은 제목이어도 그 사이 코드가 바뀌었으면 다른 발견일 수 있다(앞 함수를 지우면 뒤 함수가 그 줄로 온다). unchanged(발견): 그때와 같은 커밋인가.
    같은 것이라고 할 수 없으면 사람의 결정은 다시 묻고, 수가 다르면 줄까지 같은 것만 잇는다."""
    old, new, blank = {}, {}, S.tag(key, "")
    for r in rows.values():
        if r.area in ("code", "config") and r.tool in ("bandit", "trivy") and "at" not in r.data:
            old.setdefault((r.rule, r.data.get("file"), S.where(r.data) if r.area == "config" else None), []).append(r)
        elif r.category == "secret" and r.data.get("secret") == blank:  # 경로만 보는 규칙의 빈 값. 지금은 파일의 내용을 값으로 쓴다
            old.setdefault((r.rule, r.area, r.data.get("file"), r.data.get("commit"), r.data.get("layer_file")), []).append(r)
    for f in findings if old else ():
        if f["key"] not in rows:
            k = (f["rule"], f.get("file"), f["at"] if f["area"] == "config" else None) if "at" in f else (f["rule"], f["area"], f.get("file"), f.get("commit"), f.get("layer_file"))
            new.setdefault(k, []).append(f)
    for k, fs in new.items():
        last = max((r.last_run_id for r in old.get(k, ())), default=0)
        left = sorted((r for r in old.get(k, ()) if r.last_run_id == last), key=lambda r: int(n) if (n := r.key.rpartition("|")[2]).isdecimal() else 0)
        line = lambda x: (x.get("line"), x.get("title"))  # noqa: E731
        many, spot = Counter(map(line, fs)), {}
        for r in left:
            spot.setdefault(line(r.data), []).append(r)
        pairs = list(zip(left, fs)) if len(left) == len(fs) else [(spot[line(f)][0], f) for f in fs if many[line(f)] == 1 and len(spot.get(line(f), ())) == 1]
        for r, f in pairs:
            if r.category == "secret":
                again(r, "Prism 0.4.0은 모든 인증서 파일을 같은 값으로 보아, 어느 파일을 두고 정한 것인지 알 수 없음")
            elif not (len(left) == len(fs) and line(r.data) == line(f) and unchanged(r)):
                again(r, "Prism 0.5.0부터 발견의 이름을 다르게 짓는데, 그 사이 코드가 바뀌었거나 Git 저장소가 아니어서 같은 것인지 알 수 없음")
            del rows[r.key]
            r.key = f["key"]
            r.data = {**r.data, "twins": f.get("twins"), "detail": f.get("detail")}
            rows[r.key] = r


def persist(s, project, run, report):
    """한 트랜잭션: 발견 갱신, 사라진 발견의 상태, 측정 관측, 판정 스냅숏."""
    findings = report.pop("findings")
    run.report, run.status, run.finished_at = report, report["status"], report["finished_at"]
    run.error = "사용자가 취소함" if run.status == "aborted" else None
    rows = {f.key: f for f in s.scalars(select(db.Finding).where(db.Finding.project_id == project.id))}
    runs, commit = functools.lru_cache(maxsize=None)(lambda i: s.get(db.ScanRun, i)), (report["input"] or {}).get("commit")
    unchanged = lambda row: bool(commit) and bool(r := runs(row.last_run_id)) and ((r.report or {}).get("input") or {}).get("commit") == commit  # noqa: E731
    rename(rows, findings, key_for(project), unchanged)
    older = lambda row: ((runs(row.last_run_id).report or {}).get("input") or {}).get("counted", 0) < 3  # noqa: E731. 0.6.0까지는 다른 곳에서 가져온 값의 일부를 내용에 넣지 않았다. 그때의 결정은 그때의 방법으로 견준다
    seen = set()
    for f in findings:
        seen.add(f["key"])
        was = f.pop("was", None)
        row = rows.get(f["key"])
        if not row:
            row = db.Finding(project_id=project.id, key=f["key"], tool=f["tool"], rule=f["rule"], area=f["area"],
                             category=f["category"], severity=f.get("severity"), data=f, first_run_id=run.id, last_run_id=run.id)
            s.add(row)
            rows[f["key"]] = row
        else:
            if (row.data.get("twins") or 1) != (f.get("twins") or 1):
                again(row, f"이 자리에 모양이 같은 것이 {row.data.get('twins') or 1}개에서 {f.get('twins') or 1}개로 바뀌어, 어느 것을 두고 정한 것인지 알 수 없음")
            elif "detail" in f and (not f["detail"] or row.data.get("detail") != f["detail"] and not (was and row.data.get("detail") == was and older(row))) and not unchanged(row):
                again(row, "이번에는 이 자리의 내용을 읽지 못해 정한 때와 같은지 알 수 없음" if not f["detail"] else "Prism 0.4.0에서 정한 것이고, 그 뒤에 코드가 바뀌었거나 Git 저장소가 아니어서 그때와 같은 내용인지 알 수 없음" if not row.data.get("detail")
                      else "정한 뒤에 이 자리의 내용(값, 포트, 권한 등)이 바뀜" if (runs(row.last_run_id).report or {}).get("restored") == report.get("restored") else "백업에서 복원하기 전에 정한 것이고 그 뒤에 코드가 바뀌어, 그때와 같은 내용인지 알 수 없음")
            row.data, row.last_run_id, row.severity = f, run.id, f.get("severity")
            if row.status in ("verified", "incomparable", "fixed"):  # 오탐·수용은 사람이 정한 대로 둔다
                row.status, row.status_reason, row.status_by, row.status_at = "open", "재점검에서 다시 발견", "Prism", now()
    s.flush()
    s.add_all(db.Sighting(finding_id=i, run_id=run.id) for i in {rows[k].id for k in seen})
    unseen = F.unseen(report)

    @functools.lru_cache(maxsize=None)
    def came(run_id):
        """그 점검에는 없던 발견. 바로 앞이 아니라 이 발견이 마지막으로 나온 점검과 견준다. 옮겨진 자리는 다음 점검부터 '전에도 있던 것'이 되기 때문이다."""
        return F.fresh(findings, set(s.scalars(select(db.Finding.key).join(db.Sighting, db.Sighting.finding_id == db.Finding.id).where(db.Sighting.run_id == run_id))))
    for row in rows.values():
        if row.key in seen or row.status not in ("open", "fixed", "fp_review", "incomparable") :
            continue
        last = runs(row.last_run_id)
        was = last.report if last else None
        if not F.measured(report["areas"].get(row.area, {})) and not F.whole_skill(was, report, row.data):
            continue
        blind, off = unseen(row.data, was, came(row.last_run_id)), row.data.get("aside") and row.status_by in (None, "Prism")
        same = not blind and was and F.same_place(was, report, row.area, row.data)
        if off and not same:
            continue  # 열린 문제가 아니던 것이다. 다시 보지 못했다고 열린 것으로 세지 않는다
        row.status = "verified" if same else "incomparable"
        row.status_reason = F.NOT_FIXED if off else "같은 점검기·규칙으로 다시 점검해 사라짐" if same else blind or "점검기·규칙 버전이나 점검한 저장소·이미지가 달라 비교 불가"
        row.status_by, row.status_at = "Prism", now()
    src = source_id(s, project, "prism-scan")
    for o in S.observations({**report, "findings": findings}, f"scan:{run.uuid[:8]}", project.uuid):
        add_observation(s, project, src, o, None, f"점검 실행 {run.uuid[:8]}", run_id=run.id)
    sync_dismissed(s, project)  # 이미 오탐으로 처리한 값은 새 위치에서 나와도 다시 묻지 않는다
    snapshot(s, project, f"점검 {run.uuid[:8]} 완료")
    s.commit()


def recover():
    """서버가 점검이나 반입 중에 멈췄다면: 끝나지 않은 점검을 중단으로 표시하고 남은 임시 파일을 지운다."""
    s = db.SessionLocal()
    try:
        for kind in (db.ScanRun, db.SiteRun):
            for run in s.scalars(select(kind).where(kind.status.in_(("queued", "running")))):
                run.status, run.error, run.finished_at = "aborted", "서버가 다시 시작되어 중단됨: 다시 점검하세요", now()
        for link in s.scalars(select(db.AiLink).where(db.AiLink.revoked_at.is_(None))):
            link.revoked_at = now()  # AI 연결은 서버를 다시 켤 때 모두 끊는다
        s.commit()
        done = set(s.scalars(select(db.Import.raw_path)))
    finally:
        s.close()
    for f in config.path("imports").glob("*.raw"):  # 반영하던 중 멈춘 반입: 기록은 되돌려졌고 원본 사본만 남아 있다
        if f.name not in done:
            f.unlink(missing_ok=True)
    for d in ("tmp", "uploads", "pending"):
        shutil.rmtree(config.path(d), ignore_errors=True)


# ---------------- 관측
def _canon(kind, grade, at, body):
    return hashlib.sha256(json.dumps([kind, grade, at, body], sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()


def check_image(image):
    """이미지 식별자의 형식. 종류와 전체 다이제스트가 있어야 한다. 태그는 바뀌고, 짧은 ID는 불일치로 잘못 읽힌다."""
    if isinstance(image, dict) and image and image.keys() <= {"config", "manifest", "index"}:
        vals = [x for v in image.values() for x in (v if isinstance(v, list) else [v])]
        if vals and all(isinstance(x, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", x) for x in vals):
            return image
    raise Problem("이미지 식별자 형식이 틀림: config·manifest·index 중 하나와 sha256: 뒤 64자리 전체가 필요")


def check_types(record, most=1000):
    """판정 함수가 믿고 쓰는 필드의 형식을 저장하기 전에 확인한다. 한 행이 프로젝트 전체 판정을 멈추지 않게 한다. most: 목록 하나의 개수.
    사람이 넣는 기록에는 1000개면 넉넉하지만, 점검은 저장소에서 찾은 만큼 적어야 한다. 넘었다고 버리면 가장 나쁜 저장소의 결과가 통째로 사라진다."""
    for k in ("instance", "secret", "status", "by", "reason", "check", "subject", "result", "version", "commit", "revision", "dismiss", "decision", "detail",
              "container", "container_id", "image_ref", "started_at"):
        v = record.get(k)
        if v is not None and not (isinstance(v, str) and len(v) <= 4000):
            raise Problem(f"{k}은(는) 글자여야 함")
    for k in ("refs", "secrets", "critical", "masked"):
        v = record.get(k)
        if v is not None and not (isinstance(v, list) and len(v) <= most and all(isinstance(x, str) and len(x) <= 300 for x in v)):
            raise Problem(f"{k}는 글자 목록이어야 함")
    if not isinstance(record.get("running"), (bool, type(None))):
        raise Problem("running은 true나 false여야 함")
    if record.get("image") is not None:
        check_image(record["image"])


OWN = 100_000  # Prism의 점검이 한 번에 적는 비밀값의 수


def normalize(record, grade, most=1000):
    """판정 입력 한 건을 저장 형태로. 시각은 UTC로 정규화해 같은 시각의 다른 표기를 같게 만든다."""
    check_types(record, most)
    rid = str(record.get("id") or "").strip()
    if not rid or len(rid) > 160 or S.bad_name(rid.replace("/", "_")):
        raise Problem("기록 ID가 없거나 형식이 틀림")
    t = J.when(record.get("at"))
    if t is None:
        raise Problem("관측 시각(at)에 시간대가 없거나 형식이 틀림: 예 2026-12-22T09:04:00+09:00")
    if t > J.when(now()):
        raise Problem("관측 시각이 미래임: 자료를 만든 서버의 시계를 확인하세요")
    if record.get("started_at") and not (J.when(record["started_at"]) and J.when(record["started_at"]) <= t):
        raise Problem(f"컨테이너가 시작한 시각({record['started_at'][:40]})이 관측 시각보다 늦거나 형식이 틀림: inspect를 실행한 시각을 확인하세요")
    kind = record.get("kind")
    if not isinstance(kind, str) or kind not in ("source_scan", "history_scan", "image_scan", "deploy", "verify", "regression", *STATEMENT_KINDS):
        raise Problem(f"모르는 종류: {kind}")
    if kind == "regression" and (err := proof.tidy(record)):
        raise Problem(err)
    body = {k: v for k, v in record.items() if v not in (None, "")  # 빈칸과 없는 칸은 같은 내용이다(CSV와 JSON)
            and k not in ("id", "at", "imported_at", "withdrawn_at", "kind", "grade", "project", "environment")}
    if kind in STATEMENT_KINDS:
        grade = "statement"
    return rid, kind, grade, t.isoformat(), body


def current_env(s, project):
    """지금 판정하는 환경. 범위가 있으면 범위의 환경이다."""
    sc = latest_scope(s, project)
    return sc.environment if sc else project.environment


def add_observation(s, project, src_id, record, user, location, import_id=None, run_id=None, environment=None):
    """반환: new | dup | conflict. 같은 키·같은 내용은 출처만 더하고, 다른 내용은 따로 남겨 충돌로 격리한다."""
    rid, kind, grade, at, body = normalize(record, record.get("grade", "statement"), OWN if run_id else 1000)
    env = environment or record.get("environment") or current_env(s, project)
    h = _canon(kind, grade, at, body)
    same = s.scalars(select(db.Observation).where(db.Observation.project_id == project.id, db.Observation.environment == env,
                                                  db.Observation.source_id == src_id, db.Observation.record_id == rid)).all()
    hit = next((o for o in same if o.content_hash == h), None)
    state = "dup" if hit else "conflict" if same else "new"
    if not hit:
        hit = db.Observation(project_id=project.id, environment=env, source_id=src_id, record_id=rid, kind=kind, grade=grade,
                             target=TARGET.get(kind, "statement"), at=at, author=body.get("by") or (user.username if user else None),
                             body=body, content_hash=h, run_id=run_id,  # 한 파일의 행은 순서와 상관없이 함께 들어온 것이다
                             **({"imported_at": s.get(db.Import, import_id).imported_at} if import_id else {}))
        s.add(hit)
        s.flush()
    s.add(db.Provenance(observation_id=hit.id, import_id=import_id, run_id=run_id, location=location[:200],
                        submitted_by=user.username if user else "Prism"))
    return state, hit


def expand_tag(s, project, text):
    """화면에 보이는 값 지문 앞부분(8자 이상)을 이 프로젝트에서 찾은 값으로 바꾼다. 맞는 것이 하나가 아니면 None."""
    text = (text or "").strip().rstrip("…")
    tags = {f.data.get("secret") for f in s.scalars(select(db.Finding).where(db.Finding.project_id == project.id, db.Finding.category == "secret"))} - {None}
    hit = [t for t in tags if len(text) >= 8 and t.startswith(text)]
    return hit[0] if len(hit) == 1 else None


def why_kept(o):
    """제외할 수 없는 기록이면 그 이유. 제외로 교체·검토 의무나 다른 사람의 의견을 지우지 못하게 한다."""
    if o.kind.startswith("dismiss"):  # 하나만 빼서 다른 사람의 거절을 지우고 옛 확인을 되살릴 수 있다
        return "오탐 처리와 별도 검토는 제외할 수 없습니다. 오탐 처리는 발견 목록에서 상태를 열림으로 바꿔 거두고, 의견이 바뀌었으면 다시 검토하세요"
    if o.kind.endswith("_scan") and (o.body.get("secrets") or o.body.get("masked")):
        return "비밀값이 나온 점검 결과는 제외할 수 없습니다. 잘못 찾은 값이면 발견 목록에서 오탐으로 처리하고, 고쳤으면 다시 점검하세요"
    return None


def withdraw(s, project, user, obs_id, reason):
    o = s.get(db.Observation, obs_id)
    if not o or o.project_id != project.id:
        raise Problem("관측을 찾을 수 없음")
    if not (reason or "").strip():
        raise Problem("제외 이유를 적어야 합니다")
    if s.get(db.Withdrawal, o.id):
        raise Problem("이미 제외한 관측")
    if kept := why_kept(o):
        raise Problem(kept)
    s.add(db.Withdrawal(observation_id=o.id, by=user.username, reason=reason.strip()[:1000]))
    audit(s, project, user, "observation.withdraw", record=o.record_id, reason=reason)
    sync_dismissed(s, project)
    snapshot(s, project, f"{o.record_id} 제외")


def judge_input(s, project, as_of=None):
    """저장한 관측을 판정 입력으로. 기록 ID는 출처 안에서만 고유하므로(5.1), 여러 출처가 같은 ID를 쓰면 모두 '출처/ID'로 구분한다.
    as_of까지 들어온 기록만 보고 이름을 정하므로, 나중에 같은 ID가 또 들어와도 지난 판정의 이름과 참조가 바뀌지 않는다.
    회귀 시험의 결과는 인증정보 조치의 판정에 쓰지 않으므로 넣지 않는다(outside.proofs가 읽는다).
    참조는 그 참조를 반입할 때 이미 있던 기록만 보고, '출처/ID'로 적은 것 → 같은 환경 → 같은 출처 순서로 고른다.
    그래도 여럿이면 짐작하지 않고 없는 참조로 둔다. 그때 없던 참조는 가장 먼저 들어온 기록을 가리킨다."""
    w = {x.observation_id: x for x in s.scalars(select(db.Withdrawal).join(db.Observation).where(db.Observation.project_id == project.id))}
    rows = s.scalars(select(db.Observation).where(db.Observation.project_id == project.id, db.Observation.kind != "regression").order_by(db.Observation.id)).all()
    if as_of:
        until = J.when(as_of).isoformat()
        rows = [o for o in rows if o.imported_at <= until]
    names = {x.id: x.name for x in s.scalars(select(db.Source).where(db.Source.project_id == project.id))}
    used, owners = {}, {}  # 기록 ID → 출처들, 참조로 쓸 수 있는 이름 → {(기록 ID, 출처, 환경): 처음 반입한 시각}
    for o in rows:
        used.setdefault(o.record_id, set()).add(o.source_id)
        for ref in (o.record_id, f"{names[o.source_id]}/{o.record_id}"):
            owners.setdefault(ref, {}).setdefault((o.record_id, o.source_id, o.environment), o.imported_at)

    def name(rid, src):
        return rid if len(used[rid]) == 1 else f"{names[src]}/{rid}"

    def resolve(ref, o):
        made = owners.get(ref, {})
        left = [k for k, t in made.items() if t <= o.imported_at] or list(made)[:1]
        for want in (lambda k: k[0] != ref, lambda k: k[2] == o.environment, lambda k: k[1] == o.source_id):
            left = [k for k in left if want(k)] or left
        found = {name(rid, src) for rid, src, _ in left}
        return found.pop() if len(found) == 1 else f"{ref}(같은 ID의 출처가 여럿: '출처/ID'로 적으세요)" if found else ref

    out = []
    for o in rows:
        body = {**o.body, "refs": [resolve(r, o) for r in o.body["refs"]]} if o.body.get("refs") else o.body
        gone = w.get(o.id)
        # 커밋과 이미지 파일의 점검, 찾은 값의 오탐 처리는 어느 환경의 범위에서나 같은 사실이다
        env = None if o.kind.endswith("_scan") or o.kind.startswith("dismiss") else o.environment
        out.append({**body, "id": name(o.record_id, o.source_id), "oid": o.id, "at": o.at, "imported_at": o.imported_at,
                    "withdrawn_at": gone.at if gone else None, "withdrawn_note": f"{gone.reason} ({gone.by})" if gone else None,
                    "kind": o.kind, "grade": o.grade, "project": project.uuid, "environment": env})
    return out


# ---------------- 범위와 판정
def latest_scope(s, project, as_of=None):
    """현재 범위, 또는 그 시점에 쓰이던 범위."""
    rows = s.scalars(select(db.Scope).where(db.Scope.project_id == project.id).order_by(db.Scope.rev.desc()))
    return next((x for x in rows if not as_of or J.when(x.created_at) <= J.when(as_of)), None)


def create_scope(s, project, user, commit, image, instances, environment=None, not_applicable=None, note=None, image_label=None):
    """범위는 고치지 않고 새 버전을 만든다. 이전 판정은 이전 버전으로 재현된다."""
    instances = [i.strip() for i in instances if i and i.strip()]
    if len(set(instances)) != len(instances) or any(len(i) > 120 for i in instances):
        raise Problem("서버 이름이 겹치거나 너무 깁니다")
    na = {c: {"reason": str(v["reason"]).strip()[:1000], "by": user.username} for c, v in (not_applicable or {}).items()
          if c in J.CHECKS and isinstance(v, dict) and str(v.get("reason") or "").strip()}
    if image and project.kind == "real":
        check_image(image)
    commit = (commit or "").strip()
    if commit and project.kind == "real" and not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
        seen = {c for r in s.scalars(select(db.ScanRun.report).where(db.ScanRun.project_id == project.id)) if r and (c := r["input"].get("commit"))}
        full = [c for c in seen if len(commit) >= 7 and c.startswith(commit)]
        if len(full) != 1:
            raise Problem("커밋은 전체 해시(git rev-parse HEAD의 40자리)로 적으세요")
        commit = full[0]
    db.lock(s)  # 동시에 만든 범위가 같은 번호를 갖지 않게 한다
    rev = (s.scalar(select(func.max(db.Scope.rev)).where(db.Scope.project_id == project.id)) or 0) + 1
    sc = db.Scope(project_id=project.id, rev=rev, environment=environment or project.environment, commit=commit or None,
                  image=image or None, image_label=image_label, instances=instances, not_applicable=na, note=note, created_by=user.id)
    s.add(sc)
    for name in instances:
        if not s.scalar(select(db.Asset).where(db.Asset.project_id == project.id, db.Asset.environment == sc.environment, db.Asset.name == name)):
            s.add(db.Asset(project_id=project.id, environment=sc.environment, name=name))
    s.flush()
    audit(s, project, user, "scope.create", rev=rev)
    snapshot(s, project, f"범위 S{rev}")
    return sc


def scope_dict(project, sc):
    return {"rev": f"S{sc.rev}", "project": project.uuid, "environment": sc.environment, "commit": sc.commit, "image": sc.image,
            "instances": sc.instances, "not_applicable": sc.not_applicable}


def judgment(s, project, as_of=None, scope=None):
    """현재 또는 지난 시점의 판정. 범위가 없으면 '범위 미정'이며 완료 판단을 계산하지 않는다."""
    sc = scope or latest_scope(s, project, as_of)
    as_of = as_of or now()
    if not sc:
        return {"scope": None, "undefined": True, "as_of": as_of, "eligible": False, "outcome": "undefined",
                "message": "범위 미정: 목표 커밋·이미지·필수 서버를 정하기 전에는 완료 판단과 충족률을 계산하지 않습니다"}
    fn = J.judge_lesson if project.rule == J.LESSON_RULE else J.judge
    r = fn(scope_dict(project, sc), judge_input(s, project, as_of), as_of)
    r["scope_id"], r["scope_label"] = sc.id, f"S{sc.rev}"
    return r


def snapshot(s, project, trigger):
    sc = latest_scope(s, project)
    if not sc:
        return None
    s.flush()
    r = judgment(s, project, scope=sc)
    j = db.Judgment(project_id=project.id, scope_id=sc.id, rule=project.rule, as_of=r["as_of"], trigger=trigger[:120], result=r)
    s.add(j)
    s.flush()
    return j


def unique_count(s, project):
    return s.scalar(select(func.count(func.distinct(db.Observation.environment + "|" + func.cast(db.Observation.source_id, db.String)
                                                    + "|" + db.Observation.record_id))).where(db.Observation.project_id == project.id))


def review_notice(s, project, current):
    """승인한 시점 뒤에 판정이 바뀌었으면 무엇 때문에 다시 확인해야 하는지 알린다. 바뀌지 않은 항목은 보존된 것으로 보인다."""
    d = s.scalar(select(db.Decision).where(db.Decision.project_id == project.id, db.Decision.kind == "approve").order_by(db.Decision.id.desc()))
    if not d or current.get("undefined"):
        return None
    then_at, then = (x := s.get(db.Judgment, d.judgment_id)).as_of, x.result
    changed = [c for c in J.CHECKS if then["checks"][c]["state"] != current["checks"][c]["state"] or current["checks"][c]["stale"]]
    if not changed:
        return None
    obs, before = {o["id"]: o for o in judge_input(s, project)}, {o["id"]: o["oid"] for o in judge_input(s, project, then_at)}
    old = {before.get(i) for i in then["checks"]["C5"]["evidence"]}  # 이름은 그 뒤에 달라졌을 수 있다
    moved = sorted({(obs[i].get("subject") or obs[i].get("instance")) for i in current["checks"]["C5"]["evidence"] if i in obs and obs[i]["oid"] not in old} - {None})
    why = f"{', '.join(moved)} 배포 변경으로 기존 검증을 다시 확인해야 합니다" if moved else "승인 뒤 근거가 바뀌어 다시 확인해야 합니다"
    return {"decision_id": d.id, "judgment_id": d.judgment_id, "approved_by": d.by, "approved_at": d.at, "message": why,
            "affected": changed, "kept": [c for c in J.CHECKS if c not in changed]}


# ---------------- 발견 상태와 오탐
def set_status(s, project, user, finding_id, status, reason, until=None):
    f = s.get(db.Finding, finding_id)
    if not f or f.project_id != project.id:
        raise Problem("발견을 찾을 수 없음")
    reason = (reason or "").strip()
    if status not in ("open", "false_positive", "accepted", "fixed"):
        raise Problem("바꿀 수 있는 상태: 열림, 오탐, 위험 수용, 조치함(재점검으로 확인됨은 Prism만 붙임)")
    if status in ("false_positive", "accepted") and not reason:
        raise Problem("오탐과 위험 수용은 이유가 필요합니다")
    if status == "accepted":
        if not until or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", until) or until <= now()[:10]:
            raise Problem("위험 수용은 오늘 뒤의 만료일(YYYY-MM-DD)이 필요합니다")
    if status == "open" and f.category == "secret" and finding_view(f)["status"] == "aside":
        raise Problem("비밀이 아니라고 확인된 값(파일의 해시, 코드의 식, 공개용 키)이라 비밀값으로 세지 않습니다")
    targets, tag = [f], value_of(f)
    if tag:  # 같은 값은 한 번에 처리한다: 같은 태그의 발견을 함께 바꾼다
        same = same_value(s, project, tag)
        if status == "false_positive":
            targets = same
            add_observation(s, project, source_id(s, project, "prism-review"),
                            {"id": f"dismiss:{tag[:8]}:{secrets.token_hex(4)}", "at": now(), "kind": "dismiss", "secret": tag,
                             "reason": reason[:1000], "by": user.username}, user, "오탐 처리")
        elif any(x.status in ("false_positive", "fp_review") for x in same):  # 오탐을 거두면 판정에서도 거둔다
            targets = same
            for o in s.scalars(select(db.Observation).where(db.Observation.project_id == project.id, db.Observation.kind == "dismiss")):
                if o.body.get("secret") == tag and not s.get(db.Withdrawal, o.id):
                    s.add(db.Withdrawal(observation_id=o.id, by=user.username, reason=f"오탐 처리를 거둠: {reason or status}"))
    for x in targets:
        x.status, x.status_reason, x.status_by, x.status_at = status, reason or None, user.username, now()
        if status == "open" and x.data.get("aside") and x.category == "secret":
            x.status_by = "Prism"  # 되돌리면 비밀값이 아니라고 확인된 상태로 돌아간다(finding_view). 누가 되돌렸는지는 활동 기록에 남는다
        x.accept_until = until if status == "accepted" else None
    audit(s, project, user, "finding.status", finding=f.id, status=status, reason=reason, count=len(targets))
    sync_dismissed(s, project)
    snapshot(s, project, f"발견 상태: {F.STATE[status]}")
    return targets


def value_of(f):
    """비밀값 발견이 가리키는 값. 원문을 모르는 다른 점검기의 결과는 그 위치의 표시를 쓴다."""
    return (f.data.get("secret") or S.mark(f.data)) if f.category == "secret" else None


def same_value(s, project, tag):
    return [x for x in s.scalars(select(db.Finding).where(db.Finding.project_id == project.id, db.Finding.category == "secret"))
            if value_of(x) == tag]


def sync_dismissed(s, project):
    """비밀값 발견의 오탐 상태를 판정 엔진의 결과에 맞춘다. 목록은 오탐인데 판정은 아니거나 그 반대인 일이 없게 한다."""
    s.flush()
    last = {}  # 값 → 반영된 오탐 처리, 없으면 가장 늦은 처리
    for d in J.dismissals({"project": project.uuid, "environment": project.environment}, judge_input(s, project), now()):
        if d["effective"] or not last.get(d["secret"], {}).get("effective"):
            last[d["secret"]] = d
    for x in s.scalars(select(db.Finding).where(db.Finding.project_id == project.id, db.Finding.category == "secret")):
        d = last.get(value_of(x))
        if x.status in ("verified", "incomparable") or (not d and x.status not in ("false_positive", "fp_review")):
            continue
        waiting = d and not d["effective"] and "reviewed_by" not in d
        status = "false_positive" if d and d["effective"] else "fp_review" if waiting else "open"
        if x.status != status:
            x.status, x.accept_until = status, None
            x.status_by, x.status_at = (d.get("reviewed_by") or d["by"], d["at"]) if d else ("Prism", now())
            x.status_reason = (d["reason"] if d["effective"] or waiting else d["note"]) if d else "오탐 처리 기록이 제외됨"


def review_dismissal(s, project, user, obs_id, decision, reason):
    """중요 인증정보의 오탐 처리는 다른 사람이 따로 검토해야 판정에 반영된다."""
    o = s.get(db.Observation, obs_id)
    if not o or o.project_id != project.id or o.kind != "dismiss":
        raise Problem("오탐 처리 기록을 찾을 수 없음")
    if s.get(db.Withdrawal, o.id):
        raise Problem("이미 거둔 오탐 처리입니다")
    if decision not in ("confirm", "reject") or not (reason or "").strip():
        raise Problem("검토 결과(confirm|reject)와 이유가 필요합니다")
    if o.body.get("by") == user.username:
        raise Problem("같은 사람의 검토는 별도 검토가 아닙니다. 다른 소유자가 검토해야 합니다")
    src = source_id(s, project, "prism-review")
    add_observation(s, project, src, {"id": f"review:{secrets.token_hex(6)}", "at": now(), "kind": "dismiss_review",
                                      "dismiss": o.record_id, "decision": decision, "reason": reason.strip()[:1000], "by": user.username},
                    user, "오탐 별도 검토")
    audit(s, project, user, "dismiss.review", record=o.record_id, decision=decision)
    sync_dismissed(s, project)
    snapshot(s, project, f"오탐 별도 검토: {decision}")


def finding_view(f):
    d = dict(f.data)
    expired = f.status == "accepted" and f.accept_until and f.accept_until < now()[:10]
    off = bool(d.get("aside")) and f.status == "open" and f.status_by in (None, "Prism")  # 사람이 다시 연 것은 열린 채로 둔다
    status = "open" if expired else "aside" if off else f.status
    return {"id": f.id, **{k: d.get(k) for k in ("tool", "rule", "area", "category", "severity", "severity_raw", "file", "line", "commit",
                                                  "layer", "step", "package", "installed", "fixed", "title", "resource", "critical",
                                                  "identity", "target", "grade", "message", "test", "dev", "aside")},
            "secret": d.get("secret")[:8] + "…" if d.get("secret") else None,  # 화면에는 태그 앞부분만
            "area_label": F.AREAS.get(f.area, f.area), "target_label": F.TARGET.get(d.get("target"), ""),
            "status_label": F.STATE[status],
            "grade_label": F.GRADE.get(d.get("grade"), ""), "status": status,
            "status_reason": "위험 수용 만료" if expired else d["aside"] if off else f.status_reason, "status_by": f.status_by, "status_at": f.status_at,
            "accept_until": f.accept_until, "explain": F.explain(d), "learn": learn.for_finding(d), "class": F.klass(d), "class_label": F.CLASS[F.klass(d)]}


def tool_summary():
    t = tools.status()
    return {"tools": [{k: v for k, v in x.items() if k != "path"} for x in t["tools"]], "db": t["db"], "disk_free_mb": t["disk_free_mb"]}
