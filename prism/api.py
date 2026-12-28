"""HTTP API와 화면 제공. 127.0.0.1에서만 연다. 모든 프로젝트 요청에서 멤버십을 서버가 검사한다."""
import csv
import hashlib
import io
import mimetypes
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import StatementError
from sqlalchemy.orm import defer
from starlette.background import BackgroundTask
from starlette.datastructures import MutableHeaders
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import __version__, ai, auth, backup, cloud, collect_cloud, collect_host, config, db, deploy, findings as F, importer, judge as J, learn, outside, service as svc, tools, views

STATIC = Path(__file__).parent / "static"


def startup():
    db.migrate()
    svc.recover()


@asynccontextmanager
async def lifespan(_):
    startup()
    yield
    svc.cancel_all()


app = FastAPI(title="HackNyang SAC Prism", version=__version__, docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


class Gate:
    """본문을 읽기 전에 보는 것. FastAPI는 로그인을 확인하기 전에 본문을 모두 받는다. 그대로 두면 로그인하지 않은 프로그램이 큰 본문으로 서버의 메모리와 /tmp를 채운다.
    바꾸는 요청마다 다른 사이트에서 온 것인지 보고, 64KB가 넘거나 길이를 적지 않은 본문은 로그인과 토큰까지 확인한 뒤에 읽는다. 정한 크기를 넘으면 거기서 멈춘다."""
    SMALL, TEXT = 64 << 10, 4 << 20  # 로그인하지 않고 보낼 수 있는 크기, 글(JSON)의 크기

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] in ("GET", "HEAD", "OPTIONS") or scope["path"] == "/mcp":  # /mcp는 스스로 64KB까지만 읽고 토큰을 본다
            return await self.app(scope, receive, send)
        request, most = Request(scope), self.SMALL
        try:
            auth.same_origin(request)
            size = request.headers.get("content-length", "")
            if not size.isdigit() or int(size) > most:
                if scope["path"] == "/api/auth/login":
                    raise HTTPException(413, "요청이 너무 큽니다")
                await run_in_threadpool(self.known, request)
                files = request.headers.get("content-type", "").lower().startswith("multipart/form-data")
                most = self.TEXT if not files else sum(svc.UPLOAD_LIMIT.values()) if scope["path"].endswith("/scans") else svc.UPLOAD_LIMIT["backup"] + (64 << 20)
            if size.isdigit() and int(size) > most:
                raise HTTPException(413, "요청이 너무 큽니다")
        except HTTPException as e:
            return await JSONResponse({"detail": e.detail}, status_code=e.status_code)(scope, receive, send)
        got = 0

        async def counted():
            nonlocal got
            m = await receive()
            got += len(m.get("body") or b"")
            if got > most:
                raise HTTPException(413, "요청이 너무 큽니다")
            return m
        await self.app(scope, counted, send)

    @staticmethod
    def known(request):
        s = db.SessionLocal()
        try:
            auth.current(request, s)
        finally:
            s.close()


app.add_middleware(Gate)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])  # 다른 이름이 127.0.0.1을 가리키게 하는 DNS rebinding 차단
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'self'; frame-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'self'; object-src 'none'")


class SafeHeaders:
    """모든 응답에 보안 헤더를 붙인다. @app.middleware("http")는 요청마다 작업을 하나씩 더 만들어, 화면 하나에 열 번 넘게 부르는 이 앱에서는 느리다."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        async def add(message):
            if message["type"] == "http.response.start":
                head = MutableHeaders(scope=message)
                head.setdefault("Content-Security-Policy", CSP)
                head["X-Content-Type-Options"] = "nosniff"
                head["Referrer-Policy"] = "no-referrer"
                head.setdefault("X-Frame-Options", "SAMEORIGIN")
                if scope["path"].startswith("/api/"):
                    head.setdefault("Cache-Control", "no-store")
            await send(message)
        await self.app(scope, receive, add if scope["type"] == "http" else send)


app.add_middleware(SafeHeaders)


@app.exception_handler(Exception)
async def broken(request, exc):
    """예상하지 못한 오류. 이 답은 SafeHeaders보다 바깥에서 나가므로 헤더를 여기서 붙인다. 오류의 내용은 서버의 기록에만 남는다."""
    return JSONResponse({"detail": "서버 오류. 서버의 기록을 확인하세요"}, status_code=500, headers={"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                                                                                 "X-Frame-Options": "SAMEORIGIN", "Cache-Control": "no-store"})


BROKEN_TEXT = "저장할 수 없는 문자(짝이 없는 유니코드 조각)가 들어 있습니다"


@app.exception_handler(RequestValidationError)
async def misshapen(request, exc):
    """모양이 틀린 요청. 기본 답에는 보낸 값(비밀번호일 수 있다)이 그대로 들어 있어 뺀다."""
    if any(x.get("type") == "string_unicode" for x in exc.errors()):
        return JSONResponse({"detail": BROKEN_TEXT}, status_code=400)
    return JSONResponse({"detail": [{k: x[k] for k in ("type", "loc", "msg") if k in x} for x in exc.errors()]}, status_code=422)


@app.exception_handler(svc.Problem)
async def problem(request, exc):
    return JSONResponse({"detail": str(exc)}, status_code=400)


@app.exception_handler(UnicodeEncodeError)
@app.exception_handler(StatementError)
async def unwritable(request, exc):
    if not isinstance(getattr(exc, "orig", exc), UnicodeEncodeError):
        raise exc
    return JSONResponse({"detail": BROKEN_TEXT}, status_code=400)


Db = Depends(auth.get_db)
User = Depends(auth.current)


def proj(s, user, pid, write=False):
    return auth.project_access(s, user, pid, write)[0]


# ---------------- 로그인
class Login(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


@app.post("/api/auth/login")
def login(body: Login, request: Request, s=Db):
    u, token, csrf = auth.login(s, body.username, body.password, request.client.host if request.client else "?")
    resp = JSONResponse({"user": {"name": u.username, "admin": u.is_admin}, "csrf": csrf})
    auth.set_cookies(resp, request, token, csrf)
    return resp


@app.post("/api/auth/logout")
def logout(request: Request, s=Db, user=User):
    sess = s.get(db.Session, request.state.session.id)
    sess.revoked_at = svc.now()
    s.commit()
    resp = JSONResponse({"ok": True})
    auth.clear_cookies(resp)
    return resp


@app.get("/api/auth/me")
def me(request: Request, s=Db):
    """첫 화면이 로그인 여부를 묻는 곳. 로그인하지 않은 것은 오류가 아니다."""
    try:
        user = auth.current(request, s)
    except HTTPException:
        return {"user": None}
    return {"user": {"name": user.username, "admin": user.is_admin}, "csrf": request.state.session.csrf}


class Password(BaseModel):
    old: str = Field(max_length=256)
    new: str = Field(max_length=256)


@app.post("/api/auth/password")
def change_password(body: Password, request: Request, s=Db, user=User):
    u = s.get(db.User, user.id)
    try:
        auth.PH.verify(u.pw_hash, body.old)
    except Exception:
        raise HTTPException(400, "현재 비밀번호가 맞지 않습니다")
    if p := auth.password_problem(body.new, u.username):
        raise HTTPException(400, p)
    u.pw_hash = auth.PH.hash(body.new)
    for sess in s.scalars(select(db.Session).where(db.Session.user_id == u.id, db.Session.id != request.state.session.id)):
        sess.revoked_at = svc.now()  # 다른 곳의 세션은 끝낸다
    s.commit()
    return {"ok": True}


# ---------------- 시스템·사용자
@app.get("/api/system")
def system(user=User):
    cfg = config.load()
    out = {"version": __version__, "tools": svc.tool_summary(), "allowed_roots": cfg["allowed_roots"], "offline": "소스와 이미지를 점검할 때는 네트워크를 쓰지 않습니다",
           "install_need_mb": sum(t["size_mb"] for t in tools.TOOLS.values()) + tools.DB_MB}
    out["labels"] = {"areas": F.AREAS, "scan": F.STATUS, "checks": F.CHECK, "states": F.CHECK_STATE, "finding": F.STATE, "kinds": F.KIND, "trust": views.TRUST, "stated": F.STATED}
    if user.is_admin:
        out["data_dir"] = str(config.HOME)
    return out


@app.post("/api/system/tools/install")
def install_tools(s=Db, user=Depends(auth.admin)):
    try:
        res = [tools.install(n) for n in tools.TOOLS]
    except RuntimeError as e:
        raise HTTPException(502, str(e))
    svc.audit(s, None, user, "tools.install")
    s.commit()
    return {"tools": [{k: v for k, v in r.items() if k != "path"} for r in res]}


@app.post("/api/system/db/update")
def update_db(s=Db, user=Depends(auth.admin)):
    try:
        r = tools.update_db()
    except RuntimeError as e:
        raise HTTPException(502, str(e))
    svc.audit(s, None, user, "tools.db_update")
    s.commit()
    return r


@app.get("/api/folders")
def folders(path: str = "", user=User):
    return svc.folders(path)


class NewUser(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)
    admin: bool = False


@app.get("/api/users")
def users(s=Db, user=Depends(auth.admin)):
    return [{"name": u.username, "admin": u.is_admin, "disabled": bool(u.disabled_at)} for u in s.scalars(select(db.User))]


@app.post("/api/users")
def add_user(body: NewUser, s=Db, user=Depends(auth.admin)):
    try:
        auth.create_user(s, body.username, body.password, body.admin)
    except ValueError as e:
        raise HTTPException(400, str(e))
    svc.audit(s, None, user, "user.create", name=body.username)
    s.commit()
    return {"ok": True}


# ---------------- 취약점 지식센터(프로그램에 든 자료. 프로젝트와 상관없이 로그인한 사용자가 본다)
@app.get("/api/knowledge")
def knowledge(request: Request, user=User):
    raw, packed, tag = learn.listing()
    head = {"ETag": tag, "Cache-Control": "private, no-cache", "Vary": "Accept-Encoding"}  # 같은 자료면 다시 보내지 않는다
    if tag in request.headers.get("if-none-match", ""):
        return Response(status_code=304, headers=head)
    if "gzip" in request.headers.get("accept-encoding", ""):
        return Response(packed, media_type="application/json", headers={**head, "Content-Encoding": "gzip"})
    return Response(raw, media_type="application/json", headers=head)


@app.get("/api/knowledge/cards/{cid}")
def knowledge_card(cid: str, user=User):
    if not (c := learn.card(cid)):
        raise HTTPException(404, "없는 카드입니다")
    return c


@app.get("/api/knowledge/kev/{cve}")
def knowledge_kev(cve: str, user=User):
    if not (c := learn.kev(cve)):
        raise HTTPException(404, "없는 카드입니다")
    return c


# ---------------- 프로젝트
class NewProject(BaseModel):
    name: str = Field(max_length=120)
    kind: str = "real"
    environment: str = Field("production", max_length=64)


def project_json(s, p, role):
    sc = svc.latest_scope(s, p)
    return {"id": p.uuid, "name": p.name, "kind": p.kind, "rule": p.rule, "environment": p.environment, "role": role,
            "archived": bool(p.archived_at), "created_at": p.created_at, "restored": p.restored,
            "scope": {"rev": f"S{sc.rev}", "commit": sc.commit, "image": sc.image, "image_label": sc.image_label,
                      "instances": sc.instances, "environment": sc.environment, "not_applicable": sc.not_applicable,
                      "created_at": sc.created_at} if sc else None}


@app.get("/api/projects")
def projects(s=Db, user=User):
    rows = s.execute(select(db.Project, db.Member.role).join(db.Member, db.Member.project_id == db.Project.id)
                     .where(db.Member.user_id == user.id).order_by(db.Project.id)).all()
    return [project_json(s, p, r) for p, r in rows]


@app.post("/api/projects")
def new_project(body: NewProject, s=Db, user=User):
    p = svc.create_project(s, user, body.name, body.kind, body.environment)
    s.commit()
    return project_json(s, p, "owner")


@app.get("/api/projects/{pid}")
def get_project(pid: str, s=Db, user=User):
    p, role = auth.project_access(s, user, pid)
    return project_json(s, p, role)


@app.post("/api/projects/{pid}/archive")
def archive(pid: str, s=Db, user=User):
    p, role = auth.project_access(s, user, pid)
    if role != "owner":
        raise HTTPException(403, "읽기 전용 사용자는 바꿀 수 없습니다")
    p.archived_at = None if p.archived_at else svc.now()
    deploy.stop_runs(s, p)
    ai.close(s, p)  # 보관을 풀었을 때 예전 토큰이 다시 살아나지 않게 한다
    svc.audit(s, p, user, "project.archive", archived=bool(p.archived_at))
    s.commit()
    return project_json(s, p, role)


class NewMember(BaseModel):
    username: str = Field(max_length=64)
    role: str = "viewer"


@app.get("/api/projects/{pid}/members")
def members(pid: str, s=Db, user=User):
    p = proj(s, user, pid)
    return [{"name": u.username, "role": m.role} for m, u in s.execute(select(db.Member, db.User).join(db.User).where(db.Member.project_id == p.id))]


@app.post("/api/projects/{pid}/members")
def add_member(pid: str, body: NewMember, s=Db, user=User):
    p = proj(s, user, pid, write=True)
    u = s.scalar(select(db.User).where(db.User.username == body.username))
    if not u or body.role not in ("owner", "viewer"):
        raise HTTPException(400, "사용자가 없거나 역할이 틀림(owner|viewer)")
    db.lock(s)
    others = s.scalar(select(func.count()).select_from(db.Member).where(db.Member.project_id == p.id, db.Member.role == "owner", db.Member.user_id != u.id))
    if body.role != "owner" and not others:
        raise HTTPException(400, "소유자가 한 명도 남지 않습니다. 다른 사람을 먼저 소유자로 정하세요")
    s.merge(db.Member(project_id=p.id, user_id=u.id, role=body.role))
    if body.role != "owner":  # 다시 소유자가 되어도 예전 토큰이 살아나지 않는다
        s.execute(update(db.AiLink).where(db.AiLink.project_id == p.id, db.AiLink.user_id == u.id, db.AiLink.revoked_at.is_(None)).values(revoked_at=svc.now()))
    svc.audit(s, p, user, "member.set", name=u.username, role=body.role)
    s.commit()
    return {"ok": True}


# ---------------- 범위
class NewScope(BaseModel):
    commit: str | None = Field(None, max_length=80)
    image: dict | str | None = None
    image_label: str | None = Field(None, max_length=200)
    image_from_run: str | None = None
    instances: list[str] = Field(default_factory=list, max_length=500)
    environment: str | None = Field(None, max_length=64)
    not_applicable: dict = Field(default_factory=dict)
    note: str | None = Field(None, max_length=2000)


@app.get("/api/projects/{pid}/scopes")
def scopes(pid: str, s=Db, user=User):
    p = proj(s, user, pid)
    return [{"rev": f"S{x.rev}", "commit": x.commit, "image": x.image, "image_label": x.image_label, "instances": x.instances,
             "environment": x.environment, "not_applicable": x.not_applicable, "note": x.note, "created_at": x.created_at}
            for x in s.scalars(select(db.Scope).where(db.Scope.project_id == p.id).order_by(db.Scope.rev))]


@app.post("/api/projects/{pid}/scopes")
def new_scope(pid: str, body: NewScope, s=Db, user=User):
    p = proj(s, user, pid, write=True)
    image, label, commit = body.image, body.image_label, body.commit
    if body.image_from_run:  # 점검한 이미지의 다이제스트를 종류와 함께 그대로 쓴다
        run = s.scalar(select(db.ScanRun).where(db.ScanRun.uuid == body.image_from_run, db.ScanRun.project_id == p.id))
        img = ((run.report or {}).get("input") or {}).get("image") if run else None
        if not img:
            raise HTTPException(400, "그 점검에는 이미지가 없습니다")
        image, label = img["ids"], label or img["name"]
        commit = commit or run.report["input"].get("commit")
    sc = svc.create_scope(s, p, user, commit, image, body.instances, body.environment, body.not_applicable, body.note, label)
    s.commit()
    return {"rev": f"S{sc.rev}"}


# ---------------- 점검
@app.post("/api/projects/{pid}/scans")
def new_scan(pid: str, s=Db, user=User, mode: str = Form("folder"), path: str = Form(""), image_mode: str = Form("none"),
             image_path: str = Form(""), file: UploadFile | None = File(None), image: UploadFile | None = File(None)):
    p = proj(s, user, pid, write=True)
    saved = []
    try:
        if mode == "folder":
            source = ("folder", svc.allowed_path(path))
            req = {"source": "허용 폴더", "name": source[1].name}
        elif mode in ("zip", "bundle"):
            if not file:
                raise svc.Problem("파일을 고르세요")
            dest, name, size = svc.save_upload(file, mode)
            saved.append(dest)
            source, req = (mode, dest), {"source": f"{mode} 업로드", "name": name, "size": size}
        elif mode == "none":
            source, req = None, {"source": "없음"}
        else:
            raise svc.Problem("입력 방법은 folder, zip, bundle, none")
        if image_mode == "upload":
            if not image:
                raise svc.Problem("이미지 파일을 고르세요")
            dest, name, size = svc.save_upload(image, "image")
            saved.append(dest)
            img, req["image"] = dest, name
        elif image_mode == "folder":
            img = svc.allowed_path(image_path, want_file=True)
            req["image"] = img.name
        else:
            img = None
        if not source and not img:
            raise svc.Problem("소스나 이미지 중 하나는 넣어야 합니다")
    except BaseException:
        svc._cleanup(saved)
        raise
    run = svc.start_scan(s, p, user, source, img, req)
    return {"id": run.uuid}


def run_json(run, full=False):
    out = {"id": run.uuid, "status": run.status, "created_at": run.created_at, "finished_at": run.finished_at, "request": run.request,
           "progress": run.progress, "error": run.error}
    if full and run.report:
        rep = run.report
        out["input"] = {k: v for k, v in rep["input"].items() if k not in ("image", "blind", "vague", "kept", "counted", "skills")} | {
            "source": rep["input"].get("source") and {k: v for k, v in rep["input"]["source"].items() if k != "sketch"},
            "image": {k: v for k, v in (rep["input"].get("image") or {}).items()} or None}
        out["areas"] = {a: {**v, **({"read": [{x: y for x, y in r.items() if x != "names"} for r in v["read"]]} if v.get("read") else {}), "label": F.AREAS.get(a, a), "status_label": F.STATUS.get(v["status"], v["status"])} for a, v in rep["areas"].items()}
        out["review"] = rep["review"]
    return out


@app.get("/api/projects/{pid}/scans")
def scans(pid: str, s=Db, user=User):
    p = proj(s, user, pid)
    return [run_json(r) for r in s.scalars(select(db.ScanRun).where(db.ScanRun.project_id == p.id).order_by(db.ScanRun.id.desc()).limit(50).options(defer(db.ScanRun.report)))]  # 점검마다 수십 MB일 수 있다


def get_run(s, p, rid):
    run = s.scalar(select(db.ScanRun).where(db.ScanRun.uuid == rid, db.ScanRun.project_id == p.id))
    if not run:
        raise HTTPException(404, "점검을 찾을 수 없습니다")
    return run


@app.get("/api/projects/{pid}/scans/{rid}")
def scan_status(pid: str, rid: str, s=Db, user=User):
    return run_json(get_run(s, proj(s, user, pid), rid), full=True)


@app.post("/api/projects/{pid}/scans/{rid}/cancel")
def scan_cancel(pid: str, rid: str, s=Db, user=User):
    run = get_run(s, proj(s, user, pid, write=True), rid)
    return {"cancelled": svc.cancel_scan(run)}


def run_findings(s, run):
    return [f for f in s.scalars(select(db.Finding).join(db.Sighting).where(db.Sighting.run_id == run.id))]


@app.get("/api/projects/{pid}/scans/{rid}/results")
def scan_results(pid: str, rid: str, s=Db, user=User):
    p = proj(s, user, pid)
    run = get_run(s, p, rid)
    if not run.report:
        raise HTTPException(409, "점검이 아직 끝나지 않았습니다")
    rows = sorted((svc.finding_view(f) for f in run_findings(s, run)), key=F.rank)
    data = [{**f.data, "status": svc.finding_view(f)["status"]} for f in run_findings(s, run)]
    rep = {**run.report, "findings": data}
    inp = rep["input"]
    scope = {"rev": "임시", "commit": inp.get("commit"), "image": (inp.get("image") or {}).get("ids"), "instances": []}
    prov = J.judge(scope, [o for o in svc.judge_input(s, p) if o["id"].startswith(f"scan:{run.uuid[:8]}") or o["kind"] in ("rotation", "exposure", "dismiss", "dismiss_review")],
                   svc.now()) if p.kind == "real" else None
    every, cards = F.tasks(data + outside.confirmed(s, p) + cloud.tasks(s, p), None), {f["key"]: learn.for_finding(f) for f in data}
    tasks = every[:5]
    sure = [sum(t["count"] for t in ts if t["confirmed"]) for ts in (every, every[5:])]
    for t in tasks:  # 취약점 할 일에 지식센터 카드를 잇는다. 순서는 바꾸지 않는다
        t["learn"] = list({c["cve"]: c for k in t["keys"] if (c := cards.get(k))}.values())
    past = s.scalars(select(db.ScanRun).where(db.ScanRun.project_id == p.id, db.ScanRun.id < run.id, db.ScanRun.status.in_(("ok", "partial"))).order_by(db.ScanRun.id.desc()).limit(5)) if inp.get("skills") else ()
    before = next((r.report for r in past if "skills" in r.report["areas"] and F.same_source(r.report, rep)), None)
    return {"run": run_json(run, full=True), "table": F.scan_table(rep, prov, before), "skills": F.skill_rows(rep, before), "tasks": tasks, "confirmed": {"all": sure[0], "below": sure[1]}, "unchecked": F.unchecked(rep),
            "counts": F.counts(rep), "findings": rows, "support": F.SUPPORT, "provisional": prov,
            "dismissed": sum(r["status"] == "false_positive" for r in rows)}


@app.get("/api/projects/{pid}/compare")
def compare(pid: str, a: str, b: str, s=Db, user=User):
    p = proj(s, user, pid)
    ra, rb = get_run(s, p, a), get_run(s, p, b)
    if not (ra.report and rb.report):
        raise HTTPException(409, "끝난 점검끼리만 비교합니다")
    rows = F.compare({**ra.report, "findings": [f.data for f in run_findings(s, ra)]}, {**rb.report, "findings": [f.data for f in run_findings(s, rb)]})
    counts = {k: sum(r["change"] == k for r in rows) for k in F.CHANGE}
    return {"rows": [{"change": r["change"], "change_label": F.CHANGE[r["change"]], "why": r.get("why"),
                      **{k: r["finding"].get(k) for k in ("tool", "rule", "area", "file", "line", "title", "severity")},
                      "area_label": F.AREAS.get(r["finding"]["area"])} for r in rows],
            "counts": counts, "before": F.counts(ra.report), "after": F.counts(rb.report)}


# ---------------- 발견
@app.get("/api/projects/{pid}/findings")
def list_findings(pid: str, s=Db, user=User, status: str = "", area: str = "", q: str = "", exploited: bool = False, page: int = 1, size: int = 50):
    p = proj(s, user, pid)
    rows = [svc.finding_view(f) for f in s.scalars(select(db.Finding).where(db.Finding.project_id == p.id).order_by(db.Finding.id))]
    rows = [r for r in rows if (not status or r["status"] == status) and (not area or r["area"] == area)
            and (not exploited or (r["learn"] or {}).get("exploited")) and (not q or q.lower() in f"{r['rule']} {r.get('file')} {r.get('title')} {r.get('package')}".lower())]
    rows.sort(key=F.rank)
    size = max(1, min(size, 200))
    return {"total": len(rows), "page": page, "rows": rows[(page - 1) * size: page * size]}


@app.get("/api/projects/{pid}/knowledge")
def project_cves(pid: str, s=Db, user=User):
    """이 프로젝트의 점검에서 나온 CVE 가운데 지식센터에 카드가 있는 것. open은 아직 닫지 않은 발견의 수."""
    p, out = proj(s, user, pid), {}
    for f in s.scalars(select(db.Finding).where(db.Finding.project_id == p.id, db.Finding.category == "vuln")):
        v = svc.finding_view(f)
        if v["learn"]:
            row = out.setdefault(v["rule"], {**v["learn"], "total": 0, "open": 0, "packages": []})
            row["total"] += 1
            row["open"] += v["status"] not in F.CLOSED
            if v["package"] and v["package"] not in row["packages"]:
                row["packages"].append(v["package"])
    return {"rows": sorted(out.values(), key=lambda r: (not r["open"], r["kind"] != "core", r["cve"]))}


@app.get("/api/projects/{pid}/secrets")
def secret_values(pid: str, s=Db, user=User):
    return views.secret_values(s, proj(s, user, pid))


class Status(BaseModel):
    status: str
    reason: str = Field("", max_length=2000)
    until: str | None = None


@app.post("/api/projects/{pid}/findings/{fid}/status")
def finding_status(pid: str, fid: int, body: Status, s=Db, user=User):
    p = proj(s, user, pid, write=True)
    changed = svc.set_status(s, p, user, fid, body.status, body.reason, body.until)
    s.commit()
    return {"changed": len(changed)}


def _cell(v):
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v  # CSV 수식 해석 방지


@app.get("/api/projects/{pid}/findings.csv")
def findings_csv(pid: str, s=Db, user=User):
    p = proj(s, user, pid)
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = ["area_label", "tool", "rule", "severity_raw", "file", "line", "package", "installed", "fixed", "title", "status", "status_reason"]
    w.writerow(cols)
    for f in s.scalars(select(db.Finding).where(db.Finding.project_id == p.id)):
        v = svc.finding_view(f)
        w.writerow([_cell(views.mask(str(v.get(c) or ""))) for c in cols])
    return Response("﻿" + buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="findings.csv"'})


# ---------------- 다른 도구의 결과(SARIF)
class Reason(BaseModel):
    reason: str = Field(max_length=1000)


class Review(BaseModel):
    decision: str
    reason: str = Field(max_length=1000)


@app.get("/api/projects/{pid}/outside")
def outside_state(pid: str, s=Db, user=User):
    return outside.overview(s, proj(s, user, pid))


@app.post("/api/projects/{pid}/outside")
def add_outside(pid: str, s=Db, user=User, file: UploadFile | None = File(None), made_by_ai: bool = Form(False), commit: str = Form("", max_length=80), save: bool = Form(False)):
    p = proj(s, user, pid, write=True)
    if not file:
        raise HTTPException(400, "SARIF 파일을 고르세요")
    out = outside.add(s, p, user, file.file, Path(file.filename or "").name, made_by_ai, commit, save, lambda: proj(s, user, pid, write=True))
    s.commit()
    return out


@app.get("/api/projects/{pid}/outside/findings")
def outside_findings(pid: str, s=Db, user=User, tool: str = "", state: str = "", review: str = "", page: int = 1):
    return outside.page(s, proj(s, user, pid), tool, state, review, page)


@app.post("/api/projects/{pid}/outside/{oid}/withdraw")
def withdraw_outside(pid: str, oid: int, body: Reason, s=Db, user=User):
    outside.withdraw(s, proj(s, user, pid, write=True), user, oid, body.reason)
    s.commit()
    return {"ok": True}


@app.post("/api/projects/{pid}/outside/findings/{oid}/review")
def review_outside(pid: str, oid: int, body: Review, s=Db, user=User):
    outside.review(s, proj(s, user, pid, write=True), user, oid, body.decision, body.reason)
    s.commit()
    return {"ok": True}


# ---------------- AI 의견과 연결
class Connect(BaseModel):
    model_config = {"strict": True}
    client: str = Field("", max_length=200)
    can_write: bool = False
    minutes: int = 60
    consent: bool = False


@app.get("/api/projects/{pid}/ai")
def ai_state(pid: str, s=Db, user=User):
    p = proj(s, user, pid)
    return {"links": ai.links(s, p), "opinions": ai.opinions(s, p), "minutes": ai.MINUTES}


@app.get("/api/projects/{pid}/ai/preview")
def ai_preview(pid: str, s=Db, user=User):
    """연결하기 전에 보여 줄 견본. AI가 받는 것과 같은 자료다."""
    return ai.preview(s, proj(s, user, pid))


@app.post("/api/projects/{pid}/ai/links")
def ai_connect(pid: str, request: Request, body: Connect = Connect(), s=Db, user=User):
    link, token = ai.connect(s, proj(s, user, pid, write=True), user, request.state.session, body.client, body.can_write, body.minutes, body.consent)
    s.commit()
    return {"id": link.id, "token": token, "url": f"http://127.0.0.1:{request.url.port or config.DEFAULT_PORT}/mcp", "expires_at": link.expires_at}


@app.post("/api/projects/{pid}/ai/links/{oid}/revoke")
def ai_disconnect(pid: str, oid: int, s=Db, user=User):
    ai.revoke(s, proj(s, user, pid, write=True), user, oid)
    s.commit()
    return {"ok": True}


@app.post("/api/projects/{pid}/ai/opinions/{oid}/review")
def ai_review(pid: str, oid: int, body: Review, s=Db, user=User):
    ai.review(s, proj(s, user, pid, write=True), user, oid, body.decision, body.reason)
    s.commit()
    return {"ok": True}


async def small_body(request: Request):
    out = b""
    async for part in request.stream():
        out += part
        if len(out) > 64 << 10:
            raise HTTPException(413, "요청이 너무 큽니다")
    return out


@app.post("/mcp")
def mcp(request: Request, raw: bytes = Depends(small_body), s=Db):
    """AI 프로그램이 읽는 곳. 화면의 로그인과 별개이며, 연결마다 만든 토큰만 받는다."""
    if "origin" in request.headers or not (request.client and request.client.host in ("127.0.0.1", "::1")):
        return JSONResponse({"detail": "이 컴퓨터의 AI 프로그램만 연결할 수 있습니다"}, status_code=403)  # 웹 페이지가 보낸 요청은 받지 않는다
    link = ai.link_for(s, request.headers.get("authorization"))
    if not link:
        return JSONResponse({"detail": "연결이 없거나 끝났습니다. Prism 화면에서 새로 만드세요"}, status_code=401, headers={"WWW-Authenticate": "Bearer"})
    status, body = ai.handle(s, link, raw, request.headers)
    return Response(status_code=status) if body is None else JSONResponse(body, status_code=status, headers={"Cache-Control": "no-store"})


@app.get("/mcp", include_in_schema=False)
def mcp_get():
    return Response(status_code=405, headers={"Allow": "POST"})


# ---------------- 근거와 반입
@app.get("/api/projects/{pid}/observations")
def observations(pid: str, s=Db, user=User):
    p = proj(s, user, pid)
    groups = {}
    for o in s.scalars(select(db.Observation).where(db.Observation.project_id == p.id)):
        groups.setdefault((o.environment, o.source_id, o.record_id), []).append(o)
    w = {x.observation_id: x for x in s.scalars(select(db.Withdrawal).join(db.Observation).where(db.Observation.project_id == p.id))}
    src = {x.id: x.name for x in s.scalars(select(db.Source).where(db.Source.project_id == p.id))}
    out = []
    for (env, sid, rid), os_ in groups.items():
        for o in os_:
            body = {k: v for k, v in o.body.items() if k not in ("secrets", "critical", "masked")}
            if "secrets" in o.body:
                body["secrets"] = f"{len(o.body['secrets'])}개 값(지문)"
            if isinstance(body.get("secret"), str):
                body["secret"] = body["secret"][:8] + "…"
            body["detail"] = views.mask(str(body.get("detail") or "")) or None
            out.append({"oid": o.id, "id": rid, "environment": env, "source": src.get(sid), "kind": o.kind, "grade": o.grade,
                        "grade_label": F.GRADE.get(o.grade), "target_label": F.TARGET.get(o.target), "at": o.at, "imported_at": o.imported_at,
                        "author": o.author, "body": body, "can_withdraw": not svc.why_kept(o), "conflict": o.id not in w and sum(x.id not in w for x in os_) > 1,
                        "withdrawn": {"by": w[o.id].by, "reason": w[o.id].reason, "at": w[o.id].at} if o.id in w else None,
                        "where": [x.location for x in s.scalars(select(db.Provenance).where(db.Provenance.observation_id == o.id))]})
    out.sort(key=lambda x: (x["at"], x["id"]))
    return {"rows": out, "unique": svc.unique_count(s, p)}


class Record(BaseModel):
    kind: str
    id: str | None = Field(None, max_length=160)
    at: str | None = Field(None, max_length=40)
    instance: str | None = Field(None, max_length=120)
    image: dict | str | None = None
    secret: str | None = Field(None, max_length=64)
    secrets: list[str] | None = None
    refs: list[str] | None = None
    status: str | None = Field(None, max_length=20)
    check: str | None = None
    subject: str | None = Field(None, max_length=120)
    result: str | None = None
    version: str | None = Field(None, max_length=120)
    detail: str | None = Field(None, max_length=2000)


@app.post("/api/projects/{pid}/observations")
def add_record(pid: str, body: Record, s=Db, user=User):
    """직접 입력은 진술 등급이다. 진술만으로는 C1·C4·C5·C6를 통과시키지 않는다."""
    p = proj(s, user, pid, write=True)
    rec = {k: v for k, v in body.model_dump().items() if v not in (None, [], "")}
    if p.kind == "lesson":
        rec["kind"] = "record"
    elif rec["kind"] not in ("deploy", "verify", "rotation", "exposure"):
        raise HTTPException(400, "직접 넣을 수 있는 것: 배포(deploy), 재검증(verify), 교체(rotation), 노출 범위(exposure)")
    if rec.get("kind") in ("rotation", "exposure"):
        rec["by"] = user.username
        if rec["kind"] == "rotation":
            rec["secret"] = svc.expand_tag(s, p, rec.get("secret"))
            if not rec["secret"]:
                raise HTTPException(400, "교체한 값을 발견 목록에서 고르세요")
        else:
            rec["secrets"] = [svc.expand_tag(s, p, t) for t in rec.get("secrets") or []]
            if not rec["secrets"] or None in rec["secrets"]:
                raise HTTPException(400, "노출 범위를 기록할 값을 발견 목록에서 고르세요")
    rec.setdefault("id", f"m:{secrets.token_hex(4)}")
    rec.setdefault("at", svc.now())
    state, o = svc.add_observation(s, p, svc.source_id(s, p, "manual"), {**rec, "grade": "statement"}, user, "직접 입력")
    svc.audit(s, p, user, "observation.add", record=o.record_id, kind=o.kind)
    svc.snapshot(s, p, f"직접 입력: {F.KIND.get(o.kind, o.kind)}")
    s.commit()
    return {"state": state, "id": o.record_id}


@app.post("/api/projects/{pid}/observations/{oid}/withdraw")
def withdraw(pid: str, oid: int, body: Reason, s=Db, user=User):
    p = proj(s, user, pid, write=True)
    svc.withdraw(s, p, user, oid, body.reason)
    s.commit()
    return {"ok": True}


@app.post("/api/projects/{pid}/dismissals/{oid}/review")
def review(pid: str, oid: int, body: Review, s=Db, user=User):
    p = proj(s, user, pid, write=True)
    svc.review_dismissal(s, p, user, oid, body.decision, body.reason)
    s.commit()
    return {"ok": True}


@app.post("/api/projects/{pid}/imports/preview")
def import_preview(pid: str, s=Db, user=User, file: UploadFile = File(...), source: str = Form(""), environment: str = Form(""),
                   instance: str = Form(""), container: str = Form(""), grade: str = Form(""), observed_at: str = Form("")):
    p = proj(s, user, pid, write=True)
    raw = file.file.read(svc.UPLOAD_LIMIT["evidence"] + 1)
    name = Path(file.filename or "").name
    if len(raw) > svc.UPLOAD_LIMIT["evidence"] or not name.lower().endswith(svc.EXT["evidence"]) or svc.S.bad_name(name):
        raise HTTPException(400, "20MB 이하의 .json 또는 .csv 파일만 받습니다")
    return importer.preview(s, p, user, raw, name, {"source": source.strip()[:80], "environment": environment.strip()[:64],
                                                    "instance": instance.strip()[:120], "container": container.strip()[:120], "grade": grade, "observed_at": observed_at.strip()[:40]})


@app.post("/api/projects/{pid}/imports/{token}/commit")
def import_commit(pid: str, token: str, s=Db, user=User):
    return importer.commit(s, proj(s, user, pid, write=True), user, token)


@app.post("/api/projects/{pid}/imports/{token}/cancel")
def import_cancel(pid: str, token: str, s=Db, user=User):
    importer.cancel(proj(s, user, pid, write=True), user, token)
    return {"ok": True}


@app.get("/api/projects/{pid}/imports")
def imports(pid: str, s=Db, user=User):
    p = proj(s, user, pid)
    return [{"id": i.uuid, "filename": i.filename, "format": i.format, "sha256": i.sha256, "imported_at": i.imported_at, "counts": i.counts}
            for i in s.scalars(select(db.Import).where(db.Import.project_id == p.id).order_by(db.Import.id))]


# ---------------- 판정, 결정, Trust Center, 그래프, 보고서
@app.get("/api/projects/{pid}/judgment")
def get_judgment(pid: str, s=Db, user=User, as_of: str | None = None):
    p = proj(s, user, pid)
    if as_of and not J.when(as_of):
        raise HTTPException(400, "as_of는 시간대가 있는 ISO 8601")
    j = svc.judgment(s, p, as_of=J.when(as_of).isoformat() if as_of else None)
    return {**j, "unique": svc.unique_count(s, p), "notice": svc.review_notice(s, p, j) if not as_of else None}


@app.get("/api/projects/{pid}/judgments")
def judgments(pid: str, s=Db, user=User):
    p = proj(s, user, pid)
    ds = {}
    for d in s.scalars(select(db.Decision).where(db.Decision.project_id == p.id)):
        ds.setdefault(d.judgment_id, []).append({"id": d.id, "by": d.by, "at": d.at, "kind": d.kind, "comment": d.comment})
    return [{"id": j.id, "as_of": j.as_of, "trigger": j.trigger, "scope": j.result.get("scope_label"), "eligible": j.result["eligible"],
             "outcome": j.result.get("outcome"), "states": {c: j.result["checks"][c]["state"] for c in J.CHECKS},
             "stale": [c for c in J.CHECKS if j.result["checks"][c]["stale"]], "decisions": ds.get(j.id, [])}
            for j in s.scalars(select(db.Judgment).where(db.Judgment.project_id == p.id).order_by(db.Judgment.id.desc()).limit(200))]


@app.get("/api/projects/{pid}/judgments/{jid}")
def judgment_at(pid: str, jid: int, s=Db, user=User):
    """그 시점의 판정과 당시 자료. 지금 다시 계산해도 같은지 함께 보인다."""
    p = proj(s, user, pid)
    j = s.get(db.Judgment, jid)
    if not j or j.project_id != p.id:
        raise HTTPException(404, "판정을 찾을 수 없습니다")
    again = svc.judgment(s, p, as_of=j.as_of, scope=s.get(db.Scope, j.scope_id))
    same = all(again["checks"][c]["state"] == j.result["checks"][c]["state"] for c in J.CHECKS) and again["eligible"] == j.result["eligible"]
    seen = svc.judge_input(s, p, j.as_of)
    return {"id": j.id, "as_of": j.as_of, "trigger": j.trigger, "result": j.result, "recomputed_same": same,
            "records": len({o["id"] for o in seen}),
            "decisions": [{"by": d.by, "at": d.at, "kind": d.kind, "comment": d.comment}
                          for d in s.scalars(select(db.Decision).where(db.Decision.judgment_id == j.id))]}


class NewDecision(BaseModel):
    kind: str
    comment: str = Field(max_length=4000)


@app.post("/api/projects/{pid}/judgments/{jid}/decisions")
def decide(pid: str, jid: int, body: NewDecision, s=Db, user=User):
    p = proj(s, user, pid, write=True)
    j = s.get(db.Judgment, jid)
    if not j or j.project_id != p.id:
        raise HTTPException(404, "판정을 찾을 수 없습니다")
    if body.kind not in ("approve", "hold", "comment") or not body.comment.strip():
        raise HTTPException(400, "결정(approve|hold|comment)과 의견이 필요합니다")
    if body.kind == "approve" and not j.result["eligible"]:
        raise HTTPException(400, "'인증정보 조치: 최종 검토 가능'인 판정만 승인할 수 있습니다")
    if body.kind == "approve" and not ((cur := svc.judgment(s, p))["eligible"] and cur["scope_id"] == j.scope_id):
        raise HTTPException(400, "이 판정 뒤로 근거나 범위가 바뀌었습니다. 지금 판정을 확인하고 승인하세요")
    s.add(db.Decision(project_id=p.id, judgment_id=j.id, by=user.username, kind=body.kind, comment=body.comment.strip()))
    svc.audit(s, p, user, "decision", judgment=j.id, kind=body.kind)
    s.commit()
    return {"ok": True}


@app.get("/api/projects/{pid}/trust")
def trust(pid: str, s=Db, user=User):
    return views.trust(s, proj(s, user, pid))


@app.get("/api/projects/{pid}/graph")
def graph(pid: str, s=Db, user=User, as_of: str | None = None, compare: str | None = None):
    p = proj(s, user, pid)
    for v in (as_of, compare):
        if v and not J.when(v):
            raise HTTPException(400, "시각은 시간대가 있는 ISO 8601")
    g = views.graph(s, p, as_of)
    saved = s.get(db.GraphLayout, p.id)
    g["layout"] = saved.positions if saved else {}
    if compare:
        other = views.graph(s, p, compare)
        a, b = {e["id"] for e in other["edges"]}, {e["id"] for e in g["edges"]}
        g["added"], g["removed"] = sorted(b - a), sorted(a - b)
        g["changed_nodes"] = sorted(n["id"] for n in g["nodes"] if n["kind"] in ("check", "server") and
                                    n["label"] != next((m["label"] for m in other["nodes"] if m["id"] == n["id"]), n["label"]))
    return g


@app.get("/api/projects/{pid}/graph/node")
def graph_node(pid: str, node: str, s=Db, user=User, as_of: str | None = None):
    p = proj(s, user, pid)
    if as_of and not J.when(as_of):
        raise HTTPException(400, "시각은 시간대가 있는 ISO 8601")
    return views.node_detail(s, p, node[:300], as_of)


class Layout(BaseModel):
    positions: dict[str, tuple[float, float]] = Field(default_factory=dict, max_length=1000)


@app.post("/api/projects/{pid}/graph/layout")
def save_layout(pid: str, body: Layout = Layout(), s=Db, user=User):
    """사람이 옮긴 배치. 비우면 자동 배치로 돌아간다."""
    p = proj(s, user, pid, write=True)
    if any(len(k) > 300 or not all(abs(v) <= 100_000 for v in xy) for k, xy in body.positions.items()):
        raise HTTPException(400, "배치의 값이 정해진 범위를 벗어났습니다")
    s.merge(db.GraphLayout(project_id=p.id, positions=body.positions, by=user.username, at=svc.now()))
    s.commit()
    return {"ok": True}


# ---------------- 백업과 복원
@app.get("/api/projects/{pid}/backup")
def export_backup(pid: str, s=Db, user=User):
    p, role = auth.project_access(s, user, pid)  # 보관한 프로젝트도 백업할 수 있다
    if role != "owner":
        raise HTTPException(403, "백업은 소유자만 받을 수 있습니다")
    folder = config.path("tmp")
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    dest = folder / f"backup-{secrets.token_hex(8)}.zip"
    try:
        head = backup.export(s, p, user, dest)
    except BaseException:
        dest.unlink(missing_ok=True)
        raise
    return FileResponse(dest, media_type="application/zip", filename=f"prism-backup-{head['made_at'][:10]}.zip", background=BackgroundTask(dest.unlink, missing_ok=True))


@app.post("/api/restore")
def restore(s=Db, user=User, file: UploadFile = File(...), name: str = Form("", max_length=120), save: bool = Form(False)):
    dest, *_ = svc.save_upload(file, "backup")
    try:
        return backup.restore(s, user, dest, name.strip(), save)
    finally:
        svc._cleanup([dest])


@app.get("/api/projects/{pid}/report")
def report(pid: str, s=Db, user=User, download: int = 0):
    p = proj(s, user, pid)
    body = views.report_html(s, p)
    svc.audit(s, p, user, "report.download" if download else "report.preview")
    s.commit()
    headers = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self'"}
    if download:
        headers["Content-Disposition"] = 'attachment; filename="prism-report.html"'
    return HTMLResponse(body, headers=headers)


@app.get("/api/projects/{pid}/assets")
def assets(pid: str, s=Db, user=User, q: str = "", page: int = 1, size: int = 50):
    p = proj(s, user, pid)
    cond = [db.Asset.project_id == p.id]
    if q:
        cond.append(or_(db.Asset.name.contains(q[:100]), db.Asset.address.contains(q[:100])))
    total = s.scalar(select(func.count()).select_from(db.Asset).where(*cond))
    size = max(1, min(size, 200))
    rows = s.scalars(select(db.Asset).where(*cond).order_by(db.Asset.name).offset((max(page, 1) - 1) * size).limit(size))
    return {"total": total, "rows": [{"name": a.name, "environment": a.environment, "tier": a.tier, "address": a.address} for a in rows]}


class NewAsset(BaseModel):
    name: str = Field(max_length=120)
    environment: str | None = Field(None, max_length=64)
    tier: str | None = Field(None, max_length=16)
    address: str | None = Field(None, max_length=120)


@app.post("/api/projects/{pid}/assets")
def save_asset(pid: str, body: NewAsset, s=Db, user=User):
    p = proj(s, user, pid, write=True)
    svc.save_asset(s, p, user, body.name, body.environment, body.tier, body.address)
    s.commit()
    return {"ok": True}


# ---------------- 배포된 3티어: 승인과 외부 확인, 서버 자료, 비교
class NewApproval(BaseModel):
    """빠진 칸은 어느 칸인지 서버가 한국어로 알린다. 그래서 여기서는 모두 비울 수 있다."""
    model_config = {"extra": "forbid", "strict": True}
    url: str | None = Field(None, max_length=300)
    owner: str | None = Field(None, max_length=300)
    approved_by: str | None = Field(None, max_length=300)
    contact: str | None = Field(None, max_length=300)
    valid_from: str | None = Field(None, max_length=40)
    valid_until: str | None = Field(None, max_length=40)
    checks: list[str] | None = Field(None, max_length=20)
    max_requests: int | None = None
    provider: str | None = Field(None, max_length=20)
    provider_service: str | None = Field(None, max_length=100)
    provider_record: str | None = Field(None, max_length=300)
    private_ip: str | None = Field(None, max_length=45)
    proof: str | None = Field(None, max_length=10)
    app_port: int | None = None
    note: str | None = Field(None, max_length=300)


class StartSite(BaseModel):
    model_config = {"strict": True}
    approval: int | None = None
    policy_confirmed: bool = False


@app.get("/api/projects/{pid}/site")
def site_state(pid: str, s=Db, user=User):
    p, role = auth.project_access(s, user, pid)
    current = deploy.latest_approval(s, p)
    aps = s.scalars(select(db.SiteApproval).where(db.SiteApproval.project_id == p.id).order_by(db.SiteApproval.rev.desc()).limit(50)).all()
    runs = s.execute(select(db.SiteRun, db.SiteApproval.rev).join(db.SiteApproval).where(db.SiteRun.project_id == p.id).order_by(db.SiteRun.id.desc()).limit(20)).all()
    return {**deploy.CATALOG, "approvals": [deploy.approval_view(a, current, role == "owner") for a in aps], "runs": [deploy.run_view(r, rev) for r, rev in runs]}


@app.post("/api/projects/{pid}/site/approvals")
def new_approval(pid: str, body: NewApproval = NewApproval(), s=Db, user=User):
    p = proj(s, user, pid, write=True)
    ap = deploy.create_approval(s, p, user, body.model_dump())
    s.commit()
    return {"rev": ap.rev}


@app.post("/api/projects/{pid}/site/approvals/{oid}/revoke")
def revoke_approval(pid: str, oid: int, s=Db, user=User):
    deploy.revoke(s, proj(s, user, pid, write=True), user, oid)
    s.commit()
    return {"ok": True}


@app.post("/api/projects/{pid}/site/runs")
def start_site(pid: str, body: StartSite = StartSite(), s=Db, user=User):
    return {"id": deploy.start(s, proj(s, user, pid, write=True), user, body.approval, body.policy_confirmed).uuid}


@app.post("/api/projects/{pid}/site/runs/{rid}/cancel")
def cancel_site(pid: str, rid: str, s=Db, user=User):
    p = proj(s, user, pid, write=True)
    run = s.scalar(select(db.SiteRun).where(db.SiteRun.uuid == rid, db.SiteRun.project_id == p.id))
    if not run:
        raise HTTPException(404, "외부 확인을 찾을 수 없습니다")
    return {"cancelled": svc.cancel_scan(run)}


@app.get("/api/collector")
def collector(user=User):
    """서버에서 소유자가 직접 실행할 수집기. Prism은 서버에 접속하지 않는다."""
    return FileResponse(collect_host.__file__, media_type="text/x-python", filename="collect_host.py")


@app.get("/api/projects/{pid}/hosts")
def hosts(pid: str, s=Db, user=User):
    p = proj(s, user, pid)
    return [deploy.host_view(h) for h in s.scalars(select(db.HostReport).where(db.HostReport.project_id == p.id).order_by(db.HostReport.id.desc()).limit(50))]


@app.post("/api/projects/{pid}/hosts")
def add_host(pid: str, s=Db, user=User, file: UploadFile | None = File(None), server: str = Form(""), save: bool = Form(False)):
    p = proj(s, user, pid, write=True)
    if not file:
        raise HTTPException(400, "수집기가 만든 JSON 파일을 고르세요")
    raw = file.file.read((5 << 20) + 1)
    if len(raw) > 5 << 20:
        raise HTTPException(400, "5MB 이하의 파일만 받습니다")
    out = deploy.add_host(s, p, user, server, raw, save)
    s.commit()
    return out


@app.post("/api/projects/{pid}/hosts/{oid}/withdraw")
def withdraw_host(pid: str, oid: int, body: Reason, s=Db, user=User):
    deploy.withdraw_host(s, proj(s, user, pid, write=True), user, oid, body.reason)
    s.commit()
    return {"ok": True}


# ---------------- 클라우드 자료
@app.get("/api/collector/cloud")
def cloud_collector(user=User):
    """소유자가 자기 컴퓨터에서 직접 실행할 수집기. Prism은 클라우드에 접속하지 않고 접속 정보를 받지 않는다."""
    return FileResponse(collect_cloud.__file__, media_type="text/x-python", filename="collect_cloud.py")


@app.get("/api/collector/policy/{name}")
def cloud_policy(name: str, user=User):
    if name not in cloud.POLICIES:
        raise HTTPException(404, "없는 정책 파일입니다")
    return FileResponse(Path(cloud.__file__).with_name("policies") / name, media_type="text/plain; charset=utf-8", filename=name)


@app.get("/api/projects/{pid}/cloud")
def cloud_page(pid: str, s=Db, user=User):
    return cloud.page(s, proj(s, user, pid))


@app.post("/api/projects/{pid}/cloud")
def add_cloud(pid: str, s=Db, user=User, file: UploadFile | None = File(None), name: str = Form(""), save: bool = Form(False)):
    p = proj(s, user, pid, write=True)
    if not file:
        raise HTTPException(400, "수집기가 만든 JSON 파일을 고르세요")
    raw = file.file.read(cloud.LIMIT + 1)
    if len(raw) > cloud.LIMIT:
        raise HTTPException(400, f"{cloud.LIMIT >> 20}MB 이하의 파일만 받습니다")
    out = cloud.add(s, p, user, name, raw, save)
    s.commit()
    return out


@app.post("/api/projects/{pid}/cloud/{oid}/withdraw")
def withdraw_cloud(pid: str, oid: int, body: Reason, s=Db, user=User):
    cloud.withdraw(s, proj(s, user, pid, write=True), user, oid, body.reason)
    s.commit()
    return {"ok": True}


class TierLinks(BaseModel):
    links: dict[str, str] = Field(default_factory=dict)


@app.get("/api/projects/{pid}/tiers")
def tiers(pid: str, s=Db, user=User):
    return deploy.tiers(s, proj(s, user, pid))


@app.post("/api/projects/{pid}/tiers")
def save_tiers(pid: str, body: TierLinks = TierLinks(), s=Db, user=User):
    p = proj(s, user, pid, write=True)
    deploy.save_links(s, p, user, body.links)
    s.commit()
    return deploy.tiers(s, p)


@app.get("/api/projects/{pid}/audit")
def audit_log(pid: str, s=Db, user=User):
    p = proj(s, user, pid)
    return [{"at": a.at, "user": a.user, "action": a.action, "detail": a.detail}
            for a in s.scalars(select(db.Audit).where(db.Audit.project_id == p.id).order_by(db.Audit.id.desc()).limit(200))]


# ---------------- 화면(같은 출처)
_files = {}  # 화면 파일(모두 3MB쯤)은 한 번 읽어 둔다. 파일 → (바뀐 시각, 내용, 지문)


@app.get("/{path:path}", include_in_schema=False)
async def spa(path: str, request: Request):
    root = (STATIC / "app").resolve()
    try:
        target = (root / path).resolve()
        there = root in target.parents and target.is_file()
    except (OSError, ValueError):  # 너무 긴 이름, NUL
        there = False
    if not there:
        if path.startswith("api/"):
            raise HTTPException(404, "없는 API")
        target = root / "index.html"
        if not target.is_file():
            return HTMLResponse("<p>화면이 빌드되지 않았습니다: cd web && npm ci && npm run build</p>", status_code=503)
    stamp = target.stat().st_mtime_ns
    if target not in _files or _files[target][0] != stamp:
        body = target.read_bytes()
        _files[target] = stamp, body, f'"{hashlib.sha256(body).hexdigest()[:32]}"'
    _, body, tag = _files[target]
    # assets의 이름에는 내용의 지문이 들어 있어 바뀌지 않는다. 나머지는 올린 뒤에 옛것을 쓰지 않도록 늘 물어보게 한다
    head = {"ETag": tag, "Cache-Control": "public, max-age=31536000, immutable" if target.parent == root / "assets" else "no-cache"}
    if tag in request.headers.get("if-none-match", ""):
        return Response(status_code=304, headers=head)
    return Response(body, media_type=mimetypes.guess_type(target.name)[0] or "application/octet-stream", headers=head)
