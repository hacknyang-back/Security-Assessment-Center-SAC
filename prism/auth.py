"""로그인과 권한. Argon2id, 세션 만료·폐기, 로그인 실패 제한, HttpOnly·SameSite 쿠키, CSRF, HTTPS일 때 Secure.
화면의 메뉴 숨김은 보안 경계가 아니다. 모든 요청에서 서버가 검사한다."""
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, HTTPException, Request
from sqlalchemy import select

from . import db

PH = PasswordHasher()  # 기본이 Argon2id
SESSION_HOURS, MAX_FAIL, LOCK_MIN = 12, 5, 15
COOKIE, CSRF_COOKIE = "prism_session", "prism_csrf"
_DUMMY = PH.hash(secrets.token_urlsafe(16))  # 없는 사용자도 같은 시간이 걸리게


def now():
    return datetime.now(timezone.utc)


def h(token):
    return hashlib.sha256(token.encode()).hexdigest()


def password_problem(pw, username=""):
    if len(pw) < 10:
        return "비밀번호는 10자 이상이어야 합니다"
    if username and username.lower() in pw.lower():
        return "비밀번호에 사용자 이름을 넣지 마세요"
    if len(set(pw)) < 5:
        return "같은 글자가 너무 많습니다"
    return None


def create_user(s, username, password, is_admin=False):
    if not username or len(username) > 64 or not username.replace("-", "").replace("_", "").replace(".", "").isalnum():
        raise ValueError("사용자 이름은 영문·숫자·-_. 64자 이내")
    if problem := password_problem(password, username):
        raise ValueError(problem)
    if s.scalar(select(db.User).where(db.User.username == username)):
        raise ValueError("이미 있는 사용자 이름")
    u = db.User(username=username, pw_hash=PH.hash(password), is_admin=is_admin)
    s.add(u)
    s.flush()
    return u


def _locked(s, keys):
    for k in keys:
        f = s.get(db.LoginFailure, k)
        if f and f.locked_until and datetime.fromisoformat(f.locked_until) > now():
            return f.locked_until
    return None


def login(s, username, password, ip):
    """성공하면 (사용자, 세션 토큰, csrf). 실패 이유는 구분하지 않고 같은 문장으로 알린다."""
    keys = [f"{username}|{ip}"[:160], f"{username}|*"[:160]]
    if until := _locked(s, keys):
        raise HTTPException(429, f"로그인 실패가 많아 {until[11:16]}(UTC)까지 잠겼습니다")
    u = s.scalar(select(db.User).where(db.User.username == username))
    try:
        ok = PH.verify(u.pw_hash if u else _DUMMY, password) and u is not None and not u.disabled_at
    except (VerificationError, InvalidHashError):
        ok = False
    if not ok:
        for k, limit in zip(keys, (MAX_FAIL, MAX_FAIL * 4)):
            f = s.get(db.LoginFailure, k) or db.LoginFailure(key=k, count=0)
            f.count += 1
            if f.count >= limit:
                f.locked_until, f.count = (now() + timedelta(minutes=LOCK_MIN)).isoformat(timespec="seconds"), 0
            s.merge(f)
        s.commit()
        raise HTTPException(401, "사용자 이름이나 비밀번호가 맞지 않습니다")
    for k in keys:
        if f := s.get(db.LoginFailure, k):
            s.delete(f)
    if PH.check_needs_rehash(u.pw_hash):
        u.pw_hash = PH.hash(password)
    token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
    s.add(db.Session(token_hash=h(token), csrf=csrf, user_id=u.id,
                     expires_at=(now() + timedelta(hours=SESSION_HOURS)).isoformat(timespec="seconds")))
    s.add(db.Audit(user=u.username, action="login", detail={"ip": ip}))
    s.commit()
    return u, token, csrf


def set_cookies(response, request, token, csrf):
    secure = request.url.scheme == "https"
    response.set_cookie(COOKIE, token, httponly=True, samesite="strict", secure=secure, path="/", max_age=SESSION_HOURS * 3600)
    response.set_cookie(CSRF_COOKIE, csrf, httponly=False, samesite="strict", secure=secure, path="/", max_age=SESSION_HOURS * 3600)


def clear_cookies(response):
    response.delete_cookie(COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")


def get_db():
    s = db.SessionLocal()
    try:
        yield s
    finally:
        s.close()


def same_origin(request):
    origin = request.headers.get("origin")
    if origin and origin.rstrip("/") != f"{request.url.scheme}://{request.headers.get('host', '')}":
        raise HTTPException(403, "다른 사이트에서 온 요청은 받지 않습니다")


def current(request: Request, s=Depends(get_db)):
    """로그인한 사용자. 상태를 바꾸는 요청은 CSRF 토큰과 Origin을 확인한다."""
    token = request.cookies.get(COOKIE)
    sess = s.scalar(select(db.Session).where(db.Session.token_hash == h(token))) if token else None
    if not sess or sess.revoked_at or datetime.fromisoformat(sess.expires_at) <= now():
        raise HTTPException(401, "로그인이 필요합니다")
    user = s.get(db.User, sess.user_id)
    if not user or user.disabled_at:
        raise HTTPException(401, "로그인이 필요합니다")
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        sent = request.headers.get("x-csrf-token", "")
        if not secrets.compare_digest(sent.encode(), sess.csrf.encode()):
            raise HTTPException(403, "CSRF 토큰이 맞지 않습니다. 화면을 새로 고치세요")
        same_origin(request)
    request.state.user, request.state.session = user, sess
    return user


def admin(user=Depends(current)):
    if not user.is_admin:
        raise HTTPException(403, "관리자만 할 수 있습니다")
    return user


def project_access(s, user, project_uuid, write=False):
    """프로젝트 멤버만 볼 수 있고, 소유자만 바꿀 수 있다. 다른 프로젝트의 같은 ID에도 같은 404를 준다."""
    p = s.scalar(select(db.Project).where(db.Project.uuid == project_uuid))
    m = s.get(db.Member, (p.id, user.id)) if p else None
    if not m:
        raise HTTPException(404, "프로젝트를 찾을 수 없습니다")
    if write and m.role != "owner":
        raise HTTPException(403, "읽기 전용 사용자는 바꿀 수 없습니다")
    if write and p.archived_at:
        raise HTTPException(409, "보관한 프로젝트입니다. 보관을 풀고 바꾸세요")
    return p, m.role
