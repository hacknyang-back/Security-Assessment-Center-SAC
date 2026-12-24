"""배포된 3티어(Phase 3A): 승인 기록과 외부 확인 실행, 서버 수집 자료, web·app·db의 선언·외부·서버 비교.
세 자료는 서로 다른 사실이다. 하나로 다른 하나를 채우지 않고, 보지 못한 칸은 '확인 안 함'이나 '확인 못 함'으로 남긴다."""
import hashlib
import json
import re
import secrets
import threading
import uuid as uuidlib
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from sqlalchemy import func, select

from . import collect_host, db, importer, judge as J, rules, service as svc, site

POOL = ThreadPoolExecutor(max_workers=1, thread_name_prefix="site")  # 사이트 확인은 한 번에 하나만 한다
DONE = ("ok", "partial")
FIELDS = ("url", "owner", "approved_by", "contact", "valid_from", "valid_until", "checks", "max_requests", "provider", "provider_service",
          "provider_record", "private_ip", "proof", "app_port", "note")
Problem = svc.Problem


# ---------------- 승인 기록
def latest_approval(s, project):
    return s.scalar(select(db.SiteApproval).where(db.SiteApproval.project_id == project.id).order_by(db.SiteApproval.rev.desc()))


def approved(ap):
    """점검에 넘기는 승인 기록."""
    return {**ap.data, "token": ap.token}


def create_approval(s, project, user, body):
    """범위를 바꾸면 새 버전이 되고 소유 확인 값도 새로 만든다. 앞 버전으로는 더 점검할 수 없다."""
    if project.kind != "real":
        raise Problem("수업용 예제 프로젝트에서는 실제 사이트를 확인하지 않습니다")
    data = {k: v.strip() if isinstance(v, str) else v for k in FIELDS if (v := body.get(k)) not in (None, "", [])}
    if isinstance(data.get("checks"), list) and "app_port" not in data["checks"]:
        data.pop("app_port", None)
    token = secrets.token_hex(16)
    try:
        site.gate_approval({**data, "token": token}, max(site.utc(), site.when(data.get("valid_from")) or site.utc()))
        site.gate_policy(data, True)
    except site.Refused as e:
        raise Problem(str(e)) from e
    if data.get("private_ip") and not ((ip := site.is_ip(data["private_ip"])) and site.kind_of(ip) == "private"):
        raise Problem("내부망 승인에는 내부 IP 하나를 적습니다(예: 192.168.0.10). 대역이나 공인 주소, 메타데이터 주소는 받지 않습니다")
    db.lock(s)
    rev = (s.scalar(select(func.max(db.SiteApproval.rev)).where(db.SiteApproval.project_id == project.id)) or 0) + 1
    ap = db.SiteApproval(project_id=project.id, rev=rev, environment=svc.current_env(s, project), data=data, token=token, created_by=user.username)
    s.add(ap)
    s.flush()
    stop_runs(s, project)
    svc.audit(s, project, user, "site.approve", rev=rev, url=data["url"], approved_by=data["approved_by"])
    return ap


def revoke(s, project, user, approval_id):
    db.lock(s)
    ap = s.get(db.SiteApproval, approval_id)
    if not ap or ap.project_id != project.id:
        raise Problem("승인 기록을 찾을 수 없음")
    if not ap.revoked_at:
        ap.revoked_at, ap.revoked_by = svc.now(), user.username
        svc.audit(s, project, user, "site.revoke", rev=ap.rev)
    s.flush()
    stop_runs(s, project)


def stop_runs(s, project):
    """승인이 바뀌거나 취소되면 진행 중인 확인을 멈춘다."""
    for run in s.scalars(select(db.SiteRun).where(db.SiteRun.project_id == project.id, db.SiteRun.status.in_(("queued", "running")))):
        svc.cancel_scan(run)


# ---------------- 외부 확인 실행
def start(s, project, user, rev, confirmed):
    db.lock(s)
    ap = latest_approval(s, project)
    if not ap:
        raise Problem("승인 기록이 없습니다. 승인 기록을 먼저 만드세요")
    if rev != ap.rev:
        raise Problem(f"지금 승인은 버전 {ap.rev}입니다. 화면을 새로 고쳐 확인하세요")
    if s.scalar(select(func.count()).select_from(db.SiteRun).where(db.SiteRun.project_id == project.id, db.SiteRun.status.in_(("queued", "running")))):
        raise Problem("이 프로젝트의 외부 확인이 이미 진행 중입니다")
    run = db.SiteRun(uuid=str(uuidlib.uuid4()), project_id=project.id, approval_id=ap.id, policy_confirmed=confirmed is True, requested_by=user.username)
    s.add(run)
    svc.audit(s, project, user, "site.start", run=run.uuid, rev=ap.rev, policy_confirmed=confirmed is True)
    svc.CANCEL[run.uuid] = threading.Event()  # 저장하기 전에 둔다. 저장한 바로 뒤에 승인을 취소해도 멈출 수 있다
    s.commit()
    POOL.submit(_worker, run.uuid)
    return run


def _worker(uuid):
    s = db.SessionLocal()
    try:
        run = s.scalar(select(db.SiteRun).where(db.SiteRun.uuid == uuid))
        project, ap, cancel = s.get(db.Project, run.project_id), s.get(db.SiteApproval, run.approval_id), svc.CANCEL[uuid]
        run.status = "running"
        s.commit()

        def progress(n):
            run.requests = n
            s.commit()

        try:
            if ap.revoked_at or project.archived_at or ap.id != latest_approval(s, project).id:
                raise Problem("승인이 취소되었거나 새 버전으로 바뀌어 시작하지 않았습니다")
            report = site.run(approved(ap), run.policy_confirmed, cancel, progress)
            run.report, run.status, run.requests, run.error = report, report["status"], report["requests"], report["stopped"]
        except Problem as e:
            run.status, run.error = "refused", str(e)
        except Exception as e:  # 뜻밖의 실패도 '확인 못 함'으로 남긴다
            s.rollback()
            run = s.scalar(select(db.SiteRun).where(db.SiteRun.uuid == uuid))
            run.status, run.error = "failed", f"{type(e).__name__}: 확인을 끝내지 못함"
        run.finished_at = svc.now()
        s.commit()
    finally:
        svc.CANCEL.pop(uuid, None)
        s.close()


# ---------------- 서버 수집 자료
_D, _NAME = r"sha256:[0-9a-f]{64}", r"[\w.-]{1,128}"
PUB = r"([0-9a-fA-F.:]{2,45}):(\d{1,5})->(\d{1,5})/(tcp|udp|sctp)"
LISTEN = r"([\[\]0-9a-fA-F.:*%\w-]{1,80}):(\d{1,5})"
TEXT = {"name": _NAME, "image_ref": r"[\w./:@-]{1,300}", "image_id": _D, "manifest": _D, "revision": r"[0-9a-f]{40}|[0-9a-f]{64}", "started_at": r"[0-9T:.Z+-]{10,40}", "user": r"[\w.:-]{1,64}"}
LISTS = {"networks": _NAME, "published": PUB, "env_names": r"[A-Za-z_][\w.-]{0,127}", "cap_add": r"[A-Z_]{2,40}"}
FLAGS = ("privileged", "host_network", "docker_socket")
LABEL = r"[^/\x00-\x1f]{1,120}"  # 사람이 적은 서버나 계정의 이름
TOP = {"schema", "at", "listening", "containers", "commands", "not_collected"}


def _listed(v, pattern, limit=2000):
    return isinstance(v, list) and len(v) <= limit and all(isinstance(x, str) and re.fullmatch(pattern, x) for x in v)


def parse_host(raw):
    """수집기가 만든 파일인지 칸마다 확인한다. 모르는 칸이나 모양이 다른 값은 비밀값일 수 있어 파일 전체를 받지 않는다."""
    def no(why):
        raise Problem(f"서버 수집 자료를 받지 않았습니다: {why}")

    try:
        doc = json.loads(importer._text(raw), object_pairs_hook=importer._once)
    except (ValueError, RecursionError) as e:
        if isinstance(e, Problem):
            raise
        no("JSON 형식이 아닙니다")
    if not isinstance(doc, dict) or doc.get("schema") != "prism.host/1":
        no("Prism 수집기(prism.host/1)가 만든 파일이 아닙니다")
    if set(doc) != TOP:
        no("수집기가 만들지 않는 칸이 있거나 빠졌습니다")
    at = J.when(doc["at"])
    if not at:
        no("모은 시각(at)에 시간대가 없거나 형식이 틀립니다")
    if at > J.when(svc.now()) + timedelta(minutes=2):  # 두 컴퓨터의 시계가 조금 다른 것은 받는다
        no("모은 시각이 미래입니다. 서버의 시계를 확인하세요")
    shown = set(collect_host.SHOWN.values())
    if not _listed(doc["commands"], r"[^\n]{1,80}", 10) or not set(doc["commands"]) <= shown:
        no("수집기가 실행하지 않는 명령이 적혀 있습니다")
    lost = doc["not_collected"]
    if not isinstance(lost, dict) or not set(lost) <= shown or not all(isinstance(v, str) and re.fullmatch(r"[가-힣 ]{1,40}", v) for v in lost.values()):
        no("모으지 못한 이유의 형식이 다릅니다")
    if doc["listening"] is not None and not _listed(doc["listening"], LISTEN):
        no("듣고 있는 포트의 형식이 다릅니다")
    boxes = doc["containers"]
    if boxes is not None and not (isinstance(boxes, list) and len(boxes) <= 300 and all(isinstance(c, dict) for c in boxes)):
        no("컨테이너 목록의 형식이 다릅니다")
    for c in boxes or []:
        if set(c) != {*TEXT, *LISTS, *FLAGS}:
            no("컨테이너에 수집기가 만들지 않는 칸이 있거나 빠졌습니다")
        for k, pat in TEXT.items():
            if c[k] is not None and not (isinstance(c[k], str) and re.fullmatch(pat, c[k])):
                no(f"컨테이너의 {k} 값이 정해진 모양이 아닙니다")
        for k, pat in LISTS.items():
            if not _listed(c[k], pat):
                no("환경 변수의 값이 들어 있을 수 있습니다. 이름만 있어야 합니다" if k == "env_names" else f"컨테이너의 {k} 값이 정해진 모양이 아닙니다")
        if not all(isinstance(c[k], bool) for k in FLAGS) or not c["name"]:
            no("컨테이너의 이름이나 권한 값이 정해진 모양이 아닙니다")
    if len({c["name"] for c in boxes or []}) != len(boxes or []):
        no("이름이 같은 컨테이너가 있습니다")
    return at.isoformat(), {k: doc[k] for k in ("listening", "containers", "not_collected")}


def add_host(s, project, user, server, raw, save):
    """save가 아니면 무엇이 저장될지만 보여 준다."""
    if project.kind != "real":
        raise Problem("수업용 예제 프로젝트에는 실제 서버의 자료를 넣지 않습니다")
    server = (server or "").strip()
    if not re.fullmatch(LABEL, server):
        raise Problem("어느 서버의 자료인지 이름을 적으세요(/ 는 쓸 수 없습니다)")
    at, data = parse_host(raw)
    env, sha = svc.current_env(s, project), hashlib.sha256(raw).hexdigest()
    old = s.scalar(select(db.HostReport).where(db.HostReport.project_id == project.id, db.HostReport.environment == env, db.HostReport.server == server, db.HostReport.sha256 == sha))
    if old:
        raise Problem("제외한 자료와 같은 파일입니다. 서버에서 다시 모으세요" if old.withdrawn_at else "이미 넣은 파일입니다")
    if save:
        s.add(db.HostReport(project_id=project.id, environment=env, server=server, at=at, by=user.username, sha256=sha, data=data))
        if not s.scalar(select(db.Asset).where(db.Asset.project_id == project.id, db.Asset.environment == env, db.Asset.name == server)):
            s.add(db.Asset(project_id=project.id, environment=env, name=server))
        svc.audit(s, project, user, "host.add", server=server, at=at)
    return {"server": server, "environment": env, "at": at, "saved": bool(save), **data}


def withdraw_host(s, project, user, host_id, reason):
    h = s.get(db.HostReport, host_id)
    if not h or h.project_id != project.id:
        raise Problem("서버 자료를 찾을 수 없음")
    if not (reason or "").strip():
        raise Problem("제외 이유를 적어야 합니다")
    if not h.withdrawn_at:
        h.withdrawn_at, h.withdrawn_note = svc.now(), f"{reason.strip()[:500]} ({user.username})"
        svc.audit(s, project, user, "host.withdraw", server=h.server, reason=reason[:500])


def hosts(s, project, env):
    """서버마다 가장 늦게 본 자료."""
    out = {}
    for h in s.scalars(select(db.HostReport).where(db.HostReport.project_id == project.id, db.HostReport.environment == env, db.HostReport.withdrawn_at.is_(None))):
        if h.server not in out or (J.when(h.at), h.id) > (J.when(out[h.server].at), out[h.server].id):
            out[h.server] = h
    return out


# ---------------- 3티어 비교
TIERS = {"web": "공개해야 하는 것만 공개했나?", "app": "고친 버전이 실제로 돌고 있나?", "db": "app에서만 닿나?"}
COLUMN = {"unchecked": "확인 안 함", "unknown": "확인 못 함", "partial": "일부 확인", "action": "문제 있음", "seen": "확인함"}
GUESS = (("db", r"(^|[^a-z])(db|database|mysql|mariadb|postgres\w*|mongo\w*|redis|rds)([^a-z]|$)"),
         ("web", r"(^|[^a-z])(web|nginx|httpd|apache|caddy|traefik|haproxy|proxy|front\w*)([^a-z]|$)"),
         ("app", r"(^|[^a-z])(app|api|back\w*|was|server|django|flask|node|spring|dockerfile)([^a-z]|$)"))
DB_PORTS = rules.DB


def guess(text):
    return next((t for t, pat in GUESS if re.search(pat, text.lower())), None)


def inventory(s, project):
    """가장 최근에 소스를 본 점검의 선언 목록. 반환: (점검, 목록 또는 None, 안내)."""
    for run in s.scalars(select(db.ScanRun).where(db.ScanRun.project_id == project.id, db.ScanRun.status.in_(DONE)).order_by(db.ScanRun.id.desc()).limit(50)):
        st = run.report["areas"].get("rules", {}).get("status")
        if st in (None, "not_checked"):
            continue
        if st not in DONE:
            return run, None, "최근 점검에서 선언 파일을 읽지 못했습니다"
        if not run.report.get("declared"):
            return run, None, "이전 버전의 Prism으로 한 점검이라 선언 목록이 없습니다. 소스를 다시 점검하세요"
        return run, run.report["declared"], "읽지 못한 선언 파일이 있습니다" if st == "partial" or run.report["declared"]["cut"] else ""
    return None, None, "Compose, Terraform, Dockerfile이 있는 소스를 점검하면 채워집니다"


def links(s, project, env):
    return s.scalar(select(db.TierMap).where(db.TierMap.project_id == project.id, db.TierMap.environment == env).order_by(db.TierMap.id.desc()))


def linkable(s, project, env, items, reports, chosen=()):
    """계층을 정할 수 있는 것: 선언 항목, 서버, 컨테이너. guess는 이름으로 짐작한 값이며 저장하기 전에는 비교에 쓰지 않는다."""
    tier = {a.name: a.tier for a in s.scalars(select(db.Asset).where(db.Asset.project_id == project.id, db.Asset.environment == env, db.Asset.name.in_(list(reports))))}
    out = [{"key": f"declared:{x['key']}", "label": x["name"], "source": x["file"], "kind": x["kind"], "guess": guess(f"{x['name']} {x.get('image') or ''}") or guess(x.get("group") or "")} for x in items or []]
    for name, h in reports.items():
        boxes = h.data["containers"] or []
        out += [{"key": f"server:{name}/{c['name']}", "label": c["name"], "source": name, "kind": "container", "guess": guess(f"{c['name']} {c['image_ref'] or ''}")} for c in boxes]
        out.append({"key": f"server:{name}", "label": f"{name} 서버 전체", "source": name, "kind": "server", "guess": tier.get(name) or ("other" if boxes else guess(name))})
    known = {x["key"] for x in out}  # 연결해 둔 것이 사라지면 사람이 풀 때까지 보인다
    return out + [{"key": k, "label": k.partition(":")[2], "source": "최근 자료에 없음", "kind": "gone", "guess": None} for k in chosen if k not in known]


def save_links(s, project, user, chosen):
    env = svc.current_env(s, project)
    old = links(s, project, env)
    _, inv, _ = inventory(s, project)
    known = {x["key"] for x in linkable(s, project, env, (inv or {}).get("items"), hosts(s, project, env))} | set(old.links if old else {})
    if not isinstance(chosen, dict) or len(chosen) > 2000 or not all(isinstance(v, str) for v in chosen.values()):
        raise Problem("연결의 형식이 틀립니다")
    if not set(chosen.values()) <= {"", *svc.TIERS}:
        raise Problem("계층은 web, app, db, other 중 하나입니다")
    if odd := set(chosen) - known:
        raise Problem(f"모르는 항목: {sorted(odd)[0][:80]}")
    s.add(db.TierMap(project_id=project.id, environment=env, links={k: v for k, v in chosen.items() if v}, created_by=user.username))
    svc.audit(s, project, user, "tiers.save", count=sum(bool(v) for v in chosen.values()))


def _bind(pairs):
    """[(주소, 포트)] → {public: {포트}, inner: {…}, local: {…}}"""
    out = {"public": set(), "inner": set(), "local": set()}
    for host, port in pairs:
        out[rules.reach(host)].add(int(port))
    return out


def _ports(ps):
    return ", ".join(map(str, sorted(ps)[:12])) + (" 등" if len(ps) > 12 else "")


def _ranges(rs):
    return ", ".join("모든 포트" if r == [0, 65535] else str(r[0]) if r[0] == r[1] else f"{r[0]}-{r[1]}" for r in rs)


def covers(ranges, port):
    return any(lo <= port <= hi for lo, hi in ranges)


def _risky(tier, ranges):
    """이 계층에서 공개하면 안 되는 포트가 들어 있는가."""
    return any(covers(ranges, p) for p in (DB_PORTS | rules.ADMIN)) or tier == "db" and bool(ranges)


def _exposure(tier, name, public, udp, some=(), local=(), what="공개한 TCP 포트", where="내부 주소에만", sure=True):
    """공개한 포트. 다 읽지 못했으면(sure=False) 없다고 적지 않는다."""
    rest = [f"{where} {_ranges(some)}" if some else "", f"이 서버 안에서만 {_ranges(local)}" if local else ""]
    rest = f"({', '.join(filter(None, rest))})" if some or local else ""
    out = [("problem" if _risky(tier, udp) else "info", f"{name}: 모든 주소에 공개한 UDP 포트 {_ranges(udp)}")] if udp else []
    if public:
        out.append(("problem" if _risky(tier, public) else "info", f"{name}: 모든 주소에 {what} {_ranges(public)}{rest}"))
    elif sure:
        out.append(("ok", f"{name}: 모든 주소에 {what} 없음{rest}"))
    elif rest:
        out.append(("info", f"{name}: {rest[1:-1]}"))
    return out


def _caps(x):
    return x["caps"] if "caps" in x else rules.risky_caps(x["cap_add"])


def _rights(name, x):
    return [("problem", f"{name}: 위험한 리눅스 권한 추가({', '.join(_caps(x))})")] * bool(_caps(x)) + [("problem", f"{name}: {t}") for k, t in (("privileged", "서버를 거의 그대로 다룰 수 있는 권한(privileged)"), ("docker_socket", "Docker 소켓이 연결됨"),
                                                     ("host_network", "서버의 네트워크를 그대로 씀(공개 포트가 목록에 나오지 않음)")) if x.get(k)]


def _declared(tier, run, inv, note, chosen):
    """선언 칸. 반환: (줄 목록, 비교에 쓸 사실)."""
    facts = {"compose": None, "sg": None, "some": {"compose": [], "sg": []}, "services": [], "dockerfiles": [], "unsure": {"compose", "sg"} if note else set()}
    if inv is None:
        return ([("unknown", note)] if run else []), facts, "" if run else note
    mine = [x for x in inv["items"] if chosen.get(f"declared:{x['key']}") == tier]
    gone = [k for k, t in chosen.items() if t == tier and k.startswith("declared:") and k not in {f"declared:{x['key']}" for x in inv["items"]}]
    out = [("unknown", f"연결한 선언이 최근 점검에 없음: {k[9:]}") for k in gone]
    for x in mine:
        name = x["name"]
        if x["kind"] in ("compose", "sg"):
            facts[x["kind"]] = (facts[x["kind"]] or []) + x["public"]
            facts["some"][x["kind"]] += x["some"]
            facts["unsure"] |= {x["kind"]} if x["unknown"] else set()
        if x["kind"] == "compose":
            facts["services"].append(x)
            out += _exposure(tier, name, x["public"], x["udp"], x["some"], x["local"], sure=not x["unknown"])
            out += _rights(name, x) + ([("info", f"{name}: 이미지 이름 {x['image']}")] if x["image"] else [])
        elif x["kind"] == "sg":
            out += _exposure(tier, name, x["public"], x["udp"], x["some"], what="연 TCP 포트", where="일부 주소나 다른 보안 그룹에만", sure=not x["unknown"])
        elif x["kind"] == "rds":
            out.append({True: ("problem", f"{name}: 인터넷에서 접속할 수 있게 설정됨"), False: ("ok", f"{name}: 인터넷에 공개하지 않음")}.get(x["public_access"], ("unknown", f"{name}: 공개 여부가 변수라 알 수 없음")))
        elif x["kind"] == "dockerfile":
            facts["dockerfiles"].append(x)
            out.append(("unknown", f"{x['file']}: 실행 사용자를 읽지 못함(변수 등)") if x["user"] == "?" else
                       ("info", f"{x['file']}: " + (f"{x['user']} 사용자로 실행" if x["user"] else "실행 사용자를 지정하지 않음(기반 이미지를 따름, 대개 root)")))
        if x.get("unknown"):
            out.append(("unknown", f"{name}: 변수나 다른 곳에 적힌 부분이 있어 공개 포트를 모두 알 수는 없음"))
    if mine and note:
        out.append(("unknown", note))
    return out, facts, "" if out else "이 계층에 연결한 선언이 없습니다. 아래에서 정하세요" if inv["items"] else \
        "최근 점검한 소스에서 Compose, Terraform, Dockerfile을 찾지 못했습니다. Git 저장소는 커밋한 파일만 읽습니다"


def _external(tier, run, tried, current, moved):
    """외부 칸. 승인하지 않은 항목은 '확인 안 함', 요청했지만 알 수 없는 것은 '확인 못 함'."""
    facts, checks = {}, [c for c, t in site.TIER.items() if t == tier]
    if not run:
        return [], facts, "승인한 주소가 바뀐 뒤로는 확인하지 않았습니다" if moved and not tried else {"refused": "시작 전 확인을 통과하지 못해 확인하지 않았습니다"}.get(tried.status if tried else "", "승인 기록을 만들고 외부 확인을 실행하면 채워집니다")
    rep = run.report
    out = [(x["state"], f"{x['text']}: {x['detail']}") for x in rep["results"] if x["tier"] == tier]
    for x in rep["results"]:
        if x["id"].startswith("port:") and x["tier"] == tier and x["state"] != "unknown":
            facts[int(x["id"][5:])] = x["state"] == "problem"
    if tier == "web" and rep.get("answered"):
        facts[site.site_port(site.urlsplit(rep["url"]))] = True
    note = "이 주소에 연결한 결과입니다. CDN이나 로드밸런서를 거치면 원래 서버의 포트가 아닙니다" if tier != "web" and out else ""
    skipped = [site.CHECKS[c] for c in checks if c not in {x["check"] for x in rep["results"]}]
    if out and run.approval_id != current.id:
        out.append(("unknown", "승인 범위가 바뀐 뒤로는 확인하지 않음"))
    elif out and current.revoked_at:
        out.append(("unknown", "승인을 취소한 뒤로는 확인하지 않음"))
    if out and tried and tried.id != run.id:
        out.append(("unknown", "이 뒤의 시도는 결과를 얻지 못함: " + (tried.error or next((g["detail"] for g in ((tried.report or {}).get("gates") or {}).values() if g["state"] == "fail"), "끝나지 않음"))))
    return out, facts, ("승인 항목에 없어 확인하지 않음: " + ", ".join(skipped)) if skipped else note


def _image(c):
    if not c["image_id"]:
        return None
    return {"index": c["image_id"], "manifest": c["manifest"]} if c["manifest"] else {"config": c["image_id"]}


def _server(tier, reports, chosen, sc):
    """서버 칸. 소유자가 서버에서 모은 자료다."""
    facts, out = {"boxes": [], "public": None, "inner": set(), "box_public": None}, []
    want = [k[7:] for k, t in chosen.items() if t == tier and k.startswith("server:")]
    used = set()
    for key in sorted(want):
        name, _, box = key.partition("/")
        h = reports.get(name)
        if not h:
            out.append(("unknown", f"{name}: 서버 자료가 없음"))
            continue
        used.add(name)
        lost = h.data["not_collected"]
        if not box:
            if h.data["listening"] is None:
                out.append(("unknown", f"{name}: 듣고 있는 포트를 모으지 못함({'; '.join(lost.values()) or '이유 없음'})"))
                continue
            # Docker 설정에 따라 컨테이너가 공개한 포트는 ss에 나오지 않는다
            b = _bind([re.fullmatch(LISTEN, x).groups() for x in h.data["listening"]] + [x for c in h.data["containers"] or [] for x in _open(c)])
            facts["public"], facts["inner"] = (facts["public"] or set()) | b["public"], facts["inner"] | b["inner"]
            hit = b["public"] & DB_PORTS
            if hit:
                out.append(("problem", f"{name}: 모든 주소에서 듣는 DB 포트 {_ports(hit)}"))
            elif tier == "db":
                out.append(("ok", f"{name}: 잘 알려진 DB 포트를 모든 주소에서 듣고 있지 않음"))
            out.append(("info", f"{name}: 모든 주소에서 듣는 TCP 포트 {_ports(b['public']) or '없음'}"))
            if tier == "db" and b["inner"] & DB_PORTS:
                out.append(("info", f"{name}: 내부 주소에서 듣는 DB 포트 {_ports(b['inner'] & DB_PORTS)}"))
            if h.data["containers"] is None and set(lost.values()) - {"명령이 없음"}:
                out.append(("unknown", f"{name}: 컨테이너가 공개한 포트를 모으지 못함"))
            continue
        c = next((c for c in h.data["containers"] or [] if c["name"] == box), None)
        if not c:
            out.append(("unknown", f"{key}: " + ("컨테이너 목록을 모으지 못함(" + "; ".join(lost.values()) + ")" if h.data["containers"] is None else "최근 자료에 없음(멈췄거나 이름이 바뀜)")))
            continue
        b, udp = _bind(_open(c)), _bind(_open(c, "udp"))["public"]
        facts["boxes"].append((name, c))
        if c["host_network"]:  # 공개 포트가 컨테이너에 적히지 않는다
            facts["host_network"] = True
        facts["public"], facts["box_public"], facts["inner"] = (facts["public"] or set()) | b["public"], (facts["box_public"] or set()) | b["public"], facts["inner"] | b["inner"]
        out += [] if c["host_network"] else _exposure(tier, box, *([[p, p] for p in sorted(ps)] for ps in (b["public"], udp, b["inner"], b["local"])))
        out += _rights(box, c) + [("info", f"{box}: {c['user'] or 'root(지정 없음)'} 사용자로 실행")]
        if tier == "app":
            rows = _version(box, c, sc)
            facts["other_version"] = facts.get("other_version") or any(st == "problem" for st, _ in rows)
            out += rows
        if tier == "db":
            out += _neighbours(name, c, h.data["containers"], chosen)
    return out, facts, "" if out else ("이 계층에 연결한 서버나 컨테이너가 없습니다. 아래에서 정하세요" if reports else "서버에서 수집기를 실행하고 결과를 올리면 채워집니다"), used


def _open(c, proto="tcp"):
    """컨테이너가 서버에 공개한 (주소, 포트)."""
    return [(m[1], m[2]) for m in (re.fullmatch(PUB, x) for x in c["published"]) if m[4] == proto]


def _version(box, c, sc):
    """고친 버전이 돌고 있는가: 도는 이미지를 검토 범위의 목표 이미지, 목표 커밋과 견준다."""
    if not sc or not (sc.image or sc.commit):
        return [("unknown", f"{box}: 목표 이미지를 정한 검토 범위가 없어 고친 버전인지 알 수 없음")]
    out = []
    if sc.image:
        # containerd 저장소를 쓰는 예전 Docker는 index 다이제스트를 종류 없이 준다. 값이 같으면 같은 이미지다
        same = True if not c["manifest"] and c["image_id"] in sc.image.values() else J.image_match(_image(c), sc.image) if _image(c) else None
        out.append({True: ("ok", f"{box}: 목표 이미지와 같은 이미지가 돌고 있음"), False: ("problem", f"{box}: 목표 이미지와 다른 이미지가 돌고 있음")}.get(same, ("unknown", f"{box}: 이미지 식별자의 종류가 달라 목표 이미지와 견줄 수 없음")))
    if sc.commit:
        out.append(("unknown", f"{box}: 이미지에 커밋 라벨이 없어 어느 소스인지 알 수 없음") if not c["revision"] else
                   ("ok", f"{box}: 이미지 라벨의 커밋이 목표 커밋과 같음(라벨은 만든 사람의 선언)") if c["revision"] == sc.commit else
                   ("problem", f"{box}: 이미지 라벨의 커밋 {c['revision'][:10]}이 목표 커밋 {sc.commit[:10]}과 다름"))
    return out


def _neighbours(server, c, boxes, chosen):
    """DB 컨테이너와 같은 Docker 네트워크에 있는 컨테이너는 DB에 연결할 수 있다."""
    if c["host_network"]:
        return []  # 서버의 모든 것이 연결할 수 있다. 권한 줄에 문제로 적힌다
    near = [x["name"] for x in boxes if x is not c and (x["host_network"] or (set(x["networks"]) & set(c["networks"])) - {"none"})]
    odd = [n for n in near if chosen.get(f"server:{server}/{n}") not in ("app", "db")]
    if odd:
        return [("problem", f"{c['name']}: app으로 정하지 않은 {', '.join(odd[:8])}도 같은 네트워크에 있거나 서버의 네트워크를 써서 DB에 연결할 수 있음")]
    return [("ok", f"{c['name']}: 같은 네트워크에 " + (f"{', '.join(near[:8])}만 있음" if near else "다른 컨테이너 없음"))]


def _name(image):
    image = image.removeprefix("docker.io/").removeprefix("library/")
    return image if "@" in image or ":" in image.rpartition("/")[2] else image + ":latest"


def _differences(tier, decl, ext, srv):
    """세 자료가 서로 다른 곳. risk는 선언보다 더 열려 있거나 다른 것이 도는 경우, check는 이유를 확인할 것."""
    out, boxes = [], [c for _, c in srv["boxes"]]
    layers = [(name, decl[k], decl["some"][k], k not in decl["unsure"]) for k, name in (("compose", "Compose"), ("sg", "보안 그룹")) if decl[k] is not None]
    for port, is_open in ext.items():
        where = [n for n, r, *_ in layers if covers(r, port)] + (["서버"] if port in (srv["public"] or ()) else [])
        if is_open:
            if some := [n for n, r, sm, _ in layers if covers(sm, port) and not covers(r, port)]:
                out.append(("check", f"선언({', '.join(some)})에는 {port} 포트를 일부 주소에만 여는데 Prism을 실행한 곳에서 연결됩니다. 허용한 주소인지 확인하세요"))
            if closed := [n for n, r, sm, sure in layers if sure and not covers(r, port) and not covers(sm, port)]:
                out.append(("check" if tier == "web" else "risk", f"선언({', '.join(closed)})에는 {port} 포트를 열지 않는데 외부에서 연결됩니다. 선언과 다르게 떠 있거나, 다른 프로그램이나 앞단(CDN, 로드밸런서)이 답한 것입니다"))
            if srv["public"] is not None and port not in srv["public"] | srv["inner"] and not srv.get("host_network"):
                out.append(("check", f"외부에서는 {port} 포트에 연결되지만 서버 자료에는 공개되어 있지 않습니다. 그 뒤에 바뀌었거나 다른 서버가 답하는 것일 수 있습니다"))
        elif where:
            out.append(("check", f"{', '.join(where)}에는 {port} 포트가 열려 있는데 외부에서는 연결되지 않았습니다. 앞의 방화벽만 막고 있을 수 있습니다"))
    if decl["compose"] is not None and srv["box_public"] is not None and not srv.get("host_network"):
        extra = {p for p in srv["box_public"] if not covers(decl["compose"], p)}
        if extra and "compose" not in decl["unsure"]:
            out.append(("risk", f"Compose에는 없는 공개 포트 {_ports(extra)}번이 서버에서 열려 있습니다"))
        lost = [r for r in decl["compose"] if not any(r[0] <= p <= r[1] for p in srv["box_public"])]
        if lost:
            out.append(("check", f"Compose에는 공개한다고 적혔지만 서버에서는 공개되어 있지 않은 포트: {_ranges(lost)}"))
    if decl["services"] and boxes:
        vague = {k for d in decl["services"] for k in d["vague"]}
        if "caps" not in vague and (extra := {x for c in boxes for x in _caps(c)} - {x for d in decl["services"] for x in _caps(d)}):
            out.append(("risk", f"Compose에는 없는 설정이 서버에서 켜져 있습니다: 리눅스 권한 {', '.join(sorted(extra))}"))
        for k, text in (("privileged", "높은 권한(privileged)"), ("docker_socket", "Docker 소켓 연결")):
            if k not in vague and any(c[k] for c in boxes) and not any(x[k] for x in decl["services"]):
                out.append(("risk", f"Compose에는 없는 설정이 서버에서 켜져 있습니다: {text}"))
    if len(decl["services"]) == len(boxes) == 1 and decl["services"][0]["image"] and boxes[0]["image_ref"] and _name(decl["services"][0]["image"]) != _name(boxes[0]["image_ref"]):
        out.append(("check", f"Compose의 이미지 이름은 {decl['services'][0]['image']}, 서버는 {boxes[0]['image_ref']}입니다"))
    # Dockerfile의 사용자는 그 Dockerfile로 만드는 서비스에만 견준다. 사용자를 적지 않은 서비스가 섞이면 누구의 것인지 알 수 없다
    svcs = decl["services"]
    said = svcs if any(x["user"] for x in svcs) else decl["dockerfiles"] if not svcs or len(svcs) == 1 and svcs[0]["built"] else []
    users = {x["user"] or "root" for x in said}
    if users and not {u.split(":")[0] for u in users} & {"?", "root", "0"} and (roots := [c["name"] for c in boxes if (c["user"] or "root").split(":")[0] in ("root", "0")]):
        out.append(("risk", f"선언에는 {', '.join(sorted(users))} 사용자로 실행한다고 적혀 있지만 서버에서는 root로 실행 중입니다: {', '.join(roots)}"))
    if srv.get("other_version"):
        out.insert(0, ("risk", "검토 범위의 목표와 다른 버전이 서버에서 돌고 있습니다"))
    return [{"level": lv, "text": t} for lv, t in sorted(out, key=lambda x: x[0] != "risk")]


def _cell(rows, note, at, by, grade, target):
    states = {st for st, _ in rows}
    state = "unchecked" if not rows else "action" if "problem" in states else "unknown" if states == {"unknown"} else "partial" if "unknown" in states else "seen"
    order = {"problem": 0, "unknown": 1, "ok": 2, "info": 3}
    return {"state": state, "label": COLUMN[state], "items": [{"state": st, "text": t} for st, t in sorted(rows, key=lambda r: order[r[0]])], "note": note,
            "at": at if rows else None, "by": by if rows else None, "grade": grade, "target": target}


def tiers(s, project):
    """web·app·db마다 선언, 외부, 서버에서 본 것을 나란히 놓고 차이를 먼저 적는다. 합격이나 안전은 표시하지 않는다."""
    env = svc.current_env(s, project)
    scan, inv, note = inventory(s, project)
    reports, saved, sc, current = hosts(s, project, env), links(s, project, env), svc.latest_scope(s, project), latest_approval(s, project)
    chosen = saved.links if saved else {}
    runs = s.execute(select(db.SiteRun, db.SiteApproval).join(db.SiteApproval).where(db.SiteRun.project_id == project.id, db.SiteApproval.environment == env,
                                                                                  db.SiteRun.status.not_in(("queued", "running"))).order_by(db.SiteRun.id.desc()).limit(50)).all()
    same = [r for r, ap in runs if all(ap.data.get(k) == current.data.get(k) for k in ("url", "private_ip"))]  # 다른 주소에서 본 것은 지금 사이트의 사실이 아니다
    tried, run = same[0] if same else None, next((r for r in same if r.report and r.report["results"]), None)
    out, times = [], set()
    for key, question in TIERS.items():
        d_rows, d_facts, d_note = _declared(key, scan, inv, note, chosen)
        e_rows, e_facts, e_note = _external(key, run, tried, current, bool(runs) and not same)
        s_rows, s_facts, s_note, used = _server(key, reports, chosen, sc)
        s_at = min((reports[n].at for n in used), key=J.when, default=None)
        cells = {"declared": _cell(d_rows, d_note, scan and scan.finished_at, scan and f"점검한 커밋 {(scan.report['input'].get('commit') or '없음')[:10]}", "측정", "선언"),
                 "external": _cell(e_rows, e_note, run and run.finished_at, run and f"{run.report['url']} ({'내부망에서 봄' if run.report['network'] == 'private' else 'Prism을 실행한 곳에서 봄'})", "측정", "운영"),
                 "server": _cell(s_rows, s_note, s_at, ", ".join(sorted(used)), "도구 결과", "운영")}
        times |= {J.when(c["at"]) for c in cells.values() if c["at"]}
        diff, seen = _differences(key, d_facts, e_facts, s_facts), sum(c["state"] not in ("unchecked", "unknown") for c in cells.values())
        out.append({"key": key, "question": question, "columns": cells, "differences": diff, "note": "" if diff else
                    "견줄 수 있는 내용 안에서는 다른 점을 찾지 못했습니다" if seen > 1 else "두 칸 이상을 채워야 서로 견줄 수 있습니다"})
    items = [{**x, "tier": chosen.get(x["key"])} for x in linkable(s, project, env, (inv or {}).get("items"), reports, chosen)]
    return {"environment": env, "tiers": out, "links": items, "saved": {"at": saved.created_at, "by": saved.created_by} if saved else None,
            "gap": bool(times) and max(times) - min(times) > timedelta(days=1), "private": bool(run and run.report["network"] == "private")}


# ---------------- 화면에 보낼 모양
def approval_view(ap, current, owner):
    u = site.urlsplit(ap.data["url"])
    try:
        site.gate_approval(approved(ap), site.utc())
        problem = None
    except site.Refused as e:
        problem = str(e)
    out = {"id": ap.id, "rev": ap.rev, "environment": ap.environment, **{k: ap.data.get(k) for k in FIELDS}, "created_at": ap.created_at, "created_by": ap.created_by,
           "revoked_at": ap.revoked_at, "revoked_by": ap.revoked_by, "current": bool(current and ap.id == current.id), "problem": "승인을 취소함" if ap.revoked_at else problem}
    if owner:  # 사이트에 올리기 전의 확인 값은 바꿀 수 있는 사람에게만 보인다
        out["proof_file"] = {"url": f"{u.scheme}://{u.netloc}{site.PROOF}", "path": site.PROOF, "body": ap.token}
        out["proof_dns"] = {"name": f"{site.DNS_NAME}.{u.hostname}", "value": site.DNS_VALUE + ap.token}
    return out


def run_view(run, rev):
    rep = run.report or {}
    return {"id": run.uuid, "rev": rev, "status": run.status, "created_at": run.created_at, "finished_at": run.finished_at, "requested_by": run.requested_by,
            "requests": run.requests, "error": run.error, "url": rep.get("url"), "ip": rep.get("ip"), "network": rep.get("network"), "limit": rep.get("limit"),
            "gates": [{"key": k, "name": n, **rep["gates"][k]} for k, n in site.GATES.items()] if rep.get("gates") else [], "results": rep.get("results") or []}


def host_view(h):
    return {"id": h.id, "server": h.server, "environment": h.environment, "at": h.at, "imported_at": h.imported_at, "by": h.by, **h.data,
            "withdrawn": {"at": h.withdrawn_at, "note": h.withdrawn_note} if h.withdrawn_at else None}


CATALOG = {"checks": site.CHECKS, "providers": site.PROVIDERS, "aws_services": site.AWS_SERVICES, "max_requests": site.MAX_REQUESTS,
           "run_labels": {"queued": "대기 중", "running": "확인 중", "ok": "끝남", "partial": "일부 확인 못 함", "refused": "시작 안 함", "failed": "확인 못 함(실행 실패)", "aborted": "중단"}}
