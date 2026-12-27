"""DB 모델. SQLite, 외래 키 강제, WAL. 원본 관측·사람의 해석·계산 결과를 다른 테이블에 두어 서로 덮어쓰지 않는다."""
import json
from datetime import datetime, timezone

from sqlalchemy import (JSON, Boolean, ForeignKey, Integer, String, Text, UniqueConstraint, create_engine, event, inspect)
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from . import config


def utcnow():
    """마이크로초까지 남긴다. 초 단위로 자르면 같은 초에 뒤이어 들어온 기록이 앞 시점의 판정을 바꾼다."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    pw_hash: Mapped[str] = mapped_column(String(255))
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[str] = mapped_column(String(32), default=utcnow)
    disabled_at: Mapped[str | None] = mapped_column(String(32))


class Session(Base):
    __tablename__ = "sessions"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf: Mapped[str] = mapped_column(String(64))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[str] = mapped_column(String(32), default=utcnow)
    expires_at: Mapped[str] = mapped_column(String(32))
    revoked_at: Mapped[str | None] = mapped_column(String(32))


class LoginFailure(Base):
    __tablename__ = "login_failures"
    key: Mapped[str] = mapped_column(String(160), primary_key=True)
    count: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[str | None] = mapped_column(String(32))


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(primary_key=True)
    uuid: Mapped[str] = mapped_column(String(36), unique=True)
    name: Mapped[str] = mapped_column(String(120))
    kind: Mapped[str] = mapped_column(String(16), default="real")  # real | lesson(수업용 예제)
    rule: Mapped[str] = mapped_column(String(40), default="credential-review/2")
    environment: Mapped[str] = mapped_column(String(64), default="production")
    created_at: Mapped[str] = mapped_column(String(32), default=utcnow)
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    archived_at: Mapped[str | None] = mapped_column(String(32))
    restored: Mapped[dict | None] = mapped_column(JSON)  # 백업에서 복원한 프로젝트면 원본의 이름, 백업한 시각과 사람


class Member(Base):
    __tablename__ = "members"
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    role: Mapped[str] = mapped_column(String(16))  # owner | viewer


class Scope(Base):
    """범위 버전. 바꾸면 새 버전을 만든다. 이전 판정은 이전 버전으로 재현한다."""
    __tablename__ = "scopes"
    __table_args__ = (UniqueConstraint("project_id", "rev"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    rev: Mapped[int] = mapped_column(Integer)
    environment: Mapped[str] = mapped_column(String(64))
    commit: Mapped[str | None] = mapped_column(String(80))
    image: Mapped[dict | str | None] = mapped_column(JSON)
    image_label: Mapped[str | None] = mapped_column(String(200))
    instances: Mapped[list] = mapped_column(JSON, default=list)
    not_applicable: Mapped[dict] = mapped_column(JSON, default=dict)
    note: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[str] = mapped_column(String(32), default=utcnow)
    created_by: Mapped[int] = mapped_column(ForeignKey("users.id"))


class Asset(Base):
    """서버 등 자산. 이름으로만 구분하고 IP만으로 합치지 않는다. 계층(web·app·db)은 3티어 비교의 짐작에 쓴다."""
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("project_id", "environment", "name"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    environment: Mapped[str] = mapped_column(String(64))
    name: Mapped[str] = mapped_column(String(120), index=True)
    tier: Mapped[str | None] = mapped_column(String(16))
    address: Mapped[str | None] = mapped_column(String(120))
    created_at: Mapped[str] = mapped_column(String(32), default=utcnow)


class ScanRun(Base):
    __tablename__ = "scan_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    uuid: Mapped[str] = mapped_column(String(36), unique=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued|running|ok|partial|failed|aborted
    requested_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[str] = mapped_column(String(32), default=utcnow)
    finished_at: Mapped[str | None] = mapped_column(String(32))
    request: Mapped[dict] = mapped_column(JSON, default=dict)  # 입력 방법과 이름(경로는 서버가 정한 곳)
    progress: Mapped[dict] = mapped_column(JSON, default=dict)
    report: Mapped[dict | None] = mapped_column(JSON)  # 영역 상태, 입력 요약, 검토 안내, 값 태그(원문 없음)
    error: Mapped[str | None] = mapped_column(Text)


class Finding(Base):
    """같은 문제는 도구·규칙·위치·지문(key)으로 묶는다. 상태는 사람의 해석과 Prism의 재점검 결과다."""
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("project_id", "key"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    key: Mapped[str] = mapped_column(String(600))
    tool: Mapped[str] = mapped_column(String(20))
    rule: Mapped[str] = mapped_column(String(120), index=True)
    area: Mapped[str] = mapped_column(String(20))
    category: Mapped[str] = mapped_column(String(20))
    severity: Mapped[str | None] = mapped_column(String(16))
    data: Mapped[dict] = mapped_column(JSON)  # 정규화한 발견(비밀값은 태그만)
    first_run_id: Mapped[int] = mapped_column(ForeignKey("scan_runs.id"))
    last_run_id: Mapped[int] = mapped_column(ForeignKey("scan_runs.id"))
    status: Mapped[str] = mapped_column(String(20), default="open")  # open|false_positive|accepted|fixed|verified|incomparable
    status_reason: Mapped[str | None] = mapped_column(Text)
    status_by: Mapped[str | None] = mapped_column(String(64))
    status_at: Mapped[str | None] = mapped_column(String(32))
    accept_until: Mapped[str | None] = mapped_column(String(32))


class Sighting(Base):
    __tablename__ = "sightings"
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("scan_runs.id", ondelete="CASCADE"), primary_key=True, index=True)


class Source(Base):
    __tablename__ = "sources"
    __table_args__ = (UniqueConstraint("project_id", "name"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(80))


class Import(Base):
    __tablename__ = "imports"
    id: Mapped[int] = mapped_column(primary_key=True)
    uuid: Mapped[str] = mapped_column(String(36), unique=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id"))
    filename: Mapped[str] = mapped_column(String(255))
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(Integer)
    format: Mapped[str] = mapped_column(String(32))
    imported_at: Mapped[str] = mapped_column(String(32), default=utcnow)
    by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    counts: Mapped[dict] = mapped_column(JSON, default=dict)
    raw_path: Mapped[str | None] = mapped_column(String(255))


class Observation(Base):
    """원본 관측. 추가만 한다. 같은 키·같은 내용이면 출처만 더하고, 내용이 다르면 별도 행으로 남아 충돌이 된다."""
    __tablename__ = "observations"
    __table_args__ = (UniqueConstraint("project_id", "environment", "source_id", "record_id", "content_hash"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    environment: Mapped[str] = mapped_column(String(64))
    source_id: Mapped[int] = mapped_column(ForeignKey("sources.id"))
    record_id: Mapped[str] = mapped_column(String(160), index=True)
    kind: Mapped[str] = mapped_column(String(24))
    grade: Mapped[str] = mapped_column(String(16))  # measured | tool | statement
    target: Mapped[str] = mapped_column(String(16))  # declaration | artifact | runtime | statement | ai
    at: Mapped[str] = mapped_column(String(40))  # 관측 시각(UTC로 정규화)
    imported_at: Mapped[str] = mapped_column(String(32), default=utcnow)  # 반입 시각
    author: Mapped[str | None] = mapped_column(String(64))
    body: Mapped[dict] = mapped_column(JSON)
    content_hash: Mapped[str] = mapped_column(String(64))
    run_id: Mapped[int | None] = mapped_column(ForeignKey("scan_runs.id"))


class Provenance(Base):
    __tablename__ = "provenance"
    id: Mapped[int] = mapped_column(primary_key=True)
    observation_id: Mapped[int] = mapped_column(ForeignKey("observations.id", ondelete="CASCADE"), index=True)
    import_id: Mapped[int | None] = mapped_column(ForeignKey("imports.id", ondelete="CASCADE"))
    run_id: Mapped[int | None] = mapped_column(ForeignKey("scan_runs.id", ondelete="CASCADE"))
    location: Mapped[str] = mapped_column(String(200))  # 파일 행 또는 JSON 경로, 직접 입력, 점검 실행
    submitted_by: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[str] = mapped_column(String(32), default=utcnow)


class Withdrawal(Base):
    """사람이 이유를 적어 관측을 판정에서 뺀다. 관측은 지우지 않는다."""
    __tablename__ = "withdrawals"
    observation_id: Mapped[int] = mapped_column(ForeignKey("observations.id", ondelete="CASCADE"), primary_key=True)
    by: Mapped[str] = mapped_column(String(64))
    reason: Mapped[str] = mapped_column(Text)
    at: Mapped[str] = mapped_column(String(32), default=utcnow)


class Judgment(Base):
    """판정 시점의 스냅숏. 같은 시점으로 다시 계산하면 같은 결과다."""
    __tablename__ = "judgments"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    scope_id: Mapped[int] = mapped_column(ForeignKey("scopes.id"))
    rule: Mapped[str] = mapped_column(String(40))
    as_of: Mapped[str] = mapped_column(String(32))
    trigger: Mapped[str] = mapped_column(String(120))
    result: Mapped[dict] = mapped_column(JSON)


class Decision(Base):
    __tablename__ = "decisions"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    judgment_id: Mapped[int] = mapped_column(ForeignKey("judgments.id"))
    by: Mapped[str] = mapped_column(String(64))
    at: Mapped[str] = mapped_column(String(32), default=utcnow)
    kind: Mapped[str] = mapped_column(String(16))  # approve | hold | comment
    comment: Mapped[str] = mapped_column(Text)


class SiteApproval(Base):
    """배포된 사이트를 확인해도 된다는 승인 기록. 고치지 않고 새 버전을 만든다. 소유 확인 값은 버전마다 새로 만든다."""
    __tablename__ = "site_approvals"
    __table_args__ = (UniqueConstraint("project_id", "rev"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    rev: Mapped[int] = mapped_column(Integer)
    environment: Mapped[str] = mapped_column(String(64))
    data: Mapped[dict] = mapped_column(JSON)  # 주소, 소유자, 승인한 사람, 기간, 항목, 한도, 연락처, 사업자(site.FIELDS)
    token: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[str] = mapped_column(String(32), default=utcnow)
    created_by: Mapped[str] = mapped_column(String(64))
    revoked_at: Mapped[str | None] = mapped_column(String(32))
    revoked_by: Mapped[str | None] = mapped_column(String(64))


class SiteRun(Base):
    """외부 확인 실행 하나. 시작 전 확인에서 멈춘 시도도 남긴다."""
    __tablename__ = "site_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    uuid: Mapped[str] = mapped_column(String(36), unique=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    approval_id: Mapped[int] = mapped_column(ForeignKey("site_approvals.id"))
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued|running|ok|partial|refused|failed|aborted
    policy_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    requested_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[str] = mapped_column(String(32), default=utcnow)
    finished_at: Mapped[str | None] = mapped_column(String(32))
    requests: Mapped[int] = mapped_column(Integer, default=0)
    report: Mapped[dict | None] = mapped_column(JSON)
    error: Mapped[str | None] = mapped_column(Text)


class HostReport(Base):
    """소유자가 서버에서 수집기로 모아 올린 자료. 정해진 칸만 저장하고 원본 파일은 남기지 않는다."""
    __tablename__ = "host_reports"
    __table_args__ = (UniqueConstraint("project_id", "environment", "server", "sha256"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    environment: Mapped[str] = mapped_column(String(64))
    server: Mapped[str] = mapped_column(String(120))
    at: Mapped[str] = mapped_column(String(40))
    imported_at: Mapped[str] = mapped_column(String(32), default=utcnow)
    by: Mapped[str] = mapped_column(String(64))
    sha256: Mapped[str] = mapped_column(String(64))
    data: Mapped[dict] = mapped_column(JSON)
    withdrawn_at: Mapped[str | None] = mapped_column(String(32))
    withdrawn_note: Mapped[str | None] = mapped_column(Text)


class CloudReport(Base):
    """소유자가 클라우드 수집기로 모아 올린 설정. 정해진 칸만 저장하고 원본 파일과 접속 정보는 남기지 않는다. 문제는 저장하지 않고 다시 계산한다."""
    __tablename__ = "cloud_reports"
    __table_args__ = (UniqueConstraint("project_id", "environment", "name", "sha256"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    environment: Mapped[str] = mapped_column(String(64))
    provider: Mapped[str] = mapped_column(String(10))
    name: Mapped[str] = mapped_column(String(120))
    at: Mapped[str] = mapped_column(String(40))
    imported_at: Mapped[str] = mapped_column(String(32), default=utcnow)
    by: Mapped[str] = mapped_column(String(64))
    sha256: Mapped[str] = mapped_column(String(64))
    data: Mapped[dict] = mapped_column(JSON)
    withdrawn_at: Mapped[str | None] = mapped_column(String(32))
    withdrawn_note: Mapped[str | None] = mapped_column(Text)


class TierMap(Base):
    """사람이 정한 연결: 선언, 서버, 컨테이너가 어느 계층(web·app·db)인가. 저장할 때마다 새 행이다."""
    __tablename__ = "tier_maps"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    environment: Mapped[str] = mapped_column(String(64))
    links: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[str] = mapped_column(String(32), default=utcnow)
    created_by: Mapped[str] = mapped_column(String(64))


class ExtRun(Base):
    """다른 도구의 결과 파일(SARIF)을 한 번 넣은 것. Prism이 측정한 발견(findings)과 섞지 않는다. 원본 파일은 남기지 않는다."""
    __tablename__ = "ext_runs"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    tool: Mapped[str] = mapped_column(String(120))
    version: Mapped[str] = mapped_column(String(60))
    ai: Mapped[bool] = mapped_column(Boolean)  # AI가 만든 결과
    commit: Mapped[str | None] = mapped_column(String(64))
    complete: Mapped[bool] = mapped_column(Boolean)  # 도구가 끝까지 실행했다고 적었는가
    filename: Mapped[str] = mapped_column(String(200))
    sha256: Mapped[str] = mapped_column(String(64))
    skipped: Mapped[dict] = mapped_column(JSON)
    blind: Mapped[dict] = mapped_column(JSON, default=dict, server_default="{}")  # 이번 결과에 없지만 '없어짐'으로 볼 수 없는 것: 묶음의 키 → 까닭(outside.BLIND)
    lists: Mapped[bool | None] = mapped_column(Boolean)  # 문제가 나오지 않은 규칙까지, 돌린 규칙을 모두 적었는가
    root: Mapped[str | None] = mapped_column(String(32))  # 파일 위치에서 뗀 폴더(/home/…/shop)의 지문. 다음에 같은 폴더에서 돌렸는지 견준다. 폴더의 이름은 저장하지 않는다
    home: Mapped[str | None] = mapped_column(String(32))  # 어느 자리에서 돌린 결과인가. 같은 폴더에서 돌린 것끼리 같다. '없어짐'은 같은 자리의 결과끼리만 말한다. 0.4.0의 것은 비어 있고 모두 한 자리로 본다
    imported_at: Mapped[str] = mapped_column(String(32), default=utcnow)
    by: Mapped[str] = mapped_column(String(64))
    withdrawn_at: Mapped[str | None] = mapped_column(String(32))
    withdrawn_note: Mapped[str | None] = mapped_column(Text)


class ExtFinding(Base):
    """다른 도구가 적은 문제 하나. 도구·규칙·파일·지문으로 묶는다. 사람이 확인하기 전에는 판정과 할 일에 쓰지 않는다."""
    __tablename__ = "ext_findings"
    __table_args__ = (UniqueConstraint("project_id", "tool", "key"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    tool: Mapped[str] = mapped_column(String(120))
    key: Mapped[str] = mapped_column(String(64))
    data: Mapped[dict] = mapped_column(JSON)
    review: Mapped[str | None] = mapped_column(String(16))  # confirmed | dismissed | resolved. 사람이 정한다
    review_reason: Mapped[str | None] = mapped_column(Text)
    review_by: Mapped[str | None] = mapped_column(String(64))
    review_at: Mapped[str | None] = mapped_column(String(32))


class ExtSighting(Base):
    __tablename__ = "ext_sightings"
    finding_id: Mapped[int] = mapped_column(ForeignKey("ext_findings.id", ondelete="CASCADE"), primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("ext_runs.id", ondelete="CASCADE"), primary_key=True, index=True)
    data: Mapped[dict] = mapped_column(JSON)  # 그 파일이 적은 내용. 잘못 넣은 파일을 제외하면 앞 파일의 내용으로 돌아간다
    was: Mapped[dict | None] = mapped_column(JSON)  # 이 파일 때문에 Prism이 사람의 확인을 되돌렸다면, 그 앞의 확인


class AiLink(Base):
    """AI 프로그램 하나를 프로젝트 하나에 잠시 잇는 토큰(해시만 저장). 만든 사람의 로그인이 끝나면 함께 끝난다."""
    __tablename__ = "ai_links"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    session_id: Mapped[int | None] = mapped_column(ForeignKey("sessions.id", ondelete="SET NULL"))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    client: Mapped[str] = mapped_column(String(80))  # 사람이 적은 AI 프로그램의 이름
    can_write: Mapped[bool] = mapped_column(Boolean, default=False)  # 의견 저장
    created_at: Mapped[str] = mapped_column(String(32), default=utcnow)
    expires_at: Mapped[str] = mapped_column(String(32))
    revoked_at: Mapped[str | None] = mapped_column(String(32))


class AiCall(Base):
    """AI가 무엇을 읽고 무엇을 하려 했는지. 거부한 것도 남긴다."""
    __tablename__ = "ai_calls"
    id: Mapped[int] = mapped_column(primary_key=True)
    link_id: Mapped[int] = mapped_column(ForeignKey("ai_links.id", ondelete="CASCADE"), index=True)
    at: Mapped[str] = mapped_column(String(32), default=utcnow)
    what: Mapped[str] = mapped_column(String(80))
    target: Mapped[str] = mapped_column(String(200))
    refused: Mapped[str | None] = mapped_column(String(200))


class AiOpinion(Base):
    """AI의 의견. 근거 ID를 서버가 확인한 것만 남긴다. 사람이 읽어도 판정과 발견의 상태는 저절로 바뀌지 않는다."""
    __tablename__ = "ai_opinions"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    client: Mapped[str] = mapped_column(String(80))
    asked_by: Mapped[str] = mapped_column(String(64))  # 연결을 만든 사람
    at: Mapped[str] = mapped_column(String(32), default=utcnow)
    text: Mapped[str] = mapped_column(Text)
    evidence: Mapped[dict] = mapped_column(JSON)  # {근거 ID: 그때 내용의 해시}
    review: Mapped[str | None] = mapped_column(String(16))  # useful | wrong
    review_note: Mapped[str | None] = mapped_column(Text)
    review_by: Mapped[str | None] = mapped_column(String(64))
    review_at: Mapped[str | None] = mapped_column(String(32))


class GraphLayout(Base):
    """사람이 옮긴 그래프 배치. 프로젝트마다 하나다."""
    __tablename__ = "graph_layouts"
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    positions: Mapped[dict] = mapped_column(JSON)
    by: Mapped[str] = mapped_column(String(64))
    at: Mapped[str] = mapped_column(String(32))


class Audit(Base):
    __tablename__ = "audit"
    id: Mapped[int] = mapped_column(primary_key=True)
    project_id: Mapped[int | None] = mapped_column(ForeignKey("projects.id", ondelete="SET NULL"), index=True)
    user: Mapped[str | None] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(60))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    at: Mapped[str] = mapped_column(String(32), default=utcnow)


_engine = None
SessionLocal = sessionmaker(expire_on_commit=False)


@event.listens_for(SessionLocal, "before_flush")
def lock(session, *_):
    """쓰기 잠금을 얻은 뒤에 반입·제외 시각을 정한다. 잠금을 기다린 기록이 그 사이 끝난 판정보다 이른 시각을 갖지 않게 한다."""
    session.connection().exec_driver_sql("UPDATE projects SET id = id WHERE 0")


def dump(v):
    """응답으로 다시 내보낼 수 있는 것만 저장한다. NaN이나 짝 없는 유니코드 조각이 한 번 들어오면 그 화면은 계속 열리지 않는다."""
    out = json.dumps(v, ensure_ascii=False, allow_nan=False)
    out.encode()
    return out


def engine():
    global _engine
    if _engine is None:
        config.HOME.mkdir(parents=True, exist_ok=True, mode=0o700)
        _engine = create_engine(f"sqlite:///{config.path('prism.db')}", connect_args={"check_same_thread": False, "timeout": 30},
                                json_serializer=dump, hide_parameters=True)  # 오류 로그에 저장하던 값을 남기지 않는다

        @event.listens_for(_engine, "connect")
        def _pragmas(conn, _):
            c = conn.cursor()
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA busy_timeout=30000")
            c.close()

        SessionLocal.configure(bind=_engine)
    return _engine


def reset():
    """시험용: 데이터 폴더를 바꾼 뒤 엔진을 다시 만든다."""
    global _engine
    if _engine is not None:
        _engine.dispose()
    _engine = None


def migrate():
    """Alembic으로 최신 스키마까지 올린다."""
    from alembic import command
    from alembic.config import Config
    from alembic.script import ScriptDirectory
    from pathlib import Path

    cfg = Config()
    cfg.set_main_option("script_location", str(Path(__file__).parent / "migrations"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{config.path('prism.db')}")
    engine()
    with _engine.begin() as conn:
        old = conn.exec_driver_sql("SELECT version_num FROM alembic_version").scalar() if inspect(conn).has_table("alembic_version") else None
        cfg.attributes["connection"] = conn
        todo = config.path("rewrite.todo")  # 파일을 새로 적는 일이 남았다는 표시. 올린 직후에 꺼져도 다음에 시작할 때 한다
        if old and old != ScriptDirectory.from_config(cfg).get_current_head():
            todo.touch(mode=0o600)
        command.upgrade(cfg, "head")
    with _engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        if todo.exists():  # 올리면서 가린 원문이 파일의 빈 곳이나 옆 파일(-wal)에 남지 않게 새로 적는다
            try:
                conn.exec_driver_sql("VACUUM")
            except OperationalError:  # 디스크가 모자라면 그대로 쓴다. 자료는 바뀌지 않는다
                pass
            conn.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE)")
            todo.unlink(missing_ok=True)
