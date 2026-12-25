"""실제 클라우드와 클러스터의 모습(Phase 3B·3C): 소유자가 수집기(collect_cloud.py)로 모아 올린 설정을 읽어 문제를 계산하고, 앞 자료와 견주고, Terraform 선언과 견준다.
Prism은 클라우드에 접속하지 않고 접속 정보를 받지 않는다. 저장하는 것은 자료뿐이고 문제는 볼 때마다 규칙으로 다시 계산한다.
보지 못한 것을 '문제 없음'으로 세지 않는다: 규칙마다 답은 문제(True), 아님(False), 확인 못 함(None) 셋이다."""
import hashlib
import json
import re
from bisect import bisect_left
from datetime import timedelta

from sqlalchemy import select

from . import collect_cloud, db, deploy, importer, judge as J, rules, service as svc

Problem = svc.Problem
LIMIT = 5 << 20
NAME, SG = collect_cloud.NAME, r"sg-[0-9a-f]{8,20}"
OPENED = [("tcp|udp|all", 65535, 65535)]
WALL = {"open": OPENED, "listed": OPENED, "others": 10000}  # 방화벽 규칙 묶음: 모든 주소에 연 포트, 내용을 읽지 않은 목록에 연 포트, 정한 곳에만 연 규칙의 수
DATA = ("account", "region", "found", "cut", "not_collected")
PROVIDERS, TOOL = {"aws": "AWS", "k8s": "Kubernetes", "ncp": "네이버 클라우드"}, collect_cloud.TOOL
KUBE, ACG = collect_cloud.KUBE, r"\d{1,20}"


def BLOCK(v):
    """공개 차단 설정: 없음(None은 못 읽음, 빈 목록은 설정하지 않음)이나 넷."""
    return v is None or isinstance(v, list) and len(v) in (0, 4) and all(isinstance(x, bool) for x in v)


# 수집기가 만드는 모양. str은 정규식, 숫자는 최댓값, (None, x)는 비어 있을 수 있음, [x]는 목록, 그 밖의 (a, b)는 칸 수가 정해진 목록
SHAPES = {"aws": {
    "groups": (None, [{"id": SG, "name": (None, NAME), **WALL}]),
    "servers": (None, [{"id": r"i-[0-9a-f]{8,20}", "name": (None, NAME), "running": bool, "public": bool, "groups": [SG], "imds": (None, "v1|v2|off")}]),
    "databases": (None, [{"id": r"[A-Za-z][\w-]{0,62}", "engine": (None, r"[\w-]{1,40}"), "port": (None, 65535), "public": (None, bool), "encrypted": (None, bool), "backup_days": (None, 100), "replica": bool, "groups": [SG]}]),
    "buckets": (None, [{"name": r"[a-zA-Z0-9][\w.-]{1,254}", "block": BLOCK, "policy_public": (None, bool), "acl_public": (None, bool)}]),
    "account": {"mfa": (None, bool), "root_keys": (None, bool), "root_password": (None, bool), "block": BLOCK},
    "trails": (None, [{"name": (None, r"[\w.-]{1,128}"), "logging": (None, bool)}]),
}, "k8s": {
    "workloads": (None, [{"ns": KUBE, "kind": r"[A-Za-z]{1,60}", "name": KUBE, "pods": 100000, "root": "root|maybe|no", "escalate": bool, "privileged": bool,
                          "caps": ["|".join(collect_cloud.RISKY)], "host": ["network|pid|ipc"], "host_paths": [r"[\w./-]{1,200}"], "host_ports": [65535], "plain_secrets": [r"[A-Za-z_][\w.-]{0,127}"], "isolated": (None, bool)}]),
    "services": (None, [{"ns": KUBE, "name": KUBE, "type": (None, r"[A-Za-z]{1,40}"), "ports": [65535], "unsure": bool, "node_port": bool, "reach": "public|private|unknown", "limited": bool}]),
    "ingresses": (None, [{"ns": KUBE, "name": KUBE, "tls": bool}]),
    "namespaces": (None, [{"name": KUBE, "enforce": (None, "privileged|baseline|restricted")}]),
    "bindings": (None, [{"ns": (None, KUBE), "name": r"[\w.:-]{1,253}", "role": r"[\w.:-]{1,253}", "accounts": [f"{KUBE}/{KUBE}"], "wide": [r"system:[a-z0-9:-]{1,90}"], "others": 10000}]),
}, "ncp": {
    "groups": (None, [{"id": ACG, "name": (None, NAME), **WALL, "open": (None, OPENED)}]),  # 규칙은 묶음마다 따로 읽어, 일부만 읽지 못할 수 있다
    "servers": (None, [{"id": ACG, "name": (None, NAME), "running": bool, "public": (None, bool), "groups": (None, [ACG])}]),
    "databases": (None, [{"id": ACG, "name": (None, NAME), "port": (None, 65535), "backup": (None, bool), "public_subnet": (None, bool), "groups": [ACG]}]),
}}
WHERE = {"aws": (r"x{8}\d{4}", r"[a-z]{2}(-[a-z]+)+-\d"), "k8s": ("[0-9a-f]{8}|unknown", "cluster"), "ncp": ("-", "KR|SGN|JPN")}  # 계정과 리전의 모양. 클러스터는 kube-system의 uid 앞 8자
POLICIES = {"aws-read.json": "AWS 읽기 권한(IAM 정책)", "aws-trust.json": "AWS 임시 역할의 신뢰 정책 예(External ID)", "k8s-read.yaml": "Kubernetes 읽기 권한(ClusterRole)", "ncp-read.json": "네이버 클라우드 읽기 권한(Sub Account 정책)"}
PLACE = {"aws": "계정 {account}, 리전 {region}", "k8s": "클러스터 {account}", "ncp": "리전 {region}"}
AGAIN = "고친 뒤 수집기를 다시 실행해 올리세요. 같은 계정의 앞 자료와 비교해 고쳐졌는지 보여 줍니다."
# 규칙: (심각도, 어느 자료로 보는가, 제목, 왜 문제인가, 어떻게 고치나)
RULES = {
    "cloud-firewall-open": ("CRITICAL", "groups", "DB나 관리 포트가 모든 주소에 열린 방화벽 규칙", "누구나 DB나 관리 화면에 연결을 시도할 수 있어 비밀번호 추측과 알려진 취약점 공격을 받습니다.",
                            "DB 포트는 app 서버의 보안 그룹에서만, 관리 포트는 정한 주소에서만 열거나 Session Manager 같은 관리 접속을 쓰세요."),
    "aws-rds-public": ("HIGH", "databases", "인터넷에서 닿는 주소를 가진 RDS", "Publicly accessible이 켜진 DB는 공인 주소를 가집니다. 보안 그룹 하나만 잘못 열어도 바로 노출됩니다.", "RDS의 퍼블릭 액세스를 끄고 app 서버와 같은 VPC에서만 쓰세요."),
    "aws-rds-plain": ("MEDIUM", "databases", "저장소를 암호화하지 않은 RDS", "디스크나 스냅숏이 새면 내용이 그대로 읽힙니다.", "이미 만든 DB는 켤 수 없습니다. 스냅숏을 암호화해 복사하고 그것으로 새 DB를 만드세요."),
    "aws-rds-no-backup": ("MEDIUM", "databases", "자동 백업을 끈 RDS", "실수로 지우거나 랜섬웨어를 만나면 되돌릴 시점이 없습니다.", "백업 보존 기간을 1일 이상으로 정하고 복원도 한 번 해 보세요."),
    "aws-imdsv1": ("MEDIUM", "servers", "IMDSv1을 허용하는 EC2", "앱의 SSRF 취약점 하나로 서버에 붙은 IAM 역할의 임시 키를 가져갈 수 있습니다.", "메타데이터 옵션에서 IMDSv2를 필수(HttpTokens=required)로 바꾸세요. 옛 SDK를 쓰는 앱이 있는지 먼저 확인하세요."),
    "aws-s3-public": ("HIGH", "buckets", "누구나 읽을 수 있게 공개된 S3 버킷", "버킷 정책이나 ACL이 모든 사람에게 열려 있습니다. 올려 둔 파일이 밖에서 읽힐 수 있습니다.", "공개할 까닭이 없으면 퍼블릭 액세스 차단을 모두 켜세요. 버킷만 비공개로 바꾸면 파일마다 따로 준 공개 설정은 남을 수 있습니다. 일부러 공개한 버킷이면 공개할 파일만 들어 있는지 확인하세요."),
    "aws-s3-no-guard": ("LOW", "buckets", "실수로 공개하는 것을 막지 않는 S3 버킷", "지금은 공개되어 있지 않아도 정책이나 ACL을 한 번 잘못 적으면 바로 공개됩니다.", "버킷이나 계정의 퍼블릭 액세스 차단 네 가지를 모두 켜세요."),
    "aws-root-mfa": ("HIGH", "account", "루트 사용자에 MFA가 없음", "루트의 비밀번호가 새면 계정 전체를 빼앗깁니다.", "루트로 로그인해 MFA를 등록하고, 평소에는 루트를 쓰지 마세요."),
    "aws-root-key": ("HIGH", "account", "루트 사용자의 액세스 키가 있음", "루트 키는 권한을 줄일 수 없습니다. 새면 계정 전체를 빼앗깁니다.", "키를 쓰는 곳을 IAM 역할로 바꾸고 루트 키를 지우세요."),
    "k8s-service-open": ("CRITICAL", "services", "DB나 관리 포트를 클러스터 밖에 연 Service", "LoadBalancer나 NodePort로 연 DB와 관리 포트는 클러스터 밖에서 연결을 시도할 수 있습니다.", "Service의 type을 ClusterIP로 바꾸세요. 꼭 밖에서 써야 하면 loadBalancerSourceRanges로 정한 주소만 허용하고, 노드에 함께 열리는 포트도 allocateLoadBalancerNodePorts: false로 막으세요. 이미 열린 nodePort는 따로 지워야 합니다."),
    "k8s-host-access": ("HIGH", "workloads", "노드를 빼앗길 수 있는 권한으로 도는 파드", "privileged, 노드의 폴더나 네트워크 연결, 위험한 리눅스 권한은 앱 하나가 뚫렸을 때 노드 전체로 번지게 합니다.", "꼭 필요한지 확인하고 지우세요. 로그나 볼륨은 hostPath 대신 PersistentVolume이나 표준 출력을 쓰세요."),
    "k8s-wide-binding": ("CRITICAL", "bindings", "너무 넓게 준 클러스터 권한(RBAC)", "로그인하지 않은 사람이나 모든 계정, 앱의 서비스 계정에 관리자 권한을 주면 하나만 새도 클러스터를 빼앗깁니다.", "이 바인딩을 지우고, 앱에 필요한 자원과 동작만 적은 Role을 만들어 주세요."),
    "k8s-plain-secret": ("MEDIUM", "workloads", "비밀값을 파드 설정에 그대로 적음", "파드 설정을 볼 수 있는 모든 사람과 매니페스트 저장소에 비밀값이 드러납니다. 이름만 확인했고 값은 가져오지 않았습니다.", "Secret을 만들어 secretKeyRef로 넣고, 드러난 값은 새 값으로 바꾸세요."),
    "k8s-open-network": ("MEDIUM", "workloads", "들어오는 연결을 막는 NetworkPolicy가 없는 파드", "정책이 고르지 않은 파드는 클러스터 안의 모든 파드에서 연결할 수 있습니다. 앱 하나가 뚫리면 DB까지 바로 닿습니다.", "네임스페이스에 들어오는 연결을 모두 막는 정책을 먼저 두고, 필요한 연결만 허용하세요. 쓰는 CNI가 NetworkPolicy를 지원하는지도 확인하세요."),
    "k8s-no-guard": ("LOW", "workloads", "root 실행이나 권한 상승을 막지 않은 파드", "컨테이너 안에서 root로 돌거나 권한을 올릴 수 있으면 다른 취약점의 피해가 커집니다.", "securityContext에 runAsNonRoot: true와 allowPrivilegeEscalation: false를 적으세요."),
    "k8s-no-pod-security": ("LOW", "namespaces", "위험한 파드를 막는 기준이 없는 네임스페이스", "privileged 같은 위험한 설정의 파드도 그대로 만들어집니다.", "네임스페이스에 pod-security.kubernetes.io/enforce: baseline(가능하면 restricted) 라벨을 붙이세요."),
    "k8s-ingress-plain": ("LOW", "ingresses", "HTTPS 설정이 없는 Ingress", "암호화하지 않은 HTTP로만 받으면 로그인 정보가 중간에서 읽힐 수 있습니다.", "spec.tls에 인증서를 넣으세요. 앞의 로드밸런서나 CDN이 HTTPS를 맡는다면 그대로 두어도 됩니다."),
    "ncp-db-no-backup": ("MEDIUM", "databases", "자동 백업을 끈 Cloud DB", "실수로 지우거나 랜섬웨어를 만나면 되돌릴 시점이 없습니다.", "Backup 설정을 켜고 보관 기간을 정한 뒤 복원도 한 번 해 보세요."),
    "ncp-db-public-subnet": ("LOW", "databases", "Public Subnet에 둔 Cloud DB", "공인 도메인은 Public Subnet의 DB에만 붙일 수 있습니다. 붙이면 인터넷에서 바로 닿습니다. 지금 붙어 있는지는 이 자료로 알 수 없습니다.", "콘솔에서 Public 도메인이 붙어 있는지 확인하세요. 새로 만들 때는 Private Subnet에 두세요."),
    "aws-no-trail": ("MEDIUM", "trails", "기록 중인 CloudTrail 추적이 없음", "사고가 났을 때 누가 무엇을 했는지 90일보다 오래된 기록을 볼 수 없습니다.", "모든 리전을 기록하는 추적을 하나 만들고 기록이 켜져 있는지 확인하세요."),
}
UNSEEN = {
    "aws": "로드밸런서, S3에 올린 파일마다 따로 준 공개 설정(객체 ACL), 네트워크 ACL과 라우팅, UDP로 연 포트의 위험, IAM 사용자와 정책의 내용, 다른 리전과 다른 서비스는 보지 않습니다. 보안 그룹이 열려 있어도 다른 곳에서 막혔을 수 있고, 여기에 없다고 안전한 것도 아닙니다.",
    "k8s": "kube-system 등 클러스터가 스스로 쓰는 네임스페이스, 이미지 안의 취약점, 직접 만든 역할의 내용, Secret과 ConfigMap, 노드와 방화벽의 설정, Calico나 Cilium이 따로 두는 정책은 보지 않습니다. 환경 변수의 비밀값은 이름과 주소 모양으로만 찾아서, 평범한 이름에 넣은 것은 놓칠 수 있습니다. NetworkPolicy가 있어도 쓰는 CNI가 지원하지 않으면 막지 않습니다.",
    "ncp": "로드밸런서, 네트워크 ACL, Object Storage, MySQL 말고 다른 DB, Kubernetes 서비스, 서브 계정과 권한, 다른 리전과 Classic 환경은 보지 않습니다. ACG가 열려 있어도 다른 곳에서 막혔을 수 있고, 여기에 없다고 안전한 것도 아닙니다.",
}
GLOBAL = ("buckets", "account")  # AWS에서 리전과 상관없이 계정에 하나인 것
FIX = {("ncp", "cloud-firewall-open"): "DB 포트는 app 서버의 ACG에서만, 관리 포트는 사무실이나 VPN처럼 정한 주소에서만 열거나 SSL VPN을 거쳐 접속하세요."}
LOWER = {"CRITICAL": "HIGH", "HIGH": "MEDIUM", "MEDIUM": "LOW", "LOW": "LOW"}


# ---------------- 읽기
def fits(v, spec):
    """값이 정해진 모양인가. 모르는 칸이 하나라도 있으면 아니다."""
    if isinstance(spec, str):
        return isinstance(v, str) and bool(re.fullmatch(spec, v))
    if spec is bool:
        return isinstance(v, bool)
    if callable(spec):
        return spec(v)
    if isinstance(spec, int):
        return type(v) is int and 0 <= v <= spec
    if isinstance(spec, dict):
        return isinstance(v, dict) and set(v) == set(spec) and all(fits(v[k], x) for k, x in spec.items())
    if isinstance(spec, list):
        return isinstance(v, list) and len(v) <= collect_cloud.MAX and all(fits(x, spec[0]) for x in v)
    if spec[0] is None:
        return v is None or fits(v, spec[1])
    return isinstance(v, list) and len(v) == len(spec) and all(map(fits, v, spec))


def parse(raw):
    """수집기가 만든 파일인지 칸마다 확인한다. 모양이 다른 값은 접속 정보일 수 있어 파일 전체를 받지 않고, 무엇이 들어 있었는지도 되돌려 주지 않는다."""
    def no(why):
        raise Problem(f"클라우드 자료를 받지 않았습니다: {why}")

    try:
        doc = json.loads(importer._text(raw), object_pairs_hook=importer._once)
    except (ValueError, RecursionError) as e:
        if isinstance(e, Problem):
            raise
        no("JSON 형식이 아닙니다")
    kind = doc.get("provider") if isinstance(doc, dict) else None
    if not isinstance(doc, dict) or doc.get("schema") != "prism.cloud/1" or not isinstance(kind, str) or kind not in SHAPES:
        no("Prism 수집기(prism.cloud/1)가 만든 파일이 아닙니다")
    if set(doc) != {"schema", "provider", "at", "commands", *DATA}:
        no("수집기가 만들지 않는 칸이 있거나 빠졌습니다")
    at = J.when(doc["at"])
    if not at:
        no("모은 시각(at)에 시간대가 없거나 형식이 틀립니다")
    if at > J.when(svc.now()) + timedelta(minutes=2):  # 두 컴퓨터의 시계가 조금 다른 것은 받는다
        no("모은 시각이 미래입니다. 수집한 컴퓨터의 시계를 확인하세요")
    if not isinstance(doc["commands"], list) or not all(isinstance(c, str) for c in doc["commands"]) or not set(doc["commands"]) <= _shown(kind):
        no("수집기가 실행하지 않는 명령이 적혀 있습니다")
    data = {k: doc[k] for k in DATA}
    if why := wrong(kind, data):
        no(why)
    return at.isoformat(), kind, tidied(data)


def tidied(data):
    """고친 파일이나 예전 수집기의 파일에 남은 사람 이름과 주소를 가린다."""
    for x in (x for k in ("groups", "servers", "databases") for x in data["found"].get(k) or [] if x.get("name")):
        x["name"] = collect_cloud.tidy(x["name"])
    for x in data["found"].get("workloads") or []:
        x["host_paths"] = sorted({collect_cloud.home(p) for p in x["host_paths"]})
    cover = lambda v: collect_cloud.tidy(v).replace("[가림]", "xxxxxxxx") if isinstance(v, str) else v  # noqa: E731
    for x in (x for k in ("workloads", "services", "ingresses", "namespaces", "bindings") for x in data["found"].get(k) or []):  # 0.4.0의 수집기는 이름을 덜 가렸다. 그대로 두면 같은 것이 고쳐지고 새로 생긴 것으로 보인다
        x.update({k: cover(x[k]) for k in ("ns", "name", "role") if k in x}, **({"accounts": sorted(set(map(cover, x["accounts"])))} if isinstance(x.get("accounts"), list) else {}))
    return data


def _shown(kind):
    return {f"{TOOL[kind]} {c}" for c in collect_cloud.COMMANDS[kind].values()}


def wrong(kind, data):
    """저장할 자료가 정해진 모양이 아닌 이유. 맞으면 None. 백업에서 복원할 때도 같은 검사를 지난다."""
    if kind not in SHAPES or not isinstance(data, dict) or set(data) != set(DATA):
        return "수집기가 만들지 않는 칸이 있거나 빠졌습니다"
    if not fits([data["account"], data["region"]], WHERE[kind]):
        return "계정이나 리전의 형식이 다릅니다. 계정 번호는 뒤 네 자리만 있어야 합니다"
    lost, found = data["not_collected"], data["found"]
    if not isinstance(lost, dict) or not set(lost) <= _shown(kind) or not all(fits(v, r"[가-힣 ]{1,40}") for v in lost.values()):
        return "모으지 못한 이유의 형식이 다릅니다"
    if not fits(data["cut"], ["|".join(SHAPES[kind])]):
        return "다 적지 못한 종류의 형식이 다릅니다"
    if not isinstance(found, dict) or set(found) != set(SHAPES[kind]):
        return "수집기가 만들지 않는 칸이 있거나 빠졌습니다"
    return next((f"{k}에 정해진 모양이 아닌 값이 있습니다. 접속 정보나 비밀값이 섞였는지 확인하세요" for k, spec in SHAPES[kind].items() if not fits(found[k], spec)), None)


def add(s, project, user, name, raw, save):
    """save가 아니면 무엇이 저장되고 어떤 문제가 보이는지만 보여 준다."""
    if project.kind != "real":
        raise Problem("수업용 예제 프로젝트에는 실제 클라우드의 자료를 넣지 않습니다")
    name = (name or "").strip()
    if not re.fullmatch(deploy.LABEL, name):
        raise Problem("어느 계정이나 클러스터의 자료인지 이름을 적으세요(/ 는 쓸 수 없습니다)")
    at, provider, data = parse(raw)
    env, sha = svc.current_env(s, project), hashlib.sha256(raw).hexdigest()
    same = select(db.CloudReport).where(db.CloudReport.project_id == project.id, db.CloudReport.environment == env, db.CloudReport.name == name)
    if old := s.scalar(same.where(db.CloudReport.sha256 == sha)):
        raise Problem("제외한 자료와 같은 파일입니다. 다시 모으세요" if old.withdrawn_at else "이미 넣은 파일입니다")
    row = db.CloudReport(project_id=project.id, environment=env, provider=provider, name=name, at=at, by=user.username, sha256=sha, data=data)
    before = [r for r in s.scalars(same) if not r.withdrawn_at and J.when(r.at) < J.when(at) and _place(r) == _place(row)]
    streams = _streams([*before, row])  # 넣는 자료가 가장 늦어 맨 앞의 묶음에 있다
    view = _account(streams[0], None, alone=len(streams) == 1)
    if save:
        s.add(row)
        svc.audit(s, project, user, "cloud.add", provider=provider, name=name, at=at)
    return {"saved": bool(save), "environment": env, **view}


def withdraw(s, project, user, report_id, reason):
    r = s.get(db.CloudReport, report_id)
    if not r or r.project_id != project.id:
        raise Problem("클라우드 자료를 찾을 수 없음")
    if not (reason or "").strip():
        raise Problem("제외 이유를 적어야 합니다")
    if not r.withdrawn_at:
        r.withdrawn_at, r.withdrawn_note = svc.now(), f"{reason.strip()[:500]} ({user.username})"
        svc.audit(s, project, user, "cloud.withdraw", name=r.name, reason=reason[:500])


# ---------------- 규칙
def _not(v):
    return None if v is None else not v


def _any(*vs):
    """하나라도 참이면 참이고, 참이 없는데 모르는 것이 있으면 모른다."""
    return True if True in vs else None if None in vs else False


def _all(*vs):
    return _not(_any(*map(_not, vs)))


def _ports(opened, wanted):
    return sorted({p for kind, lo, hi in opened or [] if kind != "udp" for p in wanted if lo <= p <= hi})


LOWEST = 1150  # RDS가 쓸 수 있는 가장 작은 포트. 이보다 작은 웹 포트는 DB의 것일 수 없다


def _walls(groups, users, known, databases, listed, cut):
    """방화벽 규칙 묶음마다: 모든 주소에 연 포트 가운데 DB와 관리 포트. users는 묶음을 쓰는 (이름, 공인 주소가 있는가). known은 쓰는 곳을 모두 보았는가.
    databases는 붙은 DB가 실제로 쓰는 포트를 알려 준다(3306이 아닌 포트에서 도는 DB). listed는 내용을 읽지 못한 규칙의 설명."""
    real, all_dim = {}, databases is None or "databases" in cut  # DB를 다 보지 못했으면, 열린 포트가 DB의 것이 아니라고 할 수 없다
    dim = {g for d in databases or [] if not d["port"] for g in d["groups"]}
    for d in databases or []:
        for g in d["groups"] if d["port"] else ():
            real.setdefault(g, set()).add(d["port"])
    for g in groups or []:
        if g["open"] is None:
            yield "cloud-firewall-open", g["id"], g["name"] or g["id"], None, "규칙을 읽지 못함", None
            continue
        mine = rules.DB | real.get(g["id"], set())
        db_, admin, every = _ports(g["open"], mine), _ports(g["open"], rules.ADMIN - mine), any(k != "udp" and lo <= 1 and hi == 65535 for k, lo, hi in g["open"])
        near = users.get(g["id"], [])
        out, maybe = [n for n, public in near if public], [n for n, public in near if public is None]
        text = "모든 포트" if every else ", ".join([f"DB 포트 {p}" for p in db_[:8]] + [f"관리 포트 {p}" for p in admin[:8]])
        where = f"공인 주소가 있는 {', '.join(out[:5])}에 붙어 있음" if out else f"공인 주소가 있는지 모르는 {', '.join(maybe[:5])}에 붙어 있음" if maybe else "어디에 붙었는지 확인 못 함" if not known else \
            f"붙은 곳({', '.join(n for n, _ in near[:5])})에 공인 주소가 없음" if near else "서버와 DB에 붙어 있지 않음(로드밸런서 등은 보지 않음)"
        bad, level = bool(db_ or admin), "CRITICAL" if db_ else "HIGH"
        vague = not bad and bool(_ports(g["listed"], mine | rules.ADMIN))
        odd = [] if bad or not (all_dim or g["id"] in dim) else [f"{lo}" if lo == hi else f"{lo}-{hi}" for k, lo, hi in g["open"] if k != "udp" and hi >= LOWEST]
        yield ("cloud-firewall-open", g["id"], g["name"] or g["id"], True if bad else None if vague or odd else False,
               f"{text}: {where}" if bad else f"모든 주소에 연 포트 {', '.join(odd[:5])}이 DB의 것인지 알 수 없음(DB가 쓰는 포트를 읽지 못함)" if odd else listed if vague else "", level if out or maybe or not known else LOWER[level])


def _aws(f, cut):
    users = {}
    for x, name, public in [(i, f"EC2 {i['name'] or i['id']}", i["public"]) for i in f["servers"] or []] + [(d, f"RDS {d['id']}", d["public"]) for d in f["databases"] or []]:
        for g in x["groups"]:
            users.setdefault(g, []).append((name, public))
    yield from _walls(f["groups"], users, all(f[k] is not None and k not in cut for k in ("servers", "databases")), f["databases"], "접두사 목록으로 연 규칙은 목록의 내용을 읽지 않음", cut)
    walls = {g["id"]: g for g in f["groups"] or []}
    for d in f["databases"] or []:
        wide = d["port"] and any(_ports(walls[g]["open"], {d["port"]}) for g in d["groups"] if g in walls)
        yield "aws-rds-public", d["id"], d["id"], d["public"], "보안 그룹도 이 DB의 포트를 모든 주소에 열어 둠" if wide else "", "CRITICAL" if wide else None
        yield "aws-rds-plain", d["id"], d["id"], None if d["encrypted"] is None else not d["encrypted"], "", None
        if not d["replica"]:  # 읽기 복제본은 원본에서 백업한다
            yield "aws-rds-no-backup", d["id"], d["id"], None if d["backup_days"] is None else d["backup_days"] == 0, "", None
    for i in f["servers"] or []:
        yield "aws-imdsv1", i["id"], i["name"] or i["id"], None if i["imds"] is None else i["imds"] == "v1", "", None
    a = f["account"]
    for b in f["buckets"] or []:
        # 계정과 버킷의 설정 가운데 더 막는 쪽이 적용된다. 한쪽을 읽지 못했고 다른 쪽이 막지 않으면 알 수 없다
        _, ignore_acl, _, limit_policy = guards = [_any(*(None if x is None else bool(x) and x[i] for x in (a["block"], b["block"]))) for i in range(4)]
        by_policy, by_acl = _all(b["policy_public"], _not(limit_policy)), _all(b["acl_public"], _not(ignore_acl))
        public = _any(by_policy, by_acl)
        yield "aws-s3-public", b["name"], b["name"], public, "버킷 정책으로 공개됨" if by_policy else "ACL로 공개됨" if by_acl else "", None
        yield "aws-s3-no-guard", b["name"], b["name"], _not(_all(*guards)), "", None
    yield "aws-root-mfa", "root", "루트 사용자", False if a["root_password"] is False else _not(a["mfa"]), "", None
    yield "aws-root-key", "root", "루트 사용자", a["root_keys"], "", None
    if f["trails"] is not None:
        on = [t["logging"] for t in f["trails"]]
        yield "aws-no-trail", "trail", "이 리전", False if True in on else None if None in on else True, "" if True in on else "기록 상태를 읽지 못했거나, 이벤트를 직접 고른 추적이라 관리 기록이 남는지 알 수 없음" if None in on else "추적은 있지만 기록이 꺼져 있음" if on else "추적이 하나도 없음", None


SENSITIVE = r"/|/etc.*|/root.*|/home.*|/proc.*|/sys.*|/dev|/boot.*|/var|/var/lib|/var/lib/(kubelet|docker|containerd|etcd).*|/run|/var/run|.*/(docker|containerd|crio|cri-dockerd)\.sock|/run/containerd.*|/var/run/docker.*"
ADMINS = ("cluster-admin", "admin", "edit")


def _k8s(f, cut):
    for x in f["services"] or []:
        name, dbs, admin = f"{x['ns']}/{x['name']}", sorted(set(x["ports"]) & rules.DB), sorted(set(x["ports"]) & rules.ADMIN)
        guarded = x["type"] == "LoadBalancer" and (x["limited"] or x["reach"] == "private")  # 로드밸런서는 막았어도 노드의 포트가 남아 있을 수 있다
        out = x["type"] in ("LoadBalancer", "NodePort", "ExternalIP") and (not guarded or x["node_port"])
        level = "CRITICAL" if dbs else "HIGH"
        how = {"LoadBalancer": "로드밸런서는 제한했지만 모든 노드의 주소에도 열림(nodePort. 노드의 방화벽은 보지 않음)"} if guarded else {"LoadBalancer": "로드밸런서로 열었고 " + ("공인 주소가 있음" if x["reach"] == "public" else "주소가 공인인지는 확인 못 함"), "NodePort": "모든 노드의 주소에 열림(노드의 방화벽은 보지 않음)", "ExternalIP": "externalIPs로 열림"}
        yield ("k8s-service-open", name, name, bool(dbs or admin) or (None if x["unsure"] else False) if out else False, f"{', '.join([f'DB 포트 {p}' for p in dbs[:8]] + [f'관리 포트 {p}' for p in admin[:8]])}: {how.get(x['type'])}" if out and (dbs or admin) else "이름으로 적은 포트의 번호를 파드에서 찾지 못함" if out and x["unsure"] else "",
               level if x["reach"] == "public" and not guarded else LOWER[level])
    open_ns = {}
    for x in f["workloads"] or []:
        rid, name = f"{x['ns']}/{x['kind']}/{x['name']}", f"{x['ns']}/{x['name']} ({x['kind']})"
        paths = [p for p in x["host_paths"] if re.fullmatch(SENSITIVE, p.rstrip("/") or "/")]
        heavy = ["privileged"] * x["privileged"] + [f"노드의 {p} 연결" for p in paths[:5]] + [f"리눅스 권한 {c}" for c in x["caps"] if c in collect_cloud.HEAVY]
        light = [{"network": "노드의 네트워크 공유", "pid": "노드의 PID 공유", "ipc": "노드의 IPC 공유"}[h] for h in x["host"]] + [f"노드의 {p} 연결" for p in x["host_paths"] if p not in paths][:5] + [f"리눅스 권한 {c}" for c in x["caps"] if c not in collect_cloud.HEAVY] + [f"노드의 {p} 포트로 열림" for p in x["host_ports"][:5]]
        yield "k8s-host-access", rid, name, bool(heavy or light), ", ".join(heavy + light), "HIGH" if heavy else "MEDIUM"
        yield "k8s-plain-secret", rid, name, bool(x["plain_secrets"]), "환경 변수 " + ", ".join(x["plain_secrets"][:8]) if x["plain_secrets"] else "", None
        weak = {"root": ["root로 실행한다고 적음"], "maybe": ["root 실행을 막지 않음(이미지에 달림)"], "no": []}[x["root"]] + ["권한 상승을 막지 않음"] * x["escalate"]
        yield "k8s-no-guard", rid, name, bool(weak), ", ".join(weak), "MEDIUM" if x["root"] == "root" else None
        open_ns.setdefault(x["ns"], []).append((x["name"], x["isolated"]))
    for ns, xs in open_ns.items():
        bare = [n for n, isolated in xs if isolated is False]
        yield "k8s-open-network", ns, ns, _any(*(_not(i) for _, i in xs), None if "workloads" in cut else False), f"막는 정책이 없는 것 {len(bare)}개: {', '.join(bare[:6])}" if bare else "정책이나 파드를 다 읽지 못했거나, 정책에서 뺀 주소가 파드의 주소인지 알 수 없음", None
    for n in f["namespaces"] or []:
        yield "k8s-no-pod-security", n["name"], n["name"], n["enforce"] in (None, "privileged"), "클러스터 전체의 기본값으로 정했다면 이 자료에는 보이지 않음", None
    for i in f["ingresses"] or []:
        yield "k8s-ingress-plain", f"{i['ns']}/{i['name']}", f"{i['ns']}/{i['name']}", not i["tls"], "", None
    for b in f["bindings"] or []:
        name = f"{b['ns']}/{b['name']}" if b["ns"] else b["name"]
        nobody = [w for w in b["wide"] if w in ("system:anonymous", "system:unauthenticated")] if b["role"] != "system:public-info-viewer" else []
        every = [w for w in b["wide"] if w not in ("system:anonymous", "system:unauthenticated")] if b["role"] in ADMINS else []
        apps = [a for a in b["accounts"] if a.partition("/")[0] not in collect_cloud.SYSTEM] if b["role"] == "cluster-admin" or b["role"] in ADMINS and not b["ns"] else []
        # 모두에게 준 역할이 직접 만든 것이면 무엇을 할 수 있는지 모른다. 클러스터가 스스로 주는 것은 버전과 자기 권한을 보는 역할이다
        vague = bool(b["wide"]) and not re.fullmatch(r"view|system:.*(basic-user|discovery|info-viewer)", b["role"])
        who = [f"로그인하지 않은 요청({w})" for w in nobody] + [f"모든 계정({w})" for w in every] + [f"서비스 계정 {a}" for a in apps[:6]]
        yield "k8s-wide-binding", ("ns/" if b["ns"] else "cluster/") + name, name, bool(who) or (None if vague else False), f"{'' if b['ns'] else '클러스터 전체의 '}{b['role']} 권한을 {', '.join(who)}에 줌" if who else f"{', '.join(b['wide'][:3])}에 준 역할 {b['role']}의 내용은 보지 않음" if vague else "", "CRITICAL" if b["role"] in ADMINS and nobody or b["role"] == "cluster-admin" and every else "HIGH"


def _ncp(f, cut):
    users = {}
    for x, name, public in [(i, f"서버 {i['name'] or i['id']}", i["public"]) for i in f["servers"] or []] + [(d, f"DB {d['name'] or d['id']}", None if d["public_subnet"] else d["public_subnet"]) for d in f["databases"] or []]:
        for g in x["groups"] or []:
            users.setdefault(g, []).append((name, public))
    known = all(f[k] is not None and k not in cut for k in ("servers", "databases")) and all(i["groups"] is not None for i in f["servers"])
    yield from _walls(f["groups"], users, known, f["databases"], "모든 주소에 연 규칙 가운데 모르는 모양으로 적힌 것이 있음", cut)
    for d in f["databases"] or []:
        yield "ncp-db-no-backup", d["id"], d["name"] or d["id"], _not(d["backup"]), "", None
        yield "ncp-db-public-subnet", d["id"], d["name"] or d["id"], d["public_subnet"], "", None


CHECKS = {"aws": _aws, "k8s": _k8s, "ncp": _ncp}


ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def evaluate(r):
    """자료 하나에 규칙을 모두 대어 본다. 반환: {(규칙, 자원): 결과}. 가린 이름은 서로 같아질 수 있다. 그때는 가장 나쁜 답을 남긴다: 문제, 확인 못 함, 아님의 차례다."""
    out = {}
    for rule, rid, label, bad, detail, level in CHECKS[r.provider](r.data["found"], r.data["cut"]):
        x, old = {"rule": rule, "id": rid, "resource": label, "bad": bad, "detail": detail, "severity": level or RULES[rule][0]}, out.get((rule, rid))
        worse = lambda y: ((True, None, False).index(y["bad"]), ORDER[y["severity"]])  # noqa: E731
        if not old or worse(x) < worse(old):
            out[rule, rid] = x
    return out


BUILTIN = r"(None|default)/(default|kubernetes)|None/(system:|kubeadm:|cluster-admin$|kube-).*"  # 모든 클러스터에 저절로 있는 것


def _ids(r):
    return {x for x in (x.get("id") or f"{x.get('ns')}/{x['name']}" for v in r.data["found"].values() if isinstance(v, list) for x in v) if r.provider != "k8s" or not re.match(BUILTIN, x)}


def _place(r):
    return r.provider, r.name, r.data["account"], r.data["region"]


def _streams(reports):
    """자료들을 같은 계정의 것끼리 시각 차례로 묶는다. 계정을 구별할 값이 없는 자료(네이버, kube-system을 읽지 못한 클러스터)는 앞 자료와 겹치는 자원이
    하나라도 있어야 같은 계정으로 본다. 합치면 다른 계정의 자료가 앞 계정의 문제를 지운다. 가장 늦은 묶음이 앞에 온다."""
    out = []
    for r in sorted(reports, key=lambda x: (J.when(x.at), x.id or 1 << 60)):
        mine = next((x for x in reversed(out) if _place(x[-1]) == _place(r) and (r.data["account"] not in ("-", "unknown") or not _ids(x[-1]) or _ids(x[-1]) & _ids(r))), None)
        if mine:
            out.remove(mine)
        out.append([*(mine or []), r])
    return out[::-1]


def _elsewhere(r, others, evaluate):
    """리전과 상관없는 것(S3, 루트)을 다른 리전의 더 늦은 자료가 답했는가. 그 자료가 읽지 못했으면 여기에 그대로 보인다. 반환: 규칙과 자원 → 답한 리전."""
    later = [(x, evaluate(x)) for x in others if r.provider == "aws" and x is not r and (x.name, x.data["account"]) == (r.name, r.data["account"]) and x.data["region"] != r.data["region"] and J.when(x.at) > J.when(r.at)]

    def where(k):
        section = RULES[k[0]][1]
        return next((x.data["region"] for x, seen in later if section in GLOBAL and (seen[k]["bad"] is not None if k in seen else section == "buckets" and x.data["found"][section] is not None and section not in x.data["cut"])), None)
    return where


def _account(reports, inventory, others=(), alone=True, evaluate=evaluate):
    """같은 계정의 자료들(시각 차례)에서 가장 늦은 것을 바로 앞 자료와 견준다. others는 모든 묶음의 가장 늦은 자료, alone은 같은 이름으로 넣은 다른 계정의 자료가 없는가."""
    *older, r = reports
    before, where = older[-1] if older else None, _elsewhere(r, others, evaluate)
    now, was = (evaluate(y) if y else {} for y in (r, before))
    whole, moved = now, {k: w for k in {**now, **was} if (w := where(k))}
    now, was = ({k: x for k, x in y.items() if k not in moved} for y in (now, was))
    notes = [f"S3 버킷과 루트 계정은 모든 리전에 함께 쓰여, 더 늦게 모은 {', '.join(sorted(set(moved.values())))} 자료에서 보입니다"] if moved else []
    if not alone:
        notes.append("같은 이름으로 넣은 다른 자료와 겹치는 자원이 하나도 없어 비교하지 않았습니다. 다른 계정이나 클러스터로 보고 따로 보입니다. 같은 곳의 옛 자료라면 그 자료를 제외하세요")
    if r.data["account"] == "unknown" and before:
        notes.append("클러스터를 구별할 값을 읽지 못해, 자원의 이름이 겹치는 앞 자료를 같은 클러스터의 것으로 보았습니다")

    def row(x, **more):
        _, _, title, why, fix = RULES[x["rule"]]
        return {**{k: x[k] for k in ("rule", "resource", "detail", "severity")}, "title": title, "why": why, "fix": FIX.get((r.provider, x["rule"]), fix), "recheck": AGAIN, **more}

    def seen(k):
        """앞 자료에서는 어땠나. 그때 읽지 못한 것을 '처음 나옴'이라고 하지 않는다."""
        if not before:
            return None
        section, old = RULES[k[0]][1], was.get(k)
        return "remains" if old and old["bad"] else "unseen" if old and old["bad"] is None or not old and (before.data["found"][section] is None or section in before.data["cut"]) else "new"

    bad = [row(x, state=seen(k)) for k, x in now.items() if x["bad"]]
    fixed, unknown = [], [row(x) for x in now.values() if x["bad"] is None]
    for k, x in was.items():
        if not x["bad"] or (k in now and now[k]["bad"] is not False):
            continue
        section = RULES[x["rule"]][1]
        if k in now and k[0] == "aws-s3-public" and whole.get(("aws-s3-no-guard", k[1]), {"bad": None})["bad"] is not False:
            unknown.append(row(x, detail="버킷은 비공개로 바뀜. 퍼블릭 액세스 차단이 꺼져 있어, 파일마다 준 공개 설정이 남아 있는지는 알 수 없음"))
        elif k in now:
            fixed.append(row(x, gone=False, how="고쳐진 것을 새 자료로 확인함"))
        elif r.data["found"][section] is None or section in r.data["cut"]:  # 앞 자료의 문제를 이번에는 보지 못했다
            unknown.append(row(x, detail="앞 자료에서는 문제였지만 이번에는 읽지 못함"))
        else:
            fixed.append(row(x, gone=True, how="자원이 이번 자료에 없음(지웠거나, 이름이 바뀌었거나, 할 일을 마친 Job)" if r.provider == "k8s" else "자원이 이번 자료에 없음(지웠거나 이름이 바뀜)"))
    return {"id": r.id, "provider": r.provider, "provider_label": PROVIDERS[r.provider], "name": r.name, "account": r.data["account"], "region": r.data["region"], "at": r.at, "by": r.by,
            "provider": r.provider, "place": PLACE[r.provider].format(**r.data),
            "before": before and before.at, "problems": sorted(bad, key=lambda x: (ORDER[x["severity"]], x["rule"], x["resource"])), "fixed": fixed, "unknown": unknown,
            "ok": sum(x["bad"] is False for x in now.values()), "counts": {k: len(v) if isinstance(v, list) else None for k, v in r.data["found"].items() if k != "account"},
            "not_collected": r.data["not_collected"], "cut": r.data["cut"], "unread": [k for k, v in r.data["found"].items() if v is None], "notes": notes, "unseen": UNSEEN[r.provider], "drift": _drift(inventory, r) if inventory else None}


def accounts(s, project, full=False):
    """이름, 계정, 리전마다 가장 늦은 자료의 결과. full이면 Terraform 선언과도 견준다."""
    where = (db.CloudReport.project_id == project.id, db.CloudReport.environment == svc.current_env(s, project), db.CloudReport.withdrawn_at.is_(None))
    groups, last = {}, []  # 자료 하나가 몇 MB일 수 있어, 먼저 어느 계정의 것인지만 읽고 견줄 것만 다 읽는다
    for i, at, *place in s.execute(select(db.CloudReport.id, db.CloudReport.at, db.CloudReport.provider, db.CloudReport.name, db.CloudReport.data["account"].as_string(), db.CloudReport.data["region"].as_string()).where(*where)):
        groups.setdefault(tuple(place), []).append((J.when(at), i))
    for k, seen in sorted(groups.items()):
        want = [i for _, i in sorted(seen)]
        streams = _streams(s.scalars(select(db.CloudReport).where(db.CloudReport.id.in_(want if k[2] in ("-", "unknown") else want[-2:]))))
        last += [(x[-2:], len(streams) == 1) for x in streams]
    inv = deploy.inventory(s, project)[1] if full and groups else None
    done = {}  # 자료 하나를 여러 번 견주지만 규칙은 한 번만 대어 본다

    def once(r):
        if r.id not in done:
            done[r.id] = evaluate(r)
        return done[r.id]
    return [_account(rs, inv, [x[-1] for x, _ in last], alone, once) for rs, alone in last]


def page(s, project):
    _, inv, note = deploy.inventory(s, project)
    return {"environment": svc.current_env(s, project), "accounts": accounts(s, project, True), "declared": {"known": inv is not None, "note": note},
            "reports": [{"id": r.id, "provider_label": PROVIDERS[r.provider], "name": r.name, "place": PLACE[r.provider].format(**r.data), "environment": r.environment, "at": r.at, "imported_at": r.imported_at, "by": r.by,
                         "withdrawn": {"at": r.withdrawn_at, "note": r.withdrawn_note} if r.withdrawn_at else None}
                        for r in s.scalars(select(db.CloudReport).where(db.CloudReport.project_id == project.id).order_by(db.CloudReport.id.desc()).limit(50))]}


# ---------------- 선언(Terraform)과 실제
def _minus(a, b):
    """포트 범위 목록 a에서 b를 뺀 나머지."""
    walls, out = [], set()
    for lo, hi in sorted(map(tuple, b)):
        if walls and lo <= walls[-1][1] + 1:
            walls[-1][1] = max(walls[-1][1], hi)
        else:
            walls.append([lo, hi])
    ends = [hi for _, hi in walls]
    for lo, hi in sorted({tuple(x) for x in a}):
        i = bisect_left(ends, lo)
        while lo <= hi and len(out) < 2000:  # 화면에는 처음 몇 개만 보인다
            low, high = walls[i] if i < len(walls) else (hi + 1, hi + 1)
            if lo < low:
                out.add((lo, min(hi, low - 1)))
            lo, i = max(lo, high + 1), i + 1
    return [list(x) for x in sorted(out)]


def _drift(inv, r):
    """이름이 글자 그대로 같은 보안 그룹과 RDS만 견준다. 이름을 짐작해서 잇지 않는다."""
    if r.provider != "aws":
        return None
    out, found, said = [], r.data["found"], set()
    folder = lambda x: x["file"].rpartition("/")[0]  # noqa: E731

    def line(x, level, text):
        out.append({"declared": x["name"], "file": x["file"], "real": x.get("real"), "level": level, "text": text})

    def match(x, section, key):
        """실제 자원 하나. 고를 수 없으면 이유를 적고 None."""
        if not x.get("real"):
            return line(x, "unknown", "이름이 변수이거나 적혀 있지 않아 어느 자원인지 알 수 없음" if "real" in x else "이전 버전의 Prism으로 한 점검이라 이름을 모름. 소스를 다시 점검하세요")
        said.add((section, x["real"]))
        if found[section] is None:
            return line(x, "unknown", "이번 자료에서 읽지 못함")
        if collect_cloud.tidy(x["real"]) != x["real"]:
            return line(x, "unknown", "이름에 든 숫자를 가려서, 실제 자원 가운데 어느 것인지 알 수 없음")
        same = [y for y in found[section] if y[key] == x["real"]]
        if len(same) != 1:
            return line(x, "unknown", f"이름이 같은 것이 {len(same)}개라 어느 것인지 알 수 없음") if same else \
                line(x, "unknown" if section in r.data["cut"] else "check", "이 계정과 리전의 자료에 없음. 아직 만들지 않았거나 다른 곳에 있는지 확인하세요")
        return same[0]

    for x in inv["items"]:
        if x["kind"] == "rds" and (y := match(x, "databases", "id")):
            if x["public_access"] is None or y["public"] is None:
                line(x, "unknown", "공개 설정을 읽지 못해 비교하지 못함")
            elif x["public_access"] == y["public"]:
                line(x, "same", "공개 설정이 선언과 같음" + ("(둘 다 공개)" if y["public"] else ""))
            else:
                line(x, "risk" if y["public"] else "check", "선언은 비공개인데 실제로는 공개되어 있음" if y["public"] else "선언은 공개인데 실제로는 비공개임")
        if x["kind"] == "sg" and x["name"].startswith("aws_security_group."):
            mine = [z for z in inv["items"] if z["kind"] == "sg" and z.get("group") == x["name"].partition(".")[2] and folder(z) == folder(x)]
            if not (y := match(x, "groups", "name")):
                continue
            unsure = any(z["unknown"] for z in mine) if mine and not x["public"] + x["some"] + x["udp"] else any(z["unknown"] for z in [x, *mine])
            more, less = [], []
            for word, key, kinds in (("", "public", ("tcp", "all")), ("UDP ", "udp", ("udp",))):
                want, real = [p for z in [x, *mine] for p in z[key]], [[lo, hi] for k, lo, hi in y["open"] if k in kinds]
                more += [word + deploy._ranges([p]) for p in _minus(real, want)]
                less += [word + deploy._ranges([p]) for p in _minus(want, real)]
            if more:
                line(x, "unknown" if unsure else "risk", f"선언에는 없는 포트가 실제로는 모든 주소에 열려 있음: {', '.join(more[:8])}" + ("(선언을 다 읽지 못해 차이인지 알 수 없음)" if unsure else ""))
            if less:
                line(x, "check", f"선언은 모든 주소에 여는데 실제로는 열려 있지 않은 포트: {', '.join(less[:8])}")
            if not more and not less:
                line(x, "unknown" if unsure or y["listed"] else "same", "모든 주소에 연 포트가 선언과 같음" + ("(접두사 목록이나 읽지 못한 선언은 비교하지 못함)" if unsure or y["listed"] else ""))
    if any(x["kind"] == "sg" for x in inv["items"]):
        out += [{"declared": None, "file": None, "real": g["name"], "level": "check", "text": f"{', '.join(deploy._ranges([[lo, hi]]) for _, lo, hi in g['open'][:5])} 포트를 모든 주소에 여는데, 읽은 Terraform에서 같은 이름을 찾지 못함"}
                for g in found["groups"] or [] if g["open"] and ("groups", g["name"]) not in said]
    order = ("risk", "check", "unknown", "same")
    return sorted(out, key=lambda x: order.index(x["level"]))[:200]


# ---------------- 다른 화면이 쓰는 요약
def tasks(s, project):
    """'먼저 할 일'이 읽는 모양. 측정한 사실에 정해진 규칙을 댄 것이라 사람의 확인을 기다리지 않는다. 심각도가 낮은 것은 이 화면에만 둔다."""
    return [{"key": f"cloud|{a['id']}|{x['rule']}|{x['resource']}", "tool": f"{a['provider_label']} 자료", "rule": x["rule"], "area": "cloud", "category": "cloud", "severity": x["severity"], "title": x["title"],
             "file": f"{a['name']} {x['resource']}", "line": None, "status": "open", "explain": {k: x[k] for k in ("why", "fix", "recheck")}}
            for a in accounts(s, project) for x in a["problems"] if x["severity"] in ("CRITICAL", "HIGH")]


def trust(s, project):
    """Trust Center의 '클라우드 구성'에 더할 실제 자료의 상태. 자료가 없으면 None."""
    xs = accounts(s, project)
    if not xs:
        return None
    bad, vague = sum(len(a["problems"]) for a in xs), sum(len(a["unknown"]) + max(len(a["not_collected"]), len(a["unread"])) + len(a["cut"]) for a in xs)
    who = ", ".join(sorted({a["provider_label"] for a in xs}))
    if bad:
        return {"state": "action", "note": f"실제 {who}에서 본 문제 {bad}건" + (f", 확인 못 한 것 {vague}건" if vague else "")}
    return {"state": "partial" if vague else "ready", "note": f"실제 {who}에서 " + (f"확인하지 못한 것 {vague}건" if vague else "보는 항목 안에서는 문제를 찾지 못함")}
