#!/usr/bin/env python3
"""SAC Prism 클라우드 수집기(prism.cloud/1). 계정의 소유자가 자기 컴퓨터에서 직접 실행한다. 읽기만 하고 아무것도 바꾸지 않는다.

    python3 collect_cloud.py aws --region ap-northeast-2 [--profile 이름] > aws.json
    python3 collect_cloud.py k8s [--context 이름] > k8s.json
    python3 collect_cloud.py ncp --region KR --ncloud 폴더/ncloud [--profile 이름] > ncp.json

표준 라이브러리만 쓴다. 공식 명령(aws, kubectl, ncloud)을 부르고, 부르는 명령은 아래 COMMANDS에 적힌 읽기 명령뿐이다.
접속 정보는 묻지도 읽지도 적지도 않는다. 공식 명령이 원래 쓰던 설정을 그대로 쓴다. 결과는 화면으로만 내보내고 다른 곳에 보내지 않는다.
계정 번호는 뒤 네 자리만 남기고 주소(IP, 도메인), 사용자, 태그의 값(Name 제외)은 적지 않는다. Kubernetes의 Secret과 ConfigMap은 요청하지 않고, 환경 변수는 이름만 적는다. 결과 파일을 눈으로 확인한 뒤 Prism에 올린다.
"""
import argparse
import functools
import ipaddress
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

COMMANDS = {
    "aws": {
        "who": "sts get-caller-identity",
        "groups": "ec2 describe-security-groups",
        "servers": "ec2 describe-instances",
        "databases": "rds describe-db-instances",
        "buckets": "s3api list-buckets",
        "bucket_block": "s3api get-public-access-block",
        "bucket_policy": "s3api get-bucket-policy-status",
        "bucket_acl": "s3api get-bucket-acl",
        "account_block": "s3control get-public-access-block",
        "account": "iam get-account-summary",
        "trails": "cloudtrail describe-trails",
        "trail_status": "cloudtrail get-trail-status",
    },
    "k8s": {
        "namespaces": "get namespaces -o json",
        "pods": "get pods --all-namespaces -o json",
        "templates": "get deployments.apps,statefulsets.apps,daemonsets.apps,cronjobs.batch --all-namespaces -o json",
        "services": "get services --all-namespaces -o json",
        "ingresses": "get ingresses.networking.k8s.io --all-namespaces -o json",
        "policies": "get networkpolicies.networking.k8s.io --all-namespaces -o json",
        "roles": "get rolebindings.rbac.authorization.k8s.io --all-namespaces -o json",
        "cluster_roles": "get clusterrolebindings.rbac.authorization.k8s.io -o json",
    },
    "ncp": {
        "servers": "vserver getServerInstanceList",
        "networks": "vserver getNetworkInterfaceList",
        "addresses": "vserver getPublicIpInstanceList",
        "groups": "vserver getAccessControlGroupList",
        "group_rules": "vserver getAccessControlGroupRuleList",
        "databases": "vmysql getCloudMysqlInstanceList",
        "database": "vmysql getCloudMysqlInstanceDetail",
    },
}
TOOL = {"aws": "aws", "k8s": "kubectl", "ncp": "ncloud"}
SYSTEM = ("kube-system", "kube-public", "kube-node-lease")  # 클러스터가 스스로 쓰는 네임스페이스. 높은 권한이 정상이라 적지 않는다
KUBE = r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?"
HEAVY = ("ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO", "SYS_PTRACE", "DAC_READ_SEARCH", "BPF")  # 노드를 빼앗는 데 바로 쓰이는 리눅스 권한
RISKY = HEAVY + ("NET_ADMIN", "NET_RAW", "SYS_BOOT", "SYS_TIME")
DOORS = (3306, 5432, 1433, 1521, 27017, 6379, 9200, 5984, 11211, 22, 3389, 2375, 2376, 5900, 6443, 10250)  # DB와 관리 포트. rules.py의 목록과 같다(시험이 확인한다)
SECRETISH = r".*(PASSWORD|PASSWD|_PASS|_PWD)|(.*_)?(SECRET|TOKEN|SECRET_?KEY|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)"
MAX = 500  # 종류마다 적는 개수. 넘으면 cut에 적는다
NAME = r"[\w .:/()#,@\[\]+=&;{}!$*-]{1,255}"
DENIED = ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Forbidden", "AuthorizationError")
EXPIRED = ("ExpiredToken", "ExpiredTokenException", "RequestExpired", "InvalidClientTokenId", "UnrecognizedClientException", "AuthFailure", "SignatureDoesNotMatch", "InvalidAccessKeyId", "Unauthorized")
ran, missing, cut, options, where = [], {}, [], [], {}


@functools.lru_cache(maxsize=None)
def program(name, windows=os.name == "nt"):
    """PATH에 적힌 폴더에 있는 명령의 위치. Windows는 지금 폴더의 프로그램을 먼저 실행한다. 남이 준 폴더에서 이 파일을 실행했을 때 거기 놓인 가짜 명령이 돌지 않게 직접 찾는다."""
    ends = [x.lower() for x in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";") if x] if windows else [""]
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip('"')
        if os.path.isabs(folder) and os.path.realpath(folder) != os.path.realpath(os.getcwd()):
            for end in ends:
                file = os.path.join(folder, name + end)
                if os.path.isfile(file) and os.access(file, os.X_OK):
                    return file
    return None


def call(kind, what, more=(), quiet=()):
    """정해진 읽기 명령 하나. 반환: (JSON 또는 None, 오류 이름). quiet의 오류는 실패가 아니라 답이다(예: 정책이 없음)."""
    text = COMMANDS[kind][what]
    shown = TOOL[kind] + " " + text
    if shown not in ran:
        ran.append(shown)
    code = ""
    try:
        p = subprocess.run([where.get("file") or program(TOOL[kind]) or TOOL[kind] + "(PATH에 없음)"] + text.split() + list(more) + options, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180, cwd=where.get("folder"),
                           env=dict(os.environ, AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off"))
    except FileNotFoundError:
        why = "명령이 없음"
    except subprocess.TimeoutExpired:
        why = "시간 안에 끝나지 않음"
    except OSError:
        why = "실행하지 못함"
    else:
        found = re.search(r"\((\w+)\)", p.stderr.decode("utf-8", "replace"))
        code = found.group(1) if found and p.returncode else "InvalidAccessKeyId" if p.stdout.startswith((b"Invalid consumerKey", b"Invalid profile")) else ""  # ncloud는 오류를 글로만 낸다
        if p.returncode == 0:
            try:
                out = json.loads(p.stdout.decode("utf-8", "replace") or "{}")
                if isinstance(out, dict):
                    return out, ""
            except ValueError:
                pass
            why = "결과를 읽지 못함"
        elif code in quiet:
            return None, code
        else:
            why = "읽기 권한이 없음" if code in DENIED else "접속 정보가 만료되었거나 틀림" if code in EXPIRED else "권한이 없거나 실행에 실패함" if kind == "ncp" else "실행에 실패함"  # ncloud는 까닭을 알려 주지 않는다
    missing[shown] = why
    return None, code


def keep(value, pattern=NAME):
    """정해진 모양이면 그대로, 아니면 버린다. 엉뚱한 값이 결과에 섞이지 않게 한다."""
    return value if isinstance(value, str) and re.match("(?:%s)\\Z" % pattern, value) else None


MAIL = re.compile(r"[\w.+-]{1,64}(?:@|%40)[\w-]+(?:\.[\w-]+)*")


def home(path):
    """노드의 폴더 위치에서 사람의 이름을 뺀다. /home/kim/data를 연결했다는 것만 알면 된다."""
    return re.sub(r"^(/home/|/Users/|/export/home/)[^/]+", r"\1xxxxxxxx", path)


def tidy(value):
    """사람이 지은 이름에 적힌 IP, 계정 번호, 메일 주소, 토큰을 가린다. 두 번 지나도 결과가 같다."""
    value = MAIL.sub("[가림]", value)
    value = re.sub(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\d)|(?<=ip-)\d{1,3}(?:-\d{1,3}){3}(?!\d)", "x.x.x.x", value)
    value = re.sub(r"(?<!\d)\d{8}(?=\d{4}(?!\d))", "x" * 8, value)
    return re.sub(r"(?i)gh[pousr]_\w{16,}|(?:AKIA|ASIA)[A-Z0-9]{16}|eyJ[\w-]{8,}\.[\w.-]+|(?:password|passwd|pwd|secret|token|api[_-]?key)\s*[=:]\s*[^\s\[]\S*|[A-Za-z0-9+/=]{32,}", "[가림]", value)[:255]


def named(value):
    return tidy(value) if keep(value) else None


def plain(value, pattern):
    """모양이 정해진 이름(버킷, DB, Kubernetes의 자원). 가린 자리도 그 모양에 맞는 글자로 채운다."""
    return tidy(value).replace("[가림]", "xxxxxxxx") if keep(value, pattern) else None


def role(value):
    """RBAC의 이름에는 거의 모든 글자를 쓸 수 있다. 모르는 글자가 있다고 줄을 버리면 관리자 권한을 준 것을 놓친다. 메일 주소는 가린다."""
    value = MAIL.sub("xxxxxxxx", value if isinstance(value, str) else "")
    return plain(re.sub(r"[^\w.:-]", "_", value)[:253], r"[\w.:-]{1,253}")


def few(section, opened, most=200):
    """열린 포트 목록. 같은 것을 하나로 줄이고, 그래도 많으면 DB와 관리 포트가 든 것부터 적고 다 적지 못했다고 남긴다."""
    found = sorted({tuple(x) for x in opened}, key=lambda x: (not any(x[1] <= d <= x[2] for d in DOORS), x))
    if len(found) > most:
        cut.append(section)
    return [list(x) for x in found[:most]]


def flag(value):
    return value if isinstance(value, bool) else None


def number(value, most=65535):
    return value if type(value) is int and 0 <= value <= most else None


def entries(what, out, key, kind="aws"):
    """응답 안의 목록. 명령은 성공했는데 목록이 없으면 빈 것이 아니라 읽지 못한 것이다."""
    if out is None or isinstance(out.get(key), list):
        return out and out[key]
    missing[TOOL[kind] + " " + COMMANDS[kind][what]] = "결과를 읽지 못함"
    return None


def rows(section, out, items, make):
    """목록 하나. 읽지 못했으면 None(확인 못 함)이고 빈 목록과 다르다. 너무 많으면 앞의 것만 적고 그렇다고 남긴다."""
    if out is None:
        return None
    found = items(out)
    if len(found) > MAX:
        cut.append(section)
    return [make(x) for x in found[:MAX]]


def world(cidr):
    """모든 주소이거나, 둘로 나눠 적은 것처럼 사실상 모든 주소인가."""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    if net.version == 6 and any(net.subnet_of(ipaddress.ip_network(x)) for x in ("fc00::/7", "fe80::/10")):  # 사설망과 링크 로컬
        return False
    return net.prefixlen < (8 if net.version == 4 else 16)


# ---------------- AWS
def aws_rule(r):
    """규칙 하나의 (방식, 처음 포트, 끝 포트). TCP와 UDP가 아니면 None."""
    kind = {"-1": "all", "6": "tcp", "17": "udp"}.get(r.get("IpProtocol"), r.get("IpProtocol"))
    if kind == "all":
        return ["all", 0, 65535]
    lo, hi = number(r.get("FromPort")), number(r.get("ToPort"))
    return [kind, lo, hi] if kind in ("tcp", "udp") and lo is not None and hi is not None else None


def aws_group(g):
    opened, listed, others = [], [], 0
    for r in g.get("IpPermissions") or []:
        ports = aws_rule(r)
        if not ports:
            continue
        cidrs = [x.get("CidrIp") for x in r.get("IpRanges") or []] + [x.get("CidrIpv6") for x in r.get("Ipv6Ranges") or []]
        if any(world(c) for c in cidrs):
            opened.append(ports)
        if r.get("PrefixListIds"):  # 목록의 내용은 읽지 않는다. 모든 주소가 들어 있을 수도 있다
            listed.append(ports)
        others += sum(not world(c) for c in cidrs) + len(r.get("UserIdGroupPairs") or [])
    return {"id": keep(g.get("GroupId"), r"sg-[0-9a-f]{8,20}"), "name": named(g.get("GroupName")), "open": few("groups", opened), "listed": few("groups", listed), "others": min(others, 10000)}


def aws_server(i):
    nets = i.get("NetworkInterfaces") or []
    meta = i.get("MetadataOptions") or {}
    names = [t.get("Value") for t in i.get("Tags") or [] if t.get("Key") == "Name"]
    groups = [g.get("GroupId") for x in [i] + nets for g in x.get("SecurityGroups") or x.get("Groups") or []]
    return {"id": keep(i.get("InstanceId"), r"i-[0-9a-f]{8,20}"), "name": named(names[0]) if names else None, "running": (i.get("State") or {}).get("Name") == "running",
            "public": bool(i.get("PublicIpAddress") or any(x.get("Ipv6Addresses") or (y.get("Association") or {}).get("PublicIp") for x in nets for y in [x] + (x.get("PrivateIpAddresses") or []))), "groups": sorted({g for g in groups if keep(g, r"sg-[0-9a-f]{8,20}")}),
            "imds": "off" if meta.get("HttpEndpoint") == "disabled" else {"required": "v2", "optional": "v1"}.get(meta.get("HttpTokens"))}


def aws_database(d):
    return {"id": (plain(d.get("DBInstanceIdentifier"), r"[A-Za-z][\w-]{0,62}") or "").replace(".", "-") or None, "engine": keep(d.get("Engine"), r"[\w-]{1,40}"), "port": number((d.get("Endpoint") or {}).get("Port")),
            "public": flag(d.get("PubliclyAccessible")), "encrypted": flag(d.get("StorageEncrypted")), "backup_days": number(d.get("BackupRetentionPeriod"), 100), "replica": bool(d.get("ReadReplicaSourceDBInstanceIdentifier") or d.get("ReadReplicaSourceDBClusterIdentifier")),
            "groups": sorted({g.get("VpcSecurityGroupId") for g in d.get("VpcSecurityGroups") or [] if keep(g.get("VpcSecurityGroupId"), r"sg-[0-9a-f]{8,20}")})}


def aws_block(out, code):
    """공개 차단 설정 넷: 공개 ACL을 막기, 무시하기, 공개 정책을 막기, 공개 정책의 접근을 줄이기. 빈 목록은 설정이 없는 것이다."""
    if code == "NoSuchPublicAccessBlockConfiguration":
        return []
    c = (out or {}).get("PublicAccessBlockConfiguration")
    return [c.get(k) is True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")] if isinstance(c, dict) else None


def aws_bucket(name):
    at = ("--bucket", name)
    policy, no_policy = call("aws", "bucket_policy", at, ("NoSuchBucketPolicy",))
    acl, _ = call("aws", "bucket_acl", at)
    grants = None if acl is None else [(g.get("Grantee") or {}).get("URI") for g in acl.get("Grants") or []]
    return {"name": plain(name, r".*"), "block": aws_block(*call("aws", "bucket_block", at, ("NoSuchPublicAccessBlockConfiguration",))),
            "policy_public": False if no_policy == "NoSuchBucketPolicy" else flag(((policy or {}).get("PolicyStatus") or {}).get("IsPublic")),
            "acl_public": None if grants is None else any(re.search(r"/groups/global/(AllUsers|AuthenticatedUsers)$", u or "") for u in grants)}


def aws_trail(t):
    """이벤트를 직접 고른 추적은 파일 읽기만 남기는 것일 수 있다. 기록이 켜져 있어도 관리 기록이 남는지는 모른다."""
    on = flag((call("aws", "trail_status", ("--name", t["TrailARN"]))[0] or {}).get("IsLogging"))
    return {"name": plain(t.get("Name"), r"[\w.-]{1,128}"), "logging": None if on and t.get("HasCustomEventSelectors") is True else on}


def aws(args):
    who, _ = call("aws", "who")
    number_ = keep((who or {}).get("Account"), r"\d{12}")
    if not number_:
        sys.exit("AWS에 접속하지 못했습니다(%s). 터미널에서 aws sts get-caller-identity 가 되는지 먼저 확인하세요." % (next(iter(missing.values()), "계정 번호를 읽지 못함")))
    groups, servers, databases, buckets, trails = (call("aws", k)[0] for k in ("groups", "servers", "databases", "buckets", "trails"))
    summary = ((call("aws", "account")[0] or {}).get("SummaryMap")) or {}
    root = {k: number(summary.get(n), 1000) for k, n in (("mfa", "AccountMFAEnabled"), ("root_keys", "AccountAccessKeysPresent"), ("root_password", "AccountPasswordPresent"))}
    found = {
        "groups": rows("groups", entries("groups", groups, "SecurityGroups"), lambda o: o, aws_group),
        "servers": rows("servers", entries("servers", servers, "Reservations"), lambda o: [i for r in o for i in r.get("Instances") or [] if (i.get("State") or {}).get("Name") != "terminated"], aws_server),
        "databases": rows("databases", entries("databases", databases, "DBInstances"), lambda o: o, aws_database),
        "buckets": rows("buckets", entries("buckets", buckets, "Buckets"), lambda o: [b["Name"] for b in o if keep(b.get("Name"), r"[a-zA-Z0-9][\w.-]{1,254}")], aws_bucket),
        "account": dict({k: None if v is None else v > 0 for k, v in root.items()}, block=aws_block(*call("aws", "account_block", ("--account-id", number_), ("NoSuchPublicAccessBlockConfiguration",)))),
        "trails": rows("trails", entries("trails", trails, "trailList"), lambda o: [t for t in o if keep(t.get("TrailARN"), r"arn:[\w:./-]{10,300}")], aws_trail),
    }
    return "x" * 8 + number_[8:], args.region, found


# ---------------- Kubernetes
def items(what):
    found = entries(what, call("k8s", what)[0], "items", "k8s")
    return None if found is None else [x for x in found if isinstance(x, dict)]


def meta(x):
    return x.get("metadata") or {}


def picks(selector, labels):
    """네트워크 정책의 podSelector가 이 라벨의 파드를 고르는가. 빈 선택자는 모두 고른다."""
    if any(labels.get(k) != v for k, v in (selector.get("matchLabels") or {}).items()):
        return False
    for e in selector.get("matchExpressions") or []:
        has, inside = e.get("key") in labels, labels.get(e.get("key")) in (e.get("values") or [])
        if not {"In": has and inside, "NotIn": not (has and inside), "Exists": has, "DoesNotExist": not has}.get(e.get("operator"), False):
            return False
    return True


def crowd(pods):
    """파드의 주소를 보고, 주소 범위 하나가 다른 파드를 얼마나 들이는지 답하는 함수를 만든다. 주소는 여기서만 쓰고 적지 않는다."""
    seen = set()
    for p in pods or []:
        s = p.get("status") or {}
        if (p.get("spec") or {}).get("hostNetwork") is not True and s.get("phase") not in ("Succeeded", "Failed"):
            for x in [s.get("podIP")] + [y.get("ip") for y in s.get("podIPs") or [] if isinstance(y, dict)]:
                try:
                    seen.add(ipaddress.ip_address(x))
                except ValueError:
                    pass
    done = {}

    def share(cidr, holes):
        """들어올 수 있는 파드의 비율. 파드의 주소를 모르면 None."""
        if (cidr, holes) not in done:
            nets, walls = [ipaddress.ip_network(cidr, strict=False)], [ipaddress.ip_network(x, strict=False) for x in holes]
            same = [x for x in seen if x.version == nets[0].version]
            done[cidr, holes] = sum(x in nets[0] and not any(x in w for w in walls) for x in same) / len(same) if same else None if not seen else 0
        return done[cidr, holes]
    return share


@functools.lru_cache(maxsize=50_000)
def everyone_in(cidr, holes, some):
    """주소 범위 하나가 사실상 모두인가. some은 그 범위로 들어오는 파드의 비율이고 모르면 None이다. 파드마다 같은 정책을 다시 보므로 답을 기억한다."""
    out = [ipaddress.ip_network(x, strict=False) for x in holes]
    if world(cidr):
        if some is not None and out:
            return some > 0
        private = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]
        if all(any(p.version == x.version and p.subnet_of(x) for x in out) for p in (private[4:] if ":" in cidr else private[:3])):  # 파드의 주소를 모르므로, 쓰일 수 있는 사설망 셋을 모두 뺐을 때만 막는 것으로 본다
            return False
        return None if any(p.version == x.version and x.subnet_of(p) and x.num_addresses >= 256 for x in out for p in private) else True
    # 10.0.0.0/8처럼 파드가 쓰는 주소를 통째로 연 것은 모두에게 연 것이다. 파드 하나나 서브넷 하나를 고른 것은 아니다
    return some is not None and ipaddress.ip_network(cidr, strict=False).num_addresses >= 256 and (True if some == 1 else None if some > 0.5 else False)


def everybody(peer, share=lambda *_: None):
    """정책의 상대 하나가 사실상 모두인가. 다른 파드가 들어올 수 있는지로 본다. 파드의 주소를 모르면 사설망을 모두 뺐는지로 짐작하고, 일부만 뺐으면 알 수 없다."""
    block, spaces = peer.get("ipBlock") or {}, peer.get("namespaceSelector")
    if block:
        cidr, holes = str(block.get("cidr")), tuple(map(str, block.get("except") or []))
        try:
            return everyone_in(cidr, holes, share(cidr, holes))
        except ValueError:
            return None
    # 모든 네임스페이스에 저절로 붙는 이름 라벨만 보고 고르는 것, 라벨이 하나도 없는 파드까지 고르는 것도 모두를 고르는 것이다
    return spaces is not None and picks(peer.get("podSelector") or {}, {}) and picks(spaces, {"kubernetes.io/metadata.name": "-"})


def anyone(rule, names, share):
    """네트워크 정책의 들어오는 규칙이 모두에게 모든 포트나 DB·관리 포트를 여는가. 알 수 없으면 None. 웹 포트만 모두에게 여는 것은 정상이다. names는 파드가 이름을 붙인 포트의 번호."""
    who = [everybody(x, share) for x in rule.get("from") or []] or [True]
    if not any(x is not False for x in who):
        return False
    for x in rule.get("ports") or [{}]:
        lo = names.get(x.get("port"), 0) if isinstance(x.get("port"), str) else x.get("port")
        if x.get("protocol", "TCP") == "TCP" and (lo is None or (x.get("endPort") or lo) - lo >= 1000 or any(lo <= d <= (x.get("endPort") or lo) for d in DOORS)):
            return True if True in who else None
    return False


def least(xs):
    """막는다는 답 여럿 가운데 가장 약한 것: 하나라도 아니면 아니고, 모르는 것이 있으면 모른다."""
    xs = list(xs)
    return False if False in xs else None if None in xs else True


def owner(p):
    """파드를 만든 것의 종류와 이름. 다시 만들 때마다 바뀌는 꼬리를 떼어 다음 자료와 견줄 수 있게 한다."""
    m = meta(p)
    o = (m.get("ownerReferences") or [{}])[0]
    kind, name, tail = o.get("kind") or "Pod", str(o.get("name") or m.get("name")), next((v for k, v in (m.get("labels") or {}).items() if k in ("pod-template-hash", "rollouts-pod-template-hash")), None)
    if kind == "ReplicaSet" and tail and name.endswith("-" + tail):
        return "Deployment", name[:-len(tail) - 1]
    cron = re.sub(r"-\d{6,}$", "", name)
    return ("CronJob", cron) if kind == "Job" and cron != name else (kind, name)


def template(x):
    """Deployment 같은 것에 적힌 파드의 모양. 지금 도는 파드가 없어도(0개로 줄였거나 가끔 도는 CronJob) 설정은 남아 있다."""
    spec = x.get("spec") or {}
    if x.get("kind") == "CronJob":
        spec = (spec.get("jobTemplate") or {}).get("spec") or {}
    t = spec.get("template") or {}
    return {"metadata": {"namespace": meta(x).get("namespace"), "name": meta(x).get("name"), "labels": meta(t).get("labels") or {}, "ownerReferences": [{"kind": x.get("kind"), "name": meta(x).get("name")}]},
            "spec": t.get("spec") or {}, "status": {"phase": "Template"}}


def secretish(name, value):
    """이름이나 모양이 비밀값인 환경 변수인가. 값은 여기서만 보고 버린다."""
    path = re.match(r"(/[\w.-]{1,40}){1,12}/?\Z", value) and not (len(value) > 19 and re.search(r"[A-Z]", value) and re.search(r"\d", value))  # base64도 /로 시작할 수 있다
    if not value or path or value.startswith("$(") or value.lower() in ("yes", "no", "true", "false", "0", "1"):  # 파일 위치, 다른 변수, 켜고 끄는 값
        return False
    return bool(re.match(r"(?:%s)(?:_?\d+)?\Z" % SECRETISH, name) or re.search(r"://[^/@\s:]*:[^/@\s$]+@", value))


def pod(p, policies, share=lambda *_: None):
    spec, ns = p.get("spec") or {}, meta(p).get("namespace")
    shared = spec.get("securityContext") or {}
    boxes = [c for k in ("containers", "initContainers", "ephemeralContainers") for c in spec.get(k) or []]
    own = [c.get("securityContext") or {} for c in boxes]
    pick = lambda c, k: c[k] if c.get(k) is not None else shared.get(k)  # noqa: E731
    users = ["root" if pick(c, "runAsUser") == 0 else "no" if pick(c, "runAsNonRoot") is True or (pick(c, "runAsUser") or 0) > 0 else "maybe" for c in own]
    mine = None if policies is None else [x.get("spec") or {} for x in policies if meta(x).get("namespace") == ns]
    names = {z.get("name"): z.get("containerPort") for c in boxes for z in c.get("ports") or [] if z.get("name")}
    mine = mine and [x for x in mine if "Ingress" in (x.get("policyTypes") or ["Ingress"]) and picks(x.get("podSelector") or {}, meta(p).get("labels") or {})]
    kind, name = owner(p)
    return {"ns": plain(ns, KUBE), "kind": keep(kind, r"[A-Za-z]{1,60}") or "Pod", "name": plain(name, KUBE), "pods": int((p.get("status") or {}).get("phase") != "Template"),
            "root": "root" if "root" in users else "maybe" if "maybe" in users else "no",
            "escalate": any(c.get("allowPrivilegeEscalation") is not False for c in own),
            "privileged": any(c.get("privileged") is True for c in own),
            "caps": {str(x).upper().replace("CAP_", "", 1) for c in own for x in (c.get("capabilities") or {}).get("add") or []} & set(RISKY),
            "host": {k for k, f in (("network", "hostNetwork"), ("pid", "hostPID"), ("ipc", "hostIPC")) if spec.get(f) is True},
            "host_paths": {home(re.sub(r"[^\w./-]", "_", str(v["hostPath"].get("path"))))[:200] for v in spec.get("volumes") or [] if v.get("hostPath")},
            "host_ports": {z["hostPort"] for c in boxes for z in c.get("ports") or [] if z.get("hostPort") in DOORS and z.get("protocol", "TCP") == "TCP"},
            "plain_secrets": {e["name"] for c in boxes for e in c.get("env") or [] if keep(e.get("name"), r"[A-Za-z_][\w.-]{0,127}") and secretish(e["name"].upper(), str(e.get("value") or ""))},
            "isolated": None if mine is None else bool(mine) and spec.get("hostNetwork") is not True and least({True: False, False: True, None: None}[anyone(r, names, share)] for x in mine for r in x.get("ingress") or [])}  # 노드의 네트워크를 쓰는 파드는 정책이 막지 못한다


def workloads(pods, policies, share=lambda *_: None):
    """같은 것이 만든 파드를 하나로 묶는다. 하나라도 약하면 약한 쪽을 적는다."""
    out = {}
    for p in pods:
        if meta(p).get("namespace") in SYSTEM or not keep(meta(p).get("namespace"), KUBE) or (p.get("status") or {}).get("phase") in ("Succeeded", "Failed"):
            continue
        x = pod(p, policies, share)
        if not x["name"]:
            continue
        old = out.setdefault((x["ns"], x["kind"], x["name"]), x)
        if old is not x:
            order = ("no", "maybe", "root")
            old.update({k: old[k] | x[k] for k in ("caps", "host", "host_paths", "host_ports", "plain_secrets")}, pods=min(old["pods"] + x["pods"], 100000), root=max(old["root"], x["root"], key=order.index),
                       escalate=old["escalate"] or x["escalate"], privileged=old["privileged"] or x["privileged"], isolated=least((old["isolated"], x["isolated"])))
    return [{k: sorted(v)[:100] if isinstance(v, set) else v for k, v in x.items()} for _, x in sorted(out.items())]


def service(x, pods):
    spec, m = x.get("spec") or {}, meta(x)
    ports, unsure = set(), False
    for y in spec.get("ports") or []:
        if y.get("protocol", "TCP") != "TCP":
            continue
        ports |= {y.get("port"), y.get("targetPort")}
        if isinstance(y.get("targetPort"), str):  # 이름으로 적은 포트는 이 Service가 고르는 파드에서 번호를 찾는다
            mine = [p for p in pods or [] if spec.get("selector") and meta(p).get("namespace") == m.get("namespace") and picks({"matchLabels": spec["selector"]}, meta(p).get("labels") or {})]
            real = {z.get("containerPort") for p in mine for k in ("containers", "initContainers") for c in (p.get("spec") or {}).get(k) or [] for z in c.get("ports") or [] if z.get("name") == y["targetPort"]}
            ports |= real
            unsure = unsure or not real
    outer = spec.get("externalIPs") or []  # 로드밸런서와 상관없이 노드가 받는 주소. loadBalancerSourceRanges가 막지 않는다
    kind = "ExternalIP" if outer and spec.get("type") not in ("LoadBalancer", "NodePort") else spec.get("type") or "ClusterIP"
    seen = set()
    for i in (((x.get("status") or {}).get("loadBalancer") or {}).get("ingress") or []) + [{"ip": y} for y in outer]:
        try:
            seen.add("public" if ipaddress.ip_address(i["ip"]).is_global else "private")
        except (KeyError, ValueError):
            seen.add("private" if re.match(r"internal-[\w.-]+\.elb\.amazonaws\.com(\.cn)?\Z", str(i.get("hostname"))) else "unknown")  # AWS가 내부용에 붙이는 이름
    ranges = spec.get("loadBalancerSourceRanges") or []
    nodes = any(y.get("nodePort") for y in spec.get("ports") or [] if y.get("protocol", "TCP") == "TCP")  # 로드밸런서를 제한해도 노드의 포트는 따로 열려 있다
    return {"ns": plain(m.get("namespace"), KUBE), "name": plain(m.get("name"), KUBE), "type": keep(kind, r"[A-Za-z]{1,40}"),
            "ports": sorted(p for p in ports if number(p))[:MAX], "unsure": unsure, "node_port": nodes,
            "reach": next((k for k in ("public", "unknown", "private") if k in seen), "unknown"), "limited": kind == "LoadBalancer" and bool(ranges) and not outer and not any(world(c) for c in ranges)}


def binding(x):
    """역할을 받은 것 가운데 서비스 계정과 모두를 뜻하는 묶음만 적는다. 사람의 이름은 적지 않고 수만 센다."""
    subjects = x.get("subjects") or []
    accounts = {"%s/%s" % (s.get("namespace"), s.get("name")) for s in subjects if s.get("kind") == "ServiceAccount"}
    accounts |= {"/".join(str(s["name"]).split(":")[2:4]) for s in subjects if s.get("kind") == "User" and re.match(r"system:serviceaccount:[^:]+:[^:]+\Z", str(s.get("name")))}
    wide = {s.get("name") for s in subjects if s.get("kind") in ("Group", "User") and re.match(r"system:(anonymous|unauthenticated|authenticated|serviceaccounts(:[a-z0-9-]{1,63})?)\Z", str(s.get("name")))}
    return {"ns": plain(meta(x).get("namespace"), KUBE), "name": role(meta(x).get("name")), "role": role((x.get("roleRef") or {}).get("name")),
            "accounts": sorted({plain(a, KUBE + "/" + KUBE) for a in accounts if keep(a, KUBE + "/" + KUBE)}, key=lambda a: (a.partition("/")[0] in SYSTEM, a))[:100], "wide": sorted(wide)[:100], "others": min(len(subjects) - len(accounts) - len(wide), 10000)}


def k8s(args):
    names, pods, made, policies, services, ingresses, roles, cluster_roles = map(items, ("namespaces", "pods", "templates", "policies", "services", "ingresses", "roles", "cluster_roles"))
    if names is None and pods is None:
        sys.exit("클러스터에 접속하지 못했습니다(%s). 터미널에서 kubectl get namespaces 가 되는지 먼저 확인하세요." % next(iter(missing.values())))
    if made is None and pods is not None:  # 돌고 있지 않은 것을 보지 못했다
        cut.append("workloads")
    everyone = None if pods is None else [template(x) for x in made or []] + pods
    uid = next((str(meta(n).get("uid"))[:8] for n in names or [] if meta(n).get("name") == "kube-system"), None)  # 다른 클러스터와 섞어 견주지 않으려고 적는다
    ours = lambda xs, shape=KUBE: [x for x in xs if keep(meta(x).get("name"), shape) and keep(meta(x).get("namespace"), KUBE) and meta(x)["namespace"] not in SYSTEM]  # noqa: E731
    label = "pod-security.kubernetes.io/enforce"
    bound = None if roles is None or cluster_roles is None else {"items": [b for b in map(binding, cluster_roles + ours(roles, r"(?s:.+)")) if b["name"] and b["role"] and (b["accounts"] or b["wide"])]}
    same = lambda x: x  # noqa: E731
    return keep(uid, r"[0-9a-f]{8}") or "unknown", "cluster", {
        "workloads": rows("workloads", everyone, lambda o: workloads(o, policies, crowd(pods)), same),
        "services": rows("services", services, ours, lambda x: service(x, everyone)),
        "ingresses": rows("ingresses", ingresses, ours, lambda x: {"ns": plain(meta(x)["namespace"], KUBE), "name": plain(meta(x)["name"], KUBE), "tls": bool((x.get("spec") or {}).get("tls"))}),
        "namespaces": rows("namespaces", names, lambda o: [n for n in o if keep(meta(n).get("name"), KUBE) and meta(n)["name"] not in SYSTEM],
                           lambda n: {"name": plain(meta(n)["name"], KUBE), "enforce": keep((meta(n).get("labels") or {}).get(label), "privileged|baseline|restricted")}),
        "bindings": rows("bindings", bound, lambda o: o["items"], same),
    }


# ---------------- 네이버 클라우드(VPC)
def ncp_list(what, key, *more):
    """목록 하나. 응답은 {명령Response: {totalRows, 목록}} 모양이다. 한 번에 받을 수 있는 1000개까지만 읽는다."""
    out, _ = call("ncp", what, more)
    if out is None:
        return None
    body = out.get(COMMANDS["ncp"][what].split()[1] + "Response")
    if not isinstance(body, dict) or str(body.get("returnCode")) != "0":
        missing[TOOL["ncp"] + " " + COMMANDS["ncp"][what]] = "실행에 실패함"
        return None
    found = [x for x in body.get(key) or [] if isinstance(x, dict)]
    if (number(body.get("totalRows"), 10 ** 9) or 0) > len(found):
        cut.append(what)
    return found


def ncp_group(g):
    no = keep(str(g.get("accessControlGroupNo")), r"\d{1,20}")
    rules = no and ncp_list("group_rules", "accessControlGroupRuleList", "--accessControlGroupNo", no)
    opened, vague, others = [], [], 0
    for r in rules or []:
        kind, ports = ((r.get("protocolType") or {}).get("code") or "").lower(), re.match(r"(\d{1,5})(?:-(\d{1,5}))?\Z", str(r.get("portRange")))
        if (r.get("accessControlGroupRuleType") or {}).get("code") == "OTBND" or kind == "icmp":
            continue
        if not world(r.get("ipBlock") or ""):
            others += 1
        elif kind in ("tcp", "udp") and ports:
            opened.append([kind, min(int(ports.group(1)), 65535), min(int(ports.group(2) or ports.group(1)), 65535)])
        else:  # 모르는 모양으로 적힌 규칙. 버리면 모두에게 연 포트를 놓칠 수 있다
            vague = [["all", 0, 65535]]
    return {"id": no, "name": named(g.get("accessControlGroupName")), "open": None if rules is None else few("groups", opened), "listed": vague, "others": min(others, 10000)}


def ncp_database(d):
    no = keep(str(d.get("cloudMysqlInstanceNo")), r"\d{1,20}")
    more = ((no and ncp_list("database", "cloudMysqlInstanceList", "--cloudMysqlInstanceNo", no)) or [{}])[0]
    seats = [flag(x.get("isPublicSubnet")) for x in more.get("cloudMysqlServerInstanceList") or []]
    return {"id": no, "name": named(d.get("cloudMysqlServiceName")), "port": number(more.get("cloudMysqlPort")), "backup": flag(more.get("isBackup")),
            "public_subnet": True if True in seats else None if None in seats or not seats else False,
            "groups": sorted({str(x) for x in more.get("accessControlGroupNoList") or [] if keep(str(x), r"\d{1,20}")})}


def ncp(args):
    page = ("--pageNo", "1", "--pageSize", "1000")
    servers, nets, spots, groups, dbs = (ncp_list(k, key, *page) for k, key in (("servers", "serverInstanceList"), ("networks", "networkInterfaceList"), ("addresses", "publicIpInstanceList"),
                                                                              ("groups", "accessControlGroupList"), ("databases", "cloudMysqlInstanceList")))
    if servers is None and groups is None:
        sys.exit("네이버 클라우드에 접속하지 못했습니다(%s). 터미널에서 ./ncloud vserver getServerInstanceList 가 되는지 먼저 확인하세요." % next(iter(missing.values())))
    public = {str(x.get("serverInstanceNo")) for x in spots or [] if x.get("publicIp")}
    used = {}
    for n in nets or []:
        used.setdefault(str(n.get("instanceNo")), set()).update(str(g) for g in n.get("accessControlGroupNoList") or [] if keep(str(g), r"\d{1,20}"))
    whole = nets is not None and "networks" not in cut

    def server(x):
        no = str(x.get("serverInstanceNo"))
        seen = no in public or bool(x.get("publicIp"))
        return {"id": keep(no, r"\d{1,20}"), "name": named(x.get("serverName")), "running": (x.get("serverInstanceStatus") or {}).get("code") == "RUN",
                "public": True if seen else None if spots is None or "addresses" in cut else False, "groups": sorted(used.get(no, ())) if whole else None}

    same = lambda o: [x for x in o if x]  # noqa: E731
    return "-", args.region, {"groups": rows("groups", groups, same, ncp_group), "servers": rows("servers", servers, same, server), "databases": rows("databases", dbs, same, ncp_database)}


def main():
    ap = argparse.ArgumentParser(description="클라우드 설정을 읽기만 해서 Prism에 올릴 파일을 만듭니다.")
    sub = ap.add_subparsers(dest="provider")
    sub.required = True
    a, k, n = (sub.add_parser(x, help=t) for x, t in (("aws", "AWS 계정의 한 리전"), ("k8s", "Kubernetes 클러스터"), ("ncp", "네이버 클라우드(VPC)의 한 리전")))
    a.add_argument("--region", required=True, help="예: ap-northeast-2")
    n.add_argument("--region", required=True, choices=["KR", "SGN", "JPN"])
    for x in (a, n):
        x.add_argument("--profile", help="공식 명령에 만들어 둔 프로필 이름")
    k.add_argument("--context", help="kubectl에 만들어 둔 context 이름. 적지 않으면 지금 쓰는 것")
    n.add_argument("--ncloud", help="내려받은 CLI 폴더 안의 ncloud 파일. PATH에 있으면 적지 않아도 된다")
    args = ap.parse_args()
    kind = args.provider
    if kind == "aws" and not keep(args.region, r"[a-z]{2}(-[a-z]+)+-\d"):
        ap.error("리전의 형식이 틀립니다. 예: ap-northeast-2")
    if kind == "ncp":  # 이 명령은 자기 폴더에서 실행해야 한다
        found = args.ncloud or program("ncloud")
        if found:
            where["file"] = os.path.realpath(found)
            where["folder"] = os.path.dirname(where["file"])
    options.extend(["--context", args.context] if kind == "k8s" and args.context else [] if kind == "k8s" else
                   ["--output", "json", "--region" if kind == "aws" else "--regionCode", args.region] + (["--profile", args.profile] if args.profile else []))
    sys.stderr.write("읽는 중입니다. 자원이 많으면 몇 분 걸립니다.\n")
    account, region, seen = {"aws": aws, "k8s": k8s, "ncp": ncp}[kind](args)
    text = json.dumps({"schema": "prism.cloud/1", "provider": kind, "at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "account": account, "region": region,
                       "found": seen, "cut": sorted({"group_rules": "groups", "database": "databases"}.get(c, c) for c in set(cut) - {"networks", "addresses"}), "commands": ran, "not_collected": missing}, ensure_ascii=False, indent=1)
    print(text)


if __name__ == "__main__":
    main()
