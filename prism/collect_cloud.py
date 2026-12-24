#!/usr/bin/env python3
"""SAC Prism 클라우드 수집기(prism.cloud/1). 계정의 소유자가 자기 컴퓨터에서 직접 실행한다. 읽기만 하고 아무것도 바꾸지 않는다.

    python3 collect_cloud.py aws --region ap-northeast-2 [--profile 이름] > aws.json

표준 라이브러리만 쓴다. 사업자의 공식 명령(aws)을 부르고, 부르는 명령은 아래 COMMANDS에 적힌 읽기 명령뿐이다.
접속 정보는 묻지도 읽지도 적지도 않는다. 공식 명령이 원래 쓰던 설정을 그대로 쓴다. 결과는 화면으로만 내보내고 다른 곳에 보내지 않는다.
계정 번호는 뒤 네 자리만 남기고 주소(IP, 도메인), 사용자, 태그의 값(Name 제외)은 적지 않는다. 결과 파일을 눈으로 확인한 뒤 Prism에 올린다.
"""
import argparse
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
}
MAX = 500  # 종류마다 적는 개수. 넘으면 cut에 적는다
NAME = r"[\w .:/()#,@\[\]+=&;{}!$*-]{1,255}"
DENIED = ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Forbidden", "AuthorizationError")
EXPIRED = ("ExpiredToken", "ExpiredTokenException", "RequestExpired", "InvalidClientTokenId", "UnrecognizedClientException", "AuthFailure", "SignatureDoesNotMatch", "InvalidAccessKeyId", "Unauthorized")
ran, missing, cut, options = [], {}, [], []


def call(tool, what, more=(), quiet=()):
    """정해진 읽기 명령 하나. 반환: (JSON 또는 None, 오류 이름). quiet의 오류는 실패가 아니라 답이다(예: 정책이 없음)."""
    text = COMMANDS[tool][what]
    shown = tool + " " + text
    if shown not in ran:
        ran.append(shown)
    code = ""
    try:
        p = subprocess.run([tool] + text.split() + list(more) + options, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180,
                           env=dict(os.environ, AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off"))
    except FileNotFoundError:
        why = "명령이 없음"
    except subprocess.TimeoutExpired:
        why = "시간 안에 끝나지 않음"
    except OSError:
        why = "실행하지 못함"
    else:
        found = re.search(r"\((\w+)\)", p.stderr.decode("utf-8", "replace"))
        code = found.group(1) if found and p.returncode else ""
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
            why = "읽기 권한이 없음" if code in DENIED else "접속 정보가 만료되었거나 틀림" if code in EXPIRED else "실행에 실패함"
    missing[shown] = why
    return None, code


def keep(value, pattern=NAME):
    """정해진 모양이면 그대로, 아니면 버린다. 엉뚱한 값이 결과에 섞이지 않게 한다."""
    return value if isinstance(value, str) and re.match("(?:%s)\\Z" % pattern, value) else None


def flag(value):
    return value if isinstance(value, bool) else None


def number(value, most=65535):
    return value if type(value) is int and 0 <= value <= most else None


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
    return {"id": keep(g.get("GroupId"), r"sg-[0-9a-f]{8,20}"), "name": keep(g.get("GroupName")), "open": opened[:200], "listed": listed[:200], "others": min(others, 10000)}


def aws_server(i):
    nets = i.get("NetworkInterfaces") or []
    meta = i.get("MetadataOptions") or {}
    names = [t.get("Value") for t in i.get("Tags") or [] if t.get("Key") == "Name"]
    groups = [g.get("GroupId") for x in [i] + nets for g in x.get("SecurityGroups") or x.get("Groups") or []]
    return {"id": keep(i.get("InstanceId"), r"i-[0-9a-f]{8,20}"), "name": keep(names[0]) if names else None, "running": (i.get("State") or {}).get("Name") == "running",
            "public": bool(i.get("PublicIpAddress") or any(x.get("Ipv6Addresses") or (y.get("Association") or {}).get("PublicIp") for x in nets for y in [x] + (x.get("PrivateIpAddresses") or []))), "groups": sorted({g for g in groups if keep(g, r"sg-[0-9a-f]{8,20}")}),
            "imds": "off" if meta.get("HttpEndpoint") == "disabled" else {"required": "v2", "optional": "v1"}.get(meta.get("HttpTokens"))}


def aws_database(d):
    return {"id": keep(d.get("DBInstanceIdentifier"), r"[A-Za-z][\w-]{0,62}"), "engine": keep(d.get("Engine"), r"[\w-]{1,40}"), "port": number((d.get("Endpoint") or {}).get("Port")),
            "public": flag(d.get("PubliclyAccessible")), "encrypted": flag(d.get("StorageEncrypted")), "backup_days": number(d.get("BackupRetentionPeriod"), 100),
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
    return {"name": name, "block": aws_block(*call("aws", "bucket_block", at, ("NoSuchPublicAccessBlockConfiguration",))),
            "policy_public": False if no_policy == "NoSuchBucketPolicy" else flag(((policy or {}).get("PolicyStatus") or {}).get("IsPublic")),
            "acl_public": None if grants is None else any(re.search(r"/groups/global/(AllUsers|AuthenticatedUsers)$", u or "") for u in grants)}


def aws_trail(t):
    return {"name": keep(t.get("Name"), r"[\w.-]{1,128}"), "logging": flag((call("aws", "trail_status", ("--name", t["TrailARN"]))[0] or {}).get("IsLogging"))}


def aws(args):
    who, _ = call("aws", "who")
    number_ = keep((who or {}).get("Account"), r"\d{12}")
    if not number_:
        sys.exit("AWS에 접속하지 못했습니다(%s). 터미널에서 aws sts get-caller-identity 가 되는지 먼저 확인하세요." % (next(iter(missing.values()), "계정 번호를 읽지 못함")))
    groups, servers, databases, buckets, trails = (call("aws", k)[0] for k in ("groups", "servers", "databases", "buckets", "trails"))
    summary = ((call("aws", "account")[0] or {}).get("SummaryMap")) or {}
    root = {k: number(summary.get(n), 1000) for k, n in (("mfa", "AccountMFAEnabled"), ("root_keys", "AccountAccessKeysPresent"), ("root_password", "AccountPasswordPresent"))}
    found = {
        "groups": rows("groups", groups, lambda o: o.get("SecurityGroups") or [], aws_group),
        "servers": rows("servers", servers, lambda o: [i for r in o.get("Reservations") or [] for i in r.get("Instances") or [] if (i.get("State") or {}).get("Name") != "terminated"], aws_server),
        "databases": rows("databases", databases, lambda o: o.get("DBInstances") or [], aws_database),
        "buckets": rows("buckets", buckets, lambda o: [b["Name"] for b in o.get("Buckets") or [] if keep(b.get("Name"), r"[a-zA-Z0-9][\w.-]{1,254}")], aws_bucket),
        "account": dict({k: None if v is None else v > 0 for k, v in root.items()}, block=aws_block(*call("aws", "account_block", ("--account-id", number_), ("NoSuchPublicAccessBlockConfiguration",)))),
        "trails": rows("trails", trails, lambda o: [t for t in o.get("trailList") or [] if keep(t.get("TrailARN"), r"arn:[\w:./-]{10,300}")], aws_trail),
    }
    return number_, args.region, found


def main():
    ap = argparse.ArgumentParser(description="클라우드 설정을 읽기만 해서 Prism에 올릴 파일을 만듭니다.")
    sub = ap.add_subparsers(dest="provider")
    sub.required = True
    a = sub.add_parser("aws", help="AWS 계정의 한 리전")
    a.add_argument("--region", required=True, help="예: ap-northeast-2")
    a.add_argument("--profile", help="aws 명령에 만들어 둔 프로필 이름")
    args = ap.parse_args()
    if not keep(args.region, r"[a-z]{2}(-[a-z]+)+-\d"):
        ap.error("리전의 형식이 틀립니다. 예: ap-northeast-2")
    options.extend(["--output", "json", "--region", args.region] + (["--profile", args.profile] if args.profile else []))
    account, region, found = {"aws": aws}[args.provider](args)
    text = json.dumps({"schema": "prism.cloud/1", "provider": args.provider, "at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "account": account, "region": region,
                       "found": found, "cut": cut, "commands": ran, "not_collected": missing}, ensure_ascii=False, indent=1)
    print(text.replace(account, "x" * (len(account) - 4) + account[-4:]))  # 버킷과 추적의 이름에 들어 있는 계정 번호까지 가린다


if __name__ == "__main__":
    main()
