"""실제 클라우드의 자료(Phase 3B·3C): 읽기 전용 수집기, 엄격한 반입, 규칙과 전후 비교, Terraform 선언과의 비교.
진짜 계정에는 연결하지 않는다. 가짜 명령이 사업자 문서의 응답 모양으로 답한다. 진짜로 확인할 것은 docs/TO_VERIFY.md에 있다."""
import copy
import json
import os
import re
import subprocess
import sys
import time

import pytest

from prism import cloud, collect_cloud, rules

from .helpers import ROOT
from .test_api import Web, home, project, report, run_scan, web  # noqa: F401
from .test_backup import bring, edit  # noqa: F401
from .test_deploy import put_host

ACCOUNT, SECRET = "123456789012", "real-looking-secret-77"
COLLECTOR = ROOT / "prism" / "collect_cloud.py"


def tcp(port, *cidrs, to=None, **k):
    return {"IpProtocol": "tcp", "FromPort": port, "ToPort": to or port, "IpRanges": [{"CidrIp": c, "Description": SECRET} for c in cidrs], "Ipv6Ranges": [], "PrefixListIds": [], "UserIdGroupPairs": []} | k


def sg(n, name, *perms):
    return {"GroupId": f"sg-{n:08x}", "GroupName": name, "Description": SECRET, "VpcId": "vpc-1a2b3c4d", "OwnerId": ACCOUNT, "Tags": [{"Key": "k", "Value": SECRET}], "IpPermissions": list(perms),
            "IpPermissionsEgress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}


def aws_world(**k):
    """허술한 계정 하나. 값은 'aws ... --output json'이 내보내는 모양이다."""
    on = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
    w = {
        "sts get-caller-identity": {"UserId": "AIDASAMPLEUSERID", "Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:user/alice"},
        "ec2 describe-security-groups": {"SecurityGroups": [sg(1, "shop-db", tcp(3306, "0.0.0.0/0")), sg(2, "shop-web", tcp(443, "0.0.0.0/0"), tcp(22, "203.0.113.7/32")),
                                                            sg(3, "shop-ops", tcp(22, "0.0.0.0/1", "128.0.0.0/1")), sg(4, "old", {"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}),
                                                            sg(5, "listed", tcp(5432, PrefixListIds=[{"PrefixListId": "pl-1"}])), sg(6, "ping", {"IpProtocol": "icmp", "FromPort": -1, "ToPort": -1, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]})]},
        "ec2 describe-instances": {"Reservations": [{"Instances": [
            {"InstanceId": "i-0000000a", "State": {"Name": "running"}, "PublicIpAddress": "198.51.100.9", "Tags": [{"Key": "Name", "Value": "shop web"}, {"Key": "Password", "Value": SECRET}], "KeyName": SECRET,
             "SecurityGroups": [{"GroupId": "sg-00000002"}, {"GroupId": "sg-00000003"}], "MetadataOptions": {"State": "applied", "HttpTokens": "optional", "HttpEndpoint": "enabled"}, "NetworkInterfaces": []},
            {"InstanceId": "i-0000000b", "State": {"Name": "stopped"}, "SecurityGroups": [], "NetworkInterfaces": [{"Groups": [{"GroupId": "sg-00000002"}], "Ipv6Addresses": []}], "MetadataOptions": {"HttpTokens": "required", "HttpEndpoint": "enabled"}},
            {"InstanceId": "i-0000000c", "State": {"Name": "terminated"}}]}]},
        "rds describe-db-instances": {"DBInstances": [{"DBInstanceIdentifier": "shop-db", "Engine": "mysql", "MasterUsername": SECRET, "Endpoint": {"Address": "shop-db.abc.ap-northeast-2.rds.amazonaws.com", "Port": 3306},
                                                       "PubliclyAccessible": True, "StorageEncrypted": False, "BackupRetentionPeriod": 0, "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-00000001", "Status": "active"}]}]},
        "s3api list-buckets": {"Buckets": [{"Name": f"shop-web-{ACCOUNT}"}, {"Name": "shop-private"}, {"Name": "shop-policy"}], "Owner": {"ID": "7009a8971cd5"}},
        "s3api get-public-access-block": {f"shop-web-{ACCOUNT}": "NoSuchPublicAccessBlockConfiguration", "shop-private": {"PublicAccessBlockConfiguration": on}, "shop-policy": {"PublicAccessBlockConfiguration": on | {"RestrictPublicBuckets": False}}},
        "s3api get-bucket-policy-status": {f"shop-web-{ACCOUNT}": "NoSuchBucketPolicy", "shop-private": {"PolicyStatus": {"IsPublic": True}}, "shop-policy": {"PolicyStatus": {"IsPublic": True}}},
        "s3api get-bucket-acl": {f"shop-web-{ACCOUNT}": {"Grants": [{"Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"}]},
                                 "shop-private": {"Grants": [{"Grantee": {"ID": "7009a8971cd5"}, "Permission": "FULL_CONTROL"}]}, "shop-policy": {"Grants": []}},
        "s3control get-public-access-block": "NoSuchPublicAccessBlockConfiguration",
        "iam get-account-summary": {"SummaryMap": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1, "AccountPasswordPresent": 1, "Users": 27}},
        "cloudtrail describe-trails": {"trailList": [{"Name": "main", "TrailARN": f"arn:aws:cloudtrail:ap-northeast-2:{ACCOUNT}:trail/main", "S3BucketName": SECRET}]},
        "cloudtrail get-trail-status": {"IsLogging": False},
    }
    return w | {a.replace("_", " ", 1).replace("_", "-"): v for a, v in k.items()}


FAKE = '''#!{py}
import json, os, sys
with open({log!r}, "a") as f: f.write(json.dumps(sys.argv[1:]) + "\\n")
a, w = sys.argv[1:], json.load(open({world!r}))
v = w.get(" ".join(a[:2]), "InvalidAction")
for k in ("--bucket", "--accessControlGroupNo", "--cloudMysqlInstanceNo"):
    if isinstance(v, dict) and k in a: v = v.get(a[a.index(k) + 1], "NoSuchBucket")
if isinstance(v, str):
    if v.startswith("SAY "): print(v[4:]); sys.exit(1)
    if v == "TEXT": print("not json"); sys.exit(0)
    sys.stderr.write("\\nAn error occurred (%s) when calling the X operation: {secret}\\n" % v); sys.exit(254)
print(json.dumps(v))
'''


def collect(tmp, world, *args, tool="aws", want=0):
    box = tmp / "bin"
    box.mkdir(exist_ok=True)
    (tmp / "world.json").write_text(json.dumps(world))
    (tmp / "calls").unlink(missing_ok=True)
    if world is not None:
        (box / tool).write_text(FAKE.format(py=sys.executable, log=str(tmp / "calls"), world=str(tmp / "world.json"), secret=SECRET))
        (box / tool).chmod(0o755)
    r = subprocess.run([sys.executable, "-I", str(COLLECTOR), *(args or ("aws", "--region", "ap-northeast-2", "--profile", "my-profile"))], capture_output=True, text=True, env={"PATH": str(box), "AWS_SECRET_ACCESS_KEY": SECRET})
    assert r.returncode == want, r.stderr
    return r.stdout if want == 0 else r.stderr


def calls(tmp):
    return [json.loads(x) for x in (tmp / "calls").read_text().splitlines()]


def put(web, P, raw, name="shop 계정", want=200, save=True):
    return web("POST", f"{P}/cloud", want, files={"file": ("aws.json", raw)}, data={"name": name, **({"save": "true"} if save else {})})


def now(web, P, i=0):
    return web("GET", f"{P}/cloud")["accounts"][i]


def names(rows):
    return sorted((x["rule"], x["resource"]) for x in rows)


# ---------------- 수집기
def test_collector_reads_only_and_keeps_no_secrets(tmp_path):
    text = collect(tmp_path, aws_world())
    for bad in (SECRET, ACCOUNT, "203.0.113", "198.51.100", "rds.amazonaws.com", "alice", "AIDASAMPLE", "my-profile", "Password", "7009a8971cd5"):
        assert bad not in text, bad
    d = json.loads(text)
    assert d["account"] == "xxxxxxxx9012" and d["not_collected"] == {} and d["found"]["buckets"][0]["name"] == "shop-web-xxxxxxxx9012"
    done = calls(tmp_path)
    assert {" ".join(c[:2]) for c in done} == set(collect_cloud.COMMANDS["aws"].values()) == {c.removeprefix("aws ") for c in d["commands"]}
    assert all(c[1].startswith(("get-", "list-", "describe-")) and c[-2:] == ["--profile", "my-profile"] and "--region" in c for c in done)


def test_collector_code_has_no_other_way_out():
    """수집기가 부를 수 있는 것은 COMMANDS의 읽기 명령뿐이고, 스스로 네트워크를 쓰거나 셸을 거치지 않는다."""
    code = COLLECTOR.read_text()
    assert code.count("subprocess.run(") == 1 and "shell=" not in code and not re.search(r"\b(socket|urllib|http\.client|requests|eval|exec|os\.system|Popen)\b", code)
    for tool, cs in collect_cloud.COMMANDS.items():
        for c in cs.values():
            verb = c.split()[0 if tool == "k8s" else 1]
            assert re.match(r"(get|list|describe)", verb) and not re.search(r"secret|configmap|\bexec\b", c), c


def test_policy_allows_exactly_what_the_collector_calls():
    """최소 권한: 부르는 명령마다 권한 하나, 그 밖의 권한은 없다. sts get-caller-identity는 권한이 필요 없다."""
    need = {"groups": "ec2:DescribeSecurityGroups", "servers": "ec2:DescribeInstances", "databases": "rds:DescribeDBInstances", "buckets": "s3:ListAllMyBuckets", "bucket_block": "s3:GetBucketPublicAccessBlock",
            "bucket_policy": "s3:GetBucketPolicyStatus", "bucket_acl": "s3:GetBucketAcl", "account_block": "s3:GetAccountPublicAccessBlock", "account": "iam:GetAccountSummary",
            "trails": "cloudtrail:DescribeTrails", "trail_status": "cloudtrail:GetTrailStatus"}
    assert set(need) | {"who"} == set(collect_cloud.COMMANDS["aws"])
    policy = json.loads((ROOT / "prism/policies/aws-read.json").read_text())
    assert [s["Effect"] for s in policy["Statement"]] == ["Allow"] and sorted(policy["Statement"][0]["Action"]) == sorted(need.values())
    assert "sts:ExternalId" in (ROOT / "prism/policies/aws-trust.json").read_text() and set(cloud.POLICIES) == {p.name for p in (ROOT / "prism/policies").iterdir()}


def test_what_cannot_be_read_is_not_called_clean(web, tmp_path):
    P = project(web)
    w = aws_world(ec2_describe_security_groups="UnauthorizedOperation", rds_describe_db_instances="TEXT", cloudtrail_get_trail_status="AccessDeniedException", s3control_get_public_access_block="AccessDenied",
                  iam_get_account_summary="Throttling")
    text = collect(tmp_path, w)
    d = json.loads(text)
    assert SECRET not in text and d["found"]["groups"] is None and d["found"]["databases"] is None
    assert d["not_collected"] == {"aws ec2 describe-security-groups": "읽기 권한이 없음", "aws rds describe-db-instances": "결과를 읽지 못함", "aws cloudtrail get-trail-status": "읽기 권한이 없음",
                                  "aws s3control get-public-access-block": "읽기 권한이 없음", "aws iam get-account-summary": "실행에 실패함"}
    a = put(web, P, text)
    assert {"aws-no-trail", "aws-root-mfa", "aws-root-key"} <= {x["rule"] for x in a["unknown"]} and not {"cloud-firewall-open", "aws-no-trail"} & {x["rule"] for x in a["problems"]}
    assert ("aws-s3-public", "shop-policy") in names(a["unknown"])  # 계정 설정을 못 읽어 공개인지 알 수 없다
    assert "만료" in collect(tmp_path, {"sts get-caller-identity": "ExpiredToken"}, want=1)
    os.remove(tmp_path / "bin" / "aws")
    assert "명령이 없음" in subprocess.run([sys.executable, "-I", str(COLLECTOR), "aws", "--region", "ap-northeast-2"], capture_output=True, text=True, env={"PATH": str(tmp_path / "bin")}).stderr


def test_region_is_checked_before_anything_runs(tmp_path):
    collect(tmp_path, aws_world(), "aws", "--region", "x; rm -rf /", want=2)
    assert not (tmp_path / "calls").exists()


def test_names_from_the_account_are_not_options(tmp_path):
    """버킷과 추적의 이름은 계정에서 온 값이다. 명령의 옵션처럼 생긴 이름은 넘기지 않는다."""
    w = aws_world(s3api_list_buckets={"Buckets": [{"Name": "--endpoint-url=http://evil"}, {"Name": "shop-private"}]}, cloudtrail_describe_trails={"trailList": [{"Name": "x", "TrailARN": "--debug"}]})
    d = json.loads(collect(tmp_path, w))
    assert [b["name"] for b in d["found"]["buckets"]] == ["shop-private"] and not any("evil" in " ".join(c) or "--debug" in c for c in calls(tmp_path))


def test_too_many_resources_are_reported_as_cut(web, tmp_path):
    text = collect(tmp_path, aws_world(ec2_describe_security_groups={"SecurityGroups": [sg(n, f"g{n}") for n in range(1, 502)]}))
    d = json.loads(text)
    assert d["cut"] == ["groups"] and len(d["found"]["groups"]) == 500
    assert put(web, project(web), text)["cut"] == ["groups"]


# ---------------- 규칙
def test_problems_and_what_is_fine(web, tmp_path):
    P = project(web)
    a = put(web, P, collect(tmp_path, aws_world()))
    assert names(a["problems"]) == sorted([
        ("cloud-firewall-open", "shop-db"), ("cloud-firewall-open", "shop-ops"), ("cloud-firewall-open", "old"), ("aws-rds-public", "shop-db"), ("aws-rds-plain", "shop-db"), ("aws-rds-no-backup", "shop-db"),
        ("aws-imdsv1", "shop web"), ("aws-s3-public", "shop-web-xxxxxxxx9012"), ("aws-s3-public", "shop-policy"), ("aws-s3-no-guard", "shop-web-xxxxxxxx9012"), ("aws-s3-no-guard", "shop-policy"),
        ("aws-root-mfa", "루트 사용자"), ("aws-root-key", "루트 사용자"), ("aws-no-trail", "이 리전")])
    by = {(x["rule"], x["resource"]): x for x in a["problems"]}
    assert by["cloud-firewall-open", "shop-db"]["severity"] == "CRITICAL" and "RDS shop-db" in by["cloud-firewall-open", "shop-db"]["detail"]
    assert by["cloud-firewall-open", "old"]["severity"] == "HIGH" and "붙어 있지 않음" in by["cloud-firewall-open", "old"]["detail"] and "모든 포트" in by["cloud-firewall-open", "old"]["detail"]
    assert "관리 포트 22" in by["cloud-firewall-open", "shop-ops"]["detail"]  # 둘로 나눠 적은 0.0.0.0/1 + 128.0.0.0/1
    assert by["aws-rds-public", "shop-db"]["severity"] == "CRITICAL" and by["aws-s3-public", "shop-policy"]["detail"] == "버킷 정책으로 공개됨"
    assert names(a["unknown"]) == [("cloud-firewall-open", "listed")]
    assert all(x["state"] is None and x["why"] and x["fix"] for x in a["problems"]) and "보지 않습니다" in a["unseen"]


@pytest.mark.parametrize("account,bucket,policy,acl,want", [
    ([], [], True, False, True), ([], [], False, True, True), ([], [], False, False, False), ([True] * 4, [], True, True, False), ([], [True] * 4, True, True, False), (None, [], True, False, None), (None, [True] * 4, True, True, False),
    ([], [], None, False, None), ([], [], None, True, True), ([], [False, True, False, False], False, True, False), ([], [False, True, False, False], True, True, True), ([], None, False, None, None), (None, None, False, False, False)])
def test_public_bucket_truth_table(account, bucket, policy, acl, want):
    f = {"groups": None, "servers": None, "databases": None, "trails": None, "account": {"mfa": None, "root_keys": None, "root_password": None, "block": account},
         "buckets": [{"name": "b", "block": bucket, "policy_public": policy, "acl_public": acl}]}
    assert next(x[3] for x in cloud._aws(f, []) if x[0] == "aws-s3-public") is want


# ---------------- 반입
TAMPER = {
    "모르는 칸": lambda d: d.update(note=SECRET),
    "종류 안의 모르는 칸": lambda d: d["found"]["databases"][0].update(password=SECRET),
    "모르는 종류": lambda d: d["found"].update(secrets=[SECRET]),
    "빠진 종류": lambda d: d["found"].pop("groups"),
    "계정 번호 전체": lambda d: d.update(account=ACCOUNT),
    "리전": lambda d: d.update(region=SECRET),
    "이름 자리의 긴 글": lambda d: d["found"]["groups"][0].update(name="a" * 300),
    "줄바꿈이 든 이름": lambda d: d["found"]["groups"][0].update(name="a\nb"),
    "태그처럼 생긴 이름": lambda d: d["found"]["groups"][0].update(name="<img src=x>"),
    "읽지 못한 규칙": lambda d: d["found"]["groups"][0].update(open=None),
    "포트": lambda d: d["found"]["groups"][0]["open"].append(["tcp", -1, 70000]),
    "숫자 자리의 참거짓": lambda d: d["found"]["databases"][0].update(backup_days=True),
    "차단 설정의 개수": lambda d: d["found"]["buckets"][0].update(block=[True]),
    "너무 많은 자원": lambda d: d["found"].update(groups=d["found"]["groups"] * 200),
    "부르지 않는 명령": lambda d: d["commands"].append("aws ec2 terminate-instances"),
    "명령의 형식": lambda d: d["commands"].append({"a": 1}),
    "이유": lambda d: d["not_collected"].update({"aws sts get-caller-identity": SECRET}),
    "미래": lambda d: d.update(at="2099-01-01T00:00:00+00:00"),
    "시간대": lambda d: d.update(at="2026-01-01T00:00:00"),
    "형식 이름": lambda d: d.update(schema="prism.cloud/2"),
    "사업자": lambda d: d.update(provider="gcp"),
    "사업자의 형식": lambda d: d.update(provider=["aws"]),
    "다 적지 못한 종류": lambda d: d.update(cut=["x"]),
}


@pytest.mark.parametrize("why", TAMPER)
def test_changed_file_is_refused_without_echo(web, tmp_path, why):
    P, d = project(web), json.loads(collect(tmp_path, aws_world()))
    TAMPER[why](d)
    r = put(web, P, json.dumps(d), want=400)
    assert SECRET not in json.dumps(r, ensure_ascii=False) and "받지 않았습니다" in r["detail"] and web("GET", f"{P}/cloud")["reports"] == []


def test_other_files_and_people_are_refused(web, tmp_path):
    P, raw = project(web, members=[("viewer", "viewer")]), collect(tmp_path, aws_world())
    for bad in (b"", b"[]", b"{}", b"\xff\xfe", b"[" * 200_000, raw.replace('"cut"', '"at": "x", "cut"').encode()):
        put(web, P, bad, want=400)
    put(web, P, raw, name="a/b", want=400)
    put(web, P, b" " * ((5 << 20) + 1), want=400)
    put(Web("viewer"), P, raw, want=403)
    Web("outsider")("GET", f"{P}/cloud", 404)
    Web("viewer")("GET", f"{P}/cloud")
    assert put(web, P, raw, save=False)["saved"] is False and web("GET", f"{P}/cloud")["reports"] == []
    put(web, P, raw)
    assert "이미" in put(web, P, raw, want=400)["detail"]
    put(web, project(web, name="수업", kind="lesson"), raw, want=400)
    assert "def main" in web("GET", "/api/collector/cloud").text and "s3:GetBucketAcl" in web("GET", "/api/collector/policy/aws-read.json").text
    web("GET", "/api/collector/policy/..%2Fapi.py", 404)


# ---------------- 전후 비교
def later(text, minutes, change=None):
    """시각만 늦춘 자료. 실제로는 수집기를 다시 실행한 것에 해당한다."""
    d = json.loads(text)
    h, m = divmod(minutes, 60)
    d["at"] = f"2026-01-02T{h:02}:{m:02}:00+00:00"
    if change:
        change(d["found"], d)
    return json.dumps(d)


def test_fixed_remains_new_and_not_seen(web, tmp_path):
    P, raw = project(web), collect(tmp_path, aws_world())
    put(web, P, later(raw, 0))

    def after(f, d):
        f["groups"] = [g | ({"open": []} if g["name"] == "shop-db" else {}) for g in f["groups"] if g["name"] != "old"]  # 하나는 고치고 하나는 지웠다
        f["groups"][2]["open"] = [["tcp", 3389, 3389]]
        f["databases"] = None
        d["not_collected"] = {"aws rds describe-db-instances": "읽기 권한이 없음"}
        f["servers"][1]["imds"] = "v1"

    put(web, P, later(raw, 5, after))
    a = now(web, P)
    fixed = {(x["rule"], x["resource"]): x["how"] for x in a["fixed"]}
    assert "확인함" in fixed["cloud-firewall-open", "shop-db"] and "없음" in fixed["cloud-firewall-open", "old"] and len(fixed) == 2
    assert {x["resource"]: x["state"] for x in a["problems"] if x["rule"] == "aws-imdsv1"} == {"shop web": "remains", "i-0000000b": "new"}
    lost = [x for x in a["unknown"] if x["rule"].startswith("aws-rds")]
    assert len(lost) == 3 and all("읽지 못함" in x["detail"] for x in lost)  # 못 읽은 것을 고쳤다고 하지 않는다
    first = web("GET", f"{P}/cloud")["reports"][-1]
    web("POST", f"{P}/cloud/{first['id']}/withdraw", 400, json={"reason": " "})
    web("POST", f"{P}/cloud/{first['id']}/withdraw", json={"reason": "다른 계정의 자료"})
    assert now(web, P)["before"] is None and now(web, P)["fixed"] == [] and "제외한" in put(web, P, later(raw, 0), want=400)["detail"]


def test_cut_report_is_never_ready(web, tmp_path):
    """다 읽지 못한 자료에서 문제가 안 보인다고 '검토 가능'이라고 하지 않는다."""
    P, raw = project(web), collect(tmp_path, aws_world())

    def clean(f, d, cut=()):
        f.update(groups=[], servers=[], databases=[], buckets=[], trails=[{"name": "t", "logging": True}], account={"mfa": True, "root_keys": False, "root_password": True, "block": [True] * 4})
        d["cut"] = list(cut)

    note = lambda: cloud_area(web, P)["note"]  # noqa: E731
    put(web, P, later(raw, 0, clean))
    assert "문제를 찾지 못함" in note()
    put(web, P, later(raw, 1, lambda f, d: clean(f, d, ["servers"])))
    assert "확인하지 못한 것 1건" in note() and cloud_area(web, P)["state"] == "partial"
    many = lambda f, d: (clean(f, d, ["servers"]), f.update(groups=[{"id": "sg-00000001", "name": "g", "open": [["tcp", 3306, 3306]], "listed": [], "others": 0}]))  # noqa: E731
    put(web, P, later(raw, 2, many))
    x = now(web, P)["problems"][0]
    assert x["severity"] == "CRITICAL" and "확인 못 함" in x["detail"]  # 붙은 서버를 다 못 봤으면 심각도를 낮추지 않는다


@pytest.mark.parametrize("nets", [[{"Association": {"PublicIp": "198.51.100.1"}}], [{"PrivateIpAddresses": [{"PrivateIpAddress": "10.0.0.1"}, {"Association": {"PublicIp": "198.51.100.1"}}]}], [{"Ipv6Addresses": [{"Ipv6Address": "2001:db8::1"}]}]])
def test_public_address_on_any_interface(nets):
    assert collect_cloud.aws_server({"InstanceId": "i-0000000a", "NetworkInterfaces": [{}] + nets})["public"] is True
    assert collect_cloud.aws_server({"InstanceId": "i-0000000a", "NetworkInterfaces": [{"PrivateIpAddresses": [{"PrivateIpAddress": "10.0.0.1"}]}]})["public"] is False


def test_not_seen_before_is_not_new(web, tmp_path):
    """앞 자료에서 읽지 못한 문제를 '처음 나옴'이라고 하지 않는다."""
    P, raw = project(web), collect(tmp_path, aws_world())
    put(web, P, later(raw, 0, lambda f, d: f.update(groups=None)))
    put(web, P, later(raw, 1))
    got = {x["rule"]: x["state"] for x in now(web, P)["problems"]}
    assert got["cloud-firewall-open"] == "unseen" and got["aws-imdsv1"] == "remains"


def test_private_bucket_with_public_files_is_not_confirmed(web, tmp_path):
    """버킷의 ACL만 비공개로 바꾸면 파일마다 준 공개 설정은 남을 수 있다."""
    P, raw = project(web), collect(tmp_path, aws_world())
    put(web, P, later(raw, 0))
    put(web, P, later(raw, 1, lambda f, d: f["buckets"][0].update(acl_public=False, block=[])))
    a = now(web, P)
    assert ("aws-s3-public", "shop-web-xxxxxxxx9012") in names(a["unknown"]) and "aws-s3-public" not in {x["rule"] for x in a["fixed"]}
    put(web, P, later(raw, 2))
    put(web, P, later(raw, 3, lambda f, d: f["buckets"][0].update(block=[True] * 4)))
    assert ("aws-s3-public", "shop-web-xxxxxxxx9012") in names(now(web, P)["fixed"])


def test_read_replica_needs_no_backup_of_its_own():
    d = {"DBInstanceIdentifier": "r", "BackupRetentionPeriod": 0, "ReadReplicaSourceDBInstanceIdentifier": "shop-db"}
    assert collect_cloud.aws_database(d)["replica"] is True
    f = {"groups": [], "servers": [], "buckets": [], "trails": [], "account": {"mfa": True, "root_keys": False, "root_password": True, "block": []}}
    assert [any(x[0] == "aws-rds-no-backup" and x[3] for x in cloud._aws(f | {"databases": [collect_cloud.aws_database(y)]}, [])) for y in (d, d | {"ReadReplicaSourceDBInstanceIdentifier": None})] == [False, True]


def test_account_wide_problems_are_counted_once(web, tmp_path):
    """S3와 루트 계정의 문제를 리전마다 다시 세지 않는다. 가장 늦은 자료의 것만 본다."""
    P, raw = project(web), collect(tmp_path, aws_world())
    put(web, P, later(raw, 0))
    put(web, P, later(raw, 1, lambda f, d: (d.update(region="us-east-1"), f["account"].update(mfa=True))))
    seoul, us = web("GET", f"{P}/cloud")["accounts"]
    assert not {"aws-root-mfa", "aws-root-key", "aws-s3-public"} & {x["rule"] for x in seoul["problems"]} and "us-east-1" in seoul["notes"][0] and us["notes"] == []
    assert "aws-root-key" in {x["rule"] for x in us["problems"]} and "cloud-firewall-open" in {x["rule"] for x in seoul["problems"]}


def test_order_of_upload_does_not_matter_and_regions_are_apart(web, tmp_path):
    P, raw = project(web), collect(tmp_path, aws_world())
    put(web, P, later(raw, 30, lambda f, d: f.update(groups=[])))
    late = put(web, P, later(raw, 10))
    assert late["before"] is None and late["at"].startswith("2026-01-02T00:10")
    assert now(web, P)["at"].startswith("2026-01-02T00:30") and len(now(web, P)["fixed"]) == 3
    put(web, P, later(raw, 40, lambda f, d: d.update(region="us-east-1")))
    both = web("GET", f"{P}/cloud")["accounts"]
    assert [a["region"] for a in both] == ["ap-northeast-2", "us-east-1"] and both[1]["before"] is None


# ---------------- 선언과 실제
TF = '''
resource "aws_security_group" "db" {
  name = "shop-db"
  ingress {
    from_port = 3306
    to_port = 3306
    protocol = "tcp"
    security_groups = [aws_security_group.web.id]
  }
}
resource "aws_security_group" "web" { name = "shop-web" }
resource "aws_vpc_security_group_ingress_rule" "https" {
  security_group_id = aws_security_group.web.id
  cidr_ipv4 = "0.0.0.0/0"
  from_port = 443
  to_port = 443
  ip_protocol = "tcp"
}
resource "aws_security_group" "ops" {
  name = "shop-ops"
  ingress {
    from_port = 22
    to_port = 23
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_security_group" "gone" {
  name = "never-made"
  ingress {
    from_port = 80
    to_port = 80
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_security_group" "var" { name = var.sg_name }
resource "aws_db_instance" "main" {
  identifier = "shop-db"
  publicly_accessible = false
}
'''


def declared(web, P, monkeypatch, tmp_path, tf=TF):
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    (src / "main.tf").write_text(tf)
    run_scan(web, P, monkeypatch, {**report(), "declared": rules.declared(src)})


def drift(web, P):
    return {(d["declared"] or "-", d["real"]): (d["level"], d["text"]) for d in now(web, P)["drift"]}


def test_a_declared_and_real_side_by_side(web, tmp_path, monkeypatch):
    """로드맵 3B의 통과 조건: 선언(Terraform)과 실제 상태의 차이를 표시한다."""
    P = project(web)
    put(web, P, collect(tmp_path, aws_world()))
    assert now(web, P)["drift"] is None
    declared(web, P, monkeypatch, tmp_path)
    d = drift(web, P)
    assert d["aws_security_group.db", "shop-db"] == ("risk", "선언에는 없는 포트가 실제로는 모든 주소에 열려 있음: 3306")
    assert d["aws_db_instance.main", "shop-db"][0] == "risk" and "비공개인데" in d["aws_db_instance.main", "shop-db"][1]
    assert d["aws_security_group.web", "shop-web"][0] == "same"  # 따로 적은 규칙까지 합쳐서 본다
    assert d["aws_security_group.ops", "shop-ops"] == ("check", "선언은 모든 주소에 여는데 실제로는 열려 있지 않은 포트: 23")
    assert d["aws_security_group.gone", "never-made"][0] == "check" and d["aws_security_group.var", None][0] == "unknown"
    assert d["-", "old"][0] == "check" and ("-", "listed") not in d
    html = web("GET", f"{P}/report").text
    assert "실제 클라우드: AWS" in html and "never-made" in html and ACCOUNT not in html


def test_unsure_names_and_unread_declarations_are_not_called_drift(web, tmp_path, monkeypatch):
    P, w = project(web), aws_world()
    w["ec2 describe-security-groups"]["SecurityGroups"].append(sg(9, "shop-web"))
    put(web, P, collect(tmp_path, w))
    declared(web, P, monkeypatch, tmp_path, '''
resource "aws_security_group" "web" { name = "shop-web" }
resource "aws_security_group" "db" {
  name = "shop-db"
  ingress {
    from_port = var.port
    to_port = var.port
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}''')
    d = drift(web, P)
    assert d["aws_security_group.web", "shop-web"] == ("unknown", "이름이 같은 것이 2개라 어느 것인지 알 수 없음") and d["aws_security_group.db", "shop-db"][0] == "unknown"


@pytest.mark.parametrize("a,b,want", [([[0, 65535]], [[443, 443]], [[0, 442], [444, 65535]]), ([[80, 90]], [[80, 85], [86, 90]], []), ([[22, 22]], [], [[22, 22]]), ([], [[1, 2]], []), ([[1, 5], [3, 9]], [[4, 4]], [[1, 3], [3, 3], [5, 5], [5, 9]])])
def test_port_ranges_minus(a, b, want):
    assert cloud._minus(a, b) == want


def test_undeclared_group_with_a_databases_name_is_still_shown(web, tmp_path, monkeypatch):
    """RDS와 보안 그룹의 이름이 같아도 서로를 가리지 않는다."""
    P = project(web)
    put(web, P, collect(tmp_path, aws_world()))
    declared(web, P, monkeypatch, tmp_path, 'resource "aws_db_instance" "m" { identifier = "shop-db" }\nresource "aws_security_group" "w" { name = "shop-web" }')
    assert drift(web, P)["-", "shop-db"][0] == "check"


# ---------------- 다른 화면
def cloud_area(web, P):
    return next(a for a in web("GET", f"{P}/trust")["areas"] if a["key"] == "cloud")


def test_trust_tasks_and_backup(web, tmp_path, monkeypatch):
    P = project(web)
    area = lambda: cloud_area(web, P)  # noqa: E731
    assert "실제 클라우드 계정은 확인하지 않음" in area()["note"]
    r = run_scan(web, P, monkeypatch, report(source=["s1" * 8]))
    before = web("GET", f"{P}/scans/{r['id']}/results")["tasks"]
    put(web, P, collect(tmp_path, aws_world()))
    assert area()["state"] == "action" and "실제 AWS에서 본 문제 14건" in area()["note"]
    got = web("GET", f"{P}/scans/{r['id']}/results")["tasks"]
    mine = [t for t in got if "cloud-firewall-open" in t["title"]]
    assert mine and mine[0]["class"] == 2 and "보안 그룹에서만" in mine[0]["explain"]["fix"] and [t["class"] for t in got] == sorted(t["class"] for t in got) and before[0]["class"] == 1 and before[0] == got[0]
    j = web("GET", f"{P}/judgment")
    raw = web("GET", f"{P}/backup").content
    Q = f"/api/projects/{bring(web, raw)['id']}"
    assert now(web, Q)["problems"] == now(web, P)["problems"] and web("GET", f"{Q}/judgment").get("undefined") == j.get("undefined")
    row = lambda d: d["tables"]["cloud_reports"][0]  # noqa: E731
    for bad in (lambda h, d: row(d)["data"]["found"].update(password=SECRET), lambda h, d: row(d).update(at="2099-01-01T00:00:00+00:00"), lambda h, d: row(d).update(at="어제"),
                lambda h, d: row(d).update(name="a/b"), lambda h, d: row(d).update(provider="gcp"), lambda h, d: row(d).update(data=[]),
                *(lambda h, d, k=k: row(d)["data"].update({k: SECRET}) for k in ("at", "commands", "schema", "provider"))):
        bring(web, edit(raw, bad), 400)


def test_collector_shape_and_parser_agree(tmp_path):
    """수집기가 만드는 칸과 Prism이 받는 칸이 어긋나면 진짜 자료를 거부하게 된다. 빈 계정으로도 확인한다."""
    empty = {k: {} for k in aws_world()} | {"sts get-caller-identity": {"Account": ACCOUNT}}
    for w in (aws_world(), empty):
        _, kind, data = cloud.parse(collect(tmp_path, w).encode())
        assert kind == "aws" and cloud.wrong(kind, copy.deepcopy(data)) is None


def test_server_report_in_a_backup_passes_the_same_check(web):
    P = project(web)
    put_host(web, P, json.dumps({"schema": "prism.host/1", "at": "2026-01-02T00:00:00+00:00", "listening": ["0.0.0.0:22"], "containers": [], "commands": [], "not_collected": {}}))
    raw = web("GET", f"{P}/backup").content
    row = lambda d: d["tables"]["host_reports"][0]  # noqa: E731
    for bad in (lambda h, d: row(d).update(at="2099-01-01T00:00:00+00:00"), lambda h, d: row(d)["data"].update(note=SECRET), lambda h, d: row(d).update(server="a/b"),
                *(lambda h, d, k=k: row(d)["data"].update({k: SECRET}) for k in ("at", "commands", "schema", "by"))):
        assert SECRET not in bring(web, edit(raw, bad), 400)["detail"]
    Q = f"/api/projects/{bring(web, raw)['id']}"
    assert [h["listening"] for h in web("GET", f"{Q}/hosts")] == [["0.0.0.0:22"]]


# ---------------- Kubernetes
def kube(kind, ns, name, spec=None, labels=None, status=None, **more):
    m = {"name": name, "uid": "0a1b2c3d-0000-4000-8000-000000000000", "labels": labels or {}, "annotations": {"note": SECRET}, **more}
    return {"apiVersion": "v1", "kind": kind, "metadata": m | ({"namespace": ns} if ns else {}), "spec": spec or {}, "status": status or {}}


def made_by(kind, name):
    return {"ownerReferences": [{"apiVersion": "apps/v1", "kind": kind, "name": name, "uid": "u", "controller": True}]}


def made_template(kind, ns, name, spec, labels):
    t = {"template": {"metadata": {"labels": labels}, "spec": spec}}
    return kube(kind, ns, name, {"schedule": "0 3 * * *", "jobTemplate": {"spec": t}} if kind == "CronJob" else {"replicas": 0, **t})


def bind(name, role, *subjects, ns=None):
    return {"kind": "RoleBinding" if ns else "ClusterRoleBinding", "metadata": {"name": name, **({"namespace": ns} if ns else {})}, "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
            "subjects": [{"kind": k, "name": n, **({"namespace": s} if s else {})} for k, s, n in subjects]}


def k8s_world(**k):
    """허술한 클러스터 하나. 칸은 Kubernetes v1.38의 OpenAPI 정의에 있는 것이다."""
    items = lambda *xs: {"apiVersion": "v1", "kind": "List", "items": list(xs), "metadata": {"resourceVersion": ""}}  # noqa: E731
    safe = {"runAsNonRoot": True, "allowPrivilegeEscalation": False}
    web_ = {"containers": [{"name": "web", "image": f"{ACCOUNT}.dkr.ecr.ap-northeast-2.amazonaws.com/web:1.2", "ports": [{"name": "https", "containerPort": 8443}], "securityContext": safe, "env": [{"name": "DB_PASSWORD", "value": SECRET}, {"name": "API_KEY", "valueFrom": {"secretKeyRef": {"name": SECRET, "key": "k"}}},
                                                                                                    {"name": "TOKEN", "value": "$(API_KEY)"}, {"name": "JWT_SECRET", "value": "/run/secrets/jwt"}, {"name": "MODE", "value": SECRET}]}]}
    labels = {"app": "web", "pod-template-hash": "7d9f8c6b5"}
    w = {
        "get namespaces": items(kube("Namespace", None, "kube-system"), kube("Namespace", None, "shop"), kube("Namespace", None, "safe", labels={"pod-security.kubernetes.io/enforce": "restricted"})),
        "get pods": items(
            kube("Pod", "shop", "web-7d9f8c6b5-aaaaa", web_, labels, {"phase": "Running", "podIP": "10.244.0.5"}, **made_by("ReplicaSet", "web-7d9f8c6b5")),
            kube("Pod", "shop", "web-7d9f8c6b5-bbbbb", web_, labels, {"phase": "Running"}, **made_by("ReplicaSet", "web-7d9f8c6b5")),
            kube("Pod", "shop", "agent-x1", {"hostPID": True, "volumes": [{"name": "s", "hostPath": {"path": "/var/run/docker.sock"}}, {"name": "d", "hostPath": {"path": "/data/shop"}}],
                                             "containers": [{"name": "a", "image": "agent", "securityContext": {"privileged": True, "runAsUser": 0, "capabilities": {"add": ["CAP_SYS_ADMIN", "CHOWN"]}}}]}, {"app": "agent"}, **made_by("DaemonSet", "agent")),
            kube("Pod", "safe", "db-0", {"securityContext": {"runAsUser": 999}, "containers": [{"name": "db", "image": "mysql@sha256:" + "a" * 64, "securityContext": {"allowPrivilegeEscalation": False}}]}, {"app": "db"}, **made_by("StatefulSet", "db")),
            kube("Pod", "shop", "old-job", {"containers": [{"name": "x", "image": "x", "securityContext": {"privileged": True}}]}, status={"phase": "Succeeded"}),
            kube("Pod", "kube-system", "kube-proxy-1", {"hostNetwork": True, "containers": [{"name": "p", "image": "p", "securityContext": {"privileged": True}}]})),
        "get deployments.apps,statefulsets.apps,daemonsets.apps,cronjobs.batch": items(made_template("Deployment", "shop", "web", web_, {"app": "web"}), made_template("StatefulSet", "safe", "db", {"containers": [{"name": "db", "securityContext": safe}]}, {"app": "db"}),
                                                                                      made_template("DaemonSet", "kube-system", "kube-proxy", {"containers": [{"name": "p", "securityContext": {"privileged": True}}]}, {})),
        "get services": items(
            kube("Service", "shop", "named", {"type": "NodePort", "selector": {"app": "db"}, "ports": [{"protocol": "TCP", "port": 80, "targetPort": "ssh"}]}),
            kube("Service", "shop", "db", {"type": "LoadBalancer", "ports": [{"protocol": "TCP", "port": 3306, "targetPort": 3306, "nodePort": 31306}]}, status={"loadBalancer": {"ingress": [{"ip": "8.8.4.4"}]}}),
            kube("Service", "shop", "web", {"type": "LoadBalancer", "selector": {"app": "web"}, "ports": [{"protocol": "TCP", "port": 443, "targetPort": "https"}]}, status={"loadBalancer": {"ingress": [{"hostname": "x.elb.amazonaws.com"}]}}),
            kube("Service", "shop", "ops", {"type": "NodePort", "ports": [{"protocol": "TCP", "port": 80, "targetPort": 22, "nodePort": 30022}]}),
            kube("Service", "shop", "inner", {"type": "LoadBalancer", "ports": [{"port": 5432}]}, status={"loadBalancer": {"ingress": [{"ip": "10.0.0.9"}]}}),
            kube("Service", "shop", "few", {"type": "LoadBalancer", "loadBalancerSourceRanges": ["203.0.113.0/24"], "ports": [{"port": 5432}]}, status={"loadBalancer": {"ingress": [{"ip": "8.8.8.8"}]}}),
            kube("Service", "safe", "db", {"type": "ClusterIP", "clusterIP": "10.96.0.7", "ports": [{"port": 3306}]})),
        "get ingresses.networking.k8s.io": items(kube("Ingress", "shop", "web", {"rules": [{"host": "shop.example.com"}]}), kube("Ingress", "shop", "tls", {"tls": [{"hosts": ["a.example.com"], "secretName": SECRET}]})),
        "get networkpolicies.networking.k8s.io": items(kube("NetworkPolicy", "safe", "deny", {"podSelector": {}, "policyTypes": ["Ingress"]}), kube("NetworkPolicy", "shop", "web", {"podSelector": {"matchLabels": {"app": "web"}}, "ingress": [{"ports": [{"port": 443}]}]}),
                                                       kube("NetworkPolicy", "shop", "out", {"podSelector": {}, "policyTypes": ["Egress"]})),
        "get rolebindings.rbac.authorization.k8s.io": items(bind("dev", "edit", ("Group", None, "system:authenticated"), ns="shop"), bind("ops", "admin", ("User", None, "alice@example.com"), ns="shop"),
                                                                 bind("kubeadm:bootstrap-signer-clusterinfo", "kubeadm:bootstrap-signer-clusterinfo", ("User", None, "system:anonymous"), ns="kube-public")),
        "get clusterrolebindings.rbac.authorization.k8s.io": items(bind("ci-admin", "cluster-admin", ("ServiceAccount", "shop", "ci"), ("User", None, "alice@example.com")), bind("cluster-admin", "cluster-admin", ("Group", None, "system:masters")),
                                                                  bind("open", "view", ("User", None, "system:anonymous")), bind("system:public-info-viewer", "system:public-info-viewer", ("Group", None, "system:unauthenticated")),
                                                                  bind("system:basic-user", "system:basic-user", ("Group", None, "system:authenticated")), bind("tiller", "cluster-admin", ("ServiceAccount", "kube-system", "tiller"))),
    }
    return w | {f"get {a}": v for a, v in k.items()}


KUBE_PROBLEMS = [("k8s-service-open", "shop/db"), ("k8s-service-open", "shop/ops"), ("k8s-host-access", "shop/agent (DaemonSet)"), ("k8s-plain-secret", "shop/web (Deployment)"), ("k8s-no-guard", "shop/agent (DaemonSet)"),
                 ("k8s-open-network", "shop"), ("k8s-no-pod-security", "shop"), ("k8s-ingress-plain", "shop/web"), ("k8s-wide-binding", "ci-admin"), ("k8s-wide-binding", "open"), ("k8s-wide-binding", "shop/dev")]


def test_kubernetes_from_collector_to_problems(web, tmp_path):
    raw = collect(tmp_path, k8s_world(), "k8s", "--context", "my-cluster", tool="kubectl")
    for bad in (SECRET, ACCOUNT, "alice", "my-cluster", "8.8.4.4", "10.244.0.5", "amazonaws.com", "example.com", "MODE", "API_KEY", "kube-proxy", "system:masters"):
        assert bad not in raw, bad
    done = calls(tmp_path)
    assert all(c[0] == "get" and c[-2:] == ["--context", "my-cluster"] for c in done) and {" ".join(c[:-2]) for c in done} == set(collect_cloud.COMMANDS["k8s"].values())
    P = project(web)
    a = put(web, P, raw, name="shop 클러스터")
    assert a["place"] == "클러스터 0a1b2c3d" and names(a["problems"]) == sorted(KUBE_PROBLEMS) and names(a["unknown"]) == [("k8s-service-open", "shop/named")] and a["drift"] is None
    by = {(x["rule"], x["resource"]): x for x in a["problems"]}
    assert by["k8s-service-open", "shop/db"]["severity"] == "CRITICAL" and "공인 주소가 있음" in by["k8s-service-open", "shop/db"]["detail"]
    assert by["k8s-service-open", "shop/ops"]["severity"] == "MEDIUM" and "관리 포트 22" in by["k8s-service-open", "shop/ops"]["detail"]
    agent = by["k8s-host-access", "shop/agent (DaemonSet)"]
    assert agent["severity"] == "HIGH" and agent["detail"] == "privileged, 노드의 /var/run/docker.sock 연결, 리눅스 권한 SYS_ADMIN, 노드의 PID 공유, 노드의 /data/shop 연결"
    assert by["k8s-plain-secret", "shop/web (Deployment)"]["detail"] == "환경 변수 DB_PASSWORD" and by["k8s-open-network", "shop"]["detail"] == "막는 정책이 없는 것 1개: agent"
    assert by["k8s-wide-binding", "open"]["severity"] == "HIGH" and by["k8s-wide-binding", "ci-admin"]["severity"] == "HIGH" and "서비스 계정 shop/ci" in by["k8s-wide-binding", "ci-admin"]["detail"]
    assert "system:authenticated" in by["k8s-wide-binding", "shop/dev"]["detail"]
    assert [x["pods"] for x in json.loads(raw)["found"]["workloads"]] == [1, 1, 2]
    assert "실제 Kubernetes에서 본 문제 11건" in cloud_area(web, P)["note"]


def test_kubernetes_fixed_after_new_pods(web, tmp_path):
    """파드 이름은 다시 만들 때마다 바뀐다. 같은 워크로드로 이어서 고쳐졌는지 본다."""
    P, w = project(web), k8s_world()
    put(web, P, later(collect(tmp_path, w, "k8s", tool="kubectl"), 0))
    pods = w["get pods"]["items"]
    for p in pods[:2]:
        p["metadata"]["name"] = "web-5c5c5c5c5-" + p["metadata"]["name"][-5:]
        p["metadata"]["labels"]["pod-template-hash"] = "5c5c5c5c5"
        p["metadata"]["ownerReferences"][0]["name"] = "web-5c5c5c5c5"
    w["get deployments.apps,statefulsets.apps,daemonsets.apps,cronjobs.batch"]["items"][0]["spec"]["template"]["spec"]["containers"][0]["env"] = pods[0]["spec"]["containers"][0]["env"] = pods[1]["spec"]["containers"][0]["env"] = []
    put(web, P, later(collect(tmp_path, w | {"get networkpolicies.networking.k8s.io": "Forbidden"}, "k8s", tool="kubectl"), 5))
    a = now(web, P)
    assert names(a["fixed"]) == [("k8s-plain-secret", "shop/web (Deployment)")] and "확인함" in a["fixed"][0]["how"]
    assert names(a["unknown"]) == [("k8s-open-network", "safe"), ("k8s-open-network", "shop"), ("k8s-service-open", "shop/named")] and "k8s-open-network" not in {x["rule"] for x in a["problems"]}
    assert all(x["state"] == "remains" for x in a["problems"])


def test_kubernetes_not_reachable_or_half_read(web, tmp_path):
    dead = {k: "SAY The connection to the server was refused" for k in k8s_world()}
    assert "접속하지 못했습니다" in collect(tmp_path, dead, "k8s", tool="kubectl", want=1)
    half = k8s_world(pods="Forbidden", **{"clusterrolebindings.rbac.authorization.k8s.io": "Forbidden"})
    a = put(web, project(web), collect(tmp_path, half, "k8s", tool="kubectl"))
    assert a["counts"]["workloads"] is None and a["counts"]["bindings"] is None and set(a["not_collected"].values()) == {"읽기 권한이 없음"}


@pytest.mark.parametrize("selector,want", [({}, True), ({"matchLabels": {"app": "web"}}, True), ({"matchLabels": {"app": "db"}}, False), ({"matchExpressions": [{"key": "app", "operator": "In", "values": ["web", "x"]}]}, True),
                                           ({"matchExpressions": [{"key": "app", "operator": "NotIn", "values": ["web"]}]}, False), ({"matchExpressions": [{"key": "tier", "operator": "NotIn", "values": ["web"]}]}, True),
                                           ({"matchExpressions": [{"key": "tier", "operator": "Exists"}]}, False), ({"matchExpressions": [{"key": "tier", "operator": "DoesNotExist"}]}, True), ({"matchExpressions": [{"key": "app", "operator": "Gt"}]}, False)])
def test_policy_selector(selector, want):
    assert collect_cloud.picks(selector, {"app": "web"}) is want


@pytest.mark.parametrize("ingress,want", [(None, True), ([], True), ([{}], False), ([{"from": []}], False), ([{"from": [{"podSelector": {}}]}], True), ([{"ports": [{"port": 80}]}], True), ([{"from": [{"podSelector": {}}]}, {}], False),
                                          ([{"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}], False), ([{"from": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["10.0.0.0/8"]}}]}], None), ([{"from": [{"ipBlock": {"cidr": "10.0.0.0/8"}}]}], True),
                                          ([{"from": [{"namespaceSelector": {}}]}], False), ([{"from": [{"namespaceSelector": {}, "podSelector": {"matchLabels": {"a": "b"}}}]}], True), ([{"from": [{"namespaceSelector": {}}], "ports": [{"port": 80}]}], True),
                                          ([{"ports": [{"protocol": "TCP"}]}], False), ([{"ports": [{"port": 1, "endPort": 65535}]}], False), ([{"ports": [{"port": 3306}]}], False), ([{"ports": [{"port": "mysql"}]}], False),
                                          ([{"ports": [{"port": "web"}]}], True), ([{"ports": [{"port": 3306}], "from": [{"podSelector": {"matchLabels": {"app": "web"}}}]}], True)])
def test_policy_that_allows_everything_is_not_a_guard(ingress, want):
    spec = {"podSelector": {}, **({} if ingress is None else {"ingress": ingress})}
    box = {"containers": [{"name": "x", "ports": [{"name": "mysql", "containerPort": 3306}, {"name": "web", "containerPort": 8080}]}]}
    assert collect_cloud.pod(kube("Pod", "a", "p", box), [kube("NetworkPolicy", "a", "n", spec)])["isolated"] is want
    assert collect_cloud.pod(kube("Pod", "a", "p", box | {"hostNetwork": True}), [kube("NetworkPolicy", "a", "n", spec)])["isolated"] is False  # 노드의 네트워크를 쓰면 정책이 막지 못한다
    assert collect_cloud.pod(kube("Pod", "a", "p", {"containers": []}), [kube("NetworkPolicy", "b", "n", {"podSelector": {}})])["isolated"] is False


def test_limited_load_balancer_can_still_be_open_on_the_nodes(web, tmp_path):
    """독립 검토. NodePort를 loadBalancerSourceRanges가 있는 LoadBalancer로 바꿔도 노드의 포트는 남는다."""
    P, w = project(web), k8s_world()
    db = lambda **s: {"get services": {"items": [kube("Service", "shop", "db", {"ports": [{"port": 3306, "nodePort": 31306}], **s}, status={"loadBalancer": {"ingress": [{"ip": "8.8.4.4"}]}})]}}  # noqa: E731
    put(web, P, later(collect(tmp_path, w | db(type="NodePort"), "k8s", tool="kubectl"), 0))
    put(web, P, later(collect(tmp_path, w | db(type="LoadBalancer", loadBalancerSourceRanges=["203.0.113.0/24"]), "k8s", tool="kubectl"), 1))
    x = next(x for x in now(web, P)["problems"] if x["rule"] == "k8s-service-open")
    assert x["state"] == "remains" and x["severity"] == "HIGH" and "nodePort" in x["detail"]
    w2 = {"get services": {"items": [kube("Service", "shop", "db", {"type": "LoadBalancer", "allocateLoadBalancerNodePorts": False, "loadBalancerSourceRanges": ["203.0.113.0/24"], "ports": [{"port": 3306}]})]}}
    put(web, P, later(collect(tmp_path, w | w2, "k8s", tool="kubectl"), 2))
    assert ("k8s-service-open", "shop/db") in names(now(web, P)["fixed"])


def test_workload_without_a_running_pod_is_not_called_fixed(web, tmp_path):
    """독립 검토. CronJob은 가끔만 돌고 Deployment는 0개로 줄일 수 있다. 설정이 그대로면 고쳐진 것이 아니다."""
    P, w, T = project(web), k8s_world(), "get deployments.apps,statefulsets.apps,daemonsets.apps,cronjobs.batch"
    bad = {"containers": [{"name": "x", "securityContext": {"privileged": True}, "env": [{"name": "DB_PASS", "value": SECRET}]}]}
    w[T]["items"].append(made_template("CronJob", "shop", "nightly", bad, {}))
    run = [kube("Pod", "shop", "nightly-28391234-abcde", bad, status={"phase": "Running"}, **made_by("Job", "nightly-28391234"))]
    put(web, P, later(collect(tmp_path, w | {"get pods": {"items": w["get pods"]["items"] + run}}, "k8s", tool="kubectl"), 0))
    mine = lambda xs: sorted(x["rule"] for x in xs if x["resource"] == "shop/nightly (CronJob)")  # noqa: E731
    want = ["k8s-host-access", "k8s-no-guard", "k8s-plain-secret"]
    assert mine(now(web, P)["problems"]) == want
    put(web, P, later(collect(tmp_path, w, "k8s", tool="kubectl"), 1))  # 지금은 돌지 않는다
    assert mine(now(web, P)["problems"]) == want and mine(now(web, P)["fixed"]) == []
    put(web, P, later(collect(tmp_path, w | {T: "Forbidden"}, "k8s", tool="kubectl"), 2))  # 선언을 읽지 못했다
    a = now(web, P)
    assert mine(a["unknown"]) == want and mine(a["fixed"]) == [] and a["cut"] == ["workloads"]


def test_cut_workloads_do_not_prove_a_namespace_is_guarded(web, tmp_path):
    P, w = project(web), k8s_world()
    put(web, P, later(collect(tmp_path, w, "k8s", tool="kubectl"), 0))

    def after(f, d):
        f["workloads"] = [x for x in f["workloads"] if x["name"] != "agent"]
        d["cut"] = ["workloads"]

    put(web, P, later(collect(tmp_path, w, "k8s", tool="kubectl"), 1, after))
    a = now(web, P)
    assert ("k8s-open-network", "shop") in names(a["unknown"]) and ("k8s-open-network", "shop") not in names(a["fixed"])


def test_what_a_pod_can_do_to_the_node_is_not_dropped():
    spec = {"volumes": [{"name": "a", "hostPath": {"path": "/run/desktop/mnt/host/c/Users/Hong Gildong/shop"}}],
            "containers": [{"name": "x", "ports": [{"containerPort": 3306, "hostPort": 3306}, {"containerPort": 80, "hostPort": 80}], "securityContext": {"capabilities": {"add": ["SYS_MODULE", "CHOWN"]}},
                            "env": [{"name": "DATABASE_URL", "value": "mysql://root:pw@db/shop"}, {"name": "MYSQL_ALLOW_EMPTY_PASSWORD", "value": "yes"}, {"name": "SITE", "value": "https://example.com/a:b@c"}]}]}
    x = collect_cloud.pod(kube("Pod", "a", "p", spec), [])
    assert x["host_paths"] == {"/run/desktop/mnt/host/c/Users/Hong_Gildong/shop"} and x["caps"] == {"SYS_MODULE"} and x["host_ports"] == {3306} and x["plain_secrets"] == {"DATABASE_URL"}
    assert set(collect_cloud.DOORS) == rules.DB | rules.ADMIN and rules.RISKY_CAPS <= set(collect_cloud.RISKY)


def test_names_do_not_carry_addresses_or_tokens(web, tmp_path):
    """사람이 지은 이름에 적힌 IP, 다른 계정의 번호, 토큰도 남기지 않는다. 고친 파일을 올려도 같다."""
    w = aws_world()
    inst = w["ec2 describe-instances"]["Reservations"][0]["Instances"][0]
    inst["Tags"] = [{"Key": "Name", "Value": "web ip-10-0-1-5 203.0.113.9 peer 999988887777 token=ghp_" + "a1" * 18}]
    raw = collect(tmp_path, w)
    got = next(x["name"] for x in json.loads(raw)["found"]["servers"] if x["id"] == inst["InstanceId"])
    assert got == "web ip-x.x.x.x x.x.x.x peer xxxxxxxx7777 [가림]"
    P = project(web)
    put(web, P, later(raw, 0, lambda f, d: f["servers"][0].update(name="db 198.51.100.7")))
    assert "198.51.100.7" not in json.dumps(web("GET", f"{P}/cloud"))


def test_unread_is_not_ready(web, tmp_path):
    """명령은 성공했는데 목록이 없거나, 파일에 자료가 통째로 비어 있으면 '문제를 찾지 못함'이 아니라 확인하지 못한 것이다."""
    P, w = project(web), aws_world()
    d = json.loads(collect(tmp_path, w | {"ec2 describe-security-groups": {}}))
    assert d["found"]["groups"] is None and "결과를 읽지 못함" in d["not_collected"].values()
    put(web, P, later(collect(tmp_path, w), 0, lambda f, d: (f.update(dict.fromkeys(("groups", "servers", "databases", "buckets", "trails"))), f["account"].update(mfa=True, root_keys=False, root_password=False, block=[True] * 4))))
    area = next(a for a in web("GET", f"{P}/trust")["areas"] if a["key"] == "cloud")
    assert area["state"] == "partial" and "확인하지 못한 것" in area["note"]


@pytest.mark.parametrize("name,value,want", [("JWT_SECRET", "/9j4AAQSkZJRgABAQAAAQABAAD", True), ("MYSQL_ROOT_PASSWORD_2", "Hunter2!", True), ("DB_PASSWORD_FILE", "/run/secrets/db", False), ("TLS_SECRET", "/etc/tls/private.key", False), ("API_TOKEN", "$(TOKEN)", False)])
def test_which_environment_variables_look_secret(name, value, want):
    assert collect_cloud.secretish(name, value) is want


def test_service_account_written_as_a_user():
    x = collect_cloud.binding(bind("b", "cluster-admin", ("User", None, "system:serviceaccount:shop:ci"), ("User", None, "alice@example.com")))
    assert x["accounts"] == ["shop/ci"] and x["others"] == 1


@pytest.mark.parametrize("cidr,want", [("0.0.0.0/0", True), ("::/0", True), ("0.0.0.0/1", True), ("10.0.0.0/8", False), ("fc00::/7", False), ("fe80::/10", False), ("2000::/3", True), ("x", False)])
def test_what_counts_as_everyone(cidr, want):
    assert collect_cloud.world(cidr) is want


def test_named_port_is_read_from_the_pods():
    """targetPort를 이름으로 적어 DB를 여는 Service를 놓치지 않는다."""
    db = kube("Pod", "a", "db-0", {"containers": [{"name": "db", "ports": [{"name": "mysql", "containerPort": 3306}]}]}, {"app": "db"})
    svc = lambda ns, sel: kube("Service", ns, "s", {"type": "NodePort", "selector": sel, "ports": [{"port": 80, "targetPort": "mysql"}]})  # noqa: E731
    got = [(x["ports"], x["unsure"]) for x in (collect_cloud.service(svc("a", {"app": "db"}), [db]), collect_cloud.service(svc("a", {"app": "x"}), [db]), collect_cloud.service(svc("b", {"app": "db"}), [db]), collect_cloud.service(svc("a", {"app": "db"}), None))]
    assert got == [([80, 3306], False), ([80], True), ([80], True), ([80], True)]


# ---------------- 네이버 클라우드
def ncp_reply(op, key, *rows, total=None):
    return {op + "Response": {"totalRows": len(rows) if total is None else total, key: list(rows), "requestId": "f1", "returnCode": "0", "returnMessage": "success"}}


def ncp_rule(port, ip, kind="TCP", way="INBND"):
    return {"protocolType": {"code": kind, "codeName": kind.lower(), "number": 6}, "ipBlock": ip, "accessControlGroupSequence": "", "portRange": port, "accessControlGroupRuleType": {"code": way, "codeName": way}, "accessControlGroupRuleDescription": SECRET}


def ncp_world(**k):
    """허술한 계정 하나. 칸은 ncloud CLI 문서의 응답 예시에 있는 것이다."""
    code = lambda c: {"code": c, "codeName": c.lower()}  # noqa: E731
    rules_ = lambda *xs: ncp_reply("getAccessControlGroupRuleList", "accessControlGroupRuleList", *xs)  # noqa: E731
    w = {
        "vserver getServerInstanceList": ncp_reply("getServerInstanceList", "serverInstanceList", {"serverInstanceNo": "101", "serverName": "shop-web", "serverInstanceStatus": code("RUN"), "loginKeyName": SECRET},
                                                   {"serverInstanceNo": "102", "serverName": "shop-in", "serverInstanceStatus": code("NSTOP")}),
        "vserver getNetworkInterfaceList": ncp_reply("getNetworkInterfaceList", "networkInterfaceList", {"networkInterfaceNo": "1", "ip": "10.0.0.6", "instanceNo": "101", "accessControlGroupNoList": ["11"]},
                                                     {"networkInterfaceNo": "2", "instanceNo": "102", "accessControlGroupNoList": ["12"]}, {"networkInterfaceNo": "3", "instanceNo": "", "accessControlGroupNoList": ["13"]}),
        "vserver getPublicIpInstanceList": ncp_reply("getPublicIpInstanceList", "publicIpInstanceList", {"publicIp": "203.0.113.10", "serverInstanceNo": "101"}, {"publicIp": "203.0.113.11", "serverInstanceNo": ""}),
        "vserver getAccessControlGroupList": ncp_reply("getAccessControlGroupList", "accessControlGroupList", *({"accessControlGroupNo": n, "accessControlGroupName": x, "isDefault": False} for n, x in (("11", "web"), ("12", "inner"), ("13", "db"), ("14", "spare")))),
        "vserver getAccessControlGroupRuleList": {"11": rules_(ncp_rule("22", "0.0.0.0/0"), ncp_rule("443", "0.0.0.0/0"), ncp_rule("1-65535", "0.0.0.0/0", way="OTBND")), "12": rules_(ncp_rule("1-65535", "0.0.0.0/0")),
                                                  "13": rules_(ncp_rule("3306", "0.0.0.0/0")), "14": rules_(ncp_rule("3306", ""), ncp_rule("3389", "203.0.113.0/24"), ncp_rule("3306", "0.0.0.0/0", "UDP"), ncp_rule("", "0.0.0.0/0", "ICMP"))},
        "vmysql getCloudMysqlInstanceList": ncp_reply("getCloudMysqlInstanceList", "cloudMysqlInstanceList", {"cloudMysqlInstanceNo": "201", "cloudMysqlServiceName": "shop-db"}),
        "vmysql getCloudMysqlInstanceDetail": {"201": ncp_reply("getCloudMysqlInstanceDetail", "cloudMysqlInstanceList", {"cloudMysqlInstanceNo": "201", "cloudMysqlServiceName": "shop-db", "cloudMysqlPort": 3306, "isBackup": False, "accessControlGroupNoList": ["13"],
                                                                                                               "cloudMysqlServerInstanceList": [{"isPublicSubnet": True, "privateDomain": "db-1.vpc-cdb.ntruss.com"}]})},
    }
    return w | {a.replace("_", " ", 1): v for a, v in k.items()}


def test_naver_cloud_from_collector_to_problems(web, tmp_path):
    raw = collect(tmp_path, ncp_world(), "ncp", "--region", "KR", "--profile", "my-profile", tool="ncloud")
    for bad in (SECRET, "203.0.113", "10.0.0.6", "ntruss", "my-profile"):
        assert bad not in raw, bad
    done = calls(tmp_path)
    assert {" ".join(c[:2]) for c in done} == set(collect_cloud.COMMANDS["ncp"].values()) and all(c[-6:] == ["--output", "json", "--regionCode", "KR", "--profile", "my-profile"] for c in done)
    assert all("--pageSize" in c or c[1] in ("getAccessControlGroupRuleList", "getCloudMysqlInstanceDetail") for c in done)  # 적지 않으면 하나만 돌려준다
    P = project(web)
    a = put(web, P, raw)
    assert a["place"] == "리전 KR" and a["not_collected"] == {} and a["unknown"] == [] and names(a["problems"]) == sorted([("cloud-firewall-open", "web"), ("cloud-firewall-open", "inner"), ("cloud-firewall-open", "db"), ("ncp-db-no-backup", "shop-db"), ("ncp-db-public-subnet", "shop-db")])
    by = {x["resource"]: x for x in a["problems"] if x["rule"] == "cloud-firewall-open"}
    assert (by["web"]["severity"], by["inner"]["severity"], by["db"]["severity"]) == ("HIGH", "HIGH", "CRITICAL")
    assert "공인 주소가 있는 서버 shop-web" in by["web"]["detail"] and "모든 포트" in by["inner"]["detail"] and "공인 주소가 없음" in by["inner"]["detail"] and "공인 주소가 있는지 모르는 DB shop-db" in by["db"]["detail"]
    assert "ACG" in by["db"]["fix"] and "Session Manager" not in by["db"]["fix"]
    Q = f"/api/projects/{bring(web, web('GET', f'{P}/backup').content)['id']}"
    assert now(web, Q)["problems"] == now(web, P)["problems"]


def test_naver_cloud_half_read(web, tmp_path):
    w = ncp_world(vserver_getPublicIpInstanceList="SAY null", vmysql_getCloudMysqlInstanceDetail="SAY null", vserver_getNetworkInterfaceList=ncp_reply("getNetworkInterfaceList", "networkInterfaceList", total=1200))
    w["vserver getAccessControlGroupRuleList"]["11"] = "SAY null"
    a = put(web, project(web), collect(tmp_path, w, "ncp", "--region", "KR", tool="ncloud"))
    assert set(a["not_collected"].values()) == {"권한이 없거나 실행에 실패함"} and len(a["not_collected"]) == 3
    assert ("cloud-firewall-open", "web") in names(a["unknown"]) and ("ncp-db-no-backup", "shop-db") in names(a["unknown"])
    db = next(x for x in a["problems"] if x["resource"] == "db")
    assert db["severity"] == "CRITICAL" and "확인 못 함" in db["detail"]  # 어디에 붙었는지 모르면 낮추지 않는다
    cut = ncp_world(vserver_getServerInstanceList=ncp_reply("getServerInstanceList", "serverInstanceList", total=1200))
    assert put(web, project(web), collect(tmp_path, cut, "ncp", "--region", "KR", tool="ncloud"))["cut"] == ["servers"]
    failed = ncp_world(vserver_getServerInstanceList={"getServerInstanceListResponse": {"returnCode": "10", "returnMessage": SECRET}}, vserver_getAccessControlGroupList="SAY Invalid consumerKey")
    said = collect(tmp_path, failed, "ncp", "--region", "KR", tool="ncloud", want=1)
    assert "접속하지 못했습니다" in said and SECRET not in said


def test_other_naver_account_does_not_fix_this_one(web, tmp_path):
    """네이버 클라우드의 자료에는 계정을 구별할 값이 없다. 겹치는 자원이 하나도 없으면 고쳐졌다고 하지 않는다."""
    P = project(web)
    put(web, P, later(collect(tmp_path, ncp_world(), "ncp", "--region", "KR", tool="ncloud"), 0))
    other = {k: ncp_reply(k.split()[1], "x") for k in ncp_world()} | {"vserver getServerInstanceList": ncp_reply("getServerInstanceList", "serverInstanceList", {"serverInstanceNo": "901", "serverName": "blog"})}
    put(web, P, later(collect(tmp_path, other, "ncp", "--region", "KR", tool="ncloud"), 1))
    a = now(web, P)
    assert a["fixed"] == [] and a["before"] is None and "비교하지 않았습니다" in a["notes"][0]


def test_naver_cloud_tool_runs_in_its_own_folder(tmp_path):
    """공식 CLI는 자기 폴더에서만 돈다. PATH에 없어도 파일을 알려 주면 그 폴더에서 부른다."""
    collect(tmp_path, ncp_world(), "ncp", "--region", "KR", tool="ncloud")
    tool, box = tmp_path / "bin" / "ncloud", tmp_path / "cli"
    box.mkdir()
    tool.rename(box / "ncloud")
    (box / "ncloud").write_text((box / "ncloud").read_text().replace("import json, os, sys", "import json, os, sys\nassert os.path.exists('ncloud')"))
    r = subprocess.run([sys.executable, "-I", str(COLLECTOR), "ncp", "--region", "KR", "--ncloud", "cli/ncloud"], cwd=tmp_path, capture_output=True, text=True, env={"PATH": str(tmp_path / "bin")})
    assert r.returncode == 0 and json.loads(r.stdout)["not_collected"] == {}, r.stderr


def test_kubernetes_and_naver_policies_only_read():
    text = (ROOT / "prism/policies/k8s-read.yaml").read_text()
    assert set(re.findall(r"verbs: (.*)", text)) == {'["list"]'} and "*" not in text
    asked = {x.partition(".")[0] for c in collect_cloud.COMMANDS["k8s"].values() for x in c.split()[1].split(",")}
    assert {x for line in re.findall(r"resources: \[(.*)\]", text) for x in re.findall(r'"(\w+)"', line)} == asked
    actions = [a for s in json.loads((ROOT / "prism/policies/ncp-read.json").read_text())["permissions"] for t in s["targets"] for a in t["actions"]]
    assert len(actions) == len(collect_cloud.COMMANDS["ncp"]) and all(a.startswith("View/get") for a in actions)


@pytest.mark.parametrize("world,args,tool", [(k8s_world, ("k8s",), "kubectl"), (ncp_world, ("ncp", "--region", "KR"), "ncloud")])
def test_other_collectors_and_parser_agree(tmp_path, world, args, tool):
    empty = {k: {"items": []} if tool == "kubectl" else ncp_reply(k.split()[1], "x") for k in world()}
    for w in (world(), empty):
        _, kind, data = cloud.parse(collect(tmp_path, w, *args, tool=tool).encode())
        assert kind == args[0] and cloud.wrong(kind, copy.deepcopy(data)) is None
        for section, xs in data["found"].items():
            for x in xs:
                assert cloud.wrong(kind, {**data, "found": {**data["found"], section: [{**x, "password": SECRET}]}})


# ---------------- 보안 검토(v0.5.0): 문제를 '아님'이나 '고쳐짐'으로 잘못 세는 길
def bucket_world(*names_, public):
    off = "NoSuchPublicAccessBlockConfiguration"
    on = {"PublicAccessBlockConfiguration": dict.fromkeys(("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True)}
    w = aws_world()
    w["s3api list-buckets"] = {"Buckets": [{"Name": n} for n in names_]}
    w["s3control get-public-access-block"] = off
    w["s3api get-public-access-block"] = {n: off if n in public else on for n in names_}
    w["s3api get-bucket-policy-status"] = {n: {"PolicyStatus": {"IsPublic": True}} if n in public else "NoSuchBucketPolicy" for n in names_}
    w["s3api get-bucket-acl"] = {n: {"Grants": []} for n in names_}
    return w


def test_names_that_look_the_same_after_masking_keep_the_worst_answer(web, tmp_path):
    """날짜와 시각을 붙인 이름(202612240300)은 계정 번호처럼 보여 가려진다. 이름이 같아진 버킷 가운데 하나만 비공개여도 '문제 아님'이 되면 안 된다."""
    P, old, new = project(web), "dump-202612240300", "dump-202612250300"
    put(web, P, later(collect(tmp_path, bucket_world(old, public=[old])), 0))
    a = put(web, P, later(collect(tmp_path, bucket_world(old, new, public=[old])), 1))
    assert ("aws-s3-public", "dump-xxxxxxxx0300") in names(a["problems"]) and "aws-s3-public" not in {x["rule"] for x in a["fixed"]}


def test_masking_does_not_break_resource_ids(web, tmp_path):
    """자원의 번호에 우연히 든 숫자 열두 자리를 가리면 파일 전체를 받지 못한다."""
    w = aws_world()
    w["ec2 describe-security-groups"]["SecurityGroups"][0]["GroupId"] = "sg-0a999988887777bcd"
    raw = collect(tmp_path, w)
    assert "sg-0a999988887777bcd" in raw and ACCOUNT not in raw and put(web, project(web), raw)["saved"]


def test_every_kind_of_name_is_masked(web, tmp_path):
    w, box = k8s_world(), {"containers": [{"name": "d"}]}
    w["get pods"]["items"].append(kube("Pod", "team-999988887777", "debug-ip-10-0-1-23", box, status={"phase": "Running"}))
    w["get clusterrolebindings.rbac.authorization.k8s.io"]["items"].append(bind("kim@example.com", "cluster-admin", ("ServiceAccount", "team-999988887777", "ci")))
    raw = collect(tmp_path, w, "k8s", tool="kubectl")
    a = put(web, project(web), raw)
    assert not [x for x in ("999988887777", "10-0-1-23", "example.com", "kim") if x in raw] and "team-xxxxxxxx7777" in raw and a["saved"]
    d = collect_cloud.aws_database({"DBInstanceIdentifier": "db-ip-10-0-1-23"})
    assert d["id"] == "db-ip-x-x-x-x"


@pytest.mark.parametrize("name", ["ci-admin@prod", "ci admin", "oidc:ci+x", "관리자(임시)"])
def test_a_binding_with_an_unusual_name_is_not_dropped(web, tmp_path, name):
    """RBAC의 이름에는 거의 모든 글자를 쓸 수 있다. 줄을 버리면 이름만 바꾸어도 '없어짐'이 된다."""
    P, T = project(web), "get clusterrolebindings.rbac.authorization.k8s.io"
    for i, n in enumerate(("ci-admin", name)):
        put(web, P, later(collect(tmp_path, k8s_world() | {T: {"items": [bind(n, "cluster-admin", ("ServiceAccount", "shop", "ci"))]}}, "k8s", tool="kubectl"), i))
    x = next(x for x in now(web, P)["problems"] if x["rule"] == "k8s-wide-binding" and "shop/ci" in x["detail"])
    assert x["severity"] == "HIGH"


@pytest.mark.parametrize("role,subject,ns,want", [
    ("admin", ("ServiceAccount", "shop", "ci"), None, True), ("edit", ("ServiceAccount", "shop", "ci"), None, True), ("admin", ("ServiceAccount", "shop", "ci"), "shop", False), ("view", ("ServiceAccount", "shop", "ci"), None, False),
    ("admin", ("ServiceAccount", "kube-system", "x"), None, False), ("my-everything", ("Group", None, "system:authenticated"), None, None), ("my-everything", ("ServiceAccount", "shop", "ci"), None, False),
    ("system:discovery", ("Group", None, "system:authenticated"), None, False), ("system:service-account-issuer-discovery", ("Group", None, "system:serviceaccounts"), None, False)])
def test_who_has_the_whole_cluster(role, subject, ns, want):
    f = {"services": [], "workloads": [], "namespaces": [], "ingresses": [], "bindings": [collect_cloud.binding(bind("b", role, subject, ns=ns))]}
    assert [x[3] for x in cloud._k8s(f, [])] == [want]


@pytest.mark.parametrize("peer,want", [
    ({"ipBlock": {"cidr": "0.0.0.0/0", "except": ["169.254.169.254/32"]}}, False), ({"ipBlock": {"cidr": "0.0.0.0/0", "except": ["203.0.113.0/24"]}}, False), ({"ipBlock": {"cidr": "0.0.0.0/0", "except": ["10.0.0.0/8"]}}, None),  # 0.7.0: 파드가 다른 사설망에 있을 수 있어 "막음"이 아니라 "알 수 없음"
    ({"ipBlock": {"cidr": "0.0.0.0/0", "except": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]}}, True),
    ({"ipBlock": {"cidr": "0.0.0.0/0", "except": ["10.244.0.0/16"]}}, None), ({"ipBlock": {"cidr": "::/0", "except": ["fc00::/7"]}}, True),
    ({"namespaceSelector": {"matchExpressions": [{"key": "kubernetes.io/metadata.name", "operator": "Exists"}]}}, False), ({"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "shop"}}}, True)])
def test_a_policy_with_a_small_hole_is_not_a_guard(peer, want):
    box = kube("Pod", "a", "p", {"containers": [{"name": "x"}]})
    assert collect_cloud.pod(box, [kube("NetworkPolicy", "a", "n", {"podSelector": {}, "ingress": [{"from": [peer]}]})])["isolated"] is want


def at_ip(ip, **k):
    return kube("Pod", "a", "p" + ip.replace(".", "-"), {"containers": [{"name": "x"}], **k}, status={"phase": "Running", "podIP": ip, "podIPs": [{"ip": ip}]})


@pytest.mark.parametrize("block,want", [
    ({"cidr": "0.0.0.0/0", "except": ["192.168.0.0/16"]}, False), ({"cidr": "0.0.0.0/0", "except": ["10.0.0.0/8"]}, True), ({"cidr": "0.0.0.0/0", "except": ["10.244.0.0/16"]}, True), ({"cidr": "0.0.0.0/0", "except": ["10.244.1.0/24"]}, False),
    ({"cidr": "10.0.0.0/8"}, False), ({"cidr": "10.244.0.0/16"}, False), ({"cidr": "10.244.0.0/23"}, None), ({"cidr": "10.244.1.0/24"}, True), ({"cidr": "10.244.1.5/32"}, True), ({"cidr": "192.168.0.0/16"}, True), ({"cidr": "x"}, None)])
def test_whether_a_policy_lets_other_pods_in_is_seen_from_their_addresses(block, want):
    """사설망 하나를 뺐다고 막은 것이 아니다. 파드가 실제로 쓰는 주소로 본다. 노드의 주소를 쓰는 파드는 세지 않는다."""
    pods = [at_ip(x) for x in ("10.244.1.5", "10.244.0.6", "10.244.3.7")] + [at_ip("192.168.0.9", hostNetwork=True)]
    share = collect_cloud.crowd(pods)
    assert collect_cloud.pod(pods[0], [kube("NetworkPolicy", "a", "n", {"podSelector": {}, "ingress": [{"from": [{"ipBlock": block}]}]})], share)["isolated"] is want


def test_a_selector_that_takes_unlabeled_pods_is_everyone():
    peer = {"namespaceSelector": {}, "podSelector": {"matchExpressions": [{"key": "nope", "operator": "DoesNotExist"}]}}
    assert collect_cloud.pod(at_ip("10.244.1.5"), [kube("NetworkPolicy", "a", "n", {"podSelector": {}, "ingress": [{"from": [peer]}]})])["isolated"] is False


@pytest.mark.parametrize("change", ["AccessDenied", {"Endpoint": {}}])
def test_an_open_port_is_not_safe_when_the_database_was_not_read(web, tmp_path, change):
    """DB의 포트를 읽지 못했으면, 표준이 아닌 포트를 모두에게 연 것이 DB를 연 것인지 알 수 없다. 앞의 문제를 고쳐졌다고 하지 않는다."""
    P, w = project(web), aws_world()
    db_ = w["rds describe-db-instances"]["DBInstances"][0]
    db_["Endpoint"] = {"Port": 13306}
    gid = db_["VpcSecurityGroups"][0]["VpcSecurityGroupId"]
    groups = w["ec2 describe-security-groups"]["SecurityGroups"]
    next(g for g in groups if g["GroupId"] == gid)["IpPermissions"] = [tcp(13306, "0.0.0.0/0")]
    groups.append({"GroupId": "sg-0000beef", "GroupName": "web-only", "IpPermissions": [tcp(80, "0.0.0.0/0"), tcp(443, "0.0.0.0/0")]})
    put(web, P, later(collect(tmp_path, w), 0))
    half = w | {"rds describe-db-instances": change if isinstance(change, str) else {"DBInstances": [db_ | change]}}
    put(web, P, later(collect(tmp_path, half), 1))
    a, name = now(web, P), next(g["GroupName"] for g in groups if g["GroupId"] == gid)
    assert [x["detail"][:22] for x in a["unknown"] if (x["rule"], x["resource"]) == ("cloud-firewall-open", name)] == ["모든 주소에 연 포트 13306이 DB의 것"[:22]] and ("cloud-firewall-open", name) not in names(a["fixed"])
    assert "web-only" not in {x["resource"] for x in a["unknown"]}  # RDS는 1150번보다 작은 포트를 쓰지 못한다


def test_the_other_region_that_answers_half_does_not_break_the_page(web, tmp_path):
    P = project(web)
    w = aws_world(s3api_list_buckets={"Buckets": [{"Name": "shop-web"}]}, s3api_get_bucket_policy_status={"shop-web": {"PolicyStatus": {"IsPublic": True}}},
                  s3api_get_public_access_block={"shop-web": "NoSuchPublicAccessBlockConfiguration"})
    put(web, P, later(collect(tmp_path, w), 0))
    w["s3api get-bucket-policy-status"] = {"shop-web": {"PolicyStatus": {"IsPublic": False}}}
    put(web, P, later(collect(tmp_path, w), 1))
    w["s3api get-bucket-policy-status"] = "AccessDenied"
    third = json.loads(later(collect(tmp_path, w), 2)) | {"region": "us-east-1"}
    put(web, P, json.dumps(third).encode())
    for page in ("cloud", "trust", "report"):
        assert web.c.get(f"{P}/{page}").status_code == 200


def test_a_report_is_judged_once_for_a_page(web, tmp_path, monkeypatch):
    P, n = project(web), []
    for i in range(4):
        doc = json.loads(later(collect(tmp_path, aws_world()), i))
        put(web, P, json.dumps(doc | {"region": f"us-east-{i}"}).encode())
    real = cloud.evaluate
    monkeypatch.setattr(cloud, "evaluate", lambda r: n.append(r.id) or real(r))
    web("GET", f"{P}/cloud")
    assert len(n) == len(set(n)) == 4


def test_names_of_people_are_not_written_down():
    assert collect_cloud.tidy("kim.minsu@corp laptop") == "[가림] laptop" and "minsu" not in collect_cloud.role("kim.minsu@corp")
    x = collect_cloud.pod(kube("Pod", "a", "p", {"containers": [], "volumes": [{"hostPath": {"path": "/home/kim.minsu/data"}}]}), [])
    assert x["host_paths"] == {"/home/xxxxxxxx/data"} and re.fullmatch(cloud.SENSITIVE, "/home/xxxxxxxx/data")
    old = {"found": {"groups": [{"name": "kim@corp"}], "workloads": [{"host_paths": ["/home/kim/data"]}]}}
    assert "kim" not in json.dumps(cloud.tidied(old))


@pytest.mark.parametrize("order", [(None, False), (False, None)])
def test_the_weakest_pod_decides(order):
    assert collect_cloud.least(order) is False and collect_cloud.least((None, True)) is None and collect_cloud.least(()) is True


def test_the_port_a_database_really_uses_counts(web, tmp_path):
    """DB를 13306에서 돌려도 모든 주소에 열면 같은 문제다. 표준 포트에서 옮겼다고 '고쳐짐'이 되지 않는다."""
    P, w = project(web), aws_world()
    db_, open_ = w["rds describe-db-instances"]["DBInstances"][0], [{"IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
    gid = db_["VpcSecurityGroups"][0]["VpcSecurityGroupId"]
    group = next(g for g in w["ec2 describe-security-groups"]["SecurityGroups"] if g["GroupId"] == gid)
    group["IpPermissions"] = open_
    put(web, P, later(collect(tmp_path, w), 0))
    open_[0].update(FromPort=13306, ToPort=13306)
    db_["Endpoint"] = {"Port": 13306}
    put(web, P, later(collect(tmp_path, w), 1))
    x = next(x for x in now(web, P)["problems"] if x["rule"] == "cloud-firewall-open" and "13306" in x["detail"])
    assert x["state"] == "remains" and x["severity"] == "CRITICAL"


def test_a_later_region_that_read_nothing_does_not_hide_an_open_bucket(web, tmp_path):
    P, raw = project(web), collect(tmp_path, aws_world())
    put(web, P, later(raw, 0))
    put(web, P, later(raw, 1, lambda f, d: (d.update(region="us-east-1"), f.update(buckets=None), f["account"].update(mfa=None, root_keys=None, root_password=None))))
    seoul = web("GET", f"{P}/cloud")["accounts"][0]
    assert {"aws-root-key", "aws-s3-public"} <= {x["rule"] for x in seoul["problems"]} and seoul["notes"] == []


def test_another_account_keeps_the_first_ones_problems(web, tmp_path):
    """계정을 구별할 값이 없는 자료. 다른 계정의 자료를 같은 이름으로 넣어도 앞 계정의 문제가 사라지지 않는다."""
    P = project(web)
    put(web, P, later(collect(tmp_path, ncp_world(), "ncp", "--region", "KR", tool="ncloud"), 0))
    before = cloud_area(web, P)
    other = {k: ncp_reply(k.split()[1], "x") for k in ncp_world()} | {"vserver getServerInstanceList": ncp_reply("getServerInstanceList", "serverInstanceList", {"serverInstanceNo": "901", "serverName": "blog"})}
    for i in (1, 2):
        put(web, P, later(collect(tmp_path, other, "ncp", "--region", "KR", tool="ncloud"), i))
    assert cloud_area(web, P)["note"] == before["note"] and len(web("GET", f"{P}/cloud")["accounts"]) == 2 and now(web, P)["before"]


def test_builtin_resources_do_not_make_two_clusters_one(web, tmp_path):
    P, api_ = project(web), kube("Service", "default", "kubernetes", {"type": "ClusterIP", "ports": [{"port": 443}]})
    std = bind("system:basic-user", "system:basic-user", ("Group", None, "system:authenticated"))
    S_, T = "get services", "get clusterrolebindings.rbac.authorization.k8s.io"
    first = k8s_world() | {"get namespaces": "Forbidden", S_: {"items": [api_, *k8s_world()[S_]["items"]]}}
    empty = {k: {"items": []} for k in k8s_world()} | {"get namespaces": "Forbidden", S_: {"items": [api_]}, T: {"items": [std]}, "get pods": {"items": [kube("Pod", "other", "x-0", {"containers": [{"name": "d"}]}, status={"phase": "Running"})]}}
    put(web, P, later(collect(tmp_path, first, "k8s", tool="kubectl"), 0))
    a = put(web, P, later(collect(tmp_path, empty, "k8s", tool="kubectl"), 1))
    assert a["account"] == "unknown" and a["fixed"] == [] and ("k8s-service-open", "shop/db") in names(now(web, P, 1)["problems"])


@pytest.mark.parametrize("kind,port", [("TCP", "3306~3310"), ("TCP", "ALL"), ("ALL", ""), ("6", "3306")])
def test_a_naver_rule_in_an_unknown_shape_is_not_called_fine(web, tmp_path, kind, port):
    w = ncp_world()
    w["vserver getAccessControlGroupRuleList"]["11"] = ncp_reply("getAccessControlGroupRuleList", "accessControlGroupRuleList", ncp_rule(port, "0.0.0.0/0", kind))
    a = put(web, project(web), collect(tmp_path, w, "ncp", "--region", "KR", tool="ncloud"))
    x = next(x for x in a["unknown"] if x["resource"] == "web")
    assert x["rule"] == "cloud-firewall-open" and "모르는 모양" in x["detail"]


def test_a_long_list_of_open_ports_keeps_the_dangerous_ones(web, tmp_path):
    w = aws_world()
    rule = lambda p: {"IpProtocol": "tcp", "FromPort": p, "ToPort": p, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}  # noqa: E731
    w["ec2 describe-security-groups"]["SecurityGroups"][0]["IpPermissions"] = [rule(p) for p in range(8000, 8300)] + [rule(6379)]
    a = put(web, project(web), collect(tmp_path, w))
    assert any("6379" in x["detail"] for x in a["problems"]) and a["cut"] == ["groups"]


def test_trail_with_chosen_events_and_other_reach_of_a_load_balancer():
    f = {"groups": [], "servers": [], "databases": [], "buckets": [], "account": {"mfa": True, "root_keys": False, "root_password": True, "block": []}}
    got = lambda *on: next(x[3] for x in cloud._aws(f | {"trails": [{"name": "t", "logging": o} for o in on]}, []) if x[0] == "aws-no-trail")  # noqa: E731
    assert (got(), got(False), got(None), got(None, True)) == (True, True, None, False)
    lb = lambda host="", **s: collect_cloud.service(kube("Service", "a", "s", {"type": "LoadBalancer", "ports": [{"port": 3306}], **s}, status={"loadBalancer": {"ingress": [{"hostname": host}]}}), [])  # noqa: E731
    assert lb("internal-tools.example.com")["reach"] == "unknown" and lb("internal-a1.ap-northeast-2.elb.amazonaws.com")["reach"] == "private"
    both = lb("internal-a1.ap-northeast-2.elb.amazonaws.com", loadBalancerSourceRanges=["203.0.113.0/24"], externalIPs=["8.8.8.8"])
    assert both["limited"] is False and both["reach"] == "public"


def test_heavy_reports_do_not_stop_the_page():
    t0 = time.monotonic()
    assert len(cloud._minus([[0, 65535]] * 500, [[p, p] for p in range(1, 65000, 2)])) == 2000 and cloud._minus([[1, 5]], [[2, 2], [3, 4], [2, 9]]) == [[1, 1]]
    assert time.monotonic() - t0 < 1
