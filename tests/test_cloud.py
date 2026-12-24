"""실제 클라우드의 자료(Phase 3B·3C): 읽기 전용 수집기, 엄격한 반입, 규칙과 전후 비교, Terraform 선언과의 비교.
진짜 계정에는 연결하지 않는다. 가짜 명령이 사업자 문서의 응답 모양으로 답한다. 진짜로 확인할 것은 docs/TO_VERIFY.md에 있다."""
import copy
import json
import os
import re
import subprocess
import sys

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
if isinstance(v, dict) and a[:1] == ["s3api"] and "--bucket" in a: v = v.get(a[a.index("--bucket") + 1], "NoSuchBucket")
if isinstance(v, str):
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
            assert re.match(r"(get|list|describe)", c.split()[1]) or tool != "aws", c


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
                lambda h, d: row(d).update(name="a/b"), lambda h, d: row(d).update(provider="gcp"), lambda h, d: row(d).update(data=[])):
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
    for bad in (lambda h, d: row(d).update(at="2099-01-01T00:00:00+00:00"), lambda h, d: row(d)["data"].update(note=SECRET), lambda h, d: row(d).update(server="a/b")):
        assert SECRET not in bring(web, edit(raw, bad), 400)["detail"]
    Q = f"/api/projects/{bring(web, raw)['id']}"
    assert [h["listening"] for h in web("GET", f"{Q}/hosts")] == [["0.0.0.0:22"]]
