"""v0.2.0 릴리스 전 독립 검토에서 나온 결함. 모두 고치기 전에 실패하는 것을 확인한 시험이다.
대부분 '결과 문장이 사실과 다른 것'이라 화면에 나가는 문장을 그대로 본다."""
import json
import subprocess
import sys

import pytest

from prism import deploy, rules, site

from .helpers import ROOT
from .shop3 import Shop
from .test_api import home, project, report, web  # noqa: F401
from .test_deploy import (COMPOSE, SECRET, THREE, approve, body, check, collect, container, declared, diffs, finished, linked, put_host, scan_with, shop_for, texts,  # noqa: F401
                          tier)
from .test_site import TOKEN, answers, approval, go, local_only, states  # noqa: F401


# ---------------- 외부 확인
@pytest.mark.parametrize("path,text", [
    ("/.env", 'DB_PASSWORD=x\nMAIL_FOOTER="<body>hi</body>"\n'), ("/compose.yaml", '"services":\n  web: {}\n'), ("/compose.yaml", "{services: {web: {}}}"), ("/.git/HEAD", "a" * 64 + "\n")])
def test_readable_file_is_never_called_another_file(tmp_path, path, text):
    with Shop(tmp_path, token=TOKEN, routes={path: {"body": text}}) as shop:
        assert states(go(approval(shop.url, checks=["files"])))[f"file:{path}"] == "problem"


@pytest.mark.parametrize("path,text", [("/.env", "# 설명\n" * 400 + "DB_PASSWORD=x\n"), ("/docker-compose.yml", "# 설명\n" * 400 + "services:\n"), ("/.env", '{"error": "not found"}'), ("/.env", "")])
def test_200_that_is_neither_page_nor_file_is_unknown(tmp_path, path, text):
    with Shop(tmp_path, token=TOKEN, routes={path: {"body": text}}) as shop:
        r = go(approval(shop.url, checks=["files"]))
        assert states(r)[f"file:{path}"] == "unknown" and r["status"] == "partial"


def test_hostile_body_cannot_hang_the_check():
    """받은 내용으로 정규식을 오래 돌게 할 수 없다. 고치기 전에는 2KB로 끝나지 않았다."""
    code = "from prism import site\nfor b in (b'<!---->'*290, b'<!--'*512, b' \\n'*1024, b'{'*2048, b'A'*2048, b'a='*1024):\n    [site.check_file(p, site.Response(200, {}, b)) for p in site.FILES]"
    subprocess.run([sys.executable, "-c", code], cwd=ROOT, timeout=10, check=True)


def test_header_and_cookie_details(tmp_path):
    many = [("Set-Cookie", f"c{i}=1; HttpOnly; Secure; SameSite=Lax") for i in range(25)] + [("Set-Cookie", "last=1")]
    with Shop(tmp_path, token=TOKEN, routes={"/": {"body": "<html>", "headers": many}}) as shop:
        x = go(approval(shop.url, checks=["cookies"]))["results"][0]
        assert x["state"] == "problem" and "last에" in x["detail"]
    for v, ok in (("includeSubDomains", False), ("max-age=0", False), ("max-age=31536000; includeSubDomains", True)):
        got = site.check_header("strict-transport-security", site.Response(200, {"strict-transport-security": v}, b""))
        assert (got[0] == "ok") is ok, v
    assert "header:strict-transport-security" in site.plan({"url": "HTTPS://shop.test/", "checks": ["headers"]})


def test_ports_behind_a_front_service_are_unknown(tmp_path):
    with Shop(tmp_path, token=TOKEN) as shop:
        a = approval(shop.url, checks=["db_ports"], provider="aws", provider_service="CloudFront")
        assert set(states(go(a)).values()) == {"unknown"}


def test_dead_site_is_not_called_reachable(web, tmp_path, monkeypatch):
    """DNS로 소유를 확인하면 사이트가 답하지 않아도 끝까지 간다. 그때 '연결됩니다'라고 하지 않는다."""
    P = project(web)
    scan_with(web, P, monkeypatch, declared(tmp_path, COMPOSE.replace('"80:80"', '"81:80"')))
    linked(web, P)
    monkeypatch.setattr(site.Client, "txt", lambda self, name: self.spend() or [site.DNS_VALUE + token[0]])
    answers(monkeypatch, "8.8.8.8")

    def refuse(*a, **k):
        raise ConnectionRefusedError
    monkeypatch.setattr(site.socket, "create_connection", refuse)
    ap = approve(web, P, "http://shop.test/", proof="dns", checks=["https", "headers", "cookies"], private_ip=None)
    token = [ap["proof_file"]["body"]]
    r = check(web, P, 1)
    assert r["status"] == "partial" and {x["state"] for x in r["results"]} == {"unknown"}
    assert "연결됩니다" not in diffs(web, P, "web") and tier(web, P, "web")["columns"]["external"]["state"] == "unknown"


def test_result_of_another_address_or_revoked_approval(web, tmp_path, monkeypatch):
    P = project(web)
    scan_with(web, P, monkeypatch, declared(tmp_path))
    linked(web, P)
    shop, ap = shop_for(web, P, tmp_path, db_port=3306)
    with shop:
        check(web, P, 1)
    assert "3306" in diffs(web, P, "db", "risk")
    web("POST", f"{P}/site/approvals/{ap['id']}/revoke")
    assert any("취소" in x for x in texts(tier(web, P, "db")["columns"]["external"], "unknown"))
    approve(web, P, "http://other.example/")
    t = tier(web, P, "db")
    assert t["columns"]["external"]["state"] == "unchecked" and "바뀐 뒤" in t["columns"]["external"]["note"] and t["differences"] == []


# ---------------- 선언
def items(tmp, compose="services: {}\n", tf=None):
    return {x["name"]: x for x in declared(tmp, compose, tf)["items"]}


def sg(rule, name="db"):
    return f'resource "aws_security_group" "{name}" {{\n ingress {{\n {rule}\n }}\n}}\n'


def test_compose_ports_by_protocol_and_address(tmp_path):
    x = items(tmp_path, """services:
  udp: {ports: ["3306:3306/udp"]}
  upper: {ports: ["3306:3306/TCP"]}
  inner: {ports: ["10.0.0.5:3306:3306"]}
  local: {ports: ["127.0.0.1:3306:3306", "[::1]:3307:3307", {target: 1, published: 3308, host_ip: 127.0.0.1}]}
  world: {ports: ["0.0.0.0:80:80", "[::]:81:81", {target: 1, published: "90-91", protocol: udp}]}
  child: {extends: {service: world}}
  host: {network_mode: host}
""")
    assert (x["udp"]["public"], x["udp"]["udp"]) == ([], [[3306, 3306]]) and x["upper"]["public"] == [[3306, 3306]]
    assert (x["inner"]["public"], x["inner"]["some"]) == ([], [[3306, 3306]]) and x["local"]["local"] == [[3306, 3306], [3307, 3307], [3308, 3308]] and not x["local"]["public"]
    assert x["world"]["public"] == [[80, 80], [81, 81]] and x["world"]["udp"] == [[90, 91]]
    assert x["child"]["unknown"] and x["host"]["unknown"] and not x["inner"]["unknown"]


@pytest.mark.parametrize("rule,public,some,unknown", [
    ('from_port=3306\n to_port=3306\n protocol="tcp"\n cidr_blocks=["0.0.0.0/0"]', [[3306, 3306]], [], False),
    ('from_port=443\n to_port=443\n protocol="udp"\n cidr_blocks=["0.0.0.0/0"]', [], [], False),
    ('from_port=-1\n to_port=-1\n protocol="icmp"\n cidr_blocks=["0.0.0.0/0"]', [], [], False),
    ('from_port=0\n to_port=0\n protocol="all"\n cidr_blocks=["0.0.0.0/0"]', [[0, 65535]], [], False),
    ('from_port=0\n to_port=0\n protocol="-1"\n cidr_blocks=["::/0"]', [[0, 65535]], [], False),
    ('from_port=3306\n to_port=3306\n protocol="tcp"\n cidr_blocks=["203.0.113.7/32"]', [], [[3306, 3306]], False),
    ('from_port=3306\n to_port=3306\n protocol="tcp"\n security_groups=[aws_security_group.app.id]', [], [[3306, 3306]], False),
    ('from_port=3306\n to_port=3306\n protocol="tcp"\n cidr_blocks=[var.office]', [], [], True),
    ('from_port=3306\n to_port=3306\n protocol="tcp"\n prefix_list_ids=["pl-1"]', [], [], True),
    ('from_port=var.p\n to_port=var.p\n protocol="tcp"\n cidr_blocks=["0.0.0.0/0"]', [], [], True),
    ('from_port=3306\n to_port=3306\n protocol=var.proto\n cidr_blocks=["0.0.0.0/0"]', [], [], True)])
def test_security_group_rules(tmp_path, rule, public, some, unknown):
    x = items(tmp_path, tf=sg(rule))["aws_security_group.db"]
    assert (x["public"], x["some"], x["unknown"]) == (public, some, unknown)


def test_rules_written_outside_the_group(web, tmp_path, monkeypatch):
    """규칙을 따로 적은 보안 그룹을 '연 포트 없음'이라고 하지 않고, 규칙은 그룹의 이름으로 계층을 짐작한다."""
    P = project(web)
    scan_with(web, P, monkeypatch, declared(tmp_path, "services: {}\n", 'resource "aws_security_group" "db" {}\nresource "aws_vpc_security_group_ingress_rule" "open" {\n'
                                            ' security_group_id = aws_security_group.db.id\n cidr_ipv4 = "0.0.0.0/0"\n from_port = 3306\n to_port = 3306\n ip_protocol = "tcp"\n}\n'))
    assert {x["guess"] for x in web("GET", f"{P}/tiers")["links"]} == {"db"}
    linked(web, P, **{"declared:main.tf#aws_vpc_security_group_ingress_rule.open": "other"})
    c = tier(web, P, "db")["columns"]["declared"]
    assert c["state"] == "unknown" and "포트 없음" not in " ".join(texts(c))


def test_user_from_an_earlier_stage(tmp_path):
    d = tmp_path / "df"
    d.mkdir()
    for text, user in (("FROM python AS base\nUSER app\nFROM base AS final\n", "app"), ("FROM python AS build\nUSER app\nFROM python\n", None),
                       ("FROM --platform=linux/amd64 python AS Base\nUSER app\nFROM base\nUSER web\n", "web")):
        (d / "Dockerfile").write_text(text)
        assert rules.declared(d)["items"][0]["user"] == user


def test_capability_prefix_does_not_hide_the_finding(tmp_path):
    (tmp_path / "compose.yml").write_text("services:\n  a: {cap_add: [CAP_SYS_ADMIN]}\n  b: {cap_add: [sys_admin]}\n  c: {cap_add: [CAP_CHOWN]}\n")
    assert [(x["rule"], x["resource"]) for x in rules.run(tmp_path)[0]] == [("compose-dangerous-capability", "a"), ("compose-dangerous-capability", "b")]
    assert {x["name"]: x["caps"] for x in rules.declared(tmp_path)["items"]} == {"a": ["SYS_ADMIN"], "b": ["SYS_ADMIN"], "c": []}


def test_odd_service_name_does_not_break_the_page(web, tmp_path, monkeypatch):
    P = project(web)
    inv = declared(tmp_path, 'services:\n  "web\\ud800": {image: "a:1"}\n')
    json.dumps(inv, ensure_ascii=False).encode()
    scan_with(web, P, monkeypatch, inv)
    web("GET", f"{P}/tiers")


# ---------------- 비교
def opened(web, P, tmp, monkeypatch, compose=COMPOSE, tf=None):
    """선언을 넣고, 3306이 열린 가상 사이트를 확인한 db 계층."""
    scan_with(web, P, monkeypatch, declared(tmp, compose, tf))
    linked(web, P)
    shop, ap = shop_for(web, P, tmp, db_port=3306)
    with shop:
        check(web, P, 1)
    return tier(web, P, "db")


NODB = "services: {}\n"


def test_group_open_to_some_addresses_is_not_called_closed(web, tmp_path, monkeypatch):
    P = project(web)
    t = opened(web, P, tmp_path, monkeypatch, NODB, sg('from_port=3306\n to_port=3306\n protocol="tcp"\n cidr_blocks=["203.0.113.7/32"]'))
    assert any("일부 주소" in x and "3306" in x for x in texts(t["columns"]["declared"]))
    assert not diffs(web, P, "db", "risk") and "일부 주소에만" in diffs(web, P, "db", "check")


def test_unread_group_is_not_called_closed(web, tmp_path, monkeypatch):
    P = project(web)
    opened(web, P, tmp_path, monkeypatch, NODB, sg('from_port=3306\n to_port=3306\n protocol="tcp"\n cidr_blocks=[var.office]'))
    assert "열지 않는데" not in diffs(web, P, "db")


def test_declared_host_network_is_not_called_closed(web, tmp_path, monkeypatch):
    P = project(web)
    t = opened(web, P, tmp_path, monkeypatch, 'services:\n  db: {image: "mysql:8", network_mode: host}\n')
    assert "열지 않는데" not in diffs(web, P, "db") and "포트 없음" not in " ".join(texts(t["columns"]["declared"]))


def test_same_inner_address_on_both_sides_is_no_difference(web, tmp_path, monkeypatch):
    P = project(web)
    scan_with(web, P, monkeypatch, declared(tmp_path, 'services:\n  db: {image: "mysql:8", ports: ["10.0.0.5:3306:3306"]}\n'))
    put_host(web, P, collect(tmp_path, [container("db", "mysql:8", {"3306/tcp": ("10.0.0.5", "3306")})])[0])
    linked(web, P)
    t = tier(web, P, "db")
    assert t["differences"] == [] and not texts(t["columns"]["declared"], "problem") and any("내부 주소에만 3306" in x for x in texts(t["columns"]["declared"], "ok"))


def test_server_rows_show_udp_capabilities_and_every_open_port(web, tmp_path):
    P = project(web)
    boxes = [container("app", ports={"53/udp": ("0.0.0.0", "53")}, CapAdd=["CAP_SYS_ADMIN", "ALL", "CHOWN"]), container("db", "mysql:8", {"3306/tcp": ("0.0.0.0", "3306")})]
    put_host(web, P, collect(tmp_path, boxes, "LISTEN 0 1 0.0.0.0:3307 0.0.0.0:*\nLISTEN 0 1 *:22 *:*\n")[0])
    linked(web, P, **{"server:vm-1": "db", "server:vm-1/db": "other"})
    a, d = tier(web, P, "app")["columns"]["server"], tier(web, P, "db")["columns"]["server"]
    assert any("UDP 포트 53" in x for x in texts(a)) and any("SYS_ADMIN" in x and "ALL" in x and "CHOWN" not in x for x in texts(a, "problem"))
    assert any("3306" in x for x in texts(d, "problem")) and any("22, 3306, 3307" in x for x in texts(d))  # ss에 없어도 컨테이너가 공개한 포트를 센다


def test_root_group_and_isolated_neighbours(web, tmp_path, monkeypatch):
    P = project(web)
    scan_with(web, P, monkeypatch, declared(tmp_path, 'services:\n  db: {image: "mysql:8", user: "root:root"}\n'))
    boxes = [container("db", "mysql:8", user="root:root", nets=("none",)), container("batch", nets=("none",)), container("web", nets=("host",), NetworkMode="host")]
    put_host(web, P, collect(tmp_path, boxes)[0])
    linked(web, P)
    assert "root로 실행" not in diffs(web, P, "db")
    near = [x for x in texts(tier(web, P, "db")["columns"]["server"]) if "네트워크" in x]
    assert not any("batch" in x for x in near) and any("web" in x for x in near)


def test_source_without_declarations_says_why(web, tmp_path, monkeypatch):
    P = project(web)
    scan_with(web, P, monkeypatch, declared(tmp_path, "services: {}\n"))
    c = tier(web, P, "web")["columns"]["declared"]
    assert c["state"] == "unchecked" and "커밋한 파일만" in c["note"]


def test_docker_without_permission_stays_unknown(web, tmp_path):
    P = project(web)
    put_host(web, P, collect(tmp_path, [], docker_fails=True)[0])
    web("POST", f"{P}/tiers", json={"links": {"server:vm-1": "db"}})
    c = tier(web, P, "db")["columns"]["server"]
    assert c["state"] == "partial" and any("컨테이너" in x for x in texts(c, "unknown"))


# ---------------- 두 번째 검토
def test_compose_values_that_cannot_be_known(tmp_path):
    x = items(tmp_path, """services:
  ip: {ports: [{target: 5432, published: 5432, host_ip: "${BIND:-127.0.0.1}"}]}
  proto: {ports: [{target: 5432, published: 5432, protocol: "${P}"}]}
  mode: {network_mode: "${NET:-host}"}
  vpn: {network_mode: "service:gw"}
  random: {ports: ["0:8000"]}
  plain: {network_mode: bridge, ports: ["80:80"]}
""")
    assert {n: v["unknown"] for n, v in x.items()} == {"ip": True, "proto": True, "mode": True, "vpn": True, "random": True, "plain": False}
    assert not any(v["public"] for n, v in x.items() if n != "plain")


def test_condition_in_a_group_is_unknown(tmp_path):
    x = items(tmp_path, tf=sg('from_port=5432\n to_port=5432\n protocol="tcp"\n cidr_blocks=var.open ? ["0.0.0.0/0"] : ["10.0.0.0/8"]'))["aws_security_group.db"]
    assert (x["public"], x["some"], x["unknown"]) == ([], [], True)


def test_dockerfile_instructions_only(tmp_path):
    for text, user in (("FROM a\nUSER\tapp\n", "app"), ("FROM a\nUSER app\nRUN x \\\nFROM t\n", "app"), ("FROM a\nUSER app\nRUN cat <<EOF >> f\nUSER root\nEOF\n", "app"),
                       ("FROM a\nRUN echo $((1<<2)) && cat <<< x\nUSER app\n", "app"), ("FROM a\nRUN a \\\n# 설명\n b\nUSER app\n", "app"),
                       ("FROM a\nUSER app\nRUN cat <<'E-O.F' <<B\nE-O.F\nUSER root\nB\n", "app"), ("FROM a\nUSER app\nRUN echo \" <<EOF\"\nUSER root\nRUN x \nEOF\n", "root"),
                       ("FROM a\nUSER app\nRUN cat <<EOF\nUSER root\n", "?")):
        (tmp_path / "Dockerfile").write_text(text)
        assert rules.declared(tmp_path)["items"][0]["user"] == user, text


def server_against(web, monkeypatch, tmp, compose, boxes):
    P = project(web)
    scan_with(web, P, monkeypatch, declared(tmp, compose))
    put_host(web, P, collect(tmp, boxes)[0])
    linked(web, P)
    return P


RIGHTS = {"Privileged": True, "CapAdd": ["SYS_ADMIN"], "Binds": ["/var/run/docker.sock:/var/run/docker.sock"]}


@pytest.mark.parametrize("compose,said", [("services:\n  app: {image: 'shop:1'}\n", 3), ("services:\n  app: {extends: {file: base.yml, service: app}}\n", 0),
                                          ("services:\n  app: {privileged: '${P:-true}', cap_add: ['${C}'], volumes: ['${V}']}\n", 0), ("services:\n  app: {privileged: 'true', volumes: ['${DATA}:/data']}\n", 2)])
def test_rights_that_were_not_read_are_not_called_missing(web, tmp_path, monkeypatch, compose, said):
    P = server_against(web, monkeypatch, tmp_path, compose, [container("app", **RIGHTS)])
    assert diffs(web, P, "app", "risk").count("Compose에는 없는 설정") == said


def test_user_of_another_service_is_not_borrowed(web, tmp_path, monkeypatch):
    P = server_against(web, monkeypatch, tmp_path, "services:\n  api: {image: 'shop:1', user: app}\n  app-worker: {image: 'busybox:1'}\n", [container("app-worker", "busybox:1", user="")])
    assert "root로 실행" not in diffs(web, P, "app")


def test_container_in_another_containers_network(web, tmp_path):
    db = container("db", "mysql:8", nets=("back",))
    peer = container("batch", nets=(), NetworkMode=f"container:{db['Id']}")
    raw = collect(tmp_path, [db, peer])[0]
    assert {c["name"]: c["networks"] for c in json.loads(raw)["containers"]} == {"db": ["back"], "batch": ["back"]}
    front = container("web", nets=("host",), NetworkMode="host")
    raw = collect(tmp_path, [front, container("side", nets=(), NetworkMode=f"container:{front['Id']}")])[0]
    assert [c["host_network"] for c in json.loads(raw)["containers"]] == [True, True]


def test_vanished_container_stays_visible_until_a_person_clears_it(web, tmp_path):
    P = project(web)
    put_host(web, P, collect(tmp_path, THREE)[0])
    linked(web, P)
    put_host(web, P, collect(tmp_path, THREE[:2])[0])
    for _ in range(2):  # 화면은 보이는 줄을 모두 다시 보낸다. 저장해도 조용히 사라지지 않는다
        web("POST", f"{P}/tiers", json={"links": {x["key"]: x["tier"] or "" for x in web("GET", f"{P}/tiers")["links"]}})
        assert any("최근 자료에 없음" in x for x in texts(tier(web, P, "db")["columns"]["server"], "unknown"))
    web("POST", f"{P}/tiers", json={"links": {x["key"]: "" if x["kind"] == "gone" else x["tier"] or "" for x in web("GET", f"{P}/tiers")["links"]}})
    assert tier(web, P, "db")["columns"]["server"]["state"] == "unchecked"


def test_index_digest_without_descriptor_is_the_same_image():
    box = container("app")
    c = {"image_id": box["Image"], "manifest": None, "revision": None}
    scope = type("S", (), {"commit": None})
    for image, state in (({"config": "sha256:" + "1" * 64, "index": box["Image"]}, "ok"), ({"config": box["Image"]}, "ok"), ({"config": "sha256:" + "1" * 64}, "problem")):
        scope.image = image
        assert deploy._version("app", c, scope)[0][0] == state
    c["manifest"], scope.image = "sha256:" + "2" * 64, {"index": box["Image"], "manifest": "sha256:" + "3" * 64}
    assert deploy._version("app", c, scope)[0][0] == "problem"  # 묶음은 같아도 도는 것은 다른 플랫폼의 이미지다
