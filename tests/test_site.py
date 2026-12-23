"""배포된 사이트의 외부 확인(Phase 3A): 시작 전 확인 네 단계의 거부, 한도, 가상 3티어(tests/shop3.py)에서의 결과.
이 컴퓨터의 루프백 밖으로는 연결하지 않는다. local_only가 어기는 시험을 실패시킨다."""
import ipaddress
import json
import socket
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from prism import site

from .shop3 import GOOD, PAGE, Shop, free, make_cert

TOKEN = "0123456789abcdef" * 2
ALL = ["https", "headers", "cookies", "files", "db_ports"]


@pytest.fixture(autouse=True)
def local_only(monkeypatch):
    """루프백이 아닌 곳으로 가는 연결과 이름 찾기를 막는다."""
    real = socket.socket.connect

    def connect(self, addr):
        if self.family in (socket.AF_INET, socket.AF_INET6) and not ipaddress.ip_address(addr[0]).is_loopback:
            raise AssertionError(f"외부로 나가려 함: {addr}")
        return real(self, addr)
    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(site, "GAP", 0)


def approval(url="http://127.0.0.2:8080/", **k):
    now = datetime.now(timezone.utc)
    return {"url": url, "owner": "가상 학생", "approved_by": "가상 교수", "contact": "lab-101", "valid_from": (now - timedelta(days=1)).isoformat(),
            "valid_until": (now + timedelta(days=1)).isoformat(), "checks": list(ALL), "max_requests": 30, "provider": "own", "proof": "file",
            "private_ip": "127.0.0.2", "token": TOKEN} | k


def go(a, confirmed=True, **k):
    return site.run(a, confirmed, **k)


def states(r):
    return {x["id"]: x["state"] for x in r["results"]}


def refused(r, gate):
    assert r["status"] == "refused" and r["gates"][gate]["state"] == "fail" and not r["results"], r
    return r["gates"][gate]["detail"]


# ---------------- ① 승인 기록
@pytest.mark.parametrize("field", list(site.FIELDS))
@pytest.mark.parametrize("empty", [None, "", "  ", "없음"])
def test_every_missing_field_is_refused(field, empty):
    a = approval()
    if empty == "없음":
        del a[field]
    else:
        a[field] = [] if field == "checks" and empty == "" else empty
    assert site.FIELDS[field] in refused(go(a), "approval")


DAY = timedelta(days=1)
NOW = datetime.now(timezone.utc)
BAD = {
    "기간 만료": {"valid_from": (NOW - 9 * DAY).isoformat(), "valid_until": (NOW - DAY).isoformat()},
    "아직 시작 전": {"valid_from": (NOW + DAY).isoformat(), "valid_until": (NOW + 2 * DAY).isoformat()},
    "종료가 시작보다 빠름": {"valid_from": (NOW + DAY).isoformat(), "valid_until": (NOW - DAY).isoformat()},
    "시간대 없는 기간": {"valid_until": "2099-01-01T00:00:00"},
    "틀린 날짜": {"valid_from": "어제"},
    "한도 초과": {"max_requests": 31}, "한도 0": {"max_requests": 0}, "한도 음수": {"max_requests": -1}, "한도가 글자": {"max_requests": "30"},
    "한도가 참값": {"max_requests": True}, "한도가 소수": {"max_requests": 9.5},
    "모르는 항목": {"checks": ["https", "login"]}, "항목이 글자": {"checks": "https"}, "항목이 목록의 목록": {"checks": [["https"]]},
    "ftp 주소": {"url": "ftp://127.0.0.2/"}, "파일 주소": {"url": "file:///etc/passwd"}, "이름 없는 주소": {"url": "http:///x"},
    "로그인 정보가 든 주소": {"url": "http://user:pw@127.0.0.2/"}, "물음표 값": {"url": "http://127.0.0.2/?next=1"}, "빈 물음표": {"url": "http://127.0.0.2/?"},
    "조각": {"url": "http://127.0.0.2/#a"}, "빈칸": {"url": "http://127.0.0.2/a b"}, "줄바꿈": {"url": "http://127.0.0.2/a\r\nX: 1"},
    "틀린 포트": {"url": "http://127.0.0.2:99999/"}, "포트 0": {"url": "http://127.0.0.2:0/"}, "한글 도메인": {"url": "http://가상.test/"}, "주소가 숫자": {"url": 5},
    "모르는 사업자": {"provider": "azure?"}, "모르는 소유 확인": {"proof": "email"},
    "짧은 토큰": {"token": "abc"}, "토큰 없음": {"token": None}, "사용자가 정한 토큰": {"token": "Z" * 32},
    "DNS 확인으로 포트": {"url": "http://shop.test/", "proof": "dns"}, "IP 주소에 DNS 확인": {"proof": "dns", "checks": ["https"]},
    "앱 포트 없음": {"checks": ["app_port"]}, "앱 포트가 DB 포트": {"checks": ["app_port"], "app_port": 3306}, "앱 포트가 사이트 포트": {"checks": ["app_port"], "app_port": 8080},
    "앱 포트가 여럿": {"checks": ["app_port"], "app_port": [1, 2]}, "앱 포트 범위 밖": {"checks": ["app_port"], "app_port": 70000},
    "너무 긴 값": {"owner": "가" * 301}, "소유자가 숫자": {"owner": 5},
}


@pytest.mark.parametrize("name", list(BAD))
def test_wrong_approval_is_refused(name):
    refused(go(approval(**BAD[name])), "approval")


# ---------------- ③ 사업자 정책
@pytest.mark.parametrize("k", [
    {"provider": "naver"}, {"provider": "naver", "provider_record": "   "}, {"provider": "other"}, {"provider": "aws"},
    {"provider": "aws", "provider_service": "Route 53"}])
def test_provider_policy_needs_a_record(k):
    refused(go(approval(**k)), "policy")


@pytest.mark.parametrize("confirmed", [False, None, "yes", 1])
def test_policy_must_be_confirmed_every_time(confirmed):
    refused(go(approval(), confirmed), "policy")


@pytest.mark.parametrize("k", [{"provider": "naver", "provider_record": "신청 2026-12-20, 회신 2026-12-22 허용"}, {"provider": "aws", "provider_service": "Lightsail"},
                               {"provider": "aws", "provider_record": "AWS Support 회신"}, {"provider": "other", "provider_record": "약관 7조 확인"}])
def test_policy_record_passes_that_gate_only(k):
    r = go(approval(**k, private_ip=""))
    assert r["gates"]["policy"]["state"] == "pass"
    refused(r, "address")


# ---------------- ④ 주소 안전
LOOKUP = socket.getaddrinfo


def answers(monkeypatch, *ips):
    monkeypatch.setattr(socket, "getaddrinfo", lambda host, *a, **k: [(0, 0, 0, "", (ip, 0)) for ip in ips] if host == "shop.test" else LOOKUP(host, *a, **k))


FORBIDDEN = ["169.254.169.254", "169.254.170.2", "100.100.100.200", "168.63.129.16", "192.0.0.192", "fd00:ec2::254", "fd20:ce::254", "fe80::1", "fe80::1%eth0",
             "::ffff:169.254.169.254", "::ffff:168.63.129.16", "64:ff9b::a9fe:a9fe", "2002:a9fe:a9fe::1", "2001:0:a9fe:a9fe::1", "::7f00:1", "0.0.0.0", "0.1.2.3", "::", "224.0.0.1", "ff02::1",
             "255.255.255.255", "240.0.0.1", "fec0::1", "198.18.0.1", "192.0.2.1"]


@pytest.mark.parametrize("ip", FORBIDDEN)
def test_forbidden_addresses_are_refused_even_if_approved(monkeypatch, ip):
    answers(monkeypatch, ip)
    refused(go(approval("http://shop.test/", private_ip=ip)), "address")
    answers(monkeypatch, "8.8.8.8", ip)  # 여러 답 가운데 하나만 금지된 주소여도 거부한다
    refused(go(approval("http://shop.test/", private_ip=ip)), "address")


@pytest.mark.parametrize("ip", ["10.0.0.5", "172.16.3.4", "192.168.0.10", "127.0.0.1", "100.64.0.9", "::1", "fd12::1", "::ffff:10.0.0.5"])
def test_private_addresses_need_their_own_approval(monkeypatch, ip):
    answers(monkeypatch, ip)
    refused(go(approval("http://shop.test/", private_ip="")), "address")
    refused(go(approval("http://shop.test/", private_ip="10.9.9.9")), "address")  # 다른 내부 주소의 승인
    refused(go(approval("http://shop.test/", private_ip="10.0.0.0/8")), "address")  # 대역 전체는 승인할 수 없다
    refused(go(approval("http://shop.test/", private_ip=ip, proof="dns", checks=["https"])), "address")


def test_name_that_does_not_resolve(monkeypatch):
    def none(*a, **k):
        raise socket.gaierror("없음")
    monkeypatch.setattr(socket, "getaddrinfo", none)
    refused(go(approval("http://shop.test/")), "address")


def test_encoded_metadata_address_is_refused():
    for host in ("2852039166", "0xa9.0xfe.0xa9.0xfe", "169.254.43518"):  # 169.254.169.254의 다른 표기
        refused(go(approval(f"http://{host}/", private_ip="169.254.169.254")), "address")


def test_public_address_kinds():
    for ip, kind in {"8.8.8.8": "public", "2606:4700::1111": "public", "10.0.0.1": "private", "::ffff:127.0.0.1": "private"}.items():
        assert site.kind_of(ipaddress.ip_address(ip)) == kind


# ---------------- ② 소유 확인과 요청 수
def test_refused_before_ownership_sends_nothing(tmp_path):
    with Shop(tmp_path, token=TOKEN) as shop:
        for k in (*BAD.values(), {"provider": "naver"}, {"private_ip": ""}, {"private_ip": "127.0.0.3"}):
            k = k | {"app_port": shop.port} if k.get("app_port") == 8080 else k
            r = go(approval(shop.url) | k)
            assert r["status"] == "refused" and r["requests"] == 0, k
        go(approval(shop.url), False)
        assert shop.seen() == []


PROOFS = {"파일 없음": None, "다른 값": {"body": "f" * 32}, "값이 일부만 같음": {"body": TOKEN[:31]}, "앞뒤에 붙은 값": {"body": f"x{TOKEN}y"},
          "값은 같지만 404": {"status": 404, "body": TOKEN}, "리다이렉트": {"status": 302, "headers": [["Location", "/token.txt"]]}, "서버 오류": {"status": 500, "body": TOKEN}}


@pytest.mark.parametrize("name", list(PROOFS))
def test_wrong_ownership_stops_after_one_request(tmp_path, name):
    routes = {"/token.txt": {"body": TOKEN}, **({site.PROOF: PROOFS[name]} if PROOFS[name] else {})}
    with Shop(tmp_path, routes=routes) as shop:
        r = go(approval(shop.url))
        refused(r, "ownership")
        assert [x["path"] for x in shop.seen()] == [site.PROOF] and r["requests"] == 1


def test_spa_cannot_pass_ownership(tmp_path):
    with Shop(tmp_path, spa=True) as shop:
        refused(go(approval(shop.url)), "ownership")


def test_ownership_is_checked_every_time(tmp_path):
    with Shop(tmp_path, token=TOKEN) as shop:
        assert go(approval(shop.url))["status"] in ("ok", "partial")
        refused(go(approval(shop.url, token="f" * 32)), "ownership")  # 새 승인 버전의 값은 다시 올려야 한다


def test_silent_site_is_refused():
    refused(go(approval(f"http://127.0.0.2:{free('127.0.0.2')}/")), "ownership")


# ---------------- 확인 결과
def test_virtual_shop_shows_what_is_exposed(tmp_path):
    from .shop3 import ENV_FILE
    routes = {"/.git/HEAD": {"body": "ref: refs/heads/main\n"}, "/.env": {"body": ENV_FILE}}
    with Shop(tmp_path, token=TOKEN, db_port=3306, app=True, routes=routes) as shop:
        a = approval(shop.url, checks=[*ALL, "app_port"], app_port=shop.app_port)
        r = go(a)
        assert states(r) == {"https": "problem", "header:content-security-policy": "problem", "header:x-content-type-options": "problem", "cookies": "problem",
                             "file:/.git/HEAD": "problem", "file:/.env": "problem", "file:/docker-compose.yml": "ok", "file:/compose.yaml": "ok",
                             "port:3306": "problem", "port:5432": "ok", "port:6379": "ok", "port:27017": "ok", f"port:{shop.app_port}": "problem"}
        assert r["status"] == "ok" and r["network"] == "private" and r["ip"] == "127.0.0.2"
        web = shop.seen()
        assert r["requests"] == len(web) + 5 == 11  # 웹 6번, 포트 5번
        assert [x["path"] for x in web] == [site.PROOF, "/", *site.FILES]  # 정해진 경로만
        assert {x["method"] for x in web} == {"GET"} and not any({"cookie", "authorization"} & {k.lower() for k in x["headers"]} for x in web)
        time.sleep(0.2)
        assert [x["received"] for x in shop.seen("db")] == [0]  # DB에는 연결만 하고 아무것도 보내지 않는다
        text = json.dumps(r, ensure_ascii=False)
        assert "virtual-shop-env-value" not in text and "virtual-session-value" not in text and TOKEN not in text  # 읽힌 내용과 쿠키 값은 남지 않는다


def test_spa_fallback_is_not_an_exposed_file(tmp_path):
    with Shop(tmp_path, token=TOKEN, spa=True) as shop:
        r = states(go(approval(shop.url)))
        assert all(r[f"file:{p}"] == "ok" for p in site.FILES)


def test_files_that_cannot_be_judged_stay_unknown(tmp_path):
    routes = {"/.git/HEAD": {"status": 302, "headers": [["Location", "https://127.0.0.3/.git/HEAD"]]}, "/.env": {"status": 429},
              "/docker-compose.yml": {"body": "x", "headers": [["Content-Encoding", "gzip"]]}, "/compose.yaml": {"body": "name: shop\nservices:\n  web: {}\n"}}
    with Shop(tmp_path, token=TOKEN, routes=routes) as shop:
        r = go(approval(shop.url, checks=["files"]))
        assert list(states(r).values()) == ["unknown", "unknown", "unknown", "problem"] and r["status"] == "partial"


def test_home_redirect_is_not_followed(tmp_path):
    with Shop(tmp_path, token=TOKEN, home={"status": 302, "headers": [["Location", "http://127.0.0.3:9/"]]}) as shop:
        r = go(approval(shop.url, checks=["headers", "cookies"]))
        assert set(states(r).values()) == {"unknown"}
        assert [x["path"] for x in shop.seen()] == [site.PROOF, "/"]


def test_good_headers_cookies_and_start_path(tmp_path):
    home = {"body": PAGE, "headers": [*GOOD.items(), ["Set-Cookie", "sid=v; Secure; HttpOnly; SameSite=Lax"], ["Set-Cookie", "tab=secure-httponly-samesite; Path=/"]]}
    with Shop(tmp_path, token=TOKEN, routes={"/shop/": home}) as shop:
        r = go(approval(shop.url + "shop/", checks=["headers", "cookies"]))
        assert states(r) == {"header:content-security-policy": "ok", "header:x-content-type-options": "ok", "cookies": "problem"}
        d = next(x["detail"] for x in r["results"] if x["id"] == "cookies")
        assert "tab에 HttpOnly, Secure, SameSite 없음" in d and "sid" not in d  # 값에 든 글자를 속성으로 세지 않는다


def test_useless_header_values(tmp_path):
    crt, ca = make_cert(tmp_path)
    home = {"body": PAGE, "headers": [["X-Content-Type-Options", "sniff"], ["Strict-Transport-Security", "max-age=0; includeSubDomains"]]}
    with Shop(tmp_path, token=TOKEN, cert=crt, home=home) as shop:
        r = states(go(approval(shop.url, checks=["headers"])))
        assert r["header:x-content-type-options"] == r["header:strict-transport-security"] == "problem"


def test_https_certificate(tmp_path, monkeypatch):
    crt, ca = make_cert(tmp_path)
    with Shop(tmp_path, token=TOKEN, cert=crt) as shop:
        r = go(approval(shop.url, checks=["https", "files"]))  # 믿을 수 없는 인증서: 문제로 적고 나머지는 이어서 본다
        x = next(x for x in r["results"] if x["id"] == "https")
        assert x["state"] == "problem" and "서명한" in x["detail"] and states(r)["file:/.env"] == "ok"
        monkeypatch.setenv("SSL_CERT_FILE", ca)
        assert states(go(approval(shop.url, checks=["https"]))) == {"https": "ok"}
    soon, ca = make_cert(tmp_path, days=5, name="soon")
    monkeypatch.setenv("SSL_CERT_FILE", ca)
    with Shop(tmp_path, token=TOKEN, cert=soon) as shop:
        x = go(approval(shop.url, checks=["https"]))["results"][0]
        assert x["state"] == "problem" and "일 뒤 끝남" in x["detail"]
    other, ca = make_cert(tmp_path, ip="127.0.0.9", name="other")
    monkeypatch.setenv("SSL_CERT_FILE", ca)
    with Shop(tmp_path, token=TOKEN, cert=other) as shop:
        assert "주소와 다름" in go(approval(shop.url, checks=["https"]))["results"][0]["detail"]


# ---------------- 한도, 오류, 취소, 시간
def test_request_limit_leaves_the_rest_unknown(tmp_path):
    with Shop(tmp_path, token=TOKEN) as shop:
        r = go(approval(shop.url, max_requests=3))
        s = states(r)
        assert r["requests"] == 3 and len(shop.seen()) == 3 and r["status"] == "partial" and "요청 한도" in r["stopped"]
        assert s["file:/.git/HEAD"] == "ok" and s["file:/.env"] == s["port:3306"] == "unknown"  # 0건이나 괜찮음으로 보이지 않는다


def test_three_errors_in_a_row_stop(tmp_path):
    with Shop(tmp_path, token=TOKEN, home={"status": 503}, routes={p: {"status": 500} for p in site.FILES}) as shop:
        r = go(approval(shop.url))
        assert [x["path"] for x in shop.seen()] == [site.PROOF, "/", "/.git/HEAD", "/.env"] and "오류가 3번" in r["stopped"]
        assert states(r)["port:3306"] == "unknown" and r["status"] == "partial"


def test_gap_between_requests(tmp_path, monkeypatch):
    monkeypatch.setattr(site, "GAP", 0.2)
    with Shop(tmp_path, token=TOKEN) as shop:
        t = time.monotonic()
        r = go(approval(shop.url, checks=["files"]))
        assert r["requests"] == 5 and time.monotonic() - t >= 0.8


def test_cancel_and_slow_server(tmp_path, monkeypatch):
    monkeypatch.setattr(site, "DEADLINE", 1)
    with Shop(tmp_path, token=TOKEN, home={"drip": True}) as shop:
        t = time.monotonic()
        r = go(approval(shop.url, checks=["headers", "files"]))  # 조금씩 끝없이 보내는 첫 화면
        assert time.monotonic() - t < 5 and states(r)["header:content-security-policy"] == "unknown" and states(r)["file:/.env"] == "ok"
        monkeypatch.setattr(site, "DEADLINE", 60)
        stop = threading.Event()
        threading.Timer(0.5, stop.set).start()
        t = time.monotonic()
        r = go(approval(shop.url), cancel=stop)
        assert time.monotonic() - t < 3 and r["status"] == "aborted" and "ok" not in states(r).values()


def test_approval_that_ends_while_running(tmp_path, monkeypatch):
    monkeypatch.setattr(site, "GAP", 0.3)
    with Shop(tmp_path, token=TOKEN) as shop:
        r = go(approval(shop.url, valid_until=(datetime.now(timezone.utc) + timedelta(seconds=0.8)).isoformat()))
        assert "승인 기간이 끝남" in r["stopped"] and len(shop.seen()) < 6


def test_address_is_pinned(tmp_path, monkeypatch):
    """처음 찾은 IP만 쓴다. 점검 도중 이름이 다른 곳을 가리켜도 따라가지 않는다(DNS rebinding)."""
    with Shop(tmp_path, token=TOKEN) as shop:
        calls = []
        real = socket.getaddrinfo

        def lookup(host, *a, **k):
            if host != "shop.test":
                return real(host, *a, **k)
            calls.append(host)
            return [(2, 1, 6, "", ("127.0.0.2" if len(calls) == 1 else "169.254.169.254", 0))]
        monkeypatch.setattr(socket, "getaddrinfo", lookup)
        r = go(approval(f"http://shop.test:{shop.port}/"))
        assert calls == ["shop.test"] and r["status"] == "ok" and shop.seen()[0]["headers"]["Host"] == f"shop.test:{shop.port}"


def test_public_address_flow_without_leaving_this_machine(tmp_path, monkeypatch):
    """공인 주소 경로. 연결 함수만 바꿔 끼워 가상 상점으로 보낸다. 어떤 IP로 연결하려 했는지도 본다."""
    answers(monkeypatch, "2606:4700::1111", "8.8.8.8")
    with Shop(tmp_path, token=TOKEN) as shop:
        tried, real = set(), socket.create_connection
        monkeypatch.setattr(site.socket, "create_connection", lambda addr, **k: tried.add(addr[0]) or real((shop.ip, addr[1]), **k))
        r = go(approval(f"http://shop.test:{shop.port}/", private_ip=""))
        assert r["status"] == "ok" and r["network"] == "public" and tried == {"8.8.8.8"}


# ---------------- DNS TXT
def fake_dns(value):
    """루프백에서 답하는 작은 DNS 서버. TXT 하나만 안다."""
    import dns.flags
    import dns.message
    import dns.rrset
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))

    def loop():
        while True:
            try:
                raw, who = s.recvfrom(4096)
            except OSError:
                return
            q = dns.message.from_wire(raw)
            r = dns.message.make_response(q)
            r.flags |= dns.flags.RA
            if value and str(q.question[0].name) == "_prism.shop.test.":
                r.answer.append(dns.rrset.from_text(q.question[0].name, 60, "IN", "TXT", *(f'"{v}"' for v in value)))
            s.sendto(r.to_wire(), who)
    threading.Thread(target=loop, daemon=True).start()
    return s


@pytest.mark.parametrize("value,ok", [(["v=spf1 -all", f"prism-verify={TOKEN}"], True), ([f"prism-verify={'f' * 32}"], False), ([TOKEN], False), ([], False)])
def test_dns_txt_ownership(tmp_path, monkeypatch, value, ok):
    srv = fake_dns(value)
    real = site.dns.resolver.Resolver

    def resolver():
        r = real(configure=False)
        r.nameservers, r.port = ["127.0.0.1"], srv.getsockname()[1]
        return r
    monkeypatch.setattr(site.dns.resolver, "Resolver", resolver)
    answers(monkeypatch, "8.8.8.8")
    with Shop(tmp_path) as shop:
        conn = socket.create_connection
        monkeypatch.setattr(site.socket, "create_connection", lambda addr, **k: conn((shop.ip, addr[1]), **k))
        r = go(approval(f"http://shop.test:{shop.port}/", proof="dns", private_ip="", checks=["headers"]))
        srv.close()
        if ok:
            assert r["gates"]["ownership"]["state"] == "pass" and [x["path"] for x in shop.seen()] == ["/"]
        else:
            refused(r, "ownership")
            assert shop.seen() == []
