"""배포된 사이트의 제한된 외부 확인(Phase 3A). 시작 전 확인 네 단계를 모두 통과해야 점검을 시작하고, 정해진 것만 최대 30회 본다.
로그인, 비밀번호 추측, 임의 경로 대입, 입력값 공격, 전체 포트 스캔, DB 접속은 없다. 받은 내용은 저장하지 않는다.
DB와 화면을 모른다. 승인 기록(dict)을 받아 결과(dict)를 돌려준다."""
import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
from collections import namedtuple
from contextlib import contextmanager
from datetime import datetime, timezone
from urllib.parse import urlsplit

import dns.exception
import dns.resolver

FORMAT = "prism.site/1"
MAX_REQUESTS, GAP, STOP_AFTER = 30, 1.0, 3
CONNECT, DEADLINE, READ = 3, 8, 2048  # 연결 3초, 요청 하나에 8초, 응답은 앞 2KB만
CERT_DAYS = 14
PROOF = "/.well-known/prism-owner.txt"
DNS_NAME, DNS_VALUE = "_prism", "prism-verify="
AGENT = "SAC-Prism-owner-check"

CHECKS = {"https": "HTTPS와 인증서", "headers": "보안 헤더", "cookies": "쿠키 속성", "files": "외부에서 읽히는 .git·.env·Compose 파일",
          "db_ports": "같은 서버의 DB 포트 네 개", "app_port": "앱 포트 하나(web을 거치지 않고 연결되는지)"}
TIER = {"https": "web", "headers": "web", "cookies": "web", "files": "web", "db_ports": "db", "app_port": "app"}
DB_PORTS = {3306: "MariaDB·MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB"}
HEADERS = {"content-security-policy": "Content-Security-Policy", "x-content-type-options": "X-Content-Type-Options",
           "strict-transport-security": "Strict-Transport-Security"}
# 상태 코드 200만으로는 판단하지 않는다. 모든 주소에 첫 화면을 돌려주는 사이트(SPA)가 많다. 웹 화면도 그 파일도 아니면 '확인 못 함'이다.
FILES = {"/.git/HEAD": rb"\A(ref: refs/|[0-9a-f]{40}([0-9a-f]{24})?\s*\Z)", "/.env": rb"(?m)^\s*(export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=",
         **dict.fromkeys(("/docker-compose.yml", "/compose.yaml"), rb"(?m)^[\s{]*[\"']?services[\"']?\s*:")}
# 악의적인 응답이 정규식을 끝없이 돌리지 못하게 주석은 한 번만 맞춰 본다
HTML = re.compile(rb"(?is)\A(\xef\xbb\xbf)?\s*(<!--(?>.*?-->)\s*)*+<(!doctype|html|head|body|script)")
FIELDS = {"url": "주소", "owner": "소유자", "approved_by": "승인한 사람", "contact": "연락처", "valid_from": "시작일", "valid_until": "종료일",
          "checks": "허용한 확인 항목", "max_requests": "요청 한도", "provider": "서버가 있는 곳", "proof": "소유 확인 방법"}
PROVIDERS = {"own": "직접 운영하는 서버(클라우드 아님)", "aws": "AWS", "naver": "네이버 클라우드", "other": "그 밖의 클라우드·호스팅"}
# https://aws.amazon.com/security/penetration-testing/ 의 Permitted Services(2026-12-23 확인). 이 밖의 서비스는 AWS와 협의한 기록이 필요하다.
AWS_SERVICES = ["EC2, WAF, NAT Gateway, Elastic Load Balancing", "RDS", "CloudFront", "Aurora", "API Gateway", "AppSync", "Lambda, Lambda@Edge", "Lightsail",
                "Elastic Beanstalk", "ECS", "Fargate", "OpenSearch Service", "FSx", "Transit Gateway", "Bedrock AgentCore", "Global Accelerator"]
# 앞단이 답하는 서비스. 여기에 연결해 본 포트는 원래 서버의 포트가 아니다.
FRONT = {"CloudFront", "API Gateway", "AppSync", "Lambda, Lambda@Edge", "Global Accelerator"}
GATES = {"approval": "승인 기록", "ownership": "소유 확인", "policy": "클라우드 사업자 정책", "address": "주소 안전"}
CERT = {10: "인증서 기간이 끝남", 18: "스스로 서명한 인증서", 19: "믿을 수 없는 기관이 서명한 인증서", 20: "인증서를 발급한 기관을 확인할 수 없음", 62: "인증서의 이름이 주소와 다름", 64: "인증서의 IP가 주소와 다름"}

net = ipaddress.ip_network
PRIVATE = [net(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "::1/128", "fc00::/7")]
# 클라우드 서버의 인증정보를 주는 주소. 내부망을 승인해도 거부한다. 169.254.0.0/16과 fe80::/10은 통째로 거부한다.
METADATA = {ipaddress.ip_address(x) for x in ("100.100.100.200", "168.63.129.16", "192.0.0.192", "fd00:ec2::254", "fd00:ec2::23", "fd20:ce::254")}

Response = namedtuple("Response", "status headers body")


class Refused(Exception):
    """시작 전 확인을 통과하지 못함. gate는 GATES의 이름."""

    def __init__(self, gate, why):
        super().__init__(why)
        self.gate = gate


class Stopped(Exception):
    """한도, 이어진 오류, 취소. 남은 항목은 '확인 못 함'이다."""


def utc():
    return datetime.now(timezone.utc)


# ---------------- 시작 전 확인
def when(text):
    try:
        t = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    return t if t.tzinfo else None


def gate_approval(a, now):
    """① 승인 기록. 하나라도 비었거나 틀리면 거부한다. 승인을 만들 때와 점검할 때마다 같은 검사를 한다."""
    def no(why):
        raise Refused("approval", why)

    for k, name in FIELDS.items():
        if a.get(k) in (None, "", []) or isinstance(a[k], str) and not a[k].strip():
            no(f"승인 기록에 빠진 값: {name}")
    for k in ("url", "owner", "approved_by", "contact", "provider", "proof", "provider_service", "provider_record", "private_ip"):
        if not isinstance(a.get(k) or "", str) or len(a.get(k) or "") > 300:
            no(f"{FIELDS.get(k, k)}: 300자 이내의 글자여야 합니다")
    try:
        u = urlsplit(a["url"])
        port = u.port
    except ValueError:
        no("주소의 형식이 틀립니다")
    if u.scheme not in ("http", "https") or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}|[0-9A-Fa-f:.]{2,45}", u.hostname or ""):
        no("주소는 http:// 나 https:// 로 시작하고 영문 이름이나 IP여야 합니다(한글 도메인은 xn-- 형식으로)")
    if "@" in u.netloc or u.query or u.fragment or "?" in a["url"] or port == 0 or not re.fullmatch(r"[!-~]*", a["url"]):
        no("주소에 로그인 정보, ? 뒤의 값, # 뒤의 값, 빈칸을 넣을 수 없습니다")
    start, end = when(a["valid_from"]), when(a["valid_until"])
    if not start or not end or end <= start:
        no("승인 기간의 형식이 틀리거나 종료일이 시작일보다 빠릅니다")
    if now > end:
        no("승인 기간이 끝났습니다. 새 승인을 만드세요")
    if now < start:
        no("승인 기간이 아직 시작되지 않았습니다")
    if not isinstance(a["checks"], list) or not all(isinstance(c, str) and c in CHECKS for c in a["checks"]):
        no("허용한 확인 항목에 모르는 항목이 있습니다")
    if type(a["max_requests"]) is not int or not 1 <= a["max_requests"] <= MAX_REQUESTS:
        no(f"요청 한도는 1~{MAX_REQUESTS}회입니다")
    if a["provider"] not in PROVIDERS or a["proof"] not in ("file", "dns"):
        no("서버가 있는 곳이나 소유 확인 방법이 목록에 없습니다")
    ports = {"db_ports", "app_port"} & set(a["checks"])
    if ports and a["proof"] != "file":
        no("포트 확인은 파일로 소유를 확인할 때만 합니다. DNS 기록은 이름의 주인만 알려 주고 서버의 주인은 알려 주지 않습니다")
    if "app_port" in a["checks"]:
        p = a.get("app_port")
        if type(p) is not int or not 1 <= p <= 65535 or p in DB_PORTS or p == site_port(u):
            no("앱 포트는 사이트 포트와 DB 포트가 아닌 1~65535 중 하나여야 합니다")
    if not re.fullmatch(r"[0-9a-f]{32}", str(a.get("token") or "")):
        no("소유 확인 값이 Prism이 만든 형식이 아닙니다")
    if a["proof"] == "dns" and is_ip(u.hostname):
        no("IP 주소는 DNS로 소유를 확인할 수 없습니다. 파일 방법을 고르세요")


def gate_policy(a, confirmed):
    """③ 사업자 정책. 정책은 바뀔 수 있어 점검할 때마다 사람이 다시 확인했다고 밝혀야 한다."""
    service, record = (a.get("provider_service") or "").strip(), (a.get("provider_record") or "").strip()
    if a["provider"] == "aws" and service not in AWS_SERVICES and not record:
        raise Refused("policy", "AWS가 사전 승인 없이 허용하는 서비스인지 고르거나, 그 밖의 서비스면 AWS와 협의한 기록을 적어야 합니다")
    if a["provider"] == "naver" and not record:
        raise Refused("policy", "네이버 클라우드는 모의 침투 테스트의 사전 협의를 요구합니다. 신청하고 받은 회신 기록을 적어야 합니다")
    if a["provider"] == "other" and not record:
        raise Refused("policy", "이 사업자의 점검 정책을 확인한 기록(허용 조건이나 협의 회신)을 적어야 합니다")
    if confirmed is not True:
        raise Refused("policy", "사업자의 정책을 지금 다시 확인했다고 표시해야 합니다")


def is_ip(host):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def site_port(u):
    return u.port or (443 if u.scheme == "https" else 80)


def kind_of(ip):
    """public | private | forbidden. IPv6에 싸인 IPv4는 풀어서 본다."""
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if ip in METADATA or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return "forbidden"
    if any(ip.version == n.version and ip in n for n in PRIVATE):
        return "private"
    if not ip.is_global or ip.is_reserved:
        return "forbidden"
    if ip.version == 6 and (ip not in net("2000::/3") or ip.sixtofour or ip.teredo):
        return "forbidden"  # 안에 다른 IPv4가 들어 있어 실제로 닿는 곳을 알 수 없다
    return "public"


def gate_address(a):
    """④ 주소 안전. 이름을 IP로 바꿔 고정한다. 이 뒤로는 이름을 다시 찾지 않는다. 답 가운데 하나라도 금지된 주소면 거부한다."""
    def no(why):
        raise Refused("address", why)

    try:
        found = {ipaddress.ip_address(i[4][0].partition("%")[0]) for i in socket.getaddrinfo(urlsplit(a["url"]).hostname, None, type=socket.SOCK_STREAM)}
    except (OSError, UnicodeError):
        no("주소의 IP를 찾지 못했습니다")
    kinds = {ip: kind_of(ip) for ip in found}
    if not kinds or "forbidden" in kinds.values():
        no("클라우드 메타데이터, 링크 로컬 등 점검할 수 없는 주소를 가리킵니다")
    inside = {str(ip) for ip, k in kinds.items() if k == "private"}
    approved = is_ip((a.get("private_ip") or "").strip())
    if inside and inside != {str(approved)}:
        no("내부망 주소를 가리킵니다. 내부망은 그 IP를 승인 기록에 따로 적은 경우에만 확인합니다")
    if inside and a["proof"] != "file":
        no("내부망 주소는 파일로 소유를 확인할 때만 봅니다")
    return str(min(found, key=lambda ip: (ip.version, ip)))


def gate_ownership(a, client):
    """② 소유 확인. 점검할 때마다 다시 본다. 사이트로 보내는 첫 요청이라 다른 확인을 모두 통과한 뒤에 한다."""
    if a["proof"] == "dns":
        if DNS_VALUE + a["token"] not in client.txt(f"{DNS_NAME}.{client.host}"):
            raise Refused("ownership", f"DNS TXT 기록 {DNS_NAME}.{client.host} 에 확인 값이 없거나 다릅니다")
        return "DNS TXT 기록의 확인 값이 같음"
    r = client.get(PROOF)
    if r is None:
        raise Refused("ownership", "사이트가 응답하지 않아 소유 확인 파일을 읽지 못했습니다")
    if 300 <= r.status < 400:
        raise Refused("ownership", f"소유 확인 파일 대신 다른 주소로 보냅니다(응답 {r.status}). 따라가지 않습니다. 마지막 주소로 승인을 새로 만드세요")
    if r.status != 200 or a["token"] not in r.body.decode("ascii", "replace").split():
        raise Refused("ownership", f"소유 확인 파일이 없거나 값이 다릅니다(응답 {r.status})")
    return f"{PROOF} 파일의 확인 값이 같음"


# ---------------- 한도 있는 연결
class Client:
    """고정한 IP로만 연결한다. 요청 수, 간격, 이어진 오류, 취소, 승인 기간을 요청마다 확인한다."""

    def __init__(self, a, ip, cancel, progress=lambda n: None):
        self.u, self.ip, self.limit, self.until = urlsplit(a["url"]), ip, a["max_requests"], when(a["valid_until"])
        self.host, self.port, self.tls = self.u.hostname, site_port(self.u), self.u.scheme == "https"
        self.cancel, self.progress, self.used, self.errors, self.cert_error, self.cert_end, self.answered = cancel, progress, 0, 0, None, None, False

    def spend(self):
        if self.errors >= STOP_AFTER:
            raise Stopped(f"오류가 {STOP_AFTER}번 이어져 멈춤")
        if self.used >= self.limit:
            raise Stopped(f"요청 한도({self.limit}회)에 도달함")
        if self.cancel.wait(GAP if self.used else 0):
            raise Stopped("취소함")
        if utc() > self.until:
            raise Stopped("승인 기간이 끝남")
        self.used += 1
        self.progress(self.used)

    @contextmanager
    def limited(self, sock):
        """조금씩 끝없이 보내는 서버와 취소: 시간이 지나거나 취소하면 연결을 끊는다."""
        done, cut = threading.Event(), threading.Event()

        def watch():
            end = time.monotonic() + DEADLINE
            while not done.wait(0.1):
                if self.cancel.is_set() or time.monotonic() > end:
                    cut.set()
                    try:
                        socket.socket.shutdown(sock, socket.SHUT_RDWR)
                    except OSError:
                        pass
                    return
        threading.Thread(target=watch, daemon=True).start()
        try:
            yield
            if cut.is_set():
                raise TimeoutError("응답이 끝나지 않음")
        finally:
            done.set()
            sock.close()

    def get(self, path):
        """GET 하나. 리다이렉트를 따라가지 않고 앞 2KB만 읽는다. 답이 없으면 None."""
        while True:
            self.spend()
            try:
                r = self._get(path)
            except ssl.SSLCertVerificationError as e:  # 문제로 적고, 비밀값을 보내지 않으므로 나머지는 이어서 본다
                self.cert_error = CERT.get(e.verify_code, "인증서를 믿을 수 없음")
                continue
            except (OSError, http.client.HTTPException, ValueError):
                self.errors += 1
                return None
            self.errors, self.answered = self.errors + 1 if r.status >= 500 or r.status == 429 else 0, True
            return r

    def _get(self, path):
        s = socket.create_connection((self.ip, self.port), timeout=CONNECT)
        if self.tls:
            ctx = ssl.create_default_context()
            if self.cert_error:
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            try:
                s = ctx.wrap_socket(s, server_hostname=self.host, do_handshake_on_connect=False)
            except BaseException:
                s.close()
                raise
        with self.limited(s):
            if self.tls:
                s.do_handshake()
                if end := (s.getpeercert() or {}).get("notAfter"):
                    self.cert_end = ssl.cert_time_to_seconds(end)
            c = http.client.HTTPConnection(self.host, self.port)
            c.sock = s
            name = f"[{self.host}]" if ":" in self.host else self.host
            c.request("GET", path, headers={"Host": name if self.port == (443 if self.tls else 80) else f"{name}:{self.port}", "User-Agent": AGENT, "Connection": "close"})
            r = c.getresponse()
            return Response(r.status, r.headers, r.read(READ))

    def port_state(self, port):
        """연결되는지만 본다. 아무것도 보내지 않고 바로 닫는다. open | refused | silent | error."""
        self.spend()
        try:
            socket.create_connection((self.ip, port), timeout=CONNECT).close()
        except ConnectionRefusedError:
            self.errors = 0
            return "refused"
        except TimeoutError:
            return "silent"
        except OSError:
            self.errors += 1
            return "error"
        self.errors = 0
        return "open"

    def txt(self, name):
        self.spend()
        try:
            r = dns.resolver.Resolver()
            return [b"".join(x.strings).decode("ascii", "replace").strip() for x in r.resolve(name + ".", "TXT", lifetime=5, search=False)][:50]
        except (dns.exception.DNSException, OSError):
            return []


# ---------------- 확인 항목
def plan(a):
    """승인한 항목의 결과 칸을 먼저 만든다. 끝까지 채우지 못한 칸은 '확인 못 함'으로 남는다."""
    out = {}

    def put(check, rid, text):
        out[rid] = {"id": rid, "check": check, "tier": TIER[check], "state": "unknown", "text": text, "detail": "확인하지 못함"}
    if "https" in a["checks"]:
        put("https", "https", "HTTPS와 인증서")
    if "headers" in a["checks"]:
        for k, name in HEADERS.items():
            if k != "strict-transport-security" or urlsplit(a["url"]).scheme == "https":
                put("headers", f"header:{k}", f"{name} 헤더")
    if "cookies" in a["checks"]:
        put("cookies", "cookies", "첫 화면의 쿠키")
    if "files" in a["checks"]:
        for path in FILES:
            put("files", f"file:{path}", f"{path} 공개 여부")
    if "db_ports" in a["checks"]:
        for p, name in DB_PORTS.items():
            put("db_ports", f"port:{p}", f"{p} 포트({name})")
    if "app_port" in a["checks"]:
        put("app_port", f"port:{a['app_port']}", f"{a['app_port']} 포트(앱)")
    return out


def check_https(c, r):
    if c.cert_error:
        return "problem", c.cert_error
    if r is None or c.tls and not c.cert_end:
        return "unknown", "응답을 받지 못함"
    if not c.tls:
        return "problem", "암호화하지 않은 주소(http)로 서비스합니다"
    days = int((c.cert_end - time.time()) // 86400)
    return ("problem", f"인증서가 {days}일 뒤 끝남") if days < CERT_DAYS else ("ok", f"인증서를 확인함({days}일 남음)")


def check_header(key, r):
    if r is None:
        return "unknown", "응답을 받지 못함"
    if r.status != 200:
        return "unknown", f"첫 화면의 응답이 {r.status}라서 알 수 없음. 시작 주소를 실제 화면의 주소로 적으세요"
    v = (r.headers.get(key) or "").strip().lower()
    if not v:
        return "problem", "없음"
    if key == "x-content-type-options" and v != "nosniff" or key == "strict-transport-security" and not re.search(r"max-age\s*=\s*\"?0*[1-9]", v):
        return "problem", "있지만 효과가 없는 값"
    return "ok", "있음"


def cookies(r):
    """쿠키마다 (이름, 빠진 속성). 값은 읽지 않고 버린다."""
    out = []
    for line in r.headers.get_all("set-cookie") or []:  # http.client가 헤더를 100개까지만 받는다
        first, *rest = line.split(";")
        attrs = {x.partition("=")[0].strip().lower() for x in rest}
        name = re.sub(r"[^!-~]", "?", first.partition("=")[0].strip())[:60] if "=" in first else "이름 없음"
        out.append((name, [n for n in ("HttpOnly", "Secure", "SameSite") if n.lower() not in attrs]))
    return out


def check_cookies(r):
    if r is None:
        return "unknown", "응답을 받지 못함"
    found = cookies(r)
    bad = [f"{n}에 {', '.join(miss)} 없음" for n, miss in found if miss]
    if bad:
        return "problem", "; ".join(bad[:10]) + (f"; 그 밖에 {len(bad) - 10}개" if len(bad) > 10 else "")
    if found:
        return "ok", f"쿠키 {len(found)}개에 HttpOnly, Secure, SameSite가 있음"
    return ("info", "첫 화면은 쿠키를 주지 않음(로그인한 뒤의 쿠키는 보지 않음)") if r.status == 200 else ("unknown", f"첫 화면의 응답이 {r.status}라서 알 수 없음")


def check_file(path, r):
    if r is None:
        return "unknown", "응답을 받지 못함"
    if r.status == 200:
        if (r.headers.get("content-encoding") or "identity").lower() != "identity":
            return "unknown", "압축된 응답이라 내용을 구별하지 못함"
        if HTML.search(r.body):
            return "ok", "그 파일이 아니라 웹 화면이 나옴(응답 200)"
        if re.search(FILES[path], r.body):
            return "problem", "누구나 읽을 수 있음(내용은 저장하지 않음)"
        return "unknown", "응답 200이지만 앞부분만으로는 그 파일인지 알 수 없음. 직접 열어 확인하세요"
    if r.status in (401, 403, 404, 410):
        return "ok", f"읽히지 않음(응답 {r.status})"
    return "unknown", f"응답 {r.status}로는 알 수 없음"


def check_port(c, port):
    st = c.port_state(port)
    if st == "open":
        return "problem", "외부에서 연결됨"
    if st == "error" or st == "silent" and c.errors:  # 서버 자체가 답하지 않으면 닫힌 것인지 알 수 없다
        return "unknown", "연결을 확인하지 못함"
    return "ok", "연결 안 됨(거부)" if st == "refused" else "연결 안 됨(응답 없음)"


def run(a, confirmed, cancel=None, progress=lambda n: None):
    """승인 기록 하나로 한 번 점검한다. 시작 전 확인을 하나라도 통과하지 못하면 사이트를 점검하지 않는다."""
    cancel = cancel or threading.Event()
    out = {"format": FORMAT, "started_at": utc().isoformat(timespec="seconds"), "gates": {k: {"state": "not_reached", "detail": "앞 확인에서 멈춤"} for k in GATES},
           "url": a.get("url"), "results": [], "requests": 0, "limit": a.get("max_requests"), "ip": None, "network": None, "stopped": None}
    client, items, gate = None, {}, "approval"

    def passed(detail):
        out["gates"][gate] = {"state": "pass", "detail": detail}
    try:
        gate_approval(a, utc())
        passed(f"승인한 사람과 기간, 항목 {len(a['checks'])}개, 최대 {a['max_requests']}회")
        gate = "policy"
        gate_policy(a, confirmed)
        passed(PROVIDERS[a["provider"]])
        gate = "address"
        out["ip"] = gate_address(a)
        out["network"] = kind_of(ipaddress.ip_address(out["ip"]))
        passed(f"{out['ip']}로 고정({'내부망' if out['network'] == 'private' else '공인 주소'})")
        gate = "ownership"
        client = Client(a, out["ip"], cancel, progress)
        passed(gate_ownership(a, client))
        items = plan(a)

        def put(rid, res):
            items[rid] |= {"state": res[0], "detail": res[1]}
        if {"https", "headers", "cookies"} & set(a["checks"]):
            r = client.get(client.u.path or "/")
            for rid, x in items.items():
                if x["check"] in ("https", "headers", "cookies"):
                    put(rid, check_https(client, r) if rid == "https" else check_cookies(r) if rid == "cookies" else check_header(rid.partition(":")[2], r))
        for rid, x in items.items():
            if x["check"] == "files":
                path = rid.partition(":")[2]
                put(rid, check_file(path, client.get(path)))
            elif x["check"] in ("db_ports", "app_port"):
                res = check_port(client, int(rid.partition(":")[2]))
                put(rid, ("unknown", "CDN 같은 앞단에 연결한 것이라 원래 서버의 포트는 알 수 없음") if res[0] == "ok" and a["provider"] == "aws" and a.get("provider_service") in FRONT else res)
    except Refused as e:
        out["gates"][e.gate] = {"state": "fail", "detail": str(e)}
    except Stopped as e:
        out["stopped"] = str(e)
        if not items:
            out["gates"]["ownership"] = {"state": "fail", "detail": str(e)}
        for x in items.values():
            if x["detail"] == "확인하지 못함":
                x["detail"] = str(e)
    out["results"], out["requests"], out["finished_at"] = list(items.values()), client.used if client else 0, utc().isoformat(timespec="seconds")
    out["answered"] = bool(client and client.answered)  # 사이트가 한 번이라도 답했는가
    out["status"] = "aborted" if cancel.is_set() else "refused" if any(g["state"] != "pass" for g in out["gates"].values()) else \
        "partial" if any(x["state"] == "unknown" for x in items.values()) else "ok"
    return out
