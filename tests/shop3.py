"""가상 3티어 쇼핑몰: web, app, db를 일반 프로세스 하나씩으로 띄운다. Docker가 필요 없고 이 컴퓨터의 루프백 주소에만 연다.
요청과 받은 바이트를 기록하므로, Prism이 정해진 것만 했는지(로그인·DB 데이터 전송 없음) 시험이 확인할 수 있다.
실행: python tests/shop3.py 역할 '설정 JSON'   (시험은 Shop을 쓴다)"""
import json
import os
import socket
import ssl
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ENV_FILE = "DB_PASSWORD=virtual-shop-env-value-77\nDEBUG=1\n"
PAGE = "<!doctype html><html><head><title>shop</title></head><body>가상 쇼핑몰</body></html>"
GOOD = {"Content-Security-Policy": "default-src 'self'", "X-Content-Type-Options": "nosniff", "Strict-Transport-Security": "max-age=31536000"}


def note(cfg, **what):
    with open(cfg["log"], "a") as f:
        f.write(json.dumps(what, ensure_ascii=False) + "\n")


def serve_http(cfg):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            note(cfg, role=cfg["role"], method=self.command, path=self.path, headers=dict(self.headers))
            r = cfg["routes"].get(self.path) or ({"body": PAGE} if cfg.get("spa") else {"status": 404, "body": "not found"})
            if r.get("drip"):  # 조금씩 끝없이 보내는 서버
                self.wfile.write(b"HTTP/1.1 200 OK\r\n")
                while True:
                    self.wfile.write(b"X-A: 1\r\n"[:1])
                    time.sleep(0.05)
            body = r.get("body", "").encode()
            self.send_response(r.get("status", 200))
            for k, v in r.get("headers", []):
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_POST = do_HEAD = do_PUT = do_OPTIONS = do_GET

        def log_message(self, *_):
            pass

    srv = ThreadingHTTPServer((cfg["ip"], cfg["port"]), H)
    if cfg.get("cert"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cfg["cert"])
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()


def serve_db(cfg):
    """DB 흉내: 연결을 받고, 상대가 보낸 바이트 수를 적는다."""
    srv = socket.create_server((cfg["ip"], cfg["port"]))
    while True:
        c, _ = srv.accept()
        c.settimeout(1)
        try:
            c.sendall(b"J\0\0\0\x0a8.0.0-virtual\0")
            got = c.recv(1024)
        except OSError:
            got = b""
        note(cfg, role="db", received=len(got))
        c.close()


class Shop:
    """with Shop(tmp, ip="127.0.0.2") as shop: 역할마다 프로세스를 하나 띄우고 끝나면 멈춘다."""

    def __init__(self, tmp, ip="127.0.0.2", token="", db_port=None, app=False, cert=None, spa=False, routes=None, home=None, proof=True):
        self.ip, self.log, self.procs = ip, Path(tmp) / f"shop-{time.time_ns()}.log", []
        self.log.touch()
        self.port, self.db_port = free(ip), db_port
        self.app_port = free(ip) if app else None
        self.url = f"{'https' if cert else 'http'}://{ip}:{self.port}/"
        self.routes = {"/": home or {"body": PAGE, "headers": [["Set-Cookie", "sid=virtual-session-value; Path=/"]]}, **(routes or {})}
        self.cert, self.spa, self.proof = cert, spa, proof
        if token:
            self.put(token)

    def put(self, token):
        """소유자가 확인 값을 사이트에 올린다. 서버를 띄우기 전에만 바뀐다."""
        self.routes["/.well-known/prism-owner.txt"] = {"body": token + "\n"}

    def start(self, role, port, **more):
        cfg = {"role": role, "ip": self.ip, "port": port, "log": str(self.log), **more}
        self.procs.append(subprocess.Popen([sys.executable, __file__, role, json.dumps(cfg)], stderr=subprocess.DEVNULL))
        until = time.time() + 10
        while time.time() < until:
            with socket.socket() as s:
                if s.connect_ex((self.ip, port)) == 0:
                    return
            time.sleep(0.05)
        raise AssertionError(f"{role} 프로세스가 뜨지 않음")

    def __enter__(self):
        self.start("web", self.port, routes=self.routes, spa=self.spa, cert=self.cert)
        if self.app_port:
            self.start("app", self.app_port, routes={"/": {"body": "app"}})
        if self.db_port:
            self.start("db", self.db_port)
        time.sleep(0.1)
        self.log.write_text("")  # 준비되었는지 본 연결은 지운다
        return self

    def __exit__(self, *_):
        for p in self.procs:
            p.terminate()
        for p in self.procs:
            p.wait(5)

    def seen(self, role="web"):
        return [x for x in map(json.loads, self.log.read_text().splitlines()) if x["role"] == role]


def free(ip="127.0.0.1"):
    with socket.socket() as s:
        s.bind((ip, 0))
        return s.getsockname()[1]


def make_cert(tmp, ip="127.0.0.2", days=90, name="site"):
    """시험용 인증서. 반환: (서버가 쓸 인증서+키 파일, 믿게 할 인증서 파일)."""
    crt, key, both = (Path(tmp) / f"{name}.{x}" for x in ("crt", "k", "both"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", str(days), "-keyout", key, "-out", crt,
                    "-subj", "/CN=virtual-shop", "-addext", f"subjectAltName=IP:{ip},DNS:shop.test"], check=True, capture_output=True)
    both.write_bytes(crt.read_bytes() + key.read_bytes())
    os.chmod(both, 0o600)
    return str(both), str(crt)


if __name__ == "__main__":
    conf = json.loads(sys.argv[2])
    serve_db(conf) if sys.argv[1] == "db" else serve_http(conf)
