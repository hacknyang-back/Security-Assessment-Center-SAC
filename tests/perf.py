"""성능 측정(시험이 아니라 손으로 실행하는 도구). 합성 자료를 넣은 임시 서버를 실제 프로세스로 띄워 HTTP와 브라우저로 잰다.
실행: .venv/bin/python -m tests.perf   (다른 작업이 없을 때. 약 2분)"""
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
PW, N, SHOTS = "correct-horse-9", 200, 20
IMG = {"config": "sha256:" + "c" * 64}


def stat(ms):
    ms = sorted(ms)
    at = lambda q: ms[min(len(ms) - 1, int(len(ms) * q))]  # noqa: E731
    return f"평균 {sum(ms) / len(ms):.1f} · 중앙 {at(.5):.1f} · p95 {at(.95):.1f} · 최대 {ms[-1]:.1f} ms (n={len(ms)})"


def seed(home):
    """프로젝트 4개: 서버 100·1,000·5,000대의 목록, 그리고 그래프가 100개를 채우는 프로젝트."""
    os.environ["PRISM_HOME"] = str(home)
    from prism import db, service as svc
    db.engine()
    s = db.SessionLocal()
    user = s.query(db.User).one()
    out = {}
    for n in (100, 1000, 5000, 60):
        p = svc.create_project(s, user, f"자산 {n}")
        s.flush()
        names = [f"srv-{i:05d}" for i in range(n)]
        if n == 60:
            src = svc.source_id(s, p, "perf")
            svc.create_scope(s, p, user, "a" * 40, IMG, names)
            for i, name in enumerate(names):
                svc.add_observation(s, p, src, {"id": f"d{i}", "at": svc.now(), "kind": "deploy", "grade": "tool", "instance": name, "image": IMG}, user, "perf")
        else:
            s.add_all(db.Asset(project_id=p.id, environment="production", name=x, tier="app", address=f"10.{i >> 8}.{i & 255}.1") for i, x in enumerate(names))
        s.commit()
        out[n] = p.uuid
    s.close()
    return out


def main():
    cpu = re.search(r"model name\s*: (.+)", Path("/proc/cpuinfo").read_text()).group(1)
    mem = {k: int(v) // 1024 for k, v in re.findall(r"(\w+):\s+(\d+) kB", Path("/proc/meminfo").read_text())}
    print(f"환경: {cpu}, 논리 CPU {os.cpu_count()}, RAM {mem['MemTotal']}MB(가용 {mem['MemAvailable']}MB), 부하 {os.getloadavg()[0]:.2f}")
    with tempfile.TemporaryDirectory(prefix="prism-perf-") as tmp:
        home = Path(tmp) / "home"
        (Path(tmp) / "allowed").mkdir()
        home.mkdir(mode=0o700)
        with socket.socket() as sk:
            sk.bind(("127.0.0.1", 0))
            port = sk.getsockname()[1]
        env, url = os.environ | {"PRISM_HOME": str(home)}, f"http://127.0.0.1:{port}"
        cli = lambda *a, **k: subprocess.run([sys.executable, "-m", "prism", *a], env=env, cwd=ROOT, check=True, capture_output=True, text=True, **k)  # noqa: E731
        cli("setup", "--allow", f"{tmp}/allowed", "--port", str(port), "--admin", "perf", "--password-stdin", input=PW + "\n")
        pid = seed(home)
        cli("start")
        try:
            c = httpx.Client(base_url=url, headers={"Origin": url})
            c.post("/api/auth/login", json={"username": "perf", "password": PW}).raise_for_status()

            def timed(path):
                t = time.perf_counter()
                r = c.get(path)
                r.raise_for_status()
                return (time.perf_counter() - t) * 1000, r

            for n in (100, 1000, 5000):
                A = f"/api/projects/{pid[n]}/assets"
                first, r = timed(f"{A}?page=1&size=50")
                assert r.json()["total"] == n
                print(f"\n자산 {n}개 (한 쪽 50개, 프로세스를 띄운 뒤 첫 요청 {first:.1f}ms)")
                for label, q in (("첫 페이지", ""), ("전체 검색(일부 맞음)", "&q=srv-000"), ("전체 검색(맞는 것 없음)", "&q=없는이름")):
                    print(f"  {label}: {stat([timed(f'{A}?page=1&size=50{q}')[0] for _ in range(N)])}")
            G = f"/api/projects/{pid[60]}"
            g = timed(f"{G}/graph")[1].json()
            print(f"\n그래프: 노드 {len(g['nodes'])}개, 연결 {len(g['edges'])}개, 묶은 대상 {g['grouped']}개")
            print(f"  API: {stat([timed(f'{G}/graph')[0] for _ in range(50)])}")
            from playwright.sync_api import sync_playwright
            with sync_playwright() as p:
                b = p.chromium.launch()
                state = {"cookies": [{"name": k.name, "value": k.value, "domain": "127.0.0.1", "path": "/"} for k in c.cookies.jar], "origins": []}
                cold, warm = [], []
                drawn = "performance.getEntriesByName('prism:graph').map(m => m.startTime)[0]"

                def wait(page):
                    while (t := page.evaluate(drawn)) is None:  # wait_for_function은 제품의 CSP(eval 금지)에 막힌다
                        page.wait_for_timeout(50)
                    return t

                for _ in range(SHOTS):
                    page = b.new_context(viewport={"width": 1440, "height": 900}, storage_state=state).new_page()
                    page.goto(f"{url}/#/graph?p={pid[60]}")
                    cold.append(wait(page))
                    page.goto(f"{url}/#/scope?p={pid[60]}")
                    page.locator(".hn-main .hn-h1", has_text="검토 범위").wait_for()
                    page.wait_for_timeout(400)
                    t = page.evaluate("p => { performance.clearMarks(); location.hash = `#/graph?p=${p}`; return performance.now() }", pid[60])
                    warm.append(wait(page) - t)
                    page.context.close()
                print(f"  첫 표시, 새 창에서 주소로 바로 열기(HTTP 캐시 없음, 앱과 글꼴까지 받음): {stat(cold)}")
                print(f"  첫 표시, 다른 화면에서 그래프로 이동(라이브러리를 이미 받음): {stat(warm)}")
                b.close()
            rss = re.search(r"VmRSS:\s+(\d+)", Path(f"/proc/{(home / 'prism.pid').read_text().strip()}/status").read_text())
            print(f"\n서버 메모리(RSS): {int(rss.group(1)) // 1024}MB")
        finally:
            cli("stop")


if __name__ == "__main__":
    main()
