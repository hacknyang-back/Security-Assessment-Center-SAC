"""성능 측정(시험이 아니라 손으로 실행하는 도구). 합성 자료를 넣은 임시 서버를 실제 프로세스로 띄워 HTTP와 브라우저로 잰다.
실행: .venv/bin/python -m tests.perf   (다른 작업이 없을 때. 약 3분)"""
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
    """프로젝트 5개: 서버 100·1,000·5,000대의 목록, 그리고 서버 60대(대상 128개)와 150대(한도 300개를 채움)의 그래프."""
    os.environ["PRISM_HOME"] = str(home)
    from prism import db, service as svc
    db.engine()
    s = db.SessionLocal()
    user = s.query(db.User).one()
    out = {}
    for n in (100, 1000, 5000, 60, 150):
        p = svc.create_project(s, user, f"자산 {n}")
        s.flush()
        names = [f"srv-{i:05d}" for i in range(n)]
        if n in (60, 150):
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


def knowledge(b, url, state, stat):
    """지식센터의 첫 표시, 찾기, 그리고 카드를 계속 여닫을 때 메모리가 쌓이는지."""
    drawn, cold, warm, find = "performance.getEntriesByName('prism:knowledge').map(m => m.startTime).at(-1)", [], [], []

    def wait(page, after=0):
        while (t := page.evaluate(drawn)) is None or t < after:
            page.wait_for_timeout(20)
        return t

    for _ in range(SHOTS):
        page = b.new_context(viewport={"width": 1440, "height": 900}, storage_state=state).new_page()
        page.goto(f"{url}/#/knowledge")
        cold.append(wait(page))
        page.evaluate("location.hash = '#/settings'")
        page.locator(".hn-main .hn-h1", has_text="설정").wait_for()
        page.wait_for_timeout(300)
        t = page.evaluate("() => { location.hash = '#/knowledge'; return performance.now() }")
        warm.append(wait(page, t) - t)
        page.get_by_role("button", name="모두", exact=True).click()
        for q in ("vpn", "microsoft windows", "없는이름"):  # 글자를 넣은 때부터 결과 수가 바뀌어 그려질 때까지
            find.append(page.evaluate("""q => new Promise(done => {
              const e = document.querySelector('.kc-pick input'), n = () => document.querySelector('.kc-bar2').textContent, was = n(), t = performance.now()
              Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(e, q); e.dispatchEvent(new Event('input', { bubbles: true }))
              const look = () => (n() === was ? requestAnimationFrame(look) : done(performance.now() - t)); look() })""", q))
        page.context.close()
    print(f"\n지식센터 화면\n  첫 표시, 새 창에서 바로 열기: {stat(cold)}\n  첫 표시, 다른 화면에서 이동: {stat(warm)}\n  1,893개에서 찾기: {stat(find)}")
    page = b.new_context(viewport={"width": 1440, "height": 900}, storage_state=state).new_page()
    cdp = page.context.new_cdp_session(page)
    cdp.send("Performance.enable")
    page.goto(f"{url}/#/knowledge")
    wait(page)
    ids = page.evaluate("fetch('/api/knowledge').then(r => r.json()).then(d => [...d.core.cards.map(c => 'card=' + c.id), ...d.kev.cards.slice(0, 100).map(c => 'cve=' + c.cve)])")

    def heap():
        page.evaluate("location.hash = '#/knowledge'")
        page.locator(".kc-list .kc-card").first.wait_for()
        for _ in range(3):
            cdp.send("HeapProfiler.collectGarbage")
        m = {x["name"]: x["value"] for x in cdp.send("Performance.getMetrics")["metrics"]}
        return f"{m['JSHeapUsedSize'] / 1e6:.1f}MB, DOM {int(m['Nodes'])}개, 이벤트 {int(m['JSEventListeners'])}개"

    print(f"  메모리(자바스크립트): 처음 {heap()}")
    for n in range(1, 4):
        for i in ids:
            old = page.evaluate("h => { const old = document.title; location.hash = '#/knowledge?' + h; return old }", i)
            while page.evaluate("document.title") == old:  # 카드를 다 받아 그리면 제목이 바뀐다
                page.wait_for_timeout(5)
        print(f"  카드 {len(ids) * n}번 여닫은 뒤 {heap()}")
    page.context.close()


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
            for n in (60, 150):
                G = f"/api/projects/{pid[n]}"
                g = timed(f"{G}/graph")[1].json()
                print(f"\n그래프(서버 {n}대): 대상 {len(g['nodes'])}개, 연결 {len(g['edges'])}개, 묶은 대상 {g['grouped']}개")
                print(f"  API: {stat([timed(f'{G}/graph')[0] for _ in range(50)])}")
            first, r = timed("/api/knowledge")
            print(f"\n지식센터 자료: {len(r.content) / 1e6:.2f}MB, 압축해서 {int(r.headers['content-length']) / 1e6:.2f}MB, 프로세스를 띄운 뒤 첫 요청 {first:.1f}ms")
            print(f"  목록 전체: {stat([timed('/api/knowledge')[0] for _ in range(50)])}")
            print(f"  카드 하나: {stat([timed('/api/knowledge/cards/log4shell')[0] for _ in range(N)])}")
            from playwright.sync_api import sync_playwright
            with sync_playwright() as p:
                b = p.chromium.launch()
                state = {"cookies": [{"name": k.name, "value": k.value, "domain": "127.0.0.1", "path": "/"} for k in c.cookies.jar], "origins": []}
                drawn = "performance.getEntriesByName('prism:graph').map(m => m.startTime)[0]"

                def wait(page):
                    while (t := page.evaluate(drawn)) is None:  # wait_for_function은 제품의 CSP(eval 금지)에 막힌다
                        page.wait_for_timeout(50)
                    return t

                for n in (60, 150):
                    cold, warm = [], []
                    for _ in range(SHOTS):
                        page = b.new_context(viewport={"width": 1440, "height": 900}, storage_state=state).new_page()
                        page.goto(f"{url}/#/graph?p={pid[n]}")
                        cold.append(wait(page))
                        page.goto(f"{url}/#/scope?p={pid[n]}")
                        page.locator(".hn-main .hn-h1", has_text="검토 범위").wait_for()
                        page.wait_for_timeout(400)
                        t = page.evaluate("p => { performance.clearMarks(); location.hash = `#/graph?p=${p}`; return performance.now() }", pid[n])
                        warm.append(wait(page) - t)
                        page.context.close()
                    print(f"  서버 {n}대, 첫 표시, 새 창에서 주소로 바로 열기(HTTP 캐시 없음, 앱과 글꼴까지 받음): {stat(cold)}")
                    print(f"  서버 {n}대, 첫 표시, 다른 화면에서 그래프로 이동: {stat(warm)}")
                knowledge(b, url, state, stat)
                b.close()
            rss = re.search(r"VmRSS:\s+(\d+)", Path(f"/proc/{(home / 'prism.pid').read_text().strip()}/status").read_text())
            print(f"\n서버 메모리(RSS): {int(rss.group(1)) // 1024}MB")
        finally:
            cli("stop")


if __name__ == "__main__":
    main()
