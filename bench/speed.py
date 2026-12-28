"""성능을 잰다. 여러 버전을 번갈아 재고, 차이가 오차보다 클 때만 나아졌다고 적는다.
부르는 법: python -m bench.speed --out 폴더 --rounds 5 --src v0.6.0=폴더 --src 새것=.   (다른 작업이 없을 때)
재는 것: 점검 시간(작은·보통·큰 저장소)과 그 가운데 점검기가 쓴 시간과 우리 몫, 메모리의 가장 높은 값(서버와 점검기를 합친 것, 서버만), 서버가 뜨는 시간, 쉴 때의 CPU와 메모리, 결과 화면이 뜨는 시간."""
import argparse
import json
import os
import platform
import re
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from . import plant

PW, IDLE = "correct-horse-9", 30
SIZES = {"작은 저장소": (12, 1, 0), "보통 저장소": (600, 40, 1), "큰 저장소": (9000, 200, 12)}  # 파일 수, 커밋 수, 큰 잠금 파일 수


def build(to, files, commits, locks):
    """크기가 정해진 저장소. 늘 같은 것을 만든다."""
    r = plant.repo(f"speed{files}", 24 if files < 100 else 120)
    n = 0
    while len(r.files) < files:
        n += 1
        kind, d = n % 10, f"pkg{n % 97}/mod{n % 13}"
        r.files[f"{d}/f{n}" + (".py" if kind < 5 else ".ts" if kind < 8 else ".yaml" if kind < 9 else ".md")] = (
            f"import os\n\n\nclass C{n}:\n" + "".join(f"    def m{i}(self, a, b={i}):\n        x = [a + {i}, b, os.sep]\n        return {{'k{i}': x, 'n': {n}}}\n\n" for i in range(20)) if kind < 5
            else "".join(f"export function f{i}(a: number) {{ return a + {i * n} }}\n" for i in range(60)) if kind < 8
            else f"apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c{n}\ndata:\n" + "".join(f"  k{i}: v{i}\n" for i in range(30)) if kind < 9 else "# 글\n\n" + "문장 하나.\n" * 40)
    for i in range(locks):
        r.files[f"web{i}/package-lock.json"] = plant.lock("npm", [(f"lib-{i}-{j}", f"1.{j}.0") for j in range(1500)], r)[1]
    r.write(to)
    names = sorted(r.files)
    for c in range(commits - 1):
        for f in names[c * 7 % len(names)::max(1, len(names) // 5)]:
            if f.endswith((".py", ".ts", ".md")):
                with open(Path(to, f), "a") as o:
                    o.write(f"# {c}\n" if f.endswith((".py", ".md")) else f"// {c}\n")
        subprocess.run(["git", "-C", str(to), "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qam", str(c)], check=False, capture_output=True)


def scan(src, root, out):
    subprocess.run([sys.executable, str(Path(__file__).with_name("one.py"))], input=json.dumps({"out": str(out), "root": str(root)}) + "\n", text=True, check=True, stdout=subprocess.DEVNULL, env=os.environ | {"PYTHONPATH": str(src)}, cwd=src)
    x = json.loads(Path(out).read_text())
    c = x["cost"]
    outside = sum(c["tools"].get(k, 0) for k in ("gitleaks", "trivy", "bandit"))
    return {"전체(초)": c["seconds"], "점검기(초)": outside, "우리 몫(초)": c["seconds"] - outside, "메모리, 모두(MB)": c["peak_mb"], "메모리, 서버만(MB)": c["server_peak_mb"], "발견": len(x["findings"]), "tools": c["tools"]}


def used(pid):
    rows = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()
    return (int(rows[11]) + int(rows[12])) / os.sysconf("SC_CLK_TCK")


def server(src, root):
    """서버를 띄워 뜨는 시간, 쉴 때의 CPU와 메모리, 큰 저장소의 결과 화면이 뜨는 시간을 잰다."""
    import httpx
    from playwright.sync_api import sync_playwright
    with tempfile.TemporaryDirectory(prefix="prism-speed-") as tmp:
        home = Path(tmp, "home")
        home.mkdir(mode=0o700)
        for n in ("tools", "trivy-cache"):  # 받아 둔 점검기를 가리키기만 한다
            (home / n).symlink_to(Path(os.environ["PRISM_HOME"], n))
        with socket.socket() as sk:
            sk.bind(("127.0.0.1", 0))
            port = sk.getsockname()[1]
        env, url = os.environ | {"PRISM_HOME": str(home), "PYTHONPATH": str(src)}, f"http://127.0.0.1:{port}"
        cli = lambda *a, **k: subprocess.run([sys.executable, "-m", "prism", *a], env=env, cwd=src, check=True, capture_output=True, text=True, **k)  # noqa: E731
        cli("setup", "--allow", str(Path(root).parent), "--port", str(port), "--admin", "perf", "--password-stdin", input=PW + "\n")
        t = time.monotonic()
        cli("start")
        out = {"서버가 뜨는 시간(초)": time.monotonic() - t}
        try:
            pid = int((home / "prism.pid").read_text())
            time.sleep(3)
            was, t = used(pid), time.monotonic()
            time.sleep(IDLE)
            out["쉴 때 CPU(%)"] = 100 * (used(pid) - was) / (time.monotonic() - t)
            out["쉴 때 메모리(MB)"] = int(re.search(r"VmRSS:\s+(\d+)", Path(f"/proc/{pid}/status").read_text())[1]) / 1024
            c = httpx.Client(base_url=url, headers={"Origin": url}, timeout=60)
            c.headers["X-CSRF-Token"] = c.post("/api/auth/login", json={"username": "perf", "password": PW}).raise_for_status().json()["csrf"]
            p = c.post("/api/projects", json={"name": "speed", "kind": "real"}).raise_for_status().json()["id"]
            run = c.post(f"/api/projects/{p}/scans", data={"mode": "folder", "path": str(root)}).raise_for_status().json()["id"]
            while (x := next(r for r in c.get(f"/api/projects/{p}/scans").json() if r["id"] == run))["status"] in ("queued", "running"):
                time.sleep(0.5)
            out["점검이 끝남"] = x["status"]
            t = time.monotonic()
            c.get(f"/api/projects/{p}/findings?size=50").raise_for_status()
            out["결과 API(초)"] = time.monotonic() - t
            with sync_playwright() as pw:
                b = pw.chromium.launch()
                state, times = {"cookies": [{"name": k.name, "value": k.value, "domain": "127.0.0.1", "path": "/"} for k in c.cookies.jar], "origins": []}, []
                for _ in range(5):
                    page = b.new_context(viewport={"width": 1440, "height": 900}, storage_state=state).new_page()
                    t = time.monotonic()
                    page.goto(f"{url}/#/findings?p={p}")
                    page.locator(".hn-main table tbody tr, .hn-main .f-row, .hn-main [data-finding]").first.wait_for(timeout=30_000)
                    times.append(time.monotonic() - t)
                    page.context.close()
                b.close()
            out["결과 화면(초)"] = statistics.median(times)
        finally:
            cli("stop")
    return out


def better(a, b):
    """b가 a보다 나은가: 재어 본 값의 가운데 절반(사분위)이 겹치지 않고 중앙값이 5% 넘게 다를 때만."""
    if len(a) < 3 or len(b) < 3:
        return "잰 수가 적음"
    qa, qb, ma, mb = statistics.quantiles(a, n=4), statistics.quantiles(b, n=4), statistics.median(a), statistics.median(b)
    if abs(ma - mb) <= 0.05 * max(ma, 1e-9) or not (qb[2] < qa[0] or qb[0] > qa[2]):
        return "오차 안"
    return f"{'줄어듦' if mb < ma else '늘어남'} {abs(mb - ma) / ma:.0%}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--sizes", default=",".join(SIZES))
    ap.add_argument("--no-server", action="store_true")
    ap.add_argument("--note", default="", help="함께 돌고 있던 다른 프로그램")
    ap.add_argument("--src", action="append", required=True)
    args = ap.parse_args()
    out, srcs, rows = Path(args.out).resolve(), [(n, Path(p).resolve()) for n, p in (x.split("=", 1) for x in args.src)], {}
    out.mkdir(parents=True, exist_ok=True)
    mem = {k: int(v) // 1024 for k, v in re.findall(r"(\w+):\s+(\d+) kB", Path("/proc/meminfo").read_text())}
    env = {"cpu": re.search(r"model name\s*: (.+)", Path("/proc/cpuinfo").read_text())[1], "cores": os.cpu_count(), "ram_mb": mem["MemTotal"], "free_mb": mem["MemAvailable"], "load": os.getloadavg(), "python": platform.python_version(), "together": args.note, "rounds": args.rounds}
    with tempfile.TemporaryDirectory(prefix="prism-speed-") as tmp:
        for size in args.sizes.split(","):
            build(Path(tmp, "allowed", size.replace(" ", "_")), *SIZES[size])
        for n in range(args.rounds):
            for name, src in srcs if n % 2 == 0 else srcs[::-1]:  # 번갈아 잰다. 뒤에 잰 쪽이 파일 캐시의 덕을 보지 않게 순서도 뒤집는다
                for size in args.sizes.split(","):
                    rows.setdefault(size, {}).setdefault(name, []).append(scan(src, Path(tmp, "allowed", size.replace(" ", "_")), Path(tmp, "one.json")))
                if not args.no_server:
                    rows.setdefault("서버", {}).setdefault(name, []).append(server(src, Path(tmp, "allowed", args.sizes.split(",")[-1].replace(" ", "_"))))
                print(n, name, os.getloadavg()[0], flush=True)
    (out / "speed.json").write_text(json.dumps({"env": env, "rows": rows}, ensure_ascii=False, indent=1))
    first = srcs[0][0]
    print(f"\n환경: {env}\n\n| 잰 것 | " + " | ".join(n for n, _ in srcs) + " | 견줌 |\n|---|" + "---|" * (len(srcs) + 1))
    for size, by in rows.items():
        for k in by[first][0]:
            if k not in ("tools", "점검이 끝남"):
                xs = [[x[k] for x in by[n]] for n, _ in srcs]
                print(f"| {size}: {k} | " + " | ".join(f"{statistics.median(x):.2f} ({min(x):.2f}~{max(x):.2f})" for x in xs) + f" | {better(xs[0], xs[-1]) if len(xs) > 1 else ''} |")
        if size != "서버":
            print(f"| {size}: 어디에 썼나(초) | " + " | ".join(", ".join(f"{t} {statistics.median([x['tools'].get(t, 0) for x in by[n]]):.1f}" for t in sorted({t for x in by[n] for t in x["tools"]})) for n, _ in srcs) + " | |")


if __name__ == "__main__":
    main()
