"""설치·시작·종료·재시작·상태·로그 명령. 일반 사용자 권한으로만 동작하고 127.0.0.1에만 연다."""
import fcntl
import getpass
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

from . import config


def _pidfile():
    return config.path("prism.pid")


def _running():
    p = _pidfile()
    if not p.exists():
        return None
    pid = int(p.read_text().strip() or 0)
    try:
        os.kill(pid, 0)
        cmd = Path(f"/proc/{pid}/cmdline").read_bytes()
        return pid if b"\0prism\0serve\0" in cmd else None
    except (ProcessLookupError, PermissionError, FileNotFoundError):
        return None


def _port_of(pid):
    """실행 중인 서버가 실제로 쓰는 포트. start --port로 바꿔 켰을 수 있다."""
    return int(Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0--port\0")[1].split(b"\0")[0])


def _port_free(port):
    with socket.socket() as sk:
        return sk.connect_ex(("127.0.0.1", port)) != 0


def cmd_setup(a):
    """데이터 폴더, 허용 폴더, DB, 최초 관리자. 공통 비밀번호는 두지 않는다."""
    from . import auth, db  # 무거워서 여기서만 부른다. 멈추기와 상태 명령이 바쁜 컴퓨터에서도 바로 켜진다
    cfg = config.load()
    for r in a.allow or []:
        if problem := config.root_problem(r):
            print(f"허용 폴더로 쓸 수 없음: {r} ({problem})", file=sys.stderr)
            return 2
        rp = str(Path(r).expanduser().resolve())
        if rp not in cfg["allowed_roots"]:
            cfg["allowed_roots"].append(rp)
    if a.port:
        cfg["port"] = a.port
    config.secure_home()
    config.save(cfg)
    db.migrate()
    s = db.SessionLocal()
    try:
        if a.admin:
            if s.query(db.User).filter(db.User.is_admin.is_(True)).count() and not a.add_admin:
                print("관리자가 이미 있습니다. 화면에서 사용자를 추가하세요.", file=sys.stderr)
                return 2
            pw = sys.stdin.readline().rstrip("\n") if a.password_stdin else getpass.getpass("관리자 비밀번호(10자 이상): ")
            if not a.password_stdin and getpass.getpass("한 번 더: ") != pw:
                print("두 비밀번호가 다릅니다", file=sys.stderr)
                return 2
            auth.create_user(s, a.admin, pw, is_admin=True)
            s.commit()
            print(f"관리자 {a.admin}를 만들었습니다.")
    except ValueError as e:
        print(f"관리자를 만들지 못함: {e}", file=sys.stderr)
        return 2
    finally:
        s.close()
    print(json.dumps({"data_dir": str(config.HOME), "allowed_roots": cfg["allowed_roots"], "port": cfg["port"]}, ensure_ascii=False, indent=1))
    return 0


def cmd_serve(a):
    import uvicorn
    cfg = config.load()
    port = a.port or cfg["port"]
    config.secure_home()
    lock = open(config.path("prism.lock"), "w")
    try:  # 같은 데이터 폴더를 두 서버가 쓰면 한쪽이 다른 쪽의 점검을 중단된 것으로 정리한다
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        print(f"같은 데이터 폴더({config.HOME})를 쓰는 Prism이 이미 실행 중입니다.", file=sys.stderr)
        return 2
    uvicorn.run("prism.api:app", host="127.0.0.1", port=port, log_level="info", access_log=False, proxy_headers=False)


def cmd_start(a):
    if pid := _running():
        print(f"이미 실행 중입니다(pid {pid}).")
        return 0
    cfg = config.load()
    port = a.port or cfg["port"]
    if not _port_free(port):
        print(f"127.0.0.1:{port}를 다른 프로그램이 쓰고 있습니다. 그 프로그램은 건드리지 않았습니다. --port로 다른 포트를 고르세요.", file=sys.stderr)
        return 2
    config.secure_home()
    log = open(config.path("prism.log"), "ab")
    p = subprocess.Popen([sys.executable, "-m", "prism", "serve", "--port", str(port)], stdout=log, stderr=log,
                         stdin=subprocess.DEVNULL, start_new_session=True, cwd=str(Path(__file__).parent.parent),
                         env={**os.environ, "PRISM_HOME": str(config.HOME)})
    _pidfile().write_text(str(p.pid))
    for _ in range(100):
        if not _port_free(port):
            break
        if p.poll() is not None:
            print("시작하지 못했습니다. python -m prism logs로 이유를 보세요.", file=sys.stderr)
            _pidfile().unlink(missing_ok=True)
            return 1
        time.sleep(0.2)
    else:
        print("20초 안에 응답하지 않았습니다. python -m prism logs로 이유를 보세요.", file=sys.stderr)
        return 1
    print(f"Prism 실행 중: http://127.0.0.1:{port}  (pid {p.pid})")
    host = socket.gethostname()
    print(f"다른 PC(예: Windows)의 브라우저에서 열려면 그 PC에서: ssh -L {port}:127.0.0.1:{port} {getpass.getuser()}@<이 VM의 주소>"
          f"\n  그다음 http://127.0.0.1:{port} 를 엽니다. VS Code Remote SSH는 '포트' 탭에서 {port}를 전달합니다. (이 VM의 이름: {host})")
    return 0


def cmd_stop(a):
    pid = _running()
    if not pid:
        print("실행 중이 아닙니다.")
        _pidfile().unlink(missing_ok=True)
        return 0
    os.killpg(pid, signal.SIGTERM)
    for _ in range(50):
        if not _running():
            break
        time.sleep(0.2)
    else:
        os.killpg(pid, signal.SIGKILL)
    _pidfile().unlink(missing_ok=True)
    print("멈췄습니다.")
    return 0


def cmd_restart(a):
    if pid := _running():
        a.port = a.port or _port_of(pid)
    cmd_stop(a)
    return cmd_start(a)


def cmd_status(a):
    pid, cfg = _running(), config.load()
    from . import tools
    print(json.dumps({"running": bool(pid), "pid": pid, "url": f"http://127.0.0.1:{_port_of(pid)}" if pid else None,
                      "data_dir": str(config.HOME), "allowed_roots": cfg["allowed_roots"], **tools.status()}, ensure_ascii=False, indent=1))
    return 0


def cmd_logs(a):
    p = config.path("prism.log")
    if p.exists():
        sys.stdout.write("".join(p.read_text(errors="replace").splitlines(keepends=True)[-a.lines:]))
    return 0


def cmd_tools(a):
    from . import tools
    try:
        if a.action == "install":
            for n in tools.TOOLS:
                print(json.dumps({k: v for k, v in tools.install(n).items() if k != "path"}, ensure_ascii=False))
        elif a.action == "db":
            print(json.dumps(tools.update_db(), ensure_ascii=False))
    except RuntimeError as e:
        print(e, file=sys.stderr)
        return 2
    if a.action == "status":
        print(json.dumps(tools.status(), ensure_ascii=False, indent=1))
    return 0


def add_commands(sub):
    s = sub.add_parser("setup", help="데이터 폴더·허용 폴더·DB·최초 관리자")
    s.add_argument("--allow", action="append", help="서버가 읽을 수 있는 상위 폴더(여러 번)")
    s.add_argument("--admin", help="최초 관리자 이름")
    s.add_argument("--add-admin", action="store_true")
    s.add_argument("--password-stdin", action="store_true")
    s.add_argument("--port", type=int)
    s.set_defaults(fn=cmd_setup)
    for name, fn in (("serve", cmd_serve), ("start", cmd_start), ("restart", cmd_restart)):
        s = sub.add_parser(name)
        s.add_argument("--port", type=int)
        s.set_defaults(fn=fn)
    sub.add_parser("stop").set_defaults(fn=cmd_stop)
    sub.add_parser("status").set_defaults(fn=cmd_status)
    s = sub.add_parser("logs")
    s.add_argument("--lines", type=int, default=100)
    s.set_defaults(fn=cmd_logs)
    s = sub.add_parser("tools", help="점검기 설치(install), Trivy DB 받기(db), 상태(status)")
    s.add_argument("action", choices=["install", "db", "status"])
    s.set_defaults(fn=cmd_tools)
