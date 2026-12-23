"""데이터 폴더와 설치 설정. 데이터 폴더는 웹 루트 밖이며 저장소 밖이다(기본 ~/.local/share/prism)."""
import json
import os
from pathlib import Path

HOME = Path(os.environ.get("PRISM_HOME") or Path.home() / ".local/share/prism").resolve()
DEFAULT_PORT = 18730

# 허용 폴더로 받지 않는 곳. 다른 HackNyang 제품 폴더 이름은 공개 저장소 목록에서 가져왔다.
BLOCKED_PARTS = {".ssh", ".aws", ".gnupg", ".kube", ".docker", ".config", ".password-store"}
PRODUCT_MARKERS = ("-DFC", "-DBOC", "-DAC", "-FRC", "-FAC", "-ITOC", "-KSC", "-KAC", "-LAC", "-MAO", "-PVC",
                   "-SOC", "-HSF", "-TAC", "Mobile-Forensics-Center", "/SCC")


def path(*parts):
    return HOME.joinpath(*parts)


def secure_home():
    """데이터 폴더는 본인만 읽는다. 이미 있던 폴더도 좁힌다."""
    HOME.mkdir(parents=True, exist_ok=True)
    HOME.chmod(0o700)


def load():
    p = path("config.json")
    cfg = json.loads(p.read_text()) if p.exists() else {}
    return {"allowed_roots": [], "host": "127.0.0.1", "port": DEFAULT_PORT} | cfg


def save(cfg):
    HOME.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path("config.json.tmp")
    tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=1))
    tmp.replace(path("config.json"))


def root_problem(root: Path):
    """허용 폴더로 쓸 수 없는 이유. 괜찮으면 None."""
    r = Path(root).expanduser().resolve()
    home = Path.home().resolve()
    if not r.is_dir():
        return "폴더가 아님"
    if r in (Path("/"), home) or r in home.parents:
        return "홈 디렉터리 전체나 그 위는 받지 않음"
    if BLOCKED_PARTS & set(r.parts):
        return "인증정보 폴더(.ssh, .aws 등)는 받지 않음"
    if r == HOME or HOME in r.parents or r in HOME.parents:
        return "Prism 데이터 폴더와 겹침"
    if str(r).startswith(("/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/var/lib")):
        return "시스템 폴더는 받지 않음"
    if any(m in str(r) for m in PRODUCT_MARKERS):
        return "다른 HackNyang 제품 폴더로 보임"
    return None


def inside_allowed(target, roots):
    """요청한 폴더가 허용 폴더 안인지 실제 경로로 확인한다. 링크로 밖을 가리키면 거부된다."""
    t = Path(target).expanduser().resolve()
    if BLOCKED_PARTS & set(t.parts):
        return None
    for root in roots:
        r = Path(root).resolve()
        if t == r or r in t.parents:
            return t
    return None
