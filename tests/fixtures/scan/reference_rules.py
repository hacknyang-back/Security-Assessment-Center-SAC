"""스캐너 기본 규칙이 놓친 네 가지를 잡는 참고 구현. 필요: pyyaml, python-hcl2. 사용법: python reference_rules.py <shop 폴더>"""
import sys, yaml, hcl2
from pathlib import Path
DB = {3306, 5432, 1433, 1521, 27017, 6379}
WEAK = ("root", "admin", "password", "1234", "changeme", "test")
def u(v): return v[0] if isinstance(v, list) and len(v) == 1 else v
def s(v): return str(v).strip('"')
def compose(p):
    for name, svc in (yaml.safe_load(p.read_text()).get("services") or {}).items():
        if svc.get("privileged"): yield "compose-privileged", name
        for x in svc.get("ports") or []:
            parts = x["target"] and [str(x["target"])] if isinstance(x, dict) else str(x).split("/")[0].split(":")
            local = not isinstance(x, dict) and str(x).startswith("127.0.0.1:")
            if int(parts[-1].split("-")[0]) in DB and not local: yield "compose-db-port-published", name
        env = svc.get("environment") or {}
        env = env if isinstance(env, dict) else dict(e.split("=", 1) for e in env if "=" in e)
        for k, v in env.items():
            if "PASSWORD" in k.upper() and v and not str(v).startswith("${") and any(w in str(v).lower() for w in WEAK): yield "compose-default-password", f"{name}.{k}"
def tf(p):
    for r in hcl2.loads(p.read_text()).get("resource", []):
        for kind, body in r.items():
            if s(kind) != "aws_security_group": continue
            for name, c in body.items():
                for i in c.get("ingress", []):
                    lo, hi = int(u(i["from_port"])), int(u(i["to_port"]))
                    if any(lo <= d <= hi for d in DB) and "0.0.0.0/0" in str(i.get("cidr_blocks")): yield "sg-db-open-to-world", s(name)
root = Path(sys.argv[1])
found = [x for p in root.rglob("docker-compose*.y*ml") for x in compose(p)] + [x for p in root.rglob("*.tf") for x in tf(p)]
for f in found: print(*f)
