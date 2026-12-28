"""Prism 자체 규칙: 점검기 기본 규칙이 놓치는 Compose·보안 그룹의 흔한 실수. 파일을 읽기만 한다.
참고: tests/fixtures/scan/reference_rules.py (네 규칙). 여기서는 열 개로 넓히고 입력 크기를 제한한다."""
import ast
import functools
import ipaddress
import json
import os
import re
import resource
import sys
from collections import Counter, defaultdict
from pathlib import Path

import hcl2
import yaml

VERSION = "prism-rules/1"
DB = {3306, 5432, 1433, 1521, 27017, 6379, 9200, 5984, 11211}
ADMIN = {22, 3389, 2375, 2376, 5900, 6443, 10250}
WEAK = ("root", "admin", "password", "1234", "changeme", "test", "secret", "qwerty")
STARTS = {"postgres", "mysql", "mariadb", "mongo", "mongodb", "redis", "guest", "example", "pass", "rabbitmq", "elastic", "grafana", "minio", "docker", "default", "letmein"}  # 값 전체가 이것이면 쉬운 비밀번호다. 다른 말에 섞인 것은 보지 않는다
MAX_BYTES, MAX_NODES = 1 << 20, 100_000
RULES = {
    "compose-privileged": ("exposure", "HIGH", "권한 상승 컨테이너(privileged)"),
    "compose-db-port-published": ("exposure", "HIGH", "DB 포트를 모든 주소에 공개"),
    "compose-admin-port-published": ("exposure", "HIGH", "관리 포트(SSH·Docker API 등)를 모든 주소에 공개"),
    "compose-default-password": ("secret-like", "HIGH", "쉬운 기본 비밀번호"),
    "compose-docker-socket": ("exposure", "HIGH", "Docker 소켓을 컨테이너에 연결"),
    "compose-host-namespace": ("exposure", "MEDIUM", "호스트 네트워크·PID 공유"),
    "compose-dangerous-capability": ("exposure", "MEDIUM", "위험한 리눅스 권한(cap_add) 추가"),
    "sg-db-open-to-world": ("exposure", "CRITICAL", "DB 포트가 전 세계에 열린 보안 그룹"),
    "sg-admin-open-to-world": ("exposure", "HIGH", "관리 포트가 전 세계에 열린 보안 그룹"),
    "sg-all-ports-open-to-world": ("exposure", "CRITICAL", "모든 포트가 전 세계에 열린 보안 그룹"),
}
WORLD = ("0.0.0.0/0", "::/0")
RISKY_CAPS = {"SYS_ADMIN", "ALL", "NET_ADMIN", "SYS_PTRACE"}


def risky_caps(caps):
    return sorted(RISKY_CAPS & {str(c).upper().removeprefix("CAP_") for c in caps or []})


def _u(v):
    return v[0] if isinstance(v, list) and len(v) == 1 else v


def _s(v):
    return str(_u(v)).strip('"')


def _port(spec):
    """Compose ports 한 줄에서 (컨테이너 포트 범위, 외부에 열리는가)를 얻는다."""
    if isinstance(spec, dict):
        target = str(spec.get("target", ""))
        return target, spec.get("published") is not None and str(spec.get("host_ip", "")) not in ("127.0.0.1", "::1", "localhost")
    text = str(spec).split("/")[0]
    loopback = text.startswith(("127.0.0.1:", "[::1]:", "localhost:"))
    return text.rsplit(":", 1)[-1], not loopback  # "3306"만 적어도 임의 포트로 공개된다


def _hits(port_range, ports):
    try:
        lo, _, hi = port_range.partition("-")
        lo, hi = int(lo), int(hi or lo)
    except ValueError:
        return []
    return [p for p in ports if lo <= p <= hi]


def _load_yaml(text):
    """별칭(&, *)을 펼친 크기를 먼저 센다. 몇백 바이트로 메모리를 다 쓰게 만드는 파일을 막는다."""
    root, sizes = yaml.compose(text, yaml.SafeLoader), {}

    def size(node):
        if id(node) not in sizes:
            sizes[id(node)] = MAX_NODES + 1  # 자기 자신을 가리키는 별칭도 한도를 넘게 한다
            kids = [x for pair in node.value for x in pair] if isinstance(node, yaml.MappingNode) else node.value if isinstance(node, yaml.SequenceNode) else []
            sizes[id(node)] = 1 + sum(map(size, kids))
        return sizes[id(node)]

    if root and size(root) > MAX_NODES:
        raise ValueError("별칭을 펼친 크기가 한도를 넘음")
    return yaml.safe_load(text) or {}


def beside(path):
    """Compose가 저절로 읽는 옆의 .env에 적은 값."""
    near = path.with_name(".env")
    try:
        rows = near.read_text(errors="replace").splitlines() if near.is_file() and near.stat().st_size <= MAX_BYTES else []
    except OSError:
        return {}
    return {k.strip().removeprefix("export ").strip(): v.strip().strip("\"'") for k, eq, v in (x.partition("=") for x in rows) if eq and k.strip()[:1] != "#"}


def compose(path, rel):
    """발견마다 내용(detail)에 옆의 .env에서 가져오는 값도 넣는다. 받아들인 뒤에 .env의 주소를 0.0.0.0으로 바꾸면 다시 묻는다. 값은 부른 쪽이 키로 가린다."""
    env = None
    for rule, resource, detail, name in _compose(path):
        used = re.findall(r"\$\{?(\w+)", detail)
        if used and env is None:
            env = beside(path)
        yield rule, resource, detail, name, "".join(f"\0{k}={env[k]}" for k in used if k in env) if used else ""


def _compose(path):
    doc = _load_yaml(path.read_text(errors="replace"))
    for name, svc in (doc.get("services") or {}).items() if isinstance(doc, dict) else []:
        if not isinstance(svc, dict):
            continue
        if svc.get("privileged") is True:
            yield "compose-privileged", name, "", name
        for spec in svc.get("ports") or []:
            rng, public = _port(spec)
            if public and _hits(rng, DB):
                yield "compose-db-port-published", f"{name}:{rng}", str(spec), name  # 받아들인 주소와 다른 주소로 열면 다시 묻는다
            if public and _hits(rng, ADMIN):
                yield "compose-admin-port-published", f"{name}:{rng}", str(spec), name
        env = svc.get("environment") or {}
        env = env if isinstance(env, dict) else dict(str(e).split("=", 1) for e in env if "=" in str(e))
        for k, v in env.items():
            if any(w in k.upper() for w in ("PASSWORD", "PASSWD", "PWD")) and v and not str(v).startswith("${") and not (k.upper().endswith("_FILE") and str(v).startswith(("/", "./"))) \
                    and (any(w in str(v).lower() for w in WEAK) or str(v).lower() in STARTS):
                yield "compose-default-password", f"{name}.{k}", str(v), name  # 값은 남기지 않는다. 바뀐 것만 알 수 있게 부른 쪽이 키로 가린다
        for vol in svc.get("volumes") or []:
            if "docker.sock" in str(vol if not isinstance(vol, dict) else vol.get("source", "")):
                yield "compose-docker-socket", name, str(vol), name
        if svc.get("network_mode") == "host" or svc.get("pid") == "host":
            yield "compose-host-namespace", name, f"{svc.get('network_mode') == 'host'} {svc.get('pid') == 'host'}", name
        if caps := risky_caps(svc.get("cap_add")):
            yield "compose-dangerous-capability", name, " ".join(sorted(map(str, caps))), name


def _ingress(rule, name, kind):
    cidrs = str(rule.get("cidr_blocks")) + str(rule.get("ipv6_cidr_blocks")) + str(rule.get("cidr_ipv4")) + str(rule.get("cidr_ipv6"))
    if not any(w in cidrs for w in WORLD):
        return
    try:
        lo, hi = int(_u(rule.get("from_port", 0))), int(_u(rule.get("to_port", 0)))
    except (TypeError, ValueError):
        return
    what = f"{kind} {_s(rule.get('protocol', rule.get('ip_protocol', '')))} {lo}-{hi} {cidrs}"  # 받아들인 것과 다른 포트를 열면 다시 묻는다
    if _s(rule.get("protocol", rule.get("ip_protocol", ""))) == "-1" or (lo, hi) in ((0, 0), (0, 65535)):
        yield "sg-all-ports-open-to-world", name, what, f"{kind}.{name}"
    elif any(lo <= p <= hi for p in DB):
        yield "sg-db-open-to-world", name, what, f"{kind}.{name}"
    elif any(lo <= p <= hi for p in ADMIN):
        yield "sg-admin-open-to-world", name, what, f"{kind}.{name}"


@functools.lru_cache(maxsize=200)
def _hcl(path):
    return hcl2.loads(path.read_text(errors="replace"))


OWN_NET = re.compile(r"\$\{(?:data\.)?aws_(?:default_)?(?:vpc|subnet)\.[^{}]*cidr[^{}]*\}")  # VPC나 서브넷의 주소는 전 세계가 아니다


def _harmless(rule):
    """포트가 숫자로 적혀 있고 DB나 관리 포트가 아니다. 주소를 몰라도 위험하지 않다."""
    try:
        lo, hi = int(_u(rule.get("from_port"))), int(_u(rule.get("to_port")))
    except (TypeError, ValueError):
        return False
    return _s(rule.get("protocol", rule.get("ip_protocol", ""))).lower() in ("tcp", "udp", "6", "17") and (lo, hi) not in ((0, 0), (0, 65535)) and not any(lo <= p <= hi for p in DB | ADMIN)


def _unclear(path):
    """보안 그룹의 규칙 가운데 주소나 포트를 읽지 못한 것 {자원: 수}. 변수의 기본값과 locals, dynamic은 풀지 않으므로, 여기로 옮긴 것을 고친 것으로 읽으면 안 된다."""
    if path.name.endswith(".tf.json"):
        return {"보안 그룹(.tf.json)": path.read_text(errors="replace").count("aws_security_group")}
    out, odd = {}, lambda v: "${" in OWN_NET.sub("", str(v))
    for block in _hcl(path).get("resource", []):
        for kind, body in block.items():
            for name, conf in body.items() if _s(kind) in ("aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule") else ():
                rules = [conf] if _s(kind) != "aws_security_group" else conf.get("ingress") or [] if isinstance(conf.get("ingress") or [], list) else [None]
                if _s(kind) == "aws_security_group_rule" and _s(conf.get("type", "")) == "egress":
                    continue
                n = sum("ingress" in str(x) for x in conf.get("dynamic") or []) + sum(not isinstance(r, dict) or not _harmless(r) and any(odd(r.get(k)) for k in (
                    "cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6", "from_port", "to_port", "protocol", "ip_protocol", "type")) for r in rules)
                out[f"{_s(kind)}.{_s(name)}"] = out.get(f"{_s(kind)}.{_s(name)}", 0) + n
    return out


def terraform(path, rel):
    doc = _hcl(path)
    for block in doc.get("resource", []):
        for kind, body in block.items():
            kind = _s(kind)
            for name, conf in body.items():
                name = _s(name)
                if kind == "aws_security_group":
                    for rule in conf.get("ingress", []) or []:
                        if isinstance(rule, dict):
                            yield from _ingress(rule, name, kind)
                elif kind == "aws_security_group_rule" and _s(conf.get("type", "")) == "ingress":
                    yield from _ingress(conf, name, kind)
                elif kind == "aws_vpc_security_group_ingress_rule":
                    yield from _ingress(conf, name, kind)


def run(root):
    """root 아래의 Compose와 Terraform 파일을 읽는다. 반환: (발견 목록, 읽지 못한 파일, 본 파일의 수)."""
    root = Path(root)
    found, errors, files = [], [], 0
    for dirpath, _, names in os.walk(root):
        for n in sorted(names):
            p = Path(dirpath, n)
            rel = p.relative_to(root).as_posix()
            fn = compose if (n.startswith(("docker-compose", "compose")) and n.endswith((".yml", ".yaml"))) else \
                terraform if n.endswith(".tf") else None
            if not fn:
                continue
            files += 1
            if p.stat().st_size > MAX_BYTES:
                errors.append(f"{rel}: 1MB보다 커서 읽지 않음")
                continue
            try:
                for rule, resource, detail, block, *more in fn(p, rel):
                    cat, sev, title = RULES[rule]
                    found.append({"rule": rule, "file": rel, "resource": resource, "category": cat, "severity": sev, "title": title, "detail": detail + "".join(more), "was": detail, "block": block})
            except Exception as e:  # 잘못된 YAML·HCL은 그 파일만 '확인 못 함'
                errors.append(f"{rel}: 읽지 못함({type(e).__name__})")
    return found, errors, files


MAX_ITEMS = 500


def reach(host):
    """이 주소에 묶은 포트가 어디까지 닿는가: public(모든 주소나 공인 주소) | inner(내부 주소) | local."""
    host = host.strip("[]").partition("%")[0]
    try:
        ip = ipaddress.ip_address("127.0.0.1" if host == "localhost" else host)
    except ValueError:
        return "public"  # 빈칸, *
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return "public" if ip.is_unspecified or ip.is_global else "local" if ip.is_loopback else "inner"


def _published(spec):
    """Compose ports 한 줄이 서버에 여는 포트. 반환: (public | inner | local, UDP면 앞에 udp-를 붙임, [처음, 끝]). 포트를 알 수 없으면 (…, None)."""
    if isinstance(spec, dict):
        ip, port, proto = str(spec.get("host_ip") or ""), spec.get("published"), str(spec.get("protocol") or "tcp")
        port = "" if port is None or "$" in f"{ip}{port}{proto}" else str(port)
    else:
        text, _, proto = str(spec).partition("/")
        ip, rest = re.fullmatch(r"(?:(\[[^\]]*\]|[^:]*):(?=[^:]*:))?(.*)", text, re.S).groups() if "$" not in text else ("", "")
        port = rest.rpartition(":")[0]
    where, proto = reach(ip or ""), (proto or "tcp").lower()
    m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", port)
    return where if proto == "tcp" else f"udp-{where}", [int(m[1]), int(m[2] or m[1])] if m and int(m[1]) else None  # 0은 임의 포트


def _compose_items(path, rel):
    doc = _load_yaml(path.read_text(errors="replace"))
    for name, svc in (doc.get("services") or {}).items() if isinstance(doc, dict) else []:
        if not isinstance(svc, dict):
            continue
        ports, net, rights = list(map(_published, svc.get("ports") or [])), str(svc.get("network_mode") or ""), str(svc.get("privileged"))
        # 변수나 다른 파일에 적혀 읽지 못한 설정. 서버와 견줄 때 '선언에 없다'고 하지 않는다
        vague = {"privileged": "$" in rights, "caps": "$" in str(svc.get("cap_add")), "docker_socket": any(re.fullmatch(r"\$\w+|\$\{[^}]*\}", str(v)) for v in svc.get("volumes") or [])}
        at = {k: [r for w, r in ports if r and w == k] for k in ("public", "inner", "local", "udp-public")}
        image, user = str(svc.get("image") or ""), str(svc.get("user") or "")
        yield {"kind": "compose", "name": str(name), "public": at["public"], "some": at["inner"], "local": at["local"], "udp": at["udp-public"],
               "unknown": "extends" in svc or "$" in net or net.startswith(("host", "service:", "container:")) or any(r is None for _, r in ports), "image": image if re.fullmatch(r"[\w./:@-]{1,200}", image) else None,
               "user": user if re.fullmatch(r"[\w.:-]{1,64}", user) else None, "privileged": rights.lower() == "true",
               "caps": risky_caps(svc.get("cap_add")), "host_network": net == "host",
               "docker_socket": "docker.sock" in str(svc.get("volumes") or ""), "built": "build" in svc, "vague": [k for k, v in vague.items() if v or "extends" in svc]}


def _target(v):
    """볼륨이 붙는 컨테이너 안의 위치. 통째로 변수면 그 변수."""
    return str(v.get("target") or "$") if isinstance(v, dict) else (re.sub(r"\$\{[^}]*\}", "$", str(v)).split(":") + ["$"])[1]


def vague(root):
    """다른 파일이나 변수에 맡겨, 읽었지만 알 수 없는 Compose의 설정과 보안 그룹의 규칙([종류, 파일, 이름, 수, 서비스])과, 있는 서비스([파일, 이름]). 발견이 사라졌을 때 이리로 옮겨진 것인지 가린다(findings.unseen)."""
    root, out, kept = Path(root), [], []
    named = lambda k: any(w in str(k).upper() for w in ("PASSWORD", "PASSWD", "PWD"))  # noqa: E731
    weak = lambda v: any(w in v.lower() for w in WEAK)  # noqa: E731
    for p in sorted(x for x in root.rglob("*") if x.name.startswith(("docker-compose", "compose")) and x.name.endswith((".yml", ".yaml"))):
        many, used = Counter(), set()
        try:
            if not p.is_file() or p.stat().st_size > MAX_BYTES:
                continue
            doc = _load_yaml(p.read_text(errors="replace"))
            many["", "다른 파일(include)"] += bool(doc.get("include"))
            for name, svc in doc["services"].items():
                kept.append([p.relative_to(root).as_posix(), str(name)])
                far, var, base = ((str(name)[:200], f"서비스 {str(name)[:100]}: {x}") for x in ("다른 파일(extends, env_file)", "변수로 적은 설정", "변수의 기본 비밀번호"))
                many[far] += sum(bool(svc.get(k)) for k in ("extends", "env_file"))
                many[var] += sum("$" in str(svc.get(k) or "") for k in ("privileged", "cap_add", "network_mode", "pid")) + sum("$" in _port(x)[0] for x in svc.get("ports") or []) \
                    + sum(bool(re.fullmatch(r"\$\w+|\$\{[^}]*\}.*", str(v.get("source") if isinstance(v, dict) else v))) for v in svc.get("volumes") or [])
                for k, n in {"ports": sum("$" in _port(x)[0] for x in svc.get("ports") or []), "volumes": sum(bool(re.fullmatch(r"\$\w+|\$\{[^}]*\}.*", str(v.get("source") if isinstance(v, dict) else v))) for v in svc.get("volumes") or []),
                             "namespace": sum("$" in str(svc.get(k) or "") for k in ("network_mode", "pid")), **{k: int("$" in str(svc.get(k) or "")) for k in ("privileged", "cap_add")}}.items():
                    many["set:" + k, var[1]] += n if k != "volumes" else sum(bool(re.search(r"\$|docker\.sock|^/?$|^/(?:var/)?run/?$", _target(v))) for v in svc.get("volumes") or [] if "$" in str(v))  # 소켓이 들 수 없는 자리(/var/lib/mysql)에 붙인 것은 빼고 다른 서비스의 문제를 이 서비스가 변수로 이어받았을 수 있다
                pairs = svc.get("environment") or {}
                many[base] += (n := sum(named(k) and str(v).startswith("${") and weak(str(v).partition("-")[2]) for k, v in (pairs.items() if isinstance(pairs, dict) else [str(x).partition("=")[::2] for x in pairs])))
                many["set:password", base[1]] += n
                used |= {x for k, v in (pairs.items() if isinstance(pairs, dict) else [str(x).partition("=")[::2] for x in pairs]) if named(k) for x in re.findall(r"\$\{?(\w+)", str(v))}
            if (near := p.with_name(".env")).is_file() and near.stat().st_size <= MAX_BYTES:
                many["", "옆의 .env에 적은 쉬운 비밀번호"] += sum((named(k) or k.strip() in used) and weak(v) for k, _, v in (x.partition("=") for x in near.read_text(errors="replace").splitlines()))
        except Exception:  # 읽지 못한 파일은 run()이 '확인 못 함'으로 적는다
            continue
        out += [["compose", p.relative_to(root).as_posix(), k, n, svc] for (svc, k), n in many.items() if n]
    for p in sorted(x for x in root.rglob("*") if x.name.endswith((".tf", ".tf.json"))):
        try:
            if p.is_file() and p.stat().st_size <= MAX_BYTES:
                out += [["sg", p.relative_to(root).as_posix(), k[:200], n, ""] for k, n in _unclear(p).items() if n]
        except Exception:  # 읽지 못한 파일은 run()이나 점검기가 '확인 못 함'으로 적는다
            continue
    return out, kept


def _flat(v):
    return [x for y in v for x in _flat(y)] if isinstance(v, list) else [_s(v)]


def _literal(v):
    """변수나 식이 아닌, 적힌 그대로의 이름."""
    return _s(v) if isinstance(_u(v), str) and _s(v) and "${" not in _s(v) else None


def _tf_items(path, rel):
    doc = _hcl(path)
    for block in doc.get("resource", []):
        for kind, body in block.items():
            kind = _s(kind)
            for name, conf in body.items():
                item = {"name": f"{kind}.{_s(name)}"}
                if kind in ("aws_db_instance", "aws_rds_cluster_instance"):
                    v = _u(conf.get("publicly_accessible", False))  # 적지 않으면 공개하지 않는 것이 기본값이다
                    yield item | {"kind": "rds", "real": _literal(conf.get("identifier")), "public_access": v if isinstance(v, bool) else None}
                rules = (conf.get("ingress") or []) if kind == "aws_security_group" else [conf] if kind == "aws_vpc_security_group_ingress_rule" or \
                    kind == "aws_security_group_rule" and _s(conf.get("type", "")) == "ingress" else None
                if rules is None:
                    continue
                world, some, udp, unknown = [], [], [], kind == "aws_security_group" and not rules  # 규칙을 다른 곳에 적었을 수 있다
                for r in rules:
                    if not isinstance(r, dict):  # dynamic 블록 등은 펼치지 못한다
                        unknown = True
                        continue
                    cidrs = _flat([r.get(k) for k in ("cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6")])
                    proto = _s(r.get("protocol", r.get("ip_protocol", ""))).lower()
                    try:
                        ports = [0, 65535] if proto in ("-1", "all") else [int(_u(r.get("from_port", 0))), int(_u(r.get("to_port", 0)))]
                    except (TypeError, ValueError):
                        ports = None
                    if proto not in ("tcp", "6", "udp", "17", "-1", "all") and "${" not in proto and proto:
                        continue  # ICMP 등은 포트가 없다
                    everyone = any(w in cidrs for w in WORLD)  # 조건식 안에 든 것은 세지 않는다
                    vague = any("${" in c for c in cidrs) and not everyone or any(r.get(k) for k in ("prefix_list_ids", "prefix_list_id"))
                    if ports is None or "${" in proto or not proto:
                        unknown = True
                        continue
                    unknown |= vague
                    if proto in ("udp", "17"):
                        udp += [ports] if everyone else []
                    elif everyone:
                        world.append(ports)
                    elif not vague:
                        some.append(ports)  # 정한 주소나 다른 보안 그룹에만 연다
                group = re.search(r"aws_security_group\.([\w-]+)", _s(conf.get("security_group_id", "")))
                yield item | {"kind": "sg", "public": world, "some": some, "udp": udp, "unknown": unknown or "dynamic" in conf, "group": group and group[1],
                              **({"real": _literal(conf.get("name"))} if kind == "aws_security_group" else {})}


def _dockerfile_items(path, rel):
    user, stage, stages, ends = None, None, {}, []
    text = re.sub(r"(?m)^[ \t]*#.*\n", "", path.read_text(errors="replace"))
    for line in re.sub(r"\\[ \t]*\r?\n", " ", text).splitlines():
        if ends:  # 여러 줄로 적은 스크립트(heredoc) 안
            ends = ends[line.strip() == ends[0]:]
            continue
        word, rest = (line.split(None, 1) + ["", ""])[:2]
        if word.upper() in ("RUN", "COPY", "ADD"):
            rest = re.sub(r"\"[^\"]*\"|'[^']*'", "", re.sub(r"(<<-?)([\"'])([\w.-]+)\2", r"\1\3", rest))  # 따옴표 안의 <<는 heredoc이 아니다
            ends = re.findall(r"(?:^|\s)\d*<<-?([\w.-]+)", rest)
        if word.upper() == "FROM":  # 앞 단계를 이어 쓰면 그 단계의 사용자도 이어진다
            base, *more = [x.lower() for x in rest.split() if not x.startswith("--")] or [""]
            user, stage = stages.get(base), more[1] if more[:1] == ["as"] and len(more) > 1 else None
        elif word.upper() == "USER":
            user = rest.strip() if re.fullmatch(r"[\w.:-]{1,64}", rest.strip()) else "?"
        if stage:
            stages[stage] = user
    yield {"kind": "dockerfile", "name": rel, "user": "?" if ends else user}  # 끝을 찾지 못했으면 어디까지가 지시문인지 알 수 없다


def declared(root):
    """선언된 것의 목록: 어떤 서비스가 어느 포트를 여는가. 발견이 아니라 배포한 뒤의 비교에 쓴다. 환경 변수 등의 값은 읽지 않는다."""
    def clean(text, limit):  # 짝이 없는 유니코드 조각은 저장하거나 보낼 수 없다
        return text.encode("utf-8", "replace").decode()[:limit]

    root, out = Path(root), []
    for p in sorted(root.rglob("*")):
        n, rel = p.name, p.relative_to(root).as_posix()
        fn = _compose_items if n.startswith(("docker-compose", "compose")) and n.endswith((".yml", ".yaml")) else _tf_items if n.endswith(".tf") else \
            _dockerfile_items if n == "Dockerfile" or n.startswith("Dockerfile.") or n.endswith(".Dockerfile") else None
        if not fn or not p.is_file() or p.stat().st_size > MAX_BYTES:
            continue
        try:
            for x in fn(p, rel):
                out.append({"key": clean(f"{rel}#{x['name']}", 300), "file": clean(rel, 200), **x, "name": clean(x["name"], 120)})
        except Exception:  # 읽지 못한 파일은 run()이 '확인 못 함'으로 적는다
            continue
    return {"items": out[:MAX_ITEMS], "cut": len(out) > MAX_ITEMS}


SHELL = ("B602", "B603", "B604", "B605", "B607")
# 점검기(Bandit)가 이름과 상수로만 알아보는 위험한 기능 → 그 규칙들
DANGER = {"eval": ("B307",), "exec": ("B102",), "tempfile.mktemp": ("B306",), "yaml.load": ("B506",), "yaml.load_all": ("B506",), "yaml.Loader": ("B506",), "yaml.UnsafeLoader": ("B506",), "yaml.unsafe_load": ("B506",), "yaml.FullLoader": ("B506",),
          "jinja2.Environment": ("B701",), "ssl._create_unverified_context": ("B323",), "ssl.wrap_socket": ("B502", "B504"), "ssl.CERT_NONE": ("B501",), "shelve.open": ("B301",), "jsonpickle.decode": ("B301",), "pandas.read_pickle": ("B301",), "paramiko.AutoAddPolicy": ("B507",), "paramiko.WarningPolicy": ("B507",),
          "django.utils.safestring.mark_safe": ("B308", "B703"), "markupsafe.Markup": ("B704",), "urllib.request.urlopen": ("B310",), "urllib.request.urlretrieve": ("B310",),
          **{f"{m}.{f}": ("B301",) for m in ("pickle", "cPickle", "dill", "_pickle") for f in ("load", "loads", "Unpickler")}, **{f"marshal.{f}": ("B302",) for f in ("load", "loads")}, **{f"hashlib.{f}": ("B324", "B303") for f in ("md5", "sha1", "md4", "new")},
          **{f"os.{f}": ("B605", "B607") for f in ("system", "popen")}, **{f"os.{a}{b}": ("B606", "B607") for a in ("exec", "spawn") for b in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")},
          **{f"subprocess.{f}": SHELL for f in ("run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput")}, **{f"{m}.{f}": ("B501", "B113") for m in ("requests", "httpx") for f in ("get", "post", "put", "patch", "delete", "head", "options", "request")},
          **{f"random.{f}": ("B311",) for f in ("random", "randrange", "randint", "choice", "choices", "uniform", "triangular", "randbytes")},
          **{f"xml.{m}.{f}": tuple(f"B{n}" for n in range(313, 321)) + ("B405", "B406", "B407", "B408") for m in ("etree.ElementTree", "etree.cElementTree", "dom.minidom", "dom.pulldom", "sax", "dom.expatbuilder", "sax.expatreader") for f in ("parse", "fromstring", "iterparse", "parseString", "XMLParser", "make_parser", "create_parser")}}
MODULES = {m: tuple(sorted({r for k, rs in DANGER.items() if k.startswith(m + ".") for r in rs})) for m in {k.rpartition(".")[0] for k in DANGER} - {""}}
# 이름을 적어 넘기는 설정: 규칙과, 위험하지 않은 상수인가
OPTIONS = {"shell": (SHELL, lambda v: not v), "verify": (("B501",), bool), "Loader": (("B506",), lambda v: False), "autoescape": (("B701",), bool), "debug": (("B201",), lambda v: not v), "filter": (("B202",), lambda v: v in ("data", "tar")), "usedforsecurity": (("B324",), lambda v: v is False),
           "check_hostname": (("B501", "B502"), bool), "verify_mode": (("B501", "B502"), lambda v: False), "cert_reqs": (("B501", "B502"), lambda v: False), "ssl_version": (("B502", "B503"), lambda v: False)}
QUERY, BUILDS = {"execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query"}, {"select", "insert", "update", "delete", "text", "exists", "union", "union_all"}  # SQL을 받는 기능, SQL을 안전하게 만드는 기능(SQLAlchemy)
SQL = re.compile(r"(?is)select\s.*from\s|delete\s+from\s|insert\s+into\s.*values\s|update\s.*set\s|with\s.*select\s")  # Bandit이 SQL이라고 알아보는 글
WORDING = {"strip", "lstrip", "rstrip", "format", "format_map", "join", "replace", "lower", "upper", "removeprefix", "removesuffix"}  # 글을 글로 바꾸는 기능
SAFE = {"Loader": {"yaml.SafeLoader", "yaml.CSafeLoader", "yaml.BaseLoader", "yaml.CBaseLoader"}, "verify_mode": {"ssl.CERT_REQUIRED"}, "cert_reqs": {"ssl.CERT_REQUIRED"}}  # 이름으로 적지만 안전한 값
ALWAYS = {"create_subprocess_shell": SHELL, "subprocess_shell": SHELL}  # 셸을 부르지만 점검기의 목록에 없는 것
VEILED = "이름을 바꿔 부르거나 변수로 넘긴 위험한 기능"


LAST = {k.rpartition(".")[2] for k in DANGER}


SHELF = {ast.ImportFrom: ast.Import, ast.AsyncFunctionDef: ast.FunctionDef}  # 나온 차례가 뜻이 있어 한 칸에 두는 것


def shelves(mod):
    """문법 나무를 한 번만 훑어 종류마다 모은다."""
    by = defaultdict(list)
    for x in ast.walk(mod):
        by[SHELF.get(type(x), type(x))].append(x)
    return by


def veiled(by):
    """위험한 기능을 점검기가 알아볼 수 없게 쓰는 자리 {규칙: 수}: f = pickle.loads, map(eval, …), shell=변수, {"shell": True}, s.verify = False, getattr(os, "system").
    함께 돌려주는 것: 받은 SQL을 그대로 DB에 넘기는 함수 {(이름, 몇째 칸, 칸의 이름, 부르는 곳이 모두 코드에 보이는가)}, 넘기는 값이 글로만 적은 것이 아닌 호출 {(함수, 칸): 수}, 부르지 않고 이름만 쓴 것.
    SQL은 그 함수를 부르는 곳에서 만들어지므로 routes가 파일을 모두 읽은 뒤 맞춘다.
    by: 종류마다 모아 둔 조각(shelves). 나쁘다는 뜻이 아니다. 앞의 발견이 사라졌을 때, 고친 것인지 이리로 옮긴 것인지 가리는 데만 쓴다(findings.unseen)."""
    alias, called, out, given, passes, loose = {}, set(), Counter(), defaultdict(list), set(), Counter()
    for x in by[ast.Assign]:
        for t in x.targets:
            if isinstance(t, ast.Name):
                given[t.id].append(x.value)
    for x in (*by[ast.AugAssign], *by[ast.AnnAssign], *by[ast.NamedExpr]):
        if isinstance(x.target, ast.Name) and x.value:
            given[x.target.id].append(x.value)
    stored, taken = Counter(x.id for x in by[ast.Name] if not isinstance(x.ctx, ast.Load)), {x.arg for x in by[ast.arg]}
    spots = {}  # 함수가 받는 이름 → [(함수, 몇째 칸, 보이는 대로 불리는가, 함수의 자리)]
    owner = {id(f): c.name for c in by[ast.ClassDef] for f in c.body if getattr(f, "name", "") in ("__init__", "__new__")}  # 클래스의 이름으로 부른다
    for f in by[ast.FunctionDef]:
        names, title = [a.arg for a in (*f.args.posonlyargs, *f.args.args)], owner.get(id(f), f.name)
        plain = title != "__call__" and all(getattr(d, "id", getattr(d, "attr", "")) in ("staticmethod", "classmethod", "abstractmethod", "override", "lru_cache", "contextmanager", "asynccontextmanager") for d in (getattr(d, "func", d) for d in f.decorator_list))  # @app.get("/q")이면 웹에서 부른다
        for n, a in (*enumerate(names[1:] if names[:1] in (["self"], ["cls"]) else names), *((None, a.arg) for a in f.args.kwonlyargs)):
            spots.setdefault(a, []).append((title, n, plain, f))

    def fixed_sql(x, deep=0):
        """세지 않아도 되는 SQL인가: 글로만 적었거나, 글로만 적은 변수이거나, 자리표로 값을 넣어 주는 기능으로 만들었거나, 이은 글이 그 자리에 보여 점검기가 알아보는 것."""
        if isinstance(x, ast.Constant) or (isinstance(x, (ast.BinOp, ast.JoinedStr)) or isinstance(x, ast.Call) and getattr(x.func, "attr", "") in ("format", "replace")) and SQL.search("".join(v.value for v in ast.walk(x) if isinstance(v, ast.Constant) and isinstance(v.value, str))):
            return True
        if isinstance(x, ast.Name):
            return deep < 4 and len(given[x.id]) in range(1, 20) and all(fixed_sql(v, deep + 1) for v in given[x.id])
        if isinstance(x, ast.JoinedStr):
            return not any(isinstance(v, ast.FormattedValue) for v in x.values)
        if isinstance(x, ast.BinOp) and isinstance(x.op, ast.Add) and deep < 40:
            return fixed_sql(x.left, deep + 1) and fixed_sql(x.right, deep + 1)
        if isinstance(x, (ast.List, ast.Tuple)):
            return deep < 40 and all(fixed_sql(v, deep + 1) for v in x.elts)
        if isinstance(x, ast.Call) and deep < 8 and ((end := getattr(x.func, "attr", getattr(x.func, "id", ""))) in ("dedent", "cleandoc") or end in WORDING and isinstance(x.func, ast.Attribute) and fixed_sql(x.func.value, deep + 1)) and all(fixed_sql(v, deep + 1) for v in (*x.args, *(k.value for k in x.keywords))):
            return True  # dedent("SELECT …"), "…".strip(). 넘긴 것이 모두 글이다
        while isinstance(x, (ast.Call, ast.Attribute)):  # select(User).where(…).limit(1)
            f = x.func if isinstance(x, ast.Call) else x
            if isinstance(x, ast.Call) and (f.id if isinstance(f, ast.Name) else getattr(f, "attr", "")) in BUILDS and (deep > 4 or all(isinstance(a, (ast.Name, ast.Attribute, ast.Call)) and getattr(f, "id", getattr(f, "attr", "")) != "text" or fixed_sql(a, deep + 1) for a in x.args)):
                return True
            x = f.value if isinstance(f, ast.Attribute) else None
        return False
    for x in by[ast.Import]:
        if isinstance(x, ast.Import):
            alias |= {a.asname or a.name.partition(".")[0]: a.name if a.asname else a.name.partition(".")[0] for a in x.names}
        elif x.module and not x.level:
            alias |= {a.asname or a.name: f"{x.module}.{a.name}" for a in x.names}
    came = {a.asname: a.name for x in by[ast.Import] if isinstance(x, ast.ImportFrom) for a in x.names if a.asname}  # from q import query as run

    def name(x):
        parts = []
        while isinstance(x, ast.Attribute) and len(parts) < 8:
            parts.append(x.attr)
            x = x.value
        return ".".join([alias.get(x.id, x.id), *reversed(parts)]).removeprefix("builtins.") if isinstance(x, ast.Name) else ""
    text = lambda x: x.value if isinstance(x, ast.Constant) and isinstance(x.value, str) else None  # noqa: E731

    def known(key, x):
        """이름이나 식으로 적었지만 안전한 값임을 이 파일에서 알 수 있는가."""
        if name(x) in SAFE.get(key, ()):
            return True
        if isinstance(x, ast.Name):  # CA = "ca.pem"을 한 번만 정하고 verify=CA
            return x.id not in taken and 0 < len(given[x.id]) == stored[x.id] and all(isinstance(v, ast.Constant) and OPTIONS[key][1](v.value) for v in given[x.id])
        if key != "debug" or not isinstance(x, ast.Compare) or len(x.ops) != 1 or not isinstance(x.ops[0], (ast.Eq, ast.In)):
            return False
        want = [str(v.value).lower() for v in ast.walk(x.comparators[0]) if isinstance(v, ast.Constant)]  # debug=os.environ.get("DEBUG") == "1": 켜라고 적었을 때만 켜진다
        if isinstance(x.ops[0], ast.In) and isinstance(x.comparators[0], ast.Constant):  # "" in "true"는 참이다
            return False
        left = x.left
        while isinstance(left, ast.Call) and isinstance(left.func, ast.Attribute) and left.func.attr in ("lower", "strip", "upper") and not left.args:
            left = left.func.value
        return isinstance(left, ast.Call) and name(left.func) in ("os.environ.get", "os.getenv") and all(isinstance(v, (ast.Constant, ast.Tuple, ast.List, ast.Set, ast.Load)) for v in ast.walk(x.comparators[0])) \
            and not left.keywords and all(isinstance(a, ast.Constant) and str(a.value).lower() not in want for a in left.args[1:]) and bool(want) and "none" not in want and "" not in want

    def option(key, value, plain):
        """plain: 점검기가 상수를 스스로 보는 자리(함수에 바로 적은 것)인가."""
        if key in OPTIONS:
            rules, fine = OPTIONS[key]
            if not isinstance(value, ast.Constant) and not (key == "autoescape" and isinstance(value, ast.Call)) and not known(key, value) or not plain and isinstance(value, ast.Constant) and not fine(value.value):
                out.update(rules)
    for x in by[ast.Call]:
        called.add(id(x.func))
        end, hits = x.func.attr if isinstance(x.func, ast.Attribute) else getattr(x.func, "id", ""), None
        if end in QUERY and (q := x.args[0] if x.args else next((k.value for k in x.keywords if k.arg in ("sql", "query", "statement", "operation")), None)) is not None and not fixed_sql(q):
            if isinstance(q, ast.Name) and q.id in spots and not given[q.id] and not stored[q.id] and (hits := [(f, n, q.id, plain) for f, n, plain, body in spots[q.id] if body.lineno <= x.lineno <= (body.end_lineno or 0)]):
                passes.update(hits)  # def query(c, sql, params): c.execute(sql, params)
            elif not (isinstance(q, ast.Attribute) and q.attr.isupper() and isinstance(q.value, ast.Name) and q.value.id in alias and len(x.args) > 1):  # queries.BY_NAME과 넣을 값을 따로 넘김
                out["B608"] += 1
        what = name(x.func)
        out.update(ALWAYS.get(end) or ())
        goes = came.get(end, end) if isinstance(x.func, ast.Name) else end
        for n, a in (*enumerate(x.args[:20]), *((k.arg, k.value) for k in x.keywords)) if not hits else ():
            if n is None or isinstance(a, ast.Starred):  # 무엇이 어느 칸에 들어가는지 알 수 없다
                loose[goes, "*"] += 1
            elif not fixed_sql(a):
                loose[goes, n] += 1
        if end == "setattr" and len(x.args) == 3:
            option(text(x.args[1]), x.args[2], False)
        for k in x.keywords:
            option(k.arg, k.value, what not in ("dict", "functools.partial"))
            if k.arg is None:
                out.update(DANGER.get(what) or ())
        if what == "getattr" and x.args:
            out.update(MODULES.get(name(x.args[0]), ()))
        elif what in ("__import__", "importlib.import_module") and x.args:
            out.update(MODULES.get(text(x.args[0]), ()))
        elif what == "hashlib.new" and x.args and text(x.args[0]) is None:
            out.update(DANGER[what])
    for x in by[ast.Dict]:
        for k, v in zip(x.keys, x.values):
            option(text(k), v, False)
    for x in by[ast.Assign]:
        for t in x.targets:
            if isinstance(t, ast.Attribute):
                option(t.attr, x.value, False)
            elif isinstance(t, ast.Subscript):
                option(text(t.slice), x.value, False)
    ends = {k for k, v in alias.items() if v.rpartition(".")[2] in LAST or v in DANGER} | LAST  # 끝 낱말이 이 가운데 없으면 위험한 기능의 이름이 될 수 없다
    if mods := {k: MODULES[v] for k, v in alias.items() if v in MODULES}:
        based = {id(x.value) for x in by[ast.Attribute]}
        for x in by[ast.Name]:  # 모듈을 다른 이름에 담거나 통째로 넘김: p = pickle, vars(pickle)
            if x.id in mods and id(x) not in based and isinstance(x.ctx, ast.Load):
                out.update(mods[x.id])
    for x in by[ast.Subscript]:  # sys.modules["pickle"]
        if getattr(x.value, "attr", "") == "modules":
            out.update(MODULES.get(text(x.slice)) or ())
    names = set()
    for xs, key in ((by[ast.Attribute], "attr"), (by[ast.Name], "id")):
        for x in xs:
            if id(x) not in called:
                names.add(end := getattr(x, key))
                if end in ends and isinstance(x.ctx, ast.Load):
                    out.update(DANGER.get(name(x)) or ())
    return out, passes, loose, names


def routes(root, spots=None):
    """spots: 점검기가 알아보지 못하는 자리(veiled)를 모을 곳. 파이썬 파일을 두 번 풀지 않으려고 함께 본다. 도구로 알 수 없는 것을 숨기지 않는다. 웹 경로를 AST로만 읽어 사람·AI 검토가 필요한 곳을 안내한다."""
    out, passes, loose, names = [], set(), {}, set()
    for p in sorted(Path(root).rglob("*.py")):
        rel = p.relative_to(root).as_posix()
        if not p.is_file() or p.stat().st_size > MAX_BYTES:
            continue
        try:
            by = shelves(ast.parse(p.read_bytes()))
        except (SyntaxError, ValueError, MemoryError, RecursionError):
            continue
        if spots is not None:
            many, mine, loose[rel], used = veiled(by)
            spots += [["code", rel, VEILED, n, "rule:" + rule] for rule, n in sorted(many.items())]
            passes |= {(rel, *x) for x in mine}
            names |= used
        for node in by[ast.FunctionDef]:
            for d in node.decorator_list:
                if not (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.args
                        and isinstance(d.args[0], ast.Constant) and isinstance(d.args[0].value, str)):
                    continue
                verb, route = d.func.attr.lower(), d.args[0].value
                if verb not in ("get", "post", "put", "patch", "delete", "route", "api_route"):
                    continue
                methods = [verb.upper()] if verb not in ("route", "api_route") else ["GET"]
                for kw in d.keywords:
                    if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                        methods = [e.value.upper() for e in kw.value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
                where = f"{rel}:{node.lineno}"
                label = f"{'/'.join(methods)} {route}"
                if re.search(r"<[^>]+>|\{[^}]+\}", route) and "GET" in methods:
                    out.append({"kind": "owner", "route": label, "where": where,
                                "text": f"{label}: ID로 자료를 여는 경로. 요청한 사람이 그 자료의 주인인지 확인하는지는 도구로 알 수 없음"})
                if set(methods) & {"POST", "PUT", "PATCH", "DELETE"} or "admin" in route.lower():
                    out.append({"kind": "auth", "route": label, "where": where,
                                "text": f"{label}: 바꾸거나 관리하는 기능. 로그인과 권한을 확인하는지는 도구로 알 수 없음"})
    asked = defaultdict(set)
    for rel, f, n, word, plain in sorted(passes, key=str):  # 받은 SQL을 그대로 넘기는 함수. 부르는 곳을 모두 볼 수 없으면(웹 경로, 다른 이름에 담음) 함수를 센다
        asked[f] |= {n, word, "*"} - {None}
        if not plain or f in names:
            spots.append(["code", rel, VEILED + f"({f})", 1, "rule:B608"])
    for rel, calls in loose.items() if asked else ():  # 글로만 적지 않은 SQL을 넘기는 곳. 문제가 옮겨 간 자리는 함수가 아니라 부르는 쪽이다
        for f, many in sorted(sum((Counter({f: n}) for (f, slot), n in calls.items() if slot in asked.get(f, ())), Counter()).items()):
            spots.append(["code", rel, VEILED + f"({f}에 넘김)", many, "rule:B608"])
    return out


if __name__ == "__main__":  # 점검 대상의 파일은 서버 밖의 프로세스에서 읽는다. 큰 입력이 서버의 메모리와 시간을 쓰지 못하게 한다
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    resource.setrlimit(resource.RLIMIT_CPU, (125, 125))  # 서버가 먼저 꺼져도 혼자 계속 돌지 않는다
    (found_, errors_, files_), (vague_, kept_) = run(sys.argv[1]), vague(sys.argv[1])
    review_ = routes(sys.argv[1], spots_ := [])
    if len(spots_) > 5000:  # 아주 큰 저장소. 파일마다 적으면 자리를 다 쓴다
        many_ = Counter()
        for _, _, _, n_, about_ in spots_:
            many_[about_] += n_
        spots_ = [["code", "*.py", VEILED, n_, about_] for about_, n_ in many_.items()]
    vague_ += spots_
    json.dump({"found": found_, "errors": errors_, "files": files_, "review": review_, "declared": declared(sys.argv[1]), "vague": vague_, "kept": kept_}, sys.stdout)
