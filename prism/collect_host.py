#!/usr/bin/env python3
"""SAC Prism 서버 수집기(prism.host/1). 서버의 소유자가 서버에서 직접 실행한다. 읽기만 하고 아무것도 바꾸지 않는다.

    python3 collect_host.py > host.json

표준 라이브러리만 쓰고 네트워크로 보내지 않는다. 실행하는 명령은 아래 COMMANDS의 세 개뿐이다.
환경 변수는 이름만 적고 값은 버린다. 라벨은 커밋 라벨(org.opencontainers.image.revision)만 적고, 실행 인자와 로그는 적지 않는다.
결과 파일을 눈으로 확인한 뒤 Prism에 올린다. Docker를 볼 권한이 없으면 그 부분은 "확인 못 함"으로 남는다.
"""
import json
import re
import subprocess
import sys
from datetime import datetime, timezone

COMMANDS = {"listening": ["ss", "-H", "-lnt"], "ids": ["docker", "ps", "-q", "--no-trunc"], "inspect": ["docker", "inspect"]}
SHOWN = {"listening": "ss -H -lnt", "ids": "docker ps -q --no-trunc", "inspect": "docker inspect <실행 중인 컨테이너>"}
ran, missing = [], {}


def run(what, *more):
    ran.append(SHOWN[what])
    try:
        p = subprocess.run(COMMANDS[what] + list(more), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
    except FileNotFoundError:
        missing[SHOWN[what]] = "명령이 없음"
    except (OSError, subprocess.SubprocessError):
        missing[SHOWN[what]] = "실행하지 못함"
    else:
        if p.returncode == 0:
            return p.stdout.decode("utf-8", "replace")
        missing[SHOWN[what]] = "권한이 없거나 실행에 실패함"
    return None


def keep(value, pattern):
    """정해진 모양이면 그대로, 아니면 버린다. 엉뚱한 값이 결과에 섞이지 않게 한다."""
    return value if isinstance(value, str) and re.fullmatch(pattern, value) else None


def container(c, every):
    cfg, host, net = c.get("Config") or {}, c.get("HostConfig") or {}, c.get("NetworkSettings") or {}
    joined = [x for x in every if "container:%s" % x.get("Id") == host.get("NetworkMode")]  # 다른 컨테이너의 네트워크를 같이 쓴다
    networks = ((joined[0].get("NetworkSettings") or {}) if joined else net).get("Networks") or {}
    mode = ((joined[0].get("HostConfig") or {}) if joined else host).get("NetworkMode")
    published = set()
    for inner, binds in (net.get("Ports") or {}).items():
        for b in binds or []:
            published.add("%s:%s->%s" % (b.get("HostIp") or "0.0.0.0", b.get("HostPort"), inner))
    mounts = str(c.get("Mounts") or "") + str(host.get("Binds") or "")
    roots = [str(x.get("Source")) for x in c.get("Mounts") or [] if x.get("Type") == "bind"] + [str(x).split(":")[0] for x in host.get("Binds") or []]
    digest = r"sha256:[0-9a-f]{64}"
    return {
        "name": keep(str(c.get("Name") or "").lstrip("/"), r"[\w.-]{1,128}"),
        "image_ref": keep(cfg.get("Image"), r"[\w./:@-]{1,300}"),
        "image_id": keep(c.get("Image"), digest),
        "manifest": keep((c.get("ImageManifestDescriptor") or {}).get("digest"), digest),
        "revision": keep((cfg.get("Labels") or {}).get("org.opencontainers.image.revision"), r"[0-9a-f]{40}|[0-9a-f]{64}"),
        "started_at": keep((c.get("State") or {}).get("StartedAt"), r"[0-9T:.Z+-]{10,40}"),
        "user": keep(cfg.get("User"), r"[\w.:-]{1,64}"),  # 없으면 이미지에 지정이 없는 것(대개 root)
        "privileged": bool(host.get("Privileged")),
        "cap_add": sorted(x for x in host.get("CapAdd") or [] if keep(x, r"[A-Z_]{2,40}")),
        "host_network": mode == "host",
        "docker_socket": "docker.sock" in mounts or any(x.startswith("/") and x.rstrip("/") in ("", "/run", "/var/run") for x in roots),  # 소켓이 든 폴더를 통째로 연결해도 같다
        "networks": sorted(x for x in networks if keep(x, r"[\w.-]{1,128}")),
        "published": sorted(x for x in published if keep(x, r"[0-9a-fA-F.:]{2,45}:\d{1,5}->\d{1,5}/(tcp|udp|sctp)")),
        "env_names": sorted({x.split("=", 1)[0] for x in cfg.get("Env") or [] if keep(x.split("=", 1)[0], r"[A-Za-z_][\w.-]{0,127}") and "=" in x}),
    }


def containers():
    ids = run("ids")
    if ids is None:
        return None
    ids = [x for x in ids.split() if keep(x, r"[0-9a-f]{12,64}")]
    if not ids:
        return []
    raw = run("inspect", *ids)
    try:
        found = None if raw is None else json.loads(raw)
        return None if raw is None else [container(c, found) for c in found]
    except (ValueError, AttributeError, TypeError):
        missing[SHOWN["inspect"]] = "결과를 읽지 못함"
        return None


def main():
    raw = run("listening")
    listening = None if raw is None else sorted({x for line in raw.splitlines() for x in line.split()[3:4] if keep(x, r"[\[\]0-9a-fA-F.:*%\w-]{1,80}:\d{1,5}")})
    json.dump({"schema": "prism.host/1", "at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "listening": listening,
               "containers": containers(), "commands": ran, "not_collected": missing}, sys.stdout, ensure_ascii=False, indent=1)
    print()


if __name__ == "__main__":
    main()
