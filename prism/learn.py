"""취약점 지식센터. 자료는 프로그램에 함께 들어 있는 `prism/knowledge/`에서만 읽고 인터넷을 쓰지 않는다.
해설 카드(사건 100개)와 기본 카드(CISA의 실제 공격 목록 KEV)를 보여 주고, 점검에서 나온 CVE를 카드에 잇는다.
카드는 배우는 자료다. 발견의 상태, 먼저 할 일의 순서, C1~C6 판정은 바꾸지 않는다."""
import gzip
import hashlib
import json
from functools import lru_cache
from pathlib import Path

DATA = Path(__file__).parent / "knowledge"


def _read(name):
    return json.loads((DATA / name).read_text("utf-8"))


@lru_cache(1)
def listing():
    """목록 화면이 한 번에 받는 것: (원문, gzip, ETag). 자료는 프로그램을 바꿀 때만 달라지므로 한 번만 만든다."""
    raw = json.dumps({"core": _read("index.json"), "kev": _read("kev.json"), "cwe": _read("cwe.json"), "y2026": _read("2026.json")},
                     ensure_ascii=False, separators=(",", ":")).encode()
    return raw, gzip.compress(raw, 6, mtime=0), f'"{hashlib.sha256(raw).hexdigest()[:20]}"'


@lru_cache(1)
def _cards():
    return {c["id"]: _read(f"cards/{c['id']}.json") for c in _read("index.json")["cards"]}


@lru_cache(1)
def _detail():
    return _read("kev-detail.json")


@lru_cache(1)
def by_cve():
    """CVE 하나를 어느 카드로 이을지. 해설 카드 → 기본 카드 → 해설 카드에서 함께 다룬 CVE 순서로 고른다."""
    out = {}
    for c in _cards().values():
        for r in c["related_cve"]:
            out.setdefault(r["id"], {"kind": "related", "card": c["id"], "name": c["nickname"], "exploited": False, "ransomware": False})
    for c in _read("kev.json")["cards"]:
        out[c["cve"]] = {"kind": "kev", "card": None, "name": f"{c['vendor']} {c['product']}", "exploited": True, "ransomware": c["ransomware"]}
    for c in _cards().values():
        kev = {f["cve"]: f["kev"] for f in c["facts"]}
        for cve in c["cve"]:
            k = kev.get(cve) or {}
            out[cve] = {"kind": "core", "card": c["id"], "name": c["nickname"], "exploited": bool(k.get("listed")), "ransomware": bool(k.get("ransomware"))}
    return out


def for_finding(f):
    """발견에 이을 카드. 취약점 번호가 카드에 있을 때만. 없다는 것은 자료에 없다는 뜻이지 공격이 없었다는 뜻이 아니다."""
    hit = by_cve().get(f.get("rule")) if f.get("category") == "vuln" else None
    return {"cve": f["rule"], **hit} if hit else None


def card(cid):
    return _cards().get(cid)


def kev(cve):
    """기본 카드를 눌렀을 때만 쓰는 값(영어 설명, CVSS 벡터, 조치 문구, 원문 주소)."""
    d = _detail()["cards"].get(cve)
    return {**d, "action": _detail()["actions"].get(d["action"])} if d else None
