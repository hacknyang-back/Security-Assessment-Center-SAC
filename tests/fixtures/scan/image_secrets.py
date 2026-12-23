"""docker save 이미지의 모든 층을 풀어 비밀값을 찾는 참고 구현.
사용법: python image_secrets.py <gitleaks 경로> <image.tar>

Gitleaks 8.30.1에 .tar를 바로 주면 Docker 29가 저장한 이미지의 층(확장자 없는 blob)은 열지 않아 0건이 나올 수 있다.
그래서 층을 직접 푼다. 대상의 코드는 실행하지 않고, 링크와 장치 파일은 버리며, 크기 한도를 둔다.
"""
import hashlib, json, subprocess, sys, tarfile, tempfile
from pathlib import Path, PurePosixPath

MAX_FILE, MAX_TOTAL, MAX_COUNT = 5 << 20, 2 << 30, 200_000


def digests(tar):
    """같은 이미지를 가리키는 식별자들. Docker 29의 실행 기록은 index, Trivy는 config를 쓴다."""
    names = set(tar.getnames()); m = json.load(tar.extractfile("manifest.json"))[0]
    raw = tar.extractfile(m["Config"]).read(); d = {"config": "sha256:" + hashlib.sha256(raw).hexdigest()}
    if "index.json" in names:
        top = json.load(tar.extractfile("index.json"))["manifests"][0]["digest"]; d["index"] = top
        blob = "blobs/" + top.replace(":", "/")
        if blob in names:
            d["manifests"] = [x["digest"] for x in json.load(tar.extractfile(blob)).get("manifests", [])
                              if (x.get("platform") or {}).get("os") != "unknown"]
    return d, json.loads(raw), m["Layers"]


def scan(gitleaks, path):
    found, skipped, total, count = [], 0, 0, 0
    with tarfile.open(path) as t, tempfile.TemporaryDirectory(prefix="prism-img-") as tmp:
        ids, cfg, layers = digests(t)
        steps = [h.get("created_by", "") for h in cfg.get("history", []) if not h.get("empty_layer")]
        for n, name in enumerate(layers):
            root = Path(tmp, str(n)); root.mkdir()
            with tarfile.open(fileobj=t.extractfile(name), mode="r|*") as layer:
                for f in layer:
                    p = PurePosixPath(f.name)
                    if not f.isfile(): continue
                    if p.is_absolute() or ".." in p.parts or f.size > MAX_FILE: skipped += 1; continue
                    total += f.size; count += 1
                    if total > MAX_TOTAL or count > MAX_COUNT: raise SystemExit("한도를 넘어 중단함: 확인 못 함")
                    out = root / p; out.parent.mkdir(parents=True, exist_ok=True); out.write_bytes(layer.extractfile(f).read())
        Path(tmp, "config.json").write_text(json.dumps(cfg))
        p = subprocess.run([gitleaks, "dir", tmp, "--no-banner", "-f", "json", "-r", "-"], capture_output=True, text=True, timeout=300)
        if p.returncode not in (0, 1): raise SystemExit("점검 실행 실패: 확인 못 함")
        for x in json.loads(p.stdout or "[]"):
            rel = Path(x["File"]).relative_to(tmp); where = rel.parts[0]
            layer = int(where) if where.isdigit() else None
            found.append({"rule": x["RuleID"], "layer": layer, "file": "/" + "/".join(rel.parts[1:]) if layer is not None else "이미지 설정",
                          "step": (steps[layer][:80] if layer is not None and layer < len(steps) else None), "secret": x["Secret"]})
    return {"ids": ids, "revision": (cfg.get("config", {}).get("Labels") or {}).get("org.opencontainers.image.revision"),
            "layers": len(layers), "files": count, "skipped": skipped, "found": found}


if __name__ == "__main__":
    r = scan(sys.argv[1], sys.argv[2])
    for x in r["found"]: x.pop("secret")  # 원문은 출력하지 않는다. 제품은 메모리에서 HMAC으로 바꾼다.
    print(json.dumps(r, ensure_ascii=False, indent=1))
