"""docker save 파일을 푼다. 대상이 만든 파일이라 서버 밖의 프로세스로 실행한다(scan.py): python -I image.py 이미지.tar 새폴더.
tar는 이름 하나를 몇십 MB로 적을 수 있고 층은 압축되어 있어, 1MB짜리 파일이 몇 GB로 풀린다. 메모리와 파일 크기에 한도를 두고, 넘으면 이 프로세스만 끝난다.
답: {"stop": 까닭} 또는 {"ids", "revision", "layers", "files", "skipped", "tags", "steps"(원문. 부른 쪽이 가린다)}"""
import hashlib
import json
import resource
import shutil
import sys
import tarfile
from pathlib import Path, PurePosixPath

MAX_FILES, MAX_TOTAL, MAX_FILE, MAX_META, MAX_LAYERS = 100_000, 2 << 30, 50 << 20, 10 << 20, 1000
MEMORY = 512 << 20


class Stop(Exception):
    pass


def bad_name(name):
    return (not name or len(name.encode("utf-8", "surrogateescape")) > 255 or any(ord(c) < 32 for c in name)
            or "\\" in name or name in (".", "..") or any(0xD800 <= ord(c) <= 0xDFFF for c in name))


def unpack(path, root):
    files = skipped = total = seen = 0
    try:
        t = tarfile.open(path, mode="r:")  # 바깥 파일이 압축되어 있으면 풀지 않는다(작은 파일이 몇 GB로 풀릴 수 있다)
    except (tarfile.TarError, OSError) as e:
        raise Stop("압축하지 않은 docker save tar가 아님") from e

    def meta(name):
        """이미지 설명 파일. 층과 달리 통째로 메모리에 읽으므로 크기를 제한한다."""
        data = t.extractfile(name).read(MAX_META + 1)  # 적힌 크기를 믿지 않는다. 링크는 0으로 적혀 있어도 큰 파일로 이어진다
        if len(data) > MAX_META:
            raise Stop(f"이미지 설명 파일이 너무 큼: {name[:80]}")
        return data
    with t:
        names = set()
        for n, m in enumerate(t):
            names.add(m.name)
            if n > MAX_FILES:
                raise Stop("이미지 파일 안의 항목 수가 한도를 넘음")
        if "manifest.json" not in names:
            raise Stop("docker save 형식이 아님(manifest.json 없음)")
        saved = json.loads(meta("manifest.json"))
        if len(saved) != 1:
            raise Stop(f"이미지가 {len(saved)}개 들어 있음. 점검할 이미지 하나만 docker save로 저장하세요")
        m = saved[0]
        raw = meta(m["Config"])
        cfg = json.loads(raw)
        ids = {"config": "sha256:" + hashlib.sha256(raw).hexdigest()}
        if "index.json" in names:
            def blob(digest):
                b = "blobs/" + digest.replace(":", "/")
                return json.loads(meta(b)) if b in names else {}

            # 실제로 점검한 이미지(config)로 이어지는 index와 manifest만 이 이미지의 식별자로 남긴다
            tops, mans = [], []
            for top in [x["digest"] for x in json.loads(meta("index.json"))["manifests"]]:
                listed = blob(top).get("manifests")
                mine = [d for d in ([top] if listed is None else [x["digest"] for x in listed])
                        if (blob(d).get("config") or {}).get("digest") == ids["config"]]
                if mine:
                    tops.append(top)
                    mans += mine
            if tops:
                ids |= {"index": tops[0] if len(tops) == 1 else tops, "manifest": mans}
        if len(m["Layers"]) > MAX_LAYERS:  # Docker가 만드는 이미지는 127층까지다
            raise Stop("이미지의 층 수가 한도를 넘음")
        made = 0
        for n, name in enumerate(m["Layers"]):
            if name not in names:
                raise Stop(f"층 파일이 없음: {name}")
            base = root / str(n)
            base.mkdir()
            try:
                layer = tarfile.open(fileobj=t.extractfile(name), mode="r|*")
            except tarfile.TarError as e:
                raise Stop(f"이미지 층 {n + 1}을 읽지 못함(손상되었거나 zstd처럼 지원하지 않는 압축)") from e
            with layer:
                for f in layer:
                    layer.members = []  # 스트림으로 읽어도 tarfile은 지나간 항목을 모두 들고 있다
                    seen += 1
                    if seen > MAX_FILES * 3:  # 폴더, 링크, 장치도 센다
                        raise Stop("이미지가 한도를 넘어 중단함")
                    p = PurePosixPath(f.name)
                    if not f.isfile():
                        continue
                    if p.is_absolute() or ".." in p.parts or any(bad_name(x) for x in p.parts) or f.size > MAX_FILE:
                        skipped += 1
                        continue
                    files, total = files + 1, total + f.size
                    if total > MAX_TOTAL or files > MAX_FILES:
                        raise Stop("이미지가 한도를 넘어 중단함")
                    out = base.joinpath(*p.parts)
                    up = out.parent
                    try:
                        while not up.exists() and made <= MAX_FILES:
                            made, up = made + 1, up.parent
                    except OSError:  # 경로가 너무 긺
                        skipped += 1
                        continue
                    if made > MAX_FILES:
                        raise Stop("이미지의 폴더 수가 한도를 넘어 중단함")
                    try:
                        out.parent.mkdir(parents=True, exist_ok=True)
                        with layer.extractfile(f) as src, open(out, "wb") as o:
                            shutil.copyfileobj(src, o)
                    except OSError:
                        skipped += 1
    (root / "config.json").write_text(json.dumps(cfg))
    return {"ids": ids, "revision": (cfg.get("config", {}).get("Labels") or {}).get("org.opencontainers.image.revision"), "layers": len(m["Layers"]), "files": files, "skipped": skipped,
            "tags": [str(x)[:300] for x in (m.get("RepoTags") or [])[:100]], "steps": [str(h.get("created_by") or "")[:20_000] for h in cfg.get("history", [])[:2000] if not h.get("empty_layer")]}


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))
    resource.setrlimit(resource.RLIMIT_CPU, (900, 900))  # 서버가 먼저 꺼져도 혼자 계속 돌지 않는다
    try:
        answer = unpack(sys.argv[1], Path(sys.argv[2]))
    except Stop as e:
        answer = {"stop": str(e)}
    except MemoryError:
        answer = {"stop": "이미지 파일의 이름이나 설명이 비정상적으로 커서 읽지 않음"}
    except Exception as e:  # noqa: BLE001 - 무엇이 틀렸든 이 이미지는 읽지 못한 것이다
        answer = {"stop": f"점검하지 못함({type(e).__name__}): 파일이 손상되었거나 지원하지 않는 형식"}
    json.dump(answer, sys.stdout)
