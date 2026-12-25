"""시험용 합성 자료. 비밀값은 실행할 때마다 새로 만드는 가짜이며 어떤 계정과도 관계없다."""
import gzip
import hashlib
import io
import json
import random
import subprocess
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FX = ROOT / "tests/fixtures"


def make_shop(out, gitleaks=None, tries=5):
    """fixtures/scan/make_shop.sh로 가상 쇼핑몰을 만든다. 반환: (저장소 폴더, shop-img2.tar).
    가짜 값은 매번 무작위라 약 4%는 Gitleaks 기본 규칙 자체가 이력에서 3건 중 2건만 찾는다(25회 중 1회 관측).
    gitleaks를 주면 참고 방법(Gitleaks 직접 실행)으로 3건이 나오는 자료만 쓴다. 기대값은 바꾸지 않는다."""
    for n in range(tries):
        dest = Path(f"{out}-{n}")
        subprocess.run(["bash", str(FX / "scan/make_shop.sh"), str(dest)], check=True, capture_output=True)
        if not gitleaks:
            break
        p = subprocess.run([str(gitleaks), "git", str(dest / "shop"), "--no-banner", "-f", "json", "-r", "-", "-l", "error"],
                           capture_output=True, text=True)
        if len(json.loads(p.stdout or "[]")) == 3:
            break
    return dest / "shop", dest / "shop-img2.tar"


def _tar(files):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        for n, d in files.items():
            i = tarfile.TarInfo(n)
            i.size = len(d)
            t.addfile(i, io.BytesIO(d))
    return b.getvalue()


def make_image(dest, layers, revision=None, history=None, oci=False, other_platform=None):
    """docker save 형식 이미지. layers = [{경로: bytes}]. oci=True면 Docker 29처럼 index.json과 확장자 없는 blob을 쓴다.
    other_platform: 같은 index에 묶인 다른 플랫폼의 manifest 다이제스트(내용은 파일에 없음).
    반환: {"config": …, "index": …(oci일 때)}"""
    sha = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    blobs = [gzip.compress(_tar(layer), mtime=0) for layer in layers]
    cfg = {"architecture": "amd64", "os": "linux",
           "rootfs": {"type": "layers", "diff_ids": ["sha256:" + sha(gzip.decompress(b)) for b in blobs]},
           "config": {"Labels": {"org.opencontainers.image.revision": revision} if revision else {}},
           "history": history or [{"created_by": f"COPY 단계 {n}"} for n in range(len(layers))]}
    raw = json.dumps(cfg).encode()
    names = [f"blobs/sha256/{sha(b)}" for b in blobs]
    files = dict(zip(names, blobs)) | {f"blobs/sha256/{sha(raw)}": raw}
    ids = {"config": "sha256:" + sha(raw)}
    if oci:
        man = json.dumps({"schemaVersion": 2, "config": {"digest": ids["config"]},
                          "layers": [{"digest": "sha256:" + sha(b)} for b in blobs]}).encode()
        mans = [{"digest": "sha256:" + sha(man), "platform": {"os": "linux", "architecture": "amd64"}}]
        if other_platform:
            mans.append({"digest": other_platform, "platform": {"os": "linux", "architecture": "arm64"}})
        idx = json.dumps({"schemaVersion": 2, "manifests": mans}).encode()
        files |= {f"blobs/sha256/{sha(man)}": man, f"blobs/sha256/{sha(idx)}": idx,
                  "index.json": json.dumps({"schemaVersion": 2, "manifests": [{"digest": "sha256:" + sha(idx)}]}).encode()}
        ids |= {"index": "sha256:" + sha(idx), "manifest": ["sha256:" + sha(man)]}
    files["manifest.json"] = json.dumps([{"Config": f"blobs/sha256/{sha(raw)}", "RepoTags": ["shop:test"], "Layers": names}]).encode()
    Path(dest).write_bytes(_tar(files))
    return ids


def clean_image(repo, dest, oci=False):
    """학생이 이미지를 깨끗하게 다시 만든 상황: 커밋의 파일만 한 층에 넣고 revision 라벨을 붙인다(docker build --label과 같은 결과)."""
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    files = {}
    for rel in subprocess.run(["git", "-C", str(repo), "ls-files"], capture_output=True, text=True, check=True).stdout.split():
        files[f"srv/{rel}"] = (Path(repo) / rel).read_bytes()
    return make_image(dest, [files], revision=head, history=[{"created_by": "COPY . /srv"}], oci=oci), head


def word():
    """규칙이 꼭 찾는 가짜 비밀번호. Gitleaks는 글자가 되풀이되거나 자기 목록의 낱말(cat, md5 등)이 든 값을 비밀값으로 보지 않는다. 아무렇게나 만들면 100번에 한 번쯤 시험이 까닭 없이 실패한다."""
    letters = iter(random.sample("abcdefghjknpqrstuvwxyz", 16))
    return "".join(a + b + c for a, b, c in zip(letters, letters, random.sample("23456789", 8)))
