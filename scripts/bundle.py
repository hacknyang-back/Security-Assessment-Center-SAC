"""배포 묶음을 만든다. 커밋된 파일과, 빌드한 화면(prism/static/app)만 넣는다. 같은 커밋이면 언제 만들어도 같은 파일이 나온다.
부르는 법: python scripts/bundle.py 나올폴더   (먼저 화면을 빌드한다: cd web && npm ci --ignore-scripts && npm run build)"""
import gzip
import hashlib
import io
import re
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT, APP = Path(__file__).resolve().parents[1], "prism/static/app"


def main(out):
    git = lambda *a: subprocess.run(["git", "-C", str(ROOT), *a], check=True, capture_output=True).stdout  # noqa: E731
    if git("status", "--porcelain").strip():
        sys.exit("커밋하지 않은 것이 있습니다")
    if not (ROOT / APP / "index.html").is_file():
        sys.exit("화면을 먼저 빌드하세요")
    version = re.search(r'"([\d.]+)"', (ROOT / "prism/__init__.py").read_text())[1]
    top, at = f"sac-prism-{version}", int(git("log", "-1", "--format=%ct"))
    modes = {row.split(None, 3)[3].decode(): int(row[:6], 8) & 0o755 for row in (x.replace(b"\t", b" ") for x in git("ls-files", "-sz").split(b"\0")) if row}
    files = modes | {p.relative_to(ROOT).as_posix(): 0o644 for p in (ROOT / APP).rglob("*") if p.is_file()}
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as t:
        for name in sorted(files):
            data = (ROOT / name).read_bytes()
            info = tarfile.TarInfo(f"{top}/{name}")
            info.size, info.mtime, info.mode = len(data), at, files[name]
            t.addfile(info, io.BytesIO(data))
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    made = out / f"{top}.tar.gz"
    made.write_bytes(gzip.compress(raw.getvalue(), 9, mtime=at))
    (out / "SHA256SUMS").write_text(f"{hashlib.sha256(made.read_bytes()).hexdigest()}  {made.name}\n")
    print(made, len(files))


if __name__ == "__main__":
    main(sys.argv[1])
