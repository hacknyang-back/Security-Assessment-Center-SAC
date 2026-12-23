"""점검 → 조치 → 재점검 → 판정을 실제로 이어서 돌린다. Docker는 필요 없다.
사용법: python run_chain.py <gitleaks 8.30.1 경로> [--write-evidence 새폴더]
expected_chain.json은 비교에만 쓴다. 비밀값 원문은 메모리에서 HMAC으로 바꾼 뒤 버린다.
"""
import base64, gzip, hashlib, hmac, io, json, os, random, secrets, subprocess, sys, tarfile, tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from reference_judge import CHECKS, judge
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scan"))
import image_secrets

HERE, GL = Path(__file__).parent, os.path.abspath(sys.argv[1])
KEY = secrets.token_bytes(32)
T0 = datetime(2026, 12, 22, 9, 0, tzinfo=timezone(timedelta(hours=9)))
work = Path(tempfile.mkdtemp(prefix="prism-chain-")); repo = work / "shop"; (repo / "app").mkdir(parents=True)
subprocess.run(["git", "init", "-q", "-b", "main", repo], check=True)
obs, clock = [], [0]


def git(*a):
    return subprocess.run(["git", "-C", repo, "-c", "user.name=student", "-c", "user.email=student@example.invalid", *a],
                          check=True, capture_output=True, text=True).stdout.strip()


def fake():
    return {"DB_PASSWORD": secrets.token_urlsafe(18),
            "AWS_ACCESS_KEY_ID": "AKIA" + "".join(random.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", k=16)),
            "AWS_SECRET_ACCESS_KEY": base64.b64encode(secrets.token_bytes(30)).decode()}


def source(values):
    head = "".join(f'{k} = "{v}"\n' for k, v in values.items())
    return (head or 'import os\nDB_PASSWORD = os.environ["DB_PASSWORD"]\n') + 'print("shop")\n'


def commit(text, msg):
    (repo / "app/main.py").write_text(text); git("add", "-A"); git("commit", "-qm", msg); return git("rev-parse", "HEAD")


def image(name, layers, revision):
    """docker save 형식의 이미지. layers = [{경로: 내용}]. 반환값은 config 다이제스트."""
    def tar(files):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w") as t:
            for n, d in files.items():
                i = tarfile.TarInfo(n); i.size = len(d); t.addfile(i, io.BytesIO(d))
        return b.getvalue()
    sha = lambda b: hashlib.sha256(b).hexdigest()
    blobs = [gzip.compress(tar({k: v.encode() for k, v in l.items()}), mtime=0) for l in layers]
    cfg = json.dumps({"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": ["sha256:" + sha(gzip.decompress(b)) for b in blobs]},
                      "config": {"Labels": {"org.opencontainers.image.revision": revision}}}).encode()
    names = [f"blobs/sha256/{sha(b)}" for b in blobs]  # Docker 29처럼 확장자 없는 이름
    files = dict(zip(names, blobs)) | {sha(cfg) + ".json": cfg}
    files["manifest.json"] = json.dumps([{"Config": sha(cfg) + ".json", "RepoTags": [f"shop:{name}"], "Layers": names}]).encode()
    (work / f"{name}.tar").write_bytes(tar(files)); return "sha256:" + sha(cfg)


def tag(value): return hmac.new(KEY, value.encode(), hashlib.sha256).hexdigest()[:16]


def scan_image(path, expected):
    r = image_secrets.scan(GL, path); assert r["ids"]["config"] == expected
    return {"revision": r["revision"], "status": "ok", "secrets": sorted({tag(x["secret"]) for x in r["found"]})}


def scan(mode, target):
    p = subprocess.run([GL, mode, str(target), "--no-banner", "-f", "json", "-r", "-"], capture_output=True, text=True, timeout=60)
    if p.returncode not in (0, 1):
        return {"status": "failed", "secrets": []}
    found = {tag(x["Secret"]) for x in json.loads(p.stdout or "[]")}
    assert (p.returncode == 1) == bool(found), "종료 코드와 결과가 어긋남"
    return {"status": "ok", "secrets": sorted(found)}


def add(kind, grade, **f):
    clock[0] += 1
    o = {"id": f"O{len(obs) + 1:02}", "at": (T0 + timedelta(minutes=clock[0])).isoformat(), "kind": kind, "grade": grade, **f}
    obs.append(o); return o["id"]


def measure(c, img, name):
    src = work / f"src-{c[:7]}"
    if not src.exists():
        subprocess.run(["git", "clone", "-q", "--no-local", repo, src], check=True)
        subprocess.run(["git", "-C", src, "checkout", "-q", c], check=True)
        (src / ".git").rename(work / f"git-{c[:7]}")  # 현재 소스만 읽도록 이력을 분리
    add("source_scan", "measured", commit=c, **scan("dir", src))
    add("history_scan", "measured", commit=c, **scan("git", repo))
    add("image_scan", "measured", image=img, **scan_image(work / f"{name}.tar", img))


def exposed(): return sorted({s for o in obs if o["kind"].endswith("_scan") for s in o["secrets"]})
def treat():
    done = {o["secret"] for o in obs if o["kind"] == "rotation"}
    for s in exposed():
        if s not in done: add("rotation", "statement", secret=s, by="student-01")
    add("exposure", "statement", secrets=exposed(), by="student-01")
def deploy(name, img): return add("deploy", "tool", instance=name, image=img)
def scope(rev, c, img): return {"rev": rev, "commit": c, "image": img, "instances": ["app-a", "app-b"]}


cases = []
def case(name, sc, rows=None, at=None):
    cases.append((name, sc, list(obs if rows is None else rows), at or (T0 + timedelta(minutes=clock[0])).isoformat()))


old = fake(); c1 = commit(source(old), "c1"); c2 = commit(source({}), "c2 비밀값 제거")
img1 = image("img1", [{"srv/main.py": source(old)}], c1)
img2 = image("img2", [{"srv/main.py": source(old)}, {"srv/.wh.main.py": ""}, {"srv/main.py": source({})}], c2)
img3 = image("img3", [{"srv/main.py": source({})}], c2)
S1, S2 = scope("S1", c2, img2), scope("S2", c2, img3)

case("근거 없음", S1)
fakeid = "0" * 16; at = lambda m: (T0 + timedelta(minutes=m)).isoformat(); st = {"grade": "statement"}
typed = [dict(id="H1", at=at(1), kind="source_scan", commit=c2, status="ok", secrets=[], **st),
         dict(id="H2", at=at(2), kind="history_scan", commit=c2, status="ok", secrets=[], **st),
         dict(id="H3", at=at(3), kind="image_scan", image=img2, revision=c2, status="ok", secrets=[], **st),
         dict(id="H4", at=at(4), kind="rotation", secret=fakeid, by="student-01", **st),
         dict(id="H5", at=at(5), kind="deploy", instance="app-a", image=img2, **st),
         dict(id="H6", at=at(6), kind="deploy", instance="app-b", image=img2, **st),
         dict(id="H7", at=at(7), kind="verify", refs=["H5", "H6"], status="ok", **st)]
case("손으로 적은 진술만 있음", S1, typed, at(8))

measure(c2, img2, "img2"); deploy("app-a", img2); deploy("app-b", img1)
case("소스만 고침", S1)
measure(c2, img3, "img3"); treat(); a = deploy("app-a", img3); b = deploy("app-b", img3)
case("깨끗한 이미지로 교체했으나 재검증 전", S2)
add("verify", "tool", refs=[a, b], status="ok"); done_at = (T0 + timedelta(minutes=clock[0])).isoformat()
case("필요한 근거가 모두 일치", S2)
good = list(obs)
deploy("app-b", img1); case("승인 뒤 app-b만 되돌아감", S2)
b = deploy("app-b", img3); add("verify", "tool", refs=[a, b], status="ok"); case("다시 배포하고 재검증", S2)

new = fake(); c3 = commit(source(new), "c3 새 비밀값 노출"); img4 = image("img4", [{"srv/main.py": source(new)}], c3)
measure(c3, img4, "img4"); case("새 커밋에서 다시 노출", scope("S3", c3, img4))
c4 = commit(source({}) + "# v4\n", "c4 다시 제거"); img5 = image("img5", [{"srv/main.py": source({}) + "# v4\n"}], c4)
measure(c4, img5, "img5"); treat(); a = deploy("app-a", img5); b = deploy("app-b", img5); add("verify", "tool", refs=[a, b], status="ok")
S4 = scope("S4", c4, img5); case("재노출까지 조치 완료", S4)

case("지난 완료 시점을 지금 다시 계산", S2, at=done_at)
case("같은 시각의 배포 기록이 충돌", S2, good + [{**good[-2], "id": "X1", "image": img1}], done_at)
case("이미지 점검 실행 실패", S2, [({**o, "status": "failed", "secrets": []} if o.get("image") == img3 and o["kind"] == "image_scan" else o) for o in good], done_at)
case("app-b 기록 누락", S2, [o for o in good if o.get("instance") != "app-b"], done_at)
case("교체 기록 하나 누락", S2, [o for o in good if o["id"] != next(x["id"] for x in good if x["kind"] == "rotation")], done_at)
case("이미지를 만든 커밋을 모름", S2, [({**o, "revision": None} if o["kind"] == "image_scan" else o) for o in good], done_at)

noise = {"id": "F1", "kind": "dismiss", "grade": "statement", "at": done_at, "secret": "f" * 16, "by": "student-01"}
noisy = [({**o, "secrets": ["f" * 16]} if o.get("image") == img3 and o["kind"] == "image_scan" else o) for o in good]
case("베이스 이미지의 오탐이 남음", S2, noisy, done_at)
case("이유 없이 오탐 처리", S2, noisy + [noise], done_at)
case("이유를 적어 오탐 처리", S2, noisy + [{**noise, "reason": "python 이미지의 공개 GPG_KEY 값"}], done_at)


def table(fn):
    r = []
    for name, sc, rows, when in cases:
        v = fn(sc, rows, when)
        r.append({"case": name, "states": [v["checks"][c]["state"] for c in CHECKS], "recheck": [c for c in CHECKS if v["checks"][c]["stale"]], "eligible": v["eligible"]})
    return r


got = table(judge); want = json.loads((HERE / "expected_chain.json").read_text())["cases"]
bad = 0
for g, w in zip(got, want, strict=True):
    ok = g == w; bad += not ok
    print("PASS" if ok else "FAIL", g["case"], " ".join(g["states"]), "→", "인증정보 조치 검토 가능" if g["eligible"] else "보류")
    if not ok: print("   기대:", w)

# 일부러 망가뜨린 판정기가 이 시험을 통과하면 시험이 약한 것이다.
def broken(patch):
    return lambda sc, rows, when: patch(sc, rows, when)
hold = lambda v, e: {"checks": {c: {"state": e, "stale": False} for c in CHECKS}, "eligible": v}
mutants = {"항상 보류": broken(lambda s, r, t: hold(False, "NOT_TESTED")), "항상 통과": broken(lambda s, r, t: hold(True, "PASS")),
           "근거 등급 무시": broken(lambda s, r, t: judge(s, [{**o, "grade": "measured"} for o in r], t)),
           "판정 시점 무시": broken(lambda s, r, t: judge(s, r, "2099-01-01T00:00:00+09:00")),
           "실행 실패를 0건으로 처리": broken(lambda s, r, t: judge(s, [({**o, "status": "ok"} if "status" in o else o) for o in r], t))}
for n, fn in mutants.items():
    caught = table(fn) != want; bad += not caught
    print("PASS" if caught else "FAIL", "망가진 판정기를 잡아냄:", n)

raw = json.dumps(obs); leak = any(v in raw for v in [*old.values(), *new.values()]); bad += leak
print("PASS" if not leak else "FAIL", "관측 자료에 비밀값 원문 없음")
if "--write-evidence" in sys.argv:
    out = Path(sys.argv[sys.argv.index("--write-evidence") + 1]); out.mkdir()
    (out / "observations.json").write_text(json.dumps(obs, ensure_ascii=False, indent=1)); (out / "result.json").write_text(json.dumps(got, ensure_ascii=False, indent=1))
sys.exit(bool(bad))
