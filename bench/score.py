"""정답지로 채점한다. 저장소를 무작위로 만들고, 정답을 파일에 적은 다음에 점검을 돌린다.
부르는 법: python -m bench.score --out 폴더 --seeds 60 --src v0.6.0=폴더 --src 새것=.
칸: 맞힘(심은 자리를 찾음), 확인 못 함(놓쳤지만 못 봤다고 말함), 말없이 놓침(0건처럼 보임), 잘못 말함(괜찮은 자리에 중간 이상의 문제를 적음). '점검기만'은 Gitleaks, Trivy, Bandit을 기본 설정 그대로 같은 저장소에 돌린 것이다."""
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import plant, plant2

ROOT = Path(__file__).resolve().parents[1]
WHICH = {"source": ("source",), "history": ("history",), "deps": ("deps",), "code": ("code",), "config": ("config", "rules")}


def crew(src, jobs, workers=2):
    """src의 프리즘으로 일을 나누어 한다."""
    def one(part):
        env = {k: v for k, v in os.environ.items()} | {"PYTHONPATH": str(Path(src).resolve())}
        p = subprocess.run([sys.executable, str(ROOT / "bench/one.py")], input="\n".join(json.dumps(j) for j in part) + "\n", text=True, capture_output=True, env=env, cwd=src)
        if p.returncode:
            raise SystemExit(p.stderr[-3000:])
    with ThreadPoolExecutor(workers) as pool:
        list(pool.map(one, [jobs[n::workers] for n in range(workers) if jobs[n::workers]]))


def bare(root):
    """바깥 점검기를 기본 설정 그대로 부른 결과를 프리즘의 발견과 같은 모양으로."""
    from prism import tools
    gl, tv = tools.check("gitleaks")["path"], tools.check("trivy")["path"]
    out, env = [], dict(os.environ)
    run = lambda *a: subprocess.run(a, capture_output=True, env=env).stdout  # noqa: E731
    for mode, area in (("dir", "source"), ("git", "history")):
        for x in json.loads(run(gl, mode, str(root), "-f", "json", "-r", "-", "--no-banner", "-l", "error", "--exit-code", "0") or b"[]"):
            out.append({"area": area, "tool": "gitleaks", "rule": x["RuleID"], "file": os.path.relpath(x["File"], root) if mode == "dir" else x["File"], "line": x["StartLine"], "severity": "HIGH"})
    doc = json.loads(run(tv, "fs", "--cache-dir", str(tools.config.path("trivy-cache")), "--skip-db-update", "--offline-scan", "--skip-check-update", "--scanners", "vuln,misconfig", "-f", "json", "-q", str(root)))
    for r in doc.get("Results") or []:
        out += [{"area": "deps", "tool": "trivy", "file": r["Target"], "package": v["PkgName"], "line": None, "severity": v["Severity"]} for v in r.get("Vulnerabilities") or []]
        out += [{"area": "config", "tool": "trivy", "rule": c["ID"], "file": r["Target"], "line": (c.get("CauseMetadata") or {}).get("StartLine"), "severity": c["Severity"]} for c in r.get("Misconfigurations") or [] if c["Status"] == "FAIL"]
    for x in json.loads(run(sys.executable, "-m", "bandit", "-r", str(root), "-f", "json", "-q") or b"{}").get("results") or []:
        out.append({"area": "code", "tool": "bandit", "rule": x["test_id"], "file": os.path.relpath(x["filename"], root), "line": x["line_number"], "severity": x["issue_severity"]})
    return {"findings": out, "areas": {}}


def hits(k, found):
    """정답 한 줄의 자리에 있는 발견들."""
    rows = [f for f in found if f["area"] in WHICH[k["area"]] and f["file"] == k["file"] and not f.get("aside")]
    if k["area"] == "deps":
        return [f for f in rows if (f.get("package") or "").lower() == k["package"].lower()]
    if k["area"] in ("config", "history") or k["line"] is None:  # 설정은 심은 것마다 파일이 따로이고, 점검기마다 가리키는 줄(자원의 처음, 문제의 줄)이 다르다. 규칙으로 가린다
        return rows
    return [f for f in rows if f.get("line") is None or k["line"] - 1 <= f["line"] <= k["end"] + 1]


# 심은 문제와 상관없는 규칙은 맞힌 것으로 치지 않는다: 정답의 종류 → 규칙이나 제목에 있어야 하는 낱말
MEANS = {"컴포즈 privileged": "privileged", "컴포즈 도커 소켓": "docker-socket", "컴포즈 DB 포트 공개": "db-port", "컴포즈 쉬운 비밀번호": "default-password", "컴포즈 host 네트워크": "host-namespace", "컴포즈 위험한 권한": "capability", "컴포즈 관리 포트, 풀어 적음": "admin-port",
         "SSH를 전 세계에": "sg-|AWS-0107", "DB를 전 세계에": "sg-|AWS-0107", "공개 RDS": "AWS-0180", "암호화 안 한 RDS": "AWS-0080", "모든 권한의 IAM": "AWS-0057", "공개 버킷": "AWS-0092", "파드 privileged": "KSV-0017", "파드 호스트 폴더": "KSV-0023|KSV-0006|KSV-0121", "파드 host 네트워크": "KSV-0009",
         "모든 권한의 역할": "KSV-004[4-9]|KSV-005|KSV-0113|KSV-0112|KSV-0041", "root로 도는 이미지": "DS-0002", "latest 이미지": "DS-0001", "root를 고른 이미지": "DS-0002"}
# 괜찮은 자리에 이 규칙이 나오면 잘못 말한 것이다(심은 것과 상관없는 다른 권고는 세지 않는다)
WRONG = {"이 컴퓨터에만 연 DB 포트": "port", "웹 포트": "port", "privileged: false": "privileged", "비밀 파일로 준 비밀번호": "password", "변수로 준 비밀번호": "password", "HTTPS를 전 세계에": "sg-|AWS-0107", "SSH를 사내에": "sg-|AWS-0107", "공개하지 않은 RDS": "AWS-0180|AWS-0080", "안전한 파드": "KSV-0017|KSV-0023|KSV-0009|KSV-0012|KSV-0118",
         "일반 사용자로 도는 이미지": "DS-0002|DS-0001", "설명 글 안의 설정": ".", "두 단계 이미지": "DS-0002"}


# 둘째 정답지(plant2). 문제의 뜻이 맞는 규칙이면 어느 점검기의 것이든 맞힌 것으로 친다
MEANS |= {"마지막 단계만 root인 이미지": "DS-0002", "일반 사용자 뒤에 다시 USER 0": "DS-0002", "태그가 없는 이미지": "DS-0001", "컴포즈 seccomp 끔": "seccomp|security-opt", "컴포즈 호스트 전체 폴더, 풀어 적음": "host-|mount|volume", "컴포즈 둘째 서비스의 Redis 공개": "db-port",
          "컴포즈 쉬운 비밀번호, 목록": "default-password", "모든 포트를 전 세계에": "sg-|AWS-0107", "SSH를 IPv6 전체에": "sg-|AWS-0107", "원격 데스크톱을 전 세계에, 따로 적은 규칙": "sg-|AWS-0107", "IMDSv1을 허용한 서버": "AWS-0028|AWS-0130", "누구나 맡을 수 있는 IAM 역할": "AWS-0057|AWS-0342|AWS-0345|iam",
          "GCP 방화벽 SSH를 전 세계에": "GCP-0027|GCP-0070", "디플로이먼트 privileged": "KSV-0017", "크론잡 도커 소켓": "KSV-0006|KSV-0023|KSV-0121", "여러 문서 가운데 hostPID": "KSV-0010", "목록 안의 cluster-admin": "KSV-0111|KSV-004[1-9]|KSV-005", "초기 컨테이너만 root": "KSV-0012|KSV-0020|KSV-0105"}
WRONG |= {"번호로 적은 일반 사용자": "DS-0002", "ARG로 정한 이미지 판": "DS-0001", "다이제스트로 고정한 이미지": "DS-0001", "앞 단계를 이어 쓴 이미지": "DS-000[12]", "잠깐 root였다가 돌아옴": "DS-0002", "컴포즈 안에서만 연 DB": "port", "컴포즈 이 컴퓨터에만, 풀어 적음": "port", "컴포즈 권한을 줄임": "capab|privil",
          "컴포즈 이름 붙인 볼륨": "socket|host|mount", "공개를 막은 버킷": "AWS-009[1-4]|AWS-0086|AWS-0087", "IMDSv2만 받는 서버": "AWS-0028", "한 버킷만 읽는 IAM": "AWS-0057", "모두 막는 IAM(Deny)": "AWS-0057", "SSH를 다른 보안 그룹에만": "sg-|AWS-0107", "안전한 디플로이먼트": "KSV-0017|KSV-0023|KSV-0009|KSV-0012|KSV-0118",
          "안전한 크론잡": "KSV-0017|KSV-0023|KSV-0009|KSV-0012|KSV-0118", "여러 문서, Secret은 이름으로만": "KSV-0109|KSV-01270", "목록 안의 좁은 역할": "KSV-004|KSV-005|KSV-011", "컨피그맵 글 안의 설정": "KSV-0017|compose"}


def grade(key, got):
    """반환: {(영역, 종류): Counter}, 틀린 것의 목록."""
    table, wrong, found = defaultdict(Counter), [], got["findings"]
    for k in key:
        rows = hits(k, found)
        if k["area"] == "config":
            words = (MEANS if k["bad"] else WRONG)[k["kind"]]
            rows = [f for f in rows if re.search(words, f"{f.get('rule')}")]
        area = [got["areas"].get(a) or {} for a in WHICH[k["area"]]]
        said = any(a.get("status") not in (None, "ok", "not_applicable") for a in area) or k["area"] == "deps" and any(g["file"] == k["file"] for a in area for g in a.get("gaps") or [])
        row = table[k["area"], k["kind"]]
        if k["bad"] is None:
            row["확인 못 함이라고 말함" if said or rows else "말없이 놓침"] += 1
        elif k["bad"]:
            row["맞힘" if rows else "확인 못 함" if said else "말없이 놓침"] += 1
        else:
            loud = [f for f in rows if f.get("severity") not in ("LOW", "UNKNOWN", "INFO")]
            row["잘못 말함" if loud else "조용함"] += 1
            rows = [] if loud else [1]
        if not rows:
            wrong.append({**k, "found": [f"{f.get('rule')}" for f in hits(k, found)][:4]})
    return table, wrong


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--seeds", type=int, default=60)
    ap.add_argument("--first", type=int, default=0)
    ap.add_argument("--src", action="append", default=[], help="이름=폴더")
    ap.add_argument("--plain", action="store_true", help="바깥 점검기만 돌린 것도 채점한다")
    ap.add_argument("--second", action="store_true", help="다른 눈으로 쓴 정답지(plant2)를 심는다")
    args = ap.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    seeds = range(args.first, args.first + args.seeds)
    with tempfile.TemporaryDirectory(prefix="prism-score-") as tmp:
        keys = {}
        for s in seeds:
            r = plant.repo(s, 24, plant2) if args.second else plant.repo(s)
            r.write(Path(tmp, f"r{s}"))
            keys[s] = r.key
        (out / "key.json").write_text(json.dumps(keys, ensure_ascii=False, indent=0))  # 점검하기 전에 적는다
        summary, runs = {}, [x.split("=", 1) for x in args.src] + ([["점검기만", None]] if args.plain else [])
        for name, src in runs:
            into = Path(tmp, "out-" + str(len(summary)))
            into.mkdir()
            if src:
                crew(src, [{"out": str(into / f"{s}.json"), "root": str(Path(tmp, f"r{s}"))} for s in seeds])
            else:
                with ThreadPoolExecutor(2) as pool:
                    for s, x in zip(seeds, pool.map(lambda s: bare(Path(tmp, f"r{s}")), seeds)):
                        (into / f"{s}.json").write_text(json.dumps(x))
            table, wrong = defaultdict(Counter), []
            for s in seeds:
                t, w = grade(keys[s], json.loads((into / f"{s}.json").read_text()))
                for k, c in t.items():
                    table[k].update(c)
                wrong += [{"seed": s, **x} for x in w]
            summary[name] = {"areas": {a: dict(sum((c for (b, _), c in table.items() if b == a), Counter())) for a in WHICH}, "kinds": {f"{a} / {k}": dict(c) for (a, k), c in sorted(table.items())}, "wrong": wrong}
            shutil.rmtree(into)
    (out / "score.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1))
    cols = ["맞힘", "확인 못 함", "말없이 놓침", "잘못 말함", "조용함"]
    for name, x in summary.items():
        print(f"\n### {name}\n\n| 영역 | " + " | ".join(cols) + " |\n|---|" + "---|" * len(cols))
        for a, c in x["areas"].items():
            print(f"| {a} | " + " | ".join(str(c.get(k, 0) + (c.get("확인 못 함이라고 말함", 0) if k == "확인 못 함" else 0)) for k in cols) + " |")
        for (kind, bad), n in Counter((f"{w['area']} / {w['kind']}", w["bad"]) for w in x["wrong"]).most_common(40):
            print(f"- {'못 찾음(확인 못 함 포함)' if bad else '버전을 몰라 확인 못 함' if bad is None else '잘못 말함'} {n}: {kind}")


if __name__ == "__main__":
    main()
