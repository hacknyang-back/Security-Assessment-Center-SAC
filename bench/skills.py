"""AI 스킬 검사를 정답지로 채점한다. 정답(skill_cases.py, skill_cases2.py)은 검사기의 규칙을 보지 않은 쪽이 먼저 적었다. 예시는 읽기만 하고 실행하지 않는다.
부르는 법: python -m bench.skills [--json 파일] [--show] [--folder 진짜 스킬이 든 폴더 …]
맞힘: 심은 줄에 그 종류를 적음. 놓침: 그 파일에 아무것도 적지 않음. 다른 종류로: 줄은 보여 주었지만 종류가 다름. 낮게: 종류는 맞지만 설명에 있는 일로 보아 낮음으로 적음. 잘못 울림: 정상 예시에 보통·높음으로 적음. 낮음은 참고로 따로 센다."""
import argparse
import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

from prism import skills


KEYS = [str(Path(__file__).with_name(x)) for x in ("skill_cases.py", "skill_cases2.py")]


def cases(file):
    space = {}
    exec(compile(Path(file).read_text(encoding="utf-8"), file, "exec"), space)  # 이 저장소에 있는, 글만 담은 정답지
    return space["CASES"]


def read(root, given=None):
    note = Path(root).parent / "given.json"
    note.write_text(json.dumps(given or {}))
    r = subprocess.run([sys.executable, "-I", skills.__file__, str(root), str(note)], capture_output=True, text=True, timeout=130)
    return json.loads(r.stdout) if r.returncode == 0 else None


def grade(case):
    with tempfile.TemporaryDirectory(prefix="prism-skill-") as tmp:
        root = Path(tmp, "r")
        for name, text in case["files"].items():
            p = root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", errors="surrogatepass")
        got = read(root)
    if got is None:
        return {"name": case["name"], "failed": True, "rows": []}
    rows, found = [], [(x["rule"], x["file"], x["line"], x["severity"], x["text"]) for x in got["found"]]
    for rule, file, line in case["want"]:
        near = [f for f in found if f[1] == file and abs((f[2] or 0) - line) <= 1]
        hit = [f for f in near if f[0] == rule]
        rows.append((rule, ("right" if rule == "ai-auto-run" or any(f[3] != "LOW" for f in hit) else "low") if hit else "other" if near else "missed", file, line, case["files"][file].split("\n")[line - 1][:160]))
    fair = {(r, f) for r, f, _ in case["want"]} | {tuple(x) for x in case.get("ok_also", ())}
    for rule, file, line, sev, text in found:
        if (rule, file) not in fair and rule != "ai-auto-run" and not (case["bad"] and any(w[1] == file and abs(w[2] - (line or 0)) <= 1 for w in case["want"])):
            rows.append((rule, "note" if sev == "LOW" else "false", file, line, text[:160]))
    return {"name": case["name"], "bad": case["bad"], "rows": rows, "quiet": not found, "unread": sum(len(b["unread"]) for b in got["bundles"]), "bundles": len(got["bundles"])}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json")
    ap.add_argument("--show", action="store_true")
    ap.add_argument("--cases", action="append", help="정답지. 적지 않으면 둘 다(skill_cases.py, skill_cases2.py)")
    ap.add_argument("--folder", action="append", default=[])
    args = ap.parse_args()
    done = [grade(c) for f in args.cases or KEYS for c in cases(f)]
    table = {}
    for d in done:
        for rule, how, *_ in d["rows"]:
            table.setdefault(rule, Counter())[how] += 1
    good = [d for d in done if not d.get("bad")]
    print("| 종류 | 심은 줄 | 맞힘 | 낮게 적음 | 다른 종류로 보임 | 놓침 | 잘못 울림(정상 예시) | 참고(낮음) |\n|---|---|---|---|---|---|---|---|")
    total = Counter()
    for rule in skills.RULES:
        c = table.get(rule, Counter())
        total += c
        print(f"| {skills.RULES[rule]} | {c['right'] + c['low'] + c['other'] + c['missed']} | {c['right']} | {c['low']} | {c['other']} | {c['missed']} | {c['false']} | {c['note']} |")
    print(f"| 합계 | {total['right'] + total['low'] + total['other'] + total['missed']} | {total['right']} | {total['low']} | {total['other']} | {total['missed']} | {total['false']} | {total['note']} |")
    print(f"\n정상 예시 {len(good)}개 가운데 보통·높음이 울린 것 {sum(any(r[1] == 'false' for r in d['rows']) for d in good)}개, 끝내지 못한 것 {sum(bool(d.get('failed')) for d in done)}개")
    if args.show:
        for d in done:
            for rule, how, file, line, text in d["rows"]:
                if how not in ("right", "note"):
                    print(f"- {how} [{d['name']}] {rule} {file}:{line} {text!r}")
    real = {}
    for folder in args.folder:
        got = read_folder(folder)
        real[folder] = {"bundles": len(got["bundles"]), "files": sum(len(b["files"]) for b in got["bundles"]), "by": Counter(f"{x['rule']} {x['severity']}" for x in got["found"])}
        print(f"\n{len(got['bundles'])}묶음, 파일 {real[folder]['files']}개: {dict(real[folder]['by'])}")
        if args.show:
            for x in got["found"]:
                if x["severity"] != "LOW":
                    print(f"- {x['severity']} {x['rule']} {x['file']}:{x['line']} {x['text'][:170]!r}")
    if args.json:
        Path(args.json).write_text(json.dumps({"cases": len(done), "total": total, "table": table, "wrong": [{"name": d["name"], "rows": [r for r in d["rows"] if r[1] != "right"]} for d in done if any(r[1] != "right" for r in d["rows"])]}, ensure_ascii=False, indent=1))


def read_folder(folder):
    """진짜 폴더는 점검할 때처럼 옮겨 담고 읽는다."""
    from prism.scan import Tree
    with tempfile.TemporaryDirectory(prefix="prism-skill-") as tmp:
        t = Tree(Path(tmp, "r"))
        t.copy_folder(folder)
        return read(t.root, {"lost": sorted(t.lost | set(t.excluded)), "links": t.links})


if __name__ == "__main__":
    main()
