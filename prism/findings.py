"""점검 결과를 사람이 쓰는 형태로: 먼저 할 일 다섯 개(고정 순서), 한국어 설명, 확인하지 못한 영역, 전후 비교.
종합 점수는 만들지 않는다. 직접 측정한 결과와 가져온 결과를 섞어 세지 않는다."""
from collections import defaultdict

AREAS = {  # 화면·보고서·그래프가 같은 이름을 쓴다
    "source": "현재 소스", "uncommitted": "커밋하지 않은 파일", "history": "Git 이력", "image": "이미지 층",
    "image_vuln": "이미지 패키지", "deps": "의존성", "config": "Dockerfile·Terraform 설정", "code": "Python 코드",
    "rules": "Compose·보안 그룹(Prism 규칙)", "prepare": "입력 준비",
}
STATUS = {"ok": "확인함", "partial": "일부 확인", "stale": "확인 못 함(DB 오래됨)", "not_checked": "확인 못 함",
          "failed": "확인 못 함(실행 실패)", "timeout": "확인 못 함(시간 초과)", "aborted": "확인 못 함(중단)",
          "not_applicable": "해당 없음"}
TARGET = {"declaration": "선언", "artifact": "산출물", "runtime": "운영", "statement": "진술", "ai": "AI 의견"}
GRADE = {"measured": "측정", "tool": "도구 결과", "statement": "진술"}
CHECK = {"C1": "목표 소스에서 제거", "C2": "기존 인증정보 폐기·교체", "C3": "과거 노출 범위 검토", "C4": "목표 이미지 확인",
         "C5": "필수 서버 배포 일치", "C6": "현재 배포의 재검증"}
CHECK_STATE = {"PASS": "충족", "FAIL": "미충족", "PARTIAL": "일부 충족", "NOT_TESTED": "미검증", "NOT_APPLICABLE": "적용 제외"}
KIND = {"source_scan": "소스 점검", "history_scan": "이력 점검", "image_scan": "이미지 점검", "deploy": "배포", "verify": "재검증", "rotation": "교체",
        "exposure": "노출 범위", "dismiss": "오탐 처리", "dismiss_review": "오탐 별도 검토", "record": "수업용 진술"}
CLASS = {1: "노출된 비밀값", 2: "인터넷에 열린 DB·관리 기능", 3: "수정 버전이 있는 심각한 취약점", 4: "나머지"}
OPEN_TO_NET = {"compose-db-port-published", "compose-admin-port-published", "sg-db-open-to-world",
               "sg-admin-open-to-world", "sg-all-ports-open-to-world", "AWS-0180", "AWS-0107", "AWS-0104", "cloud-firewall-open", "k8s-service-open"}
KEYED = ("source", "uncommitted", "history", "image")  # 발견의 이름에 프로젝트 키로 만든 비밀값 지문이 든 영역
SEV = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
CLOSED = {"false_positive", "accepted", "verified"}
STATE = {"open": "열림", "fp_review": "오탐 검토 대기", "false_positive": "오탐", "accepted": "위험 수용", "fixed": "조치함",
         "verified": "재점검으로 확인됨", "incomparable": "비교 불가"}

# 고정 언어별 지원 범위(4.1). 결과 화면에 항상 보인다.
SUPPORT = [
    ("Python", "확인", "확인", "확인(Bandit)"),
    ("JavaScript·TypeScript", "확인", "잠금 파일이 있으면 확인", "확인하지 않음"),
    ("그 밖의 언어", "확인", "Trivy가 지원하는 파일만", "확인하지 않음"),
    ("Dockerfile, Terraform, Kubernetes YAML", "확인", "해당 없음", "설정 확인(Trivy)"),
    ("Compose", "확인", "해당 없음", "Prism 규칙"),
]

EXPLAIN = {
    "secret": ("저장소나 이미지를 받은 사람은 지운 값도 예전 커밋과 아래층에서 볼 수 있습니다.",
               "핵심은 이력 삭제가 아니라 값의 교체입니다. 해당 값을 폐기·교체하고, 누가 언제부터 볼 수 있었는지 노출 범위를 기록하세요. 소스에서는 환경 변수 등으로 옮깁니다.",
               "교체 기록과 노출 범위를 남기고 같은 범위를 다시 점검하세요."),
    "compose-db-port-published": ("DB 포트가 서버의 모든 주소에 열려 인터넷에서 접속을 시도할 수 있습니다.",
                                  "ports를 지우고 앱과는 내부 네트워크로 연결하세요. 꼭 필요하면 127.0.0.1:3306:3306처럼 묶습니다.",
                                  "다시 점검하고, 배포한 서버에서 포트가 닫혔는지 따로 확인하세요(선언과 운영은 다른 사실)."),
    "compose-admin-port-published": ("SSH·Docker API 같은 관리 포트가 모든 주소에 열려 있습니다.", "관리 포트는 공개하지 말고 VPN·터널로만 쓰세요.", "다시 점검하세요."),
    "compose-privileged": ("privileged 컨테이너는 호스트를 거의 그대로 다룰 수 있어, 앱이 뚫리면 서버 전체가 넘어갑니다.",
                           "privileged: true를 지우고 꼭 필요한 권한만 cap_add로 주세요.", "다시 점검하세요."),
    "compose-default-password": ("누구나 짐작하는 비밀번호는 비밀번호가 없는 것과 비슷합니다.",
                                 "긴 임의 값으로 바꾸고 ${DB_PASSWORD}처럼 밖에서 넣으세요. 이미 배포했다면 실제 DB 비밀번호도 바꾸세요.", "다시 점검하세요."),
    "compose-docker-socket": ("Docker 소켓을 가진 컨테이너는 호스트의 관리자 권한을 얻을 수 있습니다.", "소켓 연결을 지우세요.", "다시 점검하세요."),
    "compose-host-namespace": ("호스트 네트워크·프로세스를 공유하면 격리가 약해집니다.", "network_mode: host, pid: host를 지우세요.", "다시 점검하세요."),
    "compose-dangerous-capability": ("SYS_ADMIN 같은 권한은 컨테이너 탈출에 쓰입니다.", "필요한 최소 권한만 남기세요.", "다시 점검하세요."),
    "sg-db-open-to-world": ("보안 그룹이 DB 포트를 0.0.0.0/0, 즉 전 세계에 엽니다.",
                            "앱 서버의 보안 그룹만 허용하도록 바꾸세요(security_groups 참조).", "다시 점검하고 실제 클라우드 설정도 확인하세요."),
    "sg-admin-open-to-world": ("관리 포트가 전 세계에 열려 비밀번호 추측 공격을 받습니다.", "회사·집 주소만 허용하거나 Session Manager 등을 쓰세요.", "다시 점검하세요."),
    "sg-all-ports-open-to-world": ("모든 포트가 전 세계에 열려 있습니다.", "필요한 포트와 출발지만 허용하세요.", "다시 점검하세요."),
    "B608": ("문자열을 이어 붙여 만든 SQL은 입력값으로 쿼리를 바꿀 수 있습니다(SQL 인젝션).",
             "execute(\"... WHERE name LIKE ?\", (f\"%{q}%\",))처럼 매개변수로 넘기세요.", "고친 뒤 다시 점검하세요."),
    "B201": ("Flask 디버그 모드는 오류 화면에서 서버의 코드를 실행할 수 있게 합니다.", "운영에서는 debug=True를 지우고 환경 변수로만 켜세요.", "다시 점검하세요."),
    "B104": ("0.0.0.0에 묶으면 모든 네트워크에서 접속됩니다.", "컨테이너 밖에서 실행한다면 127.0.0.1로 묶으세요.", "다시 점검하세요."),
    "DS-0002": ("컨테이너가 root로 실행되면 앱이 뚫렸을 때 피해가 커집니다.", "Dockerfile에 USER로 일반 사용자를 지정하세요.", "다시 점검하세요."),
    "AWS-0180": ("RDS가 인터넷에서 직접 접속되도록 설정되어 있습니다.", "publicly_accessible = false로 바꾸세요.", "다시 점검하고 실제 RDS 설정도 확인하세요."),
    "AWS-0080": ("DB 저장소가 암호화되지 않습니다.", "storage_encrypted = true로 바꾸세요(기존 DB는 스냅샷 복원 필요).", "다시 점검하세요."),
    "vuln": ("알려진 취약점이 있는 버전입니다.", "수정된 버전으로 올리고 잠금 파일을 다시 만드세요.", "다시 점검하세요."),
    "config": ("설정이 권장 기준과 다릅니다.", "점검기 설명의 권장 값으로 바꾸세요.", "다시 점검하세요."),
    "code": ("위험할 수 있는 코드 작성법입니다.", "점검기 설명을 보고 안전한 방법으로 바꾸세요.", "다시 점검하세요."),
    "exposure": ("외부에 필요 이상으로 열려 있습니다.", "필요한 대상만 허용하세요.", "다시 점검하세요."),
    "outside": ("다른 도구가 적었고 사람이 실제 문제라고 확인했습니다.", "'다른 도구의 결과' 화면에서 그 도구의 설명을 읽고 고치세요.", "그 도구로 다시 점검해 결과를 넣고, 고친 것을 사람이 확인하세요."),
    "secret-like": ("짐작하기 쉬운 값입니다.", "긴 임의 값으로 바꾸세요.", "다시 점검하세요."),
}


def explain(f):
    if f.get("explain"):  # 클라우드 자료의 규칙은 설명을 함께 갖고 있다(cloud.RULES)
        return f["explain"]
    why, fix, again = EXPLAIN.get(f["rule"]) or EXPLAIN.get(f["category"]) or EXPLAIN["config"]
    return {"why": why, "fix": fix, "recheck": again}


def klass(f):
    if f["category"] == "secret":
        return 1
    if f["rule"] in OPEN_TO_NET:
        return 2
    if f["category"] == "vuln" and f.get("severity") in ("CRITICAL", "HIGH") and f.get("fixed"):
        return 3
    return 4


def tasks(findings, limit=5):
    """먼저 할 일. 고정 규칙: 노출된 비밀값 → 인터넷에 열린 DB·관리 기능 → 수정 버전이 있는 심각한 취약점 → 나머지."""
    groups = defaultdict(list)
    for f in findings:
        if f.get("status") in CLOSED:
            continue
        k = klass(f)
        key = (k, "secrets") if k == 1 else (k, f.get("package") or f["rule"]) if k == 3 else (k, f["tool"], f["rule"])
        groups[key].append(f)
    out = []
    for key, fs in groups.items():
        k, f0 = key[0], fs[0]
        sev = max(SEV.get(f.get("severity"), 0) for f in fs)
        if k == 1:
            known = {f["secret"] for f in fs if f.get("secret")}
            masked = [f for f in fs if not f.get("secret")]
            where = sorted({AREAS[f["area"]] for f in fs})
            title = f"노출된 비밀값 {len(known)}개의 값 교체" + (f" (원문이 가려진 다른 도구 결과 {len(masked)}건 포함)" if masked else "")
        elif k == 3:
            fixed = sorted({f["fixed"] for f in fs})
            title = f"{f0['package']} {f0['installed']} → {fixed[-1]} 이상으로 올리기 (취약점 {len(fs)}건)"
            where = sorted({f["file"] for f in fs if f.get("file")})
        else:
            title = f"{f0.get('title') or f0['rule']} ({f0['rule']}, {len(fs)}곳)" + (f", {f0['tool']}의 결과를 사람이 확인함" if f0["category"] == "outside" else "")
            where = sorted({f"{f['file']}" + (f":{f['line']}" if f.get("line") else "") for f in fs if f.get("file")})
        out.append({"class": k, "reason": f"고정 순서 {k}: {CLASS[k]}", "title": title, "count": len(fs), "where": where[:6],
                    "severity": sev, "explain": explain(f0), "keys": [f["key"] for f in fs]})
    out.sort(key=lambda t: (t["class"], -t["severity"], -t["count"], t["title"]))
    return out[:limit]


def unchecked(report):
    """확인하지 못한 것. 점검기가 조용하다는 이유로 안전하다고 표시하지 않는다."""
    items = []
    for area, a in report["areas"].items():
        if a["status"] not in ("ok", "not_applicable"):
            items.append({"area": AREAS.get(area, area), "status": STATUS.get(a["status"], a["status"]), "reason": a.get("reason")})
    for r in report.get("review", []):
        items.append({"area": "접근 제어", "status": "도구로 알 수 없음", "reason": r["text"] + " → AI 검토나 사람 검토가 필요합니다.",
                      "where": r["where"]})
    langs = (report["input"].get("languages") or {}).get("files", {})
    if langs.get("JavaScript·TypeScript"):
        items.append({"area": "JavaScript·TypeScript 코드", "status": "확인하지 않음", "reason": "위험한 작성법은 Prism이 점검하지 않습니다. 다른 도구의 결과(SARIF)를 넣어 함께 볼 수 있습니다."
                      + ("" if report["input"]["languages"].get("js_lockfile") else " 잠금 파일이 없어 의존성도 확인하지 못했습니다.")})
    if langs.get("그 밖의 언어"):
        items.append({"area": "그 밖의 언어 코드", "status": "확인하지 않음", "reason": "비밀값만 확인합니다. 의존성은 Trivy가 지원하는 파일만 봅니다."})
    return items


def counts(report):
    """영역별 비밀값 수. 측정한 영역만 센다. 확인하지 못한 영역은 None(0건이 아님)."""
    out = {}
    for area in ("source", "uncommitted", "history", "image"):
        a = report["areas"].get(area)
        if a:
            out[area] = len(report["secrets"].get(area, [])) if a["status"] == "ok" else None
    return out


def compare(before, after):
    """같은 점검기·규칙 버전으로 같은 영역을 다시 점검했을 때만 '재점검으로 확인됨'을 붙인다."""
    def sig(rep, area):
        a = rep["areas"].get(area, {})
        return (a.get("tool"), a.get("version"), rep.get("rules_version"), rep.get("restored") if area in KEYED else None) if a.get("status") == "ok" else None

    old = {f["key"]: f for f in before["findings"]}
    new = {f["key"]: f for f in after["findings"]}
    rows = []
    for k, f in old.items():
        if k in new:
            rows.append({"key": k, "change": "remains", "finding": new[k]})
        elif sig(before, f["area"]) and sig(before, f["area"]) == sig(after, f["area"]):
            rows.append({"key": k, "change": "verified", "finding": f})
        else:
            rows.append({"key": k, "change": "incomparable", "finding": f,
                         "why": "점검기·규칙 버전이 다르거나 이번에 그 영역을 확인하지 못함"})
    rows += [{"key": k, "change": "new", "finding": f} for k, f in new.items() if k not in old]
    return rows


CHANGE = {"remains": "남음", "verified": "재점검으로 확인됨", "incomparable": "비교 불가", "new": "새로 생김"}


def scan_table(report, judgment):
    """3.1의 표: 점검한 곳, 결과, 설명(임시 범위의 C 판정 포함)."""
    c, chk = counts(report), (judgment or {}).get("checks", {})
    st = CHECK_STATE

    def sec(area):
        n = c.get(area)
        return "확인 못 함" if n is None else "찾은 노출 없음(0건)" if n == 0 else f"비밀값 {n}건"

    fs = report["findings"]
    hist = report["input"].get("source", {}).get("commits")
    layers = sorted({f["layer"] for f in fs if f["area"] == "image" and f.get("layer") is not None})
    rows = [
        ("현재 소스", sec("source"), f"C1 {st.get(chk.get('C1', {}).get('state'), '-')}. " + ("소스에서는 지워졌다" if c.get("source") == 0 else "")),
        ("Git 이력", sec("history") + (f"(커밋 {hist}개 점검)" if hist else ""),
         f"C3 {st.get(chk.get('C3', {}).get('state'), '-')}. 저장소를 받은 사람은 예전 값을 볼 수 있다. 노출 범위를 기록하고 값을 교체해야 한다" if c.get("history") else ""),
        ("이미지", sec("image") + (f"({', '.join(str(n + 1) + '층' for n in layers)})" if layers else ""),
         f"C4 {st.get(chk.get('C4', {}).get('state'), '-')}. " + ("지운 파일이 이미지 안에 남아 있다" if c.get("image") else "")),
        ("의존성·Dockerfile·Terraform", f"취약점 {sum(f['category'] == 'vuln' for f in fs)}건, 설정 {sum(f['area'] == 'config' for f in fs)}건",
         "먼저 고칠 순서로 묶어 표시"),
        ("Python 코드", ", ".join(sorted({f['rule'] for f in fs if f['area'] == 'code'})) or "찾은 것 없음", "코드 위치와 고치는 방법 표시"),
        ("Compose·보안 그룹", ", ".join(sorted({f['rule'] for f in fs if f['area'] == 'rules'})) or "찾은 것 없음", "Prism 자체 규칙으로 찾음"),
        ("확인하지 못한 것", "; ".join(r["route"] for r in report.get("review", [])) or "-", "도구로 알 수 없음. AI 검토나 사람 검토 필요"),
    ]
    return [{"where": a, "result": b, "note": n.strip()} for a, b, n in rows]
