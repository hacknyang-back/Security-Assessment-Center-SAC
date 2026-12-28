"""v0.7.0: 앞 버전에서 넘어온 약점. 결함마다 두 쪽을 시험한다: 고치지 않은 것은 '재점검으로 확인됨'이 아니고, 정말 고친 것은 그대로 '재점검으로 확인됨'이다."""
import json
import random
import string
import subprocess
import sys
import time

import pytest

from prism import collect_cloud as CC, deps, mask as M, places, scan as S, tools
from prism.scan import Scan
from tests.helpers import word as WORD
from tests.test_api import home, project, web  # noqa: F401
from tests.test_real import run_scan
from tests.test_really_fixed import verdicts
from tests.test_scan import KEY, need_tools
from tests.test_seen import change, decide, listed, real  # noqa: F401

CONFIRMED, UNSURE = {"verified"}, {"incomparable"}
CHART = {"c/Chart.yaml": "apiVersion: v2\nname: c\nversion: 0.1.0\n",
         "c/templates/p.yaml": "apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\nspec:\n  containers:\n    - name: c\n      image: nginx:1.27\n      securityContext:\n        privileged: {{ .Values.pod.priv }}\n"}
OLD, NEW = {"c/values.yaml": "pod:\n  priv: true\n"}, {"c/values.yaml": "pod:\n  priv: false\n"}


# ---- 배포 명령의 JSON 값
@need_tools
@pytest.mark.parametrize("line,want", [
    ("helm upgrade c ./c --set-json 'pod={\"priv\":true}'", UNSURE),
    ("helm upgrade c ./c --set-json='pod.priv=true'", UNSURE),
    ("helm upgrade c ./c --set-json '{\"pod\": {\"priv\": true}}'", UNSURE),
    ("helm upgrade c ./c --set-json 'other={\"name\":\"x\"}'", CONFIRMED),
    ("helm upgrade c ./c --set-json 'pod={\"priv\":false}'", CONFIRMED)])
def test_values_given_as_json_on_the_command_line(tmp_path, line, want):
    out, _ = verdicts(tmp_path, "KSV-0017", {**CHART, **OLD}, {**NEW, "deploy.sh": line + "\n"})
    assert {x for x, _ in out} == want, out


# ---- 다른 폴더의 Compose로 옮긴 것
def service(name, more):
    return f"services:\n  {name}:\n    image: a:1\n{more}"


@need_tools
@pytest.mark.parametrize("rule,bad,var", [("compose-privileged", "    privileged: true\n", "    privileged: ${P}\n"), ("compose-docker-socket", "    volumes: ['/var/run/docker.sock:/s']\n", "    volumes: ['${SOCK}']\n")])
def test_a_service_moved_to_another_folder_is_not_fixed(tmp_path, rule, bad, var):
    (tmp_path / "a").mkdir(), (tmp_path / "b").mkdir(), (tmp_path / "c").mkdir()
    keep = "  web:\n    image: w:1\n"
    out, _ = verdicts(tmp_path / "a", rule, {"a/compose.yml": service("agent", bad) + keep}, {"a/compose.yml": "services:\n" + keep, "b/compose.yml": service("agent2", var)})
    assert {x for x, _ in out} == UNSURE, out
    out, _ = verdicts(tmp_path / "b", rule, {"a/compose.yml": service("agent", bad) + keep}, {"a/compose.yml": service("agent", "") + keep, "b/compose.yml": service("agent2", var)})
    assert {x for x, _ in out} == CONFIRMED, out  # 서비스는 그대로 있고 설정만 지웠다. 다른 폴더의 변수와는 상관없다
    out, _ = verdicts(tmp_path / "c", rule, {"a/compose.yml": service("agent", bad) + keep}, {"a/compose.yml": "services:\n" + keep, "b/compose.yml": service("agent2", "")})
    assert {x for x, _ in out} == CONFIRMED, out


# ---- 나누어 적은 비밀값
def key():
    return "ghp_" + "".join(random.SystemRandom().choice(string.ascii_letters + string.digits) for _ in range(36))


def left(tmp_path, first, then, plain=True):
    """first를 점검한 뒤 then으로 바꿔 다시 점검했을 때, 앞의 비밀값이 어떻게 되었는가. plain: Git이 없는 폴더."""
    from tests.test_really_fixed import secrets_of
    return secrets_of(tmp_path, "folder" if plain else "git", first, then)


@need_tools
@pytest.mark.parametrize("shape", ['a = "{0}"\nurl = f"{{a}}{1}"\n', "a = '{0}'\nurl = f'{{a}}{1}'\n", 'b = "{1}"\nurl = f"{0}{{b}}"\n', 'A="{0}"\nT="${{A}}{1}"\n', "const a = '{0}'\nconst t = `${{a}}{1}`\n", 'a = "{0}"\nt = "%s{1}" % a\n', 'a = "{0}"\nt = "{{}}{1}".format(a)\n'])
def test_a_secret_joined_through_a_variable_is_still_there(tmp_path, shape):
    k = key()
    rows = Scan(KEY).run_all(("folder", str(put(tmp_path / "r", {"a.py": f'token = "{k}"\n'}))), None)
    assert rows["secrets"]["source"]
    before = {t: ("github-pat", False) for t in rows["secrets"]["source"]}
    after = Scan(KEY, before=before).run_all(("folder", str(put(tmp_path / "s", {"a.py": shape.format(k[:20], k[20:])}))), None)
    assert after["secrets"]["source"] == rows["secrets"]["source"]
    clean = Scan(KEY, before=before).run_all(("folder", str(put(tmp_path / "t", {"a.py": shape.format(key()[:20], key()[20:])}))), None)
    assert not set(clean["secrets"]["source"]) & set(before)


def put(folder, files):
    for n, text in files.items():
        (folder / n).parent.mkdir(parents=True, exist_ok=True)
        (folder / n).write_bytes(text if isinstance(text, bytes) else text.encode())
    return folder


@need_tools
@pytest.mark.parametrize("around", ["x{}", "{}x", "pw{}", "{}yz", "v1{}end"])
def test_a_value_with_dashes_and_letters_stuck_to_it_is_still_there(tmp_path, around):
    r = random.SystemRandom()
    k = "-".join("".join(r.choice(string.ascii_lowercase + string.digits) for _ in range(9)) + "7a" for _ in range(3))
    first = Scan(KEY).run_all(("folder", str(put(tmp_path / "r", {"a.py": f'api_token = "{k}"\n'}))), None)
    assert (was := first["secrets"]["source"]), k
    before = {t: ("generic-api-key", False) for t in was}
    after = Scan(KEY, before=before).run_all(("folder", str(put(tmp_path / "s", {"note.txt": f"go {around.format(k)} now\n"}))), None)
    assert after["secrets"]["source"] == was
    clean = Scan(KEY, before=before).run_all(("folder", str(put(tmp_path / "t", {"note.txt": f"go {around.format(k[::-1])} now\n"}))), None)
    assert not set(clean["secrets"]["source"]) & set(before)


# ---- 큰 파일에서 점검기가 나누어 읽는 자리
@need_tools
@pytest.mark.parametrize("gap", [" ", "\n"])
def test_no_secret_is_lost_between_the_pieces_of_a_large_file(tmp_path, gap):
    keys = [key() for _ in range(6000)]
    out = Scan(KEY).run_all(("folder", str(put(tmp_path / "r", {"a.txt": gap.join(keys), "b.txt": "x\n"}))), None)
    lost = {S.tag(KEY, k) for k in keys} - set(out["secrets"]["source"])
    assert not lost, len(lost)
    if gap == "\n":
        rows = {f["secret"]: f["line"] for f in out["findings"] if f["area"] == "source" and f["rule"] == "github-pat"}
        assert all(rows[S.tag(KEY, k)] == n + 1 for n, k in enumerate(keys)) and len([f for f in out["findings"] if f["rule"] == "github-pat"]) == len(keys)  # 두 번 읽어도 한 번만 센다


# ---- 받아들인 뒤에 값이 나빠진 것
CFN = 'Parameters:\n  Port:\n    Type: Number\n    Default: {0}\n  Name:\n    Type: String\n    Default: {1}\nResources:\n  G:\n    Type: AWS::EC2::SecurityGroup\n    Properties:\n      GroupDescription: g\n      SecurityGroupIngress:\n        - IpProtocol: tcp\n          Description: d\n          FromPort: !Ref Port\n          ToPort: !Ref Port\n          CidrIp: 0.0.0.0/0\n'
HELPERS = {"c/Chart.yaml": CHART["c/Chart.yaml"], "c/templates/p.yaml": CHART["c/templates/p.yaml"].replace("{{ .Values.pod.priv }}", "true").replace("spec:\n", "spec:\n  volumes:\n    - name: h\n      hostPath:\n        path: {{ include \"c.path\" . }}\n")}
B602 = "import subprocess\n\n\ndef run(name):\n    cmd = {0}\n    subprocess.run(cmd, shell=True)\n"
WORSE = {
    "CloudFormation 파라미터의 기본값": ("AWS-0107", {"t.yaml": CFN.format(22, "a")}, {"t.yaml": CFN.format(3389, "a")}, {"t.yaml": CFN.format(22, "b")}),
    "Compose가 .env에서 가져오는 주소": ("compose-db-port-published", {"compose.yml": 'services:\n  db:\n    image: mysql:8\n    ports: ["${BIND}:3306:3306"]\n', ".env": "BIND=10.0.0.5\nA=1\n"}, {".env": "BIND=0.0.0.0\nA=1\n"}, {".env": "BIND=10.0.0.5\nA=2\n"}),
    "차트의 도우미를 거친 값": ("KSV-0023", {**HELPERS, "c/templates/_helpers.tpl": '{{- define "c.path" -}}\n/srv/data\n{{- end -}}\n{{- define "c.name" -}}\na\n{{- end -}}\n'},
                     {"c/templates/_helpers.tpl": '{{- define "c.path" -}}\n/\n{{- end -}}\n{{- define "c.name" -}}\na\n{{- end -}}\n'}, {"c/templates/_helpers.tpl": '{{- define "c.path" -}}\n/srv/data\n{{- end -}}\n{{- define "c.name" -}}\nb\n{{- end -}}\n'}),
    "윗줄에서 정한 명령": ("B602", {"a.py": B602.format('"ls " + name')}, {"a.py": B602.format('"rm -rf " + name')}, {"a.py": "import os\n" + B602.format('"ls " + name')}),
}


@need_tools
@pytest.mark.parametrize("name", WORSE)
def test_a_decision_is_asked_again_when_the_value_gets_worse(web, real, monkeypatch, tmp_path, name):  # noqa: F811
    rule, before, worse, other = WORSE[name]
    (tmp_path / "1").mkdir(), (tmp_path / "2").mkdir()
    for n, (after, want) in enumerate(((worse, "open"), (other, "accepted"))):
        P, (one, two, _) = project(web, f"shop{n}"), change(tmp_path / str(n + 1), before, after)
        run_scan(web, P, monkeypatch, one)
        x = next(iter(listed(web, P, rule).values()))
        decide(web, P, x, "accepted")
        run_scan(web, P, monkeypatch, two)
        now = [y["status"] for y in web("GET", f"{P}/findings?size=200")["rows"] if y["rule"] == rule]
        assert now == [want], (name, want, now)


# ---- 가리기
@pytest.mark.parametrize("text", ["<DB_PASS>{}</DB_PASS>", "--db_pass {}", "--db-pass={}", "KEYSTONE_PASS={}", "export AIRFLOW_PASS={}", "STANDBY_PASS: {}", "PROXY_PASS={}", "BY_PASS='{}'", "<proxyPass>{}</proxyPass>", "db_pass = \"{}\""])
def test_more_names_of_passwords_are_masked(text):
    v = "Zq" + WORD()
    assert v not in M.mask(text.format(v)), M.mask(text.format(v))


@pytest.mark.parametrize("text", ["first_pass = render(scene)", "proxy_pass http://app:8080;", "forward_pass(x, y)", "second_pass: true", "--single_pass fast", "bypass = enabled", "compass: north"])
def test_words_that_only_look_like_passwords_are_kept(text):
    assert M.mask(text) == text


# ---- 깨진 글자, 많은 토큰
@need_tools
def test_a_broken_character_does_not_lose_the_scan(web, real, monkeypatch, tmp_path):  # noqa: F811
    bad = 'services:\n  "a\\ud800b":\n    image: a:1\n    privileged: true\n  db:\n    image: mysql:8\n    ports: ["3306:3306"]\n'
    r = Scan(KEY).run_all(("folder", str(put(tmp_path / "r", {"compose.yml": bad}))), None)
    json.dumps(r, ensure_ascii=False).encode()
    P = project(web)
    run_scan(web, P, monkeypatch, r)
    rows = {x["rule"] for x in web("GET", f"{P}/findings?size=50")["rows"]}
    assert rows == {"compose-privileged", "compose-db-port-published"} or r["areas"]["rules"]["status"] == "partial"


def test_many_secrets_that_start_alike_are_removed_quickly():
    s = Scan(KEY)
    r = random.Random(3)
    s.raw = {"ghp_Ab" + "".join(r.choice(string.ascii_letters) for _ in range(20 + n % 1500)) for n in range(4000)}
    texts = [" ".join(["ghp_Ab" + "".join(r.choice(string.ascii_letters) for _ in range(30)) for _ in range(20)] + [x]) for x in sorted(s.raw)]
    s.findings = [{"message": x} for x in texts]
    t = time.process_time()
    s.scrub()
    assert time.process_time() - t < 6
    assert all(f["message"].endswith(" ***") and f["message"].count("***") == 1 for f in s.findings)


def test_the_longest_secret_is_removed_first():
    s = Scan(KEY)
    s.raw = {"abcdef123", "abcdef123456", "zzzzzz"}
    s.findings = [{"message": "abcdef1234567 abcdef123x zzzzzzz abcde"}]
    s.scrub()
    assert s.findings[0]["message"] == "***7 ***x ***z abcde"


# ---- 의존성을 적는 다른 자리
@pytest.mark.parametrize("text", ['[tool.tox]\nlegacy_tox_ini = """\n[testenv]\ndeps =\n    flask==0.5\n"""\n', '[tool.tox.env_run_base]\ndeps = ["flask==0.5"]\n', '[tool.hatch.envs.default]\ndependencies = ["flask==0.5"]\n', '[tool.hatch.envs.t]\nextra-dependencies = ["flask==0.5"]\n'])
def test_packages_in_tox_and_hatch_settings_are_seen(text):
    files = {"pyproject.toml": '[project]\nname = "a"\n' + text}
    got = deps.gaps(files, files.get, {})
    assert any("flask" in (g["names"] or ["flask"]) for g in got), got


@pytest.mark.parametrize("text", ['[tool.tox]\nenvlist = ["a"]\n', '[tool.hatch.version]\npath = "a.py"\n', "[tool.black]\nline-length = 9\n"])
def test_settings_without_packages_are_not_gaps(text):
    files = {"pyproject.toml": '[project]\nname = "a"\n' + text}
    assert deps.gaps(files, files.get, {}) == []


def test_odd_setup_files_are_read_quickly():
    t = time.process_time()
    assert deps.wants("setup.cfg", "a" * 200_000 + "\n[options]\ninstall_requires =\n    flask\n")
    assert not deps.wants("setup.py", "x" * 200_000 + "\nsetup(python_requires='>=3', install_requires=[])\n")
    assert time.process_time() - t < 2


# ---- 이상하게 많은 이름
def test_many_names_on_a_deploy_command_are_read_quickly():
    n = 20_000
    files = {"c/Chart.yaml": "name: c\n", "c/values.yaml": "a:\n" + "".join(f"  k{i}: 1\n" for i in range(n)), "c/templates/p.yaml": "".join(f"x{i}: {{{{ .Values.a.k{i} }}}}\n" for i in range(n)),
             "d.sh": "helm upgrade c c " + " ".join(f"--set a.k{i}=2" for i in range(n)) + "\n"}
    t = time.process_time()
    told = places.orders(files, files.get)[1]
    out = places.chosen(files, files.get, {"c"}, told)
    assert len(told) == n and sum(out.values()) == n and time.process_time() - t < 20


# ---- 클라우드 수집기
def test_a_private_range_left_open_is_not_called_closed():
    peer = lambda *holes: {"ipBlock": {"cidr": "0.0.0.0/0", "except": list(holes)}}  # noqa: E731
    assert CC.everybody(peer("10.0.0.0/8")) is None  # 파드가 다른 대역에 있을 수 있다
    assert CC.everybody(peer("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")) is False
    assert CC.everybody(peer("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")) is False
    assert CC.everybody(peer()) is True and CC.everybody(peer("169.254.169.254/32")) is True


@pytest.mark.parametrize("windows", [True, False])
def test_the_collector_does_not_run_a_program_from_the_current_folder(tmp_path, monkeypatch, windows):
    here, bin_ = tmp_path / "here", tmp_path / "bin"
    here.mkdir(), bin_.mkdir()
    name = "aws.exe" if windows else "aws"
    for d in (here, bin_):
        (d / name).write_text("#!/bin/sh\necho '{}'\n")
        (d / name).chmod(0o755)
    monkeypatch.chdir(here)
    monkeypatch.setenv("PATHEXT", ".EXE;.CMD")
    for path, want in (([".", "", str(here), str(bin_)], str(bin_ / name)), ([str(here)], None)):
        monkeypatch.setenv("PATH", CC.os.pathsep.join(path))
        assert CC.program.__wrapped__("aws", windows) == want


# ---- 서버가 갑자기 꺼져도 끝나는 것
@pytest.mark.parametrize("module", ["context", "deps", "places", "rules", "odd", "image", "importer", "sarif"])
def test_every_reader_has_its_own_limits(module):
    text = (S.Path(S.__file__).with_name(module + ".py")).read_text()
    if "__main__" in text:
        assert "RLIMIT_CPU" in text and "RLIMIT_AS" in text, module


def test_a_program_stops_when_the_server_is_killed(tmp_path):
    mark = "prism-orphan-" + WORD()
    code = f"import sys; sys.path.insert(0, {str(S.Path(S.__file__).parents[1])!r}); from prism import tools; tools.run([sys.executable, '-c', 'import time; time.sleep(60) # {mark}'], timeout=60)"
    p = subprocess.Popen([sys.executable, "-c", code])
    from tests.test_server import _procs
    until = time.monotonic() + 15
    while len(_procs(mark)) < 2 and time.monotonic() < until:
        time.sleep(0.1)
    assert len(_procs(mark)) == 2
    p.kill()
    p.wait()
    time.sleep(1)
    assert not _procs(mark)


from tests.test_outside import rows as found_by  # noqa: E402


# ---- 다른 도구의 결과: 폴더 이름만 같은 두 서비스
def sarif_of(*rows):
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "semgrep", "rules": []}}, "invocations": [{"executionSuccessful": True}], "results": [
        {"ruleId": rule, "message": {"text": f"문제 {rule}"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": file}, "region": {"startLine": line}}}]} for rule, file, line in rows]}]}).encode()


@pytest.mark.parametrize("folder,want", [("src", "unknown"), ("app", "unknown"), ("billing/invoices", "gone")])
def test_two_services_that_both_use_src_are_not_one(web, folder, want):  # noqa: F811
    P = project(web)
    for rows in ((("sql", f"{folder}/a.py", 3), ("exec", f"{folder}/b.py", 9)), (("xss", f"{folder}/z.py", 5),)):
        web("POST", f"{P}/outside", files={"file": ("r.sarif", sarif_of(*rows))}, data={"save": "true"})
    assert {x["state"] for x in found_by(web, P) if x["rule"] in ("sql", "exec")} == {want}


def test_the_old_file_is_rewritten_even_if_the_first_start_was_cut(tmp_path, monkeypatch):
    """올리면서 가린 원문이 파일의 빈 곳에 남지 않게 새로 적는 일. 중간에 꺼졌으면 다음에 시작할 때 한다."""
    from prism import config, db
    monkeypatch.setattr(config, "HOME", tmp_path)
    db.reset()
    db.migrate()
    db.reset()
    import sqlite3
    c = sqlite3.connect(tmp_path / "prism.db")
    c.execute("CREATE TABLE junk (x)")
    c.execute("INSERT INTO junk VALUES (?)", ("LEFTOVER" * 5000,))
    c.commit()
    c.execute("PRAGMA secure_delete=OFF")
    c.execute("DROP TABLE junk")
    c.commit()
    c.close()
    assert b"LEFTOVER" in (tmp_path / "prism.db").read_bytes()
    (tmp_path / "rewrite.todo").touch()
    db.migrate()
    db.reset()
    assert b"LEFTOVER" not in (tmp_path / "prism.db").read_bytes() and not (tmp_path / "rewrite.todo").exists()


@need_tools
def test_a_large_file_in_the_history_is_read_whole(tmp_path):
    from tests.test_review import new_repo
    keys = [key() for _ in range(6000)]
    out = Scan(KEY).run_all(("folder", str(new_repo(tmp_path / "r", {"a.txt": " ".join(keys)}))), None)
    assert not {S.tag(KEY, k) for k in keys} - set(out["secrets"]["history"])


# ---- 때에 따라 틀리던 시험이 알려 준 것: 값이 null로 끝나거나 안에 false가 있으면 Gitleaks가 말없이 버렸다(허용 목록의 ^true|false|null$)
@need_tools
def test_a_secret_that_happens_to_spell_null_is_still_a_secret(tmp_path):
    from tests.test_review import new_repo
    keys = ["ghp_" + x for x in ("5YPmMZ6q7NR1pSoMnwEipqNlKGSDuTaENuLL", "a81Fk2false9QwLm3Zx7Vb5Nc1Rt8Yp4Hs6J", "truE8kQ2mZx7Vb5Nc1Rt8Yp4Hs6Ja81Fk29a")]
    files = {f"a{n}.py": f'token = "{k}"\n' for n, k in enumerate(keys)} | {"b.py": "token = None\npassword = 'null'\napi_key = 'false'\nsecret_key = 'true'\napi_token = \"\"\n"}
    out = Scan(KEY).run_all(("folder", str(new_repo(tmp_path / "r", files))), None)
    assert {S.tag(KEY, k) for k in keys} == set(out["secrets"]["source"]) == set(out["secrets"]["history"])


# ---- 정답지로 드러난 것: 기호가 든 비밀번호와 접속 주소의 비밀번호는 Gitleaks의 기본 규칙이 보지 않는다
LETTERS = lambda n: "".join(random.sample("bcdfghjkmnpqrswzBCDFGHJKLMNPQRSWZ", n))  # noqa: E731. 모음과 t, v, x를 뺀다: 우연히 date, pack 같은 낱말이 들면 Gitleaks가 비밀값으로 보지 않는다(TO_VERIFY.md)
PW = ["Tr!" + LETTERS(6) + "7", "h" + LETTERS(7) + "#2x", LETTERS(5) + "9@" + LETTERS(5) + "%" + LETTERS(3)]  # 지어낸 값
SPOTS = {"a.py": 'db_password = "{}"\n', "b/.env": "DEBUG=1\nDB_PASSWORD={}\n", "c.properties": "spring.datasource.password={}\n", "d.yml": "db:\n  user: app\n  password: {}   # 운영\n", "e.yaml": 'admin_pass: "{}"\n',
         "f.tfvars": 'db_password = "{}"\n', "g.json": '{{"smtp": {{"passwd": "{}"}}}}\n', "h.js": "const opt = {{ user: 'a', password: '{}' }}\n", "i.ini": "[db]\npwd = {}\n", "j.sh": "export ADMIN_PASSWORD='{}'\n"}


@need_tools
@pytest.mark.parametrize("pw", PW, ids=["느낌표", "샵", "골뱅이"])
def test_passwords_with_symbols_are_found(tmp_path, pw):
    from tests.test_review import new_repo
    out = Scan(KEY).run_all(("folder", str(new_repo(tmp_path / "r", {f: t.format(pw) for f, t in SPOTS.items()}))), None)
    got = [(f["file"], f["secret"]) for f in out["findings"] if f["area"] == "source"]
    assert sorted(got) == sorted((f, S.tag(KEY, pw)) for f in SPOTS)  # 자리마다 하나씩. 두 규칙이 겹쳐 두 번 적지 않는다
    assert pw not in json.dumps(out, ensure_ascii=False, default=str)


@need_tools
def test_passwords_in_addresses_are_found(tmp_path):
    from tests.test_review import new_repo
    a, b, c = LETTERS(14) + "8", "x4" + LETTERS(8) + "%40" + LETTERS(3), LETTERS(9) + "5"
    files = {"a.py": f'URL = "postgresql://app:{a}@db.internal:5432/shop"\n', "b/.env": f"REDIS_URL=redis://:{b}@cache:6379/0\n", "c.yaml": f"url: amqps://job:{c}@mq.example.net/v\n"}
    out = Scan(KEY).run_all(("folder", str(new_repo(tmp_path / "r", files))), None)
    assert {(f["file"], f["secret"]) for f in out["findings"] if f["area"] == "source"} == {(f, S.tag(KEY, x)) for f, x in zip(files, (a, b, c))}
    assert not any(x in json.dumps(out, ensure_ascii=False, default=str) for x in (a, b, c))


@need_tools
def test_things_that_only_stand_where_a_password_would_are_not_secrets(tmp_path):
    from tests.test_review import new_repo
    files = {"a.py": 'password = os.environ["DB_PASSWORD_1"]\npassword = get_pass("db#1", 2)\nlabel = {"password": "비밀번호 8자 이상!"}\nPASSWORD_RE = "^(?=.*[0-9])[A-Za-z!@#]{8,}$"\npassword = "{0}!{1}"\npw_hash = "$2b$12$abcdefghijklmnopqrstuv"\npassword = f"{user}#{n1}"\n',
             "b/.env.example": "DB_PASSWORD=<your-password-1>\nDB_PASSWORD=${DB_PASSWORD:?1}\nDB_PASSWORD=change-me!1\n", "c.yml": "password: !Ref DbPassword1\npassword: ${{ secrets.DB_PASSWORD_1 }}\npassword: '{{ vault_password_1 }}'\npassword_file: /run/secrets/db#1\npassword: *pw1\npassword_policy: min=8,max=64!\n",
             "d.properties": "password=${DB_PASSWORD1:}\npassword=ENC(a8Fk2+Qw/9=)\npassword.reset.url=https://example.com/reset?x=1\n", "e.md": "postgres://user:password@localhost:5432/db\npostgresql://USER:${PASS1}@host/db\nhttps://user:<password1>@example.com\nredis://:%s@h1:6379\n",
             "f.js": "const passwordInput = document.querySelector('#password1')\nconst t = { password: 'Password must have 1 digit!' }\nconst u = `mongodb://${user1}:${pass1}@${host1}/x`\n", "g.py": 'password_url = "https://a.example/x?y=1&z=2"\npassword = "user1@example.com"\nPASS_ENV = "$DB_PASS1!"\n',
             "h.tf": 'password = var.db_password["a1"]\npassword = random_password.db1.result\n', "i.sh": 'DB_PASSWORD="$(cat /run/secrets/db1)"\nDB_PASSWORD="${1:-}!"\n'}
    out = Scan(KEY).run_all(("folder", str(new_repo(tmp_path / "r", files))), None)
    assert [(f["file"], f["line"], f["rule"]) for f in out["findings"] if f["area"] == "source"] == []


@need_tools
def test_a_password_with_symbols_is_confirmed_when_fixed_and_not_when_moved(tmp_path):
    bad, made = {"a.py": f'db_password = "{PW[0]}"\n'}, lambda p: (p.mkdir(), p)[1]
    assert {x for x, _ in verdicts(made(tmp_path / "1"), "prism-password", bad, {"a.py": 'import os\ndb_password = os.environ["DB_PASSWORD"]\n'})[0]} == CONFIRMED | {"remains"}  # 지금의 파일에서는 고쳐졌고, Git 이력에는 남아 있다
    assert "verified" not in {x for x, _ in verdicts(made(tmp_path / "2"), "prism-password", bad, {"a.py": f'note = "{PW[0]}"\n'})[0]}


# ---- 노트북과 JSON 안의 코드: 값이 \"로 끝나면 Gitleaks의 규칙 절반이 끝으로 보지 않고 버렸다
@need_tools
def test_secrets_in_notebooks_and_escaped_text_are_found(tmp_path):
    from tests.test_review import new_repo
    keys = {"stripe": "sk_live_" + LETTERS(24), "sendgrid": "SG." + LETTERS(22) + "." + LETTERS(30) + LETTERS(13), "google": "AIza" + LETTERS(17) + "7" + LETTERS(17), "generic": LETTERS(12) + "42" + LETTERS(12), "symbols": "Tr!" + LETTERS(8) + "7"}
    cell = {"cells": [{"cell_type": "code", "source": [f'api_token = "{v}"\n' if k != "symbols" else f'db_password = "{v}"\n' for k, v in keys.items()]}], "nbformat": 4, "nbformat_minor": 5, "metadata": {}}
    files = {"a.ipynb": json.dumps(cell, indent=1), "b.json": json.dumps({"script": f"api_key = '{keys['generic']}'; run(\"{keys['stripe']}\")"}), "c.json": json.dumps({"text": 'token = "\\nnot a secret at all 12345678"', "m": 'password = \"\" + input1'})}
    out = Scan(KEY).run_all(("folder", str(new_repo(tmp_path / "r", files))), None)
    got = {(f["file"], f["secret"]) for f in out["findings"] if f["area"] == "source"}
    assert got == {("a.ipynb", S.tag(KEY, v)) for v in keys.values()} | {("b.json", S.tag(KEY, keys[k])) for k in ("generic", "stripe")}


@need_tools
def test_passwords_in_connection_strings_and_netrc_are_found(tmp_path):
    from tests.test_review import new_repo
    a, b, c = "Tr!" + LETTERS(8) + "7", LETTERS(12) + "4", "q7" + LETTERS(9)
    files = {"a.json": json.dumps({"ConnectionStrings": {"Shop": f"Server=db.internal;Database=shop;User Id=app;Password={a};Encrypt=true"}}), "b.config": f'<add name="x" connectionString="Server=db;Uid=app;Pwd={b}" />\n',
             "c/.netrc": f"machine git.example.com\n  login deploy\n  password {c}\n", "d.json": '{"a": "Server=db;User Id=app;Password=${DB_PASS1};x=1", "b": "Server=db;Password=<your-pass-1>;", "c": "Server=db;Password={0};"}\n', "e/.netrc": "machine a login b password <token1>\n"}
    files["a.json"] = files["a.json"][:-2] + f', "Two": "Server=db;Database=x;Password={(two := LETTERS(9) + '1' + LETTERS(9))};"}}}}'  # 기본 규칙도 보는 모양. 한 번만 적는다
    out = Scan(KEY).run_all(("folder", str(new_repo(tmp_path / "r", files))), None)
    assert sorted((f["file"], f["secret"]) for f in out["findings"] if f["area"] == "source") == sorted((f, S.tag(KEY, x)) for f, x in [("a.json", a), ("a.json", two), ("b.config", b), ("c/.netrc", c)])


@need_tools
def test_a_publishable_key_is_not_a_secret(tmp_path):
    from tests.test_review import new_repo
    w, x = LETTERS(20) + "4821", LETTERS(20) + "9317"
    out = Scan(KEY).run_all(("folder", str(new_repo(tmp_path / "r", {"a.js": f"export const publishable_api_key = 'pk_live_{w}'\n", "b.js": f"const key = 'sk_live_{x}'\n"}))), None)
    fs = {f["file"]: f["aside"] for f in out["findings"] if f["area"] == "source"}
    assert "공개용" in fs["a.js"] and fs["b.js"] is None and out["secrets"]["source"] == [S.tag(KEY, "sk_live_" + x)]


@pytest.mark.parametrize("env,want", [("      - POSTGRES_PASSWORD=postgres", 1), ("      MYSQL_PASSWORD: mysql", 1), ("      RABBITMQ_DEFAULT_PASSWORD: guest", 1), ("      MARIADB_PASSWORD: Tr9kQm2xVb7", 0), ("      PASSWORD_HOST: postgres.internal", 0), ("      - POSTGRES_PASSWORD=${PW:?}", 0)])
def test_the_password_an_image_starts_with_is_weak(tmp_path, env, want):
    from prism import rules
    (tmp_path / "compose.yml").write_text("services:\n  db:\n    image: a:1\n    environment:\n" + env + "\n")
    assert sum(x["rule"] == "compose-default-password" for x in rules.run(str(tmp_path))[0]) == want
