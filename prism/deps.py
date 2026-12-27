"""점검기(Trivy)가 말없이 건너뛴 의존성을 찾는다. Trivy는 버전을 알 수 없는 줄, 모르는 파일, 깨진 파일을 오류 없이 지나간다.
그래서 의존성을 적는 파일을 직접 세고, 점검기가 실제로 읽은 패키지와 견준다. 남는 것은 '확인 못 함'이다. 의존성이 없다고 단정할 수 있을 때만 뺀다.
대상의 파일을 읽으므로 서버 밖의 프로세스로 실행한다(scan.py): python deps.py 폴더 [점검기가 읽은 것.json]"""
import functools
import json
import os
import re
import resource
import sys
import tomllib
from pathlib import Path, PurePosixPath

MAX_BYTES = 10 << 20

NPM = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"}
PIP = {"poetry.lock", "uv.lock", "pdm.lock", "pylock.toml"}
NUGET = {"packages.lock.json"}
GRADLE = {"gradle.lockfile", "buildscript-gradle.lockfile"}
# 쓰고 싶은 패키지를 적는 파일: 종류, 실제 버전이 적히는 잠금 파일
MANIFEST = {"package.json": ("npm", NPM), "Cargo.toml": ("cargo", {"Cargo.lock"}), "Pipfile": ("pip", {"Pipfile.lock"}), "pyproject.toml": ("pip", PIP), "setup.py": ("pip", PIP), "setup.cfg": ("pip", PIP),
            "Gemfile": ("gem", {"Gemfile.lock"}), "composer.json": ("composer", {"composer.lock"}), "build.gradle": ("java", GRADLE), "build.gradle.kts": ("java", GRADLE),
            "pubspec.yaml": ("dart", {"pubspec.lock"}), "Package.swift": ("swift", {"Package.resolved"}), "Podfile": ("pod", {"Podfile.lock"}), "mix.exs": ("mix", {"mix.lock"}),
            "conanfile.txt": ("conan", {"conan.lock"}), "conanfile.py": ("conan", {"conan.lock"})}
# 이름이 정해져 있지 않은 것: NuGet의 프로젝트, 루비의 gemspec, app.gradle 같은 Gradle 파일, environment-dev.yml 같은 conda 파일
PROJECT = re.compile(r".*\.(?:cs|fs|vb)proj")
KINDS = ((PROJECT, "nuget", NUGET, r"<PackageReference\s"), (re.compile(r".*\.gemspec"), "gem", {"Gemfile.lock"}, r"add_(?:\w+_)?dependency"), (re.compile(r".*\.gradle(?:\.kts)?"), "java", GRADLE, r"\bdependencies\b"),
         (re.compile(r"(?i)(?:environment|conda)[\w.-]*\.ya?ml"), "pip", set(), r"(?m)^dependencies:"))
DOCKERFILE = re.compile(r"(?i)(?:.*/)?(?:(?:dockerfile|containerfile)(?:[._-][^/]*)?|[^/]*\.(?:dockerfile|containerfile))")
SET = r"(?:[ \t]+-[^\s;&|]+(?:[ \t]+(?!(?:install|add|i|pip|tool|global)[ \t])[^-\s;&|][^\s;&|]*)?){0,8}"  # 명령 앞에 적는 옵션(pip --no-cache-dir install)
INSTALL = re.compile(rf"\b(?:(?:pip[\d.]*|pipx|npm|gem){SET}[ \t]+(?:install|add|i)|uv{SET}[ \t]+(?:add|(?:pip|tool){SET}[ \t]+install)|(?:pnpm|yarn|poetry|pdm){SET}(?:[ \t]+global{SET})?[ \t]+add)[ \t]+([^\n;&|]*)")
EXEC = re.compile(r"(?im)^([ \t]*RUN[ \t]+(?:--\S+[ \t]+)*)(\[.*\])[ \t]*$")  # RUN ["pip", "install", "flask"]
VALUED = {"-r", "--requirement", "-c", "--constraint", "-t", "--target", "-i", "--index-url", "--extra-index-url", "--find-links", "--prefix", "--root", "--trusted-host", "--python", "--platform", "--registry", "--version", "--cache-dir", "--timeout", "--retries",
          "--group", "-G", "--index", "--default-index", "--filter", "--dir", "--python-version", "--with", "--proxy"}
PLAIN = {"-U", "--upgrade", "--no-cache-dir", "--no-cache", "--user", "-q", "--quiet", "-v", "--pre", "--no-deps", "--no-input", "--break-system-packages", "--require-hashes", "--force-reinstall", "--ignore-installed", "-I", "--disable-pip-version-check",
         "--prefer-binary", "--no-warn-script-location", "--no-build-isolation", "--compile", "--no-compile", "-g", "--global", "-D", "--save-dev", "-S", "--save", "-E", "--save-exact", "-P", "--save-prod", "--no-save", "--production", "--unsafe-perm", "-f", "--force",
         "--no-audit", "--no-fund", "--no-optional", "--legacy-peer-deps", "--ignore-scripts", "--silent", "-s", "--no-document", "-N", "--no-update-notifier", "--frozen-lockfile", "--exact", "--dev", "--system", "--frozen", "--locked", "--no-sync", "-W", "-w", "--workspace-root"}  # 뒤에 값이 오지 않는 옵션
# 버전까지 스스로 적는 파일: 종류
OWN = {**{x: kind for kind, locks in MANIFEST.values() for x in locks}, "go.mod": "go", "pom.xml": "java", "packages.config": "nuget", "Directory.Packages.props": "nuget",
       "environment.yml": "pip", "environment.yaml": "pip", **dict.fromkeys(NUGET, "nuget")}
REQUIREMENTS = re.compile(r"(?i)(?:.*/)?(?:[^/]*requirements[^/]*|requirements/[^/]*)\.(?:txt|in|lock|pip)")
PATTERNS = (r"(?i)(^|/)[^/]*requirements[^/]*\.(txt|lock|pip)$", r"(?i)(^|/)requirements/[^/]*\.(txt|lock|pip)$")  # Trivy는 이름이 꼭 requirements.txt인 것만 본다
PINNED = re.compile(r"\(?={2,3}\s*[\w.!+-]+\s*\)?\s*(?:;|--|$)")
# 이 글자가 없으면 의존성이 없는 파일이다. 여기에 없는 이름은 내용이 있으면 의존성이 있다고 본다
SIGN = {"Gemfile": r"(?m)^[ \t]*(?:gem|gemspec)\b", "setup.py": r"requires", "setup.cfg": r"requires", "build.gradle": r"\bdependencies\b", "build.gradle.kts": r"\bdependencies\b", "go.mod": r"(?m)^[ \t]*require\b",
        "pom.xml": r"<dependency>", "packages.config": r"<package\s", "Directory.Packages.props": r"<PackageVersion\s", "Cargo.lock": r"(?m)^source\s*=", "uv.lock": r"source\s*=\s*\{\s*(?:registry|git|url|path)",
        "poetry.lock": r"\[\[package\]\]", "pdm.lock": r"\[\[package\]\]", "pylock.toml": r"\[\[packages\]\]", "Gemfile.lock": r"(?m)^    \S", "yarn.lock": r"(?m)^[^#\s]", "pnpm-lock.yaml": r"(?m)^(?:packages|snapshots):(?!\s*\{\s*\})",
        "gradle.lockfile": r"(?m)^(?!#|empty=)\S+=", "buildscript-gradle.lockfile": r"(?m)^(?!#|empty=)\S+=", "environment.yml": r"(?m)^dependencies:", "environment.yaml": r"(?m)^dependencies:"}


def norm(name):
    """패키지 이름을 견줄 모양으로. pip은 대소문자와 -_.를 구분하지 않는다."""
    return re.sub(r"[-_.]+", "-", str(name)).lower()


VERSION = re.compile(r"v?\d[\w.+!~:-]{0,80}")  # 버전의 자리에 주소를 통째로 적는 잠금 파일이 있다(npm의 git+https://아이디:비밀번호@…)


def name_like(name):
    """패키지의 이름으로 보이는가. 이름 자리에 주소와 비밀번호가 들어 있는 잠금 파일이 있다(https://bot:비밀번호@…)."""
    return isinstance(name, str) and bool(re.fullmatch(r"@?[A-Za-z0-9_][^\s@\"'<>=]{0,200}", name)) and "://" not in name and not name.startswith(("http:", "https:", "git:", "git+", "ssh:"))


def ecosystem(rel):
    name = PurePosixPath(str(rel)).name
    return "pip" if REQUIREMENTS.fullmatch(str(rel)) else MANIFEST[name][0] if name in MANIFEST else OWN.get(name) or next((k[1] for k in KINDS if k[0].fullmatch(name)), None)


NOTE = re.compile(r"""("(?:\\.|[^"\\\n])*+"?|'[^'\n]*+'?)|(?:(?<=[ \t])|^)#[^\n]*""", re.M)  # 따옴표 안의 #는 주석이 아니다: sed 's/ #deb/deb/'


def installs(text, maybe=None):
    """Dockerfile에서 이름을 적어 바로 설치하는 패키지. 모르는 옵션의 뒤에는 값(비밀번호일 수도 있다)이 올 수 있어 이름을 옮겨 적지 않는다. maybe에 따로 모은다."""
    def flat(m):
        try:
            return m[1] + " ".join(json.loads(m[2]))
        except (ValueError, TypeError, RecursionError):
            return m[0]
    out = []
    for m in INSTALL.finditer(EXEC.sub(flat, re.sub(r"\\\r?\n", " ", NOTE.sub(lambda m: m[1] or "", re.sub(r"(?m)^[ \t]*#.*\n", "", text))))):
        words, skip = m[1].split(), False
        for w in words[:500]:
            w = w.strip("\"'")
            if w.startswith("-"):
                skip = w in VALUED or "=" not in w and w not in PLAIN and "?"
            elif skip:
                out += ["읽을 수 없는 줄"] * (skip == "?")
                if skip == "?" and maybe is not None and (name := re.match(r"@?[A-Za-z0-9][\w./-]*", w)):
                    maybe.append(name[0][:100])
                skip = False
            elif (name := re.match(r"@?[A-Za-z0-9][\w./-]*", w)) and not re.match(r"[./~$]|.*(?:://|\.(?:whl|tgz|gz|zip)$)", w) and name[0] not in ("pip", "setuptools", "wheel"):
                out.append(name[0][:100])
    return out


SCRIPT = re.compile(r"(?i)(?:.*/)?(?:[^/]+\.(?:sh|bash|ps1|bat|cmd|ya?ml)|makefile|justfile|jenkinsfile|vagrantfile)")
ANSIBLE = re.compile(r"(?m)^([ \t]*)(?:-[ \t]*)?(?:ansible\.builtin\.|community\.general\.)?(?:pip|npm|gem):[ \t]*\n((?:\1[ \t]+[^\n]*(?:\n|\Z))+)")


def scattered(rel, body, maybe=None):
    """의존성 파일이 아닌 곳에 적은 패키지: 셸과 워크플로의 설치 명령, Ansible의 pip, tox.ini, noxfile.py, 파이썬 스크립트의 머리말(PEP 723). 취약한 패키지를 이리로 옮긴 것은 고친 것이 아니다."""
    name, out = PurePosixPath(rel).name, []
    if SCRIPT.fullmatch(rel) and re.search(r"\b(?:install|add|i)\b", body):
        out += installs(body, maybe)
    if name.endswith((".yml", ".yaml")):
        for m in ANSIBLE.finditer(body):
            for v in re.findall(r"(?m)^[ \t]*name:([^\n]*(?:\n[ \t]*-[ \t][^\n]*)*)", m[2]):
                out += ["읽을 수 없는 줄"] if "{{" in v else [x[0][:100] for w in re.split(r"[\s,\[\]\"']+", v) if (x := re.match(r"@?[A-Za-z][\w./-]*", w))]
    if name == "tox.ini":
        for v in re.findall(r"(?m)^deps[ \t]*=([^\n]*(?:\n[ \t]+[^\n]*)*)", body):
            pinned, loose, *_ = required(re.sub(r"(?m)^[ \t]*[\w.,{}!-]+:[ \t]+", "", v))
            out += pinned + loose
    elif name == "noxfile.py":
        out += [x[0][:100] for v in re.findall(r"\.install\(([^()]{0,4000})\)", body) for w in re.findall(r"[\"']([^\"'\n]+)[\"']", v) if (x := re.match(r"[A-Za-z][\w.-]*", w)) and not w.endswith((".txt", ".lock"))]
    elif name == "pyproject.toml" and ("tox" in body or "hatch" in body):  # 시험과 도구의 환경에 따로 적은 패키지
        try:
            tool, rows, todo = tomllib.loads(body).get("tool") or {}, [], []
            tox, hatch = tool.get("tox") or {}, tool.get("hatch") or {}
            out += scattered("tox.ini", str(tox.get("legacy_tox_ini") or ""))
            todo += [tox.get("env_run_base"), *(tox.get("env") or {}).values(), *(hatch.get("envs") or {}).values()]
            for x in todo:
                rows += [y for k in ("deps", "dependencies", "extra-dependencies") for y in (x or {}).get(k) or []]
            pinned, loose, *_ = required("\n".join(x for x in rows if isinstance(x, str)))
            out += pinned + loose
        except (ValueError, TypeError, AttributeError, RecursionError):
            out.append("읽을 수 없는 줄")
    if name.endswith(".py") and "# /// script" in body:
        for v in re.findall(r"(?m)^# /// script[ \t]*\n((?:#(?! ///)[^\n]*\n)*)", body):
            try:
                pinned, loose, *_ = required("\n".join(map(str, tomllib.loads(re.sub(r"(?m)^# ?", "", v)).get("dependencies") or [])))
                out += pinned + loose
            except (ValueError, TypeError, RecursionError):
                out.append("읽을 수 없는 줄")
    return out


def required(text):
    """requirements 파일의 내용: 버전이 하나로 정해진 이름, 정해지지 않은 이름, 가리키는 다른 파일, 저장소·폴더·주소에서 바로 설치하는 줄의 수, 의존성으로 보이지 않는 줄의 수."""
    pinned, loose, refs, direct, odd = [], [], [], 0, 0
    for line in re.sub(r"\\\r?\n", " ", text).splitlines():
        line = " ".join(re.sub(r"(^|\s)#.*", "", line).split()).strip("\"'")  # 빈칸이 아주 긴 줄에서 식이 오래 걸리지 않게 줄인다
        m = re.match(r"([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*(.*)", line)
        if not line or re.fullmatch(r"(?:-e\s*|--editable[\s=]+)?\.(?:\[[^\]]*\])?", line):
            continue  # 이 프로젝트 자신(-e .)의 의존성은 pyproject.toml이나 setup.py에서 본다
        if ref := re.match(r"(?:-r|-c|--requirement|--constraint)[\s=]*(\S+)", line):
            refs.append(ref[1])
        elif re.match(r"(?:-e|--editable)\b|[./~]|[A-Za-z][\w+.-]*:|[\w.-]+[/\\]", line):
            direct += 1  # 주소에 비밀번호가 들어 있을 수 있어 줄을 그대로 옮기지 않는다
        elif line.startswith("-"):
            continue  # --index-url 같은 설정
        elif m and PINNED.match(m[2]):
            pinned.append(m[1][:100])
        else:
            odd += not m or bool(m[2]) and not re.match(r"[=<>~!;@(]|--", m[2])
            loose.append(m[1][:100] if m else "읽을 수 없는 줄")
    return pinned, loose, refs, direct, odd


def wants(name, text):
    """다른 패키지를 쓴다고 적은 파일인가. 읽지 못하거나 모르는 모양이면 그렇다고 본다."""
    if "<<<<<<< " in text:  # 병합하다 남은 표시. 점검기가 읽지 못한다
        return True
    try:
        if name in ("package.json", "composer.json"):
            doc = json.loads(text)
            return any(doc.get(k) for k in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "workspaces", "require", "require-dev"))
        if name in ("package-lock.json", "npm-shrinkwrap.json"):
            doc = json.loads(text)
            return bool(set(doc.get("packages") or {}) - {""} or doc.get("dependencies"))
        if name == "composer.lock":
            doc = json.loads(text)
            return bool(doc.get("packages") or doc.get("packages-dev"))
        if name in ("Pipfile", "Cargo.toml"):
            doc = tomllib.loads(text)
            keys = ("dependencies", "dev-dependencies", "build-dependencies", "packages", "dev-packages")
            return any(doc.get(k) for k in (*keys, "workspace")) or any(t.get(k) for t in (doc.get("target") or {}).values() for k in keys)
        if name == "pyproject.toml":
            doc = tomllib.loads(text)
            pro, tool = doc.get("project") or {}, doc.get("tool") or {}
            poetry = tool.get("poetry") or {}
            return bool(pro.get("dependencies") or pro.get("optional-dependencies") or doc.get("dependency-groups") or set(poetry.get("dependencies") or {}) - {"python"} or poetry.get("dev-dependencies")
                        or any(g.get("dependencies") for g in (poetry.get("group") or {}).values()) or any((tool.get(t) or {}).get("dev-dependencies") for t in ("pdm", "uv")))
    except (ValueError, AttributeError, TypeError, RecursionError):
        return True
    if name in ("setup.py", "setup.cfg"):  # 파이썬 버전은 패키지가 아니고, 빈 목록에는 의존성이 없다
        text = re.sub(r"python_requires|requires[ \t]*=[ \t]*(?:\[\s*\]|\(\s*\)|\{\s*\})", "", text)
    sign = SIGN.get(name) or next((k[3] for k in KINDS if k[0].fullmatch(name)), None)
    return bool(re.search(sign, text) if sign else text.strip())


def member(folder, rel, name, lock, manifest):
    """위 폴더(folder)의 잠금 파일(name)이 아래 폴더의 파일(rel)까지 함께 정하는가(workspace). 잠금 파일에 그 폴더가 적혀 있거나, 위 폴더의 설정이 그 폴더를 넣었을 때만이다."""
    here = PurePosixPath(rel).parent.relative_to(folder).as_posix()
    h, both = re.escape(here), lock + "\n" + manifest
    try:
        if name in ("package-lock.json", "npm-shrinkwrap.json") and here in (json.loads(lock).get("packages") or {}):
            return True
        if name == "pnpm-lock.yaml" and re.search(rf"(?m)^  ['\"]?{h}['\"]?:\s*$", lock) or name == "bun.lock" and re.search(rf'"{h}":\s*\{{', lock) \
                or re.search(rf"@workspace:{h}[\"',]", lock) or name.endswith((".lock", ".toml")) and re.search(rf'(?:editable|virtual|directory|url|path)\s*=\s*"(?:\./)?{h}/?"', both):
            return True
        doc = json.loads(manifest) if manifest.lstrip().startswith("{") else tomllib.loads(manifest)
        space = doc.get("workspaces") or (doc.get("workspace") or {}).get("members") or []
        globs = [str(g).strip("./") for g in (space.get("packages") or [] if isinstance(space, dict) else space)]
    except (ValueError, AttributeError, TypeError, RecursionError):
        return False
    return any(re.fullmatch(re.escape(g).replace(r"\*\*", ".*").replace(r"\*", "[^/]*"), here) for g in globs)


def listed(text):
    """이름은 다르지만 내용이 requirements인가: 이름==버전 줄이 절반을 넘는다. requirements.txt의 이름을 바꾸거나 다른 이름의 파일로 옮겨도 읽는다."""
    rows = [x for x in (y.strip() for y in text[:200_000].splitlines()) if x and not x.startswith(("#", "--hash", "-"))][:200]
    return bool(rows) and 2 * sum(bool(re.match(r"[A-Za-z0-9][\w.-]{0,100}(?:\[[\w, .-]{0,100}\])?[ \t]{0,9}==[ \t]{0,9}\d", x)) for x in rows) > len(rows)


def nested(files, text):
    """requirements 파일 가운데 이름만으로는 알아볼 수 없는 것: 내용이 같은 모양이거나, 다른 requirements 파일이 -r로 가리킨다. 점검기에게도 읽게 한다."""
    out = [f for f in sorted(files) if re.search(r"(?i)(?:^|/)[^/.]+$|\.(?:txt|lock|pip|req|list|in)$", f) and "node_modules" not in f and PurePosixPath(f).name not in OWN and not REQUIREMENTS.fullmatch(f) and "," not in f and f.isprintable() and '"' not in f and listed(text(f))][:100]
    todo = [rel for rel in sorted(files) if REQUIREMENTS.fullmatch(rel)] + out
    while todo and len(out) < 200:
        rel = todo.pop()
        for ref in required(text(rel))[2]:
            to = os.path.normpath(PurePosixPath(rel).parent / ref)
            if to in files and to not in out and not REQUIREMENTS.fullmatch(to) and not {",", '"'} & set(to) and to.isprintable():
                out.append(to)
                todo.append(to)
    return out


def gaps(files, text, read, extra=()):
    """버전을 알 수 없어 확인하지 못한 곳. files: 모든 파일, text(파일): 내용, read: {점검기가 읽은 파일: 패키지 이름들}, extra: 이름은 다르지만 requirements인 파일.
    names가 None이면 무엇이 빠졌는지 모른다는 뜻이다."""
    files = {f for f in files if "node_modules" not in PurePosixPath(f).parts}
    had = {f: names for f, names in read.items() if names}
    read, out = {f: {norm(n) for n in names} for f, names in had.items()}, []
    room = [3000]  # 이름을 적을 자리. 넘으면 무엇이 빠졌는지 모르는 것으로 적는다

    def add(rel, why, names=None, maybe=None):
        if maybe is not None:  # 스크립트에서 뽑은 이름. 부른 쪽(scan.py)이 아는 패키지만 남긴다
            names = [n for n in dict.fromkeys(names) if n != "읽을 수 없는 줄"]
            out.append({"file": rel, "why": why, "names": names if len(names) <= 5000 and len(maybe) <= 5000 else None, "maybe": maybe[:5000]})
            return
        names = list(dict.fromkeys(names))[:500] if names and all(name_like(n) or n == "읽을 수 없는 줄" for n in names) and len(names) <= room[0] else None
        room[0] -= len(names or ())
        out.append({"file": rel, "why": why, "names": names})
    lost = set()  # 점검기가 읽지 못한 잠금 파일. 아래에서 따로 적으므로 같은 폴더의 설정 파일은 다시 적지 않는다
    for rel in sorted(files):
        name = PurePosixPath(rel).name
        conda = KINDS[3][0].fullmatch(name)
        if DOCKERFILE.fullmatch(rel) and (now := installs(text(rel), odd := [])):
            add(rel, "Dockerfile에서 바로 설치하는 패키지는 점검기가 읽지 않음", now, odd)
        if (name in OWN or conda) and rel not in read and wants(name, text(rel)):
            lost.add(rel)
            add(rel, "점검기가 이 파일에서 패키지를 읽지 못함")
        elif name == "pom.xml":
            body = re.sub(r"<!--.*?-->|<dependencyManagement>.*?</dependencyManagement>|<exclusions>.*?</exclusions>", "", text(rel), flags=re.S)
            blocks = [x.partition("</dependency>")[0] for x in body.split("<dependency>")[1:]]
            known = {n.rpartition(":")[2] for n in map(str.lower, had.get(rel, ()))}  # 버전까지 읽은 것만 있다
            if far := [m[1] for x in blocks if (m := re.search(r"<artifactId>\s*([\w.${}-]{1,100})", x)) and m[1].lower() not in known]:
                add(rel, "버전을 다른 곳에 맡겼거나, 시험용 등이라 점검기가 버전을 읽지 못함", far)
        elif conda and re.search(r"(?m)^[ \t]*-[ \t]*pip:[ \t]*$", text(rel)):
            add(rel, "conda 파일의 pip 목록은 점검기가 읽지 않음")
    for rel in sorted(files):
        path = PurePosixPath(rel)
        if REQUIREMENTS.fullmatch(rel) or rel in extra:
            if rel.endswith(".in") and rel[:-3] + ".txt" in read:
                continue  # 이 파일로 만든 .txt를 읽었다
            pinned, loose, refs, direct, odd = required(text(rel))
            if odd * 2 > len(loose) and not (pinned or refs or read.get(rel)) and path.name != "requirements.txt":
                continue  # 이름에 requirements가 든 보통 글
            if loose and not (pinned or refs or re.search(r"(?m)^[ \t]*[A-Za-z0-9][\w.-]*[ \t]*(?:\[[^\]\n]*\])?[ \t]*[=<>~!]=?[ \t]*\d", text(rel))) and path.name != "requirements.txt":
                add(rel, f"버전을 적은 줄이 없음({len(loose)}줄)")  # 낱말만 적힌 다른 글일 수 있다. 계정이나 비밀번호의 목록을 옮겨 적지 않는다
            elif loose:
                add(rel, "버전이 하나로 정해지지 않음(==이 아님)", loose)
            if left := [n for n in pinned if norm(n) not in read.get(rel, ())]:
                add(rel, "버전이 적혀 있지만 점검기가 이 줄을 읽지 못함", left)
            if direct:
                add(rel, f"저장소·폴더·주소에서 바로 설치하는 패키지 {direct}개의 버전을 알 수 없음")
            for ref in refs:
                to = os.path.normpath(path.parent / ref)
                if to not in files or not (REQUIREMENTS.fullmatch(to) or to in extra):
                    add(rel, "이 파일이 가리키는 다른 파일을 읽지 못함" + (f"({ref})" if re.fullmatch(r"[\w./-]{1,80}", ref) else ""))
            continue
        kind = MANIFEST.get(path.name) or next((k[1:3] for k in KINDS[:3] if k[0].fullmatch(path.name)), None)
        if not kind or not wants(path.name, text(rel)):
            continue
        beside = [f for x in sorted(kind[1]) if (f := str(path.parent / x)) in files]
        if any(f in read or f in lost for f in beside) or kind[0] == "nuget" and any(str(d / "Directory.Packages.props") in read for d in path.parents):
            continue
        above = [f for d in list(path.parents)[1:] for x in kind[1] if (f := str(d / x)) in read or f in lost]
        if any(member(PurePosixPath(f).parent, rel, PurePosixPath(f).name, text(f), text(m) if (m := str(PurePosixPath(f).parent / path.name)) in files else "") for f in above):
            continue
        add(rel, f"잠금 파일({beside[0]})에서 읽은 패키지가 없음" if beside else "잠금 파일이 없어 어떤 버전을 쓰는지 알 수 없음")
    for rel in sorted(files):
        name = PurePosixPath(rel).name
        if name not in OWN and not KINDS[3][0].fullmatch(name) and (SCRIPT.fullmatch(rel) or name in ("tox.ini", "pyproject.toml") or name.endswith(".py")) and (now := scattered(rel, text(rel), odd := [])):
            add(rel, "설치 명령이나 스크립트에 적은 패키지는 점검기가 읽지 않음", now, odd)
    return out[:200]


def unread(area):
    """이번 점검에서 사라진 취약점이 있던 패키지를 정말 다시 보았는지 답하는 함수를 만든다. 보지 못했으면 그 까닭, 보았으면 None.
    같은 파일에서 그 패키지를 다른 버전으로 읽었으면 본 것이다. 패키지가 보이지 않으면 읽지 못한 곳으로 옮겨졌을 수 있다.
    같은 파일에 버전을 모르는 패키지가 있으면, 사라진 패키지가 그것에 딸려 설치될 수 있다."""
    left, named, blank = area.get("gaps") or [], {}, []
    for g in left:
        for n in {norm(x) for x in g["names"]} if g.get("names") else ():
            named.setdefault(n, []).append(g)
        if g.get("names") is None:  # 빈 목록은 아는 패키지가 없다는 뜻이다
            blank.append((g, str(PurePosixPath(g["file"]).parent), ecosystem(g["file"])))
    seen, many = {}, {r["file"] for r in area.get("read") or [] if r.get("names") is None and r.get("packages")}
    for r in area.get("read") or []:
        for n, _, version in (x.partition(" ") for x in (r.get("names") or "").split("\n") if x):
            seen.setdefault((r["file"], norm(n)), set()).add(version)

    def why(f):
        here, name = str(f.get("file") or ""), norm(f.get("package") or "")
        folder, eco = str(PurePosixPath(here).parent), ecosystem(here)
        names = {name, name.rpartition(":")[2]}  # Maven은 묶음:이름
        by_name = [g for n in names for g in named.get(n, ())]
        hit = next((g for g in by_name if g["file"] == here), None)
        if not hit and (now := set().union(*(seen.get((here, n), ()) for n in names))):
            return "패키지와 버전은 그대로인데 취약점 자료에서 빠짐. 고친 것이 아님" if f.get("installed") in now else "이번에는 이 패키지의 버전을 알 수 없음(저장소나 주소에서 바로 설치)" if "?" in now else None
        if here in many:
            return "이 파일의 패키지가 너무 많아 이 패키지를 다시 읽었는지 적어 두지 못함"
        hit = hit or next(iter(by_name), None) or next((g for g in left if g["file"] == here), None) or next((g for g, at, kind in blank if at == folder or eco is None or kind in (None, eco)), None)
        return f"이번에는 이 패키지의 버전을 읽지 못함({g['file']}: {g['why']})" if (g := hit) else "읽지 못한 의존성 파일이 너무 많아 옮겨졌는지 알 수 없음" if len(left) >= 200 else None
    return why


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    resource.setrlimit(resource.RLIMIT_CPU, (65, 65))  # 서버가 먼저 꺼져도 혼자 계속 돌지 않는다
    root = Path(sys.argv[1])
    every = {Path(d, n).relative_to(root).as_posix() for d, _, names in os.walk(root) for n in names}

    @functools.lru_cache(maxsize=16)
    def text(rel):
        with open(root / rel, "rb") as f:
            data = f.read(MAX_BYTES)
        return data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "replace")
    more = nested(every, text)
    json.dump(gaps(every, text, json.loads(Path(sys.argv[2]).read_text()), more) if len(sys.argv) > 2 else more, sys.stdout)
