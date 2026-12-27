"""설정 점검기(Trivy)가 정말 읽은 곳을 가린다. Trivy는 깨진 파일, 모르는 모양, 받아 오지 않은 모듈, 값을 모르는 변수를 오류 없이 지나간다.
읽지 못한 파일(missed)이 있으면 설정은 '일부 확인'이다. 읽었지만 값을 알 수 없는 자리(vague)는 세어 둔다. 발견이 사라졌는데 이 자리가 늘었으면 고친 것인지 알 수 없다(findings.unseen).
파일과 자원의 이름의 표시(kept)도 남긴다. 문제가 있던 자원이 그대로 있으면 그 자원과 이어진 곳만, 사라졌으면 넓게 의심한다.
대상의 파일을 읽으므로 서버 밖의 프로세스로 실행한다(scan.py): python places.py 폴더 점검기가-읽은-것.json. 목록을 주면 코드 발견마다 그 자리의 이름을 답한다(shape)"""
import ast
import functools
import hashlib
import json
import os
import re
import resource
import sys
import tomllib
from bisect import bisect_left, bisect_right
from collections import Counter
from pathlib import Path, PurePosixPath

MAX_BYTES, MAX_CODE, MAX_BOOK = 10 << 20, 2 << 20, 50 << 20
TF = (".tf", ".tf.json", ".tofu", ".tofu.json")
# Dockerfile-prod, Dockerfile_prod도 본다. dockerfile_parser.py 같은 코드는 아니다
DOCKERFILE = re.compile(r"(?i)(?:dockerfile|containerfile)(?:\.(?!dockerignore$|md$).*|[-_](?!.*\.(?:dockerignore|md|rst|txt|html|json|ya?ml|lock|py|go|rs|rb|java|sh|[cm]?[jt]sx?)$).*)?|.*\.(?:dockerfile|containerfile)")
CLOUD = re.compile(r"AWSTemplateFormatVersion|\bAWS::[A-Za-z0-9]+::|schema\.management\.azure\.com")  # CloudFormation, ARM
KEY = r"(?m)^[\"']?{}[\"']?[ \t]*:[ \t]*{}"
# metadata(목록이면 items)가 없는 것은 쿠버네티스에 넣을 수 없다. kind, skaffold, kustomize의 설정 파일이 그렇다
KUBE = [re.compile(KEY.format(*x)) for x in (("apiVersion", r"\S"), ("kind", r"[\"']?(?!Kustomization)\w"), ("(?:metadata|items)", ""))]
LOOSE = [re.compile(rf'"{k}"\s*:') for k in ("apiVersion", "kind", "(?:metadata|items)")]


def kube(text):
    """쿠버네티스에 넣는 자료로 보이는가. 읽을 수 없는 JSON은 글자로만 본다."""
    if text.lstrip()[:1] not in ("{", "["):
        return all(k.search(text) for k in KUBE)
    try:
        docs = json.loads(text)
        return any(isinstance(d, dict) and isinstance(d.get("apiVersion"), str) and isinstance(d.get("kind"), str) and ("metadata" in d or "items" in d) for d in (docs if isinstance(docs, list) else [docs]))
    except (ValueError, RecursionError):
        return all(k.search(text) for k in LOOSE)


def note(file, block=""):
    """파일이나 그 안의 자원, 서비스를 가리키는 짧은 표시."""
    return hashlib.sha256(f"{file}\0{block}".encode("utf-8", "replace")).hexdigest()[:8]


HCL = re.compile(r'"|[{}]|#|//|/\*|<<[-~]?([\w-]+)(?=[ \t]*\r?\n)')
IN_TEXT = r"[$%]\{|[$%]{2}\{|[{}()\[\]]"
QUOTED = re.compile(r'\\.|"|\n|' + IN_TEXT)


@functools.lru_cache(maxsize=200)
def heredoc(tag):
    return re.compile(rf"\n[ \t]*{re.escape(tag)}[ \t]*(?=\r?\n|\Z)|" + IN_TEXT)


def plain(text):
    """Terraform 파일에서 주석을 뺀 글. 줄 수는 그대로다. 문자열과 heredoc 안의 #, //, /*는 주석이 아니다. user_data에 적은 lists/* 하나로 그 뒤의 자원을 모두 잃지 않게 한다.
    문자열 안에 짝이 맞지 않는 괄호가 있으면 그 문자열의 괄호를 뺀다. 덩어리가 어디서 끝나는지 셀 때 헷갈리지 않게 한다."""
    out, at, inside, last = [], 0, [], text.rfind("*/")  # inside: 지금 들어 있는 것들. 문자열과 heredoc은 [찾을 것, 괄호를 적은 곳들, 깊이, 짝이 맞는가], 식({ 나 ${)은 None
    ends = {m[1]: m.start() for m in re.finditer(r"\n[ \t]*([\w-]+)[ \t]*(?=\r?\n|\Z)", text)} if "<<" in text else {}  # 끝이 없는 heredoc과 닫지 않은 /*는 그냥 글자로 본다. 나머지를 모두 버리지 않는다
    while m := (inside[-1][0] if inside and inside[-1] else HCL).search(text, at):
        out.append(text[at:m.start()])
        now, at, top = m[0], m.end(), inside[-1] if inside else None
        if top:
            if now in ("${", "%{"):
                inside.append(None)
            elif now[0] == "\n" or now == '"':
                inside.pop()
                for i in top[1] if top[2] or not top[3] else ():
                    out[i] = ""
            elif now[0] != "\\":
                top[1].append(len(out))
                top[2] += 1 if now[-1] in "{[(" else -1
                top[3] = top[3] and top[2] >= 0
        elif now == '"':
            inside.append([QUOTED, [], 0, True])
        elif now == "{":
            inside.append(None)
        elif now == "}":
            inside and inside.pop()
        elif now in ("#", "//"):
            at, now = end if (end := text.find("\n", at)) >= 0 else len(text), ""
        elif now == "/*":
            if last >= at:
                end = text.find("*/", at)
                now, at = "\n" * text.count("\n", at, end), end + 2
        elif ends.get(m[1], -1) >= at:
            inside.append([heredoc(m[1]), [], 0, True])
        out.append(now)
    return "".join([*out, text[at:]])


BRACE, TOP = re.compile(r"[{}]"), re.compile(r'(?m)^[ \t]*(\w+)((?:[ \t]+"?[\w.-]+"?){0,3})[ \t]*\{')


def close(text, at):
    """at 앞에서 열린 { 가 닫히는 곳."""
    depth = 1
    for b in BRACE.finditer(text, at):
        depth += 1 if b[0] == "{" else -1
        if not depth:
            return b.end()
    return len(text)


def chunks(text):
    """맨 위의 덩어리마다 (낱말, 이름들, 안의 글, 시작, 끝): resource "aws_db_instance" "db" { … }"""
    at = 0
    while m := TOP.search(text, at):
        at = close(text, m.end())
        yield m[1], re.findall(r"[\w.-]+", m[2]), text[m.end():at - 1 if text[at - 1:at] == "}" else at], m.start(), at


def statements(text):
    """글의 맨 위에 적은 것마다 (이름, 값까지 든 글): port = 22, ports = [ … ]"""
    name, rows, depth = None, [], 0
    for row in text.split("\n"):
        if depth <= 0 and (m := re.match(r'[ \t]*"?([\w-]{1,100})"?[ \t]*[=:]', row)):
            if name:
                yield name, "\n".join(rows)
            name, rows, depth = m[1], [], 0
        rows.append(row)
        depth += sum(row.count(c) for c in "{[(") - sum(row.count(c) for c in "}])")
    if name:
        yield name, "\n".join(rows)


def even(value):
    """적는 법이 달라도(HCL과 JSON, 따옴표, 빈칸) 같은 값은 같게."""
    return re.sub(r"[\s\"',]", "", value)


def sets(f, body):
    """배포할 때 고르는 값을 적은 파일(tfvars, Terragrunt의 inputs)에 적힌 것마다 (이름, 값까지 든 글)."""
    if f.endswith(".json"):
        try:
            return [(str(k), f"{k} = {json.dumps(v, ensure_ascii=False)}") for k, v in json.loads(body).items()]
        except (ValueError, AttributeError, RecursionError):
            return [(k, "?") for k in re.findall(r'"([\w-]+)"\s*:', body)]
    out = [y for k, x in statements(plain(body)) for y in ([(k, x), *statements(x[x.find("{") + 1:x.rfind("}")])] if k == "inputs" else [(k, x)])]
    return out + [(k, "?") for k in sorted(set(re.findall(r'(?m)^[ \t]*"?([\w-]+)"?[ \t]*[=:]', body)) - {k for k, _ in out})]


def value(statement):
    """port = 22에서 22. 견줄 모양으로 돌려준다."""
    return even(re.sub(r'\A\s*"?[\w-]*"?[ \t]*[=:]', "", statement))


def swapped(base):
    """배포할 때 이 기본값(base) 대신 다른 값을 쓴다는 표시. 기본값이 바뀌면 이름이 달라져 새로 생긴 자리가 된다. 기본값만 고치고 배포용 값은 그대로일 수 있다. 부른 쪽이 키로 가린다."""
    return "\x1f" + hashlib.sha256(base.encode("utf-8", "replace")).hexdigest()


def terraform(text, is_json):
    """파일 하나가 적은 것: 변수 {이름: 기본값, 없으면 None}, 모듈 {이름: (가져오는 곳, 넘기는 값의 이름들)}, 덩어리들."""
    if is_json:
        try:
            doc = json.loads(text)
            one = lambda k: {str(n): b for part in (doc.get(k) if isinstance(doc.get(k), list) else [doc.get(k) or {}]) for n, b in part.items()}  # noqa: E731
            first = lambda b: (b[0] if isinstance(b, list) and b else b) or {}  # noqa: E731
            return {n: even(json.dumps(first(b)["default"], ensure_ascii=False)) if "default" in first(b) else None for n, b in one("variable").items()}, {n: (str(first(b).get("source")), set(first(b))) for n, b in one("module").items()}, [("json", [], text, 0, len(text))]
        except (ValueError, AttributeError, TypeError, RecursionError):
            return {}, {}, []
    parts, given, calls = list(chunks(text)), {}, {}
    for word, names, body, _, _ in parts:
        if word == "variable" and names:
            given[names[0]] = next((value(x) for k, x in statements(body) if k == "default"), None)
        elif word == "module" and names:
            calls[names[0]] = m[1] if (m := re.search(r'(?m)^[ \t]*source[ \t]*=[ \t]*"([^"]*)"', "\n" + body)) else "", {k for k, _ in statements(body)}
    return given, calls, parts


# 값을 몰라도 설정의 위험이 달라지지 않는 칸과 자료
DULL = re.compile(r"(?m)^[ \t]*(?:name|name_prefix|\w{1,40}_name|identifier|description|environment|region|ami|engine|engine_version|instance_type|instance_class|allocated_storage|username|vpc_id|subnet_ids?|bucket|alias|zone_id|provider|tags|tags_all)[ \t]*=[^\n{]*$")
TAGS = re.compile(r"(?m)^[ \t]*tags(?:_all)?[ \t]*=[^\n{]*\{")
KNOWN_DATA = re.compile(r"(?:aws_(?:caller_identity|region|partition|availability_zones?|canonical_user_id|ami|vpcs?|subnets?|route53_zone|acm_certificate|elb_service_account)|google_(?:project|client_config)|azurerm_(?:client_config|subscription|resource_group))\.")


def dull(body):
    """위험과 상관없는 칸을 뺀 글."""
    out, at = [], 0
    while m := TAGS.search(body, at):
        out.append(body[at:m.start()])
        at = close(body, m.end())
    return DULL.sub("", "".join([*out, body[at:]]))


def origin(source):
    """다른 곳에서 받는 모듈이 무엇을 만드는지 짐작할 낱말: terraform-aws-modules/security-group/aws → security, group. 주소에 든 인증정보는 뺀다."""
    path = re.sub(r"[^/@]*@", "", source.partition("?")[0]).split("/")
    return ",".join(dict.fromkeys(x for p in path[-4:] for x in re.findall(r"[a-z]{2,20}[0-9]?", p.lower()) if x not in ("terraform", "aws", "modules", "module", "git", "github", "gitlab", "com", "org", "https", "ssh", "http")))[:120]


def cfn(text):
    """CloudFormation이 배포할 때 받는 값 {이름: 기본값, 없으면 None}."""
    if text.lstrip()[:1] == "{":
        try:
            return {str(k): even(str(v["Default"])) if "Default" in v else None for k, v in json.loads(text)["Parameters"].items()}
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            return {}
    out, pad, now, inside = {}, None, None, False
    for row in text.split("\n"):
        if row[:1].strip() and not row.startswith("#"):
            inside = row.startswith("Parameters:")
        elif inside and (m := re.match(r"([ \t]+)[\"']?(\w{1,100})[\"']?[ \t]*:", row)):
            pad = pad or m[1]
            if m[1] == pad:
                out[now := m[2]] = even(row.partition("Default")[2])[1:] if "Default" in row else None
            elif m[2] == "Default" and now:
                out[now] = even(row.partition(":")[2])
    return out


@functools.lru_cache(maxsize=2000)
def named(body):
    """YAML의 줄들과, 이름마다 그 이름이 적힌 줄의 번호. 차트에는 이름이 몇백 개 있어 이름마다 다시 훑지 않는다."""
    rows, at = body.split("\n"), {}
    for n, row in enumerate(rows):
        if m := re.match(r"[ \t]*(?:- )?[\"']?([\w-]+)[\"']?[ \t]*:", row):
            at.setdefault(m[1], []).append(n)
    return rows, at


@functools.lru_cache(maxsize=200)
def depths(body):
    """YAML의 줄마다 들여 쓴 깊이와, 그 줄에 딸린 것이 끝나는 줄."""
    rows = body.split("\n")
    deep, stops, open_ = [len(x) - len(x.lstrip(" -")) for x in rows], [len(rows)] * len(rows), []
    for n, row in enumerate(rows):
        if row.strip():
            while open_ and deep[open_[-1]] >= deep[n]:
                stops[open_.pop()] = n
            open_.append(n)
    return deep, stops


def under(body, key):
    """YAML에서 이 이름으로 적은 줄과 그 아래의 줄."""
    (rows, at), out, end = named(body), [], 0
    deep = lambda row: len(row) - len(row.lstrip())  # noqa: E731
    for n in at.get(key, ()):
        if n >= end:
            end = next((k for k in range(n + 1, len(rows)) if not rows[k].strip() or deep(rows[k]) <= deep(rows[n])), len(rows))
            out += [" ".join(x.split()) for x in rows[n:end]]
    return out


DEFINE, INCLUDE, VALUES = re.compile(r'\{\{-?\s*define\s+"([^"]+)"'), re.compile(r'\b(?:include|template)\s+"([^"]+)"'), re.compile(r"\.Values\.(?:[\w-]+\.)*([\w-]+)")


def used(files, text):
    """차트의 틀이 쓰는 값의 이름들을 답하는 함수. 값을 _helpers.tpl에 적은 도우미(define)로 거쳐 가져오는 일이 많다."""
    helpers = {}
    for f in sorted(files):
        if "templates/" in f and (at := list(DEFINE.finditer(body := text(f)))):
            for m, after in zip(at, [*(x.start() for x in at[1:]), None]):
                helpers.setdefault(m[1], []).append(body[m.end():after])

    @functools.lru_cache(maxsize=None)
    def of(body):
        out, seen, todo = VALUES.findall(body), set(), INCLUDE.findall(body)
        while todo:
            if (name := todo.pop()) not in seen:
                seen.add(name)
                for x in helpers.get(name, ()):
                    out += VALUES.findall(x)
                    todo += INCLUDE.findall(x)
        return out
    return of


# 배포하는 명령을 적는 파일: 셸, Makefile, 자동 실행(CI), .env, 이름에 점이 없는 실행 파일
ORDERS = re.compile(r"(?i)(?:.*\.(?:sh|bash|zsh|ps1|bat|cmd|mk|ya?ml|toml|env|groovy|py)|package\.json|\.env.*|jenkinsfile.*|[^.]+)")
SHELL = r"""(?:\$\{\{[^}\n]*\}\}|\$\([^()\n]*\)|[^\s"'\\;|&]|\\?"(?:[^"\\\n]|\\[^"\n])*\\?"|'[^'\n]*'|\\\S)+"""  # 셸이 한 낱말로 읽는 것
GAP = r"""(?:=|["']?(?:[ \t]|\\\r?\n)+)"""
VAR = re.compile(rf"""(?<![\w-])--?var{GAP}(?:"([A-Za-z_][\w-]*)=((?:[^"\\\n]|\\.)*)"|'([A-Za-z_][\w-]*)=([^'\n]*)'|([A-Za-z_][\w-]*)=({SHELL}))""")
TF_VAR = re.compile(rf"""\bTF_VAR_([A-Za-z_][\w-]{{0,100}})["'\]]*(?:[ \t]*(?:[:?]?=|:)[ \t]*|[ \t]*\r?\n[ \t]*value:[ \t]*)({SHELL})""")
SET = re.compile(rf"""(?<![\w-])--set(?:-string|-json|-literal)?{GAP}({SHELL})""")
OVERRIDES = re.compile(r"(?i)parameter[-_]overrides")
PAIR = re.compile(rf"""(?:[\s"'\\\[,=:]|-[ \t])*(\w+)=({SHELL})""")
BY_KEY = re.compile(rf"ParameterKey=(\w+),ParameterValue=({SHELL})")


def bare(word):
    """셸의 낱말에서 따옴표를 벗긴 값. 견줄 모양으로 돌려준다."""
    return even(word.replace("\\", ""))


def said(body, m, n):
    """배포하는 명령에서 찾은 낱말. 따옴표 안에 적은 명령(echo "TF_VAR_p=true" >> …)이면 그 따옴표 앞까지."""
    word, row = m[n], body[max(body.rfind("\n", 0, m.start(n)) + 1, m.start(n) - 2000):m.start(n)]
    for q in "\"'":
        if len(re.findall(rf"(?<!\\){q}", row)) % 2:
            word = re.split(rf"(?<!\\){q}", word)[0]
    return word


def commas(word):
    """{a,b}와 \\, 안의 쉼표는 두고 쉼표로 나눈다."""
    out, deep, last = [], 0, 0
    for m in re.finditer(r"\\.|[{},]", word):
        deep += {"{": 1, "}": -1}.get(m[0], 0)
        if m[0] == "," and deep <= 0:
            out.append(word[last:m.start()])
            last = m.end()
    return [*out, word[last:]]


# 이미지의 판이나 개수. 배포할 때마다 바뀌고, 문제가 되는 것은 latest뿐이다
PLAIN = re.compile(r"(?i)(?:image)?_?-?(?:tag|digest|version|revision|commit|sha|replicas?|replica_?-?count)")


def from_json(word):
    """--set-json으로 준 값 [(자리, 값)]: 'a.b={"c": true}' 또는 '{"a": …}'. 풀지 못하면 적힌 이름마다 값을 모르는 것으로 답한다."""
    word = word[1:-1] if word[:1] in ("'", '"') and word[-1:] == word[:1] else word
    word = word if re.search(r'(?<!\\)"', word) else word.replace('\\"', '"')
    k, eq, v = ("", "=", word) if word.lstrip()[:1] == "{" else word.partition("=")
    if not eq:
        return []
    head = tuple(x for x in re.sub(r"\[\d+\]", "", k).split(".") if x)
    try:
        todo, out = [(head, json.loads(v))], []
        while todo:
            path, x = todo.pop()
            if isinstance(x, (dict, list)) and x:
                todo += [((*path, str(a)), b) for a, b in x.items()] if isinstance(x, dict) else [(path, b) for b in x]
            elif path:
                out.append((path, x if isinstance(x, str) else json.dumps(x)))
        return out
    except (ValueError, RecursionError):
        return [((*head, x), "?") for x in re.findall(r'"([\w.-]{1,100})\\*"\s*:', v)] or [(head, "?")] * bool(head)


def preset(body, path):
    """values.yaml에서 a.b.c 자리에 적은 줄과 그 아래. 없으면 []. 딸린 차트에 주는 값은 차트의 이름을 떼고도 찾는다."""
    rows, at = named(body)
    deep, stops = depths(body)
    for names in (path, path[1:]):
        begin, end, n = 0, len(rows), None
        for name in names:
            here = at.get(name, ())
            if (n := min(here[bisect_left(here, begin):bisect_left(here, end)], key=deep.__getitem__, default=None)) is None:
                break
            begin, end = n + 1, stops[n]
        if n is not None and names:
            return [" ".join(x.split()) for x in rows[n:end] if x.strip() and x.strip()[0] != "#"]
    return []


def orders(files, text):
    """배포하는 명령에서 바로 주는 값: (Terraform의 변수, 차트의 값, CloudFormation의 파라미터) 저마다 {이름: 값들}. 셸의 변수로 주면 그 이름이 값이 되어 기본값과 다르다.
    어느 폴더에 쓰는 명령인지는 알 수 없어 이름만 견준다."""
    tf, helm, stack = {}, {}, {}
    for f in sorted(files):
        if not ORDERS.fullmatch(PurePosixPath(f).name) or not re.search(r"TF_VAR_|-var|--set|(?i:parameter[-_]overrides)|ParameterKey=", body := text(f)):
            continue
        body = re.sub(r"""(["'])[ \t]*,[ \t]*\1""", " ", body)  # ["terraform", "apply", "-var", "p=true"]
        for k, v in [(m[1] or m[3] or m[5], m[2] or m[4] or (m[6] and said(body, m, 6)) or "") for m in VAR.finditer(body)] + [(m[1], said(body, m, 2)) for m in TF_VAR.finditer(body)]:
            tf.setdefault(k, set()).add(bare(v))
        for m in SET.finditer(body) if "helm" in body else ():
            word = said(body, m, 1)
            if "json" in body[m.start():m.start(1)]:
                for path, v in from_json(word):
                    helm.setdefault(path[-1], set()).add((path, v))
                continue
            for one in commas(re.sub(r"[\"']", "", word)):
                k, eq, v = one.partition("=")
                if eq and (path := tuple(x for x in re.sub(r"\[\d+\]", "", k).split(".") if x)) and not (PLAIN.fullmatch(path[-1]) and "latest" not in v):
                    helm.setdefault(path[-1], set()).add((path, bare(v)))
        parts = [body[m.end():m.end() + 20_000] for m, _ in zip(OVERRIDES.finditer(body), range(200))]
        if f.endswith(".toml"):
            try:
                todo, parts = [tomllib.loads(text(f))], []
                while todo:
                    x = todo.pop()
                    for k, v in x.items() if isinstance(x, dict) else ():
                        if OVERRIDES.fullmatch(k):
                            parts.append(" ".join(map(str, v)) if isinstance(v, list) else str(v))
                        todo.append(v)
            except (ValueError, RecursionError):  # 깨진 파일은 글자로 본다
                pass
        for part in parts:
            at = 0
            while m := PAIR.match(part, at):
                at = m.end()
                for k, v in (x.split("=", 1) for x in re.split(r",(?=\w{1,255}=)", f"{m[1]}={m[2]}")):  # 이름=값을 쉼표로 이어 적기도 한다
                    if k not in ("ParameterKey", "ParameterValue"):
                        stack.setdefault(k, set()).add(bare(v))
        for k, v in BY_KEY.findall("\n".join([body, *parts])):
            stack.setdefault(k, set()).add(bare(v))
    return tf, helm, stack


def chosen(files, text, charts, told=None):
    """차트의 틀이 쓰는 값 가운데 배포할 때 정하는 것 {(틀, 적을 이름): 수}. 점검기는 values.yaml의 기본값만 넣어 본다. 기본값에 없거나, 다른 values 파일(values-prod.yaml 등)에 다르게 적었으면 실제 값을 알 수 없다."""
    out, base = Counter(), {c: text(f) if (f := "values.yaml" if c == "." else c + "/values.yaml") in files else "" for c in charts}
    keys_of = used(files, text)
    others = [text(f) for f in sorted(files) if re.fullmatch(r".*values[^/]*\.ya?ml", PurePosixPath(f).name) and not (PurePosixPath(f).name == "values.yaml" and str(PurePosixPath(f).parent) in charts)]

    @functools.lru_cache(maxsize=None)
    def open_(chart, key):
        if not (mine := under(base[chart], key)):
            return ""
        if any((x := under(body, key)) and x != mine for body in others):
            return swapped("\n".join(mine))
        # 명령에서 주는 값은 자리(a.b.c)까지 견준다. enabled처럼 여러 곳에 쓰는 이름이 많다
        was = {path: preset(base[chart], path) for path, _ in (told or {}).get(key, ())}
        given = sorted({"\n".join([".".join(path), *was[path]]) for path, v in (told or {}).get(key, ()) if [v] != [value(x) for x in was[path]]})
        return swapped("\n".join(given)) if given else None
    for f in files:
        chart = next((str(d) for d in PurePosixPath(f).parents if str(d) in charts), None) if "templates/" in f else None
        for key in keys_of(text(f)) if chart is not None else ():
            if (mark := open_(chart, key)) is not None:
                out[f, f"배포할 때 정하는 값({key[:80]}){mark}"] += 1
    return out


def look(files, text, seen, tf, broken, late=frozenset()):
    """files: 모든 파일, text(파일): 내용, seen: 점검기가 결과에 적은 곳, tf: 그 가운데 Terraform의 폴더와 파일, broken: 점검기가 오류로 적은 파일, late: 커밋하지 않아 점검기에게 주지 않은 값의 파일(terraform.tfvars 등).
    반환: (읽지 못한 파일, 값을 알 수 없는 자리 {(종류, 파일, 이름, 무엇에 쓰는가): 수}, 있는 파일과 자원의 표시, Terraform 파일마다 읽은 것).
    무엇에 쓰는가: is:자원(그 자원 안에서 씀), to:폴더들의 표시와 ~만드는 자원의 낱말(그 폴더의 모듈에 넘김), from:낱말들(받아 오지 않은 모듈), has:서비스들(이름이 다른 Compose 파일), ref(CloudFormation과 차트의 값), 빈칸(알 수 없음)."""
    missed, vague, kept = set(), Counter(), set()
    charts = {str(PurePosixPath(f).parent) for f in files if PurePosixPath(f).name == "Chart.yaml"}
    drawn = {c for c in charts for x in seen if x.startswith("templates/" if c == "." else c + "/templates/")}
    by_command, by_set, told = orders(files, text)  # told에는 배포할 때 넣을 값을 적은 파일(params.json)에 있는 이름과 값도 더한다
    for f in files:
        if f.endswith(".json") and ("ParameterKey" in (body := text(f)) or '"Parameters"' in body and '"Resources"' not in body):
            for part in re.findall(r"\{[^{}]*\}", body):
                key, val = (m and m[1] for m in (re.search(r'"ParameterKey"\s*:\s*"(\w+)"', part), re.search(r'"ParameterValue"\s*:\s*("(?:[^"\\]|\\.)*"|[^\s,}]+)', part)))
                for k, v in [(key, val or "?")] if key else re.findall(r'"(\w+)"\s*:\s*("(?:[^"\\]|\\.)*"|[^\s,}]+)', part):
                    told.setdefault(k, set()).add(even(v))
    for (f, name), n in chosen(files, text, charts, by_set).items():
        vague["yaml", f, name, "ref"] += n
    notebooks = any(f.endswith(".ipynb") for f in files)
    for f in sorted(files):
        name = PurePosixPath(f).name
        if notebooks and f.endswith((".py", ".pyw")):
            kept.add(note(f))
        if f.endswith((".yaml", ".yml", ".json")) and (n := len(re.findall(r"(?m)^[-{ \t]*[\"']?op[\"']?[ \t]*:[ \t]*[\"']?(?:add|replace)\b", text(f)))):
            vague["yaml", f, "Kustomize의 조각(patch)은 합쳐 보지 않음", ""] += n
        if name.lower() in ("kustomization.yaml", "kustomization.yml", "kustomization") and (n := len(re.findall(r"(?m)^[- \t]*(?:patch[ \t]*:[ \t]*[|>\"']|\"?kind\"?[ \t]*:[ \t]*(?!Kustomization|Component)\w)", text(f)))):
            vague["yaml", f, "Kustomize의 조각(patch)은 합쳐 보지 않음", ""] += n  # patch: |- 아래에 바로 적은 것
        if f.endswith((".yaml", ".yml")) and not name.startswith(("compose", "docker-compose")) and re.search(r"(?m)^services:", body := text(f)) and re.search(r"(?m)^[ \t]+(?:image|build):", body):
            vague["compose", f, "이름이 다른 Compose 파일은 Prism 규칙이 읽지 않음", ("has:" + ",".join(sorted({x for _, x in level(body.split("\n"), "services")})))[:4000]] += 1
        docker = DOCKERFILE.fullmatch(name)
        if docker and (body := text(f)).strip() or f.endswith((".yaml", ".yml", ".json", ".template")) and (kube(body := text(f)) or CLOUD.search(body)):
            kept.add(note(f))
            if f.endswith(MANY) and body.lstrip()[:1] != "{":  # 문서나 자원 하나만 다른 파일로 옮긴 것을 알아본다
                rows = body.split("\n")
                kept |= {note(f, x) for x in set(documents(rows, range(1, len(rows) + 1)).values()) if x}
            elif not docker and '"Resources"' in body:
                try:
                    kept |= {note(f, x) for x in json.loads(body)["Resources"]}  # JSON으로 적은 CloudFormation
                except (ValueError, KeyError, TypeError, RecursionError):
                    pass  # 깨진 파일은 점검기도 읽지 못해 missed에 든다
            if docker and (n := len(re.findall(r"(?im)^[ \t]*(?:FROM|USER)[ \t][^\n]*\$", body))):
                vague["docker", f, "FROM·USER의 변수", ""] += n
            if not docker and (asks := {k: "" if base is None else swapped(base) for k, base in cfn(body).items() if base is None or told.get(k, set()) - {base}}):
                for k in re.findall(r"!Ref[ \t]+[\"']?(\w+)|[\"']?\bRef[\"']?[ \t]*:[ \t]*[\"']?(\w+)|\$\{(\w+)\}", body):
                    if (k := "".join(k)) in asks:
                        vague["yaml", f, f"배포할 때 정하는 값({k[:80]}){asks[k]}", "ref"] += 1
            if not docker and (n := len(re.findall(r"!(?:FindInMap|ImportValue)\b|\bFn::(?:FindInMap|ImportValue)\b|\{\{resolve:", body))):
                vague["yaml", f, "표(Mappings)나 다른 스택에서 가져오는 값", "ref"] += n
            if f in seen:
                continue
            if not docker and not kube(body) and (name.startswith("serverless.") or "deploymentParameters.json" in body):  # 다른 도구의 파일에 든 CloudFormation, 값만 적은 ARM 파일
                vague["yaml", f, "점검기가 다루지 않는 형식", ""] += 1
                continue
            chart = next((str(d) for d in PurePosixPath(f).parents if str(d) in charts), None)
            if chart in drawn and f.startswith("templates/" if chart == "." else chart + "/templates/"):
                vague["yaml", f, "차트의 기본값으로는 그려지지 않는 틀", ""] += 1
            else:
                missed.add(f)
    folders = {}
    for f in files:
        if f.endswith(TF):
            if ".tofu" in f[-10:]:
                vague["tf", f, "Prism 규칙은 .tofu 파일을 읽지 않음", ""] += 1
            folders.setdefault(str(PurePosixPath(f).parent), []).append(f)
    own = {f: terraform(text(f) if f.endswith(".json") else plain(text(f)), f.endswith(".json")) for fs in folders.values() for f in fs}
    into = {d: {os.path.normpath(PurePosixPath(d) / src) for f in fs for src, _ in own[f][1].values() if src.startswith(("./", "../"))} & set(folders) for d, fs in folders.items()}
    calls = {}  # 불린 폴더 → 부르는 쪽이 모두 넘기는 값의 이름

    @functools.lru_cache(maxsize=None)
    def reach(d):
        """d를 부르면 함께 쓰이는 폴더들."""
        out, todo = set(), [d]
        while todo:
            if (x := todo.pop()) not in out:
                out.add(x)
                todo += into.get(x, ())
        return out
    for d, fs in folders.items():
        for f in fs:
            for src, args in own[f][1].values():
                if src.startswith(("./", "../")) and (to := os.path.normpath(PurePosixPath(d) / src)) in folders:
                    calls[to] = calls[to] & args if to in calls else set(args)
    @functools.lru_cache(maxsize=None)
    def made(d):
        """이 폴더의 모듈에 값을 넘기면 어디로 가는가: 만드는 자원의 낱말과, 함께 쓰이는 폴더들의 표시."""
        words = {w for x in reach(d) if x in folders for f in folders[x] for word, names, *_ in own[f][2] if word == "resource" and names for w in names[0].split("_")[1:]}
        return ",".join([*(f"~{w[:20]}" for w in sorted(words)[:60]), *sorted(map(note, reach(d)))])[:4000]
    read = {x for d in folders if d in tf for x in reach(d)}  # 점검한 폴더가 부르는 폴더도 본 것이다. 결과에는 문제가 있을 때만 나온다
    given, auto = by_command, {}  # 배포할 때 골라 쓰는 값(envs/prod.tfvars, Terragrunt의 inputs). 점검기는 읽지 않고 기본값으로 본다. 어느 폴더에 줄지는 명령에만 적혀 있다
    for f in files if folders else ():
        name = PurePosixPath(f).name
        if f.endswith((".tfvars", ".tfvars.json")) or name.endswith(".hcl") and "terragrunt" in name:
            now = {k: value(x) for k, x in sets(f, text(f))}
            if f not in late and (d := str(PurePosixPath(f).parent)) in folders and (name in ("terraform.tfvars", "terraform.tfvars.json") or f.endswith((".auto.tfvars", ".auto.tfvars.json"))):
                auto.setdefault(d, {}).update(now)
            else:
                for k, x in now.items():
                    given.setdefault(k, set()).add(x)
    known, near, far, inner = {}, {}, {}, {}  # 폴더마다 아는 변수, 부르는 모듈의 폴더, 받아 오지 않은 모듈. inner: (폴더, 종류, 이름) → [(적은 폴더, 글)]. locals, output, 모듈에 넘긴 값
    for d, fs in folders.items():
        known[d] = {k: v for f in fs for k, v in own[f][0].items()} | auto.get(d, {})
        called = {n: src for f in fs for n, (src, _) in own[f][1].items()}
        near[d] = {n: to for n, src in called.items() if src.startswith(("./", "../")) and (to := os.path.normpath(PurePosixPath(d) / src)) in folders}
        far[d] = {n: src for n, src in called.items() if not src.startswith(("./", "../"))}
        for word, names, body, _, _ in (x for f in fs for x in own[f][2]):
            for k, x in statements(body) if word == "locals" or word == "module" and names and names[0] in near[d] else ():
                inner.setdefault((d, "local", k) if word == "locals" else (near[d][names[0]], "arg", k), []).append((d, x))
            if word == "output" and names:
                inner.setdefault((d, "out", names[0]), []).append((d, body))

    @functools.lru_cache(maxsize=None)
    def asked(d, body):
        """이 글에 바로 적힌 것: (알 수 없는 값 [(이름, 기본값의 표시)], 더 따라가 볼 이름 [(폴더, 종류, 이름)])."""
        out, more = [], []
        for n in re.findall(r"\bvar\.([A-Za-z_][\w-]*)", body):
            if known[d].get(n) is None and (d not in calls or n not in calls[d]):
                out.append((f"var.{n[:80]}", ""))
            elif d not in calls and given.get(n, set()) - {known[d][n]}:
                out.append((f"var.{n[:80]}", swapped(known[d][n])))
            more += [(d, "arg", n)] * ((d, "arg", n) in inner)
        for n in re.findall(r"\blocal\.([A-Za-z_][\w-]*)", body):
            more.append((d, "local", n))
        for n, o in re.findall(r"\bmodule\.([A-Za-z_][\w-]*)(?:\[[^\]\n]*\])?(?:\.([\w-]+))?", body):
            if n in far[d]:
                out.append((f"module.{n[:80]}", ""))
            elif n in near[d]:
                more.append((near[d][n], "out", o))
        for n in re.findall(r"\bdata\.([A-Za-z_][\w-]*\.[\w-]+)|\b(terraform\.workspace)\b", body):
            if not KNOWN_DATA.match(n[0]) and not n[0].startswith("aws_iam_policy_document."):
                out.append((f"data.{n[0][:80]}" if n[0] else n[1], ""))
        return out + [("다른 파일에서 읽는 값(yamldecode, jsondecode)", "")] * len(re.findall(r"\b(?:yaml|json|csv)decode[ \t]*\(", body)), more

    @functools.lru_cache(maxsize=None)
    def through(ask):
        """이 이름(local, 모듈의 output, 모듈에 넘긴 값)을 끝까지 따라가 만나는 알 수 없는 값들."""
        out, seen, todo = set(), {ask}, [ask]
        while todo:
            for d, body in inner.get(todo.pop(), ()):
                rows, more = asked(d, body)
                out |= set(rows)
                todo += (new := set(more) - seen)
                seen |= new
            if len(seen) > 300:
                return out | {("너무 멀리 이어지는 값", "")}
        return out
    for d, fs in folders.items():
        missed |= {f for f in fs if f in broken or d not in read and f not in seen and text(f).strip()}
        for f in fs:
            kept.add(note(f))
            for word, names, body, _, _ in own[f][2]:
                block, of, about = ".".join(names[:2]), "", ""
                if word in ("resource", "data") and len(names) > 1:
                    kept.add(note(f, block) if word == "resource" else note(f))
                    of, about = f" ({names[0][:80]})", f"is:{block[:200]}"
                elif word == "module" and names:
                    src = own[f][1].get(names[0], ("", ()))[0]
                    if names[0] in far[d]:
                        vague["tf", f, f"module.{names[0][:80]}", f"from:{origin(src)}"] += 1
                        continue
                    of, about = f" (module {names[0][:80]})", "to:" + made(os.path.normpath(PurePosixPath(d) / src))
                elif word not in ("locals", "json"):
                    continue  # provider, output, variable, terraform은 자원의 설정이 아니다
                if block.startswith("aws_launch_template.") and not re.search(r'(?m)^[ \t]*encrypted[ \t]*=[ \t]*"?true', body):
                    vague["tf", f, f"시작 템플릿의 디스크 암호화는 점검기가 보지 않음{of}", about] += 1  # 서버(aws_instance)의 디스크는 본다. 그리로 옮기면 발견만 사라진다
                rows, more = asked(d, dull(body))
                for name, mark in rows:
                    vague["tf", f, f"{name}{of}{mark}", about] += 1
                for ask in more if about else ():  # locals와 output을 거쳐 온 것도 이 자원이 쓰는 값이다
                    got = through(ask)
                    for name, mark in got if len(got) <= 40 else ():
                        vague["tf", f, f"{name}{of}{mark}", about] += 1
                    vague["tf", f, f"{ask[1]}.{ask[2][:80]}{of}", about] += len(got) if len(got) > 40 else 0
    return sorted(missed), +vague, sorted(kept), own


MANY = (".yaml", ".yml", ".template")  # 한 파일에 자원을 여럿 적는 것


def level(rows, head):
    """YAML의 맨 위에 적은 head 바로 아래의 이름들 (줄 번호, 이름)."""
    pad, inside = None, False
    for n, row in enumerate(rows, 1):
        if row[:1].strip() and row[0] != "#":
            inside, pad = row.startswith(head + ":"), None
        elif inside and (m := re.match(r"([ \t]+)[\"']?([\w.-]{1,200})[\"']?[ \t]*:", row)) and m[1] == (pad := pad or m[1]):
            yield n, m[2]


def documents(rows, lines):
    """줄마다 그 줄이 든 쿠버네티스 문서의 이름(kind와 metadata.name)이나 CloudFormation 자원의 이름. 설명에 이름이 없는 규칙이 있어, 한 파일에 둘이 있으면 서로 구별되지 않는다."""
    names, now, inside, ids = [], ["", ""], False, dict(level(rows, "Resources"))
    for n, row in enumerate(rows, 1):
        now = ["", ids[n]] if n in ids else ["", ""] if ids and row[:1].strip() and row[0] != "#" else now
        if row.startswith("---"):
            now, inside = ["", ""], False
        elif row[:1].strip():
            inside = row.startswith("metadata:")
            now[0] = row[5:].strip()[:100] if row.startswith("kind:") else now[0]
        elif inside and not now[1] and row.strip().startswith("name:"):
            now[1] = row.strip()[5:].strip()[:300]
        names.append(now)
    return {n: " ".join(names[n - 1]).strip() if 0 < n <= len(names) else "" for n in lines}


# 사람이 '받아들임'으로 정한 뒤 바뀌면 다시 물어야 하는 칸: 연 포트와 주소, 더한 권한, 서버에서 가져다 쓰는 폴더. 이미지 판 번호, 앱의 포트, 상태를 묻는 주소처럼 늘 바뀌는 것은 넣지 않는다
FIELD = re.compile(r"(?<![\w.-])([A-Za-z][\w-]{0,80})[\"']?[ \t]{0,40}([=:{])")
SET_TF = {"port", "ports", "protocol", "cidr", "cidrs", "ranges", "prefix", "prefixes", "action", "actions", "principal", "principals", "effect", "resource", "resources", "policy", "privileged", "acl", "public", "publicly"}
SET_YAML = set("""fromport toport hostport nodeport ipprotocol cidrip cidripv6 cidr cidrblock action actions notaction principal notprincipal effect verbs resource notresource
    hostpath add privileged hostnetwork hostpid hostipc runasuser runasgroup runasnonroot allowprivilegeescalation procmount sysctls seccompprofile apparmorprofile
    sourceaddressprefix sourceaddressprefixes destinationportrange destinationportranges publiclyaccessible""".split())


def matters(key, sign):
    return key.lower() in SET_YAML if sign == ":" else not SET_TF.isdisjoint(key.lower().split("_"))


def risky(rows):
    """위험이 달라지는 칸이 든 줄과, YAML이면 그 아래에 이어 적은 목록까지 든 줄 번호."""
    out, deep = set(), None
    for n, row in enumerate(rows, 1):
        body = row.strip()
        if not body or body[0] == "#":
            continue
        pad = len(row) - len(row.lstrip())
        deep = deep if deep is not None and (pad > deep or pad == deep and body.startswith("- ")) else None
        named = next((m for m in FIELD.finditer(row) if matters(m[1], m[2])), None)
        if named is None and body.lstrip("- ").startswith("resources:") and (body.endswith("]") or next((x.strip() for x in rows[n:n + 5] if x.strip()), "").startswith("- ")):  # 권한(RBAC)의 resources. 컨테이너의 resources는 메모리 한도다
            named = re.search("resources", row)
        if deep is not None or named:
            out.add(n)
            if deep is None and body.endswith((":", "[", "{")):
                at = named.start(1) if named.re is FIELD else named.start()
                deep = at - (row[at - 1:at] in ("'", '"'))  # JSON은 이름 앞의 따옴표부터가 들여쓰기다
    return out


ASKS = re.compile(r"\b(var|local)\.([A-Za-z_][\w-]*)|\bmodule\.([A-Za-z_][\w-]*)\.([\w-]+)|\bdata\.aws_iam_policy_document\.([\w-]+)")


def facts(files, text, own, spots):
    """설정 발견마다 [그 자리의 내용의 해시, 자원의 이름]. 내용: 까닭이 된 줄(한 줄일 때)과 그것을 둘러싼 덩어리에서 위험이 달라지는 줄, 그 줄이 가리키는 값(변수, locals, 모듈에 넘긴 값, tfvars, 차트의 values).
    22번 포트를 받아들인 뒤 tfvars에서 3389로 바꿔도 다시 물어야 한다. spots: [파일, 줄, 끝 줄, 덩어리의 처음, 끝]."""
    defs, everywhere, target = {}, {}, {}  # (폴더, 종류, 이름) → [(적은 폴더, 글)], 어느 폴더에 줄지 모르는 값, (폴더, 모듈) → 불린 폴더
    for f, (_, calls, parts) in own.items():
        d = str(PurePosixPath(f).parent)
        for word, names, body, _, _ in parts:
            if word == "variable" and names:
                defs.setdefault((d, "var", names[0]), []).append((d, body))
            elif word == "output" and names:
                defs.setdefault((d, "out", names[0]), []).append((d, body))
            elif word == "locals":
                for k, x in statements(body):
                    defs.setdefault((d, "local", k), []).append((d, x))
            elif word == "data" and names[:1] == ["aws_iam_policy_document"]:
                rows = body.split("\n")
                defs.setdefault((d, "doc", names[-1]), []).append((d, "\n".join(rows[n - 1] for n in sorted(risky(rows)))))
            elif word == "module" and names and calls.get(names[0], ("",))[0].startswith(("./", "../")):
                target[d, names[0]] = to = os.path.normpath(PurePosixPath(d) / calls[names[0]][0])
                for k, x in statements(body):
                    defs.setdefault((to, "var", k), []).append((d, x))
    for f in sorted(files) if own else ():
        if f.endswith((".tfvars", ".tfvars.json")) or f.endswith(".hcl") and "terragrunt" in PurePosixPath(f).name:
            for k, x in sets(f, text(f)):
                everywhere.setdefault(k, []).append((str(PurePosixPath(f).parent), x))
    tidy = lambda x: hashlib.sha256(" ".join(x.split()).encode("utf-8", "replace")).hexdigest()  # noqa: E731

    @functools.lru_cache(maxsize=None)
    def follow(d, kind, name):
        """이 이름이 가리키는 값을 적은 글들의 해시."""
        out, seen, todo = [], set(), [(d, kind, name)]
        while todo and len(seen) < 200:
            if (now := todo.pop()) not in seen:
                seen.add(now)
                for at, x in [*defs.get(now, ()), *(everywhere.get(now[2], ()) if now[1] == "var" else ())]:
                    out.append(tidy(x))
                    todo += asked_in(at, x)
        return sorted(out)

    def asked_in(d, x):
        return [(d, m[1], m[2]) if m[1] else (d, "doc", m[5]) if m[5] else (target.get((d, m[3]), ""), "out", m[4]) for m in ASKS.finditer(x)]
    charts = {str(PurePosixPath(f).parent) for f in files if PurePosixPath(f).name == "Chart.yaml"}
    helpers = {}  # 차트의 도우미: 이름 → 적은 글들
    for f in sorted(files) if charts else ():
        if "templates/" in f and (at := list(DEFINE.finditer(body := text(f)))):
            for m, after in zip(at, [*(x.start() for x in at[1:]), None]):
                helpers.setdefault(m[1], []).append(body[m.end():after])

    @functools.lru_cache(maxsize=None)
    def helped(chart, name):
        """차트의 도우미가 만드는 값: 도우미의 글과 그것이 쓰는 values의 해시. 도우미가 부르는 도우미까지."""
        out, seen, todo = [], set(), [name]
        while todo and len(seen) < 100:
            if (now := todo.pop()) not in seen:
                seen.add(now)
                for x in helpers.get(now, ()):
                    out += [tidy(x), *(y for key in VALUES.findall(x) for y in valued(chart, key))]
                    todo += INCLUDE.findall(x)
        return sorted(out)

    lists = [f for f in sorted(files) if charts and re.fullmatch(r"values.*\.ya?ml", PurePosixPath(f).name)]

    @functools.lru_cache(maxsize=None)
    def valued(chart, key):
        """차트의 values 파일에서 이 이름으로 적은 값의 해시."""
        return [tidy(x) for f in lists if chart == "." or f.startswith(chart + "/") for x in under(text(f), key)]
    want, answer = {}, {}
    for f, a, b, top, end in spots:
        want.setdefault(f, set()).add((a or 0, b or 0, top or 0, end or 0))
    for f, asks in want.items():
        body, d = text(f) if f in files else "", str(PurePosixPath(f).parent)
        chart = next((str(x) for x in PurePosixPath(f).parents if str(x) in charts), None) if "{{" in body else None
        body = plain(body) if f in own and not f.endswith(".json") else body
        rows, ends = body.split("\n"), [m.start() for m in re.finditer("\n", body)]  # 자원의 위치도 주석을 뺀 글에서 센 것이다
        doc, risk = documents(rows, {x[0] for x in asks}) if f.endswith(MANY) and body.lstrip()[:1] != "{" else {}, sorted(risky(rows))
        blocks = [(bisect_left(ends, start) + 1, bisect_left(ends, stop - 1) + 1, ".".join(names[:2])) for word, names, _, start, stop in own.get(f, ((), (), ()))[2] if word == "resource"]
        firsts = [x[0] for x in blocks]
        given = cfn(body) if f not in own and not chart and "Parameters" in body and "Resources" in body else {}  # CloudFormation의 파라미터와 기본값

        @functools.lru_cache(maxsize=None)
        def told(n, more=True):
            """n번째 줄과, 그 줄이 가리키는 값의 해시. more가 아니면 0.6.0이 본 것만."""
            out = [tidy(rows[n - 1])]
            if more and given:
                out += [tidy(f"{k}={given[k]}") for m in REFER.finditer(rows[n - 1]) if (k := m[1] or m[2] or m[3]) in given]
            if more and chart:
                out += [x for name in INCLUDE.findall(rows[n - 1]) for x in helped(chart, name)]
            if f in own:
                out += [x for ask in asked_in(d, rows[n - 1]) for x in follow(*ask)]
            elif chart:
                out += [x for key in re.findall(r"\.Values\.(?:[\w-]+\.)*([\w-]+)", rows[n - 1]) for x in valued(chart, key)]
            return " ".join(out)
        for x in asks:
            near = risk if chart else risk[bisect_left(risk, min(x[0], x[2] or x[0])):bisect_right(risk, max(x[1], x[3]))]  # 차트의 줄 번호는 그려 낸 뒤의 것이라 틀의 줄과 다를 수 있다
            lines = ({x[0]} if x[0] == x[1] else set()) | set(near[:400])
            i = bisect_right(firsts, x[0]) - 1
            full, was = (hashlib.sha256("\n".join([doc.get(x[0], ""), *(told(n, more) for n in sorted(lines) if 0 < n <= len(rows))]).encode("utf-8", "replace")).hexdigest() for more in (True, False))
            answer[f, x] = [full, blocks[i][2] if i >= 0 and x[0] <= blocks[i][1] else "" if chart else doc.get(x[0], ""), was]
    return [answer[f, tuple(v or 0 for v in x)] for f, *x in spots]


REFER = re.compile(r"""!Ref[ \t]+["']?(\w+)|["']?Ref["']?[ \t]*:[ \t]*["']?(\w+)|\$\{(\w+)\}""")


def words(node, whole):
    """문장 하나를 이루는 것들. whole이 아니면 상수의 값과 안에 든 문장(if, for, 함수의 몸통), 사전({…})의 내용은 뺀다. whole이면 상수와, try 안에 든 문장까지 넣는다."""
    out, todo = [], [node]
    skip = () if whole and isinstance(node, (ast.Try, ast.TryStar)) else ("body", "orelse", "handlers", "finalbody", "cases")
    while todo:
        x = todo.pop()
        if isinstance(x, ast.Constant):
            out.append(repr(x.value)[:10_000] if whole else type(x.value).__name__)
        elif isinstance(x, ast.AST):
            out.append(type(x).__name__)
            if whole or not isinstance(x, ast.Dict):
                todo += [v for k, v in reversed(list(ast.iter_fields(x))) if k not in ("kind", "type_comment") and (k not in skip or not isinstance(node, ast.stmt) or x is not node and not isinstance(v, list))]
        elif isinstance(x, list):
            out.append(str(len(x)))
            todo += reversed(x)
        else:
            out.append(str(x))
    return hashlib.sha256(" ".join(out).encode("utf-8", "replace")).hexdigest()


COMMANDS = {"B602", "B603", "B604", "B605", "B606", "B607"}


def entry(key):
    """사전에서 이 값이 놓인 곳의 이름. 비밀값처럼 보이는 열쇠는 적지 않는다."""
    return key.value if isinstance(key, ast.Constant) and isinstance(key.value, str) and re.fullmatch(r"[A-Za-z_][A-Za-z_ .-]{0,40}", key.value) else "?"


def shape(root, asks):
    """asks마다 [그 자리의 이름, 내용의 해시]. 이름은 들어 있는 함수와 그 문장의 모양이라, 다른 곳을 고쳐 줄이 밀리거나 앞의 발견이 사라져도 바뀌지 않는다. 사전 안의 값은 열쇠까지 넣는다.
    글자와 숫자는 비밀값일 수 있어 이름에서 뺀다. 그래서 같은 함수에 모양이 같은 문장이 둘이면 이름도 같다. 내용의 해시는 부른 쪽이 프로젝트의 키로 다시 가린다.
    너무 크거나 풀지 못한 파일은 파일 전체의 내용으로 답한다."""
    at, now, out, done, texts, whole, put = {}, None, {}, {}, {}, "", {}
    for i, rule, rel, line, col in sorted(asks, key=lambda x: x[2]):
        if rel != now:  # 파일 하나씩 읽고 버린다. 모두 들고 있으면 큰 저장소에서 메모리가 모자란다
            at, now, done, texts, whole, put = {}, rel, {}, {}, "", {}
            try:
                with open(p := Path(root, rel), "rb") as f:
                    whole = hashlib.file_digest(f, "sha256").hexdigest()
                if p.stat().st_size <= MAX_CODE:
                    todo = [(ast.parse(p.read_bytes()), "", None, "")]
                    while todo:
                        node, inside, line_, keys = todo.pop()
                        line_ = node if isinstance(node, ast.stmt) else line_
                        if hasattr(node, "lineno"):
                            at.setdefault((node.lineno, node.col_offset), (inside, line_, keys))
                            if isinstance(node, ast.Constant):
                                texts[node.lineno, node.col_offset] = repr(node.value)
                        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            inside = f"{inside}.{node.name}".strip(".")
                        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                            for x in node.targets if isinstance(node, ast.Assign) else [node.target]:
                                if isinstance(x, ast.Name):
                                    put.setdefault((inside, x.id), []).append(node)
                        if isinstance(node, ast.Dict):
                            todo += [(v, inside, line_, f"{keys}/{entry(k)}"[-400:]) for k, v in zip(node.keys, node.values)]
                            todo += [(k, inside, line_, keys) for k in node.keys if k]
                        else:
                            todo += [(kid, inside, line_, keys) for kid in ast.iter_child_nodes(node)]
            except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
                at = {}
        inside, node, keys = at.get((line, col), ("", None, ""))
        name = inside if len(inside) <= 120 else hashlib.sha256(inside.encode("utf-8", "replace")).hexdigest()[:16]
        if node and node not in done:  # 긴 목록 하나에 발견이 몇천 개일 수 있다
            done[node] = words(node, False), words(node, True)
        full = done[node][1] if node else whole
        if node and rule in COMMANDS:  # 명령을 윗줄에서 정했으면(cmd = "ls " + name) 그 줄이 바뀌어도 내용이 바뀐 것이다
            if (node, inside) not in done:
                names = {x.id for x in ast.walk(node) if isinstance(x, ast.Name)} if not hasattr(node, "body") else set()
                names |= {x.id for n in sorted(names)[:50] for one in put.get((inside, n), ())[:20] for x in ast.walk(one.value or one) if isinstance(x, ast.Name)}
                above = [words(one, True) for n in sorted(names)[:100] for one in put.get((inside, n), ())[:20] if one is not node]
                done[node, inside] = hashlib.sha256(" ".join([full, *above]).encode()).hexdigest() if above else full
            full = done[node, inside]
        only = texts.get((line, col)) if rule in ("B105", "B106", "B107") else None  # 비밀번호를 적은 자리. 같은 문장의 다른 값이 바뀐 것은 상관없다
        out[i] = [f"{name}|{hashlib.sha256((done[node][0] + keys).encode('utf-8', 'replace')).hexdigest()[:12]}", *(hashlib.sha256((only or "").encode("utf-8", "replace")).hexdigest() if only else x for x in (full, done[node][1]))] if node else ["", whole, whole]
    return out


def python(cell):
    """노트북의 칸 하나를 파이썬으로. %matplotlib, !pip처럼 노트북만 아는 줄은 뺀다. 셸이나 다른 언어로 적은 칸은 빈 글."""
    rows = cell.split("\n")
    if rows[0].startswith("%%") and rows[0][2:].split()[:1] not in (["time"], ["timeit"], ["capture"], ["prun"], ["python"], ["python3"], ["writefile"]):
        return ""
    rows = [re.sub(r"^(\s*)%(?:time|timeit|prun)[ \t]+(?:-\w+[ \t]*\d*[ \t]+)*(?=\S)", r"\1", row) for row in rows]  # %time 뒤는 파이썬이다
    rows = [re.sub(r"\S.*", "pass", row) if row.lstrip()[:1] in ("%", "!", "?") else row for row in rows]
    return "\n".join(re.sub(r"\S.*", "pass", row) if row.rstrip()[-1:] == "?" and "#" not in row else row for row in rows)  # 이름?은 도움말이다


def notebooks(root, books, to):
    """노트북마다 파이썬으로 풀리는 칸을 모아 번호.py에 적는다. 답: 풀지 못한 칸이 있는 노트북 [번호, 수]. 읽지 못한 노트북도 1로 센다."""
    out = []
    for n, rel in enumerate(books):
        lost, good = 0, []
        try:
            if (p := Path(root, rel)).stat().st_size > MAX_BOOK:
                raise ValueError("너무 큼")
            doc = json.loads(p.read_bytes())
            about = doc.get("metadata") or {}
            language = str((about.get("language_info") or {}).get("name") or (about.get("kernelspec") or {}).get("language") or "python").lower()
            cells = [*(doc.get("cells") or []), *(c for w in doc.get("worksheets") or [] for c in w.get("cells") or [])]
            for c in cells if language.startswith(("python", "ipython")) else ():
                if c.get("cell_type") != "code":
                    continue
                body = c.get("source", c.get("input")) or ""
                body = python("".join(body) if isinstance(body, list) else str(body))
                try:
                    ast.parse(body)
                    good.append(body)
                except (SyntaxError, ValueError, RecursionError, MemoryError):
                    lost += 1
        except (OSError, ValueError, AttributeError, TypeError, RecursionError, MemoryError):
            lost += 1
        if any(x.strip() for x in good):
            Path(to, f"{n}.py").write_bytes("\n".join(good).encode("utf-8", "replace"))
        if lost:
            out.append([n, lost])
    return out


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    resource.setrlimit(resource.RLIMIT_CPU, (65, 65))  # 서버가 먼저 꺼져도 혼자 계속 돌지 않는다
    root, given_ = Path(sys.argv[1]), json.loads(Path(sys.argv[2]).read_text())
    if isinstance(given_, list):
        json.dump(shape(root, given_), sys.stdout)
        sys.exit()
    if "books" in given_:
        json.dump(notebooks(root, given_["books"], given_["to"]), sys.stdout)
        sys.exit()

    @functools.lru_cache(maxsize=64)
    def text_(rel):
        with open(root / rel, "rb") as f:
            return f.read(MAX_BYTES).decode("utf-8-sig", "replace").replace("\r\n", "\n")
    every = {Path(d, n).relative_to(root).as_posix() for d, _, names in os.walk(root) for n in names}
    late_ = {rel: p for p in Path(given_["late"]).rglob("*") if p.is_file() and re.search(r"\.tfvars(?:\.json)?$|values[^/]*\.ya?ml$|samconfig[^/]*\.(?:toml|ya?ml)$|(?:^|/)(?:\.env[^/]*|Makefile)$|\.sh$", rel := p.relative_to(given_["late"]).as_posix())} if given_.get("late") else {}
    missed_, vague_, kept_, own_ = look(every | set(late_), lambda f: late_[f].read_bytes()[:MAX_BYTES].decode("utf-8-sig", "replace") if f in late_ else text_(f), set(given_["seen"]), set(given_["tf"]), set(given_["broken"]), set(late_))
    json.dump({"missed": missed_, "vague": [[*k[:3], n, k[3]] for k, n in sorted(vague_.items())], "kept": kept_, "names": facts(every, text_, own_, given_["at"])}, sys.stdout)
