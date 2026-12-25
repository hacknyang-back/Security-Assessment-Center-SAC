"""새로 더한 화면을 브라우저로 쓴다: 다른 도구의 결과, AI 의견과 연결, 백업과 복원, 그래프 옮기기. AI는 부르지 않고 연결 규격만 시험한다."""
import json
import re

import httpx
import pytest

from .test_browser import expect, nav, new_project, page, panel, pw, pytestmark, shot, site  # noqa: F401
from .test_cloud import aws_world, collect, k8s_world, later, ncp_world
from .test_outside import doc, result

C2 = "2" * 40
SMALL, WIDE = {"width": 390, "height": 844}, {"width": 1440, "height": 900}


def fits(page, name):
    """좁은 화면에서도 가로로 넘치지 않는다."""
    page.set_viewport_size(SMALL)
    over = page.evaluate("Math.max(document.documentElement.scrollWidth - innerWidth, (m => m.scrollWidth - m.clientWidth)(document.querySelector('.hn-main')))")
    shot(page, f"{name}-390")
    page.set_viewport_size(WIDE)
    shot(page, name)
    assert over <= 0, f"{name}: 가로로 {over}px 넘침"


@pytest.fixture
def shop(page, site):
    """범위가 있는 프로젝트. 서버는 두 대, 근거는 아직 없다."""
    new_project(page, "다른 결과 시험")
    nav(page, "검토 범위")
    page.get_by_label("목표 커밋", exact=True).fill(C2)
    page.get_by_label("목표 이미지", exact=True).fill("sha256:" + "c" * 64)
    page.get_by_label("이 이미지로 돌아야 하는 서버").fill("app-a, app-b")
    page.get_by_role("button", name="범위 만들기").click()
    expect(page.get_by_text("S1 범위를 만들었습니다")).to_be_visible()
    page.pid = re.search(r"p=([\w-]+)", page.url).group(1)
    return page


def give(page, name, d):
    nav(page, "다른 도구의 결과")
    box = panel(page, "결과 파일 넣기")
    box.get_by_label("SARIF 2.1.0 파일").set_input_files({"name": name, "mimeType": "application/json", "buffer": json.dumps(d).encode()})
    box.get_by_role("button", name="내용 확인하기").click()


def test_outside_results(shop):
    page, evil = shop, "<img src=x onerror=\"document.title='뚫림'\">"
    here = {"originalUriBaseIds": {"%SRCROOT%": {"uri": "file:///home/dev/shop/"}}}  # 도구가 적은, 돌린 폴더
    give(page, "a.sarif", doc(result(title=evil), result("injection", "Raw SQL", "src/db.py", 7, "critical"), **here))
    look = panel(page, "저장하기 전에 확인")
    expect(look).to_contain_text("결과 2건을 같은 문제끼리 묶어 2건으로 봅니다. 이 도구의 첫 결과입니다.")
    expect(look).to_contain_text("AI가 만든 결과")
    look.get_by_role("button", name="이 결과 저장").click()
    rows = panel(page, "가져온 결과")
    expect(rows.locator("tbody tr")).to_have_count(2)
    rows.get_by_role("button", name=re.compile("onerror")).click()
    expect(rows).to_contain_text("Missing control: owner check")
    assert page.locator(".hn-main img").count() == 0 and "뚫림" not in page.title()
    rows.get_by_role("button", name=re.compile("onerror")).click()
    rows.get_by_role("button", name=re.compile("Raw SQL")).click()
    rows.get_by_label("사람의 확인").nth(1).select_option("confirmed")
    rows.get_by_label("무엇을 보고 확인했나").fill("코드를 읽음")
    rows.get_by_role("button", name="저장", exact=True).click()
    expect(rows.locator("tbody tr").first).to_contain_text("실제 문제로 확인함")
    fits(page, "outside")
    give(page, "b.sarif", doc(result("xss", "Raw HTML", "page.py")))  # 어디서 돌렸는지 적혀 있지 않고 겹치는 문제도 없으면, 앞의 것이 없어졌다고 하지 않는다
    expect(panel(page, "저장하기 전에 확인")).to_contain_text("처음 나옴 1건, 이번에 확인 못 함 2건")
    panel(page, "저장하기 전에 확인").get_by_role("button", name="버리기").click()
    give(page, "b.sarif", doc(result("xss", "Raw HTML", "page.py"), **here))
    expect(panel(page, "저장하기 전에 확인")).to_contain_text("처음 나옴 1건, 이번 결과에 없음 2건")
    panel(page, "저장하기 전에 확인").get_by_role("button", name="이 결과 저장").click()
    expect(rows.locator("tbody tr")).to_have_count(3)
    expect(rows).to_contain_text("이번 결과에 없음")
    give(page, "b.sarif", {"version": "2.0"})
    expect(panel(page, "결과 파일 넣기").get_by_role("alert")).to_have_text("SARIF 2.1.0 파일이 아닙니다")
    nav(page, "Trust Center")
    expect(page.locator(".areas")).to_contain_text("다른 도구의 결과")
    assert [p for p in page.problems if "400" not in p] == []


def test_ai_connection_and_opinion(shop, site):
    page = shop
    give(page, "a.sarif", doc(result()))
    panel(page, "저장하기 전에 확인").get_by_role("button", name="이 결과 저장").click()
    expect(page.get_by_text("결과를 저장했습니다")).to_be_visible()
    nav(page, "AI 의견")
    expect(panel(page, "연결")).to_contain_text("꺼져 있음")
    page.get_by_role("button", name="새 연결 만들기").click()
    box = panel(page, "새 연결")
    expect(box).to_contain_text("가져온 결과 1건")
    expect(box.locator(".sample").first).to_contain_text("Order lookup skips the owner check")
    box.get_by_label("연결할 AI 프로그램").fill("Claude Code")
    box.get_by_label(re.compile("의견을 남기는 것도")).check()
    box.get_by_role("button", name="연결 만들기").click()
    assert box.locator(".sample").count() == 1  # 어디로 가는지 확인하지 않으면 만들지 않는다
    box.get_by_label(re.compile("회사의 서버로 갈 수 있다는 것을 확인")).check()
    box.get_by_role("button", name="연결 만들기").click()
    command = box.locator(".sample").nth(1).inner_text()
    url, token = re.search(r"sac-prism (\S+) --header \"Authorization: Bearer (\S+)\"", command).groups()
    assert url == f"{site.url}/mcp"

    def rpc(method, want=200, **params):
        r = httpx.post(url, headers={"Authorization": f"Bearer {token}", "MCP-Protocol-Version": "2025-11-25"}, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        assert r.status_code == want
        return r.json()

    x = json.loads(rpc("tools/call", name="list_findings", arguments={"from": "outside"})["result"]["content"][0]["text"])["data"]["rows"][0]
    assert not rpc("tools/call", name="save_opinion", arguments={"text": "주문 번호로 다른 사람의 주문을 볼 수 있어 보입니다.\n<b>코드</b>를 확인하세요.", "evidence": [x["id"]]})["result"]["isError"]
    assert rpc("tools/call", name="approve", arguments={})["error"]
    fits(page, "ai-connect")
    nav(page, "Trust Center")
    nav(page, "AI 의견")
    said = panel(page, "AI가 남긴 의견")
    expect(said).to_contain_text("<b>코드</b>를 확인하세요.")
    said.get_by_label("무엇을 보고 확인했나").fill("코드를 읽음")
    said.get_by_role("button", name="읽었다고 남기기").click()
    expect(said).to_contain_text("사람이 읽음: 도움이 됨")
    links = panel(page, "연결")
    links.locator("summary").click()
    expect(links).to_contain_text("거부: 없는 도구")
    fits(page, "ai")
    links.get_by_role("button", name="끊기").click()
    expect(links).to_contain_text("끊은 연결")
    rpc("tools/list", 401)
    assert page.problems == []


def test_backup_and_restore(shop):
    page = shop
    nav(page, "프로젝트")
    row = page.locator("tr", has_text="다른 결과 시험").last
    with page.expect_download() as d:
        row.get_by_role("button", name="백업 받기").click()
    assert re.fullmatch(r"prism-backup-\d{4}-\d\d-\d\d\.zip", d.value.suggested_filename)
    raw = d.value.path().read_bytes()
    box = panel(page, "백업에서 복원")
    box.get_by_label("백업 파일(zip)").set_input_files({"name": "x.zip", "mimeType": "application/zip", "buffer": raw[:200]})
    box.get_by_role("button", name="내용 확인하기").click()
    expect(box.get_by_role("alert")).to_contain_text("백업 파일을 읽지 못했습니다")
    box.get_by_label("백업 파일(zip)").set_input_files({"name": "x.zip", "mimeType": "application/zip", "buffer": raw})
    box.get_by_role("button", name="내용 확인하기").click()
    box.get_by_label("새 프로젝트 이름").fill("복원한 것")
    fits(page, "restore")
    box.get_by_role("button", name="새 프로젝트로 복원").click()
    expect(box).to_contain_text("원본과 같습니다")
    expect(page.locator("tr", has_text="복원한 것").first).to_contain_text("백업에서 복원함(다른 결과 시험")
    box.get_by_role("link", name="복원한 것").click()
    expect(page.locator(".hn-server-card")).to_contain_text("복원한 것")
    assert [p for p in page.problems if "400" not in p] == []


def test_graph_move_and_save(shop):
    page = shop
    nav(page, "관계 그래프")
    node = page.locator('.cy-node[data-id="server:app-a"]')
    was = node.evaluate("e => [e.style.left, e.style.top]")
    b = node.bounding_box()
    page.mouse.move(b["x"] + 40, b["y"] + 20)
    page.mouse.down()
    page.mouse.move(b["x"] + 90, b["y"] + 150, steps=6)
    page.mouse.up()
    expect(page.get_by_text("대상을 옮겼습니다.")).to_be_visible()
    assert page.locator(".graph.open").count() == 0  # 끌어 옮긴 것은 고른 것이 아니다
    now = node.evaluate("e => [e.style.left, e.style.top]")
    assert now != was
    page.get_by_role("button", name="이 배치 저장").click()
    expect(page.get_by_text("저장한 배치로 보고 있습니다.")).to_be_visible()
    page.reload()
    expect(page.get_by_text("저장한 배치로 보고 있습니다.")).to_be_visible()
    assert node.evaluate("e => [e.style.left, e.style.top]") == now
    page.get_by_label("대상 고르기", exact=True).select_option("server:app-a")
    one = page.locator(".cy-node.off").count()
    page.get_by_role("button", name="두 단계까지").click()
    assert page.locator(".cy-node.off").count() < one
    shot(page, "graph-moved")
    page.locator(".graph").get_by_role("button", name="닫기").click()
    page.get_by_role("button", name="처음 배치로").click()
    expect(page.get_by_text("저장한 배치로 보고 있습니다.")).to_have_count(0)
    assert node.evaluate("e => [e.style.left, e.style.top]") == was
    before = page.locator(".cy-stage").evaluate("e => e.style.transform")
    page.get_by_role("button", name="확대").click()
    assert page.locator(".cy-stage").evaluate("e => e.style.transform") != before
    assert page.problems == []


def test_dragging_a_picked_node_keeps_the_view_still(shop):
    """고른 대상을 끄는 동안 화면이 따라 움직이지 않고, 대상은 마우스를 그대로 따라온다."""
    page = shop
    nav(page, "관계 그래프")
    page.get_by_label("대상 고르기", exact=True).select_option("server:app-a")
    node, view = page.locator('.cy-node[data-id="server:app-a"]'), lambda: page.locator(".cy-stage").evaluate("e => e.style.transform")
    page.wait_for_timeout(500)
    was, b = view(), node.bounding_box()
    page.mouse.move(b["x"] + 30, b["y"] + 15)
    page.mouse.down()
    for n in (20, 40, 60):
        page.mouse.move(b["x"] + 30 + n, b["y"] + 15 + n)
        page.wait_for_timeout(100)
        now = node.bounding_box()
        assert view() == was and abs(now["x"] - b["x"] - n) <= 2 and abs(now["y"] - b["y"] - n) <= 2, (n, now, b)
    page.mouse.up()


def test_one_broken_page_leaves_the_rest(shop):
    """자료 하나가 이상해 화면을 그리지 못해도 메뉴와 다른 화면은 쓸 수 있다. 시각이 이상하면 적힌 그대로 보인다."""
    page = shop
    give(page, "a.sarif", doc(result()))
    panel(page, "저장하기 전에 확인").get_by_role("button", name="이 결과 저장").click()
    expect(panel(page, "가져온 결과").locator("tbody tr")).to_have_count(1)
    change = lambda f: lambda r: (lambda d: (f(d), r.fulfill(json=d)))(r.fetch().json())  # noqa: E731
    page.route("**/outside", change(lambda d: d["files"][0].update(imported_at="zz")))
    page.reload()
    expect(panel(page, "넣은 파일")).to_contain_text("zz")
    page.route("**/outside/findings*", change(lambda d: d["rows"][0].update(title={"a": 1})))
    page.reload()
    expect(page.get_by_text("이 화면을 그리지 못했습니다.")).to_be_visible()
    page.unroute_all()
    nav(page, "Trust Center")
    cloud = page.locator(".areas li", has_text="클라우드 구성")
    expect(cloud.get_by_role("link", name="발견 보기")).to_be_visible()
    cloud.get_by_role("link", name="클라우드 자료 보기").click()
    expect(panel(page, "모아서 올리기")).to_be_visible()
    page.problems.clear()  # 일부러 깨뜨린 화면의 오류


def test_cloud_report_from_upload_to_fixed(shop, tmp_path):
    """클라우드 자료: 확인하고 저장하고, 고친 뒤의 자료를 올리면 고쳐진 것이 보인다."""
    page, raw = shop, collect(tmp_path, aws_world())

    def upload(text):
        nav(page, "클라우드 자료")
        box = panel(page, "모아서 올리기")
        box.get_by_label("계정 이름").fill("shop 운영")
        box.locator("input[type=file]").set_input_files({"name": "aws.json", "mimeType": "application/json", "buffer": text.encode()})
        box.get_by_role("button", name="내용 확인하기").click()

    upload(raw.replace('"found"', '"password": "real-secret-1", "found"'))
    expect(panel(page, "모아서 올리기")).to_contain_text("받지 않았습니다")
    assert "real-secret-1" not in page.locator("body").inner_text()
    upload(later(raw, 0))
    look = panel(page, "shop 운영: 저장하기 전에 확인")
    expect(look).to_contain_text("DB 포트 3306: 공인 주소가 있는 RDS shop-db에 붙어 있음")
    look.get_by_role("button", name="이 자료 저장").click()
    mine = panel(page, "shop 운영: 문제 14건")
    mine.get_by_role("button", name="IMDSv1을 허용하는 EC2").click()
    expect(mine).to_contain_text("HttpTokens=required")
    expect(mine).to_contain_text("확인하지 못한 것")
    fits(page, "cloud")
    upload(later(raw, 5, lambda f, d: f["groups"][0].update(open=[])))
    panel(page, "shop 운영: 저장하기 전에 확인").get_by_role("button", name="이 자료 저장").click()
    expect(panel(page, "shop 운영: 문제 13건")).to_contain_text("고쳐진 것을 새 자료로 확인함")
    nav(page, "Trust Center")
    expect(page.locator(".areas")).to_contain_text("실제 AWS에서 본 문제 13건")


@pytest.mark.parametrize("tab,label,world,args,tool,count,seen", [
    ("Kubernetes", "클러스터 이름", k8s_world, ("k8s",), "kubectl", 11, "클러스터 0a1b2c3d"), ("네이버 클라우드", "계정 이름", ncp_world, ("ncp", "--region", "KR"), "ncloud", 5, "리전 KR")])
def test_kubernetes_and_naver_reports(shop, tmp_path, tab, label, world, args, tool, count, seen):
    """사업자를 고르면 안내와 정책이 바뀌고, 올린 자료에는 AWS에만 뜻이 있는 Terraform 비교가 나오지 않는다."""
    page = shop
    nav(page, "클라우드 자료")
    box = panel(page, "모아서 올리기")
    box.get_by_role("button", name=tab, exact=True).click()
    expect(box).to_contain_text(f"collect_cloud.py {args[0]}")
    for link in box.locator("a[download]").all():
        assert page.request.get(link.evaluate("e => e.href")).ok
    box.get_by_label(label).fill("shop")
    box.locator("input[type=file]").set_input_files({"name": "x.json", "mimeType": "application/json", "buffer": collect(tmp_path, world(), *args, tool=tool).encode()})
    box.get_by_role("button", name="내용 확인하기").click()
    panel(page, "shop: 저장하기 전에 확인").get_by_role("button", name="이 자료 저장").click()
    mine = panel(page, f"shop: 문제 {count}건")
    expect(mine).to_contain_text(seen)
    expect(mine).not_to_contain_text("Terraform")
    fits(page, f"cloud-{args[0]}")
    assert page.problems == []
