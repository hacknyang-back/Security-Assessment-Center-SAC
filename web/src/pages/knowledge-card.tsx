// 지식센터의 카드 하나. 해설 카드는 공격 흐름과 코드까지, 기본 카드는 공식 기록과 쉬운 말 풀이까지 보여 준다.
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Btn, link, Note, Panel, useApp, useData, Wait } from '../ui'
import { BaseRow, CoreCard, day, Ext, LEVEL, Marks, Rich, titleOf, type Book, type Mine } from './knowledge'

type Src = string[]
type Said = { text: string; src: Src }
type Card = {
  id: string; cve: string[]; related_cve: { id: string; note: string }[]; name: string; nickname: string; summary: string; category: string; tags: string[]
  date: { value: string; label: string; src: Src }; severity: { score: number | null; version: string | null; level: string | null; by: string | null }
  facts: { cve: string; cve_published: string; cvss: { version: string; score: number; severity: string; vector: string; by: string }[]; cwe: string[]; kev: { listed: boolean; added: string | null; ransomware: boolean } }[]
  affected: { product: string; versions: string; fixed: string; src: Src }[]; story: Said[]; cause: Said
  attack: { actors: { id: string; label: string; role: 'attacker' | 'victim' | 'component' }[]; steps: { from: string; to: string; title: string; detail: string }[]; result: string; src: Src }
  code: { kind: 'patch' | 'principle' | 'none'; lang?: string; vulnerable?: string; fixed?: string; why?: string; notice?: string; src?: Src; reason?: string; instead?: { title: string; head: string[]; rows: string[][] } }
  conditions: { login: string; interaction: string; reach: string; settings: string[]; src: Src }
  traces: { items: { where: string; what: string }[]; detect: string[]; limits: string | null; src: Src }; defense: { now: string[]; later: string[]; src: Src }; impact: Said[]
  ai: Record<'found' | 'attack', { confirmed: boolean; text: string | null; src: Src }>; lesson: string; unverified: string[]; related: string[]
  sources: { id: string; title: string; publisher: string; kind: string; url: string; read: boolean; checked: string }[]; updated: string
}
type Props = { book: Book; mine?: Mine; back: string }

const List = ({ items, children }: { items: string[]; children?: ReactNode }) => <ul className="kc-dots">{items.map((x, i) => <li key={i}><Rich>{x}</Rich></li>)}{children}</ul>
const CWE = ({ ids, book }: { ids: string[]; book: Book }) => <>{ids.map(w => { const c = book.cwe.cwe[w]; return <div key={w}><dt>{w}</dt><dd>{c ? <><b>{c.name}</b>. {c.text}</> : '설명 없음'}</dd></div> })}</>

/** 창 제목에 카드 이름을 넣고, 카드를 떠나면 되돌린다 */
const useTitle = (name?: string) => useEffect(() => {
  if (!name) return
  const was = document.title
  document.title = `${name} · 취약점 지식센터`
  return () => { document.title = was }
}, [name])

/** 이 프로젝트의 점검에서 같은 CVE가 나왔을 때만 보인다 */
function InMine({ rows }: { rows: Mine['rows'] }) {
  const { project } = useApp()
  if (!rows.length || !project) return null
  const open = rows.reduce((n, r) => n + r.open, 0)
  return (
    <Note tone={open ? 'warn' : 'ok'}><b>{project.name}에서도 찾았습니다.</b> {rows.map(r => (
      <span key={r.cve} className="kc-found"><a href={link('findings', { p: project.id, q: r.cve })}>{r.cve}</a> {r.packages.join(', ')} ({r.open ? `${r.open}건 열림` : '모두 닫음'})</span>))}
      <small>버전이 맞는다는 뜻입니다. 이 서비스가 실제로 뚫리는지는 아래 공격 조건과 맞춰 보세요.</small></Note>
  )
}

// ---------------- 공격 흐름: 등장하는 것을 위에 세우고 단계마다 화살표를 긋는다
const ROLE = { attacker: '공격하는 쪽', victim: '공격받는 쪽', component: '사이에 있는 것' }
function Flow({ a, refs }: { a: Card['attack']; refs: ReactNode }) {
  const [at, setAt] = useState<number>() // 한 단계씩 볼 때의 단계. 비어 있으면 모두 보인다
  const col = (id: string) => a.actors.findIndex(x => x.id === id), name = (id: string) => a.actors[col(id)]?.label
  const w = 100 / a.actors.length, last = a.steps.length - 1
  return (
    <Panel title="공격 흐름" meta={<span className="acts">{refs}{at === undefined ? <Btn className="sm" onClick={() => setAt(0)}>한 단계씩 보기</Btn>
      : <><Btn className="sm" disabled={at === 0} onClick={() => setAt(at - 1)}>이전</Btn><span role="status">{at + 1} / {last + 1} 단계</span><Btn className="sm" disabled={at === last} onClick={() => setAt(at + 1)}>다음</Btn><Btn className="sm" onClick={() => setAt(undefined)}>모두 보기</Btn></>}</span>}>
      <div className="kc-flow">
        <div className="kc-step kc-who"><div className="kc-actors" style={{ gridTemplateColumns: `repeat(${a.actors.length}, minmax(0, 1fr))` }}>{a.actors.map(x => <span key={x.id} data-role={x.role} title={ROLE[x.role]}>{x.label}</span>)}</div>
          <p className="kc-key">{(['attacker', 'component', 'victim'] as const).filter(r => a.actors.some(x => x.role === r)).map(r => <span key={r}><i data-role={r} />{ROLE[r]}</span>)}</p></div>
        <ol>{a.steps.map((s, i) => {
          const f = col(s.from), t = col(s.to), self = f === t
          return (
            <li key={i} className="kc-step" data-off={at !== undefined && i > at ? '' : undefined} data-on={at === i ? '' : undefined}>
              <div className="kc-lane" aria-hidden="true">{a.actors.map((x, n) => <u key={x.id} style={{ left: `${(n + .5) * w}%` }} />)}
                {self ? <span className="kc-self" style={{ left: `${(f + .5) * w}%` }}><em>{i + 1}</em></span>
                  : <span className="kc-arrow" data-to={t > f ? 'right' : 'left'} style={{ left: `${(Math.min(f, t) + .5) * w}%`, width: `${Math.abs(t - f) * w}%` }}><em>{i + 1}</em></span>}</div>
              <div className="kc-say"><b>{i + 1}. {s.title}</b><small>{self ? `${name(s.from)} 안에서` : `${name(s.from)} → ${name(s.to)}`}</small><p><Rich>{s.detail}</Rich></p></div>
            </li>)
        })}</ol>
      </div>
      {(at === undefined || at === last) && <p className="kc-result"><b>결과</b> <Rich>{a.result}</Rich></p>}
    </Panel>
  )
}

/** 상대편에 없는 줄만 표시한다. 무엇이 달라졌는지 바로 보이게 한다. */
function Code({ title, tone, text, other }: { title: string; tone: 'bad' | 'good'; text: string; other: string }) {
  const has = new Set(other.split('\n').map(l => l.trim()))
  return (
    <figure className="kc-code" data-tone={tone}><figcaption>{title}</figcaption>
      <pre tabIndex={0} role="group" aria-label={title}>{text.split('\n').map((l, i) => <span key={i} data-new={l.trim() && !has.has(l.trim()) ? '' : undefined}>{l || ' '}{'\n'}</span>)}</pre></figure>
  )
}

const PARTS = [['story', '무슨 일'], ['flow', '공격 흐름'], ['code', '코드'], ['cond', '공격 조건'], ['trace', '흔적과 탐지'], ['def', '막는 법'], ['impact', '실제 피해'], ['facts', '점수와 분류'], ['src', '원문']] as const
const KIND: Record<string, string> = { record: '공식 기록', research: '연구', vendor: '만든 곳', patch: '수정 내용', press: '언론', reference: '참고', gov: '정부 기관' }

export function CoreDetail({ id, book, mine, back }: Props & { id: string }) {
  const { data: c, error } = useData<Card>(`/knowledge/cards/${encodeURIComponent(id)}`)
  const { project } = useApp()
  const box = useRef<HTMLDivElement>(null)
  useTitle(c?.nickname)
  if (!c) return <>{error && <p><a href={back}>모든 카드</a></p>}<Wait error={error} /></>
  const brief = book.core.cards.find(x => x.id === id)!
  const refs = (src?: Src) => (src?.length ? <sup className="kc-refs">{src.map(s => { const n = c.sources.findIndex(x => x.id === s), x = c.sources[n]; return x && <Ext key={s} href={x.url} label={`원문 ${n + 1}: ${x.title}, ${x.publisher}`}>{n + 1}</Ext> })}</sup> : null)
  const cves = new Set([...c.cve, ...c.related_cve.map(r => r.id)])
  const near = c.related.map(r => book.core.cards.find(x => x.id === r)).filter(x => !!x)
  const same = book.kev.cards.filter(k => k.core?.includes(id) || k.cwe.includes(brief.cwe[0])).sort((a, b) => +!!b.core?.includes(id) - +!!a.core?.includes(id) || (b.date ?? b.added).localeCompare(a.date ?? a.added))
  const ai = ([['found', 'AI로 찾음'], ['attack', 'AI가 공격에 쓰임']] as const).filter(([k]) => c.ai[k].confirmed)
  const cvss = c.facts.flatMap(f => f.cvss.map(s => ({ ...s, cve: f.cve })))
  return (
    <div className="kc-page" ref={box}>
      <p><a href={back}>모든 카드</a></p>
      <header className="kc-hero"><div>
        <h1 className="hn-h1">{c.name}</h1><p className="hn-lead">{c.summary}</p>
        <p className="kc-meta"><time>{day(c.date.value)}</time><span>{c.date.label}</span>{c.cve.length ? c.cve.map(v => <code key={v}>{v}</code>) : <span>CVE 번호가 없는 사건</span>}<span className="hn-badge">{book.core.categories[c.category]}</span><Marks c={brief} /></p>
      </div><div className="kc-big" data-level={c.severity.level ?? 'none'}>{c.severity.score === null ? <span>점수 없음</span> : <><b>{c.severity.score.toFixed(1)}</b><span>{LEVEL[c.severity.level!]}, CVSS {c.severity.version}<br />매긴 곳: {c.severity.by}</span></>}</div></header>
      <InMine rows={mine?.rows.filter(r => cves.has(r.cve)) ?? []} />
      <nav className="kc-jump" aria-label="카드 안에서 이동">{PARTS.map(([k, t]) => <button key={k} type="button" onClick={() => box.current?.querySelector(`[data-part="${k}"]`)?.scrollIntoView({ block: 'start' })}>{t}</button>)}</nav>

      <div data-part="story"><Panel title="무슨 일이 있었나"><div className="kc-prose">{c.story.map((s, i) => <p key={i}><Rich>{s.text}</Rich>{refs(s.src)}</p>)}</div><h4>왜 뚫렸나</h4><div className="kc-prose"><p><Rich>{c.cause.text}</Rich>{refs(c.cause.src)}</p></div></Panel></div>
      <div data-part="flow"><Flow a={c.attack} refs={refs(c.attack.src)} /></div>
      <div data-part="code">{c.code.kind === 'none' ? (
        <Panel title={c.code.instead!.title}><p>{c.code.reason}</p><div className="hn-table-wrap"><table className="hn-table stack"><thead><tr>{c.code.instead!.head.map(h => <th key={h}>{h}</th>)}</tr></thead>
          <tbody>{c.code.instead!.rows.map((r, i) => <tr key={i}>{r.map((x, n) => <td key={n} data-label={c.code.instead!.head[n]}><Rich>{x}</Rich></td>)}</tr>)}</tbody></table></div></Panel>
      ) : (
        <Panel title="취약한 코드와 고친 코드" meta="달라진 줄을 표시했습니다"><div className="kc-two"><Code title="취약한 코드" tone="bad" text={c.code.vulnerable!} other={c.code.fixed!} /><Code title="고친 코드" tone="good" text={c.code.fixed!} other={c.code.vulnerable!} /></div>
          <p className="kc-prose"><Rich>{c.code.why!}</Rich>{refs(c.code.src)}</p><small className="block">{c.code.notice}</small></Panel>)}</div>
      <div data-part="cond"><Panel title="공격 조건" meta={refs(c.conditions.src)}><dl className="kc-rows2">
        <div><dt>로그인</dt><dd><Rich>{c.conditions.login}</Rich></dd></div><div><dt>사용자의 행동</dt><dd><Rich>{c.conditions.interaction}</Rich></dd></div><div><dt>닿아야 하는 곳</dt><dd><Rich>{c.conditions.reach}</Rich></dd></div>
        {c.conditions.settings.length > 0 && <div><dt>버전과 설정</dt><dd><List items={c.conditions.settings} /></dd></div>}
        {c.affected.map((a, i) => <div key={i}><dt>{a.product}</dt><dd>영향받는 버전: <Rich>{a.versions}</Rich><br />고친 버전: <Rich>{a.fixed}</Rich>{refs(a.src)}</dd></div>)}</dl></Panel></div>
      <div data-part="trace"><Panel title="흔적과 탐지" meta={refs(c.traces.src)}><dl className="kc-rows2">{c.traces.items.map((t, i) => <div key={i}><dt><Rich>{t.where}</Rich></dt><dd><Rich>{t.what}</Rich></dd></div>)}
        {c.traces.detect.length > 0 && <div><dt>찾는 법</dt><dd><List items={c.traces.detect} /></dd></div>}{c.traces.limits && <div><dt>한계</dt><dd><Rich>{c.traces.limits}</Rich></dd></div>}</dl></Panel></div>
      <div data-part="def"><Panel title="막는 법" meta={refs(c.defense.src)}><div className="kc-two"><section><h4>지금 할 일</h4><List items={c.defense.now} /></section><section><h4>다음을 위해</h4><List items={c.defense.later} /></section></div></Panel></div>
      <div data-part="impact"><Panel title="실제 피해와 영향"><ul className="kc-dots">{c.impact.map((s, i) => <li key={i}><Rich>{s.text}</Rich>{refs(s.src)}</li>)}</ul></Panel></div>
      {ai.length > 0 && <Panel title="AI와의 관계"><dl className="kc-rows2">{ai.map(([k, t]) => <div key={k}><dt>{t}</dt><dd>{c.ai[k].text && <Rich>{c.ai[k].text}</Rich>}{refs(c.ai[k].src)}</dd></div>)}</dl></Panel>}
      <p className="kc-lesson"><Rich>{c.lesson}</Rich></p>
      {c.unverified.length > 0 && <Panel title="확인하지 못한 것"><List items={c.unverified} /></Panel>}
      <div data-part="facts"><Panel title="점수와 분류">
        {cvss.length ? <div className="hn-table-wrap"><table className="hn-table stack"><thead><tr><th>CVE</th><th>점수</th><th>CVSS</th><th>매긴 곳</th><th>벡터</th></tr></thead><tbody>{cvss.map((s, i) => <tr key={i}><td data-label="CVE"><code>{s.cve}</code></td><td data-label="점수"><b>{s.score.toFixed(1)}</b> {LEVEL[s.severity] ?? s.severity}</td><td data-label="CVSS">{s.version}</td><td data-label="매긴 곳">{s.by}</td><td data-label="벡터"><code>{s.vector}</code></td></tr>)}</tbody></table></div> : <p>공식 점수가 없습니다. 0점이라는 뜻이 아닙니다.</p>}
        <dl className="kc-rows2">{c.facts.map(f => <div key={f.cve}><dt><code>{f.cve}</code></dt><dd>공개 {day(f.cve_published)}. {f.kev.listed ? `CISA의 실제 공격 목록(KEV)에 ${day(f.kev.added!)}에 올랐습니다${f.kev.ransomware ? '. 랜섬웨어에도 쓰였습니다' : ''}.` : 'KEV 목록에는 없습니다. 공격이 없었다는 뜻은 아닙니다.'}</dd></div>)}
          {c.related_cve.map(r => <div key={r.id}><dt><code>{r.id}</code></dt><dd><Rich>{r.note}</Rich></dd></div>)}<CWE ids={[...new Set(c.facts.flatMap(f => f.cwe))]} book={book} /></dl></Panel></div>
      <div data-part="src"><Panel title="원문" meta="링크는 인터넷이 있어야 열립니다"><ol className="kc-src">{c.sources.map(s => <li key={s.id}><Ext href={s.url}>{s.title}</Ext> <small>{s.publisher}, {KIND[s.kind] ?? s.kind}, {day(s.checked)} 확인{!s.read && ', 읽지 못함'}</small></li>)}</ol></Panel></div>
      {near.length > 0 && <section className="kc-list" aria-label="이어서 볼 해설 카드"><h3>이어서 보기</h3><div className="kc-grid">{near.map(x => <CoreCard key={x.id} c={x} book={book} />)}</div></section>}
      {same.length > 0 && <Panel title="같은 종류의 약점으로 실제 공격에 쓰인 것" flush meta={brief.cwe[0] && <a href={link('knowledge', { p: project?.id, kind: 'base', q: brief.cwe[0] })}>{brief.cwe[0]} 모두 보기</a>}><ul className="kc-rows">{same.slice(0, 5).map(k => <BaseRow key={k.cve} c={k} />)}</ul></Panel>}
    </div>
  )
}

// ---------------- 기본 카드
type More = { en: string; by: string | null; vector: string | null; triage?: boolean; action: { ko: string | null; en: string } | null; links: string[] }
const VECTOR: Record<string, [string, Record<string, string>]> = {
  AV: ['어디서 공격하나', { N: '네트워크 너머에서', A: '같은 네트워크 안에서', L: '그 컴퓨터 안에서(또는 파일을 열게 해서)', P: '기기를 직접 만져서' }], PR: ['로그인', { N: '필요 없음', L: '일반 계정이 필요', H: '관리자 계정이 필요' }],
  UI: ['사용자의 행동', { N: '필요 없음', R: '사용자가 무언가를 눌러야 함' }], AC: ['공격의 까다로움', { L: '특별한 조건이 없음', H: '맞아떨어져야 하는 조건이 있음' }],
}
const HARM = { C: '정보가 샘', I: '자료나 동작이 바뀜', A: '서비스가 멈춤' } as const
function conditions(vector: string | null) {
  if (!vector?.startsWith('CVSS:3')) return []
  const v = Object.fromEntries(vector.split('/').slice(1).map(x => x.split(':')))
  const harm = (Object.keys(HARM) as (keyof typeof HARM)[]).filter(k => v[k] && v[k] !== 'N').map(k => `${HARM[k]}(${v[k] === 'H' ? '큼' : '작음'})`)
  return [...Object.entries(VECTOR).map(([k, [name, say]]) => [name, say[v[k]]] as const), ['뚫렸을 때', harm.join(', ')] as const].filter(x => x[1])
}

export function BaseDetail({ cve, book, mine, back }: Props & { cve: string }) {
  const c = book.kev.cards.find(x => x.cve === cve)
  const { data: d, error } = useData<More>(c ? `/knowledge/kev/${encodeURIComponent(cve)}` : null)
  const { project } = useApp()
  useTitle(cve)
  if (!c) return <><p><a href={back}>모든 카드</a></p><Note>{cve} 카드가 없습니다. 지식센터에는 해설 카드 {book.core.count}개와 CISA의 실제 공격 목록({book.kev.catalog})만 있습니다. 카드가 없다고 안전하다는 뜻은 아닙니다.</Note></>
  const own = (c.core ?? []).map(id => book.core.cards.find(x => x.id === id)).filter(x => !!x)
  const like = book.core.cards.filter(x => !own.includes(x) && x.cwe.some(w => c.cwe.includes(w))).slice(0, 6 - own.length)
  const more = c.core?.length ? own.concat(like) : like
  return (
    <div className="kc-page">
      <p><a href={back}>모든 카드</a></p>
      <header className="kc-hero"><div>
        <h1 className="hn-h1">{titleOf(c)}</h1><p className="hn-lead"><Rich>{c.ko ?? c.en ?? ''}</Rich></p>
        <p className="kc-meta"><time>{day(c.date ?? c.added)}</time><span>{c.date ? '공개' : 'KEV에 오름'}</span><code>{c.cve}</code>{c.group && <span className="hn-badge">{book.cwe.groups[c.group].name}</span>}<Marks c={{ kev: true, ransomware: c.ransomware }} /></p>
      </div><div className="kc-big" data-level={c.level ?? 'none'}>{c.score === null ? <span>점수 없음</span> : <><b>{c.score.toFixed(1)}</b><span>{LEVEL[c.level!]}, CVSS {c.version}{d?.by && <><br />매긴 곳: {d.by}</>}</span></>}</div></header>
      <Note>기본 카드입니다. 공식 기록을 옮기고 쉬운 말로 풀었습니다. 공격 흐름과 코드 해설은 아직 없습니다.</Note>
      <InMine rows={mine?.rows.filter(r => r.cve === cve) ?? []} />
      {error && <Wait error={error} />}
      <Panel title="공격 조건" meta="CVSS 벡터를 쉬운 말로 옮긴 것입니다"><dl className="kc-rows2">{conditions(d?.vector ?? null).map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}{d && !conditions(d.vector).length && <div><dt>공격 조건</dt><dd>{d.vector ? '이 버전의 벡터는 쉬운 말로 옮기지 못했습니다. 아래 원문을 보세요.' : '벡터가 없어 알 수 없습니다.'}</dd></div>}{d?.vector && <div><dt>벡터 원문</dt><dd><code>{d.vector}</code></dd></div>}</dl></Panel>
      <Panel title="CISA의 기록"><dl className="kc-rows2">
        <div><dt>KEV에 오른 날</dt><dd>{day(c.added)}. 공격이 시작된 날이 아닙니다.</dd></div><div><dt>미국 연방 기관의 조치 기한</dt><dd>{c.due ? day(c.due) : '기록에 없음'}</dd></div>
        <div><dt>랜섬웨어</dt><dd>{c.ransomware ? '쓰인 것이 알려졌습니다.' : '알려진 것이 없습니다. 쓰이지 않았다는 뜻은 아닙니다.'}</dd></div>
        {d?.triage && <div><dt>침해 흔적</dt><dd>고치는 것에 더해, 이미 뚫렸는지도 확인하라고 요구했습니다.</dd></div>}
        {d?.action && <div><dt>조치</dt><dd>{d.action.ko ?? d.action.en}</dd></div>}{d && <div><dt>영어 원문</dt><dd lang="en">{d.en}</dd></div>}</dl></Panel>
      <Panel title="이런 약점은"><dl className="kc-rows2"><CWE ids={c.cwe} book={book} />{!c.cwe.length && <div><dt>약점 번호</dt><dd>공식 기록에 없습니다.</dd></div>}{c.group && <div><dt>막는 원칙</dt><dd>{book.cwe.groups[c.group].defense}</dd></div>}</dl></Panel>
      {more.length > 0 && <section className="kc-list" aria-label="해설 카드"><h3>{own.length ? '함께 읽을 해설 카드' : '같은 종류의 약점이 어떻게 뚫리는지 보기'}</h3><div className="kc-grid">{more.map(x => <CoreCard key={x.id} c={x} book={book} />)}</div></section>}
      <Panel title="원문" meta="링크는 인터넷이 있어야 열립니다"><ul className="kc-src">{d?.links.map(u => <li key={u}><Ext href={u}>{u}</Ext></li>)}
        <li><Ext href={`https://nvd.nist.gov/vuln/detail/${cve}`}>NVD: {cve}</Ext></li><li><Ext href={`https://www.cve.org/CVERecord?id=${cve}`}>CVE 공식 기록: {cve}</Ext></li></ul>
        {project && <small className="block">Prism은 이 주소를 열지 않습니다. 누르면 브라우저가 새 창으로 엽니다.</small>}</Panel>
    </div>
  )
}
