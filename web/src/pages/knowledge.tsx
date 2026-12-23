// 취약점 지식센터의 목록. 자료 전체(압축해서 약 0.2MB)를 한 번 받아 브라우저에서 거른다. 카드는 60개씩만 그린다.
import { useDeferredValue, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import type { Learn } from '../api'
import { Btn, Empty, Head, link, Note, Panel, Seg, useApp, useData, Wait } from '../ui'
import { BaseDetail, CoreDetail } from './knowledge-card'
import './knowledge.css'

export type Core = {
  id: string; cve: string[]; name: string; nickname: string; summary: string; category: string; tags: string[]; date: string; score: number | null; score_version: string | null; level: string | null
  kev: boolean; kev_added: string | null; ransomware: boolean; ai_found: boolean; ai_attack: boolean; products: string[]; vendors: string[]; kev_products: string[]; cwe: string[]
}
export type Base = {
  cve: string; vendor: string; product: string; type: string | null; group: string | null; cwe: string[]; date: string | null; added: string; due: string | null; ransomware: boolean
  score: number | null; version: string | null; level: string | null; ko: string | null; en?: string; core?: string[]
}
export type Book = {
  core: { updated: string; data: Record<string, string>; categories: Record<string, string>; count: number; credits: string[]; cards: Core[] }
  kev: { catalog: string; total: number; count: number; merged: Record<string, string>; cards: Base[] }
  cwe: { groups: Record<string, { name: string; defense: string }>; cwe: Record<string, { group: string; name: string; text: string; en: string | null }> }
  y2026: { kev: { by_month: Record<string, number>; by_year: Record<string, number>; caution: string; src: string }; cve_records: { '2025_jan_sep': number; '2026_jan_sep': number; by: string; src: string; caution: string } }
}
export type Mine = { rows: (Learn & { total: number; open: number; packages: string[] })[] }

export const LEVEL: Record<string, string> = { critical: '치명적', high: '높음', medium: '보통', low: '낮음' }
export const day = (d: string) => d.replaceAll('-', '.')
const BATCH = 60

/** 점수에는 언제나 CVSS 버전을 함께 적는다. 옛 버전의 점수를 요즘 점수와 헷갈리지 않게 한다. */
export const Score = ({ score, version, level }: { score: number | null; version: string | null; level: string | null }) => (
  score === null ? <span className="kc-score" data-level="none"><b>점수 없음</b></span>
    : <span className="kc-score" data-level={level}><b>{score.toFixed(1)}</b><small>{LEVEL[level!] ?? level}, CVSS {version}</small></span>
)
/** 글 속의 `이런 표시`만 코드 글꼴로 바꾼다. HTML로 해석하지 않는다. */
export const Rich = ({ children: text }: { children: string }) => <>{text.split(/(`[^`]+`)/).map((x, i) => (i % 2 ? <code key={i}>{x.slice(1, -1)}</code> : x))}</>
/** 기본 카드에는 따로 지은 이름이 없다. 제품 이름에 회사 이름이 이미 들어 있으면 한 번만 쓴다. */
export const titleOf = (c: Base) => `${c.product.toLowerCase().startsWith(c.vendor.toLowerCase()) ? '' : `${c.vendor} `}${c.product}${c.type ? `: ${c.type}` : ''}`
export const Ext = ({ href, children, label }: { href: string; children: ReactNode; label?: string }) => <a href={href} target="_blank" rel="noopener noreferrer" aria-label={label} title={label}>{children}</a>
export const Marks = ({ c }: { c: { kev?: boolean; ransomware: boolean; ai_found?: boolean; ai_attack?: boolean } }) => (
  <>{c.kev && <span className="hn-badge err">실제 공격에 쓰임</span>}{c.ransomware && <span className="hn-badge err">랜섬웨어</span>}{c.ai_found && <span className="hn-badge info">AI가 찾음</span>}{c.ai_attack && <span className="hn-badge info">AI가 공격에 쓰임</span>}</>
)
export const MineMark = ({ m }: { m?: Mine['rows'][number] }) => (m ? <span className="hn-badge warn">{m.open ? `내 프로젝트에 ${m.open}건 열림` : '내 프로젝트에서 닫음'}</span> : null)

export const CoreCard = ({ c, book, mine }: { c: Core; book: Book; mine?: Mine['rows'][number] }) => {
  const { project } = useApp()
  return (
    <a className="kc-card" href={link('knowledge', { p: project?.id, card: c.id })}>
      <span className="kc-top"><time>{day(c.date)}</time><span>{book.core.categories[c.category]}</span></span>
      <h4>{c.name}</h4><p>{c.summary}</p>
      <span className="kc-foot"><Score score={c.score} version={c.score_version} level={c.level} /><span className="kc-marks"><MineMark m={mine} /><Marks c={c} /></span></span>
    </a>
  )
}
export const BaseRow = ({ c, mine }: { c: Base; mine?: Mine['rows'][number] }) => {
  const { project } = useApp()
  return (
    <li><a href={link('knowledge', { p: project?.id, cve: c.cve })}>
      <span className="kc-when"><time>{day(c.date ?? c.added)}</time><code>{c.cve}</code></span>
      <span className="kc-what"><b>{titleOf(c)}</b><span><Rich>{c.ko ?? c.en ?? ''}</Rich></span></span>
      <Score score={c.score} version={c.version} level={c.level} /><span className="kc-marks"><MineMark m={mine} />{c.ransomware && <span className="hn-badge err">랜섬웨어</span>}</span>
    </a></li>
  )
}

// ---------------- 고르기
type Pick = { q: string; y: string; m: string; lv: string; g: string; v: string; rw: string; ai: string; mine: string; kind: 'core' | 'base' | 'all'; by: 'new' | 'old' | 'score' | 'added' }
const NONE: Pick = { q: '', y: '', m: '', lv: '', g: '', v: '', rw: '', ai: '', mine: '', kind: 'core', by: 'new' }
const readPick = (q: URLSearchParams) => Object.fromEntries(Object.entries(NONE).map(([k, v]) => [k, q.get(k) ?? v])) as Pick
const pickQuery = (f: Pick) => Object.fromEntries(Object.entries(f).map(([k, v]) => [k, v === NONE[k as keyof Pick] ? undefined : v]))
let kept = { at: '', n: BATCH, top: 0 } // 카드를 누를 때 보던 자리. 목록으로 돌아오면 한 번 쓰고 비운다

const groupsOf = (cwe: string[], book: Book) => new Set(cwe.map(w => book.cwe.cwe[w]?.group))
type Row = { date: string; added: string | null; score: number | null; level: string | null; text: string; groups: Set<string | undefined>; vendors: string[]; ransomware: boolean; ai: boolean; cves: string[]; core?: Core; base?: Base }
const rowsOf = (book: Book): Row[] => [
  ...book.core.cards.map(c => ({
    core: c, date: c.date, added: c.kev_added, score: c.score, level: c.level, groups: new Set([c.category, ...groupsOf(c.cwe, book)]), vendors: c.vendors, ransomware: c.ransomware, ai: c.ai_found || c.ai_attack, cves: c.cve,
    text: [c.name, c.nickname, ...c.cve, ...c.tags, ...c.products, ...c.vendors, ...c.kev_products, c.summary, book.core.categories[c.category], ...c.cwe, ''].join(' ').toLowerCase(),
  })),
  ...book.kev.cards.map(c => ({
    base: c, date: c.date ?? c.added, added: c.added, score: c.score, level: c.level, groups: new Set([c.group ?? undefined, ...groupsOf(c.cwe, book)]), vendors: [c.vendor], ransomware: c.ransomware, ai: false, cves: [c.cve],
    text: [c.cve, c.vendor, c.product, c.type, c.ko ?? c.en, ...c.cwe, ''].join(' ').toLowerCase(),
  })),
]
const ORDER: Record<Pick['by'], (a: Row, b: Row) => number> = {
  new: (a, b) => b.date.localeCompare(a.date), old: (a, b) => a.date.localeCompare(b.date),
  score: (a, b) => (b.score ?? -1) - (a.score ?? -1) || b.date.localeCompare(a.date),
  added: (a, b) => (b.added ?? '').localeCompare(a.added ?? '') || b.date.localeCompare(a.date),
}
/** 묶는 이름. 해를 골랐으면 달마다, 아니면 해마다 묶는다. 점수순은 묶지 않는다. */
const heading = (r: Row, f: Pick) => {
  if (f.by === 'score') return ''
  const d = f.by === 'added' ? r.added : r.date
  if (!d) return 'KEV 목록에 없음'
  return `${d.slice(0, 4)}년${f.y ? ` ${Number(d.slice(5, 7))}월` : ''}`
}
function grouped(rows: Row[], f: Pick) {
  const out: { name: string; rows: Row[] }[] = []
  for (const r of rows) {
    const name = heading(r, f)
    if (out.at(-1)?.name !== name) out.push({ name, rows: [] })
    out.at(-1)!.rows.push(r)
  }
  return out
}

/** 해마다 해설 카드가 한 칸씩 쌓인다. 누르면 그 해만 본다. */
function Years({ book, y, set }: { book: Book; y: string; set: (y: string) => void }) {
  const box = useRef<HTMLDivElement>(null)
  const cols = useMemo(() => {
    const base = book.kev.cards.map(c => c.date ?? c.added), of = (d: string) => Number(d.slice(0, 4)), all = [...book.core.cards.map(c => c.date), ...base].map(of), lo = Math.min(...all), hi = Math.max(...all)
    return Array.from({ length: hi - lo + 1 }, (_, i) => String(lo + i)).map(year => ({
      year, core: book.core.cards.filter(c => c.date.startsWith(year)).sort((a, b) => a.date.localeCompare(b.date)), base: base.filter(d => d.startsWith(year)).length,
    }))
  }, [book])
  useLayoutEffect(() => { const e = box.current!; e.scrollLeft = e.scrollWidth }, []) // 좁은 화면에서는 최근 해부터
  return (
    <>
      <div className="kc-years" ref={box}>{cols.map(c => (
        <button key={c.year} type="button" aria-pressed={y === c.year} onClick={() => set(y === c.year ? '' : c.year)} aria-label={`${c.year}년, 해설 카드 ${c.core.length}개, 기본 카드 ${c.base}개`} title={`${c.year}년: 해설 카드 ${c.core.length}개, 기본 카드 ${c.base}개`}>
          <span className="kc-stack">{c.core.map(x => <i key={x.id} data-level={x.level ?? 'none'} />)}</span><b>{c.year}</b><small>{c.base ? `+${c.base}` : '\u00a0'}</small>
        </button>))}</div>
      <p className="kc-key"><span><i data-level="critical" />치명적(9.0 이상)</span><span><i data-level="high" />높음(7.0~8.9)</span><span><i data-level="none" />그 밖이나 점수 없음</span><span>칸 하나가 해설 카드 하나, 아래 +숫자는 기본 카드 수</span></p>
    </>
  )
}

/** 2026 특이점: 달마다 KEV에 오른 수와 그달의 사건. 왜 늘었는지는 단정하지 않는다. */
function Singular({ book, see }: { book: Book; see: (f: Partial<Pick>) => void }) {
  const { project } = useApp()
  const { kev, cve_records: rec } = book.y2026
  const months = Array.from({ length: 12 }, (_, i) => String(i + 1).padStart(2, '0')), top = Math.max(...Object.values(kev.by_month)), at = book.kev.catalog.replaceAll('.', '-')
  const cards = book.core.cards.filter(c => c.date.startsWith('2026')), ai = cards.filter(c => c.ai_found || c.ai_attack).length
  const times = (a: number, b: number) => `${(b / a).toFixed(1)}배`
  return (
    <Panel title="2026 특이점" meta={`KEV 목록 ${book.kev.catalog} 기준`}>
      <dl className="kc-facts">
        <div><dt>실제 공격 목록(KEV)에 오른 취약점</dt><dd><b>{kev.by_year['2025']} → {kev.by_year['2026']}개</b><small>2025년 전체와 2026년 {Number(at.slice(5, 7))}월 {Number(at.slice(8))}일까지. {times(kev.by_year['2025'], kev.by_year['2026'])}</small></dd></div>
        <div><dt>1~9월에 공개된 CVE</dt><dd><b>{rec['2025_jan_sep'].toLocaleString()} → {rec['2026_jan_sep'].toLocaleString()}개</b><small>2025년과 2026년. {times(rec['2025_jan_sep'], rec['2026_jan_sep'])}. <Ext href={rec.src}>{rec.by}</Ext></small></dd></div>
        <div><dt>해설 카드로 쓴 2026년 사건</dt><dd><b>{cards.length}개</b><small>AI로 찾았거나 AI가 공격에 쓰였다고 원문에서 확인한 것 {ai}개</small></dd></div>
      </dl>
      <ol className="kc-months">{months.map(m => {
        const now = kev.by_month[`2026-${m}`] ?? 0, before = kev.by_month[`2025-${m}`] ?? 0
        return (
          <li key={m}>
            <button type="button" className="linky" onClick={() => see({ y: '2026', m, kind: 'all' })} aria-label={`2026년 ${Number(m)}월에 공개된 카드 보기`}>{Number(m)}월</button>
            <span className="kc-bar" title={`KEV에 오른 수: 2026년 ${now}개, 2025년 같은 달 ${before}개`}><span><i style={{ width: `${now / top * 100}%` }} /><u style={{ left: `${before / top * 100}%` }} /></span><b>{now}</b><small>2025년 {before}</small></span>
            <span className="kc-names">{cards.filter(c => c.date.slice(5, 7) === m).sort((a, b) => a.date.localeCompare(b.date)).map(c => (
              <a key={c.id} href={link('knowledge', { p: project?.id, card: c.id })} data-level={c.level ?? 'none'} title={c.name}>{c.nickname}{(c.ai_found || c.ai_attack) && <em>AI</em>}</a>))}</span>
          </li>)
      })}</ol>
      <p className="kc-key"><span><i className="now" />그달에 KEV에 오른 수</span><span><i className="was" />2025년 같은 달</span><span>오른쪽은 그달에 공개된 사건의 해설 카드</span></p>
      <small className="block">{kev.caution} {rec.caution} AI 표시는 출처가 확인된 것에만 붙입니다.</small>
    </Panel>
  )
}

function List({ book, mine, start }: { book: Book; mine?: Mine; start: Pick }) {
  const { project } = useApp()
  const [f, setF] = useState(start)
  const q = useDeferredValue(f.q)
  const go = (x: Partial<Pick>) => link('knowledge', { p: project?.id, ...pickQuery({ ...NONE, ...x }) })
  const here = go(f)
  const [n, setN] = useState(kept.at === here ? kept.n : BATCH)
  const set = (x: Partial<Pick>) => { setF({ ...f, ...x }); setN(BATCH) }
  const rows = useMemo(() => rowsOf(book), [book])
  const hits = useMemo(() => new Map(mine?.rows.map(r => [r.cve, r])), [mine])
  const mineOf = (r: Row) => r.cves.map(c => hits.get(c)).sort((a, b) => (b?.open ?? -1) - (a?.open ?? -1))[0] ?? (r.core ? mine?.rows.find(x => x.card === r.core!.id) : undefined)
  const words = q.toLowerCase().split(/\s+/).filter(Boolean)
  const found = rows.filter(r => (!f.y || r.date.startsWith(f.m ? `${f.y}-${f.m}` : f.y)) && (!f.lv || (r.level ?? 'none') === f.lv) && (!f.g || r.groups.has(f.g)) && (!f.v || r.vendors.includes(f.v))
    && (!f.rw || r.ransomware) && (!f.ai || r.ai) && (!f.mine || !!mineOf(r)) && words.every(w => r.text.includes(/^cwe-\d+$/.test(w) ? ` ${w} ` : w))).sort(ORDER[f.by])
  const core = found.filter(r => r.core), base = found.filter(r => r.base)
  const vendors = useMemo(() => {
    const count = new Map<string, number>()
    for (const r of rows) for (const v of r.vendors) count.set(v, (count.get(v) ?? 0) + 1)
    return [...count].sort((a, b) => a[0].localeCompare(b[0]))
  }, [rows])
  const list = f.kind === 'base' ? [] : core, plain = f.kind === 'core' ? [] : base
  const shown = list.slice(0, n), rest = plain.slice(0, Math.max(0, n - list.length)), left = list.length + plain.length - shown.length - rest.length

  useEffect(() => { history.replaceState(history.state, '', here) }, [here]) // 고른 값을 주소에 남긴다. 카드에서 뒤로 오면 그대로다
  const now = useRef({ here, n }), box = useRef<HTMLElement>(null)
  useEffect(() => { now.current = { here, n } })
  const jump = () => box.current?.scrollIntoView({ block: 'start' })
  const see = (x: Partial<Pick>) => { set({ ...NONE, ...x }); requestAnimationFrame(jump) }
  useLayoutEffect(() => {
    const main = document.querySelector('.hn-main')!
    if (kept.at === now.current.here && kept.top) main.scrollTop = kept.top
    else if (now.current.here !== link('knowledge', { p: project?.id })) jump()
    kept = { at: now.current.here, n: BATCH, top: 0 }
    const save = (e: Event) => { if ((e.target as Element).closest('a[href*="card="], a[href*="cve="]')) kept = { at: now.current.here, n: now.current.n, top: main.scrollTop } }
    main.addEventListener('click', save, true)
    performance.mark('prism:knowledge')
    return () => main.removeEventListener('click', save, true)
  }, [project?.id])
  const other = f.kind === 'core' ? base.length : f.kind === 'base' ? core.length : 0
  const tick = (k: 'rw' | 'ai' | 'mine', label: string) => <label className="inline"><input type="checkbox" checked={!!f[k]} onChange={e => set({ [k]: e.target.checked ? '1' : '' })} /> {label}</label>
  return (
    <>
      <Panel title="연도별로 보기" meta={f.y ? <button type="button" className="linky" onClick={() => set({ y: '', m: '' })}>{f.y}년 고르기 풀기</button> : '해를 누르면 그 해의 카드로 갑니다'}><Years book={book} y={f.y} set={y => { set({ y, m: '' }); if (y) requestAnimationFrame(jump) }} /></Panel>
      <Singular book={book} see={see} />
      <section className="kc-list" aria-label="카드 찾기" ref={box}>
        <div className="kc-pick">
          <input className="hn-input" type="search" aria-label="찾기" placeholder="이름, CVE 번호, 제품, 회사, 설명으로 찾기" value={f.q} onChange={e => set({ q: e.target.value })} />
          <select className="hn-input" aria-label="종류" value={f.g} onChange={e => set({ g: e.target.value })}><option value="">모든 종류</option>
            <optgroup label="약점의 종류">{Object.entries(book.cwe.groups).map(([k, v]) => <option key={k} value={k}>{v.name}</option>)}</optgroup>
            <optgroup label="사건의 종류(해설 카드)">{Object.entries(book.core.categories).filter(([k]) => !(k in book.cwe.groups)).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</optgroup></select>
          <select className="hn-input" aria-label="위험도" value={f.lv} onChange={e => set({ lv: e.target.value })}><option value="">모든 위험도</option>{Object.entries(LEVEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}<option value="none">점수 없음</option></select>
          <select className="hn-input" aria-label="회사" value={f.v} onChange={e => set({ v: e.target.value })}><option value="">모든 회사</option>{vendors.map(([v, c]) => <option key={v} value={v}>{v} ({c})</option>)}</select>
          {f.y && <select className="hn-input" aria-label="달" value={f.m} onChange={e => set({ m: e.target.value })}><option value="">{f.y}년 모든 달</option>{Array.from({ length: 12 }, (_, i) => String(i + 1).padStart(2, '0')).map(m => <option key={m} value={m}>{Number(m)}월</option>)}</select>}
          <select className="hn-input" aria-label="순서" value={f.by} onChange={e => set({ by: e.target.value as Pick['by'] })}><option value="new">공개일 최근순</option><option value="old">공개일 오래된순</option><option value="score">점수 높은순</option><option value="added">KEV에 오른 날 최근순</option></select>
          {tick('rw', '랜섬웨어에 쓰임')}{tick('ai', 'AI 관련 확인됨')}{!!mine?.rows.length && tick('mine', '내 프로젝트에서 발견')}
        </div>
        <div className="kc-bar2">
          <Seg label="카드 종류" value={f.kind} set={kind => set({ kind })} options={[['core', `해설 카드 ${core.length}`], ['base', `기본 카드 ${base.length.toLocaleString()}`], ['all', '모두']]} />
          {here !== go({ kind: f.kind }) && <button type="button" className="linky" onClick={() => set({ ...NONE, kind: f.kind })}>고른 것 모두 풀기</button>}
        </div>
        {f.by === 'added' && <small className="block">KEV는 2021년 11월에 시작했습니다. 2021년과 2022년에는 옛 취약점이 한꺼번에 올라갔습니다.</small>}
        {grouped(shown, f).map(g => <section key={g.name} aria-label={g.name || '해설 카드'}>{g.name && <h3>{g.name}</h3>}<div className="kc-grid">{g.rows.map(r => <CoreCard key={r.core!.id} c={r.core!} book={book} mine={mineOf(r)} />)}</div></section>)}
        {rest.length > 0 && <Panel title="기본 카드" flush meta="공식 기록과 한 줄 요약. 해설은 아직 없습니다">{grouped(rest, f).map(g => <section key={g.name} aria-label={g.name || '기본 카드'}>{g.name && <h4 className="kc-when-head">{g.name}</h4>}<ul className="kc-rows">{g.rows.map(r => <BaseRow key={r.base!.cve} c={r.base!} mine={mineOf(r)} />)}</ul></section>)}</Panel>}
        {!shown.length && !rest.length && <Empty>맞는 {f.kind === 'core' ? '해설 카드가' : f.kind === 'base' ? '기본 카드가' : '카드가'} 없습니다.{other > 0 && <> <button type="button" className="linky" onClick={() => set({ kind: f.kind === 'core' ? 'base' : 'core' })}>{f.kind === 'core' ? '기본' : '해설'} 카드에서 {other.toLocaleString()}개 보기</button></>}</Empty>}
        {left > 0 && <p className="pager"><Btn onClick={() => setN(n + BATCH)}>더 보기({left.toLocaleString()}개 남음)</Btn></p>}
      </section>
      <footer className="kc-credits">{book.core.credits.map(c => <p key={c}>{c}</p>)}<p>점수와 날짜는 공식 기록에서 옮겼습니다. 자료 기준일: KEV {book.core.data.kev_catalog}, CVE {day(book.core.data.cve_list)}, NVD {day(book.core.data.nvd_mirror)}. 이 목록에 없다고 공격이 없었다는 뜻은 아닙니다.</p></footer>
    </>
  )
}

let visits = 0
export default function Knowledge() {
  const { route, project } = useApp()
  const { data: book, error } = useData<Book>('/knowledge')
  const visit = useMemo(() => ++visits, [route]) // 주소로 들어올 때마다 목록을 새로 연다. 고른 값은 주소에서 읽는다
  const { data: mine } = useData<Mine>(project ? `/projects/${project.id}/knowledge` : null)
  const cve = route.q.get('cve'), id = route.q.get('card') ?? (cve && book?.kev.merged[cve])
  if (!book) return <Wait error={error} />
  const at = kept.at || link('knowledge', { p: project?.id })
  if (id) return <CoreDetail key={id} id={id} book={book} mine={mine} back={at} />
  if (cve) return <BaseDetail key={cve} cve={cve} book={book} mine={mine} back={at} />
  return (
    <>
      <Head title="취약점 지식센터" lead={`세상을 흔든 사건 ${book.core.count}개를 해설하고, 실제 공격에 쓰인 취약점 ${book.kev.total.toLocaleString()}개를 모두 모았습니다. 어떻게 뚫렸는지, 코드의 무엇이 잘못됐는지, 어떻게 알아채고 막는지 봅니다.`} />
      {!!mine?.rows.some(r => r.open) && <Note tone="warn"><b>{project!.name}</b>에서 찾은 취약점 가운데 {mine.rows.filter(r => r.open).length}개가 이 카드에 있습니다. <a href={link('knowledge', { p: project!.id, mine: '1', kind: 'all' })}>내 프로젝트에서 발견한 것 보기</a></Note>}
      <List key={visit} book={book} mine={mine} start={readPick(route.q)} />
    </>
  )
}
