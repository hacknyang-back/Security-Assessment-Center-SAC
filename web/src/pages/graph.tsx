import { useEffect, useLayoutEffect, useMemo, useRef, useState, type PointerEvent } from 'react'
import { api, type Check, type CheckState, type Judgment } from '../api'
import { Btn, clock, Empty, Fail, Field, Grade, Head, Mark, Note, Panel, Seg, State, Time, useAct, useApp, useData, useProject, Wait } from '../ui'
import type { Snap } from './judgment'

type Node = { id: string; label: string; stage: number; kind: string; dashed: boolean; detail: { state?: string; stale?: boolean } }
type Edge = { id: string; source: string; target: string; label: string; dashed: boolean }
type GraphData = { nodes: Node[]; edges: Edge[]; judgment: Judgment; grouped: number; table: { from: string; relation: string; to: string; confirmed: boolean }[]; stages?: string[]; added?: string[]; removed?: string[]; changed_nodes?: string[]; layout: Spots }
type Spots = Record<string, [number, number]>
type Detail = {
  message?: string; checks?: (Check & { check: string; state: CheckState; previous: { state: CheckState; as_of: string; trigger: string } | null })[]
  differences?: string[]
  evidence?: { id: string; kind: string; source: string; grade: string; target: string; at: string; imported_at: string; author: string; detail: string; where: string[] }[]
  findings?: { rule: string; title?: string; file?: string; line?: number; status_label: string }[]
}
const ORDER = [6, 0, 1, 2, 4, 3, 5] // 왼쪽에서 오른쪽으로: 발견, 커밋, 이미지, 서버, 근거, 판정, 조치
const W = 142, H = 42, COL = 186, ROW = 58
const ROWS = 14 // 한 열에 이보다 많으면 옆 열로 넘긴다

type Pos = Map<string, [number, number]>
/** 단계마다 한 열. 사람이 옮긴 대상은 옮긴 자리에 둔다. */
function layout(g: GraphData, spots: Spots) {
  const cols = ORDER.map(s => ({ s, rows: g.nodes.filter(n => n.stage === s) })).filter(x => x.rows.length)
  // 근거는 자신을 쓰는 판정의 순서대로 놓아 선이 덜 엇갈리게 한다
  const first = new Map<string, number>()
  for (const e of g.edges) if (e.source.startsWith('check:')) first.set(e.target, Math.min(first.get(e.target) ?? 9, Number(e.source.slice(7))))
  cols.find(x => x.s === 4)?.rows.sort((a, b) => (first.get(a.id) ?? 9) - (first.get(b.id) ?? 9))
  const tall = Math.min(ROWS, Math.max(...cols.map(x => x.rows.length))), pos: Pos = new Map(), heads: { label: string; x: number }[] = []
  let left = 0
  for (const { s, rows } of cols) {
    const wide = Math.ceil(rows.length / ROWS), top = (tall - Math.min(rows.length, ROWS)) / 2
    heads.push({ label: g.stages?.[s] ?? '', x: (left + (wide - 1) / 2) * COL })
    rows.forEach((n, i) => pos.set(n.id, spots[n.id] ?? [(left + Math.floor(i / ROWS)) * COL, (i % ROWS + top) * ROW]))
    left += wide
  }
  return { pos, heads }
}
/** 선은 상자의 테두리에서 시작해 테두리에서 끝난다. 같은 열의 대상은 왼쪽으로 휘어 잇는다. */
function path([x1, y1]: [number, number], [x2, y2]: [number, number]) {
  if (x1 === x2) return `M${x1 - W / 2} ${y1}Q${x1 - W / 2 - 60} ${(y1 + y2) / 2} ${x2 - W / 2} ${y2}`
  const dx = x2 - x1, dy = y2 - y1, t = Math.min(W / 2 / Math.abs(dx), dy ? H / 2 / Math.abs(dy) : Infinity, 0.5)
  return `M${x1 + dx * t} ${y1 + dy * t}L${x2 - dx * t} ${y2 - dy * t}`
}

type CanvasProps = { g: GraphData; spots: Spots; pick: string; far: boolean; height: number; onPick: (id: string) => void; onMove: (id: string, at: [number, number]) => void }
/** 대상은 HTML 단추, 연결은 SVG 선이다. 글자, 색, 테마는 다른 화면과 같은 CSS를 쓴다. */
function Canvas({ g, spots, pick, far, height, onPick, onMove }: CanvasProps) {
  const box = useRef<HTMLDivElement>(null), stage = useRef<HTMLDivElement>(null)
  const view = useRef({ x: 0, y: 0, k: 1 }), hand = useRef<{ id?: string; x: number; y: number; from: [number, number]; far: boolean }>(null)
  const { pos, heads } = useMemo(() => layout(g, spots), [g, spots])
  const lines = useMemo(() => {
    const has = new Set(g.nodes.map(n => n.id)), all = new Map(g.edges.map(e => [e.id, { ...e, cls: `${e.dashed ? 'dashed' : ''} ${g.added?.includes(e.id) ? 'added' : ''}` }]))
    for (const id of g.removed ?? []) { const [source, target] = id.split('->'); if (has.has(source) && has.has(target)) all.set(`gone:${id}`, { id, source, target, label: '', dashed: true, cls: 'removed' }) }
    return [...all.entries()]
  }, [g])
  const near = useMemo(() => { // 고른 대상과 이어진 것만 진하게
    if (!pick || !g.nodes.some(n => n.id === pick)) return null
    const step = (from: Set<string>) => new Set(lines.flatMap(([, e]) => (from.has(e.source) || from.has(e.target) ? [e.source, e.target] : [])).concat([...from]))
    const one = step(new Set([pick]))
    return far ? step(one) : one
  }, [pick, far, lines, g]) // 자리(pos)에 매이면 끌어 옮길 때마다 화면이 다시 맞춰진다
  const move = (v: { x: number; y: number; k: number }) => { view.current = v; stage.current!.style.transform = `translate(${v.x}px, ${v.y}px) scale(${v.k})` }
  const zoom = (by: number, at?: [number, number]) => {
    const { x, y, k } = view.current, [cx, cy] = at ?? [box.current!.clientWidth / 2, box.current!.clientHeight / 2], n = Math.max(0.08, Math.min(2, k * by))
    move({ k: n, x: cx - (cx - x) * n / k, y: cy - (cy - y) * n / k })
  }
  const fit = () => {
    const el = box.current!, ps = near ? [...near].flatMap(id => (pos.has(id) ? [pos.get(id)!] : [])) : [...pos.values(), ...heads.map((h): [number, number] => [h.x, -ROW])]
    const xs = ps.map(p => p[0]), ys = ps.map(p => p[1]), pad = near ? 40 : 18
    const x1 = Math.min(...xs) - W / 2, x2 = Math.max(...xs) + W / 2, y1 = Math.min(...ys) - H / 2, y2 = Math.max(...ys) + H / 2
    const k = Math.max(0.08, Math.min((el.clientWidth - 2 * pad) / (x2 - x1), (el.clientHeight - 2 * pad) / (y2 - y1), near ? 1 : 1.2))
    move({ k, x: (el.clientWidth - k * (x1 + x2)) / 2, y: (el.clientHeight - k * (y1 + y2)) / 2 })
  }
  const latest = useRef({ fit, zoom })
  useEffect(() => { latest.current = { fit, zoom } })
  useLayoutEffect(() => { fit() }, [g, near]) // 대상을 끌어 옮길 때는 화면을 다시 맞추지 않는다
  useEffect(() => {
    const el = box.current!, wheel = (e: WheelEvent) => { e.preventDefault(); const r = el.getBoundingClientRect(); latest.current.zoom(Math.exp(-e.deltaY / 500), [e.clientX - r.x, e.clientY - r.y]) }
    el.addEventListener('wheel', wheel, { passive: false })
    const ro = new ResizeObserver(() => latest.current.fit())
    ro.observe(el)
    requestAnimationFrame(() => setTimeout(() => performance.mark('prism:graph'))) // 실제로 그린 뒤
    return () => { el.removeEventListener('wheel', wheel); ro.disconnect() }
  }, [])
  const down = (e: PointerEvent, id?: string) => {
    if (e.button) return
    e.stopPropagation(); e.currentTarget.setPointerCapture(e.pointerId)
    const v = view.current
    hand.current = { id, x: e.clientX, y: e.clientY, from: id ? pos.get(id)! : [v.x, v.y], far: false }
  }
  const drag = (e: PointerEvent) => {
    const h = hand.current
    if (!h || (!h.far && Math.hypot(e.clientX - h.x, e.clientY - h.y) < 5)) return
    e.stopPropagation(); h.far = true
    const k = h.id ? view.current.k : 1, at: [number, number] = [h.from[0] + (e.clientX - h.x) / k, h.from[1] + (e.clientY - h.y) / k]
    if (h.id) onMove(h.id, [Math.round(at[0]), Math.round(at[1])]); else move({ ...view.current, x: at[0], y: at[1] })
  }
  const up = (e: PointerEvent) => { const h = hand.current; hand.current = null; if (h) e.stopPropagation(); if (h?.id && !h.far && !h.id.startsWith('more:')) onPick(h.id) }
  const by = (id?: string) => ({ onPointerDown: (e: PointerEvent) => down(e, id), onPointerMove: drag, onPointerUp: up, onPointerCancel: () => { hand.current = null } })
  return (
    <div className="cy-box">
      <div className="acts cy-tools"><Btn className="sm" aria-label="확대" onClick={() => zoom(1.25)}>+</Btn><Btn className="sm" aria-label="축소" onClick={() => zoom(0.8)}>−</Btn><Btn className="sm" onClick={fit}>화면에 맞추기</Btn></div>
      <div ref={box} className="cy" style={{ height }} role="group" aria-label="관계 그래프. 같은 내용을 표 보기와 대상 고르기로도 볼 수 있습니다." {...by()}>
        <div ref={stage} className="cy-stage">
          <svg aria-hidden="true"><defs><marker id="cy-arrow" viewBox="0 0 8 8" refX="7.5" refY="4" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto"><path d="M0 0 8 4 0 8z" /></marker></defs>
            {lines.map(([id, e]) => pos.has(e.source) && pos.has(e.target) && <path key={id} className={`${e.cls} ${near && !(near.has(e.source) && near.has(e.target)) ? 'off' : ''}`} d={path(pos.get(e.source)!, pos.get(e.target)!)} markerEnd="url(#cy-arrow)" />)}</svg>
          {heads.map(h => <b key={h.label} className="cy-head" style={{ left: h.x, top: -ROW }}>{h.label}</b>)}
          {g.nodes.map(n => { const [x, y] = pos.get(n.id)!; return (
            <button key={n.id} type="button" tabIndex={-1} data-id={n.id} aria-pressed={n.id === pick} title={n.label} style={{ left: x, top: y }} {...by(n.id)}
              className={`cy-node ${n.kind} ${n.dashed ? 'dashed' : ''} ${g.changed_nodes?.includes(n.id) ? 'changed' : ''} ${near && !near.has(n.id) ? 'off' : ''}`}>
              {n.detail.state && <Mark state={n.detail.state} stale={n.detail.stale} size={20} />}<span>{n.label}</span></button>) })}
        </div>
      </div>
    </div>
  )
}

function Side({ node, asOf }: { node: string; asOf: string }) {
  const { base, to } = useProject()
  const { sys } = useApp()
  const { data: d, error } = useData<Detail>(`${base}/graph/node?node=${encodeURIComponent(node)}${asOf ? `&as_of=${encodeURIComponent(asOf)}` : ''}`)
  if (!d) return <Wait error={error} />
  return (
    <>
      {d.checks?.map(x => (
        <section key={x.check} className="side-check"><h4>{x.check} {sys.labels.checks[x.check]}</h4>
          <dl className="facts"><dt>{asOf ? '이 시점 판정' : '현재 판정'}</dt><dd><State state={x.state} stale={x.stale} /></dd>
            <dt>이유</dt><dd>{x.reason}{x.limits && <><small>점검 범위: {x.covered}</small><small>탐지 한계: {x.limits}</small></>}</dd>
            <dt>이전 판정</dt><dd>{x.previous ? <>{sys.labels.states[x.previous.state]} <small><Time at={x.previous.as_of} />, {x.previous.trigger}</small></> : '바뀐 적 없음'}</dd>
            <dt>부족한 자료</dt><dd>{x.need || '없음'}</dd></dl></section>))}
      {!!d.differences?.length && <section><h4>말과 실제가 다른 점</h4>{d.differences.map(t => <Note key={t} tone="warn">{t}</Note>)}</section>}
      <section><h4>근거 원문</h4>
        {d.evidence?.length ? <ul className="plain ev">{d.evidence.map(e => <li key={`${e.source}${e.id}${e.at}`}><code className="wrap">{e.id}</code><div>{sys.labels.kinds[e.kind] ?? e.kind} <Grade grade={e.grade} target={e.target} /></div><small>관측 <Time at={e.at} />, 넣음 <Time at={e.imported_at} /> ({e.author})</small><small>원문 위치: {e.source}, {e.where.join(', ')}</small>{e.detail && <p>{e.detail}</p>}</li>)}</ul> : <p>연결된 근거가 없습니다. <a href={to('evidence')}>근거 넣기</a></p>}</section>
      {d.findings && <section><h4>발견</h4><ul className="plain">{d.findings.map((f, i) => <li key={i}>{f.title ?? f.rule} <small>{f.file}{f.line ? `:${f.line}` : ''}, {f.status_label}</small></li>)}</ul><a href={to('findings')}>모든 발견 보기</a></section>}
    </>
  )
}

export default function GraphPage() {
  const { base, canWrite, to } = useProject()
  const [asOf, setAsOf] = useState('')
  const [cmp, setCmp] = useState('')
  const [view, setView] = useState(innerWidth > 860 ? 'graph' : 'table') // 좁은 화면에서는 글자가 읽히는 표부터
  const [pick, setPick] = useState('')
  const [far, setFar] = useState<'1' | '2'>('1')
  const [moves, setMoves] = useState<{ g?: GraphData; at: Spots }>({ at: {} }) // 옮겼지만 아직 저장하지 않은 자리
  const act = useAct()
  const { data: snaps } = useData<Snap[]>(`${base}/judgments`)
  const q = new URLSearchParams(Object.entries({ as_of: asOf, compare: cmp }).filter(([, v]) => v)).toString()
  const { data: g, error, reload } = useData<GraphData>(`${base}/graph${q ? `?${q}` : ''}`)
  const at = g && moves.g === g ? moves.at : undefined, moved = !!at && Object.keys(at).length > 0, saved = !!g && Object.keys(g.layout).length > 0
  const spots = useMemo(() => ({ ...g?.layout, ...at }), [g, at])
  const keep = (positions: Spots) => act.run(async () => { await api('POST', `${base}/graph/layout`, { positions }); await reload() })
  const time = (s: Snap) => `${clock(s.as_of)} ${s.trigger}`
  const chosen = g?.nodes.find(n => n.id === pick)
  return (
    <>
      <Head title="관계 그래프" lead="목표 커밋이 어느 이미지가 되고, 어느 서버에서 돌며, 무엇이 그 사실을 보여 주는지 잇습니다. 확인하지 않은 대상과 연결은 점선입니다. 대상을 누르면 오른쪽에 판정, 이전 판정, 근거 원문 위치, 부족한 자료가 열립니다. 끌어서 옮길 수도 있습니다." />
      <div className="row filters">
        <Field label="보는 시점"><select className="hn-input" value={asOf} onChange={e => setAsOf(e.target.value)}><option value="">현재</option>{snaps?.map(s => <option key={s.id} value={s.as_of}>{time(s)}</option>)}</select></Field>
        <Field label="비교할 시점"><select className="hn-input" value={cmp} onChange={e => setCmp(e.target.value)}><option value="">비교 안 함</option>{snaps?.map(s => <option key={s.id} value={s.as_of}>{time(s)}</option>)}</select></Field>
        <Field label="대상 고르기"><select className="hn-input" value={pick} onChange={e => setPick(e.target.value)}><option value="">고르지 않음</option>{g?.nodes.filter(n => n.kind !== 'group').map(n => <option key={n.id} value={n.id}>{g.stages?.[n.stage]}: {n.label}</option>)}</select></Field>
        <div className="field"><span>보기</span><Seg label="보기" value={view} set={setView} options={[['graph', '그래프'], ['table', '표']]} /></div>
        {pick && view === 'graph' && <div className="field"><span>함께 볼 이웃</span><Seg label="함께 볼 이웃" value={far} set={setFar} options={[['1', '바로 이어진 것'], ['2', '두 단계까지']]} /></div>}
      </div>
      {cmp && g && <Note tone={g.added?.length || g.removed?.length || g.changed_nodes?.length ? 'warn' : 'ok'}>비교한 시점 뒤로 연결 {g.added?.length}개가 생기고 {g.removed?.length}개가 없어졌습니다. 상태가 바뀐 대상: {g.changed_nodes?.map(n => n.replace(/^(check|server):/, '')).join(', ') || '없음'}. 새 연결은 굵은 청록 선, 없어진 연결은 붉은 점선입니다.</Note>}
      {!g ? <Wait error={error} /> : !g.nodes.length ? <Empty>{g.judgment.message} <a href={to('scope')}>범위 정하기</a></Empty> : (
        <div className={`graph ${pick ? 'open' : ''}`}>
          <Panel title={view === 'graph' ? '그래프' : '연결 표'} flush meta={g.grouped ? `${g.grouped}개는 묶어서 보입니다` : `대상 ${g.nodes.length}개, 연결 ${g.edges.length}개`}>
            {view === 'graph' ? <Canvas g={g} spots={spots} pick={pick} far={far === '2'} onPick={setPick} onMove={(id, to) => setMoves(m => ({ g, at: { ...(m.g === g ? m.at : {}), [id]: to } }))} height={Math.min(640, 70 + ROW * (1 + Math.min(ROWS, Math.max(...ORDER.map(s => g.nodes.filter(n => n.stage === s).length)))))} />
              : <div key="table" className="hn-table-wrap tall"><table className="hn-table stack"><thead><tr><th>에서</th><th>관계</th><th>으로</th><th>확인</th></tr></thead><tbody>{g.table.map((r, i) => <tr key={i}><td data-label="에서">{r.from}</td><td data-label="관계">{r.relation}</td><td data-label="으로">{r.to}</td><td data-label="확인">{r.confirmed ? '확인함' : '확인 안 함(점선)'}</td></tr>)}</tbody></table></div>}
            {/* 그래프 위에 두면 끌기 시작할 때 나타나면서 그래프를 밀어낸다 */}
            {view === 'graph' && (moved || saved) && <div className="acts pad"><span>{moved ? '대상을 옮겼습니다.' : '저장한 배치로 보고 있습니다.'}</span>
              {moved && canWrite && <Btn className="sm" busy={act.busy} onClick={() => keep(spots)}>이 배치 저장</Btn>}
              {moved ? <Btn className="sm" onClick={() => setMoves({ at: {} })}>옮기기 전으로</Btn> : canWrite && <Btn className="sm" busy={act.busy} onClick={() => keep({})}>처음 배치로</Btn>}<Fail>{act.error}</Fail></div>}
          </Panel>
          {pick && <Panel title={chosen?.label ?? '이 시점에는 없는 대상'} meta={<Btn className="sm" onClick={() => setPick('')}>닫기</Btn>}>{chosen && <Side node={pick} asOf={asOf} />}</Panel>}
        </div>)}
    </>
  )
}
