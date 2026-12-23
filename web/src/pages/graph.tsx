import cytoscape, { type Core, type ElementDefinition, type NodeCollection } from 'cytoscape'
import { useEffect, useRef, useState } from 'react'
import { flushSync } from 'react-dom'
import { createRoot } from 'react-dom/client'
import type { Check, CheckState, Judgment } from '../api'
import { Btn, clock, Empty, Fail, Field, Grade, Head, Mark, Note, Panel, Seg, State, Time, useApp, useData, useProject, Wait } from '../ui'
import type { Snap } from './judgment'

type Node = { id: string; label: string; stage: number; kind: string; dashed: boolean; detail: { state?: string; stale?: boolean } }
type Edge = { id: string; source: string; target: string; label: string; dashed: boolean }
type GraphData = { nodes: Node[]; edges: Edge[]; judgment: Judgment; grouped: number; table: { from: string; relation: string; to: string; confirmed: boolean }[]; stages?: string[]; added?: string[]; removed?: string[]; changed_nodes?: string[] }
type Detail = {
  message?: string; checks?: (Check & { check: string; state: CheckState; previous: { state: CheckState; as_of: string; trigger: string } | null })[]
  differences?: string[]
  evidence?: { id: string; kind: string; source: string; grade: string; target: string; at: string; imported_at: string; author: string; detail: string; where: string[] }[]
  findings?: { rule: string; title?: string; file?: string; line?: number; status_label: string }[]
}
const ORDER = [6, 0, 1, 2, 4, 3, 5] // 왼쪽에서 오른쪽으로: 발견, 커밋, 이미지, 서버, 근거, 판정, 조치
const W = 142, H = 42, COL = 186, ROW = 58
const ROWS = 14 // 한 열에 이보다 많으면 옆 열로 넘긴다

/** 좌표를 이미 알고 있으므로 직접 맞춘다. Cytoscape의 fit은 글자와 선을 모두 재느라 100개에서 0.8초가 걸렸다. */
function fit(cy: Core, nodes: NodeCollection, pad: number, max: number) {
  const ps = nodes.map(n => n.position()), xs = ps.map(p => p.x), ys = ps.map(p => p.y)
  const x1 = Math.min(...xs) - W / 2, x2 = Math.max(...xs) + W / 2, y1 = Math.min(...ys) - H / 2, y2 = Math.max(...ys) + H / 2
  const zoom = Math.max(cy.minZoom(), Math.min((cy.width() - 2 * pad) / (x2 - x1), (cy.height() - 2 * pad) / (y2 - y1), max))
  cy.viewport({ zoom, pan: { x: (cy.width() - zoom * (x1 + x2)) / 2, y: (cy.height() - zoom * (y1 + y2)) / 2 } })
}

function draw(box: HTMLElement, g: GraphData, onPick: (id: string) => void): Core {
  const css = getComputedStyle(document.documentElement), c = (n: string) => css.getPropertyValue(`--hn-${n}`).trim()
  const tone = { ok: c('ok'), warn: c('warn'), err: c('err'), mute: c('text-3') }, icons = new Map<string, string>()
  const icon = ({ detail: { state, stale } }: Node) => {
    const key = `${state} ${stale}`
    if (!icons.has(key)) icons.set(key, paintIcon(state!, stale))
    return icons.get(key)
  }
  const paintIcon = (state: string, stale?: boolean) => {
    const holder = document.createElement('div'), root = createRoot(holder)
    flushSync(() => root.render(<Mark state={state} stale={stale} size={24} />))
    const svg = holder.innerHTML
    root.unmount()
    const color = tone[(svg.match(/tone-(\w+)/)?.[1] ?? 'mute') as keyof typeof tone]
    return `data:image/svg+xml;utf8,${encodeURIComponent(`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE svg>${svg.replace('<svg', `<svg xmlns="http://www.w3.org/2000/svg" color="${color}"`).replaceAll('var(--hn-bg-panel)', c('bg-panel'))}`)}`
  }
  const cols = ORDER.map(s => ({ s, rows: g.nodes.filter(n => n.stage === s) })).filter(x => x.rows.length)
  // 근거는 자신을 쓰는 판정의 순서대로 놓아 선이 덜 엇갈리게 한다
  const first = (id: string) => Math.min(...g.edges.filter(e => e.target === id && e.source.startsWith('check:')).map(e => Number(e.source.slice(7))), 9)
  cols.find(x => x.s === 4)?.rows.sort((a, b) => first(a.id) - first(b.id))
  const tall = Math.min(ROWS, Math.max(...cols.map(x => x.rows.length)))
  let left = 0
  const ids = new Map(g.nodes.map(n => [n.id, n.stage]))
  const els: ElementDefinition[] = cols.flatMap(({ s, rows }) => {
    const x = left, wide = Math.ceil(rows.length / ROWS), top = (tall - Math.min(rows.length, ROWS)) / 2
    left += wide
    return [
      { data: { id: `head:${s}`, label: g.stages?.[s] ?? '' }, position: { x: (x + (wide - 1) / 2) * COL, y: -ROW }, classes: 'head', selectable: false },
      ...rows.map((n, i) => ({
        data: { id: n.id, label: n.label, ...(n.detail.state ? { icon: icon(n) } : {}) }, position: { x: (x + Math.floor(i / ROWS)) * COL, y: (i % ROWS + top) * ROW },
        classes: [n.kind, n.dashed ? 'dashed' : '', g.changed_nodes?.includes(n.id) ? 'changed' : ''].join(' '),
      })),
    ]
  })
  const seen = new Set<string>()
  for (const e of g.edges) if (!seen.has(e.id)) { seen.add(e.id); els.push({ data: { id: e.id, source: e.source, target: e.target }, classes: `${ids.get(e.source) === ids.get(e.target) ? 'same' : ''} ${e.dashed ? 'dashed' : ''} ${g.added?.includes(e.id) ? 'added' : ''}` }) }
  for (const id of g.removed ?? []) { const [source, target] = id.split('->'); if (ids.has(source) && ids.has(target)) els.push({ data: { id: `gone:${id}`, source, target }, classes: 'removed' }) }
  const cy = cytoscape({
    container: box, elements: els, layout: { name: 'preset', fit: false }, autoungrabify: true, boxSelectionEnabled: false, minZoom: 0.2, maxZoom: 2,
    style: [
      { selector: 'node', style: { shape: 'round-rectangle', width: W, height: H, 'background-color': c('bg-surface'), 'border-width': 1.5, 'border-color': c('line-strong'), label: 'data(label)', color: c('text'), 'font-family': 'Pretendard Variable, sans-serif', 'font-size': 13, 'font-weight': 600, 'text-valign': 'center', 'text-halign': 'center', 'text-wrap': 'ellipsis', 'text-max-width': `${W - 18}px` } },
      { selector: 'node.server, node.commit, node.image', style: { 'background-color': c('brand-soft'), 'border-color': c('brand') } },
      { selector: 'node[icon]', style: { 'background-image': 'data(icon)', 'background-width': '20px', 'background-height': '20px', 'background-position-x': '10px', 'text-max-width': `${W - 44}px`, 'text-margin-x': 12 } },
      { selector: 'node.evidence', style: { 'font-weight': 400, 'font-size': 12 } },
      { selector: 'node.dashed', style: { 'border-style': 'dashed', 'background-color': c('bg-panel') } },
      { selector: 'node.head', style: { 'background-opacity': 0, 'border-width': 0, color: c('text-2'), 'font-size': 13, events: 'no' } },
      { selector: 'node.changed', style: { 'border-color': c('warn'), 'border-width': 3 } },
      { selector: 'edge', style: { width: 1.4, 'line-color': c('line-strong'), 'curve-style': 'bezier', 'target-arrow-shape': 'triangle', 'target-arrow-color': c('line-strong'), 'arrow-scale': 0.7 } },
      { selector: 'edge.same', style: { 'curve-style': 'unbundled-bezier', 'control-point-distances': [46], 'control-point-weights': [0.5], 'source-endpoint': '-50% 0', 'target-endpoint': '-50% 0' } },
      { selector: 'edge.dashed', style: { 'line-style': 'dashed' } },
      { selector: 'edge.added', style: { width: 3, 'line-color': c('brand'), 'target-arrow-color': c('brand') } },
      { selector: 'edge.removed', style: { width: 3, 'line-style': 'dotted', 'line-color': c('err'), 'target-arrow-color': c('err') } },
      { selector: '.off', style: { opacity: 0.22 } },
      { selector: 'node:selected', style: { 'border-color': c('ink'), 'border-width': 3 } },
    ],
  })
  fit(cy, cy.nodes(), 18, 1.2)
  cy.one('render', () => { performance.mark('prism:graph') }) // 실제로 그린 뒤
  cy.on('tap', 'node', e => { if (!e.target.id().startsWith('more:')) onPick(e.target.id()) })
  return cy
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
  const { base, to } = useProject()
  const [asOf, setAsOf] = useState('')
  const [cmp, setCmp] = useState('')
  const [view, setView] = useState(innerWidth > 860 ? 'graph' : 'table') // 좁은 화면에서는 글자가 읽히는 표부터
  const [pick, setPick] = useState('')
  const [bad, setBad] = useState('')
  const [size, setSize] = useState('')
  const box = useRef<HTMLDivElement>(null)
  const cy = useRef<Core>(null)
  const { data: snaps } = useData<Snap[]>(`${base}/judgments`)
  const q = new URLSearchParams(Object.entries({ as_of: asOf, compare: cmp }).filter(([, v]) => v)).toString()
  const { data: g, error } = useData<GraphData>(`${base}/graph${q ? `?${q}` : ''}`)
  useEffect(() => {
    if (!g?.nodes.length || view !== 'graph' || !box.current) return
    const el = box.current
    let gone = false
    const paint = () => {
      if (gone) return
      try { cy.current?.destroy(); cy.current = draw(el, g, setPick); setBad(''); setSize(`${Date.now()}`) } catch (e) { setBad(`그래프를 그리지 못했습니다: ${(e as Error).message}. 표로 보세요.`) }
    }
    void document.fonts.load('600 13px "Pretendard Variable"').finally(paint)
    addEventListener('hn:theme', paint)
    const ro = new ResizeObserver(() => { cy.current?.resize(); setSize(`${el.clientWidth}x${el.clientHeight}`) })
    ro.observe(el)
    return () => { gone = true; removeEventListener('hn:theme', paint); ro.disconnect(); cy.current?.destroy(); cy.current = null }
  }, [g, view])
  useEffect(() => { // 고른 대상과 이어진 것만 진하게
    const c = cy.current
    if (!c) return
    c.elements().removeClass('off').unselect()
    const n = pick ? c.getElementById(pick) : null
    if (!n?.length) { fit(c, c.nodes(), 18, 1.2); return }
    const near = n.closedNeighborhood()
    n.select(); c.elements().difference(near).not('.head').addClass('off')
    fit(c, near.nodes(), 40, 1)
  }, [pick, g, view, size])
  const time = (s: Snap) => `${clock(s.as_of)} ${s.trigger}`
  const chosen = g?.nodes.find(n => n.id === pick)
  return (
    <>
      <Head title="관계 그래프" lead="목표 커밋이 어느 이미지가 되고, 어느 서버에서 돌며, 무엇이 그 사실을 보여 주는지 잇습니다. 확인하지 않은 대상과 연결은 점선입니다. 대상을 누르면 오른쪽에 판정, 이전 판정, 근거 원문 위치, 부족한 자료가 열립니다." />
      <div className="row filters">
        <Field label="보는 시점"><select className="hn-input" value={asOf} onChange={e => setAsOf(e.target.value)}><option value="">현재</option>{snaps?.map(s => <option key={s.id} value={s.as_of}>{time(s)}</option>)}</select></Field>
        <Field label="비교할 시점"><select className="hn-input" value={cmp} onChange={e => setCmp(e.target.value)}><option value="">비교 안 함</option>{snaps?.map(s => <option key={s.id} value={s.as_of}>{time(s)}</option>)}</select></Field>
        <Field label="대상 고르기"><select className="hn-input" value={pick} onChange={e => setPick(e.target.value)}><option value="">고르지 않음</option>{g?.nodes.filter(n => n.kind !== 'group').map(n => <option key={n.id} value={n.id}>{g.stages?.[n.stage]}: {n.label}</option>)}</select></Field>
        <div className="field"><span>보기</span><Seg label="보기" value={view} set={setView} options={[['graph', '그래프'], ['table', '표']]} /></div>
      </div>
      {cmp && g && <Note tone={g.added?.length || g.removed?.length || g.changed_nodes?.length ? 'warn' : 'ok'}>비교한 시점 뒤로 연결 {g.added?.length}개가 생기고 {g.removed?.length}개가 없어졌습니다. 상태가 바뀐 대상: {g.changed_nodes?.map(n => n.replace(/^(check|server):/, '')).join(', ') || '없음'}. 새 연결은 굵은 청록 선, 없어진 연결은 붉은 점선입니다.</Note>}
      {!g ? <Wait error={error} /> : !g.nodes.length ? <Empty>{g.judgment.message} <a href={to('scope')}>범위 정하기</a></Empty> : (
        <div className={`graph ${pick ? 'open' : ''}`}>
          <Panel title={view === 'graph' ? '그래프' : '연결 표'} flush meta={g.grouped ? `${g.grouped}개는 묶어서 보입니다` : `대상 ${g.nodes.length}개, 연결 ${g.edges.length}개`}>
            {bad && <Fail>{bad}</Fail>}
            {view === 'graph' ? <div key="cy" ref={box} className="cy" style={{ height: Math.min(640, 70 + ROW * (1 + Math.min(ROWS, Math.max(...ORDER.map(s => g.nodes.filter(n => n.stage === s).length))))) }} role="img" aria-label="관계 그래프. 같은 내용을 표 보기와 대상 고르기로도 볼 수 있습니다." />
              : <div key="table" className="hn-table-wrap tall"><table className="hn-table stack"><thead><tr><th>에서</th><th>관계</th><th>으로</th><th>확인</th></tr></thead><tbody>{g.table.map((r, i) => <tr key={i}><td data-label="에서">{r.from}</td><td data-label="관계">{r.relation}</td><td data-label="으로">{r.to}</td><td data-label="확인">{r.confirmed ? '확인함' : '확인 안 함(점선)'}</td></tr>)}</tbody></table></div>}
          </Panel>
          {pick && <Panel title={chosen?.label ?? '이 시점에는 없는 대상'} meta={<Btn className="sm" onClick={() => setPick('')}>닫기</Btn>}>{chosen && <Side node={pick} asOf={asOf} />}</Panel>}
        </div>)}
    </>
  )
}
