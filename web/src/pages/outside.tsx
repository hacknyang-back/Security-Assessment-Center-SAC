import { Fragment, useState } from 'react'
import { api, formOf } from '../api'
import { Btn, Empty, Fail, Field, Head, Note, Panel, ReadOnly, submit, Time, useAct, useData, useProject, Wait } from '../ui'

type Row = {
  id: number; tool: string; ai: boolean; rule: string; severity: string | null; severity_raw: string; title: string; message: string; where: string; confidence: string; unsure: boolean; lines: number[]
  state: string; state_label: string; state_why: string; review: string | null; review_label: string; review_reason: string | null; review_by: string | null; review_at: string | null
  key: string; proof: { key: string; label: string; why: string; current: boolean; notes?: string[]; test?: string; before?: string; after?: string; said?: string; at?: string; source?: string }
  maybe: { kind: 'prism' | 'outside'; id: number; tool: string; rule: string; line: number }[]
}
type Counts = Record<'new' | 'remains' | 'back' | 'gone' | 'unknown', number>
type Draft = { saved: boolean; tools: { tool: string; version: string; ai: boolean; commit: string | null; complete: boolean; skipped: Record<string, number>; results: number; found: number; first: boolean; counts: Counts; rows: Pick<Row, 'rule' | 'severity' | 'title' | 'where'>[] }[] }
type Overview = {
  tools: { tool: string; ai: boolean; runs: number; complete: boolean; wait: number; states: Counts }[]
  files: { id: number; tool: string; version: string; ai: boolean; commit: string | null; complete: boolean; filename: string; imported_at: string; by: string; withdrawn: { at: string; note: string } | null }[]
  labels: { state: Record<string, string>; review: Record<string, string> }
}
const TONE: Record<string, string> = { new: 'warn', back: 'warn', remains: 'warn', unknown: 'warn', confirmed: 'err', resolved: 'ok' }
const SKIP: Record<string, string> = { suppressed: '도구에서 숨김 처리한 것', absent: '도구가 없어졌다고 적은 것', not_a_problem: '문제가 아니라고 적은 것', unread: '도구가 끝까지 읽지 못했다고 적은 곳' }
const Made = ({ ai }: { ai: boolean }) => (ai ? <span className="hn-badge">AI가 만든 결과</span> : null)
const counts = (c: Counts, label: Record<string, string>) => Object.entries(c).filter(([, n]) => n).map(([k, n]) => `${label[k]} ${n}건`).join(', ') || '없음'

function Check({ x, onChange }: { x: Row; onChange: () => void }) {
  const { base } = useProject()
  const act = useAct()
  return (
    <form className="row" onSubmit={submit(f => act.run(async () => { await api('POST', `${base}/outside/findings/${x.id}/review`, { decision: f.get('d'), reason: f.get('r') }); onChange() }))}>
      <Field label="사람의 확인"><select className="hn-input" name="d" defaultValue="" required><option value="" disabled>고르세요</option><option value="confirmed">실제 문제로 확인함</option><option value="dismissed">문제 아님</option><option value="resolved">고쳤다고 적음</option></select></Field>
      <Field label="무엇을 보고 확인했나"><input className="hn-input" name="r" required maxLength={1000} /></Field>
      <Btn type="submit" busy={act.busy}>저장</Btn>
      {x.review && <Btn busy={act.busy} onClick={() => act.run(async () => { await api('POST', `${base}/outside/findings/${x.id}/review`, { decision: 'reset', reason: '' }); onChange() })}>확인 되돌리기</Btn>}
      <Fail>{act.error}</Fail>
    </form>
  )
}

function Results({ o, onChange }: { o: Overview; onChange: () => void }) {
  const { base, canWrite, to, q } = useProject()
  const [f, set] = useState({ tool: '', state: '', review: q.get('review') ?? '', page: 1 })
  const [open, setOpen] = useState<number>()
  const { data, error, reload } = useData<{ total: number; page: number; rows: Row[] }>(`${base}/outside/findings?${new URLSearchParams({ ...f, page: `${f.page}` })}`, true)
  const [last, setLast] = useState(data)
  if (data && data !== last) setLast(data)
  const shown = data ?? last, pages = Math.max(1, Math.ceil((shown?.total ?? 0) / 50)), at = shown?.page ?? f.page
  const pick = (k: 'tool' | 'state' | 'review') => (e: { target: { value: string } }) => set({ ...f, [k]: e.target.value, page: 1 })
  return (
    <Panel title="가져온 결과" flush meta={shown && `${shown.total}건`}>
      <div className="row filters pad">
        <Field label="도구"><select className="hn-input" value={f.tool} onChange={pick('tool')}><option value="">모두</option>{o.tools.map(t => <option key={t.tool}>{t.tool}</option>)}</select></Field>
        <Field label="앞 결과와 비교"><select className="hn-input" value={f.state} onChange={pick('state')}><option value="">모두</option>{Object.entries(o.labels.state).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></Field>
        <Field label="사람의 확인"><select className="hn-input" value={f.review} onChange={pick('review')}><option value="">모두</option><option value="wait">확인을 기다림</option>{Object.entries(o.labels.review).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></Field>
      </div>
      <Fail>{error}</Fail>
      {!shown ? !error && <Wait /> : !shown.rows.length ? <Empty>해당하는 결과가 없습니다.</Empty> : (
        <div className="hn-table-wrap"><table className="hn-table stack finds">
          <thead><tr><th>무엇</th><th>위치</th><th>심각도(도구)</th><th>앞 결과와 비교</th><th>사람의 확인</th><th>수정 근거</th></tr></thead>
          <tbody>{shown.rows.map(x => (
            <Fragment key={x.id}>
              <tr>
                <td data-label="무엇"><button type="button" className="linky" aria-expanded={open === x.id} onClick={() => setOpen(open === x.id ? undefined : x.id)}>{x.title}</button><small>{x.tool} {x.rule}</small></td>
                <td data-label="위치"><code>{x.where || '적혀 있지 않음'}</code></td><td data-label="심각도(도구)">{x.severity_raw || x.severity || '-'}</td>
                <td data-label="앞 결과와 비교"><span className={`hn-badge ${TONE[x.state] ?? ''}`}>{x.state_label}</span></td>
                <td data-label="사람의 확인">{x.review ? <span className={`hn-badge ${TONE[x.review] ?? ''}`}>{x.review_label}</span> : x.review_label}</td>
                <td data-label="수정 근거"><span className={`hn-badge ${x.proof.current ? 'ok' : x.proof.key === 'open' ? 'err' : ''}`}>{x.proof.label}</span></td>
              </tr>
              {open === x.id && <tr className="more"><td colSpan={6}>
                <p><b>{x.tool}의 설명</b> <Made ai={x.ai} /></p><p>{x.message || '설명이 없습니다.'}</p>
                {x.confidence && <p>도구가 적은 확신 정도: {x.confidence}</p>}
                {x.state === 'gone' && <Note>이번 결과에 없다고 해서 고쳐졌다는 뜻은 아닙니다. 도구가 이번에는 다른 범위를 봤거나, 같은 문제를 다르게 적었을 수 있습니다.</Note>}
                {x.state_why && <Note tone="warn">이번 결과에 없지만 없어졌다고 볼 수 없습니다: {x.state_why}.</Note>}
                {x.unsure && <Note>설명에서 비밀값을 가렸고 도구가 지문을 주지 않아, 앞 결과와 같은 문제인지 줄 번호로만 견줍니다.</Note>}
                {x.maybe.length > 0 && <p>같은 문제일 수 있음(같은 파일의 가까운 줄): {x.maybe.map(m => m.kind === 'prism' ? <a key={`p${m.id}`} href={to('findings', { q: m.rule })}>{m.tool} {m.rule} {m.line}줄 </a> : <span key={`o${m.id}`}>{m.tool} {m.rule} {m.line}줄 </span>)}</p>}
                {x.proof.key === 'none' ? x.review === 'resolved' && <Note tone="warn">고쳤다는 말뿐이고 시험으로 확인된 것은 아닙니다. 고치기 전과 뒤에 같은 시험을 돌린 결과를 근거 화면에서 넣을 수 있습니다.</Note>
                  : <p><b>회귀 시험</b> {x.proof.label}: {x.proof.why}.{x.proof.notes!.map(n => ` ${n}.`)}<br /><code>{x.proof.test}</code> <code>{x.proof.before!.slice(0, 12)}</code> → <code>{x.proof.after!.slice(0, 12)}</code>{x.proof.said && <> 고치기 전의 실패: <code>{x.proof.said}</code></>}<br />
                    <Time at={x.proof.at!} />에 돌린 것으로 {x.proof.source}이(가) 적음. Prism이 돌린 시험이 아니며, 파일이 진짜인지는 확인하지 못합니다.</p>}
                <p>문제 번호 <code>{x.key.slice(0, 12)}</code></p>
                {x.review_by && <p>{x.review_label}: {x.review_by}, <Time at={x.review_at} />{x.review_reason && `, ${x.review_reason}`}</p>}
                {canWrite && <Check key={`${x.review}${x.review_at}`} x={x} onChange={() => { void reload(); onChange() }} />}
              </td></tr>}
            </Fragment>))}</tbody></table></div>)}
      {pages > 1 && <p className="pad pager"><Btn className="sm" disabled={at <= 1} onClick={() => set({ ...f, page: at - 1 })}>이전</Btn> {at} / {pages} <Btn className="sm" disabled={at >= pages} onClick={() => set({ ...f, page: at + 1 })}>다음</Btn></p>}
    </Panel>
  )
}

export default function Outside() {
  const { p, base, canWrite } = useProject()
  const { data: o, error, reload } = useData<Overview>(`${base}/outside`, true)
  const act = useAct(), out = useAct()
  const [draft, setDraft] = useState<{ body: Record<string, string | File | null>; view: Draft }>()
  const [saved, setSaved] = useState('')
  const [turn, setTurn] = useState(0)
  const send = (body: Record<string, string | File | null>, save: boolean) => api<Draft>('POST', `${base}/outside`, formOf({ ...body, save: save ? 'true' : null }))
  const again = async () => { await reload(); setTurn(n => n + 1) }
  if (p.kind === 'lesson') return <><Head title="다른 도구의 결과" /><Note>수업용 예제에는 실제 도구의 결과를 넣지 않습니다.</Note></>
  return (
    <>
      <Head title="다른 도구의 결과" lead="다른 점검 도구가 만든 결과 파일(SARIF)을 넣어 함께 봅니다. 앞 결과와 견주려면 저장소의 같은 폴더에서 같은 규칙으로 다시 돌리세요. 그 도구의 말이므로, 사람이 실제 문제라고 확인하기 전에는 판정과 '먼저 할 일'에 쓰지 않습니다." />
      {!canWrite ? <ReadOnly /> : (
        <Panel title="결과 파일 넣기">
          <form className="stackf" onSubmit={submit(f => act.run(async () => {
            setSaved(''); setDraft(undefined)
            const body = { file: f.get('file') as File, commit: String(f.get('commit')).trim(), made_by_ai: f.get('ai') ? 'true' : null }
            setDraft({ body, view: await send(body, false) })
          }))}>
            <div className="row"><Field label="SARIF 2.1.0 파일" hint="50MB, 결과 10,000건까지. 코드 조각과 원본 파일은 저장하지 않습니다."><input type="file" name="file" accept=".sarif,.json" required /></Field>
              <Field label="그 도구가 본 커밋(선택)" hint="파일에 커밋이 적혀 있으면 그것을 씁니다."><input className="hn-input" name="commit" maxLength={64} placeholder="git rev-parse HEAD" /></Field></div>
            <label className="inline"><input type="checkbox" name="ai" /> AI가 만든 결과입니다(Cloudflare security-audit 스킬의 결과는 자동으로 표시합니다)</label>
            <Fail>{act.error}</Fail><Btn type="submit" busy={act.busy}>내용 확인하기</Btn>
          </form>
          {saved && <Note tone="ok">{saved}의 결과를 저장했습니다. 하나씩 열어 실제 문제인지 확인하세요.</Note>}
        </Panel>)}
      {draft && (
        <Panel title="저장하기 전에 확인">
          {draft.view.tools.map(t => (
            <section key={t.tool} className="stackf"><h4>{t.tool} {t.version} <Made ai={t.ai} /></h4>
              <p>결과 {t.results}건을 같은 문제끼리 묶어 {t.found}건으로 봅니다. {t.first ? '이 도구의 첫 결과입니다.' : `앞 결과와 비교하면 ${counts(t.counts, o?.labels.state ?? {})}입니다.`}</p>
              {!t.complete && <Note tone="warn">도구가 끝까지 실행되지 않았다고 적혀 있습니다. 여기에 없는 문제는 "확인 못 함"으로 둡니다.</Note>}
              {Object.entries(t.skipped).some(([, n]) => n) && <p>넣지 않거나 보지 못한 것: {Object.entries(t.skipped).filter(([, n]) => n).map(([k, n]) => `${SKIP[k]} ${n}건`).join(', ')}</p>}
              {t.rows.length > 0 && <div className="hn-table-wrap tall"><table className="hn-table stack"><thead><tr><th>무엇</th><th>위치</th><th>심각도</th></tr></thead><tbody>{t.rows.map((r, i) => <tr key={i}><td data-label="무엇">{r.title}<small>{r.rule}</small></td><td data-label="위치"><code>{r.where}</code></td><td data-label="심각도">{r.severity ?? '-'}</td></tr>)}</tbody></table></div>}
            </section>))}
          <div className="acts"><Btn className="primary" busy={act.busy} onClick={() => act.run(async () => { const r = await send(draft.body, true); setSaved(r.tools.map(t => t.tool).join(', ')); setDraft(undefined); await again() })}>이 결과 저장</Btn><Btn onClick={() => setDraft(undefined)}>버리기</Btn></div>
        </Panel>)}
      {!o ? <Wait error={error} /> : !o.files.length ? <Panel title="가져온 결과"><Empty>아직 넣은 결과가 없습니다.</Empty></Panel> : (
        <>
          {o.tools.length > 0 && <Panel title="도구마다 전후 비교" flush><div className="hn-table-wrap"><table className="hn-table stack"><thead><tr><th>도구</th><th>넣은 횟수</th><th>마지막 결과</th><th>확인을 기다림</th></tr></thead><tbody>{o.tools.map(t => (
            <tr key={t.tool}><td data-label="도구"><b>{t.tool}</b> <Made ai={t.ai} /></td><td data-label="넣은 횟수">{t.runs}</td><td data-label="마지막 결과">{counts(t.states, o.labels.state)}{!t.complete && <small>끝까지 실행되지 않은 결과</small>}</td><td data-label="확인을 기다림">{t.wait}건</td></tr>))}</tbody></table></div></Panel>}
          <Results key={turn} o={o} onChange={reload} />
          <Panel title="넣은 파일" flush><ul className="runs">{o.files.map(f => (
            <li key={f.id}><details className="grow"><summary><b>{f.filename}</b> {f.tool} {f.version} <Time at={f.imported_at} /> {f.withdrawn && <span className="hn-badge">제외함</span>}</summary>
              <p>넣은 사람 {f.by}, 커밋 {f.commit ? <code>{f.commit.slice(0, 12)}</code> : '적혀 있지 않음'}{!f.complete && ', 끝까지 실행되지 않은 결과'}</p>
              {f.withdrawn ? <p>제외한 이유: {f.withdrawn.note}</p> : canWrite && <form className="row" onSubmit={submit(v => out.run(async () => { await api('POST', `${base}/outside/${f.id}/withdraw`, { reason: v.get('reason') }); await again() }))}>
                <Field label="잘못 넣었다면 이유를 적고 제외"><input className="hn-input" name="reason" required maxLength={500} /></Field><Btn type="submit" busy={out.busy}>비교에서 제외</Btn></form>}</details></li>))}</ul><Fail>{out.error}</Fail></Panel>
        </>)}
    </>
  )
}
