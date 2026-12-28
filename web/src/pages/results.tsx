import { useState } from 'react'
import type { Explain, Finding, Judgment, Learn, Run } from '../api'
import { clock, Empty, Head, Note, Panel, Time, useApp, useData, useProject, Wait } from '../ui'
import { ExplainBox, FindingTable, LearnLink } from './findings'
import { live, RUN_LABEL } from './scan'

type Results = {
  run: Run; table: { where: string; result: string; note: string }[]; counts: Record<string, number | null>
  tasks: { class: number; reason: string; confirmed: boolean; title: string; count: number; where: string[]; explain: Explain; learn: Learn[] }[]
  confirmed: { all: number; below: number }
  unchecked: { area: string; status: string; reason: string; where?: string }[]; findings: Finding[]; support: string[][]; provisional: Judgment | null; dismissed: number
  skills: { path: string; kind: string; digest: string; many: number; change: string; changed: string[]; unread: string[]; state: string }[]
}
type Compare = { rows: { change: string; change_label: string; why?: string; tool: string; rule: string; area_label: string; file?: string; line?: number; title?: string }[]; counts: Record<string, number>; before: Record<string, number | null>; after: Record<string, number | null> }

const runName = (r: Run) => `${clock(r.created_at)} ${[r.request.name, r.request.image].filter(Boolean).join(' + ')}`
const count = (n: number | null | undefined) => (n === undefined ? '점검 안 함' : n === null ? '확인 못 함' : n === 0 ? '찾은 노출 없음' : `${n}건`)

function Diff({ a, b }: { a: string; b: string }) {
  const { base } = useProject()
  const { sys } = useApp()
  const { data, error } = useData<Compare>(`${base}/compare?a=${a}&b=${b}`)
  const [all, setAll] = useState(false)
  if (!data) return <Wait error={error} />
  const rows = data.rows.filter(r => all || r.change !== 'remains')
  return (
    <>
      <div className="hn-table-wrap"><table className="hn-table stack">
        <thead><tr><th>비밀값을 찾은 곳</th><th>이전 점검</th><th>이번 점검</th></tr></thead>
        <tbody>{[...new Set([...Object.keys(data.before), ...Object.keys(data.after)])].map(k => (
          <tr key={k}><td data-label="곳">{sys.labels.areas[k]}</td><td data-label="이전">{count(data.before[k])}</td><td data-label="이번"><b>{count(data.after[k])}</b></td></tr>))}</tbody>
      </table></div>
      <p className="pad">재점검으로 확인됨 {data.counts.verified}건, 남음 {data.counts.remains}건, 새로 생김 {data.counts.new}건, 비교 불가 {data.counts.incomparable}건
        {' '}<label className="inline"><input type="checkbox" checked={all} onChange={e => setAll(e.target.checked)} /> 남은 것도 보기</label></p>
      {rows.length > 0 && <div className="hn-table-wrap tall"><table className="hn-table stack">
        <thead><tr><th>변화</th><th>영역</th><th>무엇</th><th>위치</th></tr></thead>
        <tbody>{rows.map((r, i) => <tr key={i}><td data-label="변화"><span className={`hn-badge ${r.change === 'verified' ? 'ok' : r.change === 'new' ? 'err' : 'warn'}`}>{r.change_label}</span></td><td data-label="영역">{r.area_label}</td><td data-label="무엇">{r.title ?? r.rule}<br /><small>{r.tool} {r.rule}{r.why && `. ${r.why}`}</small></td><td data-label="위치"><code>{r.file}{r.line ? `:${r.line}` : ''}</code></td></tr>)}</tbody>
      </table></div>}
    </>
  )
}

export default function ResultsPage() {
  const { base, q, to, canWrite } = useProject()
  const { data: runs, error } = useData<Run[]>(`${base}/scans`)
  const done = runs?.filter(r => r.status === 'ok' || r.status === 'partial')
  const id = q.get('run') ?? done?.[0]?.id
  const { data: r, error: bad, reload } = useData<Results>(id ? `${base}/scans/${id}/results` : null)
  const [other, setOther] = useState<string>()
  if (!runs) return <Wait error={error} />
  const head = <Head title="점검 결과" lead="먼저 할 일부터 보여 줍니다. 점검기가 조용하다고 안전하다는 뜻은 아닙니다." />
  if (!id) return <>{head}<Empty>{runs.some(live) ? '점검 중입니다. 끝나면 결과가 여기에 나옵니다.' : <>아직 끝난 점검이 없습니다. <a href={to('scan')}>점검하기</a></>}</Empty></>
  if (!r) return <>{head}<Wait error={bad} /></>
  const before = done!.filter(x => x.id !== id && x.created_at < r.run.created_at)
  const against = other ?? before[0]?.id ?? ''
  const image = r.run.input?.image
  return (
    <>
      <Head title="점검 결과" lead="먼저 할 일부터 보여 줍니다. 점검기가 조용하다고 안전하다는 뜻은 아닙니다.">
        <select className="hn-input" aria-label="볼 점검" value={id} onChange={e => { location.hash = to('results', { run: e.target.value }) }}>
          {done!.map(x => <option key={x.id} value={x.id}>{runName(x)}</option>)}</select>
        {canWrite && r.run.input?.commit && <a className="hn-btn" href={to('scope', { run: id })}>이 점검으로 범위 정하기</a>}
      </Head>
      {r.run.status !== 'ok' && <Note tone="warn">이 점검은 {RUN_LABEL[r.run.status]} 상태입니다. 아래 "확인하지 못한 것"을 함께 보세요.</Note>}
      <Panel title="먼저 할 일" meta="정해 둔 순서: 노출된 비밀값, 인터넷에 열린 DB와 관리 기능, 매우 높은 문제와 수정 버전이 있거나 사람이 확인한 심각한 문제, 나머지" flush>
        {r.tasks.length ? <ol className="tasks">{r.tasks.map((t, i) => (
          <li key={i} data-class={t.class}><details open={i === 0}><summary><b>{t.title}</b>{t.confirmed && <> <span className="hn-badge err">사람이 확인함</span></>}{t.learn.some(v => v.exploited) && <> <span className="hn-badge err">실제 공격에 쓰임</span></>}<small>{t.reason}</small></summary>
            {t.where.length > 0 && <p className="where">{t.where.map(w => (/[가-힣]/.test(w) ? <span key={w}>{w}</span> : <code key={w}>{w}</code>))}</p>}{t.learn.length > 0 && <p className="learns">{t.learn.map(v => <LearnLink key={v.cve} v={v} short />)}</p>}<ExplainBox e={t.explain} /></details></li>))}</ol>
          : <Empty>점검한 범위에서 할 일을 찾지 못했습니다. 확인하지 못한 것을 아래에서 보세요.</Empty>}
        {r.confirmed.all > 0 && <p className="pad">사람이 실제 문제로 확인한 것은 모두 {r.confirmed.all}건{r.confirmed.below > 0 && <>이고, 그중 {r.confirmed.below}건은 위 다섯 줄에 없습니다</>}. <a href={to('outside', { review: 'confirmed' })}>확인한 문제 모두 보기</a></p>}
      </Panel>
      <Panel title="어디에서 무엇이 나왔나" meta={r.provisional ? 'C1~C4는 이 점검만으로 본 임시 판정입니다' : undefined} flush>
        <div className="hn-table-wrap"><table className="hn-table stack"><thead><tr><th>점검한 곳</th><th>결과</th><th>설명</th></tr></thead>
          <tbody>{r.table.map(x => <tr key={x.where}><td data-label="점검한 곳"><b>{x.where}</b></td><td data-label="결과">{x.result}</td><td data-label="설명">{x.note}</td></tr>)}</tbody></table></div>
        {r.skills.length > 0 && <details className="pad"><summary>AI 도구 파일 {r.skills.length}묶음 보기</summary>
          <p>읽기만 했고 실행하지 않았습니다. Prism은 찾아서 알릴 뿐, AI 도구가 이 파일을 실행하는 것을 막지는 못합니다. 찾은 줄이 없어도 안전하다는 뜻은 아닙니다.</p>
          <div className="hn-table-wrap"><table className="hn-table stack"><thead><tr><th>묶음</th><th>종류</th><th>앞 점검과 견줌</th><th>읽었나</th></tr></thead>
            <tbody>{r.skills.map(x => <tr key={x.path}><td data-label="묶음"><code>{x.path}</code><small>파일 {x.many}개, 지문 {x.digest}</small></td><td data-label="종류">{x.kind}</td>
              <td data-label="앞 점검과 견줌"><span className={`hn-badge ${x.change === '바뀜' ? 'warn' : ''}`}>{x.change}</span>{x.changed.map(f => <code key={f} className="block">{f}</code>)}</td>
              <td data-label="읽었나">{x.state || '-'}{x.unread.map(f => <code key={f} className="block">{f}</code>)}</td></tr>)}</tbody></table></div></details>}
        {r.dismissed > 0 && <p className="pad">오탐으로 처리한 발견 {r.dismissed}건은 할 일에서 뺐습니다. 이유와 처리자는 아래 표에 남아 있습니다.</p>}
      </Panel>
      <Panel title="확인하지 못한 것" flush meta={`${r.unchecked.length}가지`}>
        {r.unchecked.length ? <ul className="gaps">{r.unchecked.map((u, i) => <li key={i}><b>{u.area}</b><span className="hn-badge">{u.status}</span><span className="grow">{u.reason}{u.where && <> <code>{u.where}</code></>}</span></li>)}</ul> : <Empty>이번 점검에서 고른 범위는 모두 읽었습니다. 탐지 한계는 아래 지원 범위를 보세요.</Empty>}
      </Panel>
      {before.length > 0 && <Panel title="이전 점검과 비교" flush meta={<select className="hn-input" aria-label="비교할 이전 점검" value={against} onChange={e => setOther(e.target.value)}>{before.map(x => <option key={x.id} value={x.id}>{runName(x)}</option>)}</select>}>
        <Diff a={against} b={id} /></Panel>}
      <Panel title="이 점검의 모든 발견" flush meta={`${r.findings.length}건`}><FindingTable rows={r.findings} onChange={reload} /></Panel>
      <div className="hn-bento">
        <div className="s7"><Panel title="언어별 지원 범위" flush><div className="hn-table-wrap"><table className="hn-table stack"><thead><tr><th>대상</th><th>비밀값</th><th>의존성</th><th>코드와 설정</th></tr></thead>
          <tbody>{r.support.map(s => <tr key={s[0]}><td data-label="대상"><b>{s[0]}</b></td><td data-label="비밀값">{s[1]}</td><td data-label="의존성">{s[2]}</td><td data-label="코드와 설정">{s[3]}</td></tr>)}</tbody></table></div></Panel></div>
        <div className="s5"><Panel title="점검 정보">
          <dl className="facts"><dt>점검 시각</dt><dd><Time at={r.run.created_at} /></dd><dt>소스 커밋</dt><dd><code>{r.run.input?.commit ?? '없음'}</code></dd>
            <dt>이미지</dt><dd>{image ? <>{image.name}{Object.entries(image.ids).map(([k, v]) => <code key={k} className="block">{k} {String(v)}</code>)}</> : '없음'}</dd>
            {Object.entries(r.run.areas ?? {}).map(([k, a]) => <div key={k} className="fact"><dt>{a.label}</dt><dd>{a.status_label}{a.tool && <small> {a.tool} {a.version}</small>}</dd></div>)}</dl>
        </Panel></div>
      </div>
    </>
  )
}
