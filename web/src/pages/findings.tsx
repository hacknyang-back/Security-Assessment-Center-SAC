import { Fragment, useState } from 'react'
import { api, type Explain, type Finding, type Learn } from '../api'
import { Btn, Empty, Fail, Field, FindingState, Grade, Head, Note, Panel, submit, Time, useAct, useApp, useData, useProject, Wait } from '../ui'

export const ExplainBox = ({ e }: { e: Explain }) => (
  <dl className="explain"><dt>왜 위험한가</dt><dd>{e.why}</dd><dt>어떻게 고치나</dt><dd>{e.fix}</dd><dt>무엇을 다시 확인하나</dt><dd>{e.recheck}</dd></dl>
)
/** 이 CVE를 다룬 지식센터 카드로 가는 길. 실제 공격에 쓰인 것은 낱말로 알린다. */
export function LearnLink({ v, short }: { v: Learn; short?: boolean }) {
  const { to } = useProject()
  const say = v.kind === 'core' ? `${v.name} 해설 보기` : v.kind === 'related' ? `${v.name} 해설에서 함께 다룸` : '지식센터 카드 보기'
  return <span className="learn">{v.exploited && <span className="hn-badge err">실제 공격에 쓰임</span>}<a href={to('knowledge', v.card ? { card: v.card } : { cve: v.cve })}>{short ? `${v.cve} ` : ''}{say}</a></span>
}
type Obs = { oid: number; kind: string; at: string; author?: string; body: { secret?: string; reason?: string; by?: string }; withdrawn: unknown }

function Review({ f, onChange }: { f: Finding; onChange: () => void }) {
  const { base, canWrite } = useProject()
  const { me } = useApp()
  const { data, error } = useData<{ rows: Obs[] }>(`${base}/observations`)
  const act = useAct()
  const o = data?.rows.filter(r => r.kind === 'dismiss' && !r.withdrawn && r.body.secret === f.secret).at(-1)
  if (!o) return <Wait error={error} />
  const mine = o.body.by === me.name
  return (
    <div className="review">
      <p><b>오탐 별도 검토가 필요합니다.</b> {o.body.by}이(가) <Time at={o.at} />에 "{o.body.reason}"라는 이유로 오탐 처리했습니다. 중요 인증정보로 보이는 값이라 다른 소유자가 확인하기 전까지는 노출로 셉니다.</p>
      {mine ? <Note>오탐 처리한 사람은 스스로 검토할 수 없습니다. 프로젝트의 다른 소유자에게 부탁하세요.</Note> : canWrite && (
        <form className="row" onSubmit={submit(v => act.run(async () => { await api('POST', `${base}/dismissals/${o.oid}/review`, { decision: v.get('d'), reason: v.get('r') }); onChange() }))}>
          <Field label="검토 결과"><select name="d" className="hn-input"><option value="confirm">오탐이 맞음</option><option value="reject">오탐이 아님</option></select></Field>
          <Field label="확인한 방법"><input name="r" className="hn-input" required /></Field><Btn type="submit" busy={act.busy}>검토 남기기</Btn>
        </form>)}
      <Fail>{act.error}</Fail>
    </div>
  )
}

function Change({ f, onChange }: { f: Finding; onChange: () => void }) {
  const { base } = useProject()
  const act = useAct()
  const [to, setTo] = useState('')
  const need = to === 'false_positive' || to === 'accepted'
  return (
    <form className="row" onSubmit={submit(v => act.run(async () => { await api('POST', `${base}/findings/${f.id}/status`, { status: to, reason: v.get('reason') ?? '', until: v.get('until') || null }); onChange() }))}>
      <Field label="상태 바꾸기"><select className="hn-input" value={to} onChange={e => setTo(e.target.value)} required>
        <option value="" disabled>고르세요</option>{f.status !== 'open' && !(f.status === 'aside' && f.category === 'secret') && <option value="open">{f.aside && f.category === 'secret' ? '되돌리기(이 자리에는 해당 없음)' : '열림으로 되돌리기'}</option>}<option value="fixed">조치함(재점검으로 확인 예정)</option><option value="false_positive">오탐</option><option value="accepted">위험 수용</option></select></Field>
      {to && <Field label={need ? '이유(필수)' : '메모'}><input className="hn-input" name="reason" required={need} maxLength={2000} /></Field>}
      {to === 'accepted' && <Field label="만료일"><input className="hn-input" type="date" name="until" required /></Field>}
      <Btn type="submit" busy={act.busy} disabled={!to}>저장</Btn>
      {to === 'false_positive' && f.secret && <small className="full">같은 값의 발견을 모두 오탐으로 처리합니다. 이유, 처리자, 시각이 남습니다.{f.critical && ' 중요 인증정보로 보여 다른 소유자의 검토가 끝나야 반영됩니다.'}</small>}
      <Fail>{act.error}</Fail>
    </form>
  )
}

const place = (f: Finding) => (f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : f.resource ?? '')
export function FindingTable({ rows, onChange }: { rows: Finding[]; onChange: () => void }) {
  const { canWrite } = useProject()
  const [open, setOpen] = useState<number>()
  const [n, setN] = useState(50)
  if (!rows.length) return <Empty>해당하는 발견이 없습니다.</Empty>
  return (
    <>
      <div className="hn-table-wrap"><table className="hn-table stack finds">
        <thead><tr><th>무엇</th><th>영역</th><th>위치</th><th>심각도</th><th>근거</th><th>상태</th></tr></thead>
        <tbody>{rows.slice(0, n).map(f => (
          <Fragment key={f.id}>
            <tr>
              <td data-label="무엇"><button type="button" className="linky" aria-expanded={open === f.id} onClick={() => setOpen(open === f.id ? undefined : f.id)}>{f.package ? `${f.package} ${f.installed}: ${f.title ?? f.rule}` : f.title ?? f.rule}</button><small>{f.tool} {f.rule}{f.secret && <> 값 지문 <code>{f.secret}</code></>}</small>{f.learn && <LearnLink v={f.learn} />}</td>
              <td data-label="영역">{f.area_label}</td>
              <td data-label="위치"><code>{place(f)}</code>{f.test && <small>시험 코드</small>}{f.dev && <small>개발할 때만 쓰는 패키지</small>}{f.commit && <small>커밋 {f.commit.slice(0, 10)}</small>}{f.layer !== undefined && f.layer !== null && <small>{f.layer + 1}층</small>}</td>
              <td data-label="심각도">{f.severity_raw || f.severity || '-'}</td><td data-label="근거"><Grade grade={f.grade_label} target={f.target_label} /></td>
              <td data-label="상태"><FindingState status={f.status} label={f.status_label} /></td>
            </tr>
            {open === f.id && <tr className="more"><td colSpan={6}>
              {f.status === 'aside' && <p>점검기가 적었지만 그 자리의 앞뒤를 다시 읽어 맞지 않음을 확인했습니다: <b>{f.aside}</b>. {f.category !== 'secret' && '생각이 다르면 열림으로 되돌리세요.'}</p>}
              {f.message && (f.category === 'ai' ? <p>찾은 줄: <code>{f.message}</code></p> : <p>{f.message}</p>)}{f.category === 'ai' && f.resource && <p>이름: <code>{f.resource}</code></p>}{f.step && <p>만든 단계: <code>{f.step}</code></p>}{f.fixed && <p>수정된 버전: <b>{f.fixed}</b></p>}
              <ExplainBox e={f.explain} />
              {f.status_by && f.status !== 'aside' && <p>{f.status_label}: {f.status_by}, <Time at={f.status_at} />{f.status_reason && `, 이유: ${f.status_reason}`}{f.accept_until && `, ${f.accept_until}까지`}</p>}
              {f.status === 'fp_review' && <Review f={f} onChange={onChange} />}
              {canWrite && <Change key={f.status} f={f} onChange={onChange} />}
            </td></tr>}
          </Fragment>))}</tbody>
      </table></div>
      {rows.length > n && <p className="pad"><Btn onClick={() => setN(n + 100)}>더 보기({rows.length - n}건 남음)</Btn></p>}
    </>
  )
}

export default function Findings() {
  const { base, q } = useProject()
  const { sys } = useApp()
  const [f, set] = useState({ status: '', area: '', q: q.get('q') ?? '', hit: '', page: 1 })
  const { data, error, reload } = useData<{ total: number; rows: Finding[] }>(`${base}/findings?status=${f.status}&area=${f.area}&q=${encodeURIComponent(f.q)}${f.hit && '&exploited=true'}&page=${f.page}&size=50`)
  const [last, setLast] = useState(data)
  if (data && data !== last) setLast(data) // 글자를 넣는 동안 표가 깜빡이지 않게 앞 결과를 남긴다
  const shown = data ?? last
  const pages = shown ? Math.max(1, Math.ceil(shown.total / 50)) : 1
  const pick = (k: 'status' | 'area' | 'hit') => (e: { target: { value: string } }) => set({ ...f, [k]: e.target.value, page: 1 })
  return (
    <>
      <Head title="발견과 조치" lead="모든 점검에서 나온 발견과 조치 상태입니다. '재점검으로 확인됨'은 같은 점검기로 다시 봐서 사라졌을 때만 Prism이 붙입니다."><a className="hn-btn" href={`/api${base}/findings.csv`} download>CSV로 받기</a></Head>
      <div className="row filters">
        <Field label="찾기"><input className="hn-input" type="search" value={f.q} onChange={e => set({ ...f, q: e.target.value, page: 1 })} placeholder="규칙, 파일, 패키지" /></Field>
        <Field label="상태"><select className="hn-input" value={f.status} onChange={pick('status')}><option value="">모두</option>{Object.entries(sys.labels.finding).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></Field>
        <Field label="영역"><select className="hn-input" value={f.area} onChange={pick('area')}><option value="">모두</option>{Object.entries(sys.labels.areas).filter(([k]) => k !== 'prepare').map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></Field>
        <Field label="공격 기록"><select className="hn-input" value={f.hit} onChange={pick('hit')}><option value="">모두</option><option value="1">실제 공격에 쓰인 취약점만</option></select></Field>
      </div>
      <Panel title="발견" flush meta={shown && `${shown.total}건`}>
        {error ? <Fail>{error}</Fail> : shown ? <FindingTable key={f.page} rows={shown.rows} onChange={reload} /> : <Wait />}
        {pages > 1 && <p className="pad pager"><Btn className="sm" disabled={f.page <= 1} onClick={() => set({ ...f, page: f.page - 1 })}>이전</Btn> {f.page} / {pages} <Btn className="sm" disabled={f.page >= pages} onClick={() => set({ ...f, page: f.page + 1 })}>다음</Btn></p>}
      </Panel>
    </>
  )
}
