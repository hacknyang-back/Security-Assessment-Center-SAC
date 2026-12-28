import { api, type Judgment, type Notice } from '../api'
import { Btn, clock, Empty, Fail, Field, Head, Note, Panel, State, submit, Time, useAct, useApp, useData, useProject, Wait, Mark } from '../ui'

export type Snap = { id: number; as_of: string; trigger: string; scope: string; eligible: boolean; outcome: string; states: Record<string, string>; stale: string[]; decisions: Decision[] }
type Decision = { by: string; at: string; kind: string; comment: string }
type Past = { id: number; as_of: string; trigger: string; result: Judgment; recomputed_same: boolean; records: number; decisions: Decision[] }
const KIND: Record<string, string> = { approve: '승인', hold: '보류', comment: '의견' }
export const OUTCOME: Record<string, [string, string]> = {
  review_ready: ['PASS', '인증정보 조치: 최종 검토 가능'], none_found: ['PASS', '찾은 노출 없음'], hold: ['PARTIAL', '보류'], undefined: ['NOT_TESTED', '범위 미정'],
}

/** C1~C6을 소스에서 재검증까지 이어지는 한 줄로 보인다. 상태마다 모양이 다르다. */
export function Rail({ j }: { j: Judgment }) {
  const { sys } = useApp()
  return <ol className="rail">{Object.entries(j.checks).map(([c, x]) => <li key={c} data-state={x.state} data-stale={x.stale || undefined}><Mark state={x.state} stale={x.stale} size={30} /><b>{c}</b><span>{sys.labels.checks[c]}</span><State state={x.state} stale={x.stale} /></li>)}</ol>
}
export const NoticeBox = ({ n }: { n: Notice }) => {
  const { to } = useProject()
  return <Note tone="warn"><b>{n.message}</b><br />{n.approved_by}의 <Time at={n.approved_at} /> 승인 뒤에 달라진 항목: {n.affected.join(', ')}. 그대로인 항목: {n.kept.join(', ') || '없음'}. <a href={to('judgment', { j: String(n.judgment_id) })}>승인 당시 자료 보기</a> <a href={to('graph')}>그래프에서 보기</a></Note>
}

function Detail({ j }: { j: Judgment }) {
  const { sys, project } = useApp()
  const [mark, text] = OUTCOME[j.outcome] ?? OUTCOME.hold
  const gone = j.dismissals ?? []
  return (
    <>
      <Panel title="결론" meta={<>{j.scope_label ?? j.scope}, 규칙 {j.rule}</>}>
        <p className="verdict"><Mark state={mark} size={30} /><b>{text}</b></p>
        <p>{j.outcome === 'none_found' ? '점검한 범위와 탐지 한계 안에서 노출된 값을 찾지 못했습니다. 이미 확인된 노출을 조치했다는 뜻이 아니라서 승인 대상이 아닙니다.'
          : j.eligible ? '필요한 근거가 모두 맞습니다. 마지막 결정은 사람이 합니다. 서비스 전체가 안전하다는 뜻은 아닙니다.' : '아래에서 충족되지 않은 항목과 풀리는 조건을 보세요.'}</p>
        {project?.kind === 'lesson' && <Note>수업용 예제: 사람이 적은 가상 진술만으로 판정했습니다.</Note>}
        <Rail j={j} />
      </Panel>
      <Panel title="항목별 이유" flush>
        <div className="hn-table-wrap"><table className="hn-table stack checks"><thead><tr><th>항목</th><th>상태</th><th>이유</th><th>풀리려면</th><th>쓴 근거</th></tr></thead>
          <tbody>{Object.entries(j.checks).map(([c, x]) => <tr key={c}><td data-label="항목"><b>{c}</b> {sys.labels.checks[c]}</td><td data-label="상태"><State state={x.state} stale={x.stale} /></td><td data-label="이유">{x.reason}{x.limits && <><small>점검 범위: {x.covered}</small><small>탐지 한계: {x.limits}</small></>}{x.basis && sys.labels.stated[x.basis] && <small>{sys.labels.stated[x.basis]}</small>}</td><td data-label="풀리려면">{x.need || '-'}</td><td data-label="쓴 근거">{x.evidence.map(e => <code key={e} className="wrap block">{e}</code>)}{!x.evidence.length && '없음'}</td></tr>)}</tbody></table></div>
        {j.conflict && <Note tone="warn">서로 다른 기록이 충돌해 보류합니다{j.conflicts.length > 0 && `: ${j.conflicts.join(', ')}`}. 근거 화면에서 하나를 이유를 적어 제외하세요.</Note>}
        {j.invalid.map((x, i) => <Note key={i} tone="warn">쓸 수 없는 근거 <code>{x.id}</code>: {x.reason}</Note>)}
        {j.excluded.length > 0 && <details className="pad"><summary>이 판정에 쓰지 않은 기록 {j.excluded.length}건</summary><ul>{j.excluded.map((x, i) => <li key={i}><code>{x.id}</code> {x.reason}</li>)}</ul></details>}
      </Panel>
      {j.dismissals && <Panel title="오탐으로 뺀 값" meta={`반영 ${j.dismissed ?? 0}건, 기록 ${gone.length}건`} flush={gone.length > 0}>
        {gone.length ? <div className="hn-table-wrap"><table className="hn-table stack"><thead><tr><th>값 지문</th><th>이유</th><th>처리자</th><th>처리 시각</th><th>반영</th></tr></thead><tbody>{gone.map(d => <tr key={d.id}><td data-label="값 지문"><code>{d.secret?.slice(0, 8)}…</code>{d.critical && <small>중요 인증정보로 의심</small>}</td><td data-label="이유">{d.reason}</td><td data-label="처리자">{d.by}{d.reviewed_by && <small>검토: {d.reviewed_by}</small>}</td><td data-label="처리 시각"><Time at={d.at} /></td><td data-label="반영">{d.effective ? '반영함' : '반영 안 함'}{d.note && <small>{d.note}</small>}</td></tr>)}</tbody></table></div> : <p>오탐 처리 0건</p>}
      </Panel>}
    </>
  )
}
const Decisions = ({ rows }: { rows: Decision[] }) => <ul className="plain">{rows.map((d, i) => <li key={i}><span className={`hn-badge ${d.kind === 'approve' ? 'ok' : d.kind === 'hold' ? 'warn' : ''}`}>{KIND[d.kind]}</span><span className="grow">{d.comment}</span><small>{d.by}, <Time at={d.at} /></small></li>)}</ul>

function Decide({ snap, onDone }: { snap: Snap; onDone: () => void }) {
  const { base } = useProject()
  const act = useAct()
  return (
    <form className="stackf" onSubmit={submit((f, el) => act.run(async () => { await api('POST', `${base}/judgments/${snap.id}/decisions`, { kind: f.get('kind'), comment: f.get('comment') }); el.reset(); onDone() }))}>
      <Field label="의견" hint={`이 의견은 ${clock(snap.as_of)} 시점의 판정과 당시 자료에 붙습니다.`}><textarea className="hn-input" name="comment" rows={2} required maxLength={4000} /></Field>
      <Fail>{act.error}</Fail>
      <div className="acts">{snap.eligible && <Btn type="submit" name="kind" value="approve" className="primary" busy={act.busy}>승인</Btn>}<Btn type="submit" name="kind" value="hold" busy={act.busy}>보류</Btn><Btn type="submit" name="kind" value="comment" busy={act.busy}>의견만 남기기</Btn></div>
      {!snap.eligible && <small>"최종 검토 가능"인 판정만 승인할 수 있습니다.</small>}
    </form>
  )
}

export default function JudgmentPage() {
  const { base, canWrite, to, q } = useProject()
  const { sys } = useApp()
  const jid = q.get('j')
  const { data: cur, error, reload } = useData<Judgment>(jid ? null : `${base}/judgment`)
  const { data: past, error: bad, reload: again } = useData<Past>(jid ? `${base}/judgments/${jid}` : null)
  const { data: list, reload: relist } = useData<Snap[]>(`${base}/judgments`)
  const j = jid ? past?.result : cur
  const snap = list?.find(s => String(s.id) === jid) ?? (jid ? undefined : list?.[0])
  const done = () => { void (jid ? again() : reload()); void relist() }
  return (
    <>
      <Head title="판정과 결정" lead="노출된 인증정보의 조치만 자동으로 판정합니다. 지난 시점의 판정은 그때까지 들어온 기록으로만 계산하며, 나중에 넣은 기록이 바꾸지 않습니다." />
      {jid && past && <Note><b><Time at={past.as_of} /> 시점의 판정</b> ({past.trigger}, 당시 기록 {past.records}건). {past.recomputed_same ? '지금 다시 계산해도 같은 결과입니다.' : '지금 다시 계산하면 결과가 다릅니다. 판정 규칙이 바뀌었는지 확인하세요.'} <a href={to('judgment')}>현재 판정 보기</a></Note>}
      {!jid && cur?.notice && <NoticeBox n={cur.notice} />}
      {!j ? <Wait error={error ?? bad} /> : j.undefined ? <Empty>{j.message} <a href={to('scope')}>범위 정하기</a></Empty> : <Detail j={j} />}
      {j && !j.undefined && snap && <Panel title="사람의 결정">{snap.decisions.length ? <Decisions rows={snap.decisions} /> : <p>이 판정에 남긴 결정이 없습니다.</p>}{canWrite && <Decide snap={snap} onDone={done} />}</Panel>}
      <Panel title="시점별 판정" flush>{!list ? <Wait /> : !list.length ? <Empty>아직 판정한 시점이 없습니다.</Empty> : (
        <div className="hn-table-wrap tall"><table className="hn-table stack"><thead><tr><th>시점</th><th>무엇 때문에</th><th>범위</th>{Object.keys(sys.labels.checks).map(c => <th key={c}>{c}</th>)}<th>결론</th><th>결정</th></tr></thead>
          <tbody>{list.map(s => <tr key={s.id} aria-current={String(s.id) === jid || undefined}><td data-label="시점"><a href={to('judgment', { j: String(s.id) })}><Time at={s.as_of} /></a></td><td data-label="무엇 때문에">{s.trigger}</td><td data-label="범위">{s.scope}</td>
            {Object.entries(s.states).map(([c, st]) => <td key={c} data-label={c}><span title={`${c} ${sys.labels.states[st]}${s.stale.includes(c) ? ' · 재검토 필요' : ''}`}><Mark state={st} stale={s.stale.includes(c)} /><span className="hn-sr">{sys.labels.states[st]}</span></span></td>)}
            <td data-label="결론">{OUTCOME[s.outcome]?.[1] ?? s.outcome}</td><td data-label="결정">{s.decisions.map(d => KIND[d.kind]).join(', ') || '-'}</td></tr>)}</tbody></table></div>)}
      </Panel>
    </>
  )
}
