import { useState } from 'react'
import { api } from '../api'
import { Btn, Empty, Fail, Field, Head, Note, Panel, ReadOnly, submit, Time, useAct, useData, useProject, Wait } from '../ui'

type Link = { id: number; client: string; by: string; can_write: boolean; created_at: string; expires_at: string; closed: string | null; calls: number; refused: number; recent: { at: string; what: string; target: string; refused: string | null }[] }
type Opinion = { id: number; client: string; asked_by: string; at: string; text: string; evidence: { id: string; label: string; file?: string; rule?: string | null; changed: boolean }[]; review: 'useful' | 'wrong' | null; review_note: string | null; review_by: string | null; review_at: string | null }
type Preview = { counts: { findings: number; outside: number; evidence: number }; sample: object }
const WORD = { useful: '도움이 됨', wrong: '틀림' }

function Opinions({ rows, reload }: { rows: Opinion[]; reload: () => void }) {
  const { base, canWrite, to } = useProject()
  const act = useAct()
  if (!rows.length) return <Empty>아직 AI가 남긴 의견이 없습니다.</Empty>
  const go = (e: Opinion['evidence'][0]) => (e.id[0] === 'f' ? to('findings', { q: e.rule ?? '' }) : e.id[0] === 'x' ? to('outside') : to('evidence'))
  return (
    <ul className="runs">{rows.map(o => (
      <li key={o.id}><div className="grow opinion">
        <p><b>{o.client}의 의견</b> <Time at={o.at} /> <span className="hn-badge">{o.review ? `사람이 읽음: ${WORD[o.review]}` : '사람의 확인을 기다림'}</span></p>
        <p className="said">{o.text}</p>
        <p>근거: {o.evidence.map(e => <span key={e.id} className="ref"><a href={go(e)}>{e.label}</a>{e.file && <> <code>{e.file}</code></>}{e.changed && <b className="tone-warn"> 의견을 남긴 뒤 바뀜</b>}</span>)}</p>
        {o.review ? <p><small>{o.review_by}, <Time at={o.review_at} />: {o.review_note}</small></p> : canWrite && (
          <form className="row" onSubmit={submit(f => act.run(async () => { await api('POST', `${base}/ai/opinions/${o.id}/review`, { decision: f.get('d'), reason: f.get('r') }); reload() }))}>
            <Field label="읽은 결과"><select className="hn-input" name="d"><option value="useful">도움이 됨</option><option value="wrong">틀림</option></select></Field>
            <Field label="무엇을 보고 확인했나"><input className="hn-input" name="r" required maxLength={1000} /></Field><Btn type="submit" busy={act.busy}>읽었다고 남기기</Btn></form>)}
      </div></li>))}<Fail>{act.error}</Fail></ul>
  )
}

function Connect({ onMade }: { onMade: () => void }) {
  const { base } = useProject()
  const { data: p, error } = useData<Preview>(`${base}/ai/preview`)
  const act = useAct()
  const [made, setMade] = useState<{ token: string; url: string; expires_at: string }>()
  if (!p) return <Panel title="새 연결"><Wait error={error} /></Panel>
  return (
    <Panel title="새 연결">
      <h4>1. 무엇이 나가는지 봅니다</h4>
      <p>연결하면 AI가 발견 {p.counts.findings}건, 가져온 결과 {p.counts.outside}건, 근거 {p.counts.evidence}건과 판정을 읽을 수 있습니다. 아래는 AI가 받는 것과 똑같이 만든 견본입니다.</p>
      <details open><summary>보낼 내용 견본</summary><pre className="sample" tabIndex={0}>{JSON.stringify(p.sample, null, 1)}</pre></details>
      <h4>2. 어디로 가는지 확인하고 연결합니다</h4>
      <form className="stackf" onSubmit={submit((f, el) => act.run(async () => {
        setMade(undefined)
        setMade(await api('POST', `${base}/ai/links`, { client: f.get('client'), minutes: Number(f.get('minutes')), can_write: !!f.get('write'), consent: !!f.get('ok') }))
        el.reset(); onMade()
      }))}>
        <div className="row"><Field label="연결할 AI 프로그램" hint="예: Claude Code"><input className="hn-input" name="client" required maxLength={80} /></Field>
          <Field label="연결 시간"><select className="hn-input" name="minutes" defaultValue="60"><option value="15">15분</option><option value="60">1시간</option><option value="240">4시간</option><option value="480">8시간</option></select></Field></div>
        <label className="inline"><input type="checkbox" name="write" /> 의견을 남기는 것도 허락합니다(판정과 발견의 상태는 바꾸지 못합니다)</label>
        <label className="inline"><input type="checkbox" name="ok" required /> 위의 내용이 이 AI 프로그램을 거쳐 그 프로그램을 만든 회사의 서버로 갈 수 있다는 것을 확인했습니다</label>
        <Fail>{act.error}</Fail><Btn type="submit" className="primary" busy={act.busy}>연결 만들기</Btn>
      </form>
      {made && <Note tone="ok"><p><b>연결을 만들었습니다.</b> 아래 토큰은 지금 한 번만 보입니다. <Time at={made.expires_at} />에 끝납니다. 로그아웃하거나 Prism을 다시 켜도 끝납니다.</p>
        <p>Claude Code라면 이 컴퓨터에서 실행하세요.</p><pre className="sample" tabIndex={0}>{`claude mcp add --transport http sac-prism ${made.url} --header "Authorization: Bearer ${made.token}"`}</pre>
        <p>다 쓰면 <code>claude mcp remove sac-prism</code>으로 지웁니다. 다른 프로그램에는 주소 <code>{made.url}</code>과 토큰을 적습니다.</p></Note>}
    </Panel>
  )
}

export default function Ai() {
  const { base, canWrite } = useProject()
  const { data, error, reload } = useData<{ links: Link[]; opinions: Opinion[] }>(`${base}/ai`, true)
  const [want, setWant] = useState(false)
  const act = useAct()
  const live = data?.links.filter(x => !x.closed).length
  return (
    <>
      <Head title="AI 의견" lead="쓰고 있는 AI 프로그램이 이 프로젝트의 자료를 읽고 의견을 남기게 할 수 있습니다. 기본은 꺼져 있고, AI 없이도 Prism의 모든 점검과 판정은 똑같이 동작합니다." />
      <Fail>{error}</Fail>
      <Panel title="AI가 남긴 의견" flush>{data ? <Opinions rows={data.opinions} reload={reload} /> : <Wait />}</Panel>
      <div className="hn-bento">
        <div className="s7"><Panel title="연결" meta={data && (live ? `켜진 연결 ${live}개` : '꺼져 있음')} flush>
          {!data ? <Wait /> : !data.links.length ? <Empty>연결한 AI 프로그램이 없습니다.</Empty> : <ul className="runs">{data.links.map(x => (
            <li key={x.id}><details className="grow"><summary><b>{x.client}</b> {x.closed ? <span className="hn-badge">{x.closed}</span> : <span className="hn-badge ok">켜짐</span>} 읽은 횟수 {x.calls - x.refused}, 거부 {x.refused}</summary>
              <p>{x.by}이(가) <Time at={x.created_at} />에 만듦, <Time at={x.expires_at} />까지. {x.can_write ? '의견 남기기를 허락함' : '읽기만'}</p>
              {x.recent.length > 0 && <ul className="plain">{x.recent.map((c, i) => <li key={i}><Time at={c.at} /> <code>{c.what}</code> <code>{c.target}</code>{c.refused && <span className="tone-err">거부: {c.refused}</span>}</li>)}</ul>}</details>
              {canWrite && !x.closed && <Btn className="sm" busy={act.busy} onClick={() => act.run(async () => { await api('POST', `${base}/ai/links/${x.id}/revoke`); await reload() })}>끊기</Btn>}</li>))}</ul>}
          <Fail>{act.error}</Fail>
          {canWrite && !want && <p className="pad"><Btn onClick={() => setWant(true)}>새 연결 만들기</Btn></p>}
        </Panel></div>
        <div className="s5"><Panel title="AI가 할 수 있는 일">
          <ul className="dos"><li>판정과 이유, 발견, 가져온 결과, 근거의 정보를 읽습니다. 의견은 허락했을 때만, 근거를 적어서 남길 수 있습니다.</li></ul>
          <ul className="donts"><li>판정, 승인, 발견의 상태, 할 일의 순서를 바꾸지 못합니다. 점검도 시작하지 못합니다.</li><li>비밀값, 비밀값의 지문, 소스 코드, 내부 경로는 보내지 않습니다.</li><li>Prism이 AI 회사에 직접 보내지 않습니다. 이 컴퓨터의 AI 프로그램이 읽어 갑니다.</li></ul>
        </Panel></div>
      </div>
      {!canWrite ? <ReadOnly /> : want && <Connect onMade={reload} />}
    </>
  )
}
