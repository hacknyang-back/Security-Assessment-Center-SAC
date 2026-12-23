import { useEffect, useState } from 'react'
import { api } from '../api'
import { Btn, Empty, Fail, Field, Head, Mark, Note, Panel, ReadOnly, Seen, Seg, submit, Time, toneOf, useAct, useData, useProject, Wait } from '../ui'

type Approval = {
  id: number; rev: number; url: string; owner: string; approved_by: string; contact: string; valid_from: string; valid_until: string; checks: string[]; max_requests: number; provider: string
  provider_service: string | null; provider_record: string | null; private_ip: string | null; proof: 'file' | 'dns'; app_port: number | null; note: string | null; created_at: string; created_by: string; revoked_at: string | null
  current: boolean; problem: string | null; proof_file?: { url: string; path: string; body: string }; proof_dns?: { name: string; value: string }
}
type SiteRun = {
  id: string; rev: number; status: string; created_at: string; finished_at: string | null; requests: number; limit: number | null; error: string | null; url: string | null; ip: string | null; network: string | null
  gates: { key: string; name: string; state: string; detail: string }[]; results: { id: string; tier: string; state: string; text: string; detail: string }[]
}
type Data = { checks: Record<string, string>; providers: Record<string, string>; aws_services: string[]; max_requests: number; run_labels: Record<string, string>; approvals: Approval[]; runs: SiteRun[] }

const live = (r: SiteRun) => r.status === 'queued' || r.status === 'running'
const day = (iso: string) => { const d = new Date(iso); return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 10) }

function ApprovalForm({ d, now, done }: { d: Data; now?: Approval; done: () => Promise<void> }) {
  const { base } = useProject()
  const act = useAct()
  const [provider, setProvider] = useState(now?.provider ?? '')
  const [proof, setProof] = useState<'file' | 'dns'>(now?.proof ?? 'file')
  const [checks, setChecks] = useState(now?.checks ?? Object.keys(d.checks).filter(k => k !== 'app_port'))
  const usable = Object.keys(d.checks).filter(k => proof === 'file' || !['db_ports', 'app_port'].includes(k))
  return (
    <form className="stackf" onSubmit={submit(f => act.run(async () => {
      const txt = (k: string) => String(f.get(k) ?? '').trim() || null
      const at = (k: string, time: string) => (txt(k) ? new Date(`${txt(k)}T${time}`).toISOString() : null)
      await api('POST', `${base}/site/approvals`, {
        url: txt('url'), owner: txt('owner'), approved_by: txt('approved_by'), contact: txt('contact'), valid_from: at('from', '00:00:00'), valid_until: at('until', '23:59:59'), checks: checks.filter(c => usable.includes(c)),
        max_requests: Number(txt('max')) || null, provider: provider || null, provider_service: txt('service'), provider_record: txt('record'), private_ip: txt('private_ip'), proof, app_port: Number(txt('app_port')) || null, note: txt('note'),
      })
      await done()
    }))}>
      <Field label="확인할 주소" hint="실제로 열리는 첫 화면의 주소. 다른 주소로 보내는 응답은 따라가지 않습니다."><input className="hn-input" name="url" type="url" required defaultValue={now?.url} placeholder="https://shop.example.com/" /></Field>
      <div className="row"><Field label="소유자"><input className="hn-input" name="owner" required maxLength={300} defaultValue={now?.owner} /></Field><Field label="승인한 사람"><input className="hn-input" name="approved_by" required maxLength={300} defaultValue={now?.approved_by} /></Field>
        <Field label="연락처" hint="문제가 생기면 연락할 곳"><input className="hn-input" name="contact" required maxLength={300} defaultValue={now?.contact} /></Field></div>
      <div className="row"><Field label="시작일"><input className="hn-input" name="from" type="date" required defaultValue={day(now?.valid_from ?? new Date().toISOString())} /></Field><Field label="종료일" hint="이날까지"><input className="hn-input" name="until" type="date" required defaultValue={now && !now.problem ? day(now.valid_until) : ''} /></Field>
        <Field label="요청 한도" hint={`한 번에 최대 ${d.max_requests}회`}><input className="hn-input" name="max" type="number" min={1} max={d.max_requests} required defaultValue={now?.max_requests ?? 20} /></Field></div>
      <fieldset><legend>소유 확인 방법</legend><Seg label="소유 확인 방법" value={proof} set={setProof} options={[['file', '사이트에 파일 올리기'], ['dns', 'DNS TXT 기록']]} />
        {proof === 'dns' && <small>DNS 기록은 이름의 주인만 알려 주므로 포트는 확인하지 않습니다.</small>}</fieldset>
      <fieldset><legend>허용한 확인 항목</legend>{Object.entries(d.checks).map(([k, t]) => (
        <label className="inline" key={k}><input type="checkbox" checked={usable.includes(k) && checks.includes(k)} disabled={!usable.includes(k)} onChange={e => setChecks(e.target.checked ? [...checks, k] : checks.filter(c => c !== k))} /> {t}</label>))}
        {checks.includes('app_port') && proof === 'file' && <Field label="앱 포트" hint="web 뒤에 있어야 하는 앱의 포트 하나. 연결되는지만 봅니다."><input className="hn-input" name="app_port" type="number" min={1} max={65535} required defaultValue={now?.app_port ?? 8000} /></Field>}</fieldset>
      <Field label="서버가 있는 곳"><select className="hn-input" value={provider} onChange={e => setProvider(e.target.value)} required><option value="">고르세요</option>{Object.entries(d.providers).map(([k, t]) => <option key={k} value={k}>{t}</option>)}</select></Field>
      {provider === 'aws' && <Field label="AWS 서비스" hint="AWS가 사전 승인 없이 점검을 허용하는 서비스입니다. 목록에 없으면 AWS와 협의한 기록을 아래에 적으세요."><select className="hn-input" name="service" defaultValue={now?.provider_service ?? ''}><option value="">목록에 없음</option>{d.aws_services.map(x => <option key={x}>{x}</option>)}</select></Field>}
      {['aws', 'naver', 'other'].includes(provider) && <Field key={provider} label={provider === 'naver' ? '네이버 클라우드와 사전 협의한 기록' : '정책을 확인하거나 협의한 기록'} hint={provider === 'naver' ? '모의 침투 테스트 신청 뒤 5영업일 안에 회신이 옵니다. 신청일, 회신일, 결과를 적으세요.' : '언제 무엇을 보고 확인했는지 적으세요.'}><input className="hn-input" name="record" maxLength={300} required={provider !== 'aws'} defaultValue={now?.provider === provider ? now.provider_record ?? '' : ''} /></Field>}
      <details open={!!now?.private_ip}><summary>내부망에 있는 서버인가요?</summary><Field label="승인한 내부 IP" hint="학교나 집 안의 서버라면 그 IP 하나를 적습니다. 비워 두면 내부망 주소를 거부합니다."><input className="hn-input" name="private_ip" defaultValue={now?.private_ip ?? ''} placeholder="192.168.0.10" /></Field></details>
      <Field label="메모"><input className="hn-input" name="note" maxLength={300} defaultValue={now?.note ?? ''} /></Field>
      <Fail>{act.error}</Fail><Btn type="submit" className="primary" busy={act.busy}>{now ? `승인 버전 ${now.rev + 1} 만들기` : '승인 기록 만들기'}</Btn>
    </form>
  )
}

function Proof({ a }: { a: Approval }) {
  if (!a.proof_file || !a.proof_dns) return <Note>확인 값은 소유자만 볼 수 있습니다.</Note>
  return a.proof === 'file' ? (
    <><p>아래 값 한 줄이 든 파일을 사이트에 올리세요. 확인할 때마다 다시 읽으므로 끝날 때까지 두어야 합니다.</p>
      <dl className="facts"><dt>주소</dt><dd><code>{a.proof_file.url}</code></dd><dt>내용</dt><dd><code>{a.proof_file.body}</code></dd></dl></>
  ) : (
    <><p>도메인 관리 화면에서 아래 TXT 기록을 더하세요. 확인할 때마다 다시 찾습니다.</p>
      <dl className="facts"><dt>이름</dt><dd><code>{a.proof_dns.name}</code></dd><dt>값</dt><dd><code>{a.proof_dns.value}</code></dd></dl></>)
}

function Current({ d, a, reload }: { d: Data; a: Approval; reload: () => Promise<void> }) {
  const { base, canWrite } = useProject()
  const act = useAct()
  const [ok, setOk] = useState(false)
  const busy = d.runs.some(live)
  return (
    <Panel title={`승인 버전 ${a.rev}`} meta={a.problem ? <span className="hn-badge err">{a.problem}</span> : <span className="hn-badge ok">기간 안</span>}>
      <dl className="facts"><dt>주소</dt><dd><code>{a.url}</code>{a.private_ip && ` (내부망 ${a.private_ip} 승인)`}</dd><dt>소유자와 승인</dt><dd>{a.owner} 소유, {a.approved_by} 승인, 연락처 {a.contact}</dd><dt>기간</dt><dd><Time at={a.valid_from} />부터 <Time at={a.valid_until} />까지</dd>
        <dt>확인 항목</dt><dd>{a.checks.map(c => d.checks[c] + (c === 'app_port' ? ` ${a.app_port}` : '')).join(', ')}</dd><dt>요청 한도</dt><dd>한 번에 {a.max_requests}회</dd><dt>서버가 있는 곳</dt><dd>{[d.providers[a.provider], a.provider_service, a.provider_record].filter(Boolean).join(', ')}</dd>{a.note && <><dt>메모</dt><dd>{a.note}</dd></>}</dl>
      <h4>소유 확인</h4><Proof a={a} />
      {canWrite && !a.revoked_at && <div className="stackf">
        <label className="inline"><input type="checkbox" checked={ok} onChange={e => setOk(e.target.checked)} /> {a.provider === 'own' ? '클라우드 서버가 아니며, 지금 확인해도 되는 것을 다시 확인했습니다' : `${d.providers[a.provider]}의 점검 정책을 지금 다시 확인했습니다`}</label>
        <Fail>{act.error}</Fail>
        <div className="acts"><Btn className="primary" busy={act.busy || busy} disabled={!ok} onClick={() => act.run(async () => { await api('POST', `${base}/site/runs`, { approval: a.rev, policy_confirmed: ok }); setOk(false); await reload() })}>{busy ? '확인 중' : '외부 확인 시작'}</Btn>
          <Btn busy={act.busy} onClick={() => act.run(async () => { await api('POST', `${base}/site/approvals/${a.id}/revoke`); await reload() })}>승인 취소</Btn></div></div>}
    </Panel>
  )
}

function RunRow({ r, label, open, reload }: { r: SiteRun; label: string; open: boolean; reload: () => Promise<void> }) {
  const { base, canWrite } = useProject()
  const act = useAct()
  return (
    <li><details className="grow" open={open}><summary><b><Time at={r.created_at} /></b> 승인 버전 {r.rev}, 요청 {r.requests}{r.limit ? `/${r.limit}` : ''}회 <span role={open ? 'status' : undefined} className={`hn-badge ${r.status === 'ok' ? 'ok' : r.status === 'refused' || r.status === 'failed' ? 'err' : live(r) ? '' : 'warn'}`}>{label}</span></summary>
      {r.error && <Note tone="warn">{r.error}</Note>}
      {r.gates.length > 0 && <ol className="gates" aria-label="시작 전 확인">{r.gates.map(g => <li key={g.key} data-state={g.state}><Mark state={g.state} /><div><b>{g.name}</b><span className={`area-state ${toneOf(g.state)}`}>{g.state === 'pass' ? '통과' : g.state === 'fail' ? '통과 못 함' : '하지 않음'}</span><small>{g.detail}</small></div></li>)}</ol>}
      {r.results.length > 0 && <>
        <ul className="seen-list">{r.results.map(x => <Seen key={x.id} state={x.state}><b>{x.text}</b> {x.detail} <small className="tag">{x.tier}</small></Seen>)}</ul>
        <p><small>{r.url} ({r.ip}). 이 시각에 {r.network === 'private' ? '내부망에서' : 'Prism을 실행한 곳에서'} 본 결과입니다. 연결되지 않은 포트가 다른 곳에서도 막혀 있다는 뜻은 아닙니다.</small></p></>}
    </details>{live(r) && canWrite && <Btn className="sm" busy={act.busy} onClick={() => act.run(async () => { await api('POST', `${base}/site/runs/${r.id}/cancel`); await reload() })}>멈추기</Btn>}<Fail>{act.error}</Fail></li>
  )
}

export default function Site() {
  const { p, base, canWrite, to } = useProject()
  const { data, error, reload } = useData<Data>(`${base}/site`, true)
  const busy = data?.runs.some(live)
  useEffect(() => {
    if (!busy) return
    const t = setInterval(() => { if (!document.hidden) void reload() }, 1500)
    return () => clearInterval(t)
  }, [busy, reload])
  if (p.kind === 'lesson') return <><Head title="사이트 외부 확인" /><Note>수업용 예제에서는 실제 사이트를 확인하지 않습니다.</Note></>
  if (!data) return <Wait error={error} />
  const now = data.approvals[0]
  const form = <ApprovalForm key={now?.rev ?? 0} d={data} now={now} done={reload} />
  return (
    <>
      <Head title="사이트 외부 확인" lead="소유자가 승인한 사이트 하나를 밖에서 봅니다. 승인 기록, 소유 확인, 사업자 정책, 주소 안전을 모두 통과해야 시작합니다."><a className="hn-btn" href={to('tiers')}>3티어 비교 보기</a></Head>
      <Fail>{error}</Fail>
      {!canWrite && <ReadOnly />}
      <div className="hn-bento">
        <div className="s8">{now ? <Current key={now.id} d={data} a={now} reload={reload} /> : canWrite ? <Panel title="승인 기록 만들기">{form}</Panel> : <Panel title="승인 기록"><Empty>아직 승인 기록이 없습니다.</Empty></Panel>}</div>
        <div className="s4"><Panel title="하는 일과 하지 않는 일">
          <ul className="dos"><li>HTTPS 인증서, 보안 헤더, 쿠키 속성을 봅니다.</li><li>.git, .env, Compose 파일이 밖에서 읽히는지 봅니다. 내용은 저장하지 않습니다.</li><li>DB 포트 네 개와 승인한 앱 포트 하나에 연결되는지만 봅니다.</li><li>한 번에 최대 {data.max_requests}회, 간격을 두고 요청합니다. 오류가 세 번 이어지면 멈춥니다.</li></ul>
          <ul className="donts"><li>로그인하거나 비밀번호를 추측하지 않습니다.</li><li>정해진 파일 말고 다른 경로를 찾아보지 않습니다.</li><li>입력값 공격, 전체 포트 확인, DB 접속, 부하 시험을 하지 않습니다.</li><li>다른 주소로 보내는 응답을 따라가지 않습니다.</li></ul>
        </Panel></div>
      </div>
      {now && canWrite && <Panel title="승인 범위 바꾸기"><details><summary>주소, 기간, 항목을 바꿔 새 버전 만들기</summary><p>새 버전을 만들면 지금 승인으로는 더 확인할 수 없고, 소유 확인 값도 새로 올려야 합니다.</p>{form}</details></Panel>}
      <Panel title="외부 확인 기록" flush>{data.runs.length ? <ul className="runs">{data.runs.map((r, n) => <RunRow key={r.id} r={r} label={data.run_labels[r.status] ?? r.status} open={n === 0} reload={reload} />)}</ul> : <Empty>아직 확인하지 않았습니다. 3티어 비교의 외부 칸은 "확인 안 함"으로 남습니다.</Empty>}</Panel>
      {data.approvals.length > 1 && <Panel title="지난 승인 버전" flush><div className="hn-table-wrap"><table className="hn-table stack"><thead><tr><th>버전</th><th>주소</th><th>승인한 사람</th><th>기간</th><th>만든 사람</th></tr></thead><tbody>{data.approvals.slice(1).map(a => (
        <tr key={a.id}><td data-label="버전">{a.rev}</td><td data-label="주소"><code>{a.url}</code></td><td data-label="승인한 사람">{a.approved_by}</td><td data-label="기간"><Time at={a.valid_from} />부터 <Time at={a.valid_until} />까지</td><td data-label="만든 사람">{a.created_by}, <Time at={a.created_at} /></td></tr>))}</tbody></table></div></Panel>}
    </>
  )
}
