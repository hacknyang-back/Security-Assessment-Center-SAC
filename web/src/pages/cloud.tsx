import { Fragment, useState } from 'react'
import { api, formOf } from '../api'
import { Btn, Empty, Fail, Field, Head, Note, Panel, ReadOnly, Seg, submit, Time, useAct, useData, useProject, Wait } from '../ui'

type Problem = { rule: string; title: string; resource: string; detail: string; severity: string; why: string; fix: string; recheck: string; state?: 'new' | 'remains' | 'unseen' | null; how?: string; gone?: boolean }
type Drift = { declared: string | null; file: string | null; real: string | null; level: 'risk' | 'check' | 'unknown' | 'same'; text: string }
type Account = {
  id: number | null; provider: string; provider_label: string; name: string; account: string; region: string; place: string; at: string; by: string; before: string | null
  problems: Problem[]; fixed: Problem[]; unknown: Problem[]; ok: number; counts: Record<string, number | null>; not_collected: Record<string, string>; cut: string[]; unread: string[]; notes: string[]; unseen: string; drift: Drift[] | null
}
type Page = {
  environment: string; accounts: Account[]; declared: { known: boolean; note: string }
  reports: { id: number; provider_label: string; name: string; place: string; environment: string; at: string; by: string; withdrawn: { at: string; note: string } | null }[]
}
const SEVERITY: Record<string, [string, string]> = { CRITICAL: ['매우 높음', 'err'], HIGH: ['높음', 'err'], MEDIUM: ['보통', 'warn'], LOW: ['낮음', ''] }
const LEVEL: Record<Drift['level'], [string, string]> = { risk: ['선언보다 더 열림', 'err'], check: ['확인하세요', 'warn'], unknown: ['확인 못 함', 'warn'], same: ['같음', 'ok'] }
const KIND: Record<string, string> = { groups: '보안 그룹', servers: '서버', databases: 'DB', buckets: '버킷', trails: '추적', 'ncp groups': 'ACG', workloads: '워크로드', services: 'Service', ingresses: 'Ingress', namespaces: '네임스페이스', bindings: '권한 바인딩' }
const kindOf = (a: Account, k: string) => KIND[`${a.provider} ${k}`] ?? KIND[k] ?? k
const GUIDE = {
  aws: {
    label: 'AWS', name: '계정 이름', example: '예: shop 운영 계정', file: 'aws.json',
    policies: [['aws-read.json', '읽기 권한 정책'], ['aws-trust.json', '임시 역할의 신뢰 정책 예']],
    ready: <>AWS CLI가 설치되어 있고 <code>aws sts get-caller-identity</code>가 되는 컴퓨터에서 합니다. 위 정책만 붙인 역할을 만들어 쓰면 수집기는 설정을 볼 수만 있습니다.</>,
    run: 'python3 collect_cloud.py aws --region ap-northeast-2 > aws.json',
    reads: ['보안 그룹이 모든 주소에 연 포트, EC2의 메타데이터 설정', 'RDS의 공개, 암호화, 백업 설정과 S3 버킷의 공개 여부', '루트 사용자의 MFA와 키가 있는지, CloudTrail이 기록 중인지'],
  },
  k8s: {
    label: 'Kubernetes', name: '클러스터 이름', example: '예: shop 운영 클러스터', file: 'k8s.json',
    policies: [['k8s-read.yaml', '읽기 권한(ClusterRole)']],
    ready: <>kubectl이 설치되어 있고 <code>kubectl get namespaces</code>가 되는 컴퓨터에서 합니다. 다른 클러스터를 보려면 <code>--context 이름</code>을 붙입니다.</>,
    run: 'python3 collect_cloud.py k8s > k8s.json',
    reads: ['클러스터 밖으로 연 Service의 포트, Ingress의 HTTPS 설정', '파드와 Deployment 등의 권한(root, privileged, 노드 폴더 연결)과 NetworkPolicy가 있는지', '로그인하지 않은 사람이나 앱에 준 관리자 권한'],
  },
  ncp: {
    label: '네이버 클라우드', name: '계정 이름', example: '예: shop 운영 계정', file: 'ncp.json',
    policies: [['ncp-read.json', '읽기 권한(Sub Account 정책)']],
    ready: <>네이버 클라우드의 공식 CLI를 내려받아 <code>./ncloud configure</code>를 마친 컴퓨터에서 합니다. <code>--ncloud</code>에는 CLI 폴더 안의 ncloud 파일을 적습니다. VPC 환경만 봅니다.</>,
    run: 'python3 collect_cloud.py ncp --region KR --ncloud ./cli_linux/ncloud > ncp.json',
    reads: ['ACG가 모든 주소에 연 포트와 그 ACG를 쓰는 서버, DB', '서버에 공인 IP가 있는지', 'Cloud DB for MySQL의 백업과 Public Subnet 여부'],
  },
} as const
type Kind = keyof typeof GUIDE

function Problems({ a }: { a: Account }) {
  const [open, setOpen] = useState('')
  if (!a.problems.length) return <p className="pad">보는 항목 안에서는 문제를 찾지 못했습니다. 아래 "보지 않는 것"도 확인하세요.</p>
  return (
    <div className="hn-table-wrap"><table className="hn-table stack finds">
      <thead><tr><th>문제</th><th>자원</th><th>심각도</th><th>앞 자료와 비교</th></tr></thead>
      <tbody>{a.problems.map(x => {
        const key = `${x.rule} ${x.resource}`, [label, tone] = SEVERITY[x.severity]
        return (
          <Fragment key={key}>
            <tr>
              <td data-label="문제"><button type="button" className="linky" aria-expanded={open === key} onClick={() => setOpen(open === key ? '' : key)}>{x.title}</button>{x.detail && <small>{x.detail}</small>}</td>
              <td data-label="자원"><code>{x.resource}</code></td><td data-label="심각도"><span className={`hn-badge ${tone}`}>{label}</span></td>
              <td data-label="앞 자료와 비교">{x.state === 'new' ? <span className="hn-badge warn">처음 나옴</span> : x.state === 'remains' ? <span className="hn-badge warn">남아 있음</span> : x.state === 'unseen' ? '앞 자료에서 확인 못 함' : '앞 자료 없음'}</td>
            </tr>
            {open === key && <tr className="more"><td colSpan={4}><p><b>왜 문제인가</b> {x.why}</p><p><b>어떻게 고치나</b> {x.fix}</p><p><b>확인하기</b> {x.recheck}</p></td></tr>}
          </Fragment>)
      })}</tbody></table></div>
  )
}

function Result({ a, declared }: { a: Account; declared?: Page['declared'] }) {
  const { to } = useProject()
  const lost = [...Object.entries(a.not_collected).map(([k, v]) => `${k}: ${v}`), ...a.cut.map(k => `${kindOf(a, k)}: 다 보지 못함(개수가 많거나 일부를 읽지 못함)`), ...(Object.keys(a.not_collected).length ? [] : a.unread.map(k => `${kindOf(a, k)}: 자료에 없음`))]
  const moved = a.drift?.filter(d => d.level !== 'same') ?? [], same = (a.drift?.length ?? 0) - moved.length
  return (
    <>
      <p className="pad">{a.provider_label} {a.place}, 모은 시각 <Time at={a.at} />{a.before && <>, 앞 자료 <Time at={a.before} /></>}. 읽은 것: {Object.entries(a.counts).map(([k, n]) => `${kindOf(a, k)} ${n ?? '확인 못 함'}`).join(', ')}</p>
      {a.notes.length > 0 && <div className="pad">{a.notes.map(n => <Note key={n}>{n}</Note>)}</div>}
      <Problems a={a} />
      {a.fixed.length > 0 && <div className="pad"><h4>앞 자료의 문제 가운데 이번에 없어진 것</h4><ul className="plain">{a.fixed.map(x => <li key={`${x.rule} ${x.resource}`}><span className="hn-badge ok">{x.gone ? '자원 없음' : '고쳐짐'}</span> {x.title}: <code>{x.resource}</code> <small>{x.how}</small></li>)}</ul></div>}
      {declared && a.provider === 'aws' && <div className="pad">
        <h4>Terraform 선언과 실제</h4>
        {!a.drift ? <p>{declared.note} {!declared.known && <a href={to('scan')}>점검하기</a>}</p> : !a.drift.length ? <p>견줄 보안 그룹이나 RDS의 선언이 없습니다.</p> : (
          <>
            <ul className="plain">{moved.map((d, i) => <li key={i}><span className={`hn-badge ${LEVEL[d.level][1]}`}>{LEVEL[d.level][0]}</span> <b>{d.declared ?? '선언 없음'}</b> <code>{d.real ?? '이름 모름'}</code> {d.text}{d.file && <small> {d.file}</small>}</li>)}</ul>
            {same > 0 && <p>선언과 같은 것 {same}개.</p>}
            <p><small>이름이 글자 그대로 같은 보안 그룹과 RDS만 견줍니다. {declared.note}</small></p>
          </>)}
      </div>}
      {(lost.length > 0 || a.unknown.length > 0) && <div className="pad"><h4>확인하지 못한 것</h4><ul className="plain">{lost.map(x => <li key={x}>{x}</li>)}{a.unknown.map(x => <li key={`${x.rule} ${x.resource}`}>{x.title}: <code>{x.resource}</code> <small>{x.detail || '값을 읽지 못함'}</small></li>)}</ul></div>}
      <div className="pad"><p><small>문제가 아님을 확인한 항목 {a.ok}개. 보지 않는 것: {a.unseen}</small></p></div>
    </>
  )
}

export default function Cloud() {
  const { p, base, canWrite } = useProject()
  const { data, error, reload } = useData<Page>(`${base}/cloud`, true)
  const act = useAct(), out = useAct()
  const [kind, setKind] = useState<Kind>('aws')
  const [draft, setDraft] = useState<{ file: File; name: string; view: Account }>()
  const [saved, setSaved] = useState('')
  const g = GUIDE[kind]
  const send = (file: File, name: string, save: boolean) => api<Account>('POST', `${base}/cloud`, formOf({ file, name, save: save ? 'true' : null }))
  if (p.kind === 'lesson') return <><Head title="클라우드 자료" /><Note>수업용 예제에는 실제 클라우드의 자료를 넣지 않습니다.</Note></>
  return (
    <>
      <Head title="클라우드 자료" lead="클라우드와 클러스터의 실제 설정을 소유자가 읽기 권한으로 모아 올립니다. Prism은 클라우드에 접속하지 않고 접속 정보를 받지 않습니다." />
      {!data ? <Wait error={error} /> : data.accounts.map(a => (
        <Panel key={`${a.provider_label} ${a.name} ${a.account} ${a.region}`} title={`${a.name}: 문제 ${a.problems.length}건`} meta={`${a.provider_label}, 환경 ${data.environment}`} flush><Result a={a} declared={data.declared} /></Panel>))}
      {!canWrite ? <ReadOnly /> : (
        <div className="hn-bento">
          <div className="s7"><Panel title="모아서 올리기">
            <Seg label="사업자" value={kind} set={k => { setKind(k); setDraft(undefined); setSaved('') }} options={(Object.keys(GUIDE) as Kind[]).map(k => [k, GUIDE[k].label])} />
            <ol className="how">
              <li><a className="hn-btn sm" href="/api/collector/cloud" download="collect_cloud.py">수집기 내려받기</a> {g.policies.map(([f, t]) => <Fragment key={f}><a className="hn-btn sm" href={`/api/collector/policy/${f}`} download={f}>{t}</a> </Fragment>)}<br />열어서 무엇을 하는지 먼저 읽어 보세요.</li>
              <li>{g.ready}<br /><code>{g.run}</code></li>
              <li><code>{g.file}</code>을 눈으로 확인하고 아래에 올립니다.</li>
            </ol>
            <form key={kind} className="stackf" onSubmit={submit(f => act.run(async () => {
              setSaved(''); setDraft(undefined)
              const file = f.get('file') as File, name = String(f.get('name')).trim()
              setDraft({ file, name, view: await send(file, name, false) })
            }))}>
              <div className="row"><Field label={g.name} hint={`${g.example}. 다시 올릴 때 같은 이름을 쓰면 앞 자료와 비교합니다.`}><input className="hn-input" name="name" required maxLength={120} /></Field><Field label={g.file}><input type="file" name="file" accept=".json" required /></Field></div>
              <Fail>{act.error}</Fail><Btn type="submit" busy={act.busy}>내용 확인하기</Btn>
            </form>
            {saved && <Note tone="ok">{saved} 자료를 저장했습니다.</Note>}
          </Panel></div>
          <div className="s5"><Panel title="수집기가 하는 일">
            <ul className="dos">{g.reads.map(x => <li key={x}>{x}</li>)}</ul>
            <ul className="donts"><li>접속 키, 비밀번호, 환경 변수의 값, IP 주소와 도메인을 적지 않습니다. 계정 번호는 뒤 네 자리만 남깁니다.</li>{kind === 'k8s' && <li>Secret과 ConfigMap은 요청하지 않습니다. 환경 변수는 이름만 적습니다.</li>}<li>만들거나 바꾸거나 지우는 명령을 부르지 않습니다.</li><li>결과를 다른 곳으로 보내지 않습니다. 파일을 직접 올려야 Prism에 들어옵니다.</li></ul>
          </Panel></div>
        </div>)}
      {draft && (
        <Panel title={`${draft.name}: 저장하기 전에 확인`} flush>
          <Result a={draft.view} />
          <div className="acts pad"><Btn className="primary" busy={act.busy} onClick={() => act.run(async () => { await send(draft.file, draft.name, true); setSaved(draft.name); setDraft(undefined); await reload() })}>이 자료 저장</Btn><Btn onClick={() => setDraft(undefined)}>취소</Btn></div>
        </Panel>)}
      <Panel title="저장한 자료" flush>
        {!data ? <Wait error={error} /> : !data.reports.length ? <Empty>아직 클라우드 자료가 없습니다. Trust Center의 클라우드 구성은 선언만 본 것으로 남습니다.</Empty> : (
          <ul className="runs">{data.reports.map(r => (
            <li key={r.id}><details className="grow"><summary><b>{r.name}</b> {r.provider_label} {r.place} <Time at={r.at} /> {r.withdrawn && <span className="hn-badge">제외함</span>}</summary>
              <p>올린 사람 {r.by}, 환경 {r.environment}</p>{r.withdrawn && <p>제외한 이유: {r.withdrawn.note}</p>}
              {canWrite && !r.withdrawn && <form className="row" onSubmit={submit(f => out.run(async () => { await api('POST', `${base}/cloud/${r.id}/withdraw`, { reason: f.get('reason') }); await reload() }))}>
                <Field label="잘못 올렸다면 이유를 적고 제외"><input className="hn-input" name="reason" required maxLength={500} /></Field><Btn type="submit" busy={out.busy}>비교에서 제외</Btn></form>}</details></li>))}</ul>)}
        <Fail>{out.error}</Fail>
      </Panel>
    </>
  )
}
