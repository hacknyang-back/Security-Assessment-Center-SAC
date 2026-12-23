import { useState } from 'react'
import { api, formOf } from '../api'
import { Btn, Empty, Fail, Field, Head, Note, Panel, ReadOnly, submit, Time, useAct, useData, useProject, Wait } from '../ui'

type Box = { name: string; image_ref: string | null; image_id: string | null; user: string | null; privileged: boolean; cap_add: string[]; host_network: boolean; docker_socket: boolean; published: string[]; networks: string[]; env_names: string[]; revision: string | null; started_at: string | null }
type Host = { id?: number; server: string; environment: string; at: string; by?: string; listening: string[] | null; containers: Box[] | null; not_collected: Record<string, string>; withdrawn?: { at: string; note: string } | null }

function Detail({ h }: { h: Host }) {
  const lost = Object.entries(h.not_collected)
  return (
    <>
      {lost.length > 0 && <Note tone="warn">모으지 못한 것(확인 못 함): {lost.map(([k, v]) => `${k}: ${v}`).join(', ')}</Note>}
      <p><b>듣고 있는 포트</b> {h.listening === null ? '확인 못 함' : h.listening.length ? <code>{h.listening.join('  ')}</code> : '없음'}</p>
      {h.containers === null ? <p><b>컨테이너</b> 확인 못 함</p> : !h.containers.length ? <p>실행 중인 컨테이너가 없습니다.</p> : (
        <div className="hn-table-wrap"><table className="hn-table stack"><thead><tr><th>컨테이너</th><th>이미지</th><th>공개한 포트</th><th>실행 사용자와 권한</th><th>환경 변수(이름만)</th></tr></thead><tbody>{h.containers.map(c => (
          <tr key={c.name}><td data-label="컨테이너"><b>{c.name}</b><small>{c.networks.join(', ')}</small></td><td data-label="이미지">{c.image_ref ?? '-'}<small><code>{c.image_id?.slice(7, 19)}</code>{c.revision && <> 커밋 라벨 <code>{c.revision.slice(0, 10)}</code></>}</small>{c.started_at && <small>시작 <Time at={c.started_at} /></small>}</td><td data-label="공개한 포트">{c.published.join(', ') || '없음'}</td>
            <td data-label="실행 사용자와 권한">{[c.user ?? 'root(지정 없음)', c.privileged && 'privileged', ...c.cap_add, c.docker_socket && 'Docker 소켓', c.host_network && '서버 네트워크 공유'].filter(Boolean).join(', ')}</td><td data-label="환경 변수(이름만)">{c.env_names.join(', ') || '없음'}</td></tr>))}</tbody></table></div>)}
    </>
  )
}

export default function Hosts() {
  const { p, base, canWrite, to } = useProject()
  const { data, error, reload } = useData<Host[]>(`${base}/hosts`)
  const act = useAct(), out = useAct()
  const [draft, setDraft] = useState<{ file: File; server: string; view: Host }>()
  const [saved, setSaved] = useState('')
  const send = (file: File, server: string, save: boolean) => api<Host>('POST', `${base}/hosts`, formOf({ file, server, save: save ? 'true' : null }))
  if (p.kind === 'lesson') return <><Head title="서버 자료" /><Note>수업용 예제에는 실제 서버의 자료를 넣지 않습니다.</Note></>
  return (
    <>
      <Head title="서버 자료" lead="서버에서 실제로 도는 모습을 소유자가 직접 모아 올립니다. Prism은 서버에 접속하지 않습니다." />
      {!canWrite ? <ReadOnly /> : (
        <div className="hn-bento">
          <div className="s7"><Panel title="모아서 올리기">
            <ol className="how">
              <li><a className="hn-btn sm" href="/api/collector" download="collect_host.py">수집기 내려받기</a> 짧은 Python 파일 하나입니다. 열어서 무엇을 하는지 읽어 보세요.</li>
              <li>점검할 서버로 옮겨 실행합니다. Docker를 볼 수 있는 계정이어야 합니다.<br /><code>python3 collect_host.py &gt; host.json</code></li>
              <li><code>host.json</code>을 눈으로 확인하고 아래에 올립니다.</li>
            </ol>
            <form className="stackf" onSubmit={submit(f => act.run(async () => {
              setSaved(''); setDraft(undefined)
              const file = f.get('file') as File, server = String(f.get('server')).trim()
              setDraft({ file, server, view: await send(file, server, false) })
            }))}>
              <div className="row"><Field label="서버 이름" hint="검토 범위의 서버 이름과 같게 적습니다. 예: vm-1"><input className="hn-input" name="server" required maxLength={120} /></Field><Field label="host.json"><input type="file" name="file" accept=".json" required /></Field></div>
              <Fail>{act.error}</Fail><Btn type="submit" busy={act.busy}>내용 확인하기</Btn>
            </form>
            {saved && <Note tone="ok">{saved} 자료를 저장했습니다. <a href={to('tiers')}>3티어 비교에서 계층을 정하세요.</a></Note>}
          </Panel></div>
          <div className="s5"><Panel title="수집기가 하는 일">
            <ul className="dos"><li>실행 중인 컨테이너의 이미지, 공개한 포트, 권한, 네트워크를 읽습니다.</li><li>서버가 듣고 있는 TCP 포트를 읽습니다.</li><li>실행한 명령을 결과에 적습니다.</li></ul>
            <ul className="donts"><li>환경 변수의 값, 실행 인자, 로그를 적지 않습니다. 라벨은 커밋 라벨만 적습니다.</li><li>아무것도 바꾸거나 멈추지 않습니다.</li><li>네트워크로 보내지 않습니다. 결과는 파일로만 남습니다.</li></ul>
          </Panel></div>
        </div>)}
      {draft && (
        <Panel title={`${draft.server}: 저장하기 전에 확인`} meta={<>모은 시각 <Time at={draft.view.at} />, 환경 {draft.view.environment}</>}>
          <Detail h={draft.view} />
          <div className="acts"><Btn className="primary" busy={act.busy} onClick={() => act.run(async () => { await send(draft.file, draft.server, true); setSaved(draft.server); setDraft(undefined); await reload() })}>이 자료 저장</Btn><Btn onClick={() => setDraft(undefined)}>버리기</Btn></div>
        </Panel>)}
      <Panel title="저장한 자료" flush>
        {!data ? <Wait error={error} /> : !data.length ? <Empty>아직 서버 자료가 없습니다. 3티어 비교의 서버 칸은 "확인 안 함"으로 남습니다.</Empty> : (
          <ul className="runs">{data.map(h => (
            <li key={h.id}><details className="grow"><summary><b>{h.server}</b> <Time at={h.at} /> {h.withdrawn && <span className="hn-badge">제외함</span>}</summary>
              {h.withdrawn && <p>제외한 이유: {h.withdrawn.note}</p>}<Detail h={h} />
              {canWrite && !h.withdrawn && <form className="row" onSubmit={submit(f => out.run(async () => { await api('POST', `${base}/hosts/${h.id}/withdraw`, { reason: f.get('reason') }); await reload() }))}>
                <Field label="잘못 올렸다면 이유를 적고 제외"><input className="hn-input" name="reason" required maxLength={500} /></Field><Btn type="submit" busy={out.busy}>비교에서 제외</Btn></form>}</details></li>))}</ul>)}
        <Fail>{out.error}</Fail>
      </Panel>
    </>
  )
}
