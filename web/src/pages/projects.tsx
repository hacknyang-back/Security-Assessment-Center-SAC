import { useState } from 'react'
import { api, download, formOf, type Project } from '../api'
import { Btn, Empty, Fail, Field, Head, link, Note, Panel, submit, Time, useAct, useApp, useData } from '../ui'

function Members({ p }: { p: Project }) {
  const { data, error, reload } = useData<{ name: string; role: string }[]>(`/projects/${p.id}/members`)
  const act = useAct()
  return (
    <Panel title={`${p.name}의 멤버`} meta="멤버가 아니면 이 프로젝트가 있는지도 알 수 없습니다">
      <ul className="plain">{data?.map(m => <li key={m.name}><b>{m.name}</b> {m.role === 'owner' ? '소유자' : '읽기 전용'}</li>)}</ul>
      <Fail>{error}</Fail>
      {p.role === 'owner' && !p.archived && (
        <form className="row" onSubmit={submit((f, el) => act.run(async () => { await api('POST', `/projects/${p.id}/members`, { username: f.get('u'), role: f.get('r') }); el.reset(); await reload() }))}>
          <Field label="사용자 이름"><input className="hn-input" name="u" required /></Field>
          <Field label="역할"><select className="hn-input" name="r"><option value="viewer">읽기 전용</option><option value="owner">소유자</option></select></Field>
          <Btn type="submit" busy={act.busy}>멤버 추가</Btn>
        </form>
      )}
      <Fail>{act.error}</Fail>
    </Panel>
  )
}

type Seen = { name: string; kind: string; made_at: string; made_by: string; app: string; counts: Record<string, number>; id?: string; same_judgment?: boolean }
function Restore() {
  const { reloadProjects } = useApp()
  const act = useAct()
  const [draft, setDraft] = useState<{ file: File; view: Seen }>()
  const [done, setDone] = useState<Seen>()
  const n = draft?.view.counts
  return (
    <Panel title="백업에서 복원">
      <form className="stackf" onSubmit={submit(f => act.run(async () => { setDone(undefined); setDraft(undefined); const file = f.get('file') as File; setDraft({ file, view: await api('POST', '/restore', formOf({ file })) }) }))}>
        <Field label="백업 파일(zip)" hint="언제나 새 프로젝트로 복원합니다. 지금 있는 프로젝트는 바뀌지 않습니다."><input type="file" name="file" accept=".zip" required /></Field>
        <Btn type="submit" busy={act.busy}>내용 확인하기</Btn>
      </form>
      {draft && n && (
        <form className="stackf" onSubmit={submit(f => act.run(async () => { setDone(await api('POST', '/restore', formOf({ file: draft.file, name: String(f.get('name')).trim(), save: 'true' }))); setDraft(undefined); reloadProjects() }))}>
          <p><b>{draft.view.name}</b>: {draft.view.made_by || '알 수 없음'}이(가) <Time at={draft.view.made_at} />에 Prism {draft.view.app}으로 만든 백업입니다. 점검 {n.scan_runs ?? 0}회, 발견 {n.findings ?? 0}건, 근거 {n.observations ?? 0}건, 판정 {n.judgments ?? 0}건.</p>
          <Note tone="warn">Prism은 파일이 손상되지 않았는지만 확인합니다. 누가 내용을 고쳤는지는 알 수 없으니, 믿을 수 있는 곳에서 받은 백업만 복원하세요. 멤버, AI 연결, 사이트 점검 승인은 되살리지 않습니다.</Note>
          <Field label="새 프로젝트 이름"><input className="hn-input" name="name" defaultValue={`${draft.view.name.slice(0, 113)} (복원)`} required maxLength={120} /></Field>
          <div className="acts"><Btn type="submit" className="primary" busy={act.busy}>새 프로젝트로 복원</Btn><Btn onClick={() => setDraft(undefined)}>버리기</Btn></div>
        </form>)}
      <Fail>{act.error}</Fail>
      {done && <Note tone={done.same_judgment ? 'ok' : 'warn'}><a href={link('trust', { p: done.id })}>{done.name}</a>을(를) 복원했습니다. {done.same_judgment ? '백업한 시각의 판정을 다시 계산해 보니 원본과 같습니다.' : '백업한 시각의 판정을 다시 계산해 보니 원본에 적힌 것과 다릅니다. 판정 규칙이 바뀌었거나 백업이 고쳐졌을 수 있습니다.'}</Note>}
    </Panel>
  )
}

export default function Projects() {
  const { projects, project, reloadProjects } = useApp()
  const act = useAct()
  const [old, setOld] = useState(false)
  const [kind, setKind] = useState('real')
  const shown = projects.filter(p => old || !p.archived)
  return (
    <>
      <Head title="프로젝트" lead="점검 결과, 근거, 판정은 프로젝트마다 따로 보관합니다." />
      <Panel title="내 프로젝트" flush meta={<label className="inline"><input type="checkbox" checked={old} onChange={e => setOld(e.target.checked)} /> 보관한 것도 보기</label>}>
        {shown.length ? (
          <div className="hn-table-wrap"><table className="hn-table stack">
            <thead><tr><th>이름</th><th>종류</th><th>환경</th><th>검토 범위</th><th>내 역할</th><th>만든 시각</th><th /></tr></thead>
            <tbody>{shown.map(p => (
              <tr key={p.id} aria-current={p.id === project?.id || undefined}>
                <td data-label="이름"><a href={link(p.scope ? 'trust' : 'scan', { p: p.id })}><b>{p.name}</b></a>{p.archived && <span className="hn-badge">보관됨</span>}{p.restored && <small>백업에서 복원함({p.restored.name}, <Time at={p.restored.made_at} />)</small>}</td>
                <td data-label="종류">{p.kind === 'lesson' ? '수업용 예제' : '실제'}</td><td data-label="환경">{p.environment}</td>
                <td data-label="검토 범위">{p.scope?.rev ?? '아직 없음'}</td><td data-label="내 역할">{p.role === 'owner' ? '소유자' : '읽기 전용'}</td><td data-label="만든 시각"><Time at={p.created_at} /></td>
                <td>{p.role === 'owner' && <div className="acts"><Btn className="sm" busy={act.busy} onClick={() => act.run(() => download(`/projects/${p.id}/backup`))}>백업 받기</Btn><Btn className="sm" busy={act.busy} onClick={() => act.run(async () => { await api('POST', `/projects/${p.id}/archive`); reloadProjects() })}>{p.archived ? '다시 열기' : '보관'}</Btn></div>}</td>
              </tr>))}</tbody>
          </table></div>
        ) : <Empty>아직 프로젝트가 없습니다. 아래에서 첫 프로젝트를 만드세요.</Empty>}
      </Panel>
      <Fail>{act.error}</Fail>
      <div className="hn-bento">
        <div className="s6"><Panel title="새 프로젝트">
          <form className="stackf" onSubmit={submit((f, el) => act.run(async () => {
            const p = await api<Project>('POST', '/projects', { name: f.get('name'), kind, environment: f.get('env') || undefined })
            el.reset(); reloadProjects(); location.hash = link(kind === 'lesson' ? 'scope' : 'scan', { p: p.id })
          }))}>
            <Field label="이름"><input className="hn-input" name="name" required maxLength={120} /></Field>
            <Field label="종류" hint={kind === 'real' ? '점검으로 측정한 근거로 판정합니다(credential-review/2).' : '사람이 적은 가상 진술로 판정을 연습합니다(credential-review/1). 실제 자료는 넣을 수 없습니다.'}>
              <select className="hn-input" value={kind} onChange={e => setKind(e.target.value)}><option value="real">실제 프로젝트</option><option value="lesson">수업용 예제</option></select></Field>
            <Field label="환경" hint="예: production. 다른 환경의 기록은 판정에 섞지 않습니다."><input className="hn-input" name="env" key={kind} defaultValue={kind === 'lesson' ? 'production-example' : 'production'} maxLength={64} /></Field>
            <Btn type="submit" className="primary" busy={act.busy}>프로젝트 만들기</Btn>
          </form>
        </Panel></div>
        <div className="s6">{project && <Members p={project} />}<Restore /></div>
      </div>
    </>
  )
}
