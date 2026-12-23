import { api } from '../api'
import { Btn, Fail, Field, Head, Note, Panel, submit, Time, useAct, useApp, useData, Wait } from '../ui'
import { useState } from 'react'

const TOOL: Record<string, string> = { ok: '준비됨', missing: '설치 안 됨', hash_mismatch: '해시가 다름(쓰지 않음)' }
const DB: Record<string, string> = { ok: '최신', stale: '오래됨: 취약점은 확인 못 함으로 둡니다', missing: '받지 않음' }

function Users() {
  const { data, error, reload } = useData<{ name: string; admin: boolean; disabled: boolean }[]>('/users')
  const act = useAct()
  return (
    <Panel title="사용자"><ul className="plain">{data?.map(u => <li key={u.name}><b>{u.name}</b> {u.admin ? '관리자' : '사용자'}{u.disabled && ', 사용 중지'}</li>)}</ul><Fail>{error}</Fail>
      <form className="stackf" onSubmit={submit((f, el) => act.run(async () => { await api('POST', '/users', { username: f.get('u'), password: f.get('p'), admin: f.get('a') === 'on' }); el.reset(); await reload() }))}>
        <div className="row"><Field label="새 사용자"><input className="hn-input" name="u" required autoComplete="off" /></Field><Field label="첫 비밀번호" hint="10자 이상"><input className="hn-input" name="p" type="password" required minLength={10} autoComplete="new-password" /></Field></div>
        <label className="inline"><input type="checkbox" name="a" /> 관리자로 만들기(점검기 설치, 사용자 추가)</label>
        <Fail>{act.error}</Fail><Btn type="submit" busy={act.busy}>사용자 만들기</Btn></form></Panel>
  )
}
export default function Settings() {
  const { me, sys, reloadSys } = useApp()
  const act = useAct(), pw = useAct()
  const [changed, setChanged] = useState(false)
  if (!sys) return <Wait />
  const { tools, db, disk_free_mb } = sys.tools
  const go = (path: string) => act.run(async () => { await api('POST', path); reloadSys() })
  return (
    <>
      <Head title="설정" lead={`SAC Prism ${sys.version}. 네트워크는 아래 설치와 갱신 버튼을 누를 때, 그리고 승인한 사이트의 외부 확인을 시작할 때만 씁니다.`} />
      <Panel title="점검기" flush>
        <div className="hn-table-wrap"><table className="hn-table stack"><thead><tr><th>점검기</th><th>버전</th><th>상태</th></tr></thead><tbody>
          {tools.map(t => <tr key={t.name}><td data-label="점검기"><b>{t.name}</b></td><td data-label="버전">{t.version}</td><td data-label="상태"><span className={`hn-badge ${t.status === 'ok' ? 'ok' : 'warn'}`}>{TOOL[t.status] ?? t.status}</span></td></tr>)}
          <tr><td data-label="점검기"><b>Trivy 취약점 DB</b></td><td data-label="버전">{db.updated_at ? <Time at={db.updated_at} /> : '-'}</td><td data-label="상태"><span className={`hn-badge ${db.status === 'ok' ? 'ok' : 'warn'}`}>{DB[db.status] ?? db.status}</span></td></tr></tbody></table></div>
        <div className="pad stackf">
          {me.admin ? <><div className="acts"><Btn busy={act.busy} onClick={() => go('/system/tools/install')}>점검기 내려받아 설치</Btn><Btn busy={act.busy} onClick={() => go('/system/db/update')}>취약점 DB 받기</Btn></div>
            <small>모두 합쳐 약 {(sys.install_need_mb / 1024).toFixed(1)}GB가 필요합니다. 지금 {(disk_free_mb / 1024).toFixed(1)}GB 남았습니다. 내려받은 점검기는 정해 둔 해시와 같을 때만 설치합니다.</small>
            {act.busy && <Note>내려받는 중입니다. DB는 몇 분 걸릴 수 있습니다. 이 화면을 닫아도 서버에서 계속합니다.</Note>}</> : <Note>점검기 설치와 DB 갱신은 관리자만 할 수 있습니다.</Note>}
          <Fail>{act.error}</Fail></div>
      </Panel>
      <div className="hn-bento">
        <div className="s6">{me.admin && <Users />}
          <Panel title="점검할 수 있는 폴더"><ul className="plain">{sys.allowed_roots.map(r => <li key={r}><code>{r}</code></li>)}{!sys.allowed_roots.length && <li>없음</li>}</ul>
            <p><small>안전을 위해 화면에서는 바꿀 수 없습니다. 서버에서 <code>python -m prism setup --allow 폴더</code>로 추가하고 다시 시작하세요.</small></p>{sys.data_dir && <p><small>데이터 폴더: <code>{sys.data_dir}</code></small></p>}</Panel></div>
        <div className="s6"><Panel title="내 비밀번호"><form className="stackf" onSubmit={submit((f, el) => { setChanged(false); void pw.run(async () => { await api('POST', '/auth/password', { old: f.get('o'), new: f.get('n') }); el.reset(); setChanged(true) }) })}>
          <input type="hidden" name="username" autoComplete="username" value={me.name} readOnly />
          <Field label="현재 비밀번호"><input className="hn-input" name="o" type="password" required autoComplete="current-password" /></Field><Field label="새 비밀번호" hint="10자 이상"><input className="hn-input" name="n" type="password" required minLength={10} autoComplete="new-password" /></Field>
          <Fail>{pw.error}</Fail>{changed && <Note tone="ok">비밀번호를 바꿨습니다. 다른 곳의 로그인은 끊었습니다.</Note>}<Btn type="submit" busy={pw.busy}>비밀번호 바꾸기</Btn></form></Panel></div>
      </div>
    </>
  )
}
