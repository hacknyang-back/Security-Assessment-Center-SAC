import { useRef, useState } from 'react'
import { api, formOf, type Judgment } from '../api'
import { Btn, Empty, Fail, Field, Grade, Head, imageText, Note, Panel, ReadOnly, Seg, submit, Time, useAct, useApp, useData, useProject, Wait } from '../ui'

type Row = { n: number; location: string; id: string | null; kind: string | null; at: string | null; status: string; summary?: string; message?: string }
type Preview = { token: string; format: string; environment: string; source: string; grade: string; rows: Row[]; counts: Record<string, number>; note?: string; scope_hint?: Record<string, unknown> | null }
type Obs = { oid: number; id: string; environment: string; source: string; kind: string; grade_label: string; target_label: string; at: string; imported_at: string; author: string; body: Record<string, any>; conflict: boolean; can_withdraw: boolean; withdrawn: { by: string; reason: string; at: string } | null; where: string[] }
type Value = { tag: string; rules: string[]; where: string[]; status: string; rotated: boolean; reviewed: boolean }
const ROW: Record<string, [string, string]> = { new: ['새 기록', 'ok'], dup: ['이미 있음', ''], dup_in_file: ['파일 안에서 중복', ''], conflict: ['충돌', 'warn'], error: ['오류', 'err'] }

/** datetime-local 칸에 넣을 이 컴퓨터의 시각 */
const localTime = (ms: number) => new Date(ms - new Date(ms).getTimezoneOffset() * 60_000).toISOString().slice(0, 19)

function ImportPanel({ onDone }: { onDone: () => void }) {
  const { p, base } = useProject()
  const { sys } = useApp()
  const act = useAct()
  const [pre, setPre] = useState<Preview>()
  const [done, setDone] = useState('')
  const [ran, setRan] = useState<number>()
  const file = useRef<HTMLFormElement>(null)
  const lesson = p.kind === 'lesson'
  const good = pre ? pre.counts.new + pre.counts.conflict : 0
  return (
    <Panel title="파일로 넣기" meta={lesson ? 'prism.demo/1 JSON 또는 CSV' : 'docker inspect 결과, prism.evidence/1 JSON 또는 CSV'}>
      <form ref={file} className="stackf" onSubmit={submit(f => act.run(async () => {
        setDone('')
        const pick = (k: string) => String(f.get(k) ?? '')
        setPre(await api('POST', `${base}/imports/preview`, formOf({ file: f.get('file') as File, source: pick('source'), environment: pick('environment'), instance: pick('instance'), container: pick('container'), observed_at: ran ? new Date(ran).toISOString() : '' })))
      }))}>
        <Field label="파일"><input type="file" name="file" accept=".json,.csv" required onChange={e => { const f = e.target.files?.[0]; setPre(undefined); setRan(f?.lastModified) }} /></Field>
        {!lesson && <div className="row"><Field label="서버 이름" hint={<><code>docker inspect 컨테이너 &gt; app-a.json</code>일 때 필요합니다</>}><input className="hn-input" name="instance" list="servers" /></Field>
          <Field label="컨테이너 이름" hint="실행 중인 컨테이너가 여럿일 때"><input className="hn-input" name="container" /></Field></div>}
        {!lesson && <Field label="docker inspect를 실행한 시각" hint="파일을 저장한 시각으로 채웠습니다. 다른 곳에서 받은 파일이면 서버에서 실행한 시각으로 고치세요."><input className="hn-input" type="datetime-local" step="1" value={ran ? localTime(ran) : ''} onChange={e => setRan(e.target.value ? new Date(e.target.value).getTime() : undefined)} /></Field>}
        <datalist id="servers">{p.scope?.instances.map(s => <option key={s} value={s} />)}</datalist>
        <div className="row"><Field label="출처" hint="CSV는 꼭 적습니다"><input className="hn-input" name="source" placeholder={lesson ? 'lab-register' : ''} /></Field><Field label="환경" hint="비우면 지금 범위의 환경"><input className="hn-input" name="environment" placeholder={p.scope?.environment ?? p.environment} /></Field></div>
        {!pre && <Btn type="submit" className="primary" busy={act.busy}>미리보기</Btn>}
      </form>
      <Fail>{act.error}</Fail>
      {done && <Note tone="ok">{done}</Note>}
      {pre && <div className="preview">
        <p><b>아직 넣지 않았습니다.</b> 형식 {pre.format}, 환경 {pre.environment}, 출처 {pre.source}. 새 기록 {pre.counts.new}건, 이미 있음 {pre.counts.dup + pre.counts.dup_in_file}건, 충돌 {pre.counts.conflict}건, 오류 {pre.counts.error}건.</p>
        {pre.note && <Note>{pre.note}</Note>}
        {pre.counts.conflict > 0 && <Note tone="warn">같은 ID인데 내용이 다른 기록이 있습니다. 넣으면 둘 다 남고, 하나를 이유를 적어 제외할 때까지 판정은 보류됩니다.</Note>}
        <div className="hn-table-wrap tall"><table className="hn-table stack"><thead><tr><th>결과</th><th>위치</th><th>ID</th><th>종류</th><th>관측 시각</th><th>내용</th></tr></thead>
          <tbody>{pre.rows.map(r => <tr key={r.n}><td data-label="결과"><span className={`hn-badge ${ROW[r.status]?.[1]}`}>{ROW[r.status]?.[0] ?? r.status}</span></td><td data-label="위치">{r.location}</td><td data-label="ID"><code className="wrap">{r.id}</code></td><td data-label="종류">{r.kind && (sys.labels.kinds[r.kind] ?? r.kind)}</td><td data-label="관측 시각"><code>{r.at}</code></td><td data-label="내용">{r.message ?? r.summary}</td></tr>)}</tbody></table></div>
        <div className="acts"><Btn className="primary" busy={act.busy} disabled={!good} onClick={() => act.run(async () => {
          const r = await api('POST', `${base}/imports/${pre.token}/commit`)
          setPre(undefined); file.current?.reset(); setDone(`${r.counts.new + r.counts.conflict}건을 넣었습니다${r.counts.conflict ? `(내용이 다른 기록 ${r.counts.conflict}건 포함)` : ''}. 중복을 뺀 기록은 모두 ${r.unique}건입니다.`); onDone()
        })}>{good ? `${good}건 넣기` : '넣을 기록 없음'}</Btn>
          <Btn busy={act.busy} onClick={() => act.run(async () => { await api('POST', `${base}/imports/${pre.token}/cancel`); setPre(undefined) })}>취소</Btn></div>
      </div>}
    </Panel>
  )
}

function Values({ rows, onDone }: { rows: Value[]; onDone: () => void }) {
  const { base } = useProject()
  const act = useAct()
  const [sel, setSel] = useState<string[]>([])
  const save = (kind: string, detail: string) => act.run(async () => {
    if (!sel.length) throw new Error('기록할 값을 고르세요')
    if (kind === 'exposure') await api('POST', `${base}/observations`, { kind, secrets: sel, detail })
    else for (const secret of sel) await api('POST', `${base}/observations`, { kind, secret, detail })
    setSel([]); onDone()
  })
  if (!rows.length) return <Empty>점검에서 찾은 비밀값이 없습니다. 점검하지 않은 곳에는 있을 수 있습니다.</Empty>
  return (
    <form onSubmit={submit((f, el) => { void save(String(f.get('kind')), String(f.get('detail'))).then(ok => { if (ok) el.reset() }) })}>
      <div className="hn-table-wrap"><table className="hn-table stack"><thead><tr><th>값 지문</th><th>찾은 곳</th><th>상태</th><th>교체 기록</th><th>노출 범위 기록</th></tr></thead>
        <tbody>{rows.map(v => <tr key={v.tag}><td data-label="값 지문"><label className="inline"><input type="checkbox" checked={sel.includes(v.tag)} onChange={e => setSel(e.target.checked ? [...sel, v.tag] : sel.filter(t => t !== v.tag))} /> <code>{v.tag}…</code></label><small>{v.rules.join(', ')}</small></td><td data-label="찾은 곳">{v.where.join(', ')}</td><td data-label="상태">{v.status}</td><td data-label="교체 기록">{v.rotated ? '있음' : '없음'}</td><td data-label="노출 범위 기록">{v.reviewed ? '있음' : '없음'}</td></tr>)}</tbody></table></div>
      <div className="pad stackf">
        <label className="inline"><input type="checkbox" checked={sel.length === rows.length} onChange={e => setSel(e.target.checked ? rows.map(r => r.tag) : [])} /> 모두 고르기</label>
        <Field label="내용" hint="교체: 언제 어디에서 폐기하고 새로 만들었는지. 노출 범위: 누가 언제부터 볼 수 있었는지. 비밀번호 원문은 적지 마세요."><textarea className="hn-input" name="detail" rows={2} required maxLength={2000} /></Field>
        <Fail>{act.error}</Fail>
        <div className="acts"><Btn type="submit" name="kind" value="rotation" className="primary" busy={act.busy}>고른 값을 교체했다고 기록</Btn><Btn type="submit" name="kind" value="exposure" busy={act.busy}>고른 값의 노출 범위를 기록</Btn></div>
      </div>
    </form>
  )
}

function Manual({ onDone }: { onDone: () => void }) {
  const { p, base } = useProject()
  const { sys } = useApp()
  const act = useAct()
  const lesson = p.kind === 'lesson'
  const [kind, setKind] = useState('deploy')
  return (
    <Panel title="직접 적기" meta="진술 등급으로 저장합니다">
      {!lesson && <Note>직접 적은 배포와 재검증은 참고용입니다. 배포 일치와 재검증 항목은 <code>docker inspect</code> 결과나 재검증 도구의 결과 파일이 있어야 충족됩니다.</Note>}
      <form className="stackf" onSubmit={submit((f, el) => act.run(async () => {
        const v = Object.fromEntries([...f].map(([k, x]) => [k, String(x).trim()]).filter(([, x]) => x)) as Record<string, string>
        const at = v.at ? new Date(v.at).toISOString() : undefined
        await api('POST', `${base}/observations`, { ...v, at, kind: lesson ? 'record' : kind, refs: v.refs ? v.refs.split(/[\s,|]+/) : undefined, image: v.image ? (lesson ? v.image : { [v.ikind]: v.image }) : undefined, ikind: undefined })
        el.reset(); onDone()
      }))}>
        {lesson ? <>
          <div className="row"><Field label="기록 ID"><input className="hn-input" name="id" placeholder="비우면 자동" /></Field>
            <Field label="항목"><select className="hn-input" name="check">{Object.entries(sys.labels.checks).map(([c, t]) => <option key={c} value={c}>{c} {t}</option>)}</select></Field>
            <Field label="결과"><select className="hn-input" name="result">{Object.entries(sys.labels.states).map(([c, t]) => <option key={c} value={c}>{t}</option>)}</select></Field></div>
          <div className="row"><Field label="대상" hint="C5는 서버 이름"><input className="hn-input" name="subject" /></Field><Field label="버전" hint="목표 커밋이나 이미지"><input className="hn-input" name="version" /></Field></div></>
          : <><Seg label="종류" value={kind} set={setKind} options={[['deploy', '배포'], ['verify', '재검증']]} />
            {kind === 'deploy' ? <div className="row"><Field label="서버"><input className="hn-input" name="instance" required /></Field><Field label="식별자 종류"><select className="hn-input" name="ikind"><option value="config">config</option><option value="manifest">manifest</option><option value="index">index</option></select></Field><Field label="이미지"><input className="hn-input" name="image" required placeholder="sha256:…" /></Field></div>
              : <Field label="결과"><select className="hn-input" name="status"><option value="ok">요건 충족</option><option value="unmet">요건 미충족</option><option value="failed">실행 실패</option><option value="timeout">시간 초과</option><option value="aborted">중단</option></select></Field>}</>}
        <div className="row"><Field label="관측 시각" hint="비우면 지금"><input className="hn-input" type="datetime-local" step="1" name="at" /></Field><Field label="참조한 기록 ID" hint="쉼표로 나눕니다"><input className="hn-input" name="refs" /></Field></div>
        <Field label="내용"><textarea className="hn-input" name="detail" rows={2} /></Field>
        <Fail>{act.error}</Fail><Btn type="submit" busy={act.busy}>기록 넣기</Btn>
      </form>
    </Panel>
  )
}

/** 재검증 결과를 적을 틀. 시각과 결과를 비워 두어 실행하지 않고 그대로 넣으면 거부된다. */
function Sample() {
  const { p, base } = useProject()
  const { data: j } = useData<Judgment>(`${base}/judgment`)
  if (!j || j.undefined) return null
  const refs = j.checks.C5.evidence
  const make = () => {
    const doc = { schema: 'prism.evidence/1', project: p.name, environment: p.scope?.environment, source: 'recheck',
      records: [{ id: `recheck-${Date.now()}`, at: '', kind: 'verify', refs, status: '', detail: '' }] }
    const a = document.createElement('a')
    a.href = URL.createObjectURL(new Blob([JSON.stringify(doc, null, 2)], { type: 'application/json' }))
    a.download = 'recheck.json'; a.click(); URL.revokeObjectURL(a.href)
  }
  return (
    <Panel title="재검증 결과 파일">
      <p>지금 배포된 서버에서 재검증을 실행한 뒤 결과를 이 틀에 적어 "파일로 넣기"로 올립니다. 현재 배포 기록({refs.length ? `${refs.length}건` : '아직 없음'})이 refs에 들어 있습니다.</p>
      <ul className="plain"><li><code>at</code> 재검증을 마친 시각. 예: 2026-12-23T15:00:00+09:00</li><li><code>status</code> ok(충족), unmet(미충족), failed(실행 실패), timeout(시간 초과), aborted(중단)</li></ul>
      <Btn onClick={make} disabled={!refs.length}>틀 내려받기</Btn>
    </Panel>
  )
}

function Withdraw({ o, onDone }: { o: Obs; onDone: () => void }) {
  const { base } = useProject()
  const act = useAct()
  const [open, setOpen] = useState(false)
  if (!open) return <Btn className="sm" onClick={() => setOpen(true)}>제외</Btn>
  return <form className="row" onSubmit={submit(f => act.run(async () => { await api('POST', `${base}/observations/${o.oid}/withdraw`, { reason: f.get('r') }); onDone() }))}>
    <Field label="제외하는 이유"><input className="hn-input" name="r" required autoFocus /></Field><Btn type="submit" className="sm" busy={act.busy}>제외하기</Btn><Btn className="sm" onClick={() => setOpen(false)}>그만두기</Btn><Fail>{act.error}</Fail></form>
}
const what = (o: Obs, scan: Record<string, string>) => {
  const b = o.body
  return [b.check && `${b.check} ${b.subject ?? ''} ${b.result ?? ''} ${b.version ?? ''}`, b.instance, b.image && imageText(b.image), b.status && (o.kind.endsWith('_scan') && b.status !== 'ok' ? scan[b.status] ?? b.status : `상태 ${b.status}`), b.secret && `값 ${b.secret}`, (b.status === undefined || b.status === 'ok') && b.secrets, b.commit && `커밋 ${b.commit.slice(0, 10)}`,
    b.refs?.length && `참조 ${b.refs.join(', ')}`, b.reason, b.detail].filter(Boolean).join(' · ')
}

export default function Evidence() {
  const { p, base, canWrite } = useProject()
  const { sys } = useApp()
  const { data, error, reload } = useData<{ rows: Obs[]; unique: number }>(`${base}/observations`)
  const values = useData<Value[]>(p.kind === 'real' ? `${base}/secrets` : null)
  const [n, setN] = useState(0)
  const done = () => { void reload(); void values.reload(); setN(x => x + 1) }
  const conflicts = data?.rows.filter(o => o.conflict && !o.withdrawn).length
  return (
    <>
      <Head title="근거" lead="판정에 쓰는 기록입니다. 지우거나 고치지 않고, 틀린 기록은 이유를 적어 제외합니다. 원본과 시각은 그대로 남습니다." />
      {!canWrite && <ReadOnly />}
      {p.kind === 'real' && <Panel title="찾은 비밀값의 조치 기록" flush meta="핵심은 이력 삭제가 아니라 값의 교체입니다">{values.data ? canWrite ? <Values rows={values.data} onDone={done} /> : <Empty>찾은 값 {values.data.length}개</Empty> : <Wait error={values.error} />}</Panel>}
      {canWrite && <div className="hn-bento"><div className="s7"><ImportPanel onDone={done} />{p.kind === 'real' && <Sample key={n} />}</div><div className="s5"><Manual onDone={done} /></div></div>}
      <Panel title="모든 기록" flush meta={data && `중복을 뺀 기록 ${data.unique}건`}>
        {conflicts ? <Note tone="warn">같은 ID의 내용이 서로 다른 기록 {conflicts}건이 있습니다. 하나를 제외할 때까지 판정은 보류됩니다.</Note> : null}
        {!data ? <Wait error={error} /> : !data.rows.length ? <Empty>아직 기록이 없습니다. 점검하거나 파일을 넣으면 여기에 쌓입니다.</Empty> : (
          <div className="hn-table-wrap"><table className="hn-table stack"><thead><tr><th>ID</th><th>종류</th><th>근거</th><th>시각</th><th>내용</th><th>원문 위치</th><th /></tr></thead>
            <tbody>{[...data.rows].reverse().map(o => <tr key={o.oid} className={o.withdrawn ? 'gone' : ''}><td data-label="ID"><code className="wrap">{o.id}</code><small>출처 {o.source}</small></td><td data-label="종류">{sys.labels.kinds[o.kind] ?? o.kind}{o.conflict && <>{' '}<span className="hn-badge warn">충돌</span></>}</td><td data-label="근거"><Grade grade={o.grade_label} target={o.target_label} /></td>
              <td data-label="시각">관측 <Time at={o.at} /><small>넣음 <Time at={o.imported_at} /> {o.author}</small></td><td data-label="내용" className="wide">{what(o, sys.labels.scan)}</td><td data-label="원문 위치">{o.where.join(', ')}</td>
              <td>{o.withdrawn ? <small>제외함: {o.withdrawn.reason} ({o.withdrawn.by}, <Time at={o.withdrawn.at} />)</small> : canWrite && o.can_withdraw && <Withdraw o={o} onDone={done} />}</td></tr>)}</tbody></table></div>)}
      </Panel>
    </>
  )
}
