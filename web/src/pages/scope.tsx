import { useState } from 'react'
import { api, type Run, type Scope } from '../api'
import { Btn, clock, Empty, Fail, Field, Head, imageText, Note, Panel, ReadOnly, submit, Time, useAct, useApp, useData, useProject, Wait } from '../ui'

type Asset = { name: string; environment: string; tier: string | null; address: string | null }
const TIER: Record<string, string> = { web: '웹', app: '앱', db: 'DB', other: '그 밖' }
function Servers({ n }: { n: number }) {
  const { base, canWrite } = useProject()
  const [f, set] = useState({ q: '', page: 1 })
  const { data, error, reload } = useData<{ total: number; rows: Asset[] }>(`${base}/assets?q=${encodeURIComponent(f.q)}&page=${f.page}&size=50&n=${n}`)
  const act = useAct()
  const pages = Math.max(1, Math.ceil((data?.total ?? 0) / 50))
  return (
    <Panel title="서버 목록" flush meta={data && `${data.total}대. 이름과 환경으로 구분하고, 주소가 같아도 합치지 않습니다`}>
      <div className="row pad"><Field label="서버 찾기"><input className="hn-input" type="search" value={f.q} onChange={e => set({ q: e.target.value, page: 1 })} placeholder="이름이나 주소" /></Field></div>
      {data?.rows.length ? <div className="hn-table-wrap tall"><table className="hn-table stack"><thead><tr><th>이름</th><th>환경</th><th>계층</th><th>주소</th></tr></thead><tbody>{data.rows.map(a => <tr key={`${a.environment}/${a.name}`}><td data-label="이름"><b>{a.name}</b></td><td data-label="환경">{a.environment}</td><td data-label="계층">{a.tier ? TIER[a.tier] : '-'}</td><td data-label="주소"><code>{a.address ?? '-'}</code></td></tr>)}</tbody></table></div> : <Wait error={error ?? (data && '해당하는 서버가 없습니다')} />}
      {pages > 1 && <p className="pad"><Btn className="sm" disabled={f.page <= 1} onClick={() => set({ ...f, page: f.page - 1 })}>이전</Btn> {f.page} / {pages} <Btn className="sm" disabled={f.page >= pages} onClick={() => set({ ...f, page: f.page + 1 })}>다음</Btn></p>}
      {canWrite && <form className="row pad" onSubmit={submit((v, el) => act.run(async () => { await api('POST', `${base}/assets`, { name: v.get('name'), tier: v.get('tier') || null, address: v.get('address') || null }); el.reset(); await reload() }))}>
        <Field label="서버 이름"><input className="hn-input" name="name" required maxLength={120} /></Field><Field label="계층"><select className="hn-input" name="tier"><option value="">정하지 않음</option>{Object.entries(TIER).map(([k, t]) => <option key={k} value={k}>{t}</option>)}</select></Field>
        <Field label="주소"><input className="hn-input" name="address" maxLength={120} /></Field><Btn type="submit" busy={act.busy}>서버 저장</Btn><Fail>{act.error}</Fail></form>}
    </Panel>
  )
}

export default function ScopePage() {
  const { sys, reloadProjects } = useApp()
  const { p, base, canWrite, q, to } = useProject()
  const { data, error, reload } = useData<Scope[]>(`${base}/scopes`)
  const { data: runs } = useData<Run[]>(`${base}/scans`)
  const lesson = p.kind === 'lesson'
  const done = runs?.filter(r => r.status === 'ok' || r.status === 'partial') ?? []
  const [picked, setPicked] = useState<string>()
  const run = picked ?? q.get('run') ?? (lesson ? '' : done[0]?.id ?? '')
  const act = useAct()
  const [made, setMade] = useState('')
  const now = data?.at(-1)
  const { data: info } = useData<Run>(run ? `${base}/scans/${run}` : null)
  return (
    <>
      <Head title="검토 범위" lead="무엇이 고쳐져야 끝인지 먼저 정합니다. 목표 커밋, 목표 이미지, 그 이미지가 돌아야 하는 서버입니다. 범위는 고치지 않고 새 버전을 만들며, 지난 판정은 그때의 범위로 남습니다." />
      {!data ? <Wait error={error} /> : (
        <Panel title="범위 버전" flush>
          {!data.length ? <Empty>범위 미정. 범위를 정하기 전에는 완료 판단을 계산하지 않습니다.</Empty> : (
            <div className="hn-table-wrap"><table className="hn-table stack"><thead><tr><th>버전</th><th>목표 커밋</th><th>목표 이미지</th><th>필수 서버</th><th>환경</th><th>적용 제외</th><th>만든 시각</th></tr></thead>
              <tbody>{[...data].reverse().map(s => <tr key={s.rev}><td data-label="버전"><b>{s.rev}</b>{s === now && <span className="hn-badge ok">현재</span>}</td><td data-label="목표 커밋"><code title={s.commit ?? ''}>{s.commit?.slice(0, 12) ?? '-'}</code></td>
                <td data-label="목표 이미지">{s.image_label && <>{s.image_label}<br /></>}<code className="wrap">{imageText(s.image)}</code></td><td data-label="필수 서버">{s.instances.join(', ') || '없음'}</td><td data-label="환경">{s.environment}</td>
                <td data-label="적용 제외">{Object.entries(s.not_applicable).map(([c, v]) => <div key={c}>{c}: {v.reason} ({v.by})</div>)}{!Object.keys(s.not_applicable).length && '없음'}</td><td data-label="만든 시각"><Time at={s.created_at} />{s.note && <small>{s.note}</small>}</td></tr>)}</tbody></table></div>)}
        </Panel>)}
      {made && <Note tone="ok">{made} 범위를 만들었습니다. <a href={to('evidence')}>배포와 교체 근거를 넣고</a> <a href={to('judgment')}>판정을 확인하세요.</a></Note>}
      {!canWrite ? <ReadOnly /> : data && runs && (
        <Panel title={now ? `새 버전 ${`S${data.length + 1}`} 만들기` : '첫 범위 정하기'}>
          <form className="stackf" key={now?.rev} onSubmit={submit(f => act.run(async () => {
            const txt = (k: string) => String(f.get(k) ?? '').trim()
            const na = Object.fromEntries(Object.keys(sys.labels.checks).filter(c => txt(`na-${c}`)).map(c => [c, { reason: txt(`na-${c}`) }]))
            const kind = txt('ikind'), digest = txt('image')
            const src = run && info?.input?.image ? { image_from_run: run } : { commit: run ? info?.input?.commit : txt('commit'), image: digest ? (lesson ? digest : { [kind]: digest }) : null }
            const r = await api('POST', `${base}/scopes`, { ...src, image_label: txt('label') || null, instances: txt('servers').split(/[\s,]+/).filter(Boolean), environment: txt('env'), not_applicable: na, note: txt('note') || null })
            setMade(r.rev); setPicked(undefined); reloadProjects(); await reload()
          }))}>
            {!lesson && <Field label="목표 커밋과 이미지를 가져올 점검" hint="점검한 커밋과 이미지의 식별자를 종류까지 그대로 가져옵니다. 손으로 옮겨 적다가 생기는 실수를 막습니다.">
              <select className="hn-input" value={run} onChange={e => setPicked(e.target.value)}><option value="">직접 적기</option>{done.map(r => <option key={r.id} value={r.id}>{clock(r.created_at)} {[r.request.name, r.request.image].filter(Boolean).join(' + ')}</option>)}</select></Field>}
            {run ? info && <Note tone={info.input?.image ? 'info' : 'warn'}>커밋 <code>{info.input?.commit ?? '없음'}</code><br />{info.input?.image ? <>이미지 {info.input.image.name} <code className="wrap">{imageText(info.input.image.ids)}</code></> : '이 점검에는 이미지가 없습니다. 이미지 다이제스트를 아래에 적거나, 이미지를 넣어 다시 점검하세요.'}</Note> : (
              <Field label="목표 커밋" hint={lesson ? '예제의 가상 버전. 예: c2' : 'git rev-parse HEAD가 보여 주는 전체 해시'}><input className="hn-input" name="commit" defaultValue={now?.commit ?? ''} required /></Field>)}
            {!(run && info?.input?.image) && <div className="row">
              {!lesson && <Field label="이미지 식별자 종류"><select className="hn-input" name="ikind"><option value="config">config(예전 Docker의 이미지 ID)</option><option value="manifest">manifest</option><option value="index">index</option></select></Field>}
              <Field label="목표 이미지" hint={lesson ? '예: img2' : 'sha256:로 시작하는 64자리'}><input className="hn-input" name="image" defaultValue={typeof now?.image === 'string' ? now.image : ''} required={lesson} /></Field></div>}
            <Field label="이 이미지로 돌아야 하는 서버" hint="쉼표나 줄바꿈으로 나눕니다. 예: app-a, app-b"><textarea className="hn-input" name="servers" rows={2} defaultValue={now?.instances.join(', ')} /></Field>
            <div className="row"><Field label="환경"><input className="hn-input" name="env" defaultValue={now?.environment ?? p.environment} /></Field><Field label="이미지 이름(보기용)"><input className="hn-input" name="label" /></Field><Field label="메모"><input className="hn-input" name="note" /></Field></div>
            <details><summary>적용하지 않을 항목이 있나요?</summary>
              <p>이유를 적은 항목만 "적용 제외"가 됩니다. 이미 미충족이거나 노출이 측정된 항목은 이유를 적어도 제외되지 않습니다.</p>
              {Object.entries(sys.labels.checks).map(([c, t]) => <Field key={c} label={`${c} ${t}`}><input className="hn-input" name={`na-${c}`} defaultValue={now?.not_applicable[c]?.reason ?? ''} placeholder="제외하지 않으면 비워 두세요" /></Field>)}</details>
            <Fail>{act.error}</Fail>
            <Btn type="submit" className="primary" busy={act.busy}>범위 만들기</Btn>
          </form>
        </Panel>)}
      {!!data?.length && <Servers n={data.length} />}
    </>
  )
}
