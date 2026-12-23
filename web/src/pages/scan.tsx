import { useEffect, useState } from 'react'
import { api, formOf, type Run } from '../api'
import { Btn, Empty, Fail, Field, Head, link, Note, Panel, ReadOnly, Seg, submit, Time, useAct, useApp, useData, useProject, Wait } from '../ui'

type Folder = { path: string | null; parent: string | null; folders: { path: string; name: string; git: boolean }[]; images: { path: string; name: string; mb: number }[] }
/** 허용 폴더 안에서만 고른다. 서버가 허용 폴더 밖과 링크를 거부한다. */
function Picker({ want, value, onPick }: { want: 'folder' | 'image'; value: string; onPick: (p: string) => void }) {
  const [at, setAt] = useState('')
  const { data, error } = useData<Folder>(`/folders?path=${encodeURIComponent(at)}`)
  if (!data) return <Wait error={error} />
  const root = data.path === null
  return (
    <div className="picker">
      <div className="picker-at">{root ? <b>허용 폴더</b> : <><Btn className="sm" onClick={() => setAt(data.parent ?? '')}>위로</Btn><code>{data.path}</code></>}</div>
      {root && !data.folders.length && <Note tone="warn">허용 폴더가 없습니다. 서버에서 <code>python -m prism setup --allow 폴더</code>로 정하거나 파일을 올리세요.</Note>}
      <ul className="plain">
        {data.folders.map(f => (
          <li key={f.path}><button type="button" className="linky" onClick={() => setAt(f.path)}>{f.name}/</button>{f.git && <span className="hn-badge">Git 저장소</span>}
            {want === 'folder' && !root && <Btn className="sm" aria-pressed={value === f.path} onClick={() => onPick(f.path)}>이 폴더 고르기</Btn>}</li>))}
        {want === 'image' && data.images.map(i => (
          <li key={i.path}><span className="grow">{i.name} <small>{i.mb}MB</small></span><Btn className="sm" aria-pressed={value === i.path} onClick={() => onPick(i.path)}>이 이미지 고르기</Btn></li>))}
        {!root && !data.folders.length && !(want === 'image' && data.images.length) && <li><small>{want === 'image' ? '하위 폴더와 .tar 파일이 없습니다' : '하위 폴더가 없습니다'}</small></li>}
      </ul>
      {want === 'folder' && !root && <Btn className="sm" aria-pressed={value === data.path} onClick={() => onPick(data.path!)}>지금 보이는 폴더 고르기</Btn>}
      {value && <p>고른 것: <code>{value}</code></p>}
    </div>
  )
}

export const RUN_LABEL: Record<string, string> = { queued: '대기 중', running: '점검 중', ok: '끝남', partial: '끝남(일부 확인 못 함)', failed: '실패', aborted: '중단됨', timeout: '시간 초과' }
export const live = (r: Run) => r.status === 'queued' || r.status === 'running'

export default function Scan() {
  const { sys } = useApp()
  const { p, base, canWrite, to } = useProject()
  const { data: runs, error, reload } = useData<Run[]>(`${base}/scans`, true)
  const act = useAct()
  const [mode, setMode] = useState('folder')
  const [img, setImg] = useState('none')
  const [path, setPath] = useState('')
  const [imgPath, setImgPath] = useState('')
  const busy = runs?.some(live)
  useEffect(() => {
    if (!busy) return
    const t = setInterval(() => { if (!document.hidden) void reload() }, 1500)
    return () => clearInterval(t)
  }, [busy, reload])
  const missing = sys.tools.tools.filter(t => t.status !== 'ok')
  if (p.kind === 'lesson') return <><Head title="점검하기" /><Note>수업용 프로젝트는 점검하지 않고 가상 기록으로 판정을 연습합니다. <a href={to('evidence')}>근거 화면에서 예제 파일을 반입하세요.</a></Note></>
  return (
    <>
      <Head title="점검하기" lead="소스, Git 이력, 이미지를 읽어 노출된 비밀값과 취약점, 위험한 설정을 찾습니다." />
      {missing.length > 0 && <Note tone="warn">점검기가 준비되지 않았습니다: {missing.map(t => t.name).join(', ')}. 해당 영역은 "확인 못 함"으로 남습니다. <a href={link('settings')}>설정에서 설치하세요.</a></Note>}
      {!canWrite ? <ReadOnly /> : (
        <div className="hn-bento">
          <div className="s8"><Panel title="무엇을 점검할까요?">
            <form className="stackf" onSubmit={submit(f => act.run(async () => {
              if (mode === 'folder' && !path) throw new Error('점검할 폴더를 고르세요')
              if (img === 'folder' && !imgPath) throw new Error('점검할 이미지 파일을 고르세요')
              await api('POST', `${base}/scans`, formOf({ mode, path: mode === 'folder' ? path : '', image_mode: img, image_path: img === 'folder' ? imgPath : '', file: f.get('file'), image: f.get('image') }))
              await reload()
            }))}>
              <fieldset><legend>소스</legend>
                <Seg label="소스 넣는 방법" value={mode} set={setMode} options={[['folder', '허용 폴더'], ['zip', 'zip 올리기'], ['bundle', 'Git bundle 올리기'], ['none', '소스 없음']]} />
                {mode === 'folder' && <Picker want="folder" value={path} onPick={setPath} />}
                {mode === 'zip' && <Field label="zip 파일" hint=".git 폴더까지 넣어 압축해야 이력을 볼 수 있습니다."><input type="file" name="file" accept=".zip" required /></Field>}
                {mode === 'bundle' && <Field label="Git bundle 파일" hint={<>저장소에서 <code>git bundle create shop.bundle --all</code>로 만듭니다. 커밋하지 않은 파일은 들어가지 않습니다.</>}><input type="file" name="file" accept=".bundle" required /></Field>}
              </fieldset>
              <fieldset><legend>컨테이너 이미지</legend>
                <Seg label="이미지 넣는 방법" value={img} set={setImg} options={[['none', '이미지 없음'], ['folder', '허용 폴더의 .tar'], ['upload', '.tar 올리기']]} />
                {img === 'folder' && <Picker want="image" value={imgPath} onPick={setImgPath} />}
                {img === 'upload' && <Field label="이미지 파일" hint={<><code>docker save 이미지 -o image.tar</code>로 만든 파일</>}><input type="file" name="image" accept=".tar" required /></Field>}
                {img === 'none' && <small>이미지를 넣지 않으면 "지운 비밀번호가 이미지에 남았는지"는 확인하지 못합니다.</small>}
              </fieldset>
              <Fail>{act.error}</Fail>
              <Btn type="submit" className="primary" busy={act.busy || busy}>{busy ? '점검 중' : act.busy ? '올리는 중' : '점검 시작'}</Btn>
            </form>
          </Panel></div>
          <div className="s4"><Panel title="읽는 것과 하지 않는 것">
            <ul className="dos">
              <li>고른 폴더의 파일, Git 이력, 이미지의 모든 층을 읽습니다.</li>
              <li>Dockerfile, Compose, Terraform에 적힌 설정과 잠금 파일의 패키지 버전을 읽습니다.</li>
            </ul>
            <ul className="donts">
              <li>비밀값의 원문을 저장하지 않습니다. 이 프로젝트에서만 통하는 지문으로 바꿉니다.</li>
              <li>점검 중에는 네트워크를 쓰지 않습니다.</li>
              <li>코드를 실행하거나 빌드하지 않고, 의존성도 설치하지 않습니다.</li>
              <li>찾은 비밀번호나 키로 로그인해 보지 않습니다.</li>
              <li>폴더 밖을 가리키는 링크는 따라가지 않습니다.</li>
              <li>실제 서버나 클라우드 계정은 보지 않습니다. 배포된 모습은 3티어 비교에서 따로 봅니다.</li>
            </ul>
          </Panel></div>
        </div>)}
      <Panel title="점검 기록" flush>
        {runs && <Fail>{error}</Fail>}
        {!runs ? <Wait error={error} /> : !runs.length ? <Empty>아직 점검하지 않았습니다.</Empty> : (
          <ul className="runs">{runs.map(r => (
            <li key={r.id}>
              <div className="grow"><b><Time at={r.created_at} /></b> {[r.request.name ?? r.request.source, r.request.image].filter(Boolean).join(' + ')}
                {live(r) && <ol className="steps" aria-label="진행 상황">{Object.entries(r.progress).map(([k, v]) => <li key={k} data-state={v}>{sys.labels.areas[k] ?? k}: {v === 'running' ? '읽는 중' : sys.labels.scan[v] ?? v}</li>)}</ol>}
                {r.error && <Fail>{r.error}</Fail>}</div>
              <span className={`hn-badge ${r.status === 'ok' ? 'ok' : r.status === 'failed' ? 'err' : live(r) ? '' : 'warn'}`} role={live(r) ? 'status' : undefined}>{RUN_LABEL[r.status] ?? r.status}</span>
              {live(r) && canWrite && <Btn className="sm" onClick={() => act.run(async () => { await api('POST', `${base}/scans/${r.id}/cancel`); await reload() })}>취소</Btn>}
              {(r.status === 'ok' || r.status === 'partial') && <a className="hn-btn sm" href={to('results', { run: r.id })}>결과 보기</a>}
            </li>))}</ul>)}
      </Panel>
    </>
  )
}
