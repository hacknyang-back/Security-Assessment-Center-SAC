import { cloneElement, createContext, useCallback, useContext, useEffect, useId, useRef, useState, type FormEvent, type ReactElement, type ReactNode } from 'react'
import { api, take, type CheckState, type Me, type Project, type System } from './api'

// ---------------- 주소: #/화면?p=프로젝트&…
export type Route = { view: string; q: URLSearchParams }
export const readRoute = (): Route => {
  const [path, query] = location.hash.replace(/^#\/?/, '').split('?')
  return { view: path || 'projects', q: new URLSearchParams(query) }
}
export const link = (view: string, q: Record<string, string | undefined> = {}) => {
  const s = new URLSearchParams(Object.entries(q).filter((e): e is [string, string] => !!e[1])).toString()
  return `#/${view}${s ? `?${s}` : ''}`
}

type Ctx = { me: Me; sys: System; reloadSys: () => void; projects: Project[]; project: Project | null; reloadProjects: () => void; route: Route }
export const AppCtx = createContext<Ctx>(null as unknown as Ctx)
export const useApp = () => useContext(AppCtx)
/** 프로젝트 화면에서 쓰는 값. 쓸 수 있는지는 서버가 다시 검사한다. */
export const useProject = () => {
  const { project, route } = useApp()
  const p = project!
  return { p, base: `/projects/${p.id}`, canWrite: p.role === 'owner' && !p.archived, to: (view: string, q: Record<string, string | undefined> = {}) => link(view, { p: p.id, ...q }), q: route.q }
}

// ---------------- 읽기와 바꾸기
/** keep: 다시 읽다 실패해도 앞서 받은 것을 남긴다. 진행 중 조회가 한 번 끊겨도 화면과 쓰던 내용이 사라지지 않는다. 오류는 화면이 함께 보여야 한다. */
export function useData<T>(path: string | null, keep = false) {
  const [st, set] = useState<{ path: string | null; data?: T; error?: string }>(() => { const data = path ? take<T>(path) : undefined; return data === undefined ? { path: null } : { path, data } })
  const last = useRef(0), full = useRef(st.data !== undefined) // 미리 물은 답으로 시작했으면 처음 한 번은 다시 묻지 않는다
  const reload = useCallback(async () => {
    const n = ++last.current
    if (!path) return
    try {
      const data = await api<T>('GET', path)
      if (n === last.current) set({ path, data }) // 늦게 온 이전 응답은 버린다
    } catch (e) {
      if (n === last.current) set(old => ({ path, error: (e as Error).message, data: keep && old.path === path ? old.data : undefined }))
    }
  }, [path, keep])
  useEffect(() => { if (!full.current) void reload(); full.current = false; return () => { last.current++ } }, [reload])
  return st.path === path ? { data: st.data, error: st.error, reload } : { data: undefined, error: undefined, reload }
}
export function useAct() {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true); setError('')
    try { await fn(); return true } catch (e) { setError((e as Error).message); return false } finally { setBusy(false) }
  }
  return { busy, error, run }
}
export const submit = (fn: (f: FormData, form: HTMLFormElement) => void) => (e: FormEvent<HTMLFormElement>) => { e.preventDefault(); fn(new FormData(e.currentTarget, (e.nativeEvent as SubmitEvent).submitter), e.currentTarget) }

const FMT = new Intl.DateTimeFormat('ko-KR', { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false })
export const clock = (at: string) => { const t = new Date(at); return isNaN(+t) ? at : FMT.format(t) }
export const Time = ({ at }: { at?: string | null }) => (at ? <time dateTime={at} title={at}>{clock(at)}</time> : <>-</>)

// ---------------- 상태: 색, 글자, 모양을 함께 쓴다
type Shape = 'check' | 'alert' | 'half' | 'empty' | 'off' | 'redo' | 'moving'
const SHAPE: Record<string, [Shape, string]> = {
  PASS: ['check', 'ok'], FAIL: ['alert', 'err'], PARTIAL: ['half', 'warn'], NOT_TESTED: ['empty', 'mute'], NOT_APPLICABLE: ['off', 'mute'],
  ready: ['check', 'ok'], action: ['alert', 'err'], partial: ['half', 'warn'], progress: ['moving', 'warn'], unchecked: ['empty', 'mute'],
  problem: ['alert', 'err'], unknown: ['empty', 'warn'], ok: ['check', 'ok'], info: ['off', 'mute'], seen: ['check', 'ok'], pass: ['check', 'ok'], fail: ['alert', 'err'], not_reached: ['empty', 'mute'], risk: ['alert', 'err'], check: ['half', 'warn'],
}
export const toneOf = (state: string) => `tone-${SHAPE[state]?.[1] ?? 'mute'}`
const SHAPES: Record<Shape, ReactNode> = {
  check: <><circle cx="12" cy="12" r="10" fill="currentColor" /><path d="m7.5 12.3 3 3 6-6.4" fill="none" stroke="var(--hn-bg-panel)" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" /></>,
  alert: <><path d="M12 1.2 22.8 12 12 22.8 1.2 12z" fill="currentColor" /><path d="M12 6.8v6.4M12 16.6v.2" stroke="var(--hn-bg-panel)" strokeWidth="2.6" strokeLinecap="round" /></>,
  half: <><circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" strokeWidth="2.2" /><path d="M12 3a9 9 0 0 0 0 18z" fill="currentColor" /></>,
  empty: <circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" strokeWidth="2.2" strokeDasharray="3.6 3.4" />,
  off: <><rect x="3" y="3" width="18" height="18" rx="3" fill="none" stroke="currentColor" strokeWidth="2.2" /><path d="M8 12h8" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" /></>,
  redo: <path d="M19.8 9A8.6 8.6 0 1 0 20.6 13M20.6 3.6V9.2H15" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />,
  moving: <><circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" strokeWidth="2.2" /><path d="M8 12h7M12.4 8.8 15.6 12l-3.2 3.2" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" /></>,
}
export function Mark({ state, stale, size = 18 }: { state: string; stale?: boolean; size?: number }) {
  const [shape, tone] = stale ? (['redo', 'warn'] as const) : SHAPE[state] ?? SHAPE.NOT_TESTED
  return <svg className={`mark tone-${tone}`} viewBox="0 0 24 24" width={size} height={size} aria-hidden="true" data-shape={shape}>{SHAPES[shape]}</svg>
}
export function State({ state, stale }: { state: CheckState; stale?: boolean }) {
  const { sys } = useApp()
  const tone = stale ? 'warn' : SHAPE[state]?.[1]
  return <span className={`state tone-${tone}`}><Mark state={state} stale={stale} />{sys.labels.states[state]}{stale && ' · 재검토 필요'}</span>
}
export const Grade = ({ grade, target }: { grade?: string; target?: string }) => (
  <span className="grade" title="근거 등급과 본 대상">{grade}{target && target !== grade ? <> / {target}</> : null}</span>
)
const ITEM: Record<string, string> = { problem: '문제', unknown: '확인 못 함', ok: '확인', info: '사실', risk: '위험', check: '확인할 것', pass: '통과', fail: '통과 못 함', not_reached: '하지 않음' }
/** 본 것 한 줄. 모양과 색을 볼 수 없어도 상태를 글자로 알 수 있다. */
export const Seen = ({ state, children }: { state: string; children: ReactNode }) => (
  <li className="seen"><Mark state={state} size={16} /><span><span className={state === 'unknown' ? `area-word ${toneOf(state)}` : 'hn-sr'}>{ITEM[state]}: </span>{children}</span></li>
)
const FIND_TONE: Record<string, string> = { open: 'err', fp_review: 'warn', fixed: 'warn', accepted: 'warn', incomparable: 'warn', verified: 'ok' }
export const FindingState = ({ status, label }: { status: string; label: string }) => <span className={`hn-badge ${FIND_TONE[status] ?? ''}`}>{label}</span>

// ---------------- 틀
export const Head = ({ title, lead, children }: { title: string; lead?: ReactNode; children?: ReactNode }) => (
  <header className="hn-page-head"><div><h1 className="hn-h1">{title}</h1>{lead && <p className="hn-lead">{lead}</p>}</div>{children && <div className="acts">{children}</div>}</header>
)
export const Panel = ({ title, meta, children, flush, id }: { title: string; meta?: ReactNode; children: ReactNode; flush?: boolean; id?: string }) => (
  <section className="hn-panel" id={id} aria-label={title}><div className="hn-panel-head"><h3>{title}</h3>{meta && <div className="meta"><span>{meta}</span></div>}</div>{flush ? children : <div className="hn-panel-body">{children}</div>}</section>
)
export const Fail = ({ children }: { children?: ReactNode }) => (children ? <p className="note err" role="alert">{children}</p> : null)
export const Note = ({ tone = 'info', children }: { tone?: 'info' | 'warn' | 'ok'; children: ReactNode }) => <div className={`note ${tone}`}>{children}</div>
export const Wait = ({ error }: { error?: string }) => (error ? <Fail>{error}</Fail> : <p className="hn-empty" role="status">읽는 중</p>)
export const Empty = ({ children }: { children: ReactNode }) => <p className="hn-empty">{children}</p>
/** 이름은 label, 도움말은 설명으로 연결해 화면 낭독기가 둘을 구분하게 한다. */
export function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactElement<{ id?: string; 'aria-describedby'?: string }> }) {
  const id = useId()
  return <div className="field"><label htmlFor={id}>{label}</label>{cloneElement(children, { id, 'aria-describedby': hint ? `${id}h` : undefined })}{hint && <small id={`${id}h`}>{hint}</small>}</div>
}
export const Btn = ({ busy, children, ...p }: { busy?: boolean } & React.ButtonHTMLAttributes<HTMLButtonElement>) => (
  <button type="button" {...p} className={`hn-btn ${p.className ?? ''}`} disabled={busy || p.disabled}>{children}</button>
)
export const Seg = <T extends string>({ value, set, options, label }: { value: T; set: (v: T) => void; options: [T, string][]; label: string }) => (
  <div className="hn-seg" role="group" aria-label={label}>{options.map(([v, t]) => <button key={v} type="button" aria-pressed={v === value} onClick={() => set(v)}>{t}</button>)}</div>
)
export const ReadOnly = () => <Note>{useApp().project?.archived ? '보관한 프로젝트입니다. 다시 열어야 바꿀 수 있습니다.' : '읽기 전용 사용자입니다. 바꾸기는 소유자만 할 수 있습니다.'}</Note>

const shortOne = (v: string) => (/^sha256:/.test(v) ? v.slice(7, 19) : v)
export const imageText = (img: Scope0) => (!img ? '-' : typeof img === 'string' ? shortOne(img) : Object.entries(img).map(([k, v]) => `${k} ${shortOne(Array.isArray(v) ? v[0] : v)}`).join(', '))
type Scope0 = Record<string, string | string[]> | string | null | undefined
