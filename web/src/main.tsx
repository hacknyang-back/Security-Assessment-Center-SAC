import { Component, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { createRoot } from 'react-dom/client'
import { api, forget, setCsrf, settled, take, type Me, type Project, type System } from './api'
import { AppCtx, Btn, Fail, Field, link, readRoute, submit, useAct, Wait } from './ui'
import './prism.css'
import Ai from './pages/ai'
import Evidence from './pages/evidence'
import Findings from './pages/findings'
import Cloud from './pages/cloud'
import Hosts from './pages/hosts'
import Judgment from './pages/judgment'
import Outside from './pages/outside'
import Projects from './pages/projects'
import Report from './pages/report'
import Results from './pages/results'
import Scan from './pages/scan'
import Scope from './pages/scope'
import Settings from './pages/settings'
import Site from './pages/site'
import Tiers from './pages/tiers'
import Trust from './pages/trust'

type Load = () => Promise<{ default: React.ComponentType }>
/** 그 화면을 열 때만 받는 화면. React의 lazy와 Suspense는 '불러오는 중'을 한 번 보이면 다 받은 뒤에도 0.3초를 기다렸다가 그려서 쓰지 않는다. */
function later(load: Load) {
  let Page: React.ComponentType | undefined
  const get = () => load().then(m => { Page = m.default })
  return { get, Page: function Later() {
    const [state, setState] = useState<{ bad?: unknown }>({})
    useEffect(() => { if (!Page) get().then(() => setState({}), bad => setState({ bad })) }, [])
    if (state.bad) throw state.bad // 아래의 Safe가 받는다
    return Page ? <Page /> : <Wait />
  } }
}
const { get: loadGraph, Page: Graph } = later(() => import('./pages/graph'))
const { get: loadKnowledge, Page: Knowledge } = later(() => import('./pages/knowledge'))
/** 주소에 적힌 이름이 화면의 이름일 때만. #/constructor는 모든 객체에 있는 이름이라 그냥 찾으면 화면이 아닌 것이 나온다. */
const own = <T, >(o: Record<string, T>, k: string) => Object.hasOwn(o, k) ? o[k] : undefined
const first = own<() => Promise<void>>({ graph: loadGraph, knowledge: loadKnowledge }, readRoute().view)
const opening = first?.().catch(() => {}) ?? Promise.resolve() // 주소로 바로 연 화면
declare const HN: { createShell(el: HTMLElement, cfg: object): Shell; registerIcons(i: object): void; validateAdapter(cfg: object): string[] }
type Shell = { setNav(n: object[]): void; setActive(id: string): void; setTarget(t: object | null): void; setStatus(...n: unknown[]): void; destroy(): void }

HN.registerIcons({
  scan: ['M4 8V5a1 1 0 0 1 1-1h3', 'M16 4h3a1 1 0 0 1 1 1v3', 'M20 16v3a1 1 0 0 1-1 1h-3', 'M8 20H5a1 1 0 0 1-1-1v-3', 'M7 12h10'],
  graph: ['M6 8.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z', 'M18 14.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z', 'M6 20.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z', 'M8.3 7 15.7 11', 'M8.3 17 15.7 13'],
  target: ['M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z', 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z'],
  tiers: ['M4 4h16v4H4z', 'M4 10h16v4H4z', 'M4 16h16v4H4z', 'M9.5 4v16', 'M15 4v16'],
  site: ['M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z', 'M3 12h18', 'M12 3c3 3 3 15 0 18', 'M12 3c-3 3-3 15 0 18'],
  host: ['M4 5h16v6H4z', 'M4 13h16v6H4z', 'M7.5 8h.01', 'M7.5 16h.01'],
  cloud: ['M7.5 18.5a4 4 0 0 1-.6-7.95 5.5 5.5 0 0 1 10.6 1.05A3.5 3.5 0 0 1 17 18.5z'],
  book: ['M12 6.5C10 5 7 4.5 4 5v13c3-.5 6 0 8 1.5 2-1.5 5-2 8-1.5V5c-3-.5-6 0-8 1.5z', 'M12 6.5v13'],
  doc: ['M7 3h7l5 5v12a1 1 0 0 1-1 1H7a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z', 'M14 3v5h5', 'M9 13h6', 'M9 17h6'],
  import: ['M12 4v10', 'M8 10.5 12 14.5 16 10.5', 'M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3'],
  chat: ['M5 5h14a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1h-7l-4 4v-4H5a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1z', 'M8 9h8', 'M8 12h5'],
  folder: ['M4 19V6a1 1 0 0 1 1-1h4l2 2h8a1 1 0 0 1 1 1v11a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1z'],
})

const PAGES: Record<string, React.ComponentType> = {
  scan: Scan, results: Results, findings: Findings, scope: Scope, evidence: Evidence, trust: Trust, judgment: Judgment, graph: Graph, report: Report, tiers: Tiers, site: Site, hosts: Hosts, cloud: Cloud, outside: Outside, ai: Ai,
}
const FREE: Record<string, React.ComponentType> = { settings: Settings, knowledge: Knowledge } // 프로젝트를 고르지 않아도 여는 화면
const nav = (p?: string) => {
  const it = (id: string, label: string, icon: string) => ({ id, label, icon, href: link(id, { p }) })
  const work = [
    { id: 'g-scan', label: '점검', icon: 'scan', items: [it('scan', '점검하기', 'scan'), it('results', '점검 결과', 'chart'), it('findings', '발견과 조치', 'list'), it('outside', '다른 도구의 결과', 'import')] },
    { id: 'g-check', label: '조치 확인', icon: 'shield', items: [it('trust', 'Trust Center', 'shield'), it('scope', '검토 범위', 'target'), it('evidence', '근거', 'box'), it('judgment', '판정과 결정', 'check'), it('graph', '관계 그래프', 'graph'), it('report', '보고서', 'doc'), it('ai', 'AI 의견', 'chat')] },
    { id: 'g-live', label: '배포된 모습', icon: 'tiers', items: [it('tiers', '3티어 비교', 'tiers'), it('site', '사이트 외부 확인', 'site'), it('hosts', '서버 자료', 'host'), it('cloud', '클라우드 자료', 'cloud')] },
  ]
  return [...(p ? work : []), { id: 'g-learn', label: '배우기', icon: 'book', items: [it('knowledge', '취약점 지식센터', 'book')] }, { id: 'g-all', label: '관리', icon: 'settings', items: [it('projects', '프로젝트', 'folder'), it('settings', '설정', 'settings')] }]
}

function Login({ onIn }: { onIn: (me: Me) => void }) {
  const { busy, error, run } = useAct()
  return (
    <main className="login">
      <form className="hn-panel" onSubmit={submit(f => run(async () => {
        const r = await api('POST', '/auth/login', { username: f.get('u'), password: f.get('p') })
        setCsrf(r.csrf); onIn(r.user)
      }))}>
        <img src="/img/prism-176.png" alt="" width="72" height="72" />
        <h1 className="hn-h1">HackNyang SAC Prism</h1>
        <p>비밀번호를 지웠는데 왜 아직 위험한지, 고친 뒤 무엇을 다시 확인해야 하는지 보여 줍니다.</p>
        <Field label="사용자"><input className="hn-input" name="u" autoComplete="username" required autoFocus /></Field>
        <Field label="비밀번호"><input className="hn-input" name="p" type="password" autoComplete="current-password" required /></Field>
        <Fail>{error}</Fail>
        <Btn type="submit" className="primary" busy={busy}>로그인</Btn>
        <small>계정이 없으면 이 서버에서 <code>python -m prism setup --admin 이름</code>으로 최초 관리자를 만듭니다.</small>
      </form>
    </main>
  )
}

/** 자료 하나가 이상해서 한 화면을 그리지 못해도 메뉴와 다른 화면은 남긴다. */
class Safe extends Component<{ children: ReactNode }, { bad?: boolean }> {
  state = { bad: false }
  static getDerivedStateFromError = () => ({ bad: true })
  render() { return this.state.bad ? <Fail>이 화면을 그리지 못했습니다. 자료에 예상하지 못한 값이 있습니다. 다른 화면은 계속 쓸 수 있습니다.</Fail> : this.props.children }
}

function App({ me, onOut }: { me: Me; onOut: () => void }) {
  const [route, setRoute] = useState(readRoute)
  const [projects, setProjects] = useState(() => take<Project[]>('/projects'))
  const [sys, setSys] = useState(() => take<System>('/system'))
  const [error, setError] = useState('')
  const mount = useRef<HTMLDivElement>(null)
  const shell = useRef<Shell>(null)
  const [main] = useState(() => document.createElement('main'))
  const reloadProjects = useCallback(() => { api<Project[]>('GET', '/projects').then(setProjects, e => setError(e.message)) }, [])
  const reloadSys = useCallback(() => { api<System>('GET', '/system').then(setSys, e => setError(e.message)) }, [])
  useEffect(() => { if (!projects) reloadProjects(); if (!sys) reloadSys() }, []) // 처음 한 번
  useEffect(() => {
    const on = () => { setRoute(readRoute()); main.scrollTo(0, 0) }
    addEventListener('hashchange', on)
    return () => removeEventListener('hashchange', on)
  }, [main])
  useEffect(() => { // 공통 틀은 한 번만 만들고, 본문(main)은 React가 그린다
    const cfg = {
      brand: { name: 'SAC Prism', href: '#/projects', mascot: { src: '/img/prism-96.png', alt: '프리즘' } }, nav: nav(project?.id), routing: 'hash', storagePrefix: 'sac-prism', main,
      user: { name: me.name, onLogout: () => { void api('POST', '/auth/logout').finally(onOut) } },
    }
    shell.current = HN.createShell(mount.current!, cfg)
    return () => { shell.current?.destroy(); shell.current = null }
  }, [main, me, onOut])

  const wanted = route.q.get('p') ?? localStorage.getItem('sac-prism.project')
  const project = projects?.find(p => p.id === wanted) ?? null
  useEffect(() => {
    if (!projects) return
    if (project) localStorage.setItem('sac-prism.project', project.id)
    shell.current?.setNav(nav(project?.id))
    shell.current?.setActive(readRoute().view) // 주소로 바로 열면 메뉴가 나중에 생겨 지금 화면을 표시하지 못한다
    shell.current?.setTarget(project ? {
      name: project.name, icon: 'folder', note: `${project.kind === 'lesson' ? '수업용 예제' : project.environment}${project.archived ? ', 보관됨' : ''}`,
      onOpen: () => { location.hash = link('projects') },
    } : null)
  }, [projects, project])

  const ctx = useMemo(() => ({ me, sys: sys!, reloadSys, projects: projects ?? [], project, reloadProjects, route }), [me, sys, reloadSys, projects, project, reloadProjects, route])
  const Page = own(FREE, route.view) ?? (project && own(PAGES, route.view) || Projects)
  useEffect(() => { document.title = `${project && Page !== Projects ? `${project.name} · ` : ''}SAC Prism` }, [project, Page])
  return (
    <>
      <div ref={mount} />
      {createPortal(sys && projects ? <AppCtx value={ctx}><Safe key={`${route.view}:${project?.id}`}><Page /></Safe></AppCtx> : <Wait error={error} />, main)}
    </>
  )
}

function Root() {
  const [me, setMe] = useState<Me | null>()
  const out = useCallback(() => { forget(); setMe(null) }, [])
  useEffect(() => {
    addEventListener('prism:signedout', out)
    // 틀, 메뉴, 화면을 차례로 세 번 그리지 않고 한 번에 그린다
    api('GET', '/auth/me').then(async r => { setCsrf(r.csrf ?? ''); await settled(opening); setMe(r.user) }, out)
    return () => removeEventListener('prism:signedout', out)
  }, [out])
  return me === undefined ? null : me ? <App me={me} onOut={out} /> : <Login onIn={setMe} />
}
createRoot(document.getElementById('app')!).render(<Root />)
