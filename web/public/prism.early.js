/* 앱(약 360KB)을 다 받아 읽기 전에 첫 화면의 자료부터 묻는다. 로그인한 적이 있는 창에서만 묻는다. 답은 src/api.ts가 한 번 쓰고 버린다. */
(() => {
  if (!document.cookie.includes('prism_csrf=')) return
  const [view, query] = location.hash.split('?'), p = view === '#/graph' && new URLSearchParams(query).get('p')
  const paths = ['/auth/me', '/projects', '/system', ...(/^[0-9a-f-]{36}$/.test(p) ? [`/projects/${p}/judgments`, `/projects/${p}/graph`] : [])]
  window.prismEarly = new Map(paths.map(x => [x, fetch(`/api${x}`, { credentials: 'same-origin' }).then(r => (r.ok ? r.json() : null)).catch(() => null)]))
})()
