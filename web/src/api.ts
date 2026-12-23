// 서버와 주고받는 것. 판정은 모두 서버가 한다. 화면에는 판정식이 없다.
export type CheckState = 'PASS' | 'FAIL' | 'PARTIAL' | 'NOT_TESTED' | 'NOT_APPLICABLE'
export type Check = { state: CheckState; reason: string; need?: string; evidence: string[]; stale: boolean; covered?: string; limits?: string }
export type Dismissal = { id: string; secret: string; reason: string; by: string; at: string; critical: boolean; effective: boolean; note: string; reviewed_by?: string }
export type Judgment = {
  rule: string; scope: string | null; scope_label?: string; as_of: string; checks: Record<string, Check>; conflict: boolean; conflicts: string[]
  invalid: { id: string; reason: string }[]; excluded: { id: string; reason: string }[]; eligible: boolean; outcome: string
  dismissed?: number; dismissals?: Dismissal[]; undefined?: boolean; message?: string; unique?: number; notice?: Notice | null
}
export type Notice = { message: string; approved_by: string; approved_at: string; judgment_id: number; affected: string[]; kept: string[] }
export type Scope = {
  rev: string; commit: string | null; image: Record<string, string | string[]> | string | null; image_label: string | null; instances: string[]
  environment: string; not_applicable: Record<string, { reason: string; by: string }>; created_at: string; note?: string | null
}
export type Project = { id: string; name: string; kind: 'real' | 'lesson'; rule: string; environment: string; role: 'owner' | 'viewer'; archived: boolean; created_at: string; scope: Scope | null }
export type Area = { status: string; label: string; status_label: string; tool?: string; version?: string; reason?: string; db?: { updated_at?: string } }
export type Run = {
  id: string; status: string; created_at: string; finished_at: string | null; error: string | null; progress: Record<string, string>
  request: { source?: string; name?: string; image?: string }; areas?: Record<string, Area>
  input?: { commit?: string; image?: { name: string; ids: Record<string, string | string[]> } | null }
}
export type Finding = {
  id: number; tool: string; rule: string; area: string; area_label: string; category: string; severity: string; severity_raw?: string; file?: string; line?: number
  commit?: string; layer?: number; step?: string; package?: string; installed?: string; fixed?: string; title?: string; message?: string; resource?: string
  critical?: boolean; secret: string | null; status: string; status_label: string; status_reason?: string; status_by?: string; status_at?: string
  accept_until?: string; grade_label: string; target_label: string; class: number; class_label: string; explain: Explain; learn: Learn | null
}
/** 발견의 CVE에 이어진 지식센터 카드. core 해설 카드, kev 기본 카드, related 해설 카드에서 함께 다룬 CVE */
export type Learn = { cve: string; kind: 'core' | 'kev' | 'related'; card: string | null; name: string; exploited: boolean; ransomware: boolean }
export type Explain = { why: string; fix: string; recheck: string }
export type Labels = Record<'areas' | 'scan' | 'checks' | 'states' | 'finding' | 'kinds' | 'trust', Record<string, string>>
export type Tool = { name: string; version: string; status: string; size_mb?: number; reason?: string }
export type System = {
  version: string; labels: Labels; allowed_roots: string[]; data_dir?: string; install_need_mb: number
  tools: { tools: Tool[]; db: { status: string; updated_at?: string; age_days?: number; reason?: string }; disk_free_mb: number }
}
export type Me = { name: string; admin: boolean }

let csrf = ''
export const setCsrf = (v: string) => { csrf = v }

export async function api<T = any>(method: string, path: string, body?: unknown): Promise<T> {
  const form = body instanceof FormData
  let res: Response
  try {
    res = await fetch(`/api${path}`, {
      method, credentials: 'same-origin', body: form ? body : body === undefined ? undefined : JSON.stringify(body),
      headers: { ...(method === 'GET' ? {} : { 'X-CSRF-Token': csrf }), ...(form || body === undefined ? {} : { 'Content-Type': 'application/json' }) },
    })
  } catch {
    throw new Error('Prism 서버에 연결하지 못했습니다. 서버가 켜져 있는지 확인하세요(python -m prism status)')
  }
  const data = await res.json().catch(() => null)
  if (res.ok) return data as T
  if (res.status === 401 && path !== '/auth/login') dispatchEvent(new Event('prism:signedout'))
  const d = data?.detail
  throw new Error(typeof d === 'string' ? d : Array.isArray(d) ? d.map((x: any) => `${x.loc?.at(-1)}: ${x.msg}`).join(', ') : `요청 실패(${res.status})`)
}
export const formOf = (o: Record<string, string | Blob | null | undefined>) => {
  const f = new FormData()
  for (const [k, v] of Object.entries(o)) if (v) f.append(k, v)
  return f
}
