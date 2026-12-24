import type { Judgment, Notice } from '../api'
import { Empty, Head, Mark, Note, Panel, toneOf, useData, useProject, Wait } from '../ui'
import { NoticeBox, Rail } from './judgment'

type TrustData = { areas: { key: string; name: string; state: string; label: string; note: string; need?: string; auto: boolean }[]; judgment: Judgment; run: string | null; notice: Notice | null; dismissed: number; statement: string }
const GO: Record<string, [string, Record<string, string>, string]> = {
  credential: ['judgment', {}, '판정 보기'], code: ['findings', {}, '발견 보기'], deps: ['findings', {}, '발견 보기'], container: ['findings', {}, '발견 보기'], cloud: ['findings', {}, '발견 보기'],
  deploy: ['graph', {}, '그래프에서 보기'], recheck: ['evidence', {}, '근거 넣기'], outside: ['outside', {}, '결과 확인하기'],
}
export default function Trust() {
  const { p, base, to } = useProject()
  const { data, error } = useData<TrustData>(`${base}/trust`)
  if (!data) return <Wait error={error} />
  return (
    <>
      <Head title="Trust Center" lead={data.statement} />
      {data.notice && <NoticeBox n={data.notice} />}
      {p.kind === 'lesson' && <Note>수업용 예제입니다. 모든 기록은 가상 진술이고, 점검으로 측정한 값이 아닙니다.</Note>}
      <Panel title="영역별 상태" flush>
        <ul className="areas">{data.areas.map(a => {
          const [view, q, text] = GO[a.key]
          const more = a.key === 'cloud' && p.kind !== 'lesson' && <a className="hn-btn sm" href={to('cloud')}>클라우드 자료 보기</a>
          return <li key={a.key}><Mark state={a.state} size={26} /><div className="grow"><b>{a.name}</b><span className={`area-state ${toneOf(a.state)}`}>{a.label}</span><p>{a.note}</p>{a.need && a.state !== 'ready' && <p className="need">풀리려면: {a.need}</p>}</div>
            <small>{a.auto ? '자동 판정' : a.key === 'outside' ? '그 도구의 말과 사람의 확인' : '열린 발견과 점검 범위로 계산'}</small><a className="hn-btn sm" href={to(view, q)}>{text}</a>{more}</li>
        })}</ul>
      </Panel>
      <Panel title="인증정보 조치" meta={<a href={to('judgment')}>자세히 보기</a>}>{data.judgment.undefined ? <Empty>{data.judgment.message} <a href={to('scope')}>범위 정하기</a></Empty> : <Rail j={data.judgment} />}</Panel>
      {data.dismissed > 0 && <p>오탐으로 처리한 발견 {data.dismissed}건은 세지 않았습니다. <a href={to('findings')}>이유와 처리자 보기</a></p>}
    </>
  )
}
