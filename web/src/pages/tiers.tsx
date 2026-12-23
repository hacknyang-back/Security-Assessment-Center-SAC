import { api } from '../api'
import { Btn, Empty, Fail, Head, Mark, Note, Panel, ReadOnly, Seen, submit, Time, toneOf, useAct, useData, useProject, Wait } from '../ui'

type Cell = { state: string; label: string; items: { state: string; text: string }[]; note: string; at: string | null; by: string | null; grade: string; target: string }
type Tier = { key: string; question: string; note: string; columns: Record<'declared' | 'external' | 'server', Cell>; differences: { level: string; text: string }[] }
type Link = { key: string; label: string; source: string; kind: string; guess: string | null; tier: string | null }
type Data = { environment: string; tiers: Tier[]; links: Link[]; saved: { at: string; by: string } | null; gap: boolean; private: boolean }

const COLUMNS = { declared: '선언', external: '외부에서 본 것', server: '서버에서 본 것' } as const
const KIND: Record<string, string> = { compose: 'Compose 서비스', sg: '보안 그룹', rds: '관리형 DB', dockerfile: 'Dockerfile', container: '컨테이너', server: '서버', gone: '사라짐' }
const TIER = [['web', 'web'], ['app', 'app'], ['db', 'db'], ['other', '비교하지 않음']]

function View({ name, c }: { name: string; c: Cell }) {
  return (
    <section className="tier-cell" data-state={c.state} aria-label={name}>
      <header><h4>{name}</h4><span className={`state ${toneOf(c.state)}`}><Mark state={c.state} />{c.label}</span></header>
      {c.items.length > 0 && <ul className="seen-list">{c.items.map((i, n) => <Seen key={n} state={i.state}>{i.text}</Seen>)}</ul>}
      {c.note && <p className="why">{c.note}</p>}
      {c.at && <small>{c.by}<br /><Time at={c.at} />, {c.grade}</small>}
    </section>
  )
}

function Links({ d, reload }: { d: Data; reload: () => Promise<void> }) {
  const { base, canWrite } = useProject()
  const act = useAct()
  const rows = [...d.links].sort((a, b) => +!!a.tier - +!!b.tier)
  const left = rows.filter(r => !r.tier).length
  return (
    <Panel title="무엇이 어느 계층인가요?" flush meta={d.saved ? <>{d.saved.by}, <Time at={d.saved.at} /> 저장</> : undefined}>
      {!rows.length ? <Empty>연결할 것이 아직 없습니다. 소스를 점검하거나 서버 자료를 올리면 여기에 나옵니다.</Empty> : (
        <form onSubmit={submit(f => act.run(async () => { await api('POST', `${base}/tiers`, { links: Object.fromEntries(f) }); await reload() }))} key={d.saved?.at}>
          <p className="pad">{left > 0 ? `${left}개는 아직 정하지 않아 비교에 들어가지 않습니다. 이름으로 짐작한 값을 골라 두었으니 확인하고 저장하세요.` : '모두 정했습니다. 바꾸면 비교도 바뀝니다.'}</p>
          <div className="hn-table-wrap tall"><table className="hn-table stack"><thead><tr><th>이름</th><th>종류</th><th>어디서</th><th>계층</th></tr></thead><tbody>{rows.map(r => (
            <tr key={r.key}><td data-label="이름"><b>{r.label}</b>{!r.tier && <span className="hn-badge warn">정하지 않음</span>}</td><td data-label="종류">{KIND[r.kind] ?? r.kind}</td><td data-label="어디서"><code>{r.source}</code></td>
              <td data-label="계층"><select className="hn-input" name={r.key} aria-label={`${r.label}의 계층`} defaultValue={r.tier ?? r.guess ?? ''} disabled={!canWrite}><option value="">정하지 않음</option>{TIER.map(([v, t]) => <option key={v} value={v}>{t}</option>)}</select></td></tr>))}</tbody></table></div>
          <div className="pad"><Fail>{act.error}</Fail>{canWrite ? <Btn type="submit" className="primary" busy={act.busy}>계층 저장</Btn> : <ReadOnly />}</div>
        </form>)}
    </Panel>
  )
}

export default function Tiers() {
  const { p, base, to } = useProject()
  const { data, error, reload } = useData<Data>(`${base}/tiers`)
  if (!data) return <Wait error={error} />
  return (
    <>
      <Head title="3티어 비교" lead="web, app, db마다 적힌 것, 밖에서 보이는 것, 서버에서 도는 것을 나란히 놓습니다. 셋은 서로 다른 사실이고, 다른 곳이 가장 중요한 발견입니다.">
        <a className="hn-btn" href={to('site')}>외부 확인</a><a className="hn-btn" href={to('hosts')}>서버 자료 넣기</a></Head>
      {p.kind === 'lesson' && <Note>수업용 예제는 실제 사이트와 서버를 다루지 않습니다.</Note>}
      {data.private && <Note tone="warn">외부 확인은 내부망에서 한 것입니다. 인터넷에서 보이는 모습과 다를 수 있습니다.</Note>}
      {data.gap && <Note tone="warn">세 자료를 본 시각이 하루 넘게 차이 납니다. 서로 다른 시점의 모습일 수 있습니다.</Note>}
      {data.tiers.map(t => (
        <Panel key={t.key} title={t.key} meta={t.question} flush>
          <div className="diffs">{t.differences.length ? <><h4>서로 다른 점</h4><ul className="seen-list">{t.differences.map((d, n) => <Seen key={n} state={d.level}>{d.text}</Seen>)}</ul></> : <p>{t.note}</p>}</div>
          <div className="tier">{(Object.keys(COLUMNS) as (keyof typeof COLUMNS)[]).map(k => <View key={k} name={COLUMNS[k]} c={t.columns[k]} />)}</div>
        </Panel>))}
      <Links d={data} reload={reload} />
    </>
  )
}
