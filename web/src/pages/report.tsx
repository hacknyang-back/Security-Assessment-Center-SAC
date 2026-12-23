import { Head, Note, Panel, useProject } from '../ui'
export default function Report() {
  const { base } = useProject()
  return (
    <>
      <Head title="보고서" lead="밖에 보내기 전에 아래 미리보기를 끝까지 읽으세요."><a className="hn-btn primary" href={`/api${base}/report?download=1`} download>HTML로 받기</a></Head>
      <Note>비밀값처럼 보이는 글자와 내부 경로는 가리고, 값의 지문도 넣지 않습니다. 프로젝트 이름, 서버 이름, 파일 이름, 사람이 적은 이유는 그대로 들어갑니다.</Note>
      <Panel title="미리보기" flush><iframe className="report" src={`/api${base}/report`} title="보고서 미리보기" sandbox="" /></Panel>
    </>
  )
}
