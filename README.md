# 한자집중반 주간 시험

매주 과제의 한자와 단어를 시험 보는 웹페이지입니다. 80점 이상이면 PASS입니다.

- `index.html`: 시험 페이지
- `data/index.json`, `data/wN.json`: 주차 목록과 주차별 과제
- `files/`: 교정한 과제 PDF와 쪽 이미지
- `config.js`: Supabase 주소와 게시용 키
- `supabase/schema.sql`: 데이터베이스 표와 접근 규칙
- `.github/workflows/keepalive.yml`: 무료 Supabase가 멈추지 않게 이틀마다 확인

## 새 주차 추가

`data/wN.json`과 `files/wN.pdf`, `files/wN-1.png` 등을 넣고 `data/index.json`에 주차 번호를 더합니다.

## 공개 범위

응시 여부와 점수는 로그인한 사람끼리 보이고, 문항별 답안은 본인과 관리자만 볼 수 있습니다. 가입에는 가입 코드가 필요합니다. 가입 코드와 응시 기록은 이 저장소에 없습니다.
