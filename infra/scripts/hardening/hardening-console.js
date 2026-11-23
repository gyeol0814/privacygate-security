/* PrivacyGate 2차 보강 공격 시험 — 회원 화면 Console 에 붙여 넣는 코드 (enforce 에서 실행).
 * 시나리오 A(토큰 재사용)·B(동의 철회 후 접근)·C(파일 변조 후 다운로드). D·E·F 는 스크립트/기존 코드로 한다 (README.md).
 * 결과는 pg-evidence-scn<A|B|C>-<모드>.json 으로 내려받아지고 collect-hardening.sh 가 증거 폴더로 옮긴다.
 * 토큰 원문·쿠키·CSRF 값은 기록하지 않는다 (토큰은 앞 6자리 + 길이만).
 * 회원 화면: https://localhost:8090 (Funnel·lab 배포면 https://<이름>.<tailnet>.ts.net) 에 승인 자료를 받은 회원(member_001)으로 로그인.
 */
const PG = {
  me: async () => (await fetch('/api/me', {credentials: 'same-origin'})).json(),
  save: (name, obj) => { const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([JSON.stringify(obj, null, 2)], {type: 'application/json'})); a.download = name; a.click(); },
  sleep: ms => new Promise(ok => setTimeout(ok, ms)),
  mask: t => t ? `${t.slice(0, 6)}…(${t.length}자)` : null,
  deliveries: async () => (await (await fetch('/api/me/deliveries', {credentials: 'same-origin'})).json()).items || [],
  token: async (me, d) => {
    const r = await fetch(`/api/me/deliveries/${d.delivery_id}/download-token`, {method: 'POST', credentials: 'same-origin',
      headers: {'Content-Type': 'application/json', 'X-CSRF-Token': me.csrf_token}, body: '{}'});
    const body = await r.json().catch(() => ({}));
    return {status: r.status, token: body.token || null, required: body.required, error: r.ok ? null : body.error,
            trace_id: r.headers.get('X-Trace-Id')};
  },
  download: async (d, token, label) => {
    const r = await fetch(`/api/me/deliveries/${d.delivery_id}/download`, {credentials: 'same-origin',
      headers: token ? {'X-Download-Token': token} : {}});
    const buf = await r.arrayBuffer();
    let error = null; if (!r.ok) { try { error = JSON.parse(new TextDecoder().decode(buf)).error; } catch { error = {raw: r.status}; } }
    return {label, request: 'GET /api/me/deliveries/{delivery_id}/download', token: PG.mask(token), status: r.status,
            bytes: r.ok ? buf.byteLength : 0, error, trace_id: r.headers.get('X-Trace-Id'), at: new Date().toISOString()};
  },
  status: async () => (await (await fetch('/api/me/status', {credentials: 'same-origin'})).json().catch(() => ({}))),
};


/* ───────── 시나리오 A : 일회용 다운로드 토큰 재사용 (탈취·복제된 링크 재사용 가정) ─────────
 * 정상 다운로드 1번 → 같은 토큰 재사용 → (회원이 새로 받은 토큰도 함께 폐기됐는지) → 다시 받으면 정상.
 * REPLAYS=3 으로 바꾸면 60초 안 3번 → 계정 15분 자동 임시 잠금(대응)까지 보여 준다 (이후 B·C 는 잠금 해제 후 진행). */
(async (REPLAYS = 1) => {
  const me = await PG.me(); const d = (await PG.deliveries()).find(x => x.request_status === 'approved');
  if (!d) return console.error('승인된 제공 자료가 없습니다 (사전 준비 필요).');
  const steps = [];
  const t1 = await PG.token(me, d);
  steps.push(await PG.download(d, t1.token, '① 정상 다운로드 (대조군)'));
  const fresh = await PG.token(me, d);                                   // 정상 회원이 다시 받은 토큰
  for (let i = 0; i < REPLAYS; i++) {
    if (i) await PG.sleep(3500);
    steps.push(await PG.download(d, t1.token, `② 사용한 토큰 재사용 #${i + 1} (공격)`));
  }
  steps.push(await PG.download(d, fresh.token, '③ 공격 전에 받아 둔 새 토큰 (대응: 함께 폐기되어야 함)'));
  const t3 = await PG.token(me, d);
  steps.push(t3.status === 201 ? await PG.download(d, t3.token, '④ 버튼으로 다시 받기 (복구)')
                               : {label: '④ 버튼으로 다시 받기 (복구)', status: t3.status, error: t3.error, trace_id: t3.trace_id});
  const out = {scenario: 'A', title: '일회용 다운로드 토큰 재사용', gate_mode: me.gate_mode, actor: me.pseudo_id,
               started_at: steps[0].at, steps, account_status: (await PG.status()).status};
  PG.save(`pg-evidence-scnA-${me.gate_mode}.json`, out);
  console.table(steps.map(s => ({label: s.label, status: s.status, code: s.error?.code, trace_id: s.trace_id})));
  console.log('계정 상태:', out.account_status);
})();


/* ───────── 시나리오 B : 동의 철회 후 접근 ─────────
 * 사전: 자료 주인 회원(member_b) 탭 → "내 공개 범위 설정" 에서 해당 항목 동의를 철회한다 (화면 조작).
 * 그다음 이 코드를 받는 회원(member_001) 탭에서 실행: 토큰 발급·다운로드가 모두 거부되어야 한다 (consent_invalid 등). */
(async () => {
  const me = await PG.me(); const items = await PG.deliveries();
  const d = items.find(x => x.request_status !== 'revoked' && x.request_status !== 'expired');
  if (!d) return console.error('대상 제공 자료가 없습니다.');
  const issue = await PG.token(me, d);
  const steps = [{label: '① 토큰 발급 시도', request: 'POST /api/me/deliveries/{delivery_id}/download-token', status: issue.status,
                  error: issue.error, trace_id: issue.trace_id, at: new Date().toISOString()}];
  steps.push(await PG.download(d, issue.token, '② 다운로드 시도'));
  const out = {scenario: 'B', title: '동의 철회 후 접근', gate_mode: me.gate_mode, actor: me.pseudo_id,
               delivery_status_in_list: d.request_status, started_at: steps[0].at, steps};
  PG.save(`pg-evidence-scnB-${me.gate_mode}.json`, out);
  console.table(steps.map(s => ({label: s.label, status: s.status, code: s.error?.code, trace_id: s.trace_id})));
})();


/* ───────── 시나리오 C : 승인 파일 변조 후 다운로드 ─────────
 * 사전: Mac 에서 ./infra/scripts/hardening/file-tamper.sh tamper   (중계 저장소의 승인 파일 1바이트 변경)
 * 이 코드 실행 → 403(무결성 불일치) + 파일 격리. 이어서 file-tamper.sh restore 로 되돌려도 격리는 유지(두 번째 시도도 403).
 * 복구: file-tamper.sh release (저장소 해시가 승인 해시와 같은지 확인한 뒤 격리 해제) → 마지막 시도 200. */
(async (PHASE = 'tampered') => {   // 'tampered' → 'restored' → 'released' 순서로 세 번 실행
  const me = await PG.me(); const d = (await PG.deliveries()).find(x => x.request_status === 'approved');
  if (!d) return console.error('승인된 제공 자료가 없습니다.');
  const t = await PG.token(me, d);
  const step = t.status === 201 ? await PG.download(d, t.token, `다운로드 (${PHASE})`)
                                : {label: `토큰 발급 (${PHASE})`, status: t.status, error: t.error, trace_id: t.trace_id, at: new Date().toISOString()};
  const out = {scenario: 'C', title: '승인 파일 변조 후 다운로드', phase: PHASE, gate_mode: me.gate_mode, actor: me.pseudo_id,
               started_at: step.at, steps: [step]};
  PG.save(`pg-evidence-scnC-${PHASE}-${me.gate_mode}.json`, out);
  console.table([{phase: PHASE, status: step.status, code: step.error?.code, trace_id: step.trace_id}]);
})();
