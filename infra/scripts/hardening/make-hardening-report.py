"""2차 보강 공격 시험(A~F) 증거 폴더를 읽어 '차단·탐지·대응·복구' 표(hardening-report.md)를 만든다 (표준 라이브러리만).
   python3 infra/scripts/hardening/make-hardening-report.py evidence/<시각>-hardening
판정은 응답·DB 상태·검사 결과로 한다. Wazuh 경보는 '탐지' 열의 증거이며 차단 판정에 쓰지 않는다.
"""
import csv
import json
import sys
from collections import Counter
from pathlib import Path


def load(p):
    try:
        return json.loads(p.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None


def rows(p):
    try:
        with p.open(encoding='utf-8') as f:
            return [r for r in csv.DictReader(f) if not r.get('error')]
    except OSError:
        return []


def jsonl(p):
    out = []
    try:
        for line in p.read_text(encoding='utf-8').splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    except OSError:
        pass
    return out


def text(p):
    try:
        return p.read_text(encoding='utf-8', errors='replace')
    except OSError:
        return ''


def steps_cell(doc):
    if not doc:
        return '기록 없음'
    return ' → '.join(f"{s.get('status')}" + (f"({s['error'].get('code')})" if isinstance(s.get('error'), dict) and s['error'].get('code') else '')
                      for s in doc.get('steps', []))


def main(folder):
    d = Path(folder)
    alerts = [a for a in jsonl(d / 'wazuh-alerts.jsonl') if 'rule_id' in a]
    werr = next((a['error'] for a in jsonl(d / 'wazuh-alerts.jsonl') if 'error' in a), None)
    rule = Counter(a['rule_id'] for a in alerts)
    reasons = Counter((r['result'], r['reason']) for r in rows(d / 'audit-transfer.csv') + rows(d / 'audit-internal.csv'))
    actions = Counter(e.get('action') for e in jsonl(d / 'audit-json.jsonl'))
    incidents = rows(d / 'security-incidents.csv')
    locks = rows(d / 'account-locks.csv')
    acts = rows(d / 'incident-actions.csv')

    def w(*ids):
        if werr:
            return f'Wazuh: {werr}'
        got = [f'{i}×{rule[i]}' for i in ids if rule[i]]
        return ', '.join(got) if got else f"없음 (기대 {', '.join(ids)})"

    def inc(kind):
        xs = [r for r in incidents if r['kind'] == kind]
        if not xs:
            return '사건 없음'
        r = xs[-1]
        return f"사건 {kind} {r['occurrences']}회" + (', 자동 잠금' if r.get('auto_locked_until') else '')

    a = load(d / 'pg-evidence-scnA-enforce.json')
    b = load(d / 'pg-evidence-scnB-enforce.json')
    c = {ph: load(d / f'pg-evidence-scnC-{ph}-enforce.json') for ph in ('tampered', 'restored', 'released')}
    f1, f2 = load(d / 'pg-evidence-attack1-enforce.json'), load(d / 'pg-evidence-attack2-enforce.json')
    dtxt, etxt = text(d / 'scnD-mtls-check.txt'), text(d / 'scnE-audit-tamper.txt')

    a_steps = (a or {}).get('steps', [])
    a_block = bool(a_steps) and all(s['status'] == 403 for s in a_steps if '재사용' in s['label'])
    c_block = all((c[p] or {}).get('steps', [{}])[0].get('status') == 403 for p in ('tampered', 'restored') if c[p])
    d_ok = '결과: 정상' in dtxt
    e2, e3 = etxt.split('== E-2')[-1].split('== E-3')[0] if 'E-2' in etxt else '', etxt.split('== E-3')[-1] if 'E-3' in etxt else ''
    e_ok = '[손상]' in e2 and '[앵커 불일치]' in e3

    table = [
        ('A 토큰 재사용', steps_cell(a),
         w('100173', '100154', '100150'),
         f"{inc('download_token_misuse')}; 토큰 폐기 {actions.get('security.token_containment', 0)}회",
         '다운로드 버튼으로 새 토큰 (④ ' + str(a_steps[-1]['status'] if a_steps else '-') + ')',
         '차단' if a_block else '확인 필요'),
        ('B 동의 철회 후 접근', steps_cell(b), w('100170'),
         '거부 + 감사 기록 (' + ', '.join(f'{r}×{n}' for (res, r), n in reasons.items()
                                    if res == 'deny' and r and ('consent' in r or 'grant' in r)) + ')',
         '주인 회원 재동의 → 상담 직원 재승인 요청 → 승인자 승인',
         '차단' if b and all(s['status'] in (403, 404) for s in b.get('steps', [])) else '확인 필요'),
        ('C 파일 변조 후 다운로드', ' / '.join(f"{p}:{steps_cell(c[p])}" for p in c if c[p]) or '기록 없음',
         w('100120', '100121'),
         f"파일 격리 {actions.get('security.file_quarantine', 0)}회 (export_banned)",
         '해시 일치 확인 후 격리 해제 (released ' + str(((c['released'] or {}).get('steps') or [{}])[0].get('status', '-')) + ')',
         '차단' if c_block and c['tampered'] else '확인 필요'),
        ('D 유효하지 않은·다른 서비스 인증서', f"OK {dtxt.count('  OK ')} / NG {dtxt.count('  NG ')}" if dtxt else '기록 없음',
         w('100178'), 'TLS 핸드셰이크 차단 · 경로 403 + 감사 기록',
         '인증서 교체: mtls-certs.sh rotate → 재시작', '차단' if d_ok else '확인 필요'),
        ('E 감사 로그 위조', ('E-2 체인 손상 탐지 · ' if '[손상]' in e2 else '') + ('E-3 재계산 위조: 체인만 통과 → 앵커 불일치 탐지' if '[앵커 불일치]' in e3 else '') or '기록 없음',
         w('100160', '100162'), '검사 결과를 감사 기록으로 남김 (앵커는 수정·삭제 불가)',
         'Wazuh 사본·DB audit_log 와 대조해 원본 복원', '탐지' if e_ok else '확인 필요'),
        ('F 기존 공격 ①② (enforce)',
         '①' + ','.join(str(x['status']) for x in (f1 or {}).get('attempts', [])) + ' ②' + str(((f2 or {}).get('attack') or {}).get('status', '-')),
         w('100110', '100112', '100150', '100111'),
         f"{inc('unauthorized_export')}; {inc('approval_mismatch')}; 조치 {len(acts)}건",
         '임시 잠금 15분 자동 해제 / 총관리자 해제·복구', '차단' if f1 and all(x['status'] == 403 for x in f1.get('attempts', [])) else '확인 필요'),
    ]
    modes = text(d / 'modes.txt').strip().replace('\n', ' · ')
    lines = ['# PrivacyGate 2차 보강 공격 시험 결과 (차단·탐지·대응·복구)', '',
             f'- 증거 폴더: `{folder}`', f'- 실행 상태: {modes}', f"- 기준 시각: {text(d / 'since.txt').strip()}",
             '- 모든 데이터는 합성 데이터다. 판정은 응답·DB 상태·검사 결과로 하고, Wazuh 는 탐지 증거로만 쓴다.', '',
             '| 시나리오 | 차단 (응답) | 탐지 (Wazuh) | 대응 | 복구 | 판정 |', '|---|---|---|---|---|---|']
    lines += [f'| {" | ".join(str(x).replace("|", "/") for x in row)} |' for row in table]
    lock_text = ', '.join('%s(%s)' % (r['pseudo_id'], r['reason']) for r in locks) or '없음'
    lines += ['', f"- 자동 잠금 기록: {lock_text}",
              f"- 실제 감사 파일 체인·앵커: {'문제 발견' if '[손상]' in text(d / 'audit-chain.txt') or '[앵커 불일치]' in text(d / 'audit-chain.txt') else '정상' if '[정상]' in text(d / 'audit-chain.txt') else '기록 없음'}", '']
    report = '\n'.join(lines)
    (d / 'hardening-report.md').write_text(report, encoding='utf-8')
    print(report)
    print(f"\n저장: {d / 'hardening-report.md'}")


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
