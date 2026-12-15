#!/usr/bin/env python3
"""r100 documentation audit — programmatic consistency checks (docs <-> disk <-> src).

Usage: python3 server/opnames/audit_docs.py   (any cwd; paths self-locate)

Checks (exit 1 on any FAIL):
  1. MD TOC anchors <-> GitHub slugs of headers (r58 algorithm), 15 linked entries.
  2. Appendix C idempotency: run generate_appendix_c.py, require git-diff clean
     afterwards (C.3 stats always re-derived from src -> drift like r93's missed
     regen "sent 70 -> 71" is caught by the dirty diff).
  3. C.2 table row count in MD == C.3 claimed rows.
  4. package.json smoke chain (15 npm-run entries) <-> each script's TS file exists.
  5. package.json soak chain == the soak-*.py files on disk minus standalone; bench == bench.py.
  6. server/README "## Live E2E" code block: every `python3 X.py` / `npm run Y`
     references an existing file / script.
  7. Status header triple: MD 實作狀態（rNN） == server/README 狀態（rNN） ==
     README 現況（rNN）.
  8. OPERATIONS.md env table == config.ts env() calls (r116; single source).
  9. db/schema.sql table set == contract (15 seed + 4 upgrade) AND store.ts
     IF-NOT-EXISTS DDL mirrors the upgrade set (r176; v3->v6 chronology).
  10. Golden vector contract: reference/codec_golden.json (TCP 9+9 wires + 24B
      handshake) AND reference/p2p_golden.json (9 fixtures, 0xD1 tag self-consistent)
      both exist, parse, and are referenced by both selftests + the MD (r179).
  11. Naming coverage contract (r186): every appendix-C authority op (curated.CUR)
      exists in the fsdissect naming registry opreg.json (+ the eight 6741-subkind
      rows 0-7) — tool naming registry must never drift behind the authority again.
"""
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..'))
MD = os.path.join(REPO, 'FREESTYLE_PACKET_PROTOCOL.md')
README = os.path.join(REPO, 'README.md')
SREADME = os.path.join(REPO, 'server', 'README.md')
PKG = os.path.join(REPO, 'server', 'package.json')

failures = 0


def check(cond, msg):
    global failures
    print(('ok: ' if cond else 'FAIL: ') + msg, flush=True)
    if not cond:
        failures += 1
    return bool(cond)


def gh_slug(header):
    """GitHub anchor slug: lowercase, drop non-word/space/hyphen, spaces -> '-'."""
    s = header.strip().lower()
    s = re.sub(r'[^\w\- ]', '', s)
    return s.replace(' ', '-')


def main():
    md = open(MD, encoding='utf-8').read()

    # ── 1. TOC anchors ──────────────────────────────────────────────────────
    toc_zone = md[md.index('## 目錄'):]
    toc_zone = toc_zone[:toc_zone.index('\n## ')]
    anchors = re.findall(r'\]\(#([^)]+)\)', toc_zone)
    headers = re.findall(r'^#{1,6} (.+)$', md, re.M)
    slugs = {}
    for h in headers:                       # GitHub dedup: -1, -2 … (unused here)
        slugs.setdefault(gh_slug(h), h)
    bad = [a for a in anchors if a not in slugs]
    check(not bad and len(anchors) == 15,
          f'1. TOC {len(anchors)} 錨點全數命中 GitHub slug（15/15）{"" if not bad else " bad=" + str(bad)}')

    # ── 2. Appendix C idempotency (regen -> byte-identical) ─────────────────
    gen = os.path.join(HERE, 'generate_appendix_c.py')
    before = open(MD, 'rb').read()
    r = subprocess.run([sys.executable, gen], capture_output=True, text=True, cwd=REPO)
    after = open(MD, 'rb').read()
    stats = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr.strip()
    ok_run = r.returncode == 0 and 'OK: appendix C regenerated' in r.stdout
    check(ok_run, f'2a. 附錄 C 產生器重生成成功（{stats}）')
    # r169 修復：舊實作用 `git diff --quiet` 檢「重生成零 diff」——語義錯誤：
    # worktree vs index 的 diff 會把 mid-round 未 commit 的 MD 編輯誤判為漂移
    # （歷史 workaround＝「audit 回填前 1 FAIL 預期」）。正確語義＝regen 冪等：
    # 前後位元組一致（與 git 狀態無關，mid-round 亦有效）。
    check(before == after,
          '2b. 重生成冪等（regen 前後 MD 位元組一致——r169 修復：舊 git diff 語義誤傷未 commit 編輯）')

    # ── 3. C.2 rows == C.3 claim ────────────────────────────────────────────
    c2 = md[md.index('### C.2'):md.index('### C.3')]
    rows = [l for l in c2.splitlines() if l.startswith('|') and '---' not in l]
    rows = [l for l in rows[1:]]            # drop table header row
    m = re.search(r'C\.2 行數：\*\*(\d+)\*\*', md)
    check(m and len(rows) == int(m.group(1)),
          f'3. C.2 實際 {len(rows)} rows == C.3 宣稱 {m.group(1) if m else "?"}')

    # ── 4. smoke chain <-> TS files ─────────────────────────────────────────
    pkg = json.load(open(PKG, encoding='utf-8'))
    smoke = pkg['scripts']['smoke']
    refs = re.findall(r'npm run ([\w-]+)', smoke)
    missing = []
    for name in refs:
        sc = pkg['scripts'].get(name, '')
        for f in re.findall(r'(?:node --experimental-strip-types|bun \.\/|bun )([\w/.-]+\.ts)', sc):
            if not os.path.exists(os.path.join(REPO, 'server', f)):
                missing.append(f)
    check(len(refs) == 15 and not missing,
          f'4. smoke 鏈 {len(refs)} 套全數存在（{"" if not missing else "missing=" + str(missing)}）')

    # ── 5. soak chain == disk; bench ────────────────────────────────────────
    soak = re.findall(r'python3 (soak-[\w-]+\.py)', pkg['scripts']['soak'])
    disk = sorted(f for f in os.listdir(os.path.join(REPO, 'server'))
                  if f.startswith('soak-') and f.endswith('.py'))
    # soak-endurance.py is a documented STANDALONE gate (10 min; npm run
    # soak:endurance) — deliberately not in the fast chain (MD row 155).
    standalone = {'soak-endurance.py'}
    check(sorted(set(soak)) == [f for f in disk if f not in standalone]
          and len(set(soak)) == 30 and len(soak) == 45,
          f'5. soak 鏈 {len(soak)} 段（{len(set(soak))} 支；frag/aux/longlife/room/ghostchurn/match/auth/p2pobs/social/replay/hsweep/chat/tournament/promote/lobbycast x2＝node+bun 雙變體 r126-r152）'
          f' == 磁碟 {len(disk) - len(standalone)} 支'
          f'（standalone 排除：{", ".join(sorted(standalone))}）')
    check(os.path.exists(os.path.join(REPO, 'server', 'bench.py'))
          and 'bench.py' in pkg['scripts'].get('bench', ''),
          '5b. bench.py 存在且 npm run bench 指向它')

    # ── 6. server/README Live E2E block <-> disk ────────────────────────────
    sr = open(SREADME, encoding='utf-8').read()
    zone = sr[sr.index('## Live E2E'):]
    zone = zone[:zone.index('```', zone.index('```') + 3) + 4]
    cmds = re.findall(r'python3 ([\w.-]+\.py)', zone)
    nps = re.findall(r'npm run ([\w-]+)', zone)
    missf = [c for c in cmds if not os.path.exists(os.path.join(REPO, 'server', c))]
    missn = [n for n in nps if n not in pkg['scripts']]
    check(not missf and not missn,
          f'6. server/README Live E2E 區塊 {len(cmds)} py＋{len(nps)} npm 引用全數存在'
          f'{"" if not (missf or missn) else " miss=" + str(missf + missn)}')

    # ── 7. status header triple ──────────────────────────────────────────────
    m_md = re.search(r'實作狀態（r(\d+)）', md)
    m_sr = re.search(r'## 狀態（r(\d+)）', sr)
    m_r = re.search(r'## 現況（r(\d+)）', open(README, encoding='utf-8').read())
    trips = (m_md.group(1) if m_md else '?', m_sr.group(1) if m_sr else '?',
             m_r.group(1) if m_r else '?')
    check(len(set(trips)) == 1 and trips[0] != '?',
          f'7. 狀態三頭一致 r{trips[0]}（MD/server README/README＝{"/".join(trips)}）')

    # 8. OPERATIONS.md env 表 == config.ts env 單一來源（r116 機器同步；漂移即 FAIL）
    cfg_src = open(os.path.join(REPO, 'server', 'src', 'config.ts'), encoding='utf-8').read()
    envs_cfg = sorted(set(re.findall(r"env\('([A-Z0-9_]+)'\)", cfg_src)))
    ops = open(os.path.join(REPO, 'server', 'OPERATIONS.md'), encoding='utf-8').read()
    envs_doc = sorted(set(re.findall(r"^\| `([A-Z0-9_]+)`", ops, re.M)))
    check(envs_cfg == envs_doc and len(envs_cfg) == 9,
          f'8. OPERATIONS.md env 表 {len(envs_doc)} 項 == config.ts env {len(envs_cfg)} 項'
          f'（{", ".join(envs_cfg)}）')

    # ── 9. schema.sql 表集合 == store.ts 升級 DDL 鏡像（r176；v3→v6 版序契約） ──
    schema = open(os.path.join(REPO, 'server', 'db', 'schema.sql'), encoding='utf-8').read()
    sch_all = re.findall(r'CREATE TABLE (?:IF NOT EXISTS )?(\w+)', schema)
    sch_up = set(re.findall(r'CREATE TABLE IF NOT EXISTS (\w+)', schema))
    store_ts = open(os.path.join(REPO, 'server', 'src', 'state', 'store.ts'),
                    encoding='utf-8').read()
    st_up = set(re.findall(r'CREATE TABLE IF NOT EXISTS (\w+)', store_ts))
    expected_seed = {'accounts', 'servers', 'characters', 'items', 'rooms', 'room_members',
                     'friends', 'friend_ranges', 'clubs', 'club_members', 'mails',
                     'channels', 'quest_progress', 'match_results', 'sessions'}
    expected_up = {'friend_edges', 'err_reports', 'anticheat_reports', 'tournament_teams'}
    check(set(sch_all) == expected_seed | expected_up and len(sch_all) == len(set(sch_all)) == 19
          and sch_up == expected_up and st_up == expected_up,
          f'9. schema.sql {len(set(sch_all))} 表（seed {len(expected_seed)}＋升級 {len(expected_up)}）'
          f'== 契約集合且 store.ts 升級 DDL 鏡像一致（v6 版序；r176）')

    # ── 10. golden 向量契約（r179；TCP codec_golden.json＋P2P p2p_golden.json）──
    ref = os.path.join(REPO, 'reference')
    gold_tcp = json.load(open(os.path.join(ref, 'codec_golden.json'), encoding='utf-8'))
    gold_p2p = json.load(open(os.path.join(ref, 'p2p_golden.json'), encoding='utf-8'))
    tcp_ok = (len(gold_tcp.get('c2s', [])) == 9 and len(gold_tcp.get('s2c', [])) == 9
              and all({'op', 'len', 'payload_hex', 'wire_hex'} <= set(v) for v in gold_tcp['c2s'] + gold_tcp['s2c'])
              and len(gold_tcp.get('handshake_1497_hex', '')) == 48
              and gold_tcp.get('meta', {}).get('fuzz_n') == 400
              and len(gold_tcp.get('meta', {}).get('fuzz_wire_sha256', '')) == 64
              and len(gold_tcp.get('meta', {}).get('fuzz_lens', [])) == 10)
    p2p_ok = (len(gold_p2p.get('fixtures', [])) == 9
              and all({'packet_num', 'payload_hex', 'inner_hex', 'dgram_hex'} <= set(f) for f in gold_p2p['fixtures'])
              and all(f['dgram_hex'][:2] == 'd1' and f['dgram_hex'][2:] == f['inner_hex']
                      for f in gold_p2p['fixtures'])
              and gold_p2p.get('meta', {}).get('fuzz_n') == 300
              and len(gold_p2p.get('meta', {}).get('fuzz_inner_sha256', '')) == 64
              and len(gold_p2p.get('meta', {}).get('fuzz_lens', [])) == 10
              and len(gold_p2p.get('meta', {}).get('fuzz_pns', [])) == 9)
    self_ts = open(os.path.join(REPO, 'server', 'selftest.ts'), encoding='utf-8').read()
    self_py = open(os.path.join(ref, 'codec_selftest.py'), encoding='utf-8').read()
    refs_ok = all(n in self_ts and n in self_py for n in ('codec_golden.json', 'p2p_golden.json')) \
        and 'codec_golden.json' in md and 'p2p_golden.json' in md
    check(tcp_ok and p2p_ok and refs_ok,
          '10. golden 向量契約：TCP 9+9（handshake 24B）＋P2P 9 fixtures（0xD1 tag 自洽＋'
          'fuzz meta n=300/摘要 64hex/lens·pns 表）＋兩端 selftest/MD 同源引用（r179/r180）')

    # ── 11. 命名覆蓋契約（r186）：附錄 C 權威全集 ⊆ fsdissect opreg 命名源 ──
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import curated
    cur_ops = set(curated.CUR.keys())
    opreg = json.load(open(os.path.join(HERE, 'opreg.json'), encoding='utf-8'))
    reg_ops = {r[0] for r in opreg['rows']}
    subkinds = set(range(8))
    check(cur_ops <= reg_ops and subkinds <= reg_ops
          and len(reg_ops) == len(cur_ops) + 8,
          f'11. 命名覆蓋契約：附錄 C 權威 {len(cur_ops)} op 全數在 fsdissect opreg'
          f'（+6741 subkind 0-7 行＝{len(reg_ops)} unique；r186 補齊 74 op 後恆等守衛）')

    print('AUDIT DONE' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
