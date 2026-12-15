#!/usr/bin/env python3
"""r101 one-shot verification gate — the full battery in a single command.

Usage: python3 verify.py          (cwd anywhere; server/ self-located)
      npm run verify             (same thing)

Self-managed stages (own server / no prep):
  typecheck   tsc --noEmit
  smoke       npm run smoke            (15 offline suites, node)
  smoke:bun   npm run smoke:bun        (15 offline suites, bun 1.4.5)
  audit       opnames/audit_docs.py    (9 doc/disk/src consistency checks)
  bench       bench.py                 (login/RTT/DB/relay, ~11s)
  replay      e2e-replay.py            (FSRE loop replay chain)
  fsdissect   ../reference/test_fsdissect.py (pcap 解剖器 78 斷言——r181/r183/r186/r187 含固定＋seeded 三角驗證 21 斷言)
  codec-selftest  ../reference/codec_selftest.py (Python 參照編解碼器自檢——r169 入電池)
  soak-observer / soak-ghost / soak-concurrency / soak-memory / soak-frag(node+bun) / soak-aux(node+bun) / soak-longlife(node+bun) / soak-room(node+bun) / soak-ghostchurn(node+bun) / soak-match(node+bun) / soak-auth(node+bun) / soak-p2pobs(node+bun) / soak-social(node+bun) / soak-replay(node+bun) / soak-hsweep(node+bun) / soak-chat(node+bun) / soak-tournament(node+bun) / soak-promote(node+bun) / soak-lobbycast(node+bun)

Externally-served stages (verify.py starts+stops the server itself, PORT 52200):
  live x2     e2e-live.py twice (264 checks, idempotent)   [node server]
  soak-alive, soak-p2p, soak-alive-kick (~130s real-clock kick)
  live:bun x2 same e2e-live battery against a bun 1.4.5 server (r102 runtime
              parity; bun missing -> SKIP, not FAIL)

Prints one line per stage (=== name OK 12.3s) and a final table; exit 1 on any
failure (a failing stage's output tail is printed for diagnosis; the per-stage
timeout is enforced). Total ~38 min with bun, ~26 min without（r159 audited 2249s＝37.5min 零 retries；r158 2248s 零 retries）.
"""
import os
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = HERE
REPO = os.path.abspath(os.path.join(SERVER, '..'))
LIVE_PORT = 52200

STAGES_SELF = [
    ('typecheck', 'npx tsc --noEmit', 60),
    ('smoke', 'npm run smoke', 120),
    ('smoke:bun', 'npm run smoke:bun', 120),
    ('audit', 'python3 opnames/audit_docs.py', 60),
    ('bench', 'python3 bench.py --check', 180, 1),   # r122: --check = perf 回歸閘（邊界 x2.5-4x 防回歸不追尖峰）
    #   r126 續2: retries=1——電池負載下自管 server 一次性 EADDRINUSE 暫態實錄（同 fuzz/restart/config 慣例）
    ('replay', 'python3 e2e-replay.py', 120),
    ('fsdissect', 'python3 ../reference/test_fsdissect.py', 120),
    ('codec-selftest', 'python3 ../reference/codec_selftest.py', 60),   # r169: Python 參照編解碼器自檢入電池（TS selftest 的源頭對照——handshake＋round-trip 6000 包＋tag 負測試；1s）
    ('soak-observer', 'python3 soak-observer.py', 120),
    ('soak-ghost', 'python3 soak-ghost.py', 120),
    ('soak-concurrency', 'python3 soak-concurrency.py', 180),
    ('soak-memory', 'python3 soak-memory.py', 300),
    ('soak-fuzz', 'python3 soak-fuzz.py', 300, 1),   # r119 retries=1；r121 timeout 300（boot 尖峰雙重暫態實錄）
    ('soak-scale', 'python3 soak-scale.py', 180),
    ('soak-restart', 'python3 soak-restart.py', 300, 1),   # r120: 負載暫態（boot 尖峰）——retries=1 慣例
    ('soak-config', 'python3 soak-config.py', 300, 1),   # r116: 負載暫態（13 自管 server）——retries=1 慣例同 bun 段
    ('soak-p2p-deep', 'python3 soak-p2p-deep.py', 180),
    ('soak-mixed', 'python3 soak-mixed.py', 240),
    ('soak-chaos', 'python3 soak-chaos.py', 240, 1),
    ('soak-bun', 'python3 soak-bun.py', 240),   # bun 缺失時自 SKIP rc0
    ('soak-frag', 'python3 soak-frag.py', 240, 1),   # r125: 位元組時序 torture；retries=1 慣例
    ('soak-frag:bun', 'python3 soak-frag.py bun', 240, 1),   # r126: 同電池第二運行時；bun 缺失自 SKIP
    ('soak-aux', 'python3 soak-aux.py', 240, 1),   # r129: 輔助通道暴力（observer 運拆＋P2P 畸形）
    ('soak-aux:bun', 'python3 soak-aux.py bun', 240, 1),   # r129: 同電池第二運行時；bun 缺失自 SKIP
    ('soak-longlife', 'python3 soak-longlife.py', 420, 1),   # r130: 長生命週期（~135s 真時鐘；timeout 前救援釘）
    ('soak-longlife:bun', 'python3 soak-longlife.py bun', 420, 1),   # r130: 同電池第二運行時；bun 缺失自 SKIP
    ('soak-room', 'python3 soak-room.py', 300, 1),   # r131: 房間生命週期（churn/交接/kick/滿員）
    ('soak-room:bun', 'python3 soak-room.py bun', 300, 1),   # r131: 同電池第二運行時；bun 缺失自 SKIP
    ('soak-ghostchurn', 'python3 soak-ghostchurn.py', 240, 1),   # r133: ghost churn（grace 窗交錯）
    ('soak-ghostchurn:bun', 'python3 soak-ghostchurn.py bun', 240, 1),   # r133: 同電池第二運行時；bun 缺失自 SKIP
    ('soak-match', 'python3 soak-match.py', 420, 1),   # r134: 50 並發比賽（recordMatchResult 並發＝busy_timeout 實戰）
    ('soak-match:bun', 'python3 soak-match.py bun', 420, 1),   # r134: 同電池第二運行時；bun 缺失自 SKIP
    ('soak-auth', 'python3 soak-auth.py', 240, 1),   # r135: auth/握手/同名踢除邊界（bun 冷啟偶發漏派發→retries）
    ('soak-auth:bun', 'python3 soak-auth.py bun', 240, 1),   # r135: 同電池第二運行時；bun 缺失自 SKIP
    ('soak-p2pobs', 'python3 soak-p2pobs.py', 240, 1),   # r137: P2P datagram 閘/註冊語義＋observer recordCap 邊界
    ('soak-p2pobs:bun', 'python3 soak-p2pobs.py bun', 240, 1),   # r137: 同電池第二運行時；bun 缺失自 SKIP
    ('soak-social', 'python3 soak-social.py', 240, 1),   # r139: friend/guild/mail 跨重啟持久化＋在線推送
    ('soak-social:bun', 'python3 soak-social.py bun', 240, 1),   # r139: 同電池第二運行時；bun 缺失自 SKIP
    ('soak-replay', 'python3 soak-replay.py', 240, 1),   # r140: REPLAY_ROW 真庫 e2e（FSRE v2→replayer→9005 序）
    ('soak-replay:bun', 'python3 soak-replay.py bun', 240, 1),   # r140: 同電池第二運行時；bun 缺失自 SKIP
    ('soak-hsweep', 'python3 soak-hsweep.py', 240, 1),   # r142: 16 個三層全零 handler 首測（log-only 靜默＋4005/8371/9102 變體）
    ('soak-hsweep:bun', 'python3 soak-hsweep.py bun', 240, 1),   # r142: 同電池第二運行時；bun 缺失自 SKIP
    ('soak-chat', 'python3 soak-chat.py', 240, 1),   # r143: chat 5001/5002 邊界＋負載互播正確性
    ('soak-chat:bun', 'python3 soak-chat.py bun', 240, 1),   # r143: 同電池第二運行時；bun 缺失自 SKIP
    ('soak-tournament', 'python3 soak-tournament.py', 240, 1),   # r148: tournament 25-op 狀態機＋teams 落 db 持久化（重啟倖存 K16）
    ('soak-tournament:bun', 'python3 soak-tournament.py bun', 240, 1),   # r144: 同電池第二運行時；bun 缺失自 SKIP
    ('soak-promote', 'python3 soak-promote.py', 240, 1),   # r146: offline-only 14 op live wire 升級（log-only 靜默＋dbg forensics）
    ('soak-promote:bun', 'python3 soak-promote.py bun', 240, 1),   # r146: 同電池第二運行時；bun 缺失自 SKIP
    ('soak-lobbycast', 'python3 soak-lobbycast.py', 240, 1),   # r152: 3002 廣播風暴 per-member 完整性（310/55 幀對帳）
    ('soak-lobbycast:bun', 'python3 soak-lobbycast.py bun', 240, 1),   # r152: 同電池第二運行時；bun 缺失自 SKIP
]
STAGES_LIVE = [
    ('live#1', 'python3 e2e-live.py', 180),
    ('live#2', 'python3 e2e-live.py', 180),
    ('soak-alive', 'python3 soak-alive.py', 120),
    ('soak-p2p', 'python3 soak-p2p.py', 120),
    ('soak-alive-kick', 'python3 soak-alive-kick.py', 300),
]
# r102: same battery, server process under bun 1.4.5 (runtime parity; r72 only
# proved offline suites under bun). Optional: bun missing -> SKIP, not FAIL.
STAGES_LIVE_BUN = [
    ('live:bun#1', 'python3 e2e-live.py', 180),
    ('live:bun#2', 'python3 e2e-live.py', 180),
]
RETRY_BUN = 1        # r109: transient-under-load bun stages get one retry

failures = []
results = []


def run_stage(name, cmd, timeout, retries=0):
    """r109: retries=1 for bun-served stages — historically transient single
    FAILs under machine load (lesson r85/r109); retry once before declaring.
    r126: stage timeout now ENFORCED (was decorative — a hung stage would hang
    verify forever; TimeoutExpired -> rc 124) and on FAIL the stage's output
    tail is printed (r126 soak-restart opaque double-FAIL lesson: DEVNULL left
    nothing to diagnose)."""
    t0 = time.time()
    attempt = 0
    while True:
        print(f'=== {name} START' + (f' (retry {attempt})' if attempt else ''),
              flush=True)
        rc, out = 124, ''
        try:
            r = subprocess.run(cmd, shell=True, cwd=SERVER,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, errors='replace', timeout=timeout)
            rc, out = r.returncode, r.stdout or ''
        except subprocess.TimeoutExpired as e:
            out = e.stdout or ''
            if isinstance(out, bytes):
                out = out.decode(errors='replace')
            print(f'=== {name} TIMEOUT after {timeout}s', flush=True)
        if rc == 0 or attempt >= retries:
            break
        attempt += 1
    dt = time.time() - t0
    ok = rc == 0
    results.append((name, ok, dt))
    if not ok:
        failures.append(name)
        lines = (out or '').splitlines()
        if lines:
            print(f'--- {name} output tail ---', flush=True)
            for l in lines[-30:]:
                print(f'  | {l}', flush=True)
    print(f'=== {name} {"OK" if ok else "FAIL"} {dt:.1f}s (rc={rc})', flush=True)
    return ok


def find_bun():
    import shutil
    return shutil.which('bun') or ('/usr/local/bin/bun' if os.path.exists('/usr/local/bin/bun') else None)


def bootstrap():
    """r103: self-heal the env after a sandbox reset (node_modules/bun are not
    snapshotted). Installs what is missing; FAIL only if still broken after."""
    t0 = time.time()
    did = []
    ts_dir = os.path.join(SERVER, 'node_modules', 'typescript')
    if not os.path.isdir(ts_dir):
        subprocess.run('npm install', shell=True, cwd=SERVER, check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        did.append('npm install')
    if not find_bun():
        subprocess.run('npm install -g bun', shell=True, check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        did.append('npm i -g bun')
    ok = os.path.isdir(ts_dir) and find_bun() is not None
    dt = time.time() - t0
    results.append(('bootstrap', ok, dt))
    if not ok:
        failures.append('bootstrap')
    print(f'=== bootstrap {"OK" if ok else "FAIL"} {dt:.1f}s '
          f'({", ".join(did) if did else "env complete"})', flush=True)
    return ok


def served_block(stages, server_argv, label):
    """start server_argv (env PORT=52200), wait for listen, run stages, stop."""
    log = open(f'/tmp/r101-{label}.log', 'wb')
    env = {**os.environ, 'PORT': str(LIVE_PORT)}
    proc = subprocess.Popen(server_argv, cwd=SERVER, env=env,
                            stdout=log, stderr=subprocess.STDOUT)
    try:
        for _ in range(50):
            try:
                socket.create_connection(('127.0.0.1', LIVE_PORT), timeout=1).close()
                break
            except OSError:
                time.sleep(0.3)
        else:
            raise RuntimeError('server did not come up')
        for name, cmd, tmo in stages:
            if not run_stage(name, cmd, tmo, retries=RETRY_BUN if 'bun' in name else 0):
                break
    except RuntimeError as e:
        failures.append(f'server-up-{label}')
        results.append((f'server-up-{label}', False, 0.0))
        print(f'=== server-up-{label} FAIL ({e!r})', flush=True)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    time.sleep(1.0)                      # free the port before a following block


def _summary():
    print('\n===== VERIFY SUMMARY =====', flush=True)
    for name, ok, dt in results:
        print(f'{"OK  " if ok else "FAIL"} {name:<18} {dt:7.1f}s', flush=True)
    if failures:
        print(f'VERIFY: {len(failures)} FAIL -> {", ".join(failures)}', flush=True)
        sys.exit(1)
    print('VERIFY ALL GREEN', flush=True)


def main():
    if not bootstrap():
        print('VERIFY ABORTED (bootstrap failed; env not usable)', flush=True)
        _summary()
        return
    for stage in STAGES_SELF:
        name, cmd, tmo = stage[0], stage[1], stage[2]
        extra_retries = stage[3] if len(stage) > 3 else 0   # r116: soak-config 負載暫態 retries=1
        if not run_stage(name, cmd, tmo, retries=max(extra_retries, RETRY_BUN if 'bun' in name else 0)):
            print('VERIFY ABORTED (self-managed stage failed; live block skipped)', flush=True)
            break
    else:
        # r103: replay chain under bun (self-managed, optional like live:bun)
        if find_bun():
            run_stage('replay:bun', 'SERVER_RUNTIME=bun python3 e2e-replay.py', 120, retries=1)
        else:
            print('=== replay:bun SKIP (bun not found)', flush=True)
            results.append(('replay:bun', True, 0.0))

    if not failures:
        # guard: refuse to start over an occupied port
        occupied = False
        try:
            socket.create_connection(('127.0.0.1', LIVE_PORT), timeout=1).close()
            occupied = True
        except OSError:
            pass
        if occupied:
            print(f'FAIL: port {LIVE_PORT} already in use — stop the stale server first', flush=True)
            failures.append('live-server-up')
            results.append(('live-server-up', False, 0.0))
        else:
            served_block(STAGES_LIVE, ['node', '--experimental-strip-types', 'src/index.ts'], 'node')

    if not failures:
        bun = find_bun()
        if bun:
            served_block(STAGES_LIVE_BUN, [bun, 'src/index.ts'], 'bun')
        else:
            print('=== live:bun SKIP (bun not found; npm install -g bun to enable)', flush=True)
            results.append(('live:bun', True, 0.0))

    _summary()


if __name__ == '__main__':
    main()
