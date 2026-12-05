#!/usr/bin/env python3
"""r101 one-shot verification gate — the full battery in a single command.

Usage: python3 verify.py          (cwd anywhere; server/ self-located)
      npm run verify             (same thing)

Self-managed stages (own server / no prep):
  typecheck   tsc --noEmit
  smoke       npm run smoke            (15 offline suites, node)
  smoke:bun   npm run smoke:bun        (15 offline suites, bun 1.4.5)
  audit       opnames/audit_docs.py    (7 doc/disk/src consistency checks)
  bench       bench.py                 (login/RTT/DB/relay, ~11s)
  replay      e2e-replay.py            (FSRE loop replay chain)
  soak-observer / soak-ghost / soak-concurrency / soak-memory

Externally-served stages (verify.py starts+stops the server itself, PORT 52200):
  live x2     e2e-live.py twice (231 checks, idempotent)
  soak-alive, soak-p2p, soak-alive-kick (~130s real-clock kick)

Prints one line per stage (=== name OK 12.3s) and a final table; exit 1 on any
failure. Total ~9 min.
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
    ('bench', 'python3 bench.py', 120),
    ('replay', 'python3 e2e-replay.py', 120),
    ('soak-observer', 'python3 soak-observer.py', 120),
    ('soak-ghost', 'python3 soak-ghost.py', 120),
    ('soak-concurrency', 'python3 soak-concurrency.py', 180),
    ('soak-memory', 'python3 soak-memory.py', 300),
]
STAGES_LIVE = [
    ('live#1', 'python3 e2e-live.py', 180),
    ('live#2', 'python3 e2e-live.py', 180),
    ('soak-alive', 'python3 soak-alive.py', 120),
    ('soak-p2p', 'python3 soak-p2p.py', 120),
    ('soak-alive-kick', 'python3 soak-alive-kick.py', 300),
]

failures = []
results = []


def run_stage(name, cmd, timeout):
    print(f'=== {name} START', flush=True)
    t0 = time.time()
    r = subprocess.run(cmd, shell=True, cwd=SERVER,
                       stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    dt = time.time() - t0
    ok = r.returncode == 0
    results.append((name, ok, dt))
    if not ok:
        failures.append(name)
    print(f'=== {name} {"OK" if ok else "FAIL"} {dt:.1f}s (rc={r.returncode})', flush=True)
    return ok


def main():
    for name, cmd, tmo in STAGES_SELF:
        if not run_stage(name, cmd, tmo):
            print('VERIFY ABORTED (self-managed stage failed; live block skipped)', flush=True)
            break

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
            log = open('/tmp/r101-live.log', 'wb')
            env = {**os.environ, 'PORT': str(LIVE_PORT)}
            proc = subprocess.Popen(['node', '--experimental-strip-types', 'src/index.ts'],
                                    cwd=SERVER, env=env, stdout=log, stderr=subprocess.STDOUT)
            try:
                for _ in range(50):
                    try:
                        socket.create_connection(('127.0.0.1', LIVE_PORT), timeout=1).close()
                        break
                    except OSError:
                        time.sleep(0.3)
                else:
                    raise RuntimeError('server did not come up')
                for name, cmd, tmo in STAGES_LIVE:
                    if not run_stage(name, cmd, tmo):
                        break
            except RuntimeError as e:
                failures.append('live-server-up')
                results.append(('live-server-up', False, 0.0))
                print(f'=== live-server-up FAIL ({e!r})', flush=True)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

    print('\n===== VERIFY SUMMARY =====', flush=True)
    for name, ok, dt in results:
        print(f'{"OK  " if ok else "FAIL"} {name:<18} {dt:7.1f}s', flush=True)
    if failures:
        print(f'VERIFY: {len(failures)} FAIL -> {", ".join(failures)}', flush=True)
        sys.exit(1)
    print('VERIFY ALL GREEN', flush=True)


if __name__ == '__main__':
    main()
