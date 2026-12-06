#!/usr/bin/env python3
"""r113 P2P UDP deep soak — complements r94 soak-p2p.py (which covers rate flood /
window reset / 30s sweep / re-register) with what it does NOT touch: relay fan-out
integrity, football host state machine, and the [p2p] dbg log contract.
Unit test-p2p = in-memory sockets; this = real UDP against a self-managed server
(VERBOSE=1). Phases:
  A  register: 20005 ALIVE — reply [counter][peerVal echo]; counters 1,2; 'peer join' x2
  B  relay integrity: 1022 x60 seq'd @200/s — in-order byte-exact to peer, no echo
  C  rate limit: 1022 x400 instant blast -> ~240 delivered (240/s sliding window),
     'rate limited' logged, peer survives (post-window 5/5)
  D  football host state machine, live log contract: 6702 seq=1, 6703 Blocked
     (MVP shotTimer=0), 6704 vote 1/2 -> confirmed (2>=2), 6705 not-started,
     6612 EMPTY rebroadcast + seq reset; relay payload byte-exact throughout
  F  local/unhandled: 1101 ->NOP + 1500 unhandled — not relayed, both logged
  E  peer timeout sweep (real 30s timer — unit uses injected clock): silent peer
     swept ('peer timeout'), no relay to removed peer; re-ALIVE -> 'peer join',
     relay resumes
  T  SIGTERM -> exit 0 (r111 graceful shutdown with UDP host live, zero TCP sessions)

Also pins: bindRoom is dormant (zero call sites outside p2p.ts) -> relay is global
until bound (r83 default path).

Run: python3 soak-p2p-deep.py   (~50s; phase E holds ~35s)
"""
import os
import socket
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52586   # r114: 原與 soak-config C9 (BASE+70=52580) 埠衝突——併行手動跑互撞
P2P_PORT = PORT + 1          # default shift (re-pinned by r112 C1)
LOG = '/tmp/r113-p2p.log'
failures = 0


def free_wait(port, timeout=30):
    # r114 慣例＋r135 實錄：客端 ephemeral 埠隨機撞本 soak 埠後 60s TIME_WAIT，
    # node 無 SO_REUSEADDR 的 bind 會 EADDRINUSE（retry 無法吸收——窗口遠大於 retry 間隔）。
    end = time.time() + timeout
    while time.time() < end:
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(('0.0.0.0', port))
            s.close()
            return True
        except OSError:
            s.close()
            time.sleep(0.3)
    return False




def check(cond, msg):
    global failures
    print(('ok: ' if cond else 'FAIL: ') + msg, flush=True)
    if not cond:
        failures += 1
    return bool(cond)


def inner(op, payload):
    body = op.to_bytes(2, 'little') + len(payload).to_bytes(2, 'little') + payload
    return bytes([sum(body) & 0xFF]) + body


def dgram(op, payload):
    return b'\xD1' + inner(op, payload)


def udpsock():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(('127.0.0.1', 0))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    return s


def recv_wait(sock, want, timeout):
    """collect up to `want` datagrams; returns [(op, payload)] (early-exits at want)."""
    out = []
    end = time.time() + timeout
    sock.settimeout(0.1)
    while time.time() < end and len(out) < want:
        try:
            d, _ = sock.recvfrom(4096)
        except socket.timeout:
            continue
        if len(d) >= 6 and d[0] == 0xD1:
            op = int.from_bytes(d[2:4], 'little')
            ln = int.from_bytes(d[4:6], 'little')
            out.append((op, d[6:6 + ln]))
    return out


def recv_all(sock, timeout):
    return recv_wait(sock, 1 << 30, timeout)


def log_text():
    try:
        with open(LOG, 'rb') as f:
            return f.read().decode('utf-8', 'replace')
    except OSError:
        return ''


def spawn():
    free_wait(PORT)
    free_wait(PORT + 2)
    log = open(LOG, 'wb')
    return subprocess.Popen(
        ['node', '--experimental-strip-types', 'src/index.ts'], cwd=HERE,
        env={**os.environ, 'PORT': str(PORT), 'VERBOSE': '1', 'DB_PATH': ':memory:'},
        stdout=log, stderr=subprocess.STDOUT)


def wait_tcp(port, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(('127.0.0.1', port), timeout=1).close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def relay_payload(seq):
    return struct.pack('<I', seq) + b'\xAB' * 24      # 28B (bench 1022 flood shape)


def main():
    proc = spawn()
    try:
        check(wait_tcp(PORT), 'P0. server up（TCP 可達；P2P bind 於同進程）')
        p1, p2 = udpsock(), udpsock()
        p1p, p2p = p1.getsockname()[1], p2.getsockname()[1]

        # ── A. registration ──────────────────────────────────────────────────
        p1.sendto(dgram(20005, struct.pack('<I', 0xDEADBEEF)), ('127.0.0.1', P2P_PORT))
        r = recv_wait(p1, 1, 2)
        ok = (len(r) == 1 and r[0][0] == 20005 and len(r[0][1]) == 8
              and struct.unpack('<II', r[0][1]) == (1, 0xDEADBEEF))
        check(ok, 'A1. P1 20005 reply：counter=1＋peerVal echo（8B）')
        p2.sendto(dgram(20005, struct.pack('<I', 7)), ('127.0.0.1', P2P_PORT))
        r = recv_wait(p2, 1, 2)
        ok = (len(r) == 1 and r[0][0] == 20005
              and struct.unpack('<II', r[0][1]) == (2, 7))
        check(ok, 'A2. P2 20005 reply：counter=2（host 級單調計數）')
        time.sleep(0.2)
        lg = log_text()
        check(lg.count('peer join') == 2 and f'(total 2)' in lg,
              'A3. log 契約：peer join x2（total 2）')

        # ── B. relay integrity (seq'd, in-order, byte-exact) ─────────────────
        for i in range(60):
            p1.sendto(dgram(1022, relay_payload(i)), ('127.0.0.1', P2P_PORT))
            time.sleep(0.005)                       # ~200/s < 240/s window
        got = recv_wait(p2, 60, 3)
        seqs = [struct.unpack('<I', g[1][:4])[0] for g in got if len(g[1]) == 28]
        check(len(got) == 60 and seqs == list(range(60))
              and all(g[1][4:] == b'\xAB' * 24 for g in got),
              'B1. relay 60 全數抵達、依序、byte-exact（真 UDP 路徑零損）')
        check(recv_all(p1, 0.3) == [], 'B2. 無 echo 回 sender')

        # ── C. rate limit boundary (240/s sliding window) ────────────────────
        time.sleep(1.1)                             # window reset (B used ~61)
        for i in range(400):
            p1.sendto(dgram(1022, relay_payload(1000 + i)), ('127.0.0.1', P2P_PORT))
        got = recv_wait(p2, 400, 1.6)
        check(225 <= len(got) <= 255,
              f'C1. 爆破 400 → 送達 {len(got)}（240/s 滑動窗精確閘）')
        time.sleep(0.2)
        check('rate limited' in log_text(), 'C2. log 契約：rate limited')
        time.sleep(1.1)
        for i in range(5):
            p1.sendto(dgram(1022, relay_payload(2000 + i)), ('127.0.0.1', P2P_PORT))
            time.sleep(0.02)
        got = recv_wait(p2, 5, 2)
        check(len(got) == 5, 'C3. 爆破後 peer 存活（窗後 5/5，僅丟溢不除名——r83 語義）')

        # ── D. football host state machine (live log contract) ───────────────
        time.sleep(1.1)                             # window reset
        for op, pl in ((6702, b'\x01'), (6703, b''), (6705, b''),
                       (6704, b''), (6704, b'')):
            p1.sendto(dgram(op, pl), ('127.0.0.1', P2P_PORT))
        got = recv_wait(p2, 5, 1.5)
        check([g[0] for g in got] == [6702, 6703, 6705, 6704, 6704]
              and got[0][1] == b'\x01',
              'D1. 6702-6705 全 relay 抵 P2（payload byte-exact；6705 先於進球確認'
              '——其 log 有 !goalConfirmed guard）')
        p1.sendto(dgram(6612, b''), ('127.0.0.1', P2P_PORT))
        got = recv_wait(p2, 1, 1.0)
        check(got and got[0][0] == 6612 and got[0][1] == b'',
              'D2. 6612 重送**空 payload**（r48 定案）')
        p1.sendto(dgram(6702, b'\x01'), ('127.0.0.1', P2P_PORT))
        recv_wait(p2, 1, 1.0)                       # drain relayed 6702（勿殘留誤 F）
        time.sleep(0.3)
        lg = log_text()
        check('[p2p] 6702 possession -> seq=1' in lg
              and '[p2p] 6703 Goal Blocked..!!' in lg
              and '[p2p] 6704 vote 1/2' in lg
              and '6704 goal confirmed (votes=2 >= 2)' in lg
              and "6705 Game didn't started yet." in lg
              and lg.count('possession -> seq=1') == 2,
              'D3. live log 契約：possession seq=1／Goal Blocked（MVP shotTimer=0）／'
              'vote 1/2→confirmed 2>=2／6705 未開賽守門／6612 後 seq 重置')

        # ── F. local/unhandled ops ───────────────────────────────────────────
        p1.sendto(dgram(1101, b'\x01'), ('127.0.0.1', P2P_PORT))
        p1.sendto(dgram(1500, b'\x01'), ('127.0.0.1', P2P_PORT))
        time.sleep(0.3)
        check(recv_all(p2, 0.4) == [], 'F1. →NOP 1101＋unhandled 1500 不 relay')
        lg = log_text()
        check('local op=1101' in lg and 'unhandled op=1500' in lg,
              'F2. log 契約：local op 與 unhandled op 分流')

        # ── E. peer timeout sweep (real 30s timer) ───────────────────────────
        t0 = time.time()
        while time.time() - t0 < 35:
            time.sleep(5)
            p2.sendto(dgram(20005, struct.pack('<I', 99)), ('127.0.0.1', P2P_PORT))
            recv_wait(p2, 1, 1)                     # keep P2 alive
        lg = log_text()
        check('peer timeout' in lg and f'127.0.0.1:{p1p}' in lg,
              f'E1. 靜默 peer（127.0.0.1:{p1p}）於真 30s timer 被 sweep'
              f'（+{time.time() - t0:.0f}s）')
        p2.sendto(dgram(1022, relay_payload(3000)), ('127.0.0.1', P2P_PORT))
        time.sleep(0.3)
        check(recv_all(p1, 0.4) == [], 'E2. 已除名 peer 收不到 relay')
        p1.sendto(dgram(20005, struct.pack('<I', 0x1010)), ('127.0.0.1', P2P_PORT))
        r = recv_wait(p1, 1, 2)
        check(bool(r), 'E3. P1 重 ALIVE → 重註冊')
        time.sleep(0.2)
        check(log_text().count('peer join') >= 3, 'E4. log：peer join 再現')
        p1.sendto(dgram(1022, relay_payload(3001)), ('127.0.0.1', P2P_PORT))
        got = recv_wait(p2, 1, 2)
        check(bool(got), 'E5. rejoin 後 relay 恢復')

        # ── T. graceful shutdown (r111 path, UDP host live) ──────────────────
        proc.terminate()
        try:
            proc.wait(timeout=8)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = proc.returncode
        check(rc == 0, f'T1. SIGTERM → exit 0（r111 優雅關機，UDP host 存活下）')
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    print('SOAK P2P DONE' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
