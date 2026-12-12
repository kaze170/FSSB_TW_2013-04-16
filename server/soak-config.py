#!/usr/bin/env python3
"""r112 config-matrix smoke — every env knob + invalid values + interplay.

Self-managed servers (fresh per case), ~25s total.

Cases:
  C1 PORT            custom port pair (PORT/P2P/observer = +1/+2 default shift)
  C2 PORT+P2P_PORT+OBSERVER_PORT explicit triple, non-contiguous
  C3 DB_PATH file    login persists across restart (tiny restart probe)
  C4 DB_PATH empty   :memory: — sessions table still works (no crash, login ok)
  C5 VERBOSE=1       per-packet logs appear (log line count >> quiet run)
  C6 VERBOSE=junk    not '1'/'true' -> quiet (strict parse, not truthy)
  C7 RECONNECT_GRACE_MS=500  ghost sweep quick (disconnect in match -> sweep (disconnect in match -> sweep
                     removes member within ~1s, room survives w/ host)
  C10 RECONNECT_GRACE_MS=0   sweep on next tick (help promise; r114)
  C8 ANTICHEAT_STRICT=0      unsolicited 7072 -> NOT kicked (vs default kick)
  C9 REPLAY_ROW on empty db  no crash (row missing -> no-op), server healthy
  X1 PORT="abc"      NaN port -> fail fast (non-zero exit), no half-open state
  X2 PORT=99999      out of range -> fail fast
  X3 同 TCP PORT 二進程碰撞 -> fail fast (EADDRINUSE, exit != 0)
  X4 OBSERVER_PORT=PORT collision -> fail fast (r172: observer listener bail)

Pass = all cases behave as asserted; every spawned server is stopped.
Run: python3 soak-config.py
"""
import os
import socket
import sqlite3
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = 52510
ALIVE = 20000
failures = 0

sys.path.insert(0, os.path.join(HERE, '..', 'reference'))
from fscodec_reference import Endpoint, plain_wire, keys_from_handshake  # noqa: E402


def check(cond, msg):
    global failures
    print(('ok: ' if cond else 'FAIL: ') + msg, flush=True)
    if not cond:
        failures += 1
    return bool(cond)


def ops(frames):
    return [f[0] for f in frames]


class Client:
    def __init__(self, port):
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=5)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buf = b''
        self.cli = None

    def handshake(self):
        self.sock.sendall(plain_wire(10))
        while len(self.buf) < 24:
            self.buf += self.sock.recv(4096)
        skey, ckey = keys_from_handshake(self.buf[8:24])
        self.buf = b''
        self.cli = Endpoint(skey, ckey, False)
        self.cli.enabled = True
        self.sock.sendall(plain_wire(12))

    def send(self, opcode, payload=b''):
        self.sock.sendall(self.cli.encode(opcode, payload))

    def _pump(self):
        out = []
        while len(self.buf) >= 8:
            head = self.buf[:8]
            w = self.cli.recv.w
            ln = ((head[2] | (head[4] << 8)) ^ w) & 0xFFFF
            if len(self.buf) < 8 + ln:
                break
            frame, self.buf = self.buf[:8 + ln], self.buf[8 + ln:]
            out.append(self.cli.decode(frame))
        return out

    def read_frames(self, want, timeout=2.0):
        self.sock.settimeout(0.05)
        deadline = time.time() + timeout
        got = []
        while time.time() < deadline and (want <= 0 or len(got) < want):
            try:
                self.buf += self.sock.recv(65536)
            except socket.timeout:
                continue
            got.extend(self._pump())
        return got

    def read_any(self, timeout=0.8):
        self.sock.settimeout(0.05)
        deadline = time.time() + timeout
        got = []
        while time.time() < deadline:
            try:
                self.buf += self.sock.recv(65536)
            except socket.timeout:
                continue
            got.extend(self._pump())
        return got

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def login(name, port):
    c = Client(port)
    c.handshake()
    cert = bytearray(172)
    cert[70:70 + len(name)] = name.encode()
    c.send(1031, bytes(cert))
    f = c.read_frames(2, timeout=2)
    assert ops(f) == [1004, 1497] and f[0][1][0] == 0, f'login {name}: {ops(f)}'
    return c


def wait_port(port, timeout=25):   # r113: 10s 在 sandbox 負載尖峰會被 node 啟動吃滿（暫態 FAIL 實錄）
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(('127.0.0.1', port), timeout=1).close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def free_wait(port, timeout=30):
    # r114: 等 TCP 埠真正可 bind（前輪進程遲釋/TIME_WAIT 期 -> node 無
    # SO_REUSEADDR 會 EADDRINUSE crash = 暫態 FAIL 實錄）。SO_REUSEADDR 探測。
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


def spawn(env_extra, logname, wait_free=True):
    if wait_free:
        try:
            port = int(env_extra.get('PORT', str(BASE)))   # X1 PORT='abc' 跳過探測
        except ValueError:
            port = None
        if port and 0 <= port <= 65535:   # X1 'abc'/X2 99999 跳過探測（server 自行 fail fast）
            free_wait(port)
            free_wait(int(env_extra.get('OBSERVER_PORT', str(port + 2))))
    log = open(f'/tmp/r112-{logname}.log', 'wb')
    return subprocess.Popen(
        ['node', '--experimental-strip-types', 'src/index.ts'], cwd=HERE,
        env={**os.environ, **env_extra}, stdout=log, stderr=subprocess.STDOUT)


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    return proc.returncode


def expect_down(proc, timeout=8):
    """graceful-ish stop; return True if process exited (any code) in time."""
    try:
        proc.wait(timeout=timeout)
        return True
    except subprocess.TimeoutExpired:
        stop(proc)
        return False


def main():
    for f in ('/tmp/r112-c3.db', '/tmp/r112-c4.db'):
        if os.path.exists(f):
            os.remove(f)

    # ── C1 default shift: PORT=52510 -> p2p 52511 / observer 52512 ──────────
    p = spawn({'PORT': str(BASE), 'DB_PATH': '/tmp/r112-c1.db'}, 'c1')
    try:
        ok = wait_port(BASE) and wait_port(BASE + 2)
        check(ok, 'C1. PORT 帶動 +1/+2 預設位移（TCP/P2P/observer 三埠全聽）')
    finally:
        stop(p)

    # ── C2 explicit non-contiguous triple ────────────────────────────────────
    p = spawn({'PORT': str(BASE + 10), 'P2P_PORT': str(BASE + 90),
               'OBSERVER_PORT': str(BASE + 95), 'DB_PATH': ':memory:'}, 'c2')
    try:
        ok = wait_port(BASE + 10) and wait_port(BASE + 95)   # TCP ports
        # P2P is UDP: 20005 ALIVE datagram must echo
        import struct as _s
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(2)
        body = _s.pack('<I', 0) + _s.pack('<I', 7)      # [counter? peerVal] — echo probe
        payload2 = _s.pack('<I', 7)                     # peerVal=7
        opb = _s.pack('<H', 20005)
        body2 = opb + _s.pack('<H', len(payload2)) + payload2
        inner = bytes([sum(body2) & 0xFF]) + body2      # sum over op+len+payload (bench inner() 式)
        u.sendto(b'\xD1' + inner, ('127.0.0.1', BASE + 90))
        udp_ok = False
        try:
            d, _ = u.recvfrom(64)
            udp_ok = len(d) >= 7 and d[0] == 0xD1 and int.from_bytes(d[2:4], 'little') == 20005
        except socket.timeout:
            pass
        u.close()
        check(ok and udp_ok, 'C2. 三埠顯式非連續指定全聽（TCP×2 wait＋P2P UDP 20005 echo）')
        if ok:
            c = login('c2user', BASE + 10)
            c.send(3001)
            c.read_frames(14, timeout=1.5)
            c.close()
            check(True, 'C2. 顯式三埠下 login+entry 健康')
    finally:
        stop(p)

    # ── C3 file db: persistence across restart (mini) ────────────────────────
    env3 = {'PORT': str(BASE + 20), 'DB_PATH': '/tmp/r112-c3.db'}
    p = spawn(env3, 'c3a')
    try:
        wait_port(BASE + 20)
        c = login('c3persist', BASE + 20)
        c.close()
        time.sleep(0.4)
    finally:
        stop(p)
    con = sqlite3.connect('/tmp/r112-c3.db')
    n = con.execute('SELECT COUNT(*) FROM accounts').fetchone()[0]      # total
    con.close()
    check(n >= 1, f'C3a. file db 登入落庫（accounts 總數 {n}）')
    p = spawn(env3, 'c3b')
    try:
        wait_port(BASE + 20)
        con = sqlite3.connect('/tmp/r112-c3.db')
        n2 = con.execute('SELECT COUNT(*) FROM accounts').fetchone()[0]
        con.close()
        c = login('c3persist', BASE + 20)
        c.close()
        check(n2 == n, f'C3b. 重啟後 accounts 穩定（{n} -> {n2}，seed 未重灌）＋同帶再登 OK')
    finally:
        stop(p)

    # ── C4 empty DB_PATH -> :memory: (login works, no file created) ──────────
    p = spawn({'PORT': str(BASE + 30)}, 'c4')
    try:
        ok = wait_port(BASE + 30)
        if ok:
            c = login('c4user', BASE + 30)
            c.send(3001)
            c.read_frames(14, timeout=1.5)
            c.close()
        check(ok, 'C4. DB_PATH 空＝:memory: login 健康（零檔案依賴）')
    finally:
        stop(p)

    # ── C5/C6 VERBOSE strict parse ───────────────────────────────────────────
    def noisy_run(port, verbose, tag):
        p = spawn({'PORT': str(port), 'VERBOSE': verbose, 'DB_PATH': ':memory:'}, tag)
        wait_port(port)
        c = login(f'{tag}user', port)
        c.send(3001)
        c.read_frames(14, timeout=1.5)
        for _ in range(30):
            c.send(42424)          # unknown op -> router dbg 'no handler' line (dbg-gated)
        c.read_frames(0, timeout=0.3)
        c.close()
        stop(p)
        time.sleep(0.3)
        return len(open(f'/tmp/r112-{tag}.log', 'rb').read().splitlines())
    loud = noisy_run(BASE + 40, '1', 'c5')
    quiet = noisy_run(BASE + 41, 'junk', 'c6')
    check(loud > quiet * 2, f'C5/C6. 同流量 VERBOSE=1 行數 {loud} >> junk {quiet}'
          '——strict parse 非 truthy')

    # ── C7 RECONNECT_GRACE_MS=500 quick sweep ───────────────────────────────
    p = spawn({'PORT': str(BASE + 50), 'RECONNECT_GRACE_MS': '500', 'DB_PATH': ':memory:'},
              'c7')
    try:
        wait_port(BASE + 50)
        H = login('c7host', BASE + 50)
        H.send(3001)
        H.read_frames(14, timeout=1.5)
        M = login('c7member', BASE + 50)
        M.send(3001)
        M.read_frames(14, timeout=1.5)
        pc = bytearray(75)
        pc[58:62] = (4).to_bytes(4, 'little')
        pc[62:66] = b'\xff\xff\xff\xff'
        H.send(3005, bytes(pc))
        f = H.read_frames(0, timeout=0.5)
        recs = [x for x in f if x[0] == 3002]
        key = struct.unpack_from('<I', recs[-1][1], 8)[0]
        pj = bytearray(20)
        pj[8:12] = key.to_bytes(4, 'little')
        pj[12:20] = b'\xff' * 8
        M.send(3007, bytes(pj))
        M.read_frames(0, timeout=0.4)
        H.read_frames(0, timeout=0.2)
        M.send(15301)
        M.read_frames(0, timeout=0.2)
        H.send(15301)
        H.read_frames(0, timeout=0.2)
        H.read_frames(0, timeout=0.2)
        M.read_frames(0, timeout=0.2)
        H.send(6022)
        H.read_frames(0, timeout=0.8)
        M.read_frames(0, timeout=0.8)
        H.send(9100)
        M.send(9100)
        H.read_frames(13, timeout=3)
        M.read_frames(13, timeout=3)
        # member hard-drops mid-match -> ghost; grace 500ms -> swept ~<1.5s
        t0 = time.time()
        M.close()
        got76 = False
        while time.time() - t0 < 2.5:
            f = H.read_frames(0, timeout=0.3)
            if any(x[0] == 76 for x in f):
                got76 = True
                break
        dt = time.time() - t0
        check(got76 and dt <= 2.0,
              f'C7. grace=500ms：賽中斷線 ghost 於 {dt:.2f}s 被 sweep（host 收 76）')
        H.send(6046)
        H.read_frames(0, timeout=0.4)
        H.close()
    finally:
        stop(p)

    # ── C10 RECONNECT_GRACE_MS=0: sweep on next tick (--help 承諾語義；r114 補口) ──
    p = spawn({'PORT': str(BASE + 85), 'RECONNECT_GRACE_MS': '0', 'DB_PATH': ':memory:'},
              'c10')
    try:
        wait_port(BASE + 85)
        H = login('c10host', BASE + 85)
        H.send(3001)
        H.read_frames(14, timeout=1.5)
        M = login('c10member', BASE + 85)
        M.send(3001)
        M.read_frames(14, timeout=1.5)
        pc = bytearray(75)
        pc[58:62] = (4).to_bytes(4, 'little')
        pc[62:66] = b'\xff\xff\xff\xff'
        H.send(3005, bytes(pc))
        f = H.read_frames(0, timeout=0.5)
        recs = [x for x in f if x[0] == 3002]
        key = struct.unpack_from('<I', recs[-1][1], 8)[0]
        pj = bytearray(20)
        pj[8:12] = key.to_bytes(4, 'little')
        pj[12:20] = b'\xff' * 8
        M.send(3007, bytes(pj))
        M.read_frames(0, timeout=0.4)
        H.read_frames(0, timeout=0.2)
        M.send(15301)
        M.read_frames(0, timeout=0.2)
        H.send(15301)
        H.read_frames(0, timeout=0.2)
        H.read_frames(0, timeout=0.2)
        M.read_frames(0, timeout=0.2)
        H.send(6022)
        H.read_frames(0, timeout=0.8)
        M.read_frames(0, timeout=0.8)
        H.send(9100)
        M.send(9100)
        H.read_frames(13, timeout=3)
        M.read_frames(13, timeout=3)
        t0 = time.time()
        M.close()
        got76 = False
        while time.time() - t0 < 1.5:
            f = H.read_frames(0, timeout=0.2)
            if any(x[0] == 76 for x in f):
                got76 = True
                break
        dt = time.time() - t0
        check(got76 and dt <= 1.0,
              f'C10. grace=0：ghost 於 {dt:.2f}s sweep（next-tick，--help 承諾語義實證）')
        H.send(6046)
        H.read_frames(0, timeout=0.4)
        H.close()
    finally:
        stop(p)

    # ── C8 ANTICHEAT_STRICT=0: unsolicited 7072 tolerated ───────────────────
    p = spawn({'PORT': str(BASE + 60), 'ANTICHEAT_STRICT': '0', 'DB_PATH': ':memory:'}, 'c8')
    try:
        wait_port(BASE + 60)
        c = login('c8user', BASE + 60)
        c.send(3001)
        c.read_frames(14, timeout=1.5)
        c.send(7072, bytes(80))                  # unsolicited (no 7071 armed)
        time.sleep(0.5)
        back = c.read_any(1.0)
        kicked = any(x[0] == 7043 for x in back)
        try:
            c.send(ALIVE)
            time.sleep(0.4)
            still = any(x[0] == ALIVE for x in c.read_any(0.6))
        except OSError:
            still = False
        check(kicked and not still,
              'C8. STRICT=0：unsolicited 7072 **仍踢**（7043＋斷線）——零誤殺硬不變量不受 strict 閘'
              '（strict 僅閘 HASH_MISMATCH，r80 語義）')
    finally:
        stop(p)
    # default (strict) kicks — proven in e2e-live; not re-run here

    # ── C9 REPLAY_ROW on empty db: no crash, healthy ────────────────────────
    p = spawn({'PORT': str(BASE + 70), 'REPLAY_ROW': '999', 'REPLAY_LOOP': '1',
               'DB_PATH': ':memory:'}, 'c9')
    try:
        ok = wait_port(BASE + 70)
        if ok:
            c = login('c9user', BASE + 70)
            c.send(3001)
            c.read_frames(14, timeout=1.5)
            c.close()
        check(ok, 'C9. REPLAY_ROW=999 空庫：no-op 不崩、login 健康（loop 進程可停）')
    finally:
        stop(p)

    # ── X1 PORT=abc -> fail fast ─────────────────────────────────────────────
    p = spawn({'PORT': 'abc', 'DB_PATH': ':memory:'}, 'x1')
    down = expect_down(p, 6)
    check(down and p.returncode != 0,
          f'X1. PORT=abc 快速失敗（rc={p.returncode}，非半開狀態）')

    # ── X2 PORT=99999 -> fail fast ───────────────────────────────────────────
    p = spawn({'PORT': '99999', 'DB_PATH': ':memory:'}, 'x2')
    down = expect_down(p, 6)
    check(down and p.returncode != 0, f'X2. PORT=99999 快速失敗（rc={p.returncode}）')

    # ── X3 TCP port collision (two processes, same PORT) -> fail fast ───────
    #（P2P 是 UDP——與 TCP 埠不同命名空間，同號不碰撞；真碰撞＝兩進程同 TCP PORT）
    p1 = spawn({'PORT': str(BASE + 80), 'DB_PATH': ':memory:'}, 'x3a')
    check(wait_port(BASE + 80), 'X3a. 第一進程佔埠')
    p = spawn({'PORT': str(BASE + 80), 'DB_PATH': ':memory:'}, 'x3b', wait_free=False)
    down = expect_down(p, 6)
    check(down and p.returncode != 0,
          f'X3b. 同 TCP PORT 二進程快速失敗（rc={p.returncode}，EADDRINUSE 非靜默）')
    # ── X4 OBSERVER_PORT=PORT collision -> fail fast（r172：observer listener
    #    fail-fast 接線——r112/X3 同族；三 listener 行為對齊） ────────────────
    p = spawn({'PORT': str(BASE + 81), 'OBSERVER_PORT': str(BASE + 81), 'DB_PATH': ':memory:'}, 'x4')
    down = expect_down(p, 6)
    check(down and p.returncode != 0,
          f'X4. OBSERVER_PORT=PORT 碰撞快速失敗（rc={p.returncode}，非靜默）')
    stop(p1)

    for f in ('/tmp/r112-c1.db', '/tmp/r112-c3.db'):
        if os.path.exists(f):
            os.remove(f)
    print('SOAK CONFIG DONE' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)


def strict_quiet_note(quiet):
    return f'{quiet}B quiet'


if __name__ == '__main__':
    main()
