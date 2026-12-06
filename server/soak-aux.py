#!/usr/bin/env python3
"""r129 aux-channel violence soak — observer TCP 遽拆＋P2P UDP 畸形 datagram。

r127 I 階段只覆蓋主 TCP 的 socket 遽拆；observer 第二 TCP listener（同握手／同
framer／close→flush 落庫鏈）與 P2P UDP host（長度/magic 閘→checksum 閘→try/catch→
rate 閘→任意有效 datagram 即 peer join）的暴力面從未考驗。既有 soak-observer（r95）
只測優雅 close 的 flush 語義；畸形 datagram 電池零覆蓋。

Self-managed server (node: /tmp/r129.db PORT 52660; bun: /tmp/r130.db PORT 52664).
~10s。

Phases:
  A  observer TCP 遽拆：
     A1 mid-handshake close（partial hello 3/8B）→ server 存活
     A2 register（9000→9008）＋3×9004（8304 marker roomKey=4321）→ **RST** →
        match_results row room_id==4321（RST→close 事件→flush 語義實證——與主 TCP
        r127 I1 對稱）
     A3 mid-9004-frame close（0 上傳）→ rows 不變（buffer 空→no flush）＋存活
     A4 fresh observer register → 9008 回應（host 暴力後健康）
  B  P2P UDP 畸形電池：
     B1 zero-len／1B／wrong-magic(0xD2,0x00)／bad-checksum／valid-unknown-op 65534
        ×20 → server 存活（r105 try/catch＋前閘）
     B2 真身 20005 echo（peerVal 回聲驗證）——電池後 host 健康
     B3 churn ×60 one-shot peers（valid ALIVE，ephemeral 埠）→ 存活＋fresh echo
        （peer 表成長；30s sweep 清理由 r113 覆蓋不重做）
  C  主通道 fresh login＋3001 entry ≥10 帧（輔助通道暴力不波及主通道）
  D  SIGTERM → exit 0

Run: python3 soak-aux.py        # node 變體
     python3 soak-aux.py bun    # bun 變體（缺失自 SKIP rc0）
     (re-runnable: fresh DB each run)
"""
import os
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import time

RUNTIME = sys.argv[1] if len(sys.argv) > 1 else 'node'
if RUNTIME not in ('node', 'bun'):
    print(f'usage: soak-aux.py [node|bun]（got {RUNTIME!r}）')
    sys.exit(2)
if RUNTIME == 'bun' and not shutil.which('bun'):
    print('SKIP soak-aux bun（bun 未安裝——node-only 環境保持電池綠）')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52660 if RUNTIME == 'node' else 52664   # server 另自綁 P2P +1／observer +2
P2P_PORT = PORT + 1
OBS_PORT = PORT + 2
DB = '/tmp/r129.db' if RUNTIME == 'node' else '/tmp/r130.db'
LOG = '/tmp/r129-aux.log' if RUNTIME == 'node' else '/tmp/r130-aux-bun.log'
failures = 0

sys.path.insert(0, os.path.join(HERE, '..', 'reference'))
from fscodec_reference import Endpoint, plain_wire, keys_from_handshake  # noqa: E402


def check(cond, msg):
    global failures
    print(('ok: ' if cond else 'FAIL: ') + msg, flush=True)
    if not cond:
        failures += 1


def inner(op, payload):
    """[chk][op u16 LE][len u16 LE][payload]；chk = sum(bytes[1..4+len]) & 0xFF"""
    body = op.to_bytes(2, 'little') + len(payload).to_bytes(2, 'little') + payload
    return bytes([sum(body) & 0xFF]) + body


class Client:
    def __init__(self, port):
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=5)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buf = b''
        self.cli = None
        self.eof = False

    def handshake(self):
        self.sock.sendall(plain_wire(10))
        while len(self.buf) < 24:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError('eof during handshake')
            self.buf += chunk
        skey, ckey = keys_from_handshake(self.buf[8:24])
        self.buf = b''
        self.cli = Endpoint(skey, ckey, False)
        self.cli.enabled = True
        self.sock.sendall(plain_wire(12))

    def send(self, opcode, payload=b''):
        self.sock.sendall(self.cli.encode(opcode, payload))

    def send_raw(self, data):
        self.sock.sendall(data)

    def read_any(self, timeout=2.0):
        self.sock.settimeout(0.05)
        deadline = time.time() + timeout
        got = []
        while time.time() < deadline:
            try:
                chunk = self.sock.recv(65536)
                if not chunk:
                    self.eof = True
                    break
                self.buf += chunk
            except socket.timeout:
                continue
            while len(self.buf) >= 8:
                head = self.buf[:8]
                w = self.cli.recv.w
                ln = ((head[2] | (head[4] << 8)) ^ w) & 0xFFFF
                if len(self.buf) < 8 + ln:
                    break
                frame, self.buf = self.buf[:8 + ln], self.buf[8 + ln:]
                got.append(self.cli.decode(frame))
        return got

    def rst(self):
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                             struct.pack('ii', 1, 0))
        self.close()

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def login(name):
    c = Client(PORT)
    c.handshake()
    cert = bytearray(172)
    cert[70:70 + len(name)] = name.encode()
    c.send(1031, bytes(cert))
    f = [x for x in c.read_any(timeout=3) if x[0] != 20000]
    assert [x[0] for x in f][:2] == [1004, 1497] and f[0][1][0] == 0, \
        f'login {name}: {[x[0] for x in f]}'
    return c


def obs_register():
    o = Client(OBS_PORT)
    o.handshake()
    o.send(9000)
    f = o.read_any(timeout=2)
    return o, f


def chunk_payload(inner_op, body, t):
    return (bytes([0]) + struct.pack('<I', t)
            + inner(inner_op, body))




def free_wait(port, timeout=30):
    # r114 慣例（soak-config）：等 TCP 埠真正可 bind——前段客端 ephemeral 埠隨機撞上
    # 本 soak 埠且處於 60s TIME_WAIT 時，node 無 SO_REUSEADDR 的 bind 會 EADDRINUSE
    # （r136 verify 實錄：frag:bun 數十連線之一撞 52660）。SO_REUSEADDR 探測。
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


def spawn():
    free_wait(PORT)
    free_wait(PORT + 2)   # observer
    log = open(LOG, 'ab')
    return subprocess.Popen([RUNTIME, 'src/index.ts'], cwd=HERE,
                            env={**os.environ, 'PORT': str(PORT), 'DB_PATH': DB},
                            stdout=log, stderr=subprocess.STDOUT)


def wait_up(proc, timeout=45):
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            socket.create_connection(('127.0.0.1', PORT), timeout=1).close()
            return True
        except OSError:
            time.sleep(0.3)
    return False


def db_q(sql):
    for _ in range(5):
        try:
            con = sqlite3.connect(DB, timeout=3)
            r = con.execute(sql).fetchall()
            con.close()
            return r
        except sqlite3.Error:
            time.sleep(0.3)
    raise RuntimeError('db query failed')


def p2p_send(sock, data):
    sock.sendto(b'\xD1' + data if isinstance(data, bytes) and data[:1] != b'\xD1'
                else data, ('127.0.0.1', P2P_PORT))


def main():
    if os.path.exists(DB):
        os.remove(DB)
    proc = spawn()
    try:
        check(wait_up(proc), 'P0. server up（file db）')

        # ── A. observer TCP 遽拆 ─────────────────────────────────────────────
        t1b = socket.create_connection(('127.0.0.1', OBS_PORT), timeout=5)
        t1b.sendall(plain_wire(10)[:3])   # partial hello
        t1b.close()
        time.sleep(0.3)
        check(proc.poll() is None, 'A1. observer mid-handshake close → server 存活')

        base = db_q('SELECT COUNT(*) FROM match_results')[0][0]
        o, f = obs_register()
        ops = [x[0] for x in f]
        check(9008 in ops, f'A2a. 9000 register → 9008 回應（got {ops}）')
        o.send(9004, chunk_payload(9002, b'x' * 3, 100))   # 非 8304 chunk
        o.send(9004, chunk_payload(8304, struct.pack('<I', 4321), 200))
        o.send(9004, chunk_payload(8064, b'y' * 2, 300))   # 常規幀體
        o.read_any(timeout=0.3)
        o.rst()
        time.sleep(0.8)
        rows = db_q('SELECT room_id FROM match_results')
        check(len(rows) == base + 1 and rows[-1][0] == 4321,
              f'A2b. RST → close→flush 語義：match_results row room_id==4321'
              f'（rows={rows} base={base}）')
        check(proc.poll() is None, 'A2c. RST 後 server 存活')

        o3, _ = obs_register()
        o3.send(9004, chunk_payload(9002, b'z' * 3, 400))
        o3.read_any(timeout=0.2)
        cf = o3.cli.encode(9004, chunk_payload(8064, b'q' * 8, 500))
        o3.send_raw(cf[:12])   # mid-9004-frame：wire 帧切半
        o3.close()
        time.sleep(0.5)
        rows2 = db_q('SELECT room_id FROM match_results')
        # o3 有一枚完整 9002 上傳（buffer 非空）→ close→flush→row room_id=0
        # （r84 語義 roomKey ?? 0：無 8304 marker）；partial 8064 帧不產生 chunk
        check(len(rows2) == base + 2 and 0 in [r[0] for r in rows2]
              and proc.poll() is None,
              f'A3. mid-frame close → buffer 非空 flush row room_id=0'
              f'（rows={[r[0] for r in rows2]} base={base}）＋server 存活')

        o4, f4 = obs_register()
        check(9008 in [x[0] for x in f4],
              f'A4. fresh observer register → 9008（暴力後 host 健康；'
              f'got {[x[0] for x in f4]}）')
        o4.close()
        time.sleep(0.3)

        # ── B. P2P UDP 畸形電池 ──────────────────────────────────────────────
        p = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        p.bind(('127.0.0.1', 0))
        p.settimeout(0.3)
        bad = [b'', b'\xD1', b'\xD2' + inner(20005, b'x'),
               b'\x00' + inner(20005, b'x'),
               b'\xD1' + bytes([0xFF]) + (20005).to_bytes(2, 'little')
               + (1).to_bytes(2, 'little') + b'x',   # bad checksum
               b'\xD1' + inner(65534, b'unknown-op')]
        for _ in range(20):
            for d in bad:
                try:
                    p.sendto(d, ('127.0.0.1', P2P_PORT))
                except OSError:
                    pass
            time.sleep(0.002)
        time.sleep(0.3)
        check(proc.poll() is None, 'B1. 畸形 datagram 電池 ×20 → server 存活')

        p.sendto(b'\xD1' + inner(20005, struct.pack('<I', 777)),
                 ('127.0.0.1', P2P_PORT))
        echo_ok = False
        try:
            d, _ = p.recvfrom(4096)
            # wire [0xD1][chk][op@2:4][len@4:6][counter@6:10][peerVal@10:14]（14B）
            pv = struct.unpack_from('<I', d, 10)[0] if len(d) >= 14 else 0
            echo_ok = (len(d) >= 14
                       and int.from_bytes(d[2:4], 'little') == 20005
                       and pv == 777)
        except socket.timeout:
            pass
        check(echo_ok, 'B2. 電池後真身 20005 echo（peerVal 777 回聲）')

        for i in range(60):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.sendto(b'\xD1' + inner(20005, struct.pack('<I', i)),
                     ('127.0.0.1', P2P_PORT))
            s.close()
        time.sleep(0.3)
        check(proc.poll() is None, 'B3. churn ×60 one-shot peers → server 存活')
        p.sendto(b'\xD1' + inner(20005, struct.pack('<I', 888)),
                 ('127.0.0.1', P2P_PORT))
        echo2 = False
        try:
            d, _ = p.recvfrom(4096)
            echo2 = (len(d) >= 14
                     and int.from_bytes(d[2:4], 'little') == 20005
                     and struct.unpack_from('<I', d, 10)[0] == 888)
        except socket.timeout:
            pass
        check(echo2, 'B4. churn 後 fresh echo（peerVal 888 回聲）')
        p.close()

        # ── C. 主通道 fresh login ────────────────────────────────────────────
        c = login('auxFinal')
        c.send(3001)
        f = [x for x in c.read_any(timeout=2) if x[0] != 20000]
        check(len(f) >= 10, f'C. 主通道 fresh login＋entry（{len(f)} 帧）')
        c.close()
        time.sleep(0.3)

        # ── D. SIGTERM ──────────────────────────────────────────────────────
        proc.terminate()
        try:
            proc.wait(timeout=10)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = proc.returncode
        check(rc == 0, f'D. SIGTERM → exit 0（got {rc}）')
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if os.path.exists(DB):
            os.remove(DB)

    print(f'SOAK AUX DONE ({RUNTIME})' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
