#!/usr/bin/env python3
"""Performance benchmark (r97): quantify the MVP server with real numbers —
login throughput, encrypted-frame RTT distribution, DB write throughput, and
P2P UDP relay fan-out. Self-managed server (e2e-replay pattern), pure stdlib.
Run: python3 bench.py   (~30s; PORT default 52450)
Sections:
  1. login:    N=50 sequential full logins (handshake + 1031 cert)
               -> per-login ms (p50/max) + logins/sec
  2. rtt:      one client, 500 ALIVE (20000) echo round-trips
               -> RTT p50/p95/max ms + echoes/sec (single TCP, encrypted)
  2b. tourchat: r151 tournament/chat RTT——8423(team-detail)→8367 list ×N_TOUR＋
               5001(kind0)→5002 lobby broadcast self-echo ×N_CHAT（r143 廣播互播）
               -> 各自 p50/p95/max ms（handler 鏈延遲；gate 同 ALIVE ≤5ms）
  3. db:       200 x 6310 compose (mails INSERT + online-recipient 6314 push)
               -> writes/sec (file-DB SQLite)
  4. relay:    4 P2P UDP peers; sender floods a 1022 relay op x500
               -> datagrams/sec at each receiving peer + loss rate
Numbers are informational (single-process node --experimental-strip-types on
this machine); the wire contract is unchanged. `--check` (r122) turns the run
into a REGRESSION GATE: perf bounds = r97/r109/r117 measured values with 2.5-4x
margins（login p50<=200ms / echo p50<=5ms & >=500/s / db >=50s→s / tour/chat p50<=5ms）——寬鬆防回歸、
不追尖峰負載（flaky 防線：verify 負載實錄後的邊界取捨）。
"""
import os, socket, statistics, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
CHECK = '--check' in sys.argv          # r122: 回歸閘模式（verify 內啟用；單跑可觀測報告）
sys.path.insert(0, os.path.join(HERE, '..', 'reference'))
from fscodec_reference import Endpoint, plain_wire, keys_from_handshake  # noqa: E402

PORT = int(os.environ.get('PORT', '52450'))
DB = os.environ.get('BENCH_DB', '/tmp/r97.db')
N_LOGIN, N_RTT, N_DB, N_RELAY = 50, 500, 200, 500
N_TOUR, N_CHAT = 200, 200          # r151: 2b 段 round-trip 次數
failures = 0

def note(msg):
    print(msg)

def check(cond, msg):
    global failures
    if not cond:
        print(f'FAIL: {msg}'); failures += 1
    else:
        print(f'ok: {msg}')

class Client:
    def __init__(self):
        self.sock = socket.create_connection(('127.0.0.1', PORT), timeout=5)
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
        # want<=0 -> drain mode: read until deadline regardless (r97: want=0
        # previously hit `len(got) < want`==False and never touched the socket)
        self.sock.settimeout(0.05)
        deadline = time.time() + timeout
        got = []
        while time.time() < deadline and (want <= 0 or len(got) < want):
            try:
                self.buf += self.sock.recv(65536)
            except socket.timeout:
                continue
            for f in self._pump():
                if f[0] == 20000:
                    continue
                got.append(f)
        return got

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

def login(name):
    c = Client()
    c.handshake()
    cert = bytearray(172)
    cert[70:70 + len(name)] = name.encode()
    c.send(1031, bytes(cert))
    frames = c.read_frames(2, timeout=2)
    assert [f[0] for f in frames] == [1004, 1497], f'login failed for {name}'
    return c

def inner(op, payload):
    body = op.to_bytes(2, 'little') + len(payload).to_bytes(2, 'little') + payload
    return bytes([sum(body) & 0xFF]) + body

def wait_port(port, proc=None, timeout=45):   # r122: 15s 在負載尖峰不足（對齊 restart/fuzz 45s）
    # r126 續2: proc 速斃偵測——server 已死（如 EADDRINUSE crash）即刻 FAIL，
    # 不空耗滿 timeout（r126 電池 bench EADDRINUSE 45s 盲等實錄）
    end = time.time() + timeout
    while time.time() < end:
        if proc is not None and proc.poll() is not None:
            return False
        try:
            socket.create_connection(('127.0.0.1', port), timeout=1).close()
            return True
        except OSError:
            time.sleep(0.3)
    return False

def main():
    if os.path.exists(DB):
        os.remove(DB)
    env = {**os.environ, 'PORT': str(PORT), 'DB_PATH': DB}
    log = open('/tmp/r97.log', 'wb')
    proc = subprocess.Popen(['node', '--experimental-strip-types', 'src/index.ts'],
                            cwd=HERE, env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        assert wait_port(PORT, proc), 'server up'

        # ── 1. login throughput ─────────────────────────────────────────────
        times = []
        for i in range(N_LOGIN):
            t0 = time.time()
            c = login(f'usr{i:03d}')
            times.append(time.time() - t0)
            c.close()
        times_ms = sorted(t * 1000 for t in times)
        login_p50 = times_ms[len(times_ms) // 2]
        note(f'1. login x{N_LOGIN}: p50={login_p50:.1f}ms '
             f'max={times_ms[-1]:.1f}ms  rate={N_LOGIN / sum(times):.1f}/s')

        # ── 2. ALIVE RTT distribution ───────────────────────────────────────
        c = login('benchRtt')
        rtt = []
        for _ in range(N_RTT):
            t0 = time.perf_counter()
            c.send(20000)
            deadline = time.perf_counter() + 1
            got = False
            while time.perf_counter() < deadline:
                c.sock.settimeout(0.02)
                try:
                    c.buf += c.sock.recv(65536)
                except socket.timeout:
                    continue
                frames = c._pump()
                if any(f[0] == 20000 for f in frames):
                    got = True
                    break
            if got:
                rtt.append((time.perf_counter() - t0) * 1000)
        rtt.sort()
        check(len(rtt) >= N_RTT * 0.98, f'2. echo completion {len(rtt)}/{N_RTT}')
        rtt_p50 = rtt[len(rtt) // 2]
        echo_rate = len(rtt) / (sum(rtt) / 1000)
        note(f'2. ALIVE RTT x{len(rtt)}: p50={rtt_p50:.2f}ms '
             f'p95={rtt[int(len(rtt)*0.95)]:.2f}ms max={rtt[-1]:.2f}ms  '
             f'echo={echo_rate:.0f}/s')
        c.close()

        # ── 2b. tournament/chat RTT（r151：handler 鏈延遲——store 讀路徑＋廣播路徑）──
        t = login('benchTour')
        t.send(3001)
        t.read_frames(0, timeout=1)                     # 排水：進場 bundle（r143 閘）
        p8423 = struct.pack('<III', 7, 0, 0)            # team-detail key=7 → 8367 全列表
        tour = []
        for _ in range(N_TOUR):
            t0 = time.perf_counter()
            t.send(8423, p8423)
            deadline = time.perf_counter() + 1
            got = False
            while time.perf_counter() < deadline:
                t.sock.settimeout(0.02)
                try:
                    t.buf += t.sock.recv(65536)
                except socket.timeout:
                    continue
                if any(f[0] == 8367 for f in t._pump()):
                    got = True
                    break
            if got:
                tour.append((time.perf_counter() - t0) * 1000)
        tour.sort()
        check(len(tour) >= N_TOUR * 0.98, f'2b. tour completion {len(tour)}/{N_TOUR}')
        tour_p50 = tour[len(tour) // 2]
        note(f'2b. tour 8423->8367 x{len(tour)}: p50={tour_p50:.2f}ms '
             f'p95={tour[int(len(tour)*0.95)]:.2f}ms max={tour[-1]:.2f}ms')
        pchat = struct.pack('<II', 0, 5) + b'bench' + b'\x00'   # kind0 textLen=5
        chat = []
        for _ in range(N_CHAT):
            t0 = time.perf_counter()
            t.send(5001, pchat)
            deadline = time.perf_counter() + 1
            got = False
            while time.perf_counter() < deadline:
                t.sock.settimeout(0.02)
                try:
                    t.buf += t.sock.recv(65536)
                except socket.timeout:
                    continue
                if any(f[0] == 5002 for f in t._pump()):
                    got = True
                    break
            if got:
                chat.append((time.perf_counter() - t0) * 1000)
        chat.sort()
        check(len(chat) >= N_CHAT * 0.98, f'2b. chat completion {len(chat)}/{N_CHAT}')
        chat_p50 = chat[len(chat) // 2]
        note(f'2b. chat 5001->5002 x{len(chat)}: p50={chat_p50:.2f}ms '
             f'p95={chat[int(len(chat)*0.95)]:.2f}ms max={chat[-1]:.2f}ms')
        t.close()

        # ── 3. DB write throughput (6310 compose -> mails INSERT + 6314 push) ─
        w = login('benchWr')                                    # online recipient
        w.send(3001)
        w.read_frames(0, timeout=1)
        c = login('benchDb')
        p = bytearray(39 + 4)
        p[0] = 1
        p[1:8] = b'benchWr'                                   # char15 field, equal-width slice
        p[16:21] = b'bench'
        p[37:39] = (4).to_bytes(2, 'little')
        p[39:43] = b'x' * 4
        t0 = time.time()
        for _ in range(N_DB):
            c.send(6310, bytes(p))
        time.sleep(0.5)
        pushes = w.read_frames(0, timeout=1.0)
        dt = time.time() - t0
        got = [f for f in pushes if f[0] == 6314]
        check(len(got) >= N_DB * 0.98, f'3. recipient pushes {len(got)}/{N_DB} (>=98%)')
        import sqlite3
        con = sqlite3.connect(DB)
        n = con.execute('SELECT COUNT(*) FROM mails').fetchone()[0]
        con.close()
        check(n >= 4 + N_DB * 0.98, f'3. DB rows {n} >= {4 + int(N_DB * 0.98)} (seed 4 + writes)')
        db_rate = N_DB / dt
        note(f'3. 6310 compose x{N_DB} in {dt:.2f}s -> {db_rate:.0f}/s '
             f'(INSERT + 6314 push each; rows={n})')
        c.close()
        w.close()

        # ── 4. P2P relay fan-out (4 peers, 1022 flood from P1) ──────────────
        P2P_PORT = PORT + 1
        peers = []
        for i in range(4):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(('127.0.0.1', 0))
            s.settimeout(0.02)
            # send phase (2.5s) runs undrained; default rcvbuf only fits ~277 skbs
            # (truesize ~768B each) -> kernel drops the rest. 4MB holds 500+.
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            s.sendto(b'\xD1' + inner(20005, struct.pack('<I', i + 1)),
                     ('127.0.0.1', P2P_PORT))
            time.sleep(0.05)
            try:
                s.recvfrom(4096)                                # register (20005 reply)
            except socket.timeout:
                pass
            peers.append(s)
        t0 = time.time()
        dgram = b'\xD1' + inner(1022, struct.pack('<4I3f', 1, 0, 0, 0, 1.0, 2.0, 3.0))
        for _ in range(N_RELAY):
            peers[0].sendto(dgram, ('127.0.0.1', P2P_PORT))
            time.sleep(0.005)          # 200/s < r83 per-sender relay cap 240/s
        time.sleep(1.0)
        counts = [0] * 4
        end = time.time() + 1.0
        while time.time() < end:
            for i in (1, 2, 3):
                try:
                    data, _ = peers[i].recvfrom(4096)
                    if len(data) >= 6 and data[0] == 0xD1 and \
                            int.from_bytes(data[2:4], 'little') == 1022:
                        counts[i] += 1
                except socket.timeout:
                    pass
                except OSError:
                    break
        dt = time.time() - t0 - 1.0
        per = min(counts[1:])
        note(f'4. P2P relay: 1022 x{N_RELAY} from P1 -> 3 peers in {dt:.2f}s  '
             f'per-peer min={per} ({per / dt:.0f}/s) loss={100 - min(100, per * 100 // N_RELAY)}%')
        check(per >= N_RELAY * 0.9, f'4. relay fan-out delivery >=90% (min {per}/{N_RELAY})')
        for s in peers:
            s.close()

        # ── 5. perf regression gate (r122; --check 才生效) ────────────────────
        # 邊界 = r97/r109/r117 歷史實測 × 2.5-4x（防回歸不追尖峰——flaky 取捨）
        if CHECK:
            check(login_p50 <= 200, f'5. login p50 {login_p50:.1f}ms <= 200（實測參考 48ms）')
            check(rtt_p50 <= 5, f'5. ALIVE p50 {rtt_p50:.2f}ms <= 5（實測參考 0.8-0.9ms）')
            check(echo_rate >= 500, f'5. echo {echo_rate:.0f}/s >= 500（實測參考 1215-1429/s）')
            check(db_rate >= 50, f'5. db {db_rate:.0f}/s >= 50（實測參考 132/s）')
            check(tour_p50 <= 5, f'5. tour p50 {tour_p50:.2f}ms <= 5（實測參考 0.18ms）')
            check(chat_p50 <= 5, f'5. chat p50 {chat_p50:.2f}ms <= 5（實測參考 0.16ms）')
            note('PERF GATE ' + ('OK' if failures == 0 else f'{failures} FAIL'))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill(); proc.wait()
        if os.path.exists(DB):
            os.remove(DB)

    print('BENCH DONE' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)

if __name__ == '__main__':
    main()
