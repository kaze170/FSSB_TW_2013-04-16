#!/usr/bin/env python3
"""r125 frag soak — TCP 位元組到達時序 torture（framer／recv_seq 對抗性考驗）。

既有十四段 soak 全部以「整帧一次 send()」說話——framer 的跨 feed 部分帧緩衝、
8B head/body 邊界跨 chunk、ring buffer 邊界、recv_seq 在位元組級慢速到達下的
連續性、coalesced／pipelined 同段多帧、以及 dup-login 在近同 tick 到達時的行為，
從未被考驗。r124 教訓：新時序軸挖靜態掃描看不見的缺陷。
（TCP 單一位元組流 ⇒ 同連線無幀交錯可言；跨連線交錯由 G 輪轉滴送涵蓋。）

Self-managed server (node: /tmp/r125.db PORT 52650; bun: /tmp/r126.db PORT 52654). ~17s.

Phases:
  A  byte-at-a-time：hello 1B×8 → 1497；ack 12 1B×8；cert 1031 1B×180 → [1004(0),1497]
     （plain＋加密兩態逐位元組到達；recv_seq 連續性）
  B  odd-chunk split (10,3,5,7,1,9,2)：分塊刻意跨越 8B head/body 邊界 → [1004(0),1497]
  C  coalesced：一次 sendall 3×6330(FR00..02) → 5002 tags FR00,FR01,FR02 有序
  D  pipelined burst：一次 sendall 50×6330(FRTAGi) 不讀回 → 50 枚 5002 tag 嚴格
     遞增 0..49（不失落不重排；50 op << 2000/s 速率閘）
  D2 ALIVE burst：一次 sendall 60×20000 → ≥60 枚 20000（echo 不失落；
     每枚 echo 觸發 touchSession DB UPDATE——file db 突發寫入）
  D3 160KB pipeline blast ×20000 帧（r131 真 bug #9 回歸釘——feed 切塊修復：
     單次 socket 讀取 >ring 32KB 不得 destroy 合法 pipeline）
  E  slow dribble mutating op：6310 compose 53B 逐位元組 3ms → 收件者恰收一枚
     6314、mails 測試列 ==1；6316 刪除後歸零（變異 op 僅在完整帧抵達時生效一次）
  F  duplicate-login race：
     F1 既有 X('fragDup') → 新 Y 同帳 → X 收 1004[−18] 後 EOF（50ms 延遲關閉）、Y rc0
     F2 近同 tick：P、Q 相繼 <1ms 同帳 'fragRace' → 恰一 loser [1004(0),1004(−18)]+EOF、
        另一方 rc0（r184 訂正：node/bun 同釘『恰一 loser』不變量——同 poll 週期派發序
        為運行時自由度；r125 node「嚴格先送者」probe 16/16 係時序巧合非協議語義）
  G  多連線輪轉滴送：3 socket 輪流 1B 交錯 → 3 login 全 rc0（per-session framer 隔離）
  R  ring boundary：加密帧 body 40000B（> ring 32767）一次 sendall → 連線遭 destroy
     （EOF）；server 存活＋fresh login
  I  socket 遽然拆除（r127；probe 定案：RST → close 事件照常觸發 → closeSession）：
     I1 RST after login（SO_LINGER 0）→ sessions row 落 'closed'＋server 存活
     I2 close mid-plain-frame（3/8 hello）＋close after hello 未讀 1497（server 寫死 socket）
     I3 close mid-encrypted-frame（cert 100/180——部分帧在 ring 中遇 EOF destroy）
     I4 churn ×50（25 無資料即關＋25 握手後即關）→ server 存活
     I5 sessions 一致性：state != 'closed' == 0（全部拆除客端皆走完 close 清理）
  H  終態：fresh login＋3001 entry ≥10 帧；dribble 進行中 SIGTERM → exit 0
     （半帧在 ring 中的優雅關機）

Run: python3 soak-frag.py        # node 變體（r125）
     python3 soak-frag.py bun    # bun 變體（r126）——bun 的 socket data 事件切分與
                                 #   node 不同，framer 行為第二運行時釘死；bun 缺失
                                 #   自 SKIP rc0（沿襲 soak-bun/smoke:bun 慣例）
     (re-runnable: fresh DB each run)
"""
import os
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time

RUNTIME = sys.argv[1] if len(sys.argv) > 1 else 'node'
if RUNTIME not in ('node', 'bun'):
    print(f'usage: soak-frag.py [node|bun]（got {RUNTIME!r}）')
    sys.exit(2)
if RUNTIME == 'bun' and not shutil.which('bun'):
    print('SKIP soak-frag bun（bun 未安裝——node-only 環境保持電池綠）')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52650 if RUNTIME == 'node' else 52654   # server 另自綁 P2P/observer ＋1/＋2

DB = '/tmp/r125.db' if RUNTIME == 'node' else '/tmp/r126.db'
LOG = '/tmp/r125-frag.log' if RUNTIME == 'node' else '/tmp/r126-frag-bun.log'
ALIVE = 20000
failures = 0

sys.path.insert(0, os.path.join(HERE, '..', 'reference'))
from fscodec_reference import Endpoint, plain_wire, keys_from_handshake  # noqa: E402


def check(cond, msg):
    global failures
    print(('ok: ' if cond else 'FAIL: ') + msg, flush=True)
    if not cond:
        failures += 1


def ops(frames):
    return [f[0] for f in frames]


def no_alive(frames):
    return [f for f in frames if f[0] != ALIVE]


def cert_for(name):
    c = bytearray(172)
    c[70:70 + len(name)] = name.encode()
    return bytes(c)


class Client:
    def __init__(self, port=PORT):
        # r184: 5s→20s——D3 160KB blast 後 server echo 積壓 churn 期間新 login 握手在
        # 冷/慢沙盒可逾 5s（r183 綠→r184 連兩輪 E 階段 TimeoutError 實證）；逾時僅慢時生效
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=20)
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

    def _pump(self):
        out = []
        while len(self.buf) >= 8:
            head = self.buf[:8]
            if self.cli is None:   # plain 握手期：len 在 [6:8] LE
                ln = head[6] | (head[7] << 8)
            else:
                w = self.cli.recv.w
                ln = ((head[2] | (head[4] << 8)) ^ w) & 0xFFFF
            if len(self.buf) < 8 + ln:
                break
            frame, self.buf = self.buf[:8 + ln], self.buf[8 + ln:]
            if self.cli is None:
                out.append((int.from_bytes(frame[4:6], 'little'), frame[8:], True))
            else:
                out.append(self.cli.decode(frame))
        return out

    def read_frames(self, want, timeout=2.0):
        self.sock.settimeout(0.05)
        deadline = time.time() + timeout
        got = []
        while time.time() < deadline and (want <= 0 or len(got) < want):
            try:
                chunk = self.sock.recv(65536)
                if not chunk:
                    self.eof = True
                    break
                self.buf += chunk
            except socket.timeout:
                continue
            got.extend(self._pump())
        return got

    def wait_eof(self, timeout=2.0):
        if self.eof:
            return True
        self.sock.settimeout(0.05)
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                if self.sock.recv(4096) == b'':
                    return True
            except socket.timeout:
                continue
            except OSError:
                return True
        return False

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def dribble(c, data, sizes=(1,), sleep=0.002):
    """send `data` in chunk sizes cycling through `sizes`（位元組到達 torture）"""
    off = 0
    i = 0
    while off < len(data):
        n = sizes[i % len(sizes)]
        c.send_raw(data[off:off + n])
        off += min(n, len(data) - off)
        i += 1
        if sleep:
            time.sleep(sleep)


def read_until(c, pred, timeout=3.0, slice_t=0.15):
    """accumulate frames until pred(got) or deadline（早退；不受環境 20000 推送拖延）"""
    deadline = time.time() + timeout
    got = []
    while time.time() < deadline:
        got += c.read_frames(0, timeout=slice_t)
        if pred(got):
            break
    return got


def read_login(c, timeout=10.0):   # r184: 3.0→10.0（同 handshake 20s 硬化——慢沙盒餘裕）
    fl = read_until(c, lambda g: ops(no_alive(g))[-2:] == [1004, 1497], timeout)
    return no_alive(fl)


def login(name, port=PORT):
    c = Client(port)
    c.handshake()
    c.send(1031, cert_for(name))
    fl = read_login(c)
    assert ops(fl) == [1004, 1497] and fl[0][1][0] == 0, f'login {name}: {ops(fl)}'
    return c


def chat_frame(c, tag):
    """6330 payload: [u8 flag][text ≤15B] — 5002 reply echoes text at offset 24"""
    payload = bytes([0]) + tag + b'\x00' * (15 - len(tag))
    return c.cli.encode(6330, payload)


def tag_of_5002(f):
    p = f[1]
    end = p.find(0, 24)
    return bytes(p[24:end if end >= 0 else len(p)])


def login_codes(frames):
    return [struct.unpack_from('<i', f[1], 0)[0] for f in frames if f[0] == 1004]




def free_wait(port, timeout=75):
    # r114 慣例（soak-config）：等 TCP 埠真正可 bind——前段客端 ephemeral 埠隨機撞上
    # 本 soak 埠且處於 60s TIME_WAIT 時，node 無 SO_REUSEADDR 的 bind 會 EADDRINUSE
    # （r136 verify 實錄：frag:bun 數十連線之一撞 52660）。
    # r184 訂正：探測 bind **不得**設 SO_REUSEADDR——REUSEADDR 探測會略過 TIME_WAIT
    # 說「free」，而 node 真 bind（無 REUSEADDR）照樣 EADDRINUSE（r184 verify 實錄：
    # H2 SIGTERM 主動斷 ~16 連線→server 側 TIME_WAIT 60s→兩輪 spawn 全撞窗）。
    # 探測須與真 bind 同約束；timeout 30→75s 蓋滿 TIME_WAIT 窗。慢時才等＝常態零成本。
    end = time.time() + timeout
    while time.time() < end:
        s = socket.socket()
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
    free_wait(PORT + 2)
    log = open(LOG, 'ab')
    proc = subprocess.Popen([RUNTIME, 'src/index.ts'], cwd=HERE,
                            env={**os.environ, 'PORT': str(PORT), 'DB_PATH': DB},
                            stdout=log, stderr=subprocess.STDOUT)
    # r184: spawn 後存活守衛——若 proc 秒死（EADDRINUSE exit(1)）立刻爆清晰訊息，
    # 避免客端連到殘留聽者產生詭異失敗（r184 verify 實錄：got [10]/Connection refused）
    time.sleep(1.0)
    assert proc.poll() is None, \
        f'frag spawn: server died instantly (rc={proc.poll()}) — port {PORT} taken mid-window; see {LOG}'
    return proc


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


def rss_kb(pid):
    try:
        for l in open(f'/proc/{pid}/status'):
            if l.startswith('VmRSS'):
                return int(l.split()[1])
    except OSError:
        pass
    return 0


def main():
    if os.path.exists(DB):
        os.remove(DB)
    proc = spawn()
    try:
        check(wait_up(proc), 'P0. server up（file db）')

        # ── A. byte-at-a-time handshake + login ─────────────────────────────
        A = Client()
        dribble(A, plain_wire(10), sleep=0.002)
        f = read_until(A, lambda g: ops(g) == [1497], timeout=3)
        check(ops(f) == [1497], f'A1. hello 1B×8 → 1497（got {ops(f)}）')
        A.buf = b''
        skey, ckey = keys_from_handshake(f[0][1])
        A.cli = Endpoint(skey, ckey, False)
        A.cli.enabled = True
        dribble(A, plain_wire(12), sleep=0.002)
        dribble(A, A.cli.encode(1031, cert_for('fragA')), sleep=0.002)
        fl = read_login(A)
        check(ops(fl) == [1004, 1497] and fl[0][1][0] == 0,
              f'A2. ack＋cert 逐位元組 → [1004(0),1497]（got {ops(fl)}）')
        A.send(3001)
        A.read_frames(0, timeout=0.6)
        A.close()
        time.sleep(0.3)

        # ── B. odd-chunk split（跨越 8B head/body 邊界）───────────────────────
        B = Client()
        B.handshake()
        dribble(B, B.cli.encode(1031, cert_for('fragB')),
                sizes=(10, 3, 5, 7, 1, 9, 2), sleep=0.001)
        fl = read_login(B)
        check(ops(fl) == [1004, 1497] and fl[0][1][0] == 0,
              f'B. cert 奇數分塊 (10,3,5,7,1,9,2) 跨 head/body 邊界 → [1004(0),1497]'
              f'（got {ops(fl)}）')
        B.close()
        time.sleep(0.3)

        # ── C. coalesced frames in one segment ──────────────────────────────
        Cc = login('fragC')
        Cc.send(3001)
        Cc.read_frames(0, timeout=0.6)
        Cc.send_raw(chat_frame(Cc, b'FR00') + chat_frame(Cc, b'FR01')
                    + chat_frame(Cc, b'FR02'))
        f = read_until(Cc, lambda g: sum(1 for x in g if x[0] == 5002) >= 3,
                       timeout=2)
        tags = [tag_of_5002(x) for x in f if x[0] == 5002]
        check(tags == [b'FR00', b'FR01', b'FR02'],
              f'C. 同段三帧 coalesced → 5002 tags 有序（got {tags}）')
        Cc.close()
        time.sleep(0.3)

        # ── D. pipelined burst：50 帧不讀回 ──────────────────────────────────
        D = login('fragD')
        D.send(3001)
        D.read_frames(0, timeout=0.6)
        burst = b''.join(chat_frame(D, b'FR%02d' % i) for i in range(50))
        t0 = time.time()
        D.send_raw(burst)
        f = read_until(D, lambda g: sum(1 for x in g if x[0] == 5002) >= 50,
                       timeout=4)
        dt = time.time() - t0
        tags = [tag_of_5002(x) for x in f if x[0] == 5002]
        check(tags == [b'FR%02d' % i for i in range(50)],
              f'D. pipelined 50 帧 → 5002 tag 嚴格遞增 0..49、無失落不重排'
              f'（got {len(tags)} 枚 dt={dt:.2f}s）')
        # D2: ALIVE burst——每枚 echo 觸發 touchSession（file db 突發寫）
        D.send_raw(b''.join(D.cli.encode(ALIVE) for _ in range(60)))
        f = read_until(D, lambda g: sum(1 for x in g if x[0] == ALIVE) >= 60,
                       timeout=4)
        n_alive = sum(1 for x in f if x[0] == ALIVE)
        check(n_alive >= 60,
              f'D2. ALIVE burst 60 → echo ≥60（環境推送只增不減；got {n_alive}）')
        # D3: 160KB pipeline blast（r131 真 bug #9 回歸釘——feed 切塊修復前：
        # 單次 socket 讀取 >32KB（負載 backlog）→ ring full → destroy → 客端
        # BrokenPipe；修後任何讀塊切分皆存活）
        D.send_raw(b''.join(D.cli.encode(ALIVE) for _ in range(20000)))
        f = read_until(D, lambda g: sum(1 for x in g if x[0] == ALIVE) >= 500,
                       timeout=3)
        n_echo = sum(1 for x in f if x[0] == ALIVE)
        probe_ok = True
        try:
            D.send_raw(D.cli.encode(ALIVE))
        except (BrokenPipeError, OSError):
            probe_ok = False
        f2 = read_until(D, lambda g: any(x[0] == ALIVE for x in g), timeout=1.5)
        probe_ok = probe_ok and any(x[0] == ALIVE for x in f2)
        check(n_echo >= 500 and probe_ok and proc.poll() is None,
              f'D3. 160KB pipeline blast → 存活＋echo {n_echo}＋probe OK'
              f'（feed 切塊修復釘；修前 destroy＝真 bug #9）')
        D.close()
        time.sleep(0.3)

        # ── E. slow dribble mutating op（compose mail）───────────────────────
        E = login('fragE')
        E2 = login('fragE2')
        for c in (E, E2):
            c.send(3001)
            c.read_frames(0, timeout=0.6)
        pm = bytearray(45)
        pm[0] = 1
        pm[1:8] = b'fragE2'
        pm[16:21] = b'fg'
        pm[37:39] = (6).to_bytes(2, 'little')
        pm[39:45] = b'frmale'
        dribble(E, E.cli.encode(6310, bytes(pm)), sleep=0.003)
        f = read_until(E2, lambda g: any(x[0] == 6314 for x in g), timeout=2)
        mids = [struct.unpack_from('<I', x[1], 37)[0] for x in f if x[0] == 6314]
        rows = db_q('SELECT COUNT(*) FROM mails WHERE recipient IS NOT NULL')[0][0]
        check(len(mids) == 1 and rows == 1,
              f'E1. compose 53B 逐位元組 → 恰一枚 6314（mids={mids}）、mails 測試列 rows={rows}（期望 1）')
        for mid in sorted(set(mids)):
            E2.send(6316, bytes([7, 2, mid]))
            E2.read_frames(0, timeout=0.4)
        rows = db_q('SELECT COUNT(*) FROM mails WHERE recipient IS NOT NULL')[0][0]
        check(rows == 0, f'E2. 6316 刪除後測試列歸零（rows={rows}）')
        E.close()
        E2.close()
        time.sleep(0.3)

        # ── F. duplicate-login race ─────────────────────────────────────────
        X = login('fragDup')
        X.send(3001)
        X.read_frames(0, timeout=0.6)
        Y = Client()
        Y.handshake()
        Y.send(1031, cert_for('fragDup'))
        fy = read_login(Y)
        check(ops(fy) == [1004, 1497] and fy[0][1][0] == 0,
              f'F1a. 新 session Y rc0（got {ops(fy)}）')
        fx = read_until(X, lambda g: any(x[0] == 1004 for x in g), timeout=1.5)
        codes = login_codes(fx)
        eof = X.wait_eof(timeout=1.5)
        check(codes == [-18] and eof,
              f'F1b. 舊 session X → 1004[−18] 後 EOF（codes={codes} eof={eof}）')
        Y.close()
        time.sleep(0.3)
        # F2: 近同 tick（<1ms 相繼）——dup-login「恰一 loser」協議不變量。
        #   r184 訂正：雙 socket 同一 poll 週期 readable 時派發順序＝**運行時自由度**
        #   （r125 node probe 16/16「先送者＝舊被踢」係時序巧合非協議語義——本輪慢沙盒
        #   實證 node gap=0 跨 run 可反轉，同 bun r126 早證）→ node/bun 同釘不變量：
        #   恰一方 [0,-18]+EOF、另一方 [0] 存活（順序確定案已由 F1 嚴格釘）。
        P = Client(); P.handshake()
        Q = Client(); Q.handshake()
        P.send(1031, cert_for('fragRace'))
        Q.send(1031, cert_for('fragRace'))
        t_end = time.time() + 2.0
        fp = []
        fq = []
        while time.time() < t_end and not (P.eof and Q.eof):
            fp += P.read_frames(0, timeout=0.1)
            fq += Q.read_frames(0, timeout=0.1)
        p_codes, q_codes = login_codes(fp), login_codes(fq)
        p_lose = p_codes == [0, -18] and P.eof
        q_lose = q_codes == [0, -18] and Q.eof
        info = (f'P={p_codes}{"EOF" if P.eof else ""} Q={q_codes}{"EOF" if Q.eof else ""}')
        check((p_lose and q_codes == [0] and not Q.eof)
              or (q_lose and p_codes == [0] and not P.eof),
              f'F2. 近同 tick dup-login（恰一 loser 不變量；同 poll 週期派發序'
              f'為運行時自由度——r184 node 實證反轉）{info}')
        P.close(); Q.close()
        time.sleep(0.3)

        # ── G. 多連線輪轉滴送（per-session framer 隔離）───────────────────────
        gs = []
        for i in range(3):
            c = Client()
            c.handshake()
            c.cert_bytes = c.cli.encode(1031, cert_for(f'fragG{i}'))
            c.off = 0
            gs.append(c)
        while any(c.off < len(c.cert_bytes) for c in gs):
            for c in gs:
                if c.off < len(c.cert_bytes):
                    c.send_raw(c.cert_bytes[c.off:c.off + 1])
                    c.off += 1
        ok_g = 0
        for c in gs:
            fl = read_login(c)
            if ops(fl) == [1004, 1497] and fl[0][1][0] == 0:
                ok_g += 1
            c.close()
        check(ok_g == 3, f'G. 3 連線輪轉 1B 交錯 → 3 login 全 rc0（{ok_g}/3）')
        time.sleep(0.3)

        # ── R. ring boundary（body > ring 32767 → destroy）───────────────────
        R = login('fragR')
        R.send(3001)
        R.read_frames(0, timeout=0.6)
        R.send_raw(R.cli.encode(1, b'\xab' * 40000))
        eof = R.wait_eof(timeout=2)
        check(eof, 'R1. 40008B 超限帧一次抵達 → 連線遭 destroy（EOF）')
        R.close()
        Z = login('fragZ')
        Z.send(3001)
        f = read_until(Z, lambda g: len(no_alive(g)) >= 10, timeout=2)
        check(len(no_alive(f)) >= 10,
              f'R2. destroy 後 server 存活：fresh login＋entry（{len(no_alive(f))} 帧）')
        Z.close()
        time.sleep(0.3)

        # ── I. socket 遽然拆除（RST／幀中斷線／churn）─────────────────────────
        RI = login('fragRst')
        RI.send(3001)
        RI.read_frames(0, timeout=0.6)
        open_rows = db_q("SELECT COUNT(*) FROM sessions WHERE state != 'closed'")[0][0]
        check(open_rows >= 1,
              f'I1a. login 後 sessions row online（open={open_rows}）')
        RI.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                           struct.pack('ii', 1, 0))
        RI.close()   # SO_LINGER 0 + close = RST（非優雅拆除）
        time.sleep(0.8)
        open_rows = db_q("SELECT COUNT(*) FROM sessions WHERE state != 'closed'")[0][0]
        alive = proc.poll() is None
        check(open_rows == 0 and alive,
              f'I1b. RST → close 事件照常觸發：sessions row 落 closed（open={open_rows}）'
              f'＋server 存活（alive={alive}；probe r127 定案）')
        # I2: close mid-plain-frame ＋ close after hello（server 寫死 socket）
        t2 = socket.create_connection(('127.0.0.1', PORT), timeout=5)
        t2.sendall(plain_wire(10)[:3])   # partial hello
        t2.close()
        t3 = socket.create_connection(('127.0.0.1', PORT), timeout=5)
        t3.sendall(plain_wire(10))       # full hello，不讀 1497 即關（EPIPE 路徑）
        t3.close()
        time.sleep(0.3)
        check(proc.poll() is None, 'I2. mid-plain-frame／hello 後即關 → server 存活')
        # I3: close mid-encrypted-frame（cert 100/180——部分帧在 ring 中遇 EOF）
        T4 = Client()
        T4.handshake()
        cf4 = T4.cli.encode(1031, cert_for('fragT4'))
        T4.send_raw(cf4[:100])
        T4.close()
        time.sleep(0.3)
        check(proc.poll() is None, 'I3. mid-encrypted-frame close → server 存活')
        # I4: churn ×50（25 無資料即關＋25 握手後即關）
        for i in range(50):
            cc = Client() if i % 2 else socket.create_connection(('127.0.0.1', PORT), timeout=5)
            if i % 2:
                cc.handshake()
            cc.close()
        time.sleep(0.5)
        check(proc.poll() is None, 'I4. churn x50（25 裸連＋25 握手後即關）→ server 存活')
        # I5: sessions 一致性（全部拆除客端皆走完 close 清理）
        open_rows = db_q("SELECT COUNT(*) FROM sessions WHERE state != 'closed'")[0][0]
        check(open_rows == 0,
              f'I5. sessions 一致性：state != closed == 0（open={open_rows}）')

        # ── H. 終態：fresh login；dribble 進行中 SIGTERM ─────────────────────
        H = login('fragH')
        H.send(3001)
        f = read_until(H, lambda g: len(no_alive(g)) >= 10, timeout=2)
        check(len(no_alive(f)) >= 10,
              f'H1. fresh login＋entry（{len(no_alive(f))} 帧）')
        tail = H.cli.encode(1031, cert_for('fragTail'))
        acc = 0

        def drip():
            nonlocal acc
            try:
                while acc < len(tail):
                    H.send_raw(tail[acc:acc + 1])
                    acc += 1
                    time.sleep(0.01)
            except OSError:
                pass
        th = threading.Thread(target=drip, daemon=True)
        th.start()
        time.sleep(1.0)   # 半帧在 server ring 中（~100/180B）
        print(f'info: RSS {rss_kb(proc.pid) / 1024:.1f} MB')
        proc.terminate()
        try:
            proc.wait(timeout=10)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = proc.returncode
        th.join(timeout=3)
        check(rc == 0, f'H2. 半帧 dribble 中 SIGTERM → exit 0（got {rc}；drip {acc}/{len(tail)}）')
        H.close()
        accs = db_q('SELECT COUNT(*) FROM accounts')[0][0]
        print(f'info: accounts={accs}')
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if os.path.exists(DB):
            os.remove(DB)

    print(f'SOAK FRAG DONE ({RUNTIME})' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
