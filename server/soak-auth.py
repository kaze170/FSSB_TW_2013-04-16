#!/usr/bin/env python3
"""r135 auth boundary soak — 認證/握手/同名踢除邊界軸。

e2e-live 只釘 happy-path login＋單發 dup-kick（r97/r61）；本 soak 考驗**邊界面**：
握手狀態機三態的越序 destroy（PLAIN 收非 10／SENT_HELLO 收非 12／ENCRYPTED 重
hello）、login payload 邊界（截斷→cert 零填充、0B 空載→空名帳號、15B 滿名、
非 UTF8 垃圾名、cert37 wire 回填逐位元組）、**同名 dup-kick cascade ×5**
（每舊席恰一枚 1004[-18]＋EOF；DB accounts upsert==1／sessions==5）、room 中
舊席被踢（成員收 teardown→grace 逾時 sweep→新席 fresh create 無殘留）、同連線
再 1031 不踢、3407 未登入可問（無閘）、32118 短載忽略、未知 op 無回應、
1003/1023/1031 三形等價、50 名 burst login＋DB 對帳。

Self-managed server (node: /tmp/r138.db PORT 52710; bun: /tmp/r139.db PORT 52714;
RECONNECT_GRACE_MS=3000; VERBOSE=1). ~55s。

Phases:
  S1  握手閘三態 destroy＋log forensics＋fresh login 正常
  S2  payload 邊界 ×6（截斷/空載/滿名/匿名互踢/垃圾名/cert 回填）
  S3  dup-kick cascade ×5＋DB 對帳＋room 中被踢＋同連線再登入
  S4  3407 無閘／32118 短載／未知 op／三形等價
  S5  50 名 burst login＋DB 對帳
  S6  RSS＋SIGTERM exit 0

Run: python3 soak-auth.py        # node 變體
     python3 soak-auth.py bun    # bun 變體（缺失自 SKIP rc0）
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
    print(f'usage: soak-auth.py [node|bun]（got {RUNTIME!r}）')
    sys.exit(2)
if RUNTIME == 'bun' and not shutil.which('bun'):
    print('SKIP soak-auth bun（bun 未安裝——node-only 環境保持電池綠）')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52710 if RUNTIME == 'node' else 52714   # server 另自綁 P2P +1／observer +2
DB = '/tmp/r138.db' if RUNTIME == 'node' else '/tmp/r139.db'
LOG = '/tmp/r138-auth.log' if RUNTIME == 'node' else '/tmp/r139-auth-bun.log'
GRACE_MS = 3000
ALIVE = 20000
PLAYING_BUNDLE = [8304, 7071, 9171, 9177, 6140, 9135, 9141, 9142, 6140, 9135, 9141, 9142, 8072]
failures = 0
conns = []   # 終清場

sys.path.insert(0, os.path.join(HERE, '..', 'reference'))
from fscodec_reference import Endpoint, plain_wire, keys_from_handshake  # noqa: E402


def check(cond, msg):
    global failures
    print(('ok: ' if cond else 'FAIL: ') + msg, flush=True)
    if not cond:
        failures += 1


def cert_for(name, size=172):
    c = bytearray(size)
    nb = name.encode() if isinstance(name, str) else name
    c[70:70 + len(nb)] = nb
    return bytes(c)


class Client:
    def __init__(self, port=PORT):
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=5)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buf = b''
        self.cli = None
        self.eof = False
        conns.append(self)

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

    def hello_only(self):
        """握手到 SENT_HELLO（收 1497 S2C 但不送 12）——S1b 越序探針用。"""
        self.sock.sendall(plain_wire(10))
        while len(self.buf) < 24:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError('eof during hello')
            self.buf += chunk
        self.buf = b''

    def send(self, opcode, payload=b''):
        self.sock.sendall(self.cli.encode(opcode, payload))

    def send_plain(self, opcode, payload=b''):
        self.sock.sendall(plain_wire(opcode, payload))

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

    def read_any(self, timeout=1.0, drop_alive=True):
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
            for f in self._pump():
                if drop_alive and f[0] == ALIVE:
                    continue
                got.append(f)
        return got

    def drain_to_eof(self, timeout=1.5):
        """讀到 EOF（或逾時）——收集踢除前的尾幀（1004[-18] 等）。"""
        self.sock.settimeout(0.1)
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
            except OSError:
                self.eof = True
                break
            for f in self._pump():
                if f[0] != ALIVE:
                    got.append(f)
        return got

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def ops(frames):
    return [x[0] for x in frames]


def login_full(payload, op=1031):
    """login（want-早退慣例 r133/r134）→ (client, frames)。"""
    c = Client(PORT)
    c.handshake()
    c.send(op, payload)
    deadline = time.time() + 3
    f = []
    while time.time() < deadline:
        f += [x for x in c.read_any(timeout=0.1) if x[0] != ALIVE]
        if ops(f)[:2] == [1004, 1497]:
            break
    return c, f


def login(name):
    c, f = login_full(cert_for(name))
    assert ops(f)[:2] == [1004, 1497] and f[0][1][0] == 0, f'login {name}: {ops(f)}'
    return c


def login_ok(payload, op=1031, tag=''):
    c, f = login_full(payload, op)
    ok = ops(f)[:2] == [1004, 1497] and len(f) >= 2 and f[0][1][0] == 0 and f[1][1] == b'\x00\x00\x00\x00'
    check(ok, f'{tag} 1004+1497(0)（got {ops(f)[:4]}）')
    return c, f


def probe(c):
    """3407→3408 健康探針（r118 echo 計數法——auth 3407 有 handler 可當回聲）。"""
    c.send(3407)
    f = [x for x in c.read_any(timeout=1.5) if x[0] != ALIVE]
    return ops(f) == [3408]


def db_scalar(sql):
    con = sqlite3.connect(f'file:{DB}?mode=ro', uri=True, timeout=3)
    try:
        return con.execute(sql).fetchone()[0]
    finally:
        con.close()


def start_match(host, member):
    """15301 ready → 6022 → 6301 → 9100 ×2 → playing（6047 重試慣例 r96）"""
    member.send(15301)
    host.read_any(timeout=1.0)
    member.read_any(timeout=1.0)
    host.send(6022)
    fa = [x for x in host.read_any(timeout=1.5) if x[0] != ALIVE]
    if ops(fa) == [6047]:   # ready 歸零 → 再 toggle
        member.send(15301)
        host.read_any(timeout=1.0)
        member.read_any(timeout=1.0)
        host.send(6022)
        fa = [x for x in host.read_any(timeout=1.5) if x[0] != ALIVE]
    assert ops(fa) == [6301], f'6022 -> {ops(fa)}'
    member.read_any(timeout=1.0)
    host.send(9100)
    host.read_any(timeout=0.4)
    member.send(9100)
    fh = [x for x in host.read_any(timeout=2) if x[0] != ALIVE]
    fm = [x for x in member.read_any(timeout=2) if x[0] != ALIVE]
    assert ops(fh) == PLAYING_BUNDLE and ops(fm) == PLAYING_BUNDLE, \
        f'playing: {ops(fh)[:6]}.../{ops(fm)[:6]}...'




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
    free_wait(PORT + 2)
    log = open(LOG, 'ab')
    return subprocess.Popen(
        [RUNTIME, 'src/index.ts'], cwd=HERE,
        env={**os.environ, 'PORT': str(PORT), 'DB_PATH': DB,
             'RECONNECT_GRACE_MS': str(GRACE_MS), 'VERBOSE': '1'},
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


def rss_mb(pid):
    try:
        with open(f'/proc/{pid}/status') as fh:
            for line in fh:
                if line.startswith('VmRSS:'):
                    return int(line.split()[1]) / 1024
    except OSError:
        pass
    return -1.0


def main():
    global failures
    for p in (DB, LOG):
        if os.path.exists(p):
            os.remove(p)   # log 亦清——S1d forensics 須 fresh
    proc = spawn()
    try:
        check(wait_up(proc), 'P0. server up（file db；grace 3000ms；VERBOSE）')

        # ── S1. 握手閘三態 ────────────────────────────────────────────────
        ra = Client()
        ra.send_plain(1031)   # PLAIN 態收非 10
        end = time.time() + 1.5
        eof_a = False
        while time.time() < end:
            try:
                chunk = ra.sock.recv(4096)
                if not chunk:
                    eof_a = True
                    break
            except socket.timeout:
                continue
        check(eof_a, 'S1a. PLAIN 態收 1031（非 hello）→ destroy（EOF）')
        ra.close()

        rb = Client()
        rb.hello_only()
        rb.send_plain(1003)   # SENT_HELLO 態收非 12
        end = time.time() + 1.5
        eof_b = False
        while time.time() < end:
            try:
                chunk = rb.sock.recv(4096)
                if not chunk:
                    eof_b = True
                    break
            except socket.timeout:
                continue
        check(eof_b, 'S1b. SENT_HELLO 態收 1003（非 ack）→ destroy（EOF）')
        rb.close()

        # ENCRYPTED 態竄改 tag（P[0]^0xFF → recv_seq 不符）→ decode 閘 destroy
        rc_ = Client()
        rc_.handshake()
        bad = bytearray(rc_.cli.encode(10, b''))
        bad[0] ^= 0xFF
        rc_.sock.sendall(bytes(bad))
        got_c = rc_.drain_to_eof(1.5)
        check(rc_.eof, f'S1c. ENCRYPTED 態 tag 竄改 → destroy（recv_seq mismatch；{ops(got_c)} 幀）')
        rc_.close()

        # plain 幀丟入 ENCRYPTED 態：長度欄經 XOR 重解讀成大幀等不到 → 懸掛（非 destroy）
        rh_ = Client()
        rh_.handshake()
        rh_.send_plain(10)
        rh_.drain_to_eof(1.0)
        check(not rh_.eof, 'S1c2. ENCRYPTED 態收 plain 幀 → 懸掛（非 destroy、無 crash；server 健康由 S1e 驗）')
        rh_.close()

        logtxt = open(LOG, errors='replace').read()
        check('plain: expected hello 10' in logtxt
              and 'plain: expected ack 12' in logtxt
              and 'recv_seq mismatch' in logtxt,
              'S1d. log forensics ×3（expected hello 10／expected ack 12／recv_seq mismatch）')

        e = login('Fresh')
        check(probe(e), 'S1e. 三度 destroy 後 fresh login＋3407 探針（server 健康）')

        # ── S2. payload 邊界 ─────────────────────────────────────────────
        # 100B 截斷：cert 區（118..155）不存在 → 1004 cert 37B 零填充
        p100 = bytearray(100)
        p100[70:74] = b'Tiny'
        c2a, f2a = login_ok(bytes(p100), tag='S2a. 100B 截斷載')
        f1004 = f2a[0][1]
        # 1004 佈局：i32(4)+name21+grade4+cash4+2B+count4+8×servers+cert37+adult1
        # seed MVP_SERVERS=2 → cert@55、總長 93
        check(len(f1004) == 93 and f1004[55:92] == b'\x00' * 37 and f1004[35:39] == (2).to_bytes(4, 'little'),
              f'S2a. 1004 93B（2 servers）＋cert 37B 零填充（len={len(f1004)}）')

        # 0B 空載 → 空名帳號
        c2b, _ = login_ok(b'', tag='S2b. 0B 空載（空名帳號）')
        check(probe(c2b), 'S2b. 空名 session 3407 探針（可服務）')

        # 15B 滿名無 NUL
        name15 = 'abcdefghijklmno'
        c2c, f2c = login_ok(cert_for(name15), tag='S2c. 15B 滿名（無 NUL）')
        echo = f2c[0][1][4:25]
        check(echo[:15] == name15.encode() and echo[15:] == b'\x00' * 6,
              'S2c. 1004 name[21] 回顯 15B＋尾零')

        # 第二個空名 → 匿名互踢（dup-kick 語義對空名一體適用）
        c2d, _ = login_ok(b'', tag='S2d. 第二空名登入')
        old = c2b.drain_to_eof(1.5)
        check(c2b.eof and ops(old)[-1:] == [1004] and old[-1][1] == struct.pack('<i', -18),
              f'S2d. 匿名互踢：第一空名收 1004[-18]＋EOF（got {ops(old)}）')

        # 非 UTF8 垃圾名 → TextDecoder replace，不炸
        junk = bytes([0xFF, 0xFE, 0x80, 0x81, 0xF5])
        c2e, _ = login_ok(cert_for(junk), tag='S2e. 非 UTF8 垃圾名（decode replace）')
        check(probe(c2e), 'S2e. 垃圾名 session 存活')

        # cert37 wire 回填逐位元組
        certp = bytearray(cert_for('CertEcho'))
        certp[118:155] = bytes(range(37))
        c2f, f2f = login_ok(bytes(certp), tag='S2f. cert37 回填')
        check(f2f[0][1][55:92] == bytes(range(37)),
              'S2f. 1004 cert[37] == 載入 cert37 逐位元組（wire fidelity）')

        # ── S3. 同名 dup-kick ────────────────────────────────────────────
        olds = []
        cur = login('Churn')
        cascade_ok = True
        for i in range(4):   # c2..c5 依序踢前一席
            nxt = login('Churn')
            tail = cur.drain_to_eof(1.5)
            if not (cur.eof and ops(tail) == [1004] and tail[-1][1] == struct.pack('<i', -18)):
                cascade_ok = False
                check(False, f'S3a. cascade#{i + 1} 舊席 [-18]+EOF（got {ops(tail)} eof={cur.eof}）')
                nxt.close()
                cur = nxt
                break
            olds.append(cur)
            cur.close()
            cur = nxt
        if cascade_ok:
            check(True, 'S3a. dup-kick cascade ×5：舊席 ×4 各恰一枚 1004[-18]＋EOF（50ms 延遲關閉）')
        check(probe(cur), 'S3a. 末席存活＋可服務')

        accts = db_scalar("SELECT COUNT(*) FROM accounts WHERE login_name = 'Churn'")
        sess = db_scalar("SELECT COUNT(*) FROM sessions WHERE account_id = "
                         "(SELECT id FROM accounts WHERE login_name = 'Churn')")
        check(accts == 1 and sess == 5,
              f'S3b. DB：accounts upsert==1／sessions==5（got {accts}/{sess}）')

        # room 中舊席被踢：成員收 teardown；grace 逾時 sweep 後新席 fresh create
        rh = login('RoomHost')
        rh.send(3001)
        rh.read_any(timeout=1.5)
        pc = bytearray(75)
        pc[58:62] = (4).to_bytes(4, 'little')
        pc[62:66] = b'\xff' * 4
        pc[66:74] = b'\xff' * 8
        rh.send(3005, bytes(pc))
        room_key = None
        for x in [x for x in rh.read_any(timeout=1.5) if x[0] != ALIVE]:
            if x[0] == 3002:
                room_key = struct.unpack_from('<I', x[1], 8)[0]
        m = login('Mem')
        m.send(3001)
        m.read_any(timeout=1.5)
        pj = bytearray(20)
        pj[8:12] = room_key.to_bytes(4, 'little', signed=True)
        pj[12:20] = b'\xff' * 8
        m.send(3007, bytes(pj))
        m.read_any(timeout=1.5)
        rh.read_any(timeout=0.8)
        start_match(rh, m)
        rh2, _ = login_ok(cert_for('RoomHost'), tag='S3c. room 中同名再登入')
        tail = rh.drain_to_eof(1.5)
        kick_ok = rh.eof and ops(tail)[-1:] == [1004] and tail[-1][1] == struct.pack('<i', -18)
        time.sleep(GRACE_MS / 1000 + 0.8)   # ghost 逾時 sweep（r133 D 慣例）——teardown 此時才到
        mt = ops([x for x in m.read_any(timeout=2.5) if x[0] != ALIVE])
        check(kick_ok and (76 in mt or 6017 in mt),
              f'S3c. room 中舊席 [-18]+EOF＋sweep 後成員收 teardown（M got {mt[:8]}；76/6017）')
        rh2.send(3001)
        fentry = [x for x in rh2.read_any(timeout=2) if x[0] != ALIVE]
        check(4010 not in ops(fentry), f'S3c. sweep 後 3001＝正常 entry 非 restore（{ops(fentry)[:6]}）')
        rh2.send(3005, bytes(pc))
        new_key = None
        for x in [x for x in rh2.read_any(timeout=1.5) if x[0] != ALIVE]:
            if x[0] == 3002:
                new_key = struct.unpack_from('<I', x[1], 8)[0]
        check(new_key is not None, f'S3c. 踢除後 fresh create（key={new_key}）＝無殘留')

        # 同連線再 1031：old===s → 不踢，重發 1004
        c3d = login('ReLogin')
        c3d.send(1031, cert_for('ReLogin'))
        f3d = [x for x in c3d.read_any(timeout=1.5) if x[0] != ALIVE]
        check(ops(f3d)[:2] == [1004, 1497] and not c3d.eof and probe(c3d),
              f'S3d. 同連線再 1031 → 重發 1004+1497、不踢（got {ops(f3d)[:4]}）')

        # ── S4. auth 族雜項 ──────────────────────────────────────────────
        c4 = Client()
        c4.handshake()
        c4.send(3407)   # 未登入
        f4 = [x for x in c4.read_any(timeout=1.5) if x[0] != ALIVE]
        check(ops(f4) == [3408], f'S4a. 3407 未登入可問（無閘）→ 3408（got {ops(f4)}）')
        c4.send(32118, b'\x01\x02')   # 短載 → parseErrReport undefined
        f4b = [x for x in c4.read_any(timeout=0.5) if x[0] != ALIVE]
        check(ops(f4b) == [] and probe(c4), f'S4b. 32118 短載忽略（{ops(f4b)}）＋探針健康')
        for op in (1030, 1032, 1002):
            c4.send(op)
            time.sleep(0.15)
        check(probe(c4), 'S4c. 未知 op 1030/1032/1002 無回應、連線存活')

        for i, op in enumerate((1003, 1023)):
            cc, ff = login_ok(cert_for(f'Var{op}'), op=op, tag=f'S4d. {op} 登入')
            cc.close()
        check(True, 'S4d. 1003/1023/1031 三形等價（1004+1497(0)）')

        # ── S5. 50 名 burst ─────────────────────────────────────────────
        ok50 = 0
        bulk = []
        for i in range(50):
            try:
                bulk.append(login(f'Bulk{i:02d}'))
                ok50 += 1
            except AssertionError:
                break
        check(ok50 == 50, f'S5. 50 名 burst login（{ok50}/50）')
        baccts = db_scalar("SELECT COUNT(*) FROM accounts WHERE login_name LIKE 'Bulk%'")
        bsess = db_scalar("SELECT COUNT(*) FROM sessions s JOIN accounts a ON s.account_id = a.id "
                          "WHERE a.login_name LIKE 'Bulk%'")
        check(baccts == 50 and bsess == 50, f'S5. DB 對帳 accounts==50／sessions==50（got {baccts}/{bsess}）')
        check(probe(cur), 'S5. burst 後既有 session 探針（server 健康）')

        # ── S6. RSS＋SIGTERM ────────────────────────────────────────────
        rss0 = rss_mb(proc.pid)
        for c in conns:
            c.close()
        proc.terminate()
        try:
            rc = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = -9
        check(rc == 0, f'S6. SIGTERM → exit 0（got {rc}；RSS {rss0:.1f} MB＠{len(conns)} conns）')
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            pass

    print('FAIL' if failures else 'OK', f'— soak-auth {RUNTIME}: {failures} failure(s)')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
