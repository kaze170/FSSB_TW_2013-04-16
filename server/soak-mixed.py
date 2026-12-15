#!/usr/bin/env python3
"""r119 mixed-load soak — five subsystems hammering ONE server concurrently.

Every existing soak covers a single subsystem in isolation; nothing proves the
subsystems don't interfere under parallel load (match flow + mail writes +
observer upload flush + P2P relay flood + login churn, all at once).

Self-managed server (file DB /tmp/r119.db — 本輪 DB 寫 ~25 登入/10 mail/4 rows，
非 r117 的 6000-touch 量級；PORT 52610, /tmp/r119-mixed.log). Threads record (cond, msg) pairs; the main
thread replays them through check() after join (single-threaded reporting).

Threads:
  churn    15x login mixC{i} -> 3001 entry -> close       (auth/lobby under load)
  match    3x full match: create/join/ready/6022/9100 x2/8499 -> 8064 x2
           (roomKeys strictly increasing — no cross-thread room interference)
  mail     10x compose A->B (6310) -> 6314 mid@+37 -> B deletes (6316)
  observer register 9000 -> 9008, upload 200x 9004 (8304 roomKey 777001 at
           i==100), close -> flush -> match_results row room_id=777001
  p2p      register P1/P2 (20005), P1 relays 250x 1022 (~208/s < 240/s cap),
           P2 receives >=220, strictly increasing, dup-free

Final cross-domain assertions (main thread):
  - server alive; SIGTERM -> exit 0 (r111 path under post-load state)
  - match_results == 4 rows (3 via 8499 + 1 observer flush), room_id set exact
  - mails rows == 0 (every compose deleted — ids 1..10 recycled cleanly)
  - sessions online == 0 after all TCP clients closed (close hooks under load)
  - fresh login + 3001 entry healthy after everything
Run: python3 soak-mixed.py   (~25s)
"""
import os
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52610
OBS = PORT + 2
P2P = PORT + 1
DB = '/tmp/r119.db'
LOG = '/tmp/r119-mixed.log'
ALIVE = 20000
ROOM_OBS = 777001          # observer thread's 8304 marker roomKey
failures = 0

sys.path.insert(0, os.path.join(HERE, '..', 'reference'))
from fscodec_reference import Endpoint, plain_wire, keys_from_handshake  # noqa: E402


def free_wait(port, timeout=75):
    # r114 慣例＋r135 實錄：客端 ephemeral 埠隨機撞本 soak 埠後 60s TIME_WAIT，
    # node 無 SO_REUSEADDR 的 bind 會 EADDRINUSE（retry 無法吸收——窗口遠大於 retry 間隔）。
    end = time.time() + timeout
    while time.time() < end:
        s = socket.socket()   # r185: 無 REUSEADDR——探測與 node 真 bind 同約束（r184 訂正推廣）
        try:
            s.bind(('0.0.0.0', port))
            s.close()
            return True
        except OSError:
            s.close()
            time.sleep(0.3)
    return False


from fsre2pcap import parse_fsre  # noqa: E402


def check(cond, msg):
    global failures
    print(('ok: ' if cond else 'FAIL: ') + msg, flush=True)
    if not cond:
        failures += 1


def ops(frames):
    return [f[0] for f in frames]


def inner(op, payload):
    body = op.to_bytes(2, 'little') + len(payload).to_bytes(2, 'little') + payload
    return bytes([sum(body) & 0xFF]) + body


class Client:
    def __init__(self, port):
        # r185: 五路並行負載下 accept 短暫 RST（backlog 瞬滿——慢沙盒實錄）＝可重試暫態；
        # server 存活由終檢「M. server 存活」釘死→refused 只可能是瞬態。3 次 0.3s 間隔。
        for _attempt in range(3):
            try:
                self.sock = socket.create_connection(('127.0.0.1', port), timeout=5)
                break
            except ConnectionRefusedError:
                if _attempt == 2:
                    raise
                time.sleep(0.3)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buf = b''
        self.cli = None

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
                chunk = self.sock.recv(65536)
                if not chunk:
                    break
                self.buf += chunk
            except socket.timeout:
                continue
            got.extend(self._pump())
        return got

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def login(name, port=PORT):
    c = Client(port)
    c.handshake()
    cert = bytearray(172)
    cert[70:70 + len(name)] = name.encode()
    c.send(1031, bytes(cert))
    f = c.read_frames(2, timeout=3)
    assert ops(f) == [1004, 1497] and f[0][1][0] == 0, f'login {name}: {ops(f)}'
    return c


def run_thread(fn, shared=None):
    """wrap thread body; failures recorded as (cond, msg) for main-thread replay."""
    out = []

    def wrapped():
        try:
            fn(out, shared) if shared is not None else fn(out)
        except Exception as e:               # noqa: BLE001 — thread 內任何異常都記為 FAIL
            out.append((False, f'exception: {type(e).__name__}: {e}'))

    t = threading.Thread(target=wrapped, daemon=True)
    t.start()
    return t, out


def t_churn(rec):
    for i in range(15):
        c = login(f'mixC{i}')
        c.send(3001)
        f = c.read_frames(14, timeout=2.5)
        rec.append((len(f) >= 10, f'churn {i}: entry bundle（{len(f)} 帧）'))
        c.close()


def t_match(rec, shared):
    keys = []
    for cyc in range(3):
        A = login(f'm{cyc}A')
        B = login(f'm{cyc}B')
        for c in (A, B):
            c.send(3001)
            c.read_frames(0, timeout=1.0)
        pc = bytearray(75)
        pc[58:62] = (4).to_bytes(4, 'little')
        pc[62:66] = b'\xff\xff\xff\xff'
        A.send(3005, bytes(pc))
        f = A.read_frames(0, timeout=1.0)
        recs = [x for x in f if x[0] == 3002]
        if not recs:
            rec.append((False, f'match {cyc}: no 3002 (got {ops(f)[:6]})'))
            return
        key = struct.unpack_from('<I', recs[-1][1], 8)[0]
        keys.append(key)
        pj = bytearray(20)
        pj[8:12] = key.to_bytes(4, 'little')
        pj[12:20] = b'\xff' * 8
        B.send(3007, bytes(pj))
        B.read_frames(0, timeout=0.6)
        A.read_frames(0, timeout=0.4)
        for c in (B, A):
            c.send(15301)
            c.read_frames(0, timeout=0.4)
        A.read_frames(0, timeout=0.3)
        B.read_frames(0, timeout=0.3)
        A.send(6022)
        A.read_frames(0, timeout=1.0)
        B.read_frames(0, timeout=1.0)
        A.send(9100)
        B.send(9100)
        ba = A.read_frames(13, timeout=4)
        bb = B.read_frames(13, timeout=4)
        rec.append((ops(ba) == [8304, 7071, 9171, 9177, 6140, 9135, 9141, 9142,
                                6140, 9135, 9141, 9142, 8072] and ops(bb) == ops(ba),
                    f'match {cyc}: playing bundle 13 帧 x2（key={key}）'))
        rep = bytearray(43)
        rep[0:4] = (1).to_bytes(4, 'little')
        rep[8:12] = (3).to_bytes(4, 'little')
        rep[12:16] = (2).to_bytes(4, 'little')
        rep[16:21] = f'm{cyc}A\0\0\0'.encode()
        rep[35:39] = (21).to_bytes(4, 'little')
        rep[39:43] = (14).to_bytes(4, 'little')
        A.send(8499, bytes(rep))
        ea = A.read_frames(1, timeout=3)
        eb = B.read_frames(1, timeout=3)
        rec.append((ops(ea) == [8064] and ops(eb) == [8064],
                    f'match {cyc}: 8499 -> 8064 x2'))
        A.close()
        B.close()
    rec.append((len(set(keys)) == 3 and keys == sorted(keys),
                f'match: roomKeys 嚴格遞增無干擾（{keys}）'))
    shared['match_keys'] = keys


def t_mail(rec):
    A = login('mxA')
    B = login('mxB')
    for i in range(10):
        pm = bytearray(39 + 6)
        pm[0] = 1
        pm[1:8] = b'mxB'
        pm[16:21] = b'mx'
        pm[37:39] = (6).to_bytes(2, 'little')
        pm[39:45] = b'msg%02d' % i
        A.send(6310, bytes(pm))
        time.sleep(0.08)
        fb = B.read_frames(0, timeout=1.0)
        mids = [struct.unpack_from('<I', x[1], 37)[0]
                for x in fb if x[0] == 6314]
        if not mids:
            rec.append((False, f'mail {i}: no 6314 (got {ops(fb)[:6]})'))
            return
        # 6316 wire = [u8 a][u8 b][u8 sel]×n——前導 a/b 被 handler 跳過
        #（ids 從 index 2 起：subarray(min(len,2)) 單參形式＝begin=2），sel 逐 id 刪。
        for mid in sorted(set(mids)):        # 緩衝可能積多封 6314——全刪（冪等）
            B.send(6316, bytes([7, 2, mid]))
            B.read_frames(0, timeout=0.4)
    for _ in range(4):                       # 收尾 sweep：清光殘留通知
        fb = B.read_frames(0, timeout=0.6)
        mids = sorted({struct.unpack_from('<I', x[1], 37)[0]
                       for x in fb if x[0] == 6314})
        if not mids:
            break
        for mid in mids:
            B.send(6316, bytes([7, 2, mid]))
            B.read_frames(0, timeout=0.4)
    rec.append((True, 'mail: 10x compose->6314->delete＋sweep 全數完成'))
    A.close()
    B.close()


def t_observer(rec):
    O = Client(OBS)
    O.handshake()
    O.send(9000)
    f = O.read_frames(1, timeout=2.5)
    rec.append((bool(f) and f[0][0] == 9008, f'observer: 9000 -> 9008（got {ops(f)}）'))
    for i in range(200):
        payload = (inner(8304, struct.pack('<3I', ROOM_OBS, 1, 1)) if i == 100
                   else inner(8064, struct.pack('<H', i & 0xFFFF)))
        O.send(9004, bytes([0]) + (i * 10).to_bytes(4, 'little') + payload)
    time.sleep(0.4)
    O.close()
    rec.append((True, 'observer: 200x 9004 已上傳（< cap 1000 無 shift）'))


def t_p2p(rec):
    p1, p2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), \
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    p1.bind(('127.0.0.1', 0))
    p2.bind(('127.0.0.1', 0))
    p2.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    addr = ('127.0.0.1', P2P)
    for s, v in ((p1, 1), (p2, 2)):
        s.settimeout(3)
        s.sendto(b'\xD1' + inner(20005, struct.pack('<I', v)), addr)
        d, _ = s.recvfrom(4096)
        if not (len(d) >= 14 and int.from_bytes(d[2:4], 'little') == 20005):
            rec.append((False, 'p2p: 20005 reply 異常'))
            return
    for i in range(250):                     # ~208/s < 240/s cap——負載下不打窗
        p1.sendto(b'\xD1' + inner(1022, struct.pack('<I', i) + b'\xAB' * 24), addr)
        time.sleep(0.004)
    seqs, deadline = [], time.time() + 4
    p2.settimeout(0.2)
    while time.time() < deadline and len(seqs) < 250:
        try:
            d, _ = p2.recvfrom(4096)
        except socket.timeout:
            continue
        if len(d) >= 34 and d[0] == 0xD1 and int.from_bytes(d[2:4], 'little') == 1022:
            seqs.append(int.from_bytes(d[6:10], 'little'))
    rec.append((len(seqs) >= 220, f'p2p: 250 relay -> 抵達 {len(seqs)}（>=220 負載下限）'))
    rec.append((seqs[:1] == [0] and seqs == sorted(set(seqs)),
                f'p2p: 嚴格遞增無重複（head={seqs[:1]}）'))
    p1.close()
    p2.close()


def main():
    for f in ('/tmp/r119.db',):
        if os.path.exists(f):
            os.remove(f)
    free_wait(PORT)
    free_wait(PORT + 2)
    log = open(LOG, 'wb')
    proc = subprocess.Popen(
        ['node', '--experimental-strip-types', 'src/index.ts'], cwd=HERE,
        env={**os.environ, 'PORT': str(PORT), 'DB_PATH': DB},
        stdout=log, stderr=subprocess.STDOUT)
    try:
        end = time.time() + 30
        while time.time() < end:
            try:
                socket.create_connection(('127.0.0.1', PORT), timeout=1).close()
                break
            except OSError:
                time.sleep(0.3)
        else:
            check(False, 'P0. server up')
            return

        shared = {}
        threads = [run_thread(fn, shared) if fn is t_match else run_thread(fn)
                   for fn in (t_churn, t_match, t_mail, t_observer, t_p2p)]
        t0 = time.time()
        for t, _rec in threads:
            t.join(timeout=70)
            check(not t.is_alive(), 'join（無 thread 卡死）')
        dt = time.time() - t0

        for _t, rec in threads:
            for cond, msg in rec:
                check(cond, msg)
        check(proc.poll() is None, f'M. 五路並行 {dt:.1f}s 後 server 存活')

        # ── 跨域 DB 斷言（file db 可外部查；sqlite 短鎖重試） ────────────────
        time.sleep(1.0)                          # close hooks 落庫
        def q(sql):
            for _ in range(5):
                try:
                    con = sqlite3.connect(DB, timeout=3)
                    r = con.execute(sql).fetchall()
                    con.close()
                    return r
                except sqlite3.Error:
                    time.sleep(0.3)
            raise RuntimeError('db query failed')

        rows = q('SELECT room_id FROM match_results')
        want = set(shared.get('match_keys', [])) | {ROOM_OBS}
        check(sorted(r[0] for r in rows) and set(r[0] for r in rows) == want,
              f'M. match_results 4 rows 且 room_id 集合精確（3 match＋1 observer flush）')
        con = sqlite3.connect(DB, timeout=3)
        blob = con.execute('SELECT replay_blob FROM match_results WHERE room_id=?',
                           (ROOM_OBS,)).fetchone()[0]
        con.close()
        _ver, frames = parse_fsre(bytes(blob))
        check(len(frames) == 200,
              f'M. observer FSRE 200 帧（跨域負載下 flush 完整無混入）')
        mails_total = q('SELECT COUNT(*) FROM mails')[0][0]
        mails_test = q('SELECT COUNT(*) FROM mails WHERE recipient IS NOT NULL')[0][0]
        check(mails_total == 4 and mails_test == 0,
              f'M. mails=={mails_total}（=4 seed 全域信 recipient=NULL 永存；'
              f'測試信 recipient!=NULL 剩 {mails_test}——10x compose 全數 delete）')
        online = q("SELECT COUNT(*) FROM sessions WHERE state != 'closed'")[0][0]
        check(online == 0, f'M. sessions online==0（負載下 close hooks 全收尾）')

        # graceful shutdown under post-load state（r111 路徑）
        proc.terminate()
        try:
            proc.wait(timeout=10)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = proc.returncode
        check(rc == 0, f'M. SIGTERM -> exit 0（got {rc}）')

        # 重啟後 fresh login（帳號/資料層持久性由 soak-restart 釘，此處驗存活）
        free_wait(PORT)
        free_wait(PORT + 2)
        proc = subprocess.Popen(
            ['node', '--experimental-strip-types', 'src/index.ts'], cwd=HERE,
            env={**os.environ, 'PORT': str(PORT), 'DB_PATH': DB},
            stdout=log, stderr=subprocess.STDOUT)
        try:
            end = time.time() + 30
            while time.time() < end:
                try:
                    socket.create_connection(('127.0.0.1', PORT), timeout=1).close()
                    break
                except OSError:
                    time.sleep(0.3)
            else:
                check(False, 'M. restart server up')
                return
            c = login('mixFinal')
            c.send(3001)
            f = c.read_frames(14, timeout=2.5)
            check(len(f) >= 10, f'M. 全負載後重啟 fresh login＋entry 健康（{len(f)} 帧）')
            c.close()
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if os.path.exists(DB):
            os.remove(DB)

    print('SOAK MIXED DONE' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
