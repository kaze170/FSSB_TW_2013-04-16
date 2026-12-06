#!/usr/bin/env python3
"""r130 long-life soak — 長生命週期 session 軸（跨 ALIVE sweep 週期的行為釘死）。

既有 ALIVE 軸：soak-alive（40s 靜置收推送＋間隔斷言）、soak-alive-kick（120s 不回
→ EOF 落 (120,132]）——但「**長命 session 的流量交錯**」（多 sweep 週期 chat/mail/
DB touch 混流）、「**timeout 前一刻救援**」（安靜 116s < 120s → echo 逃生）、「
壽命中途 RST 不波及他人」從未考驗。本 soak 一條 ~132s 真時鐘時間線覆蓋三軸。

Self-managed server (node: /tmp/r130.db PORT 52670; bun: /tmp/r131.db PORT 52674).
~135s。

Phases（單一時間線，t=各 session 登入後秒數）:
  A(longA)  lobby 進場；週期流量 t0-36；DB last_alive_at 讀→ALIVE echo→讀（推進釘，
            file-db touch 路徑）；t≈50 **RST 遽拆**→後續週期 B/C 不受波及
  B(longB)  lobby 進場；**每 ~11s 一發 6330 chat（5002 tag 回聲）連續 ~12 週期**
            （≈132s 長命流量）；隔週期 mail pair→C（6310→6314→6316 刪除）
  C(longC)  lobby 進場；ALIVE echo 每 ~33s＋刪 B 來信；終 chat（~126s 仍活）
  R(longR)  **救援釘**：登入後完全靜默（只讀不寫、數推送）至 t=116s→echo ALIVE→
            t≈127s chat 仍通＝**timeout 前救援語義**（116<120 不踢；踢除路徑
            soak-alive-kick 已釘，此為互補逃生面）
  終態      mail rows 自洽（測試信全刪、rows==max）；fresh login；SIGTERM exit 0

Run: python3 soak-longlife.py        # node 變體
     python3 soak-longlife.py bun    # bun 變體（缺失自 SKIP rc0）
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
    print(f'usage: soak-longlife.py [node|bun]（got {RUNTIME!r}）')
    sys.exit(2)
if RUNTIME == 'bun' and not shutil.which('bun'):
    print('SKIP soak-longlife bun（bun 未安裝——node-only 環境保持電池綠）')
    sys.exit(0)

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52670 if RUNTIME == 'node' else 52674   # server 另自綁 P2P +1／observer +2
DB = '/tmp/r130.db' if RUNTIME == 'node' else '/tmp/r131.db'
LOG = '/tmp/r130-longlife.log' if RUNTIME == 'node' else '/tmp/r131-longlife-bun.log'
ALIVE = 20000
CYCLE = 11.0        # 週期秒（B chat 節奏；≈ALIVE 推送週期 12s 錯開）
failures = 0

sys.path.insert(0, os.path.join(HERE, '..', 'reference'))
from fscodec_reference import Endpoint, plain_wire, keys_from_handshake  # noqa: E402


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


def cert_for(name):
    c = bytearray(172)
    c[70:70 + len(name)] = name.encode()
    return bytes(c)


class Client:
    def __init__(self, port=PORT):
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
            got.extend(self._pump())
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
    c.send(1031, cert_for(name))
    f = [x for x in c.read_any(timeout=3) if x[0] != ALIVE]
    assert [x[0] for x in f][:2] == [1004, 1497] and f[0][1][0] == 0, \
        f'login {name}: {[x[0] for x in f]}'
    c.send(3001)
    entry = c.read_any(timeout=1.5)   # entry bundle 排水（回傳帧數供 G 斷言）
    return c, len([x for x in entry if x[0] != ALIVE])


def chat(c, tag):
    c.send(6330, bytes([0]) + tag + b'\x00' * (15 - len(tag)))


def chat_tags_of(f):
    """全部 5002 tags——廣播語義下 buffer 會累積**他 session** 的 chat（首跑實錄：
    C 的 E 斷言抓到 B11/RAFTER 而非自身 CFINAL——掃描全部而非取首枚）"""
    out = []
    for x in f:
        if x[0] == 5002:
            p = x[1]
            end = p.find(0, 24)
            out.append(bytes(p[24:end if end >= 0 else len(p)]))
    return out


def mail_pair(B, Cc, i):
    """B compose → C 收 6314 → C 刪除（一對）"""
    pm = bytearray(45)
    pm[0] = 1
    pm[1:8] = b'longC'
    pm[16:21] = b'lg'
    pm[37:39] = (6).to_bytes(2, 'little')
    pm[39:45] = b'L%05d' % i
    B.send(6310, bytes(pm))
    time.sleep(0.3)
    mids = [struct.unpack_from('<I', x[1], 37)[0]
            for x in Cc.read_any(timeout=1.0) if x[0] == 6314]
    for mid in sorted(set(mids)):
        Cc.send(6316, bytes([7, 2, mid]))
        Cc.read_any(timeout=0.4)
    return len(mids)


def spawn():
    free_wait(PORT)
    free_wait(PORT + 2)
    log = open(LOG, 'ab')
    return subprocess.Popen([RUNTIME, 'src/index.ts'], cwd=HERE,
                            env={**os.environ, 'PORT': str(PORT), 'DB_PATH': DB,
                                 'VERBOSE': '1'},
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
        rss0 = rss_kb(proc.pid)

        A, n_a = login('longA')
        B, _ = login('longB')
        Cc, n_c = login('longC')
        r_t0 = time.time()
        R, n_r = login('longR')   # R 登入後完全靜默（救援釘主角）
        t0 = time.time()
        check(n_a >= 10 and n_c >= 10 and n_r >= 10,
              f'P1. 四 session entry bundle 全到（A={n_a} C={n_c} R={n_r} 帧）')
        print(f'info: RSS 起 {rss0 / 1024:.1f} MB', flush=True)

        n_chat_ok = 0
        n_mail = 0
        r_pushes = 0
        r_rescued = False
        r_echo_at = None
        a_touched = False
        a_lv0 = a_lv1 = None
        a_rst_at = None
        post_rst_chat = 0
        NCYC = 12
        for i in range(NCYC):
            cyc = time.time()
            # B: chat（每週期）
            chat(B, b'B%02d' % i)
            tags = chat_tags_of(B.read_any(timeout=2.0))
            if b'B%02d' % i in tags:
                n_chat_ok += 1
                if a_rst_at is not None:
                    post_rst_chat += 1
            # B/C: mail pair（隔週期）
            if i % 2 == 0 and i > 0:
                n_mail += mail_pair(B, Cc, i)
            # C: ALIVE echo（每 ~3 週期）
            if i % 3 == 1:
                Cc.send(ALIVE)
                Cc.read_any(timeout=1.0)
            # A: DB touch 推進釘（第 3 週期）
            if i == 3 and not a_touched:
                a_lv0 = db_q("SELECT last_alive_at FROM sessions "
                             "WHERE session_id LIKE 'longA#%'")[0][0]
                A.send(ALIVE)
                A.read_any(timeout=1.0)
                a_lv1 = db_q("SELECT last_alive_at FROM sessions "
                             "WHERE session_id LIKE 'longA#%'")[0][0]
                a_touched = True
            # A: RST 遽拆（第 4 週期末——壽命中途）
            if i == 4 and a_rst_at is None:
                A.rst()
                a_rst_at = time.time() - t0
                time.sleep(0.3)
            # R: 靜默讀推送＋救援
            fr = R.read_any(timeout=0.15)
            r_pushes += sum(1 for x in fr if x[0] == ALIVE)
            if R.eof:
                check(False, f'R. 靜默期遭踢除（EOF at t={time.time() - r_t0:.0f}s——116s 前）')
                break
            if not r_rescued and time.time() - r_t0 >= 116.0:
                R.send(ALIVE)
                f = R.read_any(timeout=1.5)
                r_rescued = any(x[0] == ALIVE for x in f) and not R.eof
                r_echo_at = time.time() - r_t0
            # 對齊週期邊界（0.5s 細粒度——救援檢查須在 120s 邊界前反應，
            # 週期邊界 11s 一次太粗：首跑實錄救援落 120.4s）
            remain = (cyc + CYCLE) - time.time()
            while remain > 0:
                step = min(0.5, remain)
                time.sleep(step)
                remain -= step
                fr = R.read_any(timeout=0.01)
                r_pushes += sum(1 for x in fr if x[0] == ALIVE)
                if R.eof:
                    break
                if not r_rescued and time.time() - r_t0 >= 116.0:
                    R.send(ALIVE)
                    f = R.read_any(timeout=1.5)
                    r_rescued = any(x[0] == ALIVE for x in f) and not R.eof
                    r_echo_at = time.time() - r_t0

        check(n_chat_ok == NCYC,
              f'B1. 長命 chat x{NCYC} 全回聲（{n_chat_ok}/{NCYC}；RST 後 {post_rst_chat} 週期）')
        check(r_rescued and r_echo_at is not None and 116 <= r_echo_at < 120,
              f'B2. R 救援 echo 落點 t={r_echo_at:.1f}s（期望 [116,120)）')
        # R 救援後 chat（t≈>120 邊界外仍活＝逃生語義釘）
        chat(R, b'RAFTER')
        f = R.read_any(timeout=2.0)
        check(b'RAFTER' in chat_tags_of(f) and not R.eof,
              f'B3. R 救援後 chat（t={time.time() - r_t0:.0f}s > 120 邊界）→ 5002 回聲'
              f'（tags={chat_tags_of(f)}）＋未遭踢')
        check(r_pushes >= 8,
              f'B4. R 靜默期收推送 {r_pushes} 枚（≥8；12s 週期 x 116s）')
        check(a_touched and a_lv1 > a_lv0,
              f'C. sessions.last_alive_at 推進（{a_lv0} → {a_lv1}；file-db touch 路徑）')
        check(a_rst_at is not None and post_rst_chat >= 7,
              f'D. A RST @t={a_rst_at:.0f}s → B chat 後續 {post_rst_chat} 週期不受波及')
        chat(Cc, b'CFINAL')
        f = Cc.read_any(timeout=3.0)
        got = chat_tags_of(f)
        check(b'CFINAL' in got and not Cc.eof,
              f'E. C 終 chat（t≈{time.time() - t0:.0f}s，僅週期 echo 維生）→ 5002 回聲'
              f'（tags={got} eof={Cc.eof} frames={[x[0] for x in f][:8]}）')
        rows, mx = db_q('SELECT COUNT(*), COALESCE(MAX(id),0) FROM mails')[0]
        test_rows = db_q('SELECT COUNT(*) FROM mails WHERE recipient IS NOT NULL')[0][0]
        check(rows == mx and test_rows == 0,
              f'F. mail rows==max=={mx}＋測試信全刪（{n_mail} 對 pair；seed 永存）')
        print(f'info: RSS 終 {rss_kb(proc.pid) / 1024:.1f} MB（起 {rss0 / 1024:.1f} MB）')

        Z, n_z = login('longZ')
        check(n_z >= 10, f'G. fresh login＋entry（{n_z} 帧）')
        Z.close()
        B.close(); Cc.close(); R.close()
        time.sleep(0.5)
        proc.terminate()
        try:
            proc.wait(timeout=10)
            rc = proc.returncode
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = proc.returncode
        check(rc == 0, f'H. SIGTERM → exit 0（長命 session 收尾；got {rc}）')
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        if os.path.exists(DB):
            os.remove(DB)

    print(f'SOAK LONGLIFE DONE ({RUNTIME})' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
