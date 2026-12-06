#!/usr/bin/env python3
"""r111 restart-resilience soak — SIGTERM under live sessions + persistence.

Self-managed server (PORT 52478, file DB /tmp/r111.db, log /tmp/r111.log), ~30s.

Dimension not covered anywhere else: the process LIFECYCLE. r99 proved the
close hook marks sessions closed on normal disconnects — but the graceful
shutdown path (SIGTERM) exits via process.exit(0), so socket close hooks never
fire and live-session rows would stay state='online' forever (stale rows after
every deploy). r111 fixes shutdown() (mark all live sessions closed before
store.close) and pins it here.

Rounds (3x, SAME db file):
  start -> [round>1: persistence checks] -> activity (2 logins+entry; round1
  also a full match) -> offline mail compose -> [round2: hold a 3rd session
  across SIGTERM] -> SIGTERM -> exit 0 + ZERO stale state!='closed' rows
  + accounts delta == exactly this round's new users (seed not re-applied)
  -> (next round) previous mail openable with correct body + mail id counter
  continues (MAX+1, no PK collision).

Run: python3 soak-restart.py   (re-runnable: fresh DB each run)
"""
import os
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 52478
DB = '/tmp/r111.db'
LOG = '/tmp/r111.log'
ROUNDS = 3
ALIVE = 20000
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
    return bool(cond)


def ops(frames):
    return [f[0] for f in frames]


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
    f = c.read_frames(2, timeout=2)
    assert ops(f) == [1004, 1497] and f[0][1][0] == 0, f'login {name}: {ops(f)}'
    return c


def compose_payload(to, title, text):
    p = bytearray(39 + len(text))
    p[0] = 1
    p[1:16] = to.encode().ljust(15, b'\x00')
    p[16:37] = title.encode().ljust(21, b'\x00')
    p[37:39] = len(text).to_bytes(2, 'little')
    p[39:] = text.encode()
    return bytes(p)


def start():
    free_wait(PORT)
    free_wait(PORT + 2)
    log = open(LOG, 'ab')
    proc = subprocess.Popen(['node', '--experimental-strip-types', 'src/index.ts'],
                            cwd=HERE, env={**os.environ, 'PORT': str(PORT), 'DB_PATH': DB},
                            stdout=log, stderr=subprocess.STDOUT)
    # r116/r120: boot 預算 15->30->45s——sandbox 負載尖峰 node 啟動 >30s 亦實錄（retries=1 並行防線）
    end = time.time() + 45
    while time.time() < end:
        try:
            socket.create_connection(('127.0.0.1', PORT), timeout=1).close()
            return proc
        except OSError:
            time.sleep(0.3)
    raise RuntimeError('server did not come up')


def stop(proc, graceful=True):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM if graceful else signal.SIGKILL)
        try:
            return proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    return proc.returncode


def db_stats():
    con = sqlite3.connect(DB)
    out = {
        'accounts': con.execute('SELECT COUNT(*) FROM accounts').fetchone()[0],
        'mail_max': con.execute('SELECT COALESCE(MAX(id), 0) FROM mails').fetchone()[0],
        'mail_rows': con.execute('SELECT COUNT(*) FROM mails').fetchone()[0],
        'sessions': con.execute('SELECT COUNT(*) FROM sessions').fetchone()[0],
        'online': con.execute("SELECT COUNT(*) FROM sessions WHERE state != 'closed'").fetchone()[0],
        'matches': con.execute('SELECT COUNT(*) FROM match_results').fetchone()[0],
    }
    con.close()
    return out


def mail_id(body):
    con = sqlite3.connect(DB)
    row = con.execute("SELECT id FROM mails WHERE recipient='r1B' AND body=?", (body,)).fetchone()
    con.close()
    return row[0] if row else None


def main():
    if os.path.exists(DB):
        os.remove(DB)
    last_mail = None            # (id, body) composed in the previous round
    accounts_at_shutdown = None
    mail_max_at_shutdown = 0
    try:
        for rnd in range(1, ROUNDS + 1):
            proc = start()
            try:
                pre = db_stats()
                if rnd == 1:
                    mail_max_at_shutdown = pre['mail_max']   # seed mails 1..4
                if rnd > 1:
                    # ── persistence across the restart we just did ───────────
                    check(pre['accounts'] == accounts_at_shutdown,
                          f'round{rnd}: 重啟後 accounts {pre["accounts"]} == 關機前 '
                          f'{accounts_at_shutdown}（seed 未重灌、零增長）')
                    con = sqlite3.connect(DB)
                    row = con.execute(
                        "SELECT id FROM mails WHERE recipient='r1B' AND body=?",
                        (last_mail[1],)).fetchone()
                    con.close()
                    check(row is not None and row[0] == last_mail[0],
                          f'round{rnd}: 前輪 mail 持久化（id={row[0] if row else "?"}）')
                    A0 = login('r1B')
                    A0.send(6307, bytes([last_mail[0]]))
                    f = A0.read_frames(1, timeout=2)
                    check(ops(f) == [6306] and f[0][1][1] == last_mail[0]
                          and f[0][1][4:] == last_mail[1].encode(),
                          f'round{rnd}: 跨重啟開信 -> 6306 content 正確')
                    A0.close()
                    A0 = login('r1B')           # reopen for this round's compose target
                    A0.send(3001)
                    A0.read_frames(14, timeout=1.5)

                # ── activity under live sessions ─────────────────────────────
                A = login(f'r{rnd}A')
                A.send(3001)
                A.read_frames(14, timeout=1.5)
                B = login('r1B') if rnd > 1 else login(f'r{rnd}B')
                B.send(3001)
                B.read_frames(14, timeout=1.5)
                if rnd == 1:
                    # one full match so match_results carries a FSRE blob across restarts
                    p = bytearray(75)
                    p[58:62] = (4).to_bytes(4, 'little')
                    p[62:66] = b'\xff\xff\xff\xff'
                    A.send(3005, bytes(p))
                    f = A.read_frames(0, timeout=0.5)
                    recs = [x for x in f if x[0] == 3002]
                    key = struct.unpack_from('<I', recs[-1][1], 8)[0]
                    pj = bytearray(20)
                    pj[8:12] = key.to_bytes(4, 'little')
                    pj[12:20] = b'\xff' * 8
                    B.send(3007, bytes(pj))
                    B.read_frames(0, timeout=0.4)
                    A.read_frames(0, timeout=0.2)
                    A.send(15301)
                    A.read_frames(0, timeout=0.2)
                    B.send(15301)
                    B.read_frames(0, timeout=0.2)
                    A.read_frames(0, timeout=0.2)
                    B.read_frames(0, timeout=0.2)
                    A.send(6022)
                    A.read_frames(0, timeout=0.8)
                    B.read_frames(0, timeout=0.8)
                    A.send(9100)
                    B.send(9100)
                    A.read_frames(11, timeout=3)
                    B.read_frames(11, timeout=3)
                    rep = bytearray(43)
                    rep[0:4] = (1).to_bytes(4, 'little')
                    rep[8:12] = (3).to_bytes(4, 'little')
                    rep[12:16] = (2).to_bytes(4, 'little')
                    rep[16:21] = b'r1A\x00\x00\x00'
                    rep[35:39] = (21).to_bytes(4, 'little')
                    rep[39:43] = (14).to_bytes(4, 'little')
                    A.send(8499, bytes(rep))
                    A.read_frames(0, timeout=0.6)
                    B.read_frames(0, timeout=0.6)
                body = f'mail-rnd-{rnd}'
                A.send(6310, compose_payload('r1B', f'persist{rnd}', body))
                time.sleep(0.5)

                # ── SIGTERM; round 2 keeps a HELD session across it ───────────
                held = None
                if rnd == 2:
                    held = login(f'r{rnd}Hold')
                    held.send(3001)
                    held.read_frames(14, timeout=1.5)
                    pre_sig = db_stats()
                    check(pre_sig['online'] == 3,
                          f"round{rnd}: 持連 session 在線（A/B/held 全 live，"
                          f"online={pre_sig['online']}==3）")
                A.close()
                B.close()
                time.sleep(0.5)               # close hooks fire on normal disconnects
                proc.send_signal(signal.SIGTERM)
                rc = stop(proc)
                check(rc == 0, f'round{rnd}: SIGTERM 優雅退出（exit=0，got {rc}）')
                post = db_stats()
                check(post['online'] == 0,
                      f'round{rnd}: 優雅關機後**零 stale online**（{post["sessions"]} sessions 全 '
                      "state='closed'——r111 shutdown 修復"
                      + ('，含 held session' if held is not None else '，正常拆線側') + '）')
                expect_new = {1: 2, 2: 2, 3: 1}[rnd]     # distinct NEW names (r1B reused from r2 on)
                check(post['accounts'] - pre['accounts'] == expect_new,
                      f'round{rnd}: accounts 增量 {post["accounts"] - pre["accounts"]} == '
                      f'{expect_new} 本輪新使用者（upsert 正常、seed 未重灌）')
                check(post['mail_max'] == mail_max_at_shutdown + 1 and post['mail_rows'] == post['mail_max'],
                      f'round{rnd}: mail id 續接（max {post["mail_max"]} == '
                      f'{mail_max_at_shutdown}+1；rows==max 無洞無碰撞）')
                if held is not None:
                    held.close()
                accounts_at_shutdown = post['accounts']
                mail_max_at_shutdown = post['mail_max']
                last_mail = (mail_id(body), body)
                check(last_mail[0] is not None, f'round{rnd}: 本輪 mail 落庫（id={last_mail[0]}）')
            finally:
                if proc.poll() is None:
                    stop(proc, graceful=False)
        # final: one more restart + compose -> id continues, no PK collision
        proc = start()
        try:
            s = login('r3A')
            s.send(3001)
            s.read_frames(14, timeout=1.5)
            s.send(6310, compose_payload('r1B', 'after', 'post-restart-mail'))
            time.sleep(0.5)
            post = db_stats()
            check(post['mail_max'] == mail_max_at_shutdown + 1,
                  f'最終: 第 3 次重啟後 compose id 續接（max {post["mail_max"]} == '
                  f'{mail_max_at_shutdown}+1，無 PK 碰撞）')
            check(post['matches'] == 1, f'最終: match_results {post["matches"]}==1（FSRE blob 跨三次重啟持久）')
            s.close()
        finally:
            stop(proc)

        # ── crash recovery round (r118): SIGKILL under live sessions ────────
        # 非優雅路徑（kill -9）：socket hook 與 shutdown 都不跑——殘留 online 行
        # 為必然語義；boot sweep（Store ctor r118）於下次啟動清殘留＋資料完整性。
        proc = start()
        try:
            A = login('r4A')
            A.send(3001)
            A.read_frames(14, timeout=1.5)
            hold = login('r4Hold')          # live session 跨 SIGKILL
            hold.send(3001)
            hold.read_frames(14, timeout=1.5)
            A.send(6310, compose_payload('r1B', 'precrash', 'crash-round-mail'))
            time.sleep(0.5)
            mid = db_stats()
            pre_accounts, mail_max_crash, matches_crash = (
                mid['accounts'], mid['mail_max'], mid['matches'])
            check(mid['online'] >= 2,
                  f'crash: 殘留 online=={mid["online"]}（SIGKILL 不收尾＝必然語義）')
            proc.kill()                     # SIGKILL（r111 graceful 語義之外的現實路徑）
            proc.wait(timeout=5)
            check(True, f'crash: SIGKILL 後進程終止（rc={proc.returncode}）')
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        proc = start()                      # 重啟——boot sweep 應清殘留
        try:
            post = db_stats()
            check(post['online'] == 0,
                  f'recovery: boot sweep 清殘留（online==0，crash 前 {mid["online"]}）')
            check(post['accounts'] == pre_accounts,
                  'recovery: accounts 穩定（crash 未損、seed 未重灌）')
            check(post['matches'] == matches_crash,
                  f'recovery: FSRE blob {post["matches"]}=={matches_crash} 跨 crash 持久')
            A = login('r4A')
            A.send(6310, compose_payload('r1B', 'postcrash', 'post-crash-mail'))
            time.sleep(0.5)
            post2 = db_stats()
            check(post2['mail_max'] == mail_max_crash + 1
                  and post2['mail_rows'] == post2['mail_max'],
                  f'recovery: mail id 續接（max {post2["mail_max"]} == '
                  f'{mail_max_crash}+1；rows==max 無 PK 碰撞）')
            A.close()
        finally:
            stop(proc)
    finally:
        if os.path.exists(DB):
            os.remove(DB)

    print('SOAK RESTART DONE' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
