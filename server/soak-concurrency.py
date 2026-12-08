#!/usr/bin/env python3
"""r98 concurrency soak — 16 clients cross-talk isolation + 4 parallel room matches.

Self-managed server (PORT 52470, file DB /tmp/r98.db, log /tmp/r98.log), ~15s.

Phases:
  A. 16 concurrent logins + lobby entry (threading) — all 1004 resultCode=0.
  B. Ring mail: client i composes 6310 to client (i+1)%16 -> each recipient gets
     EXACTLY one 6314 push with the correct sender (fan-in/out cross-talk check);
     every mail opens via 6307 -> 6306 with matching content.
  C. 4 rooms x 4 players — setup sequential in main thread (room create/join
     broadcasts 3002 to ALL lobby sessions: broadcastRoomList(allSessions)),
     roomKey/roomNo all distinct across rooms.
  D. Parallel matches (4 threads): 15301 ready x4 -> 6022 -> 6301 roster N=4 ->
     9100 x4 -> 19-frame playing bundle -> host 8499 -> 8064 x4; per-socket
     stream must contain only own-room frames (isolation).
  E. match_results rows=4 with room_id set == the 4 roomKeys; server alive;
     fresh post-match login healthy.

Run: python3 soak-concurrency.py   (re-runnable: fresh DB each run)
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
PORT = 52470
DB = '/tmp/r98.db'
LOG = '/tmp/r98.log'
N = 16          # clients
G = 4           # rooms (4 players each)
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



ALIVE = 20000


def check(cond, msg):
    global failures
    print(('ok: ' if cond else 'FAIL: ') + msg, flush=True)
    if not cond:
        failures += 1
    return bool(cond)


def ops(frames):
    return [f[0] for f in frames]


class Client:
    """bench.py r97 version (read_frames want<=0 = drain; ALIVE filtered)."""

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
            for f in self._pump():
                if f[0] == ALIVE:
                    continue
                got.append(f)
        return got

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def login(c, name):
    c.handshake()
    cert = bytearray(172)
    cert[70:70 + len(name)] = name.encode()
    c.send(1031, bytes(cert))
    frames = c.read_frames(2, timeout=2)
    return [f[0] for f in frames] == [1004, 1497] and frames[0][1][0] == 0


def drain(c, t=0.15):
    c.read_frames(0, timeout=t)


def compose_payload(to, title, text):
    p = bytearray(39 + len(text))
    p[0] = 1
    # ljust to the exact field width — a short bytes into a wide slice RESIZES
    # the bytearray (same bug class as bench.py r97 p[1:4]) and shifts every
    # later offset, so the server reads len/text from the wrong bytes.
    p[1:16] = to.encode().ljust(15, b'\x00')
    p[16:37] = title.encode().ljust(21, b'\x00')
    p[37:39] = len(text).to_bytes(2, 'little')
    p[39:] = text.encode()
    return bytes(p)


def room_match(g, names, clients, keys, results, lock):
    """one room in its own thread: ready -> 6022 -> roster -> 9100 x4 -> bundle -> 8499 -> 8064 x4"""
    res = []
    mem = clients[4 * g:4 * g + 4]
    key = keys[g]
    try:
        for c in mem[1:]:
            c.send(15301)
        for c in mem:
            drain(c, 0.3)
        mem[0].send(15301)
        for c in mem:
            drain(c, 0.3)
        mem[0].send(6022)
        ros = [c.read_frames(1, timeout=3) for c in mem]
        ok6301 = all(len(f) == 1 and f[0][0] == 6301
                     and len(f[0][1]) == 1 + 42 * 4 and f[0][1][0] == 4 for f in ros)
        if not ok6301:
            dbg = [f'ops={ops(f)} len={len(f[0][1]) if f else -1} head={f[0][1][:8].hex() if f and f[0][0] == 6301 else ""}' for f in ros]
            print(f'  dbg room{g} 6301: {dbg}', flush=True)
        res.append((ok6301,
                    f'D. room{g}: 6022 -> 6301 roster N=4 (169B, [0]=N) to all 4'))
        for c in mem:
            c.send(9100)
        bundles = [c.read_frames(21, timeout=5) for c in mem]
        exp = [8304, 7071, 9171, 9177] + [6140, 9135, 9141, 9142] * 4 + [8072]
        res.append((all(ops(b) == exp for b in bundles),
                    'D. room%g: playing bundle 21 frames x4 (8304,7071,9171,9177+4x[6140,9135,9141,9142],8072)' % g))
        res.append((all(struct.unpack_from('<III', b[0][1], 0)[0] == key
                        and struct.unpack_from('<III', b[0][1], 0)[2] == 4 for b in bundles),
                    f'D. room{g}: 8304 keys roomKey={key} count=4'))
        res.append((all(sum(1 for f in b if f[0] == 8304) == 1 for b in bundles),
                    f'D. room{g}: no stray 8304 (own-room stream only)'))
        rep = bytearray(43)
        rep[0:4] = (1).to_bytes(4, 'little')
        rep[8:12] = (3).to_bytes(4, 'little')
        rep[12:16] = (2).to_bytes(4, 'little')
        rep[16:21] = names[4 * g].encode().ljust(5, b'\x00')   # char5 host name, equal width
        rep[35:39] = (21).to_bytes(4, 'little')
        rep[39:43] = (14).to_bytes(4, 'little')
        mem[0].send(8499, bytes(rep))
        ends = [c.read_frames(1, timeout=3) for c in mem]
        res.append((all(ops(f) == [8064] and len(f[0][1]) == 0 for f in ends),
                    f'D. room{g}: host 8499 -> 8064 (empty) to all 4'))
    except Exception as e:                                    # noqa: BLE001
        res.append((False, f'D. room{g}: exception {e!r}'))
    with lock:
        results.extend(res)


def main():
    if os.path.exists(DB):
        os.remove(DB)
    env = {**os.environ, 'PORT': str(PORT), 'DB_PATH': DB}
    free_wait(PORT)
    free_wait(PORT + 2)
    log = open(LOG, 'wb')
    proc = subprocess.Popen(['node', '--experimental-strip-types', 'src/index.ts'],
                            cwd=HERE, env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        end = time.time() + 15
        while time.time() < end:
            try:
                socket.create_connection(('127.0.0.1', PORT), timeout=1).close()
                break
            except OSError:
                time.sleep(0.3)
        else:
            check(False, 'server up')
            return

        names = [f'cc{i:02d}' for i in range(N)]

        # ── A. 16 concurrent logins + lobby entry ────────────────────────────
        clients = [None] * N
        errs = [None] * N

        def do_login(i):
            try:
                c = Client()
                if login(c, names[i]):
                    c.send(3001)
                    c.read_frames(0, timeout=1.2)
                    clients[i] = c
            except Exception as e:                            # noqa: BLE001
                errs[i] = e

        ts = [threading.Thread(target=do_login, args=(i,)) for i in range(N)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        n_ok = sum(1 for c in clients if c is not None)
        if not check(n_ok == N and all(e is None for e in errs),
                     f'A. {N} 並發 login+entry 全數成功（{n_ok}/{N}）'):
            return

        # ── B. ring mail: i -> (i+1)%N, exactly one 6314 each, no cross-talk ─
        for c in clients:
            drain(c, 0.3)
        for i in range(N):
            clients[i].send(6310, compose_payload(names[(i + 1) % N], 'ring',
                                                  f'msg-from-{names[i]}'))
        time.sleep(0.3)
        ids, ok_one, ok_sender = {}, True, True
        for i in range(N):
            r = (i + 1) % N
            f = clients[r].read_frames(1, timeout=1.5)
            pushes = [x for x in f if x[0] == 6314]
            if len(pushes) != 1:
                ok_one = False
                continue
            pl = pushes[0][1]
            if pl[1:1 + len(names[i])] != names[i].encode() or len(pl) != 41:
                ok_sender = False
            ids[r] = struct.unpack_from('<I', pl, 37)[0]
        check(ok_one, f'B. 環形互寄 x{N}：每位收件人恰收 1 封 6314 41B（無串擾/重複/丟失）')
        check(ok_sender, 'B. 6314 sender 欄位全數正確')
        ok_open = True
        for i in range(N):
            r = (i + 1) % N
            if r not in ids:
                ok_open = False
                continue
            clients[r].send(6307, bytes([ids[r]]))
            f = clients[r].read_frames(1, timeout=2)
            if not (ops(f) == [6306] and f[0][1][1] == ids[r]
                    and f[0][1][4:] == f'msg-from-{names[i]}'.encode()):
                dbg = f'  dbg: sender={names[i]} recp={names[r]} id={ids.get(r)} got={[(x[0], x[1][:24]) for x in f]}'
                print(dbg, flush=True)
                ok_open = False
        check(ok_open, f'B. x{N} 6307 開信 -> 6306 id+content 全數正確')

        # ── C. room setup SEQUENTIAL (create/join 3002 broadcasts hit all lobby) ─
        keys, roomnos = [], []
        for g in range(G):
            host = clients[4 * g]
            for c in clients:
                drain(c, 0.12)
            p = bytearray(75)
            p[58:62] = (4).to_bytes(4, 'little')              # mode
            p[62:66] = (-1 & 0xFFFFFFFF).to_bytes(4, 'little')
            host.send(3005, bytes(p))
            f = host.read_frames(0, timeout=0.5)
            # bundle 5 + broadcastRoomList 3002 x (rooms so far, lifetime _lobbyEntered)
            if not check(ops(f) == [4010, 6017, 6030, 6199, 6110] + [3002] * (g + 1),
                         f'C. room{g} host 3005 create -> 5-frame bundle + {(g + 1)}x3002 broadcast'):
                print(f'  dbg: got ops={ops(f)}', flush=True)
                return
            rec = f[-1][1]                                   # own room = last broadcast entry
            keys.append(struct.unpack_from('<I', rec, 8)[0])
            roomnos.append(struct.unpack_from('<I', rec, 62)[0])
            for j in range(1, 4):
                c = clients[4 * g + j]
                drain(c, 0.08)      # clear prior create/join 3002 broadcasts (_lobbyEntered is lifetime)
                pj = bytearray(20)
                pj[8:12] = keys[g].to_bytes(4, 'little')
                pj[12:20] = b'\xff' * 8
                c.send(3007, bytes(pj))
                fj = c.read_frames(0, timeout=0.5)
                n = j + 1                                     # members after this join
                exp_ops = [4010] + [6017] * n + [6030, 6199, 6110] + [3002] * (g + 1)
                if not check(ops(fj) == exp_ops,
                             f'C. room{g} member{j} join -> 4010+6017x{n}+6030,6199,6110+{(g + 1)}x3002'):
                    print(f'  dbg: got ops={ops(fj)}', flush=True)
                    return
        check(len(set(keys)) == G and len(set(roomnos)) == G,
              f'C. {G} rooms roomKey/roomNo 全部相異 keys={keys} nos={roomnos}')

        # ── D. 4 parallel matches (room-scoped frames only) ──────────────────
        results, lock = [], threading.Lock()
        ts = [threading.Thread(target=room_match,
                               args=(g, names, clients, keys, results, lock))
              for g in range(G)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        for cond, msg in results:
            check(cond, msg)

        # ── E. store + health ────────────────────────────────────────────────
        con = sqlite3.connect(DB)
        rows = con.execute('SELECT COUNT(*) FROM match_results').fetchone()[0]
        rids = [r[0] for r in con.execute('SELECT room_id FROM match_results').fetchall()]
        con.close()
        check(rows == G and set(rids) == set(keys),
              f'E. match_results rows={rows} room_id 集合={sorted(rids)} == roomKeys')
        check(proc.poll() is None, 'E. server 全程存活（no crash）')
        ch = Client()
        check(login(ch, 'zzHl'), 'E. 賽後 fresh login 健康（1004 resultCode=0）')
        try:
            rss = int([l for l in open(f'/proc/{proc.pid}/status')
                       if l.startswith('VmRSS')][0].split()[1])
            print(f'info: server RSS {rss / 1024:.1f} MB', flush=True)
        except OSError:
            pass
        ch.close()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        if os.path.exists(DB):
            os.remove(DB)

    print('SOAK CONCURRENCY DONE' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)


if __name__ == '__main__':
    main()
