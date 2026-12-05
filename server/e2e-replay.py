#!/usr/bin/env python3
"""Live replay-player E2E (r85 P2-15): observer 9004 upload -> match_results
(file DB) -> server restart with REPLAY_ROW=1 -> 9005 sequence replayed to a
fresh observer. Exercises the full r84+P2-15 chain: upload buffer -> FSRE row
-> decode -> 9005 replay.
Self-contained: spawns its own server subprocesses on PORT (default 52400).
Run: python3 e2e-replay.py   (in server/)   # repeatable (fresh /tmp db each run)
"""
import os, signal, socket, subprocess, sys, time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'reference'))
from fscodec_reference import Endpoint, plain_wire, keys_from_handshake  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.environ.get('PORT', '52400'))
DB = os.environ.get('REPLAY_DB', '/tmp/r85.db')
failures = 0

def check(cond, msg):
    global failures
    if not cond:
        print(f'FAIL: {msg}'); failures += 1
    else:
        print(f'ok: {msg}')

class Client:
    """observer-channel client (same handshake as the main channel, §4/§11)."""
    def __init__(self, label, port):
        self.label = label
        self.sock = socket.create_connection(('127.0.0.1', port), timeout=3)
        self.buf = b''
        self.cli = None
        self.extra = []          # frames drained beyond a bounded read_frames(want)

    def handshake(self):
        self.sock.sendall(plain_wire(10))
        frames = self.read_frames(1, timeout=3)
        op, pl, ok = frames[0]
        assert op == 1497 and len(pl) == 16, f'{self.label}: no plain 1497 (got op={op})'
        skey, ckey = keys_from_handshake(pl)
        self.cli = Endpoint(skey, ckey, False)
        self.cli.enabled = True
        self.sock.sendall(plain_wire(12))
        self.extra = []; self.buf = b''   # plain-phase debris (looped 9005 may start here)

    def send(self, opcode, payload=b''):
        self.sock.sendall(self.cli.encode(opcode, payload))

    def _pump(self):
        out = []
        while len(self.buf) >= 8:
            head = self.buf[:8]
            if self.cli is None or not self.cli.enabled:
                ln = int.from_bytes(head[6:8], 'little')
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

    def read_frames(self, want, timeout=1.0):
        got = self.extra
        self.extra = []
        self.sock.settimeout(0.05)
        deadline = time.time() + timeout
        while time.time() < deadline and (want == 0 or len(got) < want):
            try:
                data = self.sock.recv(4096)
                if not data:
                    break
                self.buf += data
            except socket.timeout:
                continue
            got.extend(self._pump())
        if want > 0 and len(got) > want:      # _pump drains the whole buffer:
            self.extra = got[want:]           # stash surplus for the next read
            got = got[:want]
        return got

def wait_port(port, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(('127.0.0.1', port), timeout=1).close()
            return True
        except OSError:
            time.sleep(0.3)
    return False

def spawn(env_extra):
    env = {**os.environ, **env_extra}
    log = open(f'/tmp/r85_{"a" if "REPLAY_ROW" not in env_extra else "b"}.log', 'wb')
    # r103: SERVER_RUNTIME=bun -> server process under bun (runtime parity check)
    argv = (['bun', 'src/index.ts'] if os.environ.get('SERVER_RUNTIME') == 'bun'
            else ['node', '--experimental-strip-types', 'src/index.ts'])
    return subprocess.Popen(argv,
                            cwd=HERE, env=env, stdout=log, stderr=subprocess.STDOUT)

def stop(proc):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill(); proc.wait()

def inner_pkt(op, payload):
    """inner.ts mirror: [u8 checksum][u16 op][u16 len][payload], checksum=sum(body)&0xFF"""
    body = op.to_bytes(2, 'little') + len(payload).to_bytes(2, 'little') + payload
    return bytes([sum(body) & 0xFF]) + body

def main():
    if os.path.exists(DB):
        os.remove(DB)

    # ── phase A: fresh server + observer uploads a replay via 9004 (r84) ─────
    s1 = spawn({'PORT': str(PORT), 'DB_PATH': DB})
    try:
        assert wait_port(PORT) and wait_port(PORT + 2), 'phase A: server up'
        O = Client('O', PORT + 2)
        O.handshake()
        O.send(9000)
        fo = O.read_frames(1, timeout=2)
        check([f[0] for f in fo] == [9008], 'O 9000 greeting -> 9008 UI hint')
        up1 = bytes([0]) + (1000).to_bytes(4, 'little') + inner_pkt(8304,
            (77).to_bytes(4, 'little') + (7).to_bytes(4, 'little') + (2).to_bytes(4, 'little'))
        up2 = bytes([0]) + (1200).to_bytes(4, 'little') + inner_pkt(8064, b'REPLAY85')
        O.send(9004, up1)      # chunk 1: stream start (8304 carries roomKey=77)
        O.send(9004, up2)      # chunk 2: game end (8064 marker)
        O.sock.close()         # close -> flush to match_results (file DB)
        time.sleep(0.5)
    finally:
        stop(s1)

    # ── phase B: restart with REPLAY_ROW=1 -> 9005 sequence to fresh observer ─
    s2 = spawn({'PORT': str(PORT), 'DB_PATH': DB, 'REPLAY_ROW': '1', 'REPLAY_LOOP': '1'})
    try:
        assert wait_port(PORT) and wait_port(PORT + 2), 'phase B: server up'
        O2 = Client('O2', PORT + 2)
        O2.handshake()         # connect AFTER start -> looped replay already streaming
        O2.send(9000)

        seen_extra = set()               # non-matching frames consumed on the way
        def wait_iop(c, want, deadline):
            end = time.time() + deadline
            while time.time() < end:
                for f in c.read_frames(1, timeout=0.3):
                    if f[0] == 9005 and int.from_bytes(f[1][6:8], 'little') == want:
                        return time.time()
                    seen_extra.add(f[0])
            return None
        # r88: FSRE v2 timed replay — upload deltas (1000->1200 = 200ms) honored
        t0 = wait_iop(O2, 8304, 3)
        check(t0 is not None, 'timed replay: 8304 arrives')
        t1 = wait_iop(O2, 8064, 3)
        check(t1 is not None, 'timed replay: 8064 arrives')
        check(9008 in seen_extra, 'O2 registered (9008 seen during wait)')
        gap = (t1 - t0) if t0 and t1 else 0
        check(gap >= 0.12, f'timed schedule honored: 8304->8064 gap {gap:.2f}s >= 120ms (200ms scheduled)')

        # 9008 and looped 9005 interleave (stream starts the moment the session
        # is ENCRYPTED) -> one read window, membership + count assertions
        fo3 = O2.read_frames(0, timeout=2.0)
        oops = [f[0] for f in fo3]
        check(oops.count(9005) >= 6,
              f'replay arrived as 9005 x{oops.count(9005)} (got {oops[:6]})')
        iops = [int.from_bytes(f[1][6:8], 'little') for f in fo3 if f[0] == 9005]
        check(len(iops) >= 6, f'loop keeps streaming ({len(iops)} frames in 2s)')
        seq_ok = any(iops[i] == 8304 and iops[i + 1] == 8064
                     for i in range(len(iops) - 1))
        check(seq_ok, 'sequence continuity: every 8304 followed by 8064 (loop wrap ok)')
        p0 = next((f[1] for f in fo3 if f[0] == 9005 and
                   int.from_bytes(f[1][6:8], 'little') == 8304), None)
        if p0:
            d = p0[5:]
            inlen = int.from_bytes(d[3:5], 'little')
            check(d[0] == sum(d[1:5 + inlen]) & 0xFF, '9005 inner checksum ok')
            check(int.from_bytes(d[5:9], 'little') == 77, '8304 inner [u32 a]=roomKey 77')
        p1 = next((f[1] for f in fo3 if f[0] == 9005 and
                   int.from_bytes(f[1][6:8], 'little') == 8064), None)
        check(p1 is not None and p1[10:] == b'REPLAY85', '8064 marker payload intact')
    finally:
        stop(s2)
        if os.path.exists(DB):
            os.remove(DB)

    print('ALL REPLAY E2E TESTS PASSED' if failures == 0 else f'{failures} FAIL')
    sys.exit(1 if failures else 0)

if __name__ == '__main__':
    main()
