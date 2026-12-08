#!/usr/bin/env python3
"""Live cross-language E2E: 2 Python clients <-> TS MVP server (node).
Full flow: handshake -> login -> lobby entry -> rooms/chat/ready/team ->
match flow (incl. halftime swap) -> quiz -> mailbox -> guild -> tournament (r52)
-> observer channel (r51) -> P2P UDP (r56 full depth: translate/empty-rebroadcast/
NOP/tag-contract/malformed) -> kick/dissolve/handover.
Run:  (1) npm start            (in server/, PORT default 52200; MUST be freshly
          started — room list/roomKey assertions assume a clean server)
      (2) python3 e2e-live.py  (in server/)   # double-run should report 0 FAIL
Reference codec: reference/fscodec_reference.py (same wire format, §4/§6).
"""
import socket, sys, os, time, struct

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'reference'))
from fscodec_reference import Endpoint, plain_wire, keys_from_handshake  # noqa: E402

PORT = int(os.environ.get('PORT', '52200'))
ALIVE = 20000
failures = 0

def check(cond, msg):
    global failures
    if not cond:
        print(f'FAIL: {msg}'); failures += 1
    else:
        print(f'ok: {msg}')

class Client:
    def __init__(self, label, port=None):
        self.label = label
        self.sock = socket.create_connection(('127.0.0.1', port or PORT), timeout=3)
        self.buf = b''
        self.cli = None

    def handshake(self):
        # C→S plain 10 → S→C plain 1497 (16B) → C→S plain 12 → ENCRYPTED
        self.sock.sendall(plain_wire(10))
        frames = self.read_frames(1, timeout=3)
        op, pl, ok = frames[0]
        assert op == 1497 and len(pl) == 16, f'{self.label}: no plain 1497 (got op={op} {len(pl)}B)'
        skey, ckey = keys_from_handshake(pl)
        self.cli = Endpoint(skey, ckey, False)
        self.cli.enabled = True
        self.sock.sendall(plain_wire(12))

    def send(self, opcode, payload=b''):
        self.sock.sendall(self.cli.encode(opcode, payload))

    def _drain_socket(self, timeout):
        self.sock.settimeout(timeout)
        try:
            while True:
                data = self.sock.recv(4096)
                if not data:
                    return False
                self.buf += data
        except socket.timeout:
            return True

    def _pump(self):
        """split self.buf into frames; returns list of (op, payload, ok)"""
        out = []
        while len(self.buf) >= 8:
            head = self.buf[:8]
            if self.cli is None or not self.cli.enabled:
                ln = int.from_bytes(head[6:8], 'little')      # plain frame
            else:
                w = self.cli.recv.w                            # client recv = layout B
                ln = ((head[2] | (head[4] << 8)) ^ w) & 0xFFFF
            if len(self.buf) < 8 + ln:
                break
            frame, self.buf = self.buf[:8 + ln], self.buf[8 + ln:]
            if self.cli is None:
                out.append((int.from_bytes(frame[4:6], 'little'), frame[8:], True))
            else:
                out.append(self.cli.decode(frame))
        return out

    def read_frames(self, want, timeout=1.0, drop_alive=True):
        """read until `want` (non-ALIVE) frames collected or timeout.
        (r39: pump inside the recv loop and return as soon as `want` frames are
        in — the old shape drained the FULL timeout even after collecting every
        wanted frame, costing ~2s per read (~150s per full run).)"""
        got = []
        deadline = time.time() + timeout
        while time.time() < deadline:
            self.sock.settimeout(max(0.05, deadline - time.time()))
            try:
                while True:
                    for f in self._pump():
                        if drop_alive and f[0] == ALIVE:
                            continue
                        got.append(f)
                    if want != 0 and len(got) >= want:
                        return got
                    data = self.sock.recv(4096)
                    if not data:
                        return got
                    self.buf += data
            except socket.timeout:
                pass
            if want != 0 and len(got) >= want:
                return got
        return got

def login(label, name):
    c = Client(label)
    c.handshake()
    cert = bytearray(172)
    cert[70:70 + len(name)] = name.encode()
    c.send(1031, bytes(cert))
    frames = c.read_frames(2, timeout=2)
    check([f[0] for f in frames] == [1004, 1497] and frames[0][1][0] == 0,
          f'{label}: 1031 -> 1004(resultCode=0) + 1497(0)')
    return c

def ops(frames):
    return [f[0] for f in frames]

def main():
    A = login('A', 'Alice')

    # lobby entry via 3001: 5057/6077(12B)/5555(1B)/6135(16B)
    A.send(3001)
    f = A.read_frames(14, timeout=2)
    check(ops(f) == [5057, 6077, 5555, 6135, 6110, 8713, 5203, 15014, 6300, 6301, 6302, 6773, 6773, 6315],
          f'A 3001 lobby entry ops={ops(f)}')
    check(len(f[5][1]) == 30 and struct.unpack_from('<H', f[5][1], 0)[0] == 7,
          'A 8713 channel table 30B n=7 (r31 item 13)')
    check(len(f[6][1]) == 28, 'A 5203 flag batch 28B (7×u32)')
    check(len(f[7][1]) == 2, 'A 15014 announcement list 2B n=0 (r34)')
    check(len(f[8][1]) == 60 and f[8][1][0] == 2 and f[8][1][4:7] == b'fri',
          'A 6300 friend batch 60B n=2')
    check(len(f[9][1]) == 85 and f[9][1][0] == 2 and f[9][1][3:5] == b'GM' and f[9][1][18:25] == b'Welcome',
          '6301 mail rebuild 2 mails = 85B (r39/r40 msg buffer: kind/unread/sender15/title21/id)')
    check(len(f[10][1]) == 47 and struct.unpack_from('<I', f[10][1], 0)[0] == 1 and f[10][1][5] == 1,
          '6302 gift batch 1 mail = 47B (r39/r40 gift buffer)')
    check(len(f[11][1]) == 104 and struct.unpack_from('<II', f[11][1], 0) == (1, 2),
          '6773 type1 shop-list batch 104B (r40: layer90 SpecialClothesShop)')
    check(len(f[12][1]) == 28 and struct.unpack_from('<II', f[12][1], 0) == (2, 1),
          '6773 type2 shop-list batch 28B')
    check(len(f[13][1]) == 41 and f[13][1][16:20] == b'Gift',
          '6315 new-gift push 41B title=Gift')
    check(len(f[1][1]) == 12 and len(f[2][1]) == 1 and len(f[3][1]) == 16,
          'A lobby entry payload sizes 12/1/16')
    check(len(f[4][1]) == 159 and f[4][1][:5] == b'Alice' and struct.unpack_from('<I', f[4][1], 15)[0] == 1,
          'A 6110 lobby 159B name=Alice level=1')

    # 3005 create room (mode=4 -> capacity 8)
    p = bytearray(75)
    p[58:62] = (4).to_bytes(4, 'little')      # mode
    p[62:66] = (-1 & 0xFFFFFFFF).to_bytes(4, 'little')  # levelLimit
    A.send(3005, bytes(p))
    f = A.read_frames(6, timeout=2)
    check(ops(f) == [4010, 6017, 6030, 6199, 6110, 3002], f'A 3005 ops={ops(f)}')
    check(len(f[3][1]) == 20 and f[3][1][4:9] == b'Alice' and f[3][1][19] == 0, '6199 1P=20B Alice team0')
    check(len(f[4][1]) == 155, f'6110 room 155B (got {len(f[4][1])})')
    check(len(f[0][1]) == 121, f'4010 1P=121B (got {len(f[0][1])})')
    check(len(f[1][1]) == 150, f'6017 kind1 150B (got {len(f[1][1])})')
    check(f[1][1][0] == 1 and f[1][1][4] == 0, '6017 kind=1 team=0')
    check(f[1][1][8:13] == b'Alice', '6017 chief name=Alice')
    check(len(f[2][1]) == 125, f'6030 1P=125B (got {len(f[2][1])})')
    check(len(f[5][1]) == 109, f'3002 1P=109B (got {len(f[3][1])})')
    rec = f[5][1]
    check(struct.unpack_from('<I', rec, 0)[0] == 1, '3002 action=1')
    check(struct.unpack_from('<I', rec, 4)[0] == 1, '3002 listKind=1')
    ROOM_KEY = struct.unpack_from('<I', rec, 8)[0]   # 動態解析（server 計數器）
    ROOM_NO = struct.unpack_from('<I', rec, 62)[0]   # 3002 record-relative roomNo@54(+8 head)
    check(ROOM_KEY >= 1, f'3002 roomKey={ROOM_KEY} roomNo={ROOM_NO}')
    check(struct.unpack_from('<I', rec, 66)[0] == 1, '3002 playerCount@66=1')

    # B login + 3001 -> sees the room
    B = login('B', 'Bob')
    B.send(3001)
    f = B.read_frames(15, timeout=2)
    check(ops(f) == [5057, 6077, 5555, 6135, 6110, 8713, 5203, 15014, 6300, 6301, 6302, 6773, 6773, 6315, 3002],
          f'B 3001 ops={ops(f)}')
    check(len(f[8][1]) == 60, 'B 6300 60B')
    check(struct.unpack_from('<I', f[14][1], 8)[0] == ROOM_KEY, 'B sees our roomKey')
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6340] and len(fa[0][1]) == 28 and fa[0][1][0:7] == b'friend1'
          and fa[0][1][15] == 1 and fa[0][1][16] == 1,
          'A got 6340 presence push (friend1 online)')
    # r55 field-level: [17]=icon [18]=0 [19]=level [20..23]=u32 0 [24..27]=rangeId
    check(fa[0][1][18] == 0 and struct.unpack_from('<I', fa[0][1], 20)[0] == 0
          and struct.unpack_from('<I', fa[0][1], 24)[0] == 1,
          '6340 tail fields: reserved=0, rangeId=1')

    # A 6067 (12B window-open ack) -> 8322 + 6302 (r73: 6302 = 禮物庫批次, seed 1 gift)
    A.send(6067, (1).to_bytes(4, 'little') + b'\x00' * 8)
    fa = A.read_frames(2, timeout=2)
    check(ops(fa) == [8322, 6302], f'A 6067 ops={ops(fa)}')
    check(len(fa[0][1]) == 28 and struct.unpack_from('<III', fa[0][1], 4) == (1, 1, 10),
          '8322 2 ranges, wire idx->lo->hi')
    check(len(fa[1][1]) == 47 and fa[1][1][4] == 1 and fa[1][1][7:9] == b'GM',
          '6302 gifts flag=1 N=1 sender=GM')

    # r73 P1-6: friend write ops (6335/6347/6349/6385) — friend_edges table.
    # Pre-cleanup (idempotency across runs; 6349 always ACKs 6348 even with no edge).
    for peer in (b'friend2', b'Bob'):
        A.send(6349, peer.ljust(15, b'\x00'))
        fa = A.read_frames(1, timeout=2)
        check(ops(fa) == [6348] and len(fa[0][1]) == 15 and fa[0][1][:len(peer)] == peer,
              f'A 6349 {peer.decode()} pre-cleanup -> 6348 15B')
    B.send(6349, b'Alice'.ljust(15, b'\x00'))
    fb = B.read_frames(1, timeout=2)
    check(ops(fb) == [6348] and len(fb[0][1]) == 15, 'B 6349 Alice pre-cleanup -> 6348 15B')

    # 6335 add offline 'friend2' -> 6344(2) 18B (level=1 rangeId=1)
    A.send(6335, b'friend2'.ljust(15, b'\x00'))
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6344] and len(fa[0][1]) == 18 and fa[0][1][:7] == b'friend2'
          and fa[0][1][15] == 2 and fa[0][1][16] == 1 and fa[0][1][17] == 1,
          '6335 friend2 -> 6344(2) 18B lv=1 rng=1')

    # 6385 refresh -> 6300 (1 edge) + 8322 + 6302 gifts
    A.send(6385)
    fa = A.read_frames(3, timeout=2)
    check(ops(fa) == [6300, 8322, 6302], f'A 6385 ops={ops(fa)}')
    check(len(fa[0][1]) == 32 and fa[0][1][4:11] == b'friend2' and fa[0][1][19] == 1,
          '6385 6300 32B rec0 friend2 type=1')

    # 6335 duplicate -> 6344(4) 16B; self-add -> 6344(3) 16B
    A.send(6335, b'friend2'.ljust(15, b'\x00'))
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6344] and len(fa[0][1]) == 16 and fa[0][1][15] == 4,
          '6335 dup -> 6344(4) 16B')
    A.send(6335, b'Alice'.ljust(15, b'\x00'))
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6344] and len(fa[0][1]) == 16 and fa[0][1][15] == 3,
          '6335 self -> 6344(3) 16B')

    # 6335 add online Bob -> 6344(2) 18B; B pushed 6340 [Alice status=5 online=0]
    A.send(6335, b'Bob'.ljust(15, b'\x00'))
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6344] and len(fa[0][1]) == 18 and fa[0][1][:3] == b'Bob'
          and fa[0][1][15] == 2 and fa[0][1][16] == 1, '6335 Bob -> 6344(2) 18B')
    fb = B.read_frames(1, timeout=2)
    check(ops(fb) == [6340] and len(fb[0][1]) == 28 and fb[0][1][:5] == b'Alice'
          and fb[0][1][15] == 5 and fb[0][1][16] == 0,
          'B 6340 Alice status=5 online=0 (new-friend push)')

    # B 6335 add Alice (reverse edge) -> 6344(2); A pushed 6340 [Bob status=5]
    B.send(6335, b'Alice'.ljust(15, b'\x00'))
    fb = B.read_frames(1, timeout=2)
    check(ops(fb) == [6344] and fb[0][1][15] == 2, 'B 6335 Alice -> 6344(2) 18B')
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6340] and fa[0][1][:3] == b'Bob' and fa[0][1][15] == 5,
          'A 6340 Bob status=5 (reverse-edge push)')

    # 6347 block friend2 -> 6346(2) 17B; 6385 rec type=4 (blacklist container)
    A.send(6347, b'friend2'.ljust(15, b'\x00'))
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6346] and len(fa[0][1]) == 17 and fa[0][1][:7] == b'friend2'
          and fa[0][1][15] == 2 and fa[0][1][16] == 1, '6347 friend2 -> 6346(2) 17B')
    A.send(6385)
    fa = A.read_frames(3, timeout=2)
    check(len(fa[0][1]) == 60 and fa[0][1][4:11] == b'friend2' and fa[0][1][19] == 4,
          '6385 6300 60B rec0 friend2 type=4 blacklist dispatch')

    # 6349 delete Bob (both edges) -> A 6348 ACK; B pushed 6336 [Alice]
    A.send(6349, b'Bob'.ljust(15, b'\x00'))
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6348] and len(fa[0][1]) == 15 and fa[0][1][:3] == b'Bob',
          '6349 Bob -> 6348 15B ack')
    fb = B.read_frames(1, timeout=2)
    check(ops(fb) == [6336] and len(fb[0][1]) == 15 and fb[0][1][:5] == b'Alice',
          'B 6336 [Alice] 15B (peer-delete notify)')

    # 6335 re-add blocked friend2 -> unblock (upsert kind=1) -> 6385 rec type=1
    A.send(6335, b'friend2'.ljust(15, b'\x00'))
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6344] and fa[0][1][15] == 2, '6335 re-add blocked -> 6344(2)')
    A.send(6385)
    fa = A.read_frames(3, timeout=2)
    check(fa[0][1][19] == 1, '6385 re-add type=1 (unblocked)')
    # Post-cleanup: leave zero edges so re-runs stay idempotent (entry 6300 = seed fallback).
    A.send(6349, b'friend2'.ljust(15, b'\x00'))
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6348], 'A 6349 friend2 post-cleanup -> 6348')

    # B 3007 join room 1
    p = bytearray(20)
    p[8:12] = ROOM_KEY.to_bytes(4, 'little')  # roomKey
    p[12:16] = (-1 & 0xFFFFFFFF).to_bytes(4, 'little')
    p[16:20] = (-1 & 0xFFFFFFFF).to_bytes(4, 'little')
    B.send(3007, bytes(p))
    fb = B.read_frames(7, timeout=2)
    check(ops(fb) == [4010, 6017, 6017, 6030, 6199, 6110, 3002], f'B 3007 ops={ops(fb)}')
    check(len(fb[4][1]) == 36 and fb[4][1][4:7] == b'Ali' and fb[4][1][20:23] == b'Bob',
          '6199 2P entries Alice/Bob')
    check(len(fb[5][1]) == 155, f'B 6110 room 155B (got {len(fb[5][1])})')
    check(len(fb[0][1]) == 131, f'4010 2P=131B (got {len(fb[0][1])})')
    check(len(fb[1][1]) == 150 and len(fb[2][1]) == 150, 'B gets two kind1 (150B)')
    check(len(fb[3][1]) == 238, f'6030 2P=238B (got {len(fb[3][1])})')
    check(len(fb[6][1]) == 119, f'3002 2P=119B (got {len(fb[6][1])})')
    fa = A.read_frames(2, timeout=2)
    check(ops(fa) == [6017, 3002], f'A after join ops={ops(fa)}')
    check(fa[0][1][8:11] == b'Bob', 'A got kind1 for Bob')

    # B 15301 ready toggle -> kind2 43B to both
    B.send(15301)
    fa = A.read_frames(1, timeout=2)
    fb = B.read_frames(1, timeout=2)
    check(ops(fa) == [6017] and len(fa[0][1]) == 43, 'A got kind2 43B')
    check(ops(fb) == [6017] and len(fb[0][1]) == 43, 'B own kind2 copy drained')
    check(fa[0][1][0] == 2 and fa[0][1][8:11] == b'Bob' and fa[0][1][27] == 1,
          'kind2 kind=2 name=Bob ready=1')
    check(ops(fb) == [6017] and len(fb[0][1]) == 43, 'B got kind2 43B')

    # chief 15301 = no-op
    A.send(15301)
    fa = A.read_frames(0, timeout=0.4)
    check(fa == [], 'chief 15301 no-op')

    # B 15301 re-toggle (unready) then 6020 team change -> kind2 + 6030 to both
    B.send(15301)
    fa = A.read_frames(1, timeout=2)
    B.read_frames(1, timeout=2)
    check(fa[0][1][27] == 0, 'kind2 ready=0 after re-toggle')
    B.send(6020, (0).to_bytes(4, 'little'))
    fa = A.read_frames(2, timeout=2)
    fb = B.read_frames(2, timeout=2)
    check(ops(fa) == [6017, 6030], f'A 6020 ops={ops(fa)}')
    check(ops(fb) == [6017, 6030], f'B 6020 own copies={ops(fb)}')
    check(fa[0][1][4] == 0, 'kind2 team=0 after 6020')

    # r79 P1-10: ready member CAN change team (UI gate = start-lock room+1853, not ready);
    # ready persists (6017 kind2 authoritative). Then restore state: team0 + unready.
    B.send(15301)
    fa = A.read_frames(1, timeout=2)
    check(fa[0][1][27] == 1, 'B ready=1')
    B.send(6020, (1).to_bytes(4, 'little'))
    fa = A.read_frames(2, timeout=2)
    check(ops(fa) == [6017, 6030] and fa[0][1][4] == 1 and fa[0][1][27] == 1,
          'r79 ready member CAN team change -> kind2 team=1 ready=1')
    B.send(6020, (0).to_bytes(4, 'little'))
    fa = A.read_frames(2, timeout=2)
    fb = B.read_frames(2, timeout=2)
    check(fa[0][1][4] == 0 and fa[0][1][27] == 1, 'B back to team0 (ready persists)')
    B.send(15301)                            # restore: unready (next match flow expects ready 0->1)
    fa = A.read_frames(1, timeout=2)
    fb = B.read_frames(1, timeout=2)
    check(fa[0][1][27] == 0, 'B restored unready')

    # r79 P1-10 spectator isolation: D 3007 spectate=1 -> bundle without self kind1;
    # not in roster (members); 6020/15301/9100 are no-ops; leave is silent.
    D = login('D', 'Dave')
    D.send(3001)
    D.read_frames(15, timeout=2)   # entry bundle (14) + room-list 3002 (room1 exists)
    A.read_frames(0, timeout=0.4)  # drain 6340 presence push to A/B
    B.read_frames(0, timeout=0.4)
    p = bytearray(20)
    struct.pack_into('<I', p, 0, 1)          # spectate=1
    struct.pack_into('<i', p, 8, ROOM_KEY)   # roomKey (dynamic — server 不重啟時跨 run 累增)
    D.send(3007, bytes(p))
    fd = D.read_frames(7, timeout=2)
    check(ops(fd) == [4010, 6017, 6017, 6030, 6199, 6110, 3002], f'D spectate join ops={ops(fd)}')
    check(struct.unpack_from('<I', fd[4][1], 0)[0] == 2, 'D 6199 count=2 (spectator excluded)')
    fa = A.read_frames(1, timeout=2)
    fb = B.read_frames(1, timeout=2)
    check(ops(fa) == [3002] and ops(fb) == [3002], f'spectator join list refresh A/B={ops(fa)}/{ops(fb)} (no kind1)')
    D.send(6020, (0).to_bytes(4, 'little'))
    D.send(15301)
    D.send(9100)
    fa = A.read_frames(0, timeout=0.4)
    fb = B.read_frames(0, timeout=0.4)
    check(fa == [] and fb == [], 'spectator 6020/15301/9100 are no-ops')


    # A 6330 chat (both in room) -> both get 5002 kind1 sender=Alice text=hello
    cp = bytearray(16)
    cp[1:6] = b'hello'          # [u8 receiver=0][char15 text]
    A.send(6330, bytes(cp))
    fa = A.read_frames(1, timeout=2)
    fb = B.read_frames(1, timeout=2)
    for tag, fx in (('A', fa), ('B', fb)):
        check(ops(fx) == [5002], f'{tag} chat -> 5002')
        check(len(fx[0][1]) == 30 and fx[0][1][0] == 1 and fx[0][1][5:10] == b'Alice'
              and fx[0][1][24:29] == b'hello' and fx[0][1][29] == 0,
              f'{tag} 5002 kind1 Alice hello (30B)')
    # r35 item 8: 6343 guild chat [char15] -> 5002 kind2 to both; 6345 whisper -> 5002 kind3 to sender only
    A.send(6343, b'gg' + b'\x00' * 13)         # client memcpy 0xF -> wire always 15B
    fa = A.read_frames(1, timeout=2); fb = B.read_frames(1, timeout=2)
    check(ops(fa) == [5002] and ops(fb) == [5002] and fa[0][1][0] == 2 and fa[0][1][24:26] == b'gg',
          'A/B 6343 -> 5002 kind2 "gg"')
    A.send(6345, b'hi' + b'\x00' * 13 + b'\x01')
    fa = A.read_frames(1, timeout=2)
    fb = B.read_frames(0, timeout=0.4)
    check(ops(fa) == [5002] and fa[0][1][0] == 3 and fa[0][1][24:26] == b'hi',
          'A 6345 -> 5002 kind3 "hi" (echo to sender)')
    check(fb == [], 'B gets no whisper echo')
    # r77 P1-9: 5001 chat/whisper main channel (RE-corrected — text真通道；6330/6343/6345 副訊號).
    # kind0 lobby -> 5002 kind1 broadcast; kind3 whisper [u32 3][char15 target][u32 len][asciiz text]
    # routed via onlineByName: B gets 5002 kind3 [Alice][text]; A gets NO frame; offline -> silence.
    p0 = struct.pack('<II', 0, 5) + b'yohey' + b'\x00'
    A.send(5001, p0)
    fa = A.read_frames(1, timeout=2)
    fb = B.read_frames(1, timeout=2)
    for tag, fx in (('A', fa), ('B', fb)):
        check(ops(fx) == [5002] and fx[0][1][0] == 1 and fx[0][1][24:29] == b'yohey',
              f'{tag} 5001 kind0 -> 5002 kind1 "yohey"')
    p3 = struct.pack('<I', 3) + b'Bob' + b'\x00' * 12 + struct.pack('<I', 10) + b'secret msg' + b'\x00'
    A.send(5001, p3)
    fa = A.read_frames(0, timeout=0.4)
    fb = B.read_frames(1, timeout=2)
    check(fa == [], 'A whisper -> no echo frame (client renders locally)')
    check(ops(fb) == [5002] and fb[0][1][0] == 3 and fb[0][1][5:10] == b'Alice'
          and fb[0][1][24:34] == b'secret msg', 'B whisper -> 5002 kind3 [Alice][secret msg]')
    pOff = struct.pack('<I', 3) + b'Nobody' + b'\x00' * 9 + struct.pack('<I', 3) + b'yo?' + b'\x00'
    A.send(5001, pOff)
    fa = A.read_frames(0, timeout=0.4)
    fb = B.read_frames(0, timeout=0.4)
    check(fa == [] and fb == [], '5001 whisper offline target -> silence')
    # r160: kind12 team chat -> 5002 kind4 broadcast (client-side team filter per RE: sub_819DD0
    # textscroll_chat_team filters 0/4/9) + 0x400 server-side text clamp (r77 RE input limit mirror)
    p12 = struct.pack('<II', 12, 6) + b'teamup' + b'\x00'
    A.send(5001, p12)
    fa = A.read_frames(1, timeout=2)
    fb = B.read_frames(1, timeout=2)
    for tag, fx in (('A', fa), ('B', fb)):
        check(ops(fx) == [5002] and fx[0][1][0] == 4 and fx[0][1][24:30] == b'teamup',
              f'{tag} 5001 kind12 -> 5002 kind4 "teamup"')
    pCap = struct.pack('<II', 0, 0x400) + b'c' * 0x400        # exact 0x400: accepted in full
    A.send(5001, pCap)
    fa = A.read_frames(1, timeout=2)
    fb = B.read_frames(1, timeout=2)
    for tag, fx in (('A', fa), ('B', fb)):
        check(ops(fx) == [5002] and fx[0][1][0] == 1 and len(fx[0][1]) == 25 + 0x400
              and fx[0][1][24:24 + 0x400] == b'c' * 0x400,
              f'{tag} 5001 textLen=0x400 accepted (cap boundary)')
    pOver = struct.pack('<II', 0, 0x401) + b'x' * 0x401       # 0x401 -> server clamps to 0x400
    A.send(5001, pOver)
    fa = A.read_frames(1, timeout=2)
    fb = B.read_frames(1, timeout=2)
    for tag, fx in (('A', fa), ('B', fb)):
        check(ops(fx) == [5002] and fx[0][1][0] == 1 and len(fx[0][1]) == 25 + 0x400
              and fx[0][1][24:24 + 0x400] == b'x' * 0x400,
              f'{tag} 5001 textLen=0x401 clamped to 0x400 (r160 server mirror)')


    # mailbox (r75 P1-7): 6305 open (u32) / 6307 open (u8) / 6309 claim -> 5202 / 6316 delete -> 6317 /
    # 6310 compose -> online recipient 6314. Seed mails untouched (idempotent double-run).
    A.send(6305, (1).to_bytes(4, 'little'))
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6306] and fa[0][1][1] == 1 and fa[0][1][4:] == b'Welcome to FreeStyle!',
          'A 6305 open id=1 -> 6306 content')
    A.send(6307, bytes([3]))
    fa = A.read_frames(1, timeout=2)
    _tlen = struct.unpack_from('<H', fa[0][1], 2)[0]
    check(ops(fa) == [6308] and fa[0][1][1] == 3
          and struct.unpack_from('<I', fa[0][1], 4 + _tlen + 24)[0] == 2,
          'A 6307 -> 6308 id=3 gift n=2')
    A.send(6309, (3).to_bytes(4, 'little'))
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [5202] and struct.unpack_from('<II', fa[0][1], 0) == (0, 3),
          'A 6309 claim gift id=3 -> 5202 [0][3] (re-claim allowed = idempotent)')
    A.send(6309, (1).to_bytes(4, 'little'))
    fa = A.read_frames(0, timeout=0.4)
    check(fa == [], 'A 6309 claim text mail -> no reply')
    # 6310 compose: A -> Bob (seed 1-4 intact -> id=5; B deletes it below so id is freed per run)
    p = bytearray(39 + 8)
    p[0] = 1                                   # kind
    p[1:4] = b'Bob'                            # char15 to
    p[16:21] = b'Hello'                        # char21 title
    p[37:39] = (8).to_bytes(2, 'little')       # u16 len
    p[39:47] = b'hi Bob!!'                    # text
    B.read_frames(0, timeout=0.4)              # drain stale frames
    A.send(6310, bytes(p))
    fb = B.read_frames(1, timeout=2)
    check(ops(fb) == [6314] and len(fb[0][1]) == 41 and fb[0][1][1:6] == b'Alice'
          and fb[0][1][16:21] == b'Hello' and struct.unpack_from('<I', fb[0][1], 37)[0] == 5,
          'B 6310 -> 6314 [Alice][Hello][id=5] notify 41B')
    # Bob opens the composed mail (recipient-only visibility) -> 6306
    B.send(6307, bytes([5]))
    fb = B.read_frames(1, timeout=2)
    check(ops(fb) == [6306] and fb[0][1][1] == 5 and fb[0][1][4:] == b'hi Bob!!',
          'B 6307 composed mail -> 6306 content')
    # A (not recipient) cannot open it -> no reply
    A.send(6307, bytes([5]))
    fa = A.read_frames(0, timeout=0.4)
    check(fa == [], 'A cannot open B-only mail')
    # r93: guild-invite mail (seed id=4, clubId=42) opens via 6727 -> 6728 subkind6
    A.send(6727, (4).to_bytes(4, 'little'))
    fa = A.read_frames(1, timeout=2)
    q = fa[0][1]
    check(ops(fa) == [6728] and q[0] == 6 and q[1] == 4
          and struct.unpack_from('<I', q, 2)[0] == 42
          and q[6] | (q[7] << 8) == len(b'Welcome to MyClub!')
          and q[8:] == b'Welcome to MyClub!',
          'A 6727 id=4 -> 6728 [6][4][42][len][Welcome to MyClub!] (subkind6)')
    A.send(6727, (99).to_bytes(4, 'little'))
    fa = A.read_frames(0, timeout=0.4)
    check(fa == [], 'A 6727 unknown id -> no reply')
    # Bob deletes the composed mail (6316 button_del_choice) -> 6317 flag=0 [5]; id freed for next run
    B.send(6316, bytes([7, 2, 5]))
    fb = B.read_frames(1, timeout=2)
    check(ops(fb) == [6317] and fb[0][1][:4] == bytes([2, 0, 1, 5]),
          'B 6316 delete id=4 -> 6317 [2][0][1][4]')
    A.send(6316, bytes([7, 2]))
    fa = A.read_frames(0, timeout=0.4)
    check(fa == [], '6316 empty sel list -> no reply')
    # 6065/6727/6729 accepted silently
    A.send(6065)
    A.send(6727, (9).to_bytes(4, 'little'))
    A.send(6729, b'Alice')
    fa = A.read_frames(0, timeout=0.4)
    check(fa == [], '6065/6727/6729 no response')

    # r156 mailbox deep-dive: compose edge + visibility matrix. All composes clean up
    # (delete frees the id) so every run re-allocates id=5 deterministically.
    def compose(kind, to, title, text, len_field=None):
        tb = text.encode()
        p = bytearray(39 + len(tb))
        p[0] = kind
        p[1:1 + len(to)] = to.encode()
        p[16:16 + len(title)] = title.encode()
        ln = len_field if len_field is not None else len(tb)
        p[37:39] = ln.to_bytes(2, 'little')
        p[39:] = tb
        return bytes(p)
    # 6310 short (<39B) -> ignored
    A.send(6310, b'\x00' * 20)
    fa = A.read_frames(0, timeout=0.4)
    check(fa == [], 'A 6310 short 20B -> no reply')
    # 6310 len-liar (u16 len=100 > actual 7B) -> text truncated at payload end
    B.read_frames(0, timeout=0.4)
    A.send(6310, compose(1, 'Bob', 'Liar', 'liar!!!', 100))
    fb = B.read_frames(1, timeout=2)
    check(ops(fb) == [6314] and struct.unpack_from('<I', fb[0][1], 37)[0] == 5,
          'B len-liar compose -> 6314 id=5')
    B.send(6307, bytes([5]))
    fb = B.read_frames(1, timeout=2)
    check(ops(fb) == [6306] and fb[0][1][4:] == b'liar!!!',
          'B open liar mail -> 6306 text truncated to actual bytes')
    B.send(6316, bytes([7, 2, 5]))
    fb = B.read_frames(1, timeout=2)
    check(ops(fb) == [6317] and fb[0][1][:4] == bytes([2, 0, 1, 5]), 'B deletes liar mail (id freed)')
    # 6310 to='' broadcast -> zero notify; visible/openable by sender; entry-visible for later logins
    A.send(6310, compose(1, '', 'Bcast', 'brd'))
    fa = A.read_frames(0, timeout=0.6)
    fb = B.read_frames(0, timeout=0.2)
    check(fa == [] and fb == [], 'broadcast compose = no 6314 anywhere')
    A.send(6307, bytes([5]))
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6306] and fa[0][1][4:] == b'brd', 'A opens own broadcast mail -> 6306')
    A.send(6316, bytes([7, 2, 5]))
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6317] and fa[0][1][:4] == bytes([2, 0, 1, 5]), 'A deletes broadcast (id freed)')
    # 6310 to='Carol' (offline) -> zero notify + non-recipient cannot open; stays for Carol's entry below
    A.send(6310, compose(0, 'Carol', 'Persist', 'to Carol!!'))
    fa = A.read_frames(0, timeout=0.6)
    fb = B.read_frames(0, timeout=0.2)
    check(fa == [] and fb == [], 'offline-recipient compose = no 6314')
    B.send(6307, bytes([5]))
    fb = B.read_frames(0, timeout=0.4)
    check(fb == [], 'Bob cannot open Carol-addressed mail')

    # guild (r76 P1-8): 6440 list/refresh -> 6446+6441; 6450 create club (RE-corrected from
    # "join request") -> clubs+club_members rows + 6451+6009(dynamic id); 6444 search;
    # 6452 leave (persisted) frees membership -> seed state restored per run.
    # Pre-cleanup: drop leftover membership from a crashed previous run (newest-first).
    A.send(6452)
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6457] and fa[0][1][0] == 0, 'A 6452 pre-cleanup -> 6457 kind=0')
    A.send(6452)
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6457] and fa[0][1][0] == 0, 'A 6452 pre-cleanup #2 -> 6457 kind=0')
    # 6456 refresh (no membership) -> seed display club (MyClub 42, n=3)
    A.send(6456)
    fa = A.read_frames(2, timeout=2)
    check(ops(fa) == [6446, 6441] and len(fa[0][1]) == 54 + 17
          and struct.unpack_from('<I', fa[0][1], 1)[0] == 42 and fa[1][1][0] == 3,
          'A 6456 refresh -> 6446 seed 42 + 6441 n=3')
    # 6450 create 'LiveClub' (char17 name + jointype + url + intro) -> 6451 + 6009 with dynamic id
    p = bytearray(20 + 3 + 1 + 5)
    p[0:8] = b'LiveClub'                 # char17 name
    p[17] = 2                            # jointype=2 (approval)
    p[18] = 3                            # url len
    p[19:22] = b'url'                    # url
    p[22] = 5                            # intro len
    p[23:28] = b'hello'                  # intro
    A.send(6450, bytes(p))
    fa = A.read_frames(2, timeout=2)
    check(ops(fa) == [6451, 6009], f'A 6450 create ops={ops(fa)}')
    check(fa[0][1][:8] == b'LiveClub' and fa[0][1][15] == 1, '6451 [LiveClub][1]')
    check(struct.unpack_from('<i', fa[1][1], 0)[0] == 1
          and fa[1][1][4:12] == b'LiveClub', '6009 result=1 name=LiveClub')
    GID = struct.unpack_from('<I', fa[1][1], 35)[0]
    check(GID > 42, f'6009 clubId={GID} (dynamic, > seed 42)')
    # 6440 -> 6443 browse list (r161: ClubList this+58 list rebuild source) + 6446 LiveClub + 6441
    A.send(6440, GID.to_bytes(4, 'little') + bytes([0]) + b'\x00')
    fa = A.read_frames(3, timeout=2)
    check(ops(fa) == [6443, 6446, 6441], f'6440 ops={ops(fa)} (r161 +6443)')
    check(struct.unpack_from('<I', fa[1][1], 1)[0] == GID and fa[1][1][5:13] == b'LiveClub'
          and struct.unpack_from('<I', fa[1][1], 22)[0] == 1 and fa[2][1][0] == 1,
          '6440 -> 6446 LiveClub n=1 + 6441 n=1')
    # 6444 search (r161 filter): 'LiveClub' -> n=1; empty -> both clubs
    A.send(6444, bytes([8]) + b'LiveClub')
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6443] and fa[0][1][0] == 1 and fa[0][1][5:13] == b'LiveClub',
          f'6444 search LiveClub filtered -> n=1 (got {fa[0][1][0]})')
    A.send(6444, bytes([0]))
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6443] and fa[0][1][0] == 2, f'6444 empty search -> 6443 n=2 (got {fa[0][1][0]})')
    # r158 guild deep-dive: reject edges + same-name double create + multi-membership matrix
    A.send(6450, b'\x00' * 18)
    fa = A.read_frames(0, timeout=0.4)
    check(fa == [], 'A 6450 empty name -> no reply')
    A.send(6450, b'\x00' * 10)
    fa = A.read_frames(0, timeout=0.4)
    check(fa == [], 'A 6450 short 10B -> no reply')
    # same-name second create: clubs.name has no UNIQUE -> adjacent id (MAX+1); dual membership
    p2 = bytearray(18)
    p2[0:8] = b'LiveClub'
    p2[17] = 2
    A.send(6450, bytes(p2))
    fa = A.read_frames(2, timeout=2)
    check(ops(fa) == [6451, 6009], f'A 6450 same-name create ops={ops(fa)}')
    GID2 = struct.unpack_from('<I', fa[1][1], 35)[0]
    check(GID2 == GID + 1, f'6009 same-name clubId={GID2} = GID+1 (MAX+1, no UNIQUE)')
    A.send(6440, GID2.to_bytes(4, 'little') + bytes([0]) + b'\x00')
    fa = A.read_frames(3, timeout=2)
    check(ops(fa) == [6443, 6446, 6441]
          and struct.unpack_from('<I', fa[1][1], 1)[0] == GID2,
          '6440 after 2nd create -> latest membership wins (rowid DESC)')
    # leave latest -> older membership surfaces
    A.send(6452)
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6457] and fa[0][1][0] == 0, 'A 6452 leave latest -> 6457 kind=0')
    A.send(6440, GID.to_bytes(4, 'little') + bytes([0]) + b'\x00')
    fa = A.read_frames(3, timeout=2)
    check(ops(fa) == [6443, 6446, 6441]
          and struct.unpack_from('<I', fa[1][1], 1)[0] == GID and fa[1][1][5:13] == b'LiveClub',
          '6440 after leave -> older LiveClub membership surfaces')
    # leave older (sole member) -> club deleted; the tail 6452 below is now a no-op
    A.send(6452)
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6457] and fa[0][1][0] == 0, 'A 6452 leave older -> 6457 kind=0')
    # 6452 leave -> membership removed; empty club deleted -> 6443 back to seed-only, 6456 seed club
    A.send(6452)
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6457] and fa[0][1][0] == 0, 'A 6452 no-membership -> still 6457 kind=0')
    A.send(6444, bytes([8]) + b'LiveClub')
    fa = A.read_frames(1, timeout=2)
    check(fa[0][1][0] == 0, f'6443 after leave -> filtered n=0, LiveClub deleted (got {fa[0][1][0]})')
    A.send(6456)
    fa = A.read_frames(2, timeout=2)
    check(struct.unpack_from('<I', fa[0][1], 1)[0] == 42 and struct.unpack_from('<I', fa[0][1], 22)[0] == 3,
          '6456 after leave -> seed MyClub 42 n=3 (seed untouched)')

    # r162: LIKE wildcard escape — original C matcher = literal substring semantics
    pm = bytearray(18)
    pm[0:4] = b'L_b%'                    # char17 name with SQL metachars
    pm[17] = 1                           # jointype=1
    A.send(6450, bytes(pm))
    fa = A.read_frames(2, timeout=2)
    check(ops(fa) == [6451, 6009], f'A 6450 metachar club create ops={ops(fa)}')
    A.send(6444, bytes([1]) + b'_')
    fa = A.read_frames(1, timeout=2)
    check(fa[0][1][0] == 1, f"6444 '_' literal n=1 (got {fa[0][1][0]})")
    A.send(6444, bytes([4]) + b'L_b%')
    fa = A.read_frames(1, timeout=2)
    check(fa[0][1][0] == 1, f"6444 'L_b%' literal n=1 (got {fa[0][1][0]})")
    A.send(6444, bytes([3]) + b'LXb')
    fa = A.read_frames(1, timeout=2)
    check(fa[0][1][0] == 0, f"6444 'LXb' no wildcard match n=0 (got {fa[0][1][0]})")
    A.send(6452)
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6457] and fa[0][1][0] == 0, 'A 6452 metachar cleanup -> 6457 kind=0')

    # tournament family (r52, MD A.5): 23-op C→S family + S→C demo chain
    A.send(8412)
    fa = A.read_frames(2, timeout=2)
    check(ops(fa) == [8370, 8367], f'A 8412 enter -> [8370, 8367] (got {ops(fa)})')
    check(len(fa[0][1]) == 78 and struct.unpack_from('<i', fa[0][1], 0)[0] == 0,
          '8370 TournamentEnter_Res 78B result=0')
    p = fa[1][1]
    n = struct.unpack_from('<I', p, 12)[0]
    o, walked = 20, 0
    ok_walk = n >= 1 and len(p) >= 20
    for _ in range(n):
        if o + 57 > len(p):
            ok_walk = False
            break
        m = struct.unpack_from('<I', p, o + 53)[0]
        o += 57 + m * 19 + 4
        walked += 1
    check(ok_walk and walked == n and o == len(p),
          f'8367 team-list walk N={n} exact={o == len(p)} (len {len(p)})')
    A.send(8366, struct.pack('<II', 0, 0))
    fa = A.read_frames(2, timeout=2)
    check(ops(fa) == [8390, 8392] and len(fa[0][1]) == 33 and len(fa[1][1]) == 17,
          f'8366 select -> [8390 title33, 8392 pwd17] (got {ops(fa)})')
    b33 = bytearray(33); b33[0:7] = b'Renamed'
    A.send(8389, bytes(b33))
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [8390] and fa[0][1][:7] == b'Renamed', '8389 rename -> 8390 echo')
    b17 = bytearray(17); b17[0:3] = b'pw1'
    A.send(8391, bytes(b17))
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [8392] and fa[0][1][:3] == b'pw1', '8391 pass -> 8392 echo')
    b58 = bytearray(58); b58[8:14] = b'MyTeam'
    A.send(8368, bytes(b58))
    fa = A.read_frames(2, timeout=2)
    check(ops(fa) == [8388, 8398] and len(fa[0][1]) == 0 and len(fa[1][1]) == 41,
          f'8368 create -> [8388 empty, 8398 41B] (got {ops(fa)})')
    b29 = bytearray(29); b29[12:15] = b'pw1'
    A.send(8369, bytes(b29))
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [8394] and len(fa[0][1]) == 19 and struct.unpack_from('<I', fa[0][1], 0)[0] == 1,
          '8369 join -> 8394 flag=1 19B')
    A.send(8406)
    fa = A.read_frames(2, timeout=2)
    check(ops(fa) == [8400, 8407] and len(fa[0][1]) == 8
          and struct.unpack_from('<I', fa[1][1], 0)[0] == 0,
          f'8406 start -> [8400 8B, 8407 result=0] (got {ops(fa)})')
    A.send(8411)
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [8399] and len(fa[0][1]) == 15, '8411 exitteam -> 8399 15B')
    b12 = struct.pack('<III', 7, 0, 0)
    A.send(8423, b12)
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [8367], '8423 team-detail -> 8367 list')

    # match flow: A 6022 (r79 RE: EMPTY payload — sub_812240(1)) -> 6301 roster (1+42*2) -> 9100 x2 -> 8304 -> 8499 -> 8064
    B.send(15301)                               # ready 0->1
    A.read_frames(1, timeout=2); B.read_frames(1, timeout=2)
    A.send(6022)
    fa = A.read_frames(1, timeout=2)
    fb = B.read_frames(1, timeout=2)
    check(ops(fa) == [6301] and ops(fb) == [6301], 'A/B got 6301')
    check(len(fa[0][1]) == 85 and fa[0][1][0] == 2 and fa[0][1][3:8] == b'Alice'
          and fa[0][1][45:48] == b'Bob' and fa[0][1][1] == 0 and fa[0][1][43] == 0,
          '6301 N=2 Alice(team0)/Bob roster (spectator D excluded)')
    # r79: spectator D not in roster (N=2 proven) and leaves silently (no kind3)
    D.send(6069)
    fa = A.read_frames(0, timeout=0.4)
    fb = B.read_frames(0, timeout=0.4)
    check(fa == [] and fb == [], 'spectator leave silent')
    B.send(9100)
    fa = A.read_frames(0, timeout=0.4)
    check(fa == [], 'no 8304 before all loaded')
    A.send(9100)
    fa = A.read_frames(13, timeout=2)
    fb = B.read_frames(13, timeout=2)
    import struct as _s
    check(ops(fa) == [8304, 7071, 9171, 9177, 6140, 9135, 9141, 9142, 6140, 9135, 9141, 9142, 8072] and ops(fb) == [8304, 7071, 9171, 9177, 6140, 9135, 9141, 9142, 6140, 9135, 9141, 9142, 8072], f'A/B playing bundle={ops(fa)}')
    check(len(fa[0][1]) == 12 and _s.unpack_from('<III', fa[0][1], 0) == (ROOM_KEY, ROOM_NO, 2),
          f'8304 keys roomKey={ROOM_KEY} roomNo={ROOM_NO} count=2')
    check(len(fa[1][1]) == 0, 'A/B got 7071 empty challenge (r32 item 14)')
    # game-sync bundle (r33 item 15): 6140 35B / 9135 8B / 9141+9142 20B / 8072 18B
    check(len(fa[4][1]) == 47 and _s.unpack_from('<II', fa[4][1], 0) == (0, 1)
          and fa[4][1][8:13] == b'Alice', '6140 rec0 47B idx=0 slot=1 Alice (r39 47+4N)')
    check(len(fa[8][1]) == 47 and _s.unpack_from('<II', fa[8][1], 0) == (1, 2)
          and fa[8][1][8:11] == b'Bob', '6140 rec1 47B idx=1 slot=2 Bob')
    check(len(fa[5][1]) == 8 and _s.unpack_from('<If', fa[5][1], 0) == (0, 0.0), '9135 8B idx=0 x=0.0')
    check(len(fa[6][1]) == 20 and len(fa[7][1]) == 20
          and _s.unpack_from('<I', fa[6][1], 0)[0] == 0, '9141/9142 20B rec0')
    check(len(fa[12][1]) == 18 and fa[12][1][0:5] == b'Team0'
          and _s.unpack_from('<H', fa[12][1], 16)[0] == 0, 'A 8072 Team0 v16=0')
    check(fb[12][1][0:5] == b'Team0' and _s.unpack_from('<H', fb[12][1], 16)[0] == 0,
          'B 8072 Team0 v16=0 (both team0)')
    # B replies 7072 (80B = 14xu32 stats + f32 + 5xu32 hash) -> r80 P1-11 verify:
    # stats/f32 audit-only; hashes must match mirror (baseline zeros) -> silent accept
    p72 = bytearray(80)
    p72[0:4] = (7).to_bytes(4, 'little')
    struct.pack_into('<f', p72, 56, 1.5)
    B.send(7072, bytes(p72))
    fa = A.read_frames(0, timeout=0.4); fb = B.read_frames(0, timeout=0.4)
    check(fa == [] and fb == [], '7072 valid (hash=mirror zeros) accepted silently')
    # host report 8499 (43B) -> 8064 to both, match back to idle
    rep = bytearray(43)
    rep[0:4] = (1).to_bytes(4, 'little')
    rep[8:12] = (3).to_bytes(4, 'little')      # round
    rep[12:16] = (2).to_bytes(4, 'little')     # half
    rep[16:21] = b'Alice'
    rep[35:39] = (21).to_bytes(4, 'little')    # a
    rep[39:43] = (14).to_bytes(4, 'little')    # b
    A.send(8499, bytes(rep))
    fa = A.read_frames(1, timeout=2)
    fb = B.read_frames(1, timeout=2)
    check(ops(fa) == [8064] and ops(fb) == [8064] and len(fa[0][1]) == 0,
          'A/B got 8064 (empty, game end)')
    # not-all-ready rejection: B unready -> A 6022 -> 6047 kind2
    B.send(15301)                               # ready -> 0
    A.read_frames(1, timeout=2)                 # kind2 refresh
    B.read_frames(1, timeout=2)
    A.send(6022, (0).to_bytes(4, 'little'))
    fa = A.read_frames(1, timeout=2)
    check(ops(fa) == [6047] and fa[0][1][0] == 2, 'A got 6047 kind=2 (not all ready)')
    # 6046 cancel: B re-ready, A 6022 (r79: EMPTY payload) -> loading, A 6046 (empty) -> idle (B 9100 ignored)
    B.send(15301)                               # ready -> 1
    A.read_frames(1, timeout=2); B.read_frames(1, timeout=2)
    A.send(6022)
    A.read_frames(1, timeout=2); B.read_frames(1, timeout=2)   # 6301 again
    A.send(6046)
    fa = A.read_frames(0, timeout=0.4)
    check(fa == [], '6046 cancel: no frames')
    B.send(9100)
    fa = A.read_frames(0, timeout=0.4)
    check(fa == [], '9100 after cancel ignored')

    # halftime side swap (r32 item 14): full match -> 8499 half=1 -> 7019 [0][1] + 8064
    # observer channel (r51, §11): second TCP + same handshake; 9000 -> 9008; match broadcast mirror = 9005
    O = Client('O', port=PORT + 2)
    O.handshake()
    O.send(9000)
    fo = O.read_frames(1, timeout=2)
    check(ops(fo) == [9008], f'O 9000 greeting -> 9008 UI hint (got {ops(fo)})')

    A.send(6022, (0).to_bytes(4, 'little'))
    A.read_frames(1, timeout=2); B.read_frames(1, timeout=2)    # 6301
    A.send(9100)
    fa = A.read_frames(0, timeout=0.4)
    check(fa == [], 'halftime: no 8304 before all loaded')
    B.send(9100)
    fa = A.read_frames(13, timeout=2); fb = B.read_frames(13, timeout=2)
    check(ops(fa) == [8304, 7071, 9171, 9177, 6140, 9135, 9141, 9142, 6140, 9135, 9141, 9142, 8072] and ops(fb) == [8304, 7071, 9171, 9177, 6140, 9135, 9141, 9142, 6140, 9135, 9141, 9142, 8072], 'halftime: A/B got playing bundle')
    rep[12:16] = (1).to_bytes(4, 'little')      # half=1 -> side swap
    A.send(8499, bytes(rep))
    fa = A.read_frames(2, timeout=2); fb = B.read_frames(2, timeout=2)
    check(ops(fa) == [7019, 8064] and ops(fb) == [7019, 8064], 'A/B got 7019+8064 (halftime swap)')
    check(len(fa[0][1]) == 8 and struct.unpack_from('<II', fa[0][1], 0) == (0, 1),
          '7019 8B [0][1] (sub_A2DBC0)')

    # observer match mirror: broadcast frames while playing arrive as 9005 [u8 type][u32 time][inner 5B]
    # (count varies with recv timing: the 13-frame playing bundle (incl. 9171/9177 r160), plus 7019/8064 when they
    #  broadcast before matchState flips to idle — assert >= bundle size, all 9005)
    fo = O.read_frames(10, timeout=2)
    oops = [f[0] for f in fo]
    check(len(oops) >= 10 and all(o == 9005 for o in oops),
          f'O mirrored playing bundle as 9005 x{oops.count(9005)} (got {oops[:14]})')
    f9 = next(f for f in fo if f[0] == 9005)
    p9 = f9[1]
    inner = p9[5:]
    inlen = int.from_bytes(inner[3:5], 'little')
    check(p9[0] == 0 and inner[0] == sum(inner[1:5 + inlen]) & 0xFF,
          '9005 type=0 + inner checksum ok')
    iop = int.from_bytes(inner[1:3], 'little')
    check(iop in (8304, 7071, 9171, 9177, 6140, 9135, 9141, 9142), f'9005 inner op={iop} is a playing-state broadcast')
    # r84 P2-14: replay upload 9004 -> persisted to match_results on close (roomKey from 8304
    # inner matchKeys[0]; mode/scores not derivable -> 0; coexists with the 8499 path)
    def inner_pkt(op, payload):
        body = op.to_bytes(2, 'little') + len(payload).to_bytes(2, 'little') + payload
        return bytes([sum(body) & 0xFF]) + body
    up = bytes([0]) + (1000).to_bytes(4, 'little') + inner_pkt(8304,
        ROOM_KEY.to_bytes(4, 'little') + (7).to_bytes(4, 'little') + (2).to_bytes(4, 'little'))
    O.send(9004, up)                            # chunk 1: stream start (8304 carries roomKey)
    O.send(9004, bytes([0]) + (1100).to_bytes(4, 'little') + inner_pkt(8064, b''))   # chunk 2: game end
    O.sock.close()                              # close flushes the replay buffer to store
    O2 = Client('O2', port=PORT + 2)
    O2.handshake()
    O2.send(9000)
    fo2 = O2.read_frames(1, timeout=2)
    check(ops(fo2) == [9008], 'r84: observer re-registered after replay flush (host healthy)')
    O2.sock.close()

    # minigame quiz demo (r34 item 16): 9232 -> layer65 chain broadcast
    A.send(9232)
    QUIZ = [9310, 9311, 9312, 9313, 9314, 9316, 9322, 9326, 9334, 9191, 9259]
    fa = A.read_frames(13, timeout=2); fb = B.read_frames(13, timeout=2)
    check(ops(fa) == QUIZ and ops(fb) == QUIZ, f'A/B quiz chain={ops(fa)}')
    check(len(fa[1][1]) == 305 and struct.unpack_from('<I', fa[1][1], 0)[0] == 1
          and fa[1][1][4:11] == b'Freesty', '9311 305B questionNo=1 text')
    check(len(fa[2][1]) == 1 and fa[2][1][0] == 1, '9312 answer=1 (O)')
    check(len(fa[8][1]) == 8 and struct.unpack_from('<II', fa[8][1], 0) == (3, 2), '9334 total=3 now=2')
    check(len(fa[10][1]) == 12 and struct.unpack_from('<I', fa[10][1], 8)[0] == 2, '9259 curUserNum=2')
    A.send(9315)
    fa = A.read_frames(0, timeout=0.4); fb = B.read_frames(0, timeout=0.4)
    check(fa == [] and fb == [], '9315 giveup no response')

    # invite/kick (r37): 4003 -> target 4014 err=0; 5503 (chief) -> target 4014 err=-1 + forced leave
    A.send(4003, (4).to_bytes(4, 'little') + b'Bob' + b'\x00' * 12)
    fb = B.read_frames(1, timeout=2)
    check(ops(fb) == [6039] and len(fb[0][1]) == 4
          and struct.unpack_from('<I', fb[0][1], 0)[0] == 0,
          f'B 4003 invite -> 6039 flag=0 FRIEND_007 popup (got {ops(fb)})')
    A.send(5503, b'Bob' + b'\x00' * 12)
    fb = B.read_frames(2, timeout=2)
    check(ops(fb) == [4014, 3002] and struct.unpack_from('<i', fb[0][1], 4)[0] == -1
          and fb[0][1][8:13] == b'Alice', f'B 5503 kicked -> 4014 err=-1 + roomlist (got {ops(fb)})')
    fa = A.read_frames(2, timeout=2)
    check(ops(fa) == [6017, 3002] and fa[0][1][8:11] == b'Bob', 'A kind3(Bob) + 3002 after kick')
    # B rejoins to restore state for handover segment
    q = bytearray(20)
    q[8:12] = ROOM_KEY.to_bytes(4, 'little')
    q[12:20] = b'\xff' * 8
    B.send(3007, bytes(q))
    fb = B.read_frames(7, timeout=2)
    check(ops(fb) == [4010, 6017, 6017, 6030, 6199, 6110, 3002], 'B rejoins after kick')
    A.read_frames(2, timeout=2)

    # B 6069 leave -> A kind3 23B + 3002; B gets refreshed 3002
    B.send(6069)
    fa = A.read_frames(2, timeout=2)
    check(ops(fa) == [6017, 3002], f'A after leave ops={ops(fa)}')
    check(len(fa[0][1]) == 23 and fa[0][1][8:11] == b'Bob', 'A got kind3 name=Bob')
    fb = B.read_frames(1, timeout=2)
    check(ops(fb) == [3002] and struct.unpack_from('<I', fb[0][1], 66)[0] == 1,
          'B back in lobby, playerCount=1')

    # handover: A leaves room1 (last one -> dissolve), creates new room, B joins, A leaves -> B becomes chief
    A.send(6069)
    fa = A.read_frames(0, timeout=0.4)
    check(fa == [], 'A leaves room1 (dissolve, nothing broadcast)')
    p = bytearray(75)
    p[58:62] = (4).to_bytes(4, 'little')
    p[62:66] = (-1 & 0xFFFFFFFF).to_bytes(4, 'little')
    A.send(3005, bytes(p))
    fa = A.read_frames(6, timeout=2)
    ROOM_KEY2 = struct.unpack_from('<I', fa[5][1], 8)[0]
    fb = B.read_frames(1, timeout=2)             # 3002 refresh
    check(ops(fb) == [3002] and struct.unpack_from('<I', fb[0][1], 8)[0] == ROOM_KEY2,
          'B sees new room (key2)')
    q = bytearray(20)
    q[8:12] = ROOM_KEY2.to_bytes(4, 'little')
    q[12:20] = b'\xff' * 8
    B.send(3007, bytes(q))
    fb = B.read_frames(7, timeout=2)
    check(ops(fb) == [4010, 6017, 6017, 6030, 6199, 6110, 3002], f'B 3007(key2) ops={ops(fb)}')
    A.read_frames(2, timeout=2)                  # A: kind1(Bob) + 3002
    A.send(6069)
    fb = B.read_frames(4, timeout=2)
    check(ops(fb) == [6017, 4006, 6017, 3002], f'B handover ops={ops(fb)}')
    check(len(fb[0][1]) == 23 and fb[0][1][8:13] == b'Alice', 'kind3 removes Alice')
    check(len(fb[1][1]) == 30 and fb[1][1][:5] == b'Alice' and fb[1][1][15:18] == b'Bob',
          '4006 myName=Alice newChief=Bob')
    check(len(fb[2][1]) == 43 and fb[2][1][0] == 2 and fb[2][1][8:11] == b'Bob'
          and struct.unpack_from('<I', fb[2][1], 23)[0] == 1,
          'kind2 chief=Bob flag=1')
    # B (chief, alone) leaves -> dissolve, nothing broadcast
    B.send(6069)
    fb = B.read_frames(0, timeout=0.4)
    check(fb == [], 'dissolve: nothing to leaver')

    # pairing (r31 item 13): 8005 quick (empty lobby) -> creates room; quick join; bad key -21
    fa = A.read_frames(1, timeout=2)             # drain: handover roomlist refresh
    check(ops(fa) == [3002], 'A drains handover roomlist refresh')
    # r55: subcmd=1 carries the 17-byte self-preference field (pc-bang variant, §9.3.0) — accepted
    A.send(8005, (1).to_bytes(4, 'little') + bytes([6]) + (7).to_bytes(4, 'little')
             + (9).to_bytes(4, 'little') + bytes([3]))   # r65: 14B client shape [u8 recType][u32 A][u32 B][u8 a3]
    fa = A.read_frames(7, timeout=2)
    check(ops(fa) == [8006, 4010, 6017, 6030, 6199, 6110, 3002], f'A 8005 quick(+17B pref) ops={ops(fa)}')
    check(len(fa[0][1]) == 13 and struct.unpack_from('<i', fa[0][1], 4)[0] == 0,
          '8006 13B result=0 (sub_A2D860)')
    KEY3 = struct.unpack_from('<I', fa[0][1], 8)[0]
    fb = B.read_frames(1, timeout=2)             # roomlist refresh from A's create
    check(ops(fb) == [3002] and struct.unpack_from('<I', fb[0][1], 8)[0] == KEY3,
          'B sees paired room (key3)')
    B.send(8005, (0).to_bytes(4, 'little') + (999999).to_bytes(4, 'little'))
    fb = B.read_frames(1, timeout=2)
    check(ops(fb) == [8006] and struct.unpack_from('<i', fb[0][1], 4)[0] == -21
          and struct.unpack_from('<I', fb[0][1], 8)[0] == 999999,
          '8006 result=-21 bad key (MATCH_072)')  # B still lobby-idle -> handler answers
    B.send(8005, (1).to_bytes(4, 'little'))
    fb = B.read_frames(8, timeout=2)
    check(ops(fb) == [8006, 4010, 6017, 6017, 6030, 6199, 6110, 3002], f'B 8005 quick ops={ops(fb)}')
    check(struct.unpack_from('<I', fb[0][1], 8)[0] == KEY3, 'B 8006 roomKey matches')
    fa = A.read_frames(2, timeout=2)
    check(ops(fa) == [6017, 3002] and fa[0][1][8:11] == b'Bob', 'A kind1(Bob) + 3002')
    fb = B.read_frames(0, timeout=0.4)
    check(fb == [], 'B no extra frames after join')
    A.send(6069)                                 # chief leaves -> handover to Bob
    fb = B.read_frames(4, timeout=2)
    check(ops(fb) == [6017, 4006, 6017, 3002], 'B handover after paired room')
    B.send(6069)                                 # dissolve
    fb = B.read_frames(0, timeout=0.4)
    check(fb == [], 'paired room dissolve clean')

    # r59 live-edge round: second observer + observer extra ops + >8KB frame + third client
    O2 = Client('O2', port=PORT + 2)
    O2.handshake()
    O2.send(9000)
    fo2 = O2.read_frames(1, timeout=2)
    check(ops(fo2) == [9008], 'O2 (second concurrent observer) 9000 -> 9008')
    O2.send(9002, bytes(range(16)))
    fo2 = O2.read_frames(0, timeout=0.4)
    check(fo2 == [], 'O2 9002 opaque data block -> no reply')
    O2.send(9009)
    fo2 = O2.read_frames(0, timeout=0.4)
    check(fo2 == [], 'O2 9009 empty -> no reply')
    O2.sock.close()

    A.read_frames(0, timeout=1.0); B.read_frames(0, timeout=1.0)   # drain leave refreshes
    A.send(29999, bytes(9000))                   # no handler -> router log only
    A.send(20000)
    fa = A.read_frames(1, timeout=2, drop_alive=False)   # r39 note: default drops ALIVE!
    check(20000 in ops(fa), 'A ALIVE echo after 9000B frame (live session intact)')

    C = login('C', 'Carol')
    C.send(3001)
    fc = C.read_frames(14, timeout=2)
    check(ops(fc) == [5057, 6077, 5555, 6135, 6110, 8713, 5203, 15014, 6300, 6301, 6302, 6773, 6773, 6315],
          f'C 3001 lobby entry ops={ops(fc)}')
    # r156: Carol's entry 6301 carries the mail A composed to her while offline (persistence chain):
    # N=3 = seed msgs 1/2 + addressed id=5 (127B); rec2 sender=Alice
    m61 = fc[9][1]
    check(len(m61) == 1 + 42 * 3 and m61[123] == 5 and m61[87:92] == b'Alice',
          'C entry 6301 N=3 rec2=Alice id=5 (offline compose persisted)')
    C.send(6307, bytes([5]))
    fc = C.read_frames(1, timeout=2)
    check(ops(fc) == [6306] and fc[0][1][4:] == b'to Carol!!', 'C opens persisted mail -> 6306 content')
    C.send(6316, bytes([7, 2, 5]))
    fc = C.read_frames(1, timeout=2)
    check(ops(fc) == [6317] and fc[0][1][:4] == bytes([2, 0, 1, 5]),
          'C deletes persisted mail -> 6317 flag=0 (id freed for next run)')
    C.send(6330, bytes([0]) + b'hi from C' + b'\x00' * 6)
    fc = C.read_frames(1, timeout=2)
    check(5002 in ops(fc), 'C 6330 lobby chat -> 5002 (self incl.)')
    A.read_frames(0, timeout=1.0); B.read_frames(0, timeout=1.0)   # drain A/B copies of 5002
    C.sock.close()
    fa = A.read_frames(0, timeout=0.6); fb = B.read_frames(0, timeout=0.6)
    check(fa == [] and fb == [], 'A/B quiet after C disconnects')

    # P2P UDP host (r36 item 17): wire=[0xD1][inner 5B hdr]; 20005 ALIVE + relay + football
    import socket as _sock
    def inner_pkt(op, payload):
        body = op.to_bytes(2, 'little') + len(payload).to_bytes(2, 'little') + payload
        chk = sum(body) & 0xff                      # = inner bytes[1..4+len] (chk 本身除外)
        return bytes([chk]) + body
    def p2p_send(sk, port, op, payload=b''):
        sk.sendto(b'\xd1' + inner_pkt(op, payload), ('127.0.0.1', port))
    def p2p_recv(sk):
        try:
            data, _ = sk.recvfrom(0x4000)
        except OSError:
            return None
        if len(data) < 6 or data[0] != 0xD1:   # 6B = tag+5B header with EMPTY payload (r56 fix)
            return None
        op = int.from_bytes(data[2:4], 'little')        # [0xD1][chk][op u16][len u16][payload]
        ln = int.from_bytes(data[4:6], 'little')
        if sum(data[2:6 + ln]) & 0xff != data[1]:
            return None
        return (op, data[6:6 + ln])
    P2P_PORT = PORT + 1
    pa = _sock.socket(_sock.AF_INET, _sock.SOCK_DGRAM); pa.settimeout(1.0)
    pb = _sock.socket(_sock.AF_INET, _sock.SOCK_DGRAM); pb.settimeout(1.0)
    p2p_send(pa, P2P_PORT, 20005, (0xDEADBEEF).to_bytes(4, 'little'))
    r = p2p_recv(pa)
    check(r is not None and r[0] == 20005 and len(r[1]) == 8
          and struct.unpack_from('<I', r[1], 4)[0] == 0xDEADBEEF,
          'P2P 20005 ALIVE reply [counter][peerVal]')
    p2p_send(pb, P2P_PORT, 20005, (1).to_bytes(4, 'little'))
    r = p2p_recv(pb)
    check(r is not None and r[0] == 20005, 'P2P B registered (20005 reply)')
    p2p_send(pa, P2P_PORT, 1022, bytes(28))
    r = p2p_recv(pb)
    check(r is not None and r[0] == 1022 and len(r[1]) == 28, 'P2P relay 1022 A->B (28B)')
    check(p2p_recv(pa) is None, 'P2P no echo to sender')
    p2p_send(pa, P2P_PORT, 6702, bytes(16))
    r = p2p_recv(pb)
    check(r is not None and r[0] == 6702, 'P2P 6702 possession relayed')
    p2p_send(pa, P2P_PORT, 6703, bytes(8))
    r = p2p_recv(pb)
    check(r is not None and r[0] == 6703, 'P2P 6703 shot request relayed')
    # r56: live P2P to full offline-test depth (translate / empty rebroadcast / NOP / tag contract)
    p2p_send(pa, P2P_PORT, 1230, bytes([5, 0, 0, 0]))
    r = p2p_recv(pb)
    check(r is not None and r[0] == 1231 and r[1] == bytes([5, 0, 0, 0]),
          'P2P 1230 translated -> 1231 (same payload)')
    p2p_send(pa, P2P_PORT, 1244, bytes(8))
    r = p2p_recv(pb)
    check(r is not None and r[0] == 1244 and len(r[1]) == 0, 'P2P 1244 rebroadcast EMPTY')
    p2p_send(pa, P2P_PORT, 6612)
    r = p2p_recv(pb)
    check(r is not None and r[0] == 6612 and len(r[1]) == 0, 'P2P 6612 rebroadcast EMPTY')
    p2p_send(pa, P2P_PORT, 6704, bytes(4))
    p2p_send(pa, P2P_PORT, 6704, bytes(4))
    rb1 = p2p_recv(pb); rb2 = p2p_recv(pb)
    check(rb1 is not None and rb2 is not None and rb1[0] == 6704 and rb2[0] == 6704,
          'P2P 6704 two votes relayed (threshold 2 confirmed server-side)')
    pb.settimeout(0.5)
    p2p_send(pa, P2P_PORT, 5014)
    p2p_send(pa, P2P_PORT, 6660)
    p2p_send(pa, P2P_PORT, 1301, bytes(4))
    drained = p2p_recv(pb)
    check(drained is None, 'P2P ->NOP ops (5014/6660/1301) consumed locally (no relay)')
    sk_broken = _sock.socket(_sock.AF_INET, _sock.SOCK_DGRAM); sk_broken.settimeout(0.5)
    sk_broken.sendto(b'\xd2' + inner_pkt(1022, bytes(28)), ('127.0.0.1', P2P_PORT))
    sk_broken.sendto(b'\xd3' + inner_pkt(1022, bytes(28)), ('127.0.0.1', P2P_PORT))
    bad = bytearray(inner_pkt(1022, bytes(28))); bad[0] ^= 0xFF   # corrupted checksum
    sk_broken.sendto(b'\xd1' + bytes(bad), ('127.0.0.1', P2P_PORT))
    check(p2p_recv(pb) is None, 'P2P 0xD2/0xD3-tagged + bad-checksum datagrams ignored')
    sk_broken.close()
    pb.settimeout(1.0)
    p2p_send(pa, P2P_PORT, 20005, (0xCAFEF00D).to_bytes(4, 'little'))
    r = p2p_recv(pa)
    check(r is not None and r[0] == 20005 and struct.unpack_from('<I', r[1], 4)[0] == 0xCAFEF00D,
          'P2P host alive after malformed datagrams')
    pa.close(); pb.close()

    # forced end (r38): mid-match leave -> 76 (0x4C -> 8280 T_MSG_NET_045) + kind3 + 3002
    p = bytearray(75)
    p[58:62] = (4).to_bytes(4, 'little')
    p[62:66] = (-1 & 0xFFFFFFFF).to_bytes(4, 'little')
    A.send(3005, bytes(p))
    fa = A.read_frames(6, timeout=2)
    KEY4 = struct.unpack_from('<I', fa[5][1], 8)[0]
    B.read_frames(1, timeout=2)
    q = bytearray(20)
    q[8:12] = KEY4.to_bytes(4, 'little')
    q[12:20] = b'\xff' * 8
    B.send(3007, bytes(q))
    B.read_frames(7, timeout=2); A.read_frames(2, timeout=2)
    B.send(15301)
    A.read_frames(1, timeout=2); B.read_frames(1, timeout=2)
    A.send(6022, (0).to_bytes(4, 'little'))
    A.read_frames(1, timeout=2); B.read_frames(1, timeout=2)
    A.send(9100); B.send(9100)
    fa = A.read_frames(13, timeout=2); fb = B.read_frames(13, timeout=2)
    check(fa[0][0] == 8304 and fb[0][0] == 8304, 'forced-end: both playing')
    B.send(6069)
    fa = A.read_frames(3, timeout=2); fb = B.read_frames(1, timeout=2)
    check(ops(fa) == [76, 6017, 3002], f'A forced-end ops={ops(fa)}')
    check(len(fa[0][1]) == 0, '76 empty payload (GameENDPacket 不解析)')
    check(ops(fb) == [3002], 'leaver gets roomlist only')
    A.send(6069)
    fa = A.read_frames(0, timeout=0.4)
    check(fa == [], 'dissolve clean')

    # r61 reconnect family (§9.1): duplicate login kicks the OLD session —
    # 1004 [i32 -18] 4B (T_MSG_ENTH_001; client = flag +0x19C1 + teardown, lobby/room identical)
    # then server closes the old socket; the new session works normally.
    A.read_frames(0, timeout=0.6); B.read_frames(0, timeout=0.6)     # drain dissolve tail
    A2 = login('A2', 'Alice')
    fa = A.read_frames(1, timeout=2, drop_alive=False)
    # r79: tolerate a leading ALIVE echo (batched with the kick when timing shifts)
    kick = fa[-1] if fa and fa[-1][0] == 1004 else None
    check(ops(fa) in ([1004], [20000, 1004]) and kick is not None
          and len(kick[1]) == 4 and struct.unpack_from('<i', kick[1], 0)[0] == -18,
          f'old A kicked with 1004 [-18] 4B ({ops(fa)})')
    try:
        eof = A.sock.recv(1)      # server closes old session ~50ms after the push
        check(eof == b'', f'old A socket closed after kick (recv={eof!r})')
    except socket.timeout:
        check(False, 'old A socket closed after kick (timeout, still open)')
    A2.send(3001)
    fa2 = A2.read_frames(14, timeout=2)
    check(ops(fa2) == [5057, 6077, 5555, 6135, 6110, 8713, 5203, 15014, 6300, 6301, 6302, 6773, 6773, 6315],
          f'A2 (re-login) entry bundle intact ops={ops(fa2)[:4]}...')
    A2.send(6330, bytes([0]) + b'reconnect-ok' + b'\x00' * 4)
    fa2 = A2.read_frames(1, timeout=2)
    check(5002 in ops(fa2), 'A2 chat works after re-login')
    A.read_frames(0, timeout=0.6); B.read_frames(0, timeout=0.6)     # drain A2 chat copies
    A2.sock.close()

    # r80 P1-11: anticheat 7072 verification live — LEN + UNSOLICITED violations -> 7043 [-3][name] + close
    # (HASH_MISMATCH / HASH_DOMAIN covered offline in test-room §16; mirror baseline = zeros)
    def anticheck_kick(cl, label, name, payload):
        cl.send(7072, payload)
        fe = cl.read_frames(1, timeout=2, drop_alive=False)
        kick = fe[-1] if fe and fe[-1][0] == 7043 else None
        check(kick is not None and len(kick[1]) == 19
              and struct.unpack_from('<i', kick[1], 0)[0] == -3
              and kick[1][4:4 + len(name)] == name.encode(),
              f'{label} 7072 violation -> 7043 [-3][{name}] 19B ({ops(fe)})')
        try:
            eof = cl.sock.recv(1)   # server closes ~50ms after the kick frame
            check(eof == b'', f'{label} socket closed after anticheat kick (recv={eof!r})')
        except socket.timeout:
            check(False, f'{label} socket closed after anticheat kick (timeout, still open)')

    E = login('E', 'Eve')
    E.send(3001)
    E.read_frames(14, timeout=2)              # lobby entry (never armed -> UNSOLICITED)
    anticheck_kick(E, 'Eve', 'Eve', bytes(80))
    E2 = login('E2', 'Eve')                   # re-login -> LEN violation (first-line check)
    E2.send(3001)
    E2.read_frames(14, timeout=2)
    anticheck_kick(E2, 'Eve2', 'Eve', b'\x00' * 10)
    E2.sock.close()

    # r81 P2-12: mid-match TCP disconnect -> ghost (seat kept, match continues, no 76)
    # -> re-login + 3001 -> restore bundle (join bundle + 8304/7071/gamesync unicast) -> match ends normally
    A3 = login('A3', 'Alice')                  # old A socket was kicked in the reconnect section
    A3.send(3001)
    A3.read_frames(14, timeout=2)              # lobby entry first (3005 would bundle it otherwise)
    p = bytearray(75)
    p[58:62] = (4).to_bytes(4, 'little')
    A3.send(3005, bytes(p))
    fa = A3.read_frames(6, timeout=2)
    check(ops(fa) == [4010, 6017, 6030, 6199, 6110, 3002], f'r81: A3 3005 ops={ops(fa)}')
    KEY7 = struct.unpack_from('<I', fa[5][1], 8)[0]
    q = bytearray(20)
    q[8:12] = KEY7.to_bytes(4, 'little')
    q[12:20] = b'\xff' * 8
    B.send(3007, bytes(q))
    B.read_frames(7, timeout=2); A3.read_frames(2, timeout=2)
    B.send(15301)
    A3.read_frames(1, timeout=2); B.read_frames(1, timeout=2)
    A3.send(6022)                              # r79: EMPTY payload
    A3.read_frames(1, timeout=2); B.read_frames(1, timeout=2)
    A3.send(9100); B.send(9100)
    A3.read_frames(13, timeout=2); B.read_frames(13, timeout=2)
    B.sock.close()                             # abrupt TCP close mid-match -> ghost
    fa = A3.read_frames(0, timeout=0.6)
    check(fa == [], 'r81: ghost disconnect - match continues, host gets no 76/kind3')
    B2 = login('B2', 'Bob')                    # re-login -> 3001 -> restore bundle
    B2.send(3001)
    fb2 = B2.read_frames(21, timeout=2)
    # login() already consumed 1004+1497 -> pure restore bundle (join bundle + 8304/7071/dicts/gamesync unicast)
    check(ops(fb2) == [4010, 6017, 6017, 6030, 6199, 6110, 8304, 7071, 9171, 9177,
                       6140, 9135, 9141, 9142, 6140, 9135, 9141, 9142, 8072],
          f'r81: B2 restore bundle ops={ops(fb2)}')
    rep[12:16] = (2).to_bytes(4, 'little')     # half=2 (no halftime swap) -> plain 8064
    A3.send(8499, bytes(rep))                  # host ends the match (43B)
    fa = A3.read_frames(1, timeout=2); fb2 = B2.read_frames(1, timeout=2)
    check(ops(fa) == [8064] and ops(fb2) == [8064], 'r81: 8499 -> 8064 to host and rejoined B2')
    A3.send(6069); A3.read_frames(1, timeout=1); B2.read_frames(4, timeout=1)
    B2.send(6069)
    fa = A3.read_frames(0, timeout=0.4)
    check(fa == [], 'r81: dissolve clean')
    A3.sock.close()

    A.sock.close(); B.sock.close()
    if failures:
        print(f'{failures} FAILURES'); sys.exit(1)
    print('ALL LIVE E2E TESTS PASSED')

if __name__ == '__main__':   # r60: main guard — soak-alive.py imports this module
    main()
