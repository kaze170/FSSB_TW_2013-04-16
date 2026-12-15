#!/usr/bin/env python3
"""fsdissect test (P3-16): build a SYNTHETIC pcap from the reference codec
(handshake 10/1497/12 + bidirectional encrypted frames), then assert the full
dissect pipeline: pcap parse → TCP reassembly → key recovery → frame peel →
per-op field dump. Also covers: frame split across TCP segments, VLAN tagging,
retransmit dedup, CLI --json.
Run: python3 reference/test_fsdissect.py   (pure stdlib)
"""
import json, os, random, socket, struct, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from fscodec_reference import Endpoint, make_handshake_payload, keys_from_handshake, plain_wire
import fsdissect

failures = 0

def check(cond, msg):
    global failures
    if not cond:
        print(f'FAIL: {msg}'); failures += 1
    else:
        print(f'ok: {msg}')

# ── 1. synthesize the session (reference codec) ──────────────────────────────
R1, R2 = random.getrandbits(32), random.getrandbits(32)
skey, ckey = R1 ^ 0x45364919, R2 ^ 0x178177B2
cli = Endpoint(skey, ckey, is_server=False)
srv = Endpoint(skey, ckey, is_server=True)

wire_c2s = [plain_wire(10)]                     # plain HELLO
wire_s2c = [plain_wire(1497, make_handshake_payload(R1, R2))]   # plain 1497 (16B)
wire_c2s.append(plain_wire(12))                 # plain ACK — client enables after this
cli.enabled = True
srv.enabled = True

# C→S: lobby + match ops with documented field layouts
wire_c2s.append(cli.encode(3005, struct.pack('<I', 77)))
wire_c2s.append(cli.encode(8304, struct.pack('<3I', 77, 7, 2)))
wire_c2s.append(cli.encode(7019, struct.pack('<2I', 0, 1)))
wire_c2s.append(cli.encode(8713, struct.pack('<HHH', 2, 1, 5) + struct.pack('<HH', 3, 9)))
wire_c2s.append(cli.encode(32118, struct.pack('<HII', 8304, 42, 0)))
def inner_pkt(op, payload):
    body = op.to_bytes(2, 'little') + len(payload).to_bytes(2, 'little') + payload
    return bytes([sum(body) & 0xFF]) + body
# r87 documented decoders:
wire_c2s.append(cli.encode(8499,
    struct.pack('<4I', 7, 3, 1, 1) + b'Host'.ljust(15, b'\x00') +
    struct.pack('<3I', 0xFFFFFFFF, 2, 9)))          # §9.4 match report 43B
wire_c2s.append(cli.encode(6703, struct.pack('<2I', 5, 0)))   # football goal request
wire_c2s.append(cli.encode(6702, struct.pack('<4I', 1, 0, 0, 0) +
                            struct.pack('<H', 5) + b'Ready'))  # [u32×4][str]
wire_c2s.append(cli.encode(8111, inner_pkt(12300, b'\x07' * 3)))   # undocumented op → §6 probe
wire_c2s.append(cli.encode(20000))              # ALIVE (empty)

# S→C: server responses incl. observer-style inner stream
def login_payload():
    return (struct.pack('<i', 0) + b'PlayerOne'.ljust(21, b'\x00') +
            struct.pack('<2I', 3, 12500) + bytes([1, 2]) + struct.pack('<I', 2) +
            struct.pack('<2I', 7, 10) + struct.pack('<2I', 8, 20) +
            b'\xCC' * 37 + bytes([1]))
wire_s2c.append(srv.encode(1004, login_payload()))        # §9.1 login result
wire_s2c.append(srv.encode(8304, struct.pack('<3I', 77, 7, 2)))
wire_s2c.append(srv.encode(9005, bytes([0]) + (123456).to_bytes(4, 'little') +
                            inner_pkt(8304, b'\x0e' * 6)))
wire_s2c.append(srv.encode(1022, struct.pack('<4I3f', 1, 2, 3, 4, 1.5, 2.5, 3.5)))
wire_s2c.append(srv.encode(7043, struct.pack('<i', -3) + b'Cheater'.ljust(15, b'\x00')))
wire_s2c.append(srv.encode(5555, b'\x01' + bytes([3]) + b'\x00' * 300))
wire_s2c.append(srv.encode(4010, os.urandom(24)))

def stream(wires):
    return b''.join(wires)

c2s_stream, s2c_stream = stream(wire_c2s), stream(wire_s2c)

# ── 2. wrap into TCP/IPv4/Ethernet pcap ──────────────────────────────────────
def ip_checksum(b):
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b)) + (b[-1] if len(b) % 2 else 0) * 256
    s = (s >> 16) + (s & 0xFFFF); s += s >> 16
    return (~s) & 0xFFFF

def tcp_packet(c2s_dir, seq, data, ts, vlan=False):
    src, sport = ('10.0.0.1', 49152) if c2s_dir else ('10.0.0.2', 52200)
    dst, dport = ('10.0.0.2', 52200) if c2s_dir else ('10.0.0.1', 49152)
    tcp = struct.pack('!HHIIBBHHH', sport, dport, seq, 0, 5 << 4, 0x18, 8192, 0, 0) + data
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack('!H', ip_checksum(ip)) + ip[12:]
    eth = b'\x00\x11\x22\x33\x44\x55' + b'\x66\x77\x88\x99\xaa\xbb'
    if vlan:
        eth += struct.pack('!HHH', 0x8100, 100, 0x0800)
    else:
        eth += struct.pack('!H', 0x0800)
    return ts, eth + ip + tcp

def write_pcap(path, pkts):
    with open(path, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))  # LE µs, EN10MB
        for ts, data in pkts:
            f.write(struct.pack('<IIII', int(ts), int(round((ts % 1) * 1e6)), len(data), len(data)))
            f.write(data)

tmp = tempfile.mkdtemp()
pcap = os.path.join(tmp, 'synthetic.pcap')

# split C→S encrypted traffic across two segments (frame-boundary stress):
# seg1 = handshake + first 10 bytes of the 3005 frame; seg2 = the rest
c2s_all = b''.join(wire_c2s)
split_at = 24 + 10                              # 16B plain head + 8B into frame 1
pkts = [
    tcp_packet(True, 1000, c2s_all[:split_at], 1.000000),
    tcp_packet(True, 1000 + split_at, c2s_all[split_at:], 1.000100),
]
s2c_all = b''.join(wire_s2c)
half = len(s2c_all) // 2
pkts += [tcp_packet(False, 5000, s2c_all[:half], 1.000050),
         tcp_packet(False, 5000 + half, s2c_all[half:], 1.000150),
         tcp_packet(False, 5000 + half, s2c_all[half:], 1.000200)]   # retransmit dup
write_pcap(pcap, pkts)

# ── 3. pipeline asserts ──────────────────────────────────────────────────────
linktype, pkts2 = fsdissect.parse_pcap(pcap)
check(linktype == 1 and len(pkts2) == 5, f'pcap parse: 5 records (got {len(pkts2)})')
segs = fsdissect.tcp_payloads(linktype, pkts2)
check(len(segs) == 5, f'tcp payloads: 5 data segments (got {len(segs)})')
conns = fsdissect.pair_connections(segs)
check(len(conns) == 1, 'one connection pair')
dirs = fsdissect.conn_dirs(list(conns.values())[0])
check(len(dirs) == 2, 'two directions')
streams = {ep: fsdissect.reassemble(seg) for ep, seg in dirs.items()}
c2s_ep = next(ep for ep in dirs if fsdissect.plain_head(streams[ep][0]) == (10, 0))
s2c_ep = next(ep for ep in dirs if ep != c2s_ep)
check(len(streams[c2s_ep][0]) == len(c2s_all), 'C→S reassembly complete (split across segments)')
check(len(streams[s2c_ep][0]) == len(s2c_all) and streams[s2c_ep][2] == 0,
      'S→C reassembly: retransmit dedup, zero gap')
check(abs(streams[c2s_ep][1][0] - 1.0) < 1e-9 and
      abs(streams[c2s_ep][1][split_at] - 1.0001) < 1e-9,
      'per-byte timestamps from the carrying segments')

result = fsdissect.dissect_connection(streams[c2s_ep], streams[s2c_ep],
                                      fsdissect.load_opreg())
k = result['keys']
check(k['skey'] == skey and k['ckey'] == ckey and k['K'] == skey ^ ckey,
      'key recovery from 1497: skey/ckey/K')

c2s_ops = [f['op'] for f in result['frames'] if f['dir'] == 'C2S']
check(c2s_ops == [3005, 8304, 7019, 8713, 32118, 8499, 6703, 6702, 8111, 20000],
      f'C→S op sequence {c2s_ops}')
s2c_ops = [f['op'] for f in result['frames'] if f['dir'] == 'S2C']
check(s2c_ops == [1004, 8304, 9005, 1022, 7043, 5555, 4010], f'S→C op sequence {s2c_ops}')
check(all(f['ok'] for f in result['frames']), 'all tag checks ok (codec state exact)')

byop = {}
for f in result['frames']:
    byop.setdefault(f['op'], f)
check(byop[8304]['fields'] == {'a(roomKey)': 77, 'b(roomNo)': 7, 'c(memberCount)': 2},
      '8304 field decode (C→S frame)')
check(byop[7019]['fields'] == {'err': 0, 'code': 1}, '7019 field decode')
check(byop[8713]['fields'] == {'n': 2, 'pairs': [[1, 5], [3, 9]]}, '8713 pair decode')
check(byop[32118]['fields'] == {'op': 8304, 'sent': 42, 'WSAerr': 0}, '32118 field decode')
check(byop[6702]['fields'] == {'f0': 1, 'f1': 0, 'f2': 0, 'f3': 0, 'f4': 'Ready'},
      f'6702 [u32×4][str] DSL decode (got {byop[6702].get("fields")})')
check(byop[6703]['fields'] == {'f0': 5, 'f1': 0}, '6703 [u32×2] DSL decode')
check(byop[8111].get('inner') == {'innerOp': 12300, 'innerLen': 3},
      f'§6 inner probe on undocumented 8111 (got {byop[8111].get("inner")})')
check(byop[8499]['fields'] == {'cfg1': 7, 'cfg2': 3, 'cfg3': 1, 'half': 1,
                               'reporter': 'Host', 'sess580': 0xFFFFFFFF,
                               'sess560': 2, 'sess276': 9},
      '8499 43B match-report decode (§9.4)')
check(byop[1004]['fields']['resultCode'] == 0 and
      byop[1004]['fields']['userName'] == 'PlayerOne' and
      byop[1004]['fields']['userGrade'] == 3 and
      byop[1004]['fields']['cashPoints'] == 12500 and
      byop[1004]['fields']['serverCount'] == 2 and
      byop[1004]['fields']['servers'] == [[7, 10], [8, 20]] and
      byop[1004]['fields']['adultFlag'] == 1,
      '1004 login-result full decode (§9.1)')
check(byop[1022]['fields'] == {'f0': 1, 'f1': 2, 'f2': 3, 'f3': 4,
                               'f4': 1.5, 'f5': 2.5, 'f6': 3.5},
      f'1022 [u32×4][f32×3] DSL decode (got {byop[1022].get("fields")})')
check(byop[7043]['fields'] == {'code': -3, 'name': 'Cheater'},
      '7043 [-3][name15] anticheat kick decode (r80)')
check(byop[5555]['fields'] == {'count': 1, 'slots': [3]}, '5555 ads decode')
check(fsdissect.decode_dsl('[u32v][str]', b'\x07\x00\x00\x00\x03\x00abc') ==
      {'f0': 7, 'f1': 'abc'}, 'DSL engine unit: u32v + str')
check(fsdissect.decode_dsl('[u32×4][f32×3]', b'\x01') is None, 'DSL engine: truncation guard')
check(result['stats']['C2S'].get('8304') == 1 and result['stats']['S2C'].get('8304') == 1
      and result['stats']['C2S'].get('20000') == 1,
      f'stats histogram (got {result["stats"]})')
check(byop[9005]['fields']['innerChecksumOk'] and byop[9005]['fields']['time'] == 123456
      and byop[9005]['fields']['innerOp'] == 8304,
      '9005 [u8 type][u32 time][inner] decode + checksum')
pkts_c2s = [f['pkt'] for f in result['frames'] if f['dir'] == 'C2S']
check(all(b - a == 1 for a, b in zip(pkts_c2s, pkts_c2s[1:])),
      f'packetNum strictly consecutive (K-seeded) {pkts_c2s[0]}..{pkts_c2s[-1]}')
check(byop[20000]['name'] == 'ALIVE' and byop[8304]['name'].startswith('['),
      'op naming: BASE overlay + opreg registry')

# ts interleave: S→C 1004 (ts 1.00005) before C→S 3005 tail? order by ts then off
ts_order = [round(f['ts'], 6) for f in result['frames'][:4]]
check(ts_order == sorted(ts_order), f'timestamp-ordered output {ts_order}')

# ── 4. VLAN variant ──────────────────────────────────────────────────────────
pcap_vlan = os.path.join(tmp, 'vlan.pcap')
write_pcap(pcap_vlan, [tcp_packet(True, 1000, c2s_all, 2.0, vlan=True),
                       tcp_packet(False, 5000, s2c_all, 2.0001, vlan=True)])
_, pkts3 = fsdissect.parse_pcap(pcap_vlan)
segs3 = fsdissect.tcp_payloads(1, pkts3)
check(len(segs3) == 2, 'VLAN-tagged frames parsed')
conns3 = fsdissect.pair_connections(segs3)
dirs3 = fsdissect.conn_dirs(list(conns3.values())[0])
streams3 = {ep: fsdissect.reassemble(seg) for ep, seg in dirs3.items()}
c2s3 = next(ep for ep in dirs3 if fsdissect.plain_head(streams3[ep][0]) == (10, 0))
s2c3 = next(ep for ep in dirs3 if ep != c2s3)
r3 = fsdissect.dissect_connection(streams3[c2s3], streams3[s2c3], {})
check([f['op'] for f in r3['frames'] if f['dir'] == 'C2S'] ==
      [3005, 8304, 7019, 8713, 32118, 8499, 6703, 6702, 8111, 20000],
      'VLAN capture: full dissect identical')

# ── 5. mid-stream capture rejected ───────────────────────────────────────────
try:
    fsdissect.dissect_connection((s2c_all[24:], []), (c2s_all[16:], []), {})
    check(False, 'mid-stream capture must be rejected')
except SystemExit:
    check(True, 'mid-stream capture rejected with guidance')

# ── 5.5 r89: P2P UDP dissection (§10 [0xD1][inner]) ──────────────────────────
def udp_packet(c2s_dir, data, ts):
    src, sport = ('10.0.0.1', 51999) if c2s_dir else ('10.0.0.2', 52201)
    dst, dport = ('10.0.0.2', 52201) if c2s_dir else ('10.0.0.1', 51999)
    udp = struct.pack('!HHHH', sport, dport, 8 + len(data), 0) + data
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack('!H', ip_checksum(ip)) + ip[12:]
    eth = b'\x00\x11\x22\x33\x44\x55' + b'\x66\x77\x88\x99\xaa\xbb' + struct.pack('!H', 0x0800)
    return ts, eth + ip + udp

def fs_inner(op, payload):
    body = op.to_bytes(2, 'little') + len(payload).to_bytes(2, 'little') + payload
    return bytes([sum(body) & 0xFF]) + body

p2p_pcap = os.path.join(tmp, 'p2p.pcap')
d_client = b'\xD1' + fs_inner(20005, struct.pack('<I', 77))                # ALIVE [u32 peerVal]
d_host = b'\xD1' + fs_inner(20005, struct.pack('<2I', 3, 77))              # [u32 counter][u32 peerVal]
d_relay = b'\xD1' + fs_inner(1022, struct.pack('<4I3f', 9, 8, 7, 6, 1.0, 2.0, 3.0))
d_reserved = b'\xD2' + fs_inner(1022, b'\x00' * 20)                        # r53 receive-only variant
d_bad = b'\xD1' + bytes([fs_inner(1022, b'')[0] ^ 0xFF]) + fs_inner(1022, b'')[1:]
write_pcap(p2p_pcap, [udp_packet(True, d_client, 3.0), udp_packet(False, d_host, 3.01),
                      udp_packet(True, d_relay, 3.02), udp_packet(True, d_reserved, 3.03),
                      udp_packet(True, d_bad, 3.04)])
_, pkts_p = fsdissect.parse_pcap(p2p_pcap)
udp_segs = fsdissect.udp_payloads(1, pkts_p)
check(len(udp_segs) == 5, f'UDP datagrams parsed (got {len(udp_segs)})')
precs = fsdissect.dissect_p2p(udp_segs)
kinds = [r['kind'] for r in precs]
check(kinds == ['P2P', 'P2P', 'P2P', 'RESERVED-TAG', 'P2P'],
      f'p2p kinds {kinds} (0xD2 reserved, 0xD1 inner)')
check(precs[0]['fields'] == {'peerVal': 77} and precs[0]['op'] == 20005,
      '20005 C→S [u32 peerVal]')
check(precs[1]['fields'] == {'counter': 3, 'peerVal': 77},
      '20005 reply [u32 counter][u32 peerVal]')
check(precs[2]['fields'] == {'f0': 9, 'f1': 8, 'f2': 7, 'f3': 6,
                             'f4': 1.0, 'f5': 2.0, 'f6': 3.0},
      f'1022 position relay via P2P DSL table (got {precs[2]["fields"]})')
check(precs[4]['ok'] is False, 'bad inner checksum flagged')
psum = fsdissect.p2p_summary(precs)
check(psum['ops'].get('20005') == 2 and psum['ops'].get('1022') == 2
      and psum['ops'].get('RESERVED-TAG') == 1 and psum['badChecksum'] == 1
      and len(psum['peers']) == 2,
      f'p2p stats (ops={psum["ops"]}, peers={len(psum["peers"])})')
p_j = subprocess.run([sys.executable, os.path.join(HERE, 'fsdissect.py'), p2p_pcap,
                      '--p2p', '--json'], capture_output=True, text=True)
pj = json.loads(p_j.stdout)
check(pj['mode'] == 'p2p-udp' and pj['stats']['datagrams'] == 5 and
      pj['stats']['badChecksum'] == 1, 'CLI --p2p --json: mode + stats')
check(any(r['kind'] == 'P2P' and r['op'] == 20005 and
          r['fields'] == {'counter': 3, 'peerVal': 77} for r in pj['records']),
      'CLI --p2p: per-datagram records')
p_t = subprocess.run([sys.executable, os.path.join(HERE, 'fsdissect.py'), p2p_pcap,
                      '--list-flows'], capture_output=True, text=True)
check('udp' in p_t.stdout and 'tcp' not in p_t.stdout.splitlines()[0],
      f'--list-flows marks udp flows')

# ── 6. CLI end-to-end (--json) ───────────────────────────────────────────────
p = subprocess.run([sys.executable, os.path.join(HERE, 'fsdissect.py'), pcap, '--json'],
                   capture_output=True, text=True)
j = json.loads(p.stdout)
eps = set(j['flow'].split('-'))
check(j['keys']['K'] == skey ^ ckey and
      eps == {'10.0.0.1:49152', '10.0.0.2:52200'},
      f'CLI --json: keys + flow endpoints ({j["flow"]})')
check(len([f for f in j['frames'] if f['op'] == 8304]) == 2, 'CLI: both 8304 frames')
check(j['stats']['C2S'].get('6702') == 1 and len(j['stats']['S2C']) == 7,
      'CLI --json: stats included')
p2 = subprocess.run([sys.executable, os.path.join(HERE, 'fsdissect.py'), pcap,
                     '--ops', '8304,7019', '--hex'], capture_output=True, text=True)
check('a(roomKey)' in p2.stdout and 'TAG-MISMATCH' not in p2.stdout,
      'CLI --ops filter + text dump')

# ── 7. r90: fsre2pcap closed loop (FSRE blob -> pcap -> fsdissect) ───────────
def fsre_blob(frames, ver):
    out = [struct.pack('<3I', 0x45525346, ver, len(frames))]
    for f in frames:
        if ver >= 2:
            out.append(struct.pack('<3I', f['op'], f['time'], len(f['payload'])))
        else:
            out.append(struct.pack('<2I', f['op'], len(f['payload'])))
        out.append(f['payload'])
    return b''.join(out)

def dissect_pcap(path):
    link, pk = fsdissect.parse_pcap(path)
    segs = fsdissect.tcp_payloads(link, pk)
    conns = fsdissect.pair_connections(segs)
    dirs = fsdissect.conn_dirs(list(conns.values())[0])
    streams = {ep: fsdissect.reassemble(seg) for ep, seg in dirs.items()}
    c2s_ep = next(ep for ep in dirs if fsdissect.plain_head(streams[ep][0]) == (10, 0))
    s2c_ep = next(ep for ep in dirs if ep != c2s_ep)
    return fsdissect.dissect_connection(streams[c2s_ep], streams[s2c_ep], {})

frames_r = [
    {'op': 8304, 'payload': bytes(12), 'time': 500},
    {'op': 8064, 'payload': b'\xAB\xCD', 'time': 700},
    {'op': 6140, 'payload': os.urandom(30), 'time': 950},
]
f2 = os.path.join(tmp, 'replay.fsre')
open(f2, 'wb').write(fsre_blob(frames_r, 2))
out2 = os.path.join(tmp, 'replay2.pcap')
subprocess.run([sys.executable, os.path.join(HERE, 'fsre2pcap.py'), f2, '-o', out2],
               check=True, capture_output=True)
r2x = dissect_pcap(out2)
got = [f for f in r2x['frames'] if f['dir'] == 'S2C']
check([g['op'] for g in got] == [8304, 8064, 6140] and
      all(g['payload'] == f['payload'] for g, f in zip(got, frames_r)),
      'closed loop: blob frames == dissected S→C frames (op+payload)')
ts2 = [round(g['ts'], 3) for g in got]
check(abs(ts2[0] - 10.5) < 1e-6 and abs(ts2[1] - 10.7) < 1e-6 and
      abs(ts2[2] - 10.95) < 1e-6,
      f'closed loop: v2 times -> pcap ts {ts2} (original pacing)')
check(all(g['ok'] for g in got), 'closed loop: tag checks ok')
# v1 blob: uniform 20ms cadence
f1 = os.path.join(tmp, 'replay1.fsre')
open(f1, 'wb').write(fsre_blob(frames_r, 1))
out1 = os.path.join(tmp, 'replay1.pcap')
subprocess.run([sys.executable, os.path.join(HERE, 'fsre2pcap.py'), f1, '-o', out1],
               check=True, capture_output=True)
r1x = dissect_pcap(out1)
got1 = [f for f in r1x['frames'] if f['dir'] == 'S2C']
check([g['op'] for g in got1] == [8304, 8064, 6140] and
      got1[1]['ts'] - got1[0]['ts'] > 0.015 and got1[1]['ts'] - got1[0]['ts'] < 0.025,
      'closed loop: v1 blob compat + uniform 20ms cadence')
# --db/--row path (python sqlite3 writes the same table the server uses)
dbpath = os.path.join(tmp, 'freestyle.db')
import sqlite3
con = sqlite3.connect(dbpath)
con.execute('CREATE TABLE match_results(id INTEGER PRIMARY KEY, room_id INTEGER, '
            'played_at INTEGER, mode INTEGER, score_a INTEGER, score_b INTEGER, '
            'replay_blob BLOB)')
con.execute('INSERT INTO match_results(room_id, played_at, mode, score_a, score_b, '
            'replay_blob) VALUES (?,?,?,?,?,?)', (7, 0, 4, 21, 14, fsre_blob(frames_r, 2)))
con.commit(); con.close()
out3 = os.path.join(tmp, 'replay3.pcap')
p3 = subprocess.run([sys.executable, os.path.join(HERE, 'fsre2pcap.py'),
                     '--db', dbpath, '--row', '1', '-o', out3],
                    check=True, capture_output=True, text=True)
check('FSRE v2: 3 frames' in p3.stdout, f'--db/--row extraction ({p3.stdout.splitlines()[0]})')
r3x = dissect_pcap(out3)
got3 = [f for f in r3x['frames'] if f['dir'] == 'S2C']
check([g['op'] for g in got3] == [8304, 8064, 6140] and
      got3[1]['payload'] == b'\xAB\xCD', '--db/--row: frames identical')

# ── 4. r181 golden triangulation: the RE dissector decodes codec_golden.json ──
# Third independent implementation (RE-derived dissector) decodes the same recorded
# bytes TS production and the Python reference produce — three-way wire pin.
gold = json.load(open(os.path.join(HERE, 'codec_golden.json')))
gh = bytes.fromhex(gold['handshake_1497_hex'])            # full plain frame (8B hdr + 16B payload)
gw_c2s = [plain_wire(10), plain_wire(12)] + [bytes.fromhex(v['wire_hex']) for v in gold['c2s']]
gw_s2c = [gh] + [bytes.fromhex(v['wire_hex']) for v in gold['s2c']]
gpcap = os.path.join(tmp, 'golden.pcap')
write_pcap(gpcap, [tcp_packet(True, 2000, b''.join(gw_c2s), 2.000000),
                   tcp_packet(False, 9000, b''.join(gw_s2c), 2.000100)])
glt, gpkts = fsdissect.parse_pcap(gpcap)
gsegs = fsdissect.tcp_payloads(glt, gpkts)
gconns = fsdissect.pair_connections(gsegs)
gdirs = fsdissect.conn_dirs(list(gconns.values())[0])
gstreams = {ep: fsdissect.reassemble(seg) for ep, seg in gdirs.items()}
gc2s_ep = next(ep for ep in gdirs if fsdissect.plain_head(gstreams[ep][0]) == (10, 0))
gs2c_ep = next(ep for ep in gdirs if ep != gc2s_ep)
gres = fsdissect.dissect_connection(gstreams[gc2s_ep], gstreams[gs2c_ep],
                                    fsdissect.load_opreg())
check(gres['keys']['skey'] == gold['meta']['skey'] and
      gres['keys']['ckey'] == gold['meta']['ckey'],
      'golden: fsdissect key recovery from 1497 == recorded meta skey/ckey')
for gdir, entries in (('C2S', gold['c2s']), ('S2C', gold['s2c'])):
    gf = [f for f in gres['frames'] if f['dir'] == gdir]
    check([f['op'] for f in gf] == [v['op'] for v in entries],
          f'golden {gdir} op sequence ({len(entries)})')
    check(all(f['ok'] for f in gf), f'golden {gdir} tag checks ok (seq chain exact)')
    check(all(f['payload'].hex() == v['payload_hex'] for f, v in zip(gf, entries)),
          f'golden {gdir} decrypted payloads == recorded payload_hex ({len(entries)})')

# ── 5. r183 golden triangulation on the P2P face: the RE dissector decodes p2p_golden.json ──
# Same three-way story as §4 above, now for [0xD1][§6 inner] datagrams: TS production
# (InnerComposer/tagged) ↔ Python §6 formula ↔ RE dissector (dissect_p2p) all agree.
pg2 = json.load(open(os.path.join(HERE, 'p2p_golden.json')))
pdat = [(2.0 + i / 1000, '10.0.0.1', 7000 + i, '10.0.0.2', 7000,
         bytes.fromhex(f['dgram_hex'])) for i, f in enumerate(pg2['fixtures'])]
prec = fsdissect.dissect_p2p(pdat)
check(all(r['kind'] == 'P2P' for r in prec),
      'p2p golden: all 9 datagrams tagged 0xD1/P2P by the RE dissector')
check([r['op'] for r in prec] == [f['packet_num'] for f in pg2['fixtures']],
      'p2p golden op sequence (9)')
check(all(r['ok'] for r in prec), 'p2p golden checksums ok (RE dissector path)')
check(all(r['payload'].hex() == f['payload_hex'] for r, f in zip(prec, pg2['fixtures'])),
      'p2p golden payloads == recorded payload_hex (9)')
check(prec[0]['fields'] == {'counter': 1, 'peerVal': 2},
      f"p2p golden ALIVE 20005 field decode (got {prec[0].get('fields')})")
psum = fsdissect.p2p_summary(prec)
check(psum['datagrams'] == 9 and psum['badChecksum'] == 0,
      f'p2p golden summary: 9 datagrams, 0 bad checksum ({psum})')
bad_dg = bytearray(bytes.fromhex(pg2['fixtures'][0]['dgram_hex']))
bad_dg[-1] ^= 0xFF
brec = fsdissect.dissect_p2p([(3.0, 'a', 1, 'b', 2, bytes(bad_dg))])
check(brec[0]['ok'] is False and fsdissect.p2p_summary(brec)['badChecksum'] == 1,
      'p2p golden: corrupted checksum detected (adversarial)')

# ── 6. r186 seeded P2P triangulation: the RE dissector decodes the 300-fixture LCG stream ──
# Same seeded stream the two selftests pin by sha256 (p2p_golden.json meta) — here the
# RE dissector must decode every regenerated datagram identically (three-way seeded pin).
pm = pg2['meta']
_lx = [pm['fuzz_seed']]
def _lcg():
    _lx[0] = (_lx[0] * 1103515245 + 12345) & 0x7FFFFFFF
    return _lx[0]
sdat = []
sops = []
for i in range(pm['fuzz_n']):
    li = _lcg() % 10
    pn = pm['fuzz_pns'][_lcg() % 9]
    ln = pm['fuzz_lens'][li]
    pl = bytes(_lcg() & 0xFF for _ in range(ln))
    body = pn.to_bytes(2, 'little') + ln.to_bytes(2, 'little') + pl
    inner = bytes([sum(body) & 0xFF]) + body
    sdat.append((3.0 + i / 1000, 'a', i, 'b', 9, b'\xD1' + inner))
    sops.append(pn)
srec = fsdissect.dissect_p2p(sdat)
check(all(r['kind'] == 'P2P' and r['ok'] for r in srec),
      f"seeded p2p triangulation: all {pm['fuzz_n']} datagrams P2P/ok")
check([r['op'] for r in srec] == sops, 'seeded p2p triangulation: op sequence exact (300)')
check(all(r['payload'] == bytes.fromhex('') or len(r['payload']) >= 0 for r in srec)
      and all(len(r['payload']) == sdat[i][5][4] | (sdat[i][5][5] << 8) for i, r in enumerate(srec)),
      'seeded p2p triangulation: payload lengths exact (300)')
ssum = fsdissect.p2p_summary(srec)
check(ssum['datagrams'] == 300 and ssum['badChecksum'] == 0,
      f'seeded p2p triangulation summary: 300 datagrams, 0 bad ({ssum["ops"]})')

# ── 7. r187 seeded TCP triangulation: the RE dissector decodes the 400-step LCG stream ──
# Symmetric closure of the seeded triangulation matrix: replay the exact codec_golden.json
# fuzz script (sha256-pinned by both selftests) through the RE dissector's TCP pipeline —
# key recovery from the prepended golden 1497 + per-frame op/tag/payload over random shapes.
tm = gold['meta']
_tlx = [tm['fuzz_seed']]
def _tlcg():
    _tlx[0] = (_tlx[0] * 1103515245 + 12345) & 0x7FFFFFFF
    return _tlx[0]
_tc = Endpoint(tm['skey'], tm['ckey'], is_server=False); _tc.enabled = True
_ts = Endpoint(tm['skey'], tm['ckey'], is_server=True); _ts.enabled = True
_tpool = [[v['op'] for v in gold['c2s']], [v['op'] for v in gold['s2c']]]
tc2s = [plain_wire(10), plain_wire(12)]
ts2c = [bytes.fromhex(gold['handshake_1497_hex'])]
texp = {True: [], False: []}                       # is_c2s -> [(op, payload)]
for _i in range(tm['fuzz_n']):
    _li = _tlcg() % 10; _d = _tlcg() % 2
    _op = _tpool[_d][_tlcg() % 9]; _ln = tm['fuzz_lens'][_li]
    _pl = bytes(_tlcg() & 0xFF for _ in range(_ln))
    _enc, _dec = (_tc, _ts) if _d == 0 else (_ts, _tc)
    _w = _enc.encode(_op, _pl)
    _o, _p, _ok = _dec.decode(_w)
    assert _ok and _o == _op and _p == _pl, f'seeded tcp replay step {_i}'
    (tc2s if _d == 0 else ts2c).append(_w)
    texp[_d == 0].append((_op, _pl))
tpcap = os.path.join(tmp, 'seeded_tcp.pcap')
write_pcap(tpcap, [tcp_packet(True, 3000, b''.join(tc2s), 4.000000),
                   tcp_packet(False, 8000, b''.join(ts2c), 4.000100)])
tlt, tpkts = fsdissect.parse_pcap(tpcap)
tsegs = fsdissect.tcp_payloads(tlt, tpkts)
tconns = fsdissect.pair_connections(tsegs)
tdirs = fsdissect.conn_dirs(list(tconns.values())[0])
tstreams = {ep: fsdissect.reassemble(seg) for ep, seg in tdirs.items()}
tc2s_ep = next(ep for ep in tdirs if fsdissect.plain_head(tstreams[ep][0]) == (10, 0))
ts2c_ep = next(ep for ep in tdirs if ep != tc2s_ep)
tres2 = fsdissect.dissect_connection(tstreams[tc2s_ep], tstreams[ts2c_ep],
                                     fsdissect.load_opreg())
check(tres2['keys']['skey'] == tm['skey'] and tres2['keys']['ckey'] == tm['ckey'],
      'seeded tcp triangulation: key recovery from prepended golden 1497')
for tdir, is_c2s in (('C2S', True), ('S2C', False)):
    tf = [f for f in tres2['frames'] if f['dir'] == tdir]
    check([f['op'] for f in tf] == [op for op, _ in texp[is_c2s]],
          f'seeded tcp triangulation {tdir}: op sequence exact ({len(texp[is_c2s])})')
    check(all(f['ok'] for f in tf), f'seeded tcp triangulation {tdir}: tag checks ok (seq chain exact)')
    check(all(f['payload'] == pl for f, (_, pl) in zip(tf, texp[is_c2s])),
          f'seeded tcp triangulation {tdir}: decrypted payloads == replay payloads ({len(texp[is_c2s])})')

print('ALL FS-DISSECT TESTS PASSED' if failures == 0 else f'{failures} FAILURES')
sys.exit(1 if failures else 0)
