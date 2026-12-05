#!/usr/bin/env python3
"""fsdissect.py — FreeStyleU_DEVM.exe capture slicer (P3-16, ROADMAP row 16).

Pipeline: pcap → Ethernet/VLAN/SLL → IPv4/TCP → per-direction reassembly →
handshake 10 / 1497(16B) / 12 key recovery (MD §4) → encrypted frame peel →
per-op field dump (MD §9 tables; server/opnames/opreg.json for op names).

Wire codec = fscodec_reference.py (same file the live E2E clients use), so
dissection is by-construction consistent with the MVP server and MD §4/§6.
Requires a full handshake from stream start (mid-stream captures are rejected —
the codec state cannot be bootstrapped without the S→C 1497).

Usage:
  python3 reference/fsdissect.py capture.pcap                 # text dump
  python3 reference/fsdissect.py capture.pcap --list-flows    # pick a flow
  python3 reference/fsdissect.py capture.pcap --flow 10.0.0.1:52200-10.0.0.2:49152
  python3 reference/fsdissect.py capture.pcap --ops 8304,7019 --hex --json
"""
import argparse, json, os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fscodec_reference import Endpoint, keys_from_handshake, SKEY_XOR, CKEY_XOR  # noqa: E402

OPREG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          '..', 'server', 'opnames', 'opreg.json')

# wire-level ops outside the game-op registry (MD §4/§5/§11)
BASE_NAMES = {
    10: 'HANDSHAKE_HELLO', 11: 'HANDSHAKE_KEYS', 12: 'HANDSHAKE_ACK',
    1497: 'HANDSHAKE_REPLY', 20000: 'ALIVE', 32118: 'WSAERR_REPORT',
    9000: 'OBS_GREETING', 9002: 'OBS_DATA_BLOCK', 9004: 'OBS_REPLAY_DATA',
    9005: 'OBS_MIRROR_FRAME', 9006: 'OBS_STREAM_START', 9007: 'OBS_STREAM_STOP',
    9008: 'OBS_UI_HINT', 9009: 'OBS_EMPTY',
}

# ── pcap / link layers ───────────────────────────────────────────────────────

def parse_pcap(path):
    """returns (linktype, [(ts, frame_bytes)]); supports LE/BE + µs/ns magics."""
    raw = open(path, 'rb').read()
    if len(raw) < 24:
        raise SystemExit('not a pcap file (too short)')
    magic = raw[:4]
    if magic == b'\xd4\xc3\xb2\xa1':    endian, div = '<', 1
    elif magic == b'\xa1\xb2\xc3\xd4':  endian, div = '>', 1
    elif magic == b'\x4d\x3c\xb2\xa1':  endian, div = '<', 1000
    elif magic == b'\xa1\xb2\x3c\x4d':  endian, div = '>', 1000
    else:
        raise SystemExit(f'unknown pcap magic {magic.hex()} (pcapng unsupported)')
    linktype = struct.unpack(endian + 'I', raw[20:24])[0] & 0xFFFF
    if linktype not in (1, 113):
        raise SystemExit(f'unsupported linktype {linktype} (want 1=EN10MB or 113=LINUX_SLL)')
    pkts, off = [], 24
    while off + 16 <= len(raw):
        ts_sec, ts_frac, incl, _orig = struct.unpack(endian + 'IIII', raw[off:off + 16])
        off += 16
        pkts.append((ts_sec + ts_frac / (1_000_000 * div), raw[off:off + incl]))
        off += incl
    return linktype, pkts

def tcp_payloads(linktype, pkts):
    """returns [(ts, src, sport, dst, dport, seq, payload)] for TCP data segments."""
    out = []
    for ts, frame in pkts:
        if linktype == 1:                       # Ethernet (+ optional 802.1Q)
            if len(frame) < 14:
                continue
            ethertype = int.from_bytes(frame[12:14], 'big')
            l3 = 14
            while ethertype in (0x8100, 0x88A8) and len(frame) >= l3 + 4:
                ethertype = int.from_bytes(frame[l3 + 2:l3 + 4], 'big')
                l3 += 4
        else:                                   # Linux cooked (SLL)
            if len(frame) < 16:
                continue
            ethertype = int.from_bytes(frame[14:16], 'big')
            l3 = 16
        if ethertype != 0x0800 or len(frame) < l3 + 20:
            continue
        ip = frame[l3:]
        if ip[0] >> 4 != 4 or ip[9] != 6:       # IPv4 TCP only
            continue
        ihl = (ip[0] & 0x0F) * 4
        if len(ip) < ihl + 20:
            continue
        src = '.'.join(map(str, ip[12:16]))
        dst = '.'.join(map(str, ip[16:20]))
        tcp = ip[ihl:]
        sport, dport = int.from_bytes(tcp[0:2], 'big'), int.from_bytes(tcp[2:4], 'big')
        seq = int.from_bytes(tcp[4:8], 'big')
        doff = (tcp[12] >> 4) * 4
        payload = tcp[doff:]
        if payload:
            out.append((ts, src, sport, dst, dport, seq, payload))
    return out

def reassemble(segments):
    """TCP direction → (stream_bytes, ts_per_byte). First data segment is the
    ISN reference; overlaps keep the FIRST copy (retransmit-safe); gaps are
    zero-filled and reported (mid-stream capture detection)."""
    isn = segments[0][0]
    chunks = []                                  # (rel, data, ts) sorted, non-overlapping
    for seq, data, ts in segments:
        rel = (seq - isn) & 0xFFFFFFFF
        if rel >= 0x80000000:
            continue                             # pre-ISN retransmit/keepalive noise
        end = rel + len(data)
        trimmed = []
        for i, (r0, d0, t0) in enumerate(chunks):
            if r0 < end and r0 + len(d0) > rel:  # overlap with existing chunk
                if r0 <= rel and r0 + len(d0) >= end:
                    data = b''                   # fully covered → drop
                    break
                if r0 <= rel:                    # existing covers the newcomer's head
                    cut = r0 + len(d0) - rel
                    data = data[cut:]
                    rel += cut
                elif r0 + len(d0) >= end:        # existing covers the tail
                    data = data[:r0 - rel]
                else:                            # newcomer is inside a gap: keep tail
                    cut = r0 + len(d0) - rel
                    trimmed.append((r0 + len(d0), data[cut:], ts))
                    data = data[:r0 - rel]
        if data:
            chunks.append((rel, data, ts))
        chunks.extend(trimmed)
        chunks.sort(key=lambda c: c[0])
    buf, ts_list, covered, gaps = bytearray(), [], 0, 0
    for rel, data, ts in chunks:
        if rel > covered:                        # capture gap
            pad = rel - covered
            buf.extend(b'\x00' * pad)
            ts_list.extend([None] * pad)
            gaps += pad
        buf.extend(data)
        ts_list.extend([ts] * len(data))
        covered = max(covered, rel + len(data))
    return bytes(buf), ts_list, gaps

def load_opreg():
    """opreg.json (r80 registry) → {op: '[family] note'}; tool works without it."""
    names = {}
    try:
        d = json.load(open(OPREG_PATH, encoding='utf-8'))
        for op, family, note in d['rows']:
            txt = ' '.join(f'[{family}] {note}'.split())[:72]
            names.setdefault(op, txt)
    except Exception:
        pass
    return names

# ── per-op field decoders (MD §9 documented layouts) ─────────────────────────

def f_8304(p):
    if len(p) >= 12:
        a, b, c = struct.unpack_from('<3I', p)
        return {'a(roomKey)': a, 'b(roomNo)': b, 'c(memberCount)': c}

def f_7019(p):
    if len(p) == 8:
        err, code = struct.unpack('<2I', p)
        return {'err': err, 'code': code}

def f_8713(p):
    if len(p) >= 2:
        n = struct.unpack_from('<H', p)[0]
        pairs = [struct.unpack_from('<HH', p, 2 + 4 * i)
                 for i in range(min(n, (len(p) - 2) // 4))]
        return {'n': n, 'pairs': [list(x) for x in pairs]}

def f_32118(p):
    if len(p) >= 7:
        op = struct.unpack_from('<H', p)[0]
        sent, wsa = struct.unpack_from('<2I', p, 2)
        return {'op': op, 'sent': sent, 'WSAerr': wsa}

def f_inner_stream(p):                           # 9004/9005: [u8 type][u32 time][inner §6]
    if len(p) >= 5:
        d = p[5:]
        if len(d) >= 5:
            inlen = int.from_bytes(d[3:5], 'little')
            chk = len(d) >= 5 + inlen and d[0] == sum(d[1:5 + inlen]) & 0xFF
            return {'type': p[0], 'time': int.from_bytes(p[1:5], 'little'),
                    'innerOp': int.from_bytes(d[1:3], 'little'),
                    'innerLen': inlen, 'innerChecksumOk': chk}

def f_3005(p):
    if len(p) >= 4:
        return {'roomKey': struct.unpack_from('<I', p)[0]}

DECODERS = {8304: f_8304, 7019: f_7019, 8713: f_8713, 32118: f_32118,
            9004: f_inner_stream, 9005: f_inner_stream, 3005: f_3005}

def inner_probe(p):
    """generic §6 inner-packet probe: checksum(byte0) + op + len coherent → info."""
    if len(p) < 5:
        return None
    inlen = int.from_bytes(p[3:5], 'little')
    if 5 + inlen > len(p):
        return None
    if p[0] == sum(p[1:5 + inlen]) & 0xFF:
        return {'innerOp': int.from_bytes(p[1:3], 'little'), 'innerLen': inlen}
    return None

# ── dissection core ──────────────────────────────────────────────────────────

def framelen_enc(head8, w, layout):
    """encrypted frame body length peeked from the 8B header (pre-decode)."""
    raw = (head8[7] | (head8[4] << 8)) if layout == 'A' else (head8[2] | (head8[4] << 8))
    return (raw ^ w) & 0xFFFF

def plain_head(buf):
    """first plain frame (§4): (op, payload_len) or None."""
    if len(buf) < 8:
        return None
    return buf[4] | (buf[5] << 8), buf[6] | (buf[7] << 8)

def walk_encrypted(buf, ts_list, start, ep):
    """encrypted frame walk from byte offset `start`; returns frame dicts."""
    frames, off, n = [], start, len(buf)
    while off + 8 <= n:
        head = buf[off:off + 8]
        plen = framelen_enc(head, ep.recv.w, ep.recv.layout)
        if off + 8 + plen > n:
            frames.append({'dir': ep.recv.layout, 'op': None, 'payload': buf[off:],
                           'ok': False, 'pkt': None,
                           'ts': ts_list[off] if off < len(ts_list) else None,
                           'off': off, 'truncated': True})
            break
        op, payload, ok = ep.decode(buf[off:off + 8 + plen])
        frames.append({'dir': 'C2S' if ep.recv.layout == 'A' else 'S2C',
                       'op': op, 'payload': payload, 'ok': ok, 'pkt': ep.recv.seq,
                       'ts': ts_list[off] if off < len(ts_list) else None,
                       'off': off})
        off += 8 + plen
    return frames

def dissect_connection(c2s, s2c, opreg, want_ops=None, limit=0, hexdump=False):
    """c2s/s2c = (stream, ts_list) tuples. Handshake roles must be pre-checked."""
    if plain_head(c2s[0]) != (10, 0):
        raise SystemExit('C→S stream does not start with plain HELLO(10) — '
                         'mid-stream capture? (need full handshake from stream start)')
    if plain_head(s2c[0]) != (1497, 16):
        raise SystemExit('S→C stream does not start with plain 1497(16B) — '
                         'mid-stream capture? (need full handshake from stream start)')
    skey, ckey = keys_from_handshake(s2c[0][8:24])
    if plain_head(c2s[0][8:16]) != (12, 0):      # plain 12 sits at bytes 8..16
        raise SystemExit('C→S second plain frame is not ACK(12) — handshake mismatch')
    c2s_start = 16                               # plain 10 (8B) + plain 12 (8B)
    s2c_start = 24                               # plain 1497 (8B + 16B payload)
    ep_c2s = Endpoint(skey, ckey, is_server=True)    # recv side = layout A (C→S)
    ep_s2c = Endpoint(skey, ckey, is_server=False)   # recv side = layout B (S→C)
    ep_c2s.enabled = ep_s2c.enabled = True           # force the encrypted decode path
    frames = walk_encrypted(c2s[0], c2s[1], c2s_start, ep_c2s) + \
        walk_encrypted(s2c[0], s2c[1], s2c_start, ep_s2c)
    frames.sort(key=lambda f: (f['ts'] is None, f['ts'] or 0, f['off']))
    if want_ops:
        frames = [f for f in frames if f['op'] in want_ops]
    if limit:
        frames = frames[:limit]
    for f in frames:
        f['name'] = BASE_NAMES.get(f['op'], '') if f['op'] is not None else ''
        if not f['name'] and f['op'] is not None:
            f['name'] = opreg.get(f['op'], '')
        dec = DECODERS.get(f['op'])
        f['fields'] = dec(f['payload']) if dec else None
        if f['fields'] is None:
            f['inner'] = inner_probe(f['payload'])
        if hexdump and f['payload']:
            f['hex'] = f['payload'][:96].hex()
    return {'keys': {'skey': skey, 'ckey': ckey, 'K': skey ^ ckey,
                     'SKEY_XOR': SKEY_XOR, 'CKEY_XOR': CKEY_XOR},
            'frames': frames}

# ── flow grouping / CLI ──────────────────────────────────────────────────────

def pair_connections(segs):
    """directional TCP flows → {(endpointA, endpointB): {dir: [(seq,data,ts)]}}."""
    conns = {}
    for ts, src, sport, dst, dport, seq, payload in segs:
        key = tuple(sorted([(src, sport), (dst, dport)]))
        conns.setdefault(key, []).append((ts, src, sport, dst, dport, seq, payload))
    return conns

def conn_dirs(conn):
    """split a connection's segments into the two directions."""
    dirs = {}
    for ts, src, sport, dst, dport, seq, payload in conn:
        dirs.setdefault(((src, sport), (dst, dport)), []).append((seq, payload, ts))
    return dirs

def flow_str(a, b):
    return f'{a[0]}:{a[1]}-{b[0]}:{b[1]}'

def main():
    ap = argparse.ArgumentParser(description='FreeStyleU capture slicer (P3-16)')
    ap.add_argument('pcap')
    ap.add_argument('--flow', help='ip:port-ip:port (one endpoint pair, order-free)')
    ap.add_argument('--ops', help='comma-separated op filter')
    ap.add_argument('--limit', type=int, default=0, help='show first N frames only')
    ap.add_argument('--hex', action='store_true', help='payload hex (first 96B)')
    ap.add_argument('--json', action='store_true', help='JSON output')
    ap.add_argument('--list-flows', action='store_true')
    a = ap.parse_args()

    linktype, pkts = parse_pcap(a.pcap)
    segs = tcp_payloads(linktype, pkts)
    conns = pair_connections(segs)
    if a.list_flows:
        for key, conn in sorted(conns.items(), key=lambda kv: -sum(len(s[6]) for s in kv[1])):
            print(f'{flow_str(*key)}  segs={len(conn)}  '
                  f'payload={sum(len(s[6]) for s in conn)}B')
        return
    if a.flow:
        ips, ports = a.flow.replace('-', ' ').split()
        ip1, p1 = ips.rsplit(':', 1)
        ip2, p2 = ports.rsplit(':', 1)
        want = tuple(sorted([(ip1, int(p1)), (ip2, int(p2))]))
        conn = conns.get(want)
        if not conn:
            raise SystemExit(f'flow {a.flow} not found (try --list-flows)')
    else:
        conn = max(conns.values(), key=lambda c: sum(len(s[6]) for s in c)) \
            if conns else None
        if not conn:
            raise SystemExit('no TCP data segments in capture')
    dirs = conn_dirs(conn)
    if len(dirs) != 2:
        raise SystemExit(f'need 2 directions, found {len(dirs)} (try --list-flows)')
    streams = {ep: reassemble(seg) for ep, seg in dirs.items()}
    # role detection: the direction starting with plain HELLO(10) is C→S
    c2s_ep = next((ep for ep in dirs if plain_head(streams[ep][0]) == (10, 0)), None)
    if not c2s_ep:
        raise SystemExit('no direction starts with plain HELLO(10) — '
                         'mid-stream capture? (need full handshake from stream start)')
    s2c_ep = next(ep for ep in dirs if ep != c2s_ep)
    opreg = load_opreg()
    want_ops = {int(x) for x in a.ops.split(',')} if a.ops else None
    result = dissect_connection(streams[c2s_ep], streams[s2c_ep],
                                opreg, want_ops, a.limit, a.hex)
    result['flow'] = flow_str(s2c_ep[0], c2s_ep[0])
    result['streamGaps'] = {flow_str(*ep): streams[ep][2] for ep in dirs}
    if a.json:
        print(json.dumps(result, ensure_ascii=False, default=str))
        return
    k = result['keys']
    print(f'flow {flow_str(c2s_ep[0], s2c_ep[0])}  '
          f'gaps={ {flow_str(*ep): streams[ep][2] for ep in dirs} }')
    print(f'handshake: skey={k["skey"]:#010x} ckey={k["ckey"]:#010x} K={k["K"]:#010x}  '
          f'(SKEY_XOR={k["SKEY_XOR"]:#x} CKEY_XOR={k["CKEY_XOR"]:#x})')
    print('─' * 72)
    for i, f in enumerate(result['frames']):
        ts = f'{f["ts"]:.6f}' if f['ts'] else '        -        '
        op = f'{f["op"]:5d}' if f['op'] is not None else '  ?? '
        line = f'#{i:<4} {ts} {f["dir"]} op={op} pkt={f["pkt"]} len={len(f["payload"])}'
        if not f['ok']:
            line += ' TAG-MISMATCH'
        if f.get('truncated'):
            line += ' TRUNCATED'
        if f.get('name'):
            line += f'  {f["name"]}'
        print(line)
        if f.get('fields'):
            print('      ' + json.dumps(f['fields'], ensure_ascii=False))
        if f.get('inner'):
            print(f'      inner? op={f["inner"]["innerOp"]} len={f["inner"]["innerLen"]} (checksum ok)')
        if f.get('hex'):
            print('      ' + f['hex'])
    bad = sum(1 for f in result['frames'] if not f['ok'])
    if bad:
        print(f'⚠ {bad} frame(s) with tag mismatch (capture loss / desync)')
    for ep, gaps in result['streamGaps'].items():
        if gaps:
            print(f'⚠ {gaps}B gap in {ep} stream (missing capture data → frames may misparse)')

if __name__ == '__main__':
    main()
