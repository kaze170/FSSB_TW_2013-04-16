// FreeStyleU_DEVM.exe TCP codec — faithful TS port of reference/fscodec_reference.py
// Verified against disassembly: EncodePacket 0xC78BA0, DecodePacket 0xC78740,
// PeekPacket 0xC78660, CheckTag 0xC78E50, PreEncode 0xC78E90,
// SetServerKey 0xC73420, SetClientKey 0xC73480, InitializeInstance 0xC73070,
// ProcessCoderPacket 0xC72F40, ctor 0xC782E0.
// All u32 math uses >>> 0; u16 & 0xFFFF; byte & 0xFF (see spec §13.2).

export const M32 = 0xffffffff;

function rdU32(b: Uint8Array, off: number): number {
  return (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0;
}
function wrU32(b: Uint8Array, off: number, v: number): void {
  v = v >>> 0;
  b[off] = v & 0xff; b[off + 1] = (v >>> 8) & 0xff;
  b[off + 2] = (v >>> 16) & 0xff; b[off + 3] = (v >>> 24) & 0xff;
}

/** payload XOR: 8-byte blocks use dword d twice, then 4-byte block with d;
 *  remainder 1 -> byte b1, 2 -> word w, 3 -> word w + byte b2. */
export function crypt(buf: Uint8Array, d: number, w: number, b1: number, b2: number): Uint8Array {
  const out = Uint8Array.from(buf); const n = out.length; let i = 0;
  while (n - i >= 8) {
    for (const k of [0, 4]) wrU32(out, i + k, rdU32(out, i + k) ^ d);
    i += 8;
  }
  if (n - i >= 4) { wrU32(out, i, rdU32(out, i) ^ d); i += 4; }
  const r = n - i;
  if (r === 1) out[i] ^= b1 & 0xff;
  else if (r === 2) {
    const v = (out[i] | (out[i + 1] << 8)) ^ (w & 0xffff);
    out[i] = v & 0xff; out[i + 1] = (v >>> 8) & 0xff;
  } else if (r === 3) {
    const v = (out[i] | (out[i + 1] << 8)) ^ (w & 0xffff);
    out[i] = v & 0xff; out[i + 1] = (v >>> 8) & 0xff;
    out[i + 2] ^= b2 & 0xff;
  }
  return out;
}

function adv(key: number, inc: number, width: number): [number, number] {
  key = (key + inc) & width; inc = (inc + 1) & width;
  return [key, inc];
}

export class DirState {
  layout: 'A' | 'B';
  b1: number; w: number; b2: number; d: number;
  inc: [number, number, number, number];
  seq: number;
  constructor(layout: 'A' | 'B', b1: number, w: number, b2: number, d: number,
              incB1: number, incW: number, incB2: number, incD: number, seq: number) {
    this.layout = layout;
    this.b1 = b1; this.w = w; this.b2 = b2; this.d = d;
    this.inc = [incB1, incW, incB2, incD];
    this.seq = seq;
  }
  advance(): void {
    let k: number; let i: number;
    [k, i] = adv(this.b1, this.inc[0], 0xff); this.b1 = k; this.inc[0] = i;
    [k, i] = adv(this.w, this.inc[1], 0xffff); this.w = k; this.inc[1] = i;
    [k, i] = adv(this.b2, this.inc[2], 0xff); this.b2 = k; this.inc[2] = i;
    [k, i] = adv(this.d, this.inc[3], M32); this.d = k; this.inc[3] = i;
  }
}

/** client->server layout: P0=t0 P1=opx_lo P2=t2 P3=t1 P4=lnx_hi P5=t3 P6=opx_hi P7=lnx_lo */
export function headA(opcode: number, ln: number, w: number, tag: number): Uint8Array {
  const wl = w & 0xff; const wh = (w >>> 8) & 0xff;
  const opxLo = ((opcode & 0xff) ^ wl) & 0xff, opxHi = (((opcode >>> 8) & 0xff) ^ wh) & 0xff;
  const lnxLo = ((ln & 0xff) ^ wl) & 0xff, lnxHi = (((ln >>> 8) & 0xff) ^ wh) & 0xff;
  const t0 = tag & 0xff, t1 = (tag >>> 8) & 0xff, t2 = (tag >>> 16) & 0xff, t3 = (tag >>> 24) & 0xff;
  return Uint8Array.from([t0, opxLo, t2, t1, lnxHi, t3, opxHi, lnxLo]);
}
/** server->client layout: P0=opx_hi P1=t2 P2=lnx_lo P3=t0 P4=lnx_hi P5=t3 P6=opx_lo P7=t1 */
export function headB(opcode: number, ln: number, w: number, tag: number): Uint8Array {
  const wl = w & 0xff; const wh = (w >>> 8) & 0xff;
  const opxLo = ((opcode & 0xff) ^ wl) & 0xff, opxHi = (((opcode >>> 8) & 0xff) ^ wh) & 0xff;
  const lnxLo = ((ln & 0xff) ^ wl) & 0xff, lnxHi = (((ln >>> 8) & 0xff) ^ wh) & 0xff;
  const t0 = tag & 0xff, t1 = (tag >>> 8) & 0xff, t2 = (tag >>> 16) & 0xff, t3 = (tag >>> 24) & 0xff;
  return Uint8Array.from([opxHi, t2, lnxLo, t0, lnxHi, t3, opxLo, t1]);
}

export interface Decoded { opcode: number; payload: Uint8Array; ok: boolean; }

/** One endpoint's codec state. is_server=false = state as the client has it;
 *  is_server=true  = state as the server must have it (mirrored). */
export class Endpoint {
  K: number;
  send: DirState;
  recv: DirState;
  enabled = false;
  constructor(skey: number, ckey: number, isServer = false) {
    this.K = (skey ^ ckey) >>> 0;
    const ka = (this.K ^ 0xaaaaaaaa) >>> 0;
    const kb = (this.K ^ 0x55555555) >>> 0;
    const encB1 = (ka >>> 5) & 0xff, encW = (ka >>> 9) & 0xffff, encB2 = (ka >>> 17) & 0xff;
    const encD = (((ckey >>> 21) | (ka << 11))) >>> 0;
    const decB1 = (kb >>> 3) & 0xff, decW = (kb >>> 7) & 0xffff, decB2 = (kb >>> 2) & 0xff;
    const decD = (((skey >>> 5) | (kb << 27))) >>> 0;
    if (!isServer) { // client: sends layout A with enc keys; receives layout B with dec keys
      this.send = new DirState('A', encB1, encW, encB2, encD, 5, 1, 9, 1023, (this.K & 0xfff) ^ 0xccc);
      this.recv = new DirState('B', decB1, decW, decB2, decD, 31, 12, 3, 11, this.K & 0xfff);
    } else {         // server: sends layout B with dec keys; receives layout A with enc keys
      this.send = new DirState('B', decB1, decW, decB2, decD, 31, 12, 3, 11, this.K & 0xfff);
      this.recv = new DirState('A', encB1, encW, encB2, encD, 5, 1, 9, 1023, (this.K & 0xfff) ^ 0xccc);
    }
  }
  encode(opcode: number, payload: Uint8Array = new Uint8Array(0)): Uint8Array {
    if (!this.enabled) return plainWire(opcode, payload);
    this.send.seq = (this.send.seq + 1) >>> 0;
    const tag = (this.send.seq ^ this.K) >>> 0;
    const head = this.send.layout === 'A'
      ? headA(opcode, payload.length, this.send.w, tag)
      : headB(opcode, payload.length, this.send.w, tag);
    const body = crypt(payload, this.send.d, this.send.w, this.send.b1, this.send.b2);
    this.send.advance();
    const wire = new Uint8Array(8 + body.length);
    wire.set(head, 0); wire.set(body, 8);
    return wire;
  }
  decode(wire: Uint8Array): Decoded {
    if (!this.enabled) {
      return {
        opcode: wire[4] | (wire[5] << 8),
        payload: wire.slice(8),
        ok: true,
      };
    }
    const P = wire.subarray(0, 8); const body = wire.subarray(8);
    const tag = (this.recv.layout === 'A'
      ? (P[0] | (P[3] << 8) | (P[2] << 16) | (P[5] << 24))
      : (P[3] | (P[7] << 8) | (P[1] << 16) | (P[5] << 24))) >>> 0;
    this.recv.seq = (this.recv.seq + 1) >>> 0;
    const ok = this.recv.seq === ((this.K ^ tag) >>> 0);
    const opcode = (((this.recv.layout === 'A' ? (P[1] | (P[6] << 8)) : (P[6] | (P[0] << 8)))
      ^ this.recv.w) & 0xffff) >>> 0;
    const plen = (((this.recv.layout === 'A' ? (P[7] | (P[4] << 8)) : (P[2] | (P[4] << 8)))
      ^ this.recv.w) & 0xffff) >>> 0;
    const payload = plen
      ? crypt(body.subarray(0, plen), this.recv.d, this.recv.w, this.recv.b1, this.recv.b2)
      : new Uint8Array(0);
    this.recv.advance();
    return { opcode, payload, ok };
  }
  /** expected body length of the next incoming frame, from its 8-byte header */
  peekLen(wire8: Uint8Array): number {
    if (!this.enabled) return wire8[6] | (wire8[7] << 8); // plain
    const P = wire8;
    const raw = this.recv.layout === 'A' ? (P[7] | (P[4] << 8)) : (P[2] | (P[4] << 8));
    return (raw ^ this.recv.w) & 0xffff;
  }
}

export function plainWire(opcode: number, payload: Uint8Array = new Uint8Array(0)): Uint8Array {
  const b = new Uint8Array(8 + payload.length);
  b[4] = opcode & 0xff; b[5] = (opcode >>> 8) & 0xff;
  const ln = payload.length & 0xffff;
  b[6] = ln & 0xff; b[7] = (ln >>> 8) & 0xff;
  b.set(payload, 8);
  return b;
}

// handshake constants (§4)
export const SKEY_XOR = 0x45364919;
export const CKEY_XOR = 0x178177b2;

/** server->client opcode 1497, 16 bytes; dwords at +3/+7 carry the two random values */
export function makeHandshakePayload(r1: number, r2: number, filler?: Uint8Array): Uint8Array {
  const p = filler ? Uint8Array.from(filler) : new Uint8Array(16);
  wrU32(p, 3, r1); wrU32(p, 7, r2);
  return p;
}
export function keysFromHandshake(payload: Uint8Array): [number, number] {
  const r1 = rdU32(payload, 3); const r2 = rdU32(payload, 7);
  return [(r1 ^ SKEY_XOR) >>> 0, (r2 ^ CKEY_XOR) >>> 0];
}
