// 內層封包格式 CPacketComposer/CPacketDecomposer — 5-byte header (spec §6)
// offset 0: checksum(u8) = sum(bytes[1 .. 4+len]) & 0xFF (Seal 0xC6F4C0)
// offset 1: packetNum(u16 LE)   offset 3: len(u16 LE)   offset 5: payload
// buffer capacity 0x4000; decompose rejects len<5, checksum mismatch.

export const INNER_CAPACITY = 0x4000;

export class InnerComposer {
  private buf = new Uint8Array(INNER_CAPACITY);
  private put = 5;   // write cursor (spec: 初始 = 5)
  packetNum: number;
  constructor(packetNum: number) {
    this.packetNum = packetNum & 0xffff;
    this.buf[1] = packetNum & 0xff;
    this.buf[2] = (packetNum >>> 8) & 0xff;
  }
  putByte(v: number): this { this.buf[this.put++] = v & 0xff; return this; }
  putWord(v: number): this {
    v &= 0xffff;
    this.buf[this.put++] = v & 0xff; this.buf[this.put++] = (v >>> 8) & 0xff;
    return this;
  }
  putDword(v: number): this {
    v = v >>> 0;
    this.buf[this.put++] = v & 0xff; this.buf[this.put++] = (v >>> 8) & 0xff;
    this.buf[this.put++] = (v >>> 16) & 0xff; this.buf[this.put++] = (v >>> 24) & 0xff;
    return this;
  }
  putFloat(v: number): this {
    const b = new DataView(new ArrayBuffer(4)); b.setFloat32(0, v, true);
    this.buf[this.put++] = b.getUint8(0); this.buf[this.put++] = b.getUint8(1);
    this.buf[this.put++] = b.getUint8(2); this.buf[this.put++] = b.getUint8(3);
    return this;
  }
  putBlob(data: Uint8Array): this { this.buf.set(data, this.put); this.put += data.length; return this; }
  /** Seal = sub_C6F4C0: 填 len、重算 checksum */
  seal(): Uint8Array {
    const len = this.put - 5;
    if (len < 0 || len > INNER_CAPACITY - 5) throw new Error(`inner len out of range: ${len}`);
    this.buf[3] = len & 0xff; this.buf[4] = (len >>> 8) & 0xff;
    let sum = 0;
    for (let i = 1; i <= 4 + len; i++) sum = (sum + this.buf[i]) & 0xff;
    this.buf[0] = sum;
    return this.buf.slice(0, 5 + len);
  }
}

export interface InnerDecoded { packetNum: number; payload: Uint8Array; }

export function innerDecompose(wire: Uint8Array): InnerDecoded | null {
  if (wire.length < 5) return null;                       // 解封時總長<5 -> 拒絕
  const len = wire[3] | (wire[4] << 8);
  if (len > 0x4000 - 5 || 5 + len > wire.length) return null;  // len=payload 長度，合法範圍 [0, 0x4000-5]
  let sum = 0;
  for (let i = 1; i <= 4 + len; i++) sum = (sum + wire[i]) & 0xff;  // bytes[1 .. 4+len]
  if (sum !== wire[0]) return null;                       // 驗 checksum (Decompose 0xC6EF10)
  const packetNum = wire[1] | (wire[2] << 8);
  return { packetNum, payload: wire.slice(5, 5 + len) };
}

/** cursor-based reader over a decomposed payload (讀取游標初值 = 5 慣例 => payload 從 0 起) */
export class InnerReader {
  private dv: DataView;
  private off = 0;
  payload: Uint8Array;
  constructor(payload: Uint8Array) {
    this.payload = payload;
    this.dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  }
  get remaining(): number { return this.payload.length - this.off; }
  byte(): number { return this.payload[this.off++]; }
  word(): number { const v = this.dv.getUint16(this.off, true); this.off += 2; return v; }
  dword(): number { const v = this.dv.getUint32(this.off, true); this.off += 4; return v; }
  float(): number { const v = this.dv.getFloat32(this.off, true); this.off += 4; return v; }
  blob(n: number): Uint8Array { const out = this.payload.slice(this.off, this.off + n); this.off += n; return out; }
}
