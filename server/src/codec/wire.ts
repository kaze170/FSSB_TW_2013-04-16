// Wire primitives shared by all builders/parsers（§6 inner payload 慣例；r74 整理集中——
// 此前 9 個 handler 檔各自複製同形 helper，現為唯一定義點）。全部 little-endian。
// 語義以 MD 為準；builder 逐欄使用，byte 級斷言由 offline suites 把關。

/** u8（&0xff 正規化）。 */
export function u8(v: number): Uint8Array { return Uint8Array.of(v & 0xff); }

/** u16 little-endian。 */
export function u16le(v: number): Uint8Array {
  const v16 = v & 0xffff;
  return Uint8Array.of(v16 & 0xff, (v16 >>> 8) & 0xff);
}

/** u32 little-endian（>>>0 正規化；i32 欄 wire 同形，用 i32le 標註語義）。 */
export function u32le(v: number): Uint8Array {
  v = v >>> 0;
  const b = new Uint8Array(4);
  b[0] = v & 0xff; b[1] = (v >>> 8) & 0xff; b[2] = (v >>> 16) & 0xff; b[3] = (v >>> 24) & 0xff;
  return b;
}

/** i32 別名（wire 同 u32；僅為 builder 可讀性）。 */
export function i32le(v: number): Uint8Array { return u32le(v); }

/** JS string → UTF-8 寫入定寬 char[N]（byte 安全截斷，其餘保持 \0）。 */
export function strField(v: string, n: number): Uint8Array {
  const b = new Uint8Array(n);
  b.set(new TextEncoder().encode(v).subarray(0, n));
  return b;
}

/** 定寬 asciiz → JS string（首 \0 截斷；n 缺省＝讀到封包尾）。 */
export function cstr(p: Uint8Array, off = 0, n = p.length - off): string {
  let e = off;
  const end = Math.min(off + n, p.length);
  while (e < end && p[e] !== 0) e++;
  return new TextDecoder().decode(p.subarray(off, e));
}

/** chunks 串接為單一 payload。 */
export function concat(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((s, c) => s + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.length; }
  return out;
}
