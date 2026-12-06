// 8-byte frame assembly/parsing over a byte stream + ring buffer (spec §5).
// recv_seq mismatch -> caller must destroy the socket (§13.5).

const RING_SIZE = 0x8000; // 32768; full -> stop reading (client semantics)

export class RingBuffer {
  private buf = new Uint8Array(RING_SIZE);
  private readOff = 0;
  private writeOff = 0;
  get length(): number { return (this.writeOff - this.readOff) & 0x7fff; }
  get full(): boolean { return this.length === 0x7fff; }
  write(data: Uint8Array): boolean {
    if (this.full || this.length + data.length > 0x7fff) return false;
    for (const byte of data) {
      this.buf[this.writeOff] = byte;
      this.writeOff = (this.writeOff + 1) & 0x7fff;
    }
    return true;
  }
  /** peek up to n bytes without consuming; returns null if fewer than n available */
  peek(n: number): Uint8Array | null {
    if (this.length < n) return null;
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) out[i] = this.buf[(this.readOff + i) & 0x7fff];
    return out;
  }
  /** consume exactly n bytes (caller must have peeked them already) */
  skip(n: number): void {
    if (this.length < n) throw new Error(`ring underflow: ${this.length} < ${n}`);
    this.readOff = (this.readOff + n) & 0x7fff;
  }
}

export type FrameHandler = (wire: Uint8Array) => void;

/**
 * Streams bytes into whole wire frames. peekLen(head8) must return the body
 * length implied by the first 8 bytes (plain: LE16@6; encrypted: Endpoint.peekLen).
 * Frame = head(8) + body(len). Zero-length bodies complete immediately.
 */
export class TcpFramer {
  private ring = new RingBuffer();
  private expectBody = -1;
  private head = new Uint8Array(8);
  private peekLen: (head8: Uint8Array) => number;
  private onFrame: FrameHandler;
  constructor(peekLen: (head8: Uint8Array) => number, onFrame: FrameHandler) {
    this.peekLen = peekLen;
    this.onFrame = onFrame;
  }
  feed(chunk: Uint8Array): boolean { // false => ring full, caller must pause/destroy
    // r131: 單次 socket 讀取可 > ring 容量（負載下 kernel backlog → 64KB 讀塊實證：
    // 160KB pipeline blast → ring full → destroy → 客端 BrokenPipe；r117 flood soak
    // verify 暫態即此 bug）。合法 pipeline 帧不得因**讀塊大小**被拆——切塊進環、
    // 逐塊 drain。真語義保留：累積中部分帧逼近容量（單帧 > ring）仍回 false。
    let off = 0;
    while (off < chunk.length) {
      const n = Math.min(chunk.length - off, 16384);
      if (!this.ring.write(chunk.subarray(off, off + n))) return false;
      this.drain();
      off += n;
    }
    return true;
  }
  private drain(): void {
    for (;;) {
      if (this.expectBody < 0) {
        const head = this.ring.peek(8);
        if (!head) return;
        this.head.set(head);
        this.expectBody = this.peekLen(head) & 0xffff;
      }
      if (this.ring.length < 8 + this.expectBody) return;
      this.ring.skip(8);
      const wire = new Uint8Array(8 + this.expectBody);
      wire.set(this.head, 0);
      if (this.expectBody > 0) {
        const body = this.ring.peek(this.expectBody)!;
        wire.set(body, 8);
        this.ring.skip(this.expectBody);
      }
      this.expectBody = -1;
      this.onFrame(wire);
    }
  }
}
