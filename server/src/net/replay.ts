// Replay player (r85 P2-15, spec §11): FSRE blob decode → 9005 sequence replay —
// spectator-side stress/debug tool. The FSRE container (r64) has no per-frame time
// field, so pacing is a constant interval (config.replayFrameIntervalMs); `loop`
// supports soak/stress runs. Frames go out via ObserverHost.broadcast9005 —
// same wire shape observers already consume; observer failure must not break
// the player — per-frame swallow + log (tapMatchFrame convention).
// Trigger = server startup env REPLAY_ROW=<id> (zero-invention: no wire op).

import { config } from '../config.ts';
import type { ObserverHost } from './observer.ts';

export interface ReplayFrame { op: number; payload: Uint8Array; }

export class ReplayPlayer {
  private host: ObserverHost;
  private timer: NodeJS.Timeout | null = null;
  private frames: ReplayFrame[] = [];
  private idx = 0;
  private intervalMs: number;
  private looping = false;
  private log: (m: string) => void;

  constructor(host: ObserverHost, log: (m: string) => void = () => {}) {
    this.host = host;
    this.intervalMs = config.replayFrameIntervalMs;
    this.log = (m: string) => log(`[replay] ${m}`);
  }

  /** playing 中；progress = [已送出幀數, 總幀數]（非播放 → null） */
  get playing(): boolean { return this.timer !== null; }
  get progress(): { sent: number; total: number } | null {
    return this.timer ? { sent: this.idx, total: this.frames.length } : null;
  }

  /** 播放幀序（先 stop 舊播放）；首幀即時、其後每 intervalMs 一幀。
   *  loop=true → 播完從頭循環（壓測用），stop() 才停。 */
  play(frames: ReplayFrame[], opts: { intervalMs?: number; loop?: boolean } = {}): void {
    this.stop();
    if (frames.length === 0) { this.log('no frames — nothing to play'); return; }
    this.frames = frames;
    this.idx = 0;
    this.intervalMs = opts.intervalMs ?? config.replayFrameIntervalMs;
    this.looping = opts.loop ?? false;
    this.log(`playing ${frames.length} frames @${this.intervalMs}ms${this.looping ? ' (loop)' : ''}`);
    this.tick();
  }

  stop(): void {
    if (this.timer) { clearTimeout(this.timer); this.timer = null; }
  }

  private tick(): void {
    const f = this.frames[this.idx++];
    try {
      this.host.broadcast9005(f.op, f.payload);
    } catch (e) {
      this.log(`frame ${this.idx - 1} (op=${f.op}) failed: ${e}`);
    }
    if (this.idx < this.frames.length) {
      this.timer = setTimeout(() => this.tick(), this.intervalMs);
      this.timer.unref();
    } else if (this.looping) {
      this.idx = 0;
      this.timer = setTimeout(() => this.tick(), this.intervalMs);
      this.timer.unref();
    } else {
      this.timer = null;
      this.log(`done (${this.frames.length} frames)`);
    }
  }
}
