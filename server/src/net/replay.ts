// Replay player (r85 P2-15 + r88 FSRE v2, spec §11): FSRE blob decode → 9005
// sequence replay — spectator-side stress/debug tool. Scheduling:
//   timed (v2 rows / 9004 uploads carry per-frame time): deltas clamped to
//         [0, config.replayMaxGapMs] (§11 client adaptive throttle ceiling 2000ms)
//   fixed (v1 rows / no time): constant config.replayFrameIntervalMs
// Loop mode (stress) wraps after the last frame with the fixed interval; `stop`
// is the only exit. Frames go out via ObserverHost.broadcast9005 — same wire
// shape observers already consume; observer failure must not break the player —
// per-frame swallow + log (tapMatchFrame convention). Trigger = server startup
// env REPLAY_ROW=<id> (zero-invention: no wire op).

import { config } from '../config.ts';
import type { ObserverHost } from './observer.ts';

export interface ReplayFrame { op: number; payload: Uint8Array; time?: number; }

export class ReplayPlayer {
  private host: ObserverHost;
  private timer: NodeJS.Timeout | null = null;
  private frames: ReplayFrame[] = [];
  private gaps: number[] = [];                 // gaps[i] = delay before frame i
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

  /** 播放幀序（先 stop 舊播放）；首幀即時，其後依模式排程：
   *  timed（≥2 幀且全帶 time）＝原時間差 clamp [0, replayMaxGapMs]；
   *  fixed＝固定 intervalMs。loop=true → 播完以固定間隔回繞（壓測），stop() 才停。 */
  play(frames: ReplayFrame[], opts: { intervalMs?: number; loop?: boolean } = {}): void {
    this.stop();
    if (frames.length === 0) { this.log('no frames — nothing to play'); return; }
    this.frames = frames;
    this.idx = 0;
    this.intervalMs = opts.intervalMs ?? config.replayFrameIntervalMs;
    this.looping = opts.loop ?? false;
    const timed = frames.length >= 2 && frames.every((f) => typeof f.time === 'number');
    this.gaps = [0];
    if (timed) {
      for (let i = 1; i < frames.length; i++) {
        const raw = (frames[i].time as number) - (frames[i - 1].time as number);
        this.gaps.push(raw < 0 ? 0 : Math.min(raw, config.replayMaxGapMs));
      }
    } else {
      for (let i = 1; i < frames.length; i++) this.gaps.push(this.intervalMs);
    }
    this.log(`playing ${frames.length} frames ` +
      `${timed ? 'timed (original deltas, max ' + config.replayMaxGapMs + 'ms)' : `@${this.intervalMs}ms`}` +
      `${this.looping ? ' (loop)' : ''}`);
    this.tick();
  }

  stop(): void {
    if (this.timer) { clearTimeout(this.timer); this.timer = null; }
  }

  private tick(): void {
    if (this.idx >= this.frames.length) {
      if (!this.looping) {
        this.timer = null;
        this.log(`done (${this.frames.length} frames)`);
        return;
      }
      this.idx = 0;                              // loop wrap (wrap gap already elapsed)
    }
    const f = this.frames[this.idx++];
    try {
      this.host.broadcast9005(f.op, f.payload);
    } catch (e) {
      this.log(`frame ${this.idx - 1} (op=${f.op}) failed: ${e}`);
    }
    const delay = this.idx < this.frames.length
      ? this.gaps[this.idx]                      // delay before the NEXT frame
      : this.looping ? this.intervalMs : null;   // wrap gap / done
    if (delay === null) {
      this.timer = null;
      this.log(`done (${this.frames.length} frames)`);
      return;
    }
    this.timer = setTimeout(() => this.tick(), delay);
    this.timer.unref();
  }
}
