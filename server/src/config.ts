// 集中 config（r82 整理輪；r71 P0-4 延續）：env 單一來源＋行為常數命名——零散落硬編碼。
// env 項用 getter（呼叫時讀）：離線測試可執行期覆寫（如 RECONNECT_GRACE_MS）；常數項凍結。

const env = (k: string): string | undefined => process.env[k];

export const config = {
  // ── env 單一來源（--help 列出；server 啟動前設定） ──────────────────────────
  /** 主 TCP 埠（§13） */
  get port(): number { return Number(env('PORT') ?? 52200); },
  /** P2P UDP 埠（§10） */
  get p2pPort(): number { return Number(env('P2P_PORT') ?? this.port + 1); },
  /** 觀戰 TCP 埠（§11） */
  get observerPort(): number { return Number(env('OBSERVER_PORT') ?? this.port + 2); },
  /** SQLite 檔案 db 路徑（空＝:memory:；檔案庫僅空庫灌種子） */
  get dbPath(): string { return env('DB_PATH') ?? ''; },
  /** 逐包 debug log（net/log.ts；VERBOSE=1/true） */
  get verbose(): boolean { return env('VERBOSE') === '1' || env('VERBOSE') === 'true'; },
  /** r81 rejoin grace（ms）——ghost 逾時除名；測試可執行期覆寫 */
  get reconnectGraceMs(): number { return Number(env('RECONNECT_GRACE_MS') ?? 60_000); },
  /** r80 mirror 重算比對開關（ANTICHEAT_STRICT=0 放寬——實機對接先放寬再校準） */
  get anticheatStrict(): boolean { return env('ANTICHEAT_STRICT') !== '0'; },
  /** r85 P2-15: 啟動時重播 match_results 列 id（REPLAY_ROW=<id>；空＝不自動重播） */
  get replayRow(): number | null {
    const v = env('REPLAY_ROW');
    return v ? Number(v) : null;
  },
  /** r85 P2-15: REPLAY_LOOP=1 → 重播循環（壓測模式；stop 唯一出口＝停機） */
  get replayLoop(): boolean { return env('REPLAY_LOOP') === '1'; },

  // ── 行為常數（wire/RE 定案值；非 env） ─────────────────────────────────────
  /** 踢除幀後拆線寬限（auth 同帶二登 kick／anticheat 違規同值）——client 需可讀幀再斷 */
  kickCloseDelayMs: 50,
  /** 錯誤/違規回報 ring cap（err_reports／anticheat_reports；in-memory 與 DB 同值） */
  ringCap: 100,
  /** 比賽幀錄製／觀戰 replay buffer cap（r64/r51 同值） */
  recordCap: 1000,
  /** r83 P2-13: P2P peer 逾時（ms）——lastSeen 超過即 sweep 移除（client ALIVE 週期 20s） */
  p2pPeerTimeoutMs: 30_000,
  /** r83 P2-13: P2P 每-peer datagram 上限（/s；滑動窗，超過丟棄不除名） */
  p2pRateLimitPerSec: 240,
  /** r117: TCP 每-conn opcode 上限（/s；滑動窗同 rateWindowMs；超過丟棄該幀不踢——UDP 對稱語義）。
   *  2000 = bench ALIVE ping-pong 實測 ~1429/s 之上、fuzz 實測失控灌入（數萬/s）之下；0 = off */
  tcpRateLimitPerSec: 2_000,
  /** r114 盤點 P2: 滑動窗寬（ms）——原散落 p2p.ts allowRate 內 1000 硬編碼；r117 起 TCP/P2P 共用 */
  rateWindowMs: 1_000,
  /** r85 P2-15: replay 固定間隔（ms）——v1 列／無 time 幀之 fallback 節奏 */
  replayFrameIntervalMs: 50,
  /** r88: replay 時間表驅動模式之單帧間隔上限（ms）——§11 client 自適應節流窗上限 2000 */
  replayMaxGapMs: 2000,
  /** r165 P2-16: P2P peers Map 上限——join 在 rate 閘之前（r83 首包即註冊），spoofed
   *  unique-source flood 可在 30s sweep 窗內無界成長；超限丟棄新 peer（既有 peer
   *  不受影響、sweep 自然回收）。512＝正常同房對戰（<10 peers）之數量級之上。 */
  p2pPeerCap: 512,
  /** r165 P2-16: TCP 慢速消費者寫緩衝上限（bytes）——sock.write 後無界緩衝
   *  （kernel+userland；slow-loris 出站變體：連線後不讀＋廣播風暴）超限即拆線。
   *  1MB＝極寬鬆（正常互動單幀 <2KB）。 */
  tcpWriteBufferCap: 1 << 20,
  /** r171: 觀戰通道連接上限——observer sessions 無 ALIVE 驅逐（alive 僅管主通道）、
   *  亦無 peer sweep；開放連接洪泛＝唯一無界成長面（r165 p2pPeerCap 同族）。
   *  超限即 sock.destroy()（握手前拆線）。512＝正常觀戰（<10）之數量級之上。 */
  observerConnCap: 512,
};
