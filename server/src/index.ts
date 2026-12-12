// MVP entry point (spec §13). Zero-dependency; run with:
//   node --experimental-strip-types server/src/index.ts
// (Bun: `bun server/src/index.ts` — swap nodeAdapter for Bun.listen per §13.5.)

import { createServer, type Socket } from 'node:net';
import { P2pHost } from './net/p2p.ts';
import { ObserverHost } from './net/observer.ts';
import { ReplayPlayer } from './net/replay.ts';
import { TcpSession } from './transport/tcpSession.ts';
import { Router } from './handlers/router.ts';
import { AliveManager } from './net/alive.ts';
import { RoomManager } from './state/rooms.ts';
import { store } from './state/store.ts';
import { roomHandlers } from './handlers/lobby.ts';
import { handleDisconnect } from './handlers/rejoin.ts';
import { config } from './config.ts';
import { dropAuthSession } from './handlers/auth.ts';
import { miscHandlers } from './handlers/misc.ts';
import { tournamentHandlers } from './handlers/tournament.ts';
import { dbg, info, warn } from './net/log.ts';

// r71 P0-4: config 化——env 單一來源（--help 列出）
if (process.argv.includes('--help')) {
  console.log('FreeStyle MVP server\n' +
    '  PORT           main TCP port   (default 52200)\n' +
    '  P2P_PORT       P2P UDP port    (default PORT+1)\n' +
    '  OBSERVER_PORT  observer TCP    (default PORT+2)\n' +
    '  DB_PATH        SQLite file db  (default: :memory:; file db seeds only when empty)\n' +
    '  VERBOSE=1      per-packet debug logs (default: lifecycle/audit only)\n' +
    `  RECONNECT_GRACE_MS  r81 ghost grace (default ${config.reconnectGraceMs}; 0 = sweep on next tick)\n` +
    '  ANTICHEAT_STRICT=0  r80 hash-mirror recompute off (default on)\n' +
    '  REPLAY_ROW=<id>     r85 replay match_results row as 9005 sequence at startup\n' +
    '  REPLAY_LOOP=1      r85 loop the replay (stress mode)');
  process.exit(0);
}
const { port: PORT, p2pPort: P2P_PORT, observerPort: OBS_PORT, dbPath: DB_PATH } = config;

const sessions = new Set<TcpSession>();
const alive = new AliveManager(sessions, (s) => s.terminate(), (m) => info(`[alive] ${m}`));
alive.start();

// 觀戰通道（§11）：第二 TCP＋同握手；比賽 broadcast 鏡像成 9005 串流（r51）
const observer = new ObserverHost(OBS_PORT, (m) => dbg(m));
const roomMgr = new RoomManager((s, opcode, payload) => s.send(opcode, payload));
// r64: 8499 比賽結束 → match_results（replay_blob = FSRE 容器；§13.4/schema v3 該表首次啟用）
roomMgr.onMatchEnd = ({ roomKey, mode, a, b, frames }) => {
  const id = store.recordMatchResult(roomKey, mode, a, b, frames);
  info(`[store] match #${id} room=${roomKey} mode=${mode} ${a}:${b} frames=${frames.length}`);
};
roomMgr.onMatchFrame = (op, p) => observer.tapMatchFrame(op, p);
const router = new Router().register(roomHandlers(roomMgr, sessions)).register(miscHandlers())
  .register(tournamentHandlers((s) => roomMgr.metaOf(s).userName ?? ''));
// r71 P0-1: store 模式顯示（DB_PATH 檔案 db / :memory:）＋P0-2 ALIVE touch 接線
info(`[store] ${DB_PATH ? `file db: ${DB_PATH}` : ':memory: (set DB_PATH for persistence)'}`);
router.onAliveTouch = (s2: TcpSession) => { if (s2._sessionId) store.touchSession(s2._sessionId); };


const server = createServer((sock: Socket) => {
  const session = new TcpSession(
    (data) => {
      sock.write(Buffer.from(data));
      // r165 P2-16: 慢速消費者防禦——sock.write 後無界緩衝（kernel+userland），
      // 廣播風暴＋不讀 client 超限即拆線（log 警示）。
      if (sock.writableLength > config.tcpWriteBufferCap) {
        console.warn(`[server] slow consumer ${sock.remoteAddress}:${sock.remotePort} `
          + `buffered=${sock.writableLength}B > ${config.tcpWriteBufferCap} -> destroy`);
        sock.destroy();
      }
    },
    () => sock.destroy(),
    router.dispatch,
    (m) => dbg(`[session ${sock.remoteAddress}:${sock.remotePort}] ${m}`),
  );
  session._ip = sock.remoteAddress ?? '';   // r115: 原 destroy 覆寫＝冗餘（constructor 已注入同一 sock.destroy）
  sessions.add(session);
  sock.on('data', (buf: Buffer) => session.onData(new Uint8Array(buf)));
  sock.on('error', () => {});
  sock.on('close', () => {
    sessions.delete(session);
    dropAuthSession(session);                 // r61: 重連族註冊表解除（同帳二登 kick 用）
    if (session._sessionId) store.closeSession(session._sessionId);  // r71 P0-2
    handleDisconnect(roomMgr, sessions, session); // r81 P2-12: 斷線分流（playing=ghost 保留席位；其餘=離場清房）
  });
  dbg(`[server] connection from ${sock.remoteAddress}:${sock.remotePort}`);
}).listen(PORT, '0.0.0.0', () => info(`[server] MVP listening on 0.0.0.0:${PORT}`));

// r172: 主 listener fail-fast（r112 P2P 同語義）——EADDRINUSE/無效埠＝組態錯誤，
// 不得以 uncaughtException 形式崩潰（訊息不可觀測；X3/X4 契約＝快速 exit!=0 非靜默）。
server.on('error', (e: Error) => {
  console.error(`[server] listen failed on ${PORT}: ${e.message} -> exit(1)`);
  process.exit(1);
});

// P2P UDP host（§10；item 17）：wire=[0xD1][inner]，20005 ALIVE＋轉發模板＋足球權威（ENet shim 待實機錄製）
const p2p = new P2pHost(P2P_PORT);
p2p.start();
info(`[server] P2P UDP host on 0.0.0.0:${P2P_PORT}`);

// 觀戰 TCP host（§11；r51）：同握手＋9000 族；比賽中 frames 鏡像 9005
observer.start();
info(`[server] Observer TCP host on 0.0.0.0:${OBS_PORT}`);
// r84 P2-14: 9004 上傳落庫——session close 時 buffer 非空 → match_results（roomKey 由
// 8304 內層 matchKeys[0] 抽出；mode/scores 不可得＝0；與 8499 host 回報落庫並存）
observer.onReplay = ({ roomKey, chunks }) => {
  const id = store.recordMatchResult(roomKey ?? 0, 0, 0, 0,
    chunks.map((c) => ({ op: c.op, payload: c.payload, time: c.time })));
  info(`[store] observer replay #${id} room=${roomKey ?? '?'} frames=${chunks.length}`);
};

// r85 P2-15: replay 回放器——REPLAY_ROW=<id> 啟動時把 match_results 列以 9005 序重播
// 給當前觀戰者（壓測/偵錯工具；FSRE 無每幀時間 → 固定間隔 config.replayFrameIntervalMs）
const replayer = new ReplayPlayer(observer, (m) => info(m));
{
  const rowId = config.replayRow;
  if (rowId != null) {
    const row = store.matchResult(rowId);
    if (row) replayer.play(row.frames, { loop: config.replayLoop });
    else info(`[replay] REPLAY_ROW=${rowId} not found in match_results — skip`);
  }
}

// r71 P0-3: graceful shutdown——停 listener/alive、關 db（SIGTERM/SIGINT）
// r114 盤點 P2: 重入守衛——SIGTERM 後再收 SIGINT/雙 SIGTERM 不重跑（原全靠
// try/catch 吞二次錯誤＋log 雙印＋exit 前邏輯重跑）。
let shuttingDown = false;
function shutdown(): void {
  if (shuttingDown) return;
  shuttingDown = true;
  info('[server] shutting down...');
  try { alive.stop(); } catch { /* already stopped */ }
  try { server.close(); } catch { /* not listening */ }
  try { observer.stop(); } catch { /* noop */ }
  try { p2p.stop(); } catch { /* noop */ }
  try { replayer.stop(); } catch { /* not playing */ }   // r172: 回放 timer 收尾（unref 已不阻 exit——整齊起見）
  // r111: socket 'close' hooks never fire on process.exit——持連 session 的 DB row
  // 若不在此收尾將永遠 state='online'（重啟後 stale 行）。逐 session 落庫後再關 db。
  for (const s of sessions) {
    try { if (s._sessionId) store.closeSession(s._sessionId); } catch { /* noop */ }
  }
  try { store.close(); } catch (e) { warn(`[server] store.close failed: ${e}`); }   // r121: 失敗不得靜默（exit 0 契約不變，但須可觀測）
  process.exit(0);
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
