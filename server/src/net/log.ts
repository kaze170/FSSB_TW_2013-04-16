// P0-5 log 分級（ROADMAP #5；零相依）。tag 已內嵌於訊息字串（`[tag] ...` 既有慣例），
// 本模組只管分級：
//   info(msg)   生命週期/稽核——listen、login/kick、match 落庫、shutdown；預設輸出
//   dbg(msg)    逐包/逐幀噪音——VERBOSE=1（或 true）才輸出
//   warn/error  恒輸出（stderr）

const VERBOSE = process.env.VERBOSE === '1' || process.env.VERBOSE === 'true';

/** 逐包/逐幀記錄（VERBOSE=1 才輸出）。 */
export function dbg(msg: string): void { if (VERBOSE) console.log(msg); }

/** 生命週期/稽核記錄（預設輸出）。 */
export function info(msg: string): void { console.log(msg); }

/** 警告（恒輸出，stderr）。 */
export function warn(msg: string): void { console.error(`[warn] ${msg}`); }

/** 錯誤（恒輸出，stderr）。 */
export function error(msg: string): void { console.error(`[error] ${msg}`); }
