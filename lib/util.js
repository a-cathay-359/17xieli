const crypto = require("crypto");

const SUBJECTS = [
  { key: "chinese", name: "语文" },
  { key: "math", name: "数学" },
  { key: "english", name: "英语" },
  { key: "physics", name: "物理" }
];
const SUBJECT_KEYS = SUBJECTS.map(s => s.key);

/* ---------------- 周次 ----------------
   切点：UTC 周日 16:00（= 北京时间周一 00:00）。
   返回这一周“周一”的日期，形如 2026-12-07。
   全部用 UTC 计算，不受服务器时区影响。 */
// UTC+8 的周一 00:00，等价于 UTC 周日 16:00。先把时刻平移到东八区，
// 再按 UTC 字段取那一周的周一，全程不受服务器时区/夏令时影响。
const WEEK_SHIFT_MS = 8 * 3600 * 1000;

function weekKey(ts = Date.now()) {
  const d = new Date(ts + WEEK_SHIFT_MS);
  const dow = (d.getUTCDay() + 6) % 7; // 周一 = 0
  d.setUTCDate(d.getUTCDate() - dow);
  return d.toISOString().slice(0, 10);
}

function shiftWeek(key, n) {
  const d = new Date(key + "T00:00:00Z");
  d.setUTCDate(d.getUTCDate() + n * 7);
  return d.toISOString().slice(0, 10);
}

function weekRange(key) {
  return [key, shiftWeek(key, 1)];
}

// 允许编辑的周：本周 + 上周
function editableWeeks() {
  const w = weekKey();
  return [w, shiftWeek(w, -1)];
}

function isWeekKey(s) {
  return typeof s === "string" && /^\d{4}-\d{2}-\d{2}$/.test(s) && !isNaN(Date.parse(s + "T00:00:00Z"));
}

/* ---------------- 口令 ---------------- */
// scrypt 哈希，格式 s1$盐$哈希。不存明文。
function hashPassword(pw) {
  const salt = crypto.randomBytes(16).toString("hex");
  const h = crypto.scryptSync(String(pw), salt, 32).toString("hex");
  return `s1$${salt}$${h}`;
}

function verifyPassword(pw, stored) {
  const parts = String(stored || "").split("$");
  if (parts.length !== 3 || parts[0] !== "s1") return false;
  const [, salt, h] = parts;
  const calc = crypto.scryptSync(String(pw), salt, 32).toString("hex");
  const a = Buffer.from(calc, "hex");
  const b = Buffer.from(h, "hex");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

// 去掉容易抄错的 0 O 1 I L，学生手抄不会出错
const ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";

function randomPassword(len = 8) {
  const bytes = crypto.randomBytes(len);
  let out = "";
  for (let i = 0; i < len; i++) out += ALPHABET[bytes[i] % ALPHABET.length];
  return out;
}

// 显示用：分两段，方便抄写  K7QM-3XPR
function prettyPassword(pw) {
  if (!pw) return "";
  const mid = Math.ceil(pw.length / 2);
  return pw.slice(0, mid) + "-" + pw.slice(mid);
}

function randomToken() {
  return crypto.randomBytes(32).toString("hex");
}

/* ---------------- 数据清洗 ---------------- */
function sanitizePayload(input) {
  const src = input || {};
  const out = {};
  SUBJECT_KEYS.forEach(k => {
    const s = src[k] || {};
    const items = Array.isArray(s.items)
      ? s.items
          .slice(0, 20)
          .map(it => ({
            text: String((it && it.text) || "").replace(/\s+/g, " ").trim().slice(0, 120),
            done: !!(it && it.done)
          }))
          .filter(it => it.text)
      : [];
    out[k] = {
      focus: !!s.focus,
      items,
      note: String(s.note || "").replace(/\r/g, "").trim().slice(0, 200)
    };
  });
  return out;
}

function emptyPayload() {
  const out = {};
  SUBJECT_KEYS.forEach(k => (out[k] = { focus: false, items: [], note: "" }));
  return out;
}

function statsOf(payload) {
  const res = { total: 0, done: 0, focus: 0, per: {} };
  SUBJECT_KEYS.forEach(k => {
    const s = (payload && payload[k]) || {};
    const items = Array.isArray(s.items) ? s.items : [];
    const done = items.filter(i => i.done).length;
    res.per[k] = { total: items.length, done, focus: !!s.focus };
    res.total += items.length;
    res.done += done;
    if (s.focus) res.focus++;
  });
  return res;
}

function hasContent(payload) {
  if (!payload) return false;
  return SUBJECT_KEYS.some(k => {
    const s = payload[k] || {};
    return (Array.isArray(s.items) && s.items.length > 0) || String(s.note || "").trim() !== "";
  });
}

/* ---------------- 其它 ---------------- */
function csvCell(v) {
  return `"${String(v == null ? "" : v).replace(/"/g, '""')}"`;
}

function fmtTime(ts) {
  if (!ts) return "";
  const d = new Date(ts);
  const p = n => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

// 学生抄密码时会带“-”，也会大小写混着输，这里做一次宽松比对
function normalizePassword(pw) {
  return String(pw || "").replace(/[^0-9a-zA-Z]/g, "").toUpperCase();
}

function checkPassword(input, stored) {
  if (verifyPassword(input, stored)) return true;
  const norm = normalizePassword(input);
  if (!norm) return false;
  return norm !== input && verifyPassword(norm, stored);
}

module.exports = {
  checkPassword,
  normalizePassword,
  SUBJECTS,
  SUBJECT_KEYS,
  weekKey,
  shiftWeek,
  weekRange,
  editableWeeks,
  isWeekKey,
  hashPassword,
  verifyPassword,
  randomPassword,
  prettyPassword,
  randomToken,
  sanitizePayload,
  emptyPayload,
  statsOf,
  hasContent,
  csvCell,
  fmtTime
};