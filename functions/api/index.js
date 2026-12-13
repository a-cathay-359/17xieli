/**
 * 初二 · 每周提升记录 —— 后端服务
 * 只依赖 express + pg，没有框架、没有 ORM，全部逻辑在这一个文件里。
 *
 * 启动：CLOUDBASE_API_KEY=... node index.js
 * 本地开发：SERVE_STATIC=1 node index.js  （会同时把 public/ 里的网页发出来）
 */

const path = require("path");
const express = require("express");

const U = require("./lib/util");

const PORT = Number(process.env.PORT || 8080);
const SERVE_STATIC = process.env.SERVE_STATIC === "1";
const CLOUDBASE_API_KEY = process.env.CLOUDBASE_API_KEY || "";
const RDB_URL = process.env.RDB_URL || `https://${process.env.TCB_ENV || ""}.api.tcloudbasegateway.com/v1/rdb/rest`;
const ADMIN_NOS = (process.env.ADMIN_NOS || "281740,281724").split(",").map(s => s.trim()).filter(Boolean);
const SESSION_DAYS = 400;                       // 登录态有效期（浏览器还会再截断一次）
const COOKIE_MAX_AGE = SESSION_DAYS * 86400;    // 秒

if (!CLOUDBASE_API_KEY) {
  console.error("[启动失败] 没有设置环境变量 CLOUDBASE_API_KEY");
}

/* 数据访问：走 CloudBase 网关的 rdb(PostgREST) 接口，
   用数据库里的 appq(q, args) 函数执行参数化 SQL，
   对上层保持和 pg 的 pool.query(text, values) 完全一致的形状。 */
async function query(text, values) {
  const res = await fetch(`${RDB_URL}/rpc/appq`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${CLOUDBASE_API_KEY}` },
    body: JSON.stringify({ q: String(text), args: values || [] })
  });
  const raw = await res.text();
  let body = null;
  try { body = JSON.parse(raw); } catch (e) { body = null; }
  if (!res.ok || (body && body.code)) {
    const msg = (body && (body.message || body.code)) || raw.slice(0, 200);
    throw new Error(`SQL 执行失败：${msg}`);
  }
  return { rows: Array.isArray(body) ? body : [], rowCount: Array.isArray(body) ? body.length : 0 };
}

const pool = { query, end: async () => {}, on: () => {} };

const app = express();
app.set("trust proxy", true);
app.use(express.json({ limit: "256kb" }));

// 前端托管在静态站（和接口不同域名），需要跨域 + 允许带 cookie
const ALLOW_ORIGINS = (process.env.ALLOW_ORIGINS || "").split(",").map(s => s.trim()).filter(Boolean);
const CROSS_SITE = process.env.CROSS_SITE_COOKIE === "1";

app.use((req, res, next) => {
  // CORS 头由 CloudBase 网关统一加（vary: Origin，自动回显来源），
  // 这里再写一遍会变成重复值导致浏览器拒绝，只处理预检。
  if (req.method === "OPTIONS") return res.status(204).end();
  next();
});
/* ==================== 小工具 ==================== */

function parseCookies(header) {
  const out = {};
  String(header || "").split(";").forEach(p => {
    const i = p.indexOf("=");
    if (i > 0) {
      const k = p.slice(0, i).trim();
      try { out[k] = decodeURIComponent(p.slice(i + 1).trim()); } catch (e) { out[k] = p.slice(i + 1).trim(); }
    }
  });
  return out;
}

// 跨站场景（Safari 拦第三方 cookie）用 Authorization 头兜底
function bearer(req) {
  const h = String(req.headers.authorization || "");
  const m = h.match(/^Bearer\s+([A-Za-z0-9]+)$/i);
  return m ? m[1] : "";
}

function isHttps(req) {
  return req.secure || String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim() === "https";
}

function sessionCookie(token, req) {
  const parts = [`sid=${token}`, "Path=/", "HttpOnly",
                 CROSS_SITE ? "SameSite=None" : "SameSite=Lax", `Max-Age=${COOKIE_MAX_AGE}`];
  if (CROSS_SITE || isHttps(req)) parts.push("Secure");
  return parts.join("; ");
}

function clearCookie() {
  return `sid=; Path=/; HttpOnly; SameSite=${CROSS_SITE ? "None" : "Lax"}; Max-Age=0${CROSS_SITE ? "; Secure" : ""}`;
}

async function logAction(actor, action, opts = {}) {
  try {
    await pool.query(
      `insert into audit_log(actor_id, actor_label, action, target_id, week_key, detail)
       values ($1,$2,$3,$4,$5,$6)`,
      [actor ? actor.id : null, actor ? actor.name : "anonymous", action,
       opts.targetId || null, opts.week || null, opts.detail ? JSON.stringify(opts.detail) : null]
    );
  } catch (e) {
    console.error("[audit] 写日志失败：", e.message);
  }
}

/* ==================== 登录失败限流 ==================== */
const failMap = new Map(); // key -> {count, until}

function failKey(req, login) {
  return (req.ip || "?") + "|" + String(login || "").toLowerCase();
}
const MAX_TRIES = 5;
const LOCK_MS = 10 * 60 * 1000;

// 返回还剩多少毫秒解锁；0 表示没锁
function lockRemaining(key) {
  const rec = failMap.get(key);
  if (!rec) return 0;
  if (rec.until && rec.until > Date.now()) return rec.until - Date.now();
  if (rec.until && rec.until <= Date.now()) { failMap.delete(key); return 0; }
  return 0;
}
function isLocked(key) { return lockRemaining(key) > 0; }

// 记一次失败，返回还能试几次（0 表示已锁）
function noteFail(key) {
  const rec = failMap.get(key) || { count: 0, until: 0 };
  rec.count++;
  if (rec.count >= MAX_TRIES) {
    rec.until = Date.now() + LOCK_MS;
    rec.count = 0;
    failMap.set(key, rec);
    return 0;
  }
  failMap.set(key, rec);
  return MAX_TRIES - rec.count;
}
function noteSuccess(key) { failMap.delete(key); }

/* ==================== 身份 ==================== */

async function currentUser(req) {
  const token = parseCookies(req.headers.cookie).sid || bearer(req);
  if (!token) return null;
  const { rows } = await pool.query(
    `select s.token, s.expires_at, s.admin_as,
            u.id, u.no, u.name, u.role, u.must_change
       from sessions s join users u on u.id = s.user_id
      where s.token = $1`,
    [token]
  );
  if (!rows.length) return null;
  const r = rows[0];
  if (new Date(r.expires_at).getTime() < Date.now()) {
    await pool.query("delete from sessions where token = $1", [token]);
    return null;
  }
  // 滑动续期：只要还在用，就一直不掉线
  const left = new Date(r.expires_at).getTime() - Date.now();
  if (left < 300 * 864e5) {
    await pool.query(`update sessions set expires_at = now() + interval '${SESSION_DAYS} days' where token = $1`, [token]);
  }
  let adminAs = null;
  if (r.admin_as) {
    const a = await pool.query("select id, no, name from users where id = $1", [r.admin_as]);
    if (a.rows.length) adminAs = { id: a.rows[0].id, no: a.rows[0].no, name: a.rows[0].name };
  }
  return {
    id: r.id, no: r.no, name: r.name, role: r.role,
    mustChange: r.must_change, token: r.token, adminAs
  };
}

const isTeacher = me => !!me && me.role === "teacher";
const isAdmin = me => !!me && !!me.adminAs;
const isStaff = me => isTeacher(me) || isAdmin(me);

function meDto(me) {
  return {
    no: me.no,
    name: me.name,
    role: me.role,
    isTeacher: isTeacher(me),
    isAdmin: isAdmin(me),
    adminAs: me.adminAs ? { no: me.adminAs.no, name: me.adminAs.name } : null,
    mustChange: !!me.mustChange,
    displayName: isAdmin(me) ? me.adminAs.name : me.name
  };
}

async function requireUser(req, res, next) {
  try {
    const me = await currentUser(req);
    if (!me) return res.status(401).json({ ok: false, error: "未登录" });
    req.me = me;
    next();
  } catch (e) { next(e); }
}
function requireStaff(req, res, next) {
  if (!isStaff(req.me)) return res.status(403).json({ ok: false, error: "没有权限" });
  next();
}

/* ==================== 登录 ==================== */

// 旧版共享管理员口令（现已不用，保留以便兼容历史数据）
async function getAdminHash() {
  const { rows } = await pool.query("select value from settings where key = 'admin_code_hash'");
  return rows.length ? rows[0].value : null;
}

// 学号或姓名登录
app.post("/api/login", async (req, res, next) => {
  try {
    const login = String((req.body && req.body.login) || "").trim();
    const password = String((req.body && req.body.password) || "");
    if (!password) return res.status(400).json({ ok: false, error: "请填写密码" });

    const key = failKey(req, login);
    const waitMs = lockRemaining(key);
    if (waitMs > 0) {
      return res.status(429).json({
        ok: false, locked: true,
        error: `连续输错 ${MAX_TRIES} 次，请 ${Math.ceil(waitMs / 60000)} 分钟后再试`
      });
    }

    // 2) 学生 / 老师（这时才必须有登录名）
    if (!login) return res.status(400).json({ ok: false, error: "请填写学号或姓名" });
    const q = await pool.query(
      `select id, no, name, role, password_hash, must_change
         from users
        where active = true
          and (
            (role = 'student' and (no = $1 or name = $1))
            or (role = 'teacher' and (name = $1 or $1 = 'teacher'))
          )
        order by (no = $1) desc, id
        limit 2`,
      [login]
    );
    if (!q.rows.length) {
      const left0 = noteFail(key);
      return res.status(404).json({
        ok: false, notFound: true,
        error: left0 > 0 ? "没有这个学号或姓名，检查一下再填" : `连续输错 ${MAX_TRIES} 次，请 10 分钟后再试`,
        locked: left0 === 0
      });
    }
    if (q.rows.length > 1 && q.rows[0].no !== login) {
      return res.status(409).json({ ok: false, error: "班里有同名同学，请改用学号登录" });
    }
    const user = q.rows[0];
    if (!U.checkPassword(password, user.password_hash)) {
      const left = noteFail(key);
      return res.status(401).json({
        ok: false,
        locked: left === 0,
        error: left > 0 ? `密码不对，还能再试 ${left} 次` : `连续输错 ${MAX_TRIES} 次，请 10 分钟后再试`
      });
    }

    noteSuccess(key);
    const token = U.randomToken();
    await pool.query(
      `insert into sessions(token, user_id, expires_at) values ($1,$2, now() + interval '${SESSION_DAYS} days')`,
      [token, user.id]
    );
    res.setHeader("Set-Cookie", sessionCookie(token, req));
    const me = await currentUser(reqWithCookie(req, token));
    await logAction(me, "login", { detail: { login } });
    res.json({ ok: true, me: meDto(me), token });
  } catch (e) { next(e); }
});

// currentUser 是从请求头读 cookie 的，登录时还没写回去，这里伪造一个
function reqWithCookie(req, token) {
  return { headers: { ...req.headers, cookie: `sid=${token}` } };
}

// 管理员模式：登录普通账号后，连点 9 次标题 → 重新验证一次自己的密码
const ADMIN_ENTRY_NOS = (process.env.ADMIN_ENTRY_NOS || "281740").split(",").map(s => s.trim()).filter(Boolean);

function canEnterAdmin(me) {
  return !!me && !!me.no && ADMIN_ENTRY_NOS.includes(String(me.no));
}

app.post("/api/admin/enter", requireUser, async (req, res, next) => {
  try {
    // 不在白名单里的人：什么都不说，当作不存在
    if (!canEnterAdmin(req.me)) return res.status(404).json({ ok: false, error: "404" });

    const password = String((req.body && req.body.password) || "");
    // 只探路不验证密码：告诉前端"可以弹密码框了"
    if (!password) return res.json({ ok: true, needPassword: true });

    const key = failKey(req, req.me.no + ":admin-enter");
    const waitMs = lockRemaining(key);
    if (waitMs > 0) {
      return res.status(429).json({
        ok: false, locked: true,
        error: `连续输错 ${MAX_TRIES} 次，请 ${Math.ceil(waitMs / 60000)} 分钟后再试`
      });
    }

    const q = await pool.query("select password_hash from users where id = $1", [req.me.id]);
    if (!q.rows.length || !U.checkPassword(password, q.rows[0].password_hash)) {
      const left = noteFail(key);
      return res.status(401).json({
        ok: false, locked: left === 0,
        error: left > 0 ? `密码不对，还能再试 ${left} 次` : `连续输错 ${MAX_TRIES} 次，请 10 分钟后再试`
      });
    }

    noteSuccess(key);
    await pool.query("update sessions set admin_as = $1 where token = $2", [req.me.id, req.me.token]);
    const me = await currentUser(req);
    await logAction(me, "login.admin", { detail: { as: req.me.no } });
    res.json({ ok: true, me: meDto(me) });
  } catch (e) { next(e); }
});

app.post("/api/admin/exit", requireUser, async (req, res, next) => {
  try {
    if (!isAdmin(req.me)) return res.json({ ok: true, me: meDto(req.me) });
    await pool.query("update sessions set admin_as = null where token = $1", [req.me.token]);
    const me = await currentUser(req);
    await logAction(me, "logout.admin", {});
    res.json({ ok: true, me: meDto(me) });
  } catch (e) { next(e); }
});

app.post("/api/logout", async (req, res, next) => {
  try {
    const token = parseCookies(req.headers.cookie).sid || bearer(req);
    if (token) await pool.query("delete from sessions where token = $1", [token]);
    res.setHeader("Set-Cookie", clearCookie());
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.get("/api/me", requireUser, async (req, res) => {
  const wk = U.weekKey();
  res.json({
    ok: true,
    me: meDto(req.me),
    week: { key: wk, start: U.weekRange(wk)[0], end: U.shiftWeek(wk, 1), editable: U.editableWeeks() },
    subjects: U.SUBJECTS
  });
});

// 修改密码
app.post("/api/password", requireUser, async (req, res, next) => {
  try {
    const oldPw = String((req.body && req.body.old) || "");
    const newPw = String((req.body && req.body.new) || "");
    if (newPw.length < 6) return res.status(400).json({ ok: false, error: "新密码至少 6 位" });
    const q = await pool.query("select password_hash from users where id = $1", [req.me.id]);
    // 用宽松比对：学生很可能把初始密码连着横杠一起抄进来
    if (!q.rows[0].password_hash || !U.checkPassword(oldPw, q.rows[0].password_hash)) {
      return res.status(400).json({ ok: false, error: "原密码不对" });
    }
    await pool.query(
      "update users set password_hash = $1, must_change = false where id = $2",
      [U.hashPassword(newPw), req.me.id]
    );
    // 改密码后，其它设备上的登录态全部作废（当前这台保留）
    await pool.query("delete from sessions where user_id = $1 and token <> $2", [req.me.id, req.me.token]);
    await logAction(req.me, "password.change", { targetId: req.me.id });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

/* ==================== 列表（公开层） ==================== */
// 学生只能拿到：姓名、各科是否重点、完成 x/y。拿不到条目文字。
app.get("/api/week", requireUser, async (req, res, next) => {
  try {
    const wk = U.isWeekKey(req.query.week) ? req.query.week : U.weekKey();
    const editable = U.editableWeeks();

    const [students, entries, lock, comments] = await Promise.all([
      pool.query(`select id, no, name from users where role = 'student' and active = true order by id`),
      pool.query(`select user_id, payload, updated_at from entries where week_key = $1`, [wk]),
      pool.query(`select locked from weeks where week_key = $1`, [wk]),
      pool.query(`select user_id, count(*)::int as n, max(created_at) as last_at from comments where week_key = $1 group by user_id`, [wk])
    ]);

    const entryMap = new Map(entries.rows.map(r => [r.user_id, r]));
    const commentMap = new Map(comments.rows.map(r => [r.user_id, r]));

    const list = students.rows.map(s => {
      const e = entryMap.get(s.id);
      const st = e ? U.statsOf(e.payload) : { total: 0, done: 0, focus: 0, per: {} };
      const c = commentMap.get(s.id);
      const per = {};
      U.SUBJECT_KEYS.forEach(k => {
        per[k] = st.per[k] || { total: 0, done: 0, focus: false };
      });
      return {
        no: s.no,
        name: s.name,
        isSelf: s.id === req.me.id,
        updatedAt: e ? e.updated_at : null,
        filled: e ? U.hasContent(e.payload) : false,
        total: st.total,
        done: st.done,
        focusCount: st.focus,
        subjects: per,
        hasComment: !!c,
        commentCount: c ? c.n : 0
      };
    });

    const filledCount = list.filter(x => x.filled).length;
    const totalItems = list.reduce((a, x) => a + x.total, 0);
    const totalDone = list.reduce((a, x) => a + x.done, 0);

    res.json({
      ok: true,
      week: { key: wk, end: U.shiftWeek(wk, 1), locked: !!lock.rows[0]?.locked, editable: editable.includes(wk) },
      canEdit: editable.includes(wk) && !(lock.rows[0] && lock.rows[0].locked),
      stats: { students: list.length, filled: filledCount, totalItems, totalDone },
      students: list
    });
  } catch (e) { next(e); }
});

/* ==================== 单人详情（私有层） ==================== */
app.get("/api/entry/:no", requireUser, async (req, res, next) => {
  try {
    const wk = U.isWeekKey(req.query.week) ? req.query.week : U.weekKey();
    const q = await pool.query("select id, no, name from users where no = $1 and role = 'student'", [req.params.no]);
    if (!q.rows.length) return res.status(404).json({ ok: false, error: "找不到这个学号" });
    const target = q.rows[0];

    const allowed = target.id === req.me.id || isStaff(req.me);
    if (!allowed) return res.status(403).json({ ok: false, error: "看不到别人的具体内容" });

    const [e, lock, cm] = await Promise.all([
      pool.query("select payload, updated_at from entries where user_id = $1 and week_key = $2", [target.id, wk]),
      pool.query("select locked from weeks where week_key = $1", [wk]),
      pool.query(
        `select c.body, c.created_at, u.name as author
           from comments c join users u on u.id = c.author_id
          where c.user_id = $1 and c.week_key = $2 order by c.created_at asc`,
        [target.id, wk]
      )
    ]);

    const editable = U.editableWeeks().includes(wk) && !(lock.rows[0] && lock.rows[0].locked);
    res.json({
      ok: true,
      student: { no: target.no, name: target.name },
      week: { key: wk, editable },
      canEdit: editable && (target.id === req.me.id || isAdmin(req.me)),
      payload: e.rows.length ? e.rows[0].payload : U.emptyPayload(),
      updatedAt: e.rows.length ? e.rows[0].updated_at : null,
      comments: cm.rows
    });
  } catch (e) { next(e); }
});

/* ==================== 保存 ==================== */
app.put("/api/entry/:no", requireUser, async (req, res, next) => {
  try {
    const wk = U.isWeekKey(req.query.week) ? req.query.week : U.weekKey();
    const editable = U.editableWeeks();
    if (!editable.includes(wk)) {
      return res.status(400).json({ ok: false, error: "只能填写本周和上周" });
    }
    const lock = await pool.query("select locked from weeks where week_key = $1", [wk]);
    if (lock.rows.length && lock.rows[0].locked) {
      return res.status(423).json({ ok: false, error: "这一周已经锁定，不能再改了" });
    }

    const q = await pool.query("select id, no, name from users where no = $1 and role = 'student'", [req.params.no]);
    if (!q.rows.length) return res.status(404).json({ ok: false, error: "找不到这个学号" });
    const target = q.rows[0];

    if (!(target.id === req.me.id || isAdmin(req.me))) {
      return res.status(403).json({ ok: false, error: "只能改自己的记录" });
    }

    const payload = U.sanitizePayload(req.body && req.body.payload);
    await pool.query(
      `insert into entries(user_id, week_key, payload, updated_at)
       values ($1,$2,$3, now())
       on conflict (user_id, week_key)
       do update set payload = excluded.payload, updated_at = now()`,
      [target.id, wk, payload]
    );
    await logAction(req.me, "entry.save", { targetId: target.id, week: wk });
    res.json({ ok: true, updatedAt: new Date().toISOString() });
  } catch (e) { next(e); }
});

/* ==================== 老师：点评 ==================== */
app.post("/api/comment", requireUser, requireStaff, async (req, res, next) => {
  try {
    const wk = U.isWeekKey(req.body && req.body.week) ? req.body.week : U.weekKey();
    const body = String((req.body && req.body.body) || "").trim().slice(0, 500);
    const no = String((req.body && req.body.no) || "");
    if (!body) return res.status(400).json({ ok: false, error: "评语不能为空" });
    const q = await pool.query("select id, no from users where no = $1 and role = 'student'", [no]);
    if (!q.rows.length) return res.status(404).json({ ok: false, error: "找不到这个学号" });
    await pool.query(
      "insert into comments(user_id, week_key, author_id, body) values ($1,$2,$3,$4)",
      [q.rows[0].id, wk, req.me.adminAs ? req.me.adminAs.id : req.me.id, body]
    );
    await logAction(req.me, "comment.add", { targetId: q.rows[0].id, week: wk });
    res.json({ ok: true });
  } catch (e) { next(e); }
});

app.get("/api/comments", requireUser, requireStaff, async (req, res, next) => {
  try {
    const wk = U.isWeekKey(req.query.week) ? req.query.week : U.weekKey();
    const { rows } = await pool.query(
      `select u.no, u.name, c.body, c.created_at, a.name as author
         from comments c
         join users u on u.id = c.user_id
         join users a on a.id = c.author_id
        where c.week_key = $1 order by c.created_at desc`,
      [wk]
    );
    res.json({ ok: true, comments: rows });
  } catch (e) { next(e); }
});

/* ==================== 老师：未填名单 / 导出 ==================== */
app.get("/api/unfilled", requireUser, requireStaff, async (req, res, next) => {
  try {
    const wk = U.isWeekKey(req.query.week) ? req.query.week : U.weekKey();
    const { rows } = await pool.query(
      `select u.no, u.name, e.payload
         from users u
         left join entries e on e.user_id = u.id and e.week_key = $1
        where u.role = 'student' and u.active = true
        order by u.id`,
      [wk]
    );
    const list = rows
      .filter(r => !U.hasContent(r.payload))
      .map(r => ({ no: r.no, name: r.name }));
    const text = list.length
      ? `${wk} 这一周还没填的同学共 ${list.length} 人：\n` + list.map(r => `${r.no} ${r.name}`).join("、")
      : "这一周全班都填了。";
    res.json({ ok: true, count: list.length, students: list, text });
  } catch (e) { next(e); }
});

app.get("/api/export.csv", requireUser, requireStaff, async (req, res, next) => {
  try {
    const wk = U.isWeekKey(req.query.week) ? req.query.week : U.weekKey();
    const { rows } = await pool.query(
      `select u.no, u.name, e.payload, e.updated_at
         from users u left join entries e on e.user_id = u.id and e.week_key = $1
        where u.role = 'student' and u.active = true order by u.id`,
      [wk]
    );
    const head = ["学号", "姓名", ...U.SUBJECTS.map(s => `${s.name}（完成/总数）`), "具体内容", "汇总", "更新时间"];
    const lines = [head.map(U.csvCell).join(",")];
    rows.forEach(r => {
      const p = r.payload || U.emptyPayload();
      const st = U.statsOf(p);
      const cells = [r.no, r.name];
      const parts = [];
      U.SUBJECTS.forEach(s => {
        const sub = p[s.key] || { items: [], focus: false };
        const done = sub.items.filter(i => i.done).length;
        cells.push(sub.items.length ? `${done}/${sub.items.length}${sub.focus ? " ★" : ""}` : "");
        if (sub.items.length) {
          parts.push(s.name + "：" + sub.items.map(i => (i.done ? "[已完成]" : "[未完成]") + i.text).join("；"));
        }
        if ((sub.note || "").trim()) parts.push(s.name + "小结：" + sub.note.trim());
      });
      cells.push(parts.join(" ｜ "));
      cells.push(`${st.done}/${st.total}`);
      cells.push(U.fmtTime(r.updated_at));
      lines.push(cells.map(U.csvCell).join(","));
    });
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="weekly-${wk}.csv"`);
    res.send("\ufeff" + lines.join("\r\n"));
  } catch (e) { next(e); }
});

/* ==================== 管理员 ==================== */
app.post("/api/admin/lock-week", requireUser, requireStaff, async (req, res, next) => {
  try {
    const wk = U.isWeekKey(req.body && req.body.week) ? req.body.week : U.weekKey();
    const locked = !!(req.body && req.body.locked);
    const by = req.me.adminAs ? req.me.adminAs.id : req.me.id;
    await pool.query(
      `insert into weeks(week_key, locked, locked_at, locked_by) values ($1,$2, now(), $3)
       on conflict (week_key) do update set locked = excluded.locked, locked_at = now(), locked_by = excluded.locked_by`,
      [wk, locked, by]
    );
    await logAction(req.me, locked ? "week.lock" : "week.unlock", { week: wk });
    res.json({ ok: true, locked });
  } catch (e) { next(e); }
});

app.post("/api/admin/reset-password", requireUser, requireStaff, async (req, res, next) => {
  try {
    const no = String((req.body && req.body.no) || "");
    const q = await pool.query("select id, no, name from users where no = $1", [no]);
    if (!q.rows.length) return res.status(404).json({ ok: false, error: "找不到这个学号" });
    const pw = U.randomPassword(8);
    await pool.query("update users set password_hash = $1, must_change = true where id = $2", [U.hashPassword(pw), q.rows[0].id]);
    await pool.query("delete from sessions where user_id = $1", [q.rows[0].id]);
    await logAction(req.me, "password.reset", { targetId: q.rows[0].id });
    res.json({ ok: true, no: q.rows[0].no, name: q.rows[0].name, password: pw, pretty: U.prettyPassword(pw) });
  } catch (e) { next(e); }
});

// 生成全班新密码清单（一次性动作：关掉页面就再也看不到）
app.post("/api/admin/issue-passwords", requireUser, async (req, res, next) => {
  try {
    if (!isAdmin(req.me)) return res.status(403).json({ ok: false, error: "只有管理员能生成密码清单" });
    if (!req.body || req.body.confirm !== true) {
      return res.status(400).json({ ok: false, error: "需要确认：这会重置全班的密码" });
    }
    const scope = req.body.scope === "all" ? "all" : "pending";
    const q = await pool.query(
      scope === "all"
        ? "select id, no, name from users where role = 'student' and active = true order by id"
        : "select id, no, name from users where role = 'student' and active = true and must_change = true order by id"
    );
    const out = [];
    for (const u of q.rows) {
      const pw = U.randomPassword(8);
      await pool.query("update users set password_hash = $1, must_change = true where id = $2", [U.hashPassword(pw), u.id]);
      await pool.query("delete from sessions where user_id = $1", [u.id]);
      out.push({ no: u.no, name: u.name, password: pw, pretty: U.prettyPassword(pw) });
    }
    await logAction(req.me, "password.issue", { detail: { scope, count: out.length } });
    res.json({ ok: true, count: out.length, students: out });
  } catch (e) { next(e); }
});

// 老师的账号口令（老师自己改不了密码时用）
app.post("/api/admin/reset-teacher", requireUser, async (req, res, next) => {
  try {
    if (!isAdmin(req.me)) return res.status(403).json({ ok: false, error: "只有管理员能操作" });
    const q = await pool.query("select id, name from users where role = 'teacher' limit 1");
    if (!q.rows.length) return res.status(404).json({ ok: false, error: "还没有老师账号" });
    const pw = U.randomPassword(10);
    await pool.query("update users set password_hash = $1, must_change = true where id = $2", [U.hashPassword(pw), q.rows[0].id]);
    await pool.query("delete from sessions where user_id = $1", [q.rows[0].id]);
    await logAction(req.me, "password.reset.teacher", { targetId: q.rows[0].id });
    res.json({ ok: true, name: q.rows[0].name, password: pw, pretty: U.prettyPassword(pw) });
  } catch (e) { next(e); }
});

app.get("/api/admin/audit", requireUser, async (req, res, next) => {
  try {
    if (!isAdmin(req.me)) return res.status(403).json({ ok: false, error: "只有管理员能看日志" });
    const limit = Math.min(200, Math.max(1, Number(req.query.limit) || 50));
    const { rows } = await pool.query(
      `select id, actor_label, action, week_key, ts, detail from audit_log order by id desc limit $1`,
      [limit]
    );
    res.json({ ok: true, logs: rows });
  } catch (e) { next(e); }
});

/* ==================== 健康检查 ==================== */
app.get("/api/health", async (req, res) => {
  try {
    const r = await pool.query("select now() as now");
    res.json({ ok: true, now: r.rows[0].now, week: U.weekKey() });
  } catch (e) {
    res.status(500).json({ ok: false, error: e.message });
  }
});

/* ==================== 静态网页（本地开发用） ==================== */
if (SERVE_STATIC) {
  const dir = path.join(__dirname, "public");
  app.use(express.static(dir));
  app.get("*", (req, res, next) => {
    if (req.path.startsWith("/api/")) return next();
    res.sendFile(path.join(dir, "index.html"));
  });
}

/* ==================== 兜底错误处理 ==================== */
app.use((err, req, res, next) => {
  console.error("[500]", req.method, req.url, err);
  if (res.headersSent) return next(err);
  res.status(500).json({ ok: false, error: "服务器开小差了" });
});

process.on("unhandledRejection", e => console.error("[未捕获的 Promise]", e));

app.listen(PORT, "0.0.0.0", () => {
  console.log(`[启动] 端口 ${PORT}  周次 ${U.weekKey()}  静态托管 ${SERVE_STATIC ? "开" : "关"}`);
});