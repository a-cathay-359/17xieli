/**
 * 初始化数据库：建表 + 导入名单 + 生成初始密码
 *
 * 用法：
 *   DATABASE_URL=postgresql://... npm run init
 *
 * 可选环境变量：
 *   TEACHER_NAME=王老师      老师显示的名字（默认“班主任”）
 *   TEACHER_PASSWORD=xxx     老师初始密码（不填则随机生成）
 *   ADMIN_CODE=xxx           给每个管理员强制设置同一个管理员密码（不填则各自随机生成）
 *
 * 可以重复执行：已存在的学号不会被重置密码，只补新增的。
 */

const fs = require("fs");
const path = require("path");
const { Pool } = require("pg");
const U = require("../lib/util");
const ROSTER = require("../lib/roster");

const DATABASE_URL = process.env.DATABASE_URL || "";
const TEACHER_NAME = process.env.TEACHER_NAME || "班主任";
const TEACHER_PASSWORD = process.env.TEACHER_PASSWORD || "";
const ADMIN_CODE = process.env.ADMIN_CODE || "";

if (!DATABASE_URL) {
  console.error("缺少环境变量 DATABASE_URL");
  process.exit(1);
}

// 连接串里的 sslmode 会被 pg 当成 verify-full，这里统一改成“要求 TLS 但不校验证书”
const NEED_SSL = /sslmode=(require|verify-ca|verify-full)/.test(DATABASE_URL);
const CLEAN_URL = DATABASE_URL.replace(/([?&])sslmode=[^&]*/g, "$1").replace(/[?&]$/, "");
const ssl = NEED_SSL ? { rejectUnauthorized: false } : undefined;
const pool = new Pool({ connectionString: CLEAN_URL, ssl, max: 2 });

async function main() {
  console.log("→ 建表…");
  const schema = fs.readFileSync(path.join(__dirname, "..", "schema.sql"), "utf8");
  await pool.query(schema);

  console.log("→ 导入名单…");
  const created = [];
  for (const [no, name] of ROSTER) {
    const exists = await pool.query("select id from users where no = $1", [no]);
    if (exists.rows.length) {
      await pool.query("update users set name = $1 where no = $2", [name, no]);
      continue;
    }
    const pw = U.randomPassword(8);
    await pool.query(
      "insert into users(no, name, role, password_hash, must_change) values ($1,$2,'student',$3,true)",
      [no, name, U.hashPassword(pw)]
    );
    created.push({ no, name, password: pw });
  }

  console.log("→ 老师账号…");
  const t = await pool.query("select id, name from users where role = 'teacher' limit 1");
  let teacherInfo = null;
  if (t.rows.length) {
    await pool.query("update users set name = $1 where id = $2", [TEACHER_NAME, t.rows[0].id]);
    teacherInfo = { name: TEACHER_NAME, password: "(已存在，未改动)" };
  } else {
    const pw = TEACHER_PASSWORD || U.randomPassword(10);
    await pool.query(
      "insert into users(no, name, role, password_hash, must_change) values (null,$1,'teacher',$2,true)",
      [TEACHER_NAME, U.hashPassword(pw)]
    );
    teacherInfo = { name: TEACHER_NAME, password: pw };
  }

  console.log("→ 管理员密码…");
  const adminNos = (process.env.ADMIN_NOS || "281740,281724").split(",").map(s => s.trim()).filter(Boolean);
  const adminInfo = [];
  for (const no of adminNos) {
    const r = await pool.query("select id, name, admin_hash from users where no = $1", [no]);
    if (!r.rows.length) { adminInfo.push({ no, name: "(名单里没有这个学号)", password: "-" }); continue; }
    const row = r.rows[0];
    if (row.admin_hash && !ADMIN_CODE) {
      adminInfo.push({ no, name: row.name, password: "(已存在，未改动)" });
      continue;
    }
    const pw = ADMIN_CODE || U.randomPassword(10);
    await pool.query("update users set admin_hash = $1 where id = $2", [U.hashPassword(pw), row.id]);
    adminInfo.push({ no, name: row.name, password: pw });
  }

  // 汇总输出
  const lines = [];
  lines.push("========== 首次登录信息（只出现这一次，请立刻保存/打印）==========");
  lines.push("");
  lines.push(`老师：登录名 ${teacherInfo.name}   密码 ${teacherInfo.password}`);
  lines.push("管理员（各自独立的管理员密码，互相不能通用）：");
  adminInfo.forEach(a => lines.push(`  ${a.no}  ${a.name}    ${a.password}`));
  lines.push("");
  lines.push("学生账号（登录名=学号 或 姓名）：");
  const all = await pool.query("select no, name from users where role='student' order by id");
  all.rows.forEach(r => {
    const rec = created.find(c => c.no === r.no);
    lines.push(`  ${r.no}  ${r.name}    ${rec ? U.prettyPassword(rec.password) : "（已存在，密码未改动）"}`);
  });
  lines.push("");
  lines.push("==============================================================");

  const text = lines.join("\n");
  console.log("\n" + text + "\n");

  const out = path.join(__dirname, "..", `初始密码-${new Date().toISOString().slice(0, 10)}.txt`);
  fs.writeFileSync(out, text, "utf8");
  console.log(`已同时保存到：${out}  （这个文件不要提交到 Git）`);
  console.log(`本次新建 ${created.length} 个学生账号。`);
}

main()
  .then(() => pool.end())
  .catch(e => {
    console.error("初始化失败：", e.message);
    pool.end();
    process.exit(1);
  });