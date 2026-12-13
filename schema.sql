-- 初二每周提升记录 · 建表脚本
-- 幂等：重复执行不会报错，也不会清掉数据。

create table if not exists users (
  id            serial primary key,
  no            varchar(16) unique,                        -- 学号，老师为空
  name          varchar(32) not null,
  role          varchar(8)  not null default 'student',    -- student | teacher
  password_hash text        not null,
  admin_hash    text,                                      -- 管理员密码（只有管理员有，与学生密码相互独立）
  must_change   boolean     not null default true,         -- 还是初始密码
  active        boolean     not null default true,
  created_at    timestamptz not null default now()
);

create table if not exists sessions (
  token      text primary key,
  user_id    integer not null references users(id) on delete cascade,
  admin_as   integer references users(id),                 -- 管理员模式时选的是谁
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);
create index if not exists sessions_user_idx on sessions(user_id);

create table if not exists entries (
  id         bigserial primary key,
  user_id    integer not null references users(id) on delete cascade,
  week_key   date    not null,
  payload    jsonb   not null,
  updated_at timestamptz not null default now(),
  unique (user_id, week_key)
);
create index if not exists entries_week_idx on entries(week_key);

create table if not exists weeks (
  week_key  date primary key,
  locked    boolean not null default false,
  locked_at timestamptz,
  locked_by integer references users(id)
);

create table if not exists comments (
  id        bigserial primary key,
  user_id   integer not null references users(id) on delete cascade,
  week_key  date    not null,
  author_id integer not null references users(id),
  body      text    not null,
  created_at timestamptz not null default now()
);
create index if not exists comments_user_week_idx on comments(user_id, week_key);

create table if not exists audit_log (
  id          bigserial primary key,
  actor_id    integer,
  actor_label text,
  action      text not null,
  target_id   integer,
  week_key    date,
  detail      jsonb,
  ts          timestamptz not null default now()
);
create index if not exists audit_ts_idx on audit_log(ts desc);

create table if not exists settings (
  key        text primary key,
  value      text not null,
  updated_at timestamptz not null default now()
);

-- 老库升级：补上管理员密码列
alter table users add column if not exists admin_hash text;
