# qxoidc
单二进制 OIDC 提供者 + 控制面(CTL)。Rust(axum, rustls, sqlx SQLite/MySQL) + SolidJS + Tailwind v3（全 TS，零 innerHTML）。

## 运行
- `qxoidc --server` 启动服务
- `qxoidc --version` / `qxoidc --build-info`（别名 built-info）
- `qxoidc apply-policy [policy.toml] [--force]`（--force 严格同步，默认 upsert）
- `qxoidc gen-policy [out.sql]`（只从 DB 全量生成 SQL，不碰 policy.toml）
- `qxoidc export-policy [out.toml]`
- `qxoidc init` / `qxoidc init-status`

## 首次启动判定
基准目录 storage_dir（QXOIDC_CONFIG_DIR > 编译期硬编码默认）不存在 -> 报错退出；<storage_dir>/config.toml 不存在 -> INIT 模式；存在但无管理员 -> 生成 inittoken（stderr 日志，内存态）。
config.toml 文件名硬编码，一切相对路径（SQLite 默认 qxoidc.db、头像 avatar、钩子目录）都以 storage_dir 为唯一基准。
SQLite 库不存在 -> 建；MySQL 库不存在/连不上 -> 报错退出（不自动建库）。

## 前端构建
web/ 下 `npm install && npm run build`。build.rs：static.web=内嵌、static.zip=打 webui.zip（正交，动静都构建）。

## 说明
本仓库未经 cargo build 验证（沙箱无 Rust 工具链），首次构建需修编译错误。
