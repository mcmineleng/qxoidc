# qxoidc 私有（非私密）API

> 非 OIDC 标准、可能变动；供第三方前端/ctl 使用。错误体仅 `{error:{code,data?}}`，code 为点分字符串，文案由前端自映射。
> 标准端点 /authorize /token /userinfo /jwks.json 返回 RFC 规范 error。

鉴权：`Authorization: Bearer <token>`（localStorage）。

## Init
- GET  /api/init/status -> {initialized, inittoken?}（未初始化时返回内存态 token）
- POST /api/init {token, admin:{username,password,email}}

## Sessions
- POST   /api/sessions {username,password} -> {token,is_admin}
- DELETE /api/sessions -> 204
- GET    /api/sessions/me -> 当前用户

## Users
- POST   /api/users 注册（admin 调用则创建用户）
- GET    /api/users/me  PATCH /api/users/me {username,nickname,email}
- PUT    /api/users/me/avatar（body=图片字节） DELETE /api/users/me/avatar
- GET /api/users?page&per_page（admin） GET /api/users/{id}（admin）
- PATCH /api/users/{id}（admin：id/username/nickname/is_admin/username_locked/reset_*_changes）
- DELETE /api/users/{id}（admin）

## Clients
- GET /api/clients（自己的） GET /api/clients?all=1（admin 全部）
- POST /api/clients {name,redirect_uris,client_id?,client_secret?}
- GET/PATCH/DELETE /api/clients/{id}

## Policy（admin）
- GET /api/policy  PATCH /api/policy（部分更新）
- GET /api/policy/sql?dialect=sqlite|mysql -> SQL 文本

## 错误码
auth.session.invalid_credentials / auth.token.expired / auth.token.malformed / auth.unauthenticated / auth.forbidden
user.username.taken / user.username.change_rate_limited / user.username.locked / user.nickname.too_long / user.password.weak / user.id.taken / user.not_found
client.not_found / client.not_owner / client.redirect_uri.invalid
avatar.invalid_format / avatar.too_large
init.already_initialized / init.token_invalid / init.not_initialized
policy.apply.failed / policy.locked / hook.exec.failed / internal.db_error / internal.error
