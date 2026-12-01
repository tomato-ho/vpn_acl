# Changelog

本项目遵循 [Semantic Versioning](https://semver.org/)。

## [1.0.3] - 2026-12-01

交付工具：客户端配置包与客户上线手册。

### Added

- `deploy/gen-client-config.sh`：读取 `server.conf` 的端口/协议和 `tls-auth` /
  `tls-crypt` 模式，生成内联 CA 与静态密钥的 `.ovpn`、中文使用说明和 `tar.gz`
  包；服务端要求客户端证书时直接报错，避免发出不可用的配置。
- `docs/onboarding.md`：客户现场上线手册，覆盖信息收集、复用现有 CA、配置对齐、
  分阶段切换、回滚、验收清单与运维交接。
- README 文档索引与开发章节补充上述两项。

## [1.0.2] - 2026-12-01

规模与安全细节：审计数据治理、查询索引、管理员会话与密码策略。

### Fixed

- 管理员被禁用/删除后，已签发的会话立即失效：`require_session` 每次请求校验
  `vpn_admins.enabled`，不再等到 `session_ttl` 过期。
- 按目标网段反查（`dest_cidr`）改为使用持久化生成列
  `vpn_access_log.dest_ip_num` + 索引 `idx_vpn_access_log_dest_num`；此前
  `INET_ATON(dest_ip) BETWEEN` 无法命中索引，数据量大时全表扫描。
- 密码策略统一：默认最小 12 字节，拒绝与用户名相同/包含用户名、单一字符重复、
  常见弱口令；可在「设置」开启四类字符至少三类。API、CLI、管理员改密共用同一实现。

### Added

- `max_targets_per_session`（`policyd.conf`，默认 2000，0 = 不限制）：单会话超过
  上限后只更新已有目标，不再为新目标建行，并打一条 warning，防止扫描把
  `vpn_access_log` 撑爆。
- `deploy/bench-scale.sh`：生成合成审计数据，测网段反查、统计聚合、导出与分批
  删除的服务端耗时，并校验网段查询命中新索引。
- `sql/014_access_log_ip_num.sql`、`sql/015_password_policy.sql`。
- `deploy/test-access-audit.sh` 新增 F：把上限改成 1，断言新目标不再入库且日志
  出现告警，测试结束恢复配置。
- 文档补充容量基线（约 380 字节/行）与密码策略说明。

## [1.0.1] - 2026-11-28

修复“OpenVPN 状态无效时仍报健康、在线会话永久残留”。

### Fixed

- `/readyz` 的 `status_file` 不再只看 mtime：必须能解析出完整快照（含
  `HEADER,CLIENT_LIST` 与 `END`）。此前 OpenVPN 崩溃重启时 status 被截断成
  0 字节，mtime 却很新，健康检查误报 `true`。
- 两个 status 解析器（`vpn-policyd` 与 `vpn-admin`）都要求 `END` 才算有效，
  读到写了一半的文件时不会把在线会话误判为已断开。
- `deploy/install.sh` 的旧服务清理不再写死 `openvpn-server@server`，而是枚举
  所有 `openvpn-server@*` 实例；并在启动前检查 1194/udp 是否被宿主进程占用，
  冲突时直接失败并提示，而不是让容器无限重启。
- `deploy/verify.sh` 新增「部署冲突」检查：运行中/开机自启的宿主
  `openvpn-server@*`、1194 是否由容器持有；policyd 最近 5 分钟出现
  `status file is invalid` 或 ERROR 时报警（历史故障在恢复后自动消失）。
- 新增单元测试：空 status、缺少 `END` 的截断 status 均判为无效。

## [1.0.0] - 2026-11-18

首个可交付版本：功能收敛，补齐版本、升级、备份演练、验收与运维文档。

### Added

- `deploy/verify.sh`：交付验收 / 日常巡检，覆盖配置与密码分离、六个容器、
  镜像一致性、`/readyz`、迁移、nft 表与审计集合、审计相关表、Web 证书与安全头、
  `/metrics`、未登录 401、时区、磁盘、policyd 日志与 status 新鲜度；
  支持 `--quiet`、`--no-color` 与可选真实登录（`VPN_ADMIN_USER` / `VPN_ADMIN_PASSWORD`）。
- `deploy/upgrade.sh`：`--check` 报告版本与待应用迁移，默认流程为
  备份 → 保留 `:rollback` 镜像 → 构建（含 `ctest`）→ 迁移 → 重建容器 → 验收；
  `--rollback` 恢复最近备份并切回上一镜像。
- `deploy/test-restore.sh`：把备份导入临时 MariaDB 容器并比对关键表哈希与行数，
  不触碰生产数据，用于定期验证备份可用。
- `deploy/check-version.sh`：校验 `CMakeLists.txt`、`package.json`、`README.md`、
  `CHANGELOG.md` 的版本一致，已接入 CI。
- `docs/`：运维手册、升级与回滚、备份与恢复、故障排查、安全模型与边界。
- `vpn-policyd` / `vpn-admin` / `vpn-policyctl` 支持 `--version`。

### Changed

- 版本号单一来源：CMake `project(VERSION)` 生成 `vpn/version.h`；
  `/readyz` 返回 `version` 字段，Web 侧边栏底部显示版本。
- `deploy/backup.sh --restore` 结束后自动运行 `deploy/verify.sh`。
- `SECURITY.md` 更新支持版本、安全边界与加固基线。
- README 增加文档索引，运维细节下沉到 `docs/`。
- 版本号提升到 `1.0.0`（0.3.6 之前的功能与修复见下）。

## [0.3.6] - 2026-11-18

CLI 与 API 行为对齐。

### Fixed

- `vpn-policyctl admin-create`、`admin-password-reset`、`password-reset` 统一要求
  密码 8–256 字节；此前 CLI 可创建 1 字节密码。
- `vpn-policyctl user-set` 在禁用、修改组或固定 IP 后通过 policyd `KICK`
  强制旧会话下线，与 `PATCH /api/users` 行为一致；KICK 失败只告警，不回滚配置。
- `deploy/test-guards.sh` 增加 CLI 弱密码拒绝用例。

## [0.3.5] - 2026-11-18

P2 安全加固：数据库凭据、Web 安全头与审计容量告警。

### Changed

- 轮换数据库凭据：`MARIADB_ROOT_PASSWORD` 与 `MARIADB_PASSWORD` 分开，并同步
  `admin.conf` / `policyd.conf` / `vpn-policy.conf`；旧 `.env` 的 root/app 同密码
  已修正。应用 DB 账号仍保留 `ALL` 权限，最小权限拆分仍作为后续可选项。
- nginx 增加 CSP；修复 `/assets/` 因自身 `add_header` 丢失 HSTS/nosniff/
  X-Frame-Options 的问题。登录后的 `redirect` 只接受站内 `/` 路径。
- `vpn-admin` 的 `/metrics` 增加来源校验（localhost / Podman 网关），
  nginx 的 127.0.0.1 白名单继续保留。
- policyd 在 reconcile 时把 OpenVPN management socket 收紧为 `0660`
  （OpenVPN 创建时固定 0777）。
- 访问审计采样在集合达到 90% 容量或单会话活跃目标达到 10000 时输出告警，
  便于在扫描/重连放大前介入。

## [0.3.4] - 2026-11-17

配置边界、上限、认证风控与健康检查修复。

### Fixed

- 固定 IP / 组范围拒绝网络地址、广播地址、OpenVPN 网关地址，以及
  `allowed_service_ips` 中的服务地址；CLI、API、策略计算和 settings 变更均校验。
- `max_rules_per_user` / `max_services_per_user` 在新增或启用组规则、用户规则、
  服务时立即校验，避免写入后用户连接失败或在线刷新时被移除规则。
- `/readyz` 的 `status_file` 增加 mtime 新鲜度检查（30 秒），OpenVPN 停止刷新
  status 时不再误报健康。
- `archive_session` 重试更新改为单调：`bytes_in/out` 取 `GREATEST`，
  `stop_time` 取 `LEAST`，避免数据库重试覆盖历史。
- VPN 认证失败限流改为按 `username + remote_ip`，不再因为一个 IP 的失败把
  同一用户名在所有来源上锁死；未知用户增加 dummy PBKDF2 以减小枚举时序差异。
- 禁用/未设置密码/错误密码统一返回“用户名或密码错误”，详细原因仅写审计日志。
- 移除 `must_change_password`：删除 UI 开关/列、API/CLI 字段、认证逻辑，并新增
  `sql/013_remove_must_change_password.sql` 删除数据库列。
- 新增 `deploy/test-guards.sh`：固定 IP/组范围、规则/服务上限、认证跨 IP 限流。

## [0.3.3] - 2026-11-17

修复恢复会话造成的重复/覆盖历史记录。

### Fixed

- `reconcile` 恢复会话前检查该用户/IP 最后一条历史的 `stop_time`；如果
  status 的 `connected_since` 更早，说明是重启后残留的过期快照，直接跳过。
  这修复了 openvpn 重启后凭空多出一条 `recover-` 会话的问题。
- 无 connect marker 时，恢复会话 ID 改为按 `username + ip + connected_since`
  生成，不同连接不再共用同一个 `acct_session_id`，不会再用
  `ON DUPLICATE KEY UPDATE` 覆盖旧历史。
- 恢复时只使用精确 time marker，不再回退到同用户/IP 的任意旧 marker。
- 新增 `vpn_session_recovery_tests`（ID 唯一性、过期判断、长度约束）。
- `test-reliability.sh` 新增 E：停 openvpn → 归档旧会话 → 放回旧 status →
  重启 policyd，断言不会恢复出在线会话或重复历史；测试后清理 marker。
- 清理本次测试环境中的重复 recover 历史与对应访问记录。

## [0.3.2] - 2026-11-17

修复容器日志时区不一致。

### Fixed

- `compose.yaml` 为 `policyd`、`openvpn`、`web`、`retention` 补上
  `TZ: ${TZ:-Asia/Shanghai}`。此前这四个容器使用 UTC，而 MariaDB、`vpn-admin`
  和数据库时间使用本地时区，导致 `podman logs -t` 外层时间与日志内容相差 8 小时。
- 现在 policyd 文件日志、OpenVPN 日志与 status 可读时间、nginx access log、
  retention 环境均为本地时区；OpenVPN status 的 epoch 字段不变。
- 升级时旧的 `vpn-policyd.log` 已轮转为 `vpn-policyd.log.utc`，新日志从本地时间开始。
- 文档补充时区说明；修改 `.env` 的 `TZ` 后需要重建容器（`restart` 不会更新环境变量）。

## [0.3.1] - 2026-11-17

访问审计的计量与策略正确性修复。

### Fixed

- **上行字节严重少计**：`ct state established,related accept` 原本排在 per-user
  策略链之前，TCP/UDP/ICMP 长连接只有首个包会被计入 `flows`。现在 `tun0` 的每个
  包都先经过 `vmap @user_fwd` / `@user_in`，允许规则逐包计数。
- **撤回权限对已建立连接不生效**：同一个顺序问题导致已建立的客户端→目标流量
  不会被新策略 drop；现在撤回 allow 后，客户端发出的包会立即被拒绝并写入
  `deny` 审计（反向在途数据仍可能短暂到达客户端）。
- 客户端隔离（`tun0 -> tun0`）移动到策略链之前，并把尝试记录为 deny。
- 会话清理顺序改为：最终采样 → 删 nft 规则 → 归档 → 清集合/基线；此前 DB
  归档失败时计数器已被清空，重试会永久丢失最后一段流量。
- 采样写入包在单个数据库事务中，避免 access_log 与 flow_state 部分成功导致
  下一轮重复计数。
- `interim_update` 不再依赖 RADIUS accounting：默认关闭 accounting 时也会更新
  `vpn_sessions.bytes_in/out` 与 `last_seen`，reconcile 归档不再丢用量。
- allow/rev 集合超时从 10 分钟改为 24 小时，deny 保持 10 分钟；reconcile 会清理
  不属于在线会话的残留元素。
- policyd 启动时校验审计 schema；升级未执行 `deploy/migrate.sh` 会直接退出并
  提示，而不是半运行。
- 升级时如果检测到旧版本集合（超时不一致），原子重建 `vpn_acl` 并重置
  `vpn_flow_state` 基线。
- `deploy/test-access-audit.sh` 增加 TCP 大流量、精确字节断言、传输中撤回权限
  测试；`test-reliability.sh` 的 reconcile 补建改为轮询，避免固定 sleep 抖动。
- 历史会话没有 `session_id` 时不显示「访问记录」（不再按用户名近似混查）。

## [0.3.0] - 2026-11-17

访问审计：记录每个会话访问了哪些目标、哪些被拒绝，以及上下行字节。

### Added

- nftables 新增三个审计集合 `flows` / `flows_rev` / `flows_deny`，键为
  「客户端隧道 IP . 目标 IP」，元素自带 `counter`，10 分钟无流量自动过期。
  forward/input 的 allow 规则与 drop 规则都会更新对应集合。
- `vpn-policyd` 每 `flow_sample_interval`（默认 30 秒）采样集合计数器，
  按会话累加到 `vpn_access_log`（目标、allow/deny、上下行字节、首次/最后访问）。
- 原始计数器保存在 `vpn_flow_state`，policyd 重启后继续做差；连接时清理该 IP
  的旧元素，断开/reconcile 清理前做最终采样再删除规则与基线。
- 升级时若现有 `vpn_acl` 缺少审计集合，policyd 用单个 `nft -f` 原子重建表并
  恢复所有在线会话。
- 新增 API：`/api/sessions/{id}/access`、`/api/access`（用户/目标 IP/目标网段
  反查/allow-deny/时间范围）、`/api/access/export`。
- Web 新增「访问审计」页面；在线会话、历史会话、用户列表都有「访问记录」入口。
- `vpn_session_history` 新增 `session_id`，历史会话可直接关联访问记录
  （`sql/011_session_history_session_id.sql`）。
- `retention-cleanup` 新增 `--access-days`（默认 180 天），同时清理
  `vpn_access_log` 与 `vpn_flow_state`。
- 新增 `deploy/test-access-audit.sh`：真实客户端验证 allow/deny、上下行字节、
  policyd 重启不丢、断开最终采样与集合清理。

## [0.2.2] - 2026-11-17

运维与测试脚本修复。

### Fixed

- `vpn-admin` 处理 `SIGTERM`/`SIGINT`：容器内 PID 1 默认忽略 SIGTERM，
  之前停止/重启要等 10 秒被 SIGKILL，现在 <0.2 秒优雅退出。
- `retention` 命令加 `trap`，同样避免 PID 1 忽略 TERM。
- `readyz` 的数据库检查失败时限流打印原因（每 30 秒最多一条）。
- 所有脚本的本地健康检查使用 `curl --noproxy '*'`，并在启动时把
  `127.0.0.1/localhost/::1` 加入 `no_proxy`；此前在设置了 `http_proxy`
  的环境里会把本机请求发给代理，导致误判。
- 修复脚本里 `podman ps | grep -q` 在 `pipefail` 下触发 SIGPIPE 的误判。
- `soak-faults` 把 precheck 跳过计入 `skipped`，不再算作失败。

## [0.2.1] - 2026-11-16

并发与会话匹配的正确性修复。

### Fixed

- session marker 改为 `<user>@<ip>@<time_unix>`：同一用户重连时新旧连接各有
  自己的 marker，旧连接的 disconnect 不会读到新连接的 session_id。
- disconnect 在**明确提供** `session_id` 但查不到时不再回退到 IP/用户名，
  避免误杀重连后的新会话；只有未提供 id 的旧客户端才走回退。
- policyd 用全局锁串行化 connect / disconnect / refresh / reconcile，
  避免 orphan 清理与并发连接竞争导致 nft 链被误删。
- reconcile 恢复会话时跳过已删除/禁用的用户，避免反复失败。
- `backup.sh --restore` 不再覆盖 `.env`（备份留作 `.env.restored`），
  并恢复 `deploy/openvpn/server.conf`。
- `migrate.sh` 因缺表跳过的迁移不再记为已应用。

### Added

- `deploy/test-reliability.sh`：重连隔离、并发连接、策略版本轮询、
  reconcile 自愈四项回归。

## [0.2.0] - 2026-11-16

运行时可靠性版本。

### Added

- `vpn-policyd` 主动轮询 `vpn_policy_version`（`policy_check_interval`，默认 5s），
  不再依赖 admin 的 `REFRESH` 推送。
- `client-disconnect` 通过 `<socket 目录>/clients/<user>@<ip>` 精确匹配 `session_id`
  （新增 `libvpncore/session_marker`，带单元测试）。
- `reconcile` 双向：OpenVPN 在线但数据库缺记录时，自动补建会话并恢复 nft 规则
  （`recover_grace` 默认 15s，避免与 connect hook 竞争）。
- `reconcile` / `interim` 移到独立线程；nft 操作在 `NftManager` 内部串行化，
  connect hook 不再被全量刷新阻塞。
- `deploy/migrate.sh` + `schema_migrations`：按文件名顺序执行 `sql/`，记录 checksum，
  重复执行是 no-op。
- `deploy/backup.sh`：数据库 + 配置 + 证书的备份/恢复，支持保留份数与 `--list`。
- compose 新增 `retention` 容器，每天自动执行 `retention-cleanup --apply`。

### Changed

- `install.sh` 改用 `migrate.sh` 应用数据库迁移。
- 升级时用内容指纹判断是否需要重编 C++/前端，并在需要时重建镜像；
  源码变化会清理 `build/` 再编译（避免时钟偏移导致 make 跳过）。
- 策略版本变化会打日志并触发一次全量刷新。

### Fixed

- `Db::affected_rows()` / `last_insert_id()` 不再先 `mysql_ping`（会覆盖上一条语句
  的结果，曾导致 retention 的 `DELETE ... LIMIT` 循环永不退出）。
- `migrate.sh` 在缺少 `radacct` 表时跳过 `006_ensure_indexes.sql`。

## [0.1.0] - 2026-11-16

首个公开版本。

### 功能

- **按用户/组的访问控制**：`push_routes = allow − deny`，同一份策略生成
  nftables 转发规则，在网关侧强制执行。
- **网关服务白名单**：每个用户可单独授权访问 VPN 网关自身的端口。
- **策略版本化**：数据库变更写 `vpn_policy_version`，在线会话原子刷新。
- **认证**：OpenVPN `auth-user-pass-verify` → `vpn-auth-check`，PBKDF2-SHA256，
  失败限速（用户名 5 次/5 分钟、来源 IP 20 次/5 分钟），失败原因回传客户端。
- **会话与用量**：在线会话在 `vpn_sessions`，断开后归档到 `vpn_session_history`。
- **认证审计**：`vpn_auth_log` 记录成功/失败及原因。
- **Web 后台**：用户、组、规则、服务、在线会话、历史会话、认证失败、审计、
  设置、指标（Prometheus `/metrics`）。
- **一键部署**：`deploy/install.sh` 支持 `--with-deps`、`--proxy`、`--offline`、
  `--check`、`--demo`；五个容器（mariadb / policyd / openvpn / admin / nginx）。
- **离线安装**：`deploy/save-images.sh` 导出镜像，目标机 `--offline` 安装。

### 已知限制

- 仅 IPv4；单实例，无 HA；不支持 WireGuard。
- `deny` 的真实语义是"不推送路由 + 网关侧 drop"，客户端从其他路径直达时无法阻止。
- VPN 用户没有自助改密页面；`must_change_password` 已移除，密码由管理员统一维护。
- `install.sh` 不修改 firewalld，需要手工放行 80/443/1194。
- 用量/审计的数据留存需要手工或外部定时任务触发。
- 可选的 FreeRADIUS 容器依赖第三方仓库，不随本项目维护。

### 可靠性

- 数据库连接增加短退避重试（3 次，200/400ms），只针对连接类错误。
- `vpn-admin` 在数据库不可用时打印 `database unavailable: <原因>` 日志。
- `policyd` / `admin` 等待 MariaDB 健康后再启动（compose healthcheck）。
- `install.sh` 在等待 `readyz` 时会检测容器 DNS 解析，异常时自动
  `podman network reload --all` 重试（最多 3 次）。

### 文档

- README 增加「修改隧道网段」操作手册，配套 SQL 模板
  `deploy/examples/change-tunnel-network.sql`。

### 许可证

AGPL-3.0-only。