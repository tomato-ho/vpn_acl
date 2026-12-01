# 上线手册（交付到客户现场）

面向客户 IT 与实施人员。目标：把现有 OpenVPN（LDAP 认证、无策略过滤）平滑切换为
本系统（本地账号、按人授权、网关侧强制、目标级审计），并且随时可以回滚。

---

## 0. 前置信息清单

实施前向客户收集：

| # | 内容 | 用途 |
|---|---|---|
| 1 | 现有 `server.conf` 全文 | 对齐端口、协议、拓扑、TLS 模式 |
| 2 | `ca.crt` / `server.crt` / `server.key` / `ta.key`（如有 `dh.pem`、`crl.pem` 一并提供） | 复用现有 CA，客户端不用换配置 |
| 3 | 现有隧道网段（`server` 那一行） | 必须与 `vpn_settings.tunnel_network` 一致 |
| 4 | 用户名单（用户名 + 中文名） | 建账号 |
| 5 | 访问矩阵：部门/角色 → 可访问网段 | 建组与 allow 规则 |
| 6 | 防火墙/NAT 是否依赖“客户端固定 IP” | 改为固定 IP 后可能影响旧规则 |
| 7 | 服务器时间是否 NTP 同步 | 时钟偏差会导致证书校验失败 |

---

## 1. 复用现有 CA（推荐）

把客户的证书放进证书目录（默认 `/etc/vpn-policy` 同一台的 `/etc/openvpn/server`）：

```
/etc/openvpn/server/
├── ca.crt
├── server.crt
├── server.key
├── ta.key          # 或 tls-crypt 使用的密钥文件
├── dh.pem          # server.conf 里如果引用了 dh
└── crl.pem         # 如果启用了 crl-verify
```

`deploy/install.sh` 检测到 `ca.crt` / `server.crt` / `ta.key` 存在就会**跳过证书生成**，
不会覆盖客户证书。

> 私钥传输请用加密通道；安装完成后确认 `chmod 0600 server.key ta.key`。

---

## 2. 对齐 `deploy/openvpn/server.conf`

逐项与客户的配置保持一致，否则客户端会握手失败：

| 项 | 必须一致 | 说明 |
|---|---|---|
| `port` / `proto` | ✅ | 改了客户端就连不上 |
| `topology` | ✅ | 必须是 `subnet`（固定 IP 依赖它） |
| `server <网段>` | ✅ | 同时写入 `vpn_settings.tunnel_network` |
| **`tls-auth` vs `tls-crypt`** | ✅ | 两者不兼容，密钥文件必须一致 |
| `tls-auth` 方向 | ✅ | 服务端 `0`，客户端 `1` |
| `verify-client-cert` | ✅ | 保持客户原来的值 |
| `data-ciphers` / `cipher` | ✅ | 有老客户端时要把旧算法加回去 |
| `dh` | ✅ | 客户端用 RSA 证书且配置了 `dh` 时不要删 |

本系统需要**新增**的配置（客户原来没有）：

```
status /run/openvpn-server/status.log 5
status-version 2
management /run/openvpn-server/management.sock unix
management-client-user root
script-security 2
auth-user-pass-verify /usr/local/sbin/vpn-auth-check via-file
client-connect    /usr/local/sbin/vpn-client-connect
client-disconnect /usr/local/sbin/vpn-client-disconnect
tmp-dir /dev/shm
```

建议**移除**客户原有的全局 `push "route ..."`：路由改由本系统按用户下发，
否则用户能连上但大量流量被 drop，看起来像“网络坏了”。

---

## 3. 建立访问模型

顺序：隧道网段 → 组 → 规则 → 用户。

1. 设置隧道网段（必须等于 `server` 那一行）：
   ```bash
   vpn-policyctl settings-show
   # 在 Web「设置」里把 tunnel_network 改成客户网段
   ```
2. 按部门建组，并给每个组分一段隧道 IP：
   ```bash
   vpn-policyctl group-add finance --ip-start 10.9.100.20 --ip-end 10.9.100.49
   vpn-policyctl group-rule-add finance allow 10.0.3.0/24
   ```
3. 需要时加用户级例外：
   ```bash
   vpn-policyctl user-rule-add zhangsan allow 10.0.9.0/24
   ```
4. 网关自身服务（如只允许 DNS）用「服务管理」配置，不要写进 allow 网段。

> 规则上限：`max_rules_per_user`（默认 128）。组规则 + 用户规则都会计入。

---

## 4. 创建用户与发放账号

```bash
vpn-policyctl user-add zhangsan --group finance --fixed-ip 10.9.100.21
vpn-policyctl password-reset zhangsan    # 交互输入，或用 --password-stdin
```

- 固定 IP 必须落在组网段内，且不能是网络/广播/网关地址；
- 密码默认至少 12 位，不能包含用户名；
- 系统**没有自助改密入口**，密码由管理员维护并线下发放。

---

## 5. 生成客户端配置包

```bash
./deploy/gen-client-config.sh --host <客户访问的域名或公网IP> --name acme
# 产出 dist/acme.tar.gz：acme.ovpn + 使用说明.txt
```

脚本会自动读取 `server.conf` 的端口、协议和 `tls-auth`/`tls-crypt` 模式。
所有用户共用同一个 `.ovpn`（用户名密码模式），不需要按人发配置。

---

## 6. 分阶段上线（重要）

不要一次性切到“默认拒绝”，否则会有人打不开业务系统。

| 阶段 | 动作 | 观察 |
|---|---|---|
| 1 | 建一个 `legacy` 组，allow = 客户原有全部可访问网段，新用户先放进来 | 所有人能连、能访问原系统 |
| 2 | 按部门拆组，逐个收紧 allow | 每次只动一个部门，观察 1 天 |
| 3 | 试点 2–3 个真实用户走新组 | 验证策略与审计 |
| 4 | 全量切换：停旧 OpenVPN，启动本系统（同端口） | 保留旧配置以便回滚 |
| 5 | 关闭 `legacy` 组 | 完成最小权限 |

切换窗口内同端口不能两套并存；需要预演时先用备用端口（如 1195）起一套。

---

## 7. 回滚

```bash
# 停止本系统
podman-compose down

# 恢复客户原来的 OpenVPN（如果之前是 systemd）
systemctl start openvpn-server@<原实例>

# 如果已经改了客户端配置，把原 .ovpn 发回给用户
```

回滚前建议先 `deploy/backup.sh`，避免丢失新系统里的会话/审计数据。

---

## 8. 验收清单

| # | 检查 | 方法 |
|---|---|---|
| 1 | 服务健康 | `sudo ./deploy/verify.sh` 全部通过 |
| 2 | 认证成功 | 用测试账号连接 VPN |
| 3 | 授权目标可访问 | 访问 allow 列表中的地址 |
| 4 | **越权被拒** | 访问未授权地址，应超时/拒绝 |
| 5 | 策略即时生效 | Web 改规则，在线用户 30 秒内生效 |
| 6 | 踢下线 | Web「在线会话」→ 强制下线 |
| 7 | 审计可查 | 「访问审计」按用户/目标查询，能看到 allow/deny 与字节 |
| 8 | 审计可导出 | CSV 导出成功 |
| 9 | 历史可查 | 「历史会话」能看到已下线记录 |
| 10 | 备份可用 | `sudo ./deploy/test-restore.sh` 通过 |

审计口径说明：字节是 L3 转发字节，与 OpenVPN 状态页总量不同，属于审计级近似，
不要用于计费。

---

## 9. 交接给客户运维

| 事项 | 命令 / 位置 |
|---|---|
| 每日巡检 | `sudo ./deploy/verify.sh` |
| 备份 | `sudo ./deploy/backup.sh --keep 14`（建议加 cron） |
| 恢复演练 | `sudo ./deploy/test-restore.sh` |
| 升级 | `sudo ./deploy/upgrade.sh --check` / `--rollback` |
| 日志 | `podman logs vpn-policyd`、`/var/log/vpn-policyd/vpn-policyd.log` |
| 数据留存 | 默认会话/认证 180 天、审计 365 天，见 `docs/operations.md` |

---

## 10. 常见问题

| 现象 | 原因 |
|---|---|
| 客户端报 `AUTH_FAILED` | 账号禁用、密码错误，或认证失败被限流（5 次/5 分钟） |
| 客户端报证书错误 | 服务器/客户端时间不准，或 `tls-auth` 与 `tls-crypt` 不一致 |
| 能连上但访问不了 | 不在 allow 列表、被 deny 覆盖，或 firewalld 未放行 `tun0` 转发 |
| 改了规则不生效 | `vpn_policy_version` 未递增，或 policyd 未收到 REFRESH |
| 改了 `policyd.conf` 不生效 | 配置是文件级 bind mount，用 `cat new > file` 覆盖后重启 |
| 审计里没有记录 | 流量未走 `tun0`（split tunnel），或采样间隔未到 |