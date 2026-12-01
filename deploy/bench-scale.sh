#!/usr/bin/env bash
#
# 规模基线：在真实库上造访问审计数据，测查询/导出/清理的耗时。
#
#   sudo ./deploy/bench-scale.sh                    # 200 会话 x 200 目标
#   sudo ./deploy/bench-scale.sh --sessions 500 --targets 200
#   sudo ./deploy/bench-scale.sh --keep             # 保留测试数据
#
# 测试行使用 session_id 前缀 `bench`、username `bench-user`，
# 结束时（默认）全部删除，不会污染真实审计。
#
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

log() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[错误]\033[0m %s\n' "$*" >&2; exit 1; }

SESSIONS=200
TARGETS=200
KEEP=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --sessions) SESSIONS=${2:?}; shift ;;
        --targets) TARGETS=${2:?}; shift ;;
        --keep) KEEP=1 ;;
        -h|--help) sed -n '3,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "未知参数：$1" ;;
    esac
    shift
done

[[ $(id -u) -eq 0 ]] || die "需要 root"
command -v podman >/dev/null || die "缺少 podman"

env_value() {
    [[ -f .env ]] || return 0
    { grep -E "^$1=" .env || true; } | tail -1 | cut -d= -f2-
}

DB=$(env_value MARIADB_DATABASE); DB=${DB:-radius}
ROOT_PW=$(env_value MARIADB_ROOT_PASSWORD)
[[ -n "$ROOT_PW" ]] || die ".env 里没有 MARIADB_ROOT_PASSWORD"

podman ps --format '{{.Names}}' | grep -qx vpn-mariadb ||
    die "容器 vpn-mariadb 未运行"

sql() {
    podman exec -i vpn-mariadb mariadb -uroot -p"$ROOT_PW" "$DB" "$@"
}
# 大批量 INSERT 走 stdin，避免 podman exec 的参数长度限制。
sql_stdin() {
    podman exec -i vpn-mariadb mariadb -uroot -p"$ROOT_PW" "$DB"
}
sqlq() {
    podman exec vpn-mariadb mariadb -uroot -p"$ROOT_PW" "$DB" -N -B -e "$1"
}

MS() { echo $(( $(date +%s%N) / 1000000 )); }

# 服务端耗时（毫秒），排除 podman exec 的进程开销。
server_ms() {
    local sqltext=$1
    local out
    out=$(podman exec -i vpn-mariadb mariadb -uroot -p"$ROOT_PW" "$DB" -N -B <<EOF
SET profiling = 1;
$sqltext;
SHOW PROFILES;
EOF
)
    awk 'END {printf "%d", $2 * 1000}' <<< "$out"
}

cleanup() {
    if (( KEEP )); then
        log "保留测试数据（session_id LIKE 'bench%'）"
        return
    fi
    log "清理测试数据"
    local _
    for _ in $(seq 1 100); do
        sql -e "DELETE FROM vpn_access_log WHERE session_id LIKE 'bench%' LIMIT 5000"
        [[ "$(sqlq "SELECT COUNT(*) FROM vpn_access_log WHERE session_id LIKE 'bench%'")" == "0" ]] && break
    done
}
trap cleanup EXIT

TOTAL=$(( SESSIONS * TARGETS ))
log "生成 $TOTAL 行（$SESSIONS 会话 x $TARGETS 目标）"

# 清理上次残留，保证计数准确。
sql -e "DELETE FROM vpn_access_log WHERE session_id LIKE 'bench%'" >/dev/null

start=$(MS)
batch=""
count=0
for ((s = 0; s < SESSIONS; s++)); do
    sid=$(printf 'bench%027d' "$s")
    for ((t = 1; t <= TARGETS; t++)); do
        dest="10.20.$(( s % 250 )).$(( t % 250 + 1 ))"
        batch+="('$sid','bench-user','10.9.100.1','$dest','allow',$(( t * 1024 )),$(( t * 4096 )),NOW() - INTERVAL $(( t % 600 )) MINUTE,NOW()),"
        count=$(( count + 1 ))
        if (( count % 1000 == 0 )); then
            printf 'INSERT INTO vpn_access_log
                    (session_id,username,virtual_ip,dest_ip,action,bytes_up,bytes_down,first_seen,last_seen)
                    VALUES %s;\n' "${batch%,}" | sql_stdin >/dev/null
            batch=""
        fi
    done
done
if [[ -n "$batch" ]]; then
    printf 'INSERT INTO vpn_access_log
            (session_id,username,virtual_ip,dest_ip,action,bytes_up,bytes_down,first_seen,last_seen)
            VALUES %s;\n' "${batch%,}" | sql_stdin >/dev/null
fi
insert_ms=$(( $(MS) - start ))
rows=$(sqlq "SELECT COUNT(*) FROM vpn_access_log WHERE session_id LIKE 'bench%'")
[[ "$rows" == "$TOTAL" ]] || die "插入行数不符：$rows != $TOTAL"
log "插入完成：$rows 行，耗时 ${insert_ms}ms"

db_mb=$(sqlq "SELECT ROUND(SUM(data_length+index_length)/1024/1024,1)
              FROM information_schema.tables
              WHERE table_schema=DATABASE() AND table_name='vpn_access_log'")

printf '\n%-34s %10s\n' "测试项" "耗时(ms)"

# 1) 目标网段反查（C1 的索引）
cidr_ms=$(server_ms "SELECT COUNT(*) FROM vpn_access_log
      WHERE dest_ip_num BETWEEN INET_ATON('10.20.42.0') AND INET_ATON('10.20.42.255')
        AND last_seen >= NOW() - INTERVAL 7 DAY")
printf '%-34s %10s\n' "目标网段反查（7 天）" "$cidr_ms"

# 2) 单目标 + 时间范围
dest_ms=$(server_ms "SELECT COUNT(*) FROM vpn_access_log
      WHERE dest_ip='10.20.7.8' AND last_seen >= NOW() - INTERVAL 7 DAY")
printf '%-34s %10s\n' "单目标 + 时间范围" "$dest_ms"

# 3) 用户 + 时间范围
user_ms=$(server_ms "SELECT COUNT(*) FROM vpn_access_log
      WHERE username='bench-user' AND last_seen >= NOW() - INTERVAL 7 DAY")
printf '%-34s %10s\n' "用户 + 时间范围" "$user_ms"

# 4) 统计聚合
stats_ms=$(server_ms "SELECT COUNT(*), COUNT(DISTINCT username), COUNT(DISTINCT dest_ip),
             SUM(bytes_up), SUM(bytes_down)
      FROM vpn_access_log WHERE last_seen >= NOW() - INTERVAL 7 DAY")
printf '%-34s %10s\n' "统计聚合" "$stats_ms"

# 5) 导出（页面上限 1 万行）
export_ms=$(server_ms "SELECT id,session_id,username,virtual_ip,dest_ip,action,
             bytes_up,bytes_down,first_seen,last_seen
      FROM vpn_access_log WHERE last_seen >= NOW() - INTERVAL 7 DAY
      ORDER BY last_seen DESC, id DESC LIMIT 10000")
printf '%-34s %10s\n' "导出 1 万行" "$export_ms"

# 6) 分批清理（模拟 retention）
start=$(MS)
sql -e "DELETE FROM vpn_access_log
        WHERE session_id LIKE 'bench%' AND last_seen < NOW() - INTERVAL 1 DAY
        LIMIT 5000" >/dev/null
delete_ms=$(( $(MS) - start ))
printf '%-34s %10s\n' "分批删除 5000 行" "$delete_ms"

printf '\n%-34s %10s\n' "vpn_access_log 大小(MB)" "$db_mb"
printf '%-34s %10s\n' "总行数" "$(sqlq "SELECT COUNT(*) FROM vpn_access_log")"

plan=$(sqlq "EXPLAIN SELECT COUNT(*) FROM vpn_access_log
             WHERE dest_ip_num BETWEEN INET_ATON('10.20.42.0') AND INET_ATON('10.20.42.255')
               AND last_seen >= NOW() - INTERVAL 7 DAY" | awk -F'\t' '{print $(NF-4)}')
printf '%-34s %10s\n' "网段查询使用的索引" "${plan:-unknown}"

if [[ "$plan" != *idx_vpn_access_log_dest_num* ]]; then
    die "网段查询没有走 idx_vpn_access_log_dest_num（实际：${plan:-unknown}）"
fi

log "完成"