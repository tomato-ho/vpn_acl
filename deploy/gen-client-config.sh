#!/usr/bin/env bash
#
# 生成客户端配置包（.ovpn + 使用说明，打成 tar.gz）。
#
#   ./deploy/gen-client-config.sh --host vpn.example.com
#   ./deploy/gen-client-config.sh --host 203.0.113.10 --port 1194 --name acme
#
# 默认读取：
#   服务端配置  deploy/openvpn/server.conf
#   证书目录    .env 的 VPN_OPENVPN_CERTS（默认 /etc/openvpn/server）
#
# 只支持「用户名 + 密码」模式（verify-client-cert none）；
# 如果服务端要求客户端证书，脚本会直接退出并提示。
#
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

log() { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[警告]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[错误]\033[0m %s\n' "$*" >&2; exit 1; }

SERVER_CONF=deploy/openvpn/server.conf
HOST=""
PORT=""
NAME="vpn-acl"
OUT_DIR=""
FORCE=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --host) HOST=${2:?}; shift ;;
        --port) PORT=${2:?}; shift ;;
        --name) NAME=${2:?}; shift ;;
        --out) OUT_DIR=${2:?}; shift ;;
        --server-conf) SERVER_CONF=${2:?}; shift ;;
        --certs) CERTS_OVERRIDE=${2:?}; shift ;;
        --force) FORCE=1 ;;
        -h|--help) sed -n '3,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "未知参数：$1" ;;
    esac
    shift
done

[[ -f "$SERVER_CONF" ]] || die "找不到服务端配置：$SERVER_CONF"

env_value() {
    [[ -f .env ]] || return 0
    { grep -E "^$1=" .env || true; } | tail -1 | cut -d= -f2-
}

CERTS=${CERTS_OVERRIDE:-$(env_value VPN_OPENVPN_CERTS)}
CERTS=${CERTS:-/etc/openvpn/server}
[[ -d "$CERTS" ]] || die "证书目录不存在：$CERTS"

conf_value() {
    awk -v key="$1" '
        $1 == key && $1 !~ /^#/ { print $2; exit }
    ' "$SERVER_CONF"
}

PORT=${PORT:-$(conf_value port)}
PORT=${PORT:-1194}
PROTO=$(conf_value proto)
PROTO=${PROTO:-udp}
TOPOLOGY=$(conf_value topology)
TLS_AUTH_LINE=$(conf_value tls-auth)
TLS_CRYPT_LINE=$(conf_value tls-crypt)
VERIFY_CERT=$(conf_value verify-client-cert)

[[ "$VERIFY_CERT" != "require" ]] ||
    die "server.conf 要求客户端证书（verify-client-cert require），
本脚本只支持用户名密码模式。请改用证书发放流程，或把服务端改为 none。"

if [[ -n "$TLS_CRYPT_LINE" && -n "$TLS_AUTH_LINE" ]]; then
    die "server.conf 同时配置了 tls-auth 和 tls-crypt，无法确定客户端模式"
fi

if [[ "$TOPOLOGY" != "subnet" && -n "$TOPOLOGY" ]]; then
    warn "topology=$TOPOLOGY，建议服务端使用 subnet（固定 IP 依赖它）"
fi

[[ -f "$CERTS/ca.crt" ]] || die "缺少 $CERTS/ca.crt"

# tls 模式：tls-crypt 用 <tls-crypt>，tls-auth 用 <tls-auth> + key-direction 1
TLS_MODE="none"
TLS_KEY=""
if [[ -n "$TLS_CRYPT_LINE" ]]; then
    TLS_MODE="tls-crypt"
    TLS_KEY=$(basename "$TLS_CRYPT_LINE")
elif [[ -n "$TLS_AUTH_LINE" ]]; then
    TLS_MODE="tls-auth"
    TLS_KEY=$(basename "$TLS_AUTH_LINE")
fi
if [[ "$TLS_MODE" != "none" && ! -f "$CERTS/$TLS_KEY" ]]; then
    die "缺少静态密钥：$CERTS/$TLS_KEY"
fi

if [[ -z "$HOST" ]]; then
    HOST=$(hostname -I 2>/dev/null | awk '{print $1}')
    [[ -n "$HOST" ]] || die "无法自动判断服务器地址，请用 --host 指定"
    warn "未指定 --host，使用本机地址 $HOST（仅适合内网测试）"
fi

OUT_DIR=${OUT_DIR:-"dist/$NAME"}
if [[ -d "$OUT_DIR" && $FORCE -ne 1 ]]; then
    die "输出目录已存在：$OUT_DIR（加 --force 覆盖）"
fi
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

OVPN="$OUT_DIR/$NAME.ovpn"
log "生成 $OVPN（remote $HOST:$PORT/$PROTO，$TLS_MODE）"
{
    echo "client"
    echo "dev tun"
    echo "proto $PROTO"
    echo "remote $HOST $PORT"
    echo "resolv-retry infinite"
    echo "nobind"
    echo "persist-key"
    echo "persist-tun"
    echo "auth-user-pass"
    echo "auth-nocache"
    echo "remote-cert-tls server"
    echo "verb 3"
    echo
    echo "<ca>"
    cat "$CERTS/ca.crt"
    echo "</ca>"
    if [[ "$TLS_MODE" != "none" ]]; then
        echo
        echo "<$TLS_MODE>"
        cat "$CERTS/$TLS_KEY"
        echo "</$TLS_MODE>"
        if [[ "$TLS_MODE" == "tls-auth" ]]; then
            echo "key-direction 1"
        fi
    fi
} > "$OVPN"
chmod 0644 "$OVPN"

cat > "$OUT_DIR/使用说明.txt" <<EOF
VPN 客户端配置（$NAME）

一、连接前需要的信息
  服务器：$HOST
  端口：  $PORT/$PROTO
  账号：  由管理员分配
  密码：  由管理员分配

二、Windows / macOS / 手机
  1. 安装 OpenVPN Connect（官方客户端）；
  2. 导入本目录下的 $NAME.ovpn；
  3. 点击连接，输入账号和密码。

三、Linux 命令行
  sudo openvpn --config $NAME.ovpn
  （会提示输入用户名和密码）

四、说明
  - 本文件包含 CA 证书和静态密钥，请勿公开分享；
  - 能访问哪些资源由管理员按用户/组配置，不是"连上就全通"；
  - 连接失败时先检查电脑时间是否准确（时钟偏差会导致证书校验失败）；
  - 账号或密码错误请联系管理员重置，系统没有自助改密入口。

五、故障排查
  - "certificate is not yet valid"：本机或服务器时间不对；
  - "AUTH_FAILED"：账号、密码错误，或账号已被禁用；
  - 能连上但访问不了：目标不在你的授权范围内，联系管理员。
EOF
chmod 0644 "$OUT_DIR/使用说明.txt"

ARCHIVE="$OUT_DIR.tar.gz"
tar -czf "$ARCHIVE" -C "$(dirname "$OUT_DIR")" "$(basename "$OUT_DIR")"
chmod 0644 "$ARCHIVE"

log "完成"
printf '  配置：%s\n  说明：%s/使用说明.txt\n  压缩包：%s\n' \
    "$OVPN" "$OUT_DIR" "$ARCHIVE"