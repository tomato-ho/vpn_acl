SET NAMES utf8mb4;

-- 按目标网段反查（dest_cidr）原来写的是
--   WHERE INET_ATON(dest_ip) BETWEEN ...
-- 表达式无法使用 idx_vpn_access_log_dest（dest_ip 是字符串），
-- 数据量大时会退化成全表扫描。
--
-- 增加一个持久化生成列 + 复合索引，查询改为 dest_ip_num BETWEEN。
ALTER TABLE vpn_access_log
  ADD COLUMN dest_ip_num INT UNSIGNED
    AS (INET_ATON(dest_ip)) STORED,
  ADD KEY idx_vpn_access_log_dest_num (dest_ip_num, last_seen);