SET NAMES utf8mb4;

-- 密码策略：管理员与 VPN 用户共用。默认 12 位、不强制复杂度，
-- 保持与旧版本行为接近（旧版本下限是 8 位）。
INSERT IGNORE INTO vpn_settings (name, value) VALUES
  ('password_min_length', '12'),
  ('password_require_complexity', '0');