#pragma once

#include "vpn/db.h"

#include <cstddef>
#include <string>

namespace vpn::service {

struct PasswordPolicy {
    std::size_t min_length{12};
    bool require_complexity{false};
};

// 从 vpn_settings 读取 password_min_length / password_require_complexity。
// 缺失或非法时返回默认值（12 位、不要求复杂度）。
PasswordPolicy load_password_policy(Db& db);

// 通过返回空字符串；否则返回可直接展示给管理员的错误信息。
std::string check_password_policy(const std::string& password,
                                  const std::string& username,
                                  const PasswordPolicy& policy);

} // namespace vpn::service