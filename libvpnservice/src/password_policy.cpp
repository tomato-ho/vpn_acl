#include "vpn/service/password_policy.h"

#include "vpn/util.h"

#include <cctype>
#include <string>

namespace vpn::service {
namespace {

constexpr std::size_t kMaxLength = 256;

// 只拦截最典型的弱口令，不做字典库（避免误伤且不需要网络依赖）。
const char* kCommonPasswords[] = {
    "password", "password1", "passw0rd", "12345678", "123456789",
    "1234567890", "qwerty123", "qwertyuiop", "admin123", "administrator",
    "letmein", "welcome1", "iloveyou", "abc12345",
};

} // namespace

PasswordPolicy load_password_policy(Db& db) {
    PasswordPolicy policy;
    try {
        const auto rows = db.query(
            "SELECT name, value FROM vpn_settings WHERE name IN "
            "('password_min_length', 'password_require_complexity')");
        for (const auto& row : rows) {
            if (row.size() < 2) {
                continue;
            }
            if (row[0] == "password_min_length") {
                try {
                    const auto parsed = std::stoul(row[1]);
                    if (parsed >= 8 && parsed <= 128) {
                        policy.min_length = parsed;
                    }
                } catch (const std::exception&) {
                }
            } else if (row[0] == "password_require_complexity") {
                policy.require_complexity =
                    (row[1] == "1" || to_lower(row[1]) == "true");
            }
        }
    } catch (const std::exception&) {
        // 设置读不到时退回默认策略，不让登录/改密因此失败。
    }
    return policy;
}

std::string check_password_policy(const std::string& password,
                                  const std::string& username,
                                  const PasswordPolicy& policy) {
    if (password.empty()) {
        return "password must not be empty";
    }
    if (password.size() < policy.min_length) {
        return "password must be at least " +
               std::to_string(policy.min_length) + " bytes";
    }
    if (password.size() > kMaxLength) {
        return "password must be at most " + std::to_string(kMaxLength) +
               " bytes";
    }

    bool all_same = true;
    for (const char ch : password) {
        if (ch != password.front()) {
            all_same = false;
            break;
        }
    }
    if (all_same) {
        return "password must not repeat a single character";
    }

    const std::string lower = to_lower(password);
    for (const char* common : kCommonPasswords) {
        if (lower == common) {
            return "password is too common";
        }
    }

    // 用户名长度太短时（如 ab）匹配会误伤正常密码。
    if (username.size() >= 3) {
        const std::string name = to_lower(username);
        if (lower.find(name) != std::string::npos) {
            return "password must not contain the username";
        }
    }

    if (policy.require_complexity) {
        bool has_lower = false;
        bool has_upper = false;
        bool has_digit = false;
        bool has_symbol = false;
        for (const unsigned char ch : password) {
            if (std::islower(ch)) {
                has_lower = true;
            } else if (std::isupper(ch)) {
                has_upper = true;
            } else if (std::isdigit(ch)) {
                has_digit = true;
            } else {
                has_symbol = true;
            }
        }
        const int classes = static_cast<int>(has_lower) +
                            static_cast<int>(has_upper) +
                            static_cast<int>(has_digit) +
                            static_cast<int>(has_symbol);
        if (classes < 3) {
            return "password must contain at least 3 of: lowercase, "
                   "uppercase, digit, symbol";
        }
    }

    return {};
}

} // namespace vpn::service