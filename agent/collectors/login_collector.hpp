#pragma once

#include "collector.hpp"

#include <algorithm>
#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <system_error>
#include <vector>

namespace thewatcher::agent
{

/// The text of a fixed-size field that is NUL-terminated only when it is not full.
template <size_t N>
std::string bounded_text(const char (&field)[N])
{
    return std::string(field, std::find(field, field + N, '\0'));
}

/// Whether a file of fixed-size records ends inside one. What was cut off could
/// have been a login. A file whose size is not known is not said to.
inline bool ends_inside_record(const std::filesystem::path& path, size_t record_size)
{
    std::error_code error;
    const auto size = std::filesystem::file_size(path, error);
    return !error && size % record_size != 0;
}

/// Who is logged in: `utmpx` (Linux, FreeBSD, NetBSD, DragonFly), `utmp`
/// (OpenBSD) or the Remote Desktop Services API (Windows). Where nothing can
/// answer, `available` stays false, so silence is not taken for "no one".
class LoginCollector final : public Collector
{
public:
    std::string_view name() const noexcept override
    {
        return "logins";
    }
    void update(SystemMetrics& metrics) override;

private:
    bool warned_ = false; // a failure is logged once, not every pass
};

} // namespace thewatcher::agent
