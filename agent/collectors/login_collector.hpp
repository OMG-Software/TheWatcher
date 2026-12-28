#pragma once

#include "collector.hpp"

#include <algorithm>
#include <cstddef>
#include <optional>
#include <string>
#include <vector>

namespace thewatcher::agent
{

/// The text of a fixed-size field that is NUL-terminated only when it is not full.
template <size_t N>
std::string bounded_text(const char (&field)[N])
{
    return std::string(field, std::find(field, field + N, '\0'));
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
