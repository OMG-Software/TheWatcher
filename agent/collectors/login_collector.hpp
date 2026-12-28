#pragma once

#include "collector.hpp"

#include <algorithm>
#include <cstddef>
#include <istream>
#include <optional>
#include <string>
#include <type_traits>
#include <vector>

namespace thewatcher::agent
{

/// The text of a fixed-size field that is NUL-terminated only when it is not full.
template <size_t N>
std::string bounded_text(const char (&field)[N])
{
    return std::string(field, std::find(field, field + N, '\0'));
}

/// Every fixed-size record of a stream; none when it is not open, or does not end cleanly after
/// one, because of a read error or a record that was cut short. What is missing
/// then could be a login.
template <typename Record>
std::optional<std::vector<Record>> read_records(std::istream& in)
{
    static_assert(std::is_trivially_copyable_v<Record>);
    if (!in)
        return std::nullopt; // a file that could not be opened
    std::vector<Record> records;
    Record record;
    while (in.read(reinterpret_cast<char*>(&record), sizeof(record)))
        records.push_back(record);
    if (in.bad() || in.gcount() != 0)
        return std::nullopt;
    return records;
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
