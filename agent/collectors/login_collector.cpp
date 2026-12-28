#include "login_collector.hpp"

#include "common/SingleLog.hpp"

#include <cstdint>
#include <utility>

#if defined(_WIN32)
#include <windows.h>
#include <wtsapi32.h>
#elif defined(__OpenBSD__)
#include <fstream>

#include <utmp.h>
#elif defined(__linux__) || defined(__FreeBSD__) || defined(__NetBSD__) || defined(__DragonFly__)
#include <cerrno>

#include <signal.h>
#include <utmpx.h>
#if defined(__linux__)
#include <paths.h>
#endif
#else
#error "Unsupported platform"
#endif

namespace thewatcher::agent
{

namespace
{

    using Sessions = std::vector<LoginSession>;

#if defined(_WIN32)

    // Memory a WTS call allocated.
    class WtsMemory
    {
    public:
        explicit WtsMemory(void* memory) noexcept
            : memory_(memory)
        {
        }
        ~WtsMemory()
        {
            WTSFreeMemory(memory_);
        }
        WtsMemory(const WtsMemory&) = delete;
        WtsMemory& operator=(const WtsMemory&) = delete;

    private:
        void* memory_;
    };

    std::string narrow(const wchar_t* text, size_t capacity)
    {
        const auto length = static_cast<int>(std::find(text, text + capacity, L'\0') - text);
        if (length == 0)
            return {};
        const int size = WideCharToMultiByte(CP_UTF8, 0, text, length, nullptr, 0, nullptr, nullptr);
        std::string out(static_cast<size_t>(size), '\0');
        WideCharToMultiByte(CP_UTF8, 0, text, length, out.data(), size, nullptr, nullptr);
        return out;
    }

    // Whether a session query that just failed did so because the session is gone.
    bool session_has_ended() noexcept
    {
        const DWORD error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_CTX_WINSTATION_NOT_FOUND;
    }

    // The computer a Remote Desktop session comes from; empty for the console.
    std::string client_name(DWORD session_id)
    {
        LPWSTR buffer = nullptr;
        DWORD bytes = 0;
        if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session_id, WTSClientName, &buffer, &bytes))
            return {};
        const WtsMemory memory(buffer);
        return narrow(buffer, bytes / sizeof(wchar_t));
    }

    uint64_t filetime_to_unix_ms(int64_t filetime) noexcept
    {
        constexpr int64_t unix_epoch_ms = 11'644'473'600'000; // 1970 in FILETIME milliseconds
        const int64_t ms = filetime / 10'000 - unix_epoch_ms;
        return ms > 0 ? static_cast<uint64_t>(ms) : 0;
    }

    std::optional<Sessions> read_sessions()
    {
        PWTS_SESSION_INFOW list = nullptr;
        DWORD count = 0;
        if (!WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &list, &count))
            return std::nullopt;
        const WtsMemory list_memory(list);

        Sessions out;
        for (DWORD i = 0; i < count; ++i)
        {
            // A disconnected session is still logged in.
            if (list[i].State != WTSActive && list[i].State != WTSDisconnected)
                continue;
            LPWSTR buffer = nullptr;
            DWORD bytes = 0;
            if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, list[i].SessionId, WTSSessionInfo, &buffer,
                                             &bytes))
            {
                if (session_has_ended())
                    continue;
                return std::nullopt; // it may be a login, so "no one" would be a guess
            }
            const WtsMemory info_memory(buffer);
            if (bytes < sizeof(WTSINFOW))
                return std::nullopt;
            const auto& info = *reinterpret_cast<const WTSINFOW*>(buffer);
            const auto user = narrow(info.UserName, std::size(info.UserName));
            if (user.empty())
                continue; // the services session or a login screen
            const auto domain = narrow(info.Domain, std::size(info.Domain));

            LoginSession session;
            session.username = domain.empty() ? user : domain + "\\" + user;
            session.terminal = narrow(info.WinStationName, std::size(info.WinStationName));
            session.remote_host = client_name(list[i].SessionId);
            session.login_time_ms = filetime_to_unix_ms(info.LogonTime.QuadPart);
            out.push_back(std::move(session));
        }
        return out;
    }

#elif defined(__OpenBSD__)

    std::optional<Sessions> read_sessions()
    {
        std::ifstream file(_PATH_UTMP, std::ios::binary);
        if (!file)
            return std::nullopt;

        Sessions out;
        struct utmp entry;
        while (file.read(reinterpret_cast<char*>(&entry), sizeof(entry)))
        {
            LoginSession session;
            session.username = bounded_text(entry.ut_name);
            if (session.username.empty())
                continue; // a terminal no one is logged in on
            session.terminal = bounded_text(entry.ut_line);
            session.remote_host = bounded_text(entry.ut_host);
            session.login_time_ms = entry.ut_time > 0 ? static_cast<uint64_t>(entry.ut_time) * 1000 : 0;
            out.push_back(std::move(session));
        }
        // Anything but a clean end leaves out records that could be logins.
        if (!file.eof() || file.gcount() != 0)
            return std::nullopt;
        return out;
    }

#else

    // Rewinds and closes the utmpx database around one pass over it.
    class UtmpxPass
    {
    public:
        UtmpxPass()
        {
            setutxent();
        }
        ~UtmpxPass()
        {
            endutxent();
        }
        UtmpxPass(const UtmpxPass&) = delete;
        UtmpxPass& operator=(const UtmpxPass&) = delete;
    };

    bool is_alive(pid_t pid) noexcept
    {
        return pid > 0 && (kill(pid, 0) == 0 || errno != ESRCH);
    }

    std::optional<Sessions> read_sessions()
    {
#if defined(__linux__)
        // glibc takes a record that was cut short for the end of the file.
        if (ends_inside_record(_PATH_UTMP, sizeof(utmpx)))
            return std::nullopt;
#endif
        const UtmpxPass pass;
        bool any_record = false;
        Sessions out;
        while (const utmpx* entry = getutxent())
        {
            any_record = any_record || entry->ut_type != EMPTY;
            // A login whose process died without tidying up is not one.
            if (entry->ut_type != USER_PROCESS || !is_alive(entry->ut_pid))
                continue;
            LoginSession session;
            session.username = bounded_text(entry->ut_user);
            if (session.username.empty())
                continue;
            session.terminal = bounded_text(entry->ut_line);
            session.remote_host = bounded_text(entry->ut_host);
            if (session.remote_host.starts_with(':'))
                session.remote_host.clear(); // the local X display
            session.login_time_ms = entry->ut_tv.tv_sec > 0 ? static_cast<uint64_t>(entry->ut_tv.tv_sec) * 1000 : 0;
            out.push_back(std::move(session));
        }
        // A system that keeps utmpx records at least its boot; without any
        // record nobody writes to it (musl), and who is logged in is unknown.
        if (!any_record)
            return std::nullopt;
        return out;
    }

#endif

} // namespace

void LoginCollector::update(SystemMetrics& metrics)
{
    metrics.logins = {};
    auto sessions = read_sessions();
    if (!sessions)
    {
        if (!std::exchange(warned_, true))
            LOG_WARNING("Login collector cannot tell who is logged in on this system");
        return;
    }
    warned_ = false;
    metrics.logins.available = true;
    metrics.logins.sessions = std::move(*sessions);
}

} // namespace thewatcher::agent
