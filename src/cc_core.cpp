// Lifecycle, configuration and shared report sections.

#include "crashcapture.h"
#include "features/cc_physrecover.h"
#include "features/cc_profile.h"
#include "tools/cc_patch.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(CC_WINDOWS)
#    define WIN32_LEAN_AND_MEAN
#    define NOMINMAX
#    include <windows.h>
#else
#    include <unistd.h>
#    include <fcntl.h>
#    include <sys/stat.h>
#    include <sys/types.h>
#    include <dirent.h>
#endif

namespace CrashCapture
{
    static bool g_initialized = false;
    static uint64_t g_startMs = 0;

    Config& Cfg()
    {
        static Config cfg;
        return cfg;
    }

    uint64_t MonotonicMs()
    {
#if defined(CC_WINDOWS)
        return (uint64_t)GetTickCount64();
#else
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)(ts.tv_nsec / 1000000);
#endif
    }

    // Async-safe UTC breakdown (civil_from_days); localtime_r locks, unsafe in a handler.
    static void UtcBreakdown(long long& y, unsigned& m, unsigned& d, int& sec)
    {
        long long t = (long long)time(NULL);
        sec = (int)(((t % 86400) + 86400) % 86400);
        long long days = (t - sec) / 86400;

        long long z = days + 719468;
        long long era = (z >= 0 ? z : z - 146096) / 146097;
        unsigned doe = (unsigned)(z - era * 146097);
        unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        y = (long long)yoe + era * 400;
        unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        unsigned mp = (5 * doy + 2) / 153;
        d = doy - (153 * mp + 2) / 5 + 1;
        m = mp + (mp < 10 ? 3 : -9);
        y += (m <= 2);
    }

    void UtcStamp(char* out, size_t outsz)
    {
        long long y;
        unsigned m, d;
        int sec;
        UtcBreakdown(y, m, d, sec);
        snprintf(out, outsz, "%04lld-%02u-%02u_%02d-%02d-%02d", y, m, d, sec / 3600, (sec / 60) % 60, sec % 60);
    }

    void UtcStampReadable(char* out, size_t outsz)
    {
        long long y;
        unsigned m, d;
        int sec;
        UtcBreakdown(y, m, d, sec);
        snprintf(out, outsz, "%04lld-%02u-%02u %02d:%02d:%02d", y, m, d, sec / 3600, (sec / 60) % 60, sec % 60);
    }

    void FormatMs(uint64_t ms, char* out, size_t outsz)
    {
        if (ms < 1000)
        {
            snprintf(out, outsz, "%llu ms", (unsigned long long)ms);
            return;
        }
        uint64_t s = ms / 1000;
        uint64_t d = s / 86400;
        uint64_t h = (s / 3600) % 24;
        uint64_t m = (s / 60) % 60;
        uint64_t sec = s % 60;
        if (d)
            snprintf(
                out, outsz, "%llud %lluh %llum %llus", (unsigned long long)d, (unsigned long long)h, (unsigned long long)m, (unsigned long long)sec);
        else if (h)
            snprintf(out, outsz, "%lluh %llum %llus", (unsigned long long)h, (unsigned long long)m, (unsigned long long)sec);
        else if (m)
            snprintf(out, outsz, "%llum %llus", (unsigned long long)m, (unsigned long long)sec);
        else
            snprintf(out, outsz, "%llus", (unsigned long long)sec);
    }

    static const char* CmdlineLookup(const char* name)
    {
        static char buf[8192];
        static char val[512];
        char* toks[256];
        int nt = 0;

#if defined(CC_WINDOWS)
        const char* cl = GetCommandLineA();
        if (!cl)
            return NULL;
        snprintf(buf, sizeof(buf), "%s", cl);
        char* p = buf; // tokenize in place, honoring double quotes
        while (*p && nt < 256)
        {
            while (*p == ' ' || *p == '\t')
                ++p;
            if (!*p)
                break;
            char* start;
            if (*p == '"')
            {
                ++p;
                start = p;
                while (*p && *p != '"')
                    ++p;
            }
            else
            {
                start = p;
                while (*p && *p != ' ' && *p != '\t')
                    ++p;
            }
            if (*p)
                *p++ = 0;
            toks[nt++] = start;
        }
#else
        int fd = open("/proc/self/cmdline", O_RDONLY);
        if (fd < 0)
            return NULL;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0)
            return NULL;
        buf[n] = 0;
        char* p = buf;
        char* end = buf + n; // argv are NUL-separated
        while (p < end && nt < 256)
        {
            toks[nt++] = p;
            p += strlen(p) + 1;
        }
#endif

        for (int i = 0; i < nt; ++i)
        {
            const char* t = toks[i];
            if ((t[0] == '-' || t[0] == '+') && strcmp(t + 1, name) == 0)
            {
                if (i + 1 < nt && toks[i + 1][0] != '-' && toks[i + 1][0] != '+')
                {
                    snprintf(val, sizeof(val), "%s", toks[i + 1]);
                    return val;
                }
                return "1";
            }
        }
        return NULL;
    }

    static const int kCfgFileMax = 64;

    struct CfgFileEntry
    {
        char key[40];
        char value[512];
    };

    static CfgFileEntry s_cfgFile[kCfgFileMax];
    static int s_cfgFileCount = 0;
    static char s_cfgFilePath[1100] = { 0 };

    static void CfgKeyNorm(const char* in, char* out, size_t outsz)
    {
        size_t n = 0;
        for (const char* p = in; *p && n + 1 < outsz; ++p)
        {
            char ch = *p;
            if (ch >= 'A' && ch <= 'Z')
                ch = (char)(ch - 'A' + 'a');
            out[n++] = ch;
        }
        out[n] = 0;
        static const char kPrefix[] = "crashcapture_";
        const size_t plen = sizeof(kPrefix) - 1;
        if (n > plen && strncmp(out, kPrefix, plen) == 0)
            memmove(out, out + plen, n - plen + 1);
    }

    static const char* CfgFileLookup(const char* name)
    {
        char key[40];
        CfgKeyNorm(name, key, sizeof(key));
        for (int i = 0; i < s_cfgFileCount; ++i)
            if (strcmp(s_cfgFile[i].key, key) == 0)
                return s_cfgFile[i].value;
        return NULL;
    }

    static void LoadConfigFile()
    {
        s_cfgFileCount = 0;
        s_cfgFilePath[0] = 0;

        const char* dir = CfgRaw("CRASHCAPTURE_DIR");
        if (!dir || !*dir)
            dir = "crashes";
        snprintf(s_cfgFilePath, sizeof(s_cfgFilePath), "%s/crashcapture.cfg", dir);

#if defined(CC_WINDOWS)
        CreateDirectoryA(dir, NULL);
#else
        mkdir(dir, 0777);
#endif

        FILE* f = fopen(s_cfgFilePath, "r");
        if (!f)
            return;

        char line[1024];
        bool firstLine = true;
        while (fgets(line, sizeof(line), f))
        {
            char* p = line;
            if (firstLine)
            {
                firstLine = false;
                if ((unsigned char)p[0] == 0xEF && (unsigned char)p[1] == 0xBB && (unsigned char)p[2] == 0xBF)
                    p += 3;
            }
            while (*p == ' ' || *p == '\t')
                ++p;
            if (*p == 0 || *p == '\n' || *p == '\r' || *p == '#' || (p[0] == '/' && p[1] == '/'))
                continue;

            char* eq = strchr(p, '=');
            if (!eq)
                continue;
            *eq = 0;

            char* k = p;
            size_t klen = strlen(k);
            while (klen > 0 && (k[klen - 1] == ' ' || k[klen - 1] == '\t'))
                k[--klen] = 0;
            if (!*k)
                continue;

            char* v = eq + 1;
            while (*v == ' ' || *v == '\t')
                ++v;
            size_t vlen = strlen(v);
            while (vlen > 0 && (v[vlen - 1] == '\n' || v[vlen - 1] == '\r' || v[vlen - 1] == ' ' || v[vlen - 1] == '\t'))
                v[--vlen] = 0;
            if (vlen == 0)
                continue;

            for (char* q = v; *q; ++q)
            {
                if (q != v && (q[-1] == ' ' || q[-1] == '\t') && (*q == '#' || (q[0] == '/' && q[1] == '/')))
                {
                    *q = 0;
                    break;
                }
            }
            vlen = strlen(v);
            while (vlen > 0 && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t'))
                v[--vlen] = 0;
            if (vlen == 0)
                continue;

            char key[40];
            CfgKeyNorm(k, key, sizeof(key));
            if (!*key)
                continue;

            int idx = -1;
            for (int i = 0; i < s_cfgFileCount; ++i)
                if (strcmp(s_cfgFile[i].key, key) == 0)
                {
                    idx = i;
                    break;
                }
            if (idx < 0)
            {
                if (s_cfgFileCount >= kCfgFileMax)
                    continue;
                idx = s_cfgFileCount++;
                snprintf(s_cfgFile[idx].key, sizeof(s_cfgFile[idx].key), "%s", key);
            }
            snprintf(s_cfgFile[idx].value, sizeof(s_cfgFile[idx].value), "%s", v);
        }
        fclose(f);
    }

    const char* CfgRaw(const char* name)
    {
        const char* v = getenv(name);
        if (v && *v)
            return v;
        v = CmdlineLookup(name);
        if (v && *v)
            return v;
        return CfgFileLookup(name);
    }

    static int EnvInt(const char* name, int def)
    {
        const char* v = CfgRaw(name);
        if (!v || !*v)
            return def;
        return atoi(v);
    }

    static void LoadConfig()
    {
        Config& c = Cfg();
        c.timeout_sec = EnvInt("CRASHCAPTURE_TIMEOUT", 10);
        c.hang_kill_sec = EnvInt("CRASHCAPTURE_HANG_KILL", 30);
        c.max_age_days = EnvInt("CRASHCAPTURE_MAX_AGE_DAYS", 14);
        c.loopbreak = EnvInt("CRASHCAPTURE_LOOPBREAK", 1) != 0;
        c.phys_resume = EnvInt("CRASHCAPTURE_PHYS_RESUME", 1) != 0;
        c.phys_recover = EnvInt("CRASHCAPTURE_PHYS_RECOVER", 1) != 0;
        c.phys_pin = EnvInt("CRASHCAPTURE_PHYS_PIN", 0) != 0;
        c.debug = EnvInt("CRASHCAPTURE_DEBUG", 0) != 0;
        Log::SetDebug(c.debug);
        c.phys_hook = EnvInt("CRASHCAPTURE_PHYS_HOOK", 1) != 0;
        c.phys_hook_ms = EnvInt("CRASHCAPTURE_PHYS_HOOK_MS", 250);
        if (c.phys_hook_ms < 20)
            c.phys_hook_ms = 20;
        c.report_debounce_sec = EnvInt("CRASHCAPTURE_REPORT_DEBOUNCE", 15);
        if (c.report_debounce_sec < 0)
            c.report_debounce_sec = 0;
        c.hang_map = EnvInt("CRASHCAPTURE_HANG_MAP", 1) != 0;
        c.hang_map_samples = EnvInt("CRASHCAPTURE_HANG_MAP_SAMPLES", 16);
        if (c.hang_map_samples < 1)
            c.hang_map_samples = 1;
        if (c.hang_map_samples > 64)
            c.hang_map_samples = 64;
        c.hang_map_interval_ms = EnvInt("CRASHCAPTURE_HANG_MAP_INTERVAL_MS", 10);
        if (c.hang_map_interval_ms < 1)
            c.hang_map_interval_ms = 1;
        if (c.hang_map_interval_ms > 5000)
            c.hang_map_interval_ms = 5000;
        c.threads = EnvInt("CRASHCAPTURE_THREADS", 1) != 0;
        c.phys_resolve_delay = EnvInt("CRASHCAPTURE_PHYS_RESOLVE_DELAY", 3);
        if (c.phys_resolve_delay < 0)
            c.phys_resolve_delay = 0;
        c.phys_defer_eps_us = EnvInt("CRASHCAPTURE_PHYS_DEFER_EPS_US", 0);
        if (c.phys_defer_eps_us < 0)
            c.phys_defer_eps_us = 0;

// First-chance VEH off on the client: the D3D/ShaderAPI bring-up uses SEH as control flow and intercepting it can break startup.
#ifdef INTERFACE_PLUGIN
        c.firstchance = EnvInt("CRASHCAPTURE_FIRSTCHANCE", 1) != 0;
#else
        c.firstchance = EnvInt("CRASHCAPTURE_FIRSTCHANCE", 0) != 0;
#endif

        c.window_watchdog = EnvInt("CRASHCAPTURE_WINDOW_WATCHDOG", 1) != 0;
        c.lua_heartbeat = EnvInt("CRASHCAPTURE_LUA_HEARTBEAT", 1) != 0;
        c.manual_dump = EnvInt("CRASHCAPTURE_MANUAL_DUMP", 1) != 0;
        c.console = EnvInt("CRASHCAPTURE_CONSOLE", 0) != 0;
        c.symbols = EnvInt("CRASHCAPTURE_SYMBOLS", 1) != 0;
        c.engine_error = EnvInt("CRASHCAPTURE_ENGINE_ERROR", 1) != 0;
        c.frame_profile = EnvInt("CRASHCAPTURE_FRAME_PROFILE", 1) != 0;
        c.profile = EnvInt("CRASHCAPTURE_PROFILE", 0) != 0;
        c.profile_window = EnvInt("CRASHCAPTURE_PROFILE_WINDOW", 300);
        if (c.profile_window < 0)
            c.profile_window = 0;
        c.memapi = EnvInt("CRASHCAPTURE_MEMAPI", 0) != 0;
        c.patches = EnvInt("CRASHCAPTURE_PATCHES", 1) != 0;
        c.client_lua = EnvInt("CRASHCAPTURE_CLIENT_LUA", 0) != 0;

        // store crashes in <gmod-root>/crashes
        const char* dir = CfgRaw("CRASHCAPTURE_DIR");
        if (!dir || !*dir)
            dir = "crashes";
        snprintf(c.dir, sizeof(c.dir), "%s", dir);

        // optional Lua script for live memory diagnostics on a crash
        const char* script = CfgRaw("CRASHCAPTURE_SCRIPT");
        snprintf(c.script, sizeof(c.script), "%s", script ? script : "");

#if defined(CC_WINDOWS)
        CreateDirectoryA(c.dir, NULL);
#else
        mkdir(c.dir, 0777);
#endif
    }

    static int PruneOldReports()
    {
        int days = Cfg().max_age_days;
        if (days <= 0)
            return 0;
        const char* dir = Cfg().dir;
        int deleted = 0;

#if defined(CC_WINDOWS)
        char pattern[1100];
        snprintf(pattern, sizeof(pattern), "%s\\*.md", dir);
        WIN32_FIND_DATAA fd;
        HANDLE h = FindFirstFileA(pattern, &fd);
        if (h == INVALID_HANDLE_VALUE)
            return 0;

        FILETIME nowft;
        GetSystemTimeAsFileTime(&nowft);
        ULARGE_INTEGER now;
        now.LowPart = nowft.dwLowDateTime;
        now.HighPart = nowft.dwHighDateTime;
        ULONGLONG maxAge = (ULONGLONG)days * 24ull * 3600ull * 10000000ull; // 100ns units

        do
        {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                continue;
            ULARGE_INTEGER w;
            w.LowPart = fd.ftLastWriteTime.dwLowDateTime;
            w.HighPart = fd.ftLastWriteTime.dwHighDateTime;
            if (now.QuadPart > w.QuadPart && (now.QuadPart - w.QuadPart) > maxAge)
            {
                char full[1200];
                snprintf(full, sizeof(full), "%s\\%s", dir, fd.cFileName);
                if (DeleteFileA(full))
                    ++deleted;
            }
        } while (FindNextFileA(h, &fd));
        FindClose(h);
#else
        DIR* d = opendir(dir);
        if (!d)
            return 0;
        time_t now = time(NULL);
        time_t maxAge = (time_t)days * 24 * 3600;
        struct dirent* e;
        while ((e = readdir(d)) != NULL)
        {
            const char* nm = e->d_name;
            size_t len = strlen(nm);
            if (len < 4 || strcmp(nm + len - 3, ".md") != 0)
                continue;
            char full[1200];
            snprintf(full, sizeof(full), "%s/%s", dir, nm);
            struct stat st;
            if (stat(full, &st) != 0 || !S_ISREG(st.st_mode))
                continue;
            if (now > st.st_mtime && (now - st.st_mtime) > maxAge)
            {
                if (unlink(full) == 0)
                    ++deleted;
            }
        }
        closedir(d);
#endif

        if (deleted > 0)
            Log::F("[Crash Capture] pruned %d old report(s) (older than %d day(s)) from %s\n", deleted, days, dir);
        return deleted;
    }

    void Init()
    {
        if (g_initialized)
            return;

        LoadConfigFile();

        {
            const char* dis = CfgRaw("CRASHCAPTURE_DISABLE");
            if (dis && atoi(dis) != 0)
            {
                g_initialized = true;
                return;
            }
        }

        g_initialized = true;
        g_startMs = MonotonicMs();

        LoadConfig();
        Log::OpenSession();
        Log::Debug("Crash Capture - v" CC_VERSION " " CC_OS "/" CC_ARCH "/" CC_CONFIG "/" CC_SIDE " (" CC_BUILD ")\n");
        if (s_cfgFileCount > 0)
            Log::Notice("Crash Capture - config file %s (%d key(s))\n", s_cfgFilePath, s_cfgFileCount);
        PruneOldReports();

        // client preloading can cause issues of loading into telemetry, this fixes that.
        bool deferArm = false;
#if defined(CC_WINDOWS) && defined(INTERFACE_PRELOAD)
        deferArm = Cfg().window_watchdog && Cfg().timeout_sec > 0;
        if (deferArm && !CfgRaw("CRASHCAPTURE_FIRSTCHANCE"))
            Cfg().firstchance = true;
#endif
        if (deferArm)
        {
            Watchdog::Start(true); // gate thread installs handlers once lua appears
            return;
        }

        InstallHandlers();
        if (Cfg().timeout_sec > 0)
            Watchdog::Start(false);
    }

    // Resolve modules + Lua, install handlers, print the armed banner.
    void InstallHandlers()
    {
        Log::Debug("[Crash Capture] Installing Handlers\n");
        Modules::Refresh();
        Lua::RefreshStates();
        Platform::Install();

#if defined(CC_WINDOWS)
        char abdir[1024] = { 0 };
        if (!GetFullPathNameA(Cfg().dir, sizeof(abdir), abdir, NULL))
            snprintf(abdir, sizeof(abdir), "%s", Cfg().dir);
#else
        char abdir[1024] = { 0 };
        {
            char cwd[1024] = { 0 };
            if (getcwd(cwd, sizeof(cwd)))
                snprintf(abdir, sizeof(abdir), "%s/%s", cwd, Cfg().dir);
            else
                snprintf(abdir, sizeof(abdir), "%s", Cfg().dir);
        }
#endif

#if defined(CC_SERVER)
        Log::F("CrashCapture - v" CC_VERSION " " CC_OS "/" CC_ARCH "/" CC_CONFIG "/" CC_SIDE " - " __TIME__ " " __DATE__ "\nreports -> %s\n", abdir);
#endif

#ifndef INTERFACE_PLUGIN
        Lua::InstallSideloadBootstrap();
#endif
    }

    void Shutdown()
    {
        if (!g_initialized)
            return;
        Watchdog::Stop();
        Platform::Uninstall();
        g_initialized = false;
        Log::Str("[Crash Capture] disarmed.\n");
        Log::CloseSession();
    }

    bool Ready()
    {
        return g_initialized;
    }

    void Pulse(int realm)
    {
        if (!g_initialized)
            return;
        static bool first = true;
        if (first)
        {
            first = false;
            Log::Debug("[Crash Capture] first pulse\n");
        }
        Watchdog::Pulse(realm);
        Log::PumpConsole();
#if defined(CC_LINUX) // TODO: windows at some point.
        Phys::Recover::PollGameThread();
#endif
        Profile::Poll();
        Lua::PollRecovery();
        Lua::PollReady();
        Patch::DrainQueue();
    }

    const char* StallClassName(int cls)
    {
        switch (cls)
        {
            case STALL_PHYSICS:
                return "physics";
            case STALL_NATIVE:
                return "native";
            case STALL_LUA_INTERP:
                return "lua";
            case STALL_LUA_JIT:
                return "lua-jit";
            default:
                return "unknown";
        }
    }

    void Grace(int seconds)
    {
        uint64_t until = MonotonicMs() + (uint64_t)seconds * 1000ull;
        if (until > g_graceUntilMs)
            g_graceUntilMs = until;
        g_graceAnchorPulse = g_lastPulseMs.load();
    }

    void DumpNow(const char* reason)
    {
        Platform::DumpThread("dump", reason ? reason : "manual dump_now");
    }

    void Kill(const char* reason)
    {
        Log::F("[Crash Capture] kill requested (%s); terminating process.\n", reason && *reason ? reason : "crashcapture.kill");
        Log::Flush();
#if defined(CC_WINDOWS)
        TerminateProcess(GetCurrentProcess(), 0xDEAD);
#else
        _exit(0xDE);
#endif
    }

    // --------- core-report ---

    static char g_ctxKind[64] = { 0 };
    static char g_ctxReason[256] = { 0 };
    static uintptr_t g_ctxFault = 0;
    static char g_mapName[128] = { 0 };
    static uint64_t g_mapStartMs = 0;

    void Report::SetContext(const char* kind, const char* reason, uintptr_t fault)
    {
        snprintf(g_ctxKind, sizeof(g_ctxKind), "%s", kind ? kind : "");
        snprintf(g_ctxReason, sizeof(g_ctxReason), "%s", reason ? reason : "");
        g_ctxFault = fault;
    }

    void Report::SetMapName(const char* name)
    {
        const char* nn = name ? name : "";
        if (!g_mapName[0] || strcmp(g_mapName, nn) != 0)
            g_mapStartMs = MonotonicMs();
        snprintf(g_mapName, sizeof(g_mapName), "%s", nn);
    }

    const char* Report::MapName()
    {
        return g_mapName[0] ? g_mapName : NULL;
    }

    uint64_t Report::MapTimeMs()
    {
        return g_mapStartMs ? MonotonicMs() - g_mapStartMs : 0;
    }

    const char* Report::Kind()
    {
        return g_ctxKind;
    }

    const char* Report::Reason()
    {
        return g_ctxReason;
    }

    uintptr_t Report::Fault()
    {
        return g_ctxFault;
    }

    uint64_t Report::Uptime()
    {
        return MonotonicMs() - g_startMs;
    }

    // I had to do this, please.
    const char* Report::Meme()
    {
        static const char* const DehMemes[] = {
            "i think something has happened.",
            "there appears to be a problem...",
            "shiver me timbers, the game's shitting itself.",
            "ah jezz rick we broke it...",
            "freeman, stop fucking with the microwave!!!",
            "ah shit, here we go again.",
            "blueshank everything is broken.",
            "dude this code is ass.",
            "well fuck, wanna sprite cranberry?",
            "man i'm going to bed fuck this shit.",
            "dafug you mean its not working?",
            "attempting shutdown, it's not.. it- it's not- it's not shutting down.",
            "can you sign my petition please?",
            "hey, you, you're finally awake. fix it.",
            "the crash is a lie.",
            "all we had to do was follow the damn report!",
            "what do the crashes mean, Mason? MASON.",
            "the right crash, in the wrong place, can make all the difference in the world.",
            "what did I do to deserve this...",
            "sometimes, I dream about crashes.",
            "remember, no crashes.",
            "harry, yerr are a crash report.",
            "ITS PEANUT BUTTER CRASHING TIME",
            "maybe don't press that button.",
            "@rubat @rubat @rubat @rubat, can u fix it?" // rubat: no.
        };
        const size_t MemeCount = sizeof(DehMemes) / sizeof(DehMemes[0]);
        return DehMemes[(size_t)(MonotonicMs() + time(NULL)) % MemeCount];
    }

    void Report::Header(const char* kind, const char* reason)
    {
        char stamp[32];
        UtcStampReadable(stamp, sizeof(stamp));

        Log::F("# Crash Capture\n\n");
        Log::F("- **type** : `%s`\n", kind);
        Log::F("- **reason** : `%s`\n", reason ? reason : "-");
        Log::F("- **build** : v" CC_VERSION " " CC_OS "/" CC_ARCH "/" CC_CONFIG "/" CC_SIDE " (" __DATE__ " " __TIME__ ")\n");
        Log::F("- **time** : %s UTC (epoch %lld)\n", stamp, (long long)time(NULL));
        uint64_t up = MonotonicMs() - g_startMs;
        char dur[48];
        FormatMs(up, dur, sizeof(dur));
        Log::F("- **uptime** : %s (%llu ms since init)\n", dur, (unsigned long long)up);
#if defined(CC_WINDOWS)
        Log::F("- **process** : pid=%u\n", (unsigned)GetCurrentProcessId());
#else
        Log::F("- **process** : pid=%u\n", (unsigned)getpid());
#endif
        if (g_lastPulseMs)
            Log::F("- **pulse** : last heartbeat %llu ms ago\n", (unsigned long long)(MonotonicMs() - g_lastPulseMs));
        else
            Log::Str("- **pulse** : never (no heartbeat source in this configuration)\n");
        if (Report::MapName())
        {
            char mapdur[48];
            FormatMs(Report::MapTimeMs(), mapdur, sizeof(mapdur));
            Log::F("- **map** : `%s`\n", Report::MapName());
            Log::F("- **maptime** : %s on this map\n", mapdur);
        }
        else
            Log::Str("- **map** : `unknown` (no map)\n");
        Patch::ReportHeader();
        Log::Flush();

        Report::Banner(kind, reason, Log::Path());
    }

    void Report::Banner(const char* kind, const char* reason, const char* reportPath)
    {
        Log::Notice("\n======================= Crash Capture =======================\n");
        Log::Notice("  %s\n", Report::Meme());
        Log::Notice("  %s detected\n", kind ? kind : "event");
        Log::Notice("  reason : %s\n", reason ? reason : "-");
        if (reportPath && *reportPath)
            Log::Notice("  report : %s\n", reportPath);
        Log::Notice("=============================================================\n\n");
    }

    void Report::Footer()
    {
        Log::F("\n---\n\n_END OF REPORT (%s)_\n\n", Log::Path());
        Log::Flush();
    }

    volatile int g_lastStallClass = STALL_UNKNOWN;

    struct PhysScan
    {
        void* ctx;
        const CCModule* pcMod;
        bool hit;
    };

    static void PhysScanFn(void* p)
    {
        PhysScan* s = (PhysScan*)p;
        if (s->pcMod && strstr(s->pcMod->name, "vphysics"))
        {
            s->hit = true;
            return;
        }

        uintptr_t pcs[48];
        int n = Platform::Backtrace(s->ctx, pcs, 48);
        for (int i = 0; i < n; ++i)
        {
            const CCModule* fm = Modules::Find(pcs[i]);
            if (fm && strstr(fm->name, "vphysics"))
            {
                s->hit = true;
                return;
            }
            char sym[256];
            if (Sym::Resolve(pcs[i], sym, sizeof(sym)) && (strstr(sym, "PhysFrame") || strstr(sym, "CPhysicsHook") || strstr(sym, "PhysicsSimulate")))
            {
                s->hit = true;
                return;
            }
        }
    }

    static bool NameHasNoCase(const char* hay, const char* needle)
    {
        if (!hay || !needle || !*needle)
            return false;
        size_t n = strlen(needle);
        for (const char* p = hay; *p; ++p)
        {
            size_t i = 0;
            for (; i < n; ++i)
            {
                char a = p[i], b = needle[i];
                if (!a)
                    break;
                if (a >= 'A' && a <= 'Z')
                    a = (char)(a - 'A' + 'a');
                if (b >= 'A' && b <= 'Z')
                    b = (char)(b - 'A' + 'a');
                if (a != b)
                    break;
            }
            if (i == n)
                return true;
        }
        return false;
    }

    static bool NameIsLuaVm(const char* name)
    {
        return NameHasNoCase(name, "lua_shared") || NameHasNoCase(name, "ljpatch") || NameHasNoCase(name, "luajit");
    }

    static bool ModuleIsLuaVm(const CCModule* m, uintptr_t vmBase)
    {
        if (!m)
            return false;
        if (NameIsLuaVm(m->name))
            return true;
        return vmBase != 0 && m->loadbase == vmBase;
    }

    struct LuaScan
    {
        void* ctx;
        int state;
    };

    static void LuaScanFn(void* p)
    {
        LuaScan* s = (LuaScan*)p;
        uintptr_t vmBase = Lua::VmModuleBase();

        uintptr_t pcs[48];
        int n = Platform::Backtrace(s->ctx, pcs, 48);
        for (int i = 0; i < n; ++i)
        {
            const CCModule* fm = Modules::Find(pcs[i]);
            if (ModuleIsLuaVm(fm, vmBase))
            {
                s->state = 1;
                return;
            }
            if ((!fm || strcmp(fm->name, "[anon-exec]") == 0) && Mem::IsExecutable(pcs[i]))
            {
                s->state = 2;
                return;
            }
        }
    }

    static void AppendInFlight(char* out, size_t outsz)
    {
        int d = Profile::Depth();
        if (d <= 0)
            return;
        const char* nm = Profile::NameAt(d - 1);
        if (!nm || !*nm)
            return;
        size_t len = strlen(out);
        if (len + 8 >= outsz)
            return;
        snprintf(out + len, outsz - len, " in %s", nm);
    }

    int Report::ClassifyStall(void* ctx, char* out, size_t outsz)
    {
        uintptr_t pc = Platform::ContextPC(ctx);
        if (!pc)
        {
            snprintf(out, outsz, "unknown (no thread context)");
            return STALL_UNKNOWN;
        }

        uintptr_t vmBase = Lua::VmModuleBase();
        const CCModule* m = Modules::Find(pc);
        if (ModuleIsLuaVm(m, vmBase))
        {
            snprintf(out, outsz, "lua (interpreter)");
            AppendInFlight(out, outsz);
            return STALL_LUA_INTERP;
        }
        if (m && strstr(m->name, "memfd:"))
        {
            snprintf(out, outsz, "lua (JIT trace / mcode)");
            AppendInFlight(out, outsz);
            return STALL_LUA_JIT;
        }
        if ((!m || strcmp(m->name, "[anon-exec]") == 0) && Mem::IsExecutable(pc))
        {
            const char* nm = m ? m->name : "unmapped-exec";
            PhysScan ps = { ctx, m, false };
            RunProtectedQuiet(PhysScanFn, &ps);
            if (ps.hit)
            {
                snprintf(out, outsz, "physics (%s)", nm);
                return STALL_PHYSICS;
            }

            snprintf(out, outsz, "lua (JIT trace / mcode) via %s", nm);
            AppendInFlight(out, outsz);
            return STALL_LUA_JIT;
        }
        if (m)
        {
            PhysScan ps = { ctx, m, false };
            RunProtectedQuiet(PhysScanFn, &ps);
            if (ps.hit)
            {
                snprintf(out, outsz, "physics (%s)", m->name);
                return STALL_PHYSICS;
            }
            LuaScan ls = { ctx, 0 };
            RunProtectedQuiet(LuaScanFn, &ls);
            if (ls.state == 1)
            {
                snprintf(out, outsz, "lua (interpreter) via %s", m->name);
                AppendInFlight(out, outsz);
                return STALL_LUA_INTERP;
            }
            if (ls.state == 2)
            {
                snprintf(out, outsz, "lua (JIT trace / mcode) via %s", m->name);
                AppendInFlight(out, outsz);
                return STALL_LUA_JIT;
            }
            snprintf(out, outsz, "native (%s)", m->name);
            return STALL_NATIVE;
        }
        snprintf(out, outsz, "unknown (pc 0x%llx unmapped)", (unsigned long long)pc);
        return STALL_UNKNOWN;
    }

    void Report::Section(const char* title, SectionFn fn, void* arg, bool fenced)
    {
        Log::F("\n## %s\n\n", title);
        if (fenced)
            Log::OpenFence();
        RunProtected(fn, arg);
        Log::CloseFence();
        Log::Flush();
    }
} // namespace CrashCapture
