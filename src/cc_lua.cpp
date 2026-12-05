// Crash Capture - Lua
// Per-realm call stack + locals + value stack via the public LuaJIT C API

#include "crashcapture.h"

#include "features/cc_engine.h"
#include "features/cc_profile.h"
#include "tools/cc_hooking.h"
#include "tools/cc_signature.h"
#include "tools/cc_patch.h"

#include "glua/LuaShared.h"
#include "glua/LuaInterface.h"

#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>

#if defined(CC_WINDOWS)
#    define WIN32_LEAN_AND_MEAN
#    define NOMINMAX
#    include <windows.h>
#else
#    include <dlfcn.h>
#    include <fcntl.h>
#    include <pthread.h>
#    include <unistd.h>
#endif

using GarrysMod::Lua::ILuaInterface;
using GarrysMod::Lua::ILuaShared;
namespace LuaState = GarrysMod::Lua::State;

namespace CrashCapture
{
    typedef void* (*CreateInterfaceFn)(const char* name, int* returncode);
    static ILuaShared* g_shared = NULL;
    static ILuaInterface* g_realm[3] = { NULL, NULL, NULL }; // CLIENT, SERVER, MENU
    static bool g_apiInstalled[3] = { false, false, false }; // crashcapture table installed
    static bool g_hbInstalled[3] = { false, false, false };  // heartbeat timer/hook installed
    static bool g_readyPending[3] = { false, false, false }; // crashcapture.ready hook owed to this realm
    static bool g_readyFired[3] = { false, false, false };   // crashcapture.ready hook already fired for this realm
    static void* g_apiState[3] = { NULL, NULL, NULL };       // lua_State each was installed on
    static bool g_moduleLoad = false;                        // gmod13_open (gmsv/gmcl require) -> stay on that one realm

// lua_Debug must match LuaJIT's layout byte-for-byte
// this better not change... ever...
// reality check: it does, IDSIZE -> 128, not 60...
#define CC_LUA_IDSIZE 128

    struct cc_lua_Debug
    {
        int event;
        const char* name;
        const char* namewhat;
        const char* what;
        const char* source;
        int currentline;
        int nups;
        int linedefined;
        int lastlinedefined;
        char short_src[CC_LUA_IDSIZE];
        int i_ci;
        int nparams;
        int isvararg;
    };

    typedef void (*cc_lua_Hook)(lua_State*, cc_lua_Debug*);
#define CC_LUA_MASKCOUNT (1 << 3)

    enum
    {
        CC_LT_NIL = 0,
        CC_LT_BOOL = 1,
        CC_LT_LIGHTUD = 2,
        CC_LT_NUM = 3,
        CC_LT_STR = 4,
        CC_LT_TAB = 5,
        CC_LT_FUNC = 6,
        CC_LT_UD = 7,
        CC_LT_THREAD = 8
    };

    struct LuaApi
    {
        int (*gettop)(lua_State*);
        void (*settop)(lua_State*, int);
        int (*type)(lua_State*, int);
        const char* (*typenm)(lua_State*, int);
        const char* (*tolstring)(lua_State*, int, size_t*);
        double (*tonumber)(lua_State*, int);
        int (*toboolean)(lua_State*, int);
        const void* (*topointer)(lua_State*, int);
        void* (*touserdata)(lua_State*, int);
        int (*getstack)(lua_State*, int, cc_lua_Debug*);
        int (*getinfo)(lua_State*, const char*, cc_lua_Debug*);
        const char* (*getlocal)(lua_State*, const cc_lua_Debug*, int);
        void (*pushnil)(lua_State*);
        void (*pushnumber)(lua_State*, double);
        void (*pushboolean)(lua_State*, int);
        void (*pushstring)(lua_State*, const char*);
        void (*pushlightuserdata)(lua_State*, void*);
        void (*pushlstring)(lua_State*, const char*, size_t);
        int (*sethook)(lua_State*, cc_lua_Hook, int, int);
        int (*error)(lua_State*);
        bool ok;      // stack-walk API resolved
        bool push_ok; // push API resolved
        bool hook_ok; // loop-break resolved
        bool mem_ok;  // pushlightuserdata resolved for memapi
    };

    static const char* kGmodTypeName[] = {
        "nil",         "bool",        "lightuserdata", "number",          "string",          "table",          "function",
        "userdata",    "thread",      "Entity",        "Vector",          "Angle",           "PhysObj",        "Save",
        "Restore",     "DamageInfo",  "EffectData",    "MoveData",        "RecipientFilter", "UserCmd",        "Vehicle",
        "Material",    "Panel",       "Particle",      "ParticleEmitter", "Texture",         "UserMsg",        "ConVar",
        "IMesh",       "Matrix",      "Sound",         "PixelVisHandle",  "DLight",          "Video",          "File",
        "Locomotion",  "Path",        "NavArea",       "SoundHandle",     "NavLadder",       "ParticleSystem", "ProjectedTexture",
        "PhysCollide", "SurfaceInfo",
    };
    static LuaApi g_api = { 0 };
    static const char* g_apiDiag = "not attempted"; // why resolution failed (for the report)

#if !defined(CC_WINDOWS)
                                                    // Some branches of this game doesn't really always turn out to be the correct lua_shared naming.
    static bool FindLuaSharedPath(char* out, size_t outsz)
    {
        int fd = open("/proc/self/maps", O_RDONLY);
        if (fd < 0)
            return false;
        static char buf[256 * 1024];
        size_t total = 0;
        ssize_t r;
        while (total < sizeof(buf) - 1 && (r = read(fd, buf + total, sizeof(buf) - 1 - total)) > 0)
            total += (size_t)r;
        close(fd);
        buf[total] = 0;

        for (char* line = buf; line && *line;)
        {
            char* nl = strchr(line, '\n');
            if (nl)
                *nl = 0;
            const char* slash = strrchr(line, '/');
            if (slash && strstr(slash, "lua_shared") && strstr(slash, ".so"))
            {
                const char* path = line;
                for (const char* p = line; *p; ++p)
                    if (*p == '/')
                    {
                        path = p;
                        break;
                    }
                snprintf(out, outsz, "%s", path);
                return true;
            }
            line = nl ? nl + 1 : NULL;
        }
        return false;
    }
#endif

    static uintptr_t g_ifaceVtable = 0;

    static bool AddrInModuleImage(uintptr_t a)
    {
        const CCModule* mods = NULL;
        int n = Modules::Snapshot(&mods);
        for (int i = 0; i < n; ++i)
        {
            size_t span = 0;
            uintptr_t base = Modules::FileExtent(&mods[i], &span);
            if (span && a >= base && a < base + span)
                return true;
        }
        return false;
    }

    bool Lua::IfaceLive(void* iface)
    {
        ILuaInterface* l = (ILuaInterface*)iface;
        if (!l || !Mem::IsReadable(l, 2 * sizeof(void*)))
            return false;

        uintptr_t vt = *(const uintptr_t*)l;
        if (!vt || (vt & (sizeof(void*) - 1)))
            return false;
        if (vt == g_ifaceVtable)
            return true;

        if (!Mem::IsReadable((const void*)vt, sizeof(void*)))
            return false;
        if (!AddrInModuleImage(vt))
        {
            if (Modules::FindByName("lua_shared"))
                return false;
            Modules::Refresh();
            if (!AddrInModuleImage(vt))
                return false;
        }
        if (!Mem::IsExecutable(*(const uintptr_t*)vt))
            return false;

        g_ifaceVtable = vt;
        return true;
    }

    static void ClearRealm(int r)
    {
        if ((r == LuaState::CLIENT || r == LuaState::SERVER) && g_lastPulseMs != 0)
            Watchdog::Disarm();
        g_realm[r] = NULL;
        g_apiState[r] = NULL;
        g_apiInstalled[r] = false;
        g_hbInstalled[r] = false;
        g_readyPending[r] = false;
        g_readyFired[r] = false;
    }

    static ILuaInterface* LiveRealm(int r)
    {
        if (r < 0 || r > 2)
            return NULL;
        ILuaInterface* l = g_realm[r];
        if (!Lua::IfaceLive(l))
            return NULL;
        void* st = (void*)l->GetState();
        if (!st || !Mem::IsReadable(st, sizeof(void*)))
            return NULL;
        if (g_apiState[r] && st != g_apiState[r])
            return NULL;
        return l;
    }

    static bool RealmTableOwned()
    {
#if defined(CC_WINDOWS)
        return g_gameThreadId == 0 || Platform::IsGameThread();
#else
        return g_gameThreadTid == 0 || Platform::IsGameThread();
#endif
    }

    void* Lua::Iface(int realm)
    {
        if (realm < 0 || realm > 2)
            return NULL;
        if (g_shared)
            return (void*)g_shared->GetLuaInterface((unsigned char)realm);
        ILuaInterface* l = g_realm[realm];
        return Lua::IfaceLive(l) ? (void*)l : NULL;
    }

    // Handle to the loaded lua_shared for symbol lookup. Resolved at arm time.
    void* Lua::SharedHandle()
    {
#if defined(CC_WINDOWS)
        HMODULE h = GetModuleHandleA("lua_shared.dll");
        if (!h)
            h = GetModuleHandleA("lua_shared_srv.dll");
        return (void*)h;
#else
        const char* names[] = { "lua_shared.so", "lua_shared_srv.so", "lua_shared_client.so", NULL };
        for (int i = 0; names[i]; ++i)
        {
            void* h = dlopen(names[i], RTLD_NOW | RTLD_NOLOAD);
            if (h)
                return h;
        }
        char path[512];
        if (FindLuaSharedPath(path, sizeof(path)))
        {
            void* h = dlopen(path, RTLD_NOW | RTLD_NOLOAD);
            if (h)
                return h;
        }
        return NULL;
#endif
    }

    void* Lua::Sym(void* mod, const char* n)
    {
#if defined(CC_WINDOWS)
        return mod ? (void*)GetProcAddress((HMODULE)mod, n) : NULL;
#else
        return mod ? dlsym(mod, n) : NULL;
#endif
    }

    static void ResolveLuaApi()
    {
        if (g_api.ok)
            return;
        void* m = Lua::SharedHandle();
        if (!m)
        {
            g_apiDiag = "lua_shared handle not found";
            return;
        }

        // Resolve each symbol, on the first miss, record its name for the report.
        struct Sym
        {
            const char* name;
            void** slot;
        };

        Sym syms[] = {
            { "lua_gettop", (void**)&g_api.gettop },
            { "lua_settop", (void**)&g_api.settop },
            { "lua_type", (void**)&g_api.type },
            { "lua_typename", (void**)&g_api.typenm },
            { "lua_tolstring", (void**)&g_api.tolstring },
            { "lua_tonumber", (void**)&g_api.tonumber },
            { "lua_toboolean", (void**)&g_api.toboolean },
            { "lua_topointer", (void**)&g_api.topointer },
            { "lua_touserdata", (void**)&g_api.touserdata },
            { "lua_getstack", (void**)&g_api.getstack },
            { "lua_getinfo", (void**)&g_api.getinfo },
            { "lua_getlocal", (void**)&g_api.getlocal },
        };
        bool all = true;
        for (size_t i = 0; i < sizeof(syms) / sizeof(syms[0]); ++i)
        {
            *syms[i].slot = Lua::Sym(m, syms[i].name);
            if (!*syms[i].slot && all)
            {
                g_apiDiag = syms[i].name;
                all = false;
            }
        }
        g_api.ok = all;
        if (all)
            g_apiDiag = "ok";

        // specific for the crash capture API
        g_api.pushnil = (void (*)(lua_State*))Lua::Sym(m, "lua_pushnil");
        g_api.pushnumber = (void (*)(lua_State*, double))Lua::Sym(m, "lua_pushnumber");
        g_api.pushboolean = (void (*)(lua_State*, int))Lua::Sym(m, "lua_pushboolean");
        g_api.pushstring = (void (*)(lua_State*, const char*))Lua::Sym(m, "lua_pushstring");
        g_api.push_ok = g_api.pushnil && g_api.pushnumber && g_api.pushboolean && g_api.pushstring;

        // loop-break: set a count hook that raises an error out of the running VM.
        g_api.sethook = (int (*)(lua_State*, cc_lua_Hook, int, int))Lua::Sym(m, "lua_sethook");
        g_api.error = (int (*)(lua_State*))Lua::Sym(m, "lua_error");
        g_api.hook_ok = g_api.sethook && g_api.error && g_api.pushstring;

        // only resolved/used when CRASHCAPTURE_MEMAPI is on.
        g_api.pushlightuserdata = (void (*)(lua_State*, void*))Lua::Sym(m, "lua_pushlightuserdata");
        g_api.pushlstring = (void (*)(lua_State*, const char*, size_t))Lua::Sym(m, "lua_pushlstring");
        g_api.mem_ok = g_api.pushlightuserdata && g_api.pushlstring;
    }

    static const char* RealmName(int r)
    {
        return (r >= 0 && r < 3 && LuaState::Name[r]) ? LuaState::Name[r] : "?";
    }

    static int RealmOf(ILuaInterface* iface)
    {
        if (!Lua::IfaceLive(iface))
            return -1;
        // IsServer/IsClient/IsMenu are trivial getters; safe to call at bind time.
        if (iface->IsMenu())
            return LuaState::MENU;
        if (iface->IsServer())
            return LuaState::SERVER;
        if (iface->IsClient())
            return LuaState::CLIENT;
        return -1;
    }

    static bool ClientRealmGate(int r)
    {
        return r == LuaState::CLIENT && !g_moduleLoad && !Cfg().client_lua;
    }

    static bool ClientRealmIsolated(int r)
    {
        if (!ClientRealmGate(r))
            return false;
        static bool saidOnce = false;
        if (!saidOnce)
        {
            saidOnce = true;
            Log::Notice("[Crash Capture] client Lua isolation: skipping the crashcapture API and heartbeat on the client realm\n");
        }
        return true;
    }

    void Lua::MarkModuleLoad()
    {
        g_moduleLoad = true;
    }

    void Lua::OnInit(void* iface)
    {
        ILuaInterface* l = (ILuaInterface*)iface;
        int r = RealmOf(l);
        if (r < 0)
            return;
        if (g_realm[r] && g_realm[r] != l)
            ClearRealm(r);
        g_realm[r] = l;
        Lua::InstallConCommands(iface);
        Lua::InstallApi(iface);
        Lua::InstallHeartbeat(iface);
    }

    void Lua::OnShutdown(void* iface)
    {
        for (int i = 0; i < 3; ++i)
            if (g_realm[i] == iface)
                ClearRealm(i);
    }

    bool Lua::HasBoundRealms()
    {
        for (int i = 0; i < 3; ++i)
            if (g_realm[i])
                return true;
        return false;
    }

    static CreateInterfaceFn ResolveLuaSharedFactory()
    {
        void* h = Lua::SharedHandle();
        return h ? (CreateInterfaceFn)Lua::Sym(h, "CreateInterface") : NULL;
    }

    void Lua::RefreshStates()
    {
        ResolveLuaApi();
        if (!g_shared)
        {
            CreateInterfaceFn ci = ResolveLuaSharedFactory();
            if (ci)
                g_shared = (ILuaShared*)ci(GMOD_LUASHARED_INTERFACE, NULL);
        }
        if (!g_shared || !RealmTableOwned())
            return;

        for (int r = 0; r < 3; ++r)
        {
            ILuaInterface* cur = g_shared->GetLuaInterface((unsigned char)r);
            ILuaInterface* have = g_realm[r];
            if (cur && cur == have)
                continue;
            if (have && (cur || !Lua::IfaceLive(have)))
                ClearRealm(r);
            if (!g_realm[r] && Lua::IfaceLive(cur))
                g_realm[r] = cur;
        }
    }

    // --------- lua-reporter ---

    static int GmodTypeByte(lua_State* L, int idx)
    {
        if (!g_api.touserdata)
            return -1;
        unsigned char* ud = (unsigned char*)g_api.touserdata(L, idx);
        if (!ud || !Mem::IsReadable(ud, sizeof(void*) + 1))
            return -1;
        return ud[sizeof(void*)];
    }

    static void FormatValue(lua_State* L, int idx, char* out, size_t outsz)
    {
        int t = g_api.type(L, idx);
        switch (t)
        {
            case CC_LT_NIL:
                snprintf(out, outsz, "nil");
                break;
            case CC_LT_BOOL:
                snprintf(out, outsz, g_api.toboolean(L, idx) ? "true" : "false");
                break;
            case CC_LT_NUM:
                snprintf(out, outsz, "%.14g", g_api.tonumber(L, idx));
                break;
            case CC_LT_STR:
            {
                size_t n = 0;
                const char* s = g_api.tolstring(L, idx, &n);
                if (!s)
                {
                    snprintf(out, outsz, "string <?>");
                    break;
                }
                // truncate long strings so one value can't blow the line.
                int w = snprintf(out, outsz, "\"");
                size_t cap = (n < 60) ? n : 60;
                for (size_t i = 0; i < cap && (size_t)w < outsz - 8; ++i)
                {
                    unsigned char c = (unsigned char)s[i];
                    out[w++] = (c >= 0x20 && c < 0x7f && c != '"') ? (char)c : '.';
                }
                snprintf(out + w, outsz - w, "%s\"", n > cap ? "..." : "");
                break;
            }
            case CC_LT_UD:
            {
                const void* p = g_api.topointer(L, idx);
                int gt = GmodTypeByte(L, idx);
                if (gt >= 9 && gt < (int)(sizeof(kGmodTypeName) / sizeof(kGmodTypeName[0])))
                    snprintf(out, outsz, "%s: %p", kGmodTypeName[gt], p);
                else if (gt >= (int)(sizeof(kGmodTypeName) / sizeof(kGmodTypeName[0])))
                    snprintf(out, outsz, "userdata<%d>: %p", gt, p); // custom usertype
                else
                    snprintf(out, outsz, "userdata: %p", p);
                break;
            }
            default:
            {
                const char* tn = g_api.typenm(L, t);
                snprintf(out, outsz, "%s: %p", tn ? tn : "?", g_api.topointer(L, idx));
                break;
            }
        }
    }

    static bool LocalsReadable(lua_State* L)
    {
        return Platform::IsGameThread() && g_api.gettop(L) >= 0;
    }

    struct FrameCtx
    {
        lua_State* L;
        int level;
        bool more;
    };

    static void Sec_Frame(void* p)
    {
        FrameCtx* c = (FrameCtx*)p;
        lua_State* L = c->L;
        cc_lua_Debug ar;
        memset(&ar, 0, sizeof(ar));
        if (!g_api.getstack(L, c->level, &ar))
        {
            c->more = false;
            return;
        }
        c->more = true;
        g_api.getinfo(L, "nSl", &ar);

        const char* what = ar.namewhat && *ar.namewhat ? ar.namewhat : "";
        const char* nm = ar.name ? ar.name : (ar.what ? ar.what : "?");
        Log::F("#%-2d %s:%d  %s %s\n", c->level, ar.short_src[0] ? ar.short_src : "?", ar.currentline, what, nm);

        // C-frame locals are read off the C stack.
        bool luaFrame = ar.what && (ar.what[0] == 'L' || ar.what[0] == 'm');
        if (!luaFrame || !LocalsReadable(L))
            return;

        int saved = g_api.gettop(L);
        for (int n = 1; n < 200; ++n)
        {
            const char* lname = g_api.getlocal(L, &ar, n);
            if (!lname)
                break;
            char val[128];
            FormatValue(L, -1, val, sizeof(val));
            Log::F("      %s = %s\n", lname, val);
            g_api.settop(L, saved);
        }
    }

    static void Sec_ValueStack(void* p)
    {
        lua_State* L = (lua_State*)p;
        int top = g_api.gettop(L);
        // top < 0 (below base) or > LuaJIT's max => transient mid-call state, can't read it.
        if (top <= 0 || top > 65536)
        {
            Log::F("<unavailable: VM in transient state (reported top=%d)>\n", top);
            return;
        }
        Log::F("(%d slot%s)\n", top, top == 1 ? "" : "s");
        int lo = top > 64 ? top - 64 + 1 : 1; // cap to last 64 slots
        if (lo > 1)
            Log::F("... %d lower slots omitted ...\n", lo - 1);
        for (int i = lo; i <= top; ++i)
        {
            const char* tn = g_api.typenm(L, g_api.type(L, i));
            char val[128];
            FormatValue(L, i, val, sizeof(val));
            Log::F("[%d] %-9s %s\n", i, tn ? tn : "?", val);
        }
    }

    static void DumpRealm(int r, ILuaInterface* l)
    {
        Log::F("\n### %s realm\n\n", RealmName(r));
        Log::F("- interface: `%p`\n", (void*)l);

        if (!g_api.ok)
        {
            Log::F("\n_LuaJIT C API not resolved from lua_shared (%s); no stack walk._\n", g_apiDiag ? g_apiDiag : "?");
            return;
        }
        if (!Lua::IfaceLive(l))
        {
            Log::Str("\n_interface vtable is not a live lua_shared vtable._\n");
            return;
        }
        lua_State* L = l->GetState();
        if (!L || !Mem::IsReadable(L, sizeof(void*)))
        {
            Log::Str("\n_lua_State not readable; skipping stack walk._\n");
            return;
        }
        int top0 = g_api.gettop(L);
        Log::F("- stack top: %d\n", top0);

        if (top0 < 0)
        {
            Log::Str("\n_stack top is below base: this lua_State is corrupt, refusing to walk it._\n");
            return;
        }

        Log::Str("\n**call stack** (frame -- source:line -- name -- locals)\n\n");
        if (!Platform::IsGameThread())
            Log::Str("_locals omitted: the VM belongs to another thread._\n\n");
        Log::OpenFence();
        int frames = 0, faults = 0;
        bool stoppedByFault = false;
        for (int level = 0; level < 64; ++level)
        {
            FrameCtx fc = { L, level, false };
            if (!RunProtectedQuiet(Sec_Frame, &fc))
            { // VM in a mid-mcode can fault per-frame, this fixes that, shouldn't cause the rest to fail.
                if (++faults >= 2)
                {
                    stoppedByFault = true;
                    break;
                }
                continue;
            }
            faults = 0;
            if (!fc.more)
                break; // no more frames
            ++frames;
        }
        if (!frames)
            Log::Str("<no readable Lua frames>\n");
        else if (stoppedByFault)
            Log::Str("...deeper frames unreadable (VM in transient state)\n");
        Log::CloseFence();

        Log::Str("\n**value stack**\n\n");
        Log::OpenFence();
        RunProtected(Sec_ValueStack, L);
        Log::CloseFence();
    }

    void Lua::Dump()
    {
        Lua::RefreshStates();

        bool any = false;
        for (int r = 0; r < 3; ++r)
        {
            ILuaInterface* l = g_realm[r];
            if (!l)
                continue;
            if (!Mem::IsReadable(l, sizeof(void*)))
                continue;
            any = true;
            DumpRealm(r, l);
        }

        if (!any)
            Log::Str("\n_no bound Lua interfaces (lua_shared not resolved or no realms up)._\n");
    }

    struct CapCtx
    {
        lua_State* L;
        int level;
        CCLuaFrame* f;
        bool more;
    };

    static void Sec_CapFrame(void* p)
    {
        CapCtx* c = (CapCtx*)p;
        lua_State* L = c->L;
        cc_lua_Debug ar;
        memset(&ar, 0, sizeof(ar));
        if (!g_api.getstack(L, c->level, &ar))
        {
            c->more = false;
            return;
        }
        c->more = true;
        g_api.getinfo(L, "nSl", &ar);

        CCLuaFrame* f = c->f;
        f->level = c->level;
        f->currentline = ar.currentline;
        snprintf(f->source, sizeof(f->source), "%s", ar.short_src[0] ? ar.short_src : "?");
        snprintf(f->name, sizeof(f->name), "%s", ar.name ? ar.name : (ar.what ? ar.what : "?"));
        snprintf(f->what, sizeof(f->what), "%s", ar.what ? ar.what : "?");
        f->locals[0] = 0;

        bool luaFrame = ar.what && (ar.what[0] == 'L' || ar.what[0] == 'm');
        if (!luaFrame || !LocalsReadable(L))
            return;

        int saved = g_api.gettop(L);
        int w = 0;
        for (int n = 1; n < 50; ++n)
        {
            const char* lname = g_api.getlocal(L, &ar, n);
            if (!lname)
                break;
            char val[96];
            FormatValue(L, -1, val, sizeof(val));
            g_api.settop(L, saved);
            if (lname[0] == '(')
                continue;
            w += snprintf(f->locals + w, sizeof(f->locals) - w, "%s%s=%s", w ? "; " : "", lname, val);
            if ((size_t)w >= sizeof(f->locals) - 1)
                break;
        }
    }

    int Lua::CaptureTraces(CCLuaTrace* out, int maxRealms)
    {
        if (!out || maxRealms <= 0)
            return 0;
        Lua::RefreshStates();
        if (!g_api.ok)
            return 0;

        int rc = 0;
        const int maxFrames = (int)(sizeof(out[0].frames) / sizeof(out[0].frames[0]));
        for (int r = 0; r < 3 && rc < maxRealms; ++r)
        {
            ILuaInterface* l = LiveRealm(r);
            if (!l)
                continue;
            lua_State* L = l->GetState();

            CCLuaTrace* t = &out[rc];
            memset(t, 0, sizeof(*t));
            snprintf(t->realm, sizeof(t->realm), "%s", RealmName(r));
            t->top = g_api.gettop(L);
            if (t->top < 0)
            {
                ++rc;
                continue;
            } // corrupt stack... ruh oh.

            int faults = 0;
            for (int level = 0; level < maxFrames; ++level)
            {
                CapCtx cc = { L, level, &t->frames[t->frameCount], false };
                if (!RunProtectedQuiet(Sec_CapFrame, &cc))
                {
                    if (++faults >= 2)
                        break;
                    continue;
                }
                faults = 0;
                if (!cc.more)
                    break;
                ++t->frameCount;
            }
            ++rc;
        }
        return rc;
    }

    // --------- recovery-hooks ---

    enum
    {
        CC_REC_STACK_MAX = 16,
        CC_REC_ENT_MAX = 32
    };

    struct RecoveryInfo
    {
        char method[16];
        char stall[32];
        char reason[176];
        char report[768];
        uint64_t downtime;
        int stackCount;
        char stack[CC_REC_STACK_MAX][192];
        int entCount;
        int entities[CC_REC_ENT_MAX];
    };

    static RecoveryInfo g_recInfo;
    static volatile sig_atomic_t g_recLoopbreak = 0;
    static volatile sig_atomic_t g_recPhysresume = 0;
    static volatile sig_atomic_t g_recPhysresolve = 0;
    static volatile sig_atomic_t g_recRecovery = 0;
    static volatile sig_atomic_t g_recPhysresolveWait = 0;
    static volatile sig_atomic_t g_recResolveFired = 0;

    static void RecStr(char* dst, size_t cap, const char* s)
    {
        snprintf(dst, cap, "%s", s ? s : "");
    }

    void Recovery::NotePhysResume(const char* stall, const char* report)
    {
        RecStr(g_recInfo.method, sizeof(g_recInfo.method), "physresume");
        RecStr(g_recInfo.stall, sizeof(g_recInfo.stall), stall ? stall : "physics");
        RecStr(g_recInfo.reason, sizeof(g_recInfo.reason), "");
        RecStr(g_recInfo.report, sizeof(g_recInfo.report), report);
        g_recInfo.downtime = 0;
        g_recInfo.stackCount = 0;
        g_recPhysresume = 1;
        g_recRecovery = 1;
    }

    void Recovery::NotePhysResolve(const int* ents, int n, const char* report, uint64_t downtimeMs)
    {
        if (n < 0)
            n = 0;
        if (g_recResolveFired)
        {
            g_recInfo.entCount = 0;
            g_recInfo.downtime = 0;
            g_recResolveFired = 0;
        } // new window
        int added = 0;
        for (int i = 0; i < n && g_recInfo.entCount < CC_REC_ENT_MAX; ++i)
        {
            int e = ents[i];
            bool dup = false;
            for (int j = 0; j < g_recInfo.entCount; ++j)
                if (g_recInfo.entities[j] == e)
                {
                    dup = true;
                    break;
                }
            if (!dup)
            {
                g_recInfo.entities[g_recInfo.entCount++] = e;
                ++added;
            }
        }
        RecStr(g_recInfo.report, sizeof(g_recInfo.report), report);
        if (downtimeMs > g_recInfo.downtime)
            g_recInfo.downtime = downtimeMs;
        g_recPhysresolveWait = Cfg().phys_resolve_delay; // let physics settle first
        g_recPhysresolve = 1;
        Log::Debug(
            "[CC-PHYS] physresolve queued: +%d new, %d pending total (ent[0]=%d), %llums downtime, firing in %d pulse(s).\n", added,
            g_recInfo.entCount, g_recInfo.entCount > 0 ? g_recInfo.entities[0] : -1, (unsigned long long)g_recInfo.downtime,
            (int)g_recPhysresolveWait);
    }

    void Recovery::NoteRecovered(const char* method, uint64_t downtimeMs, const char* stall, const char* reason, const char* report)
    {
        RecStr(g_recInfo.method, sizeof(g_recInfo.method), method);
        RecStr(g_recInfo.stall, sizeof(g_recInfo.stall), stall);
        RecStr(g_recInfo.reason, sizeof(g_recInfo.reason), reason);
        RecStr(g_recInfo.report, sizeof(g_recInfo.report), report);
        g_recInfo.downtime = downtimeMs;
        g_recInfo.stackCount = 0;
        g_recRecovery = 1;
    }

    static void FireRecoveryHook(ILuaInterface* L, const char* event, const RecoveryInfo& info)
    {
        namespace G = GarrysMod::Lua;
        L->PushSpecial(G::SPECIAL_GLOB);
        L->GetField(-1, "hook");
        if (!L->IsType(-1, G::Type::Table))
        {
            L->Pop(2);
            return;
        }
        L->GetField(-1, "Run");
        if (!L->IsType(-1, G::Type::Function))
        {
            L->Pop(3);
            return;
        }
        L->PushString(event);

        L->CreateTable();
        if (info.method[0])
        {
            L->PushString(info.method);
            L->SetField(-2, "method");
        }
        if (info.stall[0])
        {
            L->PushString(info.stall);
            L->SetField(-2, "stall");
        }
        if (info.reason[0])
        {
            L->PushString(info.reason);
            L->SetField(-2, "reason");
        }
        if (info.report[0])
        {
            L->PushString(info.report);
            L->SetField(-2, "report");
        }
        if (info.downtime)
        {
            L->PushNumber((double)info.downtime);
            L->SetField(-2, "downtime");
        }
        if (info.stackCount > 0)
        {
            L->CreateTable();
            for (int i = 0; i < info.stackCount; ++i)
            {
                L->PushNumber((double)(i + 1));
                L->PushString(info.stack[i]);
                L->SetTable(-3);
            }
            L->SetField(-2, "stack");
        }
        if (info.entCount > 0 && strcmp(event, "crashcapture.physresolve") == 0)
        {
            L->CreateTable();
            for (int i = 0; i < info.entCount; ++i)
            {
                L->PushNumber((double)(i + 1));
                L->PushNumber((double)info.entities[i]);
                L->SetTable(-3);
            }
            L->SetField(-2, "entities");
        }
        if (L->PCall(2, 0, 0) != 0)
            L->Pop(1);
        L->Pop(2);
    }

    void Lua::PollRecovery()
    {
        if (MonotonicMs() < g_graceUntilMs)
            return;
        int lb = g_recLoopbreak, pr = g_recPhysresume, rc = g_recRecovery;

        // hold physresolve for phys_resolve_delay real frames (see above)
        int px = 0;
        if (g_recPhysresolve)
        {
            if (g_recPhysresolveWait > 0)
                --g_recPhysresolveWait;
            else
            {
                px = 1;
                g_recPhysresolve = 0;
            }
        }

        if (!lb && !pr && !px && !rc)
            return;
        g_recLoopbreak = g_recPhysresume = g_recRecovery = 0;

        RecoveryInfo info = g_recInfo;
#if defined(CC_LINUX)
        {
            // the SIGUSR1/SIGUSR2 and fatal handlers write g_recInfo, block them for the copy.
            sigset_t set, old;
            sigemptyset(&set);
            sigaddset(&set, SIGUSR1);
            sigaddset(&set, SIGUSR2);
            sigaddset(&set, SIGSEGV);
            sigaddset(&set, SIGBUS);
            sigaddset(&set, SIGILL);
            sigaddset(&set, SIGFPE);
            sigaddset(&set, SIGABRT);
            pthread_sigmask(SIG_BLOCK, &set, &old);
            info = g_recInfo;
            pthread_sigmask(SIG_SETMASK, &old, NULL);
        }
#endif
        Lua::RefreshStates();
        int fired = 0;
        for (int r = 0; r < 3; ++r)
        {
            ILuaInterface* l = LiveRealm(r);
            if (!l)
                continue;
            if (px)
                ++fired;
            if (lb)
                FireRecoveryHook(l, "crashcapture.loopbreak", info);
            if (pr)
                FireRecoveryHook(l, "crashcapture.physresume", info);
            if (px)
                FireRecoveryHook(l, "crashcapture.physresolve", info);
            if (rc)
                FireRecoveryHook(l, "crashcapture.recovery", info);
        }

        if (px)
        {
            Log::Debug("[CC-PHYS] physresolve fired to %d realm(s) with %d entit%s.\n", fired, info.entCount, info.entCount == 1 ? "y" : "ies");
            if (fired > 0)
                g_recResolveFired = 1;
        }
    }

    // --------- lua-ready ---

    static bool FireReadyHook(ILuaInterface* L, int r)
    {
        namespace G = GarrysMod::Lua;
        L->PushSpecial(G::SPECIAL_GLOB);
        L->GetField(-1, "hook");
        if (!L->IsType(-1, G::Type::Table))
        {
            L->Pop(2);
            return false;
        }
        L->GetField(-1, "Run");
        if (!L->IsType(-1, G::Type::Function))
        {
            L->Pop(3);
            return false;
        }
        L->PushString("crashcapture.ready");

        L->CreateTable();
        L->PushString(RealmName(r));
        L->SetField(-2, "realm");
        L->PushString(CC_SIDE);
        L->SetField(-2, "side");
        L->PushString(CC_VERSION);
        L->SetField(-2, "version");
        L->PushString(CC_OS);
        L->SetField(-2, "os");
        L->PushString(CC_ARCH);
        L->SetField(-2, "arch");

        if (L->PCall(2, 0, 0) != 0)
            L->Pop(1);
        L->Pop(2);
        return true;
    }

    void Lua::PollReady()
    {
        if (MonotonicMs() < g_graceUntilMs)
            return;

        bool pending = false;
        for (int r = 0; r < 3; ++r)
            if (g_readyPending[r])
            {
                pending = true;
                break;
            }
        if (!pending)
            return;

        Lua::RefreshStates();
        for (int r = 0; r < 3; ++r)
        {
            if (!g_readyPending[r])
                continue;
            if (!g_apiState[r])
                continue;
            ILuaInterface* l = LiveRealm(r);
            if (!l)
                continue;
            if (FireReadyHook(l, r))
            {
                g_readyPending[r] = false;
                g_readyFired[r] = true;
            }
        }
    }

    static uintptr_t FollowJump(uintptr_t at)
    {
        unsigned char b[12];
        if (!Mem::IsReadable((void*)at, 5))
            return 0;
        memcpy(b, (const void*)at, 5);
        if (b[0] == 0xE9)
        {
            int32_t rel = 0;
            memcpy(&rel, b + 1, sizeof(rel));
            return (uintptr_t)((intptr_t)at + 5 + (intptr_t)rel);
        }
#if defined(CC_X64)
        if (!Mem::IsReadable((void*)at, 12))
            return 0;
        memcpy(b, (const void*)at, 12);
        if (b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0)
        {
            uintptr_t target = 0;
            memcpy(&target, b + 2, sizeof(target));
            return target;
        }
#endif
        return 0;
    }

    uintptr_t Lua::VmModuleBase()
    {
        uintptr_t at = (uintptr_t)(void*)g_api.sethook;
        if (!at)
            return 0;
        uintptr_t target = FollowJump(at);
        if (!target)
            target = at;
        const CCModule* m = Modules::Find(target);
        return m ? m->loadbase : 0;
    }

    static void DisarmBreakHook()
    {
        if (!g_api.sethook)
            return;
        for (int r = 0; r < 3; ++r)
        {
            ILuaInterface* l = LiveRealm(r);
            if (!l)
                continue;
            g_api.sethook(l->GetState(), NULL, 0, 0);
        }
    }

    static const char* g_breakMsg = "Crash Capture: interrupting a suspected infinite loop";
    static std::atomic<uint64_t> g_breakArmPulse{ 0 };

    static void cc_break_hook(lua_State* L, cc_lua_Debug* /*ar*/)
    {
        if (!Mem::IsReadable(L, sizeof(void*)))
        {
            DisarmBreakHook();
            return;
        }
        if (g_api.sethook)
            g_api.sethook(L, NULL, 0, 0);

        if (g_lastPulseMs != g_breakArmPulse)
        {
            DisarmBreakHook();
            Log::Str(
                "[Crash Capture] loop-break: heartbeat advanced since arming, "
                "the stall resolved; hook disarmed without breaking.\n");
            return;
        }

        RecStr(g_recInfo.method, sizeof(g_recInfo.method), "loopbreak");
        RecStr(g_recInfo.stall, sizeof(g_recInfo.stall), StallClassName(g_lastStallClass));
        RecStr(g_recInfo.reason, sizeof(g_recInfo.reason), "");
        RecStr(g_recInfo.report, sizeof(g_recInfo.report), "");
        g_recInfo.downtime = 0;
        g_recInfo.stackCount = 0;
        g_recLoopbreak = 1;

        if (!Mem::IsReadable(L, sizeof(void*)))
            return;
        if (g_api.pushstring)
            g_api.pushstring(L, g_breakMsg);
        if (g_api.error)
            g_api.error(L);
    }

    int Lua::ArmBreakHook()
    {
        if (!g_api.hook_ok)
            return 0;
        g_breakArmPulse = g_lastPulseMs.load();
        int armed = 0;
        for (int r = 0; r < 3; ++r)
        {
            if (r == LuaState::MENU)
                continue;
            ILuaInterface* l = LiveRealm(r);
            if (!l)
                continue;
            g_api.sethook(l->GetState(), cc_break_hook, CC_LUA_MASKCOUNT, 1);
            ++armed;
        }
        return armed;
    }

    bool Lua::BreakLoop(const char* msg)
    {
        Lua::RefreshStates();
        if (msg && *msg)
            g_breakMsg = msg;
        if (!g_api.hook_ok)
        {
            Log::Str("[Crash Capture] loop-break unavailable (lua_sethook/lua_error not resolved from lua_shared).\n");
            return false;
        }

        int routed = Platform::RequestLuaBreak();
        if (routed >= 0)
        {
            if (routed)
                Log::F("[Crash Capture] loop-break: armed count hook on %d realm(s) on the game thread.\n", routed);
            else
                Log::Str("[Crash Capture] loop-break: game thread had no readable Lua realms.\n");
            return routed > 0;
        }

        // fallback if request break doesn't work...
        if (!Platform::IsGameThread())
        {
            Log::Str(
                "[Crash Capture] loop-break: could not reach the game thread; "
                "refusing to arm the hook from the watchdog.\n");
            return false;
        }
        int armed = Lua::ArmBreakHook();
        if (armed)
            Log::F("[Crash Capture] loop-break: armed count hook on %d realm(s).\n", armed);
        else
            Log::Str("[Crash Capture] loop-break: no readable Lua realms to hook.\n");
        return armed > 0;
    }

    // --------- lua-heartbeat ---

    static ILuaInterface* IfaceForState(lua_State* L);

    static void RefreshMapName(ILuaInterface* l)
    {
        namespace G = GarrysMod::Lua;
        static uint64_t lastMs = 0;
        uint64_t now = MonotonicMs();
        if (Report::MapName() && now - lastMs < 1000)
            return;
        lastMs = now;

        l->PushSpecial(G::SPECIAL_GLOB);
        l->GetField(-1, "game");
        if (!l->IsType(-1, G::Type::Table))
        {
            l->Pop(2);
            return;
        }
        l->GetField(-1, "GetMap");
        if (!l->IsType(-1, G::Type::Function))
        {
            l->Pop(3);
            return;
        }
        if (l->PCall(0, 1, 0) != 0)
        {
            l->Pop(3);
            return;
        }
        if (l->IsType(-1, G::Type::String))
        {
            const char* s = l->GetString(-1);
            if (s && *s)
                Report::SetMapName(s);
        }
        l->Pop(3);
    }

    static int cc_lua_pulse(lua_State* L)
    {
        ILuaInterface* l = IfaceForState(L);
        int r = l ? RealmOf(l) : Watchdog::PULSE_ENGINE;
        CrashCapture::Pulse(r);
        if (!g_moduleLoad)
            Lua::EnsureApi();
        if (l)
            RefreshMapName(l);
        return 0;
    }

    void Lua::InstallHeartbeat(void* iface)
    {
        if (!Cfg().lua_heartbeat)
            return;

        ILuaInterface* L = (ILuaInterface*)iface;
        if (!Lua::IfaceLive(L))
            return;

        int r = RealmOf(L);
        if (ClientRealmIsolated(r))
            return;
        if (r >= 0)
        {
            if (g_hbInstalled[r])
                return;
            g_realm[r] = L;
        }

        // call this function to pulse crashcapture to keep alive
        L->PushSpecial(GarrysMod::Lua::SPECIAL_GLOB);
        L->PushCFunction(cc_lua_pulse);
        L->SetField(-2, "CrashCapture_Pulse");
        L->Pop();

        static const char* kInstall = "if timer and timer.Create then "
                                      "timer.Create('CrashCapture_Heartbeat', 0.1, 0, CrashCapture_Pulse) end "
                                      "if hook and hook.Add then "
                                      "hook.Add('GetGameDescription', 'CrashCapture_Heartbeat', CrashCapture_Pulse) end "
                                      "CrashCapture_Pulse()";
        L->RunStringEx("crashcapture", "", kInstall, true, false, true, true);

        if (r >= 0)
            g_hbInstalled[r] = true;
    }

    void Lua::InstallHeartbeatAll()
    {
        Lua::RefreshStates();
        for (int r = 0; r < 3; ++r)
        {
            ILuaInterface* l = LiveRealm(r);
            if (!l)
                continue;
            Lua::InstallConCommands(l);
            Lua::InstallApi(l);
            Lua::InstallHeartbeat(l);
        }
    }

    // --------- lua-api ---

    enum CfgKind
    {
        CK_INT,
        CK_BOOL,
        CK_STR
    };

    struct CfgEntry
    {
        const char* key;
        int kind;
        void* ptr;
        size_t cap;
        bool envOnly;
    };

    static int BuildCfgTable(CfgEntry* t)
    {
        Config& c = Cfg();
        int n = 0;
        t[n++] = { "timeout", CK_INT, &c.timeout_sec, 0, false };
        t[n++] = { "hang_kill", CK_INT, &c.hang_kill_sec, 0, false };
        t[n++] = { "max_age_days", CK_INT, &c.max_age_days, 0, false };
        t[n++] = { "loopbreak", CK_BOOL, &c.loopbreak, 0, false };
        t[n++] = { "phys_resume", CK_BOOL, &c.phys_resume, 0, false };
        t[n++] = { "phys_recover", CK_BOOL, &c.phys_recover, 0, false };
        t[n++] = { "phys_resolve_delay", CK_INT, &c.phys_resolve_delay, 0, false };
        t[n++] = { "phys_defer_eps_us", CK_INT, &c.phys_defer_eps_us, 0, false };
        t[n++] = { "phys_pin", CK_BOOL, &c.phys_pin, 0, false };
        t[n++] = { "phys_hook", CK_BOOL, &c.phys_hook, 0, true };
        t[n++] = { "phys_hook_ms", CK_INT, &c.phys_hook_ms, 0, false };
        t[n++] = { "debug", CK_BOOL, &c.debug, 0, false };
        t[n++] = { "engine_error", CK_BOOL, &c.engine_error, 0, false };
        t[n++] = { "frame_profile", CK_BOOL, &c.frame_profile, 0, false };
        t[n++] = { "profile", CK_BOOL, &c.profile, 0, false };
        t[n++] = { "profile_window", CK_INT, &c.profile_window, 0, false };
        t[n++] = { "report_debounce", CK_INT, &c.report_debounce_sec, 0, false };
        t[n++] = { "hang_map", CK_BOOL, &c.hang_map, 0, false };
        t[n++] = { "hang_map_samples", CK_INT, &c.hang_map_samples, 0, false };
        t[n++] = { "hang_map_interval_ms", CK_INT, &c.hang_map_interval_ms, 0, false };
        t[n++] = { "threads", CK_BOOL, &c.threads, 0, false };
        t[n++] = { "firstchance", CK_BOOL, &c.firstchance, 0, false };
        t[n++] = { "window_watchdog", CK_BOOL, &c.window_watchdog, 0, false };
        t[n++] = { "lua_heartbeat", CK_BOOL, &c.lua_heartbeat, 0, false };
        t[n++] = { "manual_dump", CK_BOOL, &c.manual_dump, 0, false };
        t[n++] = { "symbols", CK_BOOL, &c.symbols, 0, false };
        t[n++] = { "dir", CK_STR, c.dir, sizeof(c.dir), true };
        t[n++] = { "script", CK_STR, c.script, sizeof(c.script), true };
        t[n++] = { "memapi", CK_BOOL, &c.memapi, 0, true };
        t[n++] = { "client_lua", CK_BOOL, &c.client_lua, 0, true };
        return n;
    }

    static const CfgEntry* FindCfg(const char* key, CfgEntry* buf)
    {
        int n = BuildCfgTable(buf);
        for (int i = 0; i < n; ++i)
            if (strcmp(buf[i].key, key) == 0)
                return &buf[i];
        return NULL;
    }

    // "disable" isn't a Config field, it's a lifecycle state we drive directly.
    static bool g_luaDisabled = false;

    static void ApplyDisable(bool disable)
    {
        if (disable == g_luaDisabled)
            return;
        g_luaDisabled = disable;
        if (disable)
        {
            Shutdown();
        }
        else
        {
            Init(); // full re-arm: reload config, handlers, watchdog
        }
    }

    static void CfgPostWrite(const char* key)
    {
        if (strcmp(key, "timeout") == 0)
        {
            if (Cfg().timeout_sec > 0)
                Watchdog::Start(false);
        }
        else if (strcmp(key, "lua_heartbeat") == 0)
        {
            if (Cfg().lua_heartbeat)
                Lua::InstallHeartbeatAll();
        }
        else if (strcmp(key, "debug") == 0)
        {
            Log::SetDebug(Cfg().debug);
        }
        else if (strcmp(key, "profile") == 0)
        {
            Profile::SetEnabled(Cfg().profile);
        }
        else if (strcmp(key, "profile_window") == 0)
        {
            if (Cfg().profile_window < 0)
                Cfg().profile_window = 0;
        }
        else if (strcmp(key, "phys_hook_ms") == 0)
        {
            if (Cfg().phys_hook_ms < 20)
                Cfg().phys_hook_ms = 20;
        }
        else if (strcmp(key, "report_debounce") == 0)
        {
            if (Cfg().report_debounce_sec < 0)
                Cfg().report_debounce_sec = 0;
        }
        else if (strcmp(key, "hang_map_samples") == 0)
        {
            if (Cfg().hang_map_samples < 1)
                Cfg().hang_map_samples = 1;
            if (Cfg().hang_map_samples > 64)
                Cfg().hang_map_samples = 64;
        }
        else if (strcmp(key, "hang_map_interval_ms") == 0)
        {
            if (Cfg().hang_map_interval_ms < 1)
                Cfg().hang_map_interval_ms = 1;
            if (Cfg().hang_map_interval_ms > 5000)
                Cfg().hang_map_interval_ms = 5000;
        }
        else if (strcmp(key, "phys_resolve_delay") == 0)
        {
            if (Cfg().phys_resolve_delay < 0)
                Cfg().phys_resolve_delay = 0;
        }
    }

    static int cc_lua_set(lua_State* L)
    {
        if (!g_api.ok)
            return 0;
        if (g_api.gettop(L) < 2 || g_api.type(L, 1) != CC_LT_STR)
            return 0;
        const char* key = g_api.tolstring(L, 1, NULL);
        if (!key)
            return 0;

        if (strcmp(key, "disable") == 0)
        {
            ApplyDisable(g_api.toboolean(L, 2) != 0);
            return 0;
        }

        CfgEntry buf[32];
        const CfgEntry* e = FindCfg(key, buf);
        if (!e)
            return 0;
        if (e->envOnly)
        {
            Log::Debug("[CC-LUA] refused to set '%s' from Lua (launch-config only)\n", key);
            return 0;
        }

        switch (e->kind)
        {
            case CK_INT:
                *(int*)e->ptr = (int)g_api.tonumber(L, 2);
                break;
            case CK_BOOL:
                *(bool*)e->ptr = g_api.toboolean(L, 2) != 0;
                break;
            case CK_STR:
            {
                const char* s = g_api.tolstring(L, 2, NULL);
                snprintf((char*)e->ptr, e->cap, "%s", s ? s : "");
                break;
            }
        }

        CfgPostWrite(key);
        return 0;
    }

    static int cc_lua_get(lua_State* L)
    {
        if (!g_api.ok || !g_api.push_ok)
            return 0;
        if (g_api.gettop(L) < 1 || g_api.type(L, 1) != CC_LT_STR)
            return 0;
        const char* key = g_api.tolstring(L, 1, NULL);
        if (!key)
            return 0;

        if (strcmp(key, "disable") == 0)
        {
            g_api.pushboolean(L, g_luaDisabled);
            return 1;
        }

        if (strcmp(key, "ready") == 0)
        {
            bool ready = false, matched = false;
            for (int r = 0; r < 3; ++r)
                if (g_apiState[r] && g_apiState[r] == (void*)L)
                {
                    ready = g_readyFired[r];
                    matched = true;
                    break;
                }
            if (!matched)
                for (int r = 0; r < 3; ++r)
                    if (g_readyFired[r])
                    {
                        ready = true;
                        break;
                    }
            g_api.pushboolean(L, ready ? 1 : 0);
            return 1;
        }

        CfgEntry buf[32];
        const CfgEntry* e = FindCfg(key, buf);
        if (!e)
        {
            g_api.pushnil(L);
            return 1;
        }

        switch (e->kind)
        {
            case CK_INT:
                g_api.pushnumber(L, (double)*(int*)e->ptr);
                break;
            case CK_BOOL:
                g_api.pushboolean(L, *(bool*)e->ptr ? 1 : 0);
                break;
            case CK_STR:
                g_api.pushstring(L, (const char*)e->ptr);
                break;
        }
        return 1;
    }

    static int cc_lua_physpause(lua_State* L)
    {
        if (!g_api.ok || !g_api.push_ok)
            return 0;

        int paused;
        if (g_api.gettop(L) < 1 || g_api.type(L, 1) == CC_LT_NIL)
        {
            int cur = Platform::PhysPaused();
            paused = (cur == 1) ? 0 : 1;
        }
        else
        {
            paused = g_api.toboolean(L, 1) != 0;
        }

        int applied = Platform::SetPhysPaused(paused);
        g_api.pushboolean(L, applied ? 1 : 0);

        int state = Platform::PhysPaused();
        if (state < 0)
            g_api.pushnil(L);
        else
            g_api.pushboolean(L, state);
        return 2;
    }

    static bool DumpDebounced(const char* source)
    {
        uint64_t now = MonotonicMs();
        int deb = Cfg().report_debounce_sec;
        static uint64_t lastDumpMs = 0;
        if (deb > 0 && lastDumpMs && (now - lastDumpMs) < (uint64_t)deb * 1000ull)
        {
            Log::Str("[Crash Capture] dump: suppressed (debounced).\n");
            return false;
        }
        lastDumpMs = now;
        Platform::DumpThread("dump", source);
        return true;
    }

    static int cc_lua_dump(lua_State* L)
    {
        (void)L;
        DumpDebounced("manual dump requested (LUA)");
        return 0;
    }

    static int cc_lua_kill(lua_State* L)
    {
        const char* reason = (g_api.ok && g_api.gettop(L) >= 1 && g_api.type(L, 1) == CC_LT_STR) ? g_api.tolstring(L, 1, NULL) : NULL;
        CrashCapture::Kill(reason && *reason ? reason : "crashcapture.kill()");
        return 0;
    }

    static ILuaInterface* IfaceForState(lua_State* L);

    static int cc_lua_trace(lua_State* L)
    {
        ILuaInterface* l = IfaceForState(L);
        if (!l)
        {
            if (g_api.push_ok)
            {
                g_api.pushnil(L);
                return 1;
            }
            return 0;
        }

        uintptr_t pcs[64];
        int n = Platform::Backtrace(NULL, pcs, 64);

        l->CreateTable();
        for (int i = 0; i < n; ++i)
        {
            char buf[512];
            FormatAddress(pcs[i], buf, sizeof(buf));
            l->PushNumber((double)(i + 1));
            l->PushString(buf);
            l->SetTable(-3);
        }
        return 1;
    }

    static ILuaInterface* IfaceForState(lua_State* L)
    {
        for (int r = 0; r < 3; ++r)
            if (g_apiState[r] && g_apiState[r] == (void*)L)
                return LiveRealm(r);
        return NULL;
    }

    static uintptr_t ArgAddr(lua_State* L, int idx)
    {
        int t = g_api.type(L, idx);
        if (t == CC_LT_LIGHTUD || t == CC_LT_UD)
            return (uintptr_t)g_api.touserdata(L, idx);
        return (uintptr_t)(long long)g_api.tonumber(L, idx);
    }

    // --------- crashcapture.mem.*, requires memapi gate ---

    static int cc_lua_mem_read(lua_State* L)
    {
        if (!g_api.mem_ok)
            return 0;
        uintptr_t a = ArgAddr(L, 1);
        const char* ty = g_api.type(L, 2) == CC_LT_STR ? g_api.tolstring(L, 2, NULL) : NULL;
        if (!a || !ty)
        {
            g_api.pushnil(L);
            return 1;
        }

#define CC_RDNUM(T)                                                                                                                                  \
    do                                                                                                                                               \
    {                                                                                                                                                \
        if (!Mem::IsReadable((void*)a, sizeof(T)))                                                                                                   \
        {                                                                                                                                            \
            g_api.pushnil(L);                                                                                                                        \
            return 1;                                                                                                                                \
        }                                                                                                                                            \
        T v;                                                                                                                                         \
        memcpy(&v, (void*)a, sizeof(T));                                                                                                             \
        g_api.pushnumber(L, (double)v);                                                                                                              \
        return 1;                                                                                                                                    \
    } while (0)
        if (!strcmp(ty, "int8"))
            CC_RDNUM(signed char);
        else if (!strcmp(ty, "uint8"))
            CC_RDNUM(unsigned char);
        else if (!strcmp(ty, "int16"))
            CC_RDNUM(short);
        else if (!strcmp(ty, "uint16"))
            CC_RDNUM(unsigned short);
        else if (!strcmp(ty, "int32"))
            CC_RDNUM(int);
        else if (!strcmp(ty, "uint32"))
            CC_RDNUM(unsigned int);
        else if (!strcmp(ty, "int64"))
            CC_RDNUM(long long);
        else if (!strcmp(ty, "uint64"))
            CC_RDNUM(unsigned long long);
        else if (!strcmp(ty, "float"))
            CC_RDNUM(float);
        else if (!strcmp(ty, "double"))
            CC_RDNUM(double);
        else if (!strcmp(ty, "ptr"))
        {
            if (!Mem::IsReadable((void*)a, sizeof(void*)))
            {
                g_api.pushnil(L);
                return 1;
            }
            void* p;
            memcpy(&p, (void*)a, sizeof(void*));
            g_api.pushlightuserdata(L, p);
            return 1;
        }
#undef CC_RDNUM
        g_api.pushnil(L);
        return 1;
    }

    static int cc_lua_mem_string(lua_State* L)
    {
        ILuaInterface* l = IfaceForState(L);
        if (!l || !g_api.mem_ok)
        {
            if (g_api.push_ok)
            {
                g_api.pushnil(L);
                return 1;
            }
            return 0;
        }

        uintptr_t a = ArgAddr(L, 1);
        int maxlen = g_api.type(L, 2) == CC_LT_NUM ? (int)g_api.tonumber(L, 2) : 256;
        if (maxlen < 0 || maxlen > 4096)
            maxlen = 4096;
        char buf[4096];
        int n = 0;
        for (; n < maxlen; ++n)
        {
            if (!Mem::IsReadable((void*)(a + n), 1))
                break;
            char c = *(char*)(a + n);
            if (!c)
                break;
            buf[n] = c;
        }
        g_api.pushlstring(L, buf, (size_t)n);
        return 1;
    }

    static int cc_lua_mem_bytes(lua_State* L)
    {
        ILuaInterface* l = IfaceForState(L);
        if (!l || !g_api.mem_ok)
        {
            if (g_api.push_ok)
            {
                g_api.pushnil(L);
                return 1;
            }
            return 0;
        }

        uintptr_t a = ArgAddr(L, 1);
        int want = g_api.type(L, 2) == CC_LT_NUM ? (int)g_api.tonumber(L, 2) : 64;
        if (want < 0)
            want = 0;
        if (want > 4096)
            want = 4096;
        char buf[4096];
        int n = 0;
        for (; n < want; ++n)
        {
            if (!Mem::IsReadable((void*)(a + n), 1))
                break;
            buf[n] = *(char*)(a + n);
        }
        g_api.pushlstring(L, buf, (size_t)n);
        return 1;
    }

    static int cc_lua_mem_deref(lua_State* L)
    {
        if (!g_api.mem_ok)
            return 0;
        uintptr_t a = ArgAddr(L, 1);
        if (!Mem::IsReadable((void*)a, sizeof(void*)))
        {
            g_api.pushnil(L);
            return 1;
        }
        void* p;
        memcpy(&p, (void*)a, sizeof(void*));
        g_api.pushlightuserdata(L, p);
        return 1;
    }

    static int cc_lua_mem_offset(lua_State* L)
    {
        if (!g_api.mem_ok)
            return 0;
        uintptr_t a = ArgAddr(L, 1) + (uintptr_t)(long long)g_api.tonumber(L, 2);
        g_api.pushlightuserdata(L, (void*)a);
        return 1;
    }

    static int cc_lua_mem_chain(lua_State* L)
    {
        if (!g_api.mem_ok)
            return 0;
        int top = g_api.gettop(L);
        if (top < 1)
        {
            g_api.pushnil(L);
            return 1;
        }
        uintptr_t a = ArgAddr(L, 1);
        for (int i = 2; i <= top; ++i)
        {
            a += (uintptr_t)(long long)g_api.tonumber(L, i);
            if (i < top)
            { // intermediate hop: follow the pointer stored here
                if (!a || !Mem::IsReadable((void*)a, sizeof(void*)))
                {
                    g_api.pushnil(L);
                    return 1;
                }
                void* p;
                memcpy(&p, (void*)a, sizeof(void*));
                a = (uintptr_t)p;
            }
        }
        g_api.pushlightuserdata(L, (void*)a);
        return 1;
    }

    static int cc_lua_mem_find(lua_State* L)
    {
        if (!g_api.mem_ok)
            return 0;
        const char* name = g_api.type(L, 1) == CC_LT_STR ? g_api.tolstring(L, 1, NULL) : NULL;
        const CCModule* m = name ? Modules::FindByName(name) : NULL;
        if (!m)
        {
            g_api.pushnil(L);
            return 1;
        }
        size_t span = 0;
        uintptr_t lb = Modules::Extent(m, &span);
        g_api.pushlightuserdata(L, (void*)lb);
        g_api.pushnumber(L, (double)span);
        return 2; // base, size
    }

    static int cc_lua_mem_modules(lua_State* L)
    {
        ILuaInterface* l = IfaceForState(L);
        if (!l || !g_api.mem_ok)
        {
            if (g_api.push_ok)
            {
                g_api.pushnil(L);
                return 1;
            }
            return 0;
        }

        const CCModule* mods = NULL;
        int count = Modules::Snapshot(&mods);

        l->CreateTable();
        for (int i = 0; i < count; ++i)
        {
            l->PushNumber((double)(i + 1));
            l->CreateTable();
            size_t span = 0;
            uintptr_t lb = Modules::Extent(&mods[i], &span);
            l->PushString(mods[i].name);
            l->SetField(-2, "name");
            g_api.pushlightuserdata(L, (void*)lb);
            l->SetField(-2, "base");
            l->PushNumber((double)span);
            l->SetField(-2, "size");
            l->SetTable(-3);
        }
        return 1;
    }

    // mem.scan("server", "48 8B ?? C3") -> address in that module, or nil
    static int cc_lua_mem_scan(lua_State* L)
    {
        if (!g_api.mem_ok)
            return 0;
        const char* name = g_api.type(L, 1) == CC_LT_STR ? g_api.tolstring(L, 1, NULL) : NULL;
        const char* pat = g_api.type(L, 2) == CC_LT_STR ? g_api.tolstring(L, 2, NULL) : NULL;
        if (!name || !pat)
        {
            g_api.pushnil(L);
            return 1;
        }
        uintptr_t hit = Sig::Scan(name, pat);
        if (hit)
            g_api.pushlightuserdata(L, (void*)hit);
        else
            g_api.pushnil(L);
        return 1;
    }

    static int cc_lua_mem_region(lua_State* L)
    {
        ILuaInterface* l = IfaceForState(L);
        if (!l || !g_api.mem_ok)
        {
            if (g_api.push_ok)
            {
                g_api.pushnil(L);
                return 1;
            }
            return 0;
        }

        uintptr_t a = ArgAddr(L, 1);
        if (!a)
        {
            l->PushNil();
            return 1;
        }

#if defined(CC_WINDOWS)
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery((void*)a, &mbi, sizeof(mbi)))
        {
            l->PushNil();
            return 1;
        }
        DWORD pr = mbi.Protect & 0xff;
        bool r = pr == PAGE_READONLY || pr == PAGE_READWRITE || pr == PAGE_EXECUTE_READ || pr == PAGE_EXECUTE_READWRITE;
        bool w = pr == PAGE_READWRITE || pr == PAGE_EXECUTE_READWRITE;
        bool x = pr == PAGE_EXECUTE || pr == PAGE_EXECUTE_READ || pr == PAGE_EXECUTE_READWRITE;
        l->CreateTable();
        g_api.pushlightuserdata(L, mbi.BaseAddress);
        l->SetField(-2, "base");
        l->PushNumber((double)mbi.RegionSize);
        l->SetField(-2, "size");
        l->PushBool(r);
        l->SetField(-2, "read");
        l->PushBool(w);
        l->SetField(-2, "write");
        l->PushBool(x);
        l->SetField(-2, "execute");
#else
        const CCModule* m = Modules::Find(a);
        uintptr_t base = m ? m->base : (a & ~(uintptr_t)0xFFF);
        l->CreateTable();
        g_api.pushlightuserdata(L, (void*)base);
        l->SetField(-2, "base");
        l->PushNumber((double)(m ? m->size : 0x1000));
        l->SetField(-2, "size");
        l->PushBool(Mem::IsReadable((void*)a, 1));
        l->SetField(-2, "read");
        l->PushBool(false);
        l->SetField(-2, "write");
        l->PushBool(Mem::IsExecutable(a));
        l->SetField(-2, "execute");
#endif
        return 1;
    }

    static int cc_lua_mem_dump(lua_State* L)
    {
        if (!g_api.mem_ok)
            return 0;
        uintptr_t a = ArgAddr(L, 1);
        size_t want = g_api.type(L, 2) == CC_LT_NUM ? (size_t)g_api.tonumber(L, 2) : 64;
        if (want > 512)
            want = 512;
        if (!a)
        {
            g_api.pushnumber(L, 0);
            return 1;
        }
        size_t avail = 0;
        while (avail < want && Mem::IsReadable((void*)(a + avail), 1))
            ++avail;
        if (avail)
            Log::HexDump((void*)a, avail, a);
        g_api.pushnumber(L, (double)avail);
        return 1;
    }

    static int cc_lua_mem_symbol(lua_State* L)
    {
        if (!g_api.mem_ok)
            return 0;
        const char* s1 = g_api.type(L, 1) == CC_LT_STR ? g_api.tolstring(L, 1, NULL) : NULL;
        const char* s2 = g_api.type(L, 2) == CC_LT_STR ? g_api.tolstring(L, 2, NULL) : NULL;
        const char* module = s2 ? s1 : NULL;
        const char* name = s2 ? s2 : s1;
        if (!name)
        {
            g_api.pushnil(L);
            return 1;
        }
        uintptr_t addr = Sym::Lookup(module, name);
        if (!addr)
        {
            g_api.pushnil(L);
            return 1;
        }
        g_api.pushlightuserdata(L, (void*)addr);
        return 1;
    }

    static int cc_lua_mem_threads(lua_State* L)
    {
        ILuaInterface* l = IfaceForState(L);
        if (!l || !g_api.mem_ok)
        {
            if (g_api.push_ok)
            {
                g_api.pushnil(L);
                return 1;
            }
            return 0;
        }

        static CCThread th[256];
        int n = Platform::EnumThreads(th, 256);

        l->CreateTable();
        for (int i = 0; i < n; ++i)
        {
            l->PushNumber((double)(i + 1));
            l->CreateTable();
            l->PushNumber((double)th[i].id);
            l->SetField(-2, "id");
            if (th[i].pc)
            {
                g_api.pushlightuserdata(L, (void*)th[i].pc);
                l->SetField(-2, "pc");
                char s[512];
                FormatAddress(th[i].pc, s, sizeof(s));
                l->PushString(s);
                l->SetField(-2, "sym");
            }
            if (th[i].name[0])
            {
                l->PushString(th[i].name);
                l->SetField(-2, "name");
            }
            l->PushBool(th[i].current);
            l->SetField(-2, "current");
            l->SetTable(-3);
        }
        return 1;
    }

    static int MemNeedleSize(const char* ty)
    {
        if (!ty || !strcmp(ty, "ptr"))
            return (int)sizeof(void*);
        if (!strcmp(ty, "int8") || !strcmp(ty, "uint8"))
            return 1;
        if (!strcmp(ty, "int16") || !strcmp(ty, "uint16"))
            return 2;
        if (!strcmp(ty, "int32") || !strcmp(ty, "uint32") || !strcmp(ty, "float"))
            return 4;
        if (!strcmp(ty, "int64") || !strcmp(ty, "uint64") || !strcmp(ty, "double"))
            return 8;
        return 0;
    }

    static int MemBuildNeedle(lua_State* L, int valIdx, const char* ty, unsigned char* out)
    {
        int sz = MemNeedleSize(ty);
        if (sz <= 0)
            return 0;
        if (ty && !strcmp(ty, "float"))
        {
            float f = (float)g_api.tonumber(L, valIdx);
            memcpy(out, &f, 4);
            return 4;
        }
        if (ty && !strcmp(ty, "double"))
        {
            double d = g_api.tonumber(L, valIdx);
            memcpy(out, &d, 8);
            return 8;
        }
        uint64_t v = (uint64_t)ArgAddr(L, valIdx);
        memcpy(out, &v, sz);
        return sz;
    }

    static void MemScanModuleForBytes(lua_State* L, ILuaInterface* l, const CCModule* m, const unsigned char* needle, int nlen, int* count, int cap)
    {
        if (nlen <= 0 || nlen > kSigMaxLen)
            return;
        int room = cap - *count;
        if (room <= 0)
            return;

        CCPattern pat;
        for (int i = 0; i < nlen; ++i)
        {
            pat.bytes[i] = needle[i];
            pat.mask[i] = 1;
        }
        pat.len = nlen;

        uintptr_t hits[256];
        if (room > (int)(sizeof(hits) / sizeof(hits[0])))
            room = (int)(sizeof(hits) / sizeof(hits[0]));
        int n = Sig::FindAll(m, &pat, hits, room);
        for (int i = 0; i < n; ++i)
        {
            l->PushNumber((double)(++(*count)));
            g_api.pushlightuserdata(L, (void*)hits[i]);
            l->SetTable(-3);
        }
    }

    static int cc_lua_mem_search(lua_State* L)
    {
        ILuaInterface* l = IfaceForState(L);
        if (!l || !g_api.mem_ok)
        {
            if (g_api.push_ok)
            {
                g_api.pushnil(L);
                return 1;
            }
            return 0;
        }

        const char* mod = g_api.type(L, 1) == CC_LT_STR ? g_api.tolstring(L, 1, NULL) : NULL;
        const CCModule* m = mod ? Modules::FindByName(mod) : NULL;
        if (!m)
        {
            l->PushNil();
            return 1;
        }
        const char* ty = g_api.type(L, 3) == CC_LT_STR ? g_api.tolstring(L, 3, NULL) : "ptr";
        unsigned char needle[8];
        int nlen = MemBuildNeedle(L, 2, ty, needle);
        if (!nlen)
        {
            l->PushNil();
            return 1;
        }

        l->CreateTable();
        int count = 0;
        MemScanModuleForBytes(L, l, m, needle, nlen, &count, 256);
        return 1;
    }

    static int cc_lua_mem_refs(lua_State* L)
    {
        ILuaInterface* l = IfaceForState(L);
        if (!l || !g_api.mem_ok)
        {
            if (g_api.push_ok)
            {
                g_api.pushnil(L);
                return 1;
            }
            return 0;
        }

        uintptr_t target = ArgAddr(L, 1);
        if (!target)
        {
            l->PushNil();
            return 1;
        }
        unsigned char needle[sizeof(void*)];
        memcpy(needle, &target, sizeof(void*));

        l->CreateTable();
        int count = 0;
        const CCModule* mods = NULL;
        int c = Modules::Snapshot(&mods);
        for (int i = 0; i < c && count < 256; ++i)
            MemScanModuleForBytes(L, l, &mods[i], needle, (int)sizeof(void*), &count, 256);
        return 1;
    }

    static void InstallMemNamespace(ILuaInterface* L, int realmForLog)
    {
        L->CreateTable();
        ResolveLuaApi();
        if (Cfg().memapi && g_api.mem_ok)
        {
            L->PushCFunction(cc_lua_mem_read);
            L->SetField(-2, "read");
            L->PushCFunction(cc_lua_mem_string);
            L->SetField(-2, "string");
            L->PushCFunction(cc_lua_mem_bytes);
            L->SetField(-2, "bytes");
            L->PushCFunction(cc_lua_mem_deref);
            L->SetField(-2, "deref");
            L->PushCFunction(cc_lua_mem_offset);
            L->SetField(-2, "offset");
            L->PushCFunction(cc_lua_mem_chain);
            L->SetField(-2, "chain");
            L->PushCFunction(cc_lua_mem_find);
            L->SetField(-2, "find");
            L->PushCFunction(cc_lua_mem_modules);
            L->SetField(-2, "modules"); // upgrade: real pointers
            L->PushCFunction(cc_lua_mem_scan);
            L->SetField(-2, "scan");
            L->PushCFunction(cc_lua_mem_search);
            L->SetField(-2, "search");
            L->PushCFunction(cc_lua_mem_refs);
            L->SetField(-2, "refs");
            L->PushCFunction(cc_lua_mem_region);
            L->SetField(-2, "region"); // upgrade: real pointers
            L->PushCFunction(cc_lua_mem_dump);
            L->SetField(-2, "dump");
            L->PushCFunction(cc_lua_mem_symbol);
            L->SetField(-2, "symbol"); // name -> addr
            L->PushCFunction(cc_lua_mem_threads);
            L->SetField(-2, "threads"); // upgrade: real pointers

            Log::Notice(
                "[Crash Capture] CRASHCAPTURE_MEMAPI is on: crashcapture.mem.* has raw memory "
                "+ pointer access on the %s realm.\n",
                RealmName(realmForLog));
        }
        L->SetField(-2, "mem");
    }

    static int cc_lua_frametime(lua_State* L)
    {
        EngineFrameStats s;
        ILuaInterface* l = IfaceForState(L);
        if (!l || !Engine::FrameStats(&s))
        {
            if (g_api.push_ok)
            {
                g_api.pushnil(L);
                return 1;
            }
            return 0;
        }

        l->CreateTable();
        l->PushNumber(s.work_ms);
        l->SetField(-2, "work_ms");
        l->PushNumber(s.sleep_ms);
        l->SetField(-2, "sleep_ms");
        l->PushNumber(s.total_ms);
        l->SetField(-2, "total_ms");
        l->PushNumber(s.load_pct);
        l->SetField(-2, "load_pct");
        l->PushNumber(s.avg_work_ms);
        l->SetField(-2, "avg_work_ms");
        l->PushNumber(s.avg_total_ms);
        l->SetField(-2, "avg_total_ms");
        l->PushNumber((double)s.frames);
        l->SetField(-2, "frames");
        l->PushNumber(s.phys_ms);
        l->SetField(-2, "phys_ms");
        l->PushNumber(s.avg_phys_ms);
        l->SetField(-2, "avg_phys_ms");
        l->PushNumber((double)s.phys_ticks);
        l->SetField(-2, "phys_ticks");
        l->PushNumber((double)s.phys_calls);
        l->SetField(-2, "phys_calls");
        if (s.phys_paused >= 0)
        {
            l->PushBool(s.phys_paused != 0);
            l->SetField(-2, "phys_paused");
        }
        return 1;
    }

    static ProfileView ProfileSnapshotClamped(int limit, const ProfileBucket** bucketsOut)
    {
        static ProfileBucket snap[64];
        if (limit <= 0 || limit > 64)
            limit = 64;
        if (bucketsOut)
            *bucketsOut = snap;
        return Profile::Snapshot(snap, limit);
    }

    static int cc_lua_profile(lua_State* L)
    {
        ILuaInterface* l = IfaceForState(L);
        if (!l)
        {
            if (g_api.push_ok)
            {
                g_api.pushnil(L);
                return 1;
            }
            return 0;
        }

        int limit = 20;
        if (g_api.ok && g_api.gettop(L) >= 1 && g_api.type(L, 1) == CC_LT_NUM)
            limit = (int)g_api.tonumber(L, 1);

        const ProfileBucket* snap = NULL;
        ProfileView v = ProfileSnapshotClamped(limit, &snap);

        l->CreateTable();
        l->PushNumber(v.windowMs);
        l->SetField(-2, "window_ms");
        l->PushBool(v.previous);
        l->SetField(-2, "completed");
        l->PushNumber((double)v.dropped);
        l->SetField(-2, "dropped");
        l->PushNumber((double)Profile::Depth());
        l->SetField(-2, "depth");
        l->PushNumber((double)v.buckets);
        l->SetField(-2, "buckets");
        l->PushNumber((double)Profile::BucketMax());
        l->SetField(-2, "bucket_max");

        for (int i = 0; i < v.count; ++i)
        {
            const ProfileBucket& b = snap[i];
            l->PushNumber((double)(i + 1));
            l->CreateTable();
            l->PushString(b.name);
            l->SetField(-2, "name");
            l->PushString(Profile::KindName(b.kind));
            l->SetField(-2, "kind");
            if (b.source[0])
            {
                l->PushString(b.source);
                l->SetField(-2, "source");
            }
            l->PushNumber((double)b.calls);
            l->SetField(-2, "calls");
            l->PushNumber(b.selfMs);
            l->SetField(-2, "self_ms");
            l->PushNumber(b.totalMs);
            l->SetField(-2, "total_ms");
            l->PushNumber(b.p50Ms);
            l->SetField(-2, "p50_ms");
            l->PushNumber(b.p99Ms);
            l->SetField(-2, "p99_ms");
            l->PushNumber(b.maxMs);
            l->SetField(-2, "max_ms");
            l->SetTable(-3);
        }
        return 1;
    }

    static int cc_lua_profile_reset(lua_State* L)
    {
        (void)L;
        Profile::Rotate();
        return 0;
    }

    // --------- lua-patches ---

    static int cc_lua_patches(lua_State* L)
    {
        ILuaInterface* l = IfaceForState(L);
        if (!l)
        {
            if (g_api.push_ok)
            {
                g_api.pushnil(L);
                return 1;
            }
            return 0;
        }

        l->CreateTable();
        int n = Patch::Count();
        for (int i = 0; i < n; ++i)
        {
            CCPatchInfo info;
            if (!Patch::GetInfo(i, &info))
                continue;
            l->PushNumber((double)(i + 1));
            l->CreateTable();
            l->PushString(info.id);
            l->SetField(-2, "id");
            l->PushString(PatchStateName(info.state));
            l->SetField(-2, "state");
            l->PushBool(info.enabled);
            l->SetField(-2, "enabled");
            if (info.addr)
            {
                char at[32];
                snprintf(at, sizeof(at), "0x%llx", (unsigned long long)info.addr);
                l->PushString(at);
                l->SetField(-2, "address");
            }
            if (info.upstream && info.upstream[0])
            {
                l->PushString(info.upstream);
                l->SetField(-2, "upstream");
            }
            l->SetTable(-3);
        }
        return 1;
    }

    static int cc_lua_patch(lua_State* L)
    {
        if (!g_api.ok || !g_api.push_ok)
            return 0;
        if (g_api.gettop(L) < 1 || g_api.type(L, 1) != CC_LT_STR)
            return 0;
        const char* id = g_api.tolstring(L, 1, NULL);
        if (!id)
            return 0;

        bool on = true;
        if (g_api.gettop(L) >= 2 && g_api.type(L, 2) != CC_LT_NIL)
            on = g_api.toboolean(L, 2) != 0;

        bool persisted = false;
        CCPatchToggle r = Patch::Queue(id, on, &persisted);
        g_api.pushboolean(L, (r == CC_TOGGLE_QUEUED || r == CC_TOGGLE_RESTART) ? 1 : 0);
        g_api.pushstring(L, PatchToggleName(r));
        g_api.pushboolean(L, persisted ? 1 : 0);
        return 3;
    }

    // --------- console-commands ---
    static const int CC_CON_ARGV_OFFSET = 1032;

    struct CCConArgs
    {
        int argc;

        const char* Arg(int i) const
        {
            const char* const* argv = (const char* const*)((const char*)this + CC_CON_ARGV_OFFSET);
            return (i >= 0 && i < argc && argv[i]) ? argv[i] : "";
        }
    };

    static bool ConArgBool(const char* v)
    {
        return atoi(v) != 0 || strcmp(v, "true") == 0;
    }

    static void FormatSetting(const CfgEntry* e, char* out, size_t outsz)
    {
        switch (e->kind)
        {
            case CK_INT:
                snprintf(out, outsz, "%d", *(int*)e->ptr);
                break;
            case CK_BOOL:
                snprintf(out, outsz, "%s", *(bool*)e->ptr ? "true" : "false");
                break;
            case CK_STR:
                snprintf(out, outsz, "%s", (const char*)e->ptr);
                break;
        }
    }

    static bool ConCmdAllowed()
    {
        return !ClientRealmGate(LuaState::CLIENT) || LiveRealm(LuaState::CLIENT) == NULL;
    }

    static void ConCmdRefused(const char* name)
    {
        Log::Notice("[Crash Capture] %s refused: the client realm is isolated, a connected server must not be able to trigger it\n", name);
    }

    static void cc_cmd_help(const CCommand&);
    static void cc_cmd_dump(const CCommand&);
    static void cc_cmd_set(const CCommand&);
    static void cc_cmd_get(const CCommand&);
    static void cc_cmd_pulse(const CCommand&);
    static void cc_cmd_trace(const CCommand&);
    static void cc_cmd_frametime(const CCommand&);
    static void cc_cmd_profile(const CCommand&);
    static void cc_cmd_profile_reset(const CCommand&);
    static void cc_cmd_patches(const CCommand&);
    static void cc_cmd_patch(const CCommand&);

    struct ConCmdEntry
    {
        const char* name;
        const char* help;
        void (*fn)(const CCommand&);
    };

    static const ConCmdEntry kConCmds[] = {
        { "cc_help", "list Crash Capture console commands", cc_cmd_help },
        { "cc_dump", "cc_dump [reason] - write a Crash Capture report now", cc_cmd_dump },
        { "cc_set", "cc_set <key> <value> - change a Crash Capture setting", cc_cmd_set },
        { "cc_get", "cc_get [key] - read a Crash Capture setting, or list all", cc_cmd_get },
        { "cc_pulse", "feed the Crash Capture freeze heartbeat", cc_cmd_pulse },
        { "cc_trace", "native backtrace of the current thread", cc_cmd_trace },
        { "cc_frametime", "per-frame timing metrics", cc_cmd_frametime },
        { "cc_profile", "cc_profile [limit] - Lua call profiler results", cc_cmd_profile },
        { "cc_profile_reset", "zero the Lua profiler counters", cc_cmd_profile_reset },
        { "cc_patches", "list the compiled-in engine patches", cc_cmd_patches },
        { "cc_patch", "cc_patch <id> [0|1] - enable/disable an engine patch", cc_cmd_patch },
    };

    static void cc_cmd_help(const CCommand& cmd)
    {
        (void)cmd;
        Log::Notice("[Crash Capture] console commands:\n");
        for (size_t i = 0; i < sizeof(kConCmds) / sizeof(kConCmds[0]); ++i)
            Log::Notice("  %s - %s\n", kConCmds[i].name, kConCmds[i].help);
    }

    static void cc_cmd_dump(const CCommand& cmd)
    {
        if (!ConCmdAllowed())
        {
            ConCmdRefused("cc_dump");
            return;
        }
        const CCConArgs& a = *(const CCConArgs*)&cmd;
        char reason[192];
        if (a.argc >= 2 && a.Arg(1)[0])
            snprintf(reason, sizeof(reason), "manual dump: %s", a.Arg(1));
        else
            snprintf(reason, sizeof(reason), "manual dump requested (console)");
        DumpDebounced(reason);
    }

    static void cc_cmd_set(const CCommand& cmd)
    {
        if (!ConCmdAllowed())
        {
            ConCmdRefused("cc_set");
            return;
        }
        const CCConArgs& a = *(const CCConArgs*)&cmd;
        if (a.argc < 3)
        {
            Log::Notice("[Crash Capture] usage: cc_set <key> <value>\n");
            return;
        }
        const char* key = a.Arg(1);
        const char* val = a.Arg(2);

        if (strcmp(key, "disable") == 0)
        {
            ApplyDisable(ConArgBool(val));
            Log::Notice("[Crash Capture] disable = %s\n", g_luaDisabled ? "true" : "false");
            return;
        }

        CfgEntry buf[32];
        const CfgEntry* e = FindCfg(key, buf);
        if (!e)
        {
            Log::Notice("[Crash Capture] unknown setting '%s' (cc_get lists them)\n", key);
            return;
        }
        if (e->envOnly)
        {
            Log::Notice("[Crash Capture] '%s' is launch-config only (crashcapture.cfg / environment)\n", key);
            return;
        }

        switch (e->kind)
        {
            case CK_INT:
                *(int*)e->ptr = atoi(val);
                break;
            case CK_BOOL:
                *(bool*)e->ptr = ConArgBool(val);
                break;
            case CK_STR:
                snprintf((char*)e->ptr, e->cap, "%s", val);
                break;
        }
        CfgPostWrite(key);

        char shown[512];
        FormatSetting(e, shown, sizeof(shown));
        Log::Notice("[Crash Capture] %s = %s\n", key, shown);
    }

    static void cc_cmd_get(const CCommand& cmd)
    {
        const CCConArgs& a = *(const CCConArgs*)&cmd;

        if (a.argc >= 2 && a.Arg(1)[0])
        {
            const char* key = a.Arg(1);
            char val[512];
            if (strcmp(key, "disable") == 0)
            {
                snprintf(val, sizeof(val), "%s", g_luaDisabled ? "true" : "false");
            }
            else
            {
                CfgEntry buf[32];
                const CfgEntry* e = FindCfg(key, buf);
                if (!e)
                {
                    Log::Notice("[Crash Capture] unknown setting '%s'\n", key);
                    return;
                }
                FormatSetting(e, val, sizeof(val));
            }
            Log::Notice("[Crash Capture] %s = %s\n", key, val);
            return;
        }

        Log::Notice("[Crash Capture] settings:\n");
        CfgEntry buf[32];
        int n = BuildCfgTable(buf);
        for (int i = 0; i < n; ++i)
        {
            char val[512];
            FormatSetting(&buf[i], val, sizeof(val));
            Log::Notice("  %s = %s%s\n", buf[i].key, val, buf[i].envOnly ? " (launch-config only)" : "");
        }
        Log::Notice("  disable = %s\n", g_luaDisabled ? "true" : "false");
    }

    static void cc_cmd_pulse(const CCommand& cmd)
    {
        if (!ConCmdAllowed())
        {
            ConCmdRefused("cc_pulse");
            return;
        }
        (void)cmd;
        CrashCapture::Pulse();
        Log::Notice("[Crash Capture] pulse fed.\n");
    }

    static void cc_cmd_trace(const CCommand& cmd)
    {
        (void)cmd;
        uintptr_t pcs[64];
        int n = Platform::Backtrace(NULL, pcs, 64);
        Log::Notice("[Crash Capture] native backtrace (%d frame%s):\n", n, n == 1 ? "" : "s");
        for (int i = 0; i < n; ++i)
        {
            char buf[512];
            FormatAddress(pcs[i], buf, sizeof(buf));
            Log::Notice("  #%-2d %s\n", i, buf);
        }
    }

    static void cc_cmd_frametime(const CCommand& cmd)
    {
        (void)cmd;
        EngineFrameStats s;
        if (!Engine::FrameStats(&s))
        {
            Log::Notice("[Crash Capture] frametime: no samples (frame_profile is off)\n");
            return;
        }
        Log::Notice(
            "[Crash Capture] frame: work %.2fms, sleep %.2fms, total %.2fms (%.1f%% load), %llu frame(s)\n", s.work_ms, s.sleep_ms, s.total_ms,
            s.load_pct, (unsigned long long)s.frames);
        Log::Notice("[Crash Capture] average: work %.2fms, total %.2fms\n", s.avg_work_ms, s.avg_total_ms);
        if (s.phys_ticks)
            Log::Notice(
                "[Crash Capture] physics: %.2fms last tick, %.2fms avg, %llu tick(s), %llu call(s)\n", s.phys_ms, s.avg_phys_ms,
                (unsigned long long)s.phys_ticks, (unsigned long long)s.phys_calls);
    }

    static void cc_cmd_profile(const CCommand& cmd)
    {
        const CCConArgs& a = *(const CCConArgs*)&cmd;
        int limit = 20;
        if (a.argc >= 2 && a.Arg(1)[0])
            limit = atoi(a.Arg(1));

        const ProfileBucket* snap = NULL;
        ProfileView v = ProfileSnapshotClamped(limit, &snap);
        Log::Notice("[Crash Capture] profiler: %.0fms window, %d bucket(s)%s\n", v.windowMs, v.count, v.previous ? " (previous window)" : "");
        for (int i = 0; i < v.count; ++i)
        {
            const ProfileBucket& b = snap[i];
            Log::Notice(
                "  %-40s %-8s %6llu call(s)  self %8.2fms  total %8.2fms  p99 %8.2fms  max %8.2fms\n", b.name, Profile::KindName(b.kind),
                (unsigned long long)b.calls, b.selfMs, b.totalMs, b.p99Ms, b.maxMs);
        }
    }

    static void cc_cmd_profile_reset(const CCommand& cmd)
    {
        if (!ConCmdAllowed())
        {
            ConCmdRefused("cc_profile_reset");
            return;
        }
        (void)cmd;
        Profile::Rotate();
        Log::Notice("[Crash Capture] profiler counters reset.\n");
    }

    static void cc_cmd_patches(const CCommand& cmd)
    {
        (void)cmd;
        int n = Patch::Count();
        Log::Notice("[Crash Capture] %d engine patch(es):\n", n);
        for (int i = 0; i < n; ++i)
        {
            CCPatchInfo info;
            if (!Patch::GetInfo(i, &info))
                continue;
            char at[40] = "";
            if (info.addr)
                snprintf(at, sizeof(at), " @ 0x%llx", (unsigned long long)info.addr);
            Log::Notice("  %-40s %-11s %s%s\n", info.id, PatchStateName(info.state), info.enabled ? "enabled" : "disabled", at);
        }
    }

    static void cc_cmd_patch(const CCommand& cmd)
    {
        if (!ConCmdAllowed())
        {
            ConCmdRefused("cc_patch");
            return;
        }
        const CCConArgs& a = *(const CCConArgs*)&cmd;
        if (a.argc < 2)
        {
            Log::Notice("[Crash Capture] usage: cc_patch <id> [0|1]\n");
            return;
        }
        const char* id = a.Arg(1);
        bool on = true;
        if (a.argc >= 3 && a.Arg(2)[0])
            on = ConArgBool(a.Arg(2));

        bool persisted = false;
        CCPatchToggle r = Patch::Queue(id, on, &persisted);
        Log::Notice("[Crash Capture] patch '%s': %s%s\n", id, PatchToggleName(r), persisted ? " (saved to patch state)" : "");
    }

    static bool g_conCmdsInstalled = false;

    void Lua::InstallConCommands(void* iface)
    {
        if (g_conCmdsInstalled || !RealmTableOwned())
            return;
        ILuaInterface* L = (ILuaInterface*)iface;
        if (!Lua::IfaceLive(L))
            return;

        for (size_t i = 0; i < sizeof(kConCmds) / sizeof(kConCmds[0]); ++i)
            L->CreateConCommand(kConCmds[i].name, kConCmds[i].help, 0, kConCmds[i].fn, NULL);

        g_conCmdsInstalled = true;
        Log::Debug("[CC-LUA] %d console command(s) registered\n", (int)(sizeof(kConCmds) / sizeof(kConCmds[0])));
    }

    // --------- lua-bootstrap (sideload) ---
    typedef int (*Fn_lua_pcall)(lua_State*, int, int, int);
    static Fn_lua_pcall o_lua_pcall = 0;
    static void* g_pcallTarget = 0;

    static int h_lua_pcall(lua_State* L, int nargs, int nresults, int errfunc)
    {
        void* t = g_pcallTarget;
        g_pcallTarget = 0;
        int r = o_lua_pcall(L, nargs, nresults, errfunc);
        if (t)
            CrashCapture::Hook::Uninstall(t);
        Lua::EnsureApi();
        return r;
    }

    bool Lua::InstallSideloadBootstrap()
    {
        if (g_pcallTarget)
            return true;
        for (int r = 0; r < 3; ++r)
            if (g_apiInstalled[r])
                return true;

        void* mod = Lua::SharedHandle();
        void* pcall = mod ? Lua::Sym(mod, "lua_pcall") : NULL;
        if (!pcall)
            return false;

        if (!CrashCapture::Hook::Install(pcall, (void*)h_lua_pcall, (void**)&o_lua_pcall))
            return false;
        g_pcallTarget = pcall;
        Log::Str("[Crash Capture] sideload: armed one-shot lua_pcall bootstrap.\n");
        return true;
    }

    void Lua::InstallApi(void* iface)
    {
        ILuaInterface* L = (ILuaInterface*)iface;
        if (!Lua::IfaceLive(L))
            return;

        int r = RealmOf(L);
        if (ClientRealmIsolated(r))
            return;
        if (r >= 0)
        {
            if (g_apiInstalled[r])
                return;
            g_realm[r] = L;
        }

        {
            const char* dis = CfgRaw("CRASHCAPTURE_DISABLE");
            if (dis && atoi(dis) != 0)
                g_luaDisabled = true;
        }

        L->PushSpecial(GarrysMod::Lua::SPECIAL_GLOB);
        L->CreateTable();
        L->PushCFunction(cc_lua_set);
        L->SetField(-2, "set");
        L->PushCFunction(cc_lua_get);
        L->SetField(-2, "get");
        L->PushCFunction(cc_lua_pulse);
        L->SetField(-2, "pulse");
        L->PushCFunction(cc_lua_physpause);
        L->SetField(-2, "phys_pause");
        L->PushCFunction(cc_lua_dump);
        L->SetField(-2, "dump");
        L->PushCFunction(cc_lua_kill);
        L->SetField(-2, "kill");
        L->PushCFunction(cc_lua_trace);
        L->SetField(-2, "trace");
        L->PushCFunction(cc_lua_frametime);
        L->SetField(-2, "frametime");
        L->PushCFunction(cc_lua_profile);
        L->SetField(-2, "profile");
        L->PushCFunction(cc_lua_profile_reset);
        L->SetField(-2, "profile_reset");
        L->PushCFunction(cc_lua_patches);
        L->SetField(-2, "patches");
        L->PushCFunction(cc_lua_patch);
        L->SetField(-2, "patch");
        L->PushString(CC_VERSION);
        L->SetField(-2, "version");
        L->PushString(CC_BUILD);
        L->SetField(-2, "build");
        L->PushString(CC_OS);
        L->SetField(-2, "os");
        L->PushString(CC_ARCH);
        L->SetField(-2, "arch");
        L->PushString(CC_SIDE);
        L->SetField(-2, "side");
        InstallMemNamespace(L, r);
        L->SetField(-2, "crashcapture");
        L->Pop();

        if (r >= 0)
        {
            g_apiInstalled[r] = true;
            g_apiState[r] = (void*)L->GetState();
            if (!g_readyFired[r])
                g_readyPending[r] = true;
        }
    }

    bool Lua::EnsureApi()
    {
        Lua::RefreshStates();
        if (!g_shared || !RealmTableOwned())
            return false;

        bool serverReady = false;
        for (int r = 0; r < 3; ++r)
        {
            ILuaInterface* l = g_shared->GetLuaInterface((unsigned char)r);
            if (!Lua::IfaceLive(l))
            {
                ClearRealm(r);
                continue;
            }

            if (l != g_realm[r])
            {
                ClearRealm(r);
                g_realm[r] = l;
            }

            Lua::InstallConCommands(l);

            void* st = (void*)l->GetState();
            if (st && st != g_apiState[r])
            {
                g_apiState[r] = st;
                g_apiInstalled[r] = false;
                g_hbInstalled[r] = false;
                g_readyFired[r] = false;
                Lua::InstallApi(l);
                Lua::InstallHeartbeat(l);
            }

            if (r == LuaState::SERVER && g_apiInstalled[r])
                serverReady = true;
        }
        return serverReady;
    }
} // namespace CrashCapture
