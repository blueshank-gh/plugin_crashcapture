// cc_physpatch - compiled-in physics patches for vphysics/IVP.

#include "crashcapture.h"
#include "features/cc_physpatch.h"

#if defined(CC_LINUX)

    #include "tools/cc_patch.h"
    #include "tools/cc_signature.h"
    #include "features/cc_physrecover.h"
    #include <string.h>
    #include <stdint.h>
    #include <math.h>

namespace CrashCapture
{
    static const CCTarget kPatchTargets[] = {
    #if defined(CC_X86)
        CC_SIG("patch.vhash_find", "vphysics", "55 89 E5 57 56 53 83 EC 0C 8B 7D 08 8B 5D 10 8B 4F 0C", CC_END),
        CC_SIG("patch.minlist_add_entry", "vphysics", "55 89 E5 57 56 53 83 EC 2C 8B 45 08 F3 0F 10 45 10 83 40 14 01", CC_END),
        CC_SIG(
            "patch.p_malloc", "vphysics",
            "55 89 E5 83 EC 10 A1 ?? ?? ?? ?? 8B 10 FF 75 08 50 FF 12 C9 C3 8D B4 26 00 00 00 00 8D 74 26 00 A1 ?? ?? ?? ?? 55 89 E5 56", CC_END),
        CC_SIG(
            "patch.p_free", "vphysics",
            "55 89 E5 83 EC 10 A1 ?? ?? ?? ?? 8B 10 FF 75 08 50 FF 52 08 83 C4 10 C9 C3 8D B4 26 00 00 00 00 55 89 E5 53 83 EC 0C A1", CC_END),
        CC_SIG(
            "patch.remove_minlist_elem", "vphysics", "55 89 E5 57 56 53 83 EC 04 8B 45 08 8B 55 0C 8B 70 04 C1 E2 04 01 F2 0F B7 5A 06 0F B7 4A 04",
            CC_END),
        CC_SIG("patch.vhash_store_find", "vphysics", "55 89 E5 57 56 53 83 EC 08 8B 55 08 8B 42 04 8B 3A 89 45 F0 23 45 10 85 FF", CC_END),
        CC_SIG(
            "patch.give_world_coords_at", "vphysics", "55 89 E5 8B 45 08 8B 55 0C 0F B7 00 C1 E0 04 03 02 89 45 0C 8B 42 08 89 45 08 5D E9", CC_END),
        CC_SIG("patch.edge_next_table", "vphysics", "00 00 00 00 04 00 00 00 04 00 00 00 F8 FF FF FF", CC_END),
        CC_SIG("patch.mindist_dispatch", "vphysics", "F2 0F 11 44 24 04 E8 ?? ?? ?? ?? 58 8B 07 5A 53 57 FF 50 08", CC_END),
        CC_SIG("patch.delete_friction_distance", "vphysics", "55 89 E5 57 56 53 83 EC 28 8B 5D 0C 8B 75 08 8B 43 10", CC_END),
    #elif defined(CC_X64)
        CC_SIG("patch.vhash_find", "vphysics", "5D C3 49 8B 44 24 08", CC_STEP(CC_STEP_ADD, -143, 0), CC_END),
        CC_SIG("patch.minlist_add_entry", "vphysics", "55 48 89 E5 41 57 41 56 49 89 F6 41 55 41 54 53 48 89 FB 48 83 EC 28 0F B7 57 02", CC_END),
        CC_SIG("patch.p_malloc", "vphysics", "48 8B 05 ?? ?? ?? ?? 55 89 FE 48 89 E5 5D 48 8B 00", CC_END),
        CC_SIG(
            "patch.p_free", "vphysics",
            "48 8B 05 ?? ?? ?? ?? 55 48 89 FE 48 89 E5 5D 48 8B 38 48 8B 07 48 8B 40 10 FF E0 0F 1F 44 00 00 55 48 89 E5 53", CC_END),
        CC_SIG("patch.remove_minlist_elem", "vphysics", "4C 8B 47 08 89 F0 55 48 8D 04 40 48 89 E5 49 8D 04 C0 0F B7 50 06", CC_END),
        CC_SIG(
            "patch.delete_friction_distance", "vphysics", "55 48 89 E5 41 57 41 56 49 89 F6 41 55 41 54 53 48 89 FB 48 83 EC 18 48 8B 46 20", CC_END),
    #endif
    };

    // --- shared detour handlers (identical on x86 and x64) ---
    typedef void (*Fn_rfc)(void*);
    static Fn_rfc o_rfc = 0;
    typedef int (*Fn_pk)(void*, void*, void*, void*, void*);
    static Fn_pk o_pk = 0;
    typedef void (*Fn_remove_elem)(void*, const void*, unsigned);
    typedef int (*Fn_find_elem)(void*, const void*, unsigned);
    static Fn_remove_elem o_remove_elem = 0;
    static Fn_find_elem o_find_elem = 0;

    // --- gm.phys.mindist_dispatch_guard (PATCH_CALL), linux/x86 only ---
    // Replace the 8-byte dispatch window with an equivalent call into C:
    //     pop  edx               ; 5A      <- the displaced `pop edx`
    //     push ebx               ; 53      <- the displaced `push ebx`
    //     push edi               ; 57      <- the displaced `push edi`
    //     call GuardMindistDispatch        <- replaces `mov eax,[edi]` + `call [eax+8]`
    #if defined(CC_X86)
    typedef void (*Fn_dispatch)(void*, void*);
    static uintptr_t g_dispImgLo = 0, g_dispImgHi = 0, g_dispExecLo = 0, g_dispExecHi = 0;
    static bool g_dispBoundsFailed = false;
    static volatile uint32_t g_dispSkips = 0;
    static volatile uintptr_t g_dispLastObj = 0, g_dispLastVptr = 0;

    // Cache the vphysics image bounds once.
    static void CacheDispatchBoundsImpl()
    {
        if (g_dispImgLo || g_dispBoundsFailed)
            return;
        const CCModule* m = Modules::FindByName("vphysics");
        if (!m)
            return; // vphysics not mapped yet; try again next time
        size_t imgSpan = 0;
        uintptr_t imgLo = Modules::FileExtent(m, &imgSpan);
        if (!imgLo || imgSpan < 12)
        {
            g_dispBoundsFailed = true;
            return;
        }

        // the patch site must be inside the exec range we just computed.
        uintptr_t anchor = Sig::Get("patch.mindist_dispatch");
        if (!anchor)
            return;
        uintptr_t site = anchor + 0xC;
        if (site < m->base || site >= m->base + m->size)
        {
            g_dispBoundsFailed = true;
            Log::Debug("[CC-PATCH] mindist dispatch guard: vphysics bounds unusable, guard disabled\n");
            return;
        }

        g_dispImgLo = imgLo;
        g_dispImgHi = imgLo + imgSpan;
        g_dispExecLo = m->base; // r-xp range only
        g_dispExecHi = m->base + m->size;
    }

    // entered with the dispatcher's outgoing args already on the stack ([esp]=obj, [esp+4]=env)
    static void GuardMindistDispatch(void* obj, void* env)
    {
        if (!g_dispImgLo)
            CacheDispatchBoundsImpl();

        uintptr_t vptr = (uintptr_t)*(uint32_t*)obj; // safe: the original read this too

        if (!g_dispImgLo)
        {
            uintptr_t target = (uintptr_t)*(uint32_t*)(vptr + 8);
            ((Fn_dispatch)target)(obj, env);
            return;
        }

        bool dispatchable = false;
        uintptr_t target = 0;
        if (vptr >= g_dispImgLo && vptr <= g_dispImgHi - 12)
        {
            target = (uintptr_t)*(uint32_t*)(vptr + 8);
            dispatchable = target >= g_dispExecLo && target < g_dispExecHi;
        }

        if (dispatchable)
        {
            ((Fn_dispatch)target)(obj, env);
            return;
        }

        uint32_t n = ++g_dispSkips;
        g_dispLastObj = (uintptr_t)obj;
        g_dispLastVptr = vptr;
        if (n <= 8)
            Log::Debug(
                "[CC-PATCH] mindist dispatch: skipped stale event (obj=0x%lx vptr=0x%lx)\n", (unsigned long)(uintptr_t)obj, (unsigned long)vptr);
    }

    void Phys::Patch::CacheDispatchBounds()
    {
        CacheDispatchBoundsImpl();
    }
    #else
    void Phys::Patch::CacheDispatchBounds()
    {
    }
    #endif

    // --- hull-manager guards (gm.phys.hull_reset_guard / gm.phys.hull_delete_guard) ---

    #if defined(CC_X86)
    static const int kHullMinList = 0x20;
    static const int kHullElems = 0x24;
    static const int kHullFirst = 0x30;
    static const int kHullCount = 0x34;
    static const int kMlSlot = 16;
    static const int kMlNext = 4;
    static const int kMlCap = 0;
    static const int kMlElement = 12;
    static const uint16_t kMlUnused = 0xFFFF;

    // vphysics vtable whitelist and executable extents
    static uintptr_t g_vpImgLo = 0, g_vpImgHi = 0, g_vpExecLo = 0, g_vpExecHi = 0;
    static bool g_vpBoundsDone = false;

    static void CacheIvpBounds()
    {
        if (g_vpBoundsDone)
            return;
        const CCModule* m = Modules::FindByName("vphysics");
        if (!m)
            return; // not mapped yet, retry on the next call
        g_vpBoundsDone = true;
        size_t imgSpan = 0;
        uintptr_t imgLo = Modules::FileExtent(m, &imgSpan);
        if (!imgLo || imgSpan < 16)
            return;
        g_vpImgLo = imgLo;
        g_vpImgHi = imgLo + imgSpan;
        g_vpExecLo = m->base;
        g_vpExecHi = m->base + m->size;
    }

    static bool ElemDispatchable(void* elem, int slotOff, uintptr_t* outTarget)
    {
        CacheIvpBounds();
        if (!elem || !Mem::IsReadable(elem, sizeof(void*)))
            return false;
        uintptr_t vptr = *(uintptr_t*)elem;
        if (!vptr)
            return false;
        if (!g_vpImgLo)
            return true; // fail open
        if (vptr < g_vpImgLo || vptr > g_vpImgHi - (uintptr_t)(slotOff + 4))
            return false;
        uintptr_t target = *(uintptr_t*)(vptr + slotOff);
        if (target < g_vpExecLo || target >= g_vpExecHi)
            return false;
        if (outTarget)
            *outTarget = target;
        return true;
    }

    // walk the hull list's schedule chain read-only.
    static bool HullListHasStale(void* self, int slotOff, uint32_t* badIdx)
    {
        char* h = (char*)self;
        if (!Mem::IsReadable(h + kHullMinList, kHullCount + 4 - kHullMinList))
            return true;
        uint16_t cap = *(uint16_t*)(h + kHullMinList + kMlCap);
        uintptr_t elems = *(uintptr_t*)(h + kHullElems);
        uint32_t first = *(uint32_t*)(h + kHullFirst);
        uint32_t count = *(uint32_t*)(h + kHullCount);
        if (first == kMlUnused)
            return count != 0;
        if (!elems || !count || first >= cap)
            return true;
        uint32_t limit = count <= (uint32_t)cap ? count : (uint32_t)cap;
        uint32_t idx = first;
        for (uint32_t step = 0; step <= limit; ++step)
        {
            if (idx >= cap)
                return true;
            char* slot = (char*)elems + (uintptr_t)idx * kMlSlot;
            if (!Mem::IsReadable(slot, kMlSlot))
                return true;
            void* elem = *(void**)(slot + kMlElement);
            if (!ElemDispatchable(elem, slotOff, NULL))
            {
                if (badIdx)
                    *badIdx = idx;
                return true;
            }
            idx = *(uint16_t*)(slot + kMlNext);
            if (idx == kMlUnused)
                return false;
        }
        return true; // cycled past the walk bound.
    }

    typedef void (*Fn_hull_mgr)(void*);
    static Fn_hull_mgr o_hull_reset = 0;
    static Fn_hull_mgr o_hull_del = 0;
    typedef void (*Fn_ml_remove)(void*, unsigned);
    static Fn_ml_remove g_mlRemove = 0;

    static void h_hull_reset(void* self)
    {
        if (self)
        {
            uint32_t bad = 0;
            if (HullListHasStale(self, 0xC, &bad))
            {
                Log::Debug("[CC-PATCH] reset_times skipped: hull list 0x%lx slot %u stale\n", (unsigned long)(uintptr_t)self, (unsigned)bad);
                return;
            }
        }
        o_hull_reset(self);
    }

    static void h_hull_del(void* self)
    {
        if (!self)
            return;
        if (!HullListHasStale(self, 8, NULL))
        {
            o_hull_del(self);
            return;
        }
        if (!g_mlRemove)
            g_mlRemove = (Fn_ml_remove)Sig::Get("patch.remove_minlist_elem");

        char* h = (char*)self;
        uint16_t cap = *(uint16_t*)(h + kHullMinList + kMlCap);
        uintptr_t elems = *(uintptr_t*)(h + kHullElems);
        if (!elems || !g_mlRemove)
        {
            Log::Debug("[CC-PATCH] hull delete: cannot repair list 0x%lx, leaving it alone\n", (unsigned long)(uintptr_t)self);
            return;
        }
        for (uint32_t guard = 0; guard <= (uint32_t)cap + 1; ++guard)
        {
            if (!*(uint32_t*)(h + kHullCount))
                break;
            uint32_t idx = *(uint32_t*)(h + kHullFirst);
            if (idx >= cap)
            {
                Log::Debug("[CC-PATCH] hull delete: head index %u out of range, stopping\n", (unsigned)idx);
                break;
            }
            char* slot = (char*)elems + (uintptr_t)idx * kMlSlot;
            void* elem = *(void**)(slot + kMlElement);
            uintptr_t target = 0;
            if (ElemDispatchable(elem, 8, &target))
            {
                ((void (*)(void*, void*))target)(elem, self);
            }
            else
            {
                Log::Debug("[CC-PATCH] hull delete: dropped stale hull 0x%lx (slot %u)\n", (unsigned long)(uintptr_t)elem, (unsigned)idx);
                g_mlRemove((void*)(h + kHullMinList), idx);
            }
        }
    }
    #endif

    #if defined(CC_X86)
    static const int kRfcEnvOffset = 0xC; // IVP_Core->environment
    static const int kRfcEnvRead = 0x114; // env readable to current_time (+0x110)
    static const int kRfcCoreRead = 0x10;
    #elif defined(CC_X64)
    static const int kRfcEnvOffset = 0x10;
    static const int kRfcEnvRead = 0x178; // env->current_time at +0x170
    static const int kRfcCoreRead = 0x18;
    #else
    static const int kRfcEnvOffset = 0;
    static const int kRfcEnvRead = 0;
    static const int kRfcCoreRead = 0;
    #endif

    // --- gm.phys.contact_stale_core (PATCH_DETOUR) ---
    static void h_rfc(void* core)
    {
        if (core && Mem::IsReadable(core, kRfcCoreRead))
        {
            void* env = *(void**)((char*)core + kRfcEnvOffset);
            if (env && Mem::IsReadable(env, kRfcEnvRead))
            {
                o_rfc(core);
                return;
            }
        }
        Log::Debug("[CC-PATCH] reset_freeze_check_values skipped (stale core 0x%lx)\n", (unsigned long)(uintptr_t)core);
    }

    #if defined(CC_X86) || defined(CC_X64)
        // --- gm.phys.friction_remove_guard / gm.phys.friction_unlink_guard / gm.phys.impact_null_cp (PATCH_DETOUR) ---
        #if defined(CC_X86)
    static const int kFsHead = 0x20;
    static const int kFsCount = 0x3E;
    static const int kFsDtorSlot = 0x20;
    static const int kCpFs = 0x88;
    static const int kCpSize = 0x90;
    static const int kCpPrev = 4;
    static const int kCpObj1 = 0x10;
    static const int kCpObj2 = 0x24;
    static const int kObjContactHead = 0x28;
    static const int kNodeSelfOff = 12;
    static const int kNodeCpOff1 = 8;
    static const int kNodeCpOff2 = 0x1C;
    static const int kNodeReadSize = 16;
    static const int kMindistTypeOff = 22;
    static const int kIsAsleepSlot = 0x0C;
        #else
    static const int kFsHead = 0x40;
    static const int kFsCount = 0x7A;
    static const int kFsDtorSlot = 0x40;
    static const int kCpFs = 0xB8;
    static const int kCpSize = 0xC0;
    static const int kCpPrev = 8;
    static const int kCpObj1 = 0x20;
    static const int kCpObj2 = 0x48;
    static const int kObjContactHead = 0x50;
    static const int kNodeSelfOff = 0x18;
    static const int kNodeCpOff1 = 0x10;
    static const int kNodeCpOff2 = 0x38;
    static const int kNodeReadSize = 0x20;
    static const int kMindistTypeOff = 34;
    static const int kIsAsleepSlot = 0x18;
        #endif

    typedef void (*Fn_remove_dist)(void*, void*);
    static Fn_remove_dist o_remove_dist = 0;
    typedef void (*Fn_unlink_cp)(void*, int);
    static Fn_unlink_cp o_unlink_cp = 0;
    typedef void (*Fn_delete_dist)(void*, void*);
    static Fn_delete_dist g_deleteDist = 0;

    static uintptr_t g_patchVpImgLo = 0, g_patchVpImgHi = 0, g_patchVpExecLo = 0, g_patchVpExecHi = 0;
    static bool g_patchBoundsDone = false;

    static void CachePatchIvpBounds()
    {
        if (g_patchBoundsDone)
            return;
        const CCModule* m = Modules::FindByName("vphysics");
        if (!m)
            return;
        g_patchBoundsDone = true;
        size_t imgSpan = 0;
        uintptr_t imgLo = Modules::FileExtent(m, &imgSpan);
        if (!imgLo || imgSpan < 16)
            return;
        g_patchVpImgLo = imgLo;
        g_patchVpImgHi = imgLo + imgSpan;
        g_patchVpExecLo = m->base;
        g_patchVpExecHi = m->base + m->size;
    }

    static bool FrictionSystemVtableOk(uintptr_t fs)
    {
        CachePatchIvpBounds();
        if (!g_patchVpImgLo)
            return true; // fail open when bounds are unavailable
        uintptr_t vt = *(uintptr_t*)fs;
        return vt >= g_patchVpImgLo && vt < g_patchVpImgHi;
    }

    static bool FsContactPointOk(uintptr_t cp, uintptr_t fs)
    {
        if (!cp || (cp & (sizeof(uintptr_t) - 1)))
            return false;
        if (!Mem::IsReadable((void*)cp, (size_t)(kCpFs + sizeof(uintptr_t))))
            return false;
        return *(uintptr_t*)(cp + kCpFs) == fs;
    }

    static bool FsListHasCp(uintptr_t fs, uintptr_t cp)
    {
        uintptr_t cur = *(uintptr_t*)(fs + kFsHead);
        uint16_t count = *(uint16_t*)(fs + kFsCount);
        uint32_t limit = (uint32_t)count + 4;
        if (limit < 16)
            limit = 16;
        if (limit > 1024)
            limit = 1024;
        for (uint32_t i = 0; i < limit; ++i)
        {
            if (cur == cp)
                return true;
            if (!FsContactPointOk(cur, fs))
                return false;
            uintptr_t nxt = *(uintptr_t*)cur;
            if (!nxt || nxt == cur)
                return false;
            cur = nxt;
        }
        return false;
    }

    static void h_remove_dist(void* selfPtr, void* cpPtr)
    {
        uintptr_t fs = (uintptr_t)selfPtr;
        uintptr_t cp = (uintptr_t)cpPtr;
        if (!fs || (fs & (sizeof(uintptr_t) - 1)) || !cp || (cp & (sizeof(uintptr_t) - 1)) || !Mem::IsReadable((void*)fs, (size_t)(kFsCount + 2))
            || !Mem::IsReadable((void*)cp, kCpSize) || !FrictionSystemVtableOk(fs))
        {
            Log::Debug(
                "[CC-PATCH] remove_dist_from_system skipped: unreadable friction system 0x%lx or contact point 0x%lx\n", (unsigned long)fs,
                (unsigned long)cp);
            return;
        }
        uintptr_t head = *(uintptr_t*)(fs + kFsHead);
        uint16_t count = *(uint16_t*)(fs + kFsCount);
        uintptr_t next = *(uintptr_t*)cp;
        uintptr_t prev = *(uintptr_t*)(cp + kCpPrev);
        bool prevOk = (prev == 0) ? (head == cp) : (FsContactPointOk(prev, fs) && *(uintptr_t*)prev == cp);
        if (prevOk)
        {
            if (next && !FsContactPointOk(next, fs))
            {
                if (prev)
                    *(uintptr_t*)prev = 0;
                else
                    *(uintptr_t*)(fs + kFsHead) = 0;
                if (count)
                    *(uint16_t*)(fs + kFsCount) = count - 1;
                Log::Debug("[CC-PATCH] remove_dist_from_system: contact point 0x%lx had an unlinked successor, list truncated\n", (unsigned long)cp);
                return;
            }
            if (prev)
                *(uintptr_t*)prev = next;
            else
                *(uintptr_t*)(fs + kFsHead) = next;
            if (next)
                *(uintptr_t*)(next + kCpPrev) = prev;
            if (count)
                *(uint16_t*)(fs + kFsCount) = count - 1;
            return;
        }
        uintptr_t p = 0, cur = head;
        uint32_t limit = (uint32_t)count + 4;
        if (limit < 16)
            limit = 16;
        if (limit > 1024)
            limit = 1024;
        for (uint32_t i = 0; i < limit; ++i)
        {
            if (cur == cp)
            {
                uintptr_t nxt = *(uintptr_t*)cp;
                if (nxt && !FsContactPointOk(nxt, fs))
                    nxt = 0;
                if (p)
                    *(uintptr_t*)p = nxt;
                else
                    *(uintptr_t*)(fs + kFsHead) = nxt;
                if (nxt)
                    *(uintptr_t*)(nxt + kCpPrev) = p;
                if (count)
                    *(uint16_t*)(fs + kFsCount) = count - 1;
                return;
            }
            if (!FsContactPointOk(cur, fs))
                break;
            uintptr_t nxt = *(uintptr_t*)cur;
            if (!nxt || nxt == cur || nxt == p)
                break;
            p = cur;
            cur = nxt;
        }
        Log::Debug(
            "[CC-PATCH] remove_dist_from_system skipped: contact point 0x%lx is not safely linked in friction system 0x%lx\n", (unsigned long)cp,
            (unsigned long)fs);
    }

    static void h_unlink_cp(void* selfPtr, int arg)
    {
        if (!arg)
        {
            if (o_unlink_cp)
                o_unlink_cp(selfPtr, arg);
            return;
        }
        if (!g_deleteDist)
            g_deleteDist = (Fn_delete_dist)Sig::Get("patch.delete_friction_distance");
        uintptr_t obj = (uintptr_t)selfPtr;
        if (!obj || !g_deleteDist)
        {
            if (o_unlink_cp)
                o_unlink_cp(selfPtr, arg);
            return;
        }
        for (int iter = 0; iter < 65536; ++iter)
        {
            if (!Mem::IsReadable((void*)(obj + kObjContactHead), sizeof(uintptr_t)))
                return;
            uintptr_t node = *(uintptr_t*)(obj + kObjContactHead);
            if (!node)
                return;
            if (!Mem::IsReadable((void*)node, kNodeReadSize))
            {
                Log::Debug("[CC-PATCH] unlink_contact_points: unreadable contact node 0x%lx\n", (unsigned long)node);
                *(uintptr_t*)(obj + kObjContactHead) = 0;
                return;
            }
            int16_t selfOff = *(int16_t*)(node + kNodeSelfOff);
            uintptr_t cp = (uintptr_t)((intptr_t)node + (intptr_t)selfOff);
            bool cpOk = cp && (cp & (sizeof(uintptr_t) - 1)) == 0 && Mem::IsReadable((void*)cp, kCpSize)
                && (node == cp + kNodeCpOff1 || node == cp + kNodeCpOff2)
                && (*(uintptr_t*)(cp + kCpObj1) == obj || *(uintptr_t*)(cp + kCpObj2) == obj);
            uintptr_t fs = cpOk ? *(uintptr_t*)(cp + kCpFs) : 0;
            bool fsOk = fs && (fs & (sizeof(uintptr_t) - 1)) == 0 && Mem::IsReadable((void*)fs, (size_t)(kFsCount + 2)) && FrictionSystemVtableOk(fs);
            if (cpOk && fsOk && FsListHasCp(fs, cp))
            {
                uintptr_t nodeNext = *(uintptr_t*)node;
                g_deleteDist((void*)fs, (void*)cp);
                if (Mem::IsReadable((void*)fs, (size_t)(kFsCount + 2)) && *(uint16_t*)(fs + kFsCount) == 0 && FrictionSystemVtableOk(fs))
                {
                    uintptr_t vt = *(uintptr_t*)fs;
                    ((void (*)(void*))(*(uintptr_t*)(vt + kFsDtorSlot)))((void*)fs);
                }
                if (Mem::IsReadable((void*)(obj + kObjContactHead), sizeof(uintptr_t)) && *(uintptr_t*)(obj + kObjContactHead) == node)
                {
                    Log::Debug("[CC-PATCH] unlink_contact_points: contact node 0x%lx survived deletion\n", (unsigned long)node);
                    *(uintptr_t*)(obj + kObjContactHead) = (nodeNext == node) ? 0 : nodeNext;
                }
                continue;
            }
            Log::Debug(
                "[CC-PATCH] unlink_contact_points: detached stale contact node 0x%lx (cp=0x%lx fs=0x%lx)\n", (unsigned long)node, (unsigned long)cp,
                (unsigned long)fs);
            uintptr_t nxt = *(uintptr_t*)node;
            *(uintptr_t*)(obj + kObjContactHead) = (nxt == node) ? 0 : nxt;
        }
        Log::Debug("[CC-PATCH] unlink_contact_points: node walk limit reached (object 0x%lx)\n", (unsigned long)obj);
    }

    // --- gm.phys.impact_null_cp (PATCH_DETOUR) ---
    typedef void (*Fn_dio)(void*, void*, void*);
    static Fn_dio o_dio = 0;

    static void h_dio(void* mindist, void* obj1, void* obj2)
    {
        if (!mindist)
            return;
        uintptr_t m = (uintptr_t)mindist;
        if (!Mem::IsReadable((void*)(m + kMindistTypeOff), 1) || (*(uint8_t*)(m + kMindistTypeOff) & 0x3C) != 0xC)
        {
            Log::Debug("[CC-PATCH] do_impact_of_two_objects skipped: mindist 0x%lx has no managed-friction synapse type\n", (unsigned long)m);
            return;
        }
        if (!Phys::Recover::MindistObjectsLive(mindist) || Phys::Recover::MindistObjectsNaN(mindist))
        {
            Log::Debug("[CC-PATCH] do_impact_of_two_objects skipped: mindist 0x%lx references a stale or NaN-position object\n", (unsigned long)m);
            return;
        }
        o_dio(mindist, obj1, obj2);
    }

        #if defined(CC_SERVER)
    // --- server CPhysHinge / CPhysSlideConstraint NotifyVPhysicsStateChanged null object guard ---
    static int GuardNotifyObjAsleep(void* obj)
    {
        if (!obj || !Mem::IsReadable(obj, sizeof(void*)))
            return 0;
        uintptr_t vt = *(uintptr_t*)obj;
        if (!vt || !Mem::IsReadable((void*)(vt + kIsAsleepSlot), sizeof(void*)))
            return 0;
        CachePatchIvpBounds();
        if (g_patchVpImgLo)
        {
            if (vt < g_patchVpImgLo || vt > g_patchVpImgHi - (uintptr_t)(kIsAsleepSlot + sizeof(uintptr_t)))
                return 0;
            uintptr_t target = *(uintptr_t*)(vt + kIsAsleepSlot);
            if (target < g_patchVpExecLo || target >= g_patchVpExecHi)
                return 0;
            return ((int (*)(void*))target)(obj);
        }
        return ((int (*)(void*))(*(uintptr_t*)(vt + kIsAsleepSlot)))(obj);
    }
        #endif
    #endif

    // --- gm.phys.mindist_null_edge (PATCH_DETOUR) ---
    static const int kPkMaxDepth = 64;
    static const int kPkCheckDepth = 20;
    static thread_local int g_pkDepth = 0;
    static thread_local uintptr_t g_pkFrame[kPkMaxDepth];
    static thread_local uintptr_t g_pkEdgeA[kPkMaxDepth];
    static thread_local uintptr_t g_pkEdgeB[kPkMaxDepth];

    static int h_pk(void* mms, void* e1, void* e2, void* cA, void* cB)
    {
        volatile int stackMark = 0;
        uintptr_t here = (uintptr_t)&stackMark;
        while (g_pkDepth > 0 && here >= g_pkFrame[g_pkDepth - 1])
            --g_pkDepth; // an unwind skipped the matching decrement
        if (e1 && e2)
        {
            uintptr_t a = (uintptr_t)e1;
            uintptr_t b = (uintptr_t)e2;
            if (g_pkDepth >= kPkCheckDepth)
            {
                for (int i = 0; i < g_pkDepth; ++i)
                {
                    if (g_pkEdgeA[i] == a && g_pkEdgeB[i] == b)
                    {
                        Log::Debug(
                            "[CC-PATCH] p_minimize_PK skipped: edge pair 0x%lx/0x%lx already active at depth %d (mindist 0x%lx)\n", (unsigned long)a,
                            (unsigned long)b, i, (unsigned long)(uintptr_t)mms);
                        return 2; // IVP_MRC_ENDLESS_LOOP
                    }
                }
            }
            if (g_pkDepth >= kPkMaxDepth)
            {
                Log::Debug(
                    "[CC-PATCH] p_minimize_PK skipped: recursion depth %d exceeded (mindist 0x%lx)\n", g_pkDepth, (unsigned long)(uintptr_t)mms);
                return 2; // IVP_MRC_ENDLESS_LOOP
            }
        }
        if (mms)
        {
            void* mindist = NULL;
            if (Phys::Recover::SolverMindistNaN(mms, &mindist))
            {
                Log::Debug("[CC-PATCH] p_minimize_PK skipped: mindist 0x%lx object position is NaN\n", (unsigned long)(uintptr_t)mindist);
                return 1; // converged, the object exploded to NaN
            }
        }
        if (e1 && e2)
        {
            g_pkFrame[g_pkDepth] = here;
            g_pkEdgeA[g_pkDepth] = (uintptr_t)e1;
            g_pkEdgeB[g_pkDepth] = (uintptr_t)e2;
            ++g_pkDepth;
            int result = o_pk(mms, e1, e2, cA, cB);
            --g_pkDepth;
            return result;
        }
        Log::Debug("[CC-PATCH] p_minimize_PK skipped: null edge (mindist 0x%lx)\n", (unsigned long)(uintptr_t)mms);
        return 1; // converged, the retained mindist is stale
    }

    // --- gm.phys.mindist_stale_ff (PATCH_DETOUR) ---
    typedef int (*Fn_ff)(void*, void*, void*, void*, void*);
    static Fn_ff o_ff = 0;

    typedef void (*Fn_gwc)(const void*, void*, double*);
    static Fn_gwc o_gwc = 0;
    static const int* g_edgeNextTable = 0;

    struct FFCoordsArgs
    {
        const char* e1;
        void* c1;
        const char* e2;
        void* c2;
        bool skip;
    };

    static void FFCoordsInner(void* argp)
    {
        FFCoordsArgs* a = (FFCoordsArgs*)argp;
        for (int side = 0; side < 2; ++side)
        {
            const char* e = side ? a->e2 : a->e1;
            void* clp = side ? a->c2 : a->c1;
            bool allBad = true;
            for (int k = 0; k < 3; ++k)
            {
                double p[3];
                o_gwc(e, clp, p);
                if (isfinite(p[0]) && isfinite(p[1]) && isfinite(p[2]))
                {
                    allBad = false;
                    break;
                }
                e += g_edgeNextTable[((uintptr_t)e & 0xC) >> 2];
            }
            if (allBad)
            {
                a->skip = true;
                return;
            }
        }
        a->skip = false;
    }

    static bool FFUnsalvageable(void* e1, void* c1, void* e2, void* c2)
    {
        if (!o_gwc)
            o_gwc = (Fn_gwc)Sig::Get("patch.give_world_coords_at");
        if (!g_edgeNextTable)
            g_edgeNextTable = (const int*)Sig::Get("patch.edge_next_table");
        if (!o_gwc || !g_edgeNextTable || !Mem::IsReadable((void*)g_edgeNextTable, 4 * sizeof(int)))
            return false;
        FFCoordsArgs a;
        a.e1 = (const char*)e1;
        a.c1 = c1;
        a.e2 = (const char*)e2;
        a.c2 = c2;
        a.skip = true;
        RunProtectedQuiet(FFCoordsInner, &a);
        return a.skip;
    }

    static int h_ff(void* mms, void* e1, void* e2, void* cA, void* cB)
    {
        if (mms)
        {
            void* mindist = NULL;
            bool nan = Phys::Recover::SolverMindistNaN(mms, &mindist);
            if (mindist && !Phys::Recover::MindistObjectsLive(mindist))
            {
                Log::Debug(
                    "[CC-PATCH] p_minimize_FF skipped: retained mindist 0x%lx "
                    "references a stale object\n",
                    (unsigned long)(uintptr_t)mindist);
                return 1; // converged, the retained mindist is stale
            }
            if (nan)
            {
                Log::Debug("[CC-PATCH] p_minimize_FF skipped: mindist 0x%lx object position is NaN\n", (unsigned long)(uintptr_t)mindist);
                return 1; // converged, the object exploded to NaN
            }
        }
        if (e1 && e2)
        {
            if (FFUnsalvageable(e1, cA, e2, cB))
            {
                Log::Debug(
                    "[CC-PATCH] p_minimize_FF skipped: mindist 0x%lx vertex coordinates "
                    "are non-finite\n",
                    (unsigned long)(uintptr_t)mms);
                return 1;
            }
            return o_ff(mms, e1, e2, cA, cB);
        }
        Log::Debug("[CC-PATCH] p_minimize_FF skipped: null edge (mindist 0x%lx)\n", (unsigned long)(uintptr_t)mms);
        return 1; // converged, the retained mindist is stale
    }

    // --- gm.phys.friction_stale_mindist (PATCH_DETOUR) ---
    typedef void* (*Fn_ttgmf)(void*, void**, int*, void*, int);
    static Fn_ttgmf o_ttgmf = 0;

    static void* h_ttgmf(void* mindist, void** a2, int* a3, void* a4, int a5)
    {
        if (mindist)
        {
            if (!Phys::Recover::MindistObjectsLive(mindist))
            {
                Log::Debug(
                    "[CC-PATCH] try_to_generate_managed_friction skipped: retained mindist 0x%lx "
                    "references a stale object\n",
                    (unsigned long)(uintptr_t)mindist);
                if (a2)
                    *a2 = NULL;
                if (a3)
                    *a3 = 0;
                return NULL;
            }
            if (Phys::Recover::MindistObjectsNaN(mindist))
            {
                Log::Debug(
                    "[CC-PATCH] try_to_generate_managed_friction skipped: retained mindist 0x%lx "
                    "references a NaN-position object\n",
                    (unsigned long)(uintptr_t)mindist);
                if (a2)
                    *a2 = NULL;
                if (a3)
                    *a3 = 0;
                return NULL;
            }
        }
        return o_ttgmf(mindist, a2, a3, a4, a5);
    }

    // --- gm.phys.mindist_event_illegal (PATCH_DETOUR) ---
    typedef int (*Fn_nei)(void*);
    static Fn_nei o_nei = 0;

    #if defined(CC_X86)
    static const int kNeiSolverRead = 0x40;
    static const int kNeiMindist = 0x20; // IVP_Mindist_Event_Solver -> mindist
    static const int kNeiEvent = 0x38;   // -> out: scheduled event (null = none)
    #elif defined(CC_X64)
    static const int kNeiSolverRead = 0x40;
    static const int kNeiMindist = 0x10;
    static const int kNeiEvent = 0x30;
    #else
    static const int kNeiSolverRead = 0, kNeiMindist = 0, kNeiEvent = 0;
    #endif

    static int h_nei(void* solver)
    {
        void* mindist = NULL;
        if (solver && Mem::IsReadable(solver, kNeiSolverRead))
        {
            mindist = *(void**)((char*)solver + kNeiMindist);
            *(void**)((char*)solver + kNeiEvent) = NULL;
        }
        if (mindist && !Phys::Recover::MindistObjectsLive(mindist))
        {
            Log::Debug("[CC-PATCH] next_event_illegal skipped: mindist 0x%lx references a stale object\n", (unsigned long)(uintptr_t)mindist);
        }
        else if (mindist && Phys::Recover::MindistObjectsNaN(mindist))
        {
            Log::Debug("[CC-PATCH] next_event_illegal skipped: mindist 0x%lx object position is NaN\n", (unsigned long)(uintptr_t)mindist);
        }
        else
        {
            Log::Debug("[CC-PATCH] next_event_illegal skipped: illegal sort pair (mindist 0x%lx)\n", (unsigned long)(uintptr_t)mindist);
        }
        return 0;
    }

    // --- gm.phys.ovtree_hash_remove (PATCH_DETOUR) ---
    struct VHashArgs
    {
        void* hash;
        const void* elem;
        unsigned idx;
        bool present;
    };

    static void VHashFindInner(void* arg)
    {
        VHashArgs* a = (VHashArgs*)arg;
        if (o_find_elem)
            a->present = o_find_elem(a->hash, a->elem, a->idx) != 0;
    }

    static void h_remove_elem(void* hash, const void* elem, unsigned idx)
    {
        if (hash && elem)
        {
            if (!o_find_elem)
                o_find_elem = (Fn_find_elem)Sig::Get("patch.vhash_find");
            if (o_find_elem)
            {
                VHashArgs a = { hash, elem, idx, false };
                RunProtectedQuiet(VHashFindInner, &a);
                if (!a.present)
                {
                    Log::Debug("[CC-PATCH] IVP_VHash::remove_elem skipped: elem not in hash\n");
                    return;
                }
            }
        }
        o_remove_elem(hash, elem, idx);
    }

    // --- IVP_U_Min_List::add replacement (gm.phys.minlist_replace) ---
    typedef uint32_t (*Fn_minlist_add)(void* self, void* elem, float value);
    static Fn_minlist_add o_minlist_add = 0;
    static uint32_t h_minlist_add(void* self, void* elem, float value);

    typedef void (*Fn_remove_coc)(void*, void*, void*);
    static Fn_remove_coc o_remove_coc = 0;

    #if defined(CC_X86)
    static const int kCocCount = 0x1E;
    static const int kCocElems = 0x20;
    static const int kCocSimRead = 0x24;
    static const int kCocWrapRead = 0x14;
    #elif defined(CC_X64)
    static const int kCocCount = 0x3A;
    static const int kCocElems = 0x40;
    static const int kCocSimRead = 0x48;
    static const int kCocWrapRead = 0x28;
    #else
    static const int kCocCount = 0, kCocElems = 0, kCocSimRead = 0, kCocWrapRead = 0;
    #endif

    struct CocArgs
    {
        void* sim;
        void* ctrl;
        bool found;
    };

    static void CocScanInner(void* arg)
    {
        CocArgs* a = (CocArgs*)arg;
        unsigned short n = *(unsigned short*)((char*)a->sim + kCocCount);
        if (!n)
            return;
        void** elems = *(void***)((char*)a->sim + kCocElems);
        if (!elems)
            return;
        for (unsigned short i = 0; i < n; ++i)
        {
            void* w = elems[i];
            if (!w)
                continue;
            if (!Mem::IsReadable(w, kCocWrapRead))
                continue;
            if (*(void**)w == a->ctrl)
            {
                a->found = true;
                return;
            }
        }
    }

    static void h_remove_coc(void* sim, void* core, void* ctrl)
    {
        if (sim && ctrl && Mem::IsReadable(sim, kCocSimRead))
        {
            CocArgs a = { sim, ctrl, false };
            RunProtectedQuiet(CocScanInner, &a);
            if (a.found)
            {
                o_remove_coc(sim, core, ctrl);
                return;
            }
            Log::Debug(
                "[CC-PATCH] remove_controller_of_core skipped: controller 0x%lx not in sim-unit 0x%lx\n", (unsigned long)(uintptr_t)ctrl,
                (unsigned long)(uintptr_t)sim);
            return;
        }
        Log::Debug("[CC-PATCH] remove_controller_of_core skipped: unreadable sim-unit 0x%lx\n", (unsigned long)(uintptr_t)sim);
    }

    // --- gm.phys.vhash_store_remove_bound (PATCH_DETOUR) ---
    typedef void* (*Fn_store_find)(void*, void*, unsigned);
    typedef void* (*Fn_store_remove)(void*, void*, unsigned);
    static Fn_store_find o_store_find = 0;
    static Fn_store_remove o_store_remove = 0;

    struct StoreFindArgs
    {
        void* hash;
        void* key;
        unsigned idx;
        void* found;
    };

    static void StoreFindInner(void* arg)
    {
        StoreFindArgs* a = (StoreFindArgs*)arg;
        if (o_store_find)
            a->found = o_store_find(a->hash, a->key, a->idx);
    }

    static void* h_store_remove(void* hash, void* key, unsigned idx)
    {
        if (hash && key)
        {
            if (!o_store_find)
                o_store_find = (Fn_store_find)Sig::Get("patch.vhash_store_find");
            if (o_store_find)
            {
                StoreFindArgs a = { hash, key, idx, NULL };
                RunProtectedQuiet(StoreFindInner, &a);
                if (!a.found)
                {
                    Log::Debug("[CC-PATCH] IVP_VHash_Store::remove_elem skipped: key not in hash\n");
                    return NULL;
                }
            }
        }
        return o_store_remove(hash, key, idx);
    }

    #if defined(CC_X86)
    // --- gm.phys.watcher_stale_mindist (PATCH_DETOUR, x86 only) ---
    typedef void (*Fn_oow)(void*, void*);
    static Fn_oow o_oow_remove = 0;

    struct OowArgs
    {
        void* watcher;
        void* c;
        bool present;
    };

    static void OowCheckInner(void* arg)
    {
        OowArgs* a = (OowArgs*)arg;
        unsigned int n = *(unsigned short*)((char*)a->watcher + 0x3A); // mindists.n_elems
        void** elems = *(void***)((char*)a->watcher + 0x3C);
        if (!elems)
            return;
        int i0 = *(int*)((char*)a->c + 0x0C); // fvector_index[0]
        int i1 = *(int*)((char*)a->c + 0x10); // fvector_index[1]
        int index = -1;
        if (i0 >= 0 && i0 < (int)n && elems[i0] == a->c)
            index = i0;
        else if (i1 >= 0 && i1 < (int)n && elems[i1] == a->c)
            index = i1;
        if (index < 0)
            return;
        if (n > 0 && (n - 1) > (unsigned int)index && !elems[n - 1])
            return; // the resort would move a null slot
        a->present = true;
    }

    static void h_oow_remove(void* watcher, void* c)
    {
        if (watcher && c)
        {
            OowArgs a = { watcher, c, false };
            RunProtectedQuiet(OowCheckInner, &a);
            if (!a.present)
            {
                Log::Debug("[CC-PATCH] watcher remove skipped: mindist 0x%lx not in vector\n", (unsigned long)(uintptr_t)c);
                return;
            }
        }
        o_oow_remove(watcher, c);
    }
    #endif

    // --- IVP_U_Min_List::add replacement (gm.phys.minlist_replace) ---

    #if defined(CC_X86)
    static const int kMinListCap = 0, kMinListFree = 2, kMinListElems = 4;
    static const int kMinListMinVal = 8, kMinListFirstLong = 12;
    static const int kMinListFirstElement = 16, kMinListCounter = 20;
    static const int kMinListElemSize = 16;
    static const int kMinListElemLongNext = 0, kMinListElemLongPrev = 2;
    static const int kMinListElemNext = 4, kMinListElemPrev = 6;
    static const int kMinListElemValue = 8, kMinListElemElement = 12;
    #else
    static const int kMinListCap = 0, kMinListFree = 2, kMinListElems = 8;
    static const int kMinListMinVal = 16, kMinListFirstLong = 20;
    static const int kMinListFirstElement = 24, kMinListCounter = 28;
    static const int kMinListElemSize = 24;
    static const int kMinListElemLongNext = 0, kMinListElemLongPrev = 2;
    static const int kMinListElemNext = 4, kMinListElemPrev = 6;
    static const int kMinListElemValue = 8, kMinListElemElement = 16;
    #endif
    static const uint16_t kMinListUnused = 0xFFFF;
    static const uint16_t kMinListLongUnused = 0xFFFE;
    static const uint32_t kMinListMaxAlloc = 0xFFFC;

    static bool g_minlistSkipList = false; // gm.phys.minlist_skip_list (linear walk)
    static bool g_minlistBoundA = true;    // gm.phys.minlist_walk_bound_a (long-walk bound)
    static bool g_minlistBoundB = true;    // gm.phys.minlist_walk_bound_b (short-walk bound)
    static uintptr_t g_minListMalloc = 0, g_minListFree = 0;

    static inline char* MinListSlot(uintptr_t elems, uint32_t idx)
    {
        return (char*)elems + (uintptr_t)idx * kMinListElemSize;
    }

    static uint32_t h_minlist_add(void* selfPtr, void* elem, float value)
    {
        if (!g_minListMalloc || !g_minListFree)
        {
            g_minListMalloc = Sig::Get("patch.p_malloc");
            g_minListFree = Sig::Get("patch.p_free");
            if (!g_minListMalloc || !g_minListFree || !o_minlist_add)
                return o_minlist_add ? o_minlist_add(selfPtr, elem, value) : 0;
        }

        char* self = (char*)selfPtr;
        *(uint32_t*)(self + kMinListCounter) += 1;

        uint16_t returnIndex;
        char* e;
        uintptr_t elems;

        uint16_t freeList = *(uint16_t*)(self + kMinListFree);
        if (freeList != kMinListUnused)
        {
            returnIndex = freeList;
            elems = *(uintptr_t*)(self + kMinListElems);
            e = MinListSlot(elems, returnIndex);
            *(uint16_t*)(self + kMinListFree) = *(uint16_t*)(e + kMinListElemNext);
        }
        else
        {
            uint16_t cap = *(uint16_t*)(self + kMinListCap);
            uint32_t newCap = (uint32_t)cap * 2 + 1;
            if (newCap > kMinListMaxAlloc)
                newCap = kMinListMaxAlloc;
            char* newElems = (char*)((void* (*)(size_t))g_minListMalloc)((size_t)kMinListElemSize * (newCap + 1));
            elems = *(uintptr_t*)(self + kMinListElems);
            if (cap && elems)
                memcpy(newElems, (void*)elems, (size_t)kMinListElemSize * cap);
            if (elems)
                ((void (*)(void*))g_minListFree)((void*)elems);
            *(uint16_t*)(self + kMinListCap) = (uint16_t)newCap;
            *(uintptr_t*)(self + kMinListElems) = (uintptr_t)newElems;
            returnIndex = cap;
            e = MinListSlot((uintptr_t)newElems, returnIndex);
            elems = (uintptr_t)newElems;
            for (uint32_t i = (uint32_t)cap + 1; i < newCap; ++i)
                *(uint16_t*)(MinListSlot(elems, i) + kMinListElemNext) = (uint16_t)(i + 1);
            *(uint16_t*)(MinListSlot(elems, newCap - 1) + kMinListElemNext) = kMinListUnused;
            *(uint16_t*)(self + kMinListFree) = (uint16_t)(cap + 1);
        }

        *(void**)(e + kMinListElemElement) = elem;
        *(float*)(e + kMinListElemValue) = value;
        *(uint16_t*)(e + kMinListElemLongNext) = kMinListLongUnused;

        if (value <= *(float*)(self + kMinListMinVal))
        {
            // quick insert first element
            *(float*)(self + kMinListMinVal) = value;
            uint32_t firstElement = *(uint32_t*)(self + kMinListFirstElement);
            *(uint16_t*)(e + kMinListElemNext) = (uint16_t)firstElement;
            if (firstElement != kMinListUnused)
                *(uint16_t*)(MinListSlot(elems, firstElement) + kMinListElemPrev) = returnIndex;
            *(uint32_t*)(self + kMinListFirstElement) = returnIndex;
            *(uint16_t*)(e + kMinListElemPrev) = kMinListUnused;
            return returnIndex;
        }

        // find place to insert (at least one element exists here)
        uint32_t lastj = *(uint32_t*)(self + kMinListFirstElement);
        uint32_t maxCmpLen = 3;
        // a list is never longer than its live count, walking past that means a cyclic chain
        uint32_t maxWalk = *(uint32_t*)(self + kMinListCounter);
        if (maxWalk < 1)
            maxWalk = 1;
        if (maxWalk > 0xFFFD)
            maxWalk = 0xFFFD;

        // long walk over the skip-list (skipped when the skip-list is disabled)
        uint32_t lo = g_minlistSkipList ? kMinListUnused : *(uint32_t*)(self + kMinListFirstLong);
        uint32_t longEnd = g_minlistBoundA ? 0xFFFD : 0xFFFF;
        uint32_t longWalk = 0;
        bool longCorrupt = false;
        while (lo < longEnd)
        {
            if (++longWalk > maxWalk)
            {
                longCorrupt = true;
                break;
            }
            char* flong = MinListSlot(elems, lo);
            if (*(float*)(flong + kMinListElemValue) >= value)
                break;
            ++maxCmpLen;
            lastj = lo;
            lo = *(uint16_t*)(flong + kMinListElemLongNext);
        }
        if (longCorrupt)
            Log::Debug("[CC-PATCH] minlist add: skip-list walk exceeded %u live element(s)\n", maxWalk);
        uint32_t firstjAfter = lastj;

        // short walk
        uint32_t countCmp = 0;
        char* f = MinListSlot(elems, lastj);
        uint32_t j = *(uint16_t*)(f + kMinListElemNext);
        uint32_t shortEnd = g_minlistBoundB ? 0xFFFD : 0xFFFF;
        uint32_t promotePos = kMinListUnused;
        uint32_t walk = 0;
        bool corrupt = false;
        for (; j < shortEnd; j = *(uint16_t*)(f + kMinListElemNext))
        {
            if (++walk > maxWalk)
            {
                corrupt = true;
                break;
            }
            f = MinListSlot(elems, j);
            ++countCmp;
            if (countCmp == maxCmpLen - 2)
                promotePos = j;
            if (value > *(float*)(f + kMinListElemValue))
            {
                lastj = j;
                continue;
            }
            // insert before j (after lastj)
            char* l = MinListSlot(elems, lastj);
            *(uint16_t*)(e + kMinListElemNext) = *(uint16_t*)(l + kMinListElemNext);
            *(uint16_t*)(f + kMinListElemPrev) = returnIndex;
            *(uint16_t*)(e + kMinListElemPrev) = (uint16_t)lastj;
            *(uint16_t*)(l + kMinListElemNext) = returnIndex;
            goto linked;
        }
        if (corrupt)
            Log::Debug("[CC-PATCH] minlist add: walk exceeded %u live element(s)\n", maxWalk);
        // insert after the last element
        {
            char* l = MinListSlot(elems, lastj);
            *(uint16_t*)(e + kMinListElemNext) = (uint16_t)j; // end-of-chain
            *(uint16_t*)(e + kMinListElemPrev) = (uint16_t)lastj;
            *(uint16_t*)(l + kMinListElemNext) = returnIndex;
        }

    linked:
        // skip-list creation, corrected: never promote an element that is already a long node.
        if (!g_minlistSkipList && countCmp > maxCmpLen)
        {
            uint32_t newLongPos = promotePos;
            char* nl = MinListSlot(elems, newLongPos);
            if (*(uint16_t*)(nl + kMinListElemLongNext) == kMinListLongUnused)
            {
                uint16_t nextOfFirst = *(uint16_t*)(MinListSlot(elems, firstjAfter) + kMinListElemLongNext);
                if (nextOfFirst != kMinListLongUnused)
                {
                    // real long as first element
                    *(uint16_t*)(nl + kMinListElemLongNext) = nextOfFirst;
                    *(uint16_t*)(nl + kMinListElemLongPrev) = (uint16_t)firstjAfter;
                    if (nextOfFirst != kMinListUnused)
                        *(uint16_t*)(MinListSlot(elems, nextOfFirst) + kMinListElemLongPrev) = (uint16_t)newLongPos;
                    *(uint16_t*)(MinListSlot(elems, firstjAfter) + kMinListElemLongNext) = (uint16_t)newLongPos;
                }
                else
                {
                    // insert long as first long
                    uint32_t firstLong = *(uint32_t*)(self + kMinListFirstLong);
                    *(uint16_t*)(nl + kMinListElemLongNext) = (uint16_t)firstLong;
                    *(uint16_t*)(nl + kMinListElemLongPrev) = kMinListUnused;
                    if (firstLong != kMinListUnused)
                        *(uint16_t*)(MinListSlot(elems, firstLong) + kMinListElemLongPrev) = (uint16_t)newLongPos;
                    *(uint32_t*)(self + kMinListFirstLong) = newLongPos;
                }
            }
        }

        return returnIndex;
    }

    static const CCPatch kPhysPatches[] = {
    #if defined(CC_X86)
        {
            "gm.phys.contact_stale_core",
            "gmod IVP teardown UAF",
            "skip reset_freeze_check_values when core->environment is null during teardown",
            CC_PATCH_DETOUR,
            CC_SIG("patch.rfc", "vphysics", "55 89 E5 8B 45 08 8B 50 0C F2 0F 10 82", CC_END),
            0,
            { 0x55, 0x89, 0xE5, 0x8B, 0x45, 0x08, 0x8B, 0x50, 0x0C, 0xF2, 0x0F, 0x10, 0x82 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            13,
            (void*)h_rfc,
            (void**)&o_rfc,
            true,  // default_on: proven crash fix
            false, // hot_safe: reachable from the physics threads, no live toggle
            false, // keep_wildcards: n/a for a detour
        },
        {
            "gm.phys.mindist_null_edge",
            "gmod IVP retained-mindist UAF",
            "skip p_minimize_PK when handed a null edge or a NaN-position object",
            CC_PATCH_DETOUR,
            CC_SIG("patch.p_minimize_pk", "vphysics", "55 89 E5 57 56 8D 7D C8 53 83 EC 3C 8B 5D 18 8B 75 10", CC_END),
            0,
            { 0x55, 0x89, 0xE5, 0x57, 0x56, 0x8D, 0x7D, 0xC8, 0x53, 0x83, 0xEC, 0x3C, 0x8B, 0x5D, 0x18, 0x8B, 0x75, 0x10 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            18,
            (void*)h_pk,
            (void**)&o_pk,
            true,
            false,
            false,
        },
        {
            "gm.phys.mindist_stale_ff",
            "gmod IVP retained-mindist UAF",
            "skip p_minimize_FF when the retained mindist references a stale object, a NaN-position object, or a solve whose vertex coordinates are "
            "non-finite",
            CC_PATCH_DETOUR,
            CC_SIG("patch.p_minimize_ff", "vphysics", "55 89 E5 57 56 53 81 EC 9C 02 00 00 8B 45 08", CC_END),
            0,
            { 0x55, 0x89, 0xE5, 0x57, 0x56, 0x53, 0x81, 0xEC, 0x9C, 0x02, 0x00, 0x00,
              0x8B, 0x45, 0x08, 0xC7, 0x85, 0x80, 0xFD, 0xFF, 0xFF, 0x03, 0x00, 0x00 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            24,
            (void*)h_ff,
            (void**)&o_ff,
            true,
            false,
            false,
        },
        {
            "gm.phys.mindist_event_illegal",
            "gmod IVP illegal event-dispatch fatal",
            "next_event_illegal returns with no event scheduled instead of Error() when the mindist sort pair has no solver entry",
            CC_PATCH_DETOUR,
            CC_SIG("patch.next_event_illegal", "vphysics", "55 89 E5 83 EC 0C 68 EA 04 00 00 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? E8", CC_END),
            0,
            { 0x55, 0x89, 0xE5, 0x83, 0xEC, 0x0C, 0x68, 0xEA, 0x04, 0x00, 0x00 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            11,
            (void*)h_nei,
            (void**)&o_nei,
            true,
            false,
            false,
        },
        {
            "gm.phys.friction_stale_mindist",
            "gmod IVP retained-mindist UAF",
            "skip try_to_generate_managed_friction when the retained mindist references a stale or NaN-position object",
            CC_PATCH_DETOUR,
            CC_SIG("patch.ttgmf", "vphysics", "55 89 E5 57 56 53 83 EC 4C 8B 7D 08 0F B6 47 15 89 C2 83 E0 03 83 E2 03", CC_END),
            0,
            { 0x55, 0x89, 0xE5, 0x57, 0x56, 0x53, 0x83, 0xEC, 0x4C, 0x8B, 0x7D, 0x08,
              0x0F, 0xB6, 0x47, 0x15, 0x89, 0xC2, 0x83, 0xE0, 0x03, 0x83, 0xE2, 0x03 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            24,
            (void*)h_ttgmf,
            (void**)&o_ttgmf,
            true,
            false,
            false,
        },
        {
            "gm.phys.oo_collision_hash_index",
            "gmod IVP OO-watcher collision-hash sign-extension",
            "read the 16-bit collision-hash slot with movzx, not movsx (an index >= 0x8000 went negative)",
            CC_PATCH_BYTES,
            CC_SIG("patch.oo_hash_index", "vphysics", "0F BF 38 89 FE 66 83 FF FF", CC_END),
            0,
            { 0x0F, 0xBF, 0x38, 0x89, 0xFE, 0x66, 0x83, 0xFF, 0xFF },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0x0F, 0xB7, 0x38, 0x89, 0xFE, 0x66, 0x83, 0xFF, 0xFF },
            9,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.oo_collision_hash_swap",
            "gmod IVP OO-watcher collision-hash sign-extension",
            "second movsx->movzx site on the hash swap-path probe",
            CC_PATCH_BYTES,
            CC_SIG("patch.oo_hash_swap", "vphysics", "0F BF 0A 39 8D 88 ED FF FF", CC_END),
            0,
            { 0x0F, 0xBF, 0x0A, 0x39, 0x8D, 0x88, 0xED, 0xFF, 0xFF },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0x0F, 0xB7, 0x0A, 0x39, 0x8D, 0x88, 0xED, 0xFF, 0xFF },
            9,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.watcher_stale_mindist",
            "gmod IVP teardown UAF - stale mindist double-removal",
            "skip remove_allow_resort when the mindist is no longer in the OO_Watcher mindists vector",
            CC_PATCH_DETOUR,
            CC_SIG("patch.oow_remove", "vphysics", "55 89 E5 56 8B 4D 0C 53 8B 5D 08 8B 51 0C 0F B7 73 3A", CC_END),
            0,
            { 0x55, 0x89, 0xE5, 0x56, 0x8B, 0x4D, 0x0C, 0x53, 0x8B, 0x5D, 0x08, 0x8B, 0x51, 0x0C, 0x0F, 0xB7, 0x73, 0x3A },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            18,
            (void*)h_oow_remove,
            (void**)&o_oow_remove,
            true,
            false,
            false,
        },
        {
            "gm.phys.ovtree_hash_remove",
            "gmod IVP teardown UAF",
            "skip IVP_VHash::remove_elem when the element is already absent (fatal not-found assert)",
            CC_PATCH_DETOUR,
            CC_SIG("patch.vhash_remove", "vphysics", "55 89 E5 57 56 53 83 EC 1C 8B 75 08 8B 5D 10 23 5E 04", CC_END),
            0,
            { 0x55, 0x89, 0xE5, 0x57, 0x56, 0x53, 0x83, 0xEC, 0x1C, 0x8B, 0x75, 0x08, 0x8B, 0x5D, 0x10, 0x23, 0x5E, 0x04 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            18,
            (void*)h_remove_elem,
            (void**)&o_remove_elem,
            true,
            false,
            false,
        },
        {
            "gm.phys.vhash_remove_null",
            "gmod IVP VHash absent-key fatal",
            "IVP_VHash::remove_elem returns early on an absent key instead of the not-found fatal",
            CC_PATCH_BYTES,
            CC_SIG("patch.vhash_remove_null", "vphysics", "8B 47 04 85 C0 75 BF", CC_END),
            0x7, // anchor(0x11a892, scan-loop tail) -> not-found fatal entry (0x11a899)
            { 0x83, 0xEC, 0x04, 0x89, 0x4D, 0xE4 },
            { 1, 1, 1, 1, 1, 1 },
            { 0xE9, 0x0E, 0x01, 0x00, 0x00 },
            5,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.minlist_walk_bound_a",
            "gmod IVP min-list walk bound",
            "treat an out-of-range add() chain link (>= 0xFFFD) as end-of-chain instead of walking past the slot array",
            CC_PATCH_BYTES,
            CC_SIG("patch.minlist_add", "vphysics", "83 40 14 01 0F B7 40 02 66 83 F8 FF 0F 84", CC_END),
            0x7F, // anchor(0x117bc1) -> first insertion-walk link check (0x117c40)
            { 0x81, 0xFB, 0xFF, 0xFF, 0x00, 0x00, 0x0F, 0x84, 0xA4, 0x01, 0x00, 0x00 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0x81, 0xFB, 0xFD, 0xFF, 0x00, 0x00, 0x0F, 0x83, 0xA4, 0x01, 0x00, 0x00 },
            12,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.minlist_walk_bound_b",
            "gmod IVP min-list walk bound",
            "treat an out-of-range add() chain link (>= 0xFFFD) as end-of-chain instead of walking past the slot array",
            CC_PATCH_BYTES,
            CC_SIG("patch.minlist_add", "vphysics", "83 40 14 01 0F B7 40 02 66 83 F8 FF 0F 84", CC_END),
            0xE6, // anchor(0x117bc1) -> second insertion-walk link check (0x117ca7)
            { 0x81, 0xFB, 0xFF, 0xFF, 0x00, 0x00, 0x0F, 0x84, 0x1B, 0x03, 0x00, 0x00 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0x81, 0xFB, 0xFD, 0xFF, 0x00, 0x00, 0x0F, 0x83, 0x1B, 0x03, 0x00, 0x00 },
            12,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.minlist_skip_list",
            "gmod IVP min-list skip-list (long-jump) corruption",
            "disable IVP_U_Min_List's skip-list (long-jump) optimization",
            CC_PATCH_BYTES,
            CC_SIG("patch.minlist_add", "vphysics", "83 40 14 01 0F B7 40 02 66 83 F8 FF 0F 84", CC_END),
            0x147,          // anchor(0x117bc1) -> long-node creation guard (0x117d08)
            { 0x39, 0xD6 }, // cmp esi, edx (count_cmp vs max_cmp_len)
            { 1, 1 },
            { 0x39, 0xF6 }, // cmp esi, esi (always equal -> never insert a skip-list node)
            2,
            NULL,
            NULL,
            false,
            false,
            false,
        },
        {
            "gm.phys.minlist_replace",
            "gmod IVP min-list add() replacement (skip-list corruption fix)",
            "replaces IVP_U_Min_List::add with a corrected implementation",
            CC_PATCH_DETOUR,
            CC_SIG("patch.minlist_add_entry", "vphysics", "55 89 E5 57 56 53 83 EC 2C 8B 45 08 F3 0F 10 45 10 83 40 14 01", CC_END),
            0,
            { 0x55, 0x89, 0xE5, 0x57, 0x56, 0x53, 0x83, 0xEC, 0x2C, 0x8B, 0x45, 0x08, 0xF3, 0x0F, 0x10, 0x45, 0x10, 0x83, 0x40, 0x14, 0x01 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            21,
            (void*)h_minlist_add,
            (void**)&o_minlist_add,
            true,
            false,
            false,
        },
        {
            "gm.phys.ctrl_remove_absent",
            "gmod IVP teardown UAF",
            "skip remove_controller_of_core when the controller is absent from the sim unit's controller list",
            CC_PATCH_DETOUR,
            CC_SIG("patch.remove_coc", "vphysics", "55 89 E5 57 56 53 83 EC 1C 8B 45 08 8B 55 0C 8B 4D 10 0F B7 70 1E", CC_END),
            0,
            { 0x55, 0x89, 0xE5, 0x57, 0x56, 0x53, 0x83, 0xEC, 0x1C, 0x8B, 0x45, 0x08, 0x8B, 0x55, 0x0C, 0x8B, 0x4D, 0x10, 0x0F, 0xB7, 0x70, 0x1E },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            22,
            (void*)h_remove_coc,
            (void**)&o_remove_coc,
            true,
            false,
            false,
        },
        {
            "gm.phys.coc_absent_bail",
            "gmod IVP controller-list UAF",
            "remove_controller_of_core returns when the controller is absent from the sim unit's list",
            CC_PATCH_BYTES,
            CC_SIG("patch.remove_coc", "vphysics", "83 EE 01 66 89 70 1E 8D 65 F4 5B 5E 5F 5D C3", CC_END),
            0xF, // anchor(0x101621, epilogue) -> not-found fallthrough (0x101630)
            { 0x8B, 0x70, 0xFC, 0xE9, 0x30, 0xFF, 0xFF, 0xFF },
            { 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0xE9, 0xF3, 0xFF, 0xFF, 0xFF, 0x90, 0x90, 0x90 },
            8,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.vhash_store_remove_bound",
            "gmod IVP friction-hash unbounded scan",
            "skip IVP_VHash_Store::remove_elem when the key is absent (its find loop has no null break and walks off the array)",
            CC_PATCH_DETOUR,
            CC_SIG("patch.vhash_store_remove", "vphysics", "55 89 E5 57 56 53 83 EC 10 8B 45 08 8B 75 08", CC_END),
            0,
            { 0x55, 0x89, 0xE5, 0x57, 0x56, 0x53, 0x83, 0xEC, 0x10, 0x8B, 0x45, 0x08, 0x8B, 0x75, 0x08 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            15,
            (void*)h_store_remove,
            (void**)&o_store_remove,
            false,
            false,
            false,
        },
        {
            "gm.phys.mindist_dispatch_guard",
            "gmod IVP time-event UAF (freed/recycled min-list event)",
            "validate the dispatched event's vtable at the drain-loop virtual call; skip the stale event",
            CC_PATCH_CALL,
            CC_SIG("patch.mindist_dispatch", "vphysics", "F2 0F 11 44 24 04 E8 ?? ?? ?? ?? 58 8B 07 5A 53 57 FF 50 08", CC_END),
            0xC, // anchor(0x104c96) + 0xC = the dispatch window (0x104ca2)
            { 0x8B, 0x07, 0x5A, 0x53, 0x57, 0xFF, 0x50, 0x08 },
            { 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0x5A, 0x53, 0x57, 0xE8, 0x00, 0x00, 0x00, 0x00 },
            8,
            (void*)GuardMindistDispatch,
            NULL,
            true,  // default_on: proven crash fix, same class as the other gm.phys UAF patches
            false, // hot_safe: reachable from the physics thread, no live toggle
            false,
        },
        {
            "gm.phys.hull_reset_guard",
            "gmod IVP hull-manager UAF",
            "skip IVP_Hull_Manager::reset_times when the hull list holds a stale element",
            CC_PATCH_DETOUR,
            CC_SIG("patch.hull_reset", "vphysics", "55 89 E5 57 56 53 83 EC 1C 8B 5D 08 F3 0F 10 15", CC_END),
            0,
            { 0x55, 0x89, 0xE5, 0x57, 0x56, 0x53, 0x83, 0xEC, 0x1C, 0x8B, 0x5D, 0x08, 0xF3, 0x0F, 0x10, 0x15 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            16,
            (void*)h_hull_reset,
            (void**)&o_hull_reset,
            true,  // default_on: proven crash fix (issue 48)
            false, // hot_safe: reachable from the physics thread, no live toggle
            false,
        },
        {
            "gm.phys.hull_delete_guard",
            "gmod IVP hull-manager teardown UAF",
            "skip the stale hull element instead of calling its vtable in IVP_Hull_Manager::delete_hull_manager",
            CC_PATCH_DETOUR,
            CC_SIG("patch.hull_delete", "vphysics", "55 89 E5 53 83 EC 04 8B 5D 08 8B 53 34 85 D2 74", CC_END),
            0,
            { 0x55, 0x89, 0xE5, 0x53, 0x83, 0xEC, 0x04, 0x8B, 0x5D, 0x08, 0x8B, 0x53, 0x34, 0x85, 0xD2, 0x74 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            16,
            (void*)h_hull_del,
            (void**)&o_hull_del,
            true,  // default_on: proven crash fix (issues 50/52, both unrecoverable)
            false, // hot_safe: reachable from the entity-delete/level-shutdown path, no live toggle
            false,
        },
        {
            "gm.phys.friction_remove_guard",
            "gmod IVP friction teardown corruption",
            "unlink a contact point from its friction system by walking the list instead of trusting corrupt prev/next links",
            CC_PATCH_DETOUR,
            CC_SIG(
                "patch.remove_dist", "vphysics", "55 89 E5 8B 45 0C 8B 4D 08 8B 50 04 8B 00 85 C0 74 03 89 50 04 85 D2 74 0F 89 02 66 83 69 3E 01",
                CC_END),
            0,
            { 0x55, 0x89, 0xE5, 0x8B, 0x45, 0x0C, 0x8B, 0x4D, 0x08, 0x8B, 0x50, 0x04, 0x8B, 0x00, 0x85, 0xC0, 0x74, 0x03 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            18,
            (void*)h_remove_dist,
            (void**)&o_remove_dist,
            true,
            false,
            false,
        },
        {
            "gm.phys.friction_unlink_guard",
            "gmod IVP friction teardown UAF",
            "skip delete_friction_distance and detach the list node when IVP_Real_Object::unlink_contact_points meets a stale contact point or "
            "friction system",
            CC_PATCH_DETOUR,
            CC_SIG("patch.unlink_contact_points", "vphysics", "55 89 E5 57 56 53 83 EC 1C 8B 5D 08 8B 4D 0C 85 C9 75 2D E9", CC_END),
            0,
            { 0x55, 0x89, 0xE5, 0x57, 0x56, 0x53, 0x83, 0xEC, 0x1C, 0x8B, 0x5D, 0x08, 0x8B, 0x4D, 0x0C, 0x85, 0xC9, 0x75 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            18,
            (void*)h_unlink_cp,
            (void**)&o_unlink_cp,
            true,
            false,
            false,
        },
        {
            "gm.phys.impact_null_cp",
            "gmod IVP retained-mindist UAF",
            "skip do_impact_of_two_objects when the mindist has no managed-friction synapse type or references a stale/NaN object (null contact "
            "point)",
            CC_PATCH_DETOUR,
            CC_SIG(
                "patch.do_impact_of_two_objects", "vphysics", "55 89 E5 57 56 53 83 EC 6C 8B 45 0C 8B B8 94 00 00 00 8B 45 10 8B 80 94 00 00 00",
                CC_END),
            0,
            { 0x55, 0x89, 0xE5, 0x57, 0x56, 0x53, 0x83, 0xEC, 0x6C, 0x8B, 0x45, 0x0C,
              0x8B, 0xB8, 0x94, 0x00, 0x00, 0x00, 0x8B, 0x45, 0x10, 0x8B, 0x80, 0x94 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            24,
            (void*)h_dio,
            (void**)&o_dio,
            true,
            false,
            false,
        },
        {
            "gm.phys.ff_noconverge_490",
            "gmod IVP p_minimize_FF illegal synapse-pair fatal",
            "return IVP_MRC_ENDLESS_LOOP (2) instead of Error() on the line 490 illegal synapse pair",
            CC_PATCH_BYTES,
            CC_SIG("patch.ff_490", "vphysics", "50 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 1C 68 EA 01 00 00", CC_END),
            0,
            { 0x50, 0x68, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0x83, 0xC4, 0x1C },
            { 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 1, 1 },
            { 0x6A, 0x02, 0x58, 0x8D, 0x65, 0xF4, 0x5B, 0x5E, 0x5F, 0x5D, 0xC3, 0x83, 0xC4, 0x1C },
            14,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.ff_noconverge_503",
            "gmod IVP p_minimize_FF illegal synapse-pair fatal",
            "return IVP_MRC_ENDLESS_LOOP (2) instead of Error() on the line 503 illegal synapse pair",
            CC_PATCH_BYTES,
            CC_SIG("patch.ff_503", "vphysics", "50 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 1C 68 F7 01 00 00", CC_END),
            0,
            { 0x50, 0x68, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0x83, 0xC4, 0x1C },
            { 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 1, 1 },
            { 0x6A, 0x02, 0x58, 0x8D, 0x65, 0xF4, 0x5B, 0x5E, 0x5F, 0x5D, 0xC3, 0x83, 0xC4, 0x1C },
            14,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.ff_noconverge_513",
            "gmod IVP p_minimize_FF illegal synapse-pair fatal",
            "return IVP_MRC_ENDLESS_LOOP (2) instead of Error() on the line 513 illegal synapse pair",
            CC_PATCH_BYTES,
            CC_SIG("patch.ff_513", "vphysics", "50 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 1C 68 01 02 00 00", CC_END),
            0,
            { 0x50, 0x68, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0x83, 0xC4, 0x1C },
            { 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 1, 1 },
            { 0x6A, 0x02, 0x58, 0x8D, 0x65, 0xF4, 0x5B, 0x5E, 0x5F, 0x5D, 0xC3, 0x83, 0xC4, 0x1C },
            14,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.ff_noconverge_523",
            "gmod IVP p_minimize_FF illegal synapse-pair fatal",
            "return IVP_MRC_ENDLESS_LOOP (2) instead of Error() on the line 523 illegal synapse pair",
            CC_PATCH_BYTES,
            CC_SIG("patch.ff_523", "vphysics", "50 68 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 1C 68 0B 02 00 00", CC_END),
            0,
            { 0x50, 0x68, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0x83, 0xC4, 0x1C },
            { 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 1, 1 },
            { 0x6A, 0x02, 0x58, 0x8D, 0x65, 0xF4, 0x5B, 0x5E, 0x5F, 0x5D, 0xC3, 0x83, 0xC4, 0x1C },
            14,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.ff_noconverge_473",
            "gmod IVP p_minimize_FF illegal synapse-pair fatal",
            "return IVP_MRC_ENDLESS_LOOP (2) instead of Error() on the line 473 illegal synapse type",
            CC_PATCH_BYTES,
            CC_SIG("patch.ff_473", "vphysics", "83 EC 04 68 D9 01 00 00 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? E8", CC_END),
            0x3,
            { 0x68, 0xD9, 0x01, 0x00, 0x00, 0x68, 0, 0, 0, 0, 0x68 },
            { 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 1 },
            { 0x6A, 0x02, 0x58, 0x8D, 0x65, 0xF4, 0x5B, 0x5E, 0x5F, 0x5D, 0xC3 },
            11,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        #if defined(CC_SERVER)
        {
            "gm.phys.hinge_notify_null_attached",
            "gmod server CPhysHinge null physics object",
            "skip IPhysicsObject::IsAsleep when GetAttachedObject returns null in CPhysHinge::NotifyVPhysicsStateChanged",
            CC_PATCH_CALL,
            CC_SIG("patch.hinge_notify_attached", "server", "8B 83 B0 13 00 00 8B 10 89 04 24 FF 52 1C 8B 10 89 04 24 FF 52 0C 84 C0 0F 84", CC_END),
            0x0E,
            { 0x8B, 0x10, 0x89, 0x04, 0x24, 0xFF, 0x52, 0x0C },
            { 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0x89, 0x04, 0x24, 0xE8, 0, 0, 0, 0 },
            8,
            (void*)GuardNotifyObjAsleep,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.hinge_notify_null_reference",
            "gmod server CPhysHinge null physics object",
            "skip IPhysicsObject::IsAsleep when GetReferenceObject returns null in CPhysHinge::NotifyVPhysicsStateChanged",
            CC_PATCH_CALL,
            CC_SIG("patch.hinge_notify_reference", "server", "8B 83 B0 13 00 00 8B 10 89 04 24 FF 52 18 8B 10 89 04 24 FF 52 0C 84 C0 0F 84", CC_END),
            0x0E,
            { 0x8B, 0x10, 0x89, 0x04, 0x24, 0xFF, 0x52, 0x0C },
            { 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0x89, 0x04, 0x24, 0xE8, 0, 0, 0, 0 },
            8,
            (void*)GuardNotifyObjAsleep,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.slide_notify_null_attached",
            "gmod server CPhysSlideConstraint null physics object",
            "skip IPhysicsObject::IsAsleep when GetAttachedObject returns null in CPhysSlideConstraint::NotifyVPhysicsStateChanged",
            CC_PATCH_CALL,
            CC_SIG("patch.slide_notify_attached", "server", "8B 83 B0 13 00 00 8B 10 89 04 24 FF 52 1C 8B 10 89 04 24 FF 52 0C 84 C0 74", CC_END),
            0x0E,
            { 0x8B, 0x10, 0x89, 0x04, 0x24, 0xFF, 0x52, 0x0C },
            { 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0x89, 0x04, 0x24, 0xE8, 0, 0, 0, 0 },
            8,
            (void*)GuardNotifyObjAsleep,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.slide_notify_null_reference",
            "gmod server CPhysSlideConstraint null physics object",
            "skip IPhysicsObject::IsAsleep when GetReferenceObject returns null in CPhysSlideConstraint::NotifyVPhysicsStateChanged",
            CC_PATCH_CALL,
            CC_SIG("patch.slide_notify_reference", "server", "8B 83 B0 13 00 00 8B 10 89 04 24 FF 52 18 8B 10 89 04 24 FF 52 0C 84 C0 74", CC_END),
            0x0E,
            { 0x8B, 0x10, 0x89, 0x04, 0x24, 0xFF, 0x52, 0x0C },
            { 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0x89, 0x04, 0x24, 0xE8, 0, 0, 0, 0 },
            8,
            (void*)GuardNotifyObjAsleep,
            NULL,
            true,
            false,
            false,
        },
        #endif
    #elif defined(CC_X64)
        {
            "gm.phys.contact_stale_core",
            "gmod IVP teardown UAF",
            "skip reset_freeze_check_values when core->environment is null during teardown",
            CC_PATCH_DETOUR,
            CC_SIG("patch.rfc", "vphysics", "48 8B 47 10 55 48 89 E5 5D F2 0F 10 80 70 01 00 00", CC_END),
            0,
            { 0x48, 0x8B, 0x47, 0x10, 0x55, 0x48, 0x89, 0xE5, 0x5D, 0xF2, 0x0F, 0x10, 0x80, 0x70, 0x01, 0x00, 0x00 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            17,
            (void*)h_rfc,
            (void**)&o_rfc,
            true,  // default_on: proven crash fix
            false, // hot_safe: reachable from the physics threads, no live toggle
            false, // keep_wildcards: n/a for a detour
        },
        {
            "gm.phys.mindist_null_edge",
            "gmod IVP retained-mindist UAF",
            "skip p_minimize_PK when handed a null edge or a NaN-position object",
            CC_PATCH_DETOUR,
            CC_SIG(
                "patch.p_minimize_pk", "vphysics",
                "55 48 89 E5 41 57 49 89 CF 41 56 49 89 F6 4C 89 FE 41 55 4C 8D 6D C0 41 54 4C 89 E9 49 89 D4 53 4C 89 C2 4C 89 C3 48 83", CC_END),
            0,
            { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x49, 0x89, 0xCF, 0x41, 0x56, 0x49,
              0x89, 0xF6, 0x4C, 0x89, 0xFE, 0x41, 0x55, 0x4C, 0x8D, 0x6D, 0xC0, 0x41 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            24,
            (void*)h_pk,
            (void**)&o_pk,
            true,
            false,
            false,
        },
        {
            "gm.phys.mindist_stale_ff",
            "gmod IVP retained-mindist UAF",
            "skip p_minimize_FF when the retained mindist references a stale object, a NaN-position object, or a solve whose vertex coordinates are "
            "non-finite",
            CC_PATCH_DETOUR,
            CC_SIG(
                "patch.p_minimize_ff", "vphysics", "55 48 89 E5 41 57 4D 89 C7 41 56 41 BE 03 00 00 00 41 55 41 54 49 89 F4 53 48 81 EC 78 03 00 00",
                CC_END),
            0,
            { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x4D, 0x89, 0xC7, 0x41, 0x56, 0x41,
              0xBE, 0x03, 0x00, 0x00, 0x00, 0x41, 0x55, 0x41, 0x54, 0x49, 0x89, 0xF4 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            24,
            (void*)h_ff,
            (void**)&o_ff,
            true,
            false,
            false,
        },
        {
            "gm.phys.mindist_event_illegal",
            "gmod IVP illegal event-dispatch fatal",
            "next_event_illegal returns with no event scheduled instead of Error() when the mindist sort pair has no solver entry",
            CC_PATCH_DETOUR,
            CC_SIG(
                "patch.next_event_illegal", "vphysics", "55 BA EA 04 00 00 31 C0 48 8D 35 ?? ?? ?? ?? 48 89 E5 5D 48 8D 3D ?? ?? ?? ?? E9", CC_END),
            0,
            { 0x55, 0xBA, 0xEA, 0x04, 0x00, 0x00, 0x31, 0xC0 },
            { 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            8,
            (void*)h_nei,
            (void**)&o_nei,
            true,
            false,
            false,
        },
        {
            "gm.phys.friction_stale_mindist",
            "gmod IVP retained-mindist UAF",
            "skip try_to_generate_managed_friction when the retained mindist references a stale or NaN-position object",
            CC_PATCH_DETOUR,
            CC_SIG("patch.ttgmf", "vphysics", "55 48 89 E5 41 57 41 56 41 55 41 54 53 48 89 FB 48 83 EC 78 48 89 55 90", CC_END),
            0,
            { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54,
              0x53, 0x48, 0x89, 0xFB, 0x48, 0x83, 0xEC, 0x78, 0x48, 0x89, 0x55, 0x90 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            24,
            (void*)h_ttgmf,
            (void**)&o_ttgmf,
            true,
            false,
            false,
        },
        {
            "gm.phys.oo_collision_hash_index",
            "gmod IVP OO-watcher collision-hash sign-extension",
            "read the 16-bit collision-hash slot with movzx, not movsx (an index >= 0x8000 went negative)",
            CC_PATCH_BYTES,
            CC_SIG("patch.oo_hash_index", "vphysics", "0F BF 0A 44 39 C1 75 EC 8B BD", CC_END),
            0,
            { 0x0F, 0xBF, 0x0A, 0x44, 0x39, 0xC1, 0x75, 0xEC, 0x8B, 0xBD },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0x0F, 0xB7, 0x0A, 0x44, 0x39, 0xC1, 0x75, 0xEC, 0x8B, 0xBD },
            10,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.oo_collision_hash_swap",
            "gmod IVP OO-watcher collision-hash sign-extension",
            "second movsx->movzx site on the hash swap-path probe",
            CC_PATCH_BYTES,
            CC_SIG("patch.oo_hash_swap", "vphysics", "0F BF 0A 39 8D ?? ?? ?? ??", CC_END),
            0,
            { 0x0F, 0xBF, 0x0A, 0x39, 0x8D, 0x60, 0xE3, 0xFF, 0xFF },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0x0F, 0xB7, 0x0A, 0x39, 0x8D, 0x60, 0xE3, 0xFF, 0xFF },
            9,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.ovtree_hash_remove",
            "gmod IVP teardown UAF",
            "skip IVP_VHash::remove_elem when the element is already absent (fatal not-found assert)",
            CC_PATCH_DETOUR,
            CC_SIG("patch.vhash_remove", "vphysics", "55 41 89 D0 48 89 E5 41 57 41 56 41 55 49 89 FD 41 54 53 48 83 EC 18", CC_END),
            0,
            { 0x55, 0x41, 0x89, 0xD0, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x49, 0x89, 0xFD, 0x41, 0x54, 0x53, 0x48, 0x83, 0xEC, 0x18 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            23,
            (void*)h_remove_elem,
            (void**)&o_remove_elem,
            true,
            false,
            false,
        },
        {
            "gm.phys.vhash_remove_null",
            "gmod IVP VHash absent-key fatal",
            "IVP_VHash::remove_elem returns early on an absent key instead of the not-found fatal",
            CC_PATCH_BYTES,
            CC_SIG("patch.vhash_remove_null", "vphysics", "49 83 7C 24 08 00 0F 84 ?? ?? ?? ??", CC_END),
            0x0, // anchor(0x1233f0) = the null-elem probe itself (disp wildcarded; entry is detoured)
            { 0x49, 0x83, 0x7C, 0x24, 0x08, 0x00, 0x0F, 0x84, 0x04, 0x01, 0x00, 0x00 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0 },
            { 0x49, 0x83, 0x7C, 0x24, 0x08, 0x00, 0x0F, 0x84, 0x50, 0x01, 0x00, 0x00 },
            12,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.minlist_walk_bound_a",
            "gmod IVP min-list walk bound",
            "treat an out-of-range add() chain link (>= 0xFFFD) as end-of-chain instead of walking past the slot array",
            CC_PATCH_BYTES,
            CC_SIG("patch.minlist_add", "vphysics", "0F B7 57 02 83 47 1C 01 66 83 FA FF 0F 84 ?? ?? ?? ??", CC_END),
            0xDB, // anchor(0x120877) -> first insertion-walk link check (0x120952)
            { 0x81, 0xF9, 0xFF, 0xFF, 0x00, 0x00, 0x75, 0xDE },
            { 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0x81, 0xF9, 0xFD, 0xFF, 0x00, 0x00, 0x72, 0xDE },
            8,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.minlist_walk_bound_b",
            "gmod IVP min-list walk bound",
            "treat an out-of-range add() chain link (>= 0xFFFD) as end-of-chain instead of walking past the slot array",
            CC_PATCH_BYTES,
            CC_SIG("patch.minlist_add", "vphysics", "0F B7 57 02 83 47 1C 01 66 83 FA FF 0F 84 ?? ?? ?? ??", CC_END),
            0x14D, // anchor(0x120877) -> second insertion-walk link check (0x1209C4)
            { 0x81, 0xFE, 0xFF, 0xFF, 0x00, 0x00, 0x75, 0xD4 },
            { 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0x81, 0xFE, 0xFD, 0xFF, 0x00, 0x00, 0x72, 0xD4 },
            8,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.minlist_skip_list",
            "gmod IVP min-list skip-list (long-jump) corruption",
            "disable IVP_U_Min_List's skip-list (long-jump) optimization",
            CC_PATCH_BYTES,
            CC_SIG("patch.minlist_add", "vphysics", "0F B7 57 02 83 47 1C 01 66 83 FA FF 0F 84 ?? ?? ?? ??", CC_END),
            0x169,                // anchor(0x120877) -> long-node creation guard (0x1209e0)
            { 0x41, 0x39, 0xFB }, // cmp r11d, edi (count_cmp vs max_cmp_len)
            { 1, 1, 1 },
            { 0x45, 0x39, 0xDB }, // cmp r11d, r11d (always equal -> never insert a skip-list node)
            3,
            NULL,
            NULL,
            false,
            false,
            false,
        },
        {
            "gm.phys.minlist_replace",
            "gmod IVP min-list add() replacement (skip-list corruption fix)",
            "replaces IVP_U_Min_List::add with a corrected implementation",
            CC_PATCH_DETOUR,
            CC_SIG("patch.minlist_add_entry", "vphysics", "55 48 89 E5 41 57 41 56 49 89 F6 41 55 41 54 53 48 89 FB 48 83 EC 28 0F B7 57 02", CC_END),
            0,
            { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x49, 0x89, 0xF6, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x89, 0xFB, 0x48, 0x83, 0xEC, 0x28 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            23,
            (void*)h_minlist_add,
            (void**)&o_minlist_add,
            true,
            false,
            false,
        },
        {
            "gm.phys.ctrl_remove_absent",
            "gmod IVP teardown UAF",
            "skip remove_controller_of_core when the controller is absent from the sim unit's controller list",
            CC_PATCH_DETOUR,
            CC_SIG("patch.remove_coc", "vphysics", "55 48 89 E5 41 55 49 89 FD 41 54 53 48 83 EC 08 0F B7 5F 3A 48 8B 4F 40", CC_END),
            0,
            { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x55, 0x49, 0x89, 0xFD, 0x41, 0x54, 0x53,
              0x48, 0x83, 0xEC, 0x08, 0x0F, 0xB7, 0x5F, 0x3A, 0x48, 0x8B, 0x4F, 0x40 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            24,
            (void*)h_remove_coc,
            (void**)&o_remove_coc,
            true,
            false,
            false,
        },
        {
            "gm.phys.coc_absent_bail",
            "gmod IVP controller-list UAF",
            "remove_controller_of_core returns when the controller is absent from the sim unit's list",
            CC_PATCH_BYTES,
            CC_SIG("patch.remove_coc", "vphysics", "83 EB 01 83 FB FF 75 EB", CC_END),
            0x8, // anchor(0x10f5ed, scan-loop tail) -> not-found fallthrough (0x10f5f5)
            { 0x4C, 0x8B, 0x61, 0xF8, 0xBB, 0xFF, 0xFF, 0xFF, 0xFF },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0xE9, 0x3C, 0x01, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90 },
            9,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.friction_remove_guard",
            "gmod IVP friction teardown corruption",
            "unlink a contact point from its friction system by walking the list instead of trusting corrupt prev/next links",
            CC_PATCH_DETOUR,
            CC_SIG(
                "patch.remove_dist", "vphysics", "48 8B 06 55 48 89 E5 48 8B 56 08 48 85 C0 74 04 48 89 50 08 48 85 D2 74 0F 48 89 02 66 83 6F 7A 01",
                CC_END),
            0,
            { 0x48, 0x8B, 0x06, 0x55, 0x48, 0x89, 0xE5, 0x48, 0x8B, 0x56, 0x08, 0x48, 0x85, 0xC0, 0x74, 0x04, 0x48, 0x89, 0x50, 0x08 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            20,
            (void*)h_remove_dist,
            (void**)&o_remove_dist,
            true,
            false,
            false,
        },
        {
            "gm.phys.friction_unlink_guard",
            "gmod IVP friction teardown UAF",
            "skip delete_friction_distance and detach the list node when IVP_Real_Object::unlink_contact_points meets a stale contact point or "
            "friction system",
            CC_PATCH_DETOUR,
            CC_SIG(
                "patch.unlink_contact_points", "vphysics", "55 48 89 E5 41 57 41 56 41 55 41 89 F5 41 54 49 89 FC 53 48 83 EC 08 49 8B 44 24 50",
                CC_END),
            0,
            { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x89, 0xF5, 0x41, 0x54, 0x49, 0x89, 0xFC, 0x53, 0x48, 0x83, 0xEC, 0x08 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            23,
            (void*)h_unlink_cp,
            (void**)&o_unlink_cp,
            true,
            false,
            false,
        },
        {
            "gm.phys.impact_null_cp",
            "gmod IVP retained-mindist UAF",
            "skip do_impact_of_two_objects when the mindist has no managed-friction synapse type or references a stale/NaN object (null contact "
            "point)",
            CC_PATCH_DETOUR,
            CC_SIG(
                "patch.do_impact_of_two_objects", "vphysics",
                "55 48 89 E5 41 57 49 89 D7 41 56 41 55 49 89 FD 41 54 49 89 F4 53 48 81 EC C8 00 00 00", CC_END),
            0,
            { 0x55, 0x48, 0x89, 0xE5, 0x41, 0x57, 0x49, 0x89, 0xD7, 0x41, 0x56, 0x41, 0x55, 0x49, 0x89, 0xFD, 0x41, 0x54, 0x49, 0x89, 0xF4, 0x53 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0 },
            22,
            (void*)h_dio,
            (void**)&o_dio,
            true,
            false,
            false,
        },
        {
            "gm.phys.ff_noconverge_490",
            "gmod IVP p_minimize_FF illegal synapse-pair fatal",
            "return IVP_MRC_ENDLESS_LOOP (2) instead of Error() on the line 490 illegal synapse pair",
            CC_PATCH_BYTES,
            CC_SIG("patch.ff_490", "vphysics", "48 8D 3D ?? ?? ?? ?? E8 ?? ?? ?? ?? BA E6 01 00 00", CC_END),
            0,
            { 0x48, 0x8D, 0x3D, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0 },
            { 1, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0 },
            { 0xB8, 0x02, 0x00, 0x00, 0x00, 0xE9, 0xDE, 0xFC, 0xFF, 0xFF, 0x90, 0x90 },
            12,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.ff_noconverge_503",
            "gmod IVP p_minimize_FF illegal synapse-pair fatal",
            "return IVP_MRC_ENDLESS_LOOP (2) instead of Error() on the line 503 illegal synapse pair",
            CC_PATCH_BYTES,
            CC_SIG("patch.ff_503", "vphysics", "48 8D 3D ?? ?? ?? ?? E8 ?? ?? ?? ?? BA F3 01 00 00", CC_END),
            0,
            { 0x48, 0x8D, 0x3D, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0 },
            { 1, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0 },
            { 0xB8, 0x02, 0x00, 0x00, 0x00, 0xE9, 0x81, 0xFE, 0xFF, 0xFF, 0x90, 0x90 },
            12,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.ff_noconverge_513",
            "gmod IVP p_minimize_FF illegal synapse-pair fatal",
            "return IVP_MRC_ENDLESS_LOOP (2) instead of Error() on the line 513 illegal synapse pair",
            CC_PATCH_BYTES,
            CC_SIG("patch.ff_513", "vphysics", "48 8D 3D ?? ?? ?? ?? E8 ?? ?? ?? ?? BA FD 01 00 00", CC_END),
            0,
            { 0x48, 0x8D, 0x3D, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0 },
            { 1, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0 },
            { 0xB8, 0x02, 0x00, 0x00, 0x00, 0xE9, 0x1E, 0x00, 0x00, 0x00, 0x90, 0x90 },
            12,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.ff_noconverge_523",
            "gmod IVP p_minimize_FF illegal synapse-pair fatal",
            "return IVP_MRC_ENDLESS_LOOP (2) instead of Error() on the line 523 illegal synapse pair",
            CC_PATCH_BYTES,
            CC_SIG("patch.ff_523", "vphysics", "48 8D 3D ?? ?? ?? ?? E8 ?? ?? ?? ?? BA 07 02 00 00", CC_END),
            0,
            { 0x48, 0x8D, 0x3D, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0 },
            { 1, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0 },
            { 0xB8, 0x02, 0x00, 0x00, 0x00, 0xE9, 0x79, 0xFD, 0xFF, 0xFF, 0x90, 0x90 },
            12,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.ff_noconverge_473",
            "gmod IVP p_minimize_FF illegal synapse-pair fatal",
            "return IVP_MRC_ENDLESS_LOOP (2) instead of Error() on the line 473 illegal synapse type",
            CC_PATCH_BYTES,
            CC_SIG("patch.ff_473", "vphysics", "BA D5 01 00 00 E9 ?? ?? ?? ??", CC_END),
            0,
            { 0xBA, 0xD5, 0x01, 0x00, 0x00, 0xE9, 0, 0, 0, 0 },
            { 1, 1, 1, 1, 1, 1, 0, 0, 0, 0 },
            { 0xB8, 0x02, 0x00, 0x00, 0x00, 0xE9, 0x40, 0xFE, 0xFF, 0xFF },
            10,
            NULL,
            NULL,
            true,
            false,
            false,
        },
        #if defined(CC_SERVER)
        {
            "gm.phys.hinge_notify_null_attached",
            "gmod server CPhysHinge null physics object",
            "skip IPhysicsObject::IsAsleep when GetAttachedObject returns null in CPhysHinge::NotifyVPhysicsStateChanged",
            CC_PATCH_CALL,
            CC_SIG("patch.hinge_notify_attached", "server", "48 8B BB 60 15 00 00 48 8B 07 FF 50 38 48 8B 10 48 89 C7 FF 52 18 84 C0 74 C8", CC_END),
            0x0D,
            { 0x48, 0x8B, 0x10, 0x48, 0x89, 0xC7, 0xFF, 0x52, 0x18 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0x48, 0x89, 0xC7, 0x90, 0xE8, 0, 0, 0, 0 },
            9,
            (void*)GuardNotifyObjAsleep,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.hinge_notify_null_reference",
            "gmod server CPhysHinge null physics object",
            "skip IPhysicsObject::IsAsleep when GetReferenceObject returns null in CPhysHinge::NotifyVPhysicsStateChanged",
            CC_PATCH_CALL,
            CC_SIG("patch.hinge_notify_reference", "server", "48 8B BB 60 15 00 00 48 8B 07 FF 50 30 48 8B 10 48 89 C7 FF 52 18 84 C0 74 AE", CC_END),
            0x0D,
            { 0x48, 0x8B, 0x10, 0x48, 0x89, 0xC7, 0xFF, 0x52, 0x18 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0x48, 0x89, 0xC7, 0x90, 0xE8, 0, 0, 0, 0 },
            9,
            (void*)GuardNotifyObjAsleep,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.slide_notify_null_attached",
            "gmod server CPhysSlideConstraint null physics object",
            "skip IPhysicsObject::IsAsleep when GetAttachedObject returns null in CPhysSlideConstraint::NotifyVPhysicsStateChanged",
            CC_PATCH_CALL,
            CC_SIG("patch.slide_notify_attached", "server", "48 8B BB 60 15 00 00 48 8B 07 FF 50 38 48 8B 10 48 89 C7 FF 52 18 84 C0 74 C4", CC_END),
            0x0D,
            { 0x48, 0x8B, 0x10, 0x48, 0x89, 0xC7, 0xFF, 0x52, 0x18 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0x48, 0x89, 0xC7, 0x90, 0xE8, 0, 0, 0, 0 },
            9,
            (void*)GuardNotifyObjAsleep,
            NULL,
            true,
            false,
            false,
        },
        {
            "gm.phys.slide_notify_null_reference",
            "gmod server CPhysSlideConstraint null physics object",
            "skip IPhysicsObject::IsAsleep when GetReferenceObject returns null in CPhysSlideConstraint::NotifyVPhysicsStateChanged",
            CC_PATCH_CALL,
            CC_SIG("patch.slide_notify_reference", "server", "48 8B BB 60 15 00 00 48 8B 07 FF 50 30 48 8B 10 48 89 C7 FF 52 18 84 C0 74 AA", CC_END),
            0x0D,
            { 0x48, 0x8B, 0x10, 0x48, 0x89, 0xC7, 0xFF, 0x52, 0x18 },
            { 1, 1, 1, 1, 1, 1, 1, 1, 1 },
            { 0x48, 0x89, 0xC7, 0x90, 0xE8, 0, 0, 0, 0 },
            9,
            (void*)GuardNotifyObjAsleep,
            NULL,
            true,
            false,
            false,
        },
        #endif
    #endif
    };

    static const CCPatch kPerfPatches[] = {
    #if defined(CC_X86)
        {
            "gm.phys.friction_hash_init_size",
            "gmod IVP friction-hash warmup",
            "create the per-core friction hash with 16 initial slots instead of 2",
            CC_PATCH_BYTES,
            CC_SIG(
                "patch.friction_hash_init", "vphysics",
                "55 89 E5 57 56 53 83 EC 0C 8B 5D 08 F6 03 02 74 27 8B 73 4C 85 F6 74 38 8B 45 0C 83 EC 04 FF 75 0C FF 70 08 56 E8", CC_END),
            0x60, // entry -> push 2 (the IVP_VHash_Store(size) arg)
            { 0x6A, 0x02 },
            { 1, 1 },
            { 0x6A, 0x10 },
            2,
            NULL,
            NULL,
            true,
            false,
            false,
        },
    #endif
    };

    // --- ue_defer (phys_defer_eps_us) ---

    #if defined(CC_X86)
    static const int kMindistIndex = 4; // IVP_Mindist (IVP_Time_Event) -> min-list slot index
    static const int kIvpTm = 4;        // IVP_Environment -> time manager
    static const int kTmmHash = 8;      // IVP_Time_Manager -> min_hash
    static const int kTmLmTime = 0x10;  // IVP_Time_Manager -> last_time (double)
    #else
    static const int kMindistIndex = 8;
    static const int kIvpTm = 8;
    static const int kTmmHash = 0x10;
    static const int kTmLmTime = 0x20; // IVP_Time_Manager -> last_time (float)
    #endif
    static const uint16_t kDeferUnused = 0xFFFF;

    typedef void (*Fn_remove_minlist)(void*, unsigned);
    static Fn_remove_minlist o_remove_minlist = 0;

    static inline float DeferLastTime(uintptr_t tm)
    {
    #if defined(CC_X86)
        return (float)(*(double*)(tm + kTmLmTime));
    #else
        return *(float*)(tm + kTmLmTime);
    #endif
    }

    void Phys::Patch::DeferEpsilonRefire(void* mindist, void* env)
    {
        int epsUs = Cfg().phys_defer_eps_us;
        if (!epsUs || !mindist || !env)
            return;
        if (!o_remove_minlist)
            o_remove_minlist = (Fn_remove_minlist)Sig::Get("patch.remove_minlist_elem");
        if (!o_remove_minlist)
            return;

        uintptr_t m = (uintptr_t)mindist;
        uint16_t idx = *(uint16_t*)(m + kMindistIndex);
        if (idx == kDeferUnused)
            return;

        uintptr_t tm = *(uintptr_t*)((char*)env + kIvpTm);
        if (!tm)
            return;
        uintptr_t mh = *(uintptr_t*)(tm + kTmmHash);
        if (!mh)
            return;
        uint16_t cap = *(uint16_t*)(mh + kMinListCap);
        if (idx >= cap)
            return;
        uintptr_t elems = *(uintptr_t*)(mh + kMinListElems);
        if (!elems)
            return;

        uintptr_t slot = elems + (uintptr_t)idx * kMinListElemSize;
        if (*(uintptr_t*)(slot + kMinListElemElement) != m)
            return;

        float value = *(float*)(slot + kMinListElemValue);
        float lastTime = DeferLastTime(tm);
        if ((double)(value - lastTime) >= (double)epsUs * 1e-6)
            return;

        o_remove_minlist((void*)mh, idx);
        *(uint16_t*)(m + kMindistIndex) = kDeferUnused;
        Log::Debug("[CC-PATCH] deferred epsilon refire (mindist 0x%lx, delta %.3fus)\n", (unsigned long)m, (double)(value - lastTime) * 1000000.0);
    }

    void Phys::Patch::Init()
    {
    #if defined(CC_X86) || defined(CC_X64)
        Sig::Register(kPatchTargets, (int)(sizeof(kPatchTargets) / sizeof(kPatchTargets[0])));
        CrashCapture::Patch::Register(kPhysPatches, (int)(sizeof(kPhysPatches) / sizeof(kPhysPatches[0])));
    #endif
    #if defined(CC_X86)
        CrashCapture::Patch::Register(kPerfPatches, (int)(sizeof(kPerfPatches) / sizeof(kPerfPatches[0])));
    #endif
    }

    void Phys::Patch::RefreshToggles()
    {
        g_minlistSkipList = CrashCapture::Patch::Enabled("gm.phys.minlist_skip_list");
        g_minlistBoundA = CrashCapture::Patch::Enabled("gm.phys.minlist_walk_bound_a");
        g_minlistBoundB = CrashCapture::Patch::Enabled("gm.phys.minlist_walk_bound_b");
        g_minListMalloc = Sig::Get("patch.p_malloc");
        g_minListFree = Sig::Get("patch.p_free");
        Phys::Patch::CacheDispatchBounds();
    }
} // namespace CrashCapture

#else

namespace CrashCapture
{
    void Phys::Patch::Init()
    {
    }

    void Phys::Patch::RefreshToggles()
    {
    }

    void Phys::Patch::CacheDispatchBounds()
    {
    }

    void Phys::Patch::DeferEpsilonRefire(void*, void*)
    {
    }
} // namespace CrashCapture

#endif
