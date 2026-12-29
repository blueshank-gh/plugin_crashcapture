// cc_physrecover - all physics crash/hang recovery.
// Linux only, no we are not doing windows.

#include "features/cc_physrecover.h"
#include "features/cc_physpatch.h"
#include "tools/cc_signature.h"
#include "tools/cc_hooking.h"

#if defined(CC_LINUX)

    #include <string.h>
    #include <stdio.h>
    #include <math.h>
    #include <time.h>
    #include <ucontext.h>
    #include <unwind.h>
    #include <signal.h>
    #include <stdint.h>

namespace CrashCapture
{
    // --------- object model ---
    // data offsets for kIvpCore/kCore*
    #if defined(CC_X86)
    static const int kIvpToObj = 160;                      // IVP_Real_Object -> CPhysicsObject*
    static const int kMindistObj0 = 40, kMindistObj1 = 68; // IVP_Mindist -> two IVP_Real_Object*
    static const int kObjGameData = 4;                     // CPhysicsObject.m_pGameData (CBaseEntity*)
    static const int kObjIvp = 8;                          // CPhysicsObject.m_pObject   (IVP_Real_Object*)
    static const int kObjShadow = 0x10;                    // CPhysicsObject.m_pShadow (GetShadowController: *(this+0x10))
    static const int kEntHandle = 832;                     // CBaseEntity.m_RefEHandle
    static const int kIvpCore = 0x94;                      // IVP_Real_Object -> IVP_Core*
    static const int kCoreSpeed = 0x100;                   // IVP_Core.speed     {x,y,z} (0x10c skipped)
    static const int kCoreRotSpeed = 0x110;                // IVP_Core.rot_speed {x,y,z}
    static const int kCoreSpeedChange = 0xe0;              // {x,y,z} (0xec skipped)
    static const int kCoreRotChange = 0xf0;                // {x,y,z} (0xfc skipped)
    static const int kCoreVec30 = 0x30;                    // 16B block set_pinned clears (movaps)
    static const int kEnvInSim = 121;                      // CPhysicsEnvironment.m_inSimulation (byte)
    #elif defined(CC_X64)
    static const int kIvpToObj = 256;
    static const int kMindistObj0 = 0x40, kMindistObj1 = 0x70; // per-synapse stride 48 (vs x86 28)
    static const int kObjGameData = 8;
    static const int kObjIvp = 16;
    static const int kObjShadow = 0x20; // m_pShadow (raw member; getter returns +8)
    static const int kEntHandle = 1060;
    static const int kIvpCore = 0xE8; // IVP_Real_Object -> IVP_Core*
    static const int kCoreSpeed = 0x100;
    static const int kCoreRotSpeed = 0xF0;
    static const int kCoreSpeedChange = 0xE0;
    static const int kCoreRotChange = 0xD0;
    static const int kCoreVec30 = 0x40; // inv_rot_inertia 16B block (name is the x86 offset)
    static const int kEnvInSim = 0x10D; // CPhysicsEnvironment.m_inSimulation (vphysics 0x3F773 set / 0x3F7B1 clear)
    #endif
    static const unsigned char kCoreStatic = 0x02; // IVP_Core flags: already immovable
    static const unsigned char kCorePinned = 0x10; // IVP_Core flags: pinned (motion off)
    static const uint32_t kEntEntryMask = 0xFFF;   // Source ENT_ENTRY_MASK (confirm at test)
    static const int kCorePos = 0xC0;              // IVP_Core -> position (x86: 3 doubles, x64: 3 floats)

    // --------- cc_signature targets ---
    // phase-1 physics pause byte and phase-2 CPhysicsObject vptr
    // vptr = the value a live CPhysicsObject stores at *(obj)+0

    // PhysFrame's paused-byte guard is byte-identical on both arches:
    //   80 3D <disp/abs32> 00   cmpb $0,&g_PhysicsHook.m_bPaused
    //   0F B6 05 <disp/abs32>   movzbl <other flag>,eax
    //   0F 85 <rel32>           jne  <skip physics if paused>

    static const CCTarget kPhysTargets[] = {
    #if defined(CC_X86)
        CC_SIG(
            "phys.paused_byte", "server", "80 3D ?? ?? ?? ?? 00 0F B6 05 ?? ?? ?? ?? 0F 85", CC_STEP(CC_STEP_ABS32, 2, 0),
            CC_END), // &g_PhysicsHook.m_bPaused (== +91)
        CC_SIG(
            "phys.frame_code", "server", "80 3D ?? ?? ?? ?? 00 0F B6 05 ?? ?? ?? ?? 0F 85",
            CC_END), // the guard instruction, i.e. a code addr inside PhysFrame
        CC_SIG(
            "physobj.vptr", "vphysics", "55 89 E5 57 56 53 83 EC 0C 8B 5D 08 8B 43 10 C7 03 ?? ?? ?? ?? 85 C0 74", CC_STEP(CC_STEP_ABS32, 17, 0),
            CC_END),
        // &physenv (the mov after the guard loads the slot; the register is not stable across builds)
        CC_SIG(
            "phys.env_slot", "server", "80 3D ?? ?? ?? ?? 00 0F B6 05 ?? ?? ?? ?? 0F 85 ?? ?? ?? ?? 8B ?? ?? ?? ?? ?? 85 ??",
            CC_STEP(CC_STEP_ABS32, 22, 0), CC_END),
        // &s_RemoveImmediateSemaphore (via the call target)
        CC_SIG(
            "phys.remove_sem", "server",
            "80 3D ?? ?? ?? ?? 00 0F B6 05 ?? ?? ?? ?? 0F 85 ?? ?? ?? ?? 8B ?? ?? ?? ?? ?? 85 ?? "
            "0F 84 ?? ?? ?? ?? 84 C0 0F 85 ?? ?? ?? ?? E8 ?? ?? ?? ??",
            CC_STEP(CC_STEP_REL, 43, 47), CC_STEP(CC_STEP_ABS32, 2, 0), CC_END),
        // interior of IVP_U_Min_List::add
        CC_SIG("phys.minlist_add", "vphysics", "83 40 14 01 0F B7 40 02 66 83 F8 FF 0F 84 ?? ?? ?? ??", CC_END),
    #elif defined(CC_X64)
        CC_SIG("phys.paused_byte", "server", "0F B6 05 ?? ?? ?? ?? 80 3D ?? ?? ?? ?? 00 88 45 BE 0F 85", CC_STEP(CC_STEP_REL, 9, 14), CC_END),
        CC_SIG("phys.frame_code", "server", "0F B6 05 ?? ?? ?? ?? 80 3D ?? ?? ?? ?? 00 88 45 BE 0F 85", CC_END),
        CC_SIG("physobj.vptr", "vphysics", "48 8D 05 ?? ?? ?? ?? 55 48 89 FA 48 8D 77 08 48 89 07", CC_STEP(CC_STEP_REL, 3, 7), CC_END),
        CC_SIG(
            "phys.env_slot", "server",
            "0F B6 05 ?? ?? ?? ?? 80 3D ?? ?? ?? ?? 00 88 45 BE 0F 85 ?? ?? ?? ?? "
            "48 8B 1D ?? ?? ?? ?? 48 83 3B 00",
            CC_STEP(CC_STEP_REL, 26, 30), CC_STEP(CC_STEP_DEREF, 0, 0), CC_END),
        CC_SIG(
            "phys.remove_sem", "server",
            "0F B6 05 ?? ?? ?? ?? 80 3D ?? ?? ?? ?? 00 88 45 BE 0F 85 ?? ?? ?? ?? "
            "48 8B 1D ?? ?? ?? ?? 48 83 3B 00 0F 84 ?? ?? ?? ?? 84 C0 0F 85 ?? ?? ?? ?? E8 ?? ?? ?? ??",
            CC_STEP(CC_STEP_REL, 49, 53), CC_STEP(CC_STEP_REL, 2, 7), CC_END),
    #endif
    };

    void Phys::Recover::Init()
    {
        Sig::Register(kPhysTargets, (int)(sizeof(kPhysTargets) / sizeof(kPhysTargets[0])));
    }

    static uintptr_t Vptr()
    {
        return Sig::Get("physobj.vptr");
    }

    bool Phys::Recover::Available()
    {
        return Vptr() != 0;
    }

    static void* PhysFrameStart();     // resolves server.so PhysFrame start
    static void RestorePhysEnvState(); // un-defers deletes after an abandoned Simulate

    // --------- phase 1: full physics pause ---
    // first line of defense is to just fully pause physics itself.

    static unsigned g_physResumeCount = 0;
    static bool g_pluginPaused = false;         // physics paused by hang-recovery (auto-unpause), not the user
    static volatile bool g_modeForced = false;  // we set event_manager->mode=1; PollGameThread resets it
    static volatile bool g_hookLagged = false;  // cc_physhook flagged a runaway tick -> report offenders
    static const unsigned kMaxPhysResume = 100; // bail to a real crash if it keeps re-faulting

    static bool* PhysPausedSlot()
    {
        bool* m_bPaused = (bool*)Sig::Get("phys.paused_byte");
        return (m_bPaused && Mem::IsReadable(m_bPaused, sizeof(bool))) ? m_bPaused : NULL;
    }

    int Platform::SetPhysPaused(int paused)
    {
        bool* slot = PhysPausedSlot();
        if (!slot)
            return 0;
        *slot = paused != 0;
        return 1;
    }

    int Platform::PhysPaused()
    {
        bool* slot = PhysPausedSlot();
        return slot ? (*slot ? 1 : 0) : -1;
    }

    // &IVP_Event_Manager::mode drain loop (simulate_time_events)
    int* Phys::Recover::EventLoopMode()
    {
    #if defined(CC_X86)
        uintptr_t slot = Sig::Get("phys.env_slot"); // &physenv
        if (!slot || !Mem::IsReadable((void*)slot, sizeof(void*)))
            return NULL;
        uintptr_t env = *(uintptr_t*)slot; // CPhysicsEnvironment*
        if (!env || !Mem::IsReadable((void*)(env + 4), sizeof(void*)))
            return NULL;
        uintptr_t ivpEnv = *(uintptr_t*)(env + 4); // IVP_Environment* CPhysEnv[1]
        if (!ivpEnv || !Mem::IsReadable((void*)(ivpEnv + 4), sizeof(void*)))
            return NULL;
        uintptr_t tmgr = *(uintptr_t*)(ivpEnv + 4); // IVP_Time_Manager* IVP_Env[1]
        if (!tmgr || !Mem::IsReadable((void*)(tmgr + 4), sizeof(void*)))
            return NULL;
        uintptr_t emgr = *(uintptr_t*)(tmgr + 4); // IVP_Event_Manager* time_mgr[1]
        if (!emgr || !Mem::IsReadable((void*)(emgr + 4), sizeof(int)))
            return NULL;
        return (int*)(emgr + 4); // &mode event_mgr[1]
    #elif defined(CC_X64)
        uintptr_t slot = Sig::Get("phys.env_slot"); // &physenv
        if (!slot || !Mem::IsReadable((void*)slot, sizeof(void*)))
            return NULL;
        uintptr_t env = *(uintptr_t*)slot; // CPhysicsEnvironment*
        if (!env || !Mem::IsReadable((void*)(env + 8), sizeof(void*)))
            return NULL;
        uintptr_t ivpEnv = *(uintptr_t*)(env + 8); // IVP_Environment*
        if (!ivpEnv || !Mem::IsReadable((void*)(ivpEnv + 8), sizeof(void*)))
            return NULL;
        uintptr_t tmgr = *(uintptr_t*)(ivpEnv + 8); // IVP_Time_Manager*
        if (!tmgr || !Mem::IsReadable((void*)(tmgr + 8), sizeof(void*)))
            return NULL;
        uintptr_t emgr = *(uintptr_t*)(tmgr + 8); // IVP_Event_Manager*
        if (!emgr || !Mem::IsReadable((void*)(emgr + 8), sizeof(int)))
            return NULL;
        return (int*)(emgr + 8); // &mode (drain loop exits on mode==1)
    #else
        return NULL;
    #endif
    }

    // read IVP's time-event queue (min_hash = time_mgr+8) live load
    static bool MinListStats(uint32_t* countOut, uint32_t* capOut, uintptr_t* listOut)
    {
    #if defined(CC_X86)
        uintptr_t slot = Sig::Get("phys.env_slot");
        if (!slot || !Mem::IsReadable((void*)slot, 4))
            return false;
        uintptr_t env = *(uintptr_t*)slot;
        if (!env || !Mem::IsReadable((void*)(env + 4), 4))
            return false;
        uintptr_t ivpEnv = *(uintptr_t*)(env + 4);
        if (!ivpEnv || !Mem::IsReadable((void*)(ivpEnv + 4), 4))
            return false;
        uintptr_t tmgr = *(uintptr_t*)(ivpEnv + 4);
        if (!tmgr || !Mem::IsReadable((void*)(tmgr + 8), 4))
            return false;
        uintptr_t mh = *(uintptr_t*)(tmgr + 8); // min_hash (the IVP_U_Min_List)
        if (!mh || !Mem::IsReadable((void*)mh, 24))
            return false;
        if (countOut)
            *countOut = *(uint32_t*)(mh + 20);
        if (capOut)
            *capOut = *(uint16_t*)(mh + 0);
        if (listOut)
            *listOut = mh;
        return true;
    #elif defined(CC_X64)
        uintptr_t slot = Sig::Get("phys.env_slot");
        if (!slot || !Mem::IsReadable((void*)slot, sizeof(void*)))
            return false;
        uintptr_t env = *(uintptr_t*)slot;
        if (!env || !Mem::IsReadable((void*)(env + 8), sizeof(void*)))
            return false;
        uintptr_t ivpEnv = *(uintptr_t*)(env + 8);
        if (!ivpEnv || !Mem::IsReadable((void*)(ivpEnv + 8), sizeof(void*)))
            return false;
        uintptr_t tmgr = *(uintptr_t*)(ivpEnv + 8);
        if (!tmgr || !Mem::IsReadable((void*)(tmgr + 0x10), sizeof(void*)))
            return false;
        uintptr_t mh = *(uintptr_t*)(tmgr + 0x10); // min_hash (the drain queue)
        if (!mh || !Mem::IsReadable((void*)mh, 32))
            return false;
        if (countOut)
            *countOut = *(uint32_t*)(mh + 28);
        if (capOut)
            *capOut = *(uint16_t*)(mh + 0);
        if (listOut)
            *listOut = mh;
        return true;
    #else
        (void)countOut;
        (void)capOut;
        (void)listOut;
        return false;
    #endif
    }

    // exploding set IVP_Real_Object* pulled from the saturated queue's mindist
    static uintptr_t g_rawIvp[64];
    static uint16_t g_rawCount[64];
    static int g_nRawIvp = 0;

    static void RawIvpAdd(uintptr_t p)
    {
        if (!p || (p & (sizeof(void*) - 1)))
            return;
        for (int i = 0; i < g_nRawIvp; ++i)
            if (g_rawIvp[i] == p)
            {
                ++g_rawCount[i];
                return;
            }
        if (g_nRawIvp >= (int)(sizeof(g_rawIvp) / sizeof(g_rawIvp[0])))
            return;
        g_rawIvp[g_nRawIvp] = p;
        g_rawCount[g_nRawIvp] = 1;
        ++g_nRawIvp;
    }

    // cc_physhook bridge for mid-tick on the game thread when the hook skips a runaway mindist
    void Phys::Recover::NoteHookLag(uintptr_t mindist)
    {
        if (!mindist || (mindist & (sizeof(void*) - 1)))
            return;
        if (!Mem::IsReadable((void*)(mindist + kMindistObj0), sizeof(uintptr_t))
            || !Mem::IsReadable((void*)(mindist + kMindistObj1), sizeof(uintptr_t)))
        {
            g_hookLagged = true;
            return;
        }
        RawIvpAdd(*(uintptr_t*)(mindist + kMindistObj0));
        RawIvpAdd(*(uintptr_t*)(mindist + kMindistObj1));
        g_hookLagged = true;
    }

    // walk the scheduled-event chain of an IVP_U_Min_List and collect the exploding set.
    // read-only: the queue belongs to vphysics and rewriting it corrupts its teardown.
    struct ScanListArgs
    {
        uintptr_t mh;
        uint32_t count;
        int events;
        int objs;
    };

    static void ScanMinListInner(void* arg)
    {
    #if defined(CC_X86)
        ScanListArgs* la = (ScanListArgs*)arg;
        uintptr_t mh = la->mh;
        if (!mh || !Mem::IsReadable((void*)mh, 24))
            return;
        uint32_t cap = *(uint16_t*)(mh + 0);     // malloced_size (capacity)
        uintptr_t elems = *(uintptr_t*)(mh + 4); // slot array
        la->count = *(uint32_t*)(mh + 20);       // live count (may exceed cap)
        if (!cap || !elems || !Mem::IsReadable((void*)elems, (size_t)cap * 16))
            return;

        uint32_t idx = *(uint32_t*)(mh + 16); // first_element, 0xFFFF terminates
        for (uint32_t step = 0; step < cap && idx < cap; ++step)
        {
            uintptr_t slot = elems + (uintptr_t)idx * 16;
            uintptr_t ev = *(uintptr_t*)(slot + 12); // IVP_Time_Event*
            idx = *(uint16_t*)(slot + 4);            // next in schedule order
            if (!ev || (ev & (sizeof(void*) - 1)))
                continue;
            if (!Mem::IsReadable((void*)ev, kMindistObj1 + sizeof(void*)))
                continue;
            ++la->events;
            int before = g_nRawIvp;
            RawIvpAdd(*(uintptr_t*)(ev + kMindistObj0)); // non-mindist events fail AsPhysObject later
            RawIvpAdd(*(uintptr_t*)(ev + kMindistObj1));
            la->objs += g_nRawIvp - before;
        }
    #elif defined(CC_X64)
        ScanListArgs* la = (ScanListArgs*)arg;
        uintptr_t mh = la->mh;
        if (!mh || !Mem::IsReadable((void*)mh, 32))
            return;
        uint32_t cap = *(uint16_t*)(mh + 0);
        uintptr_t elems = *(uintptr_t*)(mh + 8);
        la->count = *(uint32_t*)(mh + 28);
        if (!cap || !elems || !Mem::IsReadable((void*)elems, (size_t)cap * 24))
            return;

        uint32_t idx = *(uint32_t*)(mh + 24); // first_element, 0xFFFF terminates
        for (uint32_t step = 0; step < cap && idx < cap; ++step)
        {
            uintptr_t slot = elems + (uintptr_t)idx * 24;
            uintptr_t ev = *(uintptr_t*)(slot + 16); // IVP_Time_Event*
            idx = *(uint16_t*)(slot + 4);            // next in schedule order
            if (!ev || (ev & (sizeof(void*) - 1)))
                continue;
            if (!Mem::IsReadable((void*)ev, kMindistObj1 + sizeof(void*)))
                continue;
            ++la->events;
            int before = g_nRawIvp;
            RawIvpAdd(*(uintptr_t*)(ev + kMindistObj0));
            RawIvpAdd(*(uintptr_t*)(ev + kMindistObj1));
            la->objs += g_nRawIvp - before;
        }
    #else
        (void)arg;
    #endif
    }

    // --------- phase 2: targeted freeze ---
    static const int kMaxPhys = 32;
    static uintptr_t g_pending[kMaxPhys];
    static int g_nPending = 0; // offender CPhysicsObject*
    static uintptr_t g_frozen[kMaxPhys];
    static int g_nFrozen = 0;
    static int g_frozenEnt[kMaxPhys];
    static int g_nFrozenEnt = 0;

    // --------- non-convergence detection ---
    // pinning stops motion but not collision detection, so a pile can keep hanging...
    static const int kMaxRepins = 3;

    struct RepinEnt
    {
        int ent;
        int count;
    };

    static RepinEnt g_repin[kMaxPhys];
    static int g_nRepin = 0;
    static bool g_giveUp = false;
    static int g_giveUpEnt = -1;

    // rate-based backstop since frozen objects still generate collision events...
    static const uint64_t kRecWindowMs = 70000; // ~7 back-to-back 10s hangs
    static const int kRecWindowMax = 5;
    static uint64_t g_recWindowStart = 0;
    static int g_recWindowCount = 0;

    // count a pin of ent, returns true once it has repeated too often.
    static bool NoteRepin(int ent)
    {
        if (ent < 0)
            return false;
        for (int i = 0; i < g_nRepin; ++i)
        {
            if (g_repin[i].ent != ent)
                continue;
            if (++g_repin[i].count >= kMaxRepins)
            {
                g_giveUp = true;
                g_giveUpEnt = ent;
            }
            return g_giveUp;
        }
        if (g_nRepin < kMaxPhys)
        {
            g_repin[g_nRepin].ent = ent;
            g_repin[g_nRepin].count = 1;
            ++g_nRepin;
        }
        return false;
    }

    static bool PtrOk(uintptr_t p)
    {
        return p && !(p & (sizeof(void*) - 1)) && Mem::IsReadable((void*)p, sizeof(void*));
    }

    static uintptr_t AsPhysObjectRaw(uintptr_t p)
    {
        uintptr_t vptr = Vptr();
        if (!vptr || !PtrOk(p))
            return 0;
        if (*(uintptr_t*)p == vptr)
            return p; // direct CPhysicsObject

        uintptr_t slot = p + kIvpToObj;
        if (!Mem::IsReadable((void*)slot, sizeof(void*)))
            return 0;
        uintptr_t obj = *(uintptr_t*)slot;
        if (!PtrOk(obj) || *(uintptr_t*)obj != vptr)
            return 0;
        uintptr_t back = obj + kObjIvp; // back-link must agree
        if (!Mem::IsReadable((void*)back, sizeof(void*)) || *(uintptr_t*)back != p)
            return 0;
        return obj;
    }

    static bool ObjLiveDirect(uintptr_t p, uintptr_t vptr)
    {
        if (!p || (p & (sizeof(void*) - 1)))
            return false;
        if (*(uintptr_t*)p == vptr)
            return true; // direct CPhysicsObject
        uintptr_t obj = *(uintptr_t*)(p + kIvpToObj);
        return obj && !(obj & (sizeof(void*) - 1)) && *(uintptr_t*)obj == vptr && *(uintptr_t*)(obj + kObjIvp) == p;
    }

    struct LiveCheckArgs
    {
        uintptr_t m, vptr;
        bool live;
    };

    static void LiveCheckInner(void* arg)
    {
        LiveCheckArgs* la = (LiveCheckArgs*)arg;
        la->live = ObjLiveDirect(*(uintptr_t*)(la->m + kMindistObj0), la->vptr) && ObjLiveDirect(*(uintptr_t*)(la->m + kMindistObj1), la->vptr);
    }

    bool Phys::Recover::MindistObjectsLive(void* mindist)
    {
        uintptr_t vptr = Vptr();
        if (!mindist || !vptr)
            return true;
        LiveCheckArgs la;
        la.m = (uintptr_t)mindist;
        la.vptr = vptr;
        la.live = false;
        RunProtectedQuiet(LiveCheckInner, &la);
        return la.live;
    }

    static bool IvpObjPosNan(uintptr_t ivp)
    {
        if (!ivp || (ivp & (sizeof(void*) - 1)))
            return false;
        uintptr_t core = *(uintptr_t*)(ivp + kIvpCore);
        if (!core || (core & (sizeof(void*) - 1)))
            return false;
    #if defined(CC_X86)
        double x = *(double*)(core + kCorePos);
        double y = *(double*)(core + kCorePos + 8);
        double z = *(double*)(core + kCorePos + 16);
    #else
        double x = (double)*(float*)(core + kCorePos);
        double y = (double)*(float*)(core + kCorePos + 4);
        double z = (double)*(float*)(core + kCorePos + 8);
    #endif
        return isnan(x) || isnan(y) || isnan(z);
    }

    struct NanCheckArgs
    {
        uintptr_t m;
        uintptr_t mms;
        bool nan;
    };

    static void NanCheckInner(void* arg)
    {
        NanCheckArgs* na = (NanCheckArgs*)arg;
        uintptr_t m = na->mms ? *(uintptr_t*)na->mms : na->m;
        na->m = m;
        if (!m)
            return;
        uintptr_t obj0 = *(uintptr_t*)(m + kMindistObj0);
        uintptr_t obj1 = *(uintptr_t*)(m + kMindistObj1);
        na->nan = IvpObjPosNan(obj0) || IvpObjPosNan(obj1);
    }

    bool Phys::Recover::MindistObjectsNaN(void* mindist)
    {
        if (!mindist)
            return false;
        NanCheckArgs na;
        na.m = (uintptr_t)mindist;
        na.mms = 0;
        na.nan = false;
        RunProtectedQuiet(NanCheckInner, &na);
        return na.nan;
    }

    bool Phys::Recover::SolverMindistNaN(void* mindistSlot, void** mindistOut)
    {
        if (mindistOut)
            *mindistOut = NULL;
        if (!mindistSlot)
            return false;
        NanCheckArgs na;
        na.m = 0;
        na.mms = (uintptr_t)mindistSlot;
        na.nan = false;
        RunProtectedQuiet(NanCheckInner, &na);
        if (mindistOut)
            *mindistOut = (void*)na.m;
        return na.nan;
    }

    static bool Known(uintptr_t obj)
    {
        for (int i = 0; i < g_nPending; ++i)
            if (g_pending[i] == obj)
                return true;
        for (int i = 0; i < g_nFrozen; ++i)
            if (g_frozen[i] == obj)
                return true;
        return false;
    }

    // promote the counted raw set -> g_pending, frequency-ranked
    static int PromoteRawOffenders()
    {
        int maxC = 0;
        for (int i = 0; i < g_nRawIvp; ++i)
            if ((int)g_rawCount[i] > maxC)
                maxC = (int)g_rawCount[i];
        int thresh = 1;
        if (maxC >= 3)
        {
            thresh = maxC / 4;
            if (thresh < 2)
                thresh = 2;
        }

        int added = 0, dropped = 0;
        for (int i = 0; i < g_nRawIvp; ++i)
        {
            if ((int)g_rawCount[i] < thresh)
            {
                ++dropped;
                continue;
            }
            uintptr_t obj = AsPhysObjectRaw(g_rawIvp[i]);
            if (obj && !Known(obj) && g_nPending < kMaxPhys)
            {
                g_pending[g_nPending++] = obj;
                ++added;
            }
        }
        g_nRawIvp = 0;
        if (dropped)
            Log::Debug(
                "[CC-PHYS] phys recover: frequency gate dropped %d low-count object(s) "
                "(max mindist hits %d, threshold %d).\n",
                dropped, maxC, thresh);
        return added;
    }

    // scan [spLo, spHi) for validated offenders and queue every new one (up to kMaxPhys).
    struct ScanArgs
    {
        uintptr_t lo, hi;
        int queued;
    };

    static void ScanForOffenders(void* arg)
    {
        ScanArgs* sa = (ScanArgs*)arg;
        uintptr_t a = sa->lo & ~(uintptr_t)(sizeof(void*) - 1);
        for (; a + sizeof(void*) <= sa->hi; a += sizeof(void*))
        {
            if (!Mem::IsReadable((void*)a, sizeof(void*)))
            {
                a = (a & ~(uintptr_t)0xFFF) + 0x1000 - sizeof(void*); // skip to next page
                continue;
            }
            uintptr_t v = *(uintptr_t*)a;
            uintptr_t obj = AsPhysObjectRaw(v);
            if (!obj || Known(obj))
                continue;
            if (g_nPending >= kMaxPhys)
                break;
            g_pending[g_nPending++] = obj;
            ++sa->queued;
        }
    }

    bool Phys::Recover::MarkOffender(uintptr_t spLo, uintptr_t spHi)
    {
        if (!Vptr())
            return false;
        ScanArgs sa = { spLo, spHi, 0 };
        RunProtectedQuiet(ScanForOffenders, &sa); // a bad deref must not kill the server
        return sa.queued > 0;
    }

    int Phys::Recover::PendingCount()
    {
        return g_nPending;
    }

    static int ObjEntIndex(uintptr_t obj)
    {
        uintptr_t gd = obj + kObjGameData;
        if (!Mem::IsReadable((void*)gd, sizeof(void*)))
            return -1;
        uintptr_t ent = *(uintptr_t*)gd;
        if (!ent)
            return -1;
        uintptr_t h = ent + kEntHandle;
        if (!Mem::IsReadable((void*)h, sizeof(uint32_t)))
            return -1;
        return (int)(*(uint32_t*)h & kEntEntryMask);
    }

    // shadow-controlled objects (players, NPCs, physgun-held props) should be ignored in processing
    static bool IsShadowControlled(uintptr_t obj)
    {
        if (!kObjShadow)
            return false;
        uintptr_t shSlot = obj + kObjShadow;
        if (!Mem::IsReadable((void*)shSlot, sizeof(void*)))
            return true; // unreadable -> don't touch
        return *(uintptr_t*)shSlot != 0;
    }

    // CPhysicsObject -> its IVP_Core, validated readable through the highest field we touch.
    static uintptr_t ObjCore(uintptr_t obj)
    {
        if (!kIvpCore)
            return 0;

        uintptr_t ivpSlot = obj + kObjIvp;
        if (!Mem::IsReadable((void*)ivpSlot, sizeof(void*)))
            return 0;
        uintptr_t ivp = *(uintptr_t*)ivpSlot;
        if (!PtrOk(ivp))
            return 0;

        uintptr_t coreSlot = ivp + kIvpCore;
        if (!Mem::IsReadable((void*)coreSlot, sizeof(void*)))
            return 0;
        uintptr_t core = *(uintptr_t*)coreSlot;

        // must cover the highest field we read/store (speed vs rot_speed swap order by arch)
        const int hi = (kCoreSpeed > kCoreRotSpeed ? kCoreSpeed : kCoreRotSpeed) + 3 * (int)sizeof(uint32_t);
        if (!PtrOk(core) || !Mem::IsReadable((void*)core, (size_t)hi))
            return 0;
        return core;
    }

    // velocity gating, swept up by the wide net sits at ~zero on every core vector, an exploding object has huge (often NaN/inf) ones.
    // -1 unknown, 0 agitated, 1 calm.
    static const float kCalmSpeedSq = 1.0f; // combined |speed|^2 + |rot|^2 + pending changes, IVP units

    static int ObjectCalmState(uintptr_t obj)
    {
        uintptr_t core = ObjCore(obj);
        if (!core)
            return -1;
        if (*(unsigned char*)core & kCoreStatic)
            return 1; // immovable, can't be the offender

        const int offs[4] = { kCoreSpeed, kCoreRotSpeed, kCoreSpeedChange, kCoreRotChange };
        float sq = 0;
        for (int j = 0; j < 4; ++j)
            for (int i = 0; i < 3; ++i)
            {
                float v = *(float*)(core + offs[j] + i * (int)sizeof(float));
                sq += v * v;
            }
        return (sq < kCalmSpeedSq) ? 1 : 0; // NaN/inf compare false -> agitated
    }

    // replication of EnableMotion's set_pinned, this is to stop objects from moving.
    // calling the actual enable motion will cause collision checks, we can't have that.
    static bool FreezeObject(uintptr_t obj)
    {
        uintptr_t core = ObjCore(obj);
        if (!core)
            return false;

        unsigned char* flags = (unsigned char*)core;
        if (*flags & kCoreStatic)
            return false; // already immovable

        for (int i = 0; i < 3; ++i)
        {
            const int o = i * (int)sizeof(uint32_t);
            *(uint32_t*)(core + kCoreSpeed + o) = 0;
            *(uint32_t*)(core + kCoreRotSpeed + o) = 0;
            *(uint32_t*)(core + kCoreSpeedChange + o) = 0;
            *(uint32_t*)(core + kCoreRotChange + o) = 0;
        }
        for (int i = 0; i < 4; ++i) // 16B movaps block
            *(uint32_t*)(core + kCoreVec30 + i * (int)sizeof(uint32_t)) = 0;

        *flags |= kCorePinned;
        return true;
    }

    struct FreezeArgs
    {
        int frozen;
        int calmSkipped;
    };

    static void FreezeQueuedInner(void* arg)
    {
        FreezeArgs* fa = (FreezeArgs*)arg;
        uintptr_t vptr = Vptr();

        bool anyAgitated = false;
        for (int i = 0; i < g_nPending; ++i)
        {
            uintptr_t obj = g_pending[i];
            if (PtrOk(obj) && *(uintptr_t*)obj == vptr && ObjectCalmState(obj) == 0)
            {
                anyAgitated = true;
                break;
            }
        }

        for (int i = 0; i < g_nPending; ++i)
        {
            uintptr_t obj = g_pending[i];
            if (!PtrOk(obj) || *(uintptr_t*)obj != vptr)
                continue;
            if (IsShadowControlled(obj))
                continue;
            if (anyAgitated && ObjectCalmState(obj) == 1)
            {
                ++fa->calmSkipped;
                continue;
            }
            int ent = ObjEntIndex(obj);
            if (Cfg().phys_pin && !FreezeObject(obj))
                continue;
            if (g_nFrozen < kMaxPhys)
                g_frozen[g_nFrozen++] = obj;
            if (ent >= 0 && g_nFrozenEnt < kMaxPhys)
                g_frozenEnt[g_nFrozenEnt++] = ent;
            NoteRepin(ent); // watch for "same offender every episode" -> not converging
            ++fa->frozen;
        }
    }

    int Phys::Recover::FreezeQueued()
    {
        FreezeArgs fa = { 0, 0 };
        RunProtectedQuiet(FreezeQueuedInner, &fa);
        if (fa.calmSkipped)
            Log::F("[Crash Capture] phys recover: velocity gate skipped %d calm bystander(s).\n", fa.calmSkipped);
        g_nPending = 0;
        return fa.frozen;
    }

    int Phys::Recover::FrozenEntities(int* out, int max)
    {
        int n = g_nFrozenEnt < max ? g_nFrozenEnt : max;
        for (int i = 0; i < n; ++i)
            out[i] = g_frozenEnt[i];
        return n;
    }

    static bool BannerDebounce()
    {
        static uint64_t s_lastMs = 0;
        uint64_t now = MonotonicMs();
        int deb = Cfg().report_debounce_sec;
        if (deb <= 0 || s_lastMs == 0 || (now - s_lastMs) >= (uint64_t)deb * 1000ull)
        {
            s_lastMs = now;
            return true;
        }
        return false;
    }

    static uintptr_t PhysEnvSlot()
    {
        uintptr_t slot = Sig::Get("phys.env_slot");
        return (slot && Mem::IsReadable((void*)slot, sizeof(void*))) ? slot : 0;
    }

    static void ResetForLevel()
    {
        if ((g_pluginPaused || g_giveUp) && Platform::PhysPaused() == 1)
            Platform::SetPhysPaused(0);

        Phys::Recover::Reset();
        g_nRawIvp = 0;
        g_nRepin = 0;
        g_giveUp = false;
        g_giveUpEnt = -1;
        g_recWindowStart = 0;
        g_recWindowCount = 0;
        g_pluginPaused = false;
        g_modeForced = false;
        g_hookLagged = false;
    }

    static uintptr_t g_envSeen = 0;

    void Phys::Recover::PollGameThread()
    {
        PhysFrameStart();
        if (Cfg().frame_profile)
            Phys::Frame::Install();

        uintptr_t slot = PhysEnvSlot();
        if (slot)
        {
            uintptr_t env = *(uintptr_t*)slot;
            if (env != g_envSeen)
            {
                bool held = g_nPending || g_nFrozen || g_nRawIvp || g_giveUp || g_pluginPaused;
                ResetForLevel();
                g_envSeen = env;
                if (held)
                    Log::Debug("[CC-PHYS] physenv changed (0x%lx), dropped the previous level's offender state.\n", (unsigned long)env);
            }
            if (!env)
                return;
        }

        if (Cfg().phys_hook)
            Phys::Bind::Install();
        Phys::Patch::RefreshToggles();

        // undo the drain-loop escape from mode=1
        if (g_modeForced)
        {
            int* mode = EventLoopMode();
            if (mode)
                *mode = 0;
            g_modeForced = false;
        }

        // cc_physhook prevented a hang and collected the offenders.
        if (g_hookLagged)
        {
            g_hookLagged = false;
            PromoteRawOffenders();

            bool b_BannerDebounce = BannerDebounce();
            uint64_t tickMs = Phys::Bind::LastLagTickMs();
            int frozen = 0;
            if (g_nPending > 0)
            {
                frozen = Phys::Recover::FreezeQueued();
                if (frozen > 0)
                {
                    if (g_nFrozenEnt > 0)
                    {
                        Recovery::NotePhysResolve(g_frozenEnt, g_nFrozenEnt, NULL, tickMs);
                        g_nFrozenEnt = 0;
                    }
                    if (!b_BannerDebounce)
                        Log::F("[Crash Capture] runaway physics tick prevented after %llums, %d offender(s).\n", (unsigned long long)tickMs, frozen);
                }
            }

            if (b_BannerDebounce)
            {
                char reason[176];
                snprintf(
                    reason, sizeof(reason), "vphysics mindist tick ran %llums against a %dms budget, %d offender(s)", (unsigned long long)tickMs,
                    Cfg().phys_hook_ms, frozen);
                Report::Banner("hang - physics (vphysics)", reason, NULL);
            }
        }

        // signal-path exploding set, promote the repeat offenders.
        if (g_nRawIvp > 0)
        {
            int added = PromoteRawOffenders();
            if (added)
                Log::F(
                    "[Crash Capture] phys recover: queued %d exploding object(s) from the saturated queue's mindists (total pending=%d).\n", added,
                    g_nPending);
        }

        if (g_nPending > 0)
        {
            if (Phys::Recover::FreezeQueued() == 0 && g_pluginPaused)
            {
                g_pluginPaused = false; // pause stays ON, simply stop managing it
                Log::F("[Crash Capture] phys recover: no offender to act on, leaving physics paused.\n");
                return;
            }
        }

        if (g_giveUp)
        {
            g_nPending = 0;
            if (g_pluginPaused)
            {
                Platform::SetPhysPaused(1);
                g_pluginPaused = false; // pause is now permanent, stop managing it, physenv.SetPhysicsPaused can undo this.
                if (g_giveUpEnt == -2)
                    Log::Notice(
                        "[Crash Capture] phys recover: still re-saturating after %d recoveries "
                        "in %llums, giving up targeted recovery, physics left paused.\n",
                        kRecWindowMax, (unsigned long long)kRecWindowMs);
                else
                    Log::Notice(
                        "[Crash Capture] phys recover: entity %d still hanging after %d recovery "
                        "attempts, giving up targeted recovery, physics left paused.\n",
                        g_giveUpEnt, kMaxRepins);
            }
            return;
        }

        if (g_pluginPaused && g_nPending == 0)
        {
            Platform::SetPhysPaused(0);
            g_pluginPaused = false;
            Log::F("[Crash Capture] phys recover: physics unpaused%s.\n", Cfg().phys_pin ? " (offenders frozen)" : "");
        }
    }

    void Phys::Recover::Reset()
    {
        g_nPending = g_nFrozen = g_nFrozenEnt = 0;
        g_physResumeCount = 0;
    }

    // --------- resume out of the stuck/faulting tick ---
    struct ResumeTarget
    {
        bool foundPhys;
        bool have;
        uintptr_t ip, sp;
    #if defined(CC_X64)
        uintptr_t rbx, rbp, r12, r13, r14, r15;
    #else
        uintptr_t ebx, ebp, esi, edi;
    #endif
    };

    // PhysFrame's start + its module bounds, so the resume can skip a PhysFrame detour
    static void* g_physFrameStart = NULL;
    static uintptr_t g_physModBase = 0, g_physModEnd = 0;

    static void* PhysFrameStart()
    {
        if (!g_physFrameStart)
        {
            uintptr_t code = Sig::Get("phys.frame_code");
            if (code)
            {
                g_physFrameStart = _Unwind_FindEnclosingFunction((void*)code);
                Modules::Refresh();
                const CCModule* m = g_physFrameStart ? Modules::Find((uintptr_t)g_physFrameStart) : NULL;
                if (m)
                {
                    g_physModBase = m->base;
                    g_physModEnd = m->base + m->size;
                }
            }
        }
        return g_physFrameStart;
    }

    // walk up to the first frame back in PhysFrame's module and capture it -- resume
    // returns "as if PhysFrame returned", skipping any detour. Bounds-matched via
    // .eh_frame (works stripped/x64). Physics is paused first, so a later call early-outs.
    static _Unwind_Reason_Code ResumeCb(struct _Unwind_Context* ctx, void* arg)
    {
        ResumeTarget* t = (ResumeTarget*)arg;
        uintptr_t pc = (uintptr_t)_Unwind_GetIP(ctx);
        if (!pc)
            return _URC_NO_REASON;

        if (t->foundPhys)
        {
            if (pc < g_physModBase || pc >= g_physModEnd)
                return _URC_NO_REASON; // still in the hook/vphysics
            t->ip = pc;
            t->sp = (uintptr_t)_Unwind_GetCFA(ctx);
    #if defined(CC_X64)
            t->rbx = (uintptr_t)_Unwind_GetGR(ctx, 3);
            t->rbp = (uintptr_t)_Unwind_GetGR(ctx, 6);
            t->r12 = (uintptr_t)_Unwind_GetGR(ctx, 12);
            t->r13 = (uintptr_t)_Unwind_GetGR(ctx, 13);
            t->r14 = (uintptr_t)_Unwind_GetGR(ctx, 14);
            t->r15 = (uintptr_t)_Unwind_GetGR(ctx, 15);
    #else
            t->ebx = (uintptr_t)_Unwind_GetGR(ctx, 3);
            t->ebp = (uintptr_t)_Unwind_GetGR(ctx, 5);
            t->esi = (uintptr_t)_Unwind_GetGR(ctx, 6);
            t->edi = (uintptr_t)_Unwind_GetGR(ctx, 7);
    #endif
            t->have = true;
            return _URC_END_OF_STACK;
        }
        if (g_physFrameStart && _Unwind_FindEnclosingFunction((void*)pc) == g_physFrameStart)
            t->foundPhys = true;
        return _URC_NO_REASON;
    }

    static void DoResumeWalk(void* arg)
    {
        _Unwind_Backtrace(ResumeCb, arg);
    }

    static void ResumeOut(void* ucontext, const ResumeTarget* t)
    {
        ucontext_t* uc = (ucontext_t*)ucontext;
        greg_t* g = uc->uc_mcontext.gregs;
    #if defined(CC_X64)
        g[REG_RIP] = (greg_t)t->ip;
        g[REG_RSP] = (greg_t)t->sp;
        g[REG_RBX] = (greg_t)t->rbx;
        g[REG_RBP] = (greg_t)t->rbp;
        g[REG_R12] = (greg_t)t->r12;
        g[REG_R13] = (greg_t)t->r13;
        g[REG_R14] = (greg_t)t->r14;
        g[REG_R15] = (greg_t)t->r15;
        g[REG_RAX] = 0; // physics call "return value" - unknown
    #else
        g[REG_EIP] = (greg_t)t->ip;
        g[REG_ESP] = (greg_t)t->sp;
        g[REG_EBX] = (greg_t)t->ebx;
        g[REG_EBP] = (greg_t)t->ebp;
        g[REG_ESI] = (greg_t)t->esi;
        g[REG_EDI] = (greg_t)t->edi;
        g[REG_EAX] = 0;
    #endif
    }

    // undo the two mid-tick states the resume-out skips.
    static void RestorePhysEnvState()
    {
        if (kEnvInSim)
        {
            uintptr_t slot = Sig::Get("phys.env_slot"); // &physenv
            if (slot && Mem::IsReadable((void*)slot, sizeof(void*)))
            {
                uintptr_t env = *(uintptr_t*)slot;
                if (env && Mem::IsReadable((void*)(env + kEnvInSim), 1))
                    *(unsigned char*)(env + kEnvInSim) = 0; // clear m_inSimulation
            }
        }
        uintptr_t sem = Sig::Get("phys.remove_sem"); // &s_RemoveImmediateSemaphore
        if (sem && Mem::IsReadable((void*)sem, sizeof(int)))
        {
            int* s = (int*)sem;
            if (*s > 0)
                --*s; // balance PhysFrame's unmatched UTIL_DisableRemoveImmediate
        }
    }

    static bool ResumeOutToPhysFrame(void* ucontext)
    {
        PhysFrameStart();
        ResumeTarget t;
        memset(&t, 0, sizeof(t));
        RunProtectedQuiet(DoResumeWalk, &t);
        if (!t.have)
            return false;
        Platform::SetPhysPaused(1);
        RestorePhysEnvState();
        ResumeOut(ucontext, &t);
        return true;
    }

    static bool InDrainLoop(uintptr_t pc)
    {
        uintptr_t ste = Sig::Get("hook.simulate_time_events");
        if (!ste || !pc)
            return true; // unknown -> keep the safe mode=1 escape
        void* steFn = _Unwind_FindEnclosingFunction((void*)ste);
        void* pcFn = _Unwind_FindEnclosingFunction((void*)pc);
        if (!steFn || !pcFn)
            return true; // can't resolve -> keep the safe escape
        return pcFn == steFn;
    }

    bool Phys::Recover::ResumeFromFault(int sig, void* ucontext)
    {
        if (sig != SIGSEGV && sig != SIGBUS && sig != SIGFPE && sig != SIGILL)
            return false;
        if (!ucontext)
            return false;

        if (!Cfg().phys_resume)
        {
            Log::Debug(
                "[CC-PHYS] physics fault, but phys_resume=0 -- not resuming "
                "(set CRASHCAPTURE_PHYS_RESUME=1 to recover these).\n");
            return false;
        }
        if (g_physResumeCount >= kMaxPhysResume)
            return false;
        if (!PhysPausedSlot())
            return false;

        if (!ResumeOutToPhysFrame(ucontext))
            return false;

        ++g_physResumeCount;
        Log::F("[Crash Capture] physics fault recovered: resumed Host_RunFrame (resume #%u; physics paused).\n", g_physResumeCount);
        Log::Flush();
        Recovery::NotePhysResume("physics", Log::Path());
        return true;
    }

    int Phys::Recover::ResumeFromHang(void* ucontext, bool forceResume)
    {
        if (!Cfg().phys_recover || !ucontext)
            return PHYS_NORESUME;
        if (g_physResumeCount >= kMaxPhysResume)
            return PHYS_NORESUME;

        // rate-based backstop
        {
            uint64_t now = MonotonicMs();
            if (now - g_recWindowStart > kRecWindowMs)
            {
                g_recWindowStart = now;
                g_recWindowCount = 1;
            }
            else if (++g_recWindowCount >= kRecWindowMax)
            {
                g_giveUp = true;
                g_giveUpEnt = -2;
            }
        }

        // mark an offender from the stuck stack (interrupt context: reads only).
        ucontext_t* uc = (ucontext_t*)ucontext;
        greg_t* g = uc->uc_mcontext.gregs;
    #if defined(CC_X64)
        uintptr_t sp = (uintptr_t)g[REG_RSP];
        uintptr_t pc = (uintptr_t)g[REG_RIP];
    #else
        uintptr_t sp = (uintptr_t)g[REG_ESP];
        uintptr_t pc = (uintptr_t)g[REG_EIP];
    #endif

        // log where the thread is stuck (module+offset, load-base relative -> pastes straight into a disassembler) so a new hang variant is
        // diagnosable.
        {
            void* fn = _Unwind_FindEnclosingFunction((void*)pc);
            const CCModule* pm = Modules::Find(pc);
            const CCModule* fm = fn ? Modules::Find((uintptr_t)fn) : NULL;
            Log::Debug(
                "[CC-PHYS]   stuck PC=0x%lx (%s+0x%lx), enclosing fn=%s+0x%lx\n", (unsigned long)pc, pm ? pm->name : "?",
                (unsigned long)(pm ? pc - pm->loadbase : 0UL), fm ? fm->name : "?", (unsigned long)((fm && fn) ? (uintptr_t)fn - fm->loadbase : 0UL));
        }

        // resolve physenv's time-event queue (its min_hash) so we can read the offenders off it.
        uintptr_t mh = 0;
        bool haveMh = MinListStats(NULL, NULL, &mh);
        static const uintptr_t kStackWindow = 0x20000; // 128 KiB above SP

        if (!haveMh || !mh)
        {
            // no queue to blame anyone from, have to use a wide stack scan...
            Phys::Recover::MarkOffender(sp, sp + kStackWindow);
            Log::Debug("[CC-PHYS] ResumeFromHang: could not resolve min_hash, cannot scan/escape.\n");
            return PHYS_NORESUME;
        }

        g_nRawIvp = 0; // ScanMinListInner refills this with the exploding set from the mindists
        ScanListArgs la;
        la.mh = mh;
        la.count = 0;
        la.events = 0;
        la.objs = 0;
        RunProtectedQuiet(ScanMinListInner, &la);
        Log::Debug(
            "[CC-PHYS] ResumeFromHang: queue scan walked %d of %u scheduled event(s), "
            "%d candidate object(s).\n",
            la.events, la.count, la.objs);

        // stack sweep is only as a last resort, since it can get phys objects not related.
        if (g_nRawIvp == 0)
            Phys::Recover::MarkOffender(sp, sp + kStackWindow);

        int* mode = EventLoopMode();
        if (mode)
        {
            *mode = 1;
            g_modeForced = true;
        } // drain loop exits after the cascade

        // the mode=1 escape only rescues a drain-loop hang; a tick stuck inside one
        // PSI event never re-checks it, so force a resume out to PhysFrame instead.
        if (forceResume || !InDrainLoop(pc))
        {
            if (ResumeOutToPhysFrame(ucontext))
            {
                ++g_physResumeCount;
                Log::F(
                    "[Crash Capture] physics hang recovered: resumed Host_RunFrame "
                    "(escape #%u; physics paused).\n",
                    g_physResumeCount);
                Log::Flush();
                return PHYS_RESUMED;
            }
        }

        // pause the next PhysFrame until offenders are frozen.
        Platform::SetPhysPaused(1);
        g_pluginPaused = true;

        ++g_physResumeCount;
        Log::Debug(
            "[CC-PHYS] ResumeFromHang: mode=1, returning to finish the tick "
            "(escape #%u; %d raw / %d pending offender(s); mh=0x%lx; mode@%p).\n",
            g_physResumeCount, g_nRawIvp, g_nPending, (unsigned long)mh, (void*)mode);
        return PHYS_RESUMED;
    }

    // --------- physframe timing ---

    static inline uint64_t FrameNowNs()
    {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
    }

    typedef void (*Fn_physframe)(float);
    static Fn_physframe o_physframe = 0;
    static void* g_physFrameHookTarget = 0;
    static bool g_physFrameHooked = false;
    static uint64_t g_physInFlightNs = 0;
    static double g_frameMs = 0;
    static double g_lastFrameMs = 0;
    static double g_avgMs = 0;
    static uint64_t g_avgFrames = 0;
    static uint64_t g_frameTicks = 0;
    static uint64_t g_lastFrameTicks = 0;
    static uint64_t g_physTicks = 0;

    static void h_physframe(float time)
    {
        uint64_t entry = FrameNowNs();
        g_physInFlightNs = entry;
        ++g_frameTicks;
        o_physframe(time);
        g_physInFlightNs = 0;
        uint64_t exit = FrameNowNs();
        g_frameMs += (double)(exit - entry) / 1e6;
        ++g_physTicks;
    }

    void Phys::Frame::EndFrame()
    {
        g_lastFrameMs = g_frameMs;
        g_lastFrameTicks = g_frameTicks;
        if (g_frameTicks)
        {
            g_avgMs = g_avgFrames ? g_avgMs * 0.95 + g_frameMs * 0.05 : g_frameMs;
            ++g_avgFrames;
        }
        g_frameMs = 0;
        g_frameTicks = 0;
    }

    void Phys::Frame::Install()
    {
        if (!Cfg().frame_profile)
            return;
        if (!g_physFrameHooked)
        {
            void* start = PhysFrameStart();
            if (start && Hook::Install(start, (void*)h_physframe, (void**)&o_physframe))
            {
                g_physFrameHookTarget = start;
                g_physFrameHooked = true;
                Log::Debug("[CC-PHYS] physframe timing hooked @ %p\n", start);
            }
        }
    }

    void Phys::Frame::Uninstall()
    {
        if (g_physFrameHooked && g_physFrameHookTarget)
            Hook::Uninstall(g_physFrameHookTarget);
        g_physFrameHookTarget = 0;
        o_physframe = 0;
        g_physFrameHooked = false;
        g_physInFlightNs = 0;
        g_frameMs = 0;
        g_lastFrameMs = 0;
        g_frameTicks = 0;
        g_lastFrameTicks = 0;
    }

    bool Phys::Frame::Active()
    {
        return g_physFrameHooked;
    }

    bool Phys::Frame::Stats(Timing* out)
    {
        if (!g_physFrameHooked || !g_physTicks)
            return false;
        if (out)
        {
            if (g_physInFlightNs)
            {
                out->ms = g_frameMs + (double)(FrameNowNs() - g_physInFlightNs) / 1e6;
            }
            else
            {
                out->ms = g_lastFrameMs;
            }
            out->avg_ms = g_avgMs;
            out->ticks = g_physTicks;
            out->frame_ticks = g_lastFrameTicks;
        }
        return true;
    }
} // namespace CrashCapture

#else

namespace CrashCapture
{
    namespace Phys
    {
        namespace Frame
        {
            void Install()
            {
            }

            void Uninstall()
            {
            }

            void EndFrame()
            {
            }

            bool Active()
            {
                return false;
            }

            bool Stats(Timing* out)
            {
                (void)out;
                return false;
            }
        } // namespace Frame
    } // namespace Phys
} // namespace CrashCapture

#endif
