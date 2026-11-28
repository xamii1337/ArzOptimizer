#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cpuid.h>
#include <immintrin.h>
#include <stdint.h>
#include <string.h>

// GTA SA 1.0 US globals
static volatile int32_t* const   g_GameState    = (volatile int32_t*)0x00C8D4C0;
static void* volatile* const     g_RwD3D9Device = (void* volatile*)0x00C97C28;
static volatile uintptr_t* const g_RwEngineInst = (volatile uintptr_t*)0x00C97B24;
static volatile int32_t* const   g_MatOff       = (volatile int32_t*)0x00C979BC;
static volatile int32_t* const   g_VecOff       = (volatile int32_t*)0x00C97934;

// =========================================================================
// Runtime CPUID Feature Detection (AVX2 + FMA3 + BMI1 + OS XSAVE)
// =========================================================================
static bool HasAvx2FmaBmi() {
    uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (!__get_cpuid(1, &eax, &ebx, &ecx, &edx)) return false;

    // Bit 27: OSXSAVE, Bit 28: AVX, Bit 12: FMA
    constexpr uint32_t kLeaf1Mask = (1u << 27) | (1u << 28) | (1u << 12);
    if ((ecx & kLeaf1Mask) != kLeaf1Mask) return false;

    uint32_t xcr0Lo = 0, xcr0Hi = 0;
    __asm__ __volatile__(".byte 0x0f, 0x01, 0xd0" : "=a"(xcr0Lo), "=d"(xcr0Hi) : "c"(0));
    if ((xcr0Lo & 0x6u) != 0x6u) return false;

    if (!__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) return false;

    // Bit 5: AVX2, Bit 3: BMI1
    constexpr uint32_t kLeaf7Mask = (1u << 5) | (1u << 3);
    return (ebx & kLeaf7Mask) == kLeaf7Mask;
}

// =========================================================================
// Atomic 8-byte Inline Hook Helper
// =========================================================================
static bool AtomicWriteJmp5(uintptr_t site, void* targetFn) {
    DWORD oldProt = 0;
    if (!VirtualProtect((void*)site, 8, PAGE_EXECUTE_READWRITE, &oldProt)) return false;

    uint8_t patch[8];
    memcpy(patch, (const void*)site, 8);
    patch[0] = 0xE9;
    int32_t rel = (int32_t)((intptr_t)(uintptr_t)targetFn - ((intptr_t)site + 5));
    memcpy(patch + 1, &rel, 4);

    int64_t val = 0;
    memcpy(&val, patch, 8);
    InterlockedExchange64((volatile LONG64*)site, val);

    DWORD dummy = 0;
    VirtualProtect((void*)site, 8, oldProt, &dummy);
    FlushInstructionCache(GetCurrentProcess(), (void*)site, 8);
    return true;
}

static bool InstallInlineJmpHook(uintptr_t site, uint8_t expectedByte, void* targetFn) {
    if (*(const uint8_t*)site != expectedByte) return false;
    return AtomicWriteJmp5(site, targetFn);
}

// =========================================================================
// Lock-Free Native TEB TLS SJLJ Accelerator with x86-32 JIT Stubs (In-RAM)
// Supports multiple MinGW GCC SJLJ modules (vorbisFile.dll + crashlog.dll)
// =========================================================================
typedef void* (__cdecl* PthreadGetSpecFn)(uint32_t key);
typedef int   (__cdecl* PthreadSetSpecFn)(uint32_t key, void* val);
typedef void  (__cdecl* VoidFn)();

struct MingwSjLjCtx {
    const char*      dllName;
    const char*      altDllName;
    uintptr_t        rvaGet;
    uintptr_t        rvaSet;
    uintptr_t        rvaReg;
    uintptr_t        rvaUnr;
    uintptr_t        rvaUseFcKey;
    uintptr_t        rvaFcKey;
    uint8_t          initMask;
    VoidFn           migrateFn;

    DWORD            valSlot;
    bool             useDirectTeb;
    uint32_t         fcKey;
    PthreadGetSpecFn origGetSpec;
    PthreadSetSpecFn origSetSpec;
};

static DWORD    g_sharedInitSlot = TLS_OUT_OF_INDEXES;
static uint8_t* g_jitMem         = nullptr;
static size_t   g_jitUsed        = 0;

static void __cdecl MigrateVorbisThread();
static void __cdecl MigrateCrashlogThread();

static MingwSjLjCtx g_vorbisCtx = {
    "vorbisFile.dll", "vorbisfile.dll",
    0x00034390u, 0x00034420u, 0x0001CEA0u, 0x0001CF30u,
    0x005E59D0u, 0x0326C148u, 0x01u, &MigrateVorbisThread,
    TLS_OUT_OF_INDEXES, false, 0, nullptr, nullptr
};

static MingwSjLjCtx g_crashlogCtx = {
    "crashlog.dll", "crashlog.DLL",
    0x0001ED10u, 0x0001EDA0u, 0x0000BB30u, 0x0000BBC0u,
    0x0010E010u, 0x00136060u, 0x02u, &MigrateCrashlogThread,
    TLS_OUT_OF_INDEXES, false, 0, nullptr, nullptr
};

static inline DWORD GetTid32() {
    DWORD tid;
    __asm__ __volatile__("movl %%fs:0x24, %0" : "=r"(tid));
    return tid;
}

static inline uintptr_t GetTeb32() {
    uintptr_t teb;
    __asm__ __volatile__("movl %%fs:0x18, %0" : "=r"(teb));
    return teb;
}

static inline void* ReadApiTls(DWORD slot) {
    DWORD err = GetLastError();
    void* v = TlsGetValue(slot);
    SetLastError(err);
    return v;
}

static inline void WriteApiTls(DWORD slot, void* val) {
    DWORD err = GetLastError();
    TlsSetValue(slot, val);
    SetLastError(err);
}

static void __attribute__((noinline)) MigrateThreadCtx(MingwSjLjCtx* ctx) {
    DWORD err = GetLastError();
    void* existing = ctx->origGetSpec(ctx->fcKey);
    if (ctx->useDirectTeb) {
        uintptr_t teb = GetTeb32();
        *(void**)(teb + 0x0E10u + ctx->valSlot * 4u) = existing;
        uintptr_t cur = (uintptr_t)(*(void**)(teb + 0x0E10u + g_sharedInitSlot * 4u));
        *(void**)(teb + 0x0E10u + g_sharedInitSlot * 4u) = (void*)(cur | (uintptr_t)ctx->initMask);
    } else {
        TlsSetValue(ctx->valSlot, existing);
        uintptr_t cur = (uintptr_t)TlsGetValue(g_sharedInitSlot);
        TlsSetValue(g_sharedInitSlot, (void*)(cur | (uintptr_t)ctx->initMask));
    }
    SetLastError(err);
}

static void __cdecl __attribute__((noinline)) MigrateVorbisThread() {
    MigrateThreadCtx(&g_vorbisCtx);
}

static void __cdecl __attribute__((noinline)) MigrateCrashlogThread() {
    MigrateThreadCtx(&g_crashlogCtx);
}

// API fallback wrappers (only used if TLS slots >= 64)
static void* ApiGetSpec(MingwSjLjCtx* ctx, uint32_t key) {
    if (key == ctx->fcKey) {
        if (((uintptr_t)ReadApiTls(g_sharedInitSlot) & ctx->initMask) == 0) {
            MigrateThreadCtx(ctx);
        }
        return ReadApiTls(ctx->valSlot);
    }
    return ctx->origGetSpec(key);
}
static int ApiSetSpec(MingwSjLjCtx* ctx, uint32_t key, void* val) {
    if (key == ctx->fcKey) {
        if (((uintptr_t)ReadApiTls(g_sharedInitSlot) & ctx->initMask) == 0) {
            MigrateThreadCtx(ctx);
        }
        WriteApiTls(ctx->valSlot, val);
        return 0;
    }
    return ctx->origSetSpec(key, val);
}
static void ApiReg(MingwSjLjCtx* ctx, void** fc) {
    if (((uintptr_t)ReadApiTls(g_sharedInitSlot) & ctx->initMask) == 0) {
        MigrateThreadCtx(ctx);
    }
    fc[0] = ReadApiTls(ctx->valSlot);
    WriteApiTls(ctx->valSlot, fc);
}
static void ApiUnr(MingwSjLjCtx* ctx, void** fc) {
    if (((uintptr_t)ReadApiTls(g_sharedInitSlot) & ctx->initMask) == 0) {
        MigrateThreadCtx(ctx);
    }
    WriteApiTls(ctx->valSlot, fc[0]);
}

static void* __cdecl Fallback_Vorbis_Get(uint32_t k)         { return ApiGetSpec(&g_vorbisCtx, k); }
static int   __cdecl Fallback_Vorbis_Set(uint32_t k, void* v){ return ApiSetSpec(&g_vorbisCtx, k, v); }
static void  __cdecl Fallback_Vorbis_Reg(void** fc)          { ApiReg(&g_vorbisCtx, fc); }
static void  __cdecl Fallback_Vorbis_Unr(void** fc)          { ApiUnr(&g_vorbisCtx, fc); }

static void* __cdecl Fallback_Crash_Get(uint32_t k)          { return ApiGetSpec(&g_crashlogCtx, k); }
static int   __cdecl Fallback_Crash_Set(uint32_t k, void* v) { return ApiSetSpec(&g_crashlogCtx, k, v); }
static void  __cdecl Fallback_Crash_Reg(void** fc)           { ApiReg(&g_crashlogCtx, fc); }
static void  __cdecl Fallback_Crash_Unr(void** fc)           { ApiUnr(&g_crashlogCtx, fc); }

// Tiny x86-32 JIT emitter helpers
static uint8_t* AllocJit(size_t bytes) {
    size_t aligned = (g_jitUsed + 15u) & ~15u;
    if (!g_jitMem || aligned + bytes > 4096u) return nullptr;
    uint8_t* p = g_jitMem + aligned;
    g_jitUsed = aligned + bytes;
    return p;
}

static void EmitU8(uint8_t*& p, uint8_t v)   { *p++ = v; }
static void EmitU32(uint8_t*& p, uint32_t v) { memcpy(p, &v, 4); p += 4; }
static void EmitRel32(uint8_t*& p, const void* target) {
    int32_t rel = (int32_t)((intptr_t)(uintptr_t)target - ((intptr_t)(uintptr_t)p + 4));
    memcpy(p, &rel, 4);
    p += 4;
}

static void* EmitTrampoline7(uintptr_t origAddr) {
    uint8_t* start = AllocJit(16);
    if (!start) return nullptr;
    uint8_t* p = start;
    memcpy(p, (const void*)origAddr, 7);
    p += 7;
    EmitU8(p, 0xE9);
    EmitRel32(p, (const void*)(origAddr + 7));
    return start;
}

static void* EmitSjLjRegStub(uint32_t initOff, uint8_t initMask, uint32_t valOff, VoidFn migrateFn) {
    uint8_t* start = AllocJit(48);
    if (!start) return nullptr;
    uint8_t* p = start;
    EmitU8(p, 0x64); EmitU8(p, 0xF6); EmitU8(p, 0x05); EmitU32(p, initOff); EmitU8(p, initMask);
    EmitU8(p, 0x74); uint8_t* jzDisp = p++;
    uint8_t* fastBody = p;
    EmitU8(p, 0x8B); EmitU8(p, 0x44); EmitU8(p, 0x24); EmitU8(p, 0x04);
    EmitU8(p, 0x64); EmitU8(p, 0x8B); EmitU8(p, 0x0D); EmitU32(p, valOff);
    EmitU8(p, 0x89); EmitU8(p, 0x08);
    EmitU8(p, 0x64); EmitU8(p, 0xA3); EmitU32(p, valOff);
    EmitU8(p, 0xC3);
    *jzDisp = (uint8_t)(p - (jzDisp + 1));
    EmitU8(p, 0xE8); EmitRel32(p, (const void*)migrateFn);
    EmitU8(p, 0xEB); EmitU8(p, (uint8_t)(int8_t)(fastBody - (p + 1)));
    return start;
}

static void* EmitSjLjUnregStub(uint32_t initOff, uint8_t initMask, uint32_t valOff, VoidFn migrateFn) {
    uint8_t* start = AllocJit(40);
    if (!start) return nullptr;
    uint8_t* p = start;
    EmitU8(p, 0x64); EmitU8(p, 0xF6); EmitU8(p, 0x05); EmitU32(p, initOff); EmitU8(p, initMask);
    EmitU8(p, 0x74); uint8_t* jzDisp = p++;
    uint8_t* fastBody = p;
    EmitU8(p, 0x8B); EmitU8(p, 0x44); EmitU8(p, 0x24); EmitU8(p, 0x04);
    EmitU8(p, 0x8B); EmitU8(p, 0x00);
    EmitU8(p, 0x64); EmitU8(p, 0xA3); EmitU32(p, valOff);
    EmitU8(p, 0xC3);
    *jzDisp = (uint8_t)(p - (jzDisp + 1));
    EmitU8(p, 0xE8); EmitRel32(p, (const void*)migrateFn);
    EmitU8(p, 0xEB); EmitU8(p, (uint8_t)(int8_t)(fastBody - (p + 1)));
    return start;
}

static void* EmitGetSpecStub(uint32_t fcKey, uint32_t initOff, uint8_t initMask, uint32_t valOff, VoidFn migrateFn, PthreadGetSpecFn origFn) {
    uint8_t* start = AllocJit(48);
    if (!start) return nullptr;
    uint8_t* p = start;
    EmitU8(p, 0x8B); EmitU8(p, 0x44); EmitU8(p, 0x24); EmitU8(p, 0x04);
    EmitU8(p, 0x3D); EmitU32(p, fcKey);
    EmitU8(p, 0x0F); EmitU8(p, 0x85); EmitRel32(p, (const void*)origFn);
    EmitU8(p, 0x64); EmitU8(p, 0xF6); EmitU8(p, 0x05); EmitU32(p, initOff); EmitU8(p, initMask);
    EmitU8(p, 0x74); uint8_t* jzDisp = p++;
    uint8_t* fastBody = p;
    EmitU8(p, 0x64); EmitU8(p, 0xA1); EmitU32(p, valOff);
    EmitU8(p, 0xC3);
    *jzDisp = (uint8_t)(p - (jzDisp + 1));
    EmitU8(p, 0xE8); EmitRel32(p, (const void*)migrateFn);
    EmitU8(p, 0xEB); EmitU8(p, (uint8_t)(int8_t)(fastBody - (p + 1)));
    return start;
}

static void* EmitSetSpecStub(uint32_t fcKey, uint32_t initOff, uint8_t initMask, uint32_t valOff, VoidFn migrateFn, PthreadSetSpecFn origFn) {
    uint8_t* start = AllocJit(56);
    if (!start) return nullptr;
    uint8_t* p = start;
    EmitU8(p, 0x8B); EmitU8(p, 0x44); EmitU8(p, 0x24); EmitU8(p, 0x04);
    EmitU8(p, 0x3D); EmitU32(p, fcKey);
    EmitU8(p, 0x0F); EmitU8(p, 0x85); EmitRel32(p, (const void*)origFn);
    EmitU8(p, 0x64); EmitU8(p, 0xF6); EmitU8(p, 0x05); EmitU32(p, initOff); EmitU8(p, initMask);
    EmitU8(p, 0x74); uint8_t* jzDisp = p++;
    uint8_t* fastBody = p;
    EmitU8(p, 0x8B); EmitU8(p, 0x44); EmitU8(p, 0x24); EmitU8(p, 0x08);
    EmitU8(p, 0x64); EmitU8(p, 0xA3); EmitU32(p, valOff);
    EmitU8(p, 0x31); EmitU8(p, 0xC0);
    EmitU8(p, 0xC3);
    *jzDisp = (uint8_t)(p - (jzDisp + 1));
    EmitU8(p, 0xE8); EmitRel32(p, (const void*)migrateFn);
    EmitU8(p, 0xEB); EmitU8(p, (uint8_t)(int8_t)(fastBody - (p + 1)));
    return start;
}

static bool ProbeDirectTeb(DWORD slot) {
    if (slot >= 64) return false;
    void* prev = ReadApiTls(slot);
    WriteApiTls(slot, (void*)0x13572468u);
    void* probe = *(void**)(GetTeb32() + 0x0E10u + slot * 4u);
    WriteApiTls(slot, prev);
    return (probe == (void*)0x13572468u);
}

static void InstallMingwSjLjFastPath(MingwSjLjCtx* ctx) {
    HMODULE hMod = GetModuleHandleA(ctx->dllName);
    if (!hMod && ctx->altDllName) hMod = GetModuleHandleA(ctx->altDllName);
    if (!hMod) return;

    uintptr_t vb = (uintptr_t)hMod;
    static const uint8_t kSigGet[7] = { 0x55, 0x57, 0x56, 0x53, 0x83, 0xEC, 0x1C };
    static const uint8_t kSigSet[7] = { 0x55, 0x57, 0x56, 0x53, 0x83, 0xEC, 0x2C };
    static const uint8_t kSigReg[5] = { 0x53, 0x83, 0xEC, 0x18, 0xA1 };
    static const uint8_t kSigUnr[8] = { 0x53, 0x83, 0xEC, 0x18, 0x8B, 0x44, 0x24, 0x20 };

    const uintptr_t addrGet = vb + ctx->rvaGet;
    const uintptr_t addrSet = vb + ctx->rvaSet;
    const uintptr_t addrReg = vb + ctx->rvaReg;
    const uintptr_t addrUnr = vb + ctx->rvaUnr;

    if (memcmp((const void*)addrGet, kSigGet, 7) != 0 ||
        memcmp((const void*)addrSet, kSigSet, 7) != 0 ||
        memcmp((const void*)addrReg, kSigReg, 5) != 0 ||
        memcmp((const void*)addrUnr, kSigUnr, 8) != 0) {
        return;
    }

    int32_t useFcKey = *(volatile int32_t*)(vb + ctx->rvaUseFcKey);
    if (useFcKey != 1) return;

    if (g_sharedInitSlot == TLS_OUT_OF_INDEXES) {
        g_sharedInitSlot = TlsAlloc();
    }
    ctx->valSlot = TlsAlloc();
    if (g_sharedInitSlot == TLS_OUT_OF_INDEXES || ctx->valSlot == TLS_OUT_OF_INDEXES) return;

    if (!g_jitMem) {
        g_jitMem = (uint8_t*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!g_jitMem) return;
    }

    ctx->fcKey = *(volatile uint32_t*)(vb + ctx->rvaFcKey);
    ctx->useDirectTeb = ProbeDirectTeb(g_sharedInitSlot) && ProbeDirectTeb(ctx->valSlot);

    ctx->origGetSpec = (PthreadGetSpecFn)EmitTrampoline7(addrGet);
    ctx->origSetSpec = (PthreadSetSpecFn)EmitTrampoline7(addrSet);
    if (!ctx->origGetSpec || !ctx->origSetSpec) return;

    void* fnGet = nullptr;
    void* fnSet = nullptr;
    void* fnReg = nullptr;
    void* fnUnr = nullptr;

    if (ctx->useDirectTeb) {
        uint32_t initOff = 0x0E10u + g_sharedInitSlot * 4u;
        uint32_t valOff  = 0x0E10u + ctx->valSlot * 4u;
        fnGet = EmitGetSpecStub(ctx->fcKey, initOff, ctx->initMask, valOff, ctx->migrateFn, ctx->origGetSpec);
        fnSet = EmitSetSpecStub(ctx->fcKey, initOff, ctx->initMask, valOff, ctx->migrateFn, ctx->origSetSpec);
        fnReg = EmitSjLjRegStub(initOff, ctx->initMask, valOff, ctx->migrateFn);
        fnUnr = EmitSjLjUnregStub(initOff, ctx->initMask, valOff, ctx->migrateFn);
    } else if (ctx == &g_vorbisCtx) {
        fnGet = (void*)&Fallback_Vorbis_Get;
        fnSet = (void*)&Fallback_Vorbis_Set;
        fnReg = (void*)&Fallback_Vorbis_Reg;
        fnUnr = (void*)&Fallback_Vorbis_Unr;
    } else {
        fnGet = (void*)&Fallback_Crash_Get;
        fnSet = (void*)&Fallback_Crash_Set;
        fnReg = (void*)&Fallback_Crash_Reg;
        fnUnr = (void*)&Fallback_Crash_Unr;
    }

    if (!fnGet || !fnSet || !fnReg || !fnUnr) return;

    FlushInstructionCache(GetCurrentProcess(), g_jitMem, 4096);

    AtomicWriteJmp5(addrGet, fnGet);
    AtomicWriteJmp5(addrSet, fnSet);
    AtomicWriteJmp5(addrReg, fnReg);
    AtomicWriteJmp5(addrUnr, fnUnr);
}

// =========================================================================
// SA-MP Object Pool O(1) Self-Validating Cache + SSE2/AVX2 Null-Skip
// =========================================================================
struct SampCacheEntry {
    void*   pool;
    void*   gtaPtr;
    int32_t id;
};

static SampCacheEntry g_sampCache[2048] = {};

static inline __attribute__((always_inline)) void* ScanSampPool_Tail(
    void* const* entries, void* gtaPtr, int32_t i, int32_t maxId, int32_t* outId
) {
    for (; i <= maxId; i++) {
        void* e = entries[i];
        if (e && *(void* const*)((uintptr_t)e + 0x40u) == gtaPtr) {
            *outId = i;
            return e;
        }
    }
    *outId = 0xFFFF;
    return nullptr;
}

static inline __attribute__((always_inline, target("avx2,fma,bmi"))) void* ScanSampPool_AVX2(
    const void* pool, void* gtaPtr, int32_t maxId, int32_t* outId
) {
    void* const* entries = (void* const*)((uintptr_t)pool + 0xFA4u);
    const __m256i vZero = _mm256_setzero_si256();

    int32_t i = 1;
    for (; i + 7 <= maxId; i += 8) {
        __m256i v = _mm256_loadu_si256((const __m256i*)(entries + i));
        __m256i eq = _mm256_cmpeq_epi32(v, vZero);
        uint32_t nonNullMask = (~(uint32_t)_mm256_movemask_ps(_mm256_castsi256_ps(eq))) & 0xFFu;
        while (nonNullMask) {
            int lane = __builtin_ctz(nonNullMask);
            nonNullMask &= (nonNullMask - 1u);
            int32_t id = i + lane;
            void* e = entries[id];
            if (*(void* const*)((uintptr_t)e + 0x40u) == gtaPtr) {
                *outId = id;
                return e;
            }
        }
    }
    return ScanSampPool_Tail(entries, gtaPtr, i, maxId, outId);
}

static inline __attribute__((always_inline)) void* ScanSampPool_SSE2(
    const void* pool, void* gtaPtr, int32_t maxId, int32_t* outId
) {
    void* const* entries = (void* const*)((uintptr_t)pool + 0xFA4u);
    const __m128i vZero = _mm_setzero_si128();

    int32_t i = 1;
    for (; i + 3 <= maxId; i += 4) {
        __m128i v = _mm_loadu_si128((const __m128i*)(entries + i));
        __m128i eq = _mm_cmpeq_epi32(v, vZero);
        uint32_t nonNullMask = (~(uint32_t)_mm_movemask_ps(_mm_castsi128_ps(eq))) & 0xFu;
        while (nonNullMask) {
            int lane = __builtin_ctz(nonNullMask);
            nonNullMask &= (nonNullMask - 1u);
            int32_t id = i + lane;
            void* e = entries[id];
            if (*(void* const*)((uintptr_t)e + 0x40u) == gtaPtr) {
                *outId = id;
                return e;
            }
        }
    }
    return ScanSampPool_Tail(entries, gtaPtr, i, maxId, outId);
}

static void* __attribute__((thiscall, target("avx2,fma,bmi"))) Fast_SampFindObjByGtaPtr_AVX2(void* pool, void* gtaPtr) {
    if (!pool || !gtaPtr) return nullptr;
    int32_t maxId = *(const int32_t*)pool;
    if (maxId < 1) return nullptr;

    void* const* entries = (void* const*)((uintptr_t)pool + 0xFA4u);
    uint32_t slot = (((uint32_t)(uintptr_t)gtaPtr >> 4) * 2654435761u) & 2047u;
    SampCacheEntry& ce = g_sampCache[slot];

    if (ce.gtaPtr == gtaPtr && ce.pool == pool && ce.id >= 1 && ce.id <= maxId) {
        void* e = entries[ce.id];
        if (e && *(void* const*)((uintptr_t)e + 0x40u) == gtaPtr) {
            return e;
        }
    }

    int32_t foundId = 0xFFFF;
    void* found = ScanSampPool_AVX2(pool, gtaPtr, maxId, &foundId);
    if (found) {
        ce.pool   = pool;
        ce.gtaPtr = gtaPtr;
        ce.id     = foundId;
    }
    return found;
}

static uint32_t __attribute__((thiscall, target("avx2,fma,bmi"))) Fast_SampFindIdByGtaPtr_AVX2(void* pool, void* gtaPtr) {
    if (!pool || !gtaPtr) return 0xFFFFu;
    int32_t maxId = *(const int32_t*)pool;
    if (maxId < 1) return 0xFFFFu;

    void* const* entries = (void* const*)((uintptr_t)pool + 0xFA4u);
    uint32_t slot = (((uint32_t)(uintptr_t)gtaPtr >> 4) * 2654435761u) & 2047u;
    SampCacheEntry& ce = g_sampCache[slot];

    if (ce.gtaPtr == gtaPtr && ce.pool == pool && ce.id >= 1 && ce.id <= maxId) {
        void* e = entries[ce.id];
        if (e && *(void* const*)((uintptr_t)e + 0x40u) == gtaPtr) {
            return (uint32_t)ce.id;
        }
    }

    int32_t foundId = 0xFFFF;
    void* found = ScanSampPool_AVX2(pool, gtaPtr, maxId, &foundId);
    if (found) {
        ce.pool   = pool;
        ce.gtaPtr = gtaPtr;
        ce.id     = foundId;
    }
    return (uint32_t)foundId;
}

static void* __attribute__((thiscall)) Fast_SampFindObjByGtaPtr_SSE2(void* pool, void* gtaPtr) {
    if (!pool || !gtaPtr) return nullptr;
    int32_t maxId = *(const int32_t*)pool;
    if (maxId < 1) return nullptr;

    void* const* entries = (void* const*)((uintptr_t)pool + 0xFA4u);
    uint32_t slot = (((uint32_t)(uintptr_t)gtaPtr >> 4) * 2654435761u) & 2047u;
    SampCacheEntry& ce = g_sampCache[slot];

    if (ce.gtaPtr == gtaPtr && ce.pool == pool && ce.id >= 1 && ce.id <= maxId) {
        void* e = entries[ce.id];
        if (e && *(void* const*)((uintptr_t)e + 0x40u) == gtaPtr) {
            return e;
        }
    }

    int32_t foundId = 0xFFFF;
    void* found = ScanSampPool_SSE2(pool, gtaPtr, maxId, &foundId);
    if (found) {
        ce.pool   = pool;
        ce.gtaPtr = gtaPtr;
        ce.id     = foundId;
    }
    return found;
}

static uint32_t __attribute__((thiscall)) Fast_SampFindIdByGtaPtr_SSE2(void* pool, void* gtaPtr) {
    if (!pool || !gtaPtr) return 0xFFFFu;
    int32_t maxId = *(const int32_t*)pool;
    if (maxId < 1) return 0xFFFFu;

    void* const* entries = (void* const*)((uintptr_t)pool + 0xFA4u);
    uint32_t slot = (((uint32_t)(uintptr_t)gtaPtr >> 4) * 2654435761u) & 2047u;
    SampCacheEntry& ce = g_sampCache[slot];

    if (ce.gtaPtr == gtaPtr && ce.pool == pool && ce.id >= 1 && ce.id <= maxId) {
        void* e = entries[ce.id];
        if (e && *(void* const*)((uintptr_t)e + 0x40u) == gtaPtr) {
            return (uint32_t)ce.id;
        }
    }

    int32_t foundId = 0xFFFF;
    void* found = ScanSampPool_SSE2(pool, gtaPtr, maxId, &foundId);
    if (found) {
        ce.pool   = pool;
        ce.gtaPtr = gtaPtr;
        ce.id     = foundId;
    }
    return (uint32_t)foundId;
}

static void InstallSampPoolCacheHooks(bool useAvx2) {
    HMODULE hSamp = GetModuleHandleA("samp.dll");
    if (!hSamp) hSamp = GetModuleHandleA("samp.DLL");
    if (!hSamp) return;

    uintptr_t sb = (uintptr_t)hSamp;
    static const uint8_t kSigObj[8] = { 0x53, 0x56, 0x57, 0x8B, 0x39, 0xBA, 0x01, 0x00 };
    static const uint8_t kSigId[8]  = { 0x56, 0x8B, 0x31, 0xB8, 0x01, 0x00, 0x00, 0x00 };

    const uintptr_t addrObj = sb + 0x00012680u;
    const uintptr_t addrId  = sb + 0x000126C0u;

    if (memcmp((const void*)addrObj, kSigObj, 8) != 0 ||
        memcmp((const void*)addrId, kSigId, 8) != 0) {
        return;
    }

    if (useAvx2) {
        AtomicWriteJmp5(addrObj, (void*)&Fast_SampFindObjByGtaPtr_AVX2);
        AtomicWriteJmp5(addrId,  (void*)&Fast_SampFindIdByGtaPtr_AVX2);
    } else {
        AtomicWriteJmp5(addrObj, (void*)&Fast_SampFindObjByGtaPtr_SSE2);
        AtomicWriteJmp5(addrId,  (void*)&Fast_SampFindIdByGtaPtr_SSE2);
    }
}

// =========================================================================
// RenderWare 3.6 + GTA SA SIMD Math (Runtime AVX2+FMA3 or SSE2 Dispatch)
// =========================================================================
struct RwV3d {
    float x, y, z;
};

struct RwMatrix {
    RwV3d    right; uint32_t flags;
    RwV3d    up;    uint32_t pad1;
    RwV3d    at;    uint32_t pad2;
    RwV3d    pos;   uint32_t pad3;
};

struct CQuaternion {
    float x, y, z, w;
};

static void* g_origMultMatrix   = nullptr;
static void* g_origMultPoints   = nullptr;
static void* g_origMultPoint    = nullptr;
static void* g_origMultVectors  = nullptr;

// ---- AVX2 + FMA3 implementation ----
static inline __attribute__((always_inline, target("avx2,fma,bmi"))) __m128 LoadMatrixRow3_AVX2(const RwV3d& v) {
    const __m128 mask = _mm_castsi128_ps(_mm_set_epi32(0, -1, -1, -1));
    return _mm_and_ps(_mm_loadu_ps(&v.x), mask);
}

static inline __attribute__((always_inline, target("avx2,fma,bmi"))) void StoreVec3_AVX2(RwV3d& dst, __m128 v) {
    _mm_storel_pi((__m64*)&dst.x, v);
    int zBits = _mm_extract_ps(v, 2);
    memcpy(&dst.z, &zBits, 4);
}

static inline __attribute__((always_inline, target("avx2,fma,bmi"))) void CopyMatrix64_AVX2(RwMatrix* dst, const RwMatrix* src) {
    if (dst == src) return;
    __m256 m0 = _mm256_loadu_ps((const float*)src);
    __m256 m1 = _mm256_loadu_ps((const float*)src + 8);
    _mm256_storeu_ps((float*)dst, m0);
    _mm256_storeu_ps((float*)dst + 8, m1);
}

static inline __attribute__((always_inline, target("avx2,fma,bmi"))) void MultiplyMatrixCore_AVX2(RwMatrix* dst, const RwMatrix* a, const RwMatrix* b) {
    const __m128 b0 = LoadMatrixRow3_AVX2(b->right);
    const __m128 b1 = LoadMatrixRow3_AVX2(b->up);
    const __m128 b2 = LoadMatrixRow3_AVX2(b->at);
    const __m128 b3 = LoadMatrixRow3_AVX2(b->pos);

    __m128 r0 = _mm_mul_ps(_mm_broadcast_ss(&a->right.x), b0);
    r0 = _mm_fmadd_ps(_mm_broadcast_ss(&a->right.y), b1, r0);
    r0 = _mm_fmadd_ps(_mm_broadcast_ss(&a->right.z), b2, r0);

    __m128 r1 = _mm_mul_ps(_mm_broadcast_ss(&a->up.x), b0);
    r1 = _mm_fmadd_ps(_mm_broadcast_ss(&a->up.y), b1, r1);
    r1 = _mm_fmadd_ps(_mm_broadcast_ss(&a->up.z), b2, r1);

    __m128 r2 = _mm_mul_ps(_mm_broadcast_ss(&a->at.x), b0);
    r2 = _mm_fmadd_ps(_mm_broadcast_ss(&a->at.y), b1, r2);
    r2 = _mm_fmadd_ps(_mm_broadcast_ss(&a->at.z), b2, r2);

    __m128 r3 = _mm_fmadd_ps(_mm_broadcast_ss(&a->pos.x), b0, b3);
    r3 = _mm_fmadd_ps(_mm_broadcast_ss(&a->pos.y), b1, r3);
    r3 = _mm_fmadd_ps(_mm_broadcast_ss(&a->pos.z), b2, r3);

    StoreVec3_AVX2(dst->right, r0);
    StoreVec3_AVX2(dst->up, r1);
    StoreVec3_AVX2(dst->at, r2);
    StoreVec3_AVX2(dst->pos, r3);
}

static RwMatrix* __attribute__((cdecl, target("avx2,fma,bmi"))) Direct_RwMatrixMultiply_AVX2(RwMatrix* dst, const RwMatrix* a, const RwMatrix* b) {
    uint32_t fa = a->flags;
    uint32_t fb = b->flags;
    if (fa & 0x20000u) {
        CopyMatrix64_AVX2(dst, b);
        return dst;
    }
    if (fb & 0x20000u) {
        CopyMatrix64_AVX2(dst, a);
        return dst;
    }
    MultiplyMatrixCore_AVX2(dst, a, b);
    dst->flags = fa & fb;
    return dst;
}

static RwMatrix* __attribute__((cdecl, target("avx2,fma,bmi"))) Fast_RwMatrixMult_AVX2(RwMatrix* dst, const RwMatrix* a, const RwMatrix* b) {
    MultiplyMatrixCore_AVX2(dst, a, b);
    return dst;
}

static RwV3d* __attribute__((cdecl, target("avx2,fma,bmi"))) Fast_RwV3dTransformPoints_AVX2(RwV3d* out, const RwV3d* in, int32_t count, const RwMatrix* m) {
    if (count <= 0) return out;

    const __m128 b0 = LoadMatrixRow3_AVX2(m->right);
    const __m128 b1 = LoadMatrixRow3_AVX2(m->up);
    const __m128 b2 = LoadMatrixRow3_AVX2(m->at);
    const __m128 b3 = LoadMatrixRow3_AVX2(m->pos);

    for (int32_t i = 0; i < count; i++) {
        __m128 r = _mm_fmadd_ps(_mm_broadcast_ss(&in[i].x), b0, b3);
        r = _mm_fmadd_ps(_mm_broadcast_ss(&in[i].y), b1, r);
        r = _mm_fmadd_ps(_mm_broadcast_ss(&in[i].z), b2, r);
        StoreVec3_AVX2(out[i], r);
    }
    return out;
}

static RwV3d* __attribute__((cdecl, target("avx2,fma,bmi"))) Fast_RwV3dTransformPoint_AVX2(RwV3d* out, const RwV3d* in, const RwMatrix* m) {
    const __m128 b0 = LoadMatrixRow3_AVX2(m->right);
    const __m128 b1 = LoadMatrixRow3_AVX2(m->up);
    const __m128 b2 = LoadMatrixRow3_AVX2(m->at);
    const __m128 b3 = LoadMatrixRow3_AVX2(m->pos);

    __m128 r = _mm_fmadd_ps(_mm_broadcast_ss(&in->x), b0, b3);
    r = _mm_fmadd_ps(_mm_broadcast_ss(&in->y), b1, r);
    r = _mm_fmadd_ps(_mm_broadcast_ss(&in->z), b2, r);
    StoreVec3_AVX2(*out, r);
    return out;
}

static RwV3d* __attribute__((cdecl, target("avx2,fma,bmi"))) Fast_RwV3dTransformVectors_AVX2(RwV3d* out, const RwV3d* in, int32_t count, const RwMatrix* m) {
    if (count <= 0) return out;

    const __m128 b0 = LoadMatrixRow3_AVX2(m->right);
    const __m128 b1 = LoadMatrixRow3_AVX2(m->up);
    const __m128 b2 = LoadMatrixRow3_AVX2(m->at);

    for (int32_t i = 0; i < count; i++) {
        __m128 r = _mm_mul_ps(_mm_broadcast_ss(&in[i].x), b0);
        r = _mm_fmadd_ps(_mm_broadcast_ss(&in[i].y), b1, r);
        r = _mm_fmadd_ps(_mm_broadcast_ss(&in[i].z), b2, r);
        StoreVec3_AVX2(out[i], r);
    }
    return out;
}

static void __attribute__((thiscall, target("avx2,fma,bmi"))) Fast_QuatSlerp_AVX2(
    CQuaternion* self,
    const CQuaternion* q1,
    const CQuaternion* q2,
    float theta,
    float invSin,
    float t
) {
    if (theta == 0.0f) {
        _mm_storeu_ps(&self->x, _mm_loadu_ps(&q2->x));
        return;
    }

    constexpr float kPi     = 3.1415926535897932f;
    constexpr float kHalfPi = 1.5707963267948966f;
    bool flip = (theta > kHalfPi);
    if (flip) {
        theta = kPi - theta;
    }

    const float a1 = (1.0f - t) * theta;
    const float a2 = t * theta;

    const __m128 x  = _mm_set_ps(0.0f, 0.0f, a2, a1);
    const __m128 x2 = _mm_mul_ps(x, x);
    __m128 p = _mm_set1_ps(2.7525562e-6f);
    p = _mm_fmadd_ps(p, x2, _mm_set1_ps(-0.00019840874f));
    p = _mm_fmadd_ps(p, x2, _mm_set1_ps(0.0083333310f));
    p = _mm_fmadd_ps(p, x2, _mm_set1_ps(-0.166666666f));
    p = _mm_fmadd_ps(p, x2, _mm_set1_ps(1.0f));
    const __m128 s = _mm_mul_ps(x, p);

    const float s1 = _mm_cvtss_f32(s);
    const float s2 = _mm_cvtss_f32(_mm_shuffle_ps(s, s, 1));

    const float w1 = s1 * invSin;
    const float w2 = (flip ? -s2 : s2) * invSin;

    const __m128 v1 = _mm_loadu_ps(&q1->x);
    const __m128 v2 = _mm_loadu_ps(&q2->x);
    const __m128 res = _mm_fmadd_ps(v2, _mm_set1_ps(w2), _mm_mul_ps(v1, _mm_set1_ps(w1)));
    _mm_storeu_ps(&self->x, res);
}

// ---- Universal SSE2 fallback implementation ----
static inline __attribute__((always_inline)) __m128 LoadMatrixRow3_SSE2(const RwV3d& v) {
    const __m128 mask = _mm_castsi128_ps(_mm_set_epi32(0, -1, -1, -1));
    return _mm_and_ps(_mm_loadu_ps(&v.x), mask);
}

static inline __attribute__((always_inline)) void StoreVec3_SSE2(RwV3d& dst, __m128 v) {
    _mm_storel_pi((__m64*)&dst.x, v);
    _mm_store_ss(&dst.z, _mm_movehl_ps(v, v));
}

static inline __attribute__((always_inline)) void CopyMatrix64_SSE2(RwMatrix* dst, const RwMatrix* src) {
    if (dst == src) return;
    const float* s = (const float*)src;
    float* d = (float*)dst;
    __m128 m0 = _mm_loadu_ps(s + 0);
    __m128 m1 = _mm_loadu_ps(s + 4);
    __m128 m2 = _mm_loadu_ps(s + 8);
    __m128 m3 = _mm_loadu_ps(s + 12);
    _mm_storeu_ps(d + 0, m0);
    _mm_storeu_ps(d + 4, m1);
    _mm_storeu_ps(d + 8, m2);
    _mm_storeu_ps(d + 12, m3);
}

static inline __attribute__((always_inline)) void MultiplyMatrixCore_SSE2(RwMatrix* dst, const RwMatrix* a, const RwMatrix* b) {
    const __m128 b0 = LoadMatrixRow3_SSE2(b->right);
    const __m128 b1 = LoadMatrixRow3_SSE2(b->up);
    const __m128 b2 = LoadMatrixRow3_SSE2(b->at);
    const __m128 b3 = LoadMatrixRow3_SSE2(b->pos);

    __m128 r0 = _mm_mul_ps(_mm_set1_ps(a->right.x), b0);
    r0 = _mm_add_ps(r0, _mm_mul_ps(_mm_set1_ps(a->right.y), b1));
    r0 = _mm_add_ps(r0, _mm_mul_ps(_mm_set1_ps(a->right.z), b2));

    __m128 r1 = _mm_mul_ps(_mm_set1_ps(a->up.x), b0);
    r1 = _mm_add_ps(r1, _mm_mul_ps(_mm_set1_ps(a->up.y), b1));
    r1 = _mm_add_ps(r1, _mm_mul_ps(_mm_set1_ps(a->up.z), b2));

    __m128 r2 = _mm_mul_ps(_mm_set1_ps(a->at.x), b0);
    r2 = _mm_add_ps(r2, _mm_mul_ps(_mm_set1_ps(a->at.y), b1));
    r2 = _mm_add_ps(r2, _mm_mul_ps(_mm_set1_ps(a->at.z), b2));

    __m128 r3 = _mm_add_ps(b3, _mm_mul_ps(_mm_set1_ps(a->pos.x), b0));
    r3 = _mm_add_ps(r3, _mm_mul_ps(_mm_set1_ps(a->pos.y), b1));
    r3 = _mm_add_ps(r3, _mm_mul_ps(_mm_set1_ps(a->pos.z), b2));

    StoreVec3_SSE2(dst->right, r0);
    StoreVec3_SSE2(dst->up, r1);
    StoreVec3_SSE2(dst->at, r2);
    StoreVec3_SSE2(dst->pos, r3);
}

static RwMatrix* __cdecl Direct_RwMatrixMultiply_SSE2(RwMatrix* dst, const RwMatrix* a, const RwMatrix* b) {
    uint32_t fa = a->flags;
    uint32_t fb = b->flags;
    if (fa & 0x20000u) {
        CopyMatrix64_SSE2(dst, b);
        return dst;
    }
    if (fb & 0x20000u) {
        CopyMatrix64_SSE2(dst, a);
        return dst;
    }
    MultiplyMatrixCore_SSE2(dst, a, b);
    dst->flags = fa & fb;
    return dst;
}

static RwMatrix* __cdecl Fast_RwMatrixMult_SSE2(RwMatrix* dst, const RwMatrix* a, const RwMatrix* b) {
    MultiplyMatrixCore_SSE2(dst, a, b);
    return dst;
}

static RwV3d* __cdecl Fast_RwV3dTransformPoints_SSE2(RwV3d* out, const RwV3d* in, int32_t count, const RwMatrix* m) {
    if (count <= 0) return out;

    const __m128 b0 = LoadMatrixRow3_SSE2(m->right);
    const __m128 b1 = LoadMatrixRow3_SSE2(m->up);
    const __m128 b2 = LoadMatrixRow3_SSE2(m->at);
    const __m128 b3 = LoadMatrixRow3_SSE2(m->pos);

    for (int32_t i = 0; i < count; i++) {
        __m128 r = _mm_add_ps(b3, _mm_mul_ps(_mm_set1_ps(in[i].x), b0));
        r = _mm_add_ps(r, _mm_mul_ps(_mm_set1_ps(in[i].y), b1));
        r = _mm_add_ps(r, _mm_mul_ps(_mm_set1_ps(in[i].z), b2));
        StoreVec3_SSE2(out[i], r);
    }
    return out;
}

static RwV3d* __cdecl Fast_RwV3dTransformPoint_SSE2(RwV3d* out, const RwV3d* in, const RwMatrix* m) {
    const __m128 b0 = LoadMatrixRow3_SSE2(m->right);
    const __m128 b1 = LoadMatrixRow3_SSE2(m->up);
    const __m128 b2 = LoadMatrixRow3_SSE2(m->at);
    const __m128 b3 = LoadMatrixRow3_SSE2(m->pos);

    __m128 r = _mm_add_ps(b3, _mm_mul_ps(_mm_set1_ps(in->x), b0));
    r = _mm_add_ps(r, _mm_mul_ps(_mm_set1_ps(in->y), b1));
    r = _mm_add_ps(r, _mm_mul_ps(_mm_set1_ps(in->z), b2));
    StoreVec3_SSE2(*out, r);
    return out;
}

static RwV3d* __cdecl Fast_RwV3dTransformVectors_SSE2(RwV3d* out, const RwV3d* in, int32_t count, const RwMatrix* m) {
    if (count <= 0) return out;

    const __m128 b0 = LoadMatrixRow3_SSE2(m->right);
    const __m128 b1 = LoadMatrixRow3_SSE2(m->up);
    const __m128 b2 = LoadMatrixRow3_SSE2(m->at);

    for (int32_t i = 0; i < count; i++) {
        __m128 r = _mm_mul_ps(_mm_set1_ps(in[i].x), b0);
        r = _mm_add_ps(r, _mm_mul_ps(_mm_set1_ps(in[i].y), b1));
        r = _mm_add_ps(r, _mm_mul_ps(_mm_set1_ps(in[i].z), b2));
        StoreVec3_SSE2(out[i], r);
    }
    return out;
}

static void __attribute__((thiscall)) Fast_QuatSlerp_SSE2(
    CQuaternion* self,
    const CQuaternion* q1,
    const CQuaternion* q2,
    float theta,
    float invSin,
    float t
) {
    if (theta == 0.0f) {
        _mm_storeu_ps(&self->x, _mm_loadu_ps(&q2->x));
        return;
    }

    constexpr float kPi     = 3.1415926535897932f;
    constexpr float kHalfPi = 1.5707963267948966f;
    bool flip = (theta > kHalfPi);
    if (flip) {
        theta = kPi - theta;
    }

    const float a1 = (1.0f - t) * theta;
    const float a2 = t * theta;

    const __m128 x  = _mm_set_ps(0.0f, 0.0f, a2, a1);
    const __m128 x2 = _mm_mul_ps(x, x);
    __m128 p = _mm_set1_ps(2.7525562e-6f);
    p = _mm_add_ps(_mm_mul_ps(p, x2), _mm_set1_ps(-0.00019840874f));
    p = _mm_add_ps(_mm_mul_ps(p, x2), _mm_set1_ps(0.0083333310f));
    p = _mm_add_ps(_mm_mul_ps(p, x2), _mm_set1_ps(-0.166666666f));
    p = _mm_add_ps(_mm_mul_ps(p, x2), _mm_set1_ps(1.0f));
    const __m128 s = _mm_mul_ps(x, p);

    const float s1 = _mm_cvtss_f32(s);
    const float s2 = _mm_cvtss_f32(_mm_shuffle_ps(s, s, 1));

    const float w1 = s1 * invSin;
    const float w2 = (flip ? -s2 : s2) * invSin;

    const __m128 v1 = _mm_loadu_ps(&q1->x);
    const __m128 v2 = _mm_loadu_ps(&q2->x);
    const __m128 res = _mm_add_ps(_mm_mul_ps(v2, _mm_set1_ps(w2)), _mm_mul_ps(v1, _mm_set1_ps(w1)));
    _mm_storeu_ps(&self->x, res);
}

static void InstallRwMathHooks(bool useAvx2) {
    uintptr_t rw = *g_RwEngineInst;
    int32_t matOff = *g_MatOff;
    int32_t vecOff = *g_VecOff;
    if (rw && matOff > 0 && vecOff > 0) {
        void** pMultMatrix  = (void**)(rw + (uintptr_t)matOff + 0x08);
        void** pMultPoints  = (void**)(rw + (uintptr_t)vecOff + 0x0C);
        void** pMultPoint   = (void**)(rw + (uintptr_t)vecOff + 0x10);
        void** pMultVectors = (void**)(rw + (uintptr_t)vecOff + 0x14);

        g_origMultMatrix  = *pMultMatrix;
        g_origMultPoints  = *pMultPoints;
        g_origMultPoint   = *pMultPoint;
        g_origMultVectors = *pMultVectors;

        *pMultMatrix  = useAvx2 ? (void*)&Fast_RwMatrixMult_AVX2           : (void*)&Fast_RwMatrixMult_SSE2;
        *pMultPoints  = useAvx2 ? (void*)&Fast_RwV3dTransformPoints_AVX2   : (void*)&Fast_RwV3dTransformPoints_SSE2;
        *pMultPoint   = useAvx2 ? (void*)&Fast_RwV3dTransformPoint_AVX2    : (void*)&Fast_RwV3dTransformPoint_SSE2;
        *pMultVectors = useAvx2 ? (void*)&Fast_RwV3dTransformVectors_AVX2  : (void*)&Fast_RwV3dTransformVectors_SSE2;
    }

    InstallInlineJmpHook(0x007F18B0, 0x8B,
        useAvx2 ? (void*)&Direct_RwMatrixMultiply_AVX2 : (void*)&Direct_RwMatrixMultiply_SSE2);
    InstallInlineJmpHook(0x0059C300, 0xD9,
        useAvx2 ? (void*)&Fast_QuatSlerp_AVX2 : (void*)&Fast_QuatSlerp_SSE2);
}

// =========================================================================
// Lock-Free Bit-Exact Uniscribe (USP10) Shaping/Layout Cache (d3dx9_25/43)
// =========================================================================
struct UspScriptItem {
    int32_t  iCharPos;
    uint32_t analysis;
};

struct UspGoffset {
    int32_t du;
    int32_t dv;
};

struct UspAbc {
    int32_t  a;
    uint32_t b;
    int32_t  c;
};

typedef HRESULT (__stdcall* FnScriptItemize)(const wchar_t*, int, int, const uint32_t*, const uint16_t*, UspScriptItem*, int*);
typedef HRESULT (__stdcall* FnScriptBreak)(const wchar_t*, int, const uint32_t*, uint8_t*);
typedef HRESULT (__stdcall* FnScriptShape)(HDC, void**, const wchar_t*, int, int, uint32_t*, uint16_t*, uint16_t*, uint16_t*, int*);
typedef HRESULT (__stdcall* FnScriptPlace)(HDC, void**, const uint16_t*, int, const uint16_t*, uint32_t*, int*, UspGoffset*, UspAbc*);
typedef HRESULT (__stdcall* FnScriptFreeCache)(void**);

static FnScriptItemize   g_origScriptItemize   = nullptr;
static FnScriptBreak     g_origScriptBreak     = nullptr;
static FnScriptShape     g_origScriptShape     = nullptr;
static FnScriptPlace     g_origScriptPlace     = nullptr;
static FnScriptFreeCache g_origScriptFreeCache = nullptr;

static volatile DWORD g_renderTid  = 0;
static volatile LONG  g_uspCacheGen = 1;

static constexpr int kUspSets     = 512;
static constexpr int kUspWays     = 2;
static constexpr int kUspMaxLen   = 128;
static constexpr int kUspMaxItems = 31;

struct ItemizeSlot {
    uint32_t      hash;
    uint16_t      len;
    uint16_t      numItems;
    uint32_t      ctrl;
    uint16_t      state;
    uint16_t      valid;
    wchar_t       chars[kUspMaxLen];
    UspScriptItem items[kUspMaxItems + 1];
};

struct BreakSlot {
    uint32_t hash;
    uint16_t len;
    uint16_t valid;
    uint32_t inSa;
    wchar_t  chars[kUspMaxLen];
    uint8_t  sla[kUspMaxLen];
};

struct ShapeSlot {
    uint32_t hash;
    uint32_t gen;
    void*    sc;
    uint32_t inSa;
    uint32_t outSa;
    uint16_t cChars;
    uint16_t cGlyphs;
    wchar_t  chars[kUspMaxLen];
    uint16_t glyphs[kUspMaxLen];
    uint16_t logClust[kUspMaxLen];
    uint16_t sva[kUspMaxLen];
};

struct PlaceSlot {
    uint32_t   hash;
    uint32_t   gen;
    void*      sc;
    uint32_t   inSa;
    uint32_t   outSa;
    uint16_t   cGlyphs;
    uint16_t   valid;
    uint16_t   glyphs[kUspMaxLen];
    uint16_t   sva[kUspMaxLen];
    int32_t    adv[kUspMaxLen];
    UspGoffset goff[kUspMaxLen];
    UspAbc     abc;
};

struct UspCacheState {
    ItemizeSlot item[kUspSets][kUspWays];
    BreakSlot   brk[kUspSets][kUspWays];
    ShapeSlot   shape[kUspSets][kUspWays];
    PlaceSlot   place[kUspSets][kUspWays];
    uint8_t     itemToggle[kUspSets];
    uint8_t     brkToggle[kUspSets];
    uint8_t     shapeToggle[kUspSets];
    uint8_t     placeToggle[kUspSets];
};

static UspCacheState* g_uspCache = nullptr;

static inline uint32_t HashBytes32(const void* data, size_t len, uint32_t seed) {
    uint32_t h = 2166136261u ^ seed;
    const uint8_t* p = (const uint8_t*)data;
    size_t i = 0;
    for (; i + 4 <= len; i += 4) {
        uint32_t w;
        memcpy(&w, p + i, 4);
        h = (h ^ w) * 16777619u;
    }
    for (; i < len; i++) {
        h = (h ^ p[i]) * 16777619u;
    }
    h ^= h >> 16;
    h *= 0x85ebca6bu;
    h ^= h >> 13;
    h *= 0xc2b2ae35u;
    h ^= h >> 16;
    return h;
}

static HRESULT __stdcall Hook_ScriptItemize(
    const wchar_t*  pwcInChars,
    int             cInChars,
    int             cMaxItems,
    const uint32_t* psControl,
    const uint16_t* psState,
    UspScriptItem*  pItems,
    int*            pcItems
) {
    if (!g_uspCache || GetTid32() != g_renderTid ||
        !pwcInChars || cInChars <= 0 || cInChars > kUspMaxLen || !pItems || !pcItems) {
        return g_origScriptItemize(pwcInChars, cInChars, cMaxItems, psControl, psState, pItems, pcItems);
    }

    uint32_t ctrl = psControl ? *psControl : 0u;
    uint16_t st   = psState   ? *psState   : 0u;
    uint32_t seed = ctrl ^ ((uint32_t)st << 16) ^ (uint32_t)cInChars;
    uint32_t h    = HashBytes32(pwcInChars, (size_t)cInChars * 2u, seed);
    uint32_t set  = h & (kUspSets - 1);

    for (int w = 0; w < kUspWays; w++) {
        const ItemizeSlot& s = g_uspCache->item[set][w];
        if (s.valid && s.hash == h && s.len == (uint16_t)cInChars &&
            s.ctrl == ctrl && s.state == st &&
            memcmp(s.chars, pwcInChars, (size_t)cInChars * 2u) == 0) {
            if (cMaxItems < (int)s.numItems + 1) {
                return (HRESULT)0x8007000EL;
            }
            memcpy(pItems, s.items, (size_t)(s.numItems + 1) * sizeof(UspScriptItem));
            *pcItems = (int)s.numItems;
            return S_OK;
        }
    }

    HRESULT hr = g_origScriptItemize(pwcInChars, cInChars, cMaxItems, psControl, psState, pItems, pcItems);
    if (SUCCEEDED(hr) && *pcItems >= 0 && *pcItems <= kUspMaxItems) {
        uint8_t w = g_uspCache->itemToggle[set] & 1u;
        g_uspCache->itemToggle[set] ^= 1u;
        ItemizeSlot& s = g_uspCache->item[set][w];
        s.hash     = h;
        s.len      = (uint16_t)cInChars;
        s.numItems = (uint16_t)(*pcItems);
        s.ctrl     = ctrl;
        s.state    = st;
        s.valid    = 1;
        memcpy(s.chars, pwcInChars, (size_t)cInChars * 2u);
        memcpy(s.items, pItems, (size_t)(*pcItems + 1) * sizeof(UspScriptItem));
    }
    return hr;
}

static HRESULT __stdcall Hook_ScriptBreak(
    const wchar_t*  pwcChars,
    int             cChars,
    const uint32_t* psa,
    uint8_t*        psla
) {
    if (!g_uspCache || GetTid32() != g_renderTid ||
        !pwcChars || cChars <= 0 || cChars > kUspMaxLen || !psa || !psla) {
        return g_origScriptBreak(pwcChars, cChars, psa, psla);
    }

    uint32_t inSa = *psa;
    uint32_t h    = HashBytes32(pwcChars, (size_t)cChars * 2u, inSa ^ (uint32_t)cChars);
    uint32_t set  = h & (kUspSets - 1);

    for (int w = 0; w < kUspWays; w++) {
        const BreakSlot& s = g_uspCache->brk[set][w];
        if (s.valid && s.hash == h && s.len == (uint16_t)cChars && s.inSa == inSa &&
            memcmp(s.chars, pwcChars, (size_t)cChars * 2u) == 0) {
            memcpy(psla, s.sla, (size_t)cChars);
            return S_OK;
        }
    }

    HRESULT hr = g_origScriptBreak(pwcChars, cChars, psa, psla);
    if (SUCCEEDED(hr)) {
        uint8_t w = g_uspCache->brkToggle[set] & 1u;
        g_uspCache->brkToggle[set] ^= 1u;
        BreakSlot& s = g_uspCache->brk[set][w];
        s.hash  = h;
        s.len   = (uint16_t)cChars;
        s.valid = 1;
        s.inSa  = inSa;
        memcpy(s.chars, pwcChars, (size_t)cChars * 2u);
        memcpy(s.sla, psla, (size_t)cChars);
    }
    return hr;
}

static HRESULT __stdcall Hook_ScriptShape(
    HDC            hdc,
    void**         psc,
    const wchar_t* pwcChars,
    int            cChars,
    int            cMaxGlyphs,
    uint32_t*      psa,
    uint16_t*      pwOutGlyphs,
    uint16_t*      pwLogClust,
    uint16_t*      psva,
    int*           pcGlyphs
) {
    if (!g_uspCache || GetTid32() != g_renderTid ||
        !psc || !*psc || !psa || !pwcChars || cChars <= 0 || cChars > kUspMaxLen ||
        !pwOutGlyphs || !pwLogClust || !psva || !pcGlyphs) {
        return g_origScriptShape(hdc, psc, pwcChars, cChars, cMaxGlyphs, psa, pwOutGlyphs, pwLogClust, psva, pcGlyphs);
    }

    void*    sc   = *psc;
    uint32_t inSa = *psa;
    uint32_t gen  = (uint32_t)g_uspCacheGen;
    uint32_t seed = (uint32_t)(uintptr_t)sc ^ inSa ^ ((uint32_t)cChars << 16);
    uint32_t h    = HashBytes32(pwcChars, (size_t)cChars * 2u, seed);
    uint32_t set  = h & (kUspSets - 1);

    for (int w = 0; w < kUspWays; w++) {
        const ShapeSlot& s = g_uspCache->shape[set][w];
        if (s.gen == gen && s.hash == h && s.sc == sc &&
            s.cChars == (uint16_t)cChars && s.inSa == inSa &&
            memcmp(s.chars, pwcChars, (size_t)cChars * 2u) == 0) {
            if (cMaxGlyphs < (int)s.cGlyphs) {
                return (HRESULT)0x8007000EL;
            }
            *psa      = s.outSa;
            *pcGlyphs = (int)s.cGlyphs;
            memcpy(pwOutGlyphs, s.glyphs,   (size_t)s.cGlyphs * 2u);
            memcpy(pwLogClust,  s.logClust, (size_t)cChars * 2u);
            memcpy(psva,        s.sva,      (size_t)s.cGlyphs * 2u);
            return S_OK;
        }
    }

    HRESULT hr = g_origScriptShape(hdc, psc, pwcChars, cChars, cMaxGlyphs, psa, pwOutGlyphs, pwLogClust, psva, pcGlyphs);
    if (SUCCEEDED(hr) && *psc && *pcGlyphs > 0 && *pcGlyphs <= kUspMaxLen) {
        uint8_t w = g_uspCache->shapeToggle[set] & 1u;
        g_uspCache->shapeToggle[set] ^= 1u;
        ShapeSlot& s = g_uspCache->shape[set][w];
        s.hash    = h;
        s.gen     = (uint32_t)g_uspCacheGen;
        s.sc      = *psc;
        s.inSa    = inSa;
        s.outSa   = *psa;
        s.cChars  = (uint16_t)cChars;
        s.cGlyphs = (uint16_t)(*pcGlyphs);
        memcpy(s.chars,    pwcChars,    (size_t)cChars * 2u);
        memcpy(s.glyphs,   pwOutGlyphs, (size_t)(*pcGlyphs) * 2u);
        memcpy(s.logClust, pwLogClust,  (size_t)cChars * 2u);
        memcpy(s.sva,      psva,        (size_t)(*pcGlyphs) * 2u);
    }
    return hr;
}

static HRESULT __stdcall Hook_ScriptPlace(
    HDC             hdc,
    void**          psc,
    const uint16_t* pwGlyphs,
    int             cGlyphs,
    const uint16_t* psva,
    uint32_t*       psa,
    int*            piAdvance,
    UspGoffset*     pGoffset,
    UspAbc*         pABC
) {
    if (!g_uspCache || GetTid32() != g_renderTid ||
        !psc || !*psc || !psa || !pwGlyphs || !psva || !piAdvance ||
        cGlyphs <= 0 || cGlyphs > kUspMaxLen) {
        return g_origScriptPlace(hdc, psc, pwGlyphs, cGlyphs, psva, psa, piAdvance, pGoffset, pABC);
    }

    void*    sc   = *psc;
    uint32_t inSa = *psa;
    uint32_t gen  = (uint32_t)g_uspCacheGen;
    uint32_t seed = (uint32_t)(uintptr_t)sc ^ inSa ^ ((uint32_t)cGlyphs << 16);
    uint32_t h    = HashBytes32(pwGlyphs, (size_t)cGlyphs * 2u, seed);
    h             = HashBytes32(psva, (size_t)cGlyphs * 2u, h);
    uint32_t set  = h & (kUspSets - 1);

    for (int w = 0; w < kUspWays; w++) {
        const PlaceSlot& s = g_uspCache->place[set][w];
        if (s.valid && s.gen == gen && s.hash == h && s.sc == sc &&
            s.cGlyphs == (uint16_t)cGlyphs && s.inSa == inSa &&
            memcmp(s.glyphs, pwGlyphs, (size_t)cGlyphs * 2u) == 0 &&
            memcmp(s.sva, psva, (size_t)cGlyphs * 2u) == 0) {
            *psa = s.outSa;
            memcpy(piAdvance, s.adv, (size_t)cGlyphs * 4u);
            if (pGoffset) memcpy(pGoffset, s.goff, (size_t)cGlyphs * sizeof(UspGoffset));
            if (pABC) *pABC = s.abc;
            return S_OK;
        }
    }

    UspAbc tmpAbc = {};
    UspAbc* abcPtr = pABC ? pABC : &tmpAbc;
    HRESULT hr = g_origScriptPlace(hdc, psc, pwGlyphs, cGlyphs, psva, psa, piAdvance, pGoffset, abcPtr);
    if (SUCCEEDED(hr) && *psc) {
        uint8_t w = g_uspCache->placeToggle[set] & 1u;
        g_uspCache->placeToggle[set] ^= 1u;
        PlaceSlot& s = g_uspCache->place[set][w];
        s.hash    = h;
        s.gen     = (uint32_t)g_uspCacheGen;
        s.sc      = *psc;
        s.inSa    = inSa;
        s.outSa   = *psa;
        s.cGlyphs = (uint16_t)cGlyphs;
        s.valid   = 1;
        memcpy(s.glyphs, pwGlyphs, (size_t)cGlyphs * 2u);
        memcpy(s.sva,    psva,     (size_t)cGlyphs * 2u);
        memcpy(s.adv,    piAdvance,(size_t)cGlyphs * 4u);
        if (pGoffset) memcpy(s.goff, pGoffset, (size_t)cGlyphs * sizeof(UspGoffset));
        else memset(s.goff, 0, (size_t)cGlyphs * sizeof(UspGoffset));
        s.abc = *abcPtr;
    }
    return hr;
}

static HRESULT __stdcall Hook_ScriptFreeCache(void** psc) {
    InterlockedIncrement(&g_uspCacheGen);
    return g_origScriptFreeCache(psc);
}

static bool SlotMatchesExport(void* slotVal, HMODULE hUsp, HMODULE hGdi, const char* name, void** outOrig) {
    if (!slotVal) return false;
    void* p1 = hUsp ? (void*)GetProcAddress(hUsp, name) : nullptr;
    void* p2 = hGdi ? (void*)GetProcAddress(hGdi, name) : nullptr;
    if ((p1 && slotVal == p1) || (p2 && slotVal == p2)) {
        if (*outOrig == nullptr) *outOrig = slotVal;
        return true;
    }
    return false;
}

static bool PatchD3dxUspTable(
    const char* dllName,
    HMODULE hUsp, HMODULE hGdi,
    uintptr_t rvaItem, uintptr_t rvaShape, uintptr_t rvaPlace, uintptr_t rvaBreak, uintptr_t rvaFree
) {
    HMODULE hMod = GetModuleHandleA(dllName);
    if (!hMod) return false;

    uintptr_t base = (uintptr_t)hMod;
    void** pItem  = (void**)(base + rvaItem);
    void** pShape = (void**)(base + rvaShape);
    void** pPlace = (void**)(base + rvaPlace);
    void** pBreak = (void**)(base + rvaBreak);
    void** pFree  = (void**)(base + rvaFree);

    void* origItem  = (void*)g_origScriptItemize;
    void* origShape = (void*)g_origScriptShape;
    void* origPlace = (void*)g_origScriptPlace;
    void* origBreak = (void*)g_origScriptBreak;
    void* origFree  = (void*)g_origScriptFreeCache;

    if (!SlotMatchesExport(*pItem,  hUsp, hGdi, "ScriptItemize",   &origItem)  ||
        !SlotMatchesExport(*pShape, hUsp, hGdi, "ScriptShape",     &origShape) ||
        !SlotMatchesExport(*pPlace, hUsp, hGdi, "ScriptPlace",     &origPlace) ||
        !SlotMatchesExport(*pBreak, hUsp, hGdi, "ScriptBreak",     &origBreak) ||
        !SlotMatchesExport(*pFree,  hUsp, hGdi, "ScriptFreeCache", &origFree)) {
        return false;
    }

    if (!g_origScriptItemize)   g_origScriptItemize   = (FnScriptItemize)origItem;
    if (!g_origScriptShape)     g_origScriptShape     = (FnScriptShape)origShape;
    if (!g_origScriptPlace)     g_origScriptPlace     = (FnScriptPlace)origPlace;
    if (!g_origScriptBreak)     g_origScriptBreak     = (FnScriptBreak)origBreak;
    if (!g_origScriptFreeCache) g_origScriptFreeCache = (FnScriptFreeCache)origFree;

    if (!g_uspCache) {
        g_uspCache = (UspCacheState*)VirtualAlloc(nullptr, sizeof(UspCacheState), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!g_uspCache) return false;
    }

    auto patchSlot = [](void** slot, void* hookFn) {
        DWORD oldProt = 0;
        if (VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &oldProt)) {
            InterlockedExchange((volatile LONG*)slot, (LONG)(uintptr_t)hookFn);
            DWORD dummy = 0;
            VirtualProtect(slot, sizeof(void*), oldProt, &dummy);
        }
    };

    patchSlot(pItem,  (void*)&Hook_ScriptItemize);
    patchSlot(pShape, (void*)&Hook_ScriptShape);
    patchSlot(pPlace, (void*)&Hook_ScriptPlace);
    patchSlot(pBreak, (void*)&Hook_ScriptBreak);
    patchSlot(pFree,  (void*)&Hook_ScriptFreeCache);
    return true;
}

static void InstallUsp10CacheHooks() {
    HMODULE hUsp = GetModuleHandleA("usp10.dll");
    HMODULE hGdi = GetModuleHandleA("gdi32.dll");
    if (!hUsp && !hGdi) return;

    PatchD3dxUspTable("d3dx9_25.dll", hUsp, hGdi,
                      0x002298D8u, 0x002298DCu, 0x002298E0u, 0x002298E4u, 0x002298F4u);
    PatchD3dxUspTable("d3dx9_43.dll", hUsp, hGdi,
                      0x001D9944u, 0x001D9948u, 0x001D994Cu, 0x001D9950u, 0x001D9960u);
}

// =========================================================================
// Lean D3D9 State Cache + QueryInterface Fast-Path
// =========================================================================
static bool g_inStateBlock    = false;
static bool g_sbHookAttempted = false;
static bool g_sbHooked        = false;

static DWORD g_rs[256]      = {};
static bool  g_rsValid[256] = {};

static void* g_tex[16]      = {};
static bool  g_texValid[16] = {};

static DWORD g_samp[16][14]      = {};
static bool  g_sampValid[16][14] = {};

static inline void InvalidateCache() {
    memset(g_rsValid, 0, sizeof(g_rsValid));
    memset(g_texValid, 0, sizeof(g_texValid));
    memset(g_sampValid, 0, sizeof(g_sampValid));
}

typedef HRESULT (__stdcall* FnQueryInterface)(void*, const GUID*, void**);
typedef HRESULT (__stdcall* FnReset)(void*, void*);
typedef HRESULT (__stdcall* FnPresent)(void*, const RECT*, const RECT*, HWND, const void*);
typedef HRESULT (__stdcall* FnSetRenderState)(void*, DWORD, DWORD);
typedef HRESULT (__stdcall* FnCreateStateBlock)(void*, DWORD, void**);
typedef HRESULT (__stdcall* FnBeginStateBlock)(void*);
typedef HRESULT (__stdcall* FnEndStateBlock)(void*, void**);
typedef HRESULT (__stdcall* FnSetTexture)(void*, DWORD, void*);
typedef HRESULT (__stdcall* FnSetSamplerState)(void*, DWORD, DWORD, DWORD);
typedef HRESULT (__stdcall* FnStateBlockApply)(void*);
typedef ULONG   (__stdcall* FnRelease)(void*);

static FnQueryInterface   g_origQI       = nullptr;
static FnReset            g_origReset    = nullptr;
static FnPresent          g_origPresent  = nullptr;
static FnSetRenderState   g_origSetRS    = nullptr;
static FnCreateStateBlock g_origCreateSB = nullptr;
static FnBeginStateBlock  g_origBeginSB  = nullptr;
static FnEndStateBlock    g_origEndSB    = nullptr;
static FnSetTexture       g_origSetTex   = nullptr;
static FnSetSamplerState  g_origSetSamp  = nullptr;
static FnStateBlockApply  g_origSBApply  = nullptr;

static bool HookVtableSlot(void** vtbl, int slot, void* newFn, void** outOrig) {
    if (!vtbl) return false;
    void* cur = vtbl[slot];
    if (cur == newFn) return true;
    DWORD oldProt = 0;
    if (!VirtualProtect(&vtbl[slot], sizeof(void*), PAGE_EXECUTE_READWRITE, &oldProt)) {
        return false;
    }
    *outOrig = cur;
    vtbl[slot] = newFn;
    DWORD dummy = 0;
    VirtualProtect(&vtbl[slot], sizeof(void*), oldProt, &dummy);
    return true;
}

static HRESULT __stdcall Hook_StateBlockApply(void* self) {
    InvalidateCache();
    return g_origSBApply(self);
}

static void EnsureStateBlockHook(void* sb) {
    if (g_sbHooked || !sb) return;
    void** sbVtbl = *(void***)sb;
    if (HookVtableSlot(sbVtbl, 5, (void*)&Hook_StateBlockApply, (void**)&g_origSBApply)) {
        g_sbHooked = true;
    }
}

static HRESULT __stdcall Hook_QueryInterface(void* self, const GUID* riid, void** ppv) {
    if (riid && riid->Data1 == 0x3a7f2b1cu && riid->Data2 == 0xd4e5u && riid->Data3 == 0x4f6au) {
        if (ppv) *ppv = nullptr;
        return (HRESULT)0x80004002L;
    }
    return g_origQI(self, riid, ppv);
}

static HRESULT __stdcall Hook_Reset(void* self, void* pParams) {
    InvalidateCache();
    g_inStateBlock = false;
    HRESULT hr = g_origReset(self, pParams);
    InvalidateCache();
    return hr;
}

static HRESULT __stdcall Hook_Present(void* self, const RECT* a, const RECT* b, HWND c, const void* d) {
    if (!g_renderTid) g_renderTid = GetTid32();
    if (!g_sbHookAttempted && g_origCreateSB) {
        g_sbHookAttempted = true;
        void* tmpSB = nullptr;
        if (SUCCEEDED(g_origCreateSB(self, 1 /* D3DSBT_ALL */, &tmpSB)) && tmpSB) {
            EnsureStateBlockHook(tmpSB);
            void** sbVtbl = *(void***)tmpSB;
            ((FnRelease)sbVtbl[2])(tmpSB);
        }
    }

    HRESULT hr = g_origPresent(self, a, b, c, d);
    InvalidateCache();
    return hr;
}

static HRESULT __stdcall Hook_SetRenderState(void* self, DWORD state, DWORD value) {
    if (!g_inStateBlock && state < 256) {
        if (g_rsValid[state] && g_rs[state] == value) {
            return S_OK;
        }
        g_rsValid[state] = true;
        g_rs[state] = value;
    }
    return g_origSetRS(self, state, value);
}

static HRESULT __stdcall Hook_CreateStateBlock(void* self, DWORD type, void** ppSB) {
    HRESULT hr = g_origCreateSB(self, type, ppSB);
    if (SUCCEEDED(hr) && ppSB && *ppSB) {
        EnsureStateBlockHook(*ppSB);
    }
    return hr;
}

static HRESULT __stdcall Hook_BeginStateBlock(void* self) {
    g_inStateBlock = true;
    return g_origBeginSB(self);
}

static HRESULT __stdcall Hook_EndStateBlock(void* self, void** ppSB) {
    g_inStateBlock = false;
    HRESULT hr = g_origEndSB(self, ppSB);
    if (SUCCEEDED(hr) && ppSB && *ppSB) {
        EnsureStateBlockHook(*ppSB);
    }
    return hr;
}

static HRESULT __stdcall Hook_SetTexture(void* self, DWORD stage, void* pTex) {
    if (!g_inStateBlock && stage < 16) {
        if (g_texValid[stage] && g_tex[stage] == pTex) {
            return S_OK;
        }
        g_texValid[stage] = true;
        g_tex[stage] = pTex;
    }
    return g_origSetTex(self, stage, pTex);
}

static HRESULT __stdcall Hook_SetSamplerState(void* self, DWORD sampler, DWORD type, DWORD value) {
    if (!g_inStateBlock && sampler < 16 && type < 14) {
        if (g_sampValid[sampler][type] && g_samp[sampler][type] == value) {
            return S_OK;
        }
        g_sampValid[sampler][type] = true;
        g_samp[sampler][type] = value;
    }
    return g_origSetSamp(self, sampler, type, value);
}

static void InstallD3D9Hooks() {
    void* pDev = *g_RwD3D9Device;
    if (!pDev) return;
    void** vtbl = *(void***)pDev;
    if (!vtbl) return;

    HookVtableSlot(vtbl, 0,  (void*)&Hook_QueryInterface,   (void**)&g_origQI);
    HookVtableSlot(vtbl, 16, (void*)&Hook_Reset,            (void**)&g_origReset);
    HookVtableSlot(vtbl, 17, (void*)&Hook_Present,          (void**)&g_origPresent);
    HookVtableSlot(vtbl, 57, (void*)&Hook_SetRenderState,   (void**)&g_origSetRS);
    HookVtableSlot(vtbl, 59, (void*)&Hook_CreateStateBlock, (void**)&g_origCreateSB);
    HookVtableSlot(vtbl, 60, (void*)&Hook_BeginStateBlock,  (void**)&g_origBeginSB);
    HookVtableSlot(vtbl, 61, (void*)&Hook_EndStateBlock,    (void**)&g_origEndSB);
    HookVtableSlot(vtbl, 65, (void*)&Hook_SetTexture,       (void**)&g_origSetTex);
    HookVtableSlot(vtbl, 69, (void*)&Hook_SetSamplerState,  (void**)&g_origSetSamp);
}

static DWORD WINAPI InitThread(LPVOID) {
    while (*g_GameState != 9 || *g_RwD3D9Device == nullptr) {
        Sleep(250);
    }
    Sleep(2500);

    const bool useAvx2 = HasAvx2FmaBmi();
    InstallMingwSjLjFastPath(&g_vorbisCtx);
    InstallMingwSjLjFastPath(&g_crashlogCtx);
    InstallSampPoolCacheHooks(useAvx2);
    InstallUsp10CacheHooks();
    InstallRwMathHooks(useAvx2);
    InstallD3D9Hooks();
    return 0;
}

extern "C" BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
        HANDLE hThread = CreateThread(nullptr, 0, InitThread, nullptr, 0, nullptr);
        if (hThread) CloseHandle(hThread);
    }
    return TRUE;
}
