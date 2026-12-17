#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstdarg>
#include <vector>

static void logf(const char* fmt, ...) {
    char buf[1024];
    va_list ap; va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    OutputDebugStringA(buf);
    FILE* f = fopen("patch.log", "a");
    if (f) { fputs(buf, f); fclose(f); }
}

struct Pattern {
    std::vector<uint8_t> bytes;
    std::vector<char>    mask;
    size_t               patch_offset;
};

static std::vector<Pattern> build_patterns() {
    std::vector<Pattern> v;
    // call rel32                    E8 ?? ?? ?? ??          +0
    // movsxd rdi, eax               48 63 F8                +5  <-- patched
    // xorps xmm0, xmm0              0F 57 C0                +8
    // movups [rbp+40h], xmm0        0F 11 45 40             +11
    // mov [rbp+50h], r12            4C 89 65 50             +15
    // mov qword [rbp+58h], 0Fh      48 C7 45 58 0F 00 00 00 +19
    // mov byte [rbp+40h], 0         C6 45 40 00             +27
    // cmp edi, 5                    83 FF 05                +31
    v.push_back({
        { 0xE8,0,0,0,0, 0x48,0x63,0xF8, 0x0F,0x57,0xC0, 0x0F,0x11,0x45,0x40,
          0x4C,0x89,0x65,0x50, 0x48,0xC7,0x45,0x58,0x0F,0x00,0x00,0x00,
          0xC6,0x45,0x40,0x00, 0x83,0xFF,0x05 },
        { 'x','?','?','?','?', 'x','x','x', 'x','x','x', 'x','x','x','x',
          'x','x','x','x', 'x','x','x','x','x','x','x','x',
          'x','x','x','x', 'x','x','x' },
        5 });
    // fallback: same shape, stack offsets wildcarded (survives small rebuilds)
    v.push_back({
        { 0xE8,0,0,0,0, 0x48,0x63,0xF8, 0x0F,0x57,0xC0, 0x0F,0x11,0x45,0,
          0x4C,0x89,0x65,0, 0x48,0xC7,0x45,0,0x0F,0x00,0x00,0x00,
          0xC6,0x45,0,0x00, 0x83,0xFF,0x05 },
        { 'x','?','?','?','?', 'x','x','x', 'x','x','x', 'x','x','x','?',
          'x','x','x','?', 'x','x','x','?','x','x','x','x',
          'x','x','?','x', 'x','x','x' },
        5 });
    return v;
}

static bool readable(const void* p, size_t len) {
    MEMORY_BASIC_INFORMATION mbi;
    auto cur = reinterpret_cast<const uint8_t*>(p);
    auto end = cur + len;
    while (cur < end) {
        if (!VirtualQuery(cur, &mbi, sizeof(mbi))) return false;
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))) return false;
        cur = reinterpret_cast<const uint8_t*>(mbi.BaseAddress) + mbi.RegionSize;
    }
    return true;
}

// SEH-guarded compare (no C++ objects allowed in a __try function)
static int match_at(const uint8_t* at, const uint8_t* bytes, const char* mask, size_t plen) {
    __try {
        for (size_t j = 0; j < plen; j++)
            if (mask[j] == 'x' && at[j] != bytes[j]) return 0;
        return 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
}

static bool g_logged_sections = false;

static std::vector<uint8_t*> scan_pattern(HMODULE mod, const Pattern& p) {
    std::vector<uint8_t*> hits;
    uint8_t* base = reinterpret_cast<uint8_t*>(mod);
    if (!base) return hits;
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return hits;
    auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return hits;
    auto sec = IMAGE_FIRST_SECTION(nt);
    size_t plen = p.bytes.size();
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++) {
        char name[9] = {};
        memcpy(name, sec->Name, 8);
        bool exec = (sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        uint8_t* start = base + sec->VirtualAddress;
        size_t len = sec->Misc.VirtualSize;
        bool rd = exec && readable(start, len);
        if (!g_logged_sections)
            logf("  section %-8s rva=%08lX size=%08zX exec=%d readable=%d\n",
                 name, sec->VirtualAddress, len, exec, rd);
        if (!exec) continue;
        if (!rd) { logf("  skip %s: not fully readable\n", name); continue; }
        if (len < plen) continue;
        for (size_t pos = 0; pos + plen <= len; ) {
            int m = match_at(start + pos, p.bytes.data(), p.mask.data(), plen);
            if (m < 0) { logf("  access violation reading %s+%zX, abandoning section\n", name, pos); break; }
            if (m) { hits.push_back(start + pos); pos += plen; } else pos++;
        }
    }
    g_logged_sections = true;
    return hits;
}

static bool patch_three(uint8_t* dst) {
    if (dst[0] != 0x48 || dst[1] != 0x63 || dst[2] != 0xF8) {
        logf("  %p: unexpected bytes %02X %02X %02X (already patched?)\n", dst, dst[0], dst[1], dst[2]);
        return false;
    }
    DWORD oldProt = 0;
    if (!VirtualProtect(dst, 3, PAGE_EXECUTE_READWRITE, &oldProt)) {
        logf("  %p: VirtualProtect failed (%lu)\n", dst, GetLastError());
        return false;
    }
    dst[0] = 0x6A; dst[1] = 0x03; dst[2] = 0x5F; // push 3; pop rdi
    DWORD dummy = 0;
    VirtualProtect(dst, 3, oldProt, &dummy);
    FlushInstructionCache(GetCurrentProcess(), dst, 3);
    return true;
}

static DWORD WINAPI patch_thread(LPVOID) {
    HMODULE mod = GetModuleHandleW(nullptr);
    wchar_t exe[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    logf("proxy loaded, main module=%p exe=%ls\n", mod, exe);
    auto pats = build_patterns();
    int patched = 0, attempt = 0;
    std::vector<size_t> last(pats.size(), SIZE_MAX);
    for (; attempt < 100 && patched == 0; attempt++) {
        for (size_t pi = 0; pi < pats.size(); pi++) {
            auto hits = scan_pattern(mod, pats[pi]);
            if (hits.size() != last[pi]) { // log only when the count changes
                logf("attempt %d: pattern %zu -> %zu hit(s)\n", attempt, pi, hits.size());
                for (size_t k = 0; k < hits.size() && k < 8; k++)
                    logf("  hit at %p (rva %llX)\n", hits[k],
                         (unsigned long long)(hits[k] - reinterpret_cast<uint8_t*>(mod)));
                last[pi] = hits.size();
            }
            if (hits.empty()) continue;
            if (pi > 0 && hits.size() > 1) {
                if (last[pi] == hits.size() && attempt == 0)
                    logf("  pattern %zu ambiguous, skipping\n", pi);
                continue;
            }
            for (auto* h : hits) {
                if (patch_three(h + pats[pi].patch_offset)) {
                    logf("patched at %p\n", h + pats[pi].patch_offset);
                    patched++;
                }
            }
        }
        if (patched == 0) Sleep(100);
    }
    if (patched == 0) logf("NO PATCH APPLIED after %d attempts\n", attempt);
    else logf("done: %d patch(es) after %d attempt(s)\n", patched, attempt);
    return 0;
}

// ---- dxgi forwarding: pointers used by the jmp stubs in dxgi_stubs.asm ----
#define DXGI_EXPORTS(X) \
    X(ApplyCompatResolutionQuirking) X(CompatString) X(CompatValue) X(DXGIDumpJournal) \
    X(PIXBeginCapture) X(PIXEndCapture) X(PIXGetCaptureState) X(SetAppCompatStringPointer) \
    X(UpdateHMDEmulationStatus) X(CreateDXGIFactory) X(CreateDXGIFactory1) X(CreateDXGIFactory2) \
    X(DXGID3D10CreateDevice) X(DXGID3D10CreateLayeredDevice) X(DXGID3D10GetLayeredDeviceSize) \
    X(DXGID3D10RegisterLayers) X(DXGIDeclareAdapterRemovalSupport) \
    X(DXGIDisableVBlankVirtualization) X(DXGIGetDebugInterface1) X(DXGIReportAdapterConfiguration)

extern "C" {
#define X(n) FARPROC p_##n = nullptr;
DXGI_EXPORTS(X)
#undef X
}

static HMODULE g_real_dxgi = nullptr;

static bool load_real_dxgi() {
    wchar_t path[MAX_PATH];
    UINT n = GetSystemDirectoryW(path, MAX_PATH);
    if (n == 0 || n > MAX_PATH - 12) return false;
    wcscat_s(path, L"\\dxgi.dll");
    g_real_dxgi = LoadLibraryW(path);
    if (!g_real_dxgi) { logf("failed to load real dxgi.dll (%lu)\n", GetLastError()); return false; }
#define X(n) p_##n = GetProcAddress(g_real_dxgi, #n);
    DXGI_EXPORTS(X)
#undef X
    return true;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_DETACH) {
        if (!reserved && g_real_dxgi) FreeLibrary(g_real_dxgi);
        return TRUE;
    }
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinst);
        if (!load_real_dxgi()) return FALSE;
        // spawn thread to avoid loader lock
        HANDLE t = CreateThread(nullptr, 0, patch_thread, nullptr, 0, nullptr);
        if (t) CloseHandle(t);
    }
    return TRUE;
}