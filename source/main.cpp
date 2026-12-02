#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static_assert(sizeof(void*) == 4, "FastExit.asi must be built for Win32.");

namespace {
constexpr DWORD kGtaLoadStateRva = 0x0088D4C0;
constexpr DWORD kGtaHwndRva = 0x0088CF88;
constexpr DWORD kGtaQuitCallRva = 0x0017BA5F;
constexpr DWORD kGtaDrawQuitScreenRva = 0x0017D860;
constexpr DWORD kMaxWaitForSampMs = 300000;
constexpr DWORD kMaxWaitForWindowMs = 30000;
constexpr WCHAR kIniName[] = L"FastExit.ini";
constexpr WCHAR kIniSection[] = L"Settings";
constexpr WCHAR kIniKey[] = L"Exit mode";

struct SampVersion {
    DWORD entryPointRva;
    DWORD quitBodyRva;
    DWORD netGameSlotRva;
};

constexpr SampVersion kSampVersions[] = {
    {0x31DF13, 0x0B28B0, 0x21A0F8}, // R1
    {0x3195DD, 0x0B2A80, 0x21A100}, // R2
    {0x0CC490, 0x0C46C0, 0x26E8DC}, // R3
    {0x0CC4D0, 0x0C4700, 0x26E8DC}, // R3-1
    {0x0CBCB0, 0x0C3E90, 0x26EA0C}, // R4
    {0x0CBCD0, 0x0C3EC0, 0x26EA0C}, // R4-2
    {0x0CBC90, 0x0C3E80, 0x26EB94}, // R5-1 / R5-2
    {0x0FDB60, 0x0C5550, 0x2ACA24}, // DL-R1 / DL-R1-2
};

unsigned g_exitMode;
WNDPROC g_gtaWndProc;
using DrawQuitScreen = void(__thiscall*)(void*);
DrawQuitScreen g_drawQuitScreen;
const DWORD* g_sampNetGameSlot;
const void* g_sampQuitContinuation;

const IMAGE_OPTIONAL_HEADER32* GetImageHeader(HMODULE module) {
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return nullptr;
    }

    const auto* bytes = reinterpret_cast<const BYTE*>(module);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS32*>(bytes + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        return nullptr;
    }
    return &nt->OptionalHeader;
}

bool ContainsRva(DWORD imageSize, DWORD rva, DWORD size) {
    return rva < imageSize && size <= imageSize - rva;
}

bool IsExecutableRange(const void* address, SIZE_T size) {
    MEMORY_BASIC_INFORMATION region;
    if (!VirtualQuery(address, &region, sizeof(region)) || region.State != MEM_COMMIT) {
        return false;
    }

    constexpr DWORD readableCode = PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    const auto offset = reinterpret_cast<ULONG_PTR>(address) - reinterpret_cast<ULONG_PTR>(region.BaseAddress);
    return (region.Protect & readableCode) && !(region.Protect & PAGE_GUARD)
        && size <= region.RegionSize - offset;
}

bool BuildIniPath(HMODULE module, WCHAR (&path)[MAX_PATH]) {
    const DWORD length = GetModuleFileNameW(module, path, MAX_PATH);
    if (!length || length >= MAX_PATH) {
        return false;
    }

    WCHAR* name = path + length;
    while (name != path && name[-1] != L'\\' && name[-1] != L'/') {
        --name;
    }
    if (name == path || path + MAX_PATH - name < ARRAYSIZE(kIniName)) {
        return false;
    }
    for (unsigned i = 0; i < ARRAYSIZE(kIniName); ++i) {
        name[i] = kIniName[i];
    }
    return true;
}

void CreateDefaultIni(const WCHAR* path) {
    const HANDLE file = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return;
    }

    constexpr char body[] =
        "[Settings]\r\n"
        "; 0 — штатный выход; 1 — ExitProcess; 2 — TerminateProcess.\r\n"
        "; Меню GTA, /q и /quit в SA:MP, Alt+F4 и кнопка закрытия окна.\r\n"
        "Exit mode=0\r\n";
    DWORD written;
    WriteFile(file, body, sizeof(body) - 1, &written, nullptr);
    CloseHandle(file);
}

unsigned ParseExitMode(const WCHAR* text) {
    while (*text == L' ' || (*text >= L'\t' && *text <= L'\r')) {
        ++text;
    }
    if (*text == L'+') {
        ++text;
    }

    unsigned value = 0;
    while (*text >= L'0' && *text <= L'9') {
        if (value < 2) {
            value = value * 10 + (*text - L'0');
            if (value > 2) {
                value = 2;
            }
        }
        ++text;
    }
    return *text ? 0 : value;
}

unsigned LoadExitMode(HMODULE module) {
    WCHAR path[MAX_PATH];
    if (!BuildIniPath(module, path)) {
        return 0;
    }
    CreateDefaultIni(path);

    WCHAR raw[64];
    GetPrivateProfileStringW(kIniSection, kIniKey, L"0", raw, ARRAYSIZE(raw), path);
    const unsigned mode = ParseExitMode(raw);
    const WCHAR normalized[] = {static_cast<WCHAR>(L'0' + mode), L'\0'};
    WritePrivateProfileStringW(kIniSection, kIniKey, normalized, path);
    return mode;
}

void HardExitIfEnabled() {
    if (g_exitMode == 1) {
        ExitProcess(0);
    }
    if (g_exitMode == 2) {
        TerminateProcess(GetCurrentProcess(), 0);
    }
}

template<typename Target>
DWORD RelativeBranch(Target* target, const void* nextInstruction) {
    // В x86 адрес назначения вычисляется по модулю 2^32.
    return reinterpret_cast<DWORD>(target) - reinterpret_cast<DWORD>(nextInstruction);
}

template<typename Word>
bool ExchangeCode(void* address, Word expected, Word replacement) {
    if ((reinterpret_cast<DWORD>(address) & (sizeof(Word) - 1)) || !IsExecutableRange(address, sizeof(Word))) {
        return false;
    }

    DWORD oldProtection;
    if (!VirtualProtect(address, sizeof(Word), PAGE_EXECUTE_READWRITE, &oldProtection)) {
        return false;
    }

    Word previous;
    if constexpr (sizeof(Word) == sizeof(LONG)) {
        previous = static_cast<Word>(InterlockedCompareExchange(
            static_cast<volatile LONG*>(address), static_cast<LONG>(replacement), static_cast<LONG>(expected)));
    } else {
        previous = static_cast<Word>(InterlockedCompareExchange64(
            static_cast<volatile LONG64*>(address), static_cast<LONG64>(replacement), static_cast<LONG64>(expected)));
    }

    DWORD unusedProtection;
    VirtualProtect(address, sizeof(Word), oldProtection, &unusedProtection);
    if (previous != expected) {
        return false;
    }
    FlushInstructionCache(GetCurrentProcess(), address, sizeof(Word));
    return true;
}

void __fastcall HookGtaQuitScreen(void* menu) {
    g_drawQuitScreen(menu);
    HardExitIfEnabled();
}

bool InstallGtaQuitHook(HMODULE module, DWORD imageSize) {
    auto* const base = reinterpret_cast<BYTE*>(module);
    auto* const call = base + kGtaQuitCallRva;
    auto* const draw = base + kGtaDrawQuitScreenRva;
    if (!ContainsRva(imageSize, kGtaQuitCallRva - 2, 9) || !ContainsRva(imageSize, kGtaDrawQuitScreenRva, 6)
        || !IsExecutableRange(call - 2, 9) || !IsExecutableRange(draw, 6)) {
        return false;
    }
    if (call[-2] != 0xEB || call[-1] != 0x0C || call[0] != 0xE8 || call[5] != 0xEB || call[6] != 0x05
        || *reinterpret_cast<const DWORD*>(draw) != 0x5614EC83 || draw[4] != 0x8B || draw[5] != 0xF1) {
        return false;
    }

    // DrawQuitGameScreen сохраняет настройки GTA и выставляет флаг выхода.
    g_drawQuitScreen = reinterpret_cast<DrawQuitScreen>(draw);
    return ExchangeCode(call + 1, RelativeBranch(draw, call + 5), RelativeBranch(&HookGtaQuitScreen, call + 5));
}

__declspec(naked) void __cdecl CallOriginalSampQuit() {
    __asm {
        mov eax, g_sampNetGameSlot
        mov eax, [eax]
        jmp dword ptr [g_sampQuitContinuation]
    }
}

void __cdecl HookSampQuit() {
    CallOriginalSampQuit();
    HardExitIfEnabled();
}

bool InstallSampQuitHook(HMODULE module, DWORD imageSize, const SampVersion& version) {
    if (!ContainsRva(imageSize, version.quitBodyRva, sizeof(ULONGLONG))
        || !ContainsRva(imageSize, version.netGameSlotRva, sizeof(DWORD))) {
        return false;
    }

    auto* const base = reinterpret_cast<BYTE*>(module);
    auto* const body = base + version.quitBodyRva;
    g_sampNetGameSlot = reinterpret_cast<const DWORD*>(base + version.netGameSlotRva);
    g_sampQuitContinuation = body + 5;

    // mov eax,[netGameSlot]; test eax,eax; первые 8 байт включают opcode jz.
    // Меняем только mov на jmp. Обёртка воспроизводит mov и выполняет весь оригинал.
    constexpr ULONGLONG suffix = 0x74C0850000000000ull;
    const ULONGLONG expected = suffix | (static_cast<ULONGLONG>(reinterpret_cast<DWORD>(g_sampNetGameSlot)) << 8) | 0xA1;
    const ULONGLONG replacement = suffix | (static_cast<ULONGLONG>(RelativeBranch(&HookSampQuit, body + 5)) << 8) | 0xE9;
    return ExchangeCode(body, expected, replacement);
}

void ApplySampQuitHook(HMODULE module) {
    const auto* image = GetImageHeader(module);
    if (image) {
        for (const auto& version : kSampVersions) {
            if (version.entryPointRva == image->AddressOfEntryPoint) {
                InstallSampQuitHook(module, image->SizeOfImage, version);
                break;
            }
        }
    }
}

LRESULT CALLBACK HookGtaWndProc(HWND window, UINT msg, WPARAM wp, LPARAM lp) {
    if ((msg == WM_SYSCOMMAND && (wp & 0xFFF0) == SC_CLOSE) || msg == WM_CLOSE) {
        HardExitIfEnabled();
    }
    return CallWindowProcA(g_gtaWndProc, window, msg, wp, lp);
}

bool InstallWindowCloseHook(HWND window) {
    if (!window || !IsWindow(window)) {
        return false;
    }

    g_gtaWndProc = reinterpret_cast<WNDPROC>(GetWindowLongPtrA(window, GWLP_WNDPROC));
    if (!g_gtaWndProc) {
        return false;
    }
    const LONG_PTR previous = SetWindowLongPtrA(window, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(&HookGtaWndProc));
    if (!previous) {
        return false;
    }
    g_gtaWndProc = reinterpret_cast<WNDPROC>(previous);
    return true;
}

bool IsSupportedGta(HMODULE module, const IMAGE_OPTIONAL_HEADER32* image) {
    if (!image || reinterpret_cast<DWORD>(module) != image->ImageBase
        || !ContainsRva(image->SizeOfImage, kGtaLoadStateRva, sizeof(DWORD))) {
        return false;
    }
    const auto* textStart = reinterpret_cast<const DWORD*>(reinterpret_cast<const BYTE*>(module) + 0x1000);
    if (!IsExecutableRange(textStart, sizeof(*textStart))) {
        return false;
    }
    return *textStart == 0x53EC8B55 || *textStart == 0x16197BE9; // compact, Hoodlum
}

DWORD WINAPI InitializePlugin(void* module) {
    g_exitMode = LoadExitMode(static_cast<HMODULE>(module));
    if (!g_exitMode) {
        return 0;
    }

    HMODULE self;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
        reinterpret_cast<LPCWSTR>(&InitializePlugin), &self)) {
        return 0;
    }

    const HMODULE gta = GetModuleHandleW(nullptr);
    const auto* image = GetImageHeader(gta);
    const bool knownGta = IsSupportedGta(gta, image);
    if (knownGta) {
        InstallGtaQuitHook(gta, image->SizeOfImage);
    }

    const auto* base = reinterpret_cast<const BYTE*>(gta);
    const auto* loadState = reinterpret_cast<const volatile DWORD*>(base + kGtaLoadStateRva);
    const auto* window = reinterpret_cast<const volatile HWND*>(base + kGtaHwndRva);
    const DWORD windowWaitStarted = GetTickCount();
    DWORD sampWaitStarted = windowWaitStarted;
    bool windowPending = knownGta;
    bool sampPending = true;
    while (windowPending || sampPending) {
        const DWORD now = GetTickCount();
        if (windowPending && (now - windowWaitStarted >= kMaxWaitForWindowMs || InstallWindowCloseHook(*window))) {
            windowPending = false;
        }
        if (sampPending) {
            if (knownGta && *loadState < 9) {
                sampWaitStarted = now;
            } else {
                HMODULE samp;
                if (GetModuleHandleExW(0, L"samp.dll", &samp)) {
                    ApplySampQuitHook(samp);
                    FreeLibrary(samp);
                    sampPending = false;
                } else if (now - sampWaitStarted >= kMaxWaitForSampMs) {
                    sampPending = false;
                }
            }
        }
        if (windowPending || sampPending) {
            Sleep(windowPending ? 50 : 100);
        }
    }
    return 0;
}
} // namespace

extern "C" BOOL WINAPI DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
#ifdef NDEBUG
        DisableThreadLibraryCalls(module);
#endif
        if (const HANDLE thread = CreateThread(nullptr, 0, InitializePlugin, module, 0, nullptr)) {
            CloseHandle(thread);
        }
    }
    return TRUE;
}
