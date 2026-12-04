#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static_assert(sizeof(void*) == 4, "FastExit.asi must be built for Win32.");

namespace {
constexpr DWORD kGtaLoadStateRva = 0x88D4C0;
constexpr DWORD kGtaHwndRva = 0x88CF88;
constexpr DWORD kGtaQuitCallRva = 0x17BA5F;
constexpr DWORD kGtaDrawQuitScreenRva = 0x17D860;
constexpr DWORD kMaxWaitForWindowMs = 30000;
constexpr DWORD kMaxWaitForSampMs = 300000;

struct SampVersion {
    DWORD entryPointRva;
    DWORD quitThunkRva;
    DWORD quitBodyRva;
    DWORD netGameSlotRva;
};

constexpr SampVersion kSampVersions[] = {
    {0x31DF13, 0x064D70, 0x0B28B0, 0x21A0F8}, // R1
    {0x3195DD, 0x064E40, 0x0B2A80, 0x21A100}, // R2
    {0x0CC490, 0x068270, 0x0C46C0, 0x26E8DC}, // R3
    {0x0CC4D0, 0x068270, 0x0C4700, 0x26E8DC}, // R3-1, Arizona с тем же обработчиком
    {0x0CBCB0, 0x0689A0, 0x0C3E90, 0x26EA0C}, // R4
    {0x0CBCD0, 0x0689E0, 0x0C3EC0, 0x26EA0C}, // R4-2
    {0x0CBC90, 0x0689E0, 0x0C3E80, 0x26EB94}, // R5-1 / R5-2
    {0x0FDB60, 0x068420, 0x0C5550, 0x2ACA24}, // DL-R1 / DL-R1-2
};

WNDPROC g_previousWndProc;

const IMAGE_OPTIONAL_HEADER32& ImageHeader(const BYTE* base) {
    // base получен от загрузчика Windows и указывает на уже отображённый PE32.
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    return reinterpret_cast<const IMAGE_NT_HEADERS32*>(base + dos->e_lfanew)->OptionalHeader;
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

[[noreturn]] void __cdecl KillGame() {
    TerminateProcess(GetCurrentProcess(), 0);
    ExitProcess(0); // Запасной выход, если TerminateProcess вернёт ошибку.
}

DWORD RelativeKillBranch(const BYTE* nextInstruction) {
    return reinterpret_cast<DWORD>(&KillGame) - reinterpret_cast<DWORD>(nextInstruction);
}

template<typename Word>
void ExchangeCode(BYTE* address, Word expected, Word replacement) {
    DWORD oldProtection;
    if (!VirtualProtect(address, sizeof(Word), PAGE_EXECUTE_READWRITE, &oldProtection)) {
        return;
    }

    Word previous;
    if constexpr (sizeof(Word) == sizeof(LONG)) {
        previous = static_cast<Word>(InterlockedCompareExchange(
            reinterpret_cast<volatile LONG*>(address), static_cast<LONG>(replacement), static_cast<LONG>(expected)));
    } else {
        previous = static_cast<Word>(InterlockedCompareExchange64(
            reinterpret_cast<volatile LONG64*>(address), static_cast<LONG64>(replacement), static_cast<LONG64>(expected)));
    }

    DWORD unusedProtection;
    VirtualProtect(address, sizeof(Word), oldProtection, &unusedProtection);
    if (previous == expected) {
        FlushInstructionCache(GetCurrentProcess(), address, sizeof(Word));
    }
}

void PatchGtaQuit(BYTE* base) {
    auto* const call = base + kGtaQuitCallRva;
    const auto* const draw = base + kGtaDrawQuitScreenRva;
    if (!IsExecutableRange(call - 2, 9) || !IsExecutableRange(draw, 6)
        || call[-2] != 0xEB || call[-1] != 0x0C || call[0] != 0xE8 || call[5] != 0xEB || call[6] != 0x05
        || *reinterpret_cast<const DWORD*>(draw) != 0x5614EC83 || draw[4] != 0x8B || draw[5] != 0xF1) {
        return;
    }

    // Меняем только выровненный операнд call. DrawQuitGameScreen не вызывается.
    ExchangeCode(call + 1, kGtaDrawQuitScreenRva - kGtaQuitCallRva - 5, RelativeKillBranch(call + 5));
}

ULONGLONG JumpInstruction(DWORD displacement) {
    return (static_cast<ULONGLONG>(displacement) << 8) | 0xE9;
}

void RedirectQuitJump(BYTE* site, ULONGLONG expected) {
    constexpr ULONGLONG tailMask = 0xFFFFFF0000000000ull;
    ExchangeCode(site, expected, (expected & tailMask) | JumpInstruction(RelativeKillBranch(site + 5)));
}

void PatchSampQuit(BYTE* base) {
    const auto& image = ImageHeader(base);
    for (const auto& version : kSampVersions) {
        if (version.entryPointRva != image.AddressOfEntryPoint) {
            continue;
        }
        if (version.netGameSlotRva + sizeof(DWORD) > image.SizeOfImage) {
            return;
        }
        auto* const body = base + version.quitBodyRva;
        if (!IsExecutableRange(body, sizeof(ULONGLONG))) {
            return;
        }

        constexpr ULONGLONG bodyTail = 0x74C0850000000000ull;
        constexpr ULONGLONG opcodeAndTailMask = 0xFFFFFF00000000FFull;
        const ULONGLONG slot = reinterpret_cast<DWORD>(base + version.netGameSlotRva);
        const ULONGLONG expected = bodyTail | (slot << 8) | 0xA1;
        const auto original = *reinterpret_cast<const volatile ULONGLONG*>(body);
        if (original == expected) {
            // Штатный mov eax,[netGameSlot], включая прямой вызов тела.
            RedirectQuitJump(body, expected);
        } else if ((original & opcodeAndTailMask) != (bodyTail | 0xE9)) {
            return;
        }

        // Обе чат-команды используют этот переход даже при перехвате тела SAMPFUNCS.
        auto* const thunk = base + version.quitThunkRva;
        if (IsExecutableRange(thunk, sizeof(ULONGLONG))) {
            constexpr ULONGLONG thunkTail = 0xCCCCCC0000000000ull;
            const DWORD displacement = version.quitBodyRva - version.quitThunkRva - 5;
            RedirectQuitJump(thunk, thunkTail | JumpInstruction(displacement));
        }
        return;
    }
}

LRESULT CALLBACK HookGtaWndProc(HWND window, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_CLOSE || (msg == WM_SYSCOMMAND && (wp & 0xFFF0) == SC_CLOSE)) {
        KillGame();
    }
    return CallWindowProcA(g_previousWndProc, window, msg, wp, lp);
}

bool InstallWindowCloseHook(HWND window) {
    if (!window) {
        return false;
    }

    g_previousWndProc = reinterpret_cast<WNDPROC>(GetWindowLongA(window, GWL_WNDPROC));
    if (!g_previousWndProc) {
        return false;
    }

    const LONG previous = SetWindowLongA(window, GWL_WNDPROC, reinterpret_cast<LONG>(&HookGtaWndProc));
    if (!previous) {
        return false;
    }
    g_previousWndProc = reinterpret_cast<WNDPROC>(previous);
    return true;
}

bool IsSupportedGta(const BYTE* base) {
    const auto& image = ImageHeader(base);
    const auto* signature = base + 0x1000;
    if (reinterpret_cast<DWORD>(base) != image.ImageBase || image.SizeOfImage < kGtaLoadStateRva + sizeof(DWORD)
        || !IsExecutableRange(signature, sizeof(DWORD))) {
        return false;
    }
    const DWORD entry = *reinterpret_cast<const DWORD*>(signature);
    return entry == 0x53EC8B55 || entry == 0x16197BE9; // compact, Hoodlum
}

DWORD WINAPI InitializePlugin(void*) {
    auto* const gta = reinterpret_cast<BYTE*>(GetModuleHandleW(nullptr));
    const bool knownGta = IsSupportedGta(gta);
    if (knownGta) {
        PatchGtaQuit(gta);
    }

    const auto* const loadState = reinterpret_cast<const volatile DWORD*>(gta + kGtaLoadStateRva);
    const auto* const window = reinterpret_cast<const volatile HWND*>(gta + kGtaHwndRva);
    const DWORD started = GetTickCount();
    DWORD sampWaitStarted = started;
    bool windowPending = knownGta;
    bool sampPending = true;
    do {
        const DWORD now = GetTickCount();
        if (windowPending && (now - started >= kMaxWaitForWindowMs || InstallWindowCloseHook(*window))) {
            windowPending = false;
        }
        if (sampPending) {
            HMODULE samp;
            if (knownGta && *loadState < 9) {
                sampWaitStarted = now;
            } else if (GetModuleHandleExW(0, L"samp.dll", &samp)) {
                PatchSampQuit(reinterpret_cast<BYTE*>(samp));
                FreeLibrary(samp);
                sampPending = false;
            } else if (now - sampWaitStarted >= kMaxWaitForSampMs) {
                sampPending = false;
            }
        }
        if (windowPending || sampPending) {
            Sleep(windowPending ? 50 : 100);
        }
    } while (windowPending || sampPending);
    return 0;
}
} // namespace

extern "C" BOOL WINAPI DllMain(HMODULE module, DWORD reason, LPVOID) {
    // Установленные перехваты должны жить до завершения процесса.
    if (reason == DLL_PROCESS_ATTACH && GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
            reinterpret_cast<LPCWSTR>(module), &module)) {
#ifdef NDEBUG
        DisableThreadLibraryCalls(module);
#endif
        if (const HANDLE thread = CreateThread(nullptr, 0, InitializePlugin, nullptr, 0, nullptr)) {
            CloseHandle(thread);
        }
    }
    return TRUE;
}
