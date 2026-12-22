module;

#include <Windows.h>

// Standalone declarations for LoadLibrary/GetProcAddress callers.
// No Core headers or import libraries are required.
export module LocaleEmulatorPlus;

import std.compat;

#pragma pack(push, 8)
export namespace LEP
{
    using NTSTATUS = LONG;
    inline constexpr ULONG LEP_ENVIRONMENT_VERSION = 5;
    inline constexpr ULONG LEP_SAVEDIR_FLAG_AUTO_MIGRATE_COPY = 0x00000001u;
    inline constexpr ULONG LEP_SAVEDIR_FLAG_AUTO_MIGRATE_MOVE = 0x00000002u;
    inline constexpr ULONG LEP_PROXY_MODE_NONE   = 0u;
    inline constexpr ULONG LEP_PROXY_MODE_SOCKS5 = 1u;
    inline constexpr ULONG LEP_PROXY_MODE_HTTP   = 2u;

    struct LOCALE_EMULATOR_PLUS_ENVIRONMENT_BLOCK
    {
        ULONG Size;
        ULONG Version;
        ULONG AnsiCodePage;
        ULONG OemCodePage;
        ULONG LocaleId;
        ULONG FontCharset;
        ULONG RegistryRedirectionMode;
        ULONG HookUILanguageMode;
        WCHAR TimezoneId[128]; // Required, zero-terminated Windows ID.
        WCHAR StandardNameOverride[32]; // Empty uses the resolved default.
        WCHAR DaylightNameOverride[32]; // Empty uses the resolved default.
        ULONG RedirectSaveDir; // 0 = disabled, 1 = enabled.
        ULONG SaveDirFlags; // LEP_SAVEDIR_FLAG_* bits.
        WCHAR SaveDirPath[260]; // Resolved absolute save root path (zero-terminated).
        ULONG EnableFakeTime; // 0 = disabled, 1 = enabled (offset mode).
        ULONG FakeTimeFlags; // Reserved (0 = offset/ticking mode).
        SYSTEMTIME FakeLocalTime; // Target local date/time in the emulated timezone.
        ULONG DisableFullscreen; // 0 = disabled, 1 = prevent fullscreen / display mode switches.
        ULONG DisplayFlags; // Reserved (0).
        ULONG ProxyMode; // 0 = disabled, 1 = SOCKS5, 2 = HTTP CONNECT.
        ULONG ProxyPort; // 1..65535 (host byte order).
        WCHAR ProxyHost[128]; // Proxy host/IP (e.g. L"127.0.0.1", zero-terminated).
    };
    using LEPB = LOCALE_EMULATOR_PLUS_ENVIRONMENT_BLOCK;
    using PLEPB = LEPB*;
    using PLOCALE_EMULATOR_PLUS_ENVIRONMENT_BLOCK = PLEPB;

    // Both exports use this signature. NTSTATUS is signed, not a Win32
    // GetLastError code; success is status >= 0. WINAPI matters on x86.
    using LepCreateProcess_t = NTSTATUS (WINAPI*)(
        PLEPB EnvironmentBlock,
        PCWSTR ApplicationName,
        PWSTR CommandLine,
        PCWSTR CurrentDirectory,
        ULONG CreationFlags,
        LPSTARTUPINFOW StartupInfo,
        LPPROCESS_INFORMATION ProcessInformation,
        LPSECURITY_ATTRIBUTES ProcessAttributes,
        LPSECURITY_ATTRIBUTES ThreadAttributes,
        PVOID Environment,
        HANDLE Token);

    using LepCreateProcess2_t = LepCreateProcess_t;

    static_assert(sizeof(LEPB) == 1240);
    static_assert(offsetof(LEPB, TimezoneId) == 32);
    static_assert(offsetof(LEPB, StandardNameOverride) == 288);
    static_assert(offsetof(LEPB, DaylightNameOverride) == 352);
    static_assert(offsetof(LEPB, RedirectSaveDir) == 416);
    static_assert(offsetof(LEPB, SaveDirFlags) == 420);
    static_assert(offsetof(LEPB, SaveDirPath) == 424);
    static_assert(offsetof(LEPB, EnableFakeTime) == 944);
    static_assert(offsetof(LEPB, FakeTimeFlags) == 948);
    static_assert(offsetof(LEPB, FakeLocalTime) == 952);
    static_assert(offsetof(LEPB, DisableFullscreen) == 968);
    static_assert(offsetof(LEPB, DisplayFlags) == 972);
    static_assert(offsetof(LEPB, ProxyMode) == 976);
    static_assert(offsetof(LEPB, ProxyPort) == 980);
    static_assert(offsetof(LEPB, ProxyHost) == 984);
    static_assert(sizeof(PROCESS_INFORMATION) == (sizeof(PVOID) == 8 ? 24 : 16));
}
#pragma pack(pop)
