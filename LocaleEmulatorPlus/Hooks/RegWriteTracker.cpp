#include "stdafx.h"
#include "RegWriteTracker.h"

namespace
{
    struct K32RegTrackApis
    {
        typedef DWORD  (WINAPI *PFN_GetEnvironmentVariableW)(LPCWSTR, LPWSTR, DWORD);
        typedef BOOL   (WINAPI *PFN_CreateDirectoryW)(LPCWSTR, LPSECURITY_ATTRIBUTES);
        typedef HANDLE (WINAPI *PFN_CreateFileW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
        typedef BOOL   (WINAPI *PFN_ReadFile)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
        typedef BOOL   (WINAPI *PFN_WriteFile)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
        typedef BOOL   (WINAPI *PFN_CloseHandle)(HANDLE);
        typedef DWORD  (WINAPI *PFN_SetFilePointer)(HANDLE, LONG, PLONG, DWORD);

        PFN_GetEnvironmentVariableW GetEnvironmentVariableW;
        PFN_CreateDirectoryW        CreateDirectoryW;
        PFN_CreateFileW             CreateFileW;
        PFN_ReadFile                ReadFile;
        PFN_WriteFile               WriteFile;
        PFN_CloseHandle             CloseHandle;
        PFN_SetFilePointer          SetFilePointer;
        BOOL                        Resolved;
    };

    static K32RegTrackApis g_K32 = {};

    struct RegTrackState
    {
        RTL_CRITICAL_SECTION Lock;
        BOOL                 LockInitialized;
        BOOL                 HookInstalled;
        BOOL                 EnvChecked;
        WCHAR                CaptureFile[MAX_PATH * 2];
        ULONG                CaptureFileLen;
        BOOL                 LoadedExisting;

        static const ULONG kMaxKeys = 64;
        WCHAR                RecordedKeys[kMaxKeys][MAX_PATH];
        ULONG                RecordedCount;
    };

    static RegTrackState g_Track = {};
    static DWORD g_TlsInTrack = TLS_OUT_OF_INDEXES;

    static PVOID ResolveExportWithForwarders(PVOID Module, PCSTR Name)
    {
        if (Module == nullptr || Name == nullptr)
            return nullptr;
        ANSI_STRING AnsiName;
        RtlInitAnsiString(&AnsiName, Name);
        PVOID Proc = nullptr;
        if (NT_SUCCESS(LdrGetProcedureAddress(Module, &AnsiName, 0, &Proc)))
            return Proc;
        return Nt_GetProcAddress(Module, Name);
    }

    static BOOL EnsureK32Apis()
    {
        if (g_K32.Resolved)
            return TRUE;

        PVOID K32 = GetKernel32Handle();
        if (K32 == nullptr)
            return FALSE;

        g_K32.GetEnvironmentVariableW = (K32RegTrackApis::PFN_GetEnvironmentVariableW)ResolveExportWithForwarders(K32, "GetEnvironmentVariableW");
        g_K32.CreateDirectoryW        = (K32RegTrackApis::PFN_CreateDirectoryW)ResolveExportWithForwarders(K32, "CreateDirectoryW");
        g_K32.CreateFileW             = (K32RegTrackApis::PFN_CreateFileW)ResolveExportWithForwarders(K32, "CreateFileW");
        g_K32.ReadFile                = (K32RegTrackApis::PFN_ReadFile)ResolveExportWithForwarders(K32, "ReadFile");
        g_K32.WriteFile               = (K32RegTrackApis::PFN_WriteFile)ResolveExportWithForwarders(K32, "WriteFile");
        g_K32.CloseHandle             = (K32RegTrackApis::PFN_CloseHandle)ResolveExportWithForwarders(K32, "CloseHandle");
        g_K32.SetFilePointer          = (K32RegTrackApis::PFN_SetFilePointer)ResolveExportWithForwarders(K32, "SetFilePointer");

        g_K32.Resolved =
            g_K32.GetEnvironmentVariableW != nullptr &&
            g_K32.CreateDirectoryW != nullptr &&
            g_K32.CreateFileW != nullptr &&
            g_K32.ReadFile != nullptr &&
            g_K32.WriteFile != nullptr &&
            g_K32.CloseHandle != nullptr &&
            g_K32.SetFilePointer != nullptr;
        return g_K32.Resolved;
    }

    static WCHAR ToLowerAsciiW(WCHAR c)
    {
        return (c >= L'A' && c <= L'Z') ? (WCHAR)(c + (L'a' - L'A')) : c;
    }

    static ULONG StrLenW(PCWSTR s)
    {
        if (s == nullptr)
            return 0;
        ULONG n = 0;
        while (s[n] != 0)
            ++n;
        return n;
    }

    static BOOL EqualsIgnoreCaseRangeW(PCWSTR a, PCWSTR b, ULONG Len)
    {
        for (ULONG i = 0; i < Len; ++i)
        {
            if (ToLowerAsciiW(a[i]) != ToLowerAsciiW(b[i]))
                return FALSE;
        }
        return TRUE;
    }

    static BOOL EqualsIgnoreCaseW(PCWSTR a, PCWSTR b)
    {
        if (a == nullptr || b == nullptr)
            return FALSE;
        ULONG i = 0;
        while (a[i] != 0 && b[i] != 0)
        {
            if (ToLowerAsciiW(a[i]) != ToLowerAsciiW(b[i]))
                return FALSE;
            ++i;
        }
        return a[i] == 0 && b[i] == 0;
    }

    static BOOL StartsWithIgnoreCaseW(PCWSTR Text, ULONG TextLen, PCWSTR Prefix, ULONG PrefixLen)
    {
        if (TextLen < PrefixLen)
            return FALSE;
        return EqualsIgnoreCaseRangeW(Text, Prefix, PrefixLen);
    }

    static BOOL IsExcludedTopKey(PCWSTR Top, ULONG Len)
    {
        static const PCWSTR kExcluded[] = {
            L"Microsoft",
            L"Windows",
            L"Windows NT",
            L"Classes",
            L"Policies",
            L"WOW6432Node",
            L"Clients",
            L"RegisteredApplications",
            L"ODBC",
            L"Mozilla",
            L"Google",
            L"Chromium",
            L"Valve",
            L"Steam",
            L"NVIDIA Corporation",
            L"NVIDIA",
            L"AMD",
            L"ATI",
            L"Intel",
            L"Realtek",
            L"Adobe",
            L"Apple Computer, Inc.",
            L"Apple Inc.",
            L"Oracle",
            L"Python",
            L"GitForWindows",
            L"7-Zip",
            L"WinRAR",
            L"LocaleEmulatorPlus",
            L"Magpie",
            L"AppDataLow",
            L"DirectX",
            L"Khronos",
            L"Vulkan",
            L"Unity Technologies",
            L"Wine",
            L"DefaultUserEnvironment",
            L"Environment",
            L"Internet Settings",
            L"Network",
            L"System",
            L"VMware, Inc.",
            L"Discord",
            L"Epic Games",
            L"Tencent",
            L"NetEase",
            L"Baidu",
            L"Alibaba",
            L"LAV",
            L"GNU",
            L"Haali",
            L"Gabest",
            L"CoreCodec",
            L"DivX",
            L"Xvid",
            L"AC3Filter",
            L"K-Lite",
            L"MPC-HC",
            L"VideoLAN",
            L"FFmpeg",
            L"AviSynth",
            L"madVR",
            L"XySubFilter",
            L"VSFilter",
            L"SogouInput",
            L"Sogou",
            L"SogouPY",
            L"BaiduIME",
            L"Rime",
            L"Weasel",
            L"GooglePinyin",
            L"QQPinyin",
            L"ATOK",
            L"RivaTuner",
            L"RivaTuner Statistics Server",
            L"MSI Afterburner",
            L"OBS",
            L"obs-studio",
            L"Overwolf",
            L"Bandicam",
            L"Fraps",
            L"Nahimic",
            L"Razer",
            L"Logitech",
            L"SteelSeries",
            L"ASUS",
            L"Gigabyte",
            L"Creative",
            L"Dolby",
            L"ASIO",
            L"OpenAL",
            L"QtProject",
            L"Trolltech",
            L"BASS",
            L"SDL",
            L"360",
            L"Huorong",
            L"Kaspersky",
            L"ESET",
            L"McAfee",
            L"Symantec",
            L"Avast",
            L"AVG",
            L"Norton",
            L"Sysinternals",
            L"Cygwin",
            L"MSYS2",
        };
        for (ULONG i = 0; i < countof(kExcluded); ++i)
        {
            ULONG ExLen = StrLenW(kExcluded[i]);
            if (ExLen == Len && EqualsIgnoreCaseRangeW(Top, kExcluded[i], Len))
                return TRUE;
        }
        return FALSE;
    }

    static BOOL IsInTrackGuard()
    {
        return g_TlsInTrack != TLS_OUT_OF_INDEXES && TlsGetValue(g_TlsInTrack) != nullptr;
    }

    struct TrackGuard
    {
        TrackGuard()
        {
            if (g_TlsInTrack == TLS_OUT_OF_INDEXES)
                g_TlsInTrack = TlsAlloc();
            if (g_TlsInTrack != TLS_OUT_OF_INDEXES)
                TlsSetValue(g_TlsInTrack, (PVOID)1);
        }
        ~TrackGuard()
        {
            if (g_TlsInTrack != TLS_OUT_OF_INDEXES)
                TlsSetValue(g_TlsInTrack, nullptr);
        }
    };

    static VOID EnsureParentDirsExistW(PCWSTR FilePath)
    {
        WCHAR Buf[MAX_PATH * 2];
        ULONG Len = StrLenW(FilePath);
        if (Len == 0 || Len >= countof(Buf))
            return;
        CopyMemory(Buf, FilePath, (Len + 1) * sizeof(WCHAR));

        LONG LastSlash = -1;
        for (LONG i = (LONG)Len - 1; i >= 0; --i)
        {
            if (Buf[i] == L'\\' || Buf[i] == L'/')
            {
                LastSlash = i;
                break;
            }
        }
        if (LastSlash <= 2)
            return;
        Buf[LastSlash] = 0;

        ULONG DirLen = (ULONG)LastSlash;
        ULONG Start = (DirLen >= 3 && Buf[1] == L':') ? 3 : 0;
        for (ULONG i = Start; i <= DirLen; ++i)
        {
            if (i == DirLen || Buf[i] == L'\\' || Buf[i] == L'/')
            {
                if (i == Start)
                    continue;
                WCHAR Saved = Buf[i];
                Buf[i] = 0;
                g_K32.CreateDirectoryW(Buf, nullptr);
                Buf[i] = Saved;
            }
        }
    }

    static BOOL IsRecordedLocked(PCWSTR Entry)
    {
        for (ULONG i = 0; i < g_Track.RecordedCount; ++i)
        {
            if (EqualsIgnoreCaseW(g_Track.RecordedKeys[i], Entry))
                return TRUE;
        }
        return FALSE;
    }

    static VOID AddRecordedInMemLocked(PCWSTR Entry)
    {
        if (g_Track.RecordedCount >= RegTrackState::kMaxKeys || IsRecordedLocked(Entry))
            return;
        ULONG Len = StrLenW(Entry);
        if (Len == 0 || Len >= MAX_PATH)
            return;
        CopyMemory(g_Track.RecordedKeys[g_Track.RecordedCount], Entry, (Len + 1) * sizeof(WCHAR));
        ++g_Track.RecordedCount;
    }

    static VOID LoadExistingCaptureLocked()
    {
        if (g_Track.LoadedExisting)
            return;
        g_Track.LoadedExisting = TRUE;

        HANDLE hFile = g_K32.CreateFileW(
            g_Track.CaptureFile, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE)
            return;

        WCHAR Buf[8192];
        DWORD BytesRead = 0;
        if (g_K32.ReadFile(hFile, Buf, sizeof(Buf) - sizeof(WCHAR), &BytesRead, nullptr) && BytesRead >= sizeof(WCHAR))
        {
            ULONG CharCount = BytesRead / sizeof(WCHAR);
            Buf[CharCount] = 0;
            ULONG Pos = (CharCount > 0 && Buf[0] == 0xFEFF) ? 1 : 0;
            while (Pos < CharCount)
            {
                ULONG Start = Pos;
                while (Pos < CharCount && Buf[Pos] != L'\r' && Buf[Pos] != L'\n')
                    ++Pos;
                ULONG Len = Pos - Start;
                while (Pos < CharCount && (Buf[Pos] == L'\r' || Buf[Pos] == L'\n'))
                    ++Pos;
                if (Len > 0 && Len < MAX_PATH)
                {
                    WCHAR Line[MAX_PATH];
                    CopyMemory(Line, Buf + Start, Len * sizeof(WCHAR));
                    Line[Len] = 0;
                    AddRecordedInMemLocked(Line);
                }
            }
        }
        g_K32.CloseHandle(hFile);
    }

    static VOID RecordEntryLocked(PCWSTR Entry)
    {
        LoadExistingCaptureLocked();
        if (IsRecordedLocked(Entry))
            return;

        AddRecordedInMemLocked(Entry);
        EnsureParentDirsExistW(g_Track.CaptureFile);

        HANDLE hFile = g_K32.CreateFileW(
            g_Track.CaptureFile, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hFile == INVALID_HANDLE_VALUE)
            return;

        DWORD EndPos = g_K32.SetFilePointer(hFile, 0, nullptr, FILE_END);
        if (EndPos == 0)
        {
            WCHAR Bom = 0xFEFF;
            DWORD Written = 0;
            g_K32.WriteFile(hFile, &Bom, sizeof(Bom), &Written, nullptr);
        }

        ULONG Len = StrLenW(Entry);
        WCHAR Line[MAX_PATH + 4];
        if (Len + 2 < countof(Line))
        {
            CopyMemory(Line, Entry, Len * sizeof(WCHAR));
            Line[Len] = L'\r';
            Line[Len + 1] = L'\n';
            DWORD Written = 0;
            g_K32.WriteFile(hFile, Line, (Len + 2) * sizeof(WCHAR), &Written, nullptr);
        }
        g_K32.CloseHandle(hFile);
    }

    // Parse NT registry path (\REGISTRY\USER\S-1-5-...\Software\... or \REGISTRY\MACHINE\SOFTWARE\...)
    // into "HKCU|Software\..." or "HKLM|SOFTWARE\...". Returns FALSE if system/excluded/unsupported.
    static BOOL ParseTargetRegPath(PCWSTR NtPath, ULONG NtLen, PWSTR OutEntry, ULONG OutCap)
    {
        static const WCHAR kRegUser[] = L"\\REGISTRY\\USER\\";
        static const ULONG kRegUserLen = CONST_STRLEN(kRegUser);
        static const WCHAR kRegMachSw[] = L"\\REGISTRY\\MACHINE\\SOFTWARE\\";
        static const ULONG kRegMachSwLen = CONST_STRLEN(kRegMachSw);
        static const WCHAR kSwPrefix[] = L"Software\\";
        static const ULONG kSwPrefixLen = CONST_STRLEN(kSwPrefix);
        static const WCHAR kWowPrefix[] = L"WOW6432Node\\";
        static const ULONG kWowPrefixLen = CONST_STRLEN(kWowPrefix);

        PCWSTR HiveTag = nullptr;
        PCWSTR SubKeyPtr = nullptr;
        ULONG  SubKeyLen = 0;
        PCWSTR TopKeyPtr = nullptr;
        ULONG  TopKeyLen = 0;

        if (StartsWithIgnoreCaseW(NtPath, NtLen, kRegUser, kRegUserLen))
        {
            PCWSTR AfterUser = NtPath + kRegUserLen;
            ULONG RemLen = NtLen - kRegUserLen;

            // Find end of SID segment
            ULONG SidLen = 0;
            while (SidLen < RemLen && AfterUser[SidLen] != L'\\')
                ++SidLen;
            if (SidLen < 6 || SidLen + 1 >= RemLen)
                return FALSE;

            // Skip .DEFAULT and *_Classes
            if (SidLen >= 8 && EqualsIgnoreCaseRangeW(AfterUser + SidLen - 8, L"_Classes", 8))
                return FALSE;
            if (EqualsIgnoreCaseRangeW(AfterUser, L".DEFAULT", 8))
                return FALSE;

            PCWSTR AfterSid = AfterUser + SidLen + 1;
            ULONG AfterSidLen = RemLen - SidLen - 1;
            if (!StartsWithIgnoreCaseW(AfterSid, AfterSidLen, kSwPrefix, kSwPrefixLen))
                return FALSE;

            SubKeyPtr = AfterSid;
            SubKeyLen = AfterSidLen;

            PCWSTR AfterSw = AfterSid + kSwPrefixLen;
            ULONG AfterSwLen = AfterSidLen - kSwPrefixLen;
            if (StartsWithIgnoreCaseW(AfterSw, AfterSwLen, kWowPrefix, kWowPrefixLen))
            {
                AfterSw += kWowPrefixLen;
                AfterSwLen -= kWowPrefixLen;
            }
            if (AfterSwLen == 0)
                return FALSE;

            TopKeyPtr = AfterSw;
            while (TopKeyLen < AfterSwLen && AfterSw[TopKeyLen] != L'\\')
                ++TopKeyLen;
            HiveTag = L"HKCU|";
        }
        else if (StartsWithIgnoreCaseW(NtPath, NtLen, kRegMachSw, kRegMachSwLen))
        {
            // SubKey starts at "SOFTWARE\..."
            SubKeyPtr = NtPath + (kRegMachSwLen - 9); // "SOFTWARE\"
            SubKeyLen = NtLen - (kRegMachSwLen - 9);

            PCWSTR AfterSw = NtPath + kRegMachSwLen;
            ULONG AfterSwLen = NtLen - kRegMachSwLen;
            if (StartsWithIgnoreCaseW(AfterSw, AfterSwLen, kWowPrefix, kWowPrefixLen))
            {
                AfterSw += kWowPrefixLen;
                AfterSwLen -= kWowPrefixLen;
            }
            if (AfterSwLen == 0)
                return FALSE;

            TopKeyPtr = AfterSw;
            while (TopKeyLen < AfterSwLen && AfterSw[TopKeyLen] != L'\\')
                ++TopKeyLen;
            HiveTag = L"HKLM|";
        }
        else
        {
            return FALSE;
        }

        if (TopKeyLen == 0 || IsExcludedTopKey(TopKeyPtr, TopKeyLen))
            return FALSE;

        // Trim trailing backslash
        while (SubKeyLen > 0 && SubKeyPtr[SubKeyLen - 1] == L'\\')
            --SubKeyLen;
        if (SubKeyLen == 0 || 5 + SubKeyLen + 1 > OutCap)
            return FALSE;

        CopyMemory(OutEntry, HiveTag, 5 * sizeof(WCHAR));
        CopyMemory(OutEntry + 5, SubKeyPtr, SubKeyLen * sizeof(WCHAR));
        OutEntry[5 + SubKeyLen] = 0;
        return TRUE;
    }

    static NTSTATUS HPCALL LepRegTrackNtSetValueKey(
        HPARGS
        HANDLE          KeyHandle,
        PUNICODE_STRING ValueName,
        ULONG           TitleIndex,
        ULONG           Type,
        PVOID           Data,
        ULONG           DataSize)
    {
        UNREFERENCED_PARAMETER(ValueName);
        UNREFERENCED_PARAMETER(TitleIndex);
        UNREFERENCED_PARAMETER(Type);
        UNREFERENCED_PARAMETER(Data);
        UNREFERENCED_PARAMETER(DataSize);

        if (KeyHandle == nullptr || IsInTrackGuard())
            return STATUS_SUCCESS;

        if (!EnsureK32Apis())
            return STATUS_SUCCESS;

        if (!g_Track.EnvChecked)
        {
            TrackGuard Guard;
            RtlEnterCriticalSection(&g_Track.Lock);
            if (!g_Track.EnvChecked)
            {
                DWORD Len = g_K32.GetEnvironmentVariableW(
                    L"LEP_REG_CAPTURE_FILE", g_Track.CaptureFile, countof(g_Track.CaptureFile));
                if (Len > 0 && Len < countof(g_Track.CaptureFile))
                    g_Track.CaptureFileLen = Len;
                g_Track.EnvChecked = TRUE;
            }
            RtlLeaveCriticalSection(&g_Track.Lock);
        }

        if (g_Track.CaptureFileLen == 0)
            return STATUS_SUCCESS;

        typedef NTSTATUS (NTAPI *PFN_NtQueryKey)(HANDLE, KEY_INFORMATION_CLASS, PVOID, ULONG, PULONG);
        auto QueryKeyFn = (PFN_NtQueryKey)HpGetSystemCallOriginal(lep::HashExportName("NtQueryKey"));
        if (QueryKeyFn == nullptr)
            QueryKeyFn = (PFN_NtQueryKey)::NtQueryKey;

        BYTE InfoBuf[sizeof(KEY_NAME_INFORMATION) + MAX_PATH * 2 * sizeof(WCHAR)];
        ULONG ResultLen = 0;
        NTSTATUS Status = QueryKeyFn(KeyHandle, KeyNameInformation, InfoBuf, sizeof(InfoBuf), &ResultLen);
        if (!NT_SUCCESS(Status))
            return STATUS_SUCCESS;

        auto* KeyName = (PKEY_NAME_INFORMATION)InfoBuf;
        ULONG CharCount = KeyName->NameLength / sizeof(WCHAR);
        if (CharCount == 0)
            return STATUS_SUCCESS;

        WCHAR Entry[MAX_PATH];
        if (!ParseTargetRegPath(KeyName->Name, CharCount, Entry, countof(Entry)))
            return STATUS_SUCCESS;

        TrackGuard Guard;
        RtlEnterCriticalSection(&g_Track.Lock);
        RecordEntryLocked(Entry);
        RtlLeaveCriticalSection(&g_Track.Lock);
        return STATUS_SUCCESS;
    }
}

NTSTATUS LepGlobalData::HookRegWriteTracker()
{
    if (g_Track.HookInstalled)
        return STATUS_SUCCESS;

    if (!g_Track.LockInitialized)
    {
        RtlInitializeCriticalSectionAndSpinCount(&g_Track.Lock, 2000);
        g_Track.LockInitialized = TRUE;
    }

    HpAddSystemCallFilter(lep::HashExportName("NtSetValueKey"), LepRegTrackNtSetValueKey, this);
    g_Track.HookInstalled = TRUE;
    WriteLog(L"reg write tracker hooked");
    return STATUS_SUCCESS;
}

NTSTATUS LepGlobalData::UnHookRegWriteTracker()
{
    if (g_Track.HookInstalled)
    {
        HpRemoveSystemCallFilter(lep::HashExportName("NtSetValueKey"), LepRegTrackNtSetValueKey);
        g_Track.HookInstalled = FALSE;
    }
    if (g_Track.LockInitialized)
    {
        RtlDeleteCriticalSection(&g_Track.Lock);
        g_Track.LockInitialized = FALSE;
    }
    return STATUS_SUCCESS;
}
