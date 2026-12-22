#include "stdafx.h"
#include "SaveDirHook.h"

namespace
{
    constexpr int kCsidlMask             = 0x00FF;
    constexpr int kCsidlPersonal         = 0x0005;
    constexpr int kCsidlAppData          = 0x001A;
    constexpr int kCsidlLocalAppData     = 0x001C;
    constexpr int kCsidlCommonAppData    = 0x0023;
    constexpr int kCsidlProfile          = 0x0028;
    constexpr int kCsidlCommonDocuments  = 0x002E;

    struct KnownFolderMapping
    {
        GUID   FolderId;
        PCWSTR SubPath; // Empty string means SaveRoot itself
    };

    static const KnownFolderMapping kKnownFolderMappings[] =
    {
        // FOLDERID_Documents {FDD39AD0-238F-46AF-ADB4-6C85480369C7}
        { { 0xFDD39AD0, 0x238F, 0x46AF, { 0xAD, 0xB4, 0x6C, 0x85, 0x48, 0x03, 0x69, 0xC7 } }, L"Documents" },
        // FOLDERID_RoamingAppData {3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}
        { { 0x3EB685DB, 0x65F9, 0x4CF6, { 0xA0, 0x3A, 0xE3, 0xEF, 0x65, 0x72, 0x9F, 0x3D } }, L"AppData\\Roaming" },
        // FOLDERID_LocalAppData {F1B32785-6FBA-4FCF-9D55-7B8E7F157091}
        { { 0xF1B32785, 0x6FBA, 0x4FCF, { 0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91 } }, L"AppData\\Local" },
        // FOLDERID_LocalAppDataLow {A520A1A4-1780-4FF6-BD18-167343C5AF16}
        { { 0xA520A1A4, 0x1780, 0x4FF6, { 0xBD, 0x18, 0x16, 0x73, 0x43, 0xC5, 0xAF, 0x16 } }, L"AppData\\LocalLow" },
        // FOLDERID_ProgramData {62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}
        { { 0x62AB5D82, 0xFDC1, 0x4DC3, { 0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97 } }, L"ProgramData" },
        // FOLDERID_PublicDocuments {ED4824AF-DCE4-45A8-81E2-FC7965083634}
        { { 0xED4824AF, 0xDCE4, 0x45A8, { 0x81, 0xE2, 0xFC, 0x79, 0x65, 0x08, 0x36, 0x34 } }, L"Public\\Documents" },
        // FOLDERID_SavedGames {4C5C32FF-BB9D-43B0-B5B4-2D72E54EAAA4}
        { { 0x4C5C32FF, 0xBB9D, 0x43B0, { 0xB5, 0xB4, 0x2D, 0x72, 0xE5, 0x4E, 0xAA, 0xA4 } }, L"Saved Games" },
        // FOLDERID_Profile {5E6C858F-0E22-4760-9AFE-EA3317B67173}
        { { 0x5E6C858F, 0x0E22, 0x4760, { 0x9A, 0xFE, 0xEA, 0x33, 0x17, 0xB6, 0x71, 0x73 } }, L"" },
    };

    typedef HRESULT (WINAPI *PFN_SHGetFolderPathW)(HWND, int, HANDLE, DWORD, LPWSTR);
    typedef HRESULT (WINAPI *PFN_SHGetFolderPathA)(HWND, int, HANDLE, DWORD, LPSTR);
    typedef BOOL    (WINAPI *PFN_SHGetSpecialFolderPathW)(HWND, LPWSTR, int, BOOL);
    typedef BOOL    (WINAPI *PFN_SHGetSpecialFolderPathA)(HWND, LPSTR, int, BOOL);
    typedef HRESULT (WINAPI *PFN_SHGetKnownFolderPath)(const GUID*, DWORD, HANDLE, PWSTR*);
    typedef HRESULT (WINAPI *PFN_SHGetFolderPathAndSubDirW)(HWND, int, HANDLE, DWORD, LPCWSTR, LPWSTR);
    typedef HRESULT (WINAPI *PFN_SHGetFolderPathAndSubDirA)(HWND, int, HANDLE, DWORD, LPCSTR, LPSTR);
    typedef HRESULT (WINAPI *PFN_SHGetFolderLocation)(HWND, int, HANDLE, DWORD, PVOID*);
    typedef HRESULT (WINAPI *PFN_SHGetSpecialFolderLocation)(HWND, int, PVOID*);

    typedef PVOID (WINAPI *PFN_CoTaskMemAlloc)(SIZE_T);
    typedef PVOID (WINAPI *PFN_ILCreateFromPathW)(PCWSTR);
    typedef int   (WINAPI *PFN_WideCharToMultiByte)(UINT, DWORD, LPCWSTR, int, LPSTR, int, LPCSTR, LPBOOL);
    typedef int   (WINAPI *PFN_MultiByteToWideChar)(UINT, DWORD, LPCSTR, int, LPWSTR, int);
    typedef DWORD (WINAPI *PFN_GetShortPathNameW)(LPCWSTR, LPWSTR, DWORD);

    static PVOID g_HookedTargets[32] = {};
    static ULONG g_HookedTargetCount = 0;

#if ML_AMD64
    BOOL IsRipRelativeJmpThunk(PVOID Target)
    {
        if (Target == nullptr)
            return FALSE;
        const BYTE* Code = (const BYTE*)Target;
        if (Code[0] == 0x48 && Code[1] == 0xFF && Code[2] == 0x25)
            return TRUE;
        if (Code[0] == 0xFF && Code[1] == 0x25)
            return TRUE;
        return FALSE;
    }
#endif

    BOOL IsTargetAlreadyHooked(PVOID Target)
    {
        if (Target == nullptr)
            return TRUE;
        for (ULONG i = 0; i < g_HookedTargetCount; ++i)
        {
            if (g_HookedTargets[i] == Target)
                return TRUE;
        }
        return FALSE;
    }

    VOID RecordHookedTarget(PVOID Target)
    {
        if (Target != nullptr && g_HookedTargetCount < countof(g_HookedTargets))
        {
            g_HookedTargets[g_HookedTargetCount++] = Target;
        }
    }

    VOID RemoveHookedTargetsInModule(PVOID ModuleBase)
    {
        if (ModuleBase == nullptr)
            return;
        PLDR_MODULE Module = FindLdrModuleByHandle(ModuleBase);
        if (Module == nullptr)
            return;
        ULONG_PTR Base = (ULONG_PTR)Module->DllBase;
        ULONG_PTR End = Base + Module->SizeOfImage;
        ULONG WriteIdx = 0;
        for (ULONG i = 0; i < g_HookedTargetCount; ++i)
        {
            ULONG_PTR Addr = (ULONG_PTR)g_HookedTargets[i];
            if (Addr < Base || Addr >= End)
                g_HookedTargets[WriteIdx++] = g_HookedTargets[i];
        }
        g_HookedTargetCount = WriteIdx;
    }

    BOOL GuidEqual(const GUID* A, const GUID* B)
    {
        return memcmp(A, B, sizeof(GUID)) == 0;
    }

    PCWSTR MapCsidlToSubPath(int Csidl)
    {
        switch (Csidl & kCsidlMask)
        {
            case kCsidlPersonal:        return L"Documents";
            case kCsidlAppData:         return L"AppData\\Roaming";
            case kCsidlLocalAppData:    return L"AppData\\Local";
            case kCsidlCommonAppData:   return L"ProgramData";
            case kCsidlCommonDocuments: return L"Public\\Documents";
            case kCsidlProfile:         return L"";
            default:                    return nullptr;
        }
    }

    PCWSTR MapKnownFolderToSubPath(const GUID* FolderId)
    {
        if (FolderId == nullptr)
            return nullptr;
        for (ULONG i = 0; i < countof(kKnownFolderMappings); ++i)
        {
            if (GuidEqual(FolderId, &kKnownFolderMappings[i].FolderId))
                return kKnownFolderMappings[i].SubPath;
        }
        return nullptr;
    }

    VOID EnsureDirectoryTreeExists(PCWSTR DosPath)
    {
        if (DosPath == nullptr || DosPath[0] == 0)
            return;

        WCHAR Buffer[MAX_NTPATH];
        static const WCHAR Prefix[] = L"\\??\\";
        ULONG_PTR PrefixLen = CONST_STRLEN(Prefix);
        ULONG_PTR PathLen = LepStringLengthW(DosPath);
        if (PathLen == 0 || PrefixLen + PathLen + 1 >= countof(Buffer))
            return;

        CopyMemory(Buffer, Prefix, PrefixLen * sizeof(WCHAR));
        CopyMemory(Buffer + PrefixLen, DosPath, (PathLen + 1) * sizeof(WCHAR));

        // Walk each path component after drive root (e.g. \??\D:\...)
        ULONG_PTR Start = PrefixLen;
        if (PathLen >= 3 && DosPath[1] == L':' && (DosPath[2] == L'\\' || DosPath[2] == L'/'))
        {
            Start = PrefixLen + 3;
        }

        ULONG_PTR TotalLen = PrefixLen + PathLen;
        for (ULONG_PTR i = Start; i <= TotalLen; ++i)
        {
            if (i == TotalLen || Buffer[i] == L'\\' || Buffer[i] == L'/')
            {
                if (i == Start)
                    continue;
                WCHAR Saved = Buffer[i];
                Buffer[i] = 0;

                HANDLE DirHandle = nullptr;
                NTSTATUS Status = NativeFile::CreateDirectory(
                    &DirHandle,
                    Buffer,
                    NFD_NOT_RESOLVE_PATH,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    GENERIC_READ,
                    FILE_OPEN_IF,
                    FILE_ATTRIBUTE_NORMAL | FILE_ATTRIBUTE_DIRECTORY,
                    FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT
                );
                if (NT_SUCCESS(Status) && DirHandle != nullptr)
                    NtClose(DirHandle);

                Buffer[i] = Saved;
            }
        }
    }

    BOOL ResolveSaveDirForSubPath(PCWSTR SubPath, PCWSTR ExtraSubDir, PWSTR OutPath, ULONG OutCapacity, BOOL EnsureExists = FALSE)
    {
        PLepGlobalData GlobalData = LepGetGlobalData();
        if (GlobalData == nullptr)
            return FALSE;
        PCLEP_RUNTIME_ENVIRONMENT Env = GlobalData->GetEnvironment();
        if (Env == nullptr || Env->RedirectSaveDir == 0 || Env->SaveDirPath[0] == 0)
            return FALSE;

        WCHAR BasePath[MAX_PATH];
        if (!LepBuildSaveSubPath(Env->SaveDirPath, SubPath, BasePath, countof(BasePath)))
            return FALSE;

        if (ExtraSubDir != nullptr && ExtraSubDir[0] != 0)
        {
            while (*ExtraSubDir == L'\\' || *ExtraSubDir == L'/')
                ++ExtraSubDir;
            if (!LepBuildSaveSubPath(BasePath, ExtraSubDir, OutPath, OutCapacity))
                return FALSE;
        }
        else
        {
            ULONG_PTR Len = LepStringLengthW(BasePath);
            if (Len + 1 > OutCapacity)
                return FALSE;
            CopyMemory(OutPath, BasePath, (Len + 1) * sizeof(WCHAR));
        }

        if (EnsureExists)
            EnsureDirectoryTreeExists(OutPath);
        return TRUE;
    }

    BOOL WidePathToAnsiSafe(PCWSTR WidePath, LPSTR OutAnsi, ULONG OutCapacity)
    {
        if (WidePath == nullptr || OutAnsi == nullptr || OutCapacity == 0)
            return FALSE;

        PVOID Kernel32 = GetKernel32Handle();
        if (Kernel32 == nullptr)
            return FALSE;

        auto pWideCharToMultiByte = (PFN_WideCharToMultiByte)Nt_GetProcAddress(Kernel32, "WideCharToMultiByte");
        if (pWideCharToMultiByte == nullptr)
            return FALSE;

        BOOL UsedDefaultChar = FALSE;
        int Written = pWideCharToMultiByte(CP_ACP, 0, WidePath, -1, OutAnsi, (int)OutCapacity, nullptr, &UsedDefaultChar);
        if (Written > 0 && !UsedDefaultChar)
            return TRUE;

        // If the target simulated code page (e.g. Shift-JIS) cannot represent
        // characters in SaveDirPath (e.g. Simplified Chinese), fall back to 8.3 short path.
        // Because save subdirectories are created lazily, also try shortening the longest
        // existing ancestor directory and re-appending the ASCII suffix.
        if (UsedDefaultChar)
        {
            auto pGetShortPathNameW = (PFN_GetShortPathNameW)Nt_GetProcAddress(Kernel32, "GetShortPathNameW");
            if (pGetShortPathNameW != nullptr)
            {
                WCHAR ShortPath[MAX_PATH];
                DWORD ShortLen = pGetShortPathNameW(WidePath, ShortPath, countof(ShortPath));
                if (ShortLen > 0 && ShortLen < countof(ShortPath))
                {
                    BOOL ShortUsedDefault = FALSE;
                    int ShortWritten = pWideCharToMultiByte(CP_ACP, 0, ShortPath, -1, OutAnsi, (int)OutCapacity, nullptr, &ShortUsedDefault);
                    if (ShortWritten > 0 && !ShortUsedDefault)
                        return TRUE;
                }
                else
                {
                    WCHAR PrefixBuf[MAX_PATH];
                    ULONG_PTR FullLen = LepStringLengthW(WidePath);
                    if (FullLen < countof(PrefixBuf))
                    {
                        CopyMemory(PrefixBuf, WidePath, (FullLen + 1) * sizeof(WCHAR));
                        for (ULONG_PTR pos = FullLen; pos > 3; --pos)
                        {
                            if (PrefixBuf[pos - 1] != L'\\' && PrefixBuf[pos - 1] != L'/')
                                continue;
                            WCHAR Saved = PrefixBuf[pos - 1];
                            PrefixBuf[pos - 1] = 0;
                            ShortLen = pGetShortPathNameW(PrefixBuf, ShortPath, countof(ShortPath));
                            PrefixBuf[pos - 1] = Saved;
                            if (ShortLen > 0 && ShortLen < countof(ShortPath))
                            {
                                ULONG_PTR TailLen = FullLen - (pos - 1);
                                if (ShortLen + TailLen < countof(ShortPath))
                                {
                                    CopyMemory(ShortPath + ShortLen, WidePath + (pos - 1), (TailLen + 1) * sizeof(WCHAR));
                                    BOOL ShortUsedDefault = FALSE;
                                    int ShortWritten = pWideCharToMultiByte(CP_ACP, 0, ShortPath, -1, OutAnsi, (int)OutCapacity, nullptr, &ShortUsedDefault);
                                    if (ShortWritten > 0 && !ShortUsedDefault)
                                        return TRUE;
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }

        return Written > 0;
    }

    BOOL AnsiToWideSubDir(LPCSTR AnsiStr, PWSTR OutWide, ULONG OutCapacity)
    {
        if (AnsiStr == nullptr || AnsiStr[0] == 0)
        {
            if (OutCapacity > 0)
                OutWide[0] = 0;
            return TRUE;
        }

        PVOID Kernel32 = GetKernel32Handle();
        if (Kernel32 == nullptr)
            return FALSE;
        auto pMultiByteToWideChar = (PFN_MultiByteToWideChar)Nt_GetProcAddress(Kernel32, "MultiByteToWideChar");
        if (pMultiByteToWideChar == nullptr)
            return FALSE;

        int Written = pMultiByteToWideChar(CP_ACP, 0, AnsiStr, -1, OutWide, (int)OutCapacity);
        return Written > 0;
    }

    PWSTR AllocCoTaskMemString(PCWSTR Source)
    {
        if (Source == nullptr)
            return nullptr;

        PFN_CoTaskMemAlloc pAlloc = nullptr;
        PVOID Mod = Nt_GetModuleHandle(L"combase.dll");
        if (Mod != nullptr)
            pAlloc = (PFN_CoTaskMemAlloc)Nt_GetProcAddress(Mod, "CoTaskMemAlloc");
        if (pAlloc == nullptr)
        {
            Mod = Nt_GetModuleHandle(L"ole32.dll");
            if (Mod == nullptr)
                Mod = Ldr::LoadDll(L"ole32.dll");
            if (Mod != nullptr)
                pAlloc = (PFN_CoTaskMemAlloc)Nt_GetProcAddress(Mod, "CoTaskMemAlloc");
        }
        if (pAlloc == nullptr)
            return nullptr;

        ULONG_PTR Bytes = (LepStringLengthW(Source) + 1) * sizeof(WCHAR);
        PWSTR Copy = (PWSTR)pAlloc(Bytes);
        if (Copy != nullptr)
            CopyMemory(Copy, Source, Bytes);
        return Copy;
    }

    HRESULT CreatePidlFromPath(PCWSTR Path, PVOID* OutPidl)
    {
        if (OutPidl == nullptr)
            return E_INVALIDARG;
        *OutPidl = nullptr;

        PFN_ILCreateFromPathW pILCreate = nullptr;
        PVOID Mod = Nt_GetModuleHandle(L"shell32.dll");
        if (Mod != nullptr)
            pILCreate = (PFN_ILCreateFromPathW)Nt_GetProcAddress(Mod, "ILCreateFromPathW");
        if (pILCreate == nullptr)
        {
            Mod = Nt_GetModuleHandle(L"Windows.Storage.dll");
            if (Mod != nullptr)
                pILCreate = (PFN_ILCreateFromPathW)Nt_GetProcAddress(Mod, "ILCreateFromPathW");
        }
        if (pILCreate == nullptr)
            return E_FAIL;

        PVOID Pidl = pILCreate(Path);
        if (Pidl == nullptr)
            return E_FAIL;

        *OutPidl = Pidl;
        return S_OK;
    }

    template<int Slot>
    struct SaveDirSlotAccessor;

    template<>
    struct SaveDirSlotAccessor<0>
    {
        static decltype(LepGlobalData::HookStub.Shell32SaveDir)& Get(PLepGlobalData GlobalData)
        {
            return GlobalData->HookStub.Shell32SaveDir;
        }
    };

    template<>
    struct SaveDirSlotAccessor<1>
    {
        static decltype(LepGlobalData::HookStub.WinStorageSaveDir)& Get(PLepGlobalData GlobalData)
        {
            return GlobalData->HookStub.WinStorageSaveDir;
        }
    };

    template<int Slot>
    struct SaveDirSlotHooks
    {
        static decltype(LepGlobalData::HookStub.Shell32SaveDir)& Stubs(PLepGlobalData GlobalData)
        {
            return SaveDirSlotAccessor<Slot>::Get(GlobalData);
        }

        static HRESULT WINAPI HookSHGetFolderPathW(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, LPWSTR pszPath)
        {
            if (pszPath != nullptr)
            {
                PCWSTR Sub = MapCsidlToSubPath(csidl);
                if (Sub != nullptr)
                {
                    WCHAR Redirected[MAX_PATH];
                    if (ResolveSaveDirForSubPath(Sub, nullptr, Redirected, countof(Redirected)))
                    {
                        ULONG_PTR Len = LepStringLengthW(Redirected);
                        CopyMemory(pszPath, Redirected, (Len + 1) * sizeof(WCHAR));
                        return S_OK;
                    }
                }
            }
            PLepGlobalData GlobalData = LepGetGlobalData();
            auto Orig = (PFN_SHGetFolderPathW)Stubs(GlobalData).StubSHGetFolderPathW;
            return Orig != nullptr ? Orig(hwnd, csidl, hToken, dwFlags, pszPath) : E_FAIL;
        }

        static HRESULT WINAPI HookSHGetFolderPathA(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, LPSTR pszPath)
        {
            if (pszPath != nullptr)
            {
                PCWSTR Sub = MapCsidlToSubPath(csidl);
                if (Sub != nullptr)
                {
                    WCHAR Redirected[MAX_PATH];
                    if (ResolveSaveDirForSubPath(Sub, nullptr, Redirected, countof(Redirected)) &&
                        WidePathToAnsiSafe(Redirected, pszPath, MAX_PATH))
                    {
                        return S_OK;
                    }
                }
            }
            PLepGlobalData GlobalData = LepGetGlobalData();
            auto Orig = (PFN_SHGetFolderPathA)Stubs(GlobalData).StubSHGetFolderPathA;
            return Orig != nullptr ? Orig(hwnd, csidl, hToken, dwFlags, pszPath) : E_FAIL;
        }

        static BOOL WINAPI HookSHGetSpecialFolderPathW(HWND hwnd, LPWSTR pszPath, int csidl, BOOL fCreate)
        {
            if (pszPath != nullptr)
            {
                PCWSTR Sub = MapCsidlToSubPath(csidl);
                if (Sub != nullptr)
                {
                    WCHAR Redirected[MAX_PATH];
                    if (ResolveSaveDirForSubPath(Sub, nullptr, Redirected, countof(Redirected)))
                    {
                        ULONG_PTR Len = LepStringLengthW(Redirected);
                        CopyMemory(pszPath, Redirected, (Len + 1) * sizeof(WCHAR));
                        return TRUE;
                    }
                }
            }
            PLepGlobalData GlobalData = LepGetGlobalData();
            auto Orig = (PFN_SHGetSpecialFolderPathW)Stubs(GlobalData).StubSHGetSpecialFolderPathW;
            return Orig != nullptr ? Orig(hwnd, pszPath, csidl, fCreate) : FALSE;
        }

        static BOOL WINAPI HookSHGetSpecialFolderPathA(HWND hwnd, LPSTR pszPath, int csidl, BOOL fCreate)
        {
            if (pszPath != nullptr)
            {
                PCWSTR Sub = MapCsidlToSubPath(csidl);
                if (Sub != nullptr)
                {
                    WCHAR Redirected[MAX_PATH];
                    if (ResolveSaveDirForSubPath(Sub, nullptr, Redirected, countof(Redirected)) &&
                        WidePathToAnsiSafe(Redirected, pszPath, MAX_PATH))
                    {
                        return TRUE;
                    }
                }
            }
            PLepGlobalData GlobalData = LepGetGlobalData();
            auto Orig = (PFN_SHGetSpecialFolderPathA)Stubs(GlobalData).StubSHGetSpecialFolderPathA;
            return Orig != nullptr ? Orig(hwnd, pszPath, csidl, fCreate) : FALSE;
        }

        static HRESULT WINAPI HookSHGetKnownFolderPath(const GUID* rfid, DWORD dwFlags, HANDLE hToken, PWSTR* ppszPath)
        {
            if (rfid != nullptr && ppszPath != nullptr)
            {
                PCWSTR Sub = MapKnownFolderToSubPath(rfid);
                if (Sub != nullptr)
                {
                    WCHAR Redirected[MAX_PATH];
                    if (ResolveSaveDirForSubPath(Sub, nullptr, Redirected, countof(Redirected)))
                    {
                        PWSTR Out = AllocCoTaskMemString(Redirected);
                        if (Out != nullptr)
                        {
                            *ppszPath = Out;
                            return S_OK;
                        }
                        return E_OUTOFMEMORY;
                    }
                }
            }
            PLepGlobalData GlobalData = LepGetGlobalData();
            auto Orig = (PFN_SHGetKnownFolderPath)Stubs(GlobalData).StubSHGetKnownFolderPath;
            return Orig != nullptr ? Orig(rfid, dwFlags, hToken, ppszPath) : E_FAIL;
        }

        static HRESULT WINAPI HookSHGetFolderPathAndSubDirW(
            HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, LPCWSTR pszSubDir, LPWSTR pszPath)
        {
            if (pszPath != nullptr)
            {
                PCWSTR Sub = MapCsidlToSubPath(csidl);
                if (Sub != nullptr)
                {
                    WCHAR Redirected[MAX_PATH];
                    if (ResolveSaveDirForSubPath(Sub, pszSubDir, Redirected, countof(Redirected)))
                    {
                        ULONG_PTR Len = LepStringLengthW(Redirected);
                        CopyMemory(pszPath, Redirected, (Len + 1) * sizeof(WCHAR));
                        return S_OK;
                    }
                }
            }
            PLepGlobalData GlobalData = LepGetGlobalData();
            auto Orig = (PFN_SHGetFolderPathAndSubDirW)Stubs(GlobalData).StubSHGetFolderPathAndSubDirW;
            return Orig != nullptr ? Orig(hwnd, csidl, hToken, dwFlags, pszSubDir, pszPath) : E_FAIL;
        }

        static HRESULT WINAPI HookSHGetFolderPathAndSubDirA(
            HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, LPCSTR pszSubDir, LPSTR pszPath)
        {
            if (pszPath != nullptr)
            {
                PCWSTR Sub = MapCsidlToSubPath(csidl);
                if (Sub != nullptr)
                {
                    WCHAR WideSubDir[MAX_PATH];
                    WCHAR Redirected[MAX_PATH];
                    if (AnsiToWideSubDir(pszSubDir, WideSubDir, countof(WideSubDir)) &&
                        ResolveSaveDirForSubPath(Sub, WideSubDir, Redirected, countof(Redirected)) &&
                        WidePathToAnsiSafe(Redirected, pszPath, MAX_PATH))
                    {
                        return S_OK;
                    }
                }
            }
            PLepGlobalData GlobalData = LepGetGlobalData();
            auto Orig = (PFN_SHGetFolderPathAndSubDirA)Stubs(GlobalData).StubSHGetFolderPathAndSubDirA;
            return Orig != nullptr ? Orig(hwnd, csidl, hToken, dwFlags, pszSubDir, pszPath) : E_FAIL;
        }

        static HRESULT WINAPI HookSHGetFolderLocation(HWND hwnd, int csidl, HANDLE hToken, DWORD dwFlags, PVOID* ppidl)
        {
            if (ppidl != nullptr)
            {
                PCWSTR Sub = MapCsidlToSubPath(csidl);
                if (Sub != nullptr)
                {
                    WCHAR Redirected[MAX_PATH];
                    if (ResolveSaveDirForSubPath(Sub, nullptr, Redirected, countof(Redirected), TRUE))
                    {
                        HRESULT Hr = CreatePidlFromPath(Redirected, ppidl);
                        if (SUCCEEDED(Hr))
                            return Hr;
                    }
                }
            }
            PLepGlobalData GlobalData = LepGetGlobalData();
            auto Orig = (PFN_SHGetFolderLocation)Stubs(GlobalData).StubSHGetFolderLocation;
            return Orig != nullptr ? Orig(hwnd, csidl, hToken, dwFlags, ppidl) : E_FAIL;
        }

        static HRESULT WINAPI HookSHGetSpecialFolderLocation(HWND hwnd, int csidl, PVOID* ppidl)
        {
            if (ppidl != nullptr)
            {
                PCWSTR Sub = MapCsidlToSubPath(csidl);
                if (Sub != nullptr)
                {
                    WCHAR Redirected[MAX_PATH];
                    if (ResolveSaveDirForSubPath(Sub, nullptr, Redirected, countof(Redirected), TRUE))
                    {
                        HRESULT Hr = CreatePidlFromPath(Redirected, ppidl);
                        if (SUCCEEDED(Hr))
                            return Hr;
                    }
                }
            }
            PLepGlobalData GlobalData = LepGetGlobalData();
            auto Orig = (PFN_SHGetSpecialFolderLocation)Stubs(GlobalData).StubSHGetSpecialFolderLocation;
            return Orig != nullptr ? Orig(hwnd, csidl, ppidl) : E_FAIL;
        }

        static NTSTATUS Install(PLepGlobalData GlobalData, PVOID ModuleBase)
        {
            if (GlobalData == nullptr || ModuleBase == nullptr)
                return STATUS_INVALID_PARAMETER;

            PCLEP_RUNTIME_ENVIRONMENT Env = GlobalData->GetEnvironment();
            if (Env == nullptr || Env->RedirectSaveDir == 0 || Env->SaveDirPath[0] == 0)
                return STATUS_SUCCESS;

            auto& SlotStubs = Stubs(GlobalData);

            struct HookEntry
            {
                PCSTR  ExportName;
                PVOID  Replacement;
                PVOID* StubSlot;
            };

            const HookEntry Entries[] =
            {
                { "SHGetFolderPathW",            (PVOID)HookSHGetFolderPathW,            &SlotStubs.StubSHGetFolderPathW },
                { "SHGetFolderPathA",            (PVOID)HookSHGetFolderPathA,            &SlotStubs.StubSHGetFolderPathA },
                { "SHGetSpecialFolderPathW",     (PVOID)HookSHGetSpecialFolderPathW,     &SlotStubs.StubSHGetSpecialFolderPathW },
                { "SHGetSpecialFolderPathA",     (PVOID)HookSHGetSpecialFolderPathA,     &SlotStubs.StubSHGetSpecialFolderPathA },
                { "SHGetKnownFolderPath",        (PVOID)HookSHGetKnownFolderPath,        &SlotStubs.StubSHGetKnownFolderPath },
                { "SHGetFolderPathAndSubDirW",   (PVOID)HookSHGetFolderPathAndSubDirW,   &SlotStubs.StubSHGetFolderPathAndSubDirW },
                { "SHGetFolderPathAndSubDirA",   (PVOID)HookSHGetFolderPathAndSubDirA,   &SlotStubs.StubSHGetFolderPathAndSubDirA },
                { "SHGetFolderLocation",         (PVOID)HookSHGetFolderLocation,         &SlotStubs.StubSHGetFolderLocation },
                { "SHGetSpecialFolderLocation",  (PVOID)HookSHGetSpecialFolderLocation,  &SlotStubs.StubSHGetSpecialFolderLocation },
            };

            Mp::PATCH_MEMORY_DATA Patches[countof(Entries)];
            PVOID Targets[countof(Entries)];
            ULONG PatchCount = 0;

            for (ULONG i = 0; i < countof(Entries); ++i)
            {
                if (*Entries[i].StubSlot != nullptr)
                    continue;

                PVOID Target = Nt_GetProcAddress(ModuleBase, Entries[i].ExportName);
                if (Target == nullptr || IsTargetAlreadyHooked(Target))
                    continue;
#if ML_AMD64
                if (IsRipRelativeJmpThunk(Target))
                    continue;
#endif

                Patches[PatchCount] = Mp::FunctionJumpVa(Target, Entries[i].Replacement, Entries[i].StubSlot, LEP_FUNCTION_JUMP_OP);
                Targets[PatchCount] = Target;
                ++PatchCount;
            }

            if (PatchCount == 0)
                return STATUS_SUCCESS;

            NTSTATUS Status = Mp::PatchMemory(Patches, PatchCount);
            if (NT_SUCCESS(Status))
            {
                for (ULONG i = 0; i < PatchCount; ++i)
                    RecordHookedTarget(Targets[i]);
            }

            WriteLog(L"savedir hook slot=%u module=%p count=%u status=%08X",
                     (ULONG)Slot, ModuleBase, PatchCount, Status);
            return Status;
        }

        static NTSTATUS Uninstall(PLepGlobalData GlobalData, PVOID ModuleBase)
        {
            if (GlobalData == nullptr)
                return STATUS_SUCCESS;

            auto& SlotStubs = Stubs(GlobalData);
            PVOID* AllStubs[] =
            {
                &SlotStubs.StubSHGetFolderPathW,
                &SlotStubs.StubSHGetFolderPathA,
                &SlotStubs.StubSHGetSpecialFolderPathW,
                &SlotStubs.StubSHGetSpecialFolderPathA,
                &SlotStubs.StubSHGetKnownFolderPath,
                &SlotStubs.StubSHGetFolderPathAndSubDirW,
                &SlotStubs.StubSHGetFolderPathAndSubDirA,
                &SlotStubs.StubSHGetFolderLocation,
                &SlotStubs.StubSHGetSpecialFolderLocation,
            };

            for (ULONG i = 0; i < countof(AllStubs); ++i)
            {
                if (*AllStubs[i] != nullptr)
                {
                    Mp::RestoreMemory(*AllStubs[i]);
                    *AllStubs[i] = nullptr;
                }
            }

            RemoveHookedTargetsInModule(ModuleBase);
            return STATUS_SUCCESS;
        }
    };

    static PVOID g_SaveDirShell32Base = nullptr;
    static PVOID g_SaveDirWinStorageBase = nullptr;
}

BOOL LepBuildSaveSubPath(PCWSTR RootPath, PCWSTR SubPath, PWSTR OutBuffer, ULONG OutCapacity)
{
    if (RootPath == nullptr || RootPath[0] == 0 || OutBuffer == nullptr || OutCapacity == 0)
        return FALSE;

    ULONG_PTR RootLen = LepStringLengthW(RootPath);
    while (RootLen > 0 && (RootPath[RootLen - 1] == L'\\' || RootPath[RootLen - 1] == L'/'))
    {
        if (RootLen == 3 && RootPath[1] == L':')
            break;
        --RootLen;
    }

    if (SubPath == nullptr || SubPath[0] == 0)
    {
        if (RootLen + 1 > OutCapacity)
            return FALSE;
        CopyMemory(OutBuffer, RootPath, RootLen * sizeof(WCHAR));
        OutBuffer[RootLen] = 0;
        return TRUE;
    }

    ULONG_PTR SubLen = LepStringLengthW(SubPath);
    BOOL NeedSlash = (RootLen > 0 && RootPath[RootLen - 1] != L'\\' && RootPath[RootLen - 1] != L'/');
    ULONG_PTR TotalLen = RootLen + (NeedSlash ? 1 : 0) + SubLen;
    if (TotalLen + 1 > OutCapacity)
        return FALSE;

    CopyMemory(OutBuffer, RootPath, RootLen * sizeof(WCHAR));
    ULONG_PTR Pos = RootLen;
    if (NeedSlash)
        OutBuffer[Pos++] = L'\\';
    CopyMemory(OutBuffer + Pos, SubPath, SubLen * sizeof(WCHAR));
    OutBuffer[TotalLen] = 0;
    return TRUE;
}

NTSTATUS LepGlobalData::HookSaveDirShell32(PVOID Shell32)
{
    g_SaveDirShell32Base = Shell32;
    return SaveDirSlotHooks<0>::Install(this, Shell32);
}

NTSTATUS LepGlobalData::UnHookSaveDirShell32()
{
    PVOID Base = g_SaveDirShell32Base;
    g_SaveDirShell32Base = nullptr;
    return SaveDirSlotHooks<0>::Uninstall(this, Base);
}

NTSTATUS LepGlobalData::HookSaveDirWindowsStorage(PVOID WindowsStorage)
{
    g_SaveDirWinStorageBase = WindowsStorage;
    return SaveDirSlotHooks<1>::Install(this, WindowsStorage);
}

NTSTATUS LepGlobalData::UnHookSaveDirWindowsStorage()
{
    PVOID Base = g_SaveDirWinStorageBase;
    g_SaveDirWinStorageBase = nullptr;
    return SaveDirSlotHooks<1>::Uninstall(this, Base);
}
