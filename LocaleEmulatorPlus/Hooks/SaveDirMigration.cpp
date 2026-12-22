#include "stdafx.h"
#include "SaveDirMigration.h"

namespace
{
    struct K32MigrationApis
    {
        typedef DWORD (WINAPI *PFN_GetFileAttributesW)(LPCWSTR);
        typedef BOOL (WINAPI *PFN_CreateDirectoryW)(LPCWSTR, LPSECURITY_ATTRIBUTES);
        typedef HANDLE (WINAPI *PFN_FindFirstFileW)(LPCWSTR, LPWIN32_FIND_DATAW);
        typedef BOOL (WINAPI *PFN_FindNextFileW)(HANDLE, LPWIN32_FIND_DATAW);
        typedef BOOL (WINAPI *PFN_FindClose)(HANDLE);
        typedef BOOL (WINAPI *PFN_CopyFileW)(LPCWSTR, LPCWSTR, BOOL);
        typedef BOOL (WINAPI *PFN_MoveFileExW)(LPCWSTR, LPCWSTR, DWORD);
        typedef BOOL (WINAPI *PFN_DeleteFileW)(LPCWSTR);
        typedef BOOL (WINAPI *PFN_RemoveDirectoryW)(LPCWSTR);
        typedef HANDLE (WINAPI *PFN_CreateFileW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
        typedef BOOL (WINAPI *PFN_ReadFile)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
        typedef BOOL (WINAPI *PFN_WriteFile)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
        typedef BOOL (WINAPI *PFN_CloseHandle)(HANDLE);
        typedef int  (WINAPI *PFN_WideCharToMultiByte)(UINT, DWORD, LPCWCH, int, LPSTR, int, LPCCH, LPBOOL);
        typedef int  (WINAPI *PFN_MultiByteToWideChar)(UINT, DWORD, LPCCH, int, LPWSTR, int);
        typedef DWORD (WINAPI *PFN_GetEnvironmentVariableW)(LPCWSTR, LPWSTR, DWORD);

        PFN_GetFileAttributesW  GetFileAttributesW;
        PFN_CreateDirectoryW    CreateDirectoryW;
        PFN_FindFirstFileW      FindFirstFileW;
        PFN_FindNextFileW       FindNextFileW;
        PFN_FindClose           FindClose;
        PFN_CopyFileW           CopyFileW;
        PFN_MoveFileExW         MoveFileExW;
        PFN_DeleteFileW         DeleteFileW;
        PFN_RemoveDirectoryW    RemoveDirectoryW;
        PFN_CreateFileW         CreateFileW;
        PFN_ReadFile            ReadFile;
        PFN_WriteFile           WriteFile;
        PFN_CloseHandle         CloseHandle;
        PFN_WideCharToMultiByte WideCharToMultiByte;
        PFN_MultiByteToWideChar MultiByteToWideChar;
        PFN_GetEnvironmentVariableW GetEnvironmentVariableW;
        BOOL                    Resolved;
    };

    static K32MigrationApis g_K32 = {};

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

        g_K32.GetFileAttributesW  = (K32MigrationApis::PFN_GetFileAttributesW)ResolveExportWithForwarders(K32, "GetFileAttributesW");
        g_K32.CreateDirectoryW    = (K32MigrationApis::PFN_CreateDirectoryW)ResolveExportWithForwarders(K32, "CreateDirectoryW");
        g_K32.FindFirstFileW      = (K32MigrationApis::PFN_FindFirstFileW)ResolveExportWithForwarders(K32, "FindFirstFileW");
        g_K32.FindNextFileW       = (K32MigrationApis::PFN_FindNextFileW)ResolveExportWithForwarders(K32, "FindNextFileW");
        g_K32.FindClose           = (K32MigrationApis::PFN_FindClose)ResolveExportWithForwarders(K32, "FindClose");
        g_K32.CopyFileW           = (K32MigrationApis::PFN_CopyFileW)ResolveExportWithForwarders(K32, "CopyFileW");
        g_K32.MoveFileExW         = (K32MigrationApis::PFN_MoveFileExW)ResolveExportWithForwarders(K32, "MoveFileExW");
        g_K32.DeleteFileW         = (K32MigrationApis::PFN_DeleteFileW)ResolveExportWithForwarders(K32, "DeleteFileW");
        g_K32.RemoveDirectoryW    = (K32MigrationApis::PFN_RemoveDirectoryW)ResolveExportWithForwarders(K32, "RemoveDirectoryW");
        g_K32.CreateFileW         = (K32MigrationApis::PFN_CreateFileW)ResolveExportWithForwarders(K32, "CreateFileW");
        g_K32.ReadFile            = (K32MigrationApis::PFN_ReadFile)ResolveExportWithForwarders(K32, "ReadFile");
        g_K32.WriteFile           = (K32MigrationApis::PFN_WriteFile)ResolveExportWithForwarders(K32, "WriteFile");
        g_K32.CloseHandle         = (K32MigrationApis::PFN_CloseHandle)ResolveExportWithForwarders(K32, "CloseHandle");
        g_K32.WideCharToMultiByte = (K32MigrationApis::PFN_WideCharToMultiByte)ResolveExportWithForwarders(K32, "WideCharToMultiByte");
        g_K32.MultiByteToWideChar = (K32MigrationApis::PFN_MultiByteToWideChar)ResolveExportWithForwarders(K32, "MultiByteToWideChar");
        g_K32.GetEnvironmentVariableW = (K32MigrationApis::PFN_GetEnvironmentVariableW)ResolveExportWithForwarders(K32, "GetEnvironmentVariableW");

        BOOL Ok = g_K32.GetFileAttributesW != nullptr &&
                  g_K32.CreateDirectoryW != nullptr &&
                  g_K32.FindFirstFileW != nullptr &&
                  g_K32.FindNextFileW != nullptr &&
                  g_K32.FindClose != nullptr &&
                  g_K32.CopyFileW != nullptr &&
                  g_K32.MoveFileExW != nullptr &&
                  g_K32.DeleteFileW != nullptr &&
                  g_K32.RemoveDirectoryW != nullptr &&
                  g_K32.CreateFileW != nullptr &&
                  g_K32.ReadFile != nullptr &&
                  g_K32.WriteFile != nullptr &&
                  g_K32.CloseHandle != nullptr &&
                  g_K32.WideCharToMultiByte != nullptr &&
                  g_K32.MultiByteToWideChar != nullptr;
        if (Ok)
            g_K32.Resolved = TRUE;
        return Ok;
    }

    // Lock-free per-thread recursion guard (pure CPU, no kernel32/TLS dependency).
    static volatile LONG g_ActiveMigrationTids[32] = {};

    static BOOL IsCurrentThreadInMigration()
    {
        LONG Tid = (LONG)(ULONG_PTR)CurrentTid();
        if (Tid == 0)
            return FALSE;
        for (ULONG i = 0; i < countof(g_ActiveMigrationTids); ++i)
        {
            if (g_ActiveMigrationTids[i] == Tid)
                return TRUE;
        }
        return FALSE;
    }

    struct MigrationGuard
    {
        LONG Slot;
        MigrationGuard() : Slot(-1)
        {
            LONG Tid = (LONG)(ULONG_PTR)CurrentTid();
            if (Tid == 0)
                return;
            for (LONG i = 0; i < (LONG)countof(g_ActiveMigrationTids); ++i)
            {
                if (InterlockedCompareExchange(&g_ActiveMigrationTids[i], Tid, 0) == 0)
                {
                    Slot = i;
                    break;
                }
            }
        }
        ~MigrationGuard()
        {
            if (Slot >= 0)
                InterlockedExchange(&g_ActiveMigrationTids[Slot], 0);
        }
    };

    struct CategoryMapping
    {
        PCWSTR CategoryRel;
        ULONG  CategoryLen;
        WCHAR  OrigDir[MAX_PATH];
        ULONG  OrigDirLen;
    };

    // Ordered with longest prefixes first (e.g., AppData\LocalLow before AppData\Local).
    static CategoryMapping g_Categories[] =
    {
        { L"AppData\\LocalLow", 16, {}, 0 },
        { L"AppData\\Roaming",  15, {}, 0 },
        { L"AppData\\Local",    13, {}, 0 },
        { L"Public\\Documents", 16, {}, 0 },
        { L"Saved Games",       11, {}, 0 },
        { L"ProgramData",       11, {}, 0 },
        { L"Documents",          9, {}, 0 },
    };

    static const ULONG kMaxCacheEntries = 256;
    struct MigrationState
    {
        RTL_CRITICAL_SECTION Lock;
        BOOL  LockInitialized;
        BOOL  HookInstalled;
        BOOL  MetadataLoaded;
        BOOL  HasAnyOrigDir;
        UINT  HostAcp;
        WCHAR SaveRoot[MAX_PATH];
        ULONG SaveRootLen;
        WCHAR MigratedKeys[kMaxCacheEntries][MAX_PATH];
        ULONG MigratedCount;
        WCHAR CheckedKeys[kMaxCacheEntries][MAX_PATH];
        ULONG CheckedCount;
    };

    static MigrationState g_Mig = {};

    static WCHAR ToLowerAsciiW(WCHAR c)
    {
        return (c >= L'A' && c <= L'Z') ? (WCHAR)(c - L'A' + L'a') : c;
    }

    static BOOL EqualsIgnoreCaseRangeW(PCWSTR A, PCWSTR B, ULONG Len)
    {
        for (ULONG i = 0; i < Len; ++i)
        {
            WCHAR ca = ToLowerAsciiW(A[i]);
            WCHAR cb = ToLowerAsciiW(B[i]);
            if (ca != cb)
                return FALSE;
        }
        return TRUE;
    }

    static BOOL EqualsIgnoreCaseW(PCWSTR A, PCWSTR B)
    {
        while (*A != 0 && *B != 0)
        {
            if (ToLowerAsciiW(*A++) != ToLowerAsciiW(*B++))
                return FALSE;
        }
        return *A == 0 && *B == 0;
    }

    static ULONG StrLenW(PCWSTR S)
    {
        ULONG n = 0;
        while (S[n] != 0)
            ++n;
        return n;
    }

    static BOOL HasNonAsciiW(PCWSTR S, ULONG Len)
    {
        for (ULONG i = 0; i < Len; ++i)
        {
            if (S[i] >= 0x80)
                return TRUE;
        }
        return FALSE;
    }

    static BOOL HasIllegalFileNameCharsW(PCWSTR S)
    {
        for (ULONG i = 0; S[i] != 0; ++i)
        {
            WCHAR c = S[i];
            if (c < 0x20 || c == L'\\' || c == L'/' || c == L':' ||
                c == L'*' || c == L'?' || c == L'"' || c == L'<' ||
                c == L'>' || c == L'|')
            {
                return TRUE;
            }
        }
        return FALSE;
    }

    static BOOL CopyStringW(PWSTR Dst, ULONG Cap, PCWSTR Src, ULONG SrcLen)
    {
        if (SrcLen + 1 > Cap)
            return FALSE;
        if (SrcLen > 0)
            CopyMemory(Dst, Src, SrcLen * sizeof(WCHAR));
        Dst[SrcLen] = 0;
        return TRUE;
    }

    static BOOL JoinPathW(PWSTR Dst, ULONG Cap, PCWSTR A, PCWSTR B)
    {
        ULONG la = StrLenW(A);
        while (la > 0 && A[la - 1] == L'\\')
            --la;
        while (*B == L'\\')
            ++B;
        ULONG lb = StrLenW(B);
        if (la + 1 + lb + 1 > Cap)
            return FALSE;
        CopyMemory(Dst, A, la * sizeof(WCHAR));
        Dst[la] = L'\\';
        if (lb > 0)
            CopyMemory(Dst + la + 1, B, lb * sizeof(WCHAR));
        Dst[la + 1 + lb] = 0;
        return TRUE;
    }

    static UINT ParseUIntW(PCWSTR S, ULONG Len)
    {
        UINT Val = 0;
        for (ULONG i = 0; i < Len; ++i)
        {
            if (S[i] < L'0' || S[i] > L'9')
                return 0;
            Val = Val * 10u + (UINT)(S[i] - L'0');
        }
        return Val;
    }

    // Reproduces the exact garbled (mojibake) filename/segment that Windows created when
    // the game previously ran without Locale Emulator (ANSI bytes in TargetCp decoded under HostCp).
    static BOOL ComputeMojibakeSegment(
        PCWSTR Segment,
        ULONG SegmentLen,
        UINT TargetCp,
        UINT HostCp,
        PWSTR OutBuf,
        ULONG OutCap)
    {
        if (SegmentLen == 0 || TargetCp == 0 || HostCp == 0 || TargetCp == HostCp)
            return FALSE;
        if (!HasNonAsciiW(Segment, SegmentLen))
            return CopyStringW(OutBuf, OutCap, Segment, SegmentLen);

        CHAR AnsiBuf[MAX_PATH * 3];
        BOOL UsedDefault = FALSE;
        int AnsiLen = g_K32.WideCharToMultiByte(
            TargetCp, WC_NO_BEST_FIT_CHARS, Segment, (int)SegmentLen,
            AnsiBuf, (int)sizeof(AnsiBuf) - 1, nullptr, &UsedDefault);
        if (AnsiLen <= 0 || UsedDefault)
            return FALSE;
        AnsiBuf[AnsiLen] = 0;

        int WideLen = g_K32.MultiByteToWideChar(
            HostCp, 0, AnsiBuf, AnsiLen, OutBuf, (int)OutCap - 1);
        if (WideLen <= 0 || (ULONG)WideLen >= OutCap)
            return FALSE;
        OutBuf[WideLen] = 0;
        if (HasIllegalFileNameCharsW(OutBuf))
            return FALSE;
        return TRUE;
    }

    // Converts a relative path segment-by-segment so Shift-JIS 0x5C trail bytes never interfere
    // with path separators. Returns TRUE only if the converted path actually differs from RelPath.
    static BOOL ComputeMojibakeRelPath(
        PCWSTR RelPath,
        UINT TargetCp,
        UINT HostCp,
        PWSTR OutPath,
        ULONG OutCap)
    {
        ULONG Len = StrLenW(RelPath);
        if (Len == 0 || TargetCp == 0 || HostCp == 0 || TargetCp == HostCp || !HasNonAsciiW(RelPath, Len))
            return FALSE;

        ULONG OutPos = 0;
        ULONG Pos = 0;
        while (Pos < Len)
        {
            ULONG SegStart = Pos;
            while (Pos < Len && RelPath[Pos] != L'\\')
                ++Pos;
            ULONG SegLen = Pos - SegStart;

            if (OutPos > 0)
            {
                if (OutPos + 1 >= OutCap)
                    return FALSE;
                OutPath[OutPos++] = L'\\';
            }

            WCHAR Converted[MAX_PATH];
            if (!ComputeMojibakeSegment(RelPath + SegStart, SegLen, TargetCp, HostCp, Converted, countof(Converted)))
                return FALSE;
            ULONG ConvLen = StrLenW(Converted);
            if (OutPos + ConvLen >= OutCap)
                return FALSE;
            CopyMemory(OutPath + OutPos, Converted, ConvLen * sizeof(WCHAR));
            OutPos += ConvLen;

            if (Pos < Len && RelPath[Pos] == L'\\')
                ++Pos;
        }
        OutPath[OutPos] = 0;
        return OutPos > 0 && !EqualsIgnoreCaseW(OutPath, RelPath);
    }

    // Restores a garbled filename (HostCp mojibake of TargetCp ANSI bytes) back to proper TargetCp Unicode,
    // verified via lossless round-trip so genuine native filenames are never corrupted.
    static BOOL RestoreMojibakeFileName(
        PCWSTR GarbledName,
        UINT HostCp,
        UINT TargetCp,
        PWSTR OutRestored,
        ULONG OutCap)
    {
        ULONG Len = StrLenW(GarbledName);
        if (Len == 0 || HostCp == 0 || TargetCp == 0 || HostCp == TargetCp || !HasNonAsciiW(GarbledName, Len))
            return FALSE;

        CHAR AnsiBuf[MAX_PATH * 3];
        BOOL UsedDefault = FALSE;
        int AnsiLen = g_K32.WideCharToMultiByte(
            HostCp, WC_NO_BEST_FIT_CHARS, GarbledName, (int)Len,
            AnsiBuf, (int)sizeof(AnsiBuf) - 1, nullptr, &UsedDefault);
        if (AnsiLen <= 0 || UsedDefault)
            return FALSE;
        AnsiBuf[AnsiLen] = 0;

        int WideLen = g_K32.MultiByteToWideChar(
            TargetCp, MB_ERR_INVALID_CHARS, AnsiBuf, AnsiLen, OutRestored, (int)OutCap - 1);
        if (WideLen <= 0 || (ULONG)WideLen >= OutCap)
            return FALSE;
        OutRestored[WideLen] = 0;
        if (HasIllegalFileNameCharsW(OutRestored) || EqualsIgnoreCaseW(OutRestored, GarbledName))
            return FALSE;

        // Round-trip check: TargetCp -> HostCp must reproduce GarbledName exactly.
        WCHAR RoundTrip[MAX_PATH];
        if (!ComputeMojibakeSegment(OutRestored, (ULONG)WideLen, TargetCp, HostCp, RoundTrip, countof(RoundTrip)))
            return FALSE;
        return EqualsIgnoreCaseW(RoundTrip, GarbledName);
    }

    static VOID EnsureDirectoriesExistW(PCWSTR Path)
    {
        WCHAR Buf[MAX_PATH * 2];
        ULONG Len = StrLenW(Path);
        if (Len == 0 || Len >= countof(Buf))
            return;
        CopyMemory(Buf, Path, (Len + 1) * sizeof(WCHAR));

        ULONG Start = 0;
        if (Len >= 3 && Buf[1] == L':' && Buf[2] == L'\\')
            Start = 3;

        for (ULONG i = Start; i <= Len; ++i)
        {
            if (Buf[i] == L'\\' || Buf[i] == 0)
            {
                WCHAR Saved = Buf[i];
                Buf[i] = 0;
                if (Buf[0] != 0)
                    g_K32.CreateDirectoryW(Buf, nullptr);
                Buf[i] = Saved;
            }
        }
    }

    static BOOL IsInList(const WCHAR List[][MAX_PATH], ULONG Count, PCWSTR Key)
    {
        for (ULONG i = 0; i < Count; ++i)
        {
            if (EqualsIgnoreCaseW(List[i], Key))
                return TRUE;
        }
        return FALSE;
    }

    static VOID AddToList(WCHAR List[][MAX_PATH], ULONG* Count, PCWSTR Key)
    {
        if (*Count >= kMaxCacheEntries || IsInList(List, *Count, Key))
            return;
        ULONG Len = StrLenW(Key);
        if (CopyStringW(List[*Count], MAX_PATH, Key, Len))
            ++(*Count);
    }

    static VOID AppendMigratedMarkerLine(PCWSTR Key)
    {
        WCHAR MarkerPath[MAX_PATH * 2];
        if (!JoinPathW(MarkerPath, countof(MarkerPath), g_Mig.SaveRoot, L".lep_migrated"))
            return;

        HANDLE hFile = g_K32.CreateFileW(
            MarkerPath, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_HIDDEN, nullptr);
        if (hFile == INVALID_HANDLE_VALUE)
            return;

        // Write UTF-16LE line.
        WCHAR Line[MAX_PATH + 4];
        ULONG Len = StrLenW(Key);
        if (Len + 2 < countof(Line))
        {
            CopyMemory(Line, Key, Len * sizeof(WCHAR));
            Line[Len] = L'\r';
            Line[Len + 1] = L'\n';
            DWORD Written = 0;
            g_K32.WriteFile(hFile, Line, (Len + 2) * sizeof(WCHAR), &Written, nullptr);
        }
        g_K32.CloseHandle(hFile);
    }

    static VOID ParseOrigDirsTextLocked(PCWSTR Buf, ULONG CharCount, WCHAR Sep1, WCHAR Sep2)
    {
        ULONG Pos = (CharCount > 0 && Buf[0] == 0xFEFF) ? 1 : 0;
        while (Pos < CharCount)
        {
            ULONG LineStart = Pos;
            while (Pos < CharCount && Buf[Pos] != Sep1 && Buf[Pos] != Sep2)
                ++Pos;
            ULONG LineEnd = Pos;
            while (Pos < CharCount && (Buf[Pos] == Sep1 || Buf[Pos] == Sep2))
                ++Pos;

            ULONG Eq = LineStart;
            while (Eq < LineEnd && Buf[Eq] != L'=')
                ++Eq;
            if (Eq > LineStart && Eq + 1 < LineEnd)
            {
                ULONG CatLen = Eq - LineStart;
                ULONG ValLen = LineEnd - (Eq + 1);
                while (ValLen > 0 && Buf[Eq + 1 + ValLen - 1] == L'\\')
                    --ValLen;
                if (CatLen == 7 && EqualsIgnoreCaseRangeW(L"HostACP", Buf + LineStart, 7))
                {
                    g_Mig.HostAcp = ParseUIntW(Buf + Eq + 1, ValLen);
                    continue;
                }
                for (ULONG c = 0; c < countof(g_Categories); ++c)
                {
                    if (g_Categories[c].CategoryLen == CatLen &&
                        EqualsIgnoreCaseRangeW(g_Categories[c].CategoryRel, Buf + LineStart, CatLen))
                    {
                        if (CopyStringW(g_Categories[c].OrigDir, MAX_PATH, Buf + Eq + 1, ValLen))
                        {
                            g_Categories[c].OrigDirLen = ValLen;
                            g_Mig.HasAnyOrigDir = TRUE;
                        }
                        break;
                    }
                }
            }
        }
    }

    static VOID LoadMetadataLocked()
    {
        if (g_Mig.MetadataLoaded)
            return;
        g_Mig.MetadataLoaded = TRUE;

        // 1a. Prefer LEP_ORIG_DIRS environment variable (avoids creating LE_SaveData\.lep_orig_dirs.ini upfront).
        if (g_K32.GetEnvironmentVariableW != nullptr)
        {
            WCHAR EnvBuf[4096];
            DWORD EnvLen = g_K32.GetEnvironmentVariableW(L"LEP_ORIG_DIRS", EnvBuf, countof(EnvBuf));
            if (EnvLen > 0 && EnvLen < countof(EnvBuf))
            {
                ParseOrigDirsTextLocked(EnvBuf, EnvLen, L'|', L'|');
            }
        }

        // 1b. Fallback: read <SaveRoot>\.lep_orig_dirs.ini if present.
        if (!g_Mig.HasAnyOrigDir)
        {
            WCHAR IniPath[MAX_PATH * 2];
            if (JoinPathW(IniPath, countof(IniPath), g_Mig.SaveRoot, L".lep_orig_dirs.ini"))
            {
                HANDLE hFile = g_K32.CreateFileW(
                    IniPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                    nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (hFile != INVALID_HANDLE_VALUE)
                {
                    WCHAR Buf[4096];
                    DWORD BytesRead = 0;
                    if (g_K32.ReadFile(hFile, Buf, sizeof(Buf) - sizeof(WCHAR), &BytesRead, nullptr) && BytesRead >= sizeof(WCHAR))
                    {
                        ULONG CharCount = BytesRead / sizeof(WCHAR);
                        Buf[CharCount] = 0;
                        ParseOrigDirsTextLocked(Buf, CharCount, L'\r', L'\n');
                    }
                    g_K32.CloseHandle(hFile);
                }
            }
        }

        // 2. Read <SaveRoot>\.lep_migrated (UTF-16LE lines: Category\SubPath)
        WCHAR MarkerPath[MAX_PATH * 2];
        if (JoinPathW(MarkerPath, countof(MarkerPath), g_Mig.SaveRoot, L".lep_migrated"))
        {
            HANDLE hFile = g_K32.CreateFileW(
                MarkerPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hFile != INVALID_HANDLE_VALUE)
            {
                WCHAR Buf[8192];
                DWORD BytesRead = 0;
                if (g_K32.ReadFile(hFile, Buf, sizeof(Buf) - sizeof(WCHAR), &BytesRead, nullptr) && BytesRead >= sizeof(WCHAR))
                {
                    ULONG CharCount = BytesRead / sizeof(WCHAR);
                    Buf[CharCount] = 0;
                    ULONG Pos = (CharCount > 0 && Buf[0] == 0xFEFF) ? 1 : 0;
                    while (Pos < CharCount)
                    {
                        ULONG LineStart = Pos;
                        while (Pos < CharCount && Buf[Pos] != L'\r' && Buf[Pos] != L'\n')
                            ++Pos;
                        ULONG LineLen = Pos - LineStart;
                        while (Pos < CharCount && (Buf[Pos] == L'\r' || Buf[Pos] == L'\n'))
                            ++Pos;

                        if (LineLen > 0 && LineLen < MAX_PATH)
                        {
                            WCHAR Key[MAX_PATH];
                            CopyStringW(Key, MAX_PATH, Buf + LineStart, LineLen);
                            AddToList(g_Mig.MigratedKeys, &g_Mig.MigratedCount, Key);
                        }
                    }
                }
                g_K32.CloseHandle(hFile);
            }
        }
    }

    static BOOL TransferSingleFile(PCWSTR SrcFile, PCWSTR DstFile, BOOL MoveMode)
    {
        if (g_K32.GetFileAttributesW(DstFile) != INVALID_FILE_ATTRIBUTES)
            return TRUE; // Never overwrite existing newer save in redirected dir.

        if (MoveMode)
        {
            if (g_K32.MoveFileExW(SrcFile, DstFile, MOVEFILE_COPY_ALLOWED))
                return TRUE;
            if (g_K32.CopyFileW(SrcFile, DstFile, TRUE))
            {
                g_K32.DeleteFileW(SrcFile);
                return TRUE;
            }
            return FALSE;
        }
        else
        {
            return g_K32.CopyFileW(SrcFile, DstFile, TRUE);
        }
    }

    static BOOL IsIgnoredSystemMetaFile(PCWSTR FileName)
    {
        if (FileName == nullptr || FileName[0] == 0)
            return TRUE;
        static const PCWSTR kIgnoredFiles[] = {
            L"desktop.ini",
            L"thumbs.db",
            L"ehthumbs.db",
            L"ehthumbs_vista.db",
            L".ds_store",
        };
        for (ULONG i = 0; i < countof(kIgnoredFiles); ++i)
        {
            if (EqualsIgnoreCaseW(FileName, kIgnoredFiles[i]))
                return TRUE;
        }
        return FALSE;
    }

    static VOID MigrateDirectoryFilesLocked(
        const CategoryMapping& Cat,
        PCWSTR SubDirRel,
        UINT TargetCp,
        BOOL MoveMode)
    {
        WCHAR Key[MAX_PATH];
        if (!JoinPathW(Key, countof(Key), Cat.CategoryRel, SubDirRel))
            return;
        if (IsInList(g_Mig.MigratedKeys, g_Mig.MigratedCount, Key) ||
            IsInList(g_Mig.CheckedKeys, g_Mig.CheckedCount, Key))
            return;

        WCHAR EffectiveOrigRel[MAX_PATH];
        if (!CopyStringW(EffectiveOrigRel, countof(EffectiveOrigRel), SubDirRel, StrLenW(SubDirRel)))
            return;

        WCHAR OrigDir[MAX_PATH * 2];
        if (!JoinPathW(OrigDir, countof(OrigDir), Cat.OrigDir, EffectiveOrigRel))
            return;

        BOOL IsMojibakeSource = FALSE;
        DWORD Attr = g_K32.GetFileAttributesW(OrigDir);
        if (Attr == INVALID_FILE_ATTRIBUTES || (Attr & FILE_ATTRIBUTE_DIRECTORY) == 0)
        {
            // Fallback: check if a garbled (HostCp mojibake of TargetCp) directory exists on C-drive.
            WCHAR MojibakeRel[MAX_PATH];
            if (ComputeMojibakeRelPath(SubDirRel, TargetCp, g_Mig.HostAcp, MojibakeRel, countof(MojibakeRel)) &&
                JoinPathW(OrigDir, countof(OrigDir), Cat.OrigDir, MojibakeRel))
            {
                DWORD MAttr = g_K32.GetFileAttributesW(OrigDir);
                if (MAttr != INVALID_FILE_ATTRIBUTES && (MAttr & FILE_ATTRIBUTE_DIRECTORY) != 0)
                {
                    CopyStringW(EffectiveOrigRel, countof(EffectiveOrigRel), MojibakeRel, StrLenW(MojibakeRel));
                    Attr = MAttr;
                    IsMojibakeSource = TRUE;
                }
            }
        }

        if (Attr == INVALID_FILE_ATTRIBUTES || (Attr & FILE_ATTRIBUTE_DIRECTORY) == 0)
        {
            AddToList(g_Mig.CheckedKeys, &g_Mig.CheckedCount, Key);
            return;
        }

        WCHAR SearchPattern[MAX_PATH * 2];
        if (!JoinPathW(SearchPattern, countof(SearchPattern), OrigDir, L"*"))
            return;

        WIN32_FIND_DATAW FindData = {};
        HANDLE hFind = g_K32.FindFirstFileW(SearchPattern, &FindData);
        if (hFind == INVALID_HANDLE_VALUE)
        {
            AddToList(g_Mig.CheckedKeys, &g_Mig.CheckedCount, Key);
            return;
        }

        // First pass: check whether this folder has any direct regular files.
        // Publisher container folders (e.g. Documents\Yuzusoft containing only game subfolders)
        // have zero direct files, so we leave them and sibling games completely untouched!
        BOOL HasDirectFiles = FALSE;
        do
        {
            if (FindData.cFileName[0] == L'.' &&
                (FindData.cFileName[1] == 0 || (FindData.cFileName[1] == L'.' && FindData.cFileName[2] == 0)))
                continue;
            if ((FindData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
                !IsIgnoredSystemMetaFile(FindData.cFileName))
            {
                HasDirectFiles = TRUE;
                break;
            }
        } while (g_K32.FindNextFileW(hFind, &FindData));
        g_K32.FindClose(hFind);

        if (!HasDirectFiles)
        {
            AddToList(g_Mig.CheckedKeys, &g_Mig.CheckedCount, Key);
            return;
        }

        WCHAR DstCatDir[MAX_PATH * 2];
        WCHAR DstDir[MAX_PATH * 2];
        if (!JoinPathW(DstCatDir, countof(DstCatDir), g_Mig.SaveRoot, Cat.CategoryRel) ||
            !JoinPathW(DstDir, countof(DstDir), DstCatDir, SubDirRel))
            return;

        EnsureDirectoriesExistW(DstDir);

        hFind = g_K32.FindFirstFileW(SearchPattern, &FindData);
        if (hFind != INVALID_HANDLE_VALUE)
        {
            do
            {
                if (FindData.cFileName[0] == L'.' &&
                    (FindData.cFileName[1] == 0 || (FindData.cFileName[1] == L'.' && FindData.cFileName[2] == 0)))
                    continue;
                if ((FindData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
                    continue;
                if (IsIgnoredSystemMetaFile(FindData.cFileName))
                    continue;

                PCWSTR DstFileName = FindData.cFileName;
                WCHAR RestoredName[MAX_PATH];
                if (IsMojibakeSource &&
                    RestoreMojibakeFileName(FindData.cFileName, g_Mig.HostAcp, TargetCp, RestoredName, countof(RestoredName)))
                {
                    DstFileName = RestoredName;
                }

                WCHAR SrcFile[MAX_PATH * 2];
                WCHAR DstFile[MAX_PATH * 2];
                if (JoinPathW(SrcFile, countof(SrcFile), OrigDir, FindData.cFileName) &&
                    JoinPathW(DstFile, countof(DstFile), DstDir, DstFileName))
                {
                    TransferSingleFile(SrcFile, DstFile, MoveMode);
                }
            } while (g_K32.FindNextFileW(hFind, &FindData));
            g_K32.FindClose(hFind);
        }

        if (MoveMode)
        {
            // RemoveDirectoryW only succeeds when the folder is completely empty.
            if (g_K32.RemoveDirectoryW(OrigDir))
            {
                // Also clean up an emptied parent publisher folder (works for both normal and mojibake parents).
                WCHAR ParentRel[MAX_PATH];
                ULONG RelLen = StrLenW(EffectiveOrigRel);
                if (CopyStringW(ParentRel, countof(ParentRel), EffectiveOrigRel, RelLen))
                {
                    for (LONG i = (LONG)RelLen - 1; i >= 0; --i)
                    {
                        if (ParentRel[i] == L'\\')
                        {
                            ParentRel[i] = 0;
                            if (i > 0)
                            {
                                WCHAR OrigParent[MAX_PATH * 2];
                                if (JoinPathW(OrigParent, countof(OrigParent), Cat.OrigDir, ParentRel))
                                    g_K32.RemoveDirectoryW(OrigParent);
                            }
                            break;
                        }
                    }
                }
            }
        }

        AddToList(g_Mig.MigratedKeys, &g_Mig.MigratedCount, Key);
        AppendMigratedMarkerLine(Key);
    }

    // Handles a garbled file inside a non-garbled (e.g. ASCII) parent directory:
    // e.g. Orig\Documents\MyGame\僙乕僽01.sav -> SaveRoot\Documents\MyGame\セーブ01.sav
    static VOID MaybeMigrateSingleMojibakeFileInDirLocked(
        const CategoryMapping& Cat,
        PCWSTR ParentRel,
        PCWSTR FileName,
        UINT TargetCp,
        BOOL MoveMode)
    {
        ULONG FileLen = StrLenW(FileName);
        if (FileLen == 0 || g_Mig.HostAcp == 0 || TargetCp == 0 || g_Mig.HostAcp == TargetCp || !HasNonAsciiW(FileName, FileLen))
            return;

        WCHAR FullRel[MAX_PATH];
        WCHAR Key[MAX_PATH];
        if (!JoinPathW(FullRel, countof(FullRel), ParentRel, FileName) ||
            !JoinPathW(Key, countof(Key), Cat.CategoryRel, FullRel))
            return;

        if (IsInList(g_Mig.MigratedKeys, g_Mig.MigratedCount, Key) ||
            IsInList(g_Mig.CheckedKeys, g_Mig.CheckedCount, Key))
            return;

        WCHAR MojibakeFile[MAX_PATH];
        if (!ComputeMojibakeSegment(FileName, FileLen, TargetCp, g_Mig.HostAcp, MojibakeFile, countof(MojibakeFile)) ||
            EqualsIgnoreCaseW(MojibakeFile, FileName))
        {
            AddToList(g_Mig.CheckedKeys, &g_Mig.CheckedCount, Key);
            return;
        }

        WCHAR DstCatDir[MAX_PATH * 2];
        WCHAR DstDir[MAX_PATH * 2];
        WCHAR DstFile[MAX_PATH * 2];
        if (!JoinPathW(DstCatDir, countof(DstCatDir), g_Mig.SaveRoot, Cat.CategoryRel) ||
            !JoinPathW(DstDir, countof(DstDir), DstCatDir, ParentRel) ||
            !JoinPathW(DstFile, countof(DstFile), DstDir, FileName))
            return;

        if (g_K32.GetFileAttributesW(DstFile) != INVALID_FILE_ATTRIBUTES)
        {
            AddToList(g_Mig.CheckedKeys, &g_Mig.CheckedCount, Key);
            return;
        }

        // Case 1: The garbled file was already migrated into DstDir with its raw name during parent-dir migration.
        WCHAR DstGarbledFile[MAX_PATH * 2];
        if (JoinPathW(DstGarbledFile, countof(DstGarbledFile), DstDir, MojibakeFile))
        {
            DWORD DstGAttr = g_K32.GetFileAttributesW(DstGarbledFile);
            if (DstGAttr != INVALID_FILE_ATTRIBUTES && (DstGAttr & FILE_ATTRIBUTE_DIRECTORY) == 0)
            {
                g_K32.MoveFileExW(DstGarbledFile, DstFile, MOVEFILE_COPY_ALLOWED);
                AddToList(g_Mig.MigratedKeys, &g_Mig.MigratedCount, Key);
                AppendMigratedMarkerLine(Key);
                return;
            }
        }

        // Case 2: The garbled file is still at the original C-drive parent directory.
        WCHAR OrigParent[MAX_PATH * 2];
        WCHAR OrigFile[MAX_PATH * 2];
        if (!JoinPathW(OrigParent, countof(OrigParent), Cat.OrigDir, ParentRel) ||
            !JoinPathW(OrigFile, countof(OrigFile), OrigParent, MojibakeFile))
            return;

        DWORD Attr = g_K32.GetFileAttributesW(OrigFile);
        if (Attr == INVALID_FILE_ATTRIBUTES || (Attr & FILE_ATTRIBUTE_DIRECTORY) != 0)
        {
            AddToList(g_Mig.CheckedKeys, &g_Mig.CheckedCount, Key);
            return;
        }

        EnsureDirectoriesExistW(DstDir);
        TransferSingleFile(OrigFile, DstFile, MoveMode);
        if (MoveMode)
            g_K32.RemoveDirectoryW(OrigParent);

        AddToList(g_Mig.MigratedKeys, &g_Mig.MigratedCount, Key);
        AppendMigratedMarkerLine(Key);
    }

    static VOID MigrateSingleRootFileLocked(
        const CategoryMapping& Cat,
        PCWSTR FileNameRel,
        UINT TargetCp,
        BOOL MoveMode)
    {
        if (IsIgnoredSystemMetaFile(FileNameRel))
            return;

        WCHAR Key[MAX_PATH];
        if (!JoinPathW(Key, countof(Key), Cat.CategoryRel, FileNameRel))
            return;
        if (IsInList(g_Mig.MigratedKeys, g_Mig.MigratedCount, Key) ||
            IsInList(g_Mig.CheckedKeys, g_Mig.CheckedCount, Key))
            return;

        WCHAR OrigFile[MAX_PATH * 2];
        if (!JoinPathW(OrigFile, countof(OrigFile), Cat.OrigDir, FileNameRel))
            return;

        DWORD Attr = g_K32.GetFileAttributesW(OrigFile);
        if (Attr == INVALID_FILE_ATTRIBUTES)
        {
            WCHAR MojibakeName[MAX_PATH];
            if (ComputeMojibakeSegment(FileNameRel, StrLenW(FileNameRel), TargetCp, g_Mig.HostAcp, MojibakeName, countof(MojibakeName)) &&
                !EqualsIgnoreCaseW(MojibakeName, FileNameRel) &&
                JoinPathW(OrigFile, countof(OrigFile), Cat.OrigDir, MojibakeName))
            {
                Attr = g_K32.GetFileAttributesW(OrigFile);
            }
        }

        if (Attr == INVALID_FILE_ATTRIBUTES)
        {
            AddToList(g_Mig.CheckedKeys, &g_Mig.CheckedCount, Key);
            return;
        }
        if ((Attr & FILE_ATTRIBUTE_DIRECTORY) != 0)
        {
            MigrateDirectoryFilesLocked(Cat, FileNameRel, TargetCp, MoveMode);
            return;
        }

        WCHAR DstCatDir[MAX_PATH * 2];
        WCHAR DstFile[MAX_PATH * 2];
        if (!JoinPathW(DstCatDir, countof(DstCatDir), g_Mig.SaveRoot, Cat.CategoryRel) ||
            !JoinPathW(DstFile, countof(DstFile), DstCatDir, FileNameRel))
            return;

        EnsureDirectoriesExistW(DstCatDir);
        TransferSingleFile(OrigFile, DstFile, MoveMode);
        AddToList(g_Mig.MigratedKeys, &g_Mig.MigratedCount, Key);
        AppendMigratedMarkerLine(Key);
    }

    // 系统/显卡驱动/着色器缓存等非游戏存档顶层目录：
    // 1) 绝不从 C 盘迁移/移动；2) 透明回弹至真实宿主 C 盘目录，避免在 LE_SaveData 中生成 NVIDIA/Intel/AMD/D3DSCache 等杂项文件夹。
    static BOOL IsExcludedSystemOrDriverTopDir(PCWSTR Name, ULONG Len)
    {
        static const PCWSTR kExcluded[] = {
            L"NVIDIA",
            L"NVIDIA Corporation",
            L"Intel",
            L"AMD",
            L"ATI",
            L"D3DSCache",
            L"DirectX Shader Cache",
            L"Vulkan",
            L"Khronos",
            L"Mesa",
            L"Microsoft",
            L"Windows",
            L"Temp",
            L"Packages",
            L"ConnectedDevicesPlatform",
            L"CrashDumps",
            L"ElevatedDiagnostics",
            L"FontCache",
            L"IconCache",
            L"Comms",
            L"PeerDistRepub",
            L"Publishers",
            L"Speech",
            L"VirtualStore",
            L"SquirrelTemp",
            L"CEF",
            L"Google",
            L"Mozilla",
            L"Edge",
            L"Adobe",
            L"Apple",
            L"Apple Computer",
            L"Steam",
            L"Valve",
            L"Discord",
            L"EpicGamesLauncher",
            L"Riot Games",
            L"LocaleEmulatorPlus",
            L"Magpie",
            L"Programs",
            L"RivaTuner Statistics Server",
            L"MSI Afterburner",
            L"OBS",
            L"obs-studio",
            L"Overwolf",
            L"GeForce Experience",
            L"Nahimic",
            L"Razer",
            L"Logitech",
            L"SteelSeries",
            L"ASUS",
            L"Gigabyte",
            L"OpenAL",
            L"OpenGL",
            L"QtProject",
            L"Qt",
            L"fontconfig",
            L"freetype",
            L"gstreamer-1.0",
            L"DirectX",
            L"ShaderCache",
            L"GLCache",
            L"DXCache",
            L"SogouPY",
            L"SogouPY.users",
            L"BaiduIME",
            L"Rime",
            L"Weasel",
            L"WeChat",
            L"QQ",
            L"360",
            L"Huorong",
            L"Kaspersky",
            L"ESET",
            L"McAfee",
            L"Symantec",
            L"Avast",
            L"AVG",
            L"Norton",
            L"Windows Defender",
            L"IsolatedStorage",
            L"Diagnostics",
            L"History",
            L"INetCache",
            L"INetCookies",
            L"Temporary Internet Files",
            L"CryptnetUrlCache",
            L"Crashpad",
            L"Sentry",
            L"Sun",
            L"Java",
            L"Python",
            L"pip",
            L"npm",
            L"Electron",
            L"Unity",
            L"LAV",
            L"Haali",
            L"VideoLAN",
        };
        for (ULONG i = 0; i < countof(kExcluded); ++i)
        {
            ULONG ExLen = StrLenW(kExcluded[i]);
            if (ExLen == Len && EqualsIgnoreCaseRangeW(Name, kExcluded[i], Len))
                return TRUE;
        }
        return FALSE;
    }

    static BOOL TryBuildSystemBounceBackNtPath(
        PLepGlobalData GlobalData,
        POBJECT_ATTRIBUTES ObjectAttributes,
        PWSTR OutNtPath,
        ULONG OutCap)
    {
        if (GlobalData == nullptr || ObjectAttributes == nullptr ||
            ObjectAttributes->RootDirectory != nullptr ||
            ObjectAttributes->ObjectName == nullptr ||
            ObjectAttributes->ObjectName->Buffer == nullptr)
            return FALSE;

        if (IsCurrentThreadInMigration())
            return FALSE;

        PCLEP_RUNTIME_ENVIRONMENT Env = GlobalData->GetEnvironment();
        if (Env == nullptr || Env->RedirectSaveDir == 0 || g_Mig.SaveRootLen == 0)
            return FALSE;

        const UNICODE_STRING& Name = *ObjectAttributes->ObjectName;
        ULONG CharCount = Name.Length / sizeof(WCHAR);
        PCWSTR Buf = Name.Buffer;
        if (CharCount <= 4 + g_Mig.SaveRootLen + 1)
            return FALSE;
        if (Buf[0] != L'\\' || Buf[1] != L'?' || Buf[2] != L'?' || Buf[3] != L'\\')
            return FALSE;

        PCWSTR Path = Buf + 4;
        ULONG PathLen = CharCount - 4;
        if (Path[g_Mig.SaveRootLen] != L'\\')
            return FALSE;
        if (!EqualsIgnoreCaseRangeW(Path, g_Mig.SaveRoot, g_Mig.SaveRootLen))
            return FALSE;

        PCWSTR AfterRoot = Path + g_Mig.SaveRootLen + 1;
        ULONG AfterRootLen = PathLen - g_Mig.SaveRootLen - 1;
        if (AfterRootLen == 0)
            return FALSE;

        LONG CatIdx = -1;
        for (ULONG c = 0; c < countof(g_Categories); ++c)
        {
            ULONG clen = g_Categories[c].CategoryLen;
            if (AfterRootLen > clen + 1 &&
                AfterRoot[clen] == L'\\' &&
                EqualsIgnoreCaseRangeW(AfterRoot, g_Categories[c].CategoryRel, clen))
            {
                CatIdx = (LONG)c;
                break;
            }
        }
        if (CatIdx < 0)
            return FALSE;

        PCWSTR RestPtr = AfterRoot + g_Categories[CatIdx].CategoryLen + 1;
        ULONG RestLen = AfterRootLen - g_Categories[CatIdx].CategoryLen - 1;
        if (RestLen == 0)
            return FALSE;

        ULONG TopLen = 0;
        while (TopLen < RestLen && RestPtr[TopLen] != L'\\' && RestPtr[TopLen] != L'/')
            ++TopLen;
        if (TopLen == 0 || !IsExcludedSystemOrDriverTopDir(RestPtr, TopLen))
            return FALSE;

        if (!EnsureK32Apis())
            return FALSE;

        WCHAR OrigDirCopy[MAX_PATH] = {};
        ULONG OrigDirLen = 0;
        {
            MigrationGuard Guard;
            RtlEnterCriticalSection(&g_Mig.Lock);
            LoadMetadataLocked();
            OrigDirLen = g_Categories[CatIdx].OrigDirLen;
            if (OrigDirLen > 0 && OrigDirLen < countof(OrigDirCopy))
                CopyMemory(OrigDirCopy, g_Categories[CatIdx].OrigDir, (OrigDirLen + 1) * sizeof(WCHAR));
            RtlLeaveCriticalSection(&g_Mig.Lock);
        }
        if (OrigDirLen == 0)
            return FALSE;

        // Build "\??\<OrigDir>\<Rest>"
        if (4 + OrigDirLen + 1 + RestLen + 1 > OutCap)
            return FALSE;

        OutNtPath[0] = L'\\';
        OutNtPath[1] = L'?';
        OutNtPath[2] = L'?';
        OutNtPath[3] = L'\\';
        CopyMemory(OutNtPath + 4, OrigDirCopy, OrigDirLen * sizeof(WCHAR));
        OutNtPath[4 + OrigDirLen] = L'\\';
        CopyMemory(OutNtPath + 4 + OrigDirLen + 1, RestPtr, RestLen * sizeof(WCHAR));
        OutNtPath[4 + OrigDirLen + 1 + RestLen] = 0;
        return TRUE;
    }

    static VOID MaybeMigrateForObjectAttributes(PLepGlobalData GlobalData, POBJECT_ATTRIBUTES ObjectAttributes)
    {
        if (GlobalData == nullptr || ObjectAttributes == nullptr ||
            ObjectAttributes->RootDirectory != nullptr ||
            ObjectAttributes->ObjectName == nullptr ||
            ObjectAttributes->ObjectName->Buffer == nullptr)
            return;

        if (IsCurrentThreadInMigration())
            return;

        PCLEP_RUNTIME_ENVIRONMENT Env = GlobalData->GetEnvironment();
        if (Env == nullptr || Env->RedirectSaveDir == 0 || g_Mig.SaveRootLen == 0)
            return;

        const UNICODE_STRING& Name = *ObjectAttributes->ObjectName;
        ULONG CharCount = Name.Length / sizeof(WCHAR);
        PCWSTR Buf = Name.Buffer;

        // Fast prefix check: \??\<SaveRoot>\...
        if (CharCount <= 4 + g_Mig.SaveRootLen + 1)
            return;
        if (Buf[0] != L'\\' || Buf[1] != L'?' || Buf[2] != L'?' || Buf[3] != L'\\')
            return;

        PCWSTR Path = Buf + 4;
        ULONG PathLen = CharCount - 4;
        if (Path[g_Mig.SaveRootLen] != L'\\')
            return;
        if (!EqualsIgnoreCaseRangeW(Path, g_Mig.SaveRoot, g_Mig.SaveRootLen))
            return;

        // Match category after <SaveRoot>
        PCWSTR AfterRoot = Path + g_Mig.SaveRootLen + 1;
        ULONG AfterRootLen = PathLen - g_Mig.SaveRootLen - 1;
        if (AfterRootLen == 0)
            return;

        // Skip internal .lep_* metadata files immediately.
        if (AfterRootLen >= 5 && EqualsIgnoreCaseRangeW(AfterRoot, L".lep_", 5))
            return;

        LONG CatIdx = -1;
        for (ULONG c = 0; c < countof(g_Categories); ++c)
        {
            ULONG clen = g_Categories[c].CategoryLen;
            if (AfterRootLen > clen + 1 &&
                AfterRoot[clen] == L'\\' &&
                EqualsIgnoreCaseRangeW(AfterRoot, g_Categories[c].CategoryRel, clen))
            {
                CatIdx = (LONG)c;
                break;
            }
        }
        if (CatIdx < 0)
            return;

        PCWSTR RestPtr = AfterRoot + g_Categories[CatIdx].CategoryLen + 1;
        ULONG RestLen = AfterRootLen - g_Categories[CatIdx].CategoryLen - 1;
        while (RestLen > 0 && RestPtr[RestLen - 1] == L'\\')
            --RestLen;
        if (RestLen == 0 || RestLen >= MAX_PATH)
            return;

        ULONG TopLen = 0;
        while (TopLen < RestLen && RestPtr[TopLen] != L'\\' && RestPtr[TopLen] != L'/')
            ++TopLen;
        if (TopLen > 0 && IsExcludedSystemOrDriverTopDir(RestPtr, TopLen))
            return;

        WCHAR Rest[MAX_PATH];
        CopyMemory(Rest, RestPtr, RestLen * sizeof(WCHAR));
        Rest[RestLen] = 0;

        if (!EnsureK32Apis())
            return;

        MigrationGuard Guard;
        BOOL MigrateEnabled = (Env->SaveDirFlags & (LEP_SAVEDIR_FLAG_AUTO_MIGRATE_COPY | LEP_SAVEDIR_FLAG_AUTO_MIGRATE_MOVE)) != 0;
        if (!MigrateEnabled)
            return;

        BOOL MoveMode = (Env->SaveDirFlags & LEP_SAVEDIR_FLAG_AUTO_MIGRATE_MOVE) != 0;
        UINT TargetCp = (UINT)Env->AnsiCodePage;

        RtlEnterCriticalSection(&g_Mig.Lock);
        LoadMetadataLocked();
        if (g_Mig.HasAnyOrigDir && g_Categories[CatIdx].OrigDirLen > 0)
        {
            const CategoryMapping& Cat = g_Categories[CatIdx];
            LONG LastSlash = -1;
            for (LONG i = (LONG)RestLen - 1; i >= 0; --i)
            {
                if (Rest[i] == L'\\')
                {
                    LastSlash = i;
                    break;
                }
            }

            if (LastSlash < 0)
            {
                MigrateSingleRootFileLocked(Cat, Rest, TargetCp, MoveMode);
            }
            else
            {
                // Multi-segment path: could be a directory open (Brand\Game) or file open (Brand\Game\save01.dat).
                BOOL RestIsOrigDir = FALSE;
                WCHAR FullOrig[MAX_PATH * 2];
                if (JoinPathW(FullOrig, countof(FullOrig), Cat.OrigDir, Rest))
                {
                    DWORD FullAttr = g_K32.GetFileAttributesW(FullOrig);
                    if (FullAttr != INVALID_FILE_ATTRIBUTES && (FullAttr & FILE_ATTRIBUTE_DIRECTORY) != 0)
                        RestIsOrigDir = TRUE;
                }
                if (!RestIsOrigDir)
                {
                    WCHAR MojibakeRest[MAX_PATH];
                    if (ComputeMojibakeRelPath(Rest, TargetCp, g_Mig.HostAcp, MojibakeRest, countof(MojibakeRest)) &&
                        JoinPathW(FullOrig, countof(FullOrig), Cat.OrigDir, MojibakeRest))
                    {
                        DWORD MAttr = g_K32.GetFileAttributesW(FullOrig);
                        if (MAttr != INVALID_FILE_ATTRIBUTES && (MAttr & FILE_ATTRIBUTE_DIRECTORY) != 0)
                            RestIsOrigDir = TRUE;
                    }
                }

                if (RestIsOrigDir)
                {
                    MigrateDirectoryFilesLocked(Cat, Rest, TargetCp, MoveMode);
                }
                else
                {
                    WCHAR ParentDir[MAX_PATH];
                    CopyStringW(ParentDir, countof(ParentDir), Rest, (ULONG)LastSlash);
                    PCWSTR FileName = Rest + LastSlash + 1;
                    if (ParentDir[0] != 0)
                    {
                        MigrateDirectoryFilesLocked(Cat, ParentDir, TargetCp, MoveMode);
                        MaybeMigrateSingleMojibakeFileInDirLocked(Cat, ParentDir, FileName, TargetCp, MoveMode);
                    }
                }
            }
        }
        RtlLeaveCriticalSection(&g_Mig.Lock);
    }

    // 按需创建分类基目录：仅在游戏实际发起创建/写入（CreateDisposition != FILE_OPEN）时，
    // 补建 <SaveRoot>\<Category>（或其父目录），避免启动时或纯查询时生成一堆空目录。
    static VOID EnsureCategoryBaseOnCreate(PLepGlobalData GlobalData, POBJECT_ATTRIBUTES ObjectAttributes, ULONG CreateDisposition)
    {
        if (CreateDisposition == FILE_OPEN)
            return;
        if (GlobalData == nullptr || ObjectAttributes == nullptr ||
            ObjectAttributes->ObjectName == nullptr ||
            ObjectAttributes->ObjectName->Buffer == nullptr)
            return;
        if (IsCurrentThreadInMigration())
            return;

        PCLEP_RUNTIME_ENVIRONMENT Env = GlobalData->GetEnvironment();
        if (Env == nullptr || Env->RedirectSaveDir == 0 || g_Mig.SaveRootLen == 0)
            return;

        const UNICODE_STRING& Name = *ObjectAttributes->ObjectName;
        ULONG CharCount = Name.Length / sizeof(WCHAR);
        PCWSTR Buf = Name.Buffer;
        if (CharCount <= 4 + g_Mig.SaveRootLen)
            return;
        if (Buf[0] != L'\\' || Buf[1] != L'?' || Buf[2] != L'?' || Buf[3] != L'\\')
            return;

        PCWSTR Path = Buf + 4;
        ULONG PathLen = CharCount - 4;
        if (PathLen <= g_Mig.SaveRootLen + 1 || Path[g_Mig.SaveRootLen] != L'\\')
            return;
        if (!EqualsIgnoreCaseRangeW(Path, g_Mig.SaveRoot, g_Mig.SaveRootLen))
            return;

        PCWSTR AfterRoot = Path + g_Mig.SaveRootLen + 1;
        ULONG AfterRootLen = PathLen - g_Mig.SaveRootLen - 1;
        while (AfterRootLen > 0 && AfterRoot[AfterRootLen - 1] == L'\\')
            --AfterRootLen;
        if (AfterRootLen == 0)
            return;
        if (AfterRootLen >= 5 && EqualsIgnoreCaseRangeW(AfterRoot, L".lep_", 5))
            return;

        if (!EnsureK32Apis())
            return;

        WCHAR DirToEnsure[MAX_PATH * 2] = {};
        for (ULONG c = 0; c < countof(g_Categories); ++c)
        {
            ULONG clen = g_Categories[c].CategoryLen;
            if (AfterRootLen > clen + 1 &&
                AfterRoot[clen] == L'\\' &&
                EqualsIgnoreCaseRangeW(AfterRoot, g_Categories[c].CategoryRel, clen))
            {
                PCWSTR RestPtr = AfterRoot + clen + 1;
                ULONG RestLen = AfterRootLen - clen - 1;
                ULONG TopLen = 0;
                while (TopLen < RestLen && RestPtr[TopLen] != L'\\' && RestPtr[TopLen] != L'/')
                    ++TopLen;
                if (TopLen > 0 && IsExcludedSystemOrDriverTopDir(RestPtr, TopLen))
                    return;

                // Accessing <SaveRoot>\<Category>\<Rest>: ensure <SaveRoot>\<Category> exists.
                JoinPathW(DirToEnsure, countof(DirToEnsure), g_Mig.SaveRoot, g_Categories[c].CategoryRel);
                break;
            }
            if (AfterRootLen == clen && EqualsIgnoreCaseRangeW(AfterRoot, g_Categories[c].CategoryRel, clen))
            {
                // Creating <SaveRoot>\<Category> itself: ensure its parent exists (e.g. <SaveRoot>\AppData or <SaveRoot>).
                LONG LastSlash = -1;
                for (LONG i = (LONG)clen - 1; i >= 0; --i)
                {
                    if (g_Categories[c].CategoryRel[i] == L'\\')
                    {
                        LastSlash = i;
                        break;
                    }
                }
                if (LastSlash > 0)
                {
                    WCHAR ParentRel[64];
                    if (CopyStringW(ParentRel, countof(ParentRel), g_Categories[c].CategoryRel, (ULONG)LastSlash))
                        JoinPathW(DirToEnsure, countof(DirToEnsure), g_Mig.SaveRoot, ParentRel);
                }
                else
                {
                    CopyStringW(DirToEnsure, countof(DirToEnsure), g_Mig.SaveRoot, g_Mig.SaveRootLen);
                }
                break;
            }
        }

        if (DirToEnsure[0] == 0 &&
            ((AfterRootLen == 7 && EqualsIgnoreCaseRangeW(AfterRoot, L"AppData", 7)) ||
             (AfterRootLen == 6 && EqualsIgnoreCaseRangeW(AfterRoot, L"Public", 6))))
        {
            CopyStringW(DirToEnsure, countof(DirToEnsure), g_Mig.SaveRoot, g_Mig.SaveRootLen);
        }

        if (DirToEnsure[0] != 0)
        {
            MigrationGuard Guard;
            EnsureDirectoriesExistW(DirToEnsure);
        }
    }

    static NTSTATUS HPCALL LepSaveMigNtCreateFile(
        HPARGS
        PHANDLE FileHandle,
        ACCESS_MASK DesiredAccess,
        POBJECT_ATTRIBUTES ObjectAttributes,
        PIO_STATUS_BLOCK IoStatusBlock,
        PLARGE_INTEGER AllocationSize,
        ULONG FileAttributes,
        ULONG ShareAccess,
        ULONG CreateDisposition,
        ULONG CreateOptions,
        PVOID EaBuffer,
        ULONG EaLength)
    {
        UNREFERENCED_PARAMETER(FileHandle);
        UNREFERENCED_PARAMETER(DesiredAccess);
        UNREFERENCED_PARAMETER(IoStatusBlock);
        UNREFERENCED_PARAMETER(AllocationSize);
        UNREFERENCED_PARAMETER(FileAttributes);
        UNREFERENCED_PARAMETER(ShareAccess);
        UNREFERENCED_PARAMETER(CreateOptions);
        UNREFERENCED_PARAMETER(EaBuffer);
        UNREFERENCED_PARAMETER(EaLength);

        PLepGlobalData GlobalData = (PLepGlobalData)HpGetFilterContext();
        WCHAR BouncePath[MAX_PATH * 2];
        if (TryBuildSystemBounceBackNtPath(GlobalData, ObjectAttributes, BouncePath, countof(BouncePath)))
        {
            typedef NTSTATUS (NTAPI *PFN_NtCreateFile)(
                PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
                PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
            auto Orig = (PFN_NtCreateFile)HpGetSystemCallOriginal(lep::HashExportName("NtCreateFile"));
            if (Orig != nullptr)
            {
                UNICODE_STRING NewName;
                RtlInitUnicodeString(&NewName, BouncePath);
                OBJECT_ATTRIBUTES LocalOa = *ObjectAttributes;
                LocalOa.ObjectName = &NewName;
                HpSetFilterAction(BlockSystemCall);
                return Orig(
                    FileHandle, DesiredAccess, &LocalOa, IoStatusBlock,
                    AllocationSize, FileAttributes, ShareAccess, CreateDisposition,
                    CreateOptions, EaBuffer, EaLength);
            }
        }

        MaybeMigrateForObjectAttributes(GlobalData, ObjectAttributes);
        EnsureCategoryBaseOnCreate(GlobalData, ObjectAttributes, CreateDisposition);
        return STATUS_SUCCESS;
    }

    static NTSTATUS HPCALL LepSaveMigNtOpenFile(
        HPARGS
        PHANDLE FileHandle,
        ACCESS_MASK DesiredAccess,
        POBJECT_ATTRIBUTES ObjectAttributes,
        PIO_STATUS_BLOCK IoStatusBlock,
        ULONG ShareAccess,
        ULONG OpenOptions)
    {
        PLepGlobalData GlobalData = (PLepGlobalData)HpGetFilterContext();
        WCHAR BouncePath[MAX_PATH * 2];
        if (TryBuildSystemBounceBackNtPath(GlobalData, ObjectAttributes, BouncePath, countof(BouncePath)))
        {
            typedef NTSTATUS (NTAPI *PFN_NtOpenFile)(
                PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, ULONG, ULONG);
            auto Orig = (PFN_NtOpenFile)HpGetSystemCallOriginal(lep::HashExportName("NtOpenFile"));
            if (Orig != nullptr)
            {
                UNICODE_STRING NewName;
                RtlInitUnicodeString(&NewName, BouncePath);
                OBJECT_ATTRIBUTES LocalOa = *ObjectAttributes;
                LocalOa.ObjectName = &NewName;
                HpSetFilterAction(BlockSystemCall);
                return Orig(FileHandle, DesiredAccess, &LocalOa, IoStatusBlock, ShareAccess, OpenOptions);
            }
        }

        MaybeMigrateForObjectAttributes(GlobalData, ObjectAttributes);
        return STATUS_SUCCESS;
    }

    static NTSTATUS HPCALL LepSaveMigNtQueryAttributesFile(
        HPARGS
        POBJECT_ATTRIBUTES ObjectAttributes,
        PFILE_BASIC_INFORMATION FileInformation)
    {
        PLepGlobalData GlobalData = (PLepGlobalData)HpGetFilterContext();
        WCHAR BouncePath[MAX_PATH * 2];
        if (TryBuildSystemBounceBackNtPath(GlobalData, ObjectAttributes, BouncePath, countof(BouncePath)))
        {
            typedef NTSTATUS (NTAPI *PFN_NtQueryAttributesFile)(POBJECT_ATTRIBUTES, PFILE_BASIC_INFORMATION);
            auto Orig = (PFN_NtQueryAttributesFile)HpGetSystemCallOriginal(lep::HashExportName("NtQueryAttributesFile"));
            if (Orig != nullptr)
            {
                UNICODE_STRING NewName;
                RtlInitUnicodeString(&NewName, BouncePath);
                OBJECT_ATTRIBUTES LocalOa = *ObjectAttributes;
                LocalOa.ObjectName = &NewName;
                HpSetFilterAction(BlockSystemCall);
                return Orig(&LocalOa, FileInformation);
            }
        }

        MaybeMigrateForObjectAttributes(GlobalData, ObjectAttributes);
        return STATUS_SUCCESS;
    }

    static NTSTATUS HPCALL LepSaveMigNtQueryFullAttributesFile(
        HPARGS
        POBJECT_ATTRIBUTES ObjectAttributes,
        PFILE_NETWORK_OPEN_INFORMATION FileInformation)
    {
        PLepGlobalData GlobalData = (PLepGlobalData)HpGetFilterContext();
        WCHAR BouncePath[MAX_PATH * 2];
        if (TryBuildSystemBounceBackNtPath(GlobalData, ObjectAttributes, BouncePath, countof(BouncePath)))
        {
            typedef NTSTATUS (NTAPI *PFN_NtQueryFullAttributesFile)(POBJECT_ATTRIBUTES, PFILE_NETWORK_OPEN_INFORMATION);
            auto Orig = (PFN_NtQueryFullAttributesFile)HpGetSystemCallOriginal(lep::HashExportName("NtQueryFullAttributesFile"));
            if (Orig != nullptr)
            {
                UNICODE_STRING NewName;
                RtlInitUnicodeString(&NewName, BouncePath);
                OBJECT_ATTRIBUTES LocalOa = *ObjectAttributes;
                LocalOa.ObjectName = &NewName;
                HpSetFilterAction(BlockSystemCall);
                return Orig(&LocalOa, FileInformation);
            }
        }

        MaybeMigrateForObjectAttributes(GlobalData, ObjectAttributes);
        return STATUS_SUCCESS;
    }
}

NTSTATUS LepGlobalData::HookSaveDirMigration()
{
    PCLEP_RUNTIME_ENVIRONMENT Env = GetEnvironment();
    if (Env == nullptr || Env->RedirectSaveDir == 0 || Env->SaveDirPath[0] == 0)
        return STATUS_SUCCESS;

    if (g_Mig.HookInstalled)
        return STATUS_SUCCESS;

    ULONG RootLen = StrLenW(Env->SaveDirPath);
    while (RootLen > 3 && Env->SaveDirPath[RootLen - 1] == L'\\')
        --RootLen;
    if (RootLen == 0 || RootLen >= countof(g_Mig.SaveRoot))
        return STATUS_INVALID_PARAMETER;

    CopyStringW(g_Mig.SaveRoot, countof(g_Mig.SaveRoot), Env->SaveDirPath, RootLen);
    g_Mig.SaveRootLen = RootLen;

    if (!g_Mig.LockInitialized)
    {
        RtlInitializeCriticalSectionAndSpinCount(&g_Mig.Lock, 2000);
        g_Mig.LockInitialized = TRUE;
    }

    HpAddSystemCallFilter(lep::HashExportName("NtCreateFile"), LepSaveMigNtCreateFile, this);
    HpAddSystemCallFilter(lep::HashExportName("NtOpenFile"), LepSaveMigNtOpenFile, this);
    HpAddSystemCallFilter(lep::HashExportName("NtQueryAttributesFile"), LepSaveMigNtQueryAttributesFile, this);
    HpAddSystemCallFilter(lep::HashExportName("NtQueryFullAttributesFile"), LepSaveMigNtQueryFullAttributesFile, this);
    g_Mig.HookInstalled = TRUE;

    WriteLog(L"savedir migration hooked root=%ws flags=%08X", g_Mig.SaveRoot, Env->SaveDirFlags);
    return STATUS_SUCCESS;
}

NTSTATUS LepGlobalData::UnHookSaveDirMigration()
{
    if (g_Mig.HookInstalled)
    {
        HpRemoveSystemCallFilter(lep::HashExportName("NtCreateFile"), LepSaveMigNtCreateFile);
        HpRemoveSystemCallFilter(lep::HashExportName("NtOpenFile"), LepSaveMigNtOpenFile);
        HpRemoveSystemCallFilter(lep::HashExportName("NtQueryAttributesFile"), LepSaveMigNtQueryAttributesFile);
        HpRemoveSystemCallFilter(lep::HashExportName("NtQueryFullAttributesFile"), LepSaveMigNtQueryFullAttributesFile);
        g_Mig.HookInstalled = FALSE;
    }
    if (g_Mig.LockInitialized)
    {
        RtlDeleteCriticalSection(&g_Mig.Lock);
        g_Mig.LockInitialized = FALSE;
    }
    return STATUS_SUCCESS;
}
