#include "Environment.h"

namespace
{
    struct LegacyEnvironmentV2
    {
        ULONG Size;
        ULONG Version;
        ULONG AnsiCodePage;
        ULONG OemCodePage;
        ULONG LocaleId;
        ULONG FontCharset;
        ULONG RegistryRedirectionMode;
        ULONG HookUILanguageMode;
        RTL_TIME_ZONE_INFORMATION Timezone;
    };
    static_assert(sizeof(LegacyEnvironmentV2) == 204, "Legacy v2 layout mismatch");

    struct LegacyEnvironmentV3
    {
        LegacyEnvironmentV2 Base;
        WCHAR TimezoneId[128];
    };
    static_assert(sizeof(LegacyEnvironmentV3) == 460, "Legacy v3 layout mismatch");

    struct LegacyEnvironmentV4
    {
        ULONG Size;
        ULONG Version;
        ULONG AnsiCodePage;
        ULONG OemCodePage;
        ULONG LocaleId;
        ULONG FontCharset;
        ULONG RegistryRedirectionMode;
        ULONG HookUILanguageMode;
        WCHAR TimezoneId[128];
        WCHAR StandardNameOverride[32];
        WCHAR DaylightNameOverride[32];
    };
    static_assert(sizeof(LegacyEnvironmentV4) == 416, "Legacy v4 layout mismatch");

    struct RegistryTimeZone
    {
        LONG Bias;
        LONG StandardBias;
        LONG DaylightBias;
        SYSTEMTIME StandardDate;
        SYSTEMTIME DaylightDate;
    };
    static_assert(sizeof(RegistryTimeZone) == 44, "Registry TZI layout mismatch");

    bool ValidTimezoneId(PCWSTR Id, ULONG Capacity, bool AllowEmpty)
    {
        if (!AllowEmpty && Id[0] == 0)
            return false;
        for (ULONG Index = 0; Index != Capacity; ++Index)
        {
            if (Id[Index] == 0)
                return true;
            if (Id[Index] == L'\\' || Id[Index] == L'/')
                return false;
        }
        return false;
    }

    NTSTATUS OpenTimeZone(PCWSTR Id, HANDLE* Key)
    {
        static const WCHAR Prefix[] = L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones\\";
        WCHAR Path[countof(Prefix) + 128];
        CopyMemory(Path, Prefix, sizeof(Prefix) - sizeof(WCHAR));
        ULONG Length = (ULONG)StrLengthW(Id);
        CopyMemory(Path + countof(Prefix) - 1, Id, (Length + 1) * sizeof(WCHAR));
        UNICODE_STRING Name;
        OBJECT_ATTRIBUTES Attributes;
        RtlInitUnicodeString(&Name, Path);
        InitializeObjectAttributes(&Attributes, &Name, OBJ_CASE_INSENSITIVE, nullptr, nullptr);
        return NtOpenKey(Key, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &Attributes);
    }

    NTSTATUS ReadValue(HANDLE Key, PCWSTR Name, ULONG Type, PVOID Data, ULONG Capacity, PULONG Length)
    {
        ULONG Storage[140];
        auto Value = (PKEY_VALUE_PARTIAL_INFORMATION)Storage;
        UNICODE_STRING ValueName;
        ULONG ResultLength = 0;
        RtlInitUnicodeString(&ValueName, Name);
        NTSTATUS Status = NtQueryValueKey(Key, &ValueName, KeyValuePartialInformation,
                                         Value, sizeof(Storage), &ResultLength);
        if (NT_FAILED(Status))
            return Status;
        ULONG Header = FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data);
        if (ResultLength < Header || Value->DataLength > ResultLength - Header)
            return STATUS_INFO_LENGTH_MISMATCH;
        if (Value->Type != Type)
            return STATUS_OBJECT_TYPE_MISMATCH;
        if (Value->DataLength > Capacity)
            return STATUS_BUFFER_TOO_SMALL;
        CopyMemory(Data, Value->Data, Value->DataLength);
        *Length = Value->DataLength;
        return STATUS_SUCCESS;
    }

    NTSTATUS ReadName(HANDLE Key, PCWSTR Value, WCHAR (&Name)[32])
    {
        ZeroMemory(Name, sizeof(Name));
        ULONG Length = 0;
        NTSTATUS Status = ReadValue(Key, Value, REG_SZ, Name, sizeof(Name), &Length);
        if (NT_FAILED(Status))
            return Status;
        if ((Length & 1) != 0 || !LepStringTerminated(Name, countof(Name)))
            return STATUS_INVALID_PARAMETER;
        return STATUS_SUCCESS;
    }

    TIME_FIELDS ConvertTransition(const SYSTEMTIME& Date)
    {
        TIME_FIELDS Fields = {};
        Fields.Year = Date.wYear;
        Fields.Month = Date.wMonth;
        Fields.Day = Date.wDay;
        Fields.Hour = Date.wHour;
        Fields.Minute = Date.wMinute;
        Fields.Second = Date.wSecond;
        Fields.Milliseconds = Date.wMilliseconds;
        Fields.Weekday = Date.wDayOfWeek;
        return Fields;
    }

    void NormalizeTokyoName(PRTL_TIME_ZONE_INFORMATION Zone)
    {
        static const WCHAR Name[] = L"東京標準時";
        ZeroMemory(Zone->StandardName, sizeof(Zone->StandardName));
        ZeroMemory(Zone->DaylightName, sizeof(Zone->DaylightName));
        CopyMemory(Zone->StandardName, Name, sizeof(Name));
        CopyMemory(Zone->DaylightName, Name, sizeof(Name));
    }

    NTSTATUS ResolveTimeZone(
        PCWSTR TimezoneId,
        const WCHAR (&StandardNameOverride)[32],
        const WCHAR (&DaylightNameOverride)[32],
        PRTL_TIME_ZONE_INFORMATION Zone)
    {
        HANDLE Key = nullptr;
        NTSTATUS Status = OpenTimeZone(TimezoneId, &Key);
        if (NT_FAILED(Status))
            return Status;

        RegistryTimeZone Tzi = {};
        ULONG Length = 0;
        Status = ReadValue(Key, L"TZI", REG_BINARY, &Tzi, sizeof(Tzi), &Length);
        if (NT_SUCCESS(Status) && Length != sizeof(Tzi))
            Status = STATUS_INFO_LENGTH_MISMATCH;
        if (NT_SUCCESS(Status))
            Status = ReadName(Key, L"Std", Zone->StandardName);
        if (NT_SUCCESS(Status))
            Status = ReadName(Key, L"Dlt", Zone->DaylightName);
        NtClose(Key);
        if (NT_FAILED(Status))
            return Status;

        Zone->Bias = Tzi.Bias;
        Zone->StandardBias = Tzi.StandardBias;
        Zone->DaylightBias = Tzi.DaylightBias;
        Zone->StandardStart = ConvertTransition(Tzi.StandardDate);
        Zone->DaylightStart = ConvertTransition(Tzi.DaylightDate);
        if (StrICompareW(TimezoneId, L"Tokyo Standard Time") == 0)
            NormalizeTokyoName(Zone);
        if (StandardNameOverride[0] != 0)
            CopyMemory(Zone->StandardName, StandardNameOverride, sizeof(Zone->StandardName));
        if (DaylightNameOverride[0] != 0)
            CopyMemory(Zone->DaylightName, DaylightNameOverride, sizeof(Zone->DaylightName));
        return STATUS_SUCCESS;
    }
}

NTSTATUS LepResolveEnvironment(const void* Input, PLEP_RUNTIME_ENVIRONMENT Output)
{
    if (Input == nullptr || Output == nullptr)
        return STATUS_INVALID_PARAMETER;
    const ULONG* Header = (const ULONG*)Input;
    ULONG Size = Header[0];
    if (Size < 2 * sizeof(ULONG))
        return STATUS_INVALID_PARAMETER;
    ULONG Version = Header[1];
    LEP_RUNTIME_ENVIRONMENT Resolved = {};

    if (Version == LEP_ENVIRONMENT_VERSION && Size == sizeof(LEPB))
    {
        auto Environment = (const LEPB*)Input;
        if (!ValidTimezoneId(Environment->TimezoneId, countof(Environment->TimezoneId), false) ||
            !LepStringTerminated(Environment->StandardNameOverride, countof(Environment->StandardNameOverride)) ||
            !LepStringTerminated(Environment->DaylightNameOverride, countof(Environment->DaylightNameOverride)) ||
            !LepStringTerminated(Environment->SaveDirPath, countof(Environment->SaveDirPath)) ||
            !LepStringTerminated(Environment->ProxyHost, countof(Environment->ProxyHost)))
            return STATUS_INVALID_PARAMETER;
        CopyMemory(&Resolved.AnsiCodePage, &Environment->AnsiCodePage, 6 * sizeof(ULONG));
        if (Resolved.RegistryRedirectionMode > LEP_REGISTRY_REDIRECTION_MODE_MAX ||
            Resolved.HookUILanguageMode > LEP_UI_LANGUAGE_MODE_MAX)
            return STATUS_INVALID_PARAMETER;
        NTSTATUS Status = ResolveTimeZone(Environment->TimezoneId,
                                          Environment->StandardNameOverride,
                                          Environment->DaylightNameOverride,
                                          &Resolved.Timezone);
        if (NT_FAILED(Status))
            return Status;
        if (Environment->RedirectSaveDir != 0)
        {
            if (Environment->SaveDirPath[0] == 0)
                return STATUS_INVALID_PARAMETER;
            Resolved.RedirectSaveDir = 1;
            Resolved.SaveDirFlags = Environment->SaveDirFlags;
            CopyMemory(Resolved.SaveDirPath, Environment->SaveDirPath, sizeof(Resolved.SaveDirPath));
        }
        if (Environment->EnableFakeTime != 0)
        {
            const SYSTEMTIME& St = Environment->FakeLocalTime;
            if (St.wYear < 1601 || St.wYear > 9999 ||
                St.wMonth < 1 || St.wMonth > 12 ||
                St.wDay < 1 || St.wDay > 31 ||
                St.wHour > 23 || St.wMinute > 59 || St.wSecond > 59 || St.wMilliseconds > 999)
            {
                return STATUS_INVALID_PARAMETER;
            }
            FILETIME LocalFt = {};
            if (!SystemTimeToFileTime(&St, &LocalFt))
                return STATUS_INVALID_PARAMETER;
            ULARGE_INTEGER LocalUli = {};
            LocalUli.LowPart = LocalFt.dwLowDateTime;
            LocalUli.HighPart = LocalFt.dwHighDateTime;

            // Convert target local time in the emulated timezone to UTC:
            // Windows convention: UTC = LocalTime + Bias (in minutes).
            LONGLONG TotalBiasMinutes = (LONGLONG)Resolved.Timezone.Bias + (LONGLONG)Resolved.Timezone.StandardBias;
            LONGLONG TargetUtc = (LONGLONG)LocalUli.QuadPart + TotalBiasMinutes * 60LL * 10000000LL;
            if (TargetUtc <= 0)
                return STATUS_INVALID_PARAMETER;

            FILETIME NowUtcFt = {};
            GetSystemTimeAsFileTime(&NowUtcFt);
            ULARGE_INTEGER NowUli = {};
            NowUli.LowPart = NowUtcFt.dwLowDateTime;
            NowUli.HighPart = NowUtcFt.dwHighDateTime;

            Resolved.EnableFakeTime = 1;
            Resolved.FakeTimeOffset = TargetUtc - (LONGLONG)NowUli.QuadPart;
        }
        if (Environment->DisableFullscreen != 0)
        {
            Resolved.DisableFullscreen = 1;
            Resolved.DisplayFlags = Environment->DisplayFlags;
        }
        if (Environment->ProxyMode == LEP_PROXY_MODE_SOCKS5 || Environment->ProxyMode == LEP_PROXY_MODE_HTTP)
        {
            if (Environment->ProxyPort == 0 || Environment->ProxyPort > 65535 || Environment->ProxyHost[0] == 0)
                return STATUS_INVALID_PARAMETER;
            Resolved.ProxyMode = Environment->ProxyMode;
            Resolved.ProxyPort = Environment->ProxyPort;
            CopyMemory(Resolved.ProxyHost, Environment->ProxyHost, sizeof(Resolved.ProxyHost));
            // Parse IPv4 literal or "localhost" directly in network byte order (no ws2_32 dependency).
            if (StrICompareW(Environment->ProxyHost, L"localhost") == 0)
            {
                Resolved.ProxyIpV4 = 0x0100007Fu; // 127.0.0.1 in network byte order
            }
            else
            {
                ULONG Octets[4] = {};
                ULONG Part = 0;
                ULONG Cur = 0;
                BOOL HasDigit = FALSE;
                BOOL ValidIp = TRUE;
                for (ULONG i = 0; Environment->ProxyHost[i] != 0; ++i)
                {
                    WCHAR c = Environment->ProxyHost[i];
                    if (c >= L'0' && c <= L'9')
                    {
                        Cur = Cur * 10u + (ULONG)(c - L'0');
                        if (Cur > 255u) { ValidIp = FALSE; break; }
                        HasDigit = TRUE;
                    }
                    else if (c == L'.')
                    {
                        if (!HasDigit || Part >= 3u) { ValidIp = FALSE; break; }
                        Octets[Part++] = Cur;
                        Cur = 0;
                        HasDigit = FALSE;
                    }
                    else
                    {
                        ValidIp = FALSE;
                        break;
                    }
                }
                if (ValidIp && HasDigit && Part == 3u)
                {
                    Octets[3] = Cur;
                    Resolved.ProxyIpV4 = Octets[0] | (Octets[1] << 8) | (Octets[2] << 16) | (Octets[3] << 24);
                }
            }
        }
    }
    else if (Version == 4 && Size == sizeof(LegacyEnvironmentV4))
    {
        auto Environment = (const LegacyEnvironmentV4*)Input;
        if (!ValidTimezoneId(Environment->TimezoneId, countof(Environment->TimezoneId), false) ||
            !LepStringTerminated(Environment->StandardNameOverride, countof(Environment->StandardNameOverride)) ||
            !LepStringTerminated(Environment->DaylightNameOverride, countof(Environment->DaylightNameOverride)))
            return STATUS_INVALID_PARAMETER;
        CopyMemory(&Resolved.AnsiCodePage, &Environment->AnsiCodePage, 6 * sizeof(ULONG));
        if (Resolved.RegistryRedirectionMode > LEP_REGISTRY_REDIRECTION_MODE_MAX ||
            Resolved.HookUILanguageMode > LEP_UI_LANGUAGE_MODE_MAX)
            return STATUS_INVALID_PARAMETER;
        NTSTATUS Status = ResolveTimeZone(Environment->TimezoneId,
                                          Environment->StandardNameOverride,
                                          Environment->DaylightNameOverride,
                                          &Resolved.Timezone);
        if (NT_FAILED(Status))
            return Status;
    }
    else if ((Version == 2 && Size == sizeof(LegacyEnvironmentV2)) ||
             (Version == 3 && Size == sizeof(LegacyEnvironmentV3)))
    {
        CopyMemory(&Resolved, Input, sizeof(LegacyEnvironmentV2));
        if (Version == 3)
        {
            auto Environment = (const LegacyEnvironmentV3*)Input;
            if (!ValidTimezoneId(Environment->TimezoneId, countof(Environment->TimezoneId), true))
                return STATUS_INVALID_PARAMETER;
            if (Environment->TimezoneId[0] != 0)
            {
                bool Tokyo = StrICompareW(Environment->TimezoneId, L"Tokyo Standard Time") == 0;
                if (Tokyo && (Resolved.Timezone.Bias != -540 || Resolved.Timezone.StandardBias != 0))
                    return STATUS_INVALID_PARAMETER;
                HANDLE Key = nullptr;
                NTSTATUS Status = OpenTimeZone(Environment->TimezoneId, &Key);
                if (NT_FAILED(Status))
                    return Status;
                NtClose(Key);
                if (Tokyo)
                    NormalizeTokyoName(&Resolved.Timezone);
            }
        }
    }
    else
        return STATUS_INVALID_PARAMETER;

    Resolved.Size = sizeof(Resolved);
    Resolved.Version = LEP_RUNTIME_ENVIRONMENT_VERSION;
    if (!LepValidateRuntimeEnvironment(&Resolved))
        return STATUS_INVALID_PARAMETER;
    *Output = Resolved;
    return STATUS_SUCCESS;
}
