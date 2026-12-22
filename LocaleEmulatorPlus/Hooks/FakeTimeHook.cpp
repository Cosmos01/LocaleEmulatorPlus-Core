#include "stdafx.h"
#include "FakeTimeHook.h"

namespace
{
    typedef struct _LEP_KSYSTEM_TIME
    {
        ULONG LowPart;
        LONG  High1Time;
        LONG  High2Time;
    } LEP_KSYSTEM_TIME;

    static LONGLONG ReadRealUtcTime100ns()
    {
        // KUSER_SHARED_DATA.SystemTime is fixed at 0x7FFE0014 on both x86 and x64 Windows.
        volatile LEP_KSYSTEM_TIME* SysTime = (volatile LEP_KSYSTEM_TIME*)(ULONG_PTR)0x7FFE0014;
        LONG High1, High2;
        ULONG Low;
        do
        {
            High1 = SysTime->High1Time;
            Low = SysTime->LowPart;
            High2 = SysTime->High2Time;
        } while (High1 != High2);

        ULARGE_INTEGER Uli;
        Uli.LowPart = Low;
        Uli.HighPart = (ULONG)High1;
        return (LONGLONG)Uli.QuadPart;
    }

    typedef VOID (NTAPI *PFN_RtlTimeToTimeFields)(PLARGE_INTEGER Time, TIME_FIELDS* TimeFields);

    static VOID Time100nsToSystemTime(LONGLONG Time100ns, LPSYSTEMTIME OutSystemTime)
    {
        if (OutSystemTime == nullptr)
            return;

        static PFN_RtlTimeToTimeFields s_RtlTimeToTimeFields = nullptr;
        PFN_RtlTimeToTimeFields Fn = s_RtlTimeToTimeFields;
        if (Fn == nullptr)
        {
            Fn = (PFN_RtlTimeToTimeFields)Nt_GetProcAddress(GetNtdllHandle(), "RtlTimeToTimeFields");
            s_RtlTimeToTimeFields = Fn;
        }
        if (Fn == nullptr)
            return;

        LARGE_INTEGER Li;
        Li.QuadPart = Time100ns > 0 ? Time100ns : 0;
        TIME_FIELDS Fields = {};
        Fn(&Li, &Fields);

        OutSystemTime->wYear         = (WORD)Fields.Year;
        OutSystemTime->wMonth        = (WORD)Fields.Month;
        OutSystemTime->wDayOfWeek    = (WORD)Fields.Weekday;
        OutSystemTime->wDay          = (WORD)Fields.Day;
        OutSystemTime->wHour         = (WORD)Fields.Hour;
        OutSystemTime->wMinute       = (WORD)Fields.Minute;
        OutSystemTime->wSecond       = (WORD)Fields.Second;
        OutSystemTime->wMilliseconds = (WORD)Fields.Milliseconds;
    }

#if ML_AMD64
    static BOOL IsRipRelativeJmpThunk(PVOID Target)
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

    static LONGLONG NTAPI LepRtlGetSystemTimePrecise()
    {
        return LepGetFakeUtcTime100ns();
    }

    static NTSTATUS NTAPI LepNtQuerySystemTime(PLARGE_INTEGER SystemTime)
    {
        if (SystemTime == nullptr)
            return STATUS_ACCESS_VIOLATION;
        SystemTime->QuadPart = LepGetFakeUtcTime100ns();
        return STATUS_SUCCESS;
    }

    static VOID WINAPI LepGetSystemTimeAsFileTime(LPFILETIME lpSystemTimeAsFileTime)
    {
        if (lpSystemTimeAsFileTime == nullptr)
            return;
        ULARGE_INTEGER Uli;
        Uli.QuadPart = (ULONGLONG)LepGetFakeUtcTime100ns();
        lpSystemTimeAsFileTime->dwLowDateTime = Uli.LowPart;
        lpSystemTimeAsFileTime->dwHighDateTime = Uli.HighPart;
    }

    static VOID WINAPI LepGetSystemTimePreciseAsFileTime(LPFILETIME lpSystemTimeAsFileTime)
    {
        LepGetSystemTimeAsFileTime(lpSystemTimeAsFileTime);
    }

    static VOID WINAPI LepGetSystemTime(LPSYSTEMTIME lpSystemTime)
    {
        Time100nsToSystemTime(LepGetFakeUtcTime100ns(), lpSystemTime);
    }

    static VOID WINAPI LepGetLocalTime(LPSYSTEMTIME lpSystemTime)
    {
        LONGLONG FakeUtc = LepGetFakeUtcTime100ns();
        PLepGlobalData GlobalData = LepGetGlobalData();
        LONGLONG TotalBiasMinutes = 0;
        if (GlobalData != nullptr && GlobalData->GetEnvironment() != nullptr)
        {
            const RTL_TIME_ZONE_INFORMATION& Tz = GlobalData->GetEnvironment()->Timezone;
            TotalBiasMinutes = (LONGLONG)Tz.Bias + (LONGLONG)Tz.StandardBias;
        }
        // LocalTime = UTC - Bias (in minutes)
        LONGLONG FakeLocal = FakeUtc - TotalBiasMinutes * 60LL * 10000000LL;
        Time100nsToSystemTime(FakeLocal, lpSystemTime);
    }
}

LONGLONG LepGetFakeUtcTime100ns()
{
    LONGLONG RealUtc = ReadRealUtcTime100ns();
    PLepGlobalData GlobalData = LepGetGlobalData();
    if (GlobalData == nullptr || GlobalData->GetEnvironment() == nullptr)
        return RealUtc;

    PCLEP_RUNTIME_ENVIRONMENT Env = GlobalData->GetEnvironment();
    if (Env->EnableFakeTime == 0)
        return RealUtc;

    LONGLONG FakeUtc = RealUtc + Env->FakeTimeOffset;
    return FakeUtc > 0 ? FakeUtc : RealUtc;
}

NTSTATUS LepGlobalData::HookFakeTimeNtdll(PVOID Ntdll)
{
    PCLEP_RUNTIME_ENVIRONMENT Env = GetEnvironment();
    if (Env == nullptr || Env->EnableFakeTime == 0 || Ntdll == nullptr)
        return STATUS_SUCCESS;

    Mp::PATCH_MEMORY_DATA Patches[2];
    ULONG Count = 0;

    if (HookStub.FakeTime.StubRtlGetSystemTimePrecise == nullptr)
    {
        PVOID Target = Nt_GetProcAddress(Ntdll, "RtlGetSystemTimePrecise");
        if (Target != nullptr)
        {
            Patches[Count++] = Mp::FunctionJumpVa(
                Target, (PVOID)LepRtlGetSystemTimePrecise,
                &HookStub.FakeTime.StubRtlGetSystemTimePrecise, LEP_FUNCTION_JUMP_OP);
        }
    }

    if (HookStub.FakeTime.StubNtQuerySystemTime == nullptr)
    {
        PVOID Target = Nt_GetProcAddress(Ntdll, "NtQuerySystemTime");
        if (Target != nullptr)
        {
            Patches[Count++] = Mp::FunctionJumpVa(
                Target, (PVOID)LepNtQuerySystemTime,
                &HookStub.FakeTime.StubNtQuerySystemTime, LEP_FUNCTION_JUMP_OP);
        }
    }

    if (Count == 0)
        return STATUS_SUCCESS;

    NTSTATUS Status = Mp::PatchMemory(Patches, Count);
    WriteLog(L"faketime hook ntdll count=%u status=%08X", Count, Status);
    return Status;
}

NTSTATUS LepGlobalData::HookFakeTimeKernel(PVOID KernelModule)
{
    PCLEP_RUNTIME_ENVIRONMENT Env = GetEnvironment();
    if (Env == nullptr || Env->EnableFakeTime == 0 || KernelModule == nullptr)
        return STATUS_SUCCESS;

    struct TimeApiEntry
    {
        PCSTR  Name;
        PVOID  Replacement;
        PVOID* StubSlot;
    };

    const TimeApiEntry Entries[] =
    {
        { "GetSystemTimeAsFileTime",        (PVOID)LepGetSystemTimeAsFileTime,        &HookStub.FakeTime.StubGetSystemTimeAsFileTime },
        { "GetSystemTimePreciseAsFileTime", (PVOID)LepGetSystemTimePreciseAsFileTime, &HookStub.FakeTime.StubGetSystemTimePreciseAsFileTime },
        { "GetSystemTime",                  (PVOID)LepGetSystemTime,                  &HookStub.FakeTime.StubGetSystemTime },
        { "GetLocalTime",                   (PVOID)LepGetLocalTime,                   &HookStub.FakeTime.StubGetLocalTime },
    };

    Mp::PATCH_MEMORY_DATA Patches[countof(Entries)];
    ULONG Count = 0;

    for (ULONG i = 0; i < countof(Entries); ++i)
    {
        if (*Entries[i].StubSlot != nullptr)
            continue;

        PVOID Target = Nt_GetProcAddress(KernelModule, Entries[i].Name);
        if (Target == nullptr)
            continue;
#if ML_AMD64
        if (IsRipRelativeJmpThunk(Target))
            continue;
#endif
        Patches[Count++] = Mp::FunctionJumpVa(
            Target, Entries[i].Replacement, Entries[i].StubSlot, LEP_FUNCTION_JUMP_OP);
    }

    if (Count == 0)
        return STATUS_SUCCESS;

    NTSTATUS Status = Mp::PatchMemory(Patches, Count);
    WriteLog(L"faketime hook kernel module=%p count=%u status=%08X", KernelModule, Count, Status);
    return Status;
}

NTSTATUS LepGlobalData::UnHookFakeTimeRoutines()
{
    PVOID* AllStubs[] =
    {
        &HookStub.FakeTime.StubRtlGetSystemTimePrecise,
        &HookStub.FakeTime.StubNtQuerySystemTime,
        &HookStub.FakeTime.StubGetSystemTimeAsFileTime,
        &HookStub.FakeTime.StubGetSystemTimePreciseAsFileTime,
        &HookStub.FakeTime.StubGetSystemTime,
        &HookStub.FakeTime.StubGetLocalTime,
    };

    for (ULONG i = 0; i < countof(AllStubs); ++i)
    {
        if (*AllStubs[i] != nullptr)
        {
            Mp::RestoreMemory(*AllStubs[i]);
            *AllStubs[i] = nullptr;
        }
    }

    return STATUS_SUCCESS;
}
