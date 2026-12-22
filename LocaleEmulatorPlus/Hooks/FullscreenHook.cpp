#include "stdafx.h"
#include "FullscreenHook.h"

namespace
{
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

    static BOOL IsFullscreenEnabled()
    {
        PLepGlobalData GlobalData = LepGetGlobalData();
        return GlobalData != nullptr &&
               GlobalData->GetEnvironment() != nullptr &&
               GlobalData->GetEnvironment()->DisableFullscreen != 0;
    }

    // ------------------------------------------------------------------------
    // 1. Win32 USER32 ChangeDisplaySettingsA/W/ExA/W
    // ------------------------------------------------------------------------

    static BOOL ShouldBlockDevModeA(DEVMODEA* DevMode, DWORD Flags)
    {
        if (DevMode == nullptr)
            return FALSE;
        if ((Flags & CDS_FULLSCREEN) != 0)
            return TRUE;
        if ((DevMode->dmFields & (DM_PELSWIDTH | DM_PELSHEIGHT)) != 0)
            return TRUE;
        return FALSE;
    }

    static BOOL ShouldBlockDevModeW(DEVMODEW* DevMode, DWORD Flags)
    {
        if (DevMode == nullptr)
            return FALSE;
        if ((Flags & CDS_FULLSCREEN) != 0)
            return TRUE;
        if ((DevMode->dmFields & (DM_PELSWIDTH | DM_PELSHEIGHT)) != 0)
            return TRUE;
        return FALSE;
    }

    static LONG WINAPI LepChangeDisplaySettingsA(DEVMODEA* lpDevMode, DWORD dwFlags)
    {
        if (IsFullscreenEnabled())
        {
            if (lpDevMode == nullptr)
                return DISP_CHANGE_SUCCESSFUL;
            if (ShouldBlockDevModeA(lpDevMode, dwFlags))
                return DISP_CHANGE_FAILED;
        }
        typedef LONG (WINAPI *PFN)(DEVMODEA*, DWORD);
        PFN Orig = (PFN)LepGetGlobalData()->HookStub.Fullscreen.StubChangeDisplaySettingsA;
        return Orig != nullptr ? Orig(lpDevMode, dwFlags) : DISP_CHANGE_FAILED;
    }

    static LONG WINAPI LepChangeDisplaySettingsW(DEVMODEW* lpDevMode, DWORD dwFlags)
    {
        if (IsFullscreenEnabled())
        {
            if (lpDevMode == nullptr)
                return DISP_CHANGE_SUCCESSFUL;
            if (ShouldBlockDevModeW(lpDevMode, dwFlags))
                return DISP_CHANGE_FAILED;
        }
        typedef LONG (WINAPI *PFN)(DEVMODEW*, DWORD);
        PFN Orig = (PFN)LepGetGlobalData()->HookStub.Fullscreen.StubChangeDisplaySettingsW;
        return Orig != nullptr ? Orig(lpDevMode, dwFlags) : DISP_CHANGE_FAILED;
    }

    static LONG WINAPI LepChangeDisplaySettingsExA(LPCSTR lpszDeviceName, DEVMODEA* lpDevMode, HWND hwnd, DWORD dwflags, LPVOID lParam)
    {
        if (IsFullscreenEnabled())
        {
            if (lpDevMode == nullptr)
                return DISP_CHANGE_SUCCESSFUL;
            if (ShouldBlockDevModeA(lpDevMode, dwflags))
                return DISP_CHANGE_FAILED;
        }
        typedef LONG (WINAPI *PFN)(LPCSTR, DEVMODEA*, HWND, DWORD, LPVOID);
        PFN Orig = (PFN)LepGetGlobalData()->HookStub.Fullscreen.StubChangeDisplaySettingsExA;
        return Orig != nullptr ? Orig(lpszDeviceName, lpDevMode, hwnd, dwflags, lParam) : DISP_CHANGE_FAILED;
    }

    static LONG WINAPI LepChangeDisplaySettingsExW(LPCWSTR lpszDeviceName, DEVMODEW* lpDevMode, HWND hwnd, DWORD dwflags, LPVOID lParam)
    {
        if (IsFullscreenEnabled())
        {
            if (lpDevMode == nullptr)
                return DISP_CHANGE_SUCCESSFUL;
            if (ShouldBlockDevModeW(lpDevMode, dwflags))
                return DISP_CHANGE_FAILED;
        }
        typedef LONG (WINAPI *PFN)(LPCWSTR, DEVMODEW*, HWND, DWORD, LPVOID);
        PFN Orig = (PFN)LepGetGlobalData()->HookStub.Fullscreen.StubChangeDisplaySettingsExW;
        return Orig != nullptr ? Orig(lpszDeviceName, lpDevMode, hwnd, dwflags, lParam) : DISP_CHANGE_FAILED;
    }

    // ------------------------------------------------------------------------
    // Shared COM vtable patcher (zero static CRT/Win32 imports)
    // ------------------------------------------------------------------------

    static BOOL PatchComVtableSlot(PVOID ComObject, ULONG SlotIndex, PVOID Replacement, PVOID* OriginalSlot)
    {
        if (ComObject == nullptr || Replacement == nullptr || OriginalSlot == nullptr)
            return FALSE;

        PVOID* Vtable = *(PVOID**)ComObject;
        if (Vtable == nullptr)
            return FALSE;

        PVOID Current = Vtable[SlotIndex];
        if (Current == Replacement)
            return TRUE;

        if (*OriginalSlot == nullptr)
            InterlockedCompareExchangePointer(OriginalSlot, Current, nullptr);

        PVOID TargetAddr = &Vtable[SlotIndex];
        SIZE_T RegionSize = sizeof(PVOID);
        ULONG OldProtect = 0;
        NTSTATUS Status = NtProtectVirtualMemory(
            CurrentProcess, &TargetAddr, &RegionSize, PAGE_EXECUTE_READWRITE, &OldProtect);
        if (NT_FAILED(Status))
            return FALSE;

        Vtable[SlotIndex] = Replacement;

        TargetAddr = &Vtable[SlotIndex];
        RegionSize = sizeof(PVOID);
        ULONG DummyProtect = 0;
        NtProtectVirtualMemory(CurrentProcess, &TargetAddr, &RegionSize, OldProtect, &DummyProtect);
        return TRUE;
    }

    // ------------------------------------------------------------------------
    // 2. Direct3D 9 (d3d9.dll): CreateDevice / CreateDeviceEx / Reset / ResetEx
    // ------------------------------------------------------------------------

    struct LEP_D3DPRESENT_PARAMETERS
    {
        UINT  BackBufferWidth;
        UINT  BackBufferHeight;
        UINT  BackBufferFormat;
        UINT  BackBufferCount;
        UINT  MultiSampleType;
        DWORD MultiSampleQuality;
        UINT  SwapEffect;
        HWND  hDeviceWindow;
        BOOL  Windowed;
        BOOL  EnableAutoDepthStencil;
        UINT  AutoDepthStencilFormat;
        DWORD Flags;
        UINT  FullScreen_RefreshRateInHz;
        UINT  PresentationInterval;
    };

    typedef HRESULT (STDMETHODCALLTYPE *PFN_D3D9_CreateDevice)(
        PVOID This, UINT Adapter, UINT DeviceType, HWND hFocusWindow, DWORD BehaviorFlags,
        LEP_D3DPRESENT_PARAMETERS* pPresentationParameters, PVOID* ppReturnedDeviceInterface);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_D3D9Ex_CreateDeviceEx)(
        PVOID This, UINT Adapter, UINT DeviceType, HWND hFocusWindow, DWORD BehaviorFlags,
        LEP_D3DPRESENT_PARAMETERS* pPresentationParameters, PVOID pFullscreenDisplayMode,
        PVOID* ppReturnedDeviceInterface);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_D3D9Dev_Reset)(
        PVOID This, LEP_D3DPRESENT_PARAMETERS* pPresentationParameters);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_D3D9DevEx_ResetEx)(
        PVOID This, LEP_D3DPRESENT_PARAMETERS* pPresentationParameters, PVOID pFullscreenDisplayMode);

    static PVOID g_OrigD3d9CreateDevice = nullptr;
    static PVOID g_OrigD3d9CreateDeviceEx = nullptr;
    static PVOID g_OrigD3d9Reset = nullptr;
    static PVOID g_OrigD3d9ResetEx = nullptr;

    static HRESULT STDMETHODCALLTYPE LepD3d9Reset(
        PVOID This, LEP_D3DPRESENT_PARAMETERS* pPresentationParameters)
    {
        PFN_D3D9Dev_Reset Orig = (PFN_D3D9Dev_Reset)g_OrigD3d9Reset;
        if (Orig == nullptr)
            return E_FAIL;

        if (IsFullscreenEnabled() && pPresentationParameters != nullptr && !pPresentationParameters->Windowed)
        {
            LEP_D3DPRESENT_PARAMETERS LocalPP = *pPresentationParameters;
            LocalPP.Windowed = TRUE;
            LocalPP.BackBufferFormat = 0; // D3DFMT_UNKNOWN
            LocalPP.FullScreen_RefreshRateInHz = 0;
            return Orig(This, &LocalPP);
        }
        return Orig(This, pPresentationParameters);
    }

    static HRESULT STDMETHODCALLTYPE LepD3d9ResetEx(
        PVOID This, LEP_D3DPRESENT_PARAMETERS* pPresentationParameters, PVOID pFullscreenDisplayMode)
    {
        PFN_D3D9DevEx_ResetEx Orig = (PFN_D3D9DevEx_ResetEx)g_OrigD3d9ResetEx;
        if (Orig == nullptr)
            return E_FAIL;

        if (IsFullscreenEnabled() && pPresentationParameters != nullptr && !pPresentationParameters->Windowed)
        {
            LEP_D3DPRESENT_PARAMETERS LocalPP = *pPresentationParameters;
            LocalPP.Windowed = TRUE;
            LocalPP.BackBufferFormat = 0; // D3DFMT_UNKNOWN
            LocalPP.FullScreen_RefreshRateInHz = 0;
            return Orig(This, &LocalPP, nullptr);
        }
        return Orig(This, pPresentationParameters, pFullscreenDisplayMode);
    }

    static HRESULT STDMETHODCALLTYPE LepD3d9CreateDevice(
        PVOID This, UINT Adapter, UINT DeviceType, HWND hFocusWindow, DWORD BehaviorFlags,
        LEP_D3DPRESENT_PARAMETERS* pPresentationParameters, PVOID* ppReturnedDeviceInterface)
    {
        PFN_D3D9_CreateDevice Orig = (PFN_D3D9_CreateDevice)g_OrigD3d9CreateDevice;
        if (Orig == nullptr)
            return E_FAIL;

        LEP_D3DPRESENT_PARAMETERS LocalPP = {};
        LEP_D3DPRESENT_PARAMETERS* UsePP = pPresentationParameters;
        if (IsFullscreenEnabled() && pPresentationParameters != nullptr && !pPresentationParameters->Windowed)
        {
            LocalPP = *pPresentationParameters;
            LocalPP.Windowed = TRUE;
            LocalPP.BackBufferFormat = 0; // D3DFMT_UNKNOWN
            LocalPP.FullScreen_RefreshRateInHz = 0;
            UsePP = &LocalPP;
        }

        HRESULT Hr = Orig(This, Adapter, DeviceType, hFocusWindow, BehaviorFlags, UsePP, ppReturnedDeviceInterface);
        if (SUCCEEDED(Hr) && ppReturnedDeviceInterface != nullptr && *ppReturnedDeviceInterface != nullptr)
        {
            PatchComVtableSlot(*ppReturnedDeviceInterface, 16, (PVOID)LepD3d9Reset, &g_OrigD3d9Reset);
        }
        return Hr;
    }

    static HRESULT STDMETHODCALLTYPE LepD3d9CreateDeviceEx(
        PVOID This, UINT Adapter, UINT DeviceType, HWND hFocusWindow, DWORD BehaviorFlags,
        LEP_D3DPRESENT_PARAMETERS* pPresentationParameters, PVOID pFullscreenDisplayMode,
        PVOID* ppReturnedDeviceInterface)
    {
        PFN_D3D9Ex_CreateDeviceEx Orig = (PFN_D3D9Ex_CreateDeviceEx)g_OrigD3d9CreateDeviceEx;
        if (Orig == nullptr)
            return E_FAIL;

        LEP_D3DPRESENT_PARAMETERS LocalPP = {};
        LEP_D3DPRESENT_PARAMETERS* UsePP = pPresentationParameters;
        PVOID UseMode = pFullscreenDisplayMode;
        if (IsFullscreenEnabled() && pPresentationParameters != nullptr && !pPresentationParameters->Windowed)
        {
            LocalPP = *pPresentationParameters;
            LocalPP.Windowed = TRUE;
            LocalPP.BackBufferFormat = 0; // D3DFMT_UNKNOWN
            LocalPP.FullScreen_RefreshRateInHz = 0;
            UsePP = &LocalPP;
            UseMode = nullptr;
        }

        HRESULT Hr = Orig(This, Adapter, DeviceType, hFocusWindow, BehaviorFlags, UsePP, UseMode, ppReturnedDeviceInterface);
        if (SUCCEEDED(Hr) && ppReturnedDeviceInterface != nullptr && *ppReturnedDeviceInterface != nullptr)
        {
            PatchComVtableSlot(*ppReturnedDeviceInterface, 16, (PVOID)LepD3d9Reset, &g_OrigD3d9Reset);
            PatchComVtableSlot(*ppReturnedDeviceInterface, 132, (PVOID)LepD3d9ResetEx, &g_OrigD3d9ResetEx);
        }
        return Hr;
    }

    static PVOID WINAPI LepDirect3DCreate9(UINT SDKVersion)
    {
        typedef PVOID (WINAPI *PFN)(UINT);
        PFN Orig = (PFN)LepGetGlobalData()->HookStub.Fullscreen.StubDirect3DCreate9;
        PVOID Obj = Orig != nullptr ? Orig(SDKVersion) : nullptr;
        if (Obj != nullptr && IsFullscreenEnabled())
        {
            PatchComVtableSlot(Obj, 16, (PVOID)LepD3d9CreateDevice, &g_OrigD3d9CreateDevice);
        }
        return Obj;
    }

    static HRESULT WINAPI LepDirect3DCreate9Ex(UINT SDKVersion, PVOID* ppD3D)
    {
        typedef HRESULT (WINAPI *PFN)(UINT, PVOID*);
        PFN Orig = (PFN)LepGetGlobalData()->HookStub.Fullscreen.StubDirect3DCreate9Ex;
        HRESULT Hr = Orig != nullptr ? Orig(SDKVersion, ppD3D) : E_FAIL;
        if (SUCCEEDED(Hr) && ppD3D != nullptr && *ppD3D != nullptr && IsFullscreenEnabled())
        {
            PatchComVtableSlot(*ppD3D, 16, (PVOID)LepD3d9CreateDevice, &g_OrigD3d9CreateDevice);
            PatchComVtableSlot(*ppD3D, 20, (PVOID)LepD3d9CreateDeviceEx, &g_OrigD3d9CreateDeviceEx);
        }
        return Hr;
    }

    // ------------------------------------------------------------------------
    // 3. DirectDraw (ddraw.dll): SetCooperativeLevel / SetDisplayMode
    // ------------------------------------------------------------------------

    static const DWORD LEP_DDSCL_FULLSCREEN = 0x00000001u;
    static const DWORD LEP_DDSCL_NORMAL     = 0x00000008u;
    static const DWORD LEP_DDSCL_EXCLUSIVE  = 0x00000010u;

    typedef HRESULT (STDMETHODCALLTYPE *PFN_DD_SetCooperativeLevel)(PVOID This, HWND hWnd, DWORD dwFlags);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_DD1_SetDisplayMode)(PVOID This, DWORD w, DWORD h, DWORD bpp);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_DD7_SetDisplayMode)(PVOID This, DWORD w, DWORD h, DWORD bpp, DWORD refresh, DWORD flags);

    static PVOID g_OrigDD1SetCooperativeLevel = nullptr;
    static PVOID g_OrigDD1SetDisplayMode = nullptr;
    static PVOID g_OrigDD7SetCooperativeLevel = nullptr;
    static PVOID g_OrigDD7SetDisplayMode = nullptr;

    static HRESULT STDMETHODCALLTYPE LepDD1SetCooperativeLevel(PVOID This, HWND hWnd, DWORD dwFlags)
    {
        PFN_DD_SetCooperativeLevel Orig = (PFN_DD_SetCooperativeLevel)g_OrigDD1SetCooperativeLevel;
        if (Orig == nullptr)
            return E_FAIL;
        if (IsFullscreenEnabled() && (dwFlags & (LEP_DDSCL_FULLSCREEN | LEP_DDSCL_EXCLUSIVE)) != 0)
        {
            dwFlags = (dwFlags & ~(LEP_DDSCL_FULLSCREEN | LEP_DDSCL_EXCLUSIVE)) | LEP_DDSCL_NORMAL;
        }
        return Orig(This, hWnd, dwFlags);
    }

    static HRESULT STDMETHODCALLTYPE LepDD1SetDisplayMode(PVOID This, DWORD w, DWORD h, DWORD bpp)
    {
        if (IsFullscreenEnabled())
            return S_OK;
        PFN_DD1_SetDisplayMode Orig = (PFN_DD1_SetDisplayMode)g_OrigDD1SetDisplayMode;
        return Orig != nullptr ? Orig(This, w, h, bpp) : E_FAIL;
    }

    static HRESULT STDMETHODCALLTYPE LepDD7SetCooperativeLevel(PVOID This, HWND hWnd, DWORD dwFlags)
    {
        PFN_DD_SetCooperativeLevel Orig = (PFN_DD_SetCooperativeLevel)g_OrigDD7SetCooperativeLevel;
        if (Orig == nullptr)
            return E_FAIL;
        if (IsFullscreenEnabled() && (dwFlags & (LEP_DDSCL_FULLSCREEN | LEP_DDSCL_EXCLUSIVE)) != 0)
        {
            dwFlags = (dwFlags & ~(LEP_DDSCL_FULLSCREEN | LEP_DDSCL_EXCLUSIVE)) | LEP_DDSCL_NORMAL;
        }
        return Orig(This, hWnd, dwFlags);
    }

    static HRESULT STDMETHODCALLTYPE LepDD7SetDisplayMode(PVOID This, DWORD w, DWORD h, DWORD bpp, DWORD refresh, DWORD flags)
    {
        if (IsFullscreenEnabled())
            return S_OK;
        PFN_DD7_SetDisplayMode Orig = (PFN_DD7_SetDisplayMode)g_OrigDD7SetDisplayMode;
        return Orig != nullptr ? Orig(This, w, h, bpp, refresh, flags) : E_FAIL;
    }

    static HRESULT WINAPI LepDirectDrawCreate(GUID* lpGUID, PVOID* lplpDD, PVOID pUnkOuter)
    {
        typedef HRESULT (WINAPI *PFN)(GUID*, PVOID*, PVOID);
        PFN Orig = (PFN)LepGetGlobalData()->HookStub.Fullscreen.StubDirectDrawCreate;
        HRESULT Hr = Orig != nullptr ? Orig(lpGUID, lplpDD, pUnkOuter) : E_FAIL;
        if (SUCCEEDED(Hr) && lplpDD != nullptr && *lplpDD != nullptr && IsFullscreenEnabled())
        {
            PatchComVtableSlot(*lplpDD, 20, (PVOID)LepDD1SetCooperativeLevel, &g_OrigDD1SetCooperativeLevel);
            PatchComVtableSlot(*lplpDD, 21, (PVOID)LepDD1SetDisplayMode, &g_OrigDD1SetDisplayMode);
        }
        return Hr;
    }

    static HRESULT WINAPI LepDirectDrawCreateEx(GUID* lpGuid, PVOID* lplpDD, REFIID iid, PVOID pUnkOuter)
    {
        typedef HRESULT (WINAPI *PFN)(GUID*, PVOID*, REFIID, PVOID);
        PFN Orig = (PFN)LepGetGlobalData()->HookStub.Fullscreen.StubDirectDrawCreateEx;
        HRESULT Hr = Orig != nullptr ? Orig(lpGuid, lplpDD, iid, pUnkOuter) : E_FAIL;
        if (SUCCEEDED(Hr) && lplpDD != nullptr && *lplpDD != nullptr && IsFullscreenEnabled())
        {
            PatchComVtableSlot(*lplpDD, 20, (PVOID)LepDD7SetCooperativeLevel, &g_OrigDD7SetCooperativeLevel);
            PatchComVtableSlot(*lplpDD, 21, (PVOID)LepDD7SetDisplayMode, &g_OrigDD7SetDisplayMode);
        }
        return Hr;
    }

    // ------------------------------------------------------------------------
    // 4. DXGI (dxgi.dll): CreateSwapChain / SetFullscreenState
    // ------------------------------------------------------------------------

    static const HRESULT LEP_DXGI_ERROR_NOT_CURRENTLY_AVAILABLE = (HRESULT)0x887A0022L;
    static const UINT LEP_DXGI_MWA_NO_ALT_ENTER = 0x2u;

    struct LEP_DXGI_RATIONAL { UINT Numerator; UINT Denominator; };
    struct LEP_DXGI_MODE_DESC
    {
        UINT Width;
        UINT Height;
        LEP_DXGI_RATIONAL RefreshRate;
        UINT Format;
        UINT ScanlineOrdering;
        UINT Scaling;
    };
    struct LEP_DXGI_SAMPLE_DESC { UINT Count; UINT Quality; };
    struct LEP_DXGI_SWAP_CHAIN_DESC
    {
        LEP_DXGI_MODE_DESC BufferDesc;
        LEP_DXGI_SAMPLE_DESC SampleDesc;
        UINT BufferUsage;
        UINT BufferCount;
        HWND OutputWindow;
        BOOL Windowed;
        UINT SwapEffect;
        UINT Flags;
    };

    typedef HRESULT (STDMETHODCALLTYPE *PFN_DXGI_MakeWindowAssociation)(PVOID This, HWND WindowHandle, UINT Flags);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_DXGI_CreateSwapChain)(
        PVOID This, PVOID pDevice, LEP_DXGI_SWAP_CHAIN_DESC* pDesc, PVOID* ppSwapChain);
    typedef HRESULT (STDMETHODCALLTYPE *PFN_DXGI_SetFullscreenState)(
        PVOID This, BOOL Fullscreen, PVOID pTarget);

    static PVOID g_OrigDxgiCreateSwapChain = nullptr;
    static PVOID g_OrigDxgiSetFullscreenState = nullptr;

    static HRESULT STDMETHODCALLTYPE LepDxgiSetFullscreenState(PVOID This, BOOL Fullscreen, PVOID pTarget)
    {
        if (IsFullscreenEnabled() && Fullscreen)
            return LEP_DXGI_ERROR_NOT_CURRENTLY_AVAILABLE;
        PFN_DXGI_SetFullscreenState Orig = (PFN_DXGI_SetFullscreenState)g_OrigDxgiSetFullscreenState;
        return Orig != nullptr ? Orig(This, Fullscreen, pTarget) : E_FAIL;
    }

    static HRESULT STDMETHODCALLTYPE LepDxgiCreateSwapChain(
        PVOID This, PVOID pDevice, LEP_DXGI_SWAP_CHAIN_DESC* pDesc, PVOID* ppSwapChain)
    {
        PFN_DXGI_CreateSwapChain Orig = (PFN_DXGI_CreateSwapChain)g_OrigDxgiCreateSwapChain;
        if (Orig == nullptr)
            return E_FAIL;

        LEP_DXGI_SWAP_CHAIN_DESC LocalDesc = {};
        LEP_DXGI_SWAP_CHAIN_DESC* UseDesc = pDesc;
        HWND OutWnd = pDesc != nullptr ? pDesc->OutputWindow : nullptr;
        if (IsFullscreenEnabled() && pDesc != nullptr && !pDesc->Windowed)
        {
            LocalDesc = *pDesc;
            LocalDesc.Windowed = TRUE;
            UseDesc = &LocalDesc;
        }

        HRESULT Hr = Orig(This, pDevice, UseDesc, ppSwapChain);
        if (SUCCEEDED(Hr) && IsFullscreenEnabled())
        {
            if (ppSwapChain != nullptr && *ppSwapChain != nullptr)
            {
                PatchComVtableSlot(*ppSwapChain, 10, (PVOID)LepDxgiSetFullscreenState, &g_OrigDxgiSetFullscreenState);
            }
            if (OutWnd != nullptr)
            {
                PVOID* Vtable = *(PVOID**)This;
                if (Vtable != nullptr && Vtable[8] != nullptr)
                {
                    ((PFN_DXGI_MakeWindowAssociation)Vtable[8])(This, OutWnd, LEP_DXGI_MWA_NO_ALT_ENTER);
                }
            }
        }
        return Hr;
    }

    static HRESULT WINAPI LepCreateDXGIFactory(REFIID riid, PVOID* ppFactory)
    {
        typedef HRESULT (WINAPI *PFN)(REFIID, PVOID*);
        PFN Orig = (PFN)LepGetGlobalData()->HookStub.Fullscreen.StubCreateDXGIFactory;
        HRESULT Hr = Orig != nullptr ? Orig(riid, ppFactory) : E_FAIL;
        if (SUCCEEDED(Hr) && ppFactory != nullptr && *ppFactory != nullptr && IsFullscreenEnabled())
        {
            PatchComVtableSlot(*ppFactory, 10, (PVOID)LepDxgiCreateSwapChain, &g_OrigDxgiCreateSwapChain);
        }
        return Hr;
    }

    static HRESULT WINAPI LepCreateDXGIFactory1(REFIID riid, PVOID* ppFactory)
    {
        typedef HRESULT (WINAPI *PFN)(REFIID, PVOID*);
        PFN Orig = (PFN)LepGetGlobalData()->HookStub.Fullscreen.StubCreateDXGIFactory1;
        HRESULT Hr = Orig != nullptr ? Orig(riid, ppFactory) : E_FAIL;
        if (SUCCEEDED(Hr) && ppFactory != nullptr && *ppFactory != nullptr && IsFullscreenEnabled())
        {
            PatchComVtableSlot(*ppFactory, 10, (PVOID)LepDxgiCreateSwapChain, &g_OrigDxgiCreateSwapChain);
        }
        return Hr;
    }

    static HRESULT WINAPI LepCreateDXGIFactory2(UINT Flags, REFIID riid, PVOID* ppFactory)
    {
        typedef HRESULT (WINAPI *PFN)(UINT, REFIID, PVOID*);
        PFN Orig = (PFN)LepGetGlobalData()->HookStub.Fullscreen.StubCreateDXGIFactory2;
        HRESULT Hr = Orig != nullptr ? Orig(Flags, riid, ppFactory) : E_FAIL;
        if (SUCCEEDED(Hr) && ppFactory != nullptr && *ppFactory != nullptr && IsFullscreenEnabled())
        {
            PatchComVtableSlot(*ppFactory, 10, (PVOID)LepDxgiCreateSwapChain, &g_OrigDxgiCreateSwapChain);
        }
        return Hr;
    }

    struct ApiPatchEntry
    {
        PCSTR  Name;
        PVOID  Replacement;
        PVOID* StubSlot;
    };

    static NTSTATUS PatchExportEntries(PVOID ModuleBase, const ApiPatchEntry* Entries, ULONG EntryCount)
    {
        Mp::PATCH_MEMORY_DATA Patches[8];
        ULONG Count = 0;
        for (ULONG i = 0; i < EntryCount && Count < countof(Patches); ++i)
        {
            if (*Entries[i].StubSlot != nullptr)
                continue;
            PVOID Target = Nt_GetProcAddress(ModuleBase, Entries[i].Name);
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
        return Mp::PatchMemory(Patches, Count);
    }

    static VOID RestoreStubList(PVOID** Stubs, ULONG Count)
    {
        for (ULONG i = 0; i < Count; ++i)
        {
            if (*Stubs[i] != nullptr)
            {
                Mp::RestoreMemory(*Stubs[i]);
                *Stubs[i] = nullptr;
            }
        }
    }
}

NTSTATUS LepGlobalData::HookFullscreenUser32(PVOID User32)
{
    if (!IsFullscreenEnabled() || User32 == nullptr)
        return STATUS_SUCCESS;

    const ApiPatchEntry Entries[] =
    {
        { "ChangeDisplaySettingsA",   (PVOID)LepChangeDisplaySettingsA,   &HookStub.Fullscreen.StubChangeDisplaySettingsA },
        { "ChangeDisplaySettingsW",   (PVOID)LepChangeDisplaySettingsW,   &HookStub.Fullscreen.StubChangeDisplaySettingsW },
        { "ChangeDisplaySettingsExA", (PVOID)LepChangeDisplaySettingsExA, &HookStub.Fullscreen.StubChangeDisplaySettingsExA },
        { "ChangeDisplaySettingsExW", (PVOID)LepChangeDisplaySettingsExW, &HookStub.Fullscreen.StubChangeDisplaySettingsExW },
    };

    NTSTATUS Status = PatchExportEntries(User32, Entries, countof(Entries));
    WriteLog(L"fullscreen hook user32 status=%08X", Status);
    return Status;
}

NTSTATUS LepGlobalData::UnHookFullscreenUser32()
{
    PVOID* Stubs[] =
    {
        &HookStub.Fullscreen.StubChangeDisplaySettingsA,
        &HookStub.Fullscreen.StubChangeDisplaySettingsW,
        &HookStub.Fullscreen.StubChangeDisplaySettingsExA,
        &HookStub.Fullscreen.StubChangeDisplaySettingsExW,
    };
    RestoreStubList(Stubs, countof(Stubs));
    return STATUS_SUCCESS;
}

NTSTATUS LepGlobalData::HookD3d9Routines(PVOID D3d9)
{
    if (!IsFullscreenEnabled() || D3d9 == nullptr)
        return STATUS_SUCCESS;

    const ApiPatchEntry Entries[] =
    {
        { "Direct3DCreate9",   (PVOID)LepDirect3DCreate9,   &HookStub.Fullscreen.StubDirect3DCreate9 },
        { "Direct3DCreate9Ex", (PVOID)LepDirect3DCreate9Ex, &HookStub.Fullscreen.StubDirect3DCreate9Ex },
    };

    NTSTATUS Status = PatchExportEntries(D3d9, Entries, countof(Entries));
    WriteLog(L"fullscreen hook d3d9 status=%08X", Status);
    return Status;
}

NTSTATUS LepGlobalData::UnHookD3d9Routines()
{
    PVOID* Stubs[] =
    {
        &HookStub.Fullscreen.StubDirect3DCreate9,
        &HookStub.Fullscreen.StubDirect3DCreate9Ex,
    };
    RestoreStubList(Stubs, countof(Stubs));
    return STATUS_SUCCESS;
}

NTSTATUS LepGlobalData::HookDDrawRoutines(PVOID DDraw)
{
    if (!IsFullscreenEnabled() || DDraw == nullptr)
        return STATUS_SUCCESS;

    const ApiPatchEntry Entries[] =
    {
        { "DirectDrawCreate",   (PVOID)LepDirectDrawCreate,   &HookStub.Fullscreen.StubDirectDrawCreate },
        { "DirectDrawCreateEx", (PVOID)LepDirectDrawCreateEx, &HookStub.Fullscreen.StubDirectDrawCreateEx },
    };

    NTSTATUS Status = PatchExportEntries(DDraw, Entries, countof(Entries));
    WriteLog(L"fullscreen hook ddraw status=%08X", Status);
    return Status;
}

NTSTATUS LepGlobalData::UnHookDDrawRoutines()
{
    PVOID* Stubs[] =
    {
        &HookStub.Fullscreen.StubDirectDrawCreate,
        &HookStub.Fullscreen.StubDirectDrawCreateEx,
    };
    RestoreStubList(Stubs, countof(Stubs));
    return STATUS_SUCCESS;
}

NTSTATUS LepGlobalData::HookDxgiRoutines(PVOID Dxgi)
{
    if (!IsFullscreenEnabled() || Dxgi == nullptr)
        return STATUS_SUCCESS;

    const ApiPatchEntry Entries[] =
    {
        { "CreateDXGIFactory",  (PVOID)LepCreateDXGIFactory,  &HookStub.Fullscreen.StubCreateDXGIFactory },
        { "CreateDXGIFactory1", (PVOID)LepCreateDXGIFactory1, &HookStub.Fullscreen.StubCreateDXGIFactory1 },
        { "CreateDXGIFactory2", (PVOID)LepCreateDXGIFactory2, &HookStub.Fullscreen.StubCreateDXGIFactory2 },
    };

    NTSTATUS Status = PatchExportEntries(Dxgi, Entries, countof(Entries));
    WriteLog(L"fullscreen hook dxgi status=%08X", Status);
    return Status;
}

NTSTATUS LepGlobalData::UnHookDxgiRoutines()
{
    PVOID* Stubs[] =
    {
        &HookStub.Fullscreen.StubCreateDXGIFactory,
        &HookStub.Fullscreen.StubCreateDXGIFactory1,
        &HookStub.Fullscreen.StubCreateDXGIFactory2,
    };
    RestoreStubList(Stubs, countof(Stubs));
    return STATUS_SUCCESS;
}
