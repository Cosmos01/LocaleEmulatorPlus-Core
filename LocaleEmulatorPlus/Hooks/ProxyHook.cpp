#include "stdafx.h"
#include "ProxyHook.h"

namespace
{
    // Minimal Winsock2 / WinHTTP / WinINet ABI definitions (zero extra headers or static imports).
    static const int    LEP_AF_UNSPEC       = 0;
    static const int    LEP_AF_INET         = 2;
    static const int    LEP_AF_INET6        = 23;
    static const int    LEP_SOCK_STREAM     = 1;
    static const int    LEP_SOL_SOCKET      = 0xFFFF;
    static const int    LEP_SO_ERROR        = 0x1007;
    static const int    LEP_SO_TYPE         = 0x1008;
    static const int    LEP_AI_NUMERICHOST  = 0x00000004;
    static const int    LEP_SOCKET_ERROR    = -1;
    static const int    LEP_WSAEWOULDBLOCK  = 10035;
    static const int    LEP_WSAECONNREFUSED = 10061;
    static const DWORD  LEP_WINHTTP_ACCESS_TYPE_NAMED_PROXY = 3;
    static const DWORD  LEP_INTERNET_OPEN_TYPE_PROXY        = 3;

    typedef UINT_PTR LEP_SOCKET;

    struct LEP_IN_ADDR
    {
        union
        {
            struct { BYTE s_b1, s_b2, s_b3, s_b4; } S_un_b;
            ULONG S_addr;
        } S_un;
    };

    struct LEP_SOCKADDR
    {
        USHORT sa_family;
        CHAR   sa_data[14];
    };

    struct LEP_SOCKADDR_IN
    {
        USHORT      sin_family;
        USHORT      sin_port;
        LEP_IN_ADDR sin_addr;
        CHAR        sin_zero[8];
    };

    struct LEP_SOCKADDR_IN6
    {
        USHORT sin6_family;
        USHORT sin6_port;
        ULONG  sin6_flowinfo;
        BYTE   sin6_addr[16];
        ULONG  sin6_scope_id;
    };

    struct LEP_ADDRINFOA
    {
        int           ai_flags;
        int           ai_family;
        int           ai_socktype;
        int           ai_protocol;
        SIZE_T        ai_addrlen;
        PSTR          ai_canonname;
        LEP_SOCKADDR* ai_addr;
        LEP_ADDRINFOA* ai_next;
    };

    struct LEP_ADDRINFOW
    {
        int           ai_flags;
        int           ai_family;
        int           ai_socktype;
        int           ai_protocol;
        SIZE_T        ai_addrlen;
        PWSTR         ai_canonname;
        LEP_SOCKADDR* ai_addr;
        LEP_ADDRINFOW* ai_next;
    };

    struct LEP_FD_SET
    {
        UINT       fd_count;
        LEP_SOCKET fd_array[64];
    };

    struct LEP_TIMEVAL
    {
        LONG tv_sec;
        LONG tv_usec;
    };

    typedef int   (WINAPI *PFN_connect)(LEP_SOCKET, const LEP_SOCKADDR*, int);
    typedef int   (WINAPI *PFN_WSAConnect)(LEP_SOCKET, const LEP_SOCKADDR*, int, PVOID, PVOID, PVOID, PVOID);
    typedef int   (WINAPI *PFN_send)(LEP_SOCKET, const CHAR*, int, int);
    typedef int   (WINAPI *PFN_recv)(LEP_SOCKET, CHAR*, int, int);
    typedef int   (WINAPI *PFN_select)(int, LEP_FD_SET*, LEP_FD_SET*, LEP_FD_SET*, const LEP_TIMEVAL*);
    typedef int   (WINAPI *PFN_getsockopt)(LEP_SOCKET, int, int, CHAR*, int*);
    typedef int   (WINAPI *PFN_WSAGetLastError)();
    typedef VOID  (WINAPI *PFN_WSASetLastError)(int);
    typedef int   (WINAPI *PFN_getaddrinfo)(PCSTR, PCSTR, const LEP_ADDRINFOA*, LEP_ADDRINFOA**);
    typedef int   (WINAPI *PFN_GetAddrInfoW)(PCWSTR, PCWSTR, const LEP_ADDRINFOW*, LEP_ADDRINFOW**);
    typedef VOID  (WINAPI *PFN_freeaddrinfo)(LEP_ADDRINFOA*);
    typedef PVOID (WINAPI *PFN_gethostbyname)(PCSTR);

    struct Ws2HelperApis
    {
        PFN_send            send;
        PFN_recv            recv;
        PFN_select          select;
        PFN_getsockopt      getsockopt;
        PFN_WSAGetLastError WSAGetLastError;
        PFN_WSASetLastError WSASetLastError;
        PFN_freeaddrinfo    freeaddrinfo;
        BOOL                Resolved;
    };

    static Ws2HelperApis g_Ws2 = {};

    // Fake-IP pool: 198.18.0.1 .. 198.18.1.254 (RFC 2544 benchmark range, never conflicts with LAN/public IPs).
    static const ULONG kMaxFakeIps = 512;
    struct FakeIpEntry
    {
        ULONG NetIpV4;
        CHAR  HostName[256];
    };

    struct ProxyState
    {
        RTL_CRITICAL_SECTION Lock;
        BOOL        LockInit;
        ULONG       ResolvedProxyIpV4; // network byte order
        FakeIpEntry FakePool[kMaxFakeIps];
        ULONG       FakeCount;
        ULONG       NextIndex;
    };

    static ProxyState g_Proxy = {};

    static VOID EnsureProxyLock()
    {
        if (!g_Proxy.LockInit)
        {
            RtlInitializeCriticalSectionAndSpinCount(&g_Proxy.Lock, 2000);
            g_Proxy.LockInit = TRUE;
        }
    }

    static PVOID ResolveExport(PVOID Module, PCSTR Name)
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

    static USHORT SwapU16(USHORT v)
    {
        return (USHORT)((v >> 8) | (v << 8));
    }

    static BOOL IsProxyActive()
    {
        PLepGlobalData Data = LepGetGlobalData();
        if (Data == nullptr || Data->GetEnvironment() == nullptr)
            return FALSE;
        PCLEP_RUNTIME_ENVIRONMENT Env = Data->GetEnvironment();
        return (Env->ProxyMode == LEP_PROXY_MODE_SOCKS5 || Env->ProxyMode == LEP_PROXY_MODE_HTTP) &&
               Env->ProxyPort > 0 && Env->ProxyPort <= 65535 &&
               Env->ProxyHost[0] != 0;
    }

    static CHAR ToLowerA(CHAR c)
    {
        return (c >= 'A' && c <= 'Z') ? (CHAR)(c - 'A' + 'a') : c;
    }

    static BOOL EqualsIgnoreCaseA(PCSTR A, PCSTR B)
    {
        while (*A != 0 && *B != 0)
        {
            if (ToLowerA(*A++) != ToLowerA(*B++))
                return FALSE;
        }
        return *A == 0 && *B == 0;
    }

    static BOOL EndsWithIgnoreCaseA(PCSTR Str, ULONG Len, PCSTR Suffix, ULONG SufLen)
    {
        if (Len < SufLen)
            return FALSE;
        return EqualsIgnoreCaseA(Str + Len - SufLen, Suffix);
    }

    static BOOL IsNumericIpOrLocalNameA(PCSTR Host)
    {
        if (Host == nullptr || Host[0] == 0)
            return TRUE;

        ULONG Len = (ULONG)StrLengthA(Host);
        if (Len == 0 || Len >= 254)
            return TRUE;

        if (EqualsIgnoreCaseA(Host, "localhost") ||
            EndsWithIgnoreCaseA(Host, Len, ".local", 6) ||
            EndsWithIgnoreCaseA(Host, Len, ".lan", 4) ||
            EndsWithIgnoreCaseA(Host, Len, ".internal", 9))
            return TRUE;

        BOOL HasDot = FALSE;
        BOOL HasAlpha = FALSE;
        for (ULONG i = 0; i < Len; ++i)
        {
            CHAR c = Host[i];
            if (c == ':')
                return TRUE; // IPv6 literal
            if (c == '.')
                HasDot = TRUE;
            else if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))
                HasAlpha = TRUE;
        }

        if (!HasDot)
            return TRUE; // Single-label local hostname
        if (!HasAlpha)
            return TRUE; // Numeric IPv4 literal
        return FALSE;
    }

    static BOOL IsFakeIpV4(ULONG NetIp)
    {
        BYTE b0 = (BYTE)(NetIp & 0xFF);
        BYTE b1 = (BYTE)((NetIp >> 8) & 0xFF);
        return b0 == 198 && b1 == 18;
    }

    static BOOL IsLocalOrPrivateIpV4(ULONG NetIp)
    {
        BYTE b0 = (BYTE)(NetIp & 0xFF);
        BYTE b1 = (BYTE)((NetIp >> 8) & 0xFF);
        if (b0 == 0 || b0 == 10 || b0 == 127)
            return TRUE;
        if (b0 == 169 && b1 == 254)
            return TRUE;
        if (b0 == 172 && b1 >= 16 && b1 <= 31)
            return TRUE;
        if (b0 == 192 && b1 == 168)
            return TRUE;
        if (b0 >= 224) // multicast / reserved
            return TRUE;
        return FALSE;
    }

    static BOOL IsLocalOrPrivateIpV6(const BYTE Addr[16])
    {
        BOOL AllZero = TRUE;
        for (int i = 0; i < 15; ++i)
        {
            if (Addr[i] != 0) { AllZero = FALSE; break; }
        }
        if (AllZero && (Addr[15] == 0 || Addr[15] == 1))
            return TRUE; // :: or ::1
        if (Addr[0] == 0xFE && (Addr[1] & 0xC0) == 0x80)
            return TRUE; // fe80::/10 link-local
        if ((Addr[0] & 0xFE) == 0xFC)
            return TRUE; // fc00::/7 ULA
        if (Addr[0] == 0xFF)
            return TRUE; // multicast
        return FALSE;
    }

    static BOOL IsIpv4MappedIpv6(const BYTE Addr[16], ULONG* OutNetIpV4)
    {
        for (int i = 0; i < 10; ++i)
            if (Addr[i] != 0)
                return FALSE;
        if (Addr[10] != 0xFF || Addr[11] != 0xFF)
            return FALSE;
        if (OutNetIpV4 != nullptr)
            CopyMemory(OutNetIpV4, Addr + 12, 4);
        return TRUE;
    }

    static VOID FormatIpV4A(ULONG NetIp, PSTR Buf, ULONG Cap)
    {
        if (Cap < 16)
            return;
        BYTE Oct[4] = {
            (BYTE)(NetIp & 0xFF),
            (BYTE)((NetIp >> 8) & 0xFF),
            (BYTE)((NetIp >> 16) & 0xFF),
            (BYTE)((NetIp >> 24) & 0xFF),
        };
        PSTR p = Buf;
        for (int i = 0; i < 4; ++i)
        {
            if (i > 0) *p++ = '.';
            UINT v = Oct[i];
            if (v >= 100) { *p++ = (CHAR)('0' + v / 100); v %= 100; *p++ = (CHAR)('0' + v / 10); *p++ = (CHAR)('0' + v % 10); }
            else if (v >= 10) { *p++ = (CHAR)('0' + v / 10); *p++ = (CHAR)('0' + v % 10); }
            else { *p++ = (CHAR)('0' + v); }
        }
        *p = 0;
    }

    static VOID FormatIpV4W(ULONG NetIp, PWSTR Buf, ULONG Cap)
    {
        CHAR Tmp[20];
        FormatIpV4A(NetIp, Tmp, countof(Tmp));
        ULONG i = 0;
        for (; Tmp[i] != 0 && i + 1 < Cap; ++i)
            Buf[i] = (WCHAR)Tmp[i];
        Buf[i] = 0;
    }

    static VOID FormatUIntA(UINT Val, PSTR Buf, ULONG Cap)
    {
        CHAR Rev[16];
        ULONG n = 0;
        if (Val == 0) Rev[n++] = '0';
        else
        {
            while (Val > 0 && n < countof(Rev))
            {
                Rev[n++] = (CHAR)('0' + (Val % 10));
                Val /= 10;
            }
        }
        ULONG out = 0;
        while (n > 0 && out + 1 < Cap)
            Buf[out++] = Rev[--n];
        Buf[out] = 0;
    }

    static VOID FormatIpV6BracketA(const BYTE Addr[16], PSTR Buf, ULONG Cap)
    {
        static const CHAR Hex[] = "0123456789abcdef";
        if (Cap < 44)
            return;
        PSTR p = Buf;
        *p++ = '[';
        for (int i = 0; i < 16; i += 2)
        {
            if (i > 0) *p++ = ':';
            *p++ = Hex[(Addr[i] >> 4) & 0xF];
            *p++ = Hex[Addr[i] & 0xF];
            *p++ = Hex[(Addr[i + 1] >> 4) & 0xF];
            *p++ = Hex[Addr[i + 1] & 0xF];
        }
        *p++ = ']';
        *p = 0;
    }

    static ULONG AllocateOrFindFakeIp(PCSTR HostName)
    {
        EnsureProxyLock();
        RtlEnterCriticalSection(&g_Proxy.Lock);

        for (ULONG i = 0; i < g_Proxy.FakeCount; ++i)
        {
            if (EqualsIgnoreCaseA(g_Proxy.FakePool[i].HostName, HostName))
            {
                ULONG Ip = g_Proxy.FakePool[i].NetIpV4;
                RtlLeaveCriticalSection(&g_Proxy.Lock);
                return Ip;
            }
        }

        ULONG Slot = g_Proxy.NextIndex % kMaxFakeIps;
        g_Proxy.NextIndex = (g_Proxy.NextIndex + 1) % kMaxFakeIps;
        if (g_Proxy.FakeCount < kMaxFakeIps)
            ++g_Proxy.FakeCount;

        ULONG Idx = Slot + 1; // 1..512 -> 198.18.(Idx/254).(1 + Idx%254)
        ULONG b2 = (Idx - 1) / 254;
        ULONG b3 = ((Idx - 1) % 254) + 1;
        ULONG NetIp = 198u | (18u << 8) | (b2 << 16) | (b3 << 24);

        g_Proxy.FakePool[Slot].NetIpV4 = NetIp;
        ULONG Len = (ULONG)StrLengthA(HostName);
        if (Len >= countof(g_Proxy.FakePool[Slot].HostName))
            Len = countof(g_Proxy.FakePool[Slot].HostName) - 1;
        CopyMemory(g_Proxy.FakePool[Slot].HostName, HostName, Len);
        g_Proxy.FakePool[Slot].HostName[Len] = 0;

        RtlLeaveCriticalSection(&g_Proxy.Lock);
        return NetIp;
    }

    static BOOL LookupFakeIpHost(ULONG NetIp, PSTR OutHost, ULONG OutCap)
    {
        if (!IsFakeIpV4(NetIp))
            return FALSE;
        EnsureProxyLock();
        RtlEnterCriticalSection(&g_Proxy.Lock);
        BOOL Found = FALSE;
        for (ULONG i = 0; i < g_Proxy.FakeCount; ++i)
        {
            if (g_Proxy.FakePool[i].NetIpV4 == NetIp)
            {
                ULONG Len = (ULONG)StrLengthA(g_Proxy.FakePool[i].HostName);
                if (Len + 1 <= OutCap)
                {
                    CopyMemory(OutHost, g_Proxy.FakePool[i].HostName, Len + 1);
                    Found = TRUE;
                }
                break;
            }
        }
        RtlLeaveCriticalSection(&g_Proxy.Lock);
        return Found;
    }

    static ULONG ResolveProxyIpV4(PCLEP_RUNTIME_ENVIRONMENT Env)
    {
        if (Env->ProxyIpV4 != 0)
            return Env->ProxyIpV4;
        if (g_Proxy.ResolvedProxyIpV4 != 0)
            return g_Proxy.ResolvedProxyIpV4;

        // Resolve hostname once via original unhooked GetAddrInfoW.
        PFN_GetAddrInfoW OrigW = (PFN_GetAddrInfoW)LepGetGlobalData()->HookStub.Proxy.StubGetAddrInfoW;
        if (OrigW != nullptr && g_Ws2.freeaddrinfo != nullptr)
        {
            LEP_ADDRINFOW Hints = {};
            Hints.ai_family = LEP_AF_INET;
            Hints.ai_socktype = LEP_SOCK_STREAM;
            LEP_ADDRINFOW* Res = nullptr;
            if (OrigW(Env->ProxyHost, nullptr, &Hints, &Res) == 0 && Res != nullptr)
            {
                if (Res->ai_addr != nullptr && Res->ai_addr->sa_family == LEP_AF_INET)
                {
                    const LEP_SOCKADDR_IN* Sin = (const LEP_SOCKADDR_IN*)Res->ai_addr;
                    g_Proxy.ResolvedProxyIpV4 = Sin->sin_addr.S_un.S_addr;
                }
                typedef VOID (WINAPI *PFN_FreeAddrInfoW)(LEP_ADDRINFOW*);
                g_Ws2.freeaddrinfo((LEP_ADDRINFOA*)Res);
            }
        }
        return g_Proxy.ResolvedProxyIpV4;
    }

    static BOOL WaitSocketReady(LEP_SOCKET s, BOOL ForWrite, int TimeoutSec)
    {
        if (g_Ws2.select == nullptr)
            return FALSE;
        LEP_FD_SET Set = {};
        Set.fd_count = 1;
        Set.fd_array[0] = s;
        LEP_FD_SET ErrSet = {};
        ErrSet.fd_count = 1;
        ErrSet.fd_array[0] = s;
        LEP_TIMEVAL Tv = { TimeoutSec, 0 };
        int rc = ForWrite
            ? g_Ws2.select(0, nullptr, &Set, &ErrSet, &Tv)
            : g_Ws2.select(0, &Set, nullptr, &ErrSet, &Tv);
        if (rc <= 0 || ErrSet.fd_count != 0)
            return FALSE;
        return Set.fd_count != 0;
    }

    static BOOL SendAll(LEP_SOCKET s, const BYTE* Data, int Len)
    {
        int Sent = 0;
        while (Sent < Len)
        {
            int n = g_Ws2.send(s, (const CHAR*)(Data + Sent), Len - Sent, 0);
            if (n > 0)
            {
                Sent += n;
                continue;
            }
            if (n == LEP_SOCKET_ERROR && g_Ws2.WSAGetLastError() == LEP_WSAEWOULDBLOCK)
            {
                if (!WaitSocketReady(s, TRUE, 10))
                    return FALSE;
                continue;
            }
            return FALSE;
        }
        return TRUE;
    }

    static BOOL RecvAll(LEP_SOCKET s, BYTE* Buf, int Len)
    {
        int Got = 0;
        while (Got < Len)
        {
            int n = g_Ws2.recv(s, (CHAR*)(Buf + Got), Len - Got, 0);
            if (n > 0)
            {
                Got += n;
                continue;
            }
            if (n == LEP_SOCKET_ERROR && g_Ws2.WSAGetLastError() == LEP_WSAEWOULDBLOCK)
            {
                if (!WaitSocketReady(s, FALSE, 10))
                    return FALSE;
                continue;
            }
            return FALSE;
        }
        return TRUE;
    }

    struct ProxyTarget
    {
        BOOL   UseDomain;
        BOOL   IsIpV6;
        CHAR   Domain[256];
        ULONG  IpV4Net;
        BYTE   IpV6[16];
        USHORT PortNet;
    };

    static BOOL PerformSocks5Handshake(LEP_SOCKET s, const ProxyTarget& Target)
    {
        // 1. Greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
        BYTE Greeting[3] = { 0x05, 0x01, 0x00 };
        if (!SendAll(s, Greeting, sizeof(Greeting)))
            return FALSE;

        BYTE MethodResp[2] = {};
        if (!RecvAll(s, MethodResp, sizeof(MethodResp)))
            return FALSE;
        if (MethodResp[0] != 0x05 || MethodResp[1] != 0x00)
            return FALSE;

        // 2. CONNECT request
        BYTE Req[300];
        int ReqLen = 0;
        Req[ReqLen++] = 0x05; // VER
        Req[ReqLen++] = 0x01; // CMD=CONNECT
        Req[ReqLen++] = 0x00; // RSV

        if (Target.UseDomain)
        {
            ULONG dlen = (ULONG)StrLengthA(Target.Domain);
            if (dlen == 0 || dlen > 255)
                return FALSE;
            Req[ReqLen++] = 0x03; // ATYP=DOMAINNAME
            Req[ReqLen++] = (BYTE)dlen;
            CopyMemory(Req + ReqLen, Target.Domain, dlen);
            ReqLen += (int)dlen;
        }
        else if (Target.IsIpV6)
        {
            Req[ReqLen++] = 0x04; // ATYP=IPV6
            CopyMemory(Req + ReqLen, Target.IpV6, 16);
            ReqLen += 16;
        }
        else
        {
            Req[ReqLen++] = 0x01; // ATYP=IPV4
            CopyMemory(Req + ReqLen, &Target.IpV4Net, 4);
            ReqLen += 4;
        }
        CopyMemory(Req + ReqLen, &Target.PortNet, 2);
        ReqLen += 2;

        if (!SendAll(s, Req, ReqLen))
            return FALSE;

        // 3. Read reply header
        BYTE RepHdr[4] = {};
        if (!RecvAll(s, RepHdr, sizeof(RepHdr)))
            return FALSE;
        if (RepHdr[0] != 0x05 || RepHdr[1] != 0x00)
            return FALSE;

        // Consume bound address + port
        BYTE Discard[260];
        if (RepHdr[3] == 0x01)
        {
            if (!RecvAll(s, Discard, 4 + 2))
                return FALSE;
        }
        else if (RepHdr[3] == 0x04)
        {
            if (!RecvAll(s, Discard, 16 + 2))
                return FALSE;
        }
        else if (RepHdr[3] == 0x03)
        {
            BYTE dlen = 0;
            if (!RecvAll(s, &dlen, 1))
                return FALSE;
            if (!RecvAll(s, Discard, (int)dlen + 2))
                return FALSE;
        }
        else
        {
            return FALSE;
        }
        return TRUE;
    }

    static BOOL PerformHttpConnectHandshake(LEP_SOCKET s, const ProxyTarget& Target)
    {
        CHAR HostStr[260];
        if (Target.UseDomain)
        {
            ULONG Len = (ULONG)StrLengthA(Target.Domain);
            if (Len == 0 || Len >= countof(HostStr))
                return FALSE;
            CopyMemory(HostStr, Target.Domain, Len + 1);
        }
        else if (Target.IsIpV6)
        {
            FormatIpV6BracketA(Target.IpV6, HostStr, countof(HostStr));
        }
        else
        {
            FormatIpV4A(Target.IpV4Net, HostStr, countof(HostStr));
        }

        CHAR PortStr[16];
        FormatUIntA((UINT)SwapU16(Target.PortNet), PortStr, countof(PortStr));

        CHAR Req[700];
        ULONG Pos = 0;
        auto AppendStr = [&](PCSTR Str) {
            while (*Str != 0 && Pos + 1 < countof(Req))
                Req[Pos++] = *Str++;
        };
        AppendStr("CONNECT ");
        AppendStr(HostStr);
        AppendStr(":");
        AppendStr(PortStr);
        AppendStr(" HTTP/1.1\r\nHost: ");
        AppendStr(HostStr);
        AppendStr(":");
        AppendStr(PortStr);
        AppendStr("\r\nProxy-Connection: Keep-Alive\r\n\r\n");
        Req[Pos] = 0;

        if (!SendAll(s, (const BYTE*)Req, (int)Pos))
            return FALSE;

        // Read response headers byte-by-byte until \r\n\r\n so we never over-read payload bytes.
        CHAR Resp[2048];
        ULONG RespLen = 0;
        BOOL GotEnd = FALSE;
        while (RespLen + 1 < countof(Resp))
        {
            BYTE ch = 0;
            if (!RecvAll(s, &ch, 1))
                return FALSE;
            Resp[RespLen++] = (CHAR)ch;
            if (RespLen >= 4 &&
                Resp[RespLen - 4] == '\r' && Resp[RespLen - 3] == '\n' &&
                Resp[RespLen - 2] == '\r' && Resp[RespLen - 1] == '\n')
            {
                GotEnd = TRUE;
                break;
            }
        }
        if (!GotEnd || RespLen < 12)
            return FALSE;
        Resp[RespLen] = 0;

        // Expect "HTTP/1.x 200" (or any 2xx status).
        ULONG i = 0;
        while (i < RespLen && Resp[i] != ' ' && Resp[i] != '\r')
            ++i;
        while (i < RespLen && Resp[i] == ' ')
            ++i;
        return (i + 3 <= RespLen && Resp[i] == '2' && Resp[i + 1] >= '0' && Resp[i + 1] <= '9' && Resp[i + 2] >= '0' && Resp[i + 2] <= '9');
    }

    static BOOL TryExtractProxyTarget(const LEP_SOCKADDR* Name, int NameLen, ULONG ProxyIpV4, USHORT ProxyPortNet, ProxyTarget* OutTarget)
    {
        if (Name == nullptr || OutTarget == nullptr)
            return FALSE;
        ZeroMemory(OutTarget, sizeof(*OutTarget));

        if (Name->sa_family == LEP_AF_INET && NameLen >= (int)sizeof(LEP_SOCKADDR_IN))
        {
            const LEP_SOCKADDR_IN* Sin = (const LEP_SOCKADDR_IN*)Name;
            ULONG DstIp = Sin->sin_addr.S_un.S_addr;
            USHORT DstPort = Sin->sin_port;
            if (DstPort == 0)
                return FALSE;
            // Never proxy connections to the proxy server itself!
            if (DstIp == ProxyIpV4 && DstPort == ProxyPortNet)
                return FALSE;

            if (LookupFakeIpHost(DstIp, OutTarget->Domain, countof(OutTarget->Domain)))
            {
                OutTarget->UseDomain = TRUE;
                OutTarget->PortNet = DstPort;
                return TRUE;
            }
            if (IsLocalOrPrivateIpV4(DstIp))
                return FALSE;

            OutTarget->IpV4Net = DstIp;
            OutTarget->PortNet = DstPort;
            return TRUE;
        }
        else if (Name->sa_family == LEP_AF_INET6 && NameLen >= (int)sizeof(LEP_SOCKADDR_IN6))
        {
            const LEP_SOCKADDR_IN6* Sin6 = (const LEP_SOCKADDR_IN6*)Name;
            if (Sin6->sin6_port == 0)
                return FALSE;

            ULONG MappedV4 = 0;
            if (IsIpv4MappedIpv6(Sin6->sin6_addr, &MappedV4))
            {
                if (MappedV4 == ProxyIpV4 && Sin6->sin6_port == ProxyPortNet)
                    return FALSE;
                if (LookupFakeIpHost(MappedV4, OutTarget->Domain, countof(OutTarget->Domain)))
                {
                    OutTarget->UseDomain = TRUE;
                    OutTarget->PortNet = Sin6->sin6_port;
                    return TRUE;
                }
                if (IsLocalOrPrivateIpV4(MappedV4))
                    return FALSE;
                OutTarget->IpV4Net = MappedV4;
                OutTarget->PortNet = Sin6->sin6_port;
                return TRUE;
            }
            if (IsLocalOrPrivateIpV6(Sin6->sin6_addr))
                return FALSE;
            OutTarget->IsIpV6 = TRUE;
            CopyMemory(OutTarget->IpV6, Sin6->sin6_addr, 16);
            OutTarget->PortNet = Sin6->sin6_port;
            return TRUE;
        }
        return FALSE;
    }

    static int ConnectViaProxyCommon(
        LEP_SOCKET s,
        const LEP_SOCKADDR* Name,
        int NameLen,
        BOOL IsWsaConnect,
        PVOID lpCallerData,
        PVOID lpCalleeData,
        PVOID lpSQOS,
        PVOID lpGQOS)
    {
        PLepGlobalData Data = LepGetGlobalData();
        PFN_connect OrigConnect = (PFN_connect)Data->HookStub.Proxy.StubConnect;
        PFN_WSAConnect OrigWsaConnect = (PFN_WSAConnect)Data->HookStub.Proxy.StubWSAConnect;

        auto CallOriginal = [&](const LEP_SOCKADDR* Addr, int AddrLen) -> int {
            if (IsWsaConnect && OrigWsaConnect != nullptr)
                return OrigWsaConnect(s, Addr, AddrLen, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
            if (OrigConnect != nullptr)
                return OrigConnect(s, Addr, AddrLen);
            return LEP_SOCKET_ERROR;
        };

        if (!IsProxyActive() || !g_Ws2.Resolved || Name == nullptr)
            return CallOriginal(Name, NameLen);

        // Only intercept TCP (SOCK_STREAM) sockets.
        int SockType = 0;
        int OptLen = sizeof(SockType);
        if (g_Ws2.getsockopt(s, LEP_SOL_SOCKET, LEP_SO_TYPE, (CHAR*)&SockType, &OptLen) != 0 ||
            SockType != LEP_SOCK_STREAM)
        {
            return CallOriginal(Name, NameLen);
        }

        PCLEP_RUNTIME_ENVIRONMENT Env = Data->GetEnvironment();
        ULONG ProxyIpV4 = ResolveProxyIpV4(Env);
        if (ProxyIpV4 == 0)
            return CallOriginal(Name, NameLen);
        USHORT ProxyPortNet = SwapU16((USHORT)Env->ProxyPort);

        ProxyTarget Target = {};
        if (!TryExtractProxyTarget(Name, NameLen, ProxyIpV4, ProxyPortNet, &Target))
            return CallOriginal(Name, NameLen);

        // Build proxy endpoint (IPv4, or IPv4-mapped IPv6 if socket is AF_INET6).
        LEP_SOCKADDR_IN ProxySin = {};
        LEP_SOCKADDR_IN6 ProxySin6 = {};
        const LEP_SOCKADDR* ProxyAddr = nullptr;
        int ProxyAddrLen = 0;
        if (Name->sa_family == LEP_AF_INET6)
        {
            ProxySin6.sin6_family = LEP_AF_INET6;
            ProxySin6.sin6_port = ProxyPortNet;
            ProxySin6.sin6_addr[10] = 0xFF;
            ProxySin6.sin6_addr[11] = 0xFF;
            CopyMemory(&ProxySin6.sin6_addr[12], &ProxyIpV4, 4);
            ProxyAddr = (const LEP_SOCKADDR*)&ProxySin6;
            ProxyAddrLen = sizeof(ProxySin6);
        }
        else
        {
            ProxySin.sin_family = LEP_AF_INET;
            ProxySin.sin_port = ProxyPortNet;
            ProxySin.sin_addr.S_un.S_addr = ProxyIpV4;
            ProxyAddr = (const LEP_SOCKADDR*)&ProxySin;
            ProxyAddrLen = sizeof(ProxySin);
        }

        int rc = OrigConnect != nullptr
            ? OrigConnect(s, ProxyAddr, ProxyAddrLen)
            : CallOriginal(ProxyAddr, ProxyAddrLen);

        if (rc == LEP_SOCKET_ERROR)
        {
            int Err = g_Ws2.WSAGetLastError();
            if (Err != LEP_WSAEWOULDBLOCK)
                return LEP_SOCKET_ERROR;

            // Non-blocking socket: wait briefly for local proxy TCP handshake to finish.
            if (!WaitSocketReady(s, TRUE, 5))
            {
                g_Ws2.WSASetLastError(LEP_WSAECONNREFUSED);
                return LEP_SOCKET_ERROR;
            }
            int SoErr = 0;
            int SoErrLen = sizeof(SoErr);
            if (g_Ws2.getsockopt(s, LEP_SOL_SOCKET, LEP_SO_ERROR, (CHAR*)&SoErr, &SoErrLen) != 0 || SoErr != 0)
            {
                g_Ws2.WSASetLastError(SoErr != 0 ? SoErr : LEP_WSAECONNREFUSED);
                return LEP_SOCKET_ERROR;
            }
        }

        BOOL HandshakeOk = (Env->ProxyMode == LEP_PROXY_MODE_SOCKS5)
            ? PerformSocks5Handshake(s, Target)
            : PerformHttpConnectHandshake(s, Target);

        if (!HandshakeOk)
        {
            g_Ws2.WSASetLastError(LEP_WSAECONNREFUSED);
            return LEP_SOCKET_ERROR;
        }
        return 0;
    }

    static int WINAPI LepConnect(LEP_SOCKET s, const LEP_SOCKADDR* name, int namelen)
    {
        return ConnectViaProxyCommon(s, name, namelen, FALSE, nullptr, nullptr, nullptr, nullptr);
    }

    static int WINAPI LepWSAConnect(
        LEP_SOCKET s, const LEP_SOCKADDR* name, int namelen,
        PVOID lpCallerData, PVOID lpCalleeData, PVOID lpSQOS, PVOID lpGQOS)
    {
        return ConnectViaProxyCommon(s, name, namelen, TRUE, lpCallerData, lpCalleeData, lpSQOS, lpGQOS);
    }

    static int WINAPI LepGetAddrInfo(
        PCSTR pNodeName, PCSTR pServiceName,
        const LEP_ADDRINFOA* pHints, LEP_ADDRINFOA** ppResult)
    {
        PFN_getaddrinfo Orig = (PFN_getaddrinfo)LepGetGlobalData()->HookStub.Proxy.StubGetAddrInfo;
        if (Orig == nullptr)
            return -1;

        if (IsProxyActive() && pNodeName != nullptr && !IsNumericIpOrLocalNameA(pNodeName))
        {
            int Family = pHints != nullptr ? pHints->ai_family : LEP_AF_UNSPEC;
            int SockType = pHints != nullptr ? pHints->ai_socktype : 0;
            BOOL NumericOnly = pHints != nullptr && (pHints->ai_flags & LEP_AI_NUMERICHOST) != 0;
            if (!NumericOnly && (Family == LEP_AF_UNSPEC || Family == LEP_AF_INET) &&
                (SockType == 0 || SockType == LEP_SOCK_STREAM))
            {
                ULONG FakeIp = AllocateOrFindFakeIp(pNodeName);
                CHAR FakeIpStr[20];
                FormatIpV4A(FakeIp, FakeIpStr, countof(FakeIpStr));
                LEP_ADDRINFOA LocalHints = {};
                if (pHints != nullptr)
                    LocalHints = *pHints;
                LocalHints.ai_family = LEP_AF_INET;
                LocalHints.ai_flags |= LEP_AI_NUMERICHOST;
                return Orig(FakeIpStr, pServiceName, &LocalHints, ppResult);
            }
        }
        return Orig(pNodeName, pServiceName, pHints, ppResult);
    }

    static int WINAPI LepGetAddrInfoW(
        PCWSTR pNodeName, PCWSTR pServiceName,
        const LEP_ADDRINFOW* pHints, LEP_ADDRINFOW** ppResult)
    {
        PFN_GetAddrInfoW Orig = (PFN_GetAddrInfoW)LepGetGlobalData()->HookStub.Proxy.StubGetAddrInfoW;
        if (Orig == nullptr)
            return -1;

        if (IsProxyActive() && pNodeName != nullptr && pNodeName[0] != 0)
        {
            int Family = pHints != nullptr ? pHints->ai_family : LEP_AF_UNSPEC;
            int SockType = pHints != nullptr ? pHints->ai_socktype : 0;
            BOOL NumericOnly = pHints != nullptr && (pHints->ai_flags & LEP_AI_NUMERICHOST) != 0;
            if (!NumericOnly && (Family == LEP_AF_UNSPEC || Family == LEP_AF_INET) &&
                (SockType == 0 || SockType == LEP_SOCK_STREAM))
            {
                // ASCII domain check (DNS names are ASCII/punycode)
                CHAR AsciiHost[256];
                ULONG i = 0;
                BOOL PureAscii = TRUE;
                for (; pNodeName[i] != 0 && i + 1 < countof(AsciiHost); ++i)
                {
                    if (pNodeName[i] >= 0x80) { PureAscii = FALSE; break; }
                    AsciiHost[i] = (CHAR)pNodeName[i];
                }
                AsciiHost[i] = 0;

                if (PureAscii && pNodeName[i] == 0 && !IsNumericIpOrLocalNameA(AsciiHost))
                {
                    ULONG FakeIp = AllocateOrFindFakeIp(AsciiHost);
                    WCHAR FakeIpW[20];
                    FormatIpV4W(FakeIp, FakeIpW, countof(FakeIpW));
                    LEP_ADDRINFOW LocalHints = {};
                    if (pHints != nullptr)
                        LocalHints = *pHints;
                    LocalHints.ai_family = LEP_AF_INET;
                    LocalHints.ai_flags |= LEP_AI_NUMERICHOST;
                    return Orig(FakeIpW, pServiceName, &LocalHints, ppResult);
                }
            }
        }
        return Orig(pNodeName, pServiceName, pHints, ppResult);
    }

    static PVOID WINAPI LepGetHostByName(PCSTR name)
    {
        PFN_gethostbyname Orig = (PFN_gethostbyname)LepGetGlobalData()->HookStub.Proxy.StubGetHostByName;
        if (Orig == nullptr)
            return nullptr;

        if (IsProxyActive() && name != nullptr && !IsNumericIpOrLocalNameA(name))
        {
            ULONG FakeIp = AllocateOrFindFakeIp(name);
            CHAR FakeIpStr[20];
            FormatIpV4A(FakeIp, FakeIpStr, countof(FakeIpStr));
            return Orig(FakeIpStr);
        }
        return Orig(name);
    }

    // ------------------------------------------------------------------------
    // Layer B: WinHTTP (winhttp.dll) & WinINet (wininet.dll)
    // ------------------------------------------------------------------------

    static VOID BuildProxyServerStringW(PCLEP_RUNTIME_ENVIRONMENT Env, BOOL IncludeSocksPrefix, PWSTR OutBuf, ULONG OutCap)
    {
        ULONG Pos = 0;
        auto AppendW = [&](PCWSTR s) {
            while (*s != 0 && Pos + 1 < OutCap)
                OutBuf[Pos++] = *s++;
        };
        if (IncludeSocksPrefix && Env->ProxyMode == LEP_PROXY_MODE_SOCKS5)
            AppendW(L"socks=");
        AppendW(Env->ProxyHost);
        AppendW(L":");
        WCHAR PortW[16];
        FormatLepUIntDecimal(PortW, Env->ProxyPort);
        AppendW(PortW);
        OutBuf[Pos] = 0;
    }

    static PVOID WINAPI LepWinHttpOpen(
        PCWSTR pszAgentW, DWORD dwAccessType, PCWSTR pszProxyW, PCWSTR pszProxyBypassW, DWORD dwFlags)
    {
        typedef PVOID (WINAPI *PFN)(PCWSTR, DWORD, PCWSTR, PCWSTR, DWORD);
        PFN Orig = (PFN)LepGetGlobalData()->HookStub.Proxy.StubWinHttpOpen;
        if (Orig == nullptr)
            return nullptr;

        if (IsProxyActive())
        {
            PCLEP_RUNTIME_ENVIRONMENT Env = LepGetGlobalData()->GetEnvironment();
            if (Env->ProxyMode == LEP_PROXY_MODE_HTTP)
            {
                WCHAR ProxyStr[160];
                BuildProxyServerStringW(Env, FALSE, ProxyStr, countof(ProxyStr));
                return Orig(pszAgentW, LEP_WINHTTP_ACCESS_TYPE_NAMED_PROXY, ProxyStr, L"<local>", dwFlags);
            }
        }
        return Orig(pszAgentW, dwAccessType, pszProxyW, pszProxyBypassW, dwFlags);
    }

    static PVOID WINAPI LepInternetOpenW(
        PCWSTR lpszAgent, DWORD dwAccessType, PCWSTR lpszProxy, PCWSTR lpszProxyBypass, DWORD dwFlags)
    {
        typedef PVOID (WINAPI *PFN)(PCWSTR, DWORD, PCWSTR, PCWSTR, DWORD);
        PFN Orig = (PFN)LepGetGlobalData()->HookStub.Proxy.StubInternetOpenW;
        if (Orig == nullptr)
            return nullptr;

        if (IsProxyActive())
        {
            PCLEP_RUNTIME_ENVIRONMENT Env = LepGetGlobalData()->GetEnvironment();
            WCHAR ProxyStr[160];
            BuildProxyServerStringW(Env, TRUE, ProxyStr, countof(ProxyStr));
            return Orig(lpszAgent, LEP_INTERNET_OPEN_TYPE_PROXY, ProxyStr, L"<local>", dwFlags);
        }
        return Orig(lpszAgent, dwAccessType, lpszProxy, lpszProxyBypass, dwFlags);
    }

    static PVOID WINAPI LepInternetOpenA(
        PCSTR lpszAgent, DWORD dwAccessType, PCSTR lpszProxy, PCSTR lpszProxyBypass, DWORD dwFlags)
    {
        typedef PVOID (WINAPI *PFN)(PCSTR, DWORD, PCSTR, PCSTR, DWORD);
        PFN Orig = (PFN)LepGetGlobalData()->HookStub.Proxy.StubInternetOpenA;
        if (Orig == nullptr)
            return nullptr;

        if (IsProxyActive())
        {
            PCLEP_RUNTIME_ENVIRONMENT Env = LepGetGlobalData()->GetEnvironment();
            WCHAR ProxyW[160];
            BuildProxyServerStringW(Env, TRUE, ProxyW, countof(ProxyW));
            CHAR ProxyA[160];
            ULONG i = 0;
            for (; ProxyW[i] != 0 && i + 1 < countof(ProxyA); ++i)
                ProxyA[i] = (CHAR)(ProxyW[i] < 0x80 ? ProxyW[i] : '?');
            ProxyA[i] = 0;
            return Orig(lpszAgent, LEP_INTERNET_OPEN_TYPE_PROXY, ProxyA, "<local>", dwFlags);
        }
        return Orig(lpszAgent, dwAccessType, lpszProxy, lpszProxyBypass, dwFlags);
    }

    struct ProxyPatchEntry
    {
        PCSTR  Name;
        PVOID  Replacement;
        PVOID* StubSlot;
    };

    static NTSTATUS PatchModuleExports(PVOID ModuleBase, const ProxyPatchEntry* Entries, ULONG EntryCount)
    {
        Mp::PATCH_MEMORY_DATA Patches[8];
        ULONG Count = 0;
        for (ULONG i = 0; i < EntryCount && Count < countof(Patches); ++i)
        {
            if (*Entries[i].StubSlot != nullptr)
                continue;
            PVOID Target = ResolveExport(ModuleBase, Entries[i].Name);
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

    static VOID RestoreStubs(PVOID** Stubs, ULONG Count)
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

NTSTATUS LepGlobalData::HookWs2Routines(PVOID Ws2)
{
    if (!IsProxyActive() || Ws2 == nullptr)
        return STATUS_SUCCESS;

    EnsureProxyLock();

    if (!g_Ws2.Resolved)
    {
        g_Ws2.send            = (PFN_send)ResolveExport(Ws2, "send");
        g_Ws2.recv            = (PFN_recv)ResolveExport(Ws2, "recv");
        g_Ws2.select          = (PFN_select)ResolveExport(Ws2, "select");
        g_Ws2.getsockopt      = (PFN_getsockopt)ResolveExport(Ws2, "getsockopt");
        g_Ws2.WSAGetLastError = (PFN_WSAGetLastError)ResolveExport(Ws2, "WSAGetLastError");
        g_Ws2.WSASetLastError = (PFN_WSASetLastError)ResolveExport(Ws2, "WSASetLastError");
        g_Ws2.freeaddrinfo    = (PFN_freeaddrinfo)ResolveExport(Ws2, "freeaddrinfo");
        g_Ws2.Resolved = g_Ws2.send != nullptr && g_Ws2.recv != nullptr &&
                         g_Ws2.select != nullptr && g_Ws2.getsockopt != nullptr &&
                         g_Ws2.WSAGetLastError != nullptr && g_Ws2.WSASetLastError != nullptr;
    }

    const ProxyPatchEntry Entries[] =
    {
        { "connect",       (PVOID)LepConnect,       &HookStub.Proxy.StubConnect },
        { "WSAConnect",    (PVOID)LepWSAConnect,    &HookStub.Proxy.StubWSAConnect },
        { "getaddrinfo",   (PVOID)LepGetAddrInfo,   &HookStub.Proxy.StubGetAddrInfo },
        { "GetAddrInfoW",  (PVOID)LepGetAddrInfoW,  &HookStub.Proxy.StubGetAddrInfoW },
        { "gethostbyname", (PVOID)LepGetHostByName, &HookStub.Proxy.StubGetHostByName },
    };

    NTSTATUS Status = PatchModuleExports(Ws2, Entries, countof(Entries));
    WriteLog(L"proxy hook ws2_32 status=%08X", Status);
    return Status;
}

NTSTATUS LepGlobalData::UnHookWs2Routines()
{
    PVOID* Stubs[] =
    {
        &HookStub.Proxy.StubConnect,
        &HookStub.Proxy.StubWSAConnect,
        &HookStub.Proxy.StubGetAddrInfo,
        &HookStub.Proxy.StubGetAddrInfoW,
        &HookStub.Proxy.StubGetHostByName,
    };
    RestoreStubs(Stubs, countof(Stubs));
    if (g_Proxy.LockInit)
    {
        RtlDeleteCriticalSection(&g_Proxy.Lock);
        g_Proxy.LockInit = FALSE;
    }
    return STATUS_SUCCESS;
}

NTSTATUS LepGlobalData::HookWinHttpRoutines(PVOID WinHttp)
{
    if (!IsProxyActive() || WinHttp == nullptr)
        return STATUS_SUCCESS;

    const ProxyPatchEntry Entries[] =
    {
        { "WinHttpOpen", (PVOID)LepWinHttpOpen, &HookStub.Proxy.StubWinHttpOpen },
    };
    NTSTATUS Status = PatchModuleExports(WinHttp, Entries, countof(Entries));
    WriteLog(L"proxy hook winhttp status=%08X", Status);
    return Status;
}

NTSTATUS LepGlobalData::UnHookWinHttpRoutines()
{
    PVOID* Stubs[] = { &HookStub.Proxy.StubWinHttpOpen };
    RestoreStubs(Stubs, countof(Stubs));
    return STATUS_SUCCESS;
}

NTSTATUS LepGlobalData::HookWinInetRoutines(PVOID WinInet)
{
    if (!IsProxyActive() || WinInet == nullptr)
        return STATUS_SUCCESS;

    const ProxyPatchEntry Entries[] =
    {
        { "InternetOpenA", (PVOID)LepInternetOpenA, &HookStub.Proxy.StubInternetOpenA },
        { "InternetOpenW", (PVOID)LepInternetOpenW, &HookStub.Proxy.StubInternetOpenW },
    };
    NTSTATUS Status = PatchModuleExports(WinInet, Entries, countof(Entries));
    WriteLog(L"proxy hook wininet status=%08X", Status);
    return Status;
}

NTSTATUS LepGlobalData::UnHookWinInetRoutines()
{
    PVOID* Stubs[] =
    {
        &HookStub.Proxy.StubInternetOpenA,
        &HookStub.Proxy.StubInternetOpenW,
    };
    RestoreStubs(Stubs, countof(Stubs));
    return STATUS_SUCCESS;
}
