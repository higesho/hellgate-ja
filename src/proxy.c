/* dinput8.dll の代理: システムの dinput8.dll（SysWOW64）の全関数を中継する（tools/gen_proxy.py で生成） */
#include <windows.h>

static HMODULE g_real;
void *pf_DirectInput8Create;
void *pf_DllCanUnloadNow;
void *pf_DllGetClassObject;
void *pf_DllRegisterServer;
void *pf_DllUnregisterServer;
void *pf_GetdfDIJoystick;

void proxy_init(void)
{
    char path[MAX_PATH];
    UINT n = GetSystemDirectoryA(path, MAX_PATH);
    lstrcpyA(path + n, "\\dinput8.dll");
    g_real = LoadLibraryA(path);
    if (!g_real) return;
    pf_DirectInput8Create = (void *)GetProcAddress(g_real, "DirectInput8Create");
    pf_DllCanUnloadNow = (void *)GetProcAddress(g_real, "DllCanUnloadNow");
    pf_DllGetClassObject = (void *)GetProcAddress(g_real, "DllGetClassObject");
    pf_DllRegisterServer = (void *)GetProcAddress(g_real, "DllRegisterServer");
    pf_DllUnregisterServer = (void *)GetProcAddress(g_real, "DllUnregisterServer");
    pf_GetdfDIJoystick = (void *)GetProcAddress(g_real, "GetdfDIJoystick");
}

__declspec(naked) void p_DirectInput8Create(void) { __asm { jmp dword ptr [pf_DirectInput8Create] } }
__declspec(naked) void p_DllCanUnloadNow(void) { __asm { jmp dword ptr [pf_DllCanUnloadNow] } }
__declspec(naked) void p_DllGetClassObject(void) { __asm { jmp dword ptr [pf_DllGetClassObject] } }
__declspec(naked) void p_DllRegisterServer(void) { __asm { jmp dword ptr [pf_DllRegisterServer] } }
__declspec(naked) void p_DllUnregisterServer(void) { __asm { jmp dword ptr [pf_DllUnregisterServer] } }
__declspec(naked) void p_GetdfDIJoystick(void) { __asm { jmp dword ptr [pf_GetdfDIJoystick] } }
