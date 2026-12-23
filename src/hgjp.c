/* HELLGATE: London 日本語化 DLL（bin\dinput8.dll の代理）
 *  ゲームのファイルは書き換えない。DLL を消せば英語に戻る。
 */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include "hgjp.h"

void proxy_init(void);

char g_dir[MAX_PATH];
WCHAR g_dirw[MAX_PATH], g_gamedirw[MAX_PATH];

#ifdef HGJP_TEST
static FILE *g_log;
static CRITICAL_SECTION g_logcs;
void glog(const char *fmt, ...)
{
    va_list ap; DWORD e = GetLastError();
    EnterCriticalSection(&g_logcs);
    if (!g_log) {
        char p[MAX_PATH]; sprintf(p, "%shgjp.log", g_dir);
        g_log = fopen(p, "w");
    }
    if (g_log) {
        va_start(ap, fmt); vfprintf(g_log, fmt, ap); va_end(ap);
        fputc('\n', g_log); fflush(g_log);
    }
    LeaveCriticalSection(&g_logcs);
    SetLastError(e);
}
#endif

/* モジュールの輸入表（IAT）を関数名で探して差し替える */
int iat_hook(HMODULE mod, const char *dll, const char *fn, void *nf, void **old)
{
    uint8_t *b = (uint8_t *)mod;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_DATA_DIRECTORY dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR *)(b + dd.VirtualAddress);
    if (!dd.VirtualAddress) return 0;
    for (; d->Name; d++) {
        IMAGE_THUNK_DATA *ot, *t;
        if (_stricmp((char *)(b + d->Name), dll)) continue;
        ot = (IMAGE_THUNK_DATA *)(b + (d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk));
        t = (IMAGE_THUNK_DATA *)(b + d->FirstThunk);
        for (; ot->u1.AddressOfData; ot++, t++) {
            IMAGE_IMPORT_BY_NAME *ibn; DWORD o;
            if (IMAGE_SNAP_BY_ORDINAL(ot->u1.Ordinal)) continue;
            ibn = (IMAGE_IMPORT_BY_NAME *)(b + ot->u1.AddressOfData);
            if (strcmp((char *)ibn->Name, fn)) continue;
            if (old) *old = (void *)t->u1.Function;
            VirtualProtect(&t->u1.Function, 4, PAGE_READWRITE, &o);
            t->u1.Function = (DWORD)(uintptr_t)nf;
            VirtualProtect(&t->u1.Function, 4, o, &o);
            return 1;
        }
    }
    return 0;
}

static void init(HINSTANCE h)
{
    WCHAR *p;
    GetModuleFileNameW(h, g_gamedirw, MAX_PATH);          /* ...\bin\dinput8.dll */
    p = wcsrchr(g_gamedirw, L'\\'); if (p) *p = 0;
    p = wcsrchr(g_gamedirw, L'\\'); if (p) p[1] = 0;
    swprintf(g_dirw, MAX_PATH, L"%sHellgate_JP\\", g_gamedirw);
    WideCharToMultiByte(CP_ACP, 0, g_dirw, -1, g_dir, MAX_PATH, 0, 0);
#ifdef HGJP_TEST
    InitializeCriticalSection(&g_logcs);
    glog("hgjp test start base=%p cmd=%s", GetModuleHandleA(0), GetCommandLineA());
    test_init();
#endif
    pak_init();
    text_init();
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID x)
{
    if (r == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        proxy_init();
        init(h);
    }
    return TRUE;
}
