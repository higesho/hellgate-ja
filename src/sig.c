/* 実行ファイルの中をバイト列（?? は何でもよい）で探す。ちょうど 1 か所のときだけ返す */
#include "hgjp.h"
#include <string.h>
static int hexv(char c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; }
uint8_t *sig_find(const char *pat)
{
    uint8_t v[128], m[128]; int n = 0, i;
    uint8_t *b = (uint8_t *)GetModuleHandleA(0), *hit = 0;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt);
    for (; *pat && n < 128; ) {
        if (*pat == ' ') { pat++; continue; }
        if (*pat == '?') { v[n] = 0; m[n++] = 0; } else { v[n] = (uint8_t)(hexv(pat[0]) << 4 | hexv(pat[1])); m[n++] = 1; }
        pat += 2;
    }
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++, s++) {
        uint8_t *p = b + s->VirtualAddress, *e = p + s->Misc.VirtualSize - n;
        if (!(s->Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        for (; p < e; p++) {
            int k;
            if (*p != v[0]) continue;
            for (k = 1; k < n && (!m[k] || p[k] == v[k]); k++);
            if (k == n) { if (hit) { glog("sig: 2 hits %p %p", hit, p); return 0; } hit = p; }
        }
    }
    return hit;
}
void mem_write(void *a, const void *p, int n)
{
    DWORD o;
    VirtualProtect(a, n, PAGE_EXECUTE_READWRITE, &o);
    memcpy(a, p, n);
    VirtualProtect(a, n, o, &o);
    FlushInstructionCache(GetCurrentProcess(), a, n);
}
