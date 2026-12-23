/* HELLGATE: London 日本語化 DLL 共通ヘッダ */
#pragma once
#include <windows.h>
#include <stdint.h>

extern char  g_dir[MAX_PATH];      /* ...\HELLGATE_London\Hellgate_JP\ */
extern WCHAR g_dirw[MAX_PATH];
extern WCHAR g_gamedirw[MAX_PATH]; /* ...\HELLGATE_London\ */

int iat_hook(HMODULE mod, const char *dll, const char *fn, void *nf, void **old);
void pak_init(void);
void text_init(void);
uint8_t *sig_find(const char *pat);
void mem_write(void *a, const void *p, int n);

#ifdef HGJP_TEST
void glog(const char *fmt, ...);
void test_init(void);
#else
#define glog(...) ((void)0)
#endif
