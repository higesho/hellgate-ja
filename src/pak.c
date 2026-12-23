/* 日本語データの組み立てと差し込み
 *  ゲームは起動時に「上書き用」の x_hellgate_localized000.idx/.dat を開き、その中身を元のデータより優先する。
 *  その 2 つの代わりに Hellgate_JP\cache\loc.idx/.dat を読ませる。中身は、利用者のゲームの英語データと
 *  Hellgate_JP の訳（text.tsv ほか）から、この DLL が初回起動時に作る。ゲームのファイルには触らない。
 */
#include "hgjp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

long zinflate(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen);

#define BUILD_VER 1
typedef HANDLE(WINAPI *CFW_t)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
static CFW_t o_CFW;

/* ---- 小物 ---- */
typedef struct { uint8_t *p; size_t n, cap; } Buf;
static void put(Buf *b, const void *d, size_t n)
{
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap : 65536;
        while (c < b->n + n) c *= 2;
        b->p = (uint8_t *)realloc(b->p, c); b->cap = c;
    }
    if (d) memcpy(b->p + b->n, d, n); else memset(b->p + b->n, 0, n);
    b->n += n;
}
static void put32(Buf *b, uint32_t v) { put(b, &v, 4); }
static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

static HANDLE wopen(const WCHAR *p, int wr)
{
    CFW_t f = o_CFW ? o_CFW : CreateFileW;
    return wr ? f(p, GENERIC_WRITE, 0, 0, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, 0)
              : f(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, 0, OPEN_EXISTING, 0, 0);
}
static uint8_t *load_file(const WCHAR *p, size_t *n)
{
    HANDLE h = wopen(p, 0); DWORD sz, r = 0; uint8_t *d;
    if (h == INVALID_HANDLE_VALUE) return 0;
    sz = GetFileSize(h, 0);
    d = (uint8_t *)malloc(sz + 2);
    if (!d || !ReadFile(h, d, sz, &r, 0) || r != sz) { free(d); CloseHandle(h); return 0; }
    CloseHandle(h);
    d[sz] = d[sz + 1] = 0; *n = sz;
    return d;
}
static int save_file(const WCHAR *p, const void *d, size_t n)
{
    HANDLE h = wopen(p, 1); DWORD w = 0; BOOL ok;
    if (h == INVALID_HANDLE_VALUE) return 0;
    ok = WriteFile(h, d, (DWORD)n, &w, 0) && w == n;
    CloseHandle(h);
    if (!ok) DeleteFileW(p);
    return ok;
}

/* 索引（idx）の暗号：128 バイトごとに鍵の列を作り、バイト単位で引く（戻すときは足す） */
static void crypt_idx(uint8_t *d, size_t n, int sign)
{
    size_t o, i;
    for (o = 0; o < n; o += 128) {
        uint32_t v = (uint32_t)(o + 666), k[32]; const uint8_t *kb = (const uint8_t *)k;
        for (i = 0; i < 32; i++) { v = v * 0x10DCDu + 0xF4559D5u; k[i] = v; }
        for (i = 0; i < 128 && o + i < n; i++) d[o + i] = (uint8_t)(d[o + i] + sign * kb[i]);
    }
}

/* エントリに入れる内容の sha1（先頭 8 バイトだけ使う） */
static uint32_t rol(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }
static void sha1(const uint8_t *d, size_t n, uint32_t h[5])
{
    size_t full = n / 64, tail = n % 64, i, blk = full + (tail >= 56 ? 2 : 1), b; uint8_t t[128];
    uint64_t bits = (uint64_t)n * 8;
    memset(t, 0, sizeof t); memcpy(t, d + full * 64, tail); t[tail] = 0x80;
    for (i = 0; i < 8; i++) t[(blk - full) * 64 - 1 - i] = (uint8_t)(bits >> (8 * i));
    h[0] = 0x67452301; h[1] = 0xEFCDAB89; h[2] = 0x98BADCFE; h[3] = 0x10325476; h[4] = 0xC3D2E1F0;
    for (b = 0; b < blk; b++) {
        const uint8_t *p = b < full ? d + b * 64 : t + (b - full) * 64;
        uint32_t w[80], a = h[0], bb = h[1], c = h[2], dd = h[3], e = h[4], f, k, x; int j;
        for (j = 0; j < 16; j++) w[j] = (uint32_t)p[j * 4] << 24 | p[j * 4 + 1] << 16 | p[j * 4 + 2] << 8 | p[j * 4 + 3];
        for (; j < 80; j++) w[j] = rol(w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16], 1);
        for (j = 0; j < 80; j++) {
            if (j < 20) { f = (bb & c) | (~bb & dd); k = 0x5A827999; }
            else if (j < 40) { f = bb ^ c ^ dd; k = 0x6ED9EBA1; }
            else if (j < 60) { f = (bb & c) | (bb & dd) | (c & dd); k = 0x8F1BBCDC; }
            else { f = bb ^ c ^ dd; k = 0xCA62C1D6; }
            x = rol(a, 5) + f + e + k + w[j]; e = dd; dd = c; c = rol(bb, 30); bb = a; a = x;
        }
        h[0] += a; h[1] += bb; h[2] += c; h[3] += dd; h[4] += e;
    }
}

/* ---- 訳の表（text.tsv: 表 \t キー \t 原文の印 \t 訳。UTF-8） ----
 *  原文の印 = 英語の文（UTF-16LE）の FNV-1a 64 ビット。原文が変わっていたら当てず、英語のまま残す。
 *  キーの頭に ! があれば、そのキーだけに当てる（同じ英文を場所によって訳し分けるとき） */
typedef struct { uint64_t h; WCHAR *s; int n; } Tr;
static Tr *g_tr; static uint32_t g_trmask; static int g_trn;

static uint64_t fnv(uint64_t h, const void *d, size_t n)
{
    const uint8_t *p = (const uint8_t *)d; size_t i;
    for (i = 0; i < n; i++) { h ^= p[i]; h *= 0x100000001B3ull; }
    return h;
}
#define FNV0 0xCBF29CE484222325ull
static uint64_t mix(uint64_t texth, const char *tab, int tl, const char *key, int kl)
{
    uint64_t h = fnv(texth, tab, tl);
    h = fnv(h, "|", 1);
    return kl ? fnv(h, key, kl) : h;
}
static Tr *tr_slot(uint64_t h)
{
    uint32_t i = (uint32_t)(h ^ (h >> 32)) & g_trmask;
    while (g_tr[i].s && g_tr[i].h != h) i = (i + 1) & g_trmask;
    return &g_tr[i];
}
static int load_text(void)
{
    WCHAR p[MAX_PATH]; size_t n; uint8_t *d; char *s, *e; int lines = 0; uint32_t cap = 1024;
    swprintf(p, MAX_PATH, L"%stext.tsv", g_dirw);
    d = load_file(p, &n);
    if (!d) return 0;
    for (s = (char *)d; *s; s++) if (*s == '\n') lines++;
    while (cap < (uint32_t)lines * 2 + 16) cap *= 2;
    g_tr = (Tr *)calloc(cap, sizeof(Tr)); g_trmask = cap - 1;
    s = (char *)d; if (n > 2 && !memcmp(s, "\xEF\xBB\xBF", 3)) s += 3;
    for (; *s; s = e) {
        char *f[4], *q; int i, wn, k; WCHAR *w; uint64_t h; Tr *t;
        e = strchr(s, '\n'); if (e) *e++ = 0; else e = s + strlen(s);
        q = s + strlen(s); if (q > s && q[-1] == '\r') q[-1] = 0;
        if (*s == '#') continue;
        f[0] = s;
        for (i = 1; i < 4; i++) { f[i] = strchr(f[i - 1], '\t'); if (!f[i]) break; *f[i]++ = 0; }
        if (i < 4 || !*f[3]) continue;
        wn = MultiByteToWideChar(CP_UTF8, 0, f[3], -1, 0, 0);
        w = (WCHAR *)malloc(wn * 2 + 2);
        MultiByteToWideChar(CP_UTF8, 0, f[3], -1, w, wn);
        for (i = k = 0; w[i]; i++) {              /* \n \r \t \\ を戻す */
            if (w[i] == L'\\' && w[i + 1]) {
                WCHAR c = w[i + 1];
                if (c == L'n' || c == L'r' || c == L't' || c == L'\\') { w[k++] = c == L'n' ? L'\n' : c == L'r' ? L'\r' : c == L't' ? L'\t' : L'\\'; i++; continue; }
            }
            w[k++] = w[i];
        }
        w[k] = 0;
        h = _strtoui64(f[2], 0, 16);
        h = f[1][0] == '!' ? mix(h, f[0], (int)strlen(f[0]), f[1] + 1, (int)strlen(f[1] + 1)) : mix(h, f[0], (int)strlen(f[0]), 0, 0);
        t = tr_slot(h);
        if (t->s) { free(w); continue; }
        t->h = h; t->s = w; t->n = k; g_trn++;
    }
    free(d);
    return g_trn;
}

/* ---- 文字列ファイル（*.xls.uni.cooked）の組み直し ---- */
static int cooked(const uint8_t *d, size_t n, const char *tab, int tl, Buf *o, int *hit)
{
    size_t p = 12; uint32_t cnt, i;
    if (n < 12 || rd32(d) != 0x68667374) return 0;
    cnt = rd32(d + 8);
    put(o, d, 12);
    for (i = 0; i < cnt; i++) {
        uint32_t kl, tb, na, a; size_t st = p, tp; const char *key; Tr *t = 0; uint64_t h;
        if (p + 12 > n) return 0;
        kl = rd32(d + p + 8); key = (const char *)d + p + 12;
        if (kl > n || p + 12 + kl + 1 + 8 > n) return 0;
        p += 12 + kl + 1 + 4; tb = rd32(d + p); tp = p + 4;
        if (tb < 2 || tb > n || tp + tb + 4 > n) return 0;
        h = fnv(FNV0, d + tp, tb - 2);
        t = tr_slot(mix(h, tab, tl, key, (int)kl));
        if (!t->s) t = tr_slot(mix(h, tab, tl, 0, 0));
        if (t->s) {
            put(o, d + st, p - st); put32(o, (uint32_t)(t->n + 1) * 2); put(o, t->s, (t->n + 1) * 2); (*hit)++;
        } else put(o, d + st, tp + tb - st);
        p = tp + tb; na = rd32(d + p); put(o, d + p, 4); p += 4;
        for (a = 0; a < na; a++) {
            uint32_t l;
            if (p + 4 > n) return 0;
            l = rd32(d + p); if (l > n || p + 4 + (l + 1) * 2 > n) return 0;
            put(o, d + p, 4 + (l + 1) * 2); p += 4 + (l + 1) * 2;
        }
    }
    put(o, d + p, n - p);
    return 1;
}

/* ---- 上書き用の書庫 ---- */
typedef struct { uint32_t e[20]; const char *dir, *name; uint16_t dl, nl; uint32_t dh, nh; } Ent;
static Ent *g_ent; static int g_nent, g_cent;
static Buf g_dat;

static void add_file(const uint8_t *d, size_t n, const uint32_t src[20], const char *dir, uint16_t dl, uint32_t dh, const char *name, uint16_t nl, uint32_t nh)
{
    Ent *x; uint32_t h[5];
    if (g_nent == g_cent) { g_cent = g_cent ? g_cent * 2 : 64; g_ent = (Ent *)realloc(g_ent, g_cent * sizeof(Ent)); }
    x = &g_ent[g_nent++];
    memcpy(x->e, src, 80);
    x->dir = dir; x->dl = dl; x->dh = dh; x->name = name; x->nl = nl; x->nh = nh;
    sha1(d, n, h);
    x->e[3] = (uint32_t)g_dat.n; x->e[4] = 0; x->e[5] = (uint32_t)n; x->e[6] = 0;
    x->e[11] += 0x10000;                          /* 元より新しい日付にする */
#define BE(v) _byteswap_ulong(v)
    x->e[12] = BE(h[0]); x->e[13] = BE(h[1]);
    x->e[17] = n >= 4 ? rd32(d) : 0; x->e[18] = n >= 8 ? rd32(d + 4) : 0;
    put(&g_dat, d, n);
    put(&g_dat, 0, (512 - g_dat.n % 512) % 512);
}
static int name_id(const char **tab, int *n, const char *s)
{
    int i;
    for (i = 0; i < *n; i++) if (!strcmp(tab[i], s)) return i;
    tab[*n] = s; return (*n)++;
}
static uint8_t *make_idx(size_t *out)
{
    Buf b = {0}; const char **nm = (const char **)calloc(g_nent * 2 + 2, sizeof(char *)); int n = 0, i, j, total = 0;
    static const uint32_t S = 0x68677073, O = 0x6867696F;   /* "spgh" "oigh" */
    for (i = 0; i < g_nent; i++) { g_ent[i].e[8] = name_id(nm, &n, g_ent[i].dir); g_ent[i].e[9] = name_id(nm, &n, g_ent[i].name); }
    for (i = 0; i < n; i++) total += (int)strlen(nm[i]) + 1;
    put32(&b, 0x6867696E); put32(&b, 4); put32(&b, g_nent);
    put32(&b, S); put32(&b, n); put32(&b, total);
    for (i = 0; i < n; i++) put(&b, nm[i], strlen(nm[i]) + 1);
    put32(&b, S);
    for (i = 0; i < n; i++)
        for (j = 0; j < g_nent; j++) {
            if (g_ent[j].e[8] == (uint32_t)i) { put(&b, &g_ent[j].dl, 2); put32(&b, g_ent[j].dh); break; }
            if (g_ent[j].e[9] == (uint32_t)i) { put(&b, &g_ent[j].nl, 2); put32(&b, g_ent[j].nh); break; }
        }
    put32(&b, S);
    for (i = 0; i < g_nent; i++) { g_ent[i].e[0] = O; g_ent[i].e[19] = O; put(&b, g_ent[i].e, 80); }
    free((void *)nm);
    *out = b.n; return b.p;
}

/* 画像の直し（image.dat）: "HGIM", 件数, { 名前長, 名前, ブロックの始まり, 件数, (ブロック番号, 16 バイト)… }（zlib） */
static uint8_t *g_img; static size_t g_imgn;
static void load_image(void)
{
    WCHAR p[MAX_PATH]; size_t n; uint8_t *d; uint32_t raw;
    swprintf(p, MAX_PATH, L"%simage.dat", g_dirw);
    d = load_file(p, &n);
    if (!d) return;
    if (n > 14 && !memcmp(d, "HGIM", 4)) {
        raw = rd32(d + 4);
        g_img = (uint8_t *)malloc(raw + 4);
        if (raw > 64u << 20 || zinflate(d + 8, n - 8, g_img, raw) != (long)raw) { free(g_img); g_img = 0; } else g_imgn = raw;
    }
    free(d);
}
static int patch_image(const char *name, uint8_t *d, size_t n)
{
    size_t p = 0;
    if (!g_img) return 0;
    while (p + 4 <= g_imgn) {
        uint32_t l = rd32(g_img + p), base, cnt, i; const char *s = (const char *)g_img + p + 4;
        p += 4 + l; base = rd32(g_img + p); cnt = rd32(g_img + p + 4); p += 8;
        if (l == strlen(name) && !memcmp(s, name, l)) {
            for (i = 0; i < cnt; i++) { size_t o = base + (size_t)rd32(g_img + p + i * 20) * 16; if (o + 16 <= n) memcpy(d + o, g_img + p + i * 20 + 4, 16); }
            return 1;
        }
        p += (size_t)cnt * 20;
    }
    return 0;
}

static int build(const WCHAR *idxp, const WCHAR *datp, const WCHAR *cidx, const WCHAR *cdat)
{
    size_t n; uint8_t *ix = load_file(idxp, &n), *a, *aend; const char **nm; const uint8_t *hs; uint32_t cnt, bytes, nf, i, p, bad = 0;
    HANDLE h = INVALID_HANDLE_VALUE; int hit = 0, ok = 0; size_t on; uint8_t *out;
    if (!ix || n < 64) return 0;
    crypt_idx(ix, n, -1);
    if (rd32(ix) != 0x6867696E || rd32(ix + 4) != 4 || rd32(ix + 12) != 0x68677073) { glog("idx: bad header"); return 0; }
    nf = rd32(ix + 8); cnt = rd32(ix + 16); bytes = rd32(ix + 20);
    if (24ull + bytes + 4 + 6ull * cnt + 4 + 80ull * nf > n) { glog("idx: bad size"); return 0; }
    nm = (const char **)malloc(cnt * sizeof(char *));
    a = ix + 24; aend = a + bytes;
    for (i = 0; i < cnt; i++) { nm[i] = (char *)a; while (a < aend && *a) a++; a++; }
    hs = ix + 24 + bytes + 4; p = 24 + bytes + 4 + 6 * cnt + 4;
    h = wopen(datp, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    /* 先頭の 282 バイト（adgh の見出し）は元の dat から写す */
    { DWORD r; uint8_t hd[282]; ReadFile(h, hd, 282, &r, 0); put(&g_dat, hd, 282); put(&g_dat, 0, 512 - 282); }
    for (i = 0; i < nf; i++) {
        uint32_t e[20]; const char *dir, *name; int txt, img; uint8_t *z, *d; DWORD r; LARGE_INTEGER o; Buf b = {0}; uint32_t zs; char tab[32]; const char *q;
        memcpy(e, ix + p + 80 * i, 80);
        if (e[8] >= cnt || e[9] >= cnt) continue;
        dir = nm[e[8]]; name = nm[e[9]];
        txt = strstr(dir, "\\strings\\english\\") && strstr(name, ".uni.cooked") && !strncmp(name, "strings_", 8);
        img = !strcmp(dir, "data\\uix\\") && strstr(name, "_usa") && strstr(name, ".dds");
        if (!txt && !img) continue;
        zs = e[6] ? e[6] : e[5];
        z = (uint8_t *)malloc(zs + 4); d = (uint8_t *)malloc(e[5] + 4);
        o.LowPart = e[3]; o.HighPart = e[4];
        if (!z || !d || !SetFilePointerEx(h, o, 0, FILE_BEGIN) || !ReadFile(h, z, zs, &r, 0) || r != zs) { bad++; free(z); free(d); continue; }
        if (e[6]) { if (zinflate(z, zs, d, e[5]) != (long)e[5]) { bad++; free(z); free(d); continue; } }
        else memcpy(d, z, zs);
        free(z);
#define ADD(D, N) add_file(D, N, e, dir, *(uint16_t *)(hs + 6 * e[8]), rd32(hs + 6 * e[8] + 2), name, *(uint16_t *)(hs + 6 * e[9]), rd32(hs + 6 * e[9] + 2))
        if (txt) {
            q = strchr(name, '.'); on = q - (name + 8); if (on > 31) on = 31;
            memcpy(tab, name + 8, on); tab[on] = 0;
            if (cooked(d, e[5], tab, (int)on, &b, &hit)) ADD(b.p, b.n); else bad++;
            free(b.p);
        } else if (patch_image(name, d, e[5])) ADD(d, e[5]);
        free(d);
    }
    CloseHandle(h);
    {   /* 和文フォントの割り当て。元は大きい hellgate000 の中にあるので、索引の値は決め打ち（名前から決まる値） */
        static const uint32_t e[20] = { 0, 0xFE841D50, 0x0F1A0657, 0, 0, 0, 0, 0, 0, 0, 0x5776E441, 0x01D48040, 0, 0, 0, 0, 0, 0, 0, 0 };
        WCHAR fp[MAX_PATH]; size_t fn; uint8_t *f;
        swprintf(fp, MAX_PATH, L"%sfonts_atlas.xml", g_dirw);
        f = load_file(fp, &fn);
        if (f) add_file(f, fn, e, "data\\uix\\xml\\", 13, 1919555811u, "fonts_atlas.xml", 15, 2631167411u); else bad++;
        free(f);
    }
    glog("build: files=%d text=%d bad=%u dat=%u", g_nent, hit, bad, (unsigned)g_dat.n);
    if (hit > 0 && g_nent) {
        out = make_idx(&on);
        crypt_idx(out, on, 1);
        ok = save_file(cdat, g_dat.p, g_dat.n) && save_file(cidx, out, on);
        free(out);
    }
    free((void *)nm); free(ix); free(g_dat.p); free(g_ent);
    memset(&g_dat, 0, sizeof g_dat); g_ent = 0; g_nent = g_cent = 0;
    return ok;
}

/* 訳・ゲームのデータ・DLL の版が変わったら作り直す */
static uint64_t stamp_of(const WCHAR *p, uint64_t h)
{
    WIN32_FILE_ATTRIBUTE_DATA a;
    if (!GetFileAttributesExW(p, GetFileExInfoStandard, &a)) return fnv(h, "none", 4);
    h = fnv(h, &a.ftLastWriteTime, 8); h = fnv(h, &a.nFileSizeLow, 4);
    return h;
}
static int g_ready;
static CRITICAL_SECTION g_cs;
static void prepare(void)
{
    WCHAR idx[MAX_PATH], dat[MAX_PATH], cidx[MAX_PATH], cdat[MAX_PATH], st[MAX_PATH], p[MAX_PATH];
    static const WCHAR *const F[] = { L"text.tsv", L"fonts_atlas.xml", L"image.dat" }; uint64_t h = FNV0, *o; int i, v = BUILD_VER; size_t n;
    swprintf(idx, MAX_PATH, L"%sdata\\hellgate_localized000.idx", g_gamedirw);
    swprintf(dat, MAX_PATH, L"%sdata\\hellgate_localized000.dat", g_gamedirw);
    swprintf(p, MAX_PATH, L"%scache", g_dirw); CreateDirectoryW(p, 0);
    swprintf(cidx, MAX_PATH, L"%scache\\loc.idx", g_dirw);
    swprintf(cdat, MAX_PATH, L"%scache\\loc.dat", g_dirw);
    swprintf(st, MAX_PATH, L"%scache\\stamp", g_dirw);
    h = fnv(h, &v, 4); h = stamp_of(idx, h); h = stamp_of(dat, h);
    for (i = 0; i < 3; i++) { swprintf(p, MAX_PATH, L"%s%s", g_dirw, F[i]); h = stamp_of(p, h); }
    o = (uint64_t *)load_file(st, &n);
    if (o && n == 8 && *o == h && GetFileAttributesW(cidx) != INVALID_FILE_ATTRIBUTES && GetFileAttributesW(cdat) != INVALID_FILE_ATTRIBUTES) { free(o); g_ready = 1; glog("cache ok"); return; }
    free(o);
    DeleteFileW(st);
    i = load_text(); glog("text.tsv: %d", i);
    if (!i) { g_ready = -1; return; }
    load_image();
    if (build(idx, dat, cidx, cdat)) { save_file(st, &h, 8); g_ready = 1; } else g_ready = -1;
    { uint32_t k; for (k = 0; k <= g_trmask; k++) free(g_tr[k].s); }
    free(g_tr); g_tr = 0; free(g_img); g_img = 0;
}

static HANDLE WINAPI h_CFW(LPCWSTR n, DWORD a, DWORD sh, LPSECURITY_ATTRIBUTES sa, DWORD cd, DWORD fl, HANDLE t)
{
    const WCHAR *b = n ? wcsrchr(n, L'\\') : 0; WCHAR p[MAX_PATH];
    if (b && !_wcsnicmp(b + 1, L"x_hellgate_localized000.", 24)) {
        EnterCriticalSection(&g_cs);
        if (!g_ready) prepare();
        LeaveCriticalSection(&g_cs);
        if (g_ready > 0) {
            swprintf(p, MAX_PATH, L"%scache\\loc.%s", g_dirw, b + 25);
            glog("redirect %S -> %S", n, p); n = p;
        }
    }
    return o_CFW(n, a, sh, sa, cd, fl, t);
}
void pak_init(void)
{
    InitializeCriticalSection(&g_cs);
    iat_hook(GetModuleHandleA(0), "kernel32.dll", "CreateFileW", h_CFW, (void **)&o_CFW);
}
