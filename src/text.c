/* 表示まわりの直し */
#include "hgjp.h"
/* 「表示できる文字か」の判定。北米版の設定では 0x80 以上をすべて捨てるので、表示できる扱いにする。
   66 3D 80 00 73 xx（cmp ax,80h / jae 不可）の飛び先を、同じ関数の「可」へ向け直す */
static int fix_printable(void)
{
    uint8_t *p = sig_find("66 3D 90 21 74 ?? 66 3D 91 21 74 ?? 66 3D 92 21 74 ?? 66 3D 93 21 74 ?? 8B 0D ?? ?? ?? ?? 85 C9 74 ?? 83 F9 03 75 ?? EB ?? 66 3D 80 00 73 ??");
    uint8_t *ok, *jae; int d; int8_t r;
    if (!p) { glog("fix_printable: not found"); return 0; }
    ok = p + 6 + (int8_t)p[5];          /* 最初の je の飛び先 = 「可」 */
    jae = p + 24 + 10 + 7 + 4;
    if (jae[0] != 0x73) return 0;
    d = (int)(ok - (jae + 2));
    if (d < -128 || d > 127) return 0;
    r = (int8_t)d; mem_write(jae + 1, &r, 1);
    glog("fix_printable: %p ok=%p", p, ok);
    return 1;
}
/* ムービー字幕の初期値。地域によってオンかオフかを決めている所（cmp → sete al）を、いつもオンにする。
   オプション画面でオフにすれば設定ファイルに残るので、利用者の選択はそのまま効く */
static int fix_subtitles(void)
{
    static const uint8_t on[3] = { 0xB0, 0x01, 0x90 };   /* mov al,1 / nop */
    uint8_t *p = sig_find("0F 94 C0 88 42 15 C6 42 17 01 C6 42 18 01");
    glog("fix_subtitles: %p", p);
    if (!p) return 0;
    mem_write(p, on, 3);
    return 1;
}
void text_init(void) { fix_printable(); fix_subtitles(); }
