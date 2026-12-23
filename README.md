# HELLGATE: London 日本語化プロジェクト

アクション RPG「HELLGATE: London」（ヘルゲート：ロンドン、2007年）を日本語で遊べるようにする、非公式のファンメイド日本語化プロジェクトです。
Steam で販売されている版（HanbitSoft、シングルプレイ）に対応しています。
開発元・販売元とは関係ありません。

- サイト（作品の紹介・入れ方）: https://higesho.github.io/hellgate-ja/
- ダウンロード: [リリース](https://github.com/higesho/hellgate-ja/releases)

## 作品一覧

| 作品 | 状態 | ダウンロード |
|---|---|---|
| HELLGATE: London | 公開中 | [HELLGATE_JP.zip](https://github.com/higesho/hellgate-ja/releases/tag/hellgate-v1.0) |

入れ方と外し方は、サイトをご覧ください。
パッチは、ゲームのファイルを書き換えません。配布物には原作のプログラムは入っていません。

## ソース

`src/` は日本語化 DLL（ゲームの `bin` フォルダに置く `dinput8.dll`）のソースです。
Visual Studio 2022 の `build.bat` でビルドします。
フックには [MinHook](https://github.com/TsudaKageyu/minhook) を使うので、`src/minhook/` に置いてからビルドしてください。

DLL はゲームの中の位置を固定値で持たず、起動時に命令の並びや関数名を探して決めます。

## ご意見・誤訳の報告

誤訳や不自然な訳に気づいたら、Issues で教えてください。

## クレジット・権利

- HELLGATE: London は HanbitSoft の作品です。ゲームの画像・文章の権利は原作の権利者にあります。
- 説明画像の日本語の文字は、BIZ UDPゴシック（SIL Open Font License 1.1）です。
- フックには MinHook（BSD 2-Clause License）を使っています。
