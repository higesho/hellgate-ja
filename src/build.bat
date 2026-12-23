@echo off
call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars32.bat" >nul
cd /d "%~dp0"
set O=..\build\release
set OUT=..\build\dinput8.dll
if not exist ..\build mkdir ..\build
if not exist %O% mkdir %O%
set MH=minhook\src\buffer.c minhook\src\hook.c minhook\src\trampoline.c minhook\src\hde\hde32.c
if exist hgjp.rc (rc /nologo /fo %O%\hgjp.res hgjp.rc || exit /b 1) else (echo. > nul)
set RES=
if exist %O%\hgjp.res set RES=%O%\hgjp.res
cl /nologo /O2 /MT /W3 /utf-8 /LD /D_CRT_SECURE_NO_WARNINGS /Fo%O%\ proxy.c hgjp.c pak.c inflate.c sig.c text.c %MH% %RES% /Fe%OUT% /link /DEF:dinput8.def kernel32.lib user32.lib gdi32.lib d3d9.lib dxguid.lib shlwapi.lib ole32.lib uuid.lib advapi32.lib || exit /b 1
