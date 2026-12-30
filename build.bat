@echo off
rem Build AutoStartView with MinGW-w64 (g++ and windres on PATH)
if not exist build mkdir build
windres -I res res\app.rc -O coff -o build\app.res.o || exit /b 1
g++ -std=c++17 -O2 -DNDEBUG -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0A00 -municode -mwindows -static -s -o build\AutoStartView.exe src\core\parse.cpp src\win\main.cpp src\win\scan.cpp src\win\events.cpp src\win\verify.cpp build\app.res.o -lwintrust -lcrypt32 -lshell32 -lshlwapi -lversion -lwevtapi -lsecur32 -lgdi32 -luser32 -ladvapi32 -ldwmapi -ld2d1 -ldwrite -lwindowscodecs -lole32 -loleaut32 -lwbemuuid -luuid || exit /b 1
del build\app.res.o
echo Built build\AutoStartView.exe
