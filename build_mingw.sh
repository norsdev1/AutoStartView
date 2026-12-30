#!/bin/sh
# Cross-build from Linux with MinGW-w64.
set -e
mkdir -p build
x86_64-w64-mingw32-windres -I res res/app.rc -O coff -o build/app.res.o
x86_64-w64-mingw32-g++-posix -std=c++17 -O2 -DNDEBUG -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0A00 $CXXFLAGS -municode -mwindows -static -s \
  -o build/AutoStartView.exe src/core/*.cpp src/win/*.cpp build/app.res.o \
  -lwintrust -lcrypt32 -lshell32 -lshlwapi -lversion -lwevtapi -lsecur32 -lgdi32 -luser32 -ladvapi32 -ldwmapi -ld2d1 -ldwrite -lwindowscodecs -lole32 -loleaut32 -lwbemuuid -luuid
rm build/app.res.o
echo "Built build/AutoStartView.exe"
