@echo off
setlocal

if defined ZIG_EXE (
    set "ZIG=%ZIG_EXE%"
) else (
    where zig >nul 2>nul
    if errorlevel 1 (
        echo [ERROR] Zig compiler not found in PATH and ZIG_EXE is not set.
        echo Install Zig 0.14+ from https://ziglang.org/download/ or set ZIG_EXE=path\to\zig.exe
        exit /b 1
    )
    set "ZIG=zig"
)

if not defined ZIG_LOCAL_CACHE_DIR set "ZIG_LOCAL_CACHE_DIR=%~dp0.zig-cache"
if not defined ZIG_GLOBAL_CACHE_DIR set "ZIG_GLOBAL_CACHE_DIR=%~dp0.zig-cache"
if not exist "%~dp0build" mkdir "%~dp0build"

"%ZIG%" c++ -target x86-windows-gnu -shared -O3 -march=pentium4 -msse2 -fno-exceptions -fno-rtti -s ^
    -o "%~dp0build\_ArzOptimizer.dll" "%~dp0src\optimizer.cpp" -lkernel32 || exit /b 1

move /Y "%~dp0build\_ArzOptimizer.dll" "%~dp0build\_ArzOptimizer.asi" >nul || exit /b 1
echo [OK] Built %~dp0build\_ArzOptimizer.asi
