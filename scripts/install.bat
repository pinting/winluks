@echo off
setlocal EnableExtensions DisableDelayedExpansion

set "SELF_BAT=%~f0"
set "SELF_ARGS="
set "SRC_DIR=%~dp0"
set "ELEVATED="
set "ALLOW_REMOVABLE="
:next_arg
if "%~1"=="" goto args_done
if /I "%~1"=="--elevated" (
    set "ELEVATED=1"
) else if /I "%~1"=="--allow-removable" (
    set "ALLOW_REMOVABLE=--allow-removable"
    set "SELF_ARGS= --allow-removable"
) else (
    echo Usage: install.bat [--allow-removable]
    echo   --allow-removable   open containers on USB and removable disks, too
    exit /b 1
)
shift
goto next_arg
:args_done

net session >nul 2>&1
if errorlevel 1 (
    if defined ELEVATED (
        echo Error: Administrator privileges are required.
        exit /b 1
    )
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "$q = [char]34; $p = Start-Process -FilePath $env:ComSpec -ArgumentList ('/c ' + $q + $q + $env:SELF_BAT + $q + ' --elevated' + $env:SELF_ARGS + $q) -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
    exit /b
)

call :install
set "RC=%errorlevel%"
rem the window that UAC opened closes at the end
if defined ELEVATED pause
exit /b %RC%

:install
set "INSTALL_DIR=%SystemDrive%\opt\bin"
set "TASK_NAME=WinLuksTray"

for %%F in (winluks.sys winluks.exe winlukstray.exe uninstall.bat) do (
    if not exist "%SRC_DIR%%%F" (
        echo Error: missing "%SRC_DIR%%%F"
        exit /b 1
    )
)

call :test_signing || exit /b 1

echo Installing WinLUKS to %INSTALL_DIR%...
if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"

rem the tray goes, and its file is let go of before it is replaced: taskkill doesn't wait
taskkill /F /IM winlukstray.exe >nul 2>&1
for /L %%i in (1,1,20) do (
    tasklist /FI "IMAGENAME eq winlukstray.exe" 2>nul | find /I "winlukstray.exe" >nul || goto :tray_gone
    ping -n 2 127.0.0.1 >nul
)
:tray_gone

if /I not "%SRC_DIR%"=="%INSTALL_DIR%\" (
    call :copy_retry "%SRC_DIR%winluks.sys" "%INSTALL_DIR%\winluks.sys" || exit /b 1
    call :copy_retry "%SRC_DIR%winluks.exe" "%INSTALL_DIR%\winluks.exe" || exit /b 1
    call :copy_retry "%SRC_DIR%winlukstray.exe" "%INSTALL_DIR%\winlukstray.exe" || exit /b 1
)
call :copy_retry "%SRC_DIR%uninstall.bat" "%INSTALL_DIR%\uninstall-winluks.bat" || exit /b 1

echo Installing WinLUKS driver...
"%INSTALL_DIR%\winluks.exe" install "%INSTALL_DIR%\winluks.sys" %ALLOW_REMOVABLE%
if errorlevel 1 (
    rem before the restart that brings test signing it installs, but can't start
    if not defined RESTART exit /b 1
    sc query WinLUKS >nul 2>&1 || exit /b 1
    fc /b "%INSTALL_DIR%\winluks.sys" "%SystemRoot%\System32\drivers\winluks.sys" >nul 2>&1 || exit /b 1
)

echo Checking system PATH...
powershell -NoProfile -Command ^
    "$dir = $env:INSTALL_DIR.TrimEnd('\');" ^
    "$cur = [Environment]::GetEnvironmentVariable('Path', 'Machine');" ^
    "$parts = @(); if ($cur) { $parts = $cur -split ';' | Where-Object { $_ -ne '' } };" ^
    "$exists = $false; foreach ($p in $parts) { if ($p.TrimEnd('\') -ieq $dir) { $exists = $true; break } };" ^
    "if (-not $exists) { [Environment]::SetEnvironmentVariable('Path', (($parts + $dir) -join ';'), 'Machine'); Write-Host ('Added ' + $dir + ' to system PATH.') } else { Write-Host ($dir + ' is already in system PATH.') }"
if errorlevel 1 exit /b 1

echo Checking logon auto-start for winlukstray.exe...
schtasks /Query /TN "%TASK_NAME%" >nul 2>&1
if errorlevel 1 (
    schtasks /Create /TN "%TASK_NAME%" /SC ONLOGON /RL HIGHEST /TR "\"%INSTALL_DIR%\winlukstray.exe\"" >nul || exit /b 1
    echo Added %TASK_NAME% auto-start task on logon.
) else (
    echo %TASK_NAME% auto-start task already exists.
)

if not defined RESTART powershell -NoProfile -Command "Start-Process -FilePath (Join-Path $env:INSTALL_DIR 'winlukstray.exe')" >nul 2>&1
call :check_hibernation "WinLUKS opens no containers"
echo WinLUKS installation complete. Uninstaller saved to %INSTALL_DIR%\uninstall-winluks.bat
if defined RESTART echo Restart Windows before opening containers.
exit /b 0

rem Sets RESTART if Windows isn't running with test signing yet.
:test_signing
set "RESTART="
reg query "HKLM\SYSTEM\CurrentControlSet\Control" /v SystemStartOptions 2>nul | findstr /I /C:"TESTSIGNING" >nul
if errorlevel 1 set "RESTART=1"
if defined RESTART (
    rem (0: protection is on; -1, which "if errorlevel" takes for success, that it is off)
    manage-bde -status %SystemDrive% -protectionaserrorlevel >nul 2>&1 && (
        echo Error: BitLocker protects %SystemDrive% and would ask for its recovery key after this change.
        echo Suspend it until the next restart, then run install.bat again:
        echo   manage-bde -protectors -disable %SystemDrive%
        exit /b 1
    )
)
bcdedit /set testsigning on >nul 2>&1
if errorlevel 1 (
    echo Error: Windows refused to turn on test signing.
    echo Turn off Secure Boot in the firmware settings, then run install.bat again.
    exit /b 1
)
if defined RESTART echo Turned on test signing.
exit /b 0

rem what both WinLUKS and WinExt4 need: no hibernation, and so no fast startup
:check_hibernation
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v HibernateEnabled 2>nul | findstr /C:"0x1" >nul
if not errorlevel 1 (
    echo Warning: hibernation is on: %~1.
    echo Turn it off, and fast startup with it: powercfg /h off
)
exit /b 0

rem a copy over a file something hasn't let go of yet (a process exiting, a scan): tried for 10 s
:copy_retry
for /L %%i in (1,1,10) do (
    copy /Y "%~1" "%~2" >nul 2>&1 && exit /b 0
    ping -n 2 127.0.0.1 >nul
)
copy /Y "%~1" "%~2" >nul
exit /b
