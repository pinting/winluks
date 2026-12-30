@echo off
setlocal EnableExtensions DisableDelayedExpansion

set "SELF_BAT=%~f0"
set "ELEVATED="
if /I "%~1"=="--elevated" set "ELEVATED=1"

net session >nul 2>&1
if errorlevel 1 (
    if defined ELEVATED (
        echo Error: Administrator privileges are required.
        exit /b 1
    )
    echo Requesting Administrator privileges...
    rem the folder can't be removed while this window is in it
    cd /d "%SystemRoot%"
    powershell -NoProfile -Command "$q = [char]34; $p = Start-Process -FilePath $env:ComSpec -ArgumentList ('/c ' + $q + $q + $env:SELF_BAT + $q + ' --elevated' + $q) -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
    exit /b
)

set "ROOT_DIR=%SystemDrive%\opt\volume-drivers"
set "INSTALL_DIR=%ROOT_DIR%\winluks"
set "BIN_DIR=%INSTALL_DIR%\bin"
rem A prompt that is in the folder ends up in C:\opt, as the folder couldn't be removed otherwise.
set "LEAVE=ver"
call set "REST=%%CD:%INSTALL_DIR%=%%"
if not "%REST%"=="%CD%" set "LEAVE=cd /d %SystemDrive%\opt"
cd /d "%SystemRoot%"

call :uninstall
set "RC=%errorlevel%"
rem otherwise the window opened by UAC would close at the end
if defined ELEVATED pause
if not "%RC%"=="0" exit /b 1
if /I not "%~f0"=="%INSTALL_DIR%\uninstall.bat" (
    if exist "%INSTALL_DIR%\uninstall.bat" del /F /Q "%INSTALL_DIR%\uninstall.bat" >nul 2>&1
    rmdir "%INSTALL_DIR%" >nul 2>&1
    rmdir "%ROOT_DIR%" >nul 2>&1
    exit /b 0
)
rem The installed copy deletes itself. The goto ends the batch file, and the rest of the line has
rem already been read.
(goto) 2>nul & %LEAVE% >nul & del /F /Q "%~f0" & rmdir "%INSTALL_DIR%" >nul 2>&1 & rmdir "%ROOT_DIR%" >nul 2>&1 & ver >nul

:uninstall
set "TASK_NAME=WinLuksTray"

echo Stopping winlukstray.exe...
taskkill /F /IM winlukstray.exe >nul 2>&1

rem Remove the driver before anything else, as this fails if there's a container open.
echo Uninstalling WinLUKS driver...
set "DRIVER=%SystemRoot%\System32\drivers\winluks.sys"
sc query winluks >nul 2>&1
if errorlevel 1 goto no_service
sc stop winluks >nul 2>&1
set "RC=%errorlevel%"
rem 1052: the driver can't be stopped, as there are open volumes
if "%RC%"=="1052" (
    echo Containers are still open. Close them first: winluks close --all
    goto refused
)
rem 1061: it's being stopped already, 1062: it isn't running
if not "%RC%"=="0" if not "%RC%"=="1061" if not "%RC%"=="1062" (
    echo Error: Windows did not stop the driver, error %RC%.
    goto refused
)
if not "%RC%"=="1062" call :wait_stopped
sc delete winluks >nul
if errorlevel 1 (
    echo Error: Windows did not remove the driver.
    goto refused
)
:no_service
del /F /Q "%DRIVER%" "%DRIVER%.old-*" >nul 2>&1
if exist "%DRIVER%" (
    rem The file of a loaded driver can't be deleted, but it can be renamed.
    ren "%DRIVER%" "winluks.sys.old-%RANDOM%%RANDOM%" >nul 2>&1
    reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" /v WinLUKS /d "cmd /c del /F /Q \"%DRIVER%.old-*\"" /f >nul
    echo The driver is still in use. It is gone after a restart.
)

echo Removing logon auto-start task...
schtasks /Query /TN "%TASK_NAME%" >nul 2>&1
if not errorlevel 1 (
    schtasks /Delete /TN "%TASK_NAME%" /F >nul
    echo Removed %TASK_NAME% auto-start task.
)

echo Removing installed WinLUKS files from %INSTALL_DIR%...
del /F /Q "%BIN_DIR%\winluks.exe" "%BIN_DIR%\winlukstray.exe" "%INSTALL_DIR%\winluks.sys" >nul 2>&1
rem this only removes it if it's empty
rmdir "%BIN_DIR%" >nul 2>&1

echo Checking system PATH...
powershell -NoProfile -Command ^
    "$ErrorActionPreference = 'Stop'; $dir = $env:BIN_DIR;" ^
    "$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true);" ^
    "$cur = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames'); if (-not $cur) { throw 'the system PATH is empty' };" ^
    "$parts = @($cur -split ';' | Where-Object { $_ -ne '' });" ^
    "$new = @($parts | Where-Object { $_.TrimEnd('\') -ine $dir });" ^
    "if (Compare-Object $parts $new) { $key.SetValue('Path', ($new -join ';'), 'ExpandString'); [Environment]::SetEnvironmentVariable('VolumeDriversPath', $null, 'Machine'); Write-Host 'Changed the system PATH.' }"

echo WinLUKS uninstallation complete.
exit /b 0

rem Waits up to 15 seconds until the driver has been unloaded.
:wait_stopped
for /L %%i in (1,1,15) do (
    sc query winluks 2>nul | findstr /C:"STOPPED" >nul && exit /b 0
    ping -n 2 127.0.0.1 >nul
)
exit /b 1

:refused
if exist "%BIN_DIR%\winlukstray.exe" powershell -NoProfile -Command "Start-Process -FilePath (Join-Path $env:BIN_DIR 'winlukstray.exe')" >nul 2>&1
echo WinLUKS was not uninstalled.
exit /b 1
