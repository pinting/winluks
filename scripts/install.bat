@echo off
setlocal EnableExtensions

set "SELF_BAT=%~f0"
set "ELEVATED="
set "ALLOW_REMOVABLE="
:next_arg
if "%~1"=="" goto args_done
if /I "%~1"=="--elevated" (
    set "ELEVATED=1"
) else if /I "%~1"=="--allow-removable" (
    set "ALLOW_REMOVABLE=--allow-removable"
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
    powershell -NoProfile -Command "Start-Process -FilePath $env:ComSpec -ArgumentList '/c', ('\"' + $env:SELF_BAT + '\" --elevated ' + $env:ALLOW_REMOVABLE) -Verb RunAs -Wait"
    exit /b %errorlevel%
)

set "SRC_DIR=%~dp0"
set "INSTALL_DIR=%SystemDrive%\opt\bin"
set "TASK_NAME=WinLuksTray"

for %%F in (winluks.sys winluks.exe winlukstray.exe uninstall.bat) do (
    if not exist "%SRC_DIR%%%F" (
        echo Error: missing "%SRC_DIR%%%F"
        exit /b 1
    )
)

echo Installing WinLUKS to %INSTALL_DIR%...
if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"

taskkill /F /IM winlukstray.exe >nul 2>&1

if /I not "%SRC_DIR%"=="%INSTALL_DIR%\" (
    copy /Y "%SRC_DIR%winluks.sys" "%INSTALL_DIR%\winluks.sys" >nul || exit /b 1
    copy /Y "%SRC_DIR%winluks.exe" "%INSTALL_DIR%\winluks.exe" >nul || exit /b 1
    copy /Y "%SRC_DIR%winlukstray.exe" "%INSTALL_DIR%\winlukstray.exe" >nul || exit /b 1
)
copy /Y "%SRC_DIR%uninstall.bat" "%INSTALL_DIR%\uninstall-winluks.bat" >nul || exit /b 1

echo Installing WinLUKS driver...
"%INSTALL_DIR%\winluks.exe" install "%INSTALL_DIR%\winluks.sys" %ALLOW_REMOVABLE% || exit /b 1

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

powershell -NoProfile -Command "Start-Process -FilePath (Join-Path $env:INSTALL_DIR 'winlukstray.exe')" >nul 2>&1
echo WinLUKS installation complete. Uninstaller saved to %INSTALL_DIR%\uninstall-winluks.bat
endlocal
exit /b 0
