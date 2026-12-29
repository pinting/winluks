@echo off
setlocal EnableExtensions

set "SELF_BAT=%~f0"
net session >nul 2>&1
if errorlevel 1 (
    if /I "%~1"=="--elevated" (
        echo Error: Administrator privileges are required.
        exit /b 1
    )
    echo Requesting Administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath $env:ComSpec -ArgumentList '/c', ('\"' + $env:SELF_BAT + '\" --elevated') -Verb RunAs -Wait"
    exit /b %errorlevel%
)

set "INSTALL_DIR=%SystemDrive%\opt\bin"
set "TASK_NAME=WinLuksTray"

echo Stopping winlukstray.exe...
taskkill /F /IM winlukstray.exe >nul 2>&1

rem Remove the driver before anything else, as this fails if there's a container open.
if exist "%INSTALL_DIR%\winluks.exe" (
    echo Uninstalling WinLUKS driver...
    "%INSTALL_DIR%\winluks.exe" uninstall || goto refused
) else (
    sc stop WinLUKS >nul 2>&1
    sc delete WinLUKS >nul 2>&1
)

echo Removing logon auto-start task...
schtasks /Query /TN "%TASK_NAME%" >nul 2>&1
if not errorlevel 1 (
    schtasks /Delete /TN "%TASK_NAME%" /F >nul
    echo Removed %TASK_NAME% auto-start task.
)

echo Removing installed WinLUKS files from %INSTALL_DIR%...
for %%F in (winluks.sys winluks.exe winlukstray.exe) do (
    if exist "%INSTALL_DIR%\%%F" del /F /Q "%INSTALL_DIR%\%%F" >nul 2>&1
)

echo Checking system PATH cleanup...
powershell -NoProfile -Command ^
    "$dir = $env:INSTALL_DIR.TrimEnd('\');" ^
    "$other = @(Get-ChildItem -Path $dir -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin 'uninstall-winluks.bat', 'uninstall-winext4.bat', 'uninstall-winbtrfs.bat' });" ^
    "if ($other.Count -eq 0) {" ^
    "  $cur = [Environment]::GetEnvironmentVariable('Path', 'Machine');" ^
    "  if ($cur) { $parts = $cur -split ';' | Where-Object { $_ -ne '' };" ^
    "    $kept = @($parts | Where-Object { $_.TrimEnd('\') -ine $dir });" ^
    "    if ($kept.Count -ne $parts.Count) { [Environment]::SetEnvironmentVariable('Path', ($kept -join ';'), 'Machine'); Write-Host ('Removed ' + $dir + ' from system PATH.') } }" ^
    "} else { Write-Host ('Kept ' + $dir + ' in PATH (other tools still installed).') }"

echo WinLUKS uninstallation complete.
if /I not "%~f0"=="%INSTALL_DIR%\uninstall-winluks.bat" (
    if exist "%INSTALL_DIR%\uninstall-winluks.bat" del /F /Q "%INSTALL_DIR%\uninstall-winluks.bat" >nul 2>&1
    exit /b 0
)
rem The installed copy deletes itself. The goto ends the batch file, and the rest of the line has
rem already been read.
(goto) 2>nul & del /F /Q "%~f0" & ver >nul

:refused
if exist "%INSTALL_DIR%\winlukstray.exe" powershell -NoProfile -Command "Start-Process -FilePath (Join-Path $env:INSTALL_DIR 'winlukstray.exe')" >nul 2>&1
echo WinLUKS was not uninstalled.
exit /b 1
