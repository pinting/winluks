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
    set "ALLOW_REMOVABLE=1"
    set "SELF_ARGS=%SELF_ARGS% --allow-removable"
) else if /I "%~1"=="--no-removable" (
    set "ALLOW_REMOVABLE=0"
    set "SELF_ARGS=%SELF_ARGS% --no-removable"
) else (
    echo Usage: install.bat [--allow-removable ^| --no-removable]
    echo   --allow-removable   open containers on USB and other removable disks, too
    echo   --no-removable      refuse those
    echo What is left out is asked for.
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
rem otherwise the window opened by UAC would close at the end
if defined ELEVATED pause
exit /b %RC%

:install
set "ROOT_DIR=%SystemDrive%\opt\volume-drivers"
set "INSTALL_DIR=%ROOT_DIR%\winluks"
set "BIN_DIR=%INSTALL_DIR%\bin"
set "TASK_NAME=WinLuksTray"

for %%F in (winluks.sys winluks.exe winlukstray.exe uninstall.bat) do (
    if not exist "%SRC_DIR%%%F" (
        echo Error: missing "%SRC_DIR%%%F"
        exit /b 1
    )
)

rem defaults, used if the user presses Enter
set "DEFAULT_REMOVABLE=0"
call :reg_dword DEFAULT_REMOVABLE "HKLM\SYSTEM\CurrentControlSet\Services\winluks\Parameters" AllowRemovable
call :ask_removable %DEFAULT_REMOVABLE%
call :test_signing || exit /b 1

echo Installing WinLUKS to %INSTALL_DIR%...
if not exist "%ROOT_DIR%" mkdir "%ROOT_DIR%"
call :lock_dir "%ROOT_DIR%" || exit /b 1
if not exist "%BIN_DIR%" mkdir "%BIN_DIR%"
if not exist "%BIN_DIR%" exit /b 1

rem Close the tray program, and wait until its file can be replaced, as taskkill doesn't wait for
rem this.
taskkill /F /IM winlukstray.exe >nul 2>&1
for /L %%i in (1,1,20) do (
    tasklist /FI "IMAGENAME eq winlukstray.exe" 2>nul | find /I "winlukstray.exe" >nul || goto :tray_gone
    ping -n 2 127.0.0.1 >nul
)
:tray_gone

for %%F in (winluks.exe winlukstray.exe) do call :copy_retry "%SRC_DIR%%%F" "%BIN_DIR%\%%F" || exit /b 1
if /I not "%SRC_DIR%"=="%INSTALL_DIR%\" (
    for %%F in (winluks.sys uninstall.bat) do call :copy_retry "%SRC_DIR%%%F" "%INSTALL_DIR%\%%F" || exit /b 1
)

echo Installing WinLUKS driver...
call :install_driver || exit /b 1

echo Setting up the start of winlukstray.exe at every logon...
rem The task is made anew each time, as an old one can have settings that keep the tray from starting. By
rem default tasks don't start on battery, and end after three days or when the laptop is unplugged.
rem The group (Users) makes it start for whoever logs on, and as administrator for those who are one.
powershell -NoProfile -Command ^
    "$ErrorActionPreference = 'Stop';" ^
    "$action = New-ScheduledTaskAction -Execute ([char]34 + (Join-Path $env:BIN_DIR 'winlukstray.exe') + [char]34);" ^
    "$user = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Highest;" ^
    "$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances Parallel -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -Priority 5;" ^
    "[void](Register-ScheduledTask -Force -TaskName $env:TASK_NAME -Action $action -Trigger (New-ScheduledTaskTrigger -AtLogOn) -Principal $user -Settings $settings)"
if errorlevel 1 (
    echo Error: the tray program would not start at logon.
    exit /b 1
)

call :remove_old
echo Checking system PATH...
rem Other programs' entries stay as they are, such as those with %%SystemRoot%% in them. Deleting a variable
rem that doesn't exist only tells the running programs about the change.
powershell -NoProfile -Command ^
    "$ErrorActionPreference = 'Stop'; $dir = $env:BIN_DIR;" ^
    "$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true);" ^
    "$cur = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames'); if (-not $cur) { throw 'the system PATH is empty' };" ^
    "$parts = @($cur -split ';' | Where-Object { $_ -ne '' });" ^
    "$new = $parts; if (-not (Test-Path -LiteralPath $env:OLD_DIR)) { $new = @($new | Where-Object { $_.TrimEnd('\') -ine $env:OLD_DIR }) };" ^
    "if (@($new | ForEach-Object { $_.TrimEnd('\') }) -notcontains $dir) { $new = $new + $dir };" ^
    "if (Compare-Object $parts $new) { $key.SetValue('Path', ($new -join ';'), 'ExpandString'); [Environment]::SetEnvironmentVariable('VolumeDriversPath', $null, 'Machine'); Write-Host 'Changed the system PATH.' }"
if errorlevel 1 exit /b 1

if not defined RESTART powershell -NoProfile -Command "Start-Process -FilePath (Join-Path $env:BIN_DIR 'winlukstray.exe')" >nul 2>&1
call :check_hibernation "WinLUKS opens no containers"
echo WinLUKS installation complete. To remove it: %INSTALL_DIR%\uninstall.bat
if defined STILL_LOADED echo The old driver is still in use. Restart Windows to load the new one.
if defined RESTART echo Restart Windows before opening containers.
exit /b 0

rem Versions before this one were installed in C:\opt\bin, all drivers together.
:remove_old
set "OLD_DIR=%SystemDrive%\opt\bin"
for %%F in (winluks.sys winluks.exe winlukstray.exe uninstall-winluks.bat) do if exist "%OLD_DIR%\%%F" (
    del /F /Q "%OLD_DIR%\%%F" >nul 2>&1
    if exist "%OLD_DIR%\%%F" echo Warning: "%OLD_DIR%\%%F" is in use. Delete it, it's from an older version.
)
if not exist "%OLD_DIR%\uninstall-win*.bat" del /F /Q "%OLD_DIR%\uninstall-volume-drivers.bat" >nul 2>&1
rem this only removes it if it's empty
rmdir "%OLD_DIR%" >nul 2>&1
exit /b 0

rem Asks whether to set ALLOW_REMOVABLE to 1 or 0. %1 is the default.
:ask_removable
if defined ALLOW_REMOVABLE exit /b 0
set "ALLOW_REMOVABLE=%~1"
set "ANSWER="
echo USB and other removable disks can lose data if they are pulled out without being removed safely.
if "%~1"=="1" (set /p "ANSWER=Open containers on them, too? [Y/n]: ") else set /p "ANSWER=Open containers on them, too? [y/N]: "
echo.
if not defined ANSWER exit /b 0
set ANSWER | findstr /I /R /X /C:"ANSWER=y" /C:"ANSWER=yes" >nul && set "ALLOW_REMOVABLE=1"
set ANSWER | findstr /I /R /X /C:"ANSWER=n" /C:"ANSWER=no" >nul && set "ALLOW_REMOVABLE=0"
exit /b 0

rem Sets %1 to the DWORD value %3 of the registry key %2, if it exists.
:reg_dword
for /f "tokens=3" %%V in ('reg query "%~2" /v "%~3" 2^>nul ^| findstr /C:"REG_DWORD"') do set /a "%~1=%%V"
exit /b 0

rem Sets RESTART if test signing isn't active yet.
:test_signing
set "RESTART="
reg query "HKLM\SYSTEM\CurrentControlSet\Control" /v SystemStartOptions 2>nul | findstr /I /C:"TESTSIGNING" >nul
if errorlevel 1 set "RESTART=1"
if defined RESTART (
    rem 0 means that protection is on, and -1 that it's off. "if errorlevel" treats -1 as success.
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

rem Both WinLUKS and WinExt4 need hibernation to be disabled, which includes fast startup.
:check_hibernation
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Power" /v HibernateEnabled 2>nul | findstr /C:"0x1" >nul
if not errorlevel 1 (
    echo Warning: hibernation is on: %~1.
    echo Turn it off, and fast startup with it: powercfg /h off
)
exit /b 0

rem Allows only administrators to change the contents of %1. Elevated programs use the tray program
rem and the uninstaller in there. By default every user can write to a directory created in C:\, or
rem rename its parent. The parent keeps the permissions that it passes on to other directories, but
rem users lose the right to rename them.
:lock_dir
for %%P in ("%~1\..") do set "LOCK_PARENT=%%~fP"
set "LOCK_DIR=%~1"
powershell -NoProfile -Command ^
    "$d = $env:LOCK_DIR; $p = $env:LOCK_PARENT; $sid = [Security.Principal.SecurityIdentifier];" ^
    "$ok = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464');" ^
    "try { $ok += @(Get-LocalGroupMember -SID S-1-5-32-544 -ErrorAction Stop | ForEach-Object { $_.SID.Value }) } catch { };" ^
    "foreach ($f in $p, $d) { if ((Get-Item -LiteralPath $f -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { Write-Host ('Error: ' + $f + ' is a link, not a folder.'); exit 1 } };" ^
    "$bad = @(Get-ChildItem -LiteralPath $d -Recurse -Force | Where-Object { $o = $null; try { $o = (Get-Acl -LiteralPath $_.FullName).GetOwner($sid).Value } catch { }; ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $ok -notcontains $o } | ForEach-Object FullName);" ^
    "if ($bad) { Write-Host 'Error: an administrator did not put these here; programs that run as administrator could load them:'; $bad | ForEach-Object { Write-Host ('  ' + $_) }; Write-Host 'Check and remove them, then run install.bat again.'; exit 1 }"
if errorlevel 1 exit /b 1
icacls "%LOCK_PARENT%" /setowner *S-1-5-32-544 /Q >nul || exit /b 1
icacls "%LOCK_PARENT%" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX *S-1-5-11:(OI)(CI)(IO)M *S-1-3-0:(OI)(CI)(IO)F /Q >nul || exit /b 1
icacls "%LOCK_DIR%" /setowner *S-1-5-32-544 /T /C /Q >nul || exit /b 1
icacls "%LOCK_DIR%" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX /Q >nul || exit /b 1
rem make everything in it inherit these permissions, this fails harmlessly if it's empty
icacls "%LOCK_DIR%\*" /reset /T /C /Q >nul 2>&1
exit /b 0

rem Copies the driver to System32\drivers, sets up its service and starts it. Sets STILL_LOADED if the
rem old driver can't be unloaded before the next restart.
:install_driver
set "DRIVER=%SystemRoot%\System32\drivers\winluks.sys"
set "STILL_LOADED="
rem left over from an update while the old driver was in use
del /F /Q "%DRIVER%.old-*" >nul 2>&1
fc /b "%SRC_DIR%winluks.sys" "%DRIVER%" >nul 2>&1 && goto driver_copied
rem This is refused while a container is open.
sc stop winluks >nul 2>&1 && call :wait_stopped
copy /Y "%SRC_DIR%winluks.sys" "%DRIVER%" >nul 2>&1 && goto driver_copied
rem The file of a loaded driver can't be overwritten, but it can be renamed.
set "OLD_NAME=winluks.sys.old-%RANDOM%%RANDOM%"
ren "%DRIVER%" "%OLD_NAME%" >nul 2>&1
copy /Y "%SRC_DIR%winluks.sys" "%DRIVER%" >nul
if errorlevel 1 (
    echo Error: could not copy winluks.sys to "%DRIVER%".
    if not exist "%DRIVER%" ren "%SystemRoot%\System32\drivers\%OLD_NAME%" winluks.sys >nul 2>&1
    exit /b 1
)
set "STILL_LOADED=1"
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" /v WinLUKS /d "cmd /c del /F /Q \"%DRIVER%.old-*\"" /f >nul
:driver_copied
set "SC_VERB=config"
sc query winluks >nul 2>&1
if errorlevel 1 set "SC_VERB=create"
sc %SC_VERB% winluks type= kernel start= demand error= normal binPath= System32\drivers\winluks.sys DisplayName= "WinLUKS block-level LUKS decryption"
if errorlevel 1 (
    echo Error: could not set up the service of the driver. Restart Windows, then run install.bat again.
    exit /b 1
)
reg add "HKLM\SYSTEM\CurrentControlSet\Services\winluks\Parameters" /v AllowRemovable /t REG_DWORD /d %ALLOW_REMOVABLE% /f >nul || exit /b 1
if "%ALLOW_REMOVABLE%"=="1" (echo Containers on USB and other removable disks: allowed) else echo Containers on USB and other removable disks: refused
if defined STILL_LOADED exit /b 0
rem Windows doesn't load the driver before test signing is active.
if defined RESTART exit /b 0
sc start winluks >nul
rem 1056: it's already running
if errorlevel 1 if not errorlevel 1056 goto start_failed
if errorlevel 1057 goto start_failed
"%BIN_DIR%\winluks.exe" version
exit /b

:start_failed
echo Error: the driver was installed, but Windows did not start it.
sc start winluks
exit /b 1

rem Waits up to 15 seconds until the driver has been unloaded. If something in Windows still uses a
rem closed volume, it stays loaded until the next restart.
:wait_stopped
for /L %%i in (1,1,15) do (
    sc query winluks 2>nul | findstr /C:"STOPPED" >nul && exit /b 0
    ping -n 2 127.0.0.1 >nul
)
exit /b 1

rem Copies a file, retrying for 10 seconds if the existing one is still in use, for instance by a
rem process that's exiting or by a virus scanner.
:copy_retry
for /L %%i in (1,1,10) do (
    copy /Y "%~1" "%~2" >nul 2>&1 && exit /b 0
    ping -n 2 127.0.0.1 >nul
)
copy /Y "%~1" "%~2" >nul
exit /b
