@echo off
setlocal
set "DoctorPS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if defined PROCESSOR_ARCHITEW6432 set "DoctorPS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%DoctorPS%" (
  echo Built-in Windows PowerShell is unavailable. No software was installed.
  echo Press any key to continue . . .
  pause >nul
  exit /b 1
)
set "KAVOSH_ENTRY=%~dp0Invoke-KavoshDomainDoctor.ps1"
call "%~dp0Update.cmd" -CheckPolicy
if errorlevel 1 exit /b %errorlevel%
if "%~1"=="" (
  "%DoctorPS%" -NoLogo -NoProfile -File "%~dp0Invoke-KavoshDomainDoctor.ps1" -Interactive
) else (
  "%DoctorPS%" -NoLogo -NoProfile -File "%~dp0Invoke-KavoshDomainDoctor.ps1" %*
)
set "DoctorExit=%ERRORLEVEL%"
if not "%DoctorExit%"=="0" (
  echo The script could not finish. Check local policy and the error above.
  echo Press any key to continue . . .
  pause >nul
)
exit /b %DoctorExit%
