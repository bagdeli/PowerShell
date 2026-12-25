@echo off
call "%~dp0Start Domain Doctor.cmd" -AskForTarget -NoMenu
set "DoctorExit=%ERRORLEVEL%"
if "%DoctorExit%"=="0" echo See the report location printed above.
pause
exit /b %DoctorExit%
