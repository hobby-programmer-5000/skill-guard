@echo off
rem Tests first, then a smoke check on the fixtures. Exit 1 on any failure.
setlocal
cd /d "%~dp0"

python -m unittest test_skill_guard test_remote_scan test_watch test_i18n test_intel
if errorlevel 1 (echo [build] unit tests failed & exit /b 1)

python -I skill_guard.py fixtures\benign-notes >nul
if not "%errorlevel%"=="0" (echo [build] smoke: benign-notes should PASS & exit /b 1)
python -I skill_guard.py fixtures\warn-gh-helper >nul
if not "%errorlevel%"=="1" (echo [build] smoke: warn-gh-helper should WARN & exit /b 1)
python -I skill_guard.py fixtures\block-formatter >nul
if not "%errorlevel%"=="2" (echo [build] smoke: block-formatter should BLOCK & exit /b 1)

echo [build] OK
exit /b 0
