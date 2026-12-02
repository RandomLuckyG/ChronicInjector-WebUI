@echo off
setlocal
cd /d "%~dp0"

where python >nul 2>nul
if not errorlevel 1 goto :use_python

where py >nul 2>nul
if not errorlevel 1 goto :use_py

echo [ERROR] Python 3 is required to run build.py.
exit /b 1

:use_python
python build.py %*
exit /b %ERRORLEVEL%

:use_py
py -3 build.py %*
exit /b %ERRORLEVEL%
