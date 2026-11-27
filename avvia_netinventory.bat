@echo off
cd /d "%~dp0"
python netinventory.py %*
if errorlevel 1 pause
