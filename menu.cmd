@echo off
rem redactrail control menu: start / stop / restart / status / logs / uninstall.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0menu.ps1" %*
