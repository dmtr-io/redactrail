@echo off
rem Open the admin UI in the default browser using the URL saved by admin.cmd.
setlocal
pushd "%~dp0"
if not exist "state\admin-url.txt" goto missing
set /p URL=<state\admin-url.txt
start "" "%URL%"
popd
exit /b 0
:missing
echo Admin URL not found. Run admin.cmd first to start the admin UI.
exit /b 2
