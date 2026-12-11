@echo off
cd /d %~dp0
ver > lifecycle-system.txt
lifecycle-x86.exe
> lifecycle-x86.txt echo exit=%errorlevel%
lifecycle-x64.exe
> lifecycle-x64.txt echo exit=%errorlevel%
echo complete>done.txt
