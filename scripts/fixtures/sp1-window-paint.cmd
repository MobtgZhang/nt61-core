@echo off
cd /d %~dp0
ver > paint-system.txt
paint-x86.exe
> paint-x86.txt echo exit=%errorlevel%
paint-x64.exe
> paint-x64.txt echo exit=%errorlevel%
echo complete>done.txt
