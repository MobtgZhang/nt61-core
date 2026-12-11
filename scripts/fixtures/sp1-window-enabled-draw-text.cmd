@echo off
cd /d %~dp0
ver > windows-system.txt
window-enabled-x86.exe
> enabled-x86.txt echo exit=%errorlevel%
window-enabled-x86_64.exe
> enabled-x86_64.txt echo exit=%errorlevel%
layout-x86.exe > layout-x86.bin
> layout-x86.txt echo exit=%errorlevel%
layout-x86_64.exe > layout-x86_64.bin
> layout-x86_64.txt echo exit=%errorlevel%
echo complete>done.txt
