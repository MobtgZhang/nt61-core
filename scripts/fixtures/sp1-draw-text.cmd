@echo off
cd /d %~dp0
ver > draw-system.txt
draw-x86.exe
> draw-x86.txt echo exit=%errorlevel%
draw-x64.exe
> draw-x64.txt echo exit=%errorlevel%
echo complete>done.txt
