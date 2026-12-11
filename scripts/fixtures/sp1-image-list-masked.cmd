@echo off
cd /d %~dp0
ver > image-list-system.txt
image-list-x86.exe
> image-list-x86.txt echo exit=%errorlevel%
image-list-x64.exe
> image-list-x64.txt echo exit=%errorlevel%
echo complete>done.txt
