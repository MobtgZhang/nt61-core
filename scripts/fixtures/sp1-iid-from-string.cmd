@echo off
cd /d %~dp0
ver > iid-system.txt
iid32.exe
> iid32.txt echo exit=%errorlevel%
iid64.exe
> iid64.txt echo exit=%errorlevel%
echo complete>done.txt
