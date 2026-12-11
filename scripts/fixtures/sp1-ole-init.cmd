@echo off
cd /d %~dp0
ver > ole-init-system.txt
oleinit32.exe
> ole-init32.txt echo exit=%errorlevel%
oleinit64.exe
> ole-init64.txt echo exit=%errorlevel%
echo complete>done.txt
