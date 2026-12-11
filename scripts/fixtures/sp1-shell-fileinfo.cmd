@echo off
cd /d %~dp0
ver > shell-fileinfo-system.txt
C:\Windows\Microsoft.NET\Framework\v2.0.50727\csc.exe /nologo /platform:x86 /out:fileinfo32.exe sp1-shell-fileinfo.cs > shell-fileinfo-compile.txt 2>&1
if errorlevel 1 goto done
C:\Windows\Microsoft.NET\Framework64\v2.0.50727\csc.exe /nologo /platform:x64 /out:fileinfo64.exe sp1-shell-fileinfo.cs >> shell-fileinfo-compile.txt 2>&1
if errorlevel 1 goto done
fileinfo32.exe shell-fileinfo32.tsv >> shell-fileinfo-compile.txt 2>&1
>> shell-fileinfo-compile.txt echo fileinfo32=%errorlevel%
fileinfo64.exe shell-fileinfo64.tsv >> shell-fileinfo-compile.txt 2>&1
>> shell-fileinfo-compile.txt echo fileinfo64=%errorlevel%
:done
echo complete>done.txt
