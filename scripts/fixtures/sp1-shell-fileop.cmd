@echo off
cd /d %~dp0
ver > shell-fileop-system.txt
C:\Windows\Microsoft.NET\Framework\v2.0.50727\csc.exe /nologo /platform:x86 /out:shellfileop32.exe sp1-shell-fileop.cs > shell-fileop-compile.txt 2>&1
if errorlevel 1 goto done
C:\Windows\Microsoft.NET\Framework64\v2.0.50727\csc.exe /nologo /platform:x64 /out:shellfileop64.exe sp1-shell-fileop.cs >> shell-fileop-compile.txt 2>&1
if errorlevel 1 goto done
shellfileop32.exe > shell-fileop32.tsv 2>> shell-fileop-compile.txt
shellfileop64.exe > shell-fileop64.tsv 2>> shell-fileop-compile.txt
:done
echo complete>done.txt
