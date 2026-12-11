@echo off
cd /d %~dp0
ver > shell-pidl-system.txt
C:\Windows\Microsoft.NET\Framework\v2.0.50727\csc.exe /nologo /platform:x86 /out:shellpidl32.exe sp1-shell-pidl.cs > shell-pidl-compile.txt 2>&1
if errorlevel 1 goto done
C:\Windows\Microsoft.NET\Framework64\v2.0.50727\csc.exe /nologo /platform:x64 /out:shellpidl64.exe sp1-shell-pidl.cs >> shell-pidl-compile.txt 2>&1
if errorlevel 1 goto done
shellpidl32.exe shell-pidl32.tsv >> shell-pidl-compile.txt 2>&1
shellpidl64.exe shell-pidl64.tsv >> shell-pidl-compile.txt 2>&1
:done
echo complete>done.txt
