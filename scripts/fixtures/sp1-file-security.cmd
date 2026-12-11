@echo off
cd /d %~dp0
ver > file-security-system.txt
C:\Windows\Microsoft.NET\Framework\v2.0.50727\csc.exe /nologo /platform:x86 /out:filesec32.exe file-security.cs > file-security-compile.txt 2>&1
if errorlevel 1 goto done
C:\Windows\Microsoft.NET\Framework64\v2.0.50727\csc.exe /nologo /platform:x64 /out:filesec64.exe file-security.cs >> file-security-compile.txt 2>&1
if errorlevel 1 goto done
filesec32.exe file-security32.tsv >> file-security-compile.txt 2>&1
filesec64.exe file-security64.tsv >> file-security-compile.txt 2>&1
:done
echo complete>done.txt
