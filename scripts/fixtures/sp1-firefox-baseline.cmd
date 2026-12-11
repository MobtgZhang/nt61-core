@echo off
cd /d %~dp0
ver > firefox-system.txt
wmic os get Caption,Version,BuildNumber,ServicePackMajorVersion,OSArchitecture /value >> firefox-system.txt
wmic qfe get HotFixID /value >> firefox-system.txt
powershell -NoProfile -ExecutionPolicy Bypass -File firefox-baseline.ps1 > firefox-results.tsv 2>firefox-errors.txt
echo complete>done.txt
