$ErrorActionPreference = 'Stop'
$output = Get-WmiObject Win32_LogicalDisk | Where-Object { $_.VolumeName -eq 'REFOUT' } | Select-Object -First 1
if ($output -eq $null) { throw 'Reference output disk is missing' }
$root = $output.DeviceID + '\'
Start-Transcript -Path ($root + 'capture.log')
try {
    Start-Sleep -Seconds 120
    Get-WmiObject Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture,ServicePackMajorVersion,ServicePackMinorVersion,InstallDate,LastBootUpTime | Export-Clixml ($root + 'operating-system.clixml')
    Get-WmiObject Win32_Service | Sort-Object Name | Select-Object Name,DisplayName,State,Started,StartMode,StartName,PathName,ProcessId,ServiceType,ExitCode | Export-Csv -NoTypeInformation -Encoding UTF8 ($root + 'services.csv')
    Get-WmiObject Win32_SystemDriver | Sort-Object Name | Select-Object Name,DisplayName,State,Started,StartMode,PathName,ServiceType | Export-Csv -NoTypeInformation -Encoding UTF8 ($root + 'drivers.csv')
    Get-WmiObject Win32_NetworkAdapter | Select-Object Name,NetEnabled,PNPDeviceID | Export-Clixml ($root + 'network.clixml')
    & reg.exe save HKLM\SYSTEM ($root + 'SYSTEM') /y
    if ($LASTEXITCODE -ne 0) { throw 'SYSTEM hive capture failed' }
    & reg.exe save HKLM\SOFTWARE ($root + 'SOFTWARE') /y
    if ($LASTEXITCODE -ne 0) { throw 'SOFTWARE hive capture failed' }
    'Windows 7 SP1 first logon +120 seconds; no external network; no optional components added.' | Out-File -Encoding UTF8 ($root + 'COMPLETE.txt')
} catch {
    $_ | Out-File -Encoding UTF8 ($root + 'ERROR.txt')
} finally {
    Stop-Transcript
}
& shutdown.exe /s /t 10
