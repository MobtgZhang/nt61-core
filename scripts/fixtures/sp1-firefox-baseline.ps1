$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $MyInvocation.MyCommand.Path)

function Get-FirefoxInstallState {
    foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Select-Object -Unique) {
        if (!$root) { continue }
        $directory = Join-Path $root 'Mozilla Firefox'
        foreach ($file in @('firefox.exe', 'uninstall\helper.exe')) {
            $path = Join-Path $directory $file
            if (Test-Path -LiteralPath $path -PathType Leaf) {
                $item = Get-Item -LiteralPath $path
                $stream = $item.OpenRead()
                try {
                    $sha = [System.Security.Cryptography.SHA256]::Create()
                    try { $digest = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '').ToLowerInvariant() }
                    finally { $sha.Dispose() }
                } finally { $stream.Dispose() }
                "file`t$path`t$digest"
            }
        }
    }
    foreach ($key in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                        'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
                        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')) {
        if (!(Test-Path -LiteralPath $key)) { continue }
        foreach ($entry in Get-ChildItem -LiteralPath $key) {
            $value = Get-ItemProperty -LiteralPath $entry.PSPath
            if ($value.DisplayName -like 'Mozilla Firefox*') {
                "registry`t$key\$($entry.PSChildName)`t$($value.DisplayVersion)"
            }
        }
    }
}

function Observe-InstallState($package, $phase) {
    $state = @(Get-FirefoxInstallState)
    if ($state.Count -eq 0) { "install-state`t$package`t$phase`tnone`t" }
    foreach ($item in $state) { "install-state`t$package`t$phase`t$item" }
}

function Observe-Program($role, $package, $exe, $arguments, $seconds) {
    $path = (Resolve-Path "$package\$exe").Path
    $process = New-Object System.Diagnostics.Process
    try {
        $process.StartInfo.FileName = $path
        $process.StartInfo.Arguments = $arguments
        $process.StartInfo.WorkingDirectory = [System.IO.Path]::GetDirectoryName($path)
        $process.StartInfo.UseShellExecute = $false
        if (!$process.Start()) { throw "Process creation did not return a child handle" }
        if ($process.WaitForExit($seconds * 1000)) {
            $exitCode = $process.ExitCode
            if ($null -eq $exitCode) { throw "Child exited without an observed exit code" }
            "$role`t$package`texited`t$($process.Id)`t$exitCode"
            return
        }
        $process.Refresh()
        "$role`t$package`ttimeout`t$($process.Id)`t$($process.MainWindowHandle.ToInt64())"
        & taskkill.exe /pid $process.Id /t /f 2>&1 | Out-Null
    } catch {
        "$role`t$package`tlaunch_error`t$($_.Exception.Message.Replace("`t", ' '))"
    } finally {
        $process.Dispose()
    }
}

"role`tpackage`toutcome`tpid_or_error`texit_code_or_window_handle"
foreach ($package in @('firefox32', 'firefox64')) {
    $profile = Join-Path $env:TEMP ("$package-baseline-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $profile | Out-Null
    Observe-Program 'payload' $package 'core\firefox.exe' "-no-remote -profile `"$profile`" about:blank" 35
    Observe-InstallState $package 'before'
    Observe-Program 'inner-installer' $package 'setup.exe' '/S' 45
    Observe-InstallState $package 'after'
}
