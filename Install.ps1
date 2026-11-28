#requires -Version 5.1
[CmdletBinding()]
param([string]$PythonExe, [string]$InstallDirectory = (Join-Path $env:LOCALAPPDATA 'SevenRescue'))
$ErrorActionPreference = 'Stop'
if (!$PythonExe) {
    $launcher = Get-Command py.exe -ErrorAction SilentlyContinue
    if ($launcher) { $PythonExe = & $launcher.Source -3.14 -c 'import sys; print(sys.executable)' }
    if (!$PythonExe) { $PythonExe = (Get-Command python.exe).Source }
}
& $PythonExe -c 'import sys, tkinter, lzma; sys.exit(0 if sys.version_info >= (3,14) else 1)'
if ($LASTEXITCODE -ne 0) { throw 'Python 3.14+ with tkinter and lzma is required.' }
$pythonPath = (& $PythonExe -c 'import sys; print(sys.executable)').Trim()
$pythonwPath = Join-Path (Split-Path $pythonPath) 'pythonw.exe'
if (!(Test-Path -LiteralPath $pythonwPath)) { throw 'The Windows GUI interpreter pythonw.exe is required.' }
$decoder = Get-Command 7z.exe -ErrorAction SilentlyContinue
if (!$decoder) { throw 'Add the official 7-Zip installation directory to PATH first.' }
if (Test-Path -LiteralPath $InstallDirectory) { throw 'Choose a new installation directory or move the previous install aside.' }
$desktop = [Environment]::GetFolderPath('DesktopDirectory')
$shell = New-Object -ComObject WScript.Shell
$shortcut = Join-Path $desktop 'SevenRescue.lnk'
if (Test-Path -LiteralPath $shortcut) { throw 'Desktop shortcut SevenRescue already exists. Move or rename it first.' }
New-Item -ItemType Directory -Path $InstallDirectory | Out-Null
foreach ($name in @('sevenrescue.py','rescue','docs','Install.ps1','LICENSE','README.md','RESEARCH.md','VALIDATION.md','tests')) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $name) -Destination $InstallDirectory -Recurse
}
$scriptPath = Join-Path $InstallDirectory 'sevenrescue.py'
$link = $shell.CreateShortcut($shortcut)
$link.TargetPath = $pythonwPath
$link.Arguments = ('"{0}" --gui --seven-zip "{1}"' -f $scriptPath,$decoder.Source)
$link.WorkingDirectory = $InstallDirectory
$link.Description = 'Open SevenRescue or drop an archive here'
$link.Save()
Write-Host "Installed to $InstallDirectory"
Write-Host "Double-click the SevenRescue desktop shortcut, or drop one archive onto it."
Write-Host ('CLI: & "{0}" "{1}" --help' -f $pythonPath,$scriptPath)
