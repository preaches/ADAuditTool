# Build ADSentinel on a Windows build machine (never on the DC). The runtime needs no
# third-party packages. Offline build: on a connected machine run once
#     pip download pyinstaller -d wheelhouse
# then copy this folder + wheelhouse to the build machine.
#
# Output:
#   dist\ADSentinel.exe      windowed app (no console window), with the logo as icon
#   dist\ADSentinel-cli.exe  console build of the same code, for scripts and scheduled scans
$ErrorActionPreference = "Stop"
python -m unittest discover -s tests -t .
if ($LASTEXITCODE -ne 0) { throw "Tests failed" }
if (Test-Path wheelhouse) { pip install --no-index --find-links wheelhouse pyinstaller } else { pip install pyinstaller }
$common = @("--onefile", "--noconfirm", "--clean", "--paths", ".", "--exclude-module", "unittest",
            "--icon", "assets\ADSentinel.ico", "--version-file", "assets\version.txt",
            "--collect-submodules", "adsentinel")
python -m PyInstaller @common --windowed --name ADSentinel adsentinel_exe.py
if ($LASTEXITCODE -ne 0) { throw "PyInstaller (window) failed" }
python -m PyInstaller @common --console --name ADSentinel-cli adsentinel_exe.py
if ($LASTEXITCODE -ne 0) { throw "PyInstaller (cli) failed" }
Get-FileHash dist\ADSentinel.exe, dist\ADSentinel-cli.exe -Algorithm SHA256 | Format-List
# Smoke test: the CLI must start and list every check before you copy anything anywhere.
$listed = & dist\ADSentinel-cli.exe list-checks
if ($LASTEXITCODE -ne 0) { throw "ADSentinel-cli.exe does not start" }
$expected = (python -c "from adsentinel.checks.base import all_checks; print(len(all_checks()))")
if (@($listed).Count -ne [int]$expected) { throw "exe lists $(@($listed).Count) checks, expected $expected" }
Write-Host "Smoke test passed: exe lists all $expected checks."
$p = Start-Process dist\ADSentinel.exe -ArgumentList "ui", "--selftest" -Wait -PassThru
if ($p.ExitCode -ne 0) { throw "The window cannot start (ui --selftest failed)" }
Write-Host "Window self-test passed. Copy dist\ADSentinel.exe (and -cli if you script scans) to the DC."
