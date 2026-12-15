# Build ADSentinel.exe on a Windows machine. The runtime needs no third-party packages.
# Offline build: on a connected machine run once:  pip download pyinstaller -d wheelhouse
# then copy this folder + wheelhouse to the build machine.
$ErrorActionPreference = "Stop"
python -m unittest discover -s tests -t .
if ($LASTEXITCODE -ne 0) { throw "Tests failed" }
if (Test-Path wheelhouse) { pip install --no-index --find-links wheelhouse pyinstaller } else { pip install pyinstaller }
python -m PyInstaller --onefile --name ADSentinel --noconfirm --clean `
  --paths . --exclude-module unittest `
  --collect-submodules adsentinel adsentinel_exe.py
Get-FileHash dist\ADSentinel.exe -Algorithm SHA256 | Format-List
Write-Host "Built dist\ADSentinel.exe"
# Smoke test: the exe must start and run a check-only command before you copy it anywhere.
$listed = & dist\ADSentinel.exe list-checks
if ($LASTEXITCODE -ne 0) { throw "ADSentinel.exe does not start" }
$expected = (python -c "from adsentinel.checks.base import all_checks; print(len(all_checks()))")
if (@($listed).Count -ne [int]$expected) { throw "exe lists $(@($listed).Count) checks, expected $expected" }
Write-Host "Smoke test passed: exe lists all $expected checks."
& dist\ADSentinel.exe ui --selftest
if ($LASTEXITCODE -ne 0) { throw "The window cannot start (ui --selftest failed)" }
Write-Host "Window self-test passed."
