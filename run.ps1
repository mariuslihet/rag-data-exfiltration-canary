param([Parameter(ValueFromRemainingArguments=$true)][string[]]$AppArgs)
$ErrorActionPreference = 'Stop'
$settingsPath = Join-Path $PSScriptRoot 'local-settings.json'
$pythonPath = 'python'
if (Test-Path -LiteralPath $settingsPath) {
    $settings = Get-Content -LiteralPath $settingsPath -Raw | ConvertFrom-Json
    if ($settings.python) { $pythonPath = $settings.python }
}
& $pythonPath (Join-Path $PSScriptRoot 'launch.py') @AppArgs
exit $LASTEXITCODE
