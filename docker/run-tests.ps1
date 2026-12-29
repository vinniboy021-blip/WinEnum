#!/usr/bin/env pwsh
# WinEnum Test Runner -- roda syntax check, PSScriptAnalyzer e Pester em Linux/PowerShell Core

$ErrorActionPreference = 'Continue'
$script:exitCode = 0

function Write-Banner([string]$Title) {
    Write-Host ""
    Write-Host ("=" * 60) -ForegroundColor Cyan
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host ("=" * 60) -ForegroundColor Cyan
}

# 1. Syntax check
Write-Banner "SYNTAX CHECK"
$errors = $null
$tokens = $null
[System.Management.Automation.Language.Parser]::ParseFile(
    "/winenum/WinEnum.ps1",
    [ref]$tokens,
    [ref]$errors
)
if ($errors.Count -gt 0) {
    Write-Host "[FAIL] $($errors.Count) parse error(s):" -ForegroundColor Red
    foreach ($e in $errors) { Write-Host "  Line $($e.Extent.StartLineNumber): $($e.Message)" -ForegroundColor Red }
    $script:exitCode = 1
} else {
    Write-Host "[PASS] Syntax OK ($($tokens.Count) tokens)" -ForegroundColor Green
}

# 2. PSScriptAnalyzer
Write-Banner "PSSCRIPTANALYZER LINT"
$excludeRules = @(
    'PSAvoidUsingWriteHost',
    'PSAvoidUsingConvertToSecureStringWithPlainText',
    'PSAvoidUsingPlainTextForPassword',
    'PSUseShouldProcessForStateChangingFunctions',
    'PSAvoidUsingWMICmdlet',
    'PSAvoidUsingCmdletAliases',
    'PSAvoidUsingPositionalParameters'
)
$results = Invoke-ScriptAnalyzer -Path /winenum/WinEnum.ps1 -Severity Error,Warning -ExcludeRule $excludeRules
if ($results) {
    Write-Host "[WARN] $($results.Count) issue(s):" -ForegroundColor Yellow
    $results | ForEach-Object {
        Write-Host "  Line $($_.Line): [$($_.Severity)] $($_.RuleName) - $($_.Message)" -ForegroundColor Yellow
    }
} else {
    Write-Host "[PASS] No issues found" -ForegroundColor Green
}

# 3. Parameter validation
Write-Banner "PARAMETER VALIDATION"
$ast = [System.Management.Automation.Language.Parser]::ParseFile("/winenum/WinEnum.ps1", [ref]$null, [ref]$null)
$paramBlock = $ast.FindAll({ $args[0] -is [System.Management.Automation.Language.ParamBlockAst] }, $true) | Select-Object -First 1
$expected = @('OutputDir','Sections','Quick','NoDump','LiveOutput','Format','TimeoutSec','Redact','AutoCleanMin')
$paramNames = $paramBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }
$missing = $expected | Where-Object { $_ -notin $paramNames }
if ($missing) {
    Write-Host "[FAIL] Missing params: $($missing -join ', ')" -ForegroundColor Red
    $script:exitCode = 1
} else {
    Write-Host "[PASS] All $($expected.Count) parameters present: $($paramNames -join ', ')" -ForegroundColor Green
}

# 4. Comment-based help check
Write-Banner "GET-HELP VALIDATION"
$helpContent = $ast.GetHelpContent()
if ($helpContent) {
    $synLen = if ($helpContent.Synopsis) { $helpContent.Synopsis.Length } else { 0 }
    $exCount = if ($helpContent.Examples) { $helpContent.Examples.Count } else { 0 }
    Write-Host "[PASS] Synopsis: $($synLen) chars, Examples: $exCount" -ForegroundColor Green
} else {
    Write-Host "[WARN] No comment-based help found" -ForegroundColor Yellow
}

# 5. ASCII-only check
Write-Banner "ASCII-ONLY CHECK"
$bytes = [System.IO.File]::ReadAllBytes("/winenum/WinEnum.ps1")
$nonAscii = @()
for ($i = 0; $i -lt $bytes.Length; $i++) {
    if ($bytes[$i] -gt 127) {
        $lineNum = 1
        for ($j = 0; $j -lt $i; $j++) { if ($bytes[$j] -eq 10) { $lineNum++ } }
        $nonAscii += "Line $lineNum : byte 0x$($bytes[$i].ToString('X2'))"
    }
}
if ($nonAscii.Count -gt 0) {
    Write-Host "[FAIL] $($nonAscii.Count) non-ASCII byte(s):" -ForegroundColor Red
    $nonAscii | Select-Object -First 10 | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }
    $script:exitCode = 1
} else {
    Write-Host "[PASS] 100% ASCII ($($bytes.Length) bytes)" -ForegroundColor Green
}

# 6. Pester unit tests
Write-Banner "PESTER UNIT TESTS"
if (Test-Path /winenum/tests) {
    $cfg = New-PesterConfiguration
    $cfg.Run.Path = '/winenum/tests'
    $cfg.Output.Verbosity = 'Detailed'
    $cfg.Run.Exit = $false
    $pesterResult = Invoke-Pester -Configuration $cfg -PassThru
    if ($pesterResult.FailedCount -gt 0) {
        Write-Host "[FAIL] $($pesterResult.FailedCount)/$($pesterResult.TotalCount) tests failed" -ForegroundColor Red
        $script:exitCode = 1
    } else {
        Write-Host "[PASS] $($pesterResult.PassedCount)/$($pesterResult.TotalCount) tests passed" -ForegroundColor Green
    }
} else {
    Write-Host "[SKIP] No tests directory found" -ForegroundColor Yellow
}

# 7. Stats
Write-Banner "SCRIPT STATS"
$content = Get-Content /winenum/WinEnum.ps1
$lines = $content.Count
$sections = ($content | Select-String 'Try-Sec ').Count
$findings = ($content | Select-String 'Add-Finding ').Count
$functions = ($content | Select-String '^function ').Count
$size = [math]::Round((Get-Item /winenum/WinEnum.ps1).Length / 1KB, 1)
Write-Host "  Lines      : $lines"
Write-Host "  Sections   : $sections"
Write-Host "  Findings   : $findings"
Write-Host "  Functions  : $functions"
Write-Host "  Size       : ${size} KB"

Write-Host ""
Write-Host ("=" * 60) -ForegroundColor $(if ($script:exitCode -eq 0) { 'Green' } else { 'Red' })
if ($script:exitCode -eq 0) {
    Write-Host "  ALL CHECKS PASSED" -ForegroundColor Green
} else {
    Write-Host "  SOME CHECKS FAILED" -ForegroundColor Red
}
Write-Host ("=" * 60) -ForegroundColor $(if ($script:exitCode -eq 0) { 'Green' } else { 'Red' })

exit $script:exitCode
