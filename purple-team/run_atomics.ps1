<#
.SYNOPSIS
  Runs Atomic Red Team tests on the Windows lab VM and records UTC start/end times.
.NOTES
  LAB ONLY. Install first:
    IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing); Install-AtomicRedTeam -getAtomics
  Defender may block some atomics: add an exclusion for C:\AtomicRedTeam in the lab VM only.
  Copy the resulting atomic_runs.json to purple-team/results/ on the host.
#>
param(
  [string]$Config = ".\atomics.json",
  [string]$Out = ".\atomic_runs.json"
)

Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
$cfg = Get-Content $Config -Raw | ConvertFrom-Json
$results = @()

foreach ($run in $cfg.runs) {
  $t = $run.technique
  Write-Host "`n=== $t ===" -ForegroundColor Cyan
  Invoke-AtomicTest $t -ShowDetailsBrief
  $answer = Read-Host "Run $t tests $($run.test_numbers -join ',') ? (y/n)"
  if ($answer -ne 'y') { continue }

  $start = (Get-Date).ToUniversalTime().ToString("o")
  Invoke-AtomicTest $t -TestNumbers $run.test_numbers -GetPrereqs
  Invoke-AtomicTest $t -TestNumbers $run.test_numbers
  Start-Sleep -Seconds 5
  $end = (Get-Date).ToUniversalTime().ToString("o")
  Invoke-AtomicTest $t -TestNumbers $run.test_numbers -Cleanup

  $results += [pscustomobject]@{ technique = $t; start = $start; end = $end }
}

$results | ConvertTo-Json | Set-Content $Out
Write-Host "`nSaved $Out" -ForegroundColor Green
