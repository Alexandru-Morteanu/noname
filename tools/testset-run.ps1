<#
.SYNOPSIS
  Hour-20 Test Set run on the Windows BACKUP laptop (D6). PowerShell mirror of
  tools/testset-run.sh, so if Vlad's Linux laptop fails the run moves here and
  the deterministic output is identical.

.DESCRIPTION
  Does exactly what the bash version does, and nothing more:
    1. fresh clone of REF (default 'rc') into $HOME\testset-run-<time>\clone
       (never the working copy you edit)
    2. inventory (if the command exists in that commit)
    3. export twice and compare the two runs byte for byte (determinism)
    4. sanity checks on the CSVs (tools\check_results.py)
    5. writes RUN.txt with the commit, the exact command and the SHA-256 of both files
  It never uploads, never tags and never edits a CSV: those stay human (PLAN.md 15.1, steps 7-8).

.PARAMETER TestsetDir
  Folder with the extracted Test Set scan files.

.PARAMETER Ref
  The git tag/commit to run. Default: rc.

.EXAMPLE
  .\tools\testset-run.ps1 C:\testset
  .\tools\testset-run.ps1 C:\testset rc
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$TestsetDir,
    [string]$Ref = "rc"
)

$ErrorActionPreference = "Stop"

# python or py (the Microsoft Store stub is avoided by preferring 'py' when present)
$PY = if (Get-Command py -ErrorAction SilentlyContinue) { "py" } else { "python" }

if (-not (Test-Path -PathType Container $TestsetDir)) {
    Write-Error "usage: .\tools\testset-run.ps1 <TESTSET_DIR> [REF]   -- '$TestsetDir' is not a folder"
    exit 2
}
$Testset = (Resolve-Path $TestsetDir).Path
$Repo = (git -C $PSScriptRoot rev-parse --show-toplevel).Trim()
$Work = Join-Path $HOME ("testset-run-" + (Get-Date -Format "yyyyMMdd-HHmmss"))

function Assert-Identical($a, $b, $label) {
    $ha = (Get-FileHash -Algorithm SHA256 $a).Hash
    $hb = (Get-FileHash -Algorithm SHA256 $b).Hash
    if ($ha -ne $hb) { Write-Error "DETERMINISM FAILED: $label differs between the two runs" ; exit 1 }
}

Write-Host "== 1. fresh clone of $Ref"
try { git -C $Repo fetch -q --tags origin } catch { Write-Host "WARNING: could not fetch from origin - using local refs" }
$Sha = (git -C $Repo rev-parse --verify "$Ref^{commit}").Trim()
New-Item -ItemType Directory -Force -Path $Work | Out-Null
git clone -q $Repo "$Work\clone"
git -C "$Work\clone" checkout -q $Sha
$Pkg = "$Work\clone\netcheck"
Write-Host "   commit $Sha in $Work\clone"

Write-Host "== 2. inventory"
& $PY -m netcheck inventory --help *> $null
if ($LASTEXITCODE -eq 0) {
    Push-Location $Pkg
    & $PY -m netcheck inventory $Testset | Tee-Object -FilePath "$Work\inventory.txt"
    Pop-Location
} else {
    Write-Host "   (no inventory command in this commit - skipped)"
}

Write-Host "== 3. export, twice"
Push-Location $Pkg
$Cmd = "$PY -m netcheck export `"$Testset`" -o `"$Work\results`""
& $PY -m netcheck export $Testset -o "$Work\results"
& $PY -m netcheck export $Testset -o "$Work\results-again" | Out-Null
Pop-Location
Assert-Identical "$Work\results\findings.csv" "$Work\results-again\findings.csv" "findings.csv"
Assert-Identical "$Work\results\scores.csv"   "$Work\results-again\scores.csv"   "scores.csv"
Write-Host "   two runs are byte-identical"

Write-Host "== 4. sanity checks"
& $PY -I "$Work\clone\tools\check_results.py" "$Work\results" $Testset --code $Pkg
if ($LASTEXITCODE -ne 0) { Write-Error "check_results.py reported PROBLEM(S) - look before uploading" ; exit 1 }

# RUN.txt: commit, exact command, SHA-256 of both files (LF-terminated, no BOM)
$fHash = (Get-FileHash -Algorithm SHA256 "$Work\results\findings.csv").Hash.ToLower()
$sHash = (Get-FileHash -Algorithm SHA256 "$Work\results\scores.csv").Hash.ToLower()
$runLines = @(
    "commit:  $Sha ($Ref)",
    "testset: $Testset",
    "command: (cd $Pkg; $Cmd)",
    "$fHash  findings.csv",
    "$sHash  scores.csv"
)
[System.IO.File]::WriteAllText("$Work\RUN.txt", ($runLines -join "`n") + "`n")

Write-Host ""
Write-Host "== DONE. Upload these two files and a UI screenshot:"
Write-Host "   $Work\results\findings.csv"
Write-Host "   $Work\results\scores.csv"
Write-Host "   Record: $Work\RUN.txt"
Write-Host "   Then tag 'final' on $Sha (PLAN.md 15.1 step 8) and keep the results for the re-run check:"
Write-Host "   Copy-Item -Recurse $Work\results $HOME\testset-results"
