<#
.SYNOPSIS
  Windows installer for holt CLI & holt-mcp (PowerShell 5.1+ / 7+).
.EXAMPLE
  irm https://raw.githubusercontent.com/Fracital/holt/main/install.ps1 | iex
#>
param(
  [string]$HomeDir = $(if ($env:HOLT_HOME) { $env:HOLT_HOME } else { Join-Path $HOME ".holt" }),
  [string]$BinDir = $(if ($env:HOLT_BIN_DIR) { $env:HOLT_BIN_DIR } else { "" }),
  [string]$Repo = $(if ($env:HOLT_REPO_SLUG) { $env:HOLT_REPO_SLUG } else { "Fracital/holt" }),
  [string]$Branch = $(if ($env:HOLT_BRANCH) { $env:HOLT_BRANCH } else { "main" }),
  [string]$Source = "",
  [switch]$NoPath,
  [switch]$NoCompletions
)

$ErrorActionPreference = "Stop"

if ($PSVersionTable.PSEdition -eq "Desktop") {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}

if (-not $BinDir) {
  $BinDir = Join-Path $HomeDir "bin"
}
if ($env:HOLT_NO_MODIFY_PATH -eq "1") {
  $NoPath = $true
}
if ($env:HOLT_NO_COMPLETIONS -eq "1") {
  $NoCompletions = $true
}

function Test-NodeUsable([string]$Candidate) {
  if (-not $Candidate -or -not (Test-Path -LiteralPath $Candidate)) {
    return $false
  }
  $ver = (& $Candidate -p "parseInt(process.versions.node.split('.')[0], 10)" 2>$null)
  if ($LASTEXITCODE -ne 0) {
    return $false
  }
  $parsed = 0
  if ([int]::TryParse(([string]$ver).Trim(), [ref]$parsed)) {
    return $parsed -ge 20
  }
  return $false
}

function Find-NodeBinary {
  if ($env:HOLT_NODE_BIN -and (Test-NodeUsable $env:HOLT_NODE_BIN)) {
    return $env:HOLT_NODE_BIN
  }
  $cmd = Get-Command node -ErrorAction SilentlyContinue
  if ($cmd -and (Test-NodeUsable $cmd.Source)) {
    return $cmd.Source
  }
  throw "Node.js >= 20 is required. Install it via 'winget install OpenJS.NodeJS.LTS' and re-run."
}

function Normalize-PathEntry([string]$Entry) {
  $trimmed = $Entry.Trim()
  if (-not $trimmed) { return "" }
  $expanded = [Environment]::ExpandEnvironmentVariables($trimmed)
  try {
    return [System.IO.Path]::GetFullPath($expanded).TrimEnd("\", "/")
  } catch {
    return $expanded.TrimEnd("\", "/")
  }
}

$NodeBin = Find-NodeBinary
$RawBase = if ($env:HOLT_GITHUB_RAW) { $env:HOLT_GITHUB_RAW.TrimEnd("/") } else { "https://raw.githubusercontent.com" }

$TempInstaller = $null
try {
  if ($Source -and (Test-Path -LiteralPath (Join-Path $Source "install.mjs"))) {
    $InstallerScript = Join-Path $Source "install.mjs"
  } else {
    $TempInstaller = Join-Path ([System.IO.Path]::GetTempPath()) ("holt-install-" + [System.Guid]::NewGuid().ToString("N") + ".mjs")
    Invoke-WebRequest -Uri "$RawBase/$Repo/$Branch/install.mjs" -OutFile $TempInstaller -UseBasicParsing -TimeoutSec 30
    $InstallerScript = $TempInstaller
  }

  $nodeArgs = @($InstallerScript, "--home", $HomeDir, "--bin-dir", $BinDir, "--repo", $Repo, "--branch", $Branch)
  if ($Source) { $nodeArgs += @("--source", $Source) }
  if ($NoPath) { $nodeArgs += "--no-path" }
  if ($NoCompletions) { $nodeArgs += "--no-completions" }

  $env:HOLT_NODE_BIN = $NodeBin
  & $NodeBin @nodeArgs
  if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
  }

  if (-not $NoPath) {
    $resolvedBin = Normalize-PathEntry $BinDir
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $parts = @()
    if ($userPath) {
      $parts = @($userPath -split ";" | Where-Object { $_ -and $_.Trim() -ne "" })
    }
    $alreadyInUserPath = $parts | Where-Object { (Normalize-PathEntry $_) -ieq $resolvedBin }
    if (-not $alreadyInUserPath) {
      $newUserPath = if ($parts.Count -gt 0) { ($parts + $resolvedBin) -join ";" } else { $resolvedBin }
      [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
      Write-Output "Added $resolvedBin to User PATH."
    }
    if (-not (($env:Path -split ";") | Where-Object { $_.Trim() -and ((Normalize-PathEntry $_) -ieq $resolvedBin) })) {
      $env:Path = "$resolvedBin;$env:Path"
    }
  }
} finally {
  if ($TempInstaller -and (Test-Path -LiteralPath $TempInstaller)) {
    Remove-Item -LiteralPath $TempInstaller -Force -ErrorAction SilentlyContinue
  }
}
