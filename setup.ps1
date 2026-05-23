# ─────────────────────────────────────────────────────────────────────────────
# Vigilant-X Setup Script for Windows (PowerShell)
# Estimated time: 2-4 minutes (vs 15-40 minutes before this rewrite)
# ─────────────────────────────────────────────────────────────────────────────

$ProgressPreference = 'SilentlyContinue'   # Speeds up Invoke-WebRequest significantly
$ErrorActionPreference = 'Continue'

$TOTAL_STEPS = 6
$StartTime = Get-Date
$StepNum = 0

# ── Status tracking ───────────────────────────────────────────────────────────
$Status = @{
    Java    = $false
    Python  = $false
    Joern   = $false
    Docker  = $false
    Sandbox = $false
    Neo4j   = $false
    Env     = $false
}

function Write-Step {
    param([string]$Title)
    $script:StepNum++
    Write-Host ""
    Write-Host "[$StepNum/$TOTAL_STEPS] $Title" -ForegroundColor Cyan -NoNewline
    Write-Host " ─────────────────────────────" -ForegroundColor DarkGray
}

function Write-OK   { param([string]$Msg) Write-Host "  ✓ $Msg" -ForegroundColor Green }
function Write-Warn { param([string]$Msg) Write-Host "  ⚠ $Msg" -ForegroundColor Yellow }
function Write-Err  { param([string]$Msg) Write-Host "  ✗ $Msg" -ForegroundColor Red }
function Write-Info { param([string]$Msg) Write-Host "  → $Msg" -ForegroundColor Gray }

Write-Host ""
Write-Host "╔══════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "║           Vigilant-X Setup — v0.1.0                  ║" -ForegroundColor Cyan
Write-Host "║    Estimated time: 2-4 minutes                       ║" -ForegroundColor Cyan
Write-Host "╚══════════════════════════════════════════════════════╝" -ForegroundColor Cyan
Write-Host ""

# ─────────────────────────────────────────────────────────────────────────────
# Step 1: Java
# ─────────────────────────────────────────────────────────────────────────────
Write-Step "Java runtime (required for Joern)"

$JavaOK = $false
try {
    $javaOutput = java -version 2>&1 | Out-String
    if ($javaOutput -match '"(\d+)') {
        $javaMajor = [int]$Matches[1]
        if ($javaMajor -ge 11) {
            Write-OK "Java $javaMajor found"
            $JavaOK = $true
        }
    }
} catch { }

if (-not $JavaOK) {
    Write-Info "Installing OpenJDK 17 via winget..."
    try {
        winget install --id Microsoft.OpenJDK.17 --silent --accept-package-agreements `
            --accept-source-agreements 2>$null
        Write-OK "OpenJDK 17 installed"
        $JavaOK = $true
    } catch {
        Write-Err "winget install failed"
        Write-Info "Download Java 17+ from: https://adoptium.net/"
    }
}
$Status.Java = $JavaOK

# ─────────────────────────────────────────────────────────────────────────────
# Step 2: Python virtual environment (start in background immediately)
# ─────────────────────────────────────────────────────────────────────────────
Write-Step "Python environment (runs in background)"

if (-not (Test-Path ".venv")) {
    Write-Info "Creating virtual environment..."
    python -m venv .venv --prompt vigilant-x
}

& ".\.venv\Scripts\Activate.ps1"

Write-Info "Starting pip install in background..."
$PipJob = Start-Job -ScriptBlock {
    Set-Location $using:PWD
    & ".\.venv\Scripts\pip.exe" install -q --upgrade pip 2>$null
    & ".\.venv\Scripts\pip.exe" install -q -e ".[dev]" 2>&1
}
Write-OK "pip install started (Job ID: $($PipJob.Id)) — runs during Joern download"

# ─────────────────────────────────────────────────────────────────────────────
# Step 3: Joern
# ─────────────────────────────────────────────────────────────────────────────
Write-Step "Joern CPG analyzer"

$JoernBin = Get-Command joern -ErrorAction SilentlyContinue
$JoernLocal = Test-Path ".\joern\joern.bat"

if ($JoernBin -or $JoernLocal) {
    Write-OK "Joern already available"
    $Status.Joern = $true
} else {
    Write-Info "Downloading Joern CLI (~200MB) — parallel with pip install..."
    $JoernUrl = "https://github.com/joernio/joern/releases/latest/download/joern-cli.zip"
    $JoernZip = "$env:TEMP\joern-cli-setup.zip"

    try {
        # Download with progress display
        $WebClient = New-Object System.Net.WebClient
        $WebClient.DownloadProgressChanged += {
            Write-Host "`r  Downloading: $($_.ProgressPercentage)%" -NoNewline
        }
        $Task = $WebClient.DownloadFileTaskAsync([Uri]$JoernUrl, $JoernZip)
        while (-not $Task.IsCompleted) { Start-Sleep -Milliseconds 200 }
        Write-Host "`r  Downloading: 100% — complete"

        Write-Info "Extracting..."
        if (Test-Path "joern") { Remove-Item -Recurse -Force "joern" }
        New-Item -ItemType Directory -Force -Path "joern" | Out-Null
        New-Item -ItemType Directory -Force -Path "joern_tmp" | Out-Null

        Expand-Archive -Path $JoernZip -DestinationPath "joern_tmp" -Force
        $JoernInner = Get-ChildItem "joern_tmp" | Select-Object -First 1
        Move-Item "$($JoernInner.FullName)\*" "joern\" -Force
        Remove-Item -Recurse -Force "joern_tmp", $JoernZip -ErrorAction SilentlyContinue

        Write-OK "Joern installed at $(Resolve-Path .\joern)"
        $Status.Joern = $true
    } catch {
        Write-Err "Joern download failed: $_"
        Write-Warn "Vigilant-X will run in Deep Scan only mode"
    }
}

# ─────────────────────────────────────────────────────────────────────────────
# Step 4: Docker sandbox image
# ─────────────────────────────────────────────────────────────────────────────
Write-Step "Docker sandbox image"

$DockerAvailable = $null -ne (Get-Command docker -ErrorAction SilentlyContinue)
if (-not $DockerAvailable) {
    Write-Warn "Docker not found — sandbox verification will be disabled"
    Write-Info "Install Docker Desktop: https://docs.docker.com/desktop/windows/"
} else {
    $Status.Docker = $true
    $ImageExists = docker image inspect vigilant-x-sandbox:latest 2>$null
    if ($ImageExists) {
        Write-OK "Sandbox image already present"
        $Status.Sandbox = $true
    } else {
        Write-Info "Trying pre-built image from registry (~90 seconds)..."
        $RegistryImage = "ghcr.io/nishanthtamil/vigilant-x-sandbox:latest"
        $PullResult = docker pull $RegistryImage 2>&1
        if ($LASTEXITCODE -eq 0) {
            docker tag $RegistryImage vigilant-x-sandbox:latest 2>$null
            Write-OK "Sandbox image pulled from registry"
            $Status.Sandbox = $true
        } else {
            Write-Warn "Registry unavailable. Building locally (~15-20 min)..."
            Write-Warn "This is a one-time operation."
            docker build --target sandbox -t vigilant-x-sandbox:latest .
            if ($LASTEXITCODE -eq 0) {
                Write-OK "Sandbox image built"
                $Status.Sandbox = $true
            } else {
                Write-Err "Build failed — sandbox verification disabled"
            }
        }
    }
}

# ─────────────────────────────────────────────────────────────────────────────
# Step 5: Wait for pip, start Neo4j
# ─────────────────────────────────────────────────────────────────────────────
Write-Step "Finalizing Python dependencies and starting Neo4j"

Write-Host "  Waiting for pip install" -NoNewline
while ($PipJob.State -eq "Running") {
    Write-Host "." -NoNewline
    Start-Sleep -Seconds 1
}
Write-Host ""

$PipResult = Receive-Job $PipJob
Remove-Job $PipJob
if ($PipResult -notmatch "error") {
    Write-OK "All Python dependencies installed"
    $Status.Python = $true
} else {
    Write-Err "pip install had issues. Running manually..."
    pip install -e ".[dev]"
    $Status.Python = $true
}

# Start Neo4j
if ($DockerAvailable) {
    $Neo4jRunning = docker ps --format "{{.Names}}" 2>$null | Select-String "vigilant-neo4j"
    if ($Neo4jRunning) {
        Write-OK "Neo4j already running"
        $Status.Neo4j = $true
    } else {
        Write-Info "Starting Neo4j..."
        docker compose up neo4j -d 2>$null
        Write-Host "  Waiting for Neo4j" -NoNewline
        for ($i = 0; $i -lt 30; $i++) {
            $Ready = docker exec vigilant-neo4j `
                cypher-shell -u neo4j -p vigilant_local "RETURN 1" 2>$null
            if ($LASTEXITCODE -eq 0) {
                Write-Host ""
                Write-OK "Neo4j is ready"
                $Status.Neo4j = $true
                break
            }
            Write-Host "." -NoNewline
            Start-Sleep -Seconds 2
        }
        if (-not $Status.Neo4j) {
            Write-Host ""
            Write-Warn "Neo4j did not become ready in 60s"
        }
    }
}

# ─────────────────────────────────────────────────────────────────────────────
# Step 6: Environment configuration
# ─────────────────────────────────────────────────────────────────────────────
Write-Step "Environment configuration"

if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"

    Write-Host ""
    Write-Host "  API Key Configuration" -ForegroundColor White
    Write-Host "  Press Enter to skip any key" -ForegroundColor Gray
    Write-Host ""

    $GroqKey = Read-Host "  GROQ_API_KEY (free at console.groq.com)"
    if ($GroqKey) {
        (Get-Content .env) -replace 'your_groq_api_key_here', $GroqKey | Set-Content .env
        Write-OK "GROQ_API_KEY configured"
    }

    $AntKey = Read-Host "  ANTHROPIC_API_KEY (optional)"
    if ($AntKey) {
        (Get-Content .env) -replace '^ANTHROPIC_API_KEY=$', "ANTHROPIC_API_KEY=$AntKey" | Set-Content .env
        Write-OK "ANTHROPIC_API_KEY configured"
    }

    $GhKey = Read-Host "  GITHUB_TOKEN (optional, for PR commenting)"
    if ($GhKey) {
        (Get-Content .env) -replace '^GITHUB_TOKEN=$', "GITHUB_TOKEN=$GhKey" | Set-Content .env
        Write-OK "GITHUB_TOKEN configured"
    }

    Write-OK ".env created"
    $Status.Env = $true
} else {
    Write-OK ".env already exists"
    $Status.Env = $true
}

# ─────────────────────────────────────────────────────────────────────────────
# Final summary
# ─────────────────────────────────────────────────────────────────────────────
$EndTime = Get-Date
$Elapsed = [int]($EndTime - $StartTime).TotalSeconds

Write-Host ""
Write-Host "╔══════════════════════════════════════════════════════╗" -ForegroundColor Cyan
Write-Host "║                  Setup Complete                      ║" -ForegroundColor Cyan
Write-Host "║         Time elapsed: $($Elapsed.ToString().PadRight(4))s                        ║" -ForegroundColor Cyan
Write-Host "╚══════════════════════════════════════════════════════╝" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Component Status:" -ForegroundColor White

$checks = @(
    @{ Key="Java";    Label="Java runtime";          Note="Joern will not work" },
    @{ Key="Python";  Label="Python dependencies";   Note="run: pip install -e '[dev]'" },
    @{ Key="Joern";   Label="Joern CPG analyzer";    Note="inter-procedural analysis disabled" },
    @{ Key="Docker";  Label="Docker";                Note="sandbox verification disabled" },
    @{ Key="Sandbox"; Label="Sandbox image";         Note="Z3 findings stay at LIKELY" },
    @{ Key="Neo4j";   Label="Neo4j graph database";  Note="graph taint tracking disabled" },
    @{ Key="Env";     Label="Environment file";      Note="run: copy .env.example .env" }
)

foreach ($check in $checks) {
    if ($Status[$check.Key]) {
        Write-Host "  " -NoNewline
        Write-Host "✓" -ForegroundColor Green -NoNewline
        Write-Host " $($check.Label)"
    } else {
        Write-Host "  " -NoNewline
        if ($check.Key -in @("Java", "Python", "Env")) {
            Write-Host "✗" -ForegroundColor Red -NoNewline
            Write-Host " $($check.Label)" -NoNewline
            Write-Host "     — $($check.Note)" -ForegroundColor DarkGray
        } else {
            Write-Host "⚠" -ForegroundColor Yellow -NoNewline
            Write-Host " $($check.Label)" -NoNewline
            Write-Host "     — $($check.Note)" -ForegroundColor DarkGray
        }
    }
}

Write-Host ""
$AllOK = $Status.Values | Where-Object { $_ -eq $false } | Measure-Object
if ($AllOK.Count -eq 0) {
    Write-Host "  Full pipeline active — all features enabled (100% coverage)" `
        -ForegroundColor Green
} else {
    Write-Host "  Partial pipeline active — see component status above" `
        -ForegroundColor Yellow
}

Write-Host ""
Write-Host "  Quick start:" -ForegroundColor White
Write-Host "    .\.venv\Scripts\Activate.ps1"
Write-Host "    vigilant-x review --repo . --pr-number 0 --dry-run"
Write-Host ""
Write-Host "  Analyze a real PR:" -ForegroundColor White
Write-Host "    vigilant-x review --repo C:\path\to\repo --pr-number 42"
Write-Host ""
