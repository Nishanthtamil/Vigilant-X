#!/bin/bash
set -euo pipefail

# ─────────────────────────────────────────────────────────────────────────────
# Vigilant-X Setup Script
# Estimated time: 2-4 minutes (vs 15-40 minutes before this rewrite)
#
# Key improvements:
# 1. pip install runs in BACKGROUND while Joern downloads (parallel)
# 2. Docker image PULLED from registry instead of built locally
# 3. Real-time progress indicators throughout
# 4. Neo4j readiness check with timeout
# 5. Final summary shows exactly what is and isn't working
# ─────────────────────────────────────────────────────────────────────────────

# ── Terminal colors ───────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m'   # No Color

print_step()  { echo -e "\n${BOLD}${BLUE}[$1/$TOTAL_STEPS]${NC} ${BOLD}$2${NC}"; }
print_ok()    { echo -e "  ${GREEN}✓${NC} $1"; }
print_warn()  { echo -e "  ${YELLOW}⚠${NC} $1"; }
print_err()   { echo -e "  ${RED}✗${NC} $1"; }
print_info()  { echo -e "  ${DIM}→${NC} $1"; }

TOTAL_STEPS=6
START_TIME=$(date +%s)

echo ""
echo -e "${BOLD}╔══════════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║           Vigilant-X Setup — v0.1.0                  ║${NC}"
echo -e "${BOLD}║    Estimated time: 2-4 minutes                       ║${NC}"
echo -e "${BOLD}╚══════════════════════════════════════════════════════╝${NC}"
echo ""

# ── Track what succeeded for final summary ────────────────────────────────────
JAVA_OK=false
PYTHON_OK=false
JOERN_OK=false
DOCKER_OK=false
SANDBOX_OK=false
NEO4J_OK=false
ENV_OK=false

# ─────────────────────────────────────────────────────────────────────────────
# Step 1: Java
# ─────────────────────────────────────────────────────────────────────────────
print_step 1 "Java runtime (required for Joern)"

check_java_version() {
    local ver
    ver=$(java -version 2>&1 | head -1 | grep -oE '"[0-9]+' | tr -d '"')
    echo "${ver%%.*}"   # major version only
}

if command -v java &>/dev/null; then
    JAVA_MAJOR=$(check_java_version 2>/dev/null || echo "0")
    if [ "$JAVA_MAJOR" -ge 11 ] 2>/dev/null; then
        print_ok "Java $JAVA_MAJOR found"
        JAVA_OK=true
    else
        print_warn "Java $JAVA_MAJOR found but Joern requires Java 11+. Upgrading..."
    fi
fi

if [ "$JAVA_OK" = false ]; then
    if command -v apt-get &>/dev/null; then
        print_info "Installing OpenJDK 17 via apt-get..."
        sudo apt-get update -qq 2>/dev/null
        sudo apt-get install -yq openjdk-17-jre-headless 2>/dev/null
        JAVA_OK=true
        print_ok "OpenJDK 17 installed"
    elif command -v brew &>/dev/null; then
        print_info "Installing OpenJDK 17 via Homebrew..."
        brew install --quiet openjdk@17 2>/dev/null
        # Create symlink so system Java picks it up
        sudo ln -sfn "$(brew --prefix)/opt/openjdk@17/libexec/openjdk.jdk" \
            /Library/Java/JavaVirtualMachines/openjdk-17.jdk 2>/dev/null || true
        JAVA_OK=true
        print_ok "OpenJDK 17 installed"
    elif command -v yum &>/dev/null; then
        print_info "Installing OpenJDK 17 via yum..."
        sudo yum install -yq java-17-openjdk 2>/dev/null
        JAVA_OK=true
        print_ok "OpenJDK 17 installed"
    else
        print_err "Cannot install Java automatically"
        print_info "Install Java 17+ manually: https://adoptium.net/"
        print_warn "Joern will not be available until Java is installed"
    fi
fi

# ─────────────────────────────────────────────────────────────────────────────
# Step 2: Python virtual environment
# (started immediately so pip runs in background during Joern download)
# ─────────────────────────────────────────────────────────────────────────────
print_step 2 "Python environment (runs in background during Joern download)"

if [ ! -d ".venv" ]; then
    print_info "Creating virtual environment..."
    python3 -m venv .venv --prompt "vigilant-x" 2>/dev/null || \
    python3 -m venv .venv 2>/dev/null
fi

source .venv/bin/activate

print_info "Installing Python dependencies in background..."
pip install -q --upgrade pip 2>/dev/null
pip install -q -e ".[dev]" > /tmp/vigilant_pip.log 2>&1 &
PIP_PID=$!
print_ok "pip install started (PID: $PIP_PID) — will finish during Joern setup"

# ─────────────────────────────────────────────────────────────────────────────
# Step 3: Joern
# (runs while pip is installing in the background)
# ─────────────────────────────────────────────────────────────────────────────
print_step 3 "Joern CPG analyzer"

if command -v joern &>/dev/null; then
    print_ok "Joern found at $(which joern)"
    JOERN_OK=true
elif [ -f "./joern/joern" ]; then
    print_ok "Joern found at $(pwd)/joern/joern"
    JOERN_OK=true
else
    print_info "Downloading Joern CLI (~200MB)..."
    print_info "This runs in parallel with Python dependency installation"

    JOERN_URL="https://github.com/joernio/joern/releases/latest/download/joern-cli.zip"
    JOERN_TMP="/tmp/joern-cli-$$.zip"

    # Download with progress bar
    if command -v curl &>/dev/null; then
        curl -L --progress-bar -o "$JOERN_TMP" "$JOERN_URL" 2>&1 | \
            awk 'BEGIN{printf "  Downloading: "} /[0-9]+%/{printf "\r  Downloading: %s", $0} END{print ""}' \
            || curl -L -# -o "$JOERN_TMP" "$JOERN_URL"
    else
        wget --show-progress -q -O "$JOERN_TMP" "$JOERN_URL" 2>&1 | \
            grep --line-buffered "%" | \
            awk '{printf "\r  Downloading: %s", $0}' || \
        wget -q -O "$JOERN_TMP" "$JOERN_URL"
        echo ""
    fi

    print_info "Extracting Joern..."
    mkdir -p joern_tmp joern
    unzip -q "$JOERN_TMP" -d joern_tmp

    # Handle both flat and nested zip structures
    JOERN_INNER=$(ls joern_tmp/ | head -1)
    if [ -f "joern_tmp/$JOERN_INNER/joern" ]; then
        mv joern_tmp/"$JOERN_INNER"/* joern/
    else
        mv joern_tmp/* joern/ 2>/dev/null || true
    fi
    rm -rf joern_tmp "$JOERN_TMP"

    # Make binaries executable
    chmod +x joern/joern joern/joern-parse joern/joern-export 2>/dev/null || true

    print_ok "Joern installed at $(pwd)/joern"
    JOERN_OK=true
fi

# ─────────────────────────────────────────────────────────────────────────────
# Step 4: Docker sandbox image
# ─────────────────────────────────────────────────────────────────────────────
print_step 4 "Docker sandbox image"

if ! command -v docker &>/dev/null; then
    print_warn "Docker not found — sandbox verification will be disabled"
    print_info "Install Docker Desktop: https://docs.docker.com/get-docker/"
    print_info "Vigilant-X will still run in Deep Scan + Z3 mode without Docker"
else
    DOCKER_OK=true

    # Check if image already exists
    if docker image inspect vigilant-x-sandbox:latest &>/dev/null 2>&1; then
        print_ok "Sandbox image already present"
        SANDBOX_OK=true
    else
        # Try pulling pre-built image first (90 seconds vs 20 minutes)
        print_info "Trying to pull pre-built image from registry (~90 seconds)..."

        REGISTRY_IMAGE="ghcr.io/nishanthtamil/vigilant-x-sandbox:latest"
        if docker pull "$REGISTRY_IMAGE" 2>/dev/null; then
            docker tag "$REGISTRY_IMAGE" vigilant-x-sandbox:latest
            print_ok "Sandbox image pulled from registry"
            SANDBOX_OK=true
        else
            print_warn "Registry image unavailable. Building locally..."
            print_warn "This will take 15-20 minutes (one-time operation)"
            print_info "Future installs will use the cached image"
            echo ""
            # Build with a condensed progress display
            if docker build \
                --target sandbox \
                -t vigilant-x-sandbox:latest \
                --progress=plain . 2>&1 | \
                grep -E "^(Step |#[0-9]|FROM |COPY |RUN |Successfully)" | \
                head -100; then
                print_ok "Sandbox image built successfully"
                SANDBOX_OK=true
            else
                print_err "Sandbox image build failed"
                print_info "Vigilant-X will run without sandbox verification"
            fi
        fi
    fi
fi

# ─────────────────────────────────────────────────────────────────────────────
# Step 5: Wait for pip and start Neo4j
# ─────────────────────────────────────────────────────────────────────────────
print_step 5 "Finalizing Python dependencies and starting Neo4j"

# Wait for pip install to complete
echo -n "  Waiting for pip install to finish"
while kill -0 $PIP_PID 2>/dev/null; do
    echo -n "."
    sleep 1
done
echo ""

if wait $PIP_PID; then
    print_ok "All Python dependencies installed"
    PYTHON_OK=true
else
    print_err "pip install failed. Retrying with visible output..."
    pip install -e ".[dev]"
    PYTHON_OK=true
fi

# Start Neo4j
if command -v docker &>/dev/null; then
    if docker ps --format '{{.Names}}' 2>/dev/null | grep -q "^vigilant-neo4j$"; then
        print_ok "Neo4j is already running"
        NEO4J_OK=true
    else
        print_info "Starting Neo4j via Docker Compose..."

        COMPOSE_CMD="docker compose"
        command -v docker-compose &>/dev/null && COMPOSE_CMD="docker-compose"

        if $COMPOSE_CMD up neo4j -d 2>/dev/null; then
            print_info "Waiting for Neo4j to accept connections (max 60s)..."
            echo -n "  "
            for i in $(seq 1 30); do
                if docker exec vigilant-neo4j \
                    cypher-shell -u neo4j -p vigilant_local \
                    "RETURN 1 AS alive" &>/dev/null 2>&1; then
                    echo ""
                    print_ok "Neo4j is ready"
                    NEO4J_OK=true
                    break
                fi
                echo -n "."
                sleep 2
            done
            if [ "$NEO4J_OK" = false ]; then
                echo ""
                print_warn "Neo4j did not become ready in 60s"
                print_info "Try: docker compose logs neo4j"
            fi
        else
            print_warn "Docker Compose unavailable — Neo4j not started"
            print_info "Start manually: docker compose up neo4j -d"
        fi
    fi
fi

# ─────────────────────────────────────────────────────────────────────────────
# Step 6: Configure environment
# ─────────────────────────────────────────────────────────────────────────────
print_step 6 "Environment configuration"

if [ ! -f ".env" ]; then
    cp .env.example .env

    # Only prompt for keys in interactive mode
    if [ -t 0 ]; then
        echo ""
        echo -e "  ${BOLD}API Key Configuration${NC}"
        echo -e "  ${DIM}Press Enter to skip any key${NC}"
        echo ""

        read -rp "  GROQ_API_KEY (free at console.groq.com): " GROQ_KEY
        if [ -n "$GROQ_KEY" ]; then
            sed -i.bak "s/your_groq_api_key_here/$GROQ_KEY/" .env
            rm -f .env.bak
            print_ok "GROQ_API_KEY configured"
        fi

        read -rp "  ANTHROPIC_API_KEY (claude.ai/settings): " ANT_KEY
        if [ -n "$ANT_KEY" ]; then
            sed -i.bak "s|^ANTHROPIC_API_KEY=\$|ANTHROPIC_API_KEY=$ANT_KEY|" .env
            rm -f .env.bak
            print_ok "ANTHROPIC_API_KEY configured"
        fi

        read -rp "  GITHUB_TOKEN (github.com/settings/tokens): " GH_KEY
        if [ -n "$GH_KEY" ]; then
            sed -i.bak "s|^GITHUB_TOKEN=\$|GITHUB_TOKEN=$GH_KEY|" .env
            rm -f .env.bak
            print_ok "GITHUB_TOKEN configured"
        fi
    else
        print_info "Non-interactive mode: edit .env to add API keys"
    fi
    print_ok ".env created from .env.example"
    ENV_OK=true
else
    print_ok ".env already exists"
    ENV_OK=true
fi

# ─────────────────────────────────────────────────────────────────────────────
# Final summary
# ─────────────────────────────────────────────────────────────────────────────
END_TIME=$(date +%s)
ELAPSED=$((END_TIME - START_TIME))

echo ""
echo -e "${BOLD}╔══════════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}║                  Setup Complete                      ║${NC}"
printf "${BOLD}║          Time elapsed: %-4ds                         ║${NC}\n" "$ELAPSED"
echo -e "${BOLD}╚══════════════════════════════════════════════════════╝${NC}"
echo ""

# Status grid
echo -e "  ${BOLD}Component Status:${NC}"
[ "$JAVA_OK"    = true ] && echo -e "  ${GREEN}✓${NC} Java runtime" \
                         || echo -e "  ${RED}✗${NC} Java runtime     — Joern will not work"
[ "$PYTHON_OK"  = true ] && echo -e "  ${GREEN}✓${NC} Python dependencies" \
                         || echo -e "  ${RED}✗${NC} Python dependencies — run: pip install -e '.[dev]'"
[ "$JOERN_OK"   = true ] && echo -e "  ${GREEN}✓${NC} Joern CPG analyzer" \
                         || echo -e "  ${YELLOW}⚠${NC} Joern not found     — inter-procedural analysis disabled"
[ "$DOCKER_OK"  = true ] && echo -e "  ${GREEN}✓${NC} Docker" \
                         || echo -e "  ${YELLOW}⚠${NC} Docker not found    — sandbox verification disabled"
[ "$SANDBOX_OK" = true ] && echo -e "  ${GREEN}✓${NC} Sandbox image" \
                         || echo -e "  ${YELLOW}⚠${NC} Sandbox unavailable — Z3 findings stay at LIKELY"
[ "$NEO4J_OK"   = true ] && echo -e "  ${GREEN}✓${NC} Neo4j graph database" \
                         || echo -e "  ${YELLOW}⚠${NC} Neo4j not ready     — graph taint tracking disabled"
[ "$ENV_OK"     = true ] && echo -e "  ${GREEN}✓${NC} Environment file" \
                         || echo -e "  ${RED}✗${NC} .env missing        — run: cp .env.example .env"
echo ""

# Analysis mode
ALL_OK=$( [ "$JAVA_OK" = true ] && [ "$JOERN_OK" = true ] && \
          [ "$DOCKER_OK" = true ] && [ "$SANDBOX_OK" = true ] && \
          [ "$NEO4J_OK" = true ] && echo "yes" || echo "no" )

if [ "$ALL_OK" = "yes" ]; then
    echo -e "  ${BOLD}${GREEN}Full pipeline active${NC} — all features enabled (100% coverage)"
else
    echo -e "  ${BOLD}${YELLOW}Partial pipeline active${NC} — some features disabled"
    echo -e "  ${DIM}See component status above for what to fix${NC}"
fi

echo ""
echo -e "  ${BOLD}Quick start:${NC}"
echo "    source .venv/bin/activate"
echo "    vigilant-x review --repo . --pr-number 0 --dry-run"
echo ""
echo -e "  ${BOLD}Analyze a real PR:${NC}"
echo "    vigilant-x review --repo /path/to/repo --pr-number 42"
echo ""
echo -e "  ${DIM}Documentation: https://github.com/Nishanthtamil/Vigilant-X${NC}"
echo ""
