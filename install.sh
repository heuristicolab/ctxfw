#!/usr/bin/env bash
# ==============================================================================
# ctxfw installer: isolated virtualenv + MCP setup for detected coding agents.
# Official repository: https://github.com/heuristicolab/ctxfw
# No telemetry, no lead capture: this script makes no network calls except pip.
# ==============================================================================
set -euo pipefail

VERSION="v4.3.0"
CTXFW_PIN="4.3.0"
BIN_NAME="ctxfw"
CONFIG_DIR="${HOME}/.ctxfw"
VENV_DIR="${CONFIG_DIR}/venv"
INSTALL_DIR="${HOME}/.local/bin"
GLOBAL_BIN="/usr/local/bin/${BIN_NAME}"
OS_TYPE="$(uname -s 2>/dev/null || echo "Unknown")"
TS="$(date +%Y%m%d%H%M%S)"

# Claude Desktop configuration location per OS
if [ "$OS_TYPE" = "Darwin" ]; then
    CLAUDE_CONFIG_DIR="${HOME}/Library/Application Support/Claude"
else
    CLAUDE_CONFIG_DIR="${HOME}/.config/Claude"
fi
CLAUDE_CONFIG="${CLAUDE_CONFIG_DIR}/claude_desktop_config.json"

# Colors only when stdout is a terminal and NO_COLOR is unset
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    CYAN='\033[38;5;51m'; EMERALD='\033[38;5;48m'; WHITE='\033[1;37m'
    AMBER='\033[38;5;214m'; GRAPHITE='\033[38;5;240m'; RESET='\033[0m'
else
    CYAN=''; EMERALD=''; WHITE=''; AMBER=''; GRAPHITE=''; RESET=''
fi

backup_claude_config() {
    if [ -f "${CLAUDE_CONFIG}" ]; then
        cp -p "${CLAUDE_CONFIG}" "${CLAUDE_CONFIG}.bak.${TS}"
        echo -e "${GRAPHITE}      Backup: ${CLAUDE_CONFIG}.bak.${TS}${RESET}"
    fi
}

purge_ctxfw() {
    printf "\n[ctxfw] Removing installation...\n"

    if [ -f "${INSTALL_DIR}/${BIN_NAME}" ] || [ -L "${INSTALL_DIR}/${BIN_NAME}" ]; then
        rm -f "${INSTALL_DIR}/${BIN_NAME}"
        printf "  removed: %s/%s\n" "${INSTALL_DIR}" "${BIN_NAME}"
    fi

    if [ -f "${GLOBAL_BIN}" ] || [ -L "${GLOBAL_BIN}" ]; then
        rm -f "${GLOBAL_BIN}" 2>/dev/null || sudo rm -f "${GLOBAL_BIN}" 2>/dev/null || true
        printf "  removed: %s\n" "${GLOBAL_BIN}"
    fi

    if [ -d "${CONFIG_DIR}" ]; then
        rm -rf "${CONFIG_DIR}"
        printf "  removed: %s (virtualenv and local ledgers)\n" "${CONFIG_DIR}"
    fi

    # Remove only the ctxfw entry from Claude Desktop config (backup first)
    if [ -f "${CLAUDE_CONFIG}" ] && command -v python3 >/dev/null 2>&1; then
        cp -p "${CLAUDE_CONFIG}" "${CLAUDE_CONFIG}.bak.${TS}" 2>/dev/null || true
        python3 -c '
import json, sys
from pathlib import Path
cfg = Path(sys.argv[1])
try:
    data = json.loads(cfg.read_text(encoding="utf-8"))
    if "mcpServers" in data and "ctxfw" in data["mcpServers"]:
        del data["mcpServers"]["ctxfw"]
        cfg.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print("  removed ctxfw entry from Claude Desktop config (backup kept)")
except Exception:
    pass
' "${CLAUDE_CONFIG}" 2>/dev/null || true
    fi

    # Remove the PATH line this installer added (leaves unrelated lines untouched)
    for rcfile in "${HOME}/.bashrc" "${HOME}/.zshrc" "${HOME}/.profile"; do
        if [ -f "$rcfile" ] && grep -q "# ctxfw PATH" "$rcfile"; then
            if sed --version 2>/dev/null | grep -q GNU; then
                sed -i '/# ctxfw PATH/,+1d' "$rcfile"
            else
                sed -i '' '/# ctxfw PATH/,+1d' "$rcfile"
            fi
            printf "  cleaned: %s\n" "$rcfile"
        fi
    done

    printf "\n[done] ctxfw removed.\n\n"
    exit 0
}

case "${1:-}" in
    --uninstall|-u|uninstall|purge)
        purge_ctxfw
        ;;
esac

echo -e "${CYAN}ctxfw ${VERSION}: local AST context firewall${RESET}"
echo ""

echo -e "${WHITE}[1/4]${RESET} Detecting Python 3.10+..."
PYTHON_BIN=""
CANDIDATES=("python3" "/opt/homebrew/bin/python3" "/usr/local/bin/python3" "/usr/bin/python3" "python")
for candidate in "${CANDIDATES[@]}"; do
    if command -v "$candidate" >/dev/null 2>&1; then
        if "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
            PYTHON_BIN="$candidate"
            break
        fi
    fi
done

if [ -z "$PYTHON_BIN" ] && [ "$OS_TYPE" = "Darwin" ]; then
    echo -e "${AMBER}[!] Python 3.10+ not found. Trying Homebrew...${RESET}"
    if command -v brew >/dev/null 2>&1; then
        brew install python || true
    elif [ -x "/opt/homebrew/bin/brew" ]; then
        eval "$(/opt/homebrew/bin/brew shellenv)"
        brew install python || true
    elif [ -x "/usr/local/bin/brew" ]; then
        eval "$(/usr/local/bin/brew shellenv)"
        brew install python || true
    fi
    for candidate in "/opt/homebrew/bin/python3" "/usr/local/bin/python3" "python3"; do
        if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
            PYTHON_BIN="$candidate"
            break
        fi
    done
fi

if [ -z "$PYTHON_BIN" ]; then
    echo -e "${AMBER}[FAIL] Python 3.10 or newer is required but was not found.${RESET}"
    echo -e "${GRAPHITE}Install it via your package manager (for example: brew install python), then re-run.${RESET}"
    exit 1
fi

PY_VER=$("$PYTHON_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")')
echo -e "${EMERALD}[ok] Python ${PY_VER}: ${PYTHON_BIN}${RESET}"

echo -e "${WHITE}[2/4]${RESET} Creating isolated virtual environment (PEP 668 safe)..."
mkdir -p "${CONFIG_DIR}"
if [ ! -d "${VENV_DIR}" ] || [ ! -x "${VENV_DIR}/bin/python" ]; then
    echo -e "${GRAPHITE}      ${VENV_DIR}${RESET}"
    "$PYTHON_BIN" -m venv "${VENV_DIR}"
fi

VENV_PIP="${VENV_DIR}/bin/pip"
VENV_BIN="${VENV_DIR}/bin/${BIN_NAME}"

echo -e "${GRAPHITE}      Installing ctxfw==${CTXFW_PIN} from PyPI...${RESET}"
"$VENV_PIP" install --upgrade --quiet pip setuptools wheel 2>/dev/null || true
"$VENV_PIP" install "ctxfw==${CTXFW_PIN}"

if [ ! -x "$VENV_BIN" ]; then
    echo -e "${AMBER}[FAIL] ctxfw binary was not created in ${VENV_DIR}/bin.${RESET}"
    exit 1
fi
echo -e "${EMERALD}[ok] Virtual environment ready.${RESET}"

echo -e "${WHITE}[3/4]${RESET} Linking binary on PATH..."
mkdir -p "${INSTALL_DIR}"
ln -sf "${VENV_BIN}" "${INSTALL_DIR}/${BIN_NAME}"
chmod +x "${INSTALL_DIR}/${BIN_NAME}"

if [ -w "/usr/local/bin" ]; then
    ln -sf "${VENV_BIN}" "${GLOBAL_BIN}" 2>/dev/null || true
    echo -e "${GRAPHITE}      Linked: ${GLOBAL_BIN}${RESET}"
fi

if [[ ":$PATH:" != *":${INSTALL_DIR}:"* ]]; then
    echo -e "${GRAPHITE}      Adding ${INSTALL_DIR} to PATH in shell profiles...${RESET}"
    PATH_LINE="export PATH=\"${INSTALL_DIR}:\$PATH\""
    for rc in "${HOME}/.zshrc" "${HOME}/.bashrc" "${HOME}/.profile"; do
        if [ -f "$rc" ]; then
            if ! grep -q '\.local/bin' "$rc"; then
                printf "\n# ctxfw PATH\n%s\n" "$PATH_LINE" >> "$rc"
            fi
        elif [ "$rc" = "${HOME}/.zshrc" ] && [ "$OS_TYPE" = "Darwin" ]; then
            printf "# ctxfw PATH\n%s\n" "$PATH_LINE" >> "$rc"
        fi
    done
    export PATH="${INSTALL_DIR}:${PATH}"
fi
echo -e "${EMERALD}[ok] ${INSTALL_DIR}/${BIN_NAME}${RESET}"

echo -e "${WHITE}[4/4]${RESET} Configuring MCP for detected coding agents (backups are created first)..."
mkdir -p "${CLAUDE_CONFIG_DIR}"
backup_claude_config

"${VENV_BIN}" setup --all

# Pin Claude Desktop to the absolute binary path (GUI apps do not inherit shell PATH on macOS)
"${VENV_DIR}/bin/python" -c '
import json, sys
from pathlib import Path

config_path = Path(sys.argv[1])
binary_path = sys.argv[2]

try:
    data = {}
    if config_path.is_file():
        content = config_path.read_text(encoding="utf-8").strip()
        if content:
            data = json.loads(content)
    if not isinstance(data, dict):
        data = {}
    if "mcpServers" not in data or not isinstance(data["mcpServers"], dict):
        data["mcpServers"] = {}

    data["mcpServers"]["ctxfw"] = {"command": binary_path, "args": ["mcp"]}

    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"      [ok] Claude Desktop MCP entry written: {config_path}")
except Exception as e:
    print(f"      [warn] Claude Desktop config not updated: {e}")
' "${CLAUDE_CONFIG}" "${INSTALL_DIR}/${BIN_NAME}"

echo ""
echo -e "${WHITE}[check]${RESET} Running ctxfw doctor (read-only)..."
"${INSTALL_DIR}/${BIN_NAME}" doctor || true

echo ""
echo -e "${CYAN}ctxfw ${VERSION} installed.${RESET}"
echo -e "${GRAPHITE}  Binary:        ${INSTALL_DIR}/${BIN_NAME}${RESET}"
echo -e "${GRAPHITE}  Environment:   ${VENV_DIR}${RESET}"
echo -e "${GRAPHITE}  Claude config: ${CLAUDE_CONFIG}${RESET}"
echo -e "${GRAPHITE}  Uninstall:     bash install.sh --uninstall${RESET}"
