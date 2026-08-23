#!/bin/bash
# ForceCode DFIR — Kali Linux Setup Script
# Installs Phase 1-2 DFIR tools via apt
# Run with: sudo bash setup-kali.sh [--verify]

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

TOOLS_MISSING=0

check_tool() {
    local tool=$1
    local pkg=${2:-$1}
    if command -v "$tool" &>/dev/null; then
        echo -e "${GREEN}[OK]${NC} $tool"
        return 0
    else
        echo -e "${RED}[MISSING]${NC} $tool (install: apt install $pkg)"
        return 1
    fi
}

install_phase1() {
    echo -e "\n${YELLOW}=== Phase 1: Triage Tools ===${NC}"
    apt-get update -qq
    
    # Core utilities
    apt-get install -y -qq \
        file \
        exiftool \
        binutils \
        yara \
        binwalk \
        hashdeep \
        coreutils
    
    # Additional tools
    apt-get install -y -qq \
        grep \
        ripgrep \
        sed \
        gawk
    
    echo -e "${GREEN}Phase 1 tools installed.${NC}"
}

install_phase2() {
    echo -e "\n${YELLOW}=== Phase 2: Memory/Disk/Network Tools ===${NC}"
    
    # Memory analysis (volatility3 via pip)
    apt-get install -y -qq \
        python3-pip
    pip3 install --break-system-packages volatility3 2>/dev/null || pip3 install volatility3 2>/dev/null || true
    
    # Disk analysis
    apt-get install -y -qq \
        sleuthkit \
        testdisk \
        foremost \
        scalpel
    
    # Network analysis
    apt-get install -y -qq \
        tshark \
        tcpflow \
        tcpdump
    
    echo -e "${GREEN}Phase 2 tools installed.${NC}"
}

install_phase3() {
    echo -e "\n${YELLOW}=== Phase 3: Reverse Engineering Tools ===${NC}"
    
    # Reverse engineering
    apt-get install -y -qq \
        ghidra \
        radare2 \
        gdb \
        apktool
    
    # Python tools for androguard (install via pip if not in apt)
    pip3 install androguard 2>/dev/null || true
    
    echo -e "${GREEN}Phase 3 tools installed.${NC}"
    echo -e "${YELLOW}Note: For VirusTotal integration, set VT_API_KEY environment variable.${NC}"
}

verify_tools() {
    echo -e "\n${YELLOW}=== Verifying Tool Installation ===${NC}"
    
    echo -e "\n${YELLOW}Phase 1 Tools:${NC}"
    check_tool "file" "file" || ((TOOLS_MISSING++))
    check_tool "exiftool" "libimage-exiftool-perl" || ((TOOLS_MISSING++))
    check_tool "yara" "yara" || ((TOOLS_MISSING++))
    check_tool "binwalk" "binwalk" || ((TOOLS_MISSING++))
    check_tool "hashdeep" "hashdeep" || ((TOOLS_MISSING++))
    check_tool "rg" "ripgrep" || ((TOOLS_MISSING++))
    
    echo -e "\n${YELLOW}Phase 2 Tools:${NC}"
    check_tool "vol" "volatility3 (pip: pip3 install volatility3)" || true
    check_tool "mmls" "sleuthkit" || ((TOOLS_MISSING++))
    check_tool "fls" "sleuthkit" || ((TOOLS_MISSING++))
    check_tool "icat" "sleuthkit" || ((TOOLS_MISSING++))
    check_tool "tshark" "tshark" || ((TOOLS_MISSING++))
    check_tool "tcpflow" "tcpflow" || ((TOOLS_MISSING++))
    check_tool "testdisk" "testdisk" || ((TOOLS_MISSING++))
    check_tool "foremost" "foremost" || ((TOOLS_MISSING++))
    
    echo -e "\n${YELLOW}Phase 3 Tools:${NC}"
    check_tool "analyzeHeadless" "ghidra" || ((TOOLS_MISSING++))
    check_tool "r2" "radare2" || ((TOOLS_MISSING++))
    check_tool "gdb" "gdb" || ((TOOLS_MISSING++))
    check_tool "apktool" "apktool" || ((TOOLS_MISSING++))
    check_tool "androguard" "androguard" || true
    
    if [ $TOOLS_MISSING -gt 0 ]; then
        echo -e "\n${RED}$TOOLS_MISSING required tools missing.${NC}"
        return 1
    else
        echo -e "\n${GREEN}All required tools verified.${NC}"
        return 0
    fi
}

# Parse arguments
VERIFY_ONLY=false
INSTALL_PHASE1=true
INSTALL_PHASE2=true
INSTALL_PHASE3=true

for arg in "$@"; do
    case $arg in
        --verify)
            VERIFY_ONLY=true
            ;;
        --phase1)
            INSTALL_PHASE2=false
            INSTALL_PHASE3=false
            ;;
        --phase2)
            INSTALL_PHASE1=false
            INSTALL_PHASE3=false
            ;;
        --phase3)
            INSTALL_PHASE1=false
            INSTALL_PHASE2=false
            ;;
        --help|-h)
            echo "Usage: sudo bash setup-kali.sh [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  --verify     Only verify installed tools"
            echo "  --phase1     Install only Phase 1 tools"
            echo "  --phase2     Install only Phase 2 tools"
            echo "  --phase3     Install only Phase 3 tools"
            echo "  --help       Show this help message"
            exit 0
            ;;
    esac
done

echo -e "${YELLOW}ForceCode DFIR — Kali Linux Setup${NC}"
echo "=================================="

if [ "$VERIFY_ONLY" = true ]; then
    verify_tools
    exit $?
fi

if [ "$INSTALL_PHASE1" = true ]; then
    install_phase1
fi

if [ "$INSTALL_PHASE2" = true ]; then
    install_phase2
fi

if [ "$INSTALL_PHASE3" = true ]; then
    install_phase3
fi

verify_tools

echo -e "\n${GREEN}Setup complete!${NC}"
echo "Run 'bash setup-kali.sh --verify' to check tool availability."
