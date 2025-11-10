#!/bin/bash
################################################################################
# Enhanced NX-OS Compliance Checker - Quick Start Test Script
# Version: 2.0
# Description: Tests the enhanced compliance checker with sample configurations
################################################################################

echo "========================================================================"
echo " Enhanced NX-OS Compliance Checker v2.0 - Quick Start Test"
echo "========================================================================"
echo ""

# Colors for output
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Check if Python is installed
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}❌ Python 3 is not installed${NC}"
    exit 1
fi

echo -e "${GREEN}✅ Python 3 found${NC}"

# Check required packages
echo ""
echo "Checking required Python packages..."
python3 -c "import ciscoconfparse2" 2>/dev/null
if [ $? -ne 0 ]; then
    echo -e "${YELLOW}⚠️  ciscoconfparse2 not found. Installing...${NC}"
    pip3 install ciscoconfparse2 --break-system-packages
fi

python3 -c "import yaml" 2>/dev/null
if [ $? -ne 0 ]; then
    echo -e "${YELLOW}⚠️  pyyaml not found. Installing...${NC}"
    pip3 install pyyaml --break-system-packages
fi

python3 -c "import jinja2" 2>/dev/null
if [ $? -ne 0 ]; then
    echo -e "${YELLOW}⚠️  jinja2 not found. Installing...${NC}"
    pip3 install jinja2 --break-system-packages
fi

echo -e "${GREEN}✅ All required packages installed${NC}"

# Create output directory
mkdir -p test-reports
echo -e "${GREEN}✅ Created test-reports directory${NC}"

echo ""
echo "========================================================================"
echo " Test 1: Check with BAD Configuration (Low Compliance Expected)"
echo "========================================================================"

if [ -f "/mnt/project/sample-nxos-bad.txt" ]; then
    python3 nxos_compliance_checker_enhanced.py \
        /mnt/project/sample-nxos-bad.txt \
        --policy nxos_compliance_policy_v2_0_enhanced.yaml \
        --format html --output test-reports/bad-config-report.html
    
    if [ $? -eq 0 ]; then
        echo -e "${GREEN}✅ Bad config test completed${NC}"
        echo "   Report: test-reports/bad-config-report.html"
    else
        echo -e "${RED}❌ Bad config test failed${NC}"
    fi
else
    echo -e "${RED}❌ Sample bad config not found${NC}"
fi

echo ""
echo "========================================================================"
echo " Test 2: Check with GOOD Configuration (High Compliance Expected)"
echo "========================================================================"

if [ -f "/mnt/project/sample-nxos-good.txt" ]; then
    python3 nxos_compliance_checker_enhanced.py \
        /mnt/project/sample-nxos-good.txt \
        --policy nxos_compliance_policy_v2_0_enhanced.yaml \
        --format html --output test-reports/good-config-report.html
    
    if [ $? -eq 0 ]; then
        echo -e "${GREEN}✅ Good config test completed${NC}"
        echo "   Report: test-reports/good-config-report.html"
    else
        echo -e "${RED}❌ Good config test failed${NC}"
    fi
else
    echo -e "${RED}❌ Sample good config not found${NC}"
fi

echo ""
echo "========================================================================"
echo " Test 3: Multiple Output Formats"
echo "========================================================================"

if [ -f "/mnt/project/sample-nxos-good.txt" ]; then
    python3 nxos_compliance_checker_enhanced.py \
        /mnt/project/sample-nxos-good.txt \
        --policy nxos_compliance_policy_v2_0_enhanced.yaml \
        --format json --format csv --format splunk --format cef \
        --output test-reports/multi-format
    
    if [ $? -eq 0 ]; then
        echo -e "${GREEN}✅ Multi-format test completed${NC}"
        echo "   Generated files:"
        ls -lh test-reports/ | grep -E "(json|csv|splunk|cef)"
    else
        echo -e "${RED}❌ Multi-format test failed${NC}"
    fi
fi

echo ""
echo "========================================================================"
echo " Test Summary"
echo "========================================================================"
echo ""
echo "Generated Reports:"
echo "-----------------"
ls -lh test-reports/

echo ""
echo -e "${GREEN}✅ All tests completed!${NC}"
echo ""
echo "Next Steps:"
echo "1. Open test-reports/good-config-report.html in your browser"
echo "2. Open test-reports/bad-config-report.html to see failure examples"
echo "3. Review JSON output for Splunk integration"
echo "4. Try with your own Nexus configuration files"
echo ""
echo "Quick Commands:"
echo "---------------"
echo "# Run against your config:"
echo "python3 nxos_compliance_checker_enhanced.py your-nexus.txt --format html"
echo ""
echo "# Send to Splunk:"
echo "python3 nxos_compliance_checker_enhanced.py your-nexus.txt \\"
echo "    --splunk-hec https://splunk:8088/services/collector \\"
echo "    --splunk-token YOUR_TOKEN"
echo ""
echo "========================================================================"
