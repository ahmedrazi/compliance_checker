# 🔒 Enhanced Cisco NX-OS Security Compliance Checker v2.0

## Complete Security Auditing and Compliance Solution for Nexus Switches

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![CiscoConfParse2](https://img.shields.io/badge/CiscoConfParse-2.0+-green.svg)](https://github.com/mpenning/ciscoconfparse2)
[![License](https://img.shields.io/badge/license-Internal-orange.svg)](LICENSE)

---

## 📋 Table of Contents

- [Overview](#overview)
- [Key Features](#key-features)
- [What's New in v2.0](#whats-new-in-v20)
- [Quick Start](#quick-start)
- [Installation](#installation)
- [Usage Examples](#usage-examples)
- [Splunk Integration](#splunk-integration)
- [Security Checks](#security-checks)
- [Output Formats](#output-formats)
- [Documentation](#documentation)
- [Project Structure](#project-structure)
- [Compliance Standards](#compliance-standards)

---

## 🎯 Overview

The **Enhanced NX-OS Security Compliance Checker** is a comprehensive, automated security auditing tool for Cisco Nexus switches (3K, 5K, 7K, 9K series). It evaluates switch configurations against industry best practices and compliance standards, providing detailed reports and Splunk-ready outputs.

### Built Upon
- ✅ **Cisco NX-OS Software Hardening Guide** (September 2025)
- ✅ **CIS Cisco NX-OS Benchmark** v1.2.0  
- ✅ **Cisco Nexus 9000 Series Security Configuration Guide** Release 10.6(x)
- ✅ **CiscoConfParse 2** - Advanced configuration parsing library

---

## 🌟 Key Features

### Security & Compliance
- **84+ Security Checks** across all three planes (Management, Control, Data)
- **Multi-Standard Compliance**: Cisco hardening guide + CIS benchmark
- **Risk-Based Scoring**: Automatic risk level calculation (Critical/High/Moderate/Low)
- **Severity-Based Prioritization**: Critical → High → Medium → Low

### Reporting & Integration
- **6 Output Formats**: Console, HTML, JSON, CSV, Splunk JSON, CEF
- **Professional HTML Reports**: Modern UI with visual dashboards
- **Splunk Integration**: Direct HEC upload + file-based ingestion
- **SIEM-Ready**: CEF format for ArcSight, QRadar, etc.

### Automation & DevOps
- **Command-Line Interface**: Easy automation and scripting
- **Multiple Output Modes**: Single run, multiple format outputs
- **CI/CD Ready**: Exit codes for pipeline integration
- **Scheduled Scanning**: Cron job support

---

## 🆕 What's New in v2.0

### Enhanced Security Checks (+28 New Checks)

#### System Hardening (8 new checks)
- ✅ **Guest Shell Security** (CRITICAL)
  - Guest Shell disabled check
  - Guest Shell version validation (v4.x Rocky Linux)
- ✅ **System Security**
  - Bash consent token enabled
  - Sudo password prompt
  - FIPS mode validation
- ✅ **Configuration Management**
  - Automated checkpoint scheduling
  - Configuration rollback capability

#### Advanced Features
- ✅ **TACACS+ over TLS 1.3** support (NX-OS 10.6+)
- ✅ **Type-6 Key Encryption** validation
- ✅ **vPC Security** checks
- ✅ **Spanning Tree Security** (BPDU Guard, Root Guard)
- ✅ **Control Plane Policing** (CoPP) profile validation
- ✅ **NTP Authentication** validation

### Improved Reporting
- 🎨 **Modern HTML Reports** with gradient headers and visual stats
- 📊 **Compliance Dashboards** by category and severity
- 🔍 **Enhanced Remediation** steps with CIS control mapping
- 📈 **Trend Analysis** ready for Splunk

### Better Splunk Integration
- 🚀 **Direct HEC Upload** with automatic batching
- 📦 **Enhanced JSON Format** with metadata
- 🎯 **Custom Sourcetypes** for better categorization
- 📊 **Pre-built Splunk Searches** included

---

## 🚀 Quick Start

### 1. Clone or Copy Files

```bash
# Files needed:
# - nxos_compliance_checker_enhanced.py
# - nxos_compliance_policy_v2_0_enhanced.yaml
```

### 2. Install Dependencies

```bash
pip install ciscoconfparse2 pyyaml jinja2 requests
# or
pip install -r requirements.txt
```

### 3. Run Your First Check

```bash
# Test with sample configuration
python3 nxos_compliance_checker_enhanced.py /mnt/project/sample-nxos-good.txt

# Or run the automated test script
./test_enhanced_checker.sh
```

### 4. Generate Reports

```bash
# HTML Report
python3 nxos_compliance_checker_enhanced.py nexus.txt \
    --format html --output report.html

# Splunk JSON
python3 nxos_compliance_checker_enhanced.py nexus.txt \
    --format splunk --output splunk.json

# All formats at once
python3 nxos_compliance_checker_enhanced.py nexus.txt \
    --format html --format json --format csv --format splunk
```

---

## 📦 Installation

### Method 1: Manual Installation

```bash
# 1. Install Python dependencies
pip3 install ciscoconfparse2 pyyaml jinja2 requests

# 2. Copy files to working directory
cp nxos_compliance_checker_enhanced.py /usr/local/bin/
cp nxos_compliance_policy_v2_0_enhanced.yaml /etc/compliance/

# 3. Make executable
chmod +x /usr/local/bin/nxos_compliance_checker_enhanced.py

# 4. Test
python3 /usr/local/bin/nxos_compliance_checker_enhanced.py --help
```

### Method 2: Requirements File

```bash
# Create requirements.txt
cat > requirements.txt << 'EOF'
ciscoconfparse2>=2.0.0
pyyaml>=6.0
jinja2>=3.0
requests>=2.28
EOF

# Install
pip3 install -r requirements.txt
```

### Method 3: Virtual Environment (Recommended)

```bash
# Create virtual environment
python3 -m venv compliance-env

# Activate
source compliance-env/bin/activate

# Install dependencies
pip install ciscoconfparse2 pyyaml jinja2 requests

# Test
python nxos_compliance_checker_enhanced.py --help
```

---

## 💻 Usage Examples

### Basic Usage

```bash
# Console output
python3 nxos_compliance_checker_enhanced.py nexus-config.txt

# Custom policy
python3 nxos_compliance_checker_enhanced.py nexus-config.txt \
    --policy my-custom-policy.yaml

# HTML report
python3 nxos_compliance_checker_enhanced.py nexus-config.txt \
    --format html --output compliance-report.html
```

### Batch Processing

```bash
#!/bin/bash
# batch-compliance-check.sh

SWITCHES="nexus-dc1 nexus-dc2 nexus-dc3"
REPORTS_DIR="/var/reports/compliance"

for switch in $SWITCHES; do
    echo "Checking $switch..."
    
    # Get config
    ssh admin@$switch "show running-config" > /tmp/${switch}.txt
    
    # Run compliance check
    python3 nxos_compliance_checker_enhanced.py /tmp/${switch}.txt \
        --format html --format json \
        --output ${REPORTS_DIR}/${switch}-$(date +%Y%m%d)
    
    # Cleanup
    rm /tmp/${switch}.txt
done

echo "Batch compliance check completed!"
```

### Scheduled Automation

```bash
# Add to crontab
crontab -e

# Run daily at 2 AM
0 2 * * * /path/to/batch-compliance-check.sh > /var/log/compliance-$(date +\%Y\%m\%d).log 2>&1
```

### CI/CD Integration

```yaml
# .gitlab-ci.yml
compliance-check:
  stage: validate
  script:
    - python3 nxos_compliance_checker_enhanced.py configs/${SWITCH}.txt
    - |
      SCORE=$(jq '.summary.percentage' compliance-report.json)
      if (( $(echo "$SCORE < 75" | bc -l) )); then
        echo "Compliance score too low: $SCORE%"
        exit 1
      fi
  artifacts:
    paths:
      - compliance-report.html
      - compliance-report.json
    when: always
```

---

## 📊 Splunk Integration

### Method 1: Direct HEC Upload (Recommended)

```bash
# One-time configuration
SPLUNK_HEC="https://splunk.company.com:8088/services/collector"
SPLUNK_TOKEN="your-hec-token-here"
SPLUNK_INDEX="network_security"

# Run with direct upload
python3 nxos_compliance_checker_enhanced.py nexus.txt \
    --splunk-hec $SPLUNK_HEC \
    --splunk-token $SPLUNK_TOKEN \
    --splunk-index $SPLUNK_INDEX
```

### Method 2: File-Based Ingestion

```bash
# 1. Generate Splunk JSON
python3 nxos_compliance_checker_enhanced.py nexus.txt \
    --format splunk --output /var/log/splunk/nexus-compliance.json

# 2. Configure Splunk Universal Forwarder
# /opt/splunkforwarder/etc/system/local/inputs.conf
[monitor:///var/log/splunk/*.json]
disabled = false
sourcetype = cisco:compliance
index = network_security
```

### Pre-Built Splunk Searches

#### 1. Compliance Score Dashboard
```spl
index=network_security sourcetype=cisco:compliance:summary
| stats latest(percentage) as compliance_pct, latest(grade) as grade by device
| eval status=case(compliance_pct>=90,"Excellent",compliance_pct>=75,"Good",compliance_pct>=60,"Fair",1=1,"Poor")
| table device compliance_pct grade status
```

#### 2. Critical Security Issues
```spl
index=network_security sourcetype=cisco:compliance 
    severity=CRITICAL status=FAIL
| stats count by device check_name
| sort -count
```

#### 3. Compliance Trend
```spl
index=network_security sourcetype=cisco:compliance:summary
| timechart span=1d avg(percentage) by device
```

#### 4. Failed Checks by Category
```spl
index=network_security sourcetype=cisco:compliance status=FAIL
| stats count by category severity
| sort -count
```

#### 5. Remediation Dashboard
```spl
index=network_security sourcetype=cisco:compliance status=FAIL
| table device check_id check_name severity message
| sort severity
```

---

## 🔍 Security Checks

### Management Plane (28 checks)
- Authentication & Authorization (8 checks)
- Secure Management (9 checks)
- SNMP Security (3 checks)
- Logging (4 checks)
- Password Management (4 checks)

### Control Plane (20 checks)
- Control Plane Protection (6 checks)
- Routing Protocol Security (5 checks)
- NTP Security (3 checks)
- Anti-Spoofing (6 checks)

### Data Plane (18 checks)
- Port Security (4 checks)
- Layer 2 Security (7 checks)
- Spanning Tree Security (3 checks)
- Interface Hardening (4 checks)

### System Hardening (8 checks) **NEW**
- Guest Shell Security (2 checks)
- System Security (3 checks)
- Configuration Management (3 checks)

### Nexus-Specific (10 checks)
- High Availability (4 checks)
- Platform Features (4 checks)
- ACI Integration (2 checks)

### Monitoring (6 checks)
- Proactive Monitoring (6 checks)

**Total: 84+ Comprehensive Security Checks**

---

## 📄 Output Formats

### 1. Console Output
```
======================================================================
NX-OS Security Compliance Checker v2.0 - Enhanced
======================================================================
Device: nexus-dc1
Config: nexus-config.txt
Policy: Cisco NX-OS Security Hardening v2.0
Scan Time: 2025-11-09 14:30:00
======================================================================

======================================================================
Management Plane Checks (28 checks)
======================================================================
✅ [NX-MP-001] Local User Authentication: PASS
✅ [NX-MP-002] Password Strength Requirements: PASS
❌ [NX-MP-003] AAA Authentication: FAIL
   Pattern not found: ^aaa authentication login
...

======================================================================
COMPLIANCE SUMMARY
======================================================================
Overall Score: 450/600 (75.0%)
Grade: C

Results Breakdown:
  ✅ Passed:   45
  ❌ Failed:   28
  ⚠️  Warnings: 11
  📊 Total:    84
======================================================================
```

### 2. HTML Report (Modern UI)
- Professional gradient header
- Visual compliance dashboard
- Severity-based grouping
- Collapsible sections
- Copy-paste remediation commands
- CIS control mapping
- Mobile-responsive design

### 3. JSON Report (API-Ready)
```json
{
  "metadata": {
    "report_version": "2.0",
    "device_hostname": "nexus-dc1",
    "timestamp": "2025-11-09T14:30:00",
    "standards": ["Cisco Hardening Guide", "CIS v1.2.0"]
  },
  "summary": {
    "score": 450,
    "max_score": 600,
    "percentage": 75.0,
    "grade": "C",
    "risk_level": "MODERATE"
  },
  "compliance_by_category": {...},
  "compliance_by_severity": {...}
}
```

### 4. CSV Report (Excel-Ready)
```csv
id,name,category,severity,status,message,score,max_score
NX-MP-001,Local User Authentication,Management Plane,HIGH,PASS,Found: username admin...,7,7
NX-MP-003,AAA Authentication,Management Plane,CRITICAL,FAIL,Pattern not found...,0,10
```

### 5. Splunk JSON (HEC-Ready)
```json
{"time":"2025-11-09T14:30:00","host":"nexus-dc1","sourcetype":"cisco:compliance","event":{...}}
{"time":"2025-11-09T14:30:00","host":"nexus-dc1","sourcetype":"cisco:compliance","event":{...}}
```

### 6. CEF Format (SIEM-Ready)
```
CEF:0|Cisco|NX-OS Compliance Checker|2.0|NX-MP-001|Local User Authentication|8|deviceHostName=nexus-dc1...
```

---

## 📚 Documentation

### Included Files

| File | Description |
|------|-------------|
| `nxos_compliance_checker_enhanced.py` | Main Python script (2.0) |
| `nxos_compliance_policy_v2_0_enhanced.yaml` | Comprehensive policy (84+ checks) |
| `ENHANCED_CHECKER_GUIDE.md` | Complete user guide |
| `README.md` | This file |
| `test_enhanced_checker.sh` | Automated testing script |
| `requirements.txt` | Python dependencies |

### External References

1. **Cisco NX-OS Software Hardening Guide**  
   https://sec.cloudapps.cisco.com/security/center/resources/securing_nx_os.html

2. **CIS Cisco NX-OS Benchmark v1.2.0**  
   Available from CIS official website

3. **Cisco Nexus 9000 Series NX-OS Security Configuration Guide**  
   Release 10.6(x) - Available on Cisco.com

---

## 📁 Project Structure

```
enhanced-nxos-compliance/
│
├── nxos_compliance_checker_enhanced.py     # Main script
├── nxos_compliance_policy_v2_0_enhanced.yaml  # Policy file
├── ENHANCED_CHECKER_GUIDE.md               # User guide
├── README.md                               # This file
├── test_enhanced_checker.sh                # Test script
├── requirements.txt                        # Dependencies
│
├── sample-configs/                         # Sample configurations
│   ├── sample-nxos-good.txt
│   └── sample-nxos-bad.txt
│
├── sample-reports/                         # Sample reports
│   ├── nxos-report-good.html
│   └── nxos-report-bad.html
│
└── docs/                                   # Additional documentation
    ├── SPLUNK_INTEGRATION.md
    ├── CUSTOMIZATION_GUIDE.md
    └── TROUBLESHOOTING.md
```

---

## 🎯 Compliance Standards

### Cisco NX-OS Software Hardening Guide (September 2025)

**Sections Covered:**
- ✅ Management Plane Security
  - User authentication and access control
  - Secure management protocols
  - SNMP security
  - Logging best practices
- ✅ Control Plane Security
  - Control plane policing (CoPP)
  - Routing protocol security
  - NTP authentication
- ✅ Data Plane Security
  - Port security
  - Layer 2 security (DAI, DHCP Snooping, IP Source Guard)
  - Spanning tree security
- ✅ System Hardening
  - Guest Shell security
  - FIPS mode
  - Bash security
  - Configuration management

### CIS Cisco NX-OS Benchmark v1.2.0

**Coverage:**
- ✅ Section 1: Initial Setup (Platform configuration)
- ✅ Section 2: System Hardening (CRITICAL checks)
- ✅ Section 3: AAA and Access Control
- ✅ Section 4: Logging and Monitoring
- ✅ Section 5: Network Security
- ✅ Section 6: Data Plane Security

**Compliance Mapping:**
Every check includes `cis_control` field mapping to specific CIS control IDs.

---

## 🔧 Customization

### Adding Custom Checks

Edit `nxos_compliance_policy_v2_0_enhanced.yaml`:

```yaml
management_plane:
  - id: "CUSTOM-001"
    name: "My Custom Security Check"
    description: "Verify custom requirement"
    category: "Custom Category"
    severity: "HIGH"
    check_type: "presence"
    pattern: "^my custom pattern"
    remediation: |
      How to fix:
      switch(config)# my fix command
    reference: "Internal Policy XYZ"
    cis_control: "N/A"
    cisco_guide_section: "Custom"
```

### Modifying Severity Levels

```yaml
# Change severity for existing check
- id: "NX-MP-010"
  severity: "CRITICAL"  # Changed from HIGH
```

### Excluding Checks

```python
# In run_all_checks(), add filter:
exclude_ids = ['NX-MP-010', 'NX-DP-005']  # IDs to skip

for check in checks:
    if check['id'] in exclude_ids:
        continue
    # ... rest of check logic
```

---

## 📈 Success Metrics

### Before Implementation
| Metric | Status |
|--------|--------|
| Security Posture | ❌ Unknown |
| Manual Review Time | ❌ Hours per device |
| Standards Compliance | ❌ Inconsistent |
| Audit Trail | ❌ None |
| Incident Response | ❌ Reactive |

### After Implementation
| Metric | Status |
|--------|--------|
| Security Posture | ✅ Quantified (Score & Grade) |
| Manual Review Time | ✅ Minutes per device |
| Standards Compliance | ✅ Consistent across estate |
| Audit Trail | ✅ Complete in Splunk |
| Incident Response | ✅ Proactive |

---

## 🐛 Troubleshooting

### Common Issues

**Issue:** `ModuleNotFoundError: No module named 'ciscoconfparse2'`  
**Solution:** `pip3 install ciscoconfparse2`

**Issue:** Pattern not matching valid configuration  
**Solution:** Update regex pattern in YAML policy to be more flexible

**Issue:** Splunk HEC connection failed  
**Solution:** Check HEC endpoint, token validity, network connectivity

**Issue:** High memory usage on large configs  
**Solution:** Use config splitting or increase available memory

### Debug Mode

```python
# Add to script for verbose output
import logging
logging.basicConfig(level=logging.DEBUG)
```

---

## 📞 Support

### Getting Help

1. Review documentation in `ENHANCED_CHECKER_GUIDE.md`
2. Check sample configurations and reports
3. Run `test_enhanced_checker.sh` to validate installation
4. Review project documentation in `/mnt/project/`

### Reporting Issues

Include:
- NX-OS version and platform (9K, 7K, etc.)
- Python version (`python3 --version`)
- Error messages and stack traces
- Sample configuration (sanitized)
- Policy file being used

---

## 📜 License

Internal Use Only - Network Security Team

---

## 🙏 Credits

**Developed By:** Network Security Team  
**Version:** 2.0  
**Last Updated:** 2025-11-09

**Built With:**
- [CiscoConfParse2](https://github.com/mpenning/ciscoconfparse2) - Configuration parsing
- [PyYAML](https://pyyaml.org/) - Policy file management
- [Jinja2](https://jinja.palletsprojects.com/) - Template rendering
- [Requests](https://requests.readthedocs.io/) - Splunk HEC integration

**Standards:**
- Cisco NX-OS Software Hardening Guide (September 2025)
- CIS Cisco NX-OS Benchmark v1.2.0
- Cisco Nexus 9000 Series Security Configuration Guide Release 10.6(x)

---

## 🚀 Quick Commands Cheat Sheet

```bash
# Basic check
python3 nxos_compliance_checker_enhanced.py nexus.txt

# HTML report
python3 nxos_compliance_checker_enhanced.py nexus.txt --format html

# Splunk JSON
python3 nxos_compliance_checker_enhanced.py nexus.txt --format splunk

# Direct to Splunk HEC
python3 nxos_compliance_checker_enhanced.py nexus.txt \
    --splunk-hec https://splunk:8088/services/collector \
    --splunk-token YOUR_TOKEN

# Multiple formats
python3 nxos_compliance_checker_enhanced.py nexus.txt \
    --format html --format json --format csv

# Run test suite
./test_enhanced_checker.sh

# Help
python3 nxos_compliance_checker_enhanced.py --help
```

---

**🎉 Ready to enhance your Nexus security posture?**

```bash
# Get started now!
python3 nxos_compliance_checker_enhanced.py /mnt/project/sample-nxos-good.txt \
    --format html --output my-first-report.html
```

---

*Enhanced NX-OS Security Compliance Checker v2.0 | © 2025 Network Security Team*
