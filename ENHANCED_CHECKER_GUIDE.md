# Enhanced NX-OS Security Compliance Checker v2.0
## Complete Guide

---

## 🎯 Overview

The **Enhanced NX-OS Security Compliance Checker v2.0** is a comprehensive security auditing tool for Cisco Nexus switches that incorporates:

✅ **Cisco NX-OS Software Hardening Guide (September 2025)**  
✅ **CIS Cisco NX-OS Benchmark v1.2.0**  
✅ **Cisco Nexus 9000 Security Configuration Guide Release 10.6(x)**  
✅ **CiscoConfParse 2** for advanced configuration parsing  
✅ **Splunk Integration** for SIEM reporting and analytics

---

## 📦 What's Included

### Core Files

1. **nxos_compliance_checker_enhanced.py** - Main enhanced Python script
2. **nxos_compliance_policy_v2_0_enhanced.yaml** - Comprehensive policy with 84+ checks
3. **Enhanced Documentation** - This guide

### Key Enhancements Over v1.0

- ✅ **28 New Security Checks** based on latest Cisco hardening guide
- ✅ **Enhanced Check Types**: Guest Shell, FIPS mode, CoPP policies, vPC, spanning tree security
- ✅ **CIS Benchmark Integration**: All CIS controls mapped
- ✅ **Splunk-Ready Outputs**: JSON, CEF, direct HEC integration
- ✅ **Better Reporting**: Enhanced HTML with modern UI, severity-based grouping
- ✅ **Risk Scoring**: Automatic risk level calculation
- ✅ **Compliance Tracking**: By category and severity

---

## 🚀 Quick Start

### Prerequisites

```bash
# Install required Python packages
pip install ciscoconfparse2 pyyaml jinja2 requests
```

### Basic Usage

```bash
# 1. Test with sample configuration
python nxos_compliance_checker_enhanced.py /mnt/project/sample-nxos-good.txt \
    --policy nxos_compliance_policy_v2_0_enhanced.yaml

# 2. Run against your Nexus switch
ssh admin@nexus-switch "show running-config" > my-nexus.txt
python nxos_compliance_checker_enhanced.py my-nexus.txt

# 3. Generate HTML report
python nxos_compliance_checker_enhanced.py my-nexus.txt \
    --format html --output nexus-compliance-report.html
```

---

## 📊 Output Formats

### 1. Console Output (Default)

```bash
python nxos_compliance_checker_enhanced.py nexus.txt
```

Displays:
- Real-time check results with status icons (✅❌⚠️)
- Category-based grouping
- Final compliance summary with grade

### 2. HTML Report

```bash
python nxos_compliance_checker_enhanced.py nexus.txt \
    --format html --output report.html
```

Features:
- Professional, modern UI with gradient headers
- Overall compliance score with letter grade
- Visual statistics dashboard
- Failed checks grouped by severity (Critical/High → Medium/Low)
- Remediation steps for each failed check
- CIS control and Cisco guide section references
- Collapsible passed checks section

### 3. JSON Report

```bash
python nxos_compliance_checker_enhanced.py nexus.txt \
    --format json --output report.json
```

Structure:
```json
{
  "metadata": {
    "report_version": "2.0",
    "device_hostname": "nexus-dc1",
    "standards": ["Cisco Hardening Guide", "CIS v1.2.0", ...]
  },
  "summary": {
    "score": 450,
    "max_score": 600,
    "percentage": 75.0,
    "grade": "C",
    "risk_level": "MODERATE"
  },
  "checks": [...],
  "compliance_by_category": {...},
  "compliance_by_severity": {...}
}
```

### 4. CSV Report

```bash
python nxos_compliance_checker_enhanced.py nexus.txt \
    --format csv --output report.csv
```

Perfect for:
- Excel analysis
- Database imports
- Custom reporting tools

### 5. Splunk JSON Format

```bash
python nxos_compliance_checker_enhanced.py nexus.txt \
    --format splunk --output splunk.json
```

Each line is a separate JSON event ready for Splunk ingestion:
```json
{"time": "2025-11-09T...", "host": "nexus-dc1", "sourcetype": "cisco:compliance", "event": {...}}
{"time": "2025-11-09T...", "host": "nexus-dc1", "sourcetype": "cisco:compliance", "event": {...}}
```

### 6. CEF Format (SIEM)

```bash
python nxos_compliance_checker_enhanced.py nexus.txt \
    --format cef --output siem.cef
```

Common Event Format for SIEM tools (ArcSight, QRadar, etc.):
```
CEF:0|Cisco|NX-OS Compliance Checker|2.0|NX-MP-001|Local User Authentication|8|deviceHostName=nexus-dc1...
```

### 7. Multiple Formats

```bash
# Generate all reports at once
python nxos_compliance_checker_enhanced.py nexus.txt \
    --format html --format json --format csv --format splunk
```

---

## 🔥 Splunk Integration

### Method 1: Direct HEC Upload

```bash
# Send results directly to Splunk HTTP Event Collector
python nxos_compliance_checker_enhanced.py nexus.txt \
    --splunk-hec https://splunk.company.com:8088/services/collector \
    --splunk-token "your-hec-token-here" \
    --splunk-index "network_security"
```

**Benefits:**
- Real-time ingestion
- No intermediate files
- Automatic batching (100 events per request)

### Method 2: File-Based Ingestion

```bash
# 1. Generate Splunk JSON file
python nxos_compliance_checker_enhanced.py nexus.txt \
    --format splunk --output nexus-compliance.json

# 2. Configure Splunk Universal Forwarder to monitor the output directory
# inputs.conf:
[monitor:///path/to/compliance/reports/*.json]
disabled = false
sourcetype = cisco:compliance
index = network_security
```

### Method 3: Scheduled Automation

```bash
#!/bin/bash
# compliance-check-cron.sh

# Configuration
SWITCHES="nexus-dc1 nexus-dc2 nexus-dc3"
SPLUNK_HEC="https://splunk.company.com:8088/services/collector"
SPLUNK_TOKEN="your-token"
OUTPUT_DIR="/var/log/compliance"

# Run checks
for switch in $SWITCHES; do
    echo "Checking $switch..."
    ssh admin@$switch "show running-config" > /tmp/${switch}.txt
    
    python nxos_compliance_checker_enhanced.py /tmp/${switch}.txt \
        --splunk-hec $SPLUNK_HEC \
        --splunk-token $SPLUNK_TOKEN \
        --format html --output $OUTPUT_DIR/${switch}-$(date +%Y%m%d).html
    
    rm /tmp/${switch}.txt
done
```

Add to crontab:
```bash
# Run daily at 2 AM
0 2 * * * /path/to/compliance-check-cron.sh
```

---

## 📈 Splunk Dashboards & Searches

### 1. Compliance Score Dashboard

```spl
index=network_security sourcetype=cisco:compliance:summary
| stats latest(percentage) as compliance_pct, latest(grade) as grade by device
| eval risk_color=case(
    compliance_pct>=90, "green",
    compliance_pct>=75, "yellow",
    compliance_pct>=60, "orange",
    1=1, "red"
)
| table device compliance_pct grade risk_color
```

### 2. Failed Checks Over Time

```spl
index=network_security sourcetype=cisco:compliance status=FAIL
| timechart span=1d count by severity
```

### 3. Critical Security Issues

```spl
index=network_security sourcetype=cisco:compliance 
    severity=CRITICAL status=FAIL
| stats count by device check_name
| sort -count
```

### 4. Compliance Trend by Device

```spl
index=network_security sourcetype=cisco:compliance:summary
| timechart span=1w avg(percentage) by device
```

### 5. Top 10 Most Failed Checks

```spl
index=network_security sourcetype=cisco:compliance status=FAIL
| stats count by check_name
| sort -count
| head 10
```

### 6. CIS Benchmark Compliance

```spl
index=network_security sourcetype=cisco:compliance cis_control!=N/A
| stats count(eval(status="PASS")) as passed, 
        count(eval(status="FAIL")) as failed 
  by cis_control
| eval compliance_pct=round((passed/(passed+failed))*100,2)
| sort -failed
```

### 7. Device Comparison

```spl
index=network_security sourcetype=cisco:compliance:summary
| stats latest(percentage) as compliance, 
        latest(failed) as failed_checks,
        latest(risk_level) as risk 
  by device
| sort -failed_checks
```

---

## 🎯 Security Checks Included

### Management Plane (28 checks)

✅ **Authentication & Authorization**
- Local user authentication with encrypted passwords
- AAA authentication (TACACS+/RADIUS)
- AAA command authorization
- AAA accounting
- TACACS+ over TLS 1.3 (NX-OS 10.6+)
- Type-6 key encryption
- Password strength requirements
- X.509 certificate-based authentication

✅ **Secure Management**
- SSH feature enabled (SSHv2 only)
- Telnet disabled
- Console and VTY security
- EXEC timeout values
- Warning banners
- Management interface isolation
- Infrastructure ACLs (iACLs)

✅ **SNMP Security**
- SNMPv3 authentication and encryption
- Community string protection
- SNMP ACLs

✅ **Logging**
- Remote syslog configuration
- Logging source interface
- Logging timestamps with milliseconds
- Proper severity levels

### Control Plane (20 checks)

✅ **Control Plane Protection**
- CoPP (Control Plane Policing) configuration
- Strict/Moderate CoPP profiles
- IP redirects disabled
- ICMP unreachables configuration
- Proxy ARP disabled

✅ **Routing Security**
- OSPF authentication
- BGP password authentication
- EIGRP authentication
- NTP authentication

✅ **Time Services**
- NTP server configuration
- NTP authentication keys
- Trusted NTP sources

### Data Plane (18 checks)

✅ **Port Security**
- Port security feature enabled
- Per-interface MAC limits
- Violation actions

✅ **Layer 2 Security**
- Dynamic ARP Inspection (DAI)
- DHCP Snooping
- IP Source Guard
- IPv6 RA Guard
- IPv6 Source Guard

✅ **Spanning Tree Security**
- BPDU Guard on access ports
- BPDU Filter configuration
- Root Guard on uplinks

✅ **Anti-Spoofing**
- Unicast RPF (uRPF)
- IP Source Guard
- Antispoofing ACLs

✅ **Interface Hardening**
- Unused ports shutdown
- Interface descriptions
- Storm control
- Private VLANs

### System Hardening (8 checks) - **NEW in v2.0!**

✅ **Guest Shell Security**
- Guest Shell disabled (NX-SYS-001) - **CRITICAL**
- Guest Shell version check (v4.x Rocky Linux)

✅ **System Security**
- Bash consent token enabled (NX-SYS-002)
- Sudo password prompt (NX-SYS-003)
- FIPS mode enabled (NX-SYS-004)

✅ **Configuration Management**
- Automated checkpoints via scheduler
- Configuration rollback capability
- Checkpoint retention policy

### Nexus-Specific (10 checks)

✅ **High Availability**
- vPC domain configuration
- vPC peer-keepalive
- vPC consistency checks

✅ **Platform Features**
- VDC resource allocation (Nexus 7K)
- FEX configuration and security
- VXLAN/EVPN support

✅ **ACI Integration**
- Fabric secure mode (for ACI environments)

### Monitoring (6 checks)

✅ **Proactive Monitoring**
- SPAN/ERSPAN sessions
- NetFlow feature and configuration
- Call-Home configuration
- Smart Call-Home
- Configuration change logging
- AAA command accounting

---

## 🔧 Advanced Usage

### Custom Policy Files

Create your own policy or modify the existing one:

```yaml
# custom_policy.yaml
metadata:
  policy_name: "My Custom NX-OS Policy"
  version: "1.0"
  reference: "Internal Security Standards"
  last_updated: "2025-11-09"

management_plane:
  - id: "CUSTOM-001"
    name: "My Custom Check"
    description: "Check for custom requirement"
    category: "Custom Category"
    severity: "HIGH"
    check_type: "presence"
    pattern: "^my custom pattern"
    remediation: |
      How to fix this issue:
      switch(config)# my fix command
    reference: "Internal SOP-123"
    cis_control: "N/A"
    cisco_guide_section: "Custom"
```

Use it:
```bash
python nxos_compliance_checker_enhanced.py nexus.txt \
    --policy custom_policy.yaml
```

### Filtering by Severity

Modify the script to focus on specific severities:

```python
# In run_all_checks(), add filter:
for check in checks:
    if check['severity'] in ['CRITICAL', 'HIGH']:  # Only run critical/high
        # ... rest of check logic
```

### Integration with CI/CD

```yaml
# .gitlab-ci.yml or similar
compliance-check:
  stage: validate
  script:
    - python nxos_compliance_checker_enhanced.py configs/${DEVICE}.txt
    - python check_compliance_threshold.py --min-score 75
  artifacts:
    reports:
      - compliance-report.html
    when: always
```

### Email Reporting

```python
# email_report.py
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.mime.base import MIMEBase
from email import encoders

def send_compliance_report(report_file, recipients):
    msg = MIMEMultipart()
    msg['From'] = 'compliance@company.com'
    msg['To'] = ', '.join(recipients)
    msg['Subject'] = 'NX-OS Compliance Report'
    
    # Attach HTML report
    with open(report_file, 'r') as f:
        attachment = MIMEBase('application', 'octet-stream')
        attachment.set_payload(f.read())
        encoders.encode_base64(attachment)
        attachment.add_header('Content-Disposition', f'attachment; filename={report_file}')
        msg.attach(attachment)
    
    # Send
    server = smtplib.SMTP('smtp.company.com', 587)
    server.starttls()
    server.login('user', 'pass')
    server.send_message(msg)
    server.quit()
```

---

## 📋 Best Practices

### 1. Establish a Baseline

```bash
# Create initial baseline for all switches
for switch in nexus-{1..10}; do
    ssh admin@$switch "show run" > baseline/${switch}-$(date +%Y%m%d).txt
    python nxos_compliance_checker_enhanced.py baseline/${switch}-*.txt \
        --format json --output baseline/${switch}-baseline.json
done
```

### 2. Regular Scanning Schedule

- **Daily**: Automated scans with Splunk integration
- **Weekly**: Review trends and address new failures
- **Monthly**: Update policy based on new threats/requirements
- **Quarterly**: Full audit with stakeholder review

### 3. Prioritize Remediation

1. **CRITICAL** severity - Immediate action (same day)
2. **HIGH** severity - Within 1 week
3. **MEDIUM** severity - Within 1 month
4. **LOW** severity - During maintenance windows

### 4. Document Exceptions

```yaml
# exceptions.yaml
exceptions:
  - check_id: "NX-MP-010"
    device: "nexus-lab-1"
    reason: "Lab environment - Telnet allowed for testing"
    approved_by: "Security Team"
    expiry_date: "2025-12-31"
```

### 5. Version Control

```bash
# Track policy changes
git init compliance-policies
cd compliance-policies
cp ../nxos_compliance_policy_v2_0_enhanced.yaml .
git add .
git commit -m "Initial policy v2.0"
```

---

## 🐛 Troubleshooting

### Issue: "No module named 'ciscoconfparse2'"

```bash
pip install ciscoconfparse2
# Or with specific version:
pip install ciscoconfparse2>=2.0.0
```

### Issue: "Pattern not found" for valid configurations

**Cause**: NX-OS command syntax variations across platforms/versions

**Solution**: Update pattern in YAML policy to be more flexible:
```yaml
pattern: "^(feature ssh|ssh server enable)"  # Matches both syntaxes
```

### Issue: High memory usage on large configs

**Solution**: Use streaming mode (future enhancement) or split config:
```bash
# Split by section
csplit -f section- nexus.txt '/^!' '{*}'
```

### Issue: Splunk HEC connection errors

**Check:**
1. HEC endpoint is enabled in Splunk
2. Token is valid and not expired
3. Network connectivity: `curl -k https://splunk:8088/services/collector/health`
4. Certificate issues: Use `verify=True` in production with valid certs

---

## 📚 Reference Documentation

### Cisco Official Guides

1. **Cisco NX-OS Software Hardening Guide** (September 2025)  
   https://sec.cloudapps.cisco.com/security/center/resources/securing_nx_os.html

2. **Cisco Nexus 9000 Series NX-OS Security Configuration Guide, Release 10.6(x)**  
   Comprehensive configuration examples for all security features

3. **CIS Cisco NX-OS Benchmark v1.2.0**  
   Industry-standard security baseline

### Compliance Mapping

| Check ID | CIS Control | Cisco Guide Section | Severity |
|----------|-------------|---------------------|----------|
| NX-MP-001 | 5.1.1 | User Authentication | HIGH |
| NX-MP-003 | 5.2.1 | AAA Configuration | CRITICAL |
| NX-SYS-001 | 2.1.7 | Guest Shell Security | CRITICAL |
| NX-DP-001 | 3.2.1 | Port Security | HIGH |
| ... | ... | ... | ... |

---

## 🎓 Training & Support

### Quick Training Path

1. **Day 1**: Run against sample configs, understand output formats
2. **Day 2**: Set up Splunk integration, create dashboards
3. **Day 3**: Customize policy for your environment
4. **Day 4**: Automate with cron/CI-CD
5. **Day 5**: Train team on remediation procedures

### Getting Help

- Review sample configs in `/mnt/project/sample-nxos-*.txt`
- Check existing reports in `/mnt/project/nxos-report-*.html`
- Refer to implementation guides in project documentation

---

## 📊 Success Metrics

### Before Implementation
- ❌ Unknown security posture
- ❌ Manual config review (hours per device)
- ❌ Inconsistent security standards
- ❌ No audit trail
- ❌ Reactive to security incidents

### After Implementation
- ✅ Quantified security posture (score & grade)
- ✅ Automated checks (minutes per device)
- ✅ Consistent policy enforcement
- ✅ Complete audit trail in Splunk
- ✅ Proactive security management
- ✅ Compliance reporting for auditors

---

## 🔄 Version History

### Version 2.0 (2025-11-09)
- ✅ Added 28 new security checks
- ✅ Integrated Cisco Hardening Guide (September 2025)
- ✅ Added CIS Benchmark v1.2.0 controls
- ✅ Enhanced Splunk integration (HEC, CEF)
- ✅ Improved HTML reports with modern UI
- ✅ Added risk scoring and compliance tracking
- ✅ New check types: Guest Shell, FIPS, CoPP, vPC, spanning tree
- ✅ Total checks: 84+ (up from 56)

### Version 1.0 (2025-11-06)
- ✅ Initial release
- ✅ 56 basic security checks
- ✅ Console, HTML, JSON, CSV outputs
- ✅ Basic Splunk integration

---

## ✅ Conclusion

The Enhanced NX-OS Security Compliance Checker v2.0 provides a comprehensive, automated solution for:

1. **Security Auditing** - 84+ checks covering all security planes
2. **Compliance Reporting** - HTML, JSON, CSV, Splunk, CEF formats
3. **Risk Management** - Automatic risk scoring and severity-based prioritization
4. **Automation** - Easy integration with CI/CD, cron, Splunk
5. **Standards Compliance** - Cisco hardening guide + CIS benchmark

**Get Started Today!**

```bash
# Quick test
python nxos_compliance_checker_enhanced.py /mnt/project/sample-nxos-good.txt \
    --format html --output my-first-report.html

# View the report
open my-first-report.html
```

---

**Questions? Issues? Improvements?**

Contact the Network Security Team or refer to the project documentation in `/mnt/project/`.

---

*Enhanced NX-OS Security Compliance Checker v2.0*  
*Last Updated: 2025-11-09*  
*© Network Security Team*
