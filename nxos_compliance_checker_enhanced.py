#!/usr/bin/env python3
"""
Enhanced Cisco NX-OS Security Compliance Checker
================================================

Advanced compliance checker for Cisco Nexus switches incorporating:
- Cisco NX-OS Software Hardening Guide (September 2025)
- CIS Cisco NX-OS Benchmark v1.2.0
- Cisco Nexus Security Configuration Guide Release 10.6(x)
- Enhanced CiscoConfParse 2 capabilities
- Splunk-ready JSON/CEF output formats

Requirements:
    pip install ciscoconfparse2 pyyaml jinja2

Usage:
    python nxos_compliance_checker_enhanced.py config.txt
    python nxos_compliance_checker_enhanced.py config.txt --policy enhanced_policy.yaml
    python nxos_compliance_checker_enhanced.py config.txt --format splunk
    python nxos_compliance_checker_enhanced.py config.txt --output report.html
    python nxos_compliance_checker_enhanced.py config.txt --splunk-hec http://splunk:8088 --splunk-token <token>

Version: 2.0
Author: Network Security Team
Last Updated: 2025-11-09
"""

from ciscoconfparse2 import CiscoConfParse
import yaml
import sys
import json
import csv
import re
import requests
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Tuple, Any, Optional
import argparse


class EnhancedNXOSComplianceChecker:
    """Enhanced NX-OS compliance checker with comprehensive security checks"""
    
    def __init__(self, config_file: str, policy_file: str = None):
        """
        Initialize enhanced checker with config and policy files
        
        Args:
            config_file: Path to device configuration file
            policy_file: Path to YAML policy template (optional)
        """
        self.config_file = config_file
        self.parse = CiscoConfParse(config_file, syntax='nxos')
        
        # Load policy template
        if policy_file is None:
            policy_file = Path(__file__).parent / "nxos_compliance_policy_v2_0_enhanced.yaml"
        
        with open(policy_file, 'r') as f:
            self.policy = yaml.safe_load(f)
        
        self.results = []
        self.passed_count = 0
        self.failed_count = 0
        self.warning_count = 0
        self.total_score = 0
        self.max_score = 0
        self.device_info = self._extract_device_info()
        
    def _extract_device_info(self) -> Dict[str, str]:
        """Extract device information from configuration"""
        info = {
            'hostname': 'Unknown',
            'version': 'Unknown',
            'platform': 'NX-OS',
            'features_enabled': []
        }
        
        # Extract hostname
        hostname_objs = self.parse.find_objects(r'^hostname')
        if hostname_objs:
            info['hostname'] = hostname_objs[0].text.split()[1]
        
        # Extract enabled features
        feature_objs = self.parse.find_objects(r'^feature')
        info['features_enabled'] = [obj.text for obj in feature_objs]
        
        return info
    
    def check_presence(self, check: Dict) -> Tuple[str, str]:
        """
        Check if a pattern is present in config
        
        Args:
            check: Check definition from policy
            
        Returns:
            Tuple of (status, message)
        """
        pattern = check['pattern']
        objs = self.parse.find_objects(pattern)
        
        if objs:
            return ('PASS', f'Found: {objs[0].text}')
        else:
            return ('FAIL', f'Pattern not found: {pattern}')
    
    def check_absence(self, check: Dict) -> Tuple[str, str]:
        """
        Check if a pattern is absent from config
        
        Args:
            check: Check definition from policy
            
        Returns:
            Tuple of (status, message)
        """
        pattern = check['pattern']
        objs = self.parse.find_objects(pattern)
        
        if not objs:
            return ('PASS', 'Pattern correctly absent')
        else:
            return ('FAIL', f'Insecure configuration found: {objs[0].text}')
    
    def check_value(self, check: Dict) -> Tuple[str, str]:
        """
        Check if a specific value matches expected value
        
        Args:
            check: Check definition from policy
            
        Returns:
            Tuple of (status, message)
        """
        pattern = check['pattern']
        expected_value = check.get('expected_value', '')
        comparison = check.get('comparison', 'equals')
        
        objs = self.parse.find_objects(pattern)
        
        if not objs:
            return ('FAIL', f'Pattern not found: {pattern}')
        
        config_line = objs[0].text
        # Extract value from config line
        match = re.search(r'\d+', config_line)
        if not match:
            return ('FAIL', f'No numeric value found in: {config_line}')
        
        actual_value = int(match.group())
        expected = int(expected_value)
        
        if comparison == 'equals':
            if actual_value == expected:
                return ('PASS', f'Value matches: {actual_value}')
            else:
                return ('FAIL', f'Value mismatch: {actual_value} (expected: {expected})')
        elif comparison == 'greater_than':
            if actual_value > expected:
                return ('PASS', f'Value {actual_value} > {expected}')
            else:
                return ('FAIL', f'Value {actual_value} not > {expected}')
        elif comparison == 'less_than':
            if actual_value < expected:
                return ('PASS', f'Value {actual_value} < {expected}')
            else:
                return ('FAIL', f'Value {actual_value} not < {expected}')
        elif comparison == 'range':
            min_val = int(check.get('min_value', 0))
            max_val = int(check.get('max_value', 999999))
            if min_val <= actual_value <= max_val:
                return ('PASS', f'Value {actual_value} within range [{min_val}, {max_val}]')
            else:
                return ('FAIL', f'Value {actual_value} outside range [{min_val}, {max_val}]')
        
        return ('FAIL', f'Unknown comparison type: {comparison}')
    
    def check_vty_lines(self, check: Dict) -> Tuple[str, str]:
        """Check VTY line configurations"""
        parent_pattern = check['parent_pattern']
        child_pattern = check['child_pattern']
        child_not_pattern = check.get('child_not_pattern', None)
        
        vty_lines = self.parse.find_objects(parent_pattern)
        
        if not vty_lines:
            return ('WARN', 'No VTY lines found')
        
        failed_lines = []
        for vty in vty_lines:
            # Check for required child pattern
            children = vty.re_search_children(child_pattern)
            
            if not children:
                failed_lines.append(f'{vty.text}: missing {child_pattern}')
                continue
            
            # Check for forbidden pattern if specified
            if child_not_pattern:
                bad_children = vty.re_search_children(child_not_pattern)
                if bad_children:
                    failed_lines.append(f'{vty.text}: found {child_not_pattern}')
        
        if failed_lines:
            return ('FAIL', '; '.join(failed_lines))
        else:
            return ('PASS', f'{len(vty_lines)} VTY line(s) configured correctly')
    
    def check_interface(self, check: Dict) -> Tuple[str, str]:
        """Check interface configurations"""
        interface_pattern = check.get('interface_pattern')
        interface_not_pattern = check.get('interface_not_pattern')
        
        interfaces = self.parse.find_objects(r'^interface')
        
        # Skip loopback, mgmt, and port-channel interfaces if specified
        skip_types = check.get('skip_types', ['Loopback', 'mgmt', 'port-channel'])
        skip_pattern = '|'.join(skip_types)
        
        active_interfaces = [
            intf for intf in interfaces 
            if not re.search(skip_pattern, intf.text, re.IGNORECASE)
        ]
        
        if not active_interfaces:
            return ('WARN', 'No active interfaces found')
        
        failed_interfaces = []
        
        for intf in active_interfaces:
            if interface_pattern:
                # Check for required pattern
                children = intf.re_search_children(interface_pattern)
                if not children:
                    failed_interfaces.append(intf.text)
            
            if interface_not_pattern:
                # Check for forbidden pattern
                children = intf.re_search_children(interface_not_pattern)
                if children:
                    failed_interfaces.append(f'{intf.text}: {children[0].text}')
        
        if failed_interfaces:
            count = len(failed_interfaces)
            sample = ', '.join(failed_interfaces[:3])
            suffix = '...' if count > 3 else ''
            return ('FAIL', f'{count} interface(s) failed: {sample}{suffix}')
        else:
            return ('PASS', f'{len(active_interfaces)} interface(s) configured correctly')
    
    def check_feature_enabled(self, check: Dict) -> Tuple[str, str]:
        """Check if a specific feature is enabled"""
        feature_name = check.get('feature_name', '')
        pattern = f'^feature {feature_name}'
        
        objs = self.parse.find_objects(pattern)
        
        if objs:
            return ('PASS', f'Feature {feature_name} is enabled')
        else:
            return ('FAIL', f'Feature {feature_name} is not enabled')
    
    def check_feature_disabled(self, check: Dict) -> Tuple[str, str]:
        """Check if a specific feature is disabled"""
        feature_name = check.get('feature_name', '')
        pattern = f'^feature {feature_name}'
        
        objs = self.parse.find_objects(pattern)
        
        if not objs:
            return ('PASS', f'Feature {feature_name} is correctly disabled')
        else:
            return ('FAIL', f'Insecure feature {feature_name} is enabled')
    
    def check_aaa_server_group(self, check: Dict) -> Tuple[str, str]:
        """Check AAA server group configuration"""
        server_type = check.get('server_type', 'tacacs+')
        min_servers = check.get('min_servers', 2)
        
        if server_type == 'tacacs+':
            pattern = r'^tacacs-server host'
        elif server_type == 'radius':
            pattern = r'^radius-server host'
        else:
            return ('FAIL', f'Unknown server type: {server_type}')
        
        servers = self.parse.find_objects(pattern)
        
        if len(servers) >= min_servers:
            return ('PASS', f'Found {len(servers)} {server_type} server(s) (minimum: {min_servers})')
        else:
            return ('FAIL', f'Insufficient {server_type} servers: {len(servers)} (minimum: {min_servers})')
    
    def check_password_type(self, check: Dict) -> Tuple[str, str]:
        """Check password encryption type (Type 5, 6, 8, or 9)"""
        min_type = check.get('min_type', 5)
        pattern = r'^username .+ password ([0-9]+)'
        
        users = self.parse.find_objects(r'^username')
        weak_passwords = []
        
        for user in users:
            match = re.search(r'password ([0-9]+)', user.text)
            if match:
                pwd_type = int(match.group(1))
                if pwd_type < min_type:
                    username = user.text.split()[1]
                    weak_passwords.append(f'{username} (type {pwd_type})')
        
        if weak_passwords:
            return ('FAIL', f'Weak password encryption found: {", ".join(weak_passwords)}')
        else:
            return ('PASS', 'All passwords use strong encryption')
    
    def check_guestshell(self, check: Dict) -> Tuple[str, str]:
        """Check if Guest Shell is disabled (security best practice)"""
        # Check for guestshell enable command
        guestshell_enabled = self.parse.find_objects(r'^guestshell enable')
        
        # Check for guestshell destroy command
        guestshell_destroyed = self.parse.find_objects(r'^guestshell destroy')
        
        # Check if virtualization feature is installed
        virtualization_feature = self.parse.find_objects(r'^feature virtualization')
        
        if guestshell_enabled:
            return ('FAIL', 'Guest Shell is enabled - security risk')
        elif virtualization_feature and not guestshell_destroyed:
            return ('WARN', 'Virtualization feature enabled but Guest Shell status unclear')
        else:
            return ('PASS', 'Guest Shell is correctly disabled or not installed')
    
    def check_fips_mode(self, check: Dict) -> Tuple[str, str]:
        """Check if FIPS mode is enabled"""
        fips_pattern = r'^fips mode enable'
        objs = self.parse.find_objects(fips_pattern)
        
        if objs:
            return ('PASS', 'FIPS mode is enabled')
        else:
            return ('FAIL', 'FIPS mode is not enabled')
    
    def check_copp_policy(self, check: Dict) -> Tuple[str, str]:
        """Check Control Plane Policing (CoPP) configuration"""
        copp_profile = check.get('min_profile', 'moderate')
        
        # Check for CoPP profile
        copp_objs = self.parse.find_objects(r'^copp profile')
        
        if copp_objs:
            profile = copp_objs[0].text.split()[-1]
            profiles = ['none', 'lenient', 'moderate', 'strict', 'dense']
            
            if profile in profiles:
                profile_level = profiles.index(profile)
                min_level = profiles.index(copp_profile)
                
                if profile_level >= min_level:
                    return ('PASS', f'CoPP profile: {profile}')
                else:
                    return ('FAIL', f'CoPP profile {profile} is weaker than recommended {copp_profile}')
            else:
                return ('PASS', f'Custom CoPP profile configured: {profile}')
        else:
            # Check for custom CoPP policy
            custom_copp = self.parse.find_objects(r'^policy-map type control-plane')
            if custom_copp:
                return ('PASS', 'Custom CoPP policy configured')
            else:
                return ('FAIL', 'No CoPP policy configured')
    
    def check_ntp_authentication(self, check: Dict) -> Tuple[str, str]:
        """Check NTP authentication configuration"""
        ntp_servers = self.parse.find_objects(r'^ntp server')
        ntp_auth_enable = self.parse.find_objects(r'^ntp authenticate')
        ntp_trusted_keys = self.parse.find_objects(r'^ntp trusted-key')
        
        if not ntp_servers:
            return ('WARN', 'No NTP servers configured')
        
        if ntp_auth_enable and ntp_trusted_keys:
            return ('PASS', f'NTP authentication enabled with {len(ntp_trusted_keys)} trusted key(s)')
        else:
            return ('FAIL', 'NTP servers configured without authentication')
    
    def check_vpc_configuration(self, check: Dict) -> Tuple[str, str]:
        """Check vPC (Virtual Port Channel) configuration"""
        vpc_domain = self.parse.find_objects(r'^vpc domain')
        
        if not vpc_domain:
            return ('WARN', 'vPC not configured (may be intentional)')
        
        vpc_domain_obj = vpc_domain[0]
        peer_keepalive = vpc_domain_obj.re_search_children(r'peer-keepalive')
        
        if peer_keepalive:
            return ('PASS', 'vPC domain configured with peer-keepalive')
        else:
            return ('FAIL', 'vPC domain configured but missing peer-keepalive')
    
    def check_spanning_tree_security(self, check: Dict) -> Tuple[str, str]:
        """Check spanning tree security features"""
        security_feature = check.get('security_feature', 'bpduguard')
        
        interfaces = self.parse.find_objects(r'^interface Ethernet')
        
        if not interfaces:
            return ('WARN', 'No Ethernet interfaces found')
        
        if security_feature == 'bpduguard':
            pattern = r'spanning-tree bpduguard enable'
        elif security_feature == 'bpdufilter':
            pattern = r'spanning-tree bpdufilter enable'
        elif security_feature == 'rootguard':
            pattern = r'spanning-tree guard root'
        else:
            return ('FAIL', f'Unknown security feature: {security_feature}')
        
        # Check access ports for the feature
        secured_ports = 0
        access_ports = []
        
        for intf in interfaces:
            # Check if it's an access port
            switchport_mode = intf.re_search_children(r'switchport mode access')
            if switchport_mode:
                access_ports.append(intf)
                # Check for security feature
                security_config = intf.re_search_children(pattern)
                if security_config:
                    secured_ports += 1
        
        if not access_ports:
            return ('WARN', 'No access ports found to check')
        
        if secured_ports > 0:
            return ('PASS', f'{security_feature} enabled on {secured_ports}/{len(access_ports)} access port(s)')
        else:
            return ('FAIL', f'{security_feature} not enabled on any access ports')
    
    def run_all_checks(self):
        """Run all compliance checks from policy"""
        print(f"\n{'='*70}")
        print(f"NX-OS Security Compliance Checker v2.0 - Enhanced")
        print(f"{'='*70}")
        print(f"Device: {self.device_info['hostname']}")
        print(f"Config: {Path(self.config_file).name}")
        print(f"Policy: {self.policy['metadata']['policy_name']} v{self.policy['metadata']['version']}")
        print(f"Scan Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*70}\n")
        
        # Get all check categories
        categories = {
            'management_plane': 'Management Plane',
            'control_plane': 'Control Plane',
            'data_plane': 'Data Plane',
            'system_hardening': 'System Hardening',
            'nexus_specific': 'Nexus-Specific',
            'monitoring': 'Monitoring'
        }
        
        for category_key, category_name in categories.items():
            if category_key not in self.policy:
                continue
                
            checks = self.policy[category_key]
            print(f"\n{'='*70}")
            print(f"{category_name} Checks ({len(checks)} checks)")
            print(f"{'='*70}")
            
            for check in checks:
                check_type = check.get('check_type', 'presence')
                
                # Route to appropriate check function
                if check_type == 'presence':
                    status, message = self.check_presence(check)
                elif check_type == 'absence':
                    status, message = self.check_absence(check)
                elif check_type == 'value':
                    status, message = self.check_value(check)
                elif check_type == 'vty_lines':
                    status, message = self.check_vty_lines(check)
                elif check_type == 'interface':
                    status, message = self.check_interface(check)
                elif check_type == 'feature_enabled':
                    status, message = self.check_feature_enabled(check)
                elif check_type == 'feature_disabled':
                    status, message = self.check_feature_disabled(check)
                elif check_type == 'aaa_server_group':
                    status, message = self.check_aaa_server_group(check)
                elif check_type == 'password_type':
                    status, message = self.check_password_type(check)
                elif check_type == 'guestshell':
                    status, message = self.check_guestshell(check)
                elif check_type == 'fips_mode':
                    status, message = self.check_fips_mode(check)
                elif check_type == 'copp_policy':
                    status, message = self.check_copp_policy(check)
                elif check_type == 'ntp_authentication':
                    status, message = self.check_ntp_authentication(check)
                elif check_type == 'vpc_configuration':
                    status, message = self.check_vpc_configuration(check)
                elif check_type == 'spanning_tree_security':
                    status, message = self.check_spanning_tree_security(check)
                else:
                    status, message = ('WARN', f'Unknown check type: {check_type}')
                
                # Calculate score based on severity
                severity = check.get('severity', 'MEDIUM')
                if status == 'PASS':
                    score = self._get_severity_score(severity)
                    self.passed_count += 1
                elif status == 'FAIL':
                    score = 0
                    self.failed_count += 1
                else:  # WARN
                    score = self._get_severity_score(severity) // 2
                    self.warning_count += 1
                
                self.total_score += score
                self.max_score += self._get_severity_score(severity)
                
                # Store result
                result = {
                    'id': check['id'],
                    'name': check['name'],
                    'category': category_name,
                    'severity': severity,
                    'status': status,
                    'message': message,
                    'score': score,
                    'max_score': self._get_severity_score(severity),
                    'remediation': check.get('remediation', 'No remediation provided'),
                    'reference': check.get('reference', 'No reference provided'),
                    'cis_control': check.get('cis_control', 'N/A'),
                    'cisco_guide_section': check.get('cisco_guide_section', 'N/A')
                }
                self.results.append(result)
                
                # Print result
                status_symbol = {
                    'PASS': '✅',
                    'FAIL': '❌',
                    'WARN': '⚠️ '
                }
                print(f"{status_symbol.get(status, '?')} [{check['id']}] {check['name']}: {status}")
                if status != 'PASS':
                    print(f"   {message}")
    
    def _get_severity_score(self, severity: str) -> int:
        """Get score weight based on severity"""
        scores = {
            'CRITICAL': 10,
            'HIGH': 7,
            'MEDIUM': 4,
            'LOW': 2
        }
        return scores.get(severity, 4)
    
    def get_grade(self) -> str:
        """Calculate letter grade based on percentage"""
        if self.max_score == 0:
            return 'N/A'
        
        percentage = (self.total_score / self.max_score) * 100
        
        if percentage >= 90:
            return 'A'
        elif percentage >= 80:
            return 'B'
        elif percentage >= 70:
            return 'C'
        elif percentage >= 60:
            return 'D'
        else:
            return 'F'
    
    def display_results(self):
        """Display summary of compliance check results"""
        percentage = (self.total_score / self.max_score * 100) if self.max_score > 0 else 0
        grade = self.get_grade()
        
        print(f"\n{'='*70}")
        print(f"COMPLIANCE SUMMARY")
        print(f"{'='*70}")
        print(f"Overall Score: {self.total_score}/{self.max_score} ({percentage:.1f}%)")
        print(f"Grade: {grade}")
        print(f"\nResults Breakdown:")
        print(f"  ✅ Passed:   {self.passed_count}")
        print(f"  ❌ Failed:   {self.failed_count}")
        print(f"  ⚠️  Warnings: {self.warning_count}")
        print(f"  📊 Total:    {len(self.results)}")
        print(f"{'='*70}\n")
    
    def export_html(self, output_file: str):
        """Export results to HTML format"""
        
        html_template = """<!DOCTYPE html>
<html>
<head>
    <title>NX-OS Security Compliance Report</title>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 20px; background-color: #f5f5f5; }}
        .header {{ background: linear-gradient(135deg, #1e3c72 0%, #2a5298 100%); color: white; padding: 30px; border-radius: 10px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }}
        .device-info {{ background-color: rgba(255,255,255,0.1); padding: 15px; border-radius: 5px; margin-top: 15px; }}
        .summary {{ background-color: white; padding: 25px; margin: 20px 0; border-radius: 10px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        .grade {{ font-size: 72px; font-weight: bold; color: {grade_color}; text-shadow: 2px 2px 4px rgba(0,0,0,0.2); }}
        .section {{ background-color: white; padding: 25px; margin: 20px 0; border-radius: 10px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 15px; }}
        th {{ background-color: #34495e; color: white; padding: 15px; text-align: left; font-weight: 600; }}
        td {{ padding: 12px; border-bottom: 1px solid #ecf0f1; }}
        tr:hover {{ background-color: #f8f9fa; }}
        .CRITICAL {{ color: #c0392b; font-weight: bold; }}
        .HIGH {{ color: #e67e22; font-weight: bold; }}
        .MEDIUM {{ color: #f39c12; }}
        .LOW {{ color: #95a5a6; }}
        .PASS {{ color: #27ae60; font-weight: 600; }}
        .FAIL {{ color: #e74c3c; font-weight: 600; }}
        .WARN {{ color: #f39c12; font-weight: 600; }}
        .remediation {{ background-color: #ecf0f1; padding: 15px; margin-top: 8px; border-left: 4px solid #3498db; font-family: 'Courier New', monospace; font-size: 12px; white-space: pre-wrap; border-radius: 4px; }}
        .reference {{ background-color: #e8f5e9; padding: 10px; margin-top: 5px; border-left: 4px solid #4caf50; font-size: 11px; border-radius: 4px; }}
        .stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin-top: 20px; }}
        .stat-card {{ background-color: #ecf0f1; padding: 20px; border-radius: 8px; text-align: center; }}
        .stat-value {{ font-size: 32px; font-weight: bold; color: #2c3e50; }}
        .stat-label {{ font-size: 14px; color: #7f8c8d; margin-top: 5px; }}
        .badge {{ display: inline-block; padding: 4px 8px; border-radius: 12px; font-size: 11px; font-weight: bold; }}
        .badge-cis {{ background-color: #3498db; color: white; }}
        .badge-cisco {{ background-color: #e67e22; color: white; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🔒 NX-OS Security Compliance Report v2.0</h1>
        <div class="device-info">
            <strong>Device:</strong> {hostname} | 
            <strong>Config File:</strong> {config_file} | 
            <strong>Generated:</strong> {timestamp}
        </div>
        <div class="device-info">
            <strong>Policy:</strong> {policy_name} v{policy_version} | 
            <strong>Standards:</strong> <span class="badge badge-cisco">Cisco Hardening Guide</span> <span class="badge badge-cis">CIS Benchmark v1.2.0</span>
        </div>
    </div>
    
    <div class="summary">
        <h2>Overall Compliance Score</h2>
        <div class="grade">{grade}</div>
        <p style="font-size: 24px; margin: 15px 0;"><strong>{score}/{max_score}</strong> points ({percentage:.1f}%)</p>
        
        <div class="stats-grid">
            <div class="stat-card" style="background-color: #d4edda;">
                <div class="stat-value" style="color: #27ae60;">{passed}</div>
                <div class="stat-label">Passed Checks</div>
            </div>
            <div class="stat-card" style="background-color: #f8d7da;">
                <div class="stat-value" style="color: #e74c3c;">{failed}</div>
                <div class="stat-label">Failed Checks</div>
            </div>
            <div class="stat-card" style="background-color: #fff3cd;">
                <div class="stat-value" style="color: #f39c12;">{warned}</div>
                <div class="stat-label">Warnings</div>
            </div>
            <div class="stat-card" style="background-color: #d1ecf1;">
                <div class="stat-value" style="color: #2c3e50;">{total}</div>
                <div class="stat-label">Total Checks</div>
            </div>
        </div>
    </div>
    
    <div class="section">
        <h2>❌ Critical & High Severity Failures</h2>
        {critical_high_checks}
    </div>
    
    <div class="section">
        <h2>⚠️ Medium & Low Severity Issues</h2>
        {medium_low_checks}
    </div>
    
    <div class="section">
        <h2>⚠️ Warnings</h2>
        {warning_checks}
    </div>
    
    <div class="section">
        <h2>✅ Passed Checks</h2>
        <p style="color: #27ae60; font-weight: 600;">{passed} checks passed successfully! 🎉</p>
        <details>
            <summary style="cursor: pointer; font-weight: 600; padding: 10px; background-color: #f8f9fa; border-radius: 5px;">
                Click to view passed checks
            </summary>
            {passed_checks}
        </details>
    </div>
    
    <div class="section" style="background-color: #f8f9fa; border-left: 4px solid #3498db;">
        <h3>📚 Compliance Standards Referenced</h3>
        <ul>
            <li><strong>Cisco NX-OS Software Hardening Guide</strong> (September 2025)</li>
            <li><strong>CIS Cisco NX-OS Benchmark</strong> v1.2.0</li>
            <li><strong>Cisco Nexus 9000 Series NX-OS Security Configuration Guide</strong> Release 10.6(x)</li>
        </ul>
    </div>
    
    <div class="section" style="font-size: 11px; color: #7f8c8d;">
        <p><strong>Report Generated By:</strong> NX-OS Enhanced Compliance Checker v2.0</p>
        <p><strong>Disclaimer:</strong> This report is for informational purposes only. Always validate findings in your specific environment.</p>
    </div>
</body>
</html>"""
        
        def format_checks(checks, show_remediation=True):
            if not checks:
                return "<p>None</p>"
            
            html = "<table><tr><th>ID</th><th>Check</th><th>Severity</th><th>Status</th><th>Message</th></tr>"
            for check in checks:
                html += f"""
                <tr>
                    <td><strong>{check['id']}</strong></td>
                    <td>{check['name']}</td>
                    <td class="{check['severity']}">{check['severity']}</td>
                    <td class="{check['status']}">{check['status']}</td>
                    <td>{check['message']}</td>
                </tr>
                """
                if show_remediation and check['status'] in ['FAIL', 'WARN']:
                    html += f"""
                    <tr>
                        <td colspan="5">
                            <div class="remediation"><strong>🔧 Remediation:</strong>\n{check['remediation']}</div>
                            <div class="reference"><strong>📖 Reference:</strong> {check['reference']}
                            {f' | <strong>CIS Control:</strong> {check["cis_control"]}' if check['cis_control'] != 'N/A' else ''}
                            {f' | <strong>Cisco Guide:</strong> {check["cisco_guide_section"]}' if check['cisco_guide_section'] != 'N/A' else ''}
                            </div>
                        </td>
                    </tr>
                    """
            html += "</table>"
            return html
        
        # Separate checks by severity and status
        critical_high = [r for r in self.results if r['status'] == 'FAIL' and r['severity'] in ['CRITICAL', 'HIGH']]
        medium_low = [r for r in self.results if r['status'] == 'FAIL' and r['severity'] in ['MEDIUM', 'LOW']]
        warned = [r for r in self.results if r['status'] == 'WARN']
        passed = [r for r in self.results if r['status'] == 'PASS']
        
        grade = self.get_grade()
        grade_colors = {'A': '#27ae60', 'B': '#2ecc71', 'C': '#f39c12', 'D': '#e67e22', 'F': '#e74c3c'}
        
        total = len(self.results)
        percentage = (self.total_score / self.max_score * 100) if self.max_score > 0 else 0
        
        html_content = html_template.format(
            hostname=self.device_info['hostname'],
            config_file=Path(self.config_file).name,
            policy_name=self.policy['metadata']['policy_name'],
            policy_version=self.policy['metadata']['version'],
            timestamp=datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            grade=grade,
            grade_color=grade_colors.get(grade, '#95a5a6'),
            score=self.total_score,
            max_score=self.max_score,
            percentage=percentage,
            passed=self.passed_count,
            failed=self.failed_count,
            warned=self.warning_count,
            total=total,
            critical_high_checks=format_checks(critical_high),
            medium_low_checks=format_checks(medium_low),
            warning_checks=format_checks(warned),
            passed_checks=format_checks(passed, show_remediation=False)
        )
        
        with open(output_file, 'w') as f:
            f.write(html_content)
        
        print(f"✅ HTML report exported to: {output_file}")
    
    def export_json(self, output_file: str):
        """Export results to JSON format"""
        
        output = {
            'metadata': {
                'report_version': '2.0',
                'device_hostname': self.device_info['hostname'],
                'config_file': str(self.config_file),
                'policy': self.policy['metadata'],
                'timestamp': datetime.now().isoformat(),
                'total_checks': len(self.results),
                'standards': [
                    'Cisco NX-OS Software Hardening Guide (September 2025)',
                    'CIS Cisco NX-OS Benchmark v1.2.0',
                    'Cisco Nexus Security Configuration Guide Release 10.6(x)'
                ]
            },
            'summary': {
                'score': self.total_score,
                'max_score': self.max_score,
                'percentage': round((self.total_score / self.max_score * 100), 2) if self.max_score > 0 else 0,
                'grade': self.get_grade(),
                'passed': self.passed_count,
                'failed': self.failed_count,
                'warnings': self.warning_count,
                'risk_level': self._calculate_risk_level()
            },
            'device_info': self.device_info,
            'checks': self.results,
            'compliance_by_category': self._get_compliance_by_category(),
            'compliance_by_severity': self._get_compliance_by_severity()
        }
        
        with open(output_file, 'w') as f:
            json.dump(output, f, indent=2)
        
        print(f"✅ JSON report exported to: {output_file}")
    
    def export_csv(self, output_file: str):
        """Export results to CSV format"""
        
        with open(output_file, 'w', newline='') as f:
            fieldnames = ['id', 'name', 'category', 'severity', 'status', 'message', 
                         'score', 'max_score', 'cis_control', 'cisco_guide_section']
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            
            writer.writeheader()
            for result in self.results:
                row = {k: result.get(k, '') for k in fieldnames}
                writer.writerow(row)
        
        print(f"✅ CSV report exported to: {output_file}")
    
    def export_splunk_json(self, output_file: str):
        """Export results in Splunk-friendly JSON format"""
        
        splunk_events = []
        
        for result in self.results:
            event = {
                'time': datetime.now().isoformat(),
                'host': self.device_info['hostname'],
                'source': 'nxos_compliance_checker',
                'sourcetype': 'cisco:compliance',
                'event': {
                    'check_id': result['id'],
                    'check_name': result['name'],
                    'category': result['category'],
                    'severity': result['severity'],
                    'status': result['status'],
                    'message': result['message'],
                    'score': result['score'],
                    'max_score': result['max_score'],
                    'device': self.device_info['hostname'],
                    'config_file': str(self.config_file),
                    'policy_version': self.policy['metadata']['version'],
                    'cis_control': result.get('cis_control', 'N/A'),
                    'cisco_guide_section': result.get('cisco_guide_section', 'N/A')
                }
            }
            splunk_events.append(event)
        
        # Add summary event
        summary_event = {
            'time': datetime.now().isoformat(),
            'host': self.device_info['hostname'],
            'source': 'nxos_compliance_checker',
            'sourcetype': 'cisco:compliance:summary',
            'event': {
                'report_type': 'summary',
                'device': self.device_info['hostname'],
                'total_score': self.total_score,
                'max_score': self.max_score,
                'percentage': round((self.total_score / self.max_score * 100), 2) if self.max_score > 0 else 0,
                'grade': self.get_grade(),
                'passed': self.passed_count,
                'failed': self.failed_count,
                'warnings': self.warning_count,
                'risk_level': self._calculate_risk_level(),
                'config_file': str(self.config_file),
                'policy_version': self.policy['metadata']['version']
            }
        }
        splunk_events.append(summary_event)
        
        with open(output_file, 'w') as f:
            for event in splunk_events:
                f.write(json.dumps(event) + '\n')
        
        print(f"✅ Splunk JSON report exported to: {output_file}")
    
    def export_cef(self, output_file: str):
        """Export results in CEF (Common Event Format) for SIEM integration"""
        
        cef_events = []
        
        for result in self.results:
            # CEF format: CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
            severity_map = {'CRITICAL': 10, 'HIGH': 8, 'MEDIUM': 5, 'LOW': 3}
            cef_severity = severity_map.get(result['severity'], 5)
            
            extension = (
                f"deviceHostName={self.device_info['hostname']} "
                f"checkId={result['id']} "
                f"checkName={result['name']} "
                f"category={result['category']} "
                f"status={result['status']} "
                f"message={result['message']} "
                f"score={result['score']} "
                f"maxScore={result['max_score']}"
            )
            
            cef_event = (
                f"CEF:0|Cisco|NX-OS Compliance Checker|2.0|{result['id']}|"
                f"{result['name']}|{cef_severity}|{extension}"
            )
            cef_events.append(cef_event)
        
        with open(output_file, 'w') as f:
            f.write('\n'.join(cef_events))
        
        print(f"✅ CEF report exported to: {output_file}")
    
    def send_to_splunk_hec(self, hec_url: str, hec_token: str, index: str = 'network_security'):
        """Send results directly to Splunk HTTP Event Collector (HEC)"""
        
        headers = {
            'Authorization': f'Splunk {hec_token}',
            'Content-Type': 'application/json'
        }
        
        events = []
        
        for result in self.results:
            event = {
                'time': datetime.now().timestamp(),
                'host': self.device_info['hostname'],
                'source': 'nxos_compliance_checker',
                'sourcetype': 'cisco:compliance',
                'index': index,
                'event': {
                    'check_id': result['id'],
                    'check_name': result['name'],
                    'category': result['category'],
                    'severity': result['severity'],
                    'status': result['status'],
                    'message': result['message'],
                    'score': result['score'],
                    'device': self.device_info['hostname'],
                    'policy_version': self.policy['metadata']['version']
                }
            }
            events.append(event)
        
        try:
            # Send events in batches of 100
            batch_size = 100
            for i in range(0, len(events), batch_size):
                batch = events[i:i+batch_size]
                payload = '\n'.join([json.dumps(event) for event in batch])
                
                response = requests.post(
                    hec_url,
                    headers=headers,
                    data=payload,
                    verify=False  # For self-signed certs - adjust for production
                )
                
                if response.status_code == 200:
                    print(f"✅ Sent batch {i//batch_size + 1} to Splunk HEC ({len(batch)} events)")
                else:
                    print(f"❌ Failed to send batch to Splunk: {response.status_code} - {response.text}")
        
        except Exception as e:
            print(f"❌ Error sending to Splunk HEC: {e}")
    
    def _calculate_risk_level(self) -> str:
        """Calculate overall risk level"""
        if self.max_score == 0:
            return 'UNKNOWN'
        
        percentage = (self.total_score / self.max_score) * 100
        
        if percentage >= 90:
            return 'LOW'
        elif percentage >= 75:
            return 'MODERATE'
        elif percentage >= 60:
            return 'HIGH'
        else:
            return 'CRITICAL'
    
    def _get_compliance_by_category(self) -> Dict:
        """Get compliance percentage by category"""
        categories = {}
        
        for result in self.results:
            cat = result['category']
            if cat not in categories:
                categories[cat] = {'passed': 0, 'failed': 0, 'total': 0}
            
            categories[cat]['total'] += 1
            if result['status'] == 'PASS':
                categories[cat]['passed'] += 1
            elif result['status'] == 'FAIL':
                categories[cat]['failed'] += 1
        
        # Calculate percentages
        for cat in categories:
            total = categories[cat]['total']
            passed = categories[cat]['passed']
            categories[cat]['percentage'] = round((passed / total * 100), 2) if total > 0 else 0
        
        return categories
    
    def _get_compliance_by_severity(self) -> Dict:
        """Get compliance stats by severity"""
        severities = {'CRITICAL': [], 'HIGH': [], 'MEDIUM': [], 'LOW': []}
        
        for result in self.results:
            sev = result['severity']
            if sev in severities:
                severities[sev].append(result['status'])
        
        stats = {}
        for sev, statuses in severities.items():
            total = len(statuses)
            passed = statuses.count('PASS')
            failed = statuses.count('FAIL')
            warned = statuses.count('WARN')
            
            stats[sev] = {
                'total': total,
                'passed': passed,
                'failed': failed,
                'warned': warned,
                'percentage': round((passed / total * 100), 2) if total > 0 else 0
            }
        
        return stats


def main():
    """Main function"""
    parser = argparse.ArgumentParser(
        description='Enhanced NX-OS Security Compliance Checker v2.0',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic console output
  python nxos_compliance_checker_enhanced.py nexus.txt
  
  # Use custom policy
  python nxos_compliance_checker_enhanced.py nexus.txt --policy custom_policy.yaml
  
  # Generate HTML report
  python nxos_compliance_checker_enhanced.py nexus.txt --format html --output report.html
  
  # Generate Splunk-ready JSON
  python nxos_compliance_checker_enhanced.py nexus.txt --format splunk --output splunk.json
  
  # Send directly to Splunk HEC
  python nxos_compliance_checker_enhanced.py nexus.txt --splunk-hec https://splunk:8088/services/collector --splunk-token <token>
  
  # Multiple formats
  python nxos_compliance_checker_enhanced.py nexus.txt --format json --format csv --format html
        """
    )
    
    parser.add_argument('config_file', help='NX-OS device configuration file')
    parser.add_argument('--policy', help='YAML policy template file', default=None)
    parser.add_argument('--format', action='append', choices=['console', 'html', 'json', 'csv', 'splunk', 'cef'], 
                       default=[], help='Output format(s) - can specify multiple times')
    parser.add_argument('--output', help='Output file path', default=None)
    parser.add_argument('--splunk-hec', help='Splunk HEC URL', default=None)
    parser.add_argument('--splunk-token', help='Splunk HEC token', default=None)
    parser.add_argument('--splunk-index', help='Splunk index name', default='network_security')
    
    args = parser.parse_args()
    
    # Check if config file exists
    if not Path(args.config_file).exists():
        print(f"❌ Error: File '{args.config_file}' not found")
        sys.exit(1)
    
    # If no format specified, default to console
    if not args.format:
        args.format = ['console']
    
    # Run compliance checks
    print("🔍 Initializing Enhanced NX-OS Compliance Checker v2.0...")
    checker = EnhancedNXOSComplianceChecker(args.config_file, args.policy)
    checker.run_all_checks()
    
    # Display results to console (always)
    checker.display_results()
    
    # Export to requested formats
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    base_name = Path(args.config_file).stem
    
    for fmt in args.format:
        if fmt == 'console':
            continue  # Already displayed
        
        elif fmt == 'html':
            output_file = args.output or f"{base_name}_compliance_{timestamp}.html"
            checker.export_html(output_file)
        
        elif fmt == 'json':
            output_file = args.output or f"{base_name}_compliance_{timestamp}.json"
            checker.export_json(output_file)
        
        elif fmt == 'csv':
            output_file = args.output or f"{base_name}_compliance_{timestamp}.csv"
            checker.export_csv(output_file)
        
        elif fmt == 'splunk':
            output_file = args.output or f"{base_name}_splunk_{timestamp}.json"
            checker.export_splunk_json(output_file)
        
        elif fmt == 'cef':
            output_file = args.output or f"{base_name}_cef_{timestamp}.txt"
            checker.export_cef(output_file)
    
    # Send to Splunk HEC if requested
    if args.splunk_hec and args.splunk_token:
        print(f"\n📤 Sending results to Splunk HEC...")
        checker.send_to_splunk_hec(args.splunk_hec, args.splunk_token, args.splunk_index)
    
    print(f"\n✅ Compliance check completed successfully!")
    print(f"📊 Final Grade: {checker.get_grade()} ({checker.total_score}/{checker.max_score} points)")


if __name__ == '__main__':
    main()
