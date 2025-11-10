#!/usr/bin/env python3
"""
Template-Driven Network Compliance Checker
==========================================

Advanced compliance checker using YAML policy templates.
Supports multiple check types and comprehensive reporting.

Requirements:
    pip install ciscoconfparse2 pyyaml jinja2

Usage:
    python template_compliance_checker.py config.txt
    python template_compliance_checker.py config.txt --policy custom_policy.yaml
    python template_compliance_checker.py config.txt --format json
    python template_compliance_checker.py config.txt --output report.html
"""

from ciscoconfparse2 import CiscoConfParse
import yaml
import sys
import json
import csv
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Tuple, Any
import argparse
import re


class TemplateComplianceChecker:
    """Template-driven compliance checker using YAML policies"""
    
    def __init__(self, config_file: str, policy_file: str = None):
        """
        Initialize checker with config and policy files
        
        Args:
            config_file: Path to device configuration file
            policy_file: Path to YAML policy template (optional)
        """
        self.config_file = config_file
        self.parse = CiscoConfParse(config_file, syntax='ios')
        
        # Load policy template
        if policy_file is None:
            policy_file = Path(__file__).parent / "ios_compliance_policy.yaml"
        
        with open(policy_file, 'r') as f:
            self.policy = yaml.safe_load(f)
        
        self.results = []
        self.passed_count = 0
        self.failed_count = 0
        self.warning_count = 0
        self.total_score = 0
        self.max_score = 0
        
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
            return ('PASS', f'Pattern correctly absent')
        else:
            return ('FAIL', f'Insecure configuration found: {objs[0].text}')
    
    def check_vty_lines(self, check: Dict) -> Tuple[str, str]:
        """
        Check VTY line configurations
        
        Args:
            check: Check definition from policy
            
        Returns:
            Tuple of (status, message)
        """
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
    
    def check_console_line(self, check: Dict) -> Tuple[str, str]:
        """
        Check console line configuration
        
        Args:
            check: Check definition from policy
            
        Returns:
            Tuple of (status, message)
        """
        parent_pattern = check['parent_pattern']
        child_pattern = check['child_pattern']
        
        console_lines = self.parse.find_objects(parent_pattern)
        
        if not console_lines:
            return ('WARN', 'No console lines found')
        
        for console in console_lines:
            children = console.re_search_children(child_pattern)
            if not children:
                return ('FAIL', f'{console.text}: missing {child_pattern}')
        
        return ('PASS', 'Console configured correctly')
    
    def check_interface(self, check: Dict) -> Tuple[str, str]:
        """
        Check interface configurations
        
        Args:
            check: Check definition from policy
            
        Returns:
            Tuple of (status, message)
        """
        interface_pattern = check.get('interface_pattern')
        interface_not_pattern = check.get('interface_not_pattern')
        
        interfaces = self.parse.find_objects(r'^interface')
        
        # Skip loopback and null interfaces
        active_interfaces = [
            intf for intf in interfaces 
            if not re.search(r'Loopback|Null', intf.text)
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
            return ('FAIL', f'{len(failed_interfaces)} interface(s) failed: {", ".join(failed_interfaces[:3])}...')
        else:
            return ('PASS', f'{len(active_interfaces)} interface(s) configured correctly')
    
    def check_interface_description(self, check: Dict) -> Tuple[str, str]:
        """
        Check if interfaces have descriptions
        
        Args:
            check: Check definition from policy
            
        Returns:
            Tuple of (status, message)
        """
        interfaces = self.parse.find_objects(r'^interface')
        
        interfaces_without_desc = []
        
        for intf in interfaces:
            # Skip Loopback and Null interfaces
            if re.search(r'Loopback|Null', intf.text):
                continue
            
            # Check if this interface has a description
            description = intf.re_search_children(r'description')
            
            if not description:
                interfaces_without_desc.append(intf.text)
        
        if interfaces_without_desc:
            return ('WARN', f'{len(interfaces_without_desc)} interface(s) missing descriptions')
        else:
            return ('PASS', 'All interfaces have descriptions')
    
    def check_bgp(self, check: Dict) -> Tuple[str, str]:
        """
        Check BGP configuration
        
        Args:
            check: Check definition from policy
            
        Returns:
            Tuple of (status, message)
        """
        parent_pattern = check['parent_pattern']
        child_pattern = check['child_pattern']
        
        bgp_sections = self.parse.find_objects(parent_pattern)
        
        if not bgp_sections:
            return ('INFO', 'BGP not configured')
        
        for bgp in bgp_sections:
            children = bgp.re_search_children(child_pattern)
            if not children:
                return ('FAIL', f'BGP configuration missing: {child_pattern}')
        
        return ('PASS', 'BGP configured with security features')
    
    def check_ospf(self, check: Dict) -> Tuple[str, str]:
        """
        Check OSPF configuration
        
        Args:
            check: Check definition from policy
            
        Returns:
            Tuple of (status, message)
        """
        parent_pattern = check['parent_pattern']
        child_pattern = check['child_pattern']
        
        ospf_sections = self.parse.find_objects(parent_pattern)
        
        if not ospf_sections:
            return ('INFO', 'OSPF not configured')
        
        for ospf in ospf_sections:
            children = ospf.re_search_children(child_pattern)
            if not children:
                return ('FAIL', f'OSPF configuration missing: {child_pattern}')
        
        return ('PASS', 'OSPF configured with security features')
    
    def check_presence_or_interface(self, check: Dict) -> Tuple[str, str]:
        """
        Check if pattern is present globally OR on interfaces
        
        Args:
            check: Check definition from policy
            
        Returns:
            Tuple of (status, message)
        """
        global_pattern = check['pattern']
        interface_pattern = check.get('interface_pattern')
        
        # Check for global configuration
        global_objs = self.parse.find_objects(global_pattern)
        if global_objs:
            return ('PASS', f'Configured globally: {global_objs[0].text}')
        
        # Check on interfaces
        if interface_pattern:
            interfaces = self.parse.find_objects(r'^interface')
            configured_count = 0
            
            for intf in interfaces:
                # Skip Loopback and Null interfaces
                if re.search(r'Loopback|Null', intf.text):
                    continue
                
                children = intf.re_search_children(interface_pattern)
                if children:
                    configured_count += 1
            
            if configured_count > 0:
                return ('PASS', f'Configured on {configured_count} interface(s)')
        
        return ('FAIL', 'Not configured globally or on interfaces')
    
    def execute_check(self, check: Dict) -> Dict:
        """
        Execute a single compliance check
        
        Args:
            check: Check definition from policy
            
        Returns:
            Check result dictionary
        """
        check_type = check['check_type']
        
        # Route to appropriate check method
        check_methods = {
            'presence': self.check_presence,
            'absence': self.check_absence,
            'vty_check': self.check_vty_lines,
            'console_check': self.check_console_line,
            'interface_check': self.check_interface,
            'interface_description': self.check_interface_description,
            'bgp_check': self.check_bgp,
            'ospf_check': self.check_ospf,
            'presence_or_interface': self.check_presence_or_interface,
        }
        
        if check_type not in check_methods:
            status = 'ERROR'
            message = f'Unknown check type: {check_type}'
        else:
            try:
                status, message = check_methods[check_type](check)
            except Exception as e:
                status = 'ERROR'
                message = f'Check failed: {str(e)}'
        
        # Calculate score
        severity = check['severity']
        weight = self.policy['scoring']['weights'][severity]
        
        if status == 'PASS':
            score = weight
            self.passed_count += 1
        elif status == 'FAIL':
            score = 0
            self.failed_count += 1
        elif status == 'WARN':
            score = weight // 2
            self.warning_count += 1
        else:  # INFO or ERROR
            score = weight  # Don't penalize for N/A checks
        
        self.total_score += score
        self.max_score += weight
        
        result = {
            'id': check['id'],
            'name': check['name'],
            'category': check['category'],
            'severity': severity,
            'status': status,
            'message': message,
            'remediation': check['remediation'],
            'reference': check['reference'],
            'score': score,
            'max_score': weight
        }
        
        return result
    
    def run_all_checks(self) -> List[Dict]:
        """
        Run all compliance checks from policy
        
        Returns:
            List of check results
        """
        print(f"\n{'='*80}")
        print(f"Template-Driven Compliance Check: {Path(self.config_file).name}")
        print(f"Policy: {self.policy['metadata']['policy_name']} v{self.policy['metadata']['version']}")
        print(f"{'='*80}\n")
        
        # Run checks for each plane
        for plane in ['management_plane', 'control_plane', 'data_plane']:
            if plane in self.policy:
                print(f"Running {plane.replace('_', ' ').title()} checks...")
                for check in self.policy[plane]:
                    result = self.execute_check(check)
                    self.results.append(result)
        
        return self.results
    
    def get_grade(self) -> str:
        """
        Calculate letter grade based on score
        
        Returns:
            Letter grade
        """
        if self.max_score == 0:
            return 'N/A'
        
        percentage = (self.total_score / self.max_score) * 100
        thresholds = self.policy['scoring']['thresholds']
        
        if percentage >= thresholds['excellent']:
            return 'A'
        elif percentage >= thresholds['good']:
            return 'B'
        elif percentage >= thresholds['fair']:
            return 'C'
        elif percentage >= thresholds['poor']:
            return 'D'
        else:
            return 'F'
    
    def display_results(self):
        """Display check results in formatted table"""
        
        # Group by status
        failed = [r for r in self.results if r['status'] == 'FAIL']
        warned = [r for r in self.results if r['status'] == 'WARN']
        passed = [r for r in self.results if r['status'] == 'PASS']
        
        # Display failed checks first (most important)
        if failed:
            print(f"\n{'='*80}")
            print("âŒ FAILED CHECKS (Require Immediate Attention)")
            print(f"{'='*80}")
            self._print_results_table(failed)
        
        # Display warnings
        if warned:
            print(f"\n{'='*80}")
            print("âš ï¸  WARNINGS (Recommended Improvements)")
            print(f"{'='*80}")
            self._print_results_table(warned)
        
        # Summary
        print(f"\n{'='*80}")
        print("ðŸ“Š COMPLIANCE SUMMARY")
        print(f"{'='*80}")
        
        percentage = (self.total_score / self.max_score * 100) if self.max_score > 0 else 0
        grade = self.get_grade()
        
        print(f"\nOverall Score: {self.total_score}/{self.max_score} ({percentage:.1f}%) - Grade: {grade}")
        print(f"\n{'Status':<15} {'Count':<10} {'Percentage':<15}")
        print(f"{'-'*40}")
        
        total_checks = len(self.results)
        print(f"{'âœ… Passed':<15} {self.passed_count:<10} {(self.passed_count/total_checks*100):.1f}%")
        print(f"{'âŒ Failed':<15} {self.failed_count:<10} {(self.failed_count/total_checks*100):.1f}%")
        print(f"{'âš ï¸  Warnings':<15} {self.warning_count:<10} {(self.warning_count/total_checks*100):.1f}%")
        print(f"{'Total':<15} {total_checks:<10} 100.0%")
        
        # Severity breakdown
        print(f"\n{'Severity':<15} {'Failed':<10} {'Warned':<10} {'Passed':<10}")
        print(f"{'-'*45}")
        
        for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            sev_results = [r for r in self.results if r['severity'] == severity]
            sev_failed = len([r for r in sev_results if r['status'] == 'FAIL'])
            sev_warned = len([r for r in sev_results if r['status'] == 'WARN'])
            sev_passed = len([r for r in sev_results if r['status'] == 'PASS'])
            
            if sev_results:
                print(f"{severity:<15} {sev_failed:<10} {sev_warned:<10} {sev_passed:<10}")
        
        print(f"\n{'='*80}\n")
    
    def _print_results_table(self, results: List[Dict]):
        """Print results in table format"""
        print(f"\n{'ID':<10} {'Severity':<10} {'Check Name':<40} {'Status':<10}")
        print(f"{'-'*80}")
        
        for result in results:
            status_icon = {
                'PASS': 'âœ…',
                'FAIL': 'âŒ',
                'WARN': 'âš ï¸',
                'INFO': 'â„¹ï¸',
                'ERROR': 'ðŸ”´'
            }.get(result['status'], '?')
            
            print(f"{result['id']:<10} {result['severity']:<10} {result['name']:<40} {status_icon}")
            print(f"  â””â”€ {result['message'][:70]}")
    
    def export_html(self, output_file: str):
        """Export results to HTML report"""
        
        html_template = """<!DOCTYPE html>
<html>
<head>
    <title>Network Compliance Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background-color: #f5f5f5; }}
        .header {{ background-color: #2c3e50; color: white; padding: 20px; border-radius: 5px; }}
        .summary {{ background-color: white; padding: 20px; margin: 20px 0; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        .grade {{ font-size: 48px; font-weight: bold; color: {grade_color}; }}
        .section {{ background-color: white; padding: 20px; margin: 20px 0; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
        th {{ background-color: #34495e; color: white; padding: 12px; text-align: left; }}
        td {{ padding: 10px; border-bottom: 1px solid #ddd; }}
        .CRITICAL {{ color: #e74c3c; font-weight: bold; }}
        .HIGH {{ color: #e67e22; font-weight: bold; }}
        .MEDIUM {{ color: #f39c12; }}
        .LOW {{ color: #95a5a6; }}
        .PASS {{ color: #27ae60; }}
        .FAIL {{ color: #e74c3c; }}
        .WARN {{ color: #f39c12; }}
        .remediation {{ background-color: #ecf0f1; padding: 10px; margin-top: 5px; border-left: 4px solid #3498db; font-family: monospace; font-size: 12px; white-space: pre-wrap; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>ðŸ”’ Network Security Compliance Report</h1>
        <p>Device Configuration: {config_file}</p>
        <p>Policy: {policy_name} v{policy_version}</p>
        <p>Generated: {timestamp}</p>
    </div>
    
    <div class="summary">
        <h2>Overall Compliance Score</h2>
        <div class="grade">{grade}</div>
        <p><strong>{score}/{max_score}</strong> points ({percentage:.1f}%)</p>
        <table>
            <tr>
                <th>Status</th>
                <th>Count</th>
                <th>Percentage</th>
            </tr>
            <tr>
                <td>âœ… Passed</td>
                <td>{passed}</td>
                <td>{passed_pct:.1f}%</td>
            </tr>
            <tr>
                <td>âŒ Failed</td>
                <td>{failed}</td>
                <td>{failed_pct:.1f}%</td>
            </tr>
            <tr>
                <td>âš ï¸ Warnings</td>
                <td>{warned}</td>
                <td>{warned_pct:.1f}%</td>
            </tr>
        </table>
    </div>
    
    <div class="section">
        <h2>âŒ Failed Checks</h2>
        {failed_checks}
    </div>
    
    <div class="section">
        <h2>âš ï¸ Warning Checks</h2>
        {warning_checks}
    </div>
    
    <div class="section">
        <h2>âœ… Passed Checks</h2>
        <p>{passed} checks passed successfully</p>
    </div>
</body>
</html>"""
        
        def format_checks(checks):
            if not checks:
                return "<p>None</p>"
            
            html = "<table><tr><th>ID</th><th>Check</th><th>Severity</th><th>Message</th></tr>"
            for check in checks:
                html += f"""
                <tr>
                    <td>{check['id']}</td>
                    <td>{check['name']}</td>
                    <td class="{check['severity']}">{check['severity']}</td>
                    <td>{check['message']}</td>
                </tr>
                <tr>
                    <td colspan="4">
                        <div class="remediation"><strong>Remediation:</strong>\n{check['remediation']}</div>
                    </td>
                </tr>
                """
            html += "</table>"
            return html
        
        failed = [r for r in self.results if r['status'] == 'FAIL']
        warned = [r for r in self.results if r['status'] == 'WARN']
        
        grade = self.get_grade()
        grade_colors = {'A': '#27ae60', 'B': '#2ecc71', 'C': '#f39c12', 'D': '#e67e22', 'F': '#e74c3c'}
        
        total = len(self.results)
        percentage = (self.total_score / self.max_score * 100) if self.max_score > 0 else 0
        
        html_content = html_template.format(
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
            passed_pct=(self.passed_count/total*100) if total > 0 else 0,
            failed=self.failed_count,
            failed_pct=(self.failed_count/total*100) if total > 0 else 0,
            warned=self.warning_count,
            warned_pct=(self.warning_count/total*100) if total > 0 else 0,
            failed_checks=format_checks(failed),
            warning_checks=format_checks(warned)
        )
        
        with open(output_file, 'w') as f:
            f.write(html_content)
        
        print(f"âœ… HTML report exported to: {output_file}")
    
    def export_json(self, output_file: str):
        """Export results to JSON"""
        
        output = {
            'metadata': {
                'config_file': str(self.config_file),
                'policy': self.policy['metadata'],
                'timestamp': datetime.now().isoformat(),
                'total_checks': len(self.results)
            },
            'summary': {
                'score': self.total_score,
                'max_score': self.max_score,
                'percentage': (self.total_score / self.max_score * 100) if self.max_score > 0 else 0,
                'grade': self.get_grade(),
                'passed': self.passed_count,
                'failed': self.failed_count,
                'warnings': self.warning_count
            },
            'results': self.results
        }
        
        with open(output_file, 'w') as f:
            json.dump(output, f, indent=2)
        
        print(f"âœ… JSON report exported to: {output_file}")
    
    def export_csv(self, output_file: str):
        """Export results to CSV"""
        
        with open(output_file, 'w', newline='') as f:
            fieldnames = ['id', 'name', 'category', 'severity', 'status', 'message', 'score', 'max_score']
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            
            writer.writeheader()
            for result in self.results:
                row = {k: result[k] for k in fieldnames}
                writer.writerow(row)
        
        print(f"âœ… CSV report exported to: {output_file}")


def main():
    """Main function"""
    parser = argparse.ArgumentParser(
        description='Template-Driven Network Compliance Checker',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python template_compliance_checker.py router-config.txt
  python template_compliance_checker.py config.txt --policy custom_policy.yaml
  python template_compliance_checker.py config.txt --format json --output report.json
  python template_compliance_checker.py config.txt --format html --output report.html
        """
    )
    
    parser.add_argument('config_file', help='Device configuration file')
    parser.add_argument('--policy', help='YAML policy template file', default=None)
    parser.add_argument('--format', choices=['console', 'html', 'json', 'csv'], 
                       default='console', help='Output format')
    parser.add_argument('--output', help='Output file path', default=None)
    
    args = parser.parse_args()
    
    # Check if config file exists
    if not Path(args.config_file).exists():
        print(f"âŒ Error: File '{args.config_file}' not found")
        sys.exit(1)
    
    # Run compliance checks
    checker = TemplateComplianceChecker(args.config_file, args.policy)
    checker.run_all_checks()
    
    # Display results
    checker.display_results()
    
    # Export to requested format
    if args.format == 'html':
        output_file = args.output or f"compliance_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        checker.export_html(output_file)
    elif args.format == 'json':
        output_file = args.output or f"compliance_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        checker.export_json(output_file)
    elif args.format == 'csv':
        output_file = args.output or f"compliance_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        checker.export_csv(output_file)


if __name__ == '__main__':
    main()
