#!/usr/bin/env python3
"""
AWS Security Group Auditor
A comprehensive tool for auditing, analyzing, and remediating security group configurations
across AWS Organizations accounts.
"""

import boto3
import json
import argparse
import sys
from datetime import datetime
from typing import Dict, List, Any, Optional
from collections import defaultdict
import os

# ANSI color codes for better readability
class Colors:
    HEADER = '\033[95m'
    OKBLUE = '\033[94m'
    OKCYAN = '\033[96m'
    OKGREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'


class SecurityGroupAuditor:
    """Main auditor class for security group analysis."""

    def __init__(self, account_id: str, role_name: str = "OrganizationAccountAccessRole"):
        self.account_id = account_id
        self.role_name = role_name
        self.session = None
        self.ec2_client = None
        self.regions = []

    def assume_role(self):
        """Assume role in target account."""
        print(f"{Colors.OKBLUE}Assuming role {self.role_name} in account {self.account_id}...{Colors.ENDC}")

        sts_client = boto3.client('sts')
        role_arn = f"arn:aws:iam::{self.account_id}:role/{self.role_name}"

        try:
            response = sts_client.assume_role(
                RoleArn=role_arn,
                RoleSessionName='SecurityGroupAuditor'
            )

            credentials = response['Credentials']
            self.session = boto3.Session(
                aws_access_key_id=credentials['AccessKeyId'],
                aws_secret_access_key=credentials['SecretAccessKey'],
                aws_session_token=credentials['SessionToken']
            )
            print(f"{Colors.OKGREEN}✓ Successfully assumed role{Colors.ENDC}")
            return True
        except Exception as e:
            print(f"{Colors.FAIL}✗ Failed to assume role: {str(e)}{Colors.ENDC}")
            return False

    def get_all_regions(self) -> List[str]:
        """Get all enabled AWS regions."""
        ec2 = self.session.client('ec2', region_name='us-east-1')
        regions = ec2.describe_regions()['Regions']
        return [region['RegionName'] for region in regions]

    def get_sg_attachments(self, ec2_client, sg_id: str) -> Dict[str, List[str]]:
        """Find all resources attached to a security group."""
        attachments = {
            'ec2_instances': [],
            'network_interfaces': [],
            'lambda_functions': [],
            'rds_instances': [],
            'elb_load_balancers': [],
            'elbv2_load_balancers': []
        }

        try:
            # EC2 Instances
            instances = ec2_client.describe_instances(
                Filters=[{'Name': 'instance.group-id', 'Values': [sg_id]}]
            )
            for reservation in instances['Reservations']:
                for instance in reservation['Instances']:
                    attachments['ec2_instances'].append({
                        'id': instance['InstanceId'],
                        'state': instance['State']['Name']
                    })

            # Network Interfaces
            enis = ec2_client.describe_network_interfaces(
                Filters=[{'Name': 'group-id', 'Values': [sg_id]}]
            )
            for eni in enis['NetworkInterfaces']:
                attachments['network_interfaces'].append({
                    'id': eni['NetworkInterfaceId'],
                    'type': eni.get('InterfaceType', 'unknown'),
                    'description': eni.get('Description', '')
                })
        except Exception as e:
            print(f"{Colors.WARNING}Warning: Error checking attachments for {sg_id}: {str(e)}{Colors.ENDC}")

        try:
            # RDS Instances
            rds_client = self.session.client('rds', region_name=ec2_client.meta.region_name)
            db_instances = rds_client.describe_db_instances()
            for db in db_instances['DBInstances']:
                for vpc_sg in db.get('VpcSecurityGroups', []):
                    if vpc_sg['VpcSecurityGroupId'] == sg_id:
                        attachments['rds_instances'].append({
                            'id': db['DBInstanceIdentifier'],
                            'engine': db['Engine']
                        })
        except Exception as e:
            pass  # RDS might not be available in all regions

        try:
            # ELB Classic
            elb_client = self.session.client('elb', region_name=ec2_client.meta.region_name)
            load_balancers = elb_client.describe_load_balancers()
            for lb in load_balancers['LoadBalancerDescriptions']:
                if sg_id in lb.get('SecurityGroups', []):
                    attachments['elb_load_balancers'].append({
                        'name': lb['LoadBalancerName'],
                        'dns': lb['DNSName']
                    })

            # ELBv2 (ALB/NLB)
            elbv2_client = self.session.client('elbv2', region_name=ec2_client.meta.region_name)
            load_balancers_v2 = elbv2_client.describe_load_balancers()
            for lb in load_balancers_v2['LoadBalancers']:
                if sg_id in lb.get('SecurityGroups', []):
                    attachments['elbv2_load_balancers'].append({
                        'name': lb['LoadBalancerName'],
                        'type': lb['Type'],
                        'dns': lb['DNSName']
                    })
        except Exception as e:
            pass

        return attachments

    def audit(self, regions: Optional[List[str]] = None) -> Dict[str, Any]:
        """Audit all security groups in the account."""
        if not self.session:
            if not self.assume_role():
                return {}

        if not regions:
            print(f"{Colors.OKBLUE}Fetching all regions...{Colors.ENDC}")
            regions = self.get_all_regions()

        print(f"{Colors.OKBLUE}Auditing security groups across {len(regions)} regions...{Colors.ENDC}")

        audit_data = {
            'account_id': self.account_id,
            'timestamp': datetime.utcnow().isoformat(),
            'regions': {}
        }

        total_sgs = 0
        for region in regions:
            print(f"\n{Colors.OKCYAN}Scanning region: {region}{Colors.ENDC}")
            ec2_client = self.session.client('ec2', region_name=region)

            try:
                security_groups = ec2_client.describe_security_groups()['SecurityGroups']
                region_sgs = []

                for sg in security_groups:
                    sg_id = sg['GroupId']
                    print(f"  Analyzing {sg_id}...", end='\r')

                    attachments = self.get_sg_attachments(ec2_client, sg_id)

                    sg_data = {
                        'id': sg_id,
                        'name': sg['GroupName'],
                        'description': sg['Description'],
                        'vpc_id': sg.get('VpcId', 'EC2-Classic'),
                        'ingress_rules': sg['IpPermissions'],
                        'egress_rules': sg['IpPermissionsEgress'],
                        'attachments': attachments,
                        'tags': {tag['Key']: tag['Value'] for tag in sg.get('Tags', [])}
                    }

                    region_sgs.append(sg_data)
                    total_sgs += 1

                audit_data['regions'][region] = {
                    'security_groups': region_sgs,
                    'count': len(region_sgs)
                }

                print(f"  {Colors.OKGREEN}✓ Found {len(region_sgs)} security groups{Colors.ENDC}")

            except Exception as e:
                print(f"  {Colors.FAIL}✗ Error in region {region}: {str(e)}{Colors.ENDC}")
                audit_data['regions'][region] = {'error': str(e)}

        print(f"\n{Colors.OKGREEN}{Colors.BOLD}Audit complete: {total_sgs} security groups found{Colors.ENDC}")

        # Save audit data
        filename = f"audit_{self.account_id}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json"
        with open(filename, 'w') as f:
            json.dump(audit_data, f, indent=2, default=str)

        print(f"{Colors.OKGREEN}✓ Audit data saved to: {filename}{Colors.ENDC}")
        return audit_data

    def analyze_rule(self, rule: Dict, rule_type: str) -> List[Dict]:
        """Analyze a single security group rule for issues."""
        issues = []

        for ip_range in rule.get('IpRanges', []):
            cidr = ip_range.get('CidrIp', '')

            # Check for open to internet
            if cidr == '0.0.0.0/0':
                from_port = rule.get('FromPort', 'All')
                to_port = rule.get('ToPort', 'All')
                protocol = rule.get('IpProtocol', 'All')

                severity = 'high'
                message = f"{rule_type.upper()} rule allows traffic from anywhere (0.0.0.0/0)"

                # Check for dangerous ports
                dangerous_ports = {
                    22: 'SSH',
                    3389: 'RDP',
                    3306: 'MySQL',
                    5432: 'PostgreSQL',
                    1433: 'MSSQL',
                    27017: 'MongoDB',
                    6379: 'Redis',
                    9200: 'Elasticsearch'
                }

                if from_port in dangerous_ports or to_port in dangerous_ports:
                    port = from_port if from_port in dangerous_ports else to_port
                    severity = 'critical'
                    message = f"{rule_type.upper()} allows {dangerous_ports[port]} (port {port}) from anywhere - CRITICAL RISK"

                # All ports open
                if protocol == '-1' or (from_port == 0 and to_port == 65535):
                    severity = 'critical'
                    message = f"{rule_type.upper()} allows ALL traffic from anywhere - CRITICAL RISK"

                issues.append({
                    'severity': severity,
                    'type': f'unrestricted_{rule_type}',
                    'message': message,
                    'cidr': cidr,
                    'port_range': f"{from_port}-{to_port}",
                    'protocol': protocol,
                    'rule': rule
                })

            # Check for overly broad CIDR blocks
            elif cidr.endswith('/8') or cidr.endswith('/16'):
                issues.append({
                    'severity': 'medium',
                    'type': f'broad_cidr_{rule_type}',
                    'message': f"{rule_type.upper()} uses overly broad CIDR block: {cidr}",
                    'cidr': cidr,
                    'rule': rule
                })

        # Check IPv6
        for ipv6_range in rule.get('Ipv6Ranges', []):
            cidr = ipv6_range.get('CidrIpv6', '')
            if cidr == '::/0':
                issues.append({
                    'severity': 'high',
                    'type': f'unrestricted_{rule_type}_ipv6',
                    'message': f"{rule_type.upper()} allows traffic from anywhere (IPv6 ::/0)",
                    'cidr': cidr,
                    'rule': rule
                })

        return issues

    def advise(self, audit_file: str) -> Dict[str, Any]:
        """Analyze audit data and provide recommendations."""
        print(f"{Colors.OKBLUE}Loading audit data from {audit_file}...{Colors.ENDC}")

        with open(audit_file, 'r') as f:
            audit_data = json.load(f)

        recommendations = {
            'account_id': audit_data['account_id'],
            'audit_timestamp': audit_data['timestamp'],
            'analysis_timestamp': datetime.utcnow().isoformat(),
            'summary': {
                'total_security_groups': 0,
                'unused_security_groups': 0,
                'critical_issues': 0,
                'high_issues': 0,
                'medium_issues': 0,
                'low_issues': 0
            },
            'findings': []
        }

        for region, region_data in audit_data['regions'].items():
            if 'error' in region_data:
                continue

            for sg in region_data['security_groups']:
                recommendations['summary']['total_security_groups'] += 1

                finding = {
                    'region': region,
                    'security_group_id': sg['id'],
                    'security_group_name': sg['name'],
                    'vpc_id': sg['vpc_id'],
                    'issues': []
                }

                # Check if security group is unused
                has_attachments = any([
                    sg['attachments']['ec2_instances'],
                    sg['attachments']['network_interfaces'],
                    sg['attachments']['rds_instances'],
                    sg['attachments']['elb_load_balancers'],
                    sg['attachments']['elbv2_load_balancers']
                ])

                if not has_attachments and sg['name'] != 'default':
                    finding['issues'].append({
                        'severity': 'low',
                        'type': 'unused_security_group',
                        'message': 'Security group is not attached to any resources',
                        'remediation': f'Delete unused security group {sg["id"]}',
                        'remediation_action': 'delete_sg'
                    })
                    recommendations['summary']['unused_security_groups'] += 1
                    recommendations['summary']['low_issues'] += 1

                # Analyze ingress rules
                for rule in sg['ingress_rules']:
                    issues = self.analyze_rule(rule, 'ingress')
                    for issue in issues:
                        issue['remediation'] = self._get_remediation(sg, issue, 'ingress')
                        issue['remediation_action'] = 'modify_ingress'
                        finding['issues'].append(issue)
                        recommendations['summary'][f"{issue['severity']}_issues"] += 1

                # Analyze egress rules
                for rule in sg['egress_rules']:
                    issues = self.analyze_rule(rule, 'egress')
                    for issue in issues:
                        issue['remediation'] = self._get_remediation(sg, issue, 'egress')
                        issue['remediation_action'] = 'modify_egress'
                        finding['issues'].append(issue)
                        recommendations['summary'][f"{issue['severity']}_issues"] += 1

                if finding['issues']:
                    recommendations['findings'].append(finding)

        # Save recommendations
        filename = f"recommendations_{audit_data['account_id']}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json"
        with open(filename, 'w') as f:
            json.dump(recommendations, f, indent=2, default=str)

        # Print summary
        print(f"\n{Colors.BOLD}{Colors.HEADER}=== ANALYSIS SUMMARY ==={Colors.ENDC}")
        print(f"Total Security Groups: {recommendations['summary']['total_security_groups']}")
        print(f"Unused Security Groups: {recommendations['summary']['unused_security_groups']}")
        print(f"\n{Colors.FAIL}{Colors.BOLD}Critical Issues: {recommendations['summary']['critical_issues']}{Colors.ENDC}")
        print(f"{Colors.WARNING}High Issues: {recommendations['summary']['high_issues']}{Colors.ENDC}")
        print(f"{Colors.OKCYAN}Medium Issues: {recommendations['summary']['medium_issues']}{Colors.ENDC}")
        print(f"Low Issues: {recommendations['summary']['low_issues']}")
        print(f"\n{Colors.OKGREEN}✓ Recommendations saved to: {filename}{Colors.ENDC}")

        return recommendations

    def _get_remediation(self, sg: Dict, issue: Dict, direction: str) -> str:
        """Generate remediation advice for an issue."""
        sg_id = sg['id']

        if issue['type'].startswith('unrestricted_'):
            return f"Restrict {direction} rule to specific IP ranges instead of {issue.get('cidr', 'open access')}. " \
                   f"Consider using specific /32 CIDRs for individual hosts or /24-/28 for small networks."

        if issue['type'].startswith('broad_cidr_'):
            return f"Narrow the CIDR range from {issue.get('cidr', 'broad range')} to more specific subnets."

        return "Review and restrict this rule according to least privilege principle."

    def remediate(self, recommendations_file: str):
        """Interactive remediation of security group issues."""
        print(f"{Colors.OKBLUE}Loading recommendations from {recommendations_file}...{Colors.ENDC}")

        with open(recommendations_file, 'r') as f:
            recommendations = json.load(f)

        if not self.session:
            if not self.assume_role():
                return

        print(f"\n{Colors.BOLD}{Colors.HEADER}=== INTERACTIVE REMEDIATION ==={Colors.ENDC}")
        print(f"{Colors.WARNING}This will make changes to your AWS account. Proceed with caution.{Colors.ENDC}\n")

        for idx, finding in enumerate(recommendations['findings'], 1):
            print(f"\n{Colors.BOLD}[{idx}/{len(recommendations['findings'])}] Security Group: {finding['security_group_name']} ({finding['security_group_id']}){Colors.ENDC}")
            print(f"Region: {finding['region']}")
            print(f"VPC: {finding['vpc_id']}")
            print(f"Issues found: {len(finding['issues'])}\n")

            for issue_idx, issue in enumerate(finding['issues'], 1):
                severity_color = {
                    'critical': Colors.FAIL,
                    'high': Colors.WARNING,
                    'medium': Colors.OKCYAN,
                    'low': Colors.OKBLUE
                }.get(issue['severity'], '')

                print(f"  {severity_color}Issue {issue_idx}: [{issue['severity'].upper()}] {issue['message']}{Colors.ENDC}")
                print(f"  Remediation: {issue['remediation']}\n")

                response = input(f"  Remediate this issue? (y/n/skip-all/quit): ").lower().strip()

                if response == 'quit':
                    print(f"{Colors.WARNING}Remediation cancelled.{Colors.ENDC}")
                    return

                if response == 'skip-all':
                    print(f"{Colors.OKBLUE}Skipping remaining issues for this security group.{Colors.ENDC}")
                    break

                if response == 'y':
                    success = self._execute_remediation(
                        finding['region'],
                        finding['security_group_id'],
                        issue
                    )
                    if success:
                        print(f"  {Colors.OKGREEN}✓ Remediation applied successfully{Colors.ENDC}")
                    else:
                        print(f"  {Colors.FAIL}✗ Remediation failed{Colors.ENDC}")
                else:
                    print(f"  {Colors.OKBLUE}Skipped{Colors.ENDC}")

        print(f"\n{Colors.OKGREEN}{Colors.BOLD}Remediation session complete{Colors.ENDC}")

    def _execute_remediation(self, region: str, sg_id: str, issue: Dict) -> bool:
        """Execute a remediation action."""
        ec2_client = self.session.client('ec2', region_name=region)

        try:
            if issue['remediation_action'] == 'delete_sg':
                print(f"    Deleting security group {sg_id}...")
                ec2_client.delete_security_group(GroupId=sg_id)
                return True

            elif issue['remediation_action'] in ['modify_ingress', 'modify_egress']:
                rule = issue['rule']

                print(f"    This requires manual review. Suggested actions:")
                print(f"    - Review the rule: {rule}")
                print(f"    - Consider modifying or deleting via AWS Console")
                print(f"    {Colors.WARNING}Automatic rule modification skipped for safety{Colors.ENDC}")
                return False

        except Exception as e:
            print(f"    {Colors.FAIL}Error: {str(e)}{Colors.ENDC}")
            return False

        return False

    def report(self, recommendations_file: str, compare_file: Optional[str] = None,
               output_format: str = 'text'):
        """Generate a comprehensive audit report."""
        print(f"{Colors.OKBLUE}Generating report from {recommendations_file}...{Colors.ENDC}")

        with open(recommendations_file, 'r') as f:
            recommendations = json.load(f)

        report_data = {
            'report_timestamp': datetime.utcnow().isoformat(),
            'account_id': recommendations['account_id'],
            'audit_timestamp': recommendations['audit_timestamp'],
            'summary': recommendations['summary'],
            'findings': recommendations['findings'],
            'auditor_comments': '',
            'accepted_exceptions': []
        }

        # Compare with previous audit if provided
        if compare_file:
            print(f"{Colors.OKBLUE}Comparing with previous audit: {compare_file}...{Colors.ENDC}")
            drift_analysis = self._analyze_drift(recommendations_file, compare_file)
            report_data['drift_analysis'] = drift_analysis

        # Generate report filename
        report_filename = f"report_{recommendations['account_id']}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"

        if output_format == 'json':
            report_filename += '.json'
            with open(report_filename, 'w') as f:
                json.dump(report_data, f, indent=2, default=str)
        else:
            report_filename += '.txt'
            self._generate_text_report(report_data, report_filename)

        print(f"{Colors.OKGREEN}✓ Report saved to: {report_filename}{Colors.ENDC}")
        return report_data

    def _analyze_drift(self, current_file: str, previous_file: str) -> Dict:
        """Analyze drift between two audit files."""
        with open(current_file, 'r') as f:
            current = json.load(f)

        with open(previous_file, 'r') as f:
            previous = json.load(f)

        drift = {
            'previous_audit': previous.get('audit_timestamp', 'unknown'),
            'current_audit': current.get('audit_timestamp', 'unknown'),
            'summary': {
                'security_groups_added': 0,
                'security_groups_removed': 0,
                'new_critical_issues': 0,
                'new_high_issues': 0,
                'resolved_issues': 0
            },
            'changes': []
        }

        # Build SG sets
        previous_sgs = set()
        current_sgs = set()

        for finding in previous.get('findings', []):
            previous_sgs.add((finding['region'], finding['security_group_id']))

        for finding in current.get('findings', []):
            current_sgs.add((finding['region'], finding['security_group_id']))

        # Calculate differences
        drift['summary']['security_groups_added'] = len(current_sgs - previous_sgs)
        drift['summary']['security_groups_removed'] = len(previous_sgs - current_sgs)

        # Track new issues
        previous_issues = defaultdict(list)
        for finding in previous.get('findings', []):
            key = (finding['region'], finding['security_group_id'])
            previous_issues[key] = finding.get('issues', [])

        for finding in current.get('findings', []):
            key = (finding['region'], finding['security_group_id'])
            current_issues = finding.get('issues', [])
            prev_issues = previous_issues.get(key, [])

            if len(current_issues) > len(prev_issues):
                drift['changes'].append({
                    'type': 'new_issues',
                    'security_group': finding['security_group_name'],
                    'region': finding['region'],
                    'additional_issues': len(current_issues) - len(prev_issues)
                })

        return drift

    def _generate_text_report(self, report_data: Dict, filename: str):
        """Generate a text-based SOC2 style report."""
        with open(filename, 'w') as f:
            f.write("=" * 80 + "\n")
            f.write("AWS SECURITY GROUP AUDIT REPORT\n")
            f.write("SOC2 Compliance Review\n")
            f.write("=" * 80 + "\n\n")

            f.write(f"Report Generated: {report_data['report_timestamp']}\n")
            f.write(f"AWS Account ID: {report_data['account_id']}\n")
            f.write(f"Audit Timestamp: {report_data['audit_timestamp']}\n\n")

            f.write("-" * 80 + "\n")
            f.write("EXECUTIVE SUMMARY\n")
            f.write("-" * 80 + "\n\n")

            summary = report_data['summary']
            f.write(f"Total Security Groups Reviewed: {summary['total_security_groups']}\n")
            f.write(f"Unused Security Groups: {summary['unused_security_groups']}\n\n")

            f.write("Issues by Severity:\n")
            f.write(f"  • CRITICAL: {summary['critical_issues']}\n")
            f.write(f"  • HIGH:     {summary['high_issues']}\n")
            f.write(f"  • MEDIUM:   {summary['medium_issues']}\n")
            f.write(f"  • LOW:      {summary['low_issues']}\n\n")

            # Drift analysis if present
            if 'drift_analysis' in report_data:
                f.write("-" * 80 + "\n")
                f.write("DRIFT ANALYSIS (Comparison with Previous Audit)\n")
                f.write("-" * 80 + "\n\n")

                drift = report_data['drift_analysis']
                f.write(f"Previous Audit: {drift['previous_audit']}\n")
                f.write(f"Current Audit:  {drift['current_audit']}\n\n")

                f.write(f"Security Groups Added: {drift['summary']['security_groups_added']}\n")
                f.write(f"Security Groups Removed: {drift['summary']['security_groups_removed']}\n\n")

                if drift['changes']:
                    f.write("Notable Changes:\n")
                    for change in drift['changes']:
                        f.write(f"  • {change['type']}: {change['security_group']} "
                               f"({change['region']}) - {change.get('additional_issues', 0)} new issues\n")
                    f.write("\n")

            # Detailed findings
            f.write("-" * 80 + "\n")
            f.write("DETAILED FINDINGS\n")
            f.write("-" * 80 + "\n\n")

            for idx, finding in enumerate(report_data['findings'], 1):
                f.write(f"[{idx}] Security Group: {finding['security_group_name']}\n")
                f.write(f"    ID: {finding['security_group_id']}\n")
                f.write(f"    Region: {finding['region']}\n")
                f.write(f"    VPC: {finding['vpc_id']}\n")
                f.write(f"    Issues: {len(finding['issues'])}\n\n")

                for issue_idx, issue in enumerate(finding['issues'], 1):
                    f.write(f"    [{idx}.{issue_idx}] [{issue['severity'].upper()}] {issue['message']}\n")
                    f.write(f"        Recommendation: {issue['remediation']}\n\n")

                f.write("    Auditor Notes: _______________________________________________\n")
                f.write("    " + "_" * 60 + "\n\n")
                f.write("    Exception Status: [ ] Accepted  [ ] Remediated  [ ] In Progress\n")
                f.write("    Exception Justification: _____________________________________\n")
                f.write("    " + "_" * 60 + "\n\n")
                f.write("-" * 80 + "\n\n")

            # Sign-off section
            f.write("=" * 80 + "\n")
            f.write("AUDIT SIGN-OFF\n")
            f.write("=" * 80 + "\n\n")
            f.write("Auditor Name: ___________________________  Date: _______________\n\n")
            f.write("Reviewer Name: __________________________  Date: _______________\n\n")
            f.write("Approval Status: [ ] Approved  [ ] Approved with Exceptions  [ ] Rejected\n\n")
            f.write("Comments:\n")
            f.write("_" * 80 + "\n")
            f.write("_" * 80 + "\n")
            f.write("_" * 80 + "\n\n")


def main():
    parser = argparse.ArgumentParser(
        description='AWS Security Group Auditor - Audit, analyze, and remediate security group configurations',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run audit on an account
  %(prog)s --account 123456789012 --action audit

  # Analyze audit results
  %(prog)s --account 123456789012 --action advise --audit-file audit_123456789012_20260409_120000.json

  # Interactive remediation
  %(prog)s --account 123456789012 --action remediate --recommendations-file recommendations_123456789012_120000.json

  # Generate report with drift analysis
  %(prog)s --account 123456789012 --action report --recommendations-file recommendations_current.json --compare-with audit_previous.json
        """
    )

    parser.add_argument('--account', '-a', required=True,
                       help='AWS Account ID to audit')

    parser.add_argument('--action', required=True,
                       choices=['audit', 'advise', 'remediate', 'report'],
                       help='Action to perform')

    parser.add_argument('--role-name', default='OrganizationAccountAccessRole',
                       help='IAM role name to assume (default: OrganizationAccountAccessRole)')

    parser.add_argument('--regions', nargs='+',
                       help='Specific regions to audit (default: all regions)')

    parser.add_argument('--audit-file',
                       help='Audit file to analyze (required for advise action)')

    parser.add_argument('--recommendations-file',
                       help='Recommendations file (required for remediate/report actions)')

    parser.add_argument('--compare-with',
                       help='Previous audit file for drift analysis (optional for report action)')

    parser.add_argument('--output-format', choices=['text', 'json'], default='text',
                       help='Report output format (default: text)')

    args = parser.parse_args()

    print(f"{Colors.BOLD}{Colors.HEADER}")
    print("=" * 80)
    print("AWS SECURITY GROUP AUDITOR")
    print("=" * 80)
    print(Colors.ENDC)

    auditor = SecurityGroupAuditor(args.account, args.role_name)

    try:
        if args.action == 'audit':
            auditor.audit(args.regions)

        elif args.action == 'advise':
            if not args.audit_file:
                print(f"{Colors.FAIL}Error: --audit-file is required for advise action{Colors.ENDC}")
                sys.exit(1)
            auditor.advise(args.audit_file)

        elif args.action == 'remediate':
            if not args.recommendations_file:
                print(f"{Colors.FAIL}Error: --recommendations-file is required for remediate action{Colors.ENDC}")
                sys.exit(1)
            auditor.remediate(args.recommendations_file)

        elif args.action == 'report':
            if not args.recommendations_file:
                print(f"{Colors.FAIL}Error: --recommendations-file is required for report action{Colors.ENDC}")
                sys.exit(1)
            auditor.report(args.recommendations_file, args.compare_with, args.output_format)

    except KeyboardInterrupt:
        print(f"\n{Colors.WARNING}Operation cancelled by user{Colors.ENDC}")
        sys.exit(1)
    except Exception as e:
        print(f"\n{Colors.FAIL}Fatal error: {str(e)}{Colors.ENDC}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
