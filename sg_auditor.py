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

    @staticmethod
    def get_all_accounts() -> List[Dict[str, str]]:
        """Get all accounts in the AWS Organization."""
        print(f"{Colors.OKBLUE}Fetching all accounts from AWS Organizations...{Colors.ENDC}")

        try:
            org_client = boto3.client('organizations')
            accounts = []
            paginator = org_client.get_paginator('list_accounts')

            for page in paginator.paginate():
                for account in page['Accounts']:
                    if account['Status'] == 'ACTIVE':
                        accounts.append({
                            'id': account['Id'],
                            'name': account['Name'],
                            'email': account['Email']
                        })

            print(f"{Colors.OKGREEN}✓ Found {len(accounts)} active accounts{Colors.ENDC}")
            return accounts

        except Exception as e:
            print(f"{Colors.FAIL}✗ Failed to list accounts: {str(e)}{Colors.ENDC}")
            print(f"{Colors.WARNING}Note: This requires organizations:ListAccounts permission{Colors.ENDC}")
            sys.exit(1)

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
                # Skip default security groups
                if sg['name'] == 'default':
                    continue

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

                if not has_attachments:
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

        # Save recommendations JSON
        json_filename = f"recommendations_{audit_data['account_id']}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json"
        with open(json_filename, 'w') as f:
            json.dump(recommendations, f, indent=2, default=str)

        # Print summary
        print(f"\n{Colors.BOLD}{Colors.HEADER}=== ANALYSIS SUMMARY ==={Colors.ENDC}")
        print(f"Total Security Groups: {recommendations['summary']['total_security_groups']}")
        print(f"Unused Security Groups: {recommendations['summary']['unused_security_groups']}")
        print(f"\n{Colors.FAIL}{Colors.BOLD}Critical Issues: {recommendations['summary']['critical_issues']}{Colors.ENDC}")
        print(f"{Colors.WARNING}High Issues: {recommendations['summary']['high_issues']}{Colors.ENDC}")
        print(f"{Colors.OKCYAN}Medium Issues: {recommendations['summary']['medium_issues']}{Colors.ENDC}")
        print(f"Low Issues: {recommendations['summary']['low_issues']}")

        # Generate and save markdown report
        md_filename = f"recommendations_{audit_data['account_id']}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.md"
        self._generate_markdown_advise(recommendations, md_filename)

        print(f"\n{Colors.OKGREEN}✓ Recommendations saved to:{Colors.ENDC}")
        print(f"  - JSON: {json_filename}")
        print(f"  - Markdown: {md_filename}")

        return recommendations

    def _generate_markdown_advise(self, recommendations: Dict, filename: str):
        """Generate a markdown report for advise results."""
        with open(filename, 'w') as f:
            f.write(f"# Security Group Analysis Report\n\n")
            f.write(f"**Account ID:** {recommendations['account_id']}  \n")
            f.write(f"**Audit Timestamp:** {recommendations['audit_timestamp']}  \n")
            f.write(f"**Analysis Timestamp:** {recommendations['analysis_timestamp']}  \n\n")

            # Summary table
            f.write("## Summary\n\n")
            f.write("| Metric | Count |\n")
            f.write("|--------|-------|\n")
            summary = recommendations['summary']
            f.write(f"| Total Security Groups | {summary['total_security_groups']} |\n")
            f.write(f"| Unused Security Groups | {summary['unused_security_groups']} |\n")
            f.write(f"| 🔴 Critical Issues | {summary['critical_issues']} |\n")
            f.write(f"| 🟠 High Issues | {summary['high_issues']} |\n")
            f.write(f"| 🟡 Medium Issues | {summary['medium_issues']} |\n")
            f.write(f"| 🔵 Low Issues | {summary['low_issues']} |\n")
            f.write(f"| **Total Issues** | **{summary['critical_issues'] + summary['high_issues'] + summary['medium_issues'] + summary['low_issues']}** |\n\n")

            # Detailed findings by severity
            f.write("## Findings by Severity\n\n")

            for severity in ['critical', 'high', 'medium', 'low']:
                severity_findings = [f for f in recommendations['findings']
                                   if any(i['severity'] == severity for i in f['issues'])]

                if not severity_findings:
                    continue

                severity_icons = {
                    'critical': '🔴',
                    'high': '🟠',
                    'medium': '🟡',
                    'low': '🔵'
                }

                f.write(f"### {severity_icons[severity]} {severity.upper()} Severity\n\n")

                for finding in severity_findings:
                    severity_issues = [i for i in finding['issues'] if i['severity'] == severity]
                    if not severity_issues:
                        continue

                    f.write(f"#### {finding['security_group_name']} (`{finding['security_group_id']}`)\n\n")
                    f.write(f"**Region:** {finding['region']}  \n")
                    f.write(f"**VPC:** {finding['vpc_id']}  \n\n")

                    f.write("| Issue | Remediation |\n")
                    f.write("|-------|-------------|\n")

                    for issue in severity_issues:
                        message = issue['message'].replace('|', '\\|')
                        remediation = issue['remediation'].replace('|', '\\|')
                        f.write(f"| {message} | {remediation} |\n")

                    f.write("\n")

            # All findings table
            f.write("## All Findings (Detailed)\n\n")
            f.write("| Region | Security Group | VPC | Severity | Issue | Remediation |\n")
            f.write("|--------|----------------|-----|----------|-------|-------------|\n")

            for finding in recommendations['findings']:
                for issue in finding['issues']:
                    severity_icon = {
                        'critical': '🔴',
                        'high': '🟠',
                        'medium': '🟡',
                        'low': '🔵'
                    }.get(issue['severity'], '')

                    message = issue['message'].replace('|', '\\|').replace('\n', ' ')
                    remediation = issue['remediation'].replace('|', '\\|').replace('\n', ' ')

                    f.write(f"| {finding['region']} | {finding['security_group_name']} (`{finding['security_group_id']}`) | "
                           f"{finding['vpc_id']} | {severity_icon} {issue['severity'].upper()} | {message} | {remediation} |\n")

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

        # Track remediation actions
        remediation_log = {
            'account_id': recommendations['account_id'],
            'timestamp': datetime.utcnow().isoformat(),
            'actions': []
        }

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
                    break

                if response == 'skip-all':
                    print(f"{Colors.OKBLUE}Skipping remaining issues for this security group.{Colors.ENDC}")
                    # Log skipped issues
                    for skip_issue in finding['issues'][issue_idx-1:]:
                        remediation_log['actions'].append({
                            'region': finding['region'],
                            'security_group_id': finding['security_group_id'],
                            'security_group_name': finding['security_group_name'],
                            'issue': skip_issue['message'],
                            'severity': skip_issue['severity'],
                            'action_taken': 'skipped',
                            'success': None
                        })
                    break

                if response == 'y':
                    success = self._execute_remediation(
                        finding['region'],
                        finding['security_group_id'],
                        issue
                    )
                    if success:
                        print(f"  {Colors.OKGREEN}✓ Remediation applied successfully{Colors.ENDC}")
                        action_taken = 'remediated'
                    else:
                        print(f"  {Colors.FAIL}✗ Remediation failed{Colors.ENDC}")
                        action_taken = 'failed'

                    remediation_log['actions'].append({
                        'region': finding['region'],
                        'security_group_id': finding['security_group_id'],
                        'security_group_name': finding['security_group_name'],
                        'issue': issue['message'],
                        'severity': issue['severity'],
                        'action_taken': action_taken,
                        'success': success
                    })
                else:
                    print(f"  {Colors.OKBLUE}Skipped{Colors.ENDC}")
                    remediation_log['actions'].append({
                        'region': finding['region'],
                        'security_group_id': finding['security_group_id'],
                        'security_group_name': finding['security_group_name'],
                        'issue': issue['message'],
                        'severity': issue['severity'],
                        'action_taken': 'skipped',
                        'success': None
                    })

        # Save remediation log
        json_filename = f"remediation_log_{recommendations['account_id']}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json"
        with open(json_filename, 'w') as f:
            json.dump(remediation_log, f, indent=2, default=str)

        # Generate markdown summary
        md_filename = f"remediation_log_{recommendations['account_id']}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.md"
        self._generate_markdown_remediation(remediation_log, md_filename)

        # Print summary
        print(f"\n{Colors.OKGREEN}{Colors.BOLD}Remediation session complete{Colors.ENDC}")

        remediated = sum(1 for a in remediation_log['actions'] if a['action_taken'] == 'remediated' and a['success'])
        failed = sum(1 for a in remediation_log['actions'] if a['action_taken'] == 'failed')
        skipped = sum(1 for a in remediation_log['actions'] if a['action_taken'] == 'skipped')

        print(f"\n{Colors.BOLD}Summary:{Colors.ENDC}")
        print(f"  {Colors.OKGREEN}Remediated: {remediated}{Colors.ENDC}")
        print(f"  {Colors.FAIL}Failed: {failed}{Colors.ENDC}")
        print(f"  {Colors.OKBLUE}Skipped: {skipped}{Colors.ENDC}")

        print(f"\n{Colors.OKGREEN}✓ Remediation log saved to:{Colors.ENDC}")
        print(f"  - JSON: {json_filename}")
        print(f"  - Markdown: {md_filename}")

    def _generate_markdown_remediation(self, remediation_log: Dict, filename: str):
        """Generate a markdown report for remediation actions."""
        with open(filename, 'w') as f:
            f.write(f"# Security Group Remediation Log\n\n")
            f.write(f"**Account ID:** {remediation_log['account_id']}  \n")
            f.write(f"**Timestamp:** {remediation_log['timestamp']}  \n\n")

            # Summary
            remediated = sum(1 for a in remediation_log['actions'] if a['action_taken'] == 'remediated' and a['success'])
            failed = sum(1 for a in remediation_log['actions'] if a['action_taken'] == 'failed')
            skipped = sum(1 for a in remediation_log['actions'] if a['action_taken'] == 'skipped')

            f.write("## Summary\n\n")
            f.write("| Status | Count |\n")
            f.write("|--------|-------|\n")
            f.write(f"| ✅ Remediated | {remediated} |\n")
            f.write(f"| ❌ Failed | {failed} |\n")
            f.write(f"| ⏭️ Skipped | {skipped} |\n")
            f.write(f"| **Total Actions** | **{len(remediation_log['actions'])}** |\n\n")

            # Detailed actions
            f.write("## Detailed Actions\n\n")
            f.write("| Region | Security Group | Severity | Issue | Action | Status |\n")
            f.write("|--------|----------------|----------|-------|--------|--------|\n")

            for action in remediation_log['actions']:
                severity_icon = {
                    'critical': '🔴',
                    'high': '🟠',
                    'medium': '🟡',
                    'low': '🔵'
                }.get(action['severity'], '')

                status_icon = {
                    'remediated': '✅',
                    'failed': '❌',
                    'skipped': '⏭️'
                }.get(action['action_taken'], '❓')

                issue = action['issue'].replace('|', '\\|').replace('\n', ' ')

                f.write(f"| {action['region']} | {action['security_group_name']} (`{action['security_group_id']}`) | "
                       f"{severity_icon} {action['severity'].upper()} | {issue} | {action['action_taken'].upper()} | {status_icon} |\n")

            # Breakdown by severity
            f.write("\n## Actions by Severity\n\n")
            for severity in ['critical', 'high', 'medium', 'low']:
                severity_actions = [a for a in remediation_log['actions'] if a['severity'] == severity]
                if not severity_actions:
                    continue

                severity_icon = {
                    'critical': '🔴',
                    'high': '🟠',
                    'medium': '🟡',
                    'low': '🔵'
                }.get(severity, '')

                remediated_count = sum(1 for a in severity_actions if a['action_taken'] == 'remediated' and a['success'])
                failed_count = sum(1 for a in severity_actions if a['action_taken'] == 'failed')
                skipped_count = sum(1 for a in severity_actions if a['action_taken'] == 'skipped')

                f.write(f"### {severity_icon} {severity.upper()} Severity\n\n")
                f.write(f"- Total: {len(severity_actions)}\n")
                f.write(f"- ✅ Remediated: {remediated_count}\n")
                f.write(f"- ❌ Failed: {failed_count}\n")
                f.write(f"- ⏭️ Skipped: {skipped_count}\n\n")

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
        timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
        report_filename = f"report_{recommendations['account_id']}_{timestamp}"

        if output_format == 'json':
            report_filename += '.json'
            with open(report_filename, 'w') as f:
                json.dump(report_data, f, indent=2, default=str)
            print(f"{Colors.OKGREEN}✓ Report saved to: {report_filename}{Colors.ENDC}")
        elif output_format == 'markdown':
            report_filename += '.md'
            self._generate_markdown_report(report_data, report_filename)
            print(f"{Colors.OKGREEN}✓ Report saved to: {report_filename}{Colors.ENDC}")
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

    def _generate_markdown_report(self, report_data: Dict, filename: str):
        """Generate a markdown-based SOC2 style report."""
        with open(filename, 'w') as f:
            f.write("# AWS Security Group Audit Report\n")
            f.write("## SOC2 Compliance Review\n\n")

            f.write("---\n\n")
            f.write(f"**Report Generated:** {report_data['report_timestamp']}  \n")
            f.write(f"**AWS Account ID:** {report_data['account_id']}  \n")
            f.write(f"**Audit Timestamp:** {report_data['audit_timestamp']}  \n\n")

            # Executive Summary
            f.write("## Executive Summary\n\n")

            summary = report_data['summary']
            f.write("| Metric | Count |\n")
            f.write("|--------|-------|\n")
            f.write(f"| Total Security Groups Reviewed | {summary['total_security_groups']} |\n")
            f.write(f"| Unused Security Groups | {summary['unused_security_groups']} |\n")
            f.write(f"| 🔴 **CRITICAL Issues** | **{summary['critical_issues']}** |\n")
            f.write(f"| 🟠 **HIGH Issues** | **{summary['high_issues']}** |\n")
            f.write(f"| 🟡 MEDIUM Issues | {summary['medium_issues']} |\n")
            f.write(f"| 🔵 LOW Issues | {summary['low_issues']} |\n")
            total_issues = summary['critical_issues'] + summary['high_issues'] + summary['medium_issues'] + summary['low_issues']
            f.write(f"| **Total Issues** | **{total_issues}** |\n\n")

            # Drift Analysis if present
            if 'drift_analysis' in report_data:
                f.write("## Drift Analysis\n")
                f.write("*Comparison with Previous Audit*\n\n")

                drift = report_data['drift_analysis']
                f.write(f"**Previous Audit:** {drift['previous_audit']}  \n")
                f.write(f"**Current Audit:** {drift['current_audit']}  \n\n")

                f.write("| Metric | Count |\n")
                f.write("|--------|-------|\n")
                f.write(f"| Security Groups Added | {drift['summary']['security_groups_added']} |\n")
                f.write(f"| Security Groups Removed | {drift['summary']['security_groups_removed']} |\n\n")

                if drift['changes']:
                    f.write("### Notable Changes\n\n")
                    for change in drift['changes']:
                        f.write(f"- **{change['type']}**: {change['security_group']} ({change['region']}) - "
                               f"{change.get('additional_issues', 0)} new issues\n")
                    f.write("\n")

            # Findings by Severity
            f.write("## Detailed Findings\n\n")

            for severity in ['critical', 'high', 'medium', 'low']:
                severity_findings = [f for f in report_data['findings']
                                   if any(i['severity'] == severity for i in f['issues'])]

                if not severity_findings:
                    continue

                severity_icons = {
                    'critical': '🔴',
                    'high': '🟠',
                    'medium': '🟡',
                    'low': '🔵'
                }

                f.write(f"### {severity_icons[severity]} {severity.upper()} Severity\n\n")

                for finding in severity_findings:
                    severity_issues = [i for i in finding['issues'] if i['severity'] == severity]
                    if not severity_issues:
                        continue

                    f.write(f"#### Security Group: {finding['security_group_name']}\n\n")
                    f.write(f"**ID:** `{finding['security_group_id']}`  \n")
                    f.write(f"**Region:** {finding['region']}  \n")
                    f.write(f"**VPC:** {finding['vpc_id']}  \n")
                    f.write(f"**Issues:** {len(severity_issues)}\n\n")

                    f.write("| Issue | Recommendation |\n")
                    f.write("|-------|----------------|\n")

                    for issue in severity_issues:
                        message = issue['message'].replace('|', '\\|').replace('\n', ' ')
                        remediation = issue['remediation'].replace('|', '\\|').replace('\n', ' ')
                        f.write(f"| {message} | {remediation} |\n")

                    f.write("\n**Auditor Notes:**\n\n")
                    f.write("```\n")
                    f.write("_" * 70 + "\n")
                    f.write("_" * 70 + "\n")
                    f.write("```\n\n")

                    f.write("**Exception Status:** [ ] Accepted | [ ] Remediated | [ ] In Progress\n\n")
                    f.write("**Exception Justification:**\n\n")
                    f.write("```\n")
                    f.write("_" * 70 + "\n")
                    f.write("_" * 70 + "\n")
                    f.write("```\n\n")
                    f.write("---\n\n")

            # All Findings Summary Table
            if report_data['findings']:
                f.write("## All Findings Summary\n\n")
                f.write("| Region | Security Group | VPC | Severity | Issue Count |\n")
                f.write("|--------|----------------|-----|----------|-------------|\n")

                for finding in report_data['findings']:
                    # Count by severity
                    severity_counts = {}
                    for issue in finding['issues']:
                        sev = issue['severity']
                        severity_counts[sev] = severity_counts.get(sev, 0) + 1

                    # Build severity string
                    sev_parts = []
                    for sev in ['critical', 'high', 'medium', 'low']:
                        if sev in severity_counts:
                            icon = {'critical': '🔴', 'high': '🟠', 'medium': '🟡', 'low': '🔵'}[sev]
                            sev_parts.append(f"{icon} {severity_counts[sev]}")

                    severity_str = ", ".join(sev_parts)

                    f.write(f"| {finding['region']} | {finding['security_group_name']} (`{finding['security_group_id']}`) | "
                           f"{finding['vpc_id']} | {severity_str} | {len(finding['issues'])} |\n")

                f.write("\n")

            # Audit Sign-off
            f.write("## Audit Sign-Off\n\n")
            f.write("| Role | Name | Date | Signature |\n")
            f.write("|------|------|------|----------|\n")
            f.write("| Auditor | _________________ | _________ | _________ |\n")
            f.write("| Reviewer | _________________ | _________ | _________ |\n\n")

            f.write("**Approval Status:** [ ] Approved | [ ] Approved with Exceptions | [ ] Rejected\n\n")

            f.write("**Comments:**\n\n")
            f.write("```\n")
            f.write("_" * 80 + "\n")
            f.write("_" * 80 + "\n")
            f.write("_" * 80 + "\n")
            f.write("_" * 80 + "\n")
            f.write("```\n\n")

            f.write("---\n\n")
            f.write("*Report generated by AWS Security Group Auditor*\n")


def main():
    parser = argparse.ArgumentParser(
        description='AWS Security Group Auditor - Audit, analyze, and remediate security group configurations',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run audit on a single account
  %(prog)s --account 123456789012 --action audit

  # Run audit on ALL accounts in the organization
  %(prog)s --account all --action audit

  # Analyze audit results (single account)
  %(prog)s --account 123456789012 --action advise --audit-file audit_123456789012_20260409_120000.json

  # Analyze all accounts (auto-finds audit files)
  %(prog)s --account all --action advise

  # Interactive remediation (single account)
  %(prog)s --account 123456789012 --action remediate --recommendations-file recommendations_123456789012_120000.json

  # Interactive remediation (all accounts)
  %(prog)s --account all --action remediate

  # Generate report with drift analysis
  %(prog)s --account 123456789012 --action report --recommendations-file recommendations_current.json --compare-with audit_previous.json

  # Generate markdown report (recommended)
  %(prog)s --account 123456789012 --action report --recommendations-file recommendations_current.json --output-format markdown

  # Generate reports for all accounts in markdown format
  %(prog)s --account all --action report --output-format markdown
        """
    )

    parser.add_argument('--account', '-a', required=True,
                       help='AWS Account ID to audit (use "all" for all org accounts)')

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

    parser.add_argument('--output-format', choices=['text', 'json', 'markdown'], default='text',
                       help='Report output format (default: text)')

    args = parser.parse_args()

    print(f"{Colors.BOLD}{Colors.HEADER}")
    print("=" * 80)
    print("AWS SECURITY GROUP AUDITOR")
    print("=" * 80)
    print(Colors.ENDC)

    # Determine which accounts to process
    if args.account.lower() == 'all':
        accounts = SecurityGroupAuditor.get_all_accounts()
        account_ids = [acc['id'] for acc in accounts]

        print(f"\n{Colors.BOLD}Processing {len(account_ids)} accounts:{Colors.ENDC}")
        for acc in accounts:
            print(f"  • {acc['name']} ({acc['id']}) - {acc['email']}")
        print()

        # Confirm before proceeding
        if args.action in ['remediate']:
            response = input(f"{Colors.WARNING}This will run {args.action} on ALL accounts. Continue? (yes/no): {Colors.ENDC}").lower().strip()
            if response != 'yes':
                print(f"{Colors.WARNING}Operation cancelled{Colors.ENDC}")
                sys.exit(0)
    else:
        account_ids = [args.account]

    # Track results across all accounts
    all_results = {
        'total_accounts': len(account_ids),
        'successful': [],
        'failed': [],
        'results': {}
    }

    try:
        for idx, account_id in enumerate(account_ids, 1):
            if len(account_ids) > 1:
                print(f"\n{Colors.BOLD}{Colors.HEADER}")
                print(f"{'=' * 80}")
                print(f"Processing Account {idx}/{len(account_ids)}: {account_id}")
                print(f"{'=' * 80}")
                print(Colors.ENDC)

            auditor = SecurityGroupAuditor(account_id, args.role_name)

            try:
                if args.action == 'audit':
                    result = auditor.audit(args.regions)
                    all_results['results'][account_id] = {
                        'status': 'success',
                        'action': 'audit',
                        'security_groups': sum(r.get('count', 0) for r in result.get('regions', {}).values() if isinstance(r, dict))
                    }
                    all_results['successful'].append(account_id)

                elif args.action == 'advise':
                    if not args.audit_file:
                        print(f"{Colors.FAIL}Error: --audit-file is required for advise action{Colors.ENDC}")
                        print(f"{Colors.WARNING}Note: For multi-account advise, run audit first on all accounts, then advise each separately{Colors.ENDC}")
                        sys.exit(1)

                    # For multi-account, construct filename pattern
                    if len(account_ids) > 1:
                        # Look for audit file for this account
                        import glob
                        audit_files = glob.glob(f"audit_{account_id}_*.json")
                        if not audit_files:
                            print(f"{Colors.WARNING}No audit file found for account {account_id}, skipping...{Colors.ENDC}")
                            all_results['failed'].append(account_id)
                            continue
                        # Use the most recent audit file
                        audit_file = sorted(audit_files)[-1]
                        print(f"{Colors.OKBLUE}Using audit file: {audit_file}{Colors.ENDC}")
                    else:
                        audit_file = args.audit_file

                    result = auditor.advise(audit_file)
                    all_results['results'][account_id] = {
                        'status': 'success',
                        'action': 'advise',
                        'summary': result['summary']
                    }
                    all_results['successful'].append(account_id)

                elif args.action == 'remediate':
                    if not args.recommendations_file:
                        print(f"{Colors.FAIL}Error: --recommendations-file is required for remediate action{Colors.ENDC}")
                        print(f"{Colors.WARNING}Note: For multi-account remediate, run advise first on all accounts{Colors.ENDC}")
                        sys.exit(1)

                    # For multi-account, construct filename pattern
                    if len(account_ids) > 1:
                        import glob
                        rec_files = glob.glob(f"recommendations_{account_id}_*.json")
                        if not rec_files:
                            print(f"{Colors.WARNING}No recommendations file found for account {account_id}, skipping...{Colors.ENDC}")
                            all_results['failed'].append(account_id)
                            continue
                        # Use the most recent recommendations file
                        rec_file = sorted(rec_files)[-1]
                        print(f"{Colors.OKBLUE}Using recommendations file: {rec_file}{Colors.ENDC}")
                    else:
                        rec_file = args.recommendations_file

                    auditor.remediate(rec_file)
                    all_results['results'][account_id] = {
                        'status': 'success',
                        'action': 'remediate'
                    }
                    all_results['successful'].append(account_id)

                elif args.action == 'report':
                    if not args.recommendations_file:
                        print(f"{Colors.FAIL}Error: --recommendations-file is required for report action{Colors.ENDC}")
                        sys.exit(1)

                    # For multi-account, construct filename pattern
                    if len(account_ids) > 1:
                        import glob
                        rec_files = glob.glob(f"recommendations_{account_id}_*.json")
                        if not rec_files:
                            print(f"{Colors.WARNING}No recommendations file found for account {account_id}, skipping...{Colors.ENDC}")
                            all_results['failed'].append(account_id)
                            continue
                        rec_file = sorted(rec_files)[-1]
                        print(f"{Colors.OKBLUE}Using recommendations file: {rec_file}{Colors.ENDC}")
                    else:
                        rec_file = args.recommendations_file

                    result = auditor.report(rec_file, args.compare_with, args.output_format)
                    all_results['results'][account_id] = {
                        'status': 'success',
                        'action': 'report'
                    }
                    all_results['successful'].append(account_id)

            except Exception as e:
                print(f"\n{Colors.FAIL}Error processing account {account_id}: {str(e)}{Colors.ENDC}")
                all_results['failed'].append(account_id)
                all_results['results'][account_id] = {
                    'status': 'failed',
                    'error': str(e)
                }
                # Continue with next account
                if len(account_ids) > 1:
                    print(f"{Colors.WARNING}Continuing with next account...{Colors.ENDC}")
                    continue
                else:
                    raise

        # Print summary for multi-account operations
        if len(account_ids) > 1:
            print(f"\n{Colors.BOLD}{Colors.HEADER}")
            print("=" * 80)
            print("MULTI-ACCOUNT OPERATION SUMMARY")
            print("=" * 80)
            print(Colors.ENDC)

            print(f"\nTotal Accounts: {all_results['total_accounts']}")
            print(f"{Colors.OKGREEN}Successful: {len(all_results['successful'])}{Colors.ENDC}")
            print(f"{Colors.FAIL}Failed: {len(all_results['failed'])}{Colors.ENDC}")

            if all_results['successful']:
                print(f"\n{Colors.OKGREEN}Successful Accounts:{Colors.ENDC}")
                for account_id in all_results['successful']:
                    result = all_results['results'][account_id]
                    if result['action'] == 'audit':
                        print(f"  • {account_id} - {result['security_groups']} security groups found")
                    elif result['action'] == 'advise':
                        summary = result['summary']
                        print(f"  • {account_id} - {summary['critical_issues']} critical, "
                              f"{summary['high_issues']} high, {summary['medium_issues']} medium, "
                              f"{summary['low_issues']} low issues")
                    else:
                        print(f"  • {account_id}")

            if all_results['failed']:
                print(f"\n{Colors.FAIL}Failed Accounts:{Colors.ENDC}")
                for account_id in all_results['failed']:
                    error = all_results['results'].get(account_id, {}).get('error', 'Unknown error')
                    print(f"  • {account_id} - {error}")

            # Save summary
            summary_file = f"multi_account_summary_{args.action}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json"
            with open(summary_file, 'w') as f:
                json.dump(all_results, f, indent=2, default=str)
            print(f"\n{Colors.OKGREEN}✓ Multi-account summary saved to: {summary_file}{Colors.ENDC}")

    except KeyboardInterrupt:
        print(f"\n{Colors.WARNING}Operation cancelled by user{Colors.ENDC}")
        sys.exit(1)
    except Exception as e:
        if len(account_ids) == 1:
            print(f"\n{Colors.FAIL}Fatal error: {str(e)}{Colors.ENDC}")
            import traceback
            traceback.print_exc()
            sys.exit(1)
        else:
            raise


if __name__ == '__main__':
    main()
