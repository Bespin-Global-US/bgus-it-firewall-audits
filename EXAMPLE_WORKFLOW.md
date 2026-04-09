# Example Workflow

This document shows a complete example workflow with expected outputs.

## Scenario

You're auditing AWS account `123456789012` for SOC2 compliance and need to:
1. Identify all security group misconfigurations
2. Prioritize critical issues
3. Remediate where possible
4. Document findings and exceptions for auditors

## Step 1: Initial Audit

```bash
python sg_auditor.py --account 123456789012 --action audit
```

**Expected Output:**
```
================================================================================
AWS SECURITY GROUP AUDITOR
================================================================================
Assuming role OrganizationAccountAccessRole in account 123456789012...
✓ Successfully assumed role
Fetching all regions...
Auditing security groups across 16 regions...

Scanning region: us-east-1
  Analyzing sg-0abc123def456...
  ✓ Found 47 security groups

Scanning region: us-west-2
  ✓ Found 23 security groups

[... other regions ...]

Audit complete: 127 security groups found
✓ Audit data saved to: audit_123456789012_20260409_143022.json
```

**Output File Structure:**
```json
{
  "account_id": "123456789012",
  "timestamp": "2026-04-09T14:30:22.123456",
  "regions": {
    "us-east-1": {
      "security_groups": [
        {
          "id": "sg-0abc123def456",
          "name": "web-server-sg",
          "description": "Security group for web servers",
          "vpc_id": "vpc-12345",
          "ingress_rules": [...],
          "egress_rules": [...],
          "attachments": {
            "ec2_instances": [
              {"id": "i-0123456", "state": "running"}
            ],
            "network_interfaces": [],
            ...
          },
          "tags": {"Environment": "Production"}
        }
      ],
      "count": 47
    }
  }
}
```

## Step 2: Analyze Results

```bash
python sg_auditor.py --account 123456789012 --action advise \
  --audit-file audit_123456789012_20260409_143022.json
```

**Expected Output:**
```
Loading audit data from audit_123456789012_20260409_143022.json...
Auditing security groups across 16 regions...

Scanning region: us-east-1
  Analyzing sg-0abc123def456...
  ✓ Found 47 security groups

[... processing ...]

=== ANALYSIS SUMMARY ===
Total Security Groups: 127
Unused Security Groups: 15

Critical Issues: 3
High Issues: 12
Medium Issues: 8
Low Issues: 15

✓ Recommendations saved to: recommendations_123456789012_20260409_143530.json
```

**Key Findings:**
- 3 CRITICAL: SSH (port 22) open to 0.0.0.0/0
- 12 HIGH: Various services open to internet
- 8 MEDIUM: Overly broad CIDR ranges
- 15 LOW: Unused security groups

## Step 3: Review Recommendations

```bash
cat recommendations_123456789012_20260409_143530.json
```

**Sample Finding:**
```json
{
  "region": "us-east-1",
  "security_group_id": "sg-0abc123def456",
  "security_group_name": "legacy-ssh-sg",
  "vpc_id": "vpc-12345",
  "issues": [
    {
      "severity": "critical",
      "type": "unrestricted_ingress",
      "message": "INGRESS allows SSH (port 22) from anywhere - CRITICAL RISK",
      "cidr": "0.0.0.0/0",
      "port_range": "22-22",
      "protocol": "tcp",
      "remediation": "Restrict ingress rule to specific IP ranges instead of 0.0.0.0/0. Consider using specific /32 CIDRs for individual hosts or /24-/28 for small networks.",
      "remediation_action": "modify_ingress"
    }
  ]
}
```

## Step 4: Interactive Remediation

```bash
python sg_auditor.py --account 123456789012 --action remediate \
  --recommendations-file recommendations_123456789012_20260409_143530.json
```

**Interactive Session:**
```
Loading recommendations from recommendations_123456789012_20260409_143530.json...
Assuming role OrganizationAccountAccessRole in account 123456789012...
✓ Successfully assumed role

=== INTERACTIVE REMEDIATION ===
This will make changes to your AWS account. Proceed with caution.

[1/23] Security Group: legacy-ssh-sg (sg-0abc123def456)
Region: us-east-1
VPC: vpc-12345
Issues found: 1

  Issue 1: [CRITICAL] INGRESS allows SSH (port 22) from anywhere - CRITICAL RISK
  Remediation: Restrict ingress rule to specific IP ranges instead of 0.0.0.0/0. 
  Consider using specific /32 CIDRs for individual hosts or /24-/28 for small networks.

  Remediate this issue? (y/n/skip-all/quit): n
  Skipped

[2/23] Security Group: unused-test-sg (sg-0def456abc789)
Region: us-east-1
VPC: vpc-12345
Issues found: 1

  Issue 1: [LOW] Security group is not attached to any resources
  Remediation: Delete unused security group sg-0def456abc789

  Remediate this issue? (y/n/skip-all/quit): y
    Deleting security group sg-0def456abc789...
  ✓ Remediation applied successfully

[... continues ...]

Remediation session complete
```

## Step 5: Generate Final Report

```bash
python sg_auditor.py --account 123456789012 --action report \
  --recommendations-file recommendations_123456789012_20260409_143530.json \
  --output-format text
```

**Output:**
```
Generating report from recommendations_123456789012_20260409_143530.json...
✓ Report saved to: report_123456789012_20260409_150000.txt
```

**Report Sample:**
```
================================================================================
AWS SECURITY GROUP AUDIT REPORT
SOC2 Compliance Review
================================================================================

Report Generated: 2026-04-09T15:00:00.123456
AWS Account ID: 123456789012
Audit Timestamp: 2026-04-09T14:30:22.123456

--------------------------------------------------------------------------------
EXECUTIVE SUMMARY
--------------------------------------------------------------------------------

Total Security Groups Reviewed: 127
Unused Security Groups: 14

Issues by Severity:
  • CRITICAL: 3
  • HIGH:     12
  • MEDIUM:   8
  • LOW:      14

--------------------------------------------------------------------------------
DETAILED FINDINGS
--------------------------------------------------------------------------------

[1] Security Group: legacy-ssh-sg
    ID: sg-0abc123def456
    Region: us-east-1
    VPC: vpc-12345
    Issues: 1

    [1.1] [CRITICAL] INGRESS allows SSH (port 22) from anywhere - CRITICAL RISK
        Recommendation: Restrict ingress rule to specific IP ranges instead 
        of 0.0.0.0/0. Consider using specific /32 CIDRs for individual hosts
        or /24-/28 for small networks.

    Auditor Notes: _______________________________________________
    ____________________________________________________________

    Exception Status: [ ] Accepted  [X] Remediated  [ ] In Progress
    Exception Justification: _____________________________________
    This SG is used for emergency access only. Migrating to Systems Manager
    Session Manager. Will be removed after migration complete (Q2 2026).
    ____________________________________________________________

--------------------------------------------------------------------------------

[2] Security Group: database-sg
    ID: sg-0xyz789abc123
    Region: us-east-1
    VPC: vpc-12345
    Issues: 1

    [2.1] [CRITICAL] INGRESS allows MySQL (port 3306) from anywhere - CRITICAL RISK
        Recommendation: Restrict ingress rule to specific IP ranges instead 
        of 0.0.0.0/0. Consider using specific /32 CIDRs for individual hosts
        or /24-/28 for small networks.

    Auditor Notes: _______________________________________________
    This is a dev database accessible from developer workstations. Should
    restrict to VPN CIDR block instead of 0.0.0.0/0.
    ____________________________________________________________

    Exception Status: [ ] Accepted  [ ] Remediated  [X] In Progress
    Exception Justification: _____________________________________
    Ticket #DEV-1234 created to restrict to VPN CIDR 10.50.0.0/16.
    Target completion: 2026-04-15
    ____________________________________________________________

[... additional findings ...]

================================================================================
AUDIT SIGN-OFF
================================================================================

Auditor Name: Jane Smith                   Date: 2026-04-09

Reviewer Name: John Doe                    Date: 2026-04-10

Approval Status: [X] Approved with Exceptions  [ ] Rejected

Comments:
Account shows 3 critical issues. Two are documented as exceptions with clear
remediation plans and timelines. One has been remediated. Recommend follow-up
audit in 30 days to verify completion of in-progress items.
________________________________________________________________________________
```

## Step 6: Monthly Follow-up Audit (Drift Analysis)

One month later, run another audit to track progress:

```bash
# New audit
python sg_auditor.py --account 123456789012 --action audit

# Analyze
python sg_auditor.py --account 123456789012 --action advise \
  --audit-file audit_123456789012_20260509_100000.json

# Generate comparison report
python sg_auditor.py --account 123456789012 --action report \
  --recommendations-file recommendations_123456789012_20260509_100100.json \
  --compare-with recommendations_123456789012_20260409_143530.json
```

**Drift Analysis Output:**
```
--------------------------------------------------------------------------------
DRIFT ANALYSIS (Comparison with Previous Audit)
--------------------------------------------------------------------------------

Previous Audit: 2026-04-09T14:30:22.123456
Current Audit:  2026-05-09T10:00:00.123456

Security Groups Added: 3
Security Groups Removed: 18

Notable Changes:
  • new_issues: web-alb-sg (us-east-1) - 1 new issues
  • resolved: legacy-ssh-sg (us-east-1) - removed/remediated
```

## Summary

This workflow demonstrates:
1. **Audit** - Comprehensive scan of all security groups
2. **Advise** - Automated analysis and prioritization
3. **Remediate** - Safe, interactive remediation
4. **Report** - SOC2-compliant documentation with exception handling
5. **Drift** - Track progress over time

## Tips

- **Save all files** - Keep audit history for trend analysis
- **Document exceptions** - Use the auditor notes fields
- **Regular cadence** - Run monthly or quarterly
- **Version control** - Store reports in git for audit trail
- **Automate** - Consider Lambda + EventBridge for continuous monitoring
