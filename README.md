# AWS Security Group Auditor

A comprehensive Python tool for auditing, analyzing, and remediating AWS Security Group configurations across AWS Organizations accounts. Designed for SOC2 compliance auditing and security best practices enforcement.

## Features

- **Audit**: Scan all security groups across all regions in an AWS account
- **Advise**: Analyze security groups for misconfigurations and security issues
- **Remediate**: Interactive tool to fix identified issues
- **Report**: Generate SOC2-compliant audit reports with drift analysis

## Prerequisites

- Python 3.7+
- AWS CLI configured (or running in CloudShell)
- Appropriate IAM permissions in the management account
- `OrganizationAccountAccessRole` (or custom role) in target accounts

## Installation

```bash
# Clone or download the script
chmod +x sg_auditor.py

# Install dependencies (boto3 should be pre-installed in CloudShell)
pip install boto3
```

## Usage

### 1. Audit Phase

Run an audit to collect all security group data:

```bash
python sg_auditor.py --account 123456789012 --action audit
```

This will:
- Assume the `OrganizationAccountAccessRole` in the target account
- Scan all enabled AWS regions
- Collect security group configurations, rules, and attachments
- Save results to `audit_<account-id>_<timestamp>.json`

**Optional: Specify specific regions:**
```bash
python sg_auditor.py --account 123456789012 --action audit --regions us-east-1 us-west-2
```

### 2. Advise Phase

Analyze the audit data for security issues:

```bash
python sg_auditor.py --account 123456789012 --action advise \
  --audit-file audit_123456789012_20260409_120000.json
```

This will:
- Analyze all security group rules
- Identify security issues:
  - Unused security groups
  - Overly permissive rules (0.0.0.0/0)
  - Dangerous ports exposed to the internet (SSH, RDP, databases)
  - Broad CIDR ranges
- Categorize by severity (Critical, High, Medium, Low)
- Provide remediation recommendations
- Save results to `recommendations_<account-id>_<timestamp>.json`

### 3. Remediate Phase

Interactively fix identified issues:

```bash
python sg_auditor.py --account 123456789012 --action remediate \
  --recommendations-file recommendations_123456789012_120000.json
```

This will:
- Present each issue interactively
- Show severity and remediation advice
- Allow you to:
  - Apply remediation (y)
  - Skip the issue (n)
  - Skip all issues for current security group (skip-all)
  - Quit (quit)
- Execute approved remediations

**Note:** Rule modifications are not automatically applied for safety. The tool will guide you to review and modify rules manually via the AWS Console.

### 4. Report Phase

Generate a comprehensive SOC2-style audit report:

```bash
# Basic report
python sg_auditor.py --account 123456789012 --action report \
  --recommendations-file recommendations_123456789012_120000.json

# Report with drift analysis (compare two audits)
python sg_auditor.py --account 123456789012 --action report \
  --recommendations-file recommendations_current.json \
  --compare-with recommendations_previous.json

# JSON format report
python sg_auditor.py --account 123456789012 --action report \
  --recommendations-file recommendations_123456789012_120000.json \
  --output-format json
```

The report includes:
- Executive summary with issue counts
- Drift analysis (if comparing audits)
- Detailed findings with severity levels
- Remediation recommendations
- Space for auditor notes and exception acceptance
- Sign-off section for compliance

## Security Issues Detected

### Critical Severity
- All ports open to the internet (0.0.0.0/0)
- Dangerous ports exposed (SSH/22, RDP/3389, databases)
- Unrestricted IPv6 access (::/0)

### High Severity
- HTTP/HTTPS or other services open to the internet
- Unrestricted ingress/egress rules

### Medium Severity
- Overly broad CIDR blocks (/8, /16)
- Unnecessary egress rules

### Low Severity
- Unused security groups (not attached to any resources)

## File Outputs

| File | Description |
|------|-------------|
| `audit_<account>_<timestamp>.json` | Raw audit data with all security groups |
| `recommendations_<account>_<timestamp>.json` | Analysis results with findings |
| `report_<account>_<timestamp>.txt` | SOC2-style audit report (text) |
| `report_<account>_<timestamp>.json` | SOC2-style audit report (JSON) |

## Workflow Example

```bash
# Step 1: Run audit
python sg_auditor.py --account 123456789012 --action audit

# Step 2: Analyze results
python sg_auditor.py --account 123456789012 --action advise \
  --audit-file audit_123456789012_20260409_120000.json

# Step 3: Remediate issues
python sg_auditor.py --account 123456789012 --action remediate \
  --recommendations-file recommendations_123456789012_120100.json

# Step 4: Generate report
python sg_auditor.py --account 123456789012 --action report \
  --recommendations-file recommendations_123456789012_120100.json

# Future: Compare with previous audit to show progress
python sg_auditor.py --account 123456789012 --action audit
python sg_auditor.py --account 123456789012 --action advise \
  --audit-file audit_123456789012_20260415_120000.json

python sg_auditor.py --account 123456789012 --action report \
  --recommendations-file recommendations_123456789012_120000.json \
  --compare-with recommendations_123456789012_110000.json
```

## CloudShell Usage

This tool is designed to work seamlessly in AWS CloudShell:

```bash
# Upload the script to CloudShell
# (use the upload button or clone from git)

# Make it executable
chmod +x sg_auditor.py

# Run directly
python sg_auditor.py --account 123456789012 --action audit
```

## Custom IAM Role

If you use a different role name than `OrganizationAccountAccessRole`:

```bash
python sg_auditor.py --account 123456789012 --action audit \
  --role-name CustomAuditRole
```

## Permissions Required

### Management Account (where script runs)
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "sts:AssumeRole",
      "Resource": "arn:aws:iam::*:role/OrganizationAccountAccessRole"
    }
  ]
}
```

### Target Account Role
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeInstances",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeRegions",
        "ec2:DeleteSecurityGroup",
        "rds:DescribeDBInstances",
        "elasticloadbalancing:DescribeLoadBalancers"
      ],
      "Resource": "*"
    }
  ]
}
```

## Best Practices

1. **Run audits regularly** - Schedule monthly or quarterly audits
2. **Save all audit files** - Keep history for drift analysis
3. **Review before remediation** - Always review proposed changes
4. **Document exceptions** - Use the report's auditor notes section
5. **Test in non-production first** - Validate the tool in dev/test accounts

## Troubleshooting

### "Failed to assume role"
- Verify the role exists in the target account
- Check trust relationship allows management account
- Ensure you have sts:AssumeRole permission

### "Error in region"
- Some regions may be disabled in your account
- The tool continues scanning other regions
- Review error messages in output

### "Permission denied" errors
- Verify IAM permissions in target account
- Some services (RDS, ELB) may need additional permissions

## Safety Features

- **Read-only by default** - Audit and advise don't modify anything
- **Interactive remediation** - Requires explicit approval for each change
- **No automatic rule modifications** - Rule changes require manual review
- **Detailed logging** - All actions are logged with color-coded output

## SOC2 Compliance

This tool helps with SOC2 compliance by:
- Documenting security group configurations
- Identifying security risks and misconfigurations
- Providing audit trail of changes
- Generating formal reports with exception handling
- Tracking drift over time

## License

MIT License - Use at your own risk. Always test in non-production environments first.
