# AWS Security Group Auditor

A comprehensive Python tool for auditing, analyzing, and remediating AWS Security Group configurations across AWS Organizations accounts. Designed for SOC2 compliance auditing and security best practices enforcement.

## Features

- **Audit**: Scan all security groups across all regions in an AWS account
- **Advise**: Analyze security groups for misconfigurations and security issues
- **Remediate**: Interactive tool to fix identified issues
- **Report**: Generate SOC2-compliant audit reports with drift analysis
- **Multi-Account**: Run operations across all accounts in your AWS Organization with `--account all`
- **Multiple Output Formats**: JSON for programmatic access, Markdown for human-readable tables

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

### Multi-Account Operations

**NEW:** You can now run operations across ALL accounts in your AWS Organization:

```bash
# Audit all accounts in the organization
python sg_auditor.py --account all --action audit

# Advise on all accounts (automatically finds audit files)
python sg_auditor.py --account all --action advise

# Generate reports for all accounts
python sg_auditor.py --account all --action report

# Interactive remediation for all accounts (requires confirmation)
python sg_auditor.py --account all --action remediate
```

When using `--account all`:
- The script fetches all active accounts from AWS Organizations
- Operations are performed sequentially on each account
- Results are aggregated and saved to a summary file
- For advise/remediate/report actions, the script automatically finds the most recent files for each account
- A confirmation prompt appears before running remediate on all accounts

### 1. Audit Phase

Run an audit to collect all security group data:

```bash
# Single account
python sg_auditor.py --account 123456789012 --action audit

# All accounts in organization
python sg_auditor.py --account all --action audit
```

This will:
- Assume the `OrganizationAccountAccessRole` in the target account(s)
- Scan all enabled AWS regions
- Collect security group configurations, rules, and attachments
- Save results to `audit_<account-id>_<timestamp>.json` for each account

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
- Save results to:
  - `recommendations_<account-id>_<timestamp>.json` (JSON format)
  - `recommendations_<account-id>_<timestamp>.md` (Markdown format with tables)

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
- Generate a detailed log of all actions taken:
  - `remediation_log_<account-id>_<timestamp>.json` (JSON format)
  - `remediation_log_<account-id>_<timestamp>.md` (Markdown format with summary tables)

**Note:** Rule modifications are not automatically applied for safety. The tool will guide you to review and modify rules manually via the AWS Console.

### 4. Report Phase

Generate a comprehensive SOC2-style audit report:

```bash
# Basic report (text format)
python sg_auditor.py --account 123456789012 --action report \
  --recommendations-file recommendations_123456789012_120000.json

# Report with drift analysis (compare two audits)
python sg_auditor.py --account 123456789012 --action report \
  --recommendations-file recommendations_current.json \
  --compare-with recommendations_previous.json

# Markdown format report (recommended for documentation)
python sg_auditor.py --account 123456789012 --action report \
  --recommendations-file recommendations_123456789012_120000.json \
  --output-format markdown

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

**Available Output Formats:**
- `text` - Traditional text format (default)
- `markdown` - Markdown with tables and visual indicators 📊
- `json` - JSON format for programmatic processing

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
| `recommendations_<account>_<timestamp>.json` | Analysis results with findings (JSON) |
| `recommendations_<account>_<timestamp>.md` | Analysis results with findings (Markdown with tables) 📊 |
| `remediation_log_<account>_<timestamp>.json` | Remediation actions log (JSON) |
| `remediation_log_<account>_<timestamp>.md` | Remediation actions log (Markdown with summary tables) 📊 |
| `report_<account>_<timestamp>.txt` | SOC2-style audit report (text) |
| `report_<account>_<timestamp>.md` | SOC2-style audit report (Markdown with tables) 📊 |
| `report_<account>_<timestamp>.json` | SOC2-style audit report (JSON) |
| `multi_account_summary_<action>_<timestamp>.json` | Summary of multi-account operations (when using --account all) |

### Output Format Benefits

**JSON Format:**
- Programmatic access and automation
- Integration with other tools and scripts
- Complete data structure for advanced processing

**Markdown Format:**
- Human-readable tables with visual indicators (🔴 Critical, 🟠 High, 🟡 Medium, 🔵 Low)
- Easy to view in GitHub, VS Code, and other markdown viewers
- Can be converted to HTML/PDF for presentations
- Better for sharing with team members and stakeholders
- Includes summary statistics at the top

## Workflow Examples

### Single Account Workflow

```bash
# Step 1: Run audit
python sg_auditor.py --account 123456789012 --action audit

# Step 2: Analyze results (generates JSON + Markdown)
python sg_auditor.py --account 123456789012 --action advise \
  --audit-file audit_123456789012_20260409_120000.json

# Step 3: Remediate issues (logs actions in JSON + Markdown)
python sg_auditor.py --account 123456789012 --action remediate \
  --recommendations-file recommendations_123456789012_120100.json

# Step 4: Generate report in markdown format
python sg_auditor.py --account 123456789012 --action report \
  --recommendations-file recommendations_123456789012_120100.json \
  --output-format markdown

# Future: Compare with previous audit to show progress
python sg_auditor.py --account 123456789012 --action audit
python sg_auditor.py --account 123456789012 --action advise \
  --audit-file audit_123456789012_20260415_120000.json

python sg_auditor.py --account 123456789012 --action report \
  --recommendations-file recommendations_123456789012_120000.json \
  --compare-with recommendations_123456789012_110000.json \
  --output-format markdown
```

### Multi-Account Organization-Wide Workflow

```bash
# Step 1: Audit all accounts in the organization
python sg_auditor.py --account all --action audit

# Step 2: Analyze all accounts (auto-finds audit files, generates JSON + Markdown for each)
python sg_auditor.py --account all --action advise

# Step 3: Generate markdown reports for all accounts
python sg_auditor.py --account all --action report --output-format markdown

# Step 4: Remediate issues across all accounts (with confirmation)
python sg_auditor.py --account all --action remediate

# View the multi-account summary
cat multi_account_summary_audit_20260409_120000.json

# View individual account markdown reports
ls -la *.md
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

**For single account operations:**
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

**For multi-account operations (--account all):**
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "organizations:ListAccounts",
        "organizations:DescribeAccount"
      ],
      "Resource": "*"
    },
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

## Important Notes

### Default Security Groups

**Default security groups are automatically excluded** from all analysis, remediation, and reporting operations. These are the security groups automatically created by AWS for each VPC and cannot be deleted. The audit phase will still collect information about default security groups, but they will be filtered out from:

- Advise phase analysis and recommendations
- Remediate phase actions
- Report phase findings

This prevents false positives and focuses attention on user-created security groups that can actually be modified or removed.

## Best Practices

1. **Run audits regularly** - Schedule monthly or quarterly audits
2. **Save all audit files** - Keep history for drift analysis
3. **Review before remediation** - Always review proposed changes
4. **Document exceptions** - Use the report's auditor notes section
5. **Test in non-production first** - Validate the tool in dev/test accounts
6. **Use markdown format for reports** - Easier to share and review with stakeholders

## Troubleshooting

### "Failed to list accounts"
- Verify you have `organizations:ListAccounts` permission
- Ensure you're running from the management account or have appropriate delegated permissions
- This is only needed when using `--account all`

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

### Multi-account operations
- For `advise`, `remediate`, and `report` actions with `--account all`, the script automatically finds the most recent files for each account
- If a file is not found for an account, that account is skipped with a warning
- Run `audit` with `--account all` first to generate all necessary audit files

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
