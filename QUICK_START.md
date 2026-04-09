# Quick Start Guide

## TL;DR

```bash
# 1. Audit
python sg_auditor.py --account 123456789012 --action audit

# 2. Analyze
python sg_auditor.py --account 123456789012 --action advise \
  --audit-file audit_123456789012_YYYYMMDD_HHMMSS.json

# 3. Fix (interactive)
python sg_auditor.py --account 123456789012 --action remediate \
  --recommendations-file recommendations_123456789012_YYYYMMDD_HHMMSS.json

# 4. Report
python sg_auditor.py --account 123456789012 --action report \
  --recommendations-file recommendations_123456789012_YYYYMMDD_HHMMSS.json
```

## Common Commands

### Audit specific regions only
```bash
python sg_auditor.py --account 123456789012 --action audit \
  --regions us-east-1 us-west-2
```

### Use custom IAM role
```bash
python sg_auditor.py --account 123456789012 --action audit \
  --role-name CustomSecurityAuditRole
```

### Generate report with drift analysis
```bash
python sg_auditor.py --account 123456789012 --action report \
  --recommendations-file recommendations_new.json \
  --compare-with recommendations_old.json
```

### JSON format report
```bash
python sg_auditor.py --account 123456789012 --action report \
  --recommendations-file recommendations_123456789012_YYYYMMDD_HHMMSS.json \
  --output-format json
```

## CloudShell Quick Setup

```bash
# 1. Upload script to CloudShell (use Upload button)

# 2. Make executable
chmod +x sg_auditor.py

# 3. Run
python sg_auditor.py --account 123456789012 --action audit
```

## What Gets Checked?

✓ Unused security groups  
✓ Rules open to 0.0.0.0/0  
✓ Dangerous ports (SSH, RDP, databases) exposed  
✓ Overly broad CIDR ranges  
✓ IPv6 unrestricted access  
✓ Resource attachments (EC2, RDS, ELB, Lambda)

## Output Files

| Action | Output File |
|--------|-------------|
| audit | `audit_<account>_<timestamp>.json` |
| advise | `recommendations_<account>_<timestamp>.json` |
| report | `report_<account>_<timestamp>.txt` or `.json` |

## Issue Severity Levels

- **CRITICAL**: All ports or dangerous services open to internet
- **HIGH**: Unrestricted access to services
- **MEDIUM**: Overly broad CIDR blocks
- **LOW**: Unused security groups

## Help

```bash
python sg_auditor.py --help
```
