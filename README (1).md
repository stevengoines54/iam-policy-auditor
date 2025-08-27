# IAM Policy Auditor

This project provides a Python script to **audit AWS IAM policies** for risky permissions.  
It checks both managed and inline policies attached to users and roles, and logs findings with severity levels.

## Features
- Detects risky IAM actions (e.g., `iam:PassRole`, `s3:*`, `ec2:*`, `iam:*`)
- Classifies risks by severity:
  - CRITICAL: Wildcards or admin-style access
  - HIGH: Sensitive privilege escalation actions
  - MEDIUM: Write/modify actions that aren’t full wildcards
  - LOW: Defaults for all other actions
- Logs all findings to `iam_auditor_log.txt` with timestamps
- Supports both **managed** and **inline** IAM policies

## Usage

1. Configure AWS credentials (IAM user with `IAMReadOnlyAccess`).
2. Run the script:

```bash
python iam_auditor.py
```

3. Review results in the console and `iam_auditor_log.txt`.

## Example Output

```
[*] Starting IAM policy audit...
[CRITICAL] User 's3-remediator' - Risky permission: s3:*
[HIGH] Role 'AppServerRole' - Risky permission: sts:AssumeRole
[*] Audit complete.
```

## Example Policy JSON

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:*",
        "iam:PassRole"
      ],
      "Resource": "*"
    }
  ]
}
```

## Files in Repository
- `iam_auditor.py` → Main script
- `iam_auditor_log.txt` → Log output file
- `example_policy.json` → Example risky IAM policy
- `sample_output.txt` → Example log output for recruiters

## License
This project is open-source and provided for educational use.
