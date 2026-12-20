# CloudGuard – AWS Security Posture Scanner

![CI](https://github.com/aryanth17/cloudguard-aws/actions/workflows/ci.yml/badge.svg)

CloudGuard is a lightweight Cloud Security Posture Management (CSPM) tool written in Python with `boto3`. It scans an AWS account for common, high-impact misconfigurations, maps every finding to the **CIS AWS Foundations Benchmark** and **MITRE ATT&CK**, and produces console, JSON, or HTML reports. A `--fail-on` flag lets it act as a security gate in CI/CD pipelines.

## What it checks

| ID | Check | Severity | Framework |
|----|-------|----------|-----------|
| S3-001 | Bucket public through ACL | Critical | CIS 2.1.4 · T1530 |
| S3-002 | Block Public Access not fully enabled | High | CIS 2.1.4 |
| S3-003 | No default encryption | Medium | CIS 2.1.1 |
| S3-004 | Versioning disabled (ransomware recovery) | Low | T1485 |
| IAM-001 | Console user without MFA | High | CIS 1.10 · T1078.004 |
| IAM-002 | Access key older than 90 days | Medium | CIS 1.14 · T1552 |
| IAM-003 | AdministratorAccess attached directly to a user | High | CIS 1.16 · T1098 |
| IAM-004 | Missing or weak password policy | Medium | CIS 1.8 |
| EC2-001 | Security group allows all traffic from 0.0.0.0/0 | Critical | CIS 5.2 · T1190 |
| EC2-002 | SSH, RDP, or database ports open to the internet | High/Critical | CIS 5.2 · T1133 |
| EC2-003 | EBS encryption by default disabled | Medium | CIS 2.2.1 |
| EC2-004 | Unencrypted EBS volume | Medium | – |
| CT-001 | No active CloudTrail trail | High | CIS 3.1 · T1562.008 |
| CT-002 | CloudTrail log validation disabled | Low | CIS 3.2 |

## Quick start

```bash
git clone https://github.com/aryanth17/cloudguard-aws.git
cd cloudguard-aws
pip install -r requirements-dev.txt

# Try it with no AWS account: scans a simulated, deliberately misconfigured account
python demo.py            # writes examples/sample_report.html and .json

# Scan your own account (needs read-only credentials, e.g. the SecurityAudit policy)
python -m cloudguard.cli --profile my-profile --regions us-east-1 us-west-2
python -m cloudguard.cli --format html -o report.html
python -m cloudguard.cli --fail-on HIGH    # exit code 1 if any High/Critical finding
```

## Sample output

```
CloudGuard found 15 issue(s). Risk score: 100/100

[CRITICAL] S3-001   S3 bucket is publicly accessible via ACL
           arn:aws:s3:::customer-exports (global)
           Fix: Remove public grants and enable S3 Block Public Access.
[CRITICAL] EC2-002  Redis (port 6379) open to the internet
           sg-7a26f6681902049b3 (legacy-web) (us-east-1)
[HIGH    ] IAM-001  Console user without MFA
...
```

## Design

```
cloudguard/
├── checks/        # one module per AWS service, each returns a list of Finding objects
├── models.py      # Finding dataclass + Severity enum
├── scanner.py     # runs global + per-region checks, sorts by severity, computes a 0-100 risk score
├── report.py      # console / JSON / HTML reporters
└── cli.py         # argparse entry point with --fail-on for CI gating
```

- **Read-only by design:** CloudGuard only calls `List*`, `Get*`, and `Describe*` APIs. The AWS managed `SecurityAudit` policy is enough.
- **Fault tolerant:** a failed check (for example, missing permissions) is logged and reported without stopping the scan.
- **Tested without AWS:** the test suite uses [moto](https://github.com/getmoto/moto) to mock AWS, so CI runs offline with no credentials.

## Running the tests

```bash
pytest -q
```

## Roadmap

- RDS public snapshots, KMS key rotation, and GuardDuty status checks
- SARIF output for GitHub code-scanning
- Multi-account scanning through AWS Organizations

## License

MIT
