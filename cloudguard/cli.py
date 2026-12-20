import argparse
import sys
import boto3
from . import report
from .models import Severity
from .scanner import scan


def main(argv=None):
    p = argparse.ArgumentParser(prog="cloudguard", description="Scan an AWS account for security misconfigurations.")
    p.add_argument("--profile", help="AWS CLI profile to use")
    p.add_argument("--regions", nargs="+", default=["us-east-1"], help="Regions to scan")
    p.add_argument("--format", choices=["console", "json", "html"], default="console")
    p.add_argument("-o", "--output", help="Write the report to this file")
    p.add_argument("--fail-on", choices=[s.name for s in Severity],
                   help="Exit with code 1 if any finding is at or above this severity (for CI)")
    a = p.parse_args(argv)

    session = boto3.Session(profile_name=a.profile)
    findings, errors = scan(session, a.regions)
    out = {"console": lambda: report.to_console(findings),
           "json": lambda: report.to_json(findings, errors),
           "html": lambda: report.to_html(findings, errors)}[a.format]()
    if a.output:
        with open(a.output, "w", encoding="utf-8") as fh:
            fh.write(out)
        print(f"Report written to {a.output} ({len(findings)} findings)")
    else:
        print(out)
    if a.fail_on and any(f.severity >= Severity[a.fail_on] for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
