"""Run CloudGuard against a simulated, deliberately misconfigured AWS account (no real AWS needed)."""
import os
import boto3
from moto import mock_aws
from cloudguard import report
from cloudguard.scanner import scan

os.environ.update(AWS_ACCESS_KEY_ID="demo", AWS_SECRET_ACCESS_KEY="demo",
                  AWS_DEFAULT_REGION="us-east-1", MOTO_IAM_LOAD_MANAGED_POLICIES="true")


def build_vulnerable_account(session):
    s3 = session.client("s3")
    s3.create_bucket(Bucket="customer-exports")
    s3.put_bucket_acl(Bucket="customer-exports", ACL="public-read")
    s3.create_bucket(Bucket="app-logs-archive")

    iam = session.client("iam")
    iam.create_user(UserName="dev-admin")
    iam.create_login_profile(UserName="dev-admin", Password="Welcome123!")
    iam.attach_user_policy(UserName="dev-admin", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
    iam.create_access_key(UserName="dev-admin")

    ec2 = session.client("ec2")
    sg = ec2.create_security_group(GroupName="legacy-web", Description="legacy")["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 6379, "ToPort": 6379, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    ec2.create_volume(AvailabilityZone="us-east-1a", Size=20)


if __name__ == "__main__":
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        build_vulnerable_account(session)
        findings, errors = scan(session, ["us-east-1"])
        print(report.to_console(findings))
        os.makedirs("examples", exist_ok=True)
        with open("examples/sample_report.html", "w") as f:
            f.write(report.to_html(findings, errors))
        with open("examples/sample_report.json", "w") as f:
            f.write(report.to_json(findings, errors))
        print("\nSample reports written to examples/")
