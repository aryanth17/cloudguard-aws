import boto3
import pytest
from moto import mock_aws
from cloudguard.checks import check_s3, check_iam, check_security_groups, check_ebs_encryption, check_cloudtrail
from cloudguard.scanner import scan, risk_score
from cloudguard.cli import main

REGION = "us-east-1"


@pytest.fixture
def session(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
                 "AWS_DEFAULT_REGION": REGION, "MOTO_IAM_LOAD_MANAGED_POLICIES": "true"}.items():
        monkeypatch.setenv(k, v)
    with mock_aws():
        yield boto3.Session(region_name=REGION)


def ids(findings):
    return {f.check_id for f in findings}


def test_public_bucket_flagged(session):
    s3 = session.client("s3")
    s3.create_bucket(Bucket="leaky-bucket")
    s3.put_bucket_acl(Bucket="leaky-bucket", ACL="public-read")
    assert {"S3-001", "S3-002", "S3-004"} <= ids(check_s3(session))


def test_hardened_bucket_clean(session):
    s3 = session.client("s3")
    s3.create_bucket(Bucket="safe-bucket")
    s3.put_public_access_block(Bucket="safe-bucket", PublicAccessBlockConfiguration={
        k: True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")})
    s3.put_bucket_encryption(Bucket="safe-bucket", ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    s3.put_bucket_versioning(Bucket="safe-bucket", VersioningConfiguration={"Status": "Enabled"})
    assert check_s3(session) == []


def test_iam_user_without_mfa_and_admin(session):
    iam = session.client("iam")
    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="Sup3rS3cret!!")
    iam.attach_user_policy(UserName="alice", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
    assert {"IAM-001", "IAM-003", "IAM-004"} <= ids(check_iam(session))


def test_strong_password_policy_passes(session):
    session.client("iam").update_account_password_policy(MinimumPasswordLength=16)
    assert "IAM-004" not in ids(check_iam(session))


def test_open_ssh_and_database(session):
    ec2 = session.client("ec2", region_name=REGION)
    sg = ec2.create_security_group(GroupName="web", Description="test")["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
    ])
    titles = [f.title for f in check_security_groups(session, REGION)]
    assert any("SSH" in t for t in titles) and any("MySQL" in t for t in titles)
    assert not any("443" in t for t in titles)


def test_unencrypted_ebs(session):
    ec2 = session.client("ec2", region_name=REGION)
    ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=8, Encrypted=False)
    assert {"EC2-003", "EC2-004"} <= ids(check_ebs_encryption(session, REGION))


def test_missing_cloudtrail(session):
    assert "CT-001" in ids(check_cloudtrail(session, REGION))


def test_full_scan_sorted_and_scored(session):
    session.client("s3").create_bucket(Bucket="demo-bucket-1")
    findings, errors = scan(session, [REGION])
    assert errors == []
    sev = [int(f.severity) for f in findings]
    assert sev == sorted(sev, reverse=True)
    assert 0 < risk_score(findings) <= 100


def test_cli_fail_on_and_html(session, tmp_path):
    s3 = session.client("s3")
    s3.create_bucket(Bucket="pub")
    s3.put_bucket_acl(Bucket="pub", ACL="public-read")
    out = tmp_path / "r.html"
    assert main(["--format", "html", "-o", str(out), "--fail-on", "CRITICAL"]) == 1
    assert "CloudGuard AWS Security Report" in out.read_text()
