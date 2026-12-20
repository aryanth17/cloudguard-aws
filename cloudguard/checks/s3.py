from botocore.exceptions import ClientError
from ..models import Finding, Severity

PUBLIC_GRANTEES = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}


def _block_public_access_enabled(s3, bucket: str) -> bool:
    try:
        cfg = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        return all(cfg.get(k) for k in
                   ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
    except ClientError:
        return False


def check_s3(session, region="global"):
    s3 = session.client("s3")
    findings = []
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]

        acl = s3.get_bucket_acl(Bucket=name)
        public = [g for g in acl.get("Grants", [])
                  if g.get("Grantee", {}).get("URI") in PUBLIC_GRANTEES]
        if public:
            findings.append(Finding(
                "S3-001", "S3 bucket is publicly accessible via ACL", Severity.CRITICAL,
                f"arn:aws:s3:::{name}", region,
                f"Bucket grants {', '.join(g['Permission'] for g in public)} to everyone.",
                "Remove public grants and enable S3 Block Public Access.",
                cis_control="CIS AWS 2.1.4", mitre_technique="T1530 Data from Cloud Storage"))

        if not _block_public_access_enabled(s3, name):
            findings.append(Finding(
                "S3-002", "S3 Block Public Access not fully enabled", Severity.HIGH,
                f"arn:aws:s3:::{name}", region,
                "One or more Block Public Access settings are off, so the bucket could be made public.",
                "Turn on all four Block Public Access settings for the bucket.",
                cis_control="CIS AWS 2.1.4", mitre_technique="T1530 Data from Cloud Storage"))

        try:
            s3.get_bucket_encryption(Bucket=name)
        except ClientError as e:
            if e.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
                findings.append(Finding(
                    "S3-003", "S3 bucket has no default encryption", Severity.MEDIUM,
                    f"arn:aws:s3:::{name}", region,
                    "Objects are not encrypted at rest by default.",
                    "Enable default SSE-S3 or SSE-KMS encryption.", cis_control="CIS AWS 2.1.1"))

        if s3.get_bucket_versioning(Bucket=name).get("Status") != "Enabled":
            findings.append(Finding(
                "S3-004", "S3 bucket versioning disabled", Severity.LOW,
                f"arn:aws:s3:::{name}", region,
                "Without versioning, deleted or ransomware-encrypted objects cannot be recovered.",
                "Enable versioning (and MFA Delete for critical buckets).",
                mitre_technique="T1485 Data Destruction"))
    return findings
