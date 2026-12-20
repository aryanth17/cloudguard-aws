from ..models import Finding, Severity


def check_cloudtrail(session, region):
    ct = session.client("cloudtrail", region_name=region)
    trails = ct.describe_trails()["trailList"]
    findings = []
    logging = [t for t in trails
               if ct.get_trail_status(Name=t["TrailARN"]).get("IsLogging")]
    if not logging:
        findings.append(Finding(
            "CT-001", "No active CloudTrail trail", Severity.HIGH, "account", region,
            "API activity in this region is not being recorded, which blocks incident investigation.",
            "Create a multi-region trail with log file validation enabled.",
            cis_control="CIS AWS 3.1", mitre_technique="T1562.008 Disable Cloud Logs"))
    for t in trails:
        if not t.get("LogFileValidationEnabled"):
            findings.append(Finding(
                "CT-002", "CloudTrail log file validation disabled", Severity.LOW, t["TrailARN"], region,
                "Log tampering would not be detectable.",
                "Enable log file integrity validation.", cis_control="CIS AWS 3.2"))
    return findings
