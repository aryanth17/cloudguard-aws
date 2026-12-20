from ..models import Finding, Severity

SENSITIVE_PORTS = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL",
                   27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch"}


def _open_to_world(perm):
    v4 = any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", []))
    v6 = any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
    return v4 or v6


def check_security_groups(session, region):
    ec2 = session.client("ec2", region_name=region)
    findings = []
    for sg in ec2.describe_security_groups()["SecurityGroups"]:
        res = f"{sg['GroupId']} ({sg['GroupName']})"
        for perm in sg.get("IpPermissions", []):
            if not _open_to_world(perm):
                continue
            if perm.get("IpProtocol") == "-1":
                findings.append(Finding(
                    "EC2-001", "Security group allows all traffic from the internet", Severity.CRITICAL,
                    res, region, "Inbound rule allows every protocol and port from 0.0.0.0/0.",
                    "Restrict inbound rules to required ports and trusted CIDRs.",
                    cis_control="CIS AWS 5.2", mitre_technique="T1190 Exploit Public-Facing Application"))
                continue
            lo, hi = perm.get("FromPort", 0), perm.get("ToPort", 65535)
            for port, svc in SENSITIVE_PORTS.items():
                if lo <= port <= hi:
                    sev = Severity.HIGH if port in (22, 3389) else Severity.CRITICAL
                    findings.append(Finding(
                        "EC2-002", f"{svc} (port {port}) open to the internet", sev, res, region,
                        f"Inbound rule exposes {svc} on port {port} to 0.0.0.0/0.",
                        "Limit access to a VPN/bastion CIDR or use SSM Session Manager.",
                        cis_control="CIS AWS 5.2", mitre_technique="T1133 External Remote Services"))
    return findings


def check_ebs_encryption(session, region):
    ec2 = session.client("ec2", region_name=region)
    findings = []
    if not ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]:
        findings.append(Finding(
            "EC2-003", "EBS encryption by default is off", Severity.MEDIUM, "account", region,
            "New EBS volumes in this region are not encrypted automatically.",
            "Enable EBS encryption by default in EC2 settings.", cis_control="CIS AWS 2.2.1"))
    for vol in ec2.describe_volumes()["Volumes"]:
        if not vol.get("Encrypted"):
            findings.append(Finding(
                "EC2-004", "Unencrypted EBS volume", Severity.MEDIUM, vol["VolumeId"], region,
                "Volume data is not encrypted at rest.",
                "Snapshot the volume, copy it with encryption, and replace it."))
    return findings
