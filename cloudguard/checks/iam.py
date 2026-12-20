from datetime import datetime, timezone
from ..models import Finding, Severity

ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"


def check_iam(session, region="global", key_max_age_days=90):
    iam = session.client("iam")
    findings = []
    now = datetime.now(timezone.utc)

    for user in iam.list_users().get("Users", []):
        name, arn = user["UserName"], user["Arn"]
        has_console = True
        try:
            iam.get_login_profile(UserName=name)
        except iam.exceptions.NoSuchEntityException:
            has_console = False

        if has_console and not iam.list_mfa_devices(UserName=name)["MFADevices"]:
            findings.append(Finding(
                "IAM-001", "Console user without MFA", Severity.HIGH, arn, region,
                f"User '{name}' can sign in to the console without multi-factor authentication.",
                "Require MFA for all console users.",
                cis_control="CIS AWS 1.10", mitre_technique="T1078.004 Valid Cloud Accounts"))

        for key in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
            age = (now - key["CreateDate"]).days
            if key["Status"] == "Active" and age > key_max_age_days:
                findings.append(Finding(
                    "IAM-002", "Access key not rotated", Severity.MEDIUM, arn, region,
                    f"Access key {key['AccessKeyId']} is {age} days old.",
                    f"Rotate access keys at least every {key_max_age_days} days.",
                    cis_control="CIS AWS 1.14", mitre_technique="T1552 Unsecured Credentials",
                    extra={"age_days": age}))

        attached = iam.list_attached_user_policies(UserName=name)["AttachedPolicies"]
        if any(p["PolicyArn"] == ADMIN_POLICY_ARN for p in attached):
            findings.append(Finding(
                "IAM-003", "User has AdministratorAccess attached directly", Severity.HIGH, arn, region,
                f"User '{name}' has full admin rights attached directly instead of via a role or group.",
                "Apply least privilege: grant admin through a role with MFA, not to users.",
                cis_control="CIS AWS 1.16", mitre_technique="T1098 Account Manipulation"))

    try:
        pol = iam.get_account_password_policy()["PasswordPolicy"]
        if pol.get("MinimumPasswordLength", 0) < 14:
            findings.append(Finding(
                "IAM-004", "Weak account password policy", Severity.MEDIUM, "account", region,
                f"Minimum password length is {pol.get('MinimumPasswordLength')}.",
                "Set the minimum password length to 14 or more.", cis_control="CIS AWS 1.8"))
    except iam.exceptions.NoSuchEntityException:
        findings.append(Finding(
            "IAM-004", "No account password policy", Severity.MEDIUM, "account", region,
            "The account has no IAM password policy configured.",
            "Create a password policy with length 14+ and reuse prevention.", cis_control="CIS AWS 1.8"))
    return findings
