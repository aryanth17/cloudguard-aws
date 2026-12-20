import logging
from botocore.exceptions import ClientError, NoCredentialsError
from .checks import GLOBAL_CHECKS, REGIONAL_CHECKS

log = logging.getLogger(__name__)


def scan(session, regions):
    """Run every check and return findings sorted by severity (worst first)."""
    findings, errors = [], []
    jobs = [(c, "global") for c in GLOBAL_CHECKS] + [(c, r) for r in regions for c in REGIONAL_CHECKS]
    for check, region in jobs:
        try:
            findings.extend(check(session, region))
        except (ClientError, NoCredentialsError) as e:
            msg = f"{check.__name__} in {region} failed: {e}"
            log.warning(msg)
            errors.append(msg)
    findings.sort(key=lambda f: f.severity, reverse=True)
    return findings, errors


def risk_score(findings):
    """0-100 score, higher is riskier. Weighted by severity and capped."""
    weights = {1: 2, 2: 5, 3: 10, 4: 20}
    return min(100, sum(weights[int(f.severity)] for f in findings))
