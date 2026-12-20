from .s3 import check_s3
from .iam import check_iam
from .ec2 import check_security_groups, check_ebs_encryption
from .cloudtrail import check_cloudtrail

GLOBAL_CHECKS = [check_s3, check_iam]
REGIONAL_CHECKS = [check_security_groups, check_ebs_encryption, check_cloudtrail]
