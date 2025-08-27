import json
import urllib.parse

import boto3
from datetime import datetime

# Open a simple log file in append mode
log_file = open("iam_auditor_log.txt", "a")


def log_risk(entity_type: str, entity_name: str, risk_detail: str, severity: str) -> None:
    """Print + write a single finding with a severity label."""
    log_msg = f"[{severity}] {entity_type} '{entity_name}' - {risk_detail}"
    print(log_msg)
    log_file.write(f"{datetime.now()} - {log_msg}\n")


def get_severity(action: str) -> str:
    """Return a simple severity rating for a given IAM action."""
    a = action.lower()

    # CRITICAL: broad or full admin-style access
    if a in ("*:*",) or a.startswith("iam:*") or a.startswith("s3:*") or a.startswith("ec2:*"):
        return "CRITICAL"

    # HIGH: sensitive privilege-escalation actions
    if a == "iam:passrole" or a.startswith("sts:assumerole"):
        return "HIGH"

    # MEDIUM: write/modify actions that aren’t full wildcards
    if any(a.startswith(prefix) for prefix in ("s3:put", "s3:delete", "iam:attach", "iam:update", "ec2:modify")):
        return "MEDIUM"

    # Everything else defaults to LOW
    return "LOW"


def _iter_actions_from_document(policy_doc: dict):
    """
    Yield each action from a policy doc (handles Statement as list or dict,
    and Action as str or list).
    """
    statements = policy_doc.get("Statement", [])
    if not isinstance(statements, list):
        statements = [statements]

    for stmt in statements:
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        for action in actions:
            yield action


def _check_actions(entity_type: str, entity_name: str, actions_iter):
    """
    Given an iterable of actions, flag risky ones and log with severity.
    """
    risky_patterns = ["iam:PassRole", "*:*", "s3:*", "ec2:*", "iam:*"]
    for action in actions_iter:
        
        for pat in risky_patterns:
            if pat.lower() in action.lower():
                severity = get_severity(action)
                log_risk(entity_type, entity_name, f"Risky permission: {action}", severity)
                break 


def check_managed_policy(iam, entity_type: str, entity_name: str, policy_arn: str) -> None:
    """
    Fetch a managed policy doc and flag risky actions.
    """
    policy = iam.get_policy(PolicyArn=policy_arn)
    version_id = policy["Policy"]["DefaultVersionId"]
    policy_version = iam.get_policy_version(PolicyArn=policy_arn, VersionId=version_id)
    policy_doc = policy_version["PolicyVersion"]["Document"]

    _check_actions(entity_type, entity_name, _iter_actions_from_document(policy_doc))


def check_inline_policy_document(entity_type: str, entity_name: str, policy_doc_str_or_dict):
    """
    Inline policy docs from GetUserPolicy/GetRolePolicy come URL-encoded JSON strings.
    Accept either a dict (already parsed) or a URL-encoded JSON string.
    """
    if isinstance(policy_doc_str_or_dict, dict):
        policy_doc = policy_doc_str_or_dict
    else:
        
        decoded = urllib.parse.unquote(policy_doc_str_or_dict)
        policy_doc = json.loads(decoded)

    _check_actions(entity_type, entity_name, _iter_actions_from_document(policy_doc))


def analyze_policies() -> None:
    """List users/roles, check attached managed policies AND inline policies."""
    iam = boto3.client("iam")

    
    users = iam.list_users().get("Users", [])
    for user in users:
        username = user["UserName"]

        
        attached = iam.list_attached_user_policies(UserName=username).get("AttachedPolicies", [])
        for pol in attached:
            check_managed_policy(iam, "User", username, pol["PolicyArn"])

        
        inline_names = iam.list_user_policies(UserName=username).get("PolicyNames", [])
        for pname in inline_names:
            inline = iam.get_user_policy(UserName=username, PolicyName=pname)
            check_inline_policy_document("User", username, inline["PolicyDocument"])

    
    roles = iam.list_roles().get("Roles", [])
    for role in roles:
        role_name = role["RoleName"]

        
        attached = iam.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", [])
        for pol in attached:
            check_managed_policy(iam, "Role", role_name, pol["PolicyArn"])

       
        inline_names = iam.list_role_policies(RoleName=role_name).get("PolicyNames", [])
        for pname in inline_names:
            inline = iam.get_role_policy(RoleName=role_name, PolicyName=pname)
            check_inline_policy_document("Role", role_name, inline["PolicyDocument"])


if __name__ == "__main__":
    print("[*] Starting IAM policy audit...")
    analyze_policies()
    print("[*] Audit complete.")
    log_file.close()


