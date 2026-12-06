"""Escalation-path notes: which recognised privilege-escalation patterns the granted actions line up with.

A note is produced only when EVERY action the pattern needs is granted by an Allow statement in the same policy (wildcards are matched the
way IAM matches them), and each step names the statement that grants it. Nothing else is inferred. Whether a pattern actually works in an
account depends on the resources, other policies, permissions boundaries, SCPs and conditions, none of which this tool sees, so the note says
"lines up with a recognised pattern" and never "can be exploited". Statements that use NotAction are not evaluated here; Deny statements
and condition values are not evaluated either, and the note says so when they are present.

The pattern list is a short, fixed table of widely documented IAM escalation methods (public research such as Rhino Security Labs'
2018 write-up describes them). It is not complete and is not a substitute for a review.
"""

from __future__ import annotations

from typing import Any

from .rules import _pattern

# (id, title, required actions (all of them), what the combination lines up with)
PATTERNS: list[tuple[str, str, tuple[str, ...], str]] = [
    ("create-policy-version", "Replace a policy with a broader version", ("iam:CreatePolicyVersion",),
     "A new version of a customer-managed policy can be written and made the default, so a policy attached to the caller can be rewritten to grant more."),
    ("set-default-policy-version", "Switch a policy to an older, broader version", ("iam:SetDefaultPolicyVersion",),
     "If an older, more permissive version of an attached policy still exists, it can be made the default again."),
    ("attach-role-policy", "Attach a managed policy to a role", ("iam:AttachRolePolicy",),
     "A broader managed policy can be attached to a role; this matters if the caller can assume that role."),
    ("put-role-policy", "Write an inline policy on a role", ("iam:PutRolePolicy",),
     "An inline policy with any permissions can be written onto a role; this matters if the caller can assume that role."),
    ("attach-user-policy", "Attach a managed policy to a user", ("iam:AttachUserPolicy",),
     "A broader managed policy can be attached to a user, including the caller if the resource scope allows it."),
    ("put-user-policy", "Write an inline policy on a user", ("iam:PutUserPolicy",),
     "An inline policy with any permissions can be written onto a user, including the caller if the resource scope allows it."),
    ("attach-group-policy", "Attach a managed policy to a group", ("iam:AttachGroupPolicy",),
     "A broader managed policy can be attached to a group the caller belongs to."),
    ("put-group-policy", "Write an inline policy on a group", ("iam:PutGroupPolicy",),
     "An inline policy with any permissions can be written onto a group the caller belongs to."),
    ("add-user-to-group", "Add a user to a more privileged group", ("iam:AddUserToGroup",),
     "The caller can be added to an existing group that already has broader permissions."),
    ("create-access-key", "Create credentials for another user", ("iam:CreateAccessKey",),
     "Access keys can be created for a user other than the caller, giving that user's permissions to whoever holds the key."),
    ("login-profile", "Set a console password for another user", ("iam:CreateLoginProfile",),
     "A console password can be set for a user who has none, giving that user's permissions to whoever knows it."),
    ("update-login-profile", "Change another user's console password", ("iam:UpdateLoginProfile",),
     "The console password of an existing user can be changed."),
    ("update-assume-role-policy", "Rewrite who may assume a role", ("iam:UpdateAssumeRolePolicy", "sts:AssumeRole"),
     "A role's trust policy can be edited to trust the caller, and the caller can then assume it."),
    ("passrole-ec2", "Launch a server that runs with a privileged role", ("iam:PassRole", "ec2:RunInstances"),
     "A role can be passed to a new EC2 instance, and code on that instance runs with the role's permissions."),
    ("passrole-lambda", "Run a function with a privileged role", ("iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"),
     "A role can be passed to a new Lambda function that the caller can invoke, so the function's code runs with the role's permissions."),
    ("passrole-cloudformation", "Deploy a stack with a privileged role", ("iam:PassRole", "cloudformation:CreateStack"),
     "A role can be passed to a CloudFormation stack, which then creates resources with that role's permissions."),
    ("update-lambda-code", "Replace the code of an existing function", ("lambda:UpdateFunctionCode",),
     "The code of an existing Lambda function can be replaced, so it runs the caller's code with that function's role (matters when the role is more privileged)."),
    ("update-glue-dev-endpoint", "Change an existing Glue development endpoint", ("glue:UpdateDevEndpoint",),
     "An existing Glue development endpoint can be given the caller's SSH key, giving a shell that runs with the endpoint's role."),
    ("update-cloudformation-stack", "Update an existing stack that has a privileged role", ("cloudformation:UpdateStack",),
     "An existing stack can be changed to create resources, and the update runs with the stack's own role (matters when that role is more privileged)."),
    ("passrole-glue", "Create a Glue development endpoint with a privileged role", ("iam:PassRole", "glue:CreateDevEndpoint"),
     "A role can be passed to a new Glue development endpoint, which gives a shell running with the role's permissions."),
    ("passrole-datapipeline", "Run a data pipeline with a privileged role", ("iam:PassRole", "datapipeline:CreatePipeline", "datapipeline:PutPipelineDefinition"),
     "A role can be passed to a new Data Pipeline whose definition runs commands as that role."),
    ("passrole-codebuild", "Run a build with a privileged role", ("iam:PassRole", "codebuild:CreateProject", "codebuild:StartBuild"),
     "A role can be passed to a new CodeBuild project whose build commands run with the role's permissions."),
    ("passrole-sagemaker-notebook", "Create a notebook with a privileged role", ("iam:PassRole", "sagemaker:CreateNotebookInstance"),
     "A role can be passed to a new SageMaker notebook instance, and code in the notebook runs with the role's permissions."),
    ("sagemaker-presigned-notebook-url", "Open an existing notebook as its role", ("sagemaker:CreatePresignedNotebookInstanceUrl",),
     "A signed link into an existing notebook instance can be created, giving a shell that runs with the notebook's role."),
    ("ssm-send-command", "Run commands on existing instances", ("ssm:SendCommand",),
     "Commands can be run on managed instances, with the permissions of each instance's role."),
    ("ssm-start-session", "Open a shell on existing instances", ("ssm:StartSession",),
     "An interactive session can be opened on managed instances, with the permissions of each instance's role."),
    ("ec2-instance-connect", "Push an SSH key to existing instances", ("ec2-instance-connect:SendSSHPublicKey",),
     "A temporary SSH key can be pushed to an instance, giving a shell with the permissions of its role."),
    ("passrole-codestar", "Create a CodeStar project with a privileged role", ("iam:PassRole", "codestar:CreateProject"),
     "A role can be passed to a new CodeStar project, whose resources are created with that role's permissions."),
    ("codestar-create-from-template", "Create a project from a template", ("codestar:CreateProjectFromTemplate",),
     "A project can be created from a template, which provisions resources and can create an administrative role (Pacu documents this method)."),
    ("codestar-associate-team-member", "Join a new project as its owner", ("codestar:CreateProject", "codestar:AssociateTeamMember"),
     "A project can be created and the caller added to it as an owner, which grants project-level permissions."),
    ("passrole-lambda-cross-account", "Let another account invoke a new function with a privileged role", ("iam:PassRole", "lambda:CreateFunction", "lambda:AddPermission"),
     "A function can be created with a passed role and then opened to invocation from another account, so code outside this account runs with that role."),
    ("passrole-lambda-dynamodb-trigger", "Run a new function when a DynamoDB stream changes", ("iam:PassRole", "lambda:CreateFunction", "lambda:CreateEventSourceMapping"),
     "A function with a passed role can be wired to a DynamoDB stream so it runs without being invoked directly."),
    ("passrole-lambda-new-dynamodb-trigger", "Create a table, then trigger a new function from it", ("iam:PassRole", "lambda:CreateFunction", "lambda:CreateEventSourceMapping", "dynamodb:CreateTable", "dynamodb:PutItem"),
     "A new table can be created and written to, which triggers a new function that runs with a passed role."),
]  # fmt: skip

CAVEAT = (
    "This lines up with a recognised pattern; it does not show that the pattern works here. The outcome depends on the resources named, other "
    "policies, permissions boundaries, SCPs and condition values, which are not evaluated."
)


def _is_broad(statement: dict[str, Any]) -> bool:
    return "NotResource" in statement or "Resource" not in statement or any(r == "*" for r in statement.get("Resource", []))


def _grants(statement: dict[str, Any], action: str) -> str | None:
    """The granted pattern that covers `action`, or None. Only Allow statements with an Action list grant anything here."""
    if statement.get("Effect") != "Allow" or "Action" not in statement:
        return None
    target = action.lower()
    for granted in statement["Action"]:
        if _pattern(granted).match(target):
            return granted
    return None


def escalation_paths(statements: list[dict[str, Any]], findings: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Return one note per pattern whose actions are all granted. Deterministic and ordered like PATTERNS."""
    findings = findings or []
    deny_count = sum(1 for s in statements if s.get("Effect") == "Deny")
    notaction_count = sum(1 for s in statements if s.get("Effect") == "Allow" and "NotAction" in s)
    out: list[dict[str, Any]] = []
    for pattern_id, title, needed, meaning in PATTERNS:
        steps: list[dict[str, Any]] = []
        for action in needed:
            for index, statement in enumerate(statements):  # the first Allow statement that grants it
                granted = _grants(statement, action)
                if granted is not None:
                    steps.append(
                        {
                            "action": action,
                            "statement_index": index,
                            "granted_by": granted,
                            "resource_scope": "all resources (*)" if _is_broad(statement) else "limited: " + ", ".join(statement["Resource"]),
                            "has_condition": bool(statement.get("Condition")),
                        }
                    )
                    break
            else:
                break  # one needed action is not granted: no note for this pattern
        if len(steps) != len(needed):
            continue
        used = {s["statement_index"] for s in steps}
        related = sorted({f["rule_id"] for f in findings if f["statement_index"] in used})
        notes = [CAVEAT]
        if any(s["has_condition"] for s in steps):
            notes.append("At least one step is granted under a Condition; the condition values are not evaluated.")
        if deny_count:
            notes.append(f"This policy also has {deny_count} Deny statement(s); they are not evaluated here.")
        if notaction_count:
            notes.append(f"{notaction_count} Allow statement(s) use NotAction and are not evaluated for this note.")
        out.append(
            {
                "id": pattern_id,
                "title": title,
                "steps": steps,
                "meaning": meaning,
                "resource_scope": "broad" if all(s["resource_scope"].startswith("all") for s in steps) else "limited",
                "related_rules": related,
                "notes": notes,
            }
        )
    return out
