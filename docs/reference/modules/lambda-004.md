# `lambda-004` — lambda:UpdateFunctionCode + lambda:InvokeFunction

|  |  |
|---|---|
| ID | `lambda-004` |
| Category | existing-passrole |
| Services | lambda |
| Author | Seth Art |
| Aliases | `lambda-updatecode-invoke`, `exploit/lambda_updatecode_invoke` |
| pathfinding.cloud | https://pathfinding.cloud/paths/lambda-004 |

Modify an existing Lambda function's code and manually invoke it to execute malicious logic under the function's privileged execution role

## Required permissions

- `lambda:UpdateFunctionCode` — Must have permission to update the target Lambda function's code
- `lambda:InvokeFunction` — Must have permission to invoke the target Lambda function

## Additional permissions

- `lambda:ListFunctions` — Helpful for discovering available Lambda functions to target
- `lambda:GetFunction` — Useful for viewing function details including execution role ARN
- `lambda:GetFunctionConfiguration` — Useful for viewing function configuration details
- `iam:GetRole` — Useful for viewing the execution role's trust policy and permissions
- `iam:ListAttachedRolePolicies` — Useful for understanding what permissions the execution role has

## Prerequisites

**Admin:**
- A Lambda function must exist with an administrative execution role (e.g., AdministratorAccess)
- The function must be invokable either manually or via automatic triggers

**Lateral:**
- A Lambda function must exist with a privileged execution role
- The function must be invokable either manually or via automatic triggers

## Options

| Name | Required | Default | Description |
|------|----------|---------|-------------|
| `FUNCTION_NAME` | yes | — | Target Lambda function name to update and invoke |
| `PAYLOAD` | yes | — | Payload type (exfil/response, exfil/https, backdoor/attach-policy, backdoor/create-role, backdoor/create-user) |
| `REGION` | no | `us-east-1` | AWS region |
| `CLEANUP` | no | `true` | Restore original function code after execution |
| `FUNCTION_RUNTIME` | no | — | Lambda runtime (auto-detected via 'discover FUNCTION_NAME') |

## Compatible payloads

- `backdoor/attach-policy` — Attach AdministratorAccess policy to an existing IAM user or role
- `backdoor/create-access-key` — Create new access keys for an existing IAM user (does not work on roles)
- `backdoor/create-role` — Create an IAM role with administrator privileges and a custom trust policy
- `backdoor/create-user` — Create an IAM user with administrator privileges and console access
- `backdoor/update-role-trust` — Update a role's trust policy to add a trusted principal
- `exfil/https` — Send extracted credentials to a remote HTTPS endpoint
- `exfil/response` — Lean env-var credential dump: zero imports/API calls, prints to logs and returns in the function response (timeout-robust)
- `exfil/s3` — Exfiltrate Lambda execution role credentials to an attacker-controlled S3 bucket
- `exfil/s3-dynamodb` — Read a sensitive object from a target S3 bucket and write it to a DynamoDB exfil table (for execution roles with S3 read + DynamoDB write only, e.g. to-bucket labs)
- `revshell/tls` — Establish a TLS-encrypted reverse shell from inside a Lambda function. Only works with new-passrole modules where the function timeout can be set to 900s

## References

- [Pathfinding Cloud - lambda-004](https://pathfinding.cloud/paths/lambda-004)
- [AWS Privilege Escalation Methods and Mitigation](https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/)
- [HackTricks - AWS Lambda Privesc](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-privilege-escalation/aws-lambda-privesc/index.html#lambdaupdatefunctioncode)

## MITRE ATT&CK

- **Tactics:** TA0004 - Privilege Escalation, TA0003 - Persistence
- **Techniques:** T1078.004 - Valid Accounts: Cloud Accounts, T1525 - Implant Internal Image

