# Detection rules

Internal deterministic rules (not Sigma). All matches are triage leads, not proof of compromise. Evidence points to stored event IDs. The catalogue and limitations are summarized in the README and UI.

| ID | Logic | Severity | Limitation |
|---|---|---|---|
| CS-AUTH-001 | At least five failed ConsoleLogin events sharing a principal or source IP in a forward 600-second window | High | No account/IP baseline; overlapping windows collapse into one rule/principal evidence match |
| CS-AUTH-002 | Successful ConsoleLogin with explicit MFA false in supported session context fields | Medium | Missing MFA is unknown and not detected |
| CS-ROOT-001 | User identity type Root or principal text begins root | High | Activity context not risk-ranked |
| CS-IAM-001 | Selected IAM access-key/policy mutation event names | High | No target policy semantics or actor baseline |
| CS-CT-001 | StopLogging, DeleteTrail, UpdateTrail observed | High | Configuration change may be legitimate |
| CS-IAM-002 | AssumeRole family observed | Low | Observation only; normal role usage is common |
| CS-IAM-003 | UpdateAssumeRolePolicy observed | Medium | Trust conditions are not evaluated; review the change |
| CS-S3-001 | Selected bucket policy, ACL or public access control mutation observed | Medium | Change observation only; actual public exposure is not determined |

Rules execute after each import and database uniqueness prevents repeat findings for matching rule/evidence. The evaluator is deliberately small; no configurable YAML loader, rule lifecycle/version manager, ATT&CK mapping, broad privilege analysis, or tuning UI exists.
