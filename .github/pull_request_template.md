## Summary

What changed, why, and how can a reviewer reproduce it?

## Security/RLS Impact

Describe changes to tenant boundaries, role grants, secrets, redaction, approvals
or audit integrity. Include migration and rollback steps if relevant. Write
“None” when these controls are unaffected.

## Verification Checklist

- [ ] Recorded commands and results, including skipped or pending checks.
- [ ] Checked tenant isolation and denial paths where affected.
- [ ] Reviewed the diff for credentials, sensitive output and generated files.
- [ ] Checked applicable gateway, web and remote Docker CI results.
