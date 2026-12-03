# Rotation plan for an exposed secret

Order matters: stop the damage first, clean up second.

1. Revoke the exposed token or key in the service that issued it. Do this before editing any file.
2. Issue a new credential with the smallest scope that works. Store it in a secret manager or the tool's own protected store, never in the repo.
3. Remove the value from the config line and from any copy: shell history, terminal logs, chat transcripts, CI logs.
4. Check version control history and shared channels for the old value. If it was committed, treat history cleanup as a separate task and still consider the secret burned.
5. Review the provider's access log for use of the old credential between exposure and revocation.
6. Re-run the audit and confirm no SK001-R05 finding remains.
