# Verify a CordonPlane deployment

Follow the [deployment guide](../docs/DEPLOYMENT.md) for setup and the [release checklist](../docs/RELEASE.md) for the smoke command and both runs. Before testing, match the deployed revision to the reviewed main SHA and confirm Docker CI built all three services and checked startup.

| Layout | WEB_URL | GATEWAY_URL |
| --- | --- | --- |
| Caddy | https://console.example.com | https://console.example.com/api |
| Separate services | https://console.example.com | https://gateway.example.com |

Replace the examples with the deployed HTTPS addresses. Caddy strips the `/api` prefix. A direct gateway uses its bare origin.

1. Run the unauthenticated smoke check with `CORDON_ADMIN_KEY` unset.
2. Supply the tenant admin credential privately for the authenticated check. Clear it afterward.
3. Record the deployed SHA, CI run links, UTC times, public URLs and both exit codes. Keep credentials and response bodies out of the evidence.

Require both exit codes to be zero. Record any cold-start failure before retrying. Repeat both checks if the revision changes.
