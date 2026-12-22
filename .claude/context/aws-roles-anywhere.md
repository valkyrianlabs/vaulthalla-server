# AWS IAM Roles Anywhere

How this node signs in to AWS without a long-lived access key (user docs: `docs/vaults/aws-roles-anywhere.md`). Code:
`core/{include,src}/aws/`, `ops/AwsAuthority`, `db/query/aws/Authority`, migration 201. Signing: `vl::sigv4::x509`.

- **One place makes credentials:** `aws::credentialsFor(key)` (`aws/Credentials.hpp`), called once per request by every
  AWS signer: `curl::signDataPathRequest`, `Controller::signObjectRequest`, `S3ApiAdmin::call` (S3 admin and STS),
  `AwsEvents::sqs`. `SesProvider` calls `aws::sessions()` itself (its configuration is in `config.yaml`, not a key).
  Never read `key->access_key`/`secret_access_key` in a new signer; `signDataPathRequest` adds the token header
  itself, `vl::sigv4::sign` does it from `Credentials::session_token`.
- **Sessions** (`aws/Sessions.hpp`): one per configuration (`RolesAnywhere::cacheKey`), in memory only. Renewed with less
  than max(5 min, a fifth) left; single flight; a failure is not repeated for 30 s, doubling to 5 min. **No fallback,
  ever**: while the old session is valid it is used, then callers get `SessionError` (a
  `storage::ContentUnavailable`). `Controller::recordRequest` calls `requireCredentials` first, so nothing is metered or
  sent without a session. The clock, transport, certificate source and notices are injected; tests use
  `core/tests/helpers/aws_sessions.hpp`.
- **Certificates:** `managed` (default): `aws::authority` issues a leaf per CreateSession (5 minutes ago to an hour ahead);
  its key exists only in the returned `Identity`. `files`: PEM files read for every session, refused when group or
  world has any access; only a super admin may set them (the daemon reads them).
- **The authority** (`aws_authorities`): at most one `active` and one `next` row; the private key is wrapped under
  `ak_master` with the `_next`/`_prev` columns, so `Rewrap.cpp` and `Dependents.cpp` cover the table. It is not the device
  CA and signs nothing else. Rotation: `rotate` stages `next`; the trust anchor takes both certificates (AWS allows two,
  no ARN changes); `confirm` needs a session with `next` for every managed configuration, except one that AWS definitively
  refuses with `active` too (an outage, throttling or 5xx never promotes).
- **The setup in AWS** (`aws/Setup.*`): `stackTemplate()` is the CloudFormation template, `consoleUrl()` the console link
  that fills it in, `commands()` the same with the AWS CLI; all three use `s3Policy`/`sesPolicy`. AWS only reads templates
  from S3, so the template is published in the bucket of `kTemplateUrl`, whose version id pins the bytes. After any change
  to it, `AwsSetup.TheTemplateGrantsWhatTheCommandsGrant` fails until it is published again: `vh aws setup --template`,
  upload as a new version, set `kTemplateUrl` and `kTemplateSha256`. Never delete an old version: released servers link to it.
- **Common names** are the server's (`subjectForKey`: node id, owner, key name; kept across renames), never a client's:
  the AWS role pins `aws:PrincipalTag/x509Subject/CN`, so whoever could choose a name could use another key's role.
- **`api_keys.auth`**: a `roles_anywhere` key has no secret columns (CHECK), belongs to provider AWS with
  `origin = 'customer'`, and only signs for an AWS S3 endpoint over HTTPS. `ops::api_keys::update` converts both ways in place;
  the new sign-in is tested first (CreateSession, STS, every bucket a vault uses).
- **Never log a session token.** AWS echoes the canonical request in a signature error: pass every AWS error body through
  `aws::redactSignedEcho` before it is logged or shown.
- **Notices:** `alertSessionEvent` (`aws/Alerts.cpp`) uses `OperatorNotificationBus`, once per change of state. Health:
  `health-findings.md`.
- **Agents** may read (`vh aws authority show`, `vh aws setup`); `rotate|confirm|cancel|remove` are in `mcp::exclusions()`.

Tests: `AwsRolesAnywhereConfig.*`, `AwsSessions.*`, `AwsCertificateFiles.*`, `AwsSetup.*`, `AwsHealth.*`,
`AwsRolesAnywhereDb.*`; the token on each kind of request: `S3DataPathWire.*RolesAnywhere*`,
`S3DataPathWire.AMultipartUploadGoesOnAcrossASessionRenewal`, `UpstreamProviderTest.RolesAnywhereRequests*`,
`SesProviderTest.RolesAnywhere*`.
