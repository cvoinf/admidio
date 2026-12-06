# OAuth 2.0 for SMTP mail delivery

Admidio can authenticate SMTP connections with OAuth 2.0 / XOAUTH2 instead of a password. This is
required by Microsoft 365 and Google Workspace for mailboxes that enforce modern authentication or
disable SMTP basic authentication.

The configuration is available under **Administration → Preferences → E-mail dispatch** in the
SMTP settings. The administrator selects **OAuth 2.0 (modern authentication)** as the authentication
method.

Admidio supports:

- Microsoft 365 / Exchange Online with delegated access (authorization code flow)
- Microsoft 365 / Exchange Online with application access (client credentials flow)
- Google Workspace with delegated access (authorization code flow)
- Generic OAuth 2.0 providers

## How Admidio authenticates

Admidio requests an access token from the configured token endpoint and passes it to PHPMailer as an
XOAUTH2 bearer token. The short-lived access token is cached in the database. A refresh token is
stored for the authorization-code flow and is used to obtain new access tokens. The client secret and
the refresh token are sensitive values; they must be protected like the SMTP password.

The authorization-code flow uses PKCE and a random `state` value. The pending state is stored in the
administrator's session, expires after ten minutes, and is consumed after the callback.

## Microsoft 365: delegated access

Use this flow when mails should be sent as a mailbox user. The user completes the provider sign-in
once; Admidio stores the refresh token and renews access tokens without further interaction.

### App registration

1. Register an application in Microsoft Entra ID.
2. Add a **Web** redirect URI. It must exactly match the value shown in Admidio's **Redirect URI**
   field and must use HTTPS outside local development.
3. Add the delegated permission **Office 365 Exchange Online → SMTP.Send**.
4. Grant admin consent if your tenant requires it.
5. Create a client secret.

### Exchange Online

- Enable **SMTP AUTH** for the sending mailbox if it is disabled. Microsoft disables it for many new
  tenants by default.
- The SMTP user in Admidio is the mailbox address, for example `noreply@example.com`.
- Use `smtp.office365.com` with STARTTLS on port 587 unless your tenant documents another endpoint.

### Admidio settings

- Provider: **Microsoft 365 / Exchange Online**
- Flow: **Authorization code (user sign-in)**
- Tenant: the tenant ID or domain. `common` is allowed for this flow, but a concrete tenant is
  clearer and avoids accidental sign-in with another tenant.
- Client ID: application (client) ID from the app registration
- Client secret: secret value from the app registration
- Click **Authorize with provider** after saving the settings.
- Sign in with the sending mailbox and approve the requested permissions.
- Use **Test OAuth token** or **Send test mail** to verify the connection.

Required delegated scopes are requested by Admidio:

```text
https://outlook.office365.com/SMTP.Send
offline_access
```

## Microsoft 365: client credentials (application access)

Use this flow when no interactive sign-in should be required. It requires additional Exchange Online
configuration and an application permission.

### App registration

1. Register an application in Microsoft Entra ID.
2. Add the application permission **Office 365 Exchange Online → SMTP.SendAsApp**.
3. Grant admin consent.
4. Create a client secret if the application is a confidential client.

### Exchange Online

The application must be authorized for the mailbox:

- Register the application's service principal in Exchange Online.
- Grant the application permission to send as the mailbox, for example with `SendAs` or the
  documented application access policy.
- Enable SMTP AUTH for the mailbox.

This setup is performed outside Admidio and is tenant-specific. Follow Microsoft's current
documentation for `SMTP.SendAsApp` and Exchange service principals.

### Admidio settings

- Provider: **Microsoft 365 / Exchange Online**
- Flow: **Client credentials (application access)**
- Tenant: a concrete tenant ID or domain. `common`, `organizations`, and `consumers` are rejected
  for this flow.
- Client ID and client secret from the app registration
- SMTP user: the mailbox address that the application is allowed to use
- Use **Test OAuth token** to verify the token endpoint and app-only configuration, then
  **Send test mail**

The client-credentials flow does not use a refresh token. Admidio caches the access token until it
expires and requests a new one when needed.

## Google Workspace

Google Workspace does not support the client-credentials flow for SMTP. Use delegated access.

1. Create an OAuth client in the Google Cloud console.
2. Add the exact redirect URI shown in Admidio.
3. Configure the OAuth consent screen. The scope used by Admidio is:

   ```text
   https://mail.google.com/
   ```

4. Create a client ID and client secret.
5. In Admidio select:
   - Provider: **Google Workspace**
   - Flow: **Authorization code (user sign-in)**
   - Client ID and client secret
   - SMTP user: the Gmail or Google Workspace mailbox address
6. Save the settings and click **Authorize with provider**.
7. Consent to offline access so Google returns a refresh token.

Admidio requests offline access and an explicit consent prompt during authorization. If Google does
not return a refresh token, check the consent screen configuration and authorize again.

## Generic OAuth 2.0 provider

Use the generic provider only if the provider supports SMTP AUTH with OAuth 2.0.

- Provider: **Other OAuth 2.0 provider**
- Flow: authorization code or client credentials, depending on the provider
- Token endpoint: the provider's OAuth 2.0 token endpoint
- Authorization endpoint: required for the authorization-code flow
- Scope: the scope required for SMTP submission; the exact value is provider-specific
- Client ID and client secret
- Redirect URI: must be registered at the provider
- Allow local network requests: only for a provider that is reachable solely through a private
  address or HTTP in a trusted network

Admidio sends the configured scope with generic token requests. It uses `client_secret_post` for the
client authentication and PKCE for the authorization-code flow. Providers that require
`client_secret_basic`, a proxy, a custom grant, or a non-standard token response are not supported by
the built-in generic flow.

## Testing and diagnostics

The e-mail dispatch panel offers two independent checks:

- **Test OAuth token** requests an access token without sending an email. It verifies the client
  configuration and token endpoint, and for authorization-code flows the consent and refresh token.
  It does not verify the SMTP server.
- **Send test mail** performs the complete SMTP login and sends a test message to the current
  administrator.

The connection status in the panel shows whether a refresh token is stored and until when the cached
access token is valid. Access tokens and refresh tokens are never displayed.

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `invalid_client` | Wrong client ID or client secret, wrong token endpoint, or a client secret that belongs to a different client ID |
| `invalid_grant` on refresh | Refresh token expired, revoked, or issued for a different client/mailbox; authorize again |
| `AADSTS...` | Microsoft tenant, consent, policy, or conditional-access error; the message contains the Entra ID error code |
| `535 5.7.3 Authentication unsuccessful` | SMTP AUTH disabled for the mailbox, wrong tenant, missing permission, or wrong mailbox |
| No refresh token after authorization | `offline_access` missing for Microsoft, or Google consent/offline access not granted |
| Redirect URI mismatch | The registered redirect URI differs from the value shown in Admidio, including scheme, host, path, or trailing slash |
| Token works but mail fails | SMTP host/port/encryption or SMTP AUTH is misconfigured; test the SMTP server settings separately |
| `invalid_scope` | The scope does not match the provider or the administrator entered a custom scope for a preset |

## Security notes

- Client secrets and refresh tokens are sensitive credentials. Protect database backups and limit
  access to the Admidio administration.
- Admidio stores OAuth tokens outside the preference and changelog tables. Logs do not contain
  access tokens; PHPMailer debug output redacts XOAUTH2 tokens.
- Disconnecting removes the local refresh and access tokens but does not revoke the consent at the
  provider. Revoke the application in the provider console if required.
- Use HTTPS for the Admidio installation and the redirect URI. Enable private-network access only
  for a trusted, self-hosted provider.
- Changing the provider, flow, tenant, client ID, client secret, SMTP user, scope, or endpoints
  invalidates the stored OAuth tokens.
