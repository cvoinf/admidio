<?php

namespace Admidio\Infrastructure\Service;

use Admidio\Infrastructure\Database;
use Admidio\Infrastructure\Exception;
use Admidio\Preferences\ValueObject\SettingsManager;

/**
 * @brief Runs the interactive authorization-code flow for the SMTP OAuth connection.
 *
 * The service keeps the state and PKCE verifier of one authorization attempt in the PHP session,
 * validates them when the provider redirects back, and exchanges the authorization code for
 * tokens. The actual provider configuration and token handling remain in MailOAuthService.
 *
 * @copyright The Admidio Team
 * @see https://www.admidio.org/
 * @license https://www.gnu.org/licenses/gpl-2.0.html GNU General Public License v2.0 only
 */
class MailOAuthFlowService
{
    /** Session key under which the pending authorization is stored. */
    public const SESSION_KEY = 'mail_oauth_authorization';

    /** Maximum age of a pending authorization attempt in seconds. */
    public const STATE_LIFETIME_SECONDS = 600;

    /**
     * @var Database An object of the class Database for communication with the database.
     */
    private Database $db;

    /**
     * @var SettingsManager Settings manager of the organization whose mail account is connected.
     */
    private SettingsManager $settings;

    /**
     * @var int ID of the organization whose SMTP OAuth connection is managed.
     */
    private int $organizationId;

    /**
     * Constructor that prepares the flow for one organization.
     *
     * @param Database $database Object of the class Database. This should be the default global object **$gDb**.
     * @param SettingsManager $settings Settings manager of the current organization.
     * @param int $organizationId ID of the organization whose SMTP OAuth connection is managed.
     */
    public function __construct(Database $database, SettingsManager $settings, int $organizationId)
    {
        $this->db = $database;
        $this->settings = $settings;
        $this->organizationId = $organizationId;
    }

    /**
     * Create a state and PKCE verifier, store them in the session, and return the provider URL.
     *
     * The state and verifier are only stored after the authorization URL has been built, so an
     * incomplete configuration does not leave a stale pending authorization behind.
     *
     * @param string $redirectUri Exact callback URL that is registered with the provider.
     * @return string Absolute URL to which the administrator's browser should be redirected.
     * @throws Exception If the OAuth configuration is incomplete or the authorization URL cannot be built.
     * @throws \Random\RandomException If no secure random state or PKCE verifier can be generated.
     */
    public function startAuthorization(string $redirectUri): string
    {
        $this->assertOAuth2Enabled();

        $oauthService = MailOAuthService::fromSettings($this->db, $this->organizationId, $this->settings);
        $state = bin2hex(random_bytes(32));
        $codeVerifier = rtrim(strtr(base64_encode(random_bytes(48)), '+/', '-_'), '=');

        $authorizationUrl = $oauthService->buildAuthorizationUrl($state, $codeVerifier, $redirectUri);

        $_SESSION[self::SESSION_KEY] = array(
            'state' => $state,
            'code_verifier' => $codeVerifier,
            'redirect_uri' => $redirectUri,
            'organization_id' => $this->organizationId,
            'created_at' => time()
        );

        return $authorizationUrl;
    }

    /**
     * Validate the provider callback and exchange the authorization code for tokens.
     *
     * A pending authorization is consumed even when validation fails, so a state value cannot be
     * replayed. The caller should present a translated error and let the administrator start a new
     * authorization attempt.
     *
     * @param string $state State value returned by the provider.
     * @param string $code Authorization code returned by the provider.
     * @param string $redirectUri Callback URL that was used for the authorization request.
     * @return void
     * @throws Exception If the callback state is invalid or expired, the code is missing, or the token exchange fails.
     */
    public function completeAuthorization(string $state, string $code, string $redirectUri): void
    {
        $pending = $_SESSION[self::SESSION_KEY] ?? null;
        unset($_SESSION[self::SESSION_KEY]);

        if (!is_array($pending)
            || !isset($pending['state'], $pending['code_verifier'], $pending['redirect_uri'], $pending['organization_id'], $pending['created_at'])) {
            throw new Exception('SYS_SMTP_OAUTH2_STATE_INVALID');
        }
        if ((int)$pending['organization_id'] !== $this->organizationId
            || (string)$pending['redirect_uri'] !== $redirectUri
            || !hash_equals((string)$pending['state'], $state)) {
            throw new Exception('SYS_SMTP_OAUTH2_STATE_INVALID');
        }
        if (time() - (int)$pending['created_at'] > self::STATE_LIFETIME_SECONDS) {
            throw new Exception('SYS_SMTP_OAUTH2_STATE_EXPIRED');
        }
        if ($code === '' || (string)$pending['code_verifier'] === '') {
            throw new Exception('SYS_SMTP_OAUTH2_CODE_MISSING');
        }

        $this->assertOAuth2Enabled();

        $oauthService = MailOAuthService::fromSettings($this->db, $this->organizationId, $this->settings);
        $oauthService->exchangeAuthorizationCode($code, (string)$pending['code_verifier'], $redirectUri);
    }

    /**
     * Remove the pending authorization attempt from the session.
     *
     * This is used by the caller before presenting an error page and when disconnecting.
     *
     * @return void
     */
    public function clearPendingAuthorization(): void
    {
        unset($_SESSION[self::SESSION_KEY]);
    }

    /**
     * Ensure that the organization still uses OAuth 2.0 for SMTP.
     *
     * The administrator may switch back to password authentication while an authorization is
     * pending. In that case a callback must not create a connection that the active settings do
     * not use.
     *
     * @return void
     * @throws Exception If SMTP OAuth is not enabled for the organization.
     */
    private function assertOAuth2Enabled(): void
    {
        if (!$this->settings->has('mail_send_method')
            || $this->settings->getString('mail_send_method') !== 'SMTP'
            || !$this->settings->has('mail_smtp_auth_method')
            || $this->settings->getString('mail_smtp_auth_method') !== 'oauth2') {
            throw new Exception('SYS_SMTP_OAUTH2_NOT_CONFIGURED');
        }
        if (!$this->settings->has('mail_smtp_user')
            || trim($this->settings->getString('mail_smtp_user')) === '') {
            throw new Exception('SYS_SMTP_OAUTH2_USER_MISSING');
        }
    }

    /**
     * Remove the stored OAuth connection of the organization.
     *
     * The provider-side consent is not revoked; this only removes the local refresh and access
     * tokens so that the next send requires a fresh authorization.
     *
     * @return void
     * @throws Exception If the stored tokens cannot be deleted.
     */
    public function disconnect(): void
    {
        $this->clearPendingAuthorization();
        (new MailOAuthTokenService($this->db))->clear($this->organizationId);
    }
}
