<?php

namespace Admidio\Infrastructure\Service;

use Admidio\Infrastructure\Database;
use Admidio\Infrastructure\Exception;
use Admidio\Infrastructure\Utils\SecurityUtils;
use Admidio\Preferences\ValueObject\SettingsManager;
use InvalidArgumentException;
use RuntimeException;

/**
 * @brief Obtains OAuth 2.0 access tokens for SMTP authentication.
 *
 * The service supports the authorization-code flow with a stored refresh token, the
 * client-credentials flow for application access, and a generic OAuth 2.0 provider in addition
 * to the presets for Microsoft 365 and Google Workspace. Access tokens are cached in
 * MailOAuthTokenService; a rotated refresh token is persisted immediately.
 *
 * The configuration array accepts the following keys:
 * - provider: one of the PROVIDER_* constants
 * - grantType: one of the GRANT_* constants
 * - tenant: Microsoft tenant ID, domain, or "common" for the authorization-code flow
 * - clientId: OAuth client ID
 * - clientSecret: OAuth client secret
 * - tokenEndpoint: optional endpoint override, required for the generic provider
 * - authorizationEndpoint: optional endpoint override, required for the generic provider
 * - scope: optional scope override; the presets use the scopes required for SMTP AUTH
 * - allowPrivateNetwork: allow HTTP and private network addresses for a self-hosted provider
 *
 * @copyright The Admidio Team
 * @see https://www.admidio.org/
 * @license https://www.gnu.org/licenses/gpl-2.0.html GNU General Public License v2.0 only
 */
class MailOAuthService
{
    /** Microsoft 365 / Exchange Online provider preset. */
    public const PROVIDER_MICROSOFT = 'microsoft';
    /** Google Workspace provider preset. */
    public const PROVIDER_GOOGLE = 'google';
    /** Generic OAuth 2.0 provider configured through token and authorization endpoints. */
    public const PROVIDER_GENERIC = 'generic';

    /** Authorization-code flow with a refresh token. */
    public const GRANT_AUTHORIZATION_CODE = 'authorization_code';
    /** Client-credentials flow for application access. */
    public const GRANT_CLIENT_CREDENTIALS = 'client_credentials';

    /** Delegated Microsoft scope that allows SMTP submission and a refresh token. */
    public const MICROSOFT_AUTHORIZATION_SCOPE = 'https://outlook.office365.com/SMTP.Send offline_access';
    /** Application Microsoft scope for the client-credentials flow. */
    public const MICROSOFT_CLIENT_CREDENTIALS_SCOPE = 'https://outlook.office365.com/.default';
    /** Google scope required for SMTP submission. */
    public const GOOGLE_SMTP_SCOPE = 'https://mail.google.com/';
    /** Google token endpoint. */
    public const GOOGLE_TOKEN_ENDPOINT = 'https://oauth2.googleapis.com/token';
    /** Google authorization endpoint. */
    public const GOOGLE_AUTHORIZATION_ENDPOINT = 'https://accounts.google.com/o/oauth2/v2/auth';
    /** Base URL of the Microsoft identity platform. */
    public const MICROSOFT_LOGIN_BASE_URL = 'https://login.microsoftonline.com';

    /** Largest token response that is accepted, in bytes. */
    public const MAX_RESPONSE_SIZE = 65536;

    /**
     * @var int ID of the organization whose tokens should be used.
     */
    private int $organizationId;

    /**
     * @var array<string,mixed> The validated-by-use OAuth configuration.
     */
    private array $configuration;

    /**
     * @var MailOAuthTokenService Service that stores refresh and access tokens.
     */
    private MailOAuthTokenService $tokenService;

    /**
     * Constructor that prepares the OAuth flow for one organization.
     *
     * @param Database $database Object of the class Database. This should be the default global object **$gDb**.
     * @param int $organizationId ID of the organization whose SMTP tokens should be used.
     * @param array<string,mixed> $configuration OAuth configuration, see the class description for the supported keys.
     * @param MailOAuthTokenService|null $tokenService Optional token store, useful for tests or a shared service.
     */
    public function __construct(
        Database $database,
        int $organizationId,
        array $configuration,
        ?MailOAuthTokenService $tokenService = null
    ) {
        $this->organizationId = $organizationId;
        $this->configuration = $configuration;
        $this->tokenService = $tokenService ?? new MailOAuthTokenService($database);
    }

    /**
     * Create the service from the organization's SMTP OAuth preferences.
     *
     * Preferences that were not seeded yet are absent from the loaded settings and are mapped to
     * an empty value. The service then raises the specific configuration error when it is used,
     * instead of failing while an email object is constructed.
     *
     * @param Database $database Object of the class Database. This should be the default global object **$gDb**.
     * @param int $organizationId ID of the organization whose mail settings should be used.
     * @param SettingsManager $settings Settings manager of the current organization.
     * @param MailOAuthTokenService|null $tokenService Optional token store, useful for tests or a shared service.
     * @return self Configured OAuth service for the organization.
     * @throws Exception If the organization settings cannot be read.
     */
    public static function fromSettings(
        Database $database,
        int $organizationId,
        SettingsManager $settings,
        ?MailOAuthTokenService $tokenService = null
    ): self {
        $values = $settings->getAll();

        return new self(
            $database,
            $organizationId,
            array(
                'provider' => (string)($values['mail_smtp_oauth2_provider'] ?? ''),
                'grantType' => (string)($values['mail_smtp_oauth2_grant_type'] ?? ''),
                'tenant' => (string)($values['mail_smtp_oauth2_tenant'] ?? ''),
                'clientId' => (string)($values['mail_smtp_oauth2_client_id'] ?? ''),
                'clientSecret' => (string)($values['mail_smtp_oauth2_client_secret'] ?? ''),
                'tokenEndpoint' => (string)($values['mail_smtp_oauth2_token_endpoint'] ?? ''),
                'authorizationEndpoint' => (string)($values['mail_smtp_oauth2_authorization_endpoint'] ?? ''),
                'scope' => (string)($values['mail_smtp_oauth2_scope'] ?? ''),
                'allowPrivateNetwork' => !empty($values['mail_smtp_oauth2_allow_private_network'])
            ),
            $tokenService
        );
    }

    /**
     * Return the configured provider.
     *
     * @return string One of the PROVIDER_* constants.
     * @throws Exception If the provider is missing or unknown.
     */
    public function getProvider(): string
    {
        $provider = strtolower(trim((string)($this->configuration['provider'] ?? '')));
        if ($provider === '') {
            throw new Exception('SYS_SMTP_OAUTH2_NOT_CONFIGURED');
        }
        if (!in_array($provider, array(self::PROVIDER_MICROSOFT, self::PROVIDER_GOOGLE, self::PROVIDER_GENERIC), true)) {
            throw new Exception('SYS_SMTP_OAUTH2_UNSUPPORTED_PROVIDER');
        }

        return $provider;
    }

    /**
     * Return the configured OAuth grant type and reject combinations that the provider cannot serve.
     *
     * @return string One of the GRANT_* constants.
     * @throws Exception If the grant type is missing, unknown, or unsupported by the provider.
     */
    public function getGrantType(): string
    {
        $grantType = strtolower(trim((string)($this->configuration['grantType'] ?? '')));
        if (!in_array($grantType, array(self::GRANT_AUTHORIZATION_CODE, self::GRANT_CLIENT_CREDENTIALS), true)) {
            throw new Exception('SYS_SMTP_OAUTH2_UNSUPPORTED_GRANT');
        }
        if ($this->getProvider() === self::PROVIDER_GOOGLE && $grantType === self::GRANT_CLIENT_CREDENTIALS) {
            throw new Exception('SYS_SMTP_OAUTH2_UNSUPPORTED_GRANT');
        }

        return $grantType;
    }

    /**
     * Return the Microsoft tenant that is used in the login endpoints.
     *
     * The authorization-code flow may use "common"; the client-credentials flow needs a concrete
     * tenant because application permissions are always tenant-specific.
     *
     * @return string Tenant ID, domain, or a Microsoft multi-tenant value.
     * @throws Exception If Microsoft client credentials are configured without a concrete tenant.
     */
    public function getTenant(): string
    {
        $tenant = trim((string)($this->configuration['tenant'] ?? ''));

        if ($this->getProvider() !== self::PROVIDER_MICROSOFT) {
            return $tenant;
        }

        if ($tenant === '') {
            if ($this->getGrantType() === self::GRANT_AUTHORIZATION_CODE) {
                return 'common';
            }
            throw new Exception('SYS_SMTP_OAUTH2_TENANT_REQUIRED');
        }

        if ($this->getGrantType() === self::GRANT_CLIENT_CREDENTIALS
            && in_array(strtolower($tenant), array('common', 'organizations', 'consumers'), true)) {
            throw new Exception('SYS_SMTP_OAUTH2_TENANT_REQUIRED');
        }

        return $tenant;
    }

    /**
     * Return the token endpoint that receives the token requests.
     *
     * @return string Absolute HTTPS URL of the token endpoint.
     * @throws Exception If the endpoint is missing or invalid.
     */
    public function getTokenEndpoint(): string
    {
        $endpoint = trim((string)($this->configuration['tokenEndpoint'] ?? ''));
        if ($endpoint !== '') {
            return $this->validateEndpoint($endpoint);
        }

        switch ($this->getProvider()) {
            case self::PROVIDER_MICROSOFT:
                return $this->validateEndpoint(
                    self::MICROSOFT_LOGIN_BASE_URL . '/' . rawurlencode($this->getTenant()) . '/oauth2/v2.0/token'
                );
            case self::PROVIDER_GOOGLE:
                return self::GOOGLE_TOKEN_ENDPOINT;
            default:
                throw new Exception('SYS_SMTP_OAUTH2_TOKEN_ENDPOINT_MISSING');
        }
    }

    /**
     * Return the authorization endpoint that the administrator is redirected to.
     *
     * @return string Absolute HTTPS URL of the authorization endpoint.
     * @throws Exception If the endpoint is missing or invalid.
     */
    public function getAuthorizationEndpoint(): string
    {
        $endpoint = trim((string)($this->configuration['authorizationEndpoint'] ?? ''));
        if ($endpoint !== '') {
            return $this->validateEndpoint($endpoint);
        }

        switch ($this->getProvider()) {
            case self::PROVIDER_MICROSOFT:
                return $this->validateEndpoint(
                    self::MICROSOFT_LOGIN_BASE_URL . '/' . rawurlencode($this->getTenant()) . '/oauth2/v2.0/authorize'
                );
            case self::PROVIDER_GOOGLE:
                return self::GOOGLE_AUTHORIZATION_ENDPOINT;
            default:
                throw new Exception('SYS_SMTP_OAUTH2_AUTHORIZATION_ENDPOINT_MISSING');
        }
    }

    /**
     * Return the OAuth scope for the selected provider and grant type.
     *
     * @return string Space-separated scope or an empty string if the provider does not need one.
     * @throws Exception If the configured grant type is unsupported by the provider.
     */
    public function getScope(): string
    {
        $scope = trim((string)($this->configuration['scope'] ?? ''));
        if ($scope !== '') {
            return $scope;
        }

        switch ($this->getProvider()) {
            case self::PROVIDER_MICROSOFT:
                return $this->getGrantType() === self::GRANT_CLIENT_CREDENTIALS
                    ? self::MICROSOFT_CLIENT_CREDENTIALS_SCOPE
                    : self::MICROSOFT_AUTHORIZATION_SCOPE;
            case self::PROVIDER_GOOGLE:
                return self::GOOGLE_SMTP_SCOPE;
            default:
                return '';
        }
    }

    /**
     * Return the scope that should be sent with a token request.
     *
     * Microsoft and Google remember the scopes that were granted during the authorization and do
     * not need them again when an authorization code or a refresh token is exchanged. The
     * Microsoft client-credentials flow requires the .default scope, and a generic provider gets
     * the administrator's scope on every request.
     *
     * @param string $grantType Grant type of the token request.
     * @return string Scope for the token request or an empty string if none should be sent.
     */
    private function getTokenRequestScope(string $grantType): string
    {
        if ($this->getProvider() === self::PROVIDER_GENERIC) {
            return trim((string)($this->configuration['scope'] ?? ''));
        }
        if ($this->getProvider() === self::PROVIDER_MICROSOFT
            && $grantType === self::GRANT_CLIENT_CREDENTIALS) {
            return self::MICROSOFT_CLIENT_CREDENTIALS_SCOPE;
        }

        return '';
    }

    /**
     * Return an access token for SMTP authentication.
     *
     * A cached token is used while it has not expired. Otherwise the service requests a new token
     * with the stored refresh token or, for client credentials, directly from the token endpoint.
     * A rotated refresh token is stored before the access token is returned.
     *
     * @return string The OAuth access token.
     * @throws Exception If the configuration is incomplete or no token can be obtained.
     */
    public function getAccessToken(): string
    {
        $grantType = $this->getGrantType();

        $accessToken = $this->tokenService->getAccessToken($this->organizationId);
        if ($accessToken !== '') {
            return $accessToken;
        }

        if ($grantType === self::GRANT_CLIENT_CREDENTIALS) {
            $response = $this->requestToken($this->buildClientCredentialsRequest());
        } else {
            $refreshToken = $this->tokenService->getRefreshToken($this->organizationId);
            if ($refreshToken === '') {
                throw new Exception('SYS_SMTP_OAUTH2_NOT_CONNECTED');
            }
            $response = $this->requestToken($this->buildRefreshTokenRequest($refreshToken));
        }

        $this->storeTokenResponse($response);

        return (string)$response['access_token'];
    }

    /**
     * Build the URL to which the administrator is redirected for the authorization-code flow.
     *
     * The URL contains a PKCE challenge and the caller-provided state value. The caller must keep
     * the code verifier and the state in the session and verify both when the provider redirects
     * back.
     *
     * @param string $state Random state value that is verified on the callback.
     * @param string $codeVerifier PKCE verifier whose SHA-256 challenge is sent to the provider.
     * @param string $redirectUri Exact callback URL registered with the provider.
     * @return string Absolute authorization URL.
     * @throws Exception If the provider is not configured for the authorization-code flow.
     * @throws InvalidArgumentException If the state, PKCE verifier, or redirect URI is invalid.
     */
    public function buildAuthorizationUrl(string $state, string $codeVerifier, string $redirectUri): string
    {
        if ($this->getGrantType() !== self::GRANT_AUTHORIZATION_CODE) {
            throw new Exception('SYS_SMTP_OAUTH2_UNSUPPORTED_GRANT');
        }
        if ($state === '' || $codeVerifier === '') {
            throw new InvalidArgumentException('The OAuth state and PKCE verifier must not be empty.');
        }
        $this->validateRedirectUri($redirectUri);

        $query = array(
            'response_type' => 'code',
            'client_id' => $this->getClientId(),
            'redirect_uri' => $redirectUri,
            'state' => $state,
            'code_challenge' => self::base64UrlEncode(hash('sha256', $codeVerifier, true)),
            'code_challenge_method' => 'S256'
        );

        $scope = $this->getScope();
        if ($scope !== '') {
            $query['scope'] = $scope;
        }

        if ($this->getProvider() === self::PROVIDER_GOOGLE) {
            // Google only returns a refresh token with offline access and an explicit consent prompt.
            $query['access_type'] = 'offline';
            $query['prompt'] = 'consent';
            $query['include_granted_scopes'] = 'true';
        } elseif ($this->getProvider() === self::PROVIDER_MICROSOFT) {
            $query['response_mode'] = 'query';
        }

        $authorizationEndpoint = $this->getAuthorizationEndpoint();

        return $authorizationEndpoint
            . (str_contains($authorizationEndpoint, '?') ? '&' : '?')
            . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * Exchange an authorization code for tokens and persist the refresh token.
     *
     * @param string $code Authorization code returned by the provider.
     * @param string $codeVerifier PKCE verifier that belongs to the challenge from buildAuthorizationUrl().
     * @param string $redirectUri Exact callback URL that was used for the authorization request.
     * @return void
     * @throws Exception If the token request fails, no access token is returned, or the provider does not issue a refresh token.
     * @throws InvalidArgumentException If the code, PKCE verifier, or redirect URI is invalid.
     */
    public function exchangeAuthorizationCode(string $code, string $codeVerifier, string $redirectUri): void
    {
        if ($this->getGrantType() !== self::GRANT_AUTHORIZATION_CODE) {
            throw new Exception('SYS_SMTP_OAUTH2_UNSUPPORTED_GRANT');
        }
        if ($code === '' || $codeVerifier === '') {
            throw new InvalidArgumentException('The OAuth authorization code and PKCE verifier must not be empty.');
        }
        $this->validateRedirectUri($redirectUri);

        $params = $this->buildTokenRequestBase();
        $params['grant_type'] = self::GRANT_AUTHORIZATION_CODE;
        $params['code'] = $code;
        $params['redirect_uri'] = $redirectUri;
        $params['code_verifier'] = $codeVerifier;

        $scope = $this->getTokenRequestScope(self::GRANT_AUTHORIZATION_CODE);
        if ($scope !== '') {
            $params['scope'] = $scope;
        }

        $response = $this->requestToken($params);
        $this->storeTokenResponse($response, true);
    }

    /**
     * Return whether the given provider supports the client-credentials flow.
     *
     * Google Workspace does not issue SMTP tokens for the client-credentials flow, so the UI can
     * use this method to hide or reject that combination.
     *
     * @param string $provider One of the PROVIDER_* constants.
     * @return bool True if client credentials are supported, otherwise false.
     */
    public static function supportsClientCredentials(string $provider): bool
    {
        return in_array($provider, array(self::PROVIDER_MICROSOFT, self::PROVIDER_GENERIC), true);
    }

    /**
     * Build the common client parameters of a token request.
     *
     * @return array<string,string> Client ID and client secret for a form-encoded token request.
     * @throws Exception If the client ID or client secret is missing.
     */
    private function buildTokenRequestBase(): array
    {
        return array(
            'client_id' => $this->getClientId(),
            'client_secret' => $this->getClientSecret()
        );
    }

    /**
     * Build the token request of the client-credentials flow.
     *
     * @return array<string,string> Form parameters for the token endpoint.
     * @throws Exception If the configuration is incomplete.
     */
    private function buildClientCredentialsRequest(): array
    {
        if ($this->getGrantType() !== self::GRANT_CLIENT_CREDENTIALS) {
            throw new Exception('SYS_SMTP_OAUTH2_UNSUPPORTED_GRANT');
        }

        $params = $this->buildTokenRequestBase();
        $params['grant_type'] = self::GRANT_CLIENT_CREDENTIALS;

        $scope = $this->getTokenRequestScope(self::GRANT_CLIENT_CREDENTIALS);
        if ($scope !== '') {
            $params['scope'] = $scope;
        }

        return $params;
    }

    /**
     * Build the token request that renews an access token with a refresh token.
     *
     * @param string $refreshToken Refresh token stored for the organization.
     * @return array<string,string> Form parameters for the token endpoint.
     * @throws Exception If the configuration is incomplete.
     */
    private function buildRefreshTokenRequest(string $refreshToken): array
    {
        $params = $this->buildTokenRequestBase();
        $params['grant_type'] = 'refresh_token';
        $params['refresh_token'] = $refreshToken;

        $scope = $this->getTokenRequestScope('refresh_token');
        if ($scope !== '') {
            $params['scope'] = $scope;
        }

        return $params;
    }

    /**
     * Send a token request and validate the response envelope.
     *
     * @param array<string,string> $params Form parameters for the token endpoint.
     * @return array<string,mixed> Decoded token response.
     * @throws Exception If the request fails, the provider returns an error, or the response has no access token.
     */
    private function requestToken(array $params): array
    {
        try {
            $response = $this->sendTokenRequest($this->getTokenEndpoint(), $params);
        } catch (RuntimeException $exception) {
            // A revoked or expired refresh token cannot be used again. Removing it makes the
            // connection status visible as "not connected" and forces a fresh authorization.
            // A failed authorization-code exchange must keep the existing connection intact.
            if (($params['grant_type'] ?? '') === 'refresh_token'
                && str_contains($exception->getMessage(), 'invalid_grant')) {
                $this->tokenService->clear($this->organizationId);
            }
            throw new Exception('SYS_SMTP_OAUTH2_TOKEN_REQUEST_FAILED', array($exception->getMessage()));
        }

        if (isset($response['error'])) {
            $error = is_string($response['error']) ? $response['error'] : 'unknown_error';
            $description = isset($response['error_description']) && is_string($response['error_description'])
                ? trim($response['error_description'])
                : '';
            if (($params['grant_type'] ?? '') === 'refresh_token' && $error === 'invalid_grant') {
                $this->tokenService->clear($this->organizationId);
            }
            throw new Exception(
                'SYS_SMTP_OAUTH2_TOKEN_REQUEST_FAILED',
                array($description !== '' ? $error . ': ' . $description : $error)
            );
        }

        if (!isset($response['access_token'])
            || !is_string($response['access_token'])
            || $response['access_token'] === '') {
            throw new Exception('SYS_SMTP_OAUTH2_TOKEN_RESPONSE_INVALID');
        }

        return $response;
    }

    /**
     * Send a form-encoded POST request to a token endpoint.
     *
     * The method is protected so that tests can replace the transport without reaching a real
     * provider. It applies the same outbound-request policy as the SSO metadata fetcher and limits
     * the accepted response size.
     *
     * @param string $url Token endpoint URL.
     * @param array<string,string> $params Form parameters.
     * @return array<string,mixed> Decoded JSON response.
     * @throws RuntimeException If the request fails, the response is too large, or the response is not valid JSON.
     * @throws Exception If the outbound URL policy rejects the endpoint.
     */
    protected function sendTokenRequest(string $url, array $params): array
    {
        $body = '';
        $responseTooLarge = false;
        $requestOptions = SecurityUtils::getOutboundRequestCurlOptions(
            $url,
            (bool)($this->configuration['allowPrivateNetwork'] ?? false)
        );

        $curl = curl_init($url);
        if ($curl === false) {
            throw new RuntimeException('Could not initialize the token request.');
        }

        curl_setopt_array($curl, $requestOptions + array(
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => http_build_query($params, '', '&', PHP_QUERY_RFC3986),
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_TIMEOUT => 20,
            CURLOPT_ENCODING => '',
            CURLOPT_HTTPHEADER => array(
                'Content-Type: application/x-www-form-urlencoded',
                'Accept: application/json'
            ),
            CURLOPT_WRITEFUNCTION => static function ($curlHandle, string $chunk) use (&$body, &$responseTooLarge): int {
                if (strlen($body) + strlen($chunk) > self::MAX_RESPONSE_SIZE) {
                    $responseTooLarge = true;
                    return 0;
                }
                $body .= $chunk;
                return strlen($chunk);
            }
        ));

        $result = curl_exec($curl);
        $statusCode = (int)curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        $curlError = curl_error($curl);

        if ($responseTooLarge) {
            throw new RuntimeException('The token response is larger than ' . self::MAX_RESPONSE_SIZE . ' bytes.');
        }
        if ($result === false) {
            throw new RuntimeException('The token request failed: ' . $curlError);
        }

        $decoded = json_decode($body, true);
        if (!is_array($decoded)) {
            throw new RuntimeException('The token endpoint returned an invalid JSON response.');
        }

        if ($statusCode < 200 || $statusCode >= 300) {
            $error = isset($decoded['error']) && is_string($decoded['error'])
                ? $decoded['error']
                : 'HTTP ' . $statusCode;
            $description = isset($decoded['error_description']) && is_string($decoded['error_description'])
                ? trim($decoded['error_description'])
                : '';
            throw new RuntimeException($description !== '' ? $error . ': ' . $description : $error);
        }

        return $decoded;
    }

    /**
     * Persist an access token and, if the provider rotated it, the new refresh token.
     *
     * @param array<string,mixed> $response Validated token response.
     * @param bool $requireRefreshToken Whether the flow needs a refresh token for future requests.
     * @return void
     * @throws Exception If a required refresh token is missing or the token store cannot be written.
     */
    private function storeTokenResponse(array $response, bool $requireRefreshToken = false): void
    {
        $refreshToken = isset($response['refresh_token']) && is_string($response['refresh_token'])
            ? $response['refresh_token']
            : '';
        if ($requireRefreshToken && $refreshToken === '') {
            // A fresh authorization must issue its own refresh token. Keeping the token of a
            // previous connection could silently connect the wrong mailbox.
            throw new Exception('SYS_SMTP_OAUTH2_NO_REFRESH_TOKEN');
        }
        if ($refreshToken === '') {
            $refreshToken = $this->tokenService->getRefreshToken($this->organizationId);
        }

        $expiresIn = isset($response['expires_in']) && is_numeric($response['expires_in'])
            ? (int)$response['expires_in']
            : 300;
        if ($expiresIn <= 0) {
            $expiresIn = 300;
        }

        $this->tokenService->saveTokens(
            $this->organizationId,
            $refreshToken,
            (string)$response['access_token'],
            time() + $expiresIn
        );
    }

    /**
     * Return the configured OAuth client ID.
     *
     * @return string Client ID of the registered application.
     * @throws Exception If no client ID is configured.
     */
    private function getClientId(): string
    {
        $clientId = trim((string)($this->configuration['clientId'] ?? ''));
        if ($clientId === '') {
            throw new Exception('SYS_SMTP_OAUTH2_CLIENT_ID_MISSING');
        }

        return $clientId;
    }

    /**
     * Return the configured OAuth client secret.
     *
     * @return string Client secret of the registered application.
     * @throws Exception If no client secret is configured.
     */
    private function getClientSecret(): string
    {
        $clientSecret = (string)($this->configuration['clientSecret'] ?? '');
        if ($clientSecret === '') {
            throw new Exception('SYS_SMTP_OAUTH2_CLIENT_SECRET_MISSING');
        }

        return $clientSecret;
    }

    /**
     * Validate an endpoint URL before it is used for a redirect or a server-side request.
     *
     * @param string $url Absolute endpoint URL from the configuration.
     * @return string The validated URL.
     * @throws Exception If the URL is not an absolute HTTPS URL or contains credentials or a fragment.
     */
    private function validateEndpoint(string $url): string
    {
        if (filter_var($url, FILTER_VALIDATE_URL) === false) {
            throw new Exception('SYS_SMTP_OAUTH2_ENDPOINT_INVALID');
        }

        $scheme = strtolower((string)parse_url($url, PHP_URL_SCHEME));
        $allowPrivateNetwork = (bool)($this->configuration['allowPrivateNetwork'] ?? false);
        $allowedSchemes = $allowPrivateNetwork ? array('https', 'http') : array('https');

        if (!in_array($scheme, $allowedSchemes, true)
            || parse_url($url, PHP_URL_USER) !== null
            || parse_url($url, PHP_URL_PASS) !== null
            || parse_url($url, PHP_URL_FRAGMENT) !== null) {
            throw new Exception('SYS_SMTP_OAUTH2_ENDPOINT_INVALID');
        }

        return $url;
    }

    /**
     * Validate the redirect URI that is registered with the provider.
     *
     * The callback is an address of this installation, so only an absolute HTTP(S) URL without
     * embedded credentials or a fragment is accepted.
     *
     * @param string $url Absolute redirect URI.
     * @return void
     * @throws InvalidArgumentException If the URI is not an absolute HTTP(S) URL.
     */
    private function validateRedirectUri(string $url): void
    {
        $parts = parse_url($url);
        if ($parts === false
            || !isset($parts['scheme'], $parts['host'])
            || !in_array(strtolower((string)$parts['scheme']), array('https', 'http'), true)
            || isset($parts['user'])
            || isset($parts['pass'])
            || isset($parts['fragment'])) {
            throw new InvalidArgumentException('Invalid OAuth redirect URI.');
        }
    }

    /**
     * Encode a binary value as unpadded base64url, as required by PKCE.
     *
     * @param string $value Binary value that should be encoded.
     * @return string Base64url string without padding.
     */
    private static function base64UrlEncode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}
