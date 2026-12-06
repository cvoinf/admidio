<?php

namespace Admidio\Tests\Unit\Infrastructure;

use Admidio\Infrastructure\Database;
use Admidio\Infrastructure\Exception;
use Admidio\Infrastructure\Service\MailOAuthService;
use Admidio\Infrastructure\Service\MailOAuthTokenService;
use RuntimeException;

/**
 * In-memory token store for the OAuth service tests.
 */
final class InMemoryMailOAuthTokenService extends MailOAuthTokenService
{
    /** @var string Cached access token returned to the service. */
    public string $accessToken = '';

    /** @var string Stored refresh token returned to the service. */
    public string $refreshToken = '';

    /** @var array{refresh:string,access:string,expires:int|null}|null Last saved token set. */
    public ?array $savedTokens = null;

    /** @var int Number of clear() calls. */
    public int $clearCount = 0;

    /**
     * The parent constructor needs a database connection, which these tests do not have.
     */
    public function __construct()
    {
    }

    /**
     * Return the configured access token.
     *
     * @param int $organizationId Organization id.
     * @return string
     */
    public function getAccessToken(int $organizationId): string
    {
        return $this->accessToken;
    }

    /**
     * Return the configured refresh token.
     *
     * @param int $organizationId Organization id.
     * @return string
     */
    public function getRefreshToken(int $organizationId): string
    {
        return $this->refreshToken;
    }

    /**
     * Store the token set in memory.
     *
     * @param int $organizationId Organization id.
     * @param string $refreshToken Refresh token.
     * @param string $accessToken Access token.
     * @param int|null $expiresAt Access-token expiry.
     * @return void
     */
    public function saveTokens(int $organizationId, string $refreshToken, string $accessToken, ?int $expiresAt): void
    {
        $this->refreshToken = $refreshToken;
        $this->accessToken = $accessToken;
        $this->savedTokens = array(
            'refresh' => $refreshToken,
            'access' => $accessToken,
            'expires' => $expiresAt
        );
    }

    /**
     * Clear the in-memory tokens.
     *
     * @param int $organizationId Organization id.
     * @return void
     */
    public function clear(int $organizationId): void
    {
        ++$this->clearCount;
        $this->accessToken = '';
        $this->refreshToken = '';
    }
}

/**
 * OAuth service with a replaceable token transport.
 */
final class TestableMailOAuthService extends MailOAuthService
{
    /** @var array<int,array{url:string,params:array<string,string>}> Recorded token requests. */
    public array $requests = array();

    /** @var array<int,array<string,mixed>|RuntimeException> Responses or transport errors. */
    public array $responses = array();

    /**
     * Record the request and return the configured response.
     *
     * @param string $url Token endpoint.
     * @param array<string,string> $params Form parameters.
     * @return array<string,mixed>
     */
    protected function sendTokenRequest(string $url, array $params): array
    {
        $this->requests[] = array('url' => $url, 'params' => $params);
        $response = array_shift($this->responses);
        if ($response instanceof RuntimeException) {
            throw $response;
        }

        return $response ?? array();
    }
}

/**
 * Tests for provider presets, token requests, and token rotation.
 */
class MailOAuthServiceTest extends MailOAuthUnitTestCase
{
    /**
     * Base Microsoft configuration without endpoint overrides.
     *
     * @param array<string,mixed> $overrides Values that should replace the defaults.
     * @return array<string,mixed>
     */
    private function microsoftConfig(array $overrides = array()): array
    {
        return array_merge(array(
            'provider' => MailOAuthService::PROVIDER_MICROSOFT,
            'grantType' => MailOAuthService::GRANT_AUTHORIZATION_CODE,
            'tenant' => 'common',
            'clientId' => 'client-id',
            'clientSecret' => 'client-secret',
            'tokenEndpoint' => '',
            'authorizationEndpoint' => '',
            'scope' => '',
            'allowPrivateNetwork' => false
        ), $overrides);
    }

    /**
     * Build a service with a database mock and an in-memory store.
     *
     * @param array<string,mixed> $configuration OAuth configuration.
     * @param InMemoryMailOAuthTokenService|null $tokenStore Optional token store.
     * @return TestableMailOAuthService
     */
    private function createService(array $configuration, ?InMemoryMailOAuthTokenService $tokenStore = null): TestableMailOAuthService
    {
        return new TestableMailOAuthService(
            $this->createMock(Database::class),
            1,
            $configuration,
            $tokenStore ?? new InMemoryMailOAuthTokenService()
        );
    }

    /**
     * @testdox Google client credentials are rejected
     */
    public function testGoogleClientCredentialsAreRejected(): void
    {
        $service = $this->createService(array(
            'provider' => MailOAuthService::PROVIDER_GOOGLE,
            'grantType' => MailOAuthService::GRANT_CLIENT_CREDENTIALS,
            'clientId' => 'client-id',
            'clientSecret' => 'client-secret'
        ));

        $this->expectException(Exception::class);
        $this->expectExceptionMessage('SYS_SMTP_OAUTH2_UNSUPPORTED_GRANT');
        $service->getGrantType();
    }

    /**
     * @testdox Microsoft client credentials require a concrete tenant
     */
    public function testMicrosoftClientCredentialsRequireConcreteTenant(): void
    {
        $service = $this->createService($this->microsoftConfig(array(
            'grantType' => MailOAuthService::GRANT_CLIENT_CREDENTIALS,
            'tenant' => 'common'
        )));

        $this->expectException(Exception::class);
        $this->expectExceptionMessage('SYS_SMTP_OAUTH2_TENANT_REQUIRED');
        $service->getTenant();
    }

    /**
     * @testdox The Microsoft authorization URL contains state, PKCE, and the delegated SMTP scope
     */
    public function testMicrosoftAuthorizationUrl(): void
    {
        $service = $this->createService($this->microsoftConfig());

        $url = $service->buildAuthorizationUrl(
            'state-value',
            'verifier-value',
            'https://admidio.example/modules/preferences.php?mode=oauth_mail_callback'
        );
        $query = $this->parseQuery($url);

        $this->assertSame('https://login.microsoftonline.com/common/oauth2/v2.0/authorize', $this->withoutQuery($url));
        $this->assertSame('code', $query['response_type']);
        $this->assertSame('client-id', $query['client_id']);
        $this->assertSame('state-value', $query['state']);
        $this->assertSame('S256', $query['code_challenge_method']);
        $this->assertSame($this->pkceChallenge('verifier-value'), $query['code_challenge']);
        $this->assertStringContainsString('https://outlook.office365.com/SMTP.Send', $query['scope']);
        $this->assertStringContainsString('offline_access', $query['scope']);
    }

    /**
     * @testdox The Google authorization URL requests offline access and consent
     */
    public function testGoogleAuthorizationUrl(): void
    {
        $service = $this->createService(array(
            'provider' => MailOAuthService::PROVIDER_GOOGLE,
            'grantType' => MailOAuthService::GRANT_AUTHORIZATION_CODE,
            'tenant' => '',
            'clientId' => 'client-id',
            'clientSecret' => 'client-secret',
            'tokenEndpoint' => '',
            'authorizationEndpoint' => '',
            'scope' => '',
            'allowPrivateNetwork' => false
        ));

        $query = $this->parseQuery(
            $service->buildAuthorizationUrl('state', 'verifier', 'https://admidio.example/callback')
        );

        $this->assertSame('https://mail.google.com/', $query['scope']);
        $this->assertSame('offline', $query['access_type']);
        $this->assertSame('consent', $query['prompt']);
    }

    /**
     * @testdox A refresh-token request rotates and stores the new refresh token
     */
    public function testRefreshTokenRequestRotatesRefreshToken(): void
    {
        $store = new InMemoryMailOAuthTokenService();
        $store->refreshToken = 'refresh-1';
        $service = $this->createService($this->microsoftConfig(array(
            'tokenEndpoint' => 'https://oauth.example/token'
        )), $store);
        $service->responses[] = array(
            'access_token' => 'access-1',
            'refresh_token' => 'refresh-2',
            'expires_in' => 3600
        );

        $this->assertSame('access-1', $service->getAccessToken());
        $this->assertSame('refresh-2', $store->refreshToken);
        $this->assertSame('access-1', $store->accessToken);

        $params = $service->requests[0]['params'];
        $this->assertSame('refresh_token', $params['grant_type']);
        $this->assertSame('refresh-1', $params['refresh_token']);
        $this->assertSame('client-id', $params['client_id']);
        $this->assertSame('client-secret', $params['client_secret']);
        $this->assertArrayNotHasKey('scope', $params);
    }

    /**
     * @testdox Microsoft client credentials use the .default scope and no refresh token
     */
    public function testClientCredentialsRequest(): void
    {
        $store = new InMemoryMailOAuthTokenService();
        $service = $this->createService($this->microsoftConfig(array(
            'grantType' => MailOAuthService::GRANT_CLIENT_CREDENTIALS,
            'tenant' => 'contoso.onmicrosoft.com',
            'tokenEndpoint' => 'https://oauth.example/token'
        )), $store);
        $service->responses[] = array(
            'access_token' => 'application-access',
            'expires_in' => 3600
        );

        $this->assertSame('application-access', $service->getAccessToken());

        $params = $service->requests[0]['params'];
        $this->assertSame('client_credentials', $params['grant_type']);
        $this->assertSame('https://outlook.office365.com/.default', $params['scope']);
        $this->assertArrayNotHasKey('refresh_token', $params);
    }

    /**
     * @testdox Exchanging an authorization code sends the PKCE verifier and stores the refresh token
     */
    public function testExchangeAuthorizationCode(): void
    {
        $store = new InMemoryMailOAuthTokenService();
        $service = $this->createService($this->microsoftConfig(array(
            'tokenEndpoint' => 'https://oauth.example/token'
        )), $store);
        $service->responses[] = array(
            'access_token' => 'code-access',
            'refresh_token' => 'code-refresh',
            'expires_in' => 3600
        );

        $service->exchangeAuthorizationCode(
            'authorization-code',
            'pkce-verifier',
            'https://admidio.example/callback'
        );

        $params = $service->requests[0]['params'];
        $this->assertSame('authorization_code', $params['grant_type']);
        $this->assertSame('authorization-code', $params['code']);
        $this->assertSame('pkce-verifier', $params['code_verifier']);
        $this->assertSame('https://admidio.example/callback', $params['redirect_uri']);
        $this->assertArrayNotHasKey('scope', $params);
        $this->assertSame('code-refresh', $store->refreshToken);
        $this->assertSame('code-access', $store->accessToken);
    }

    /**
     * @testdox An invalid refresh grant clears the stored connection
     */
    public function testInvalidRefreshGrantClearsTokens(): void
    {
        $store = new InMemoryMailOAuthTokenService();
        $store->refreshToken = 'expired-refresh';
        $service = $this->createService($this->microsoftConfig(array(
            'tokenEndpoint' => 'https://oauth.example/token'
        )), $store);
        $service->responses[] = new RuntimeException('invalid_grant: refresh token expired');

        try {
            $service->getAccessToken();
            $this->fail('The invalid refresh grant must throw an exception.');
        } catch (Exception $exception) {
            $this->assertSame('SYS_SMTP_OAUTH2_TOKEN_REQUEST_FAILED', $exception->getTranslationId());
        }

        $this->assertSame(1, $store->clearCount);
        $this->assertSame('', $store->refreshToken);
    }

    /**
     * @testdox A failed authorization-code exchange keeps the existing connection
     */
    public function testInvalidAuthorizationCodeKeepsExistingTokens(): void
    {
        $store = new InMemoryMailOAuthTokenService();
        $store->refreshToken = 'existing-refresh';
        $service = $this->createService($this->microsoftConfig(array(
            'tokenEndpoint' => 'https://oauth.example/token'
        )), $store);
        $service->responses[] = new RuntimeException('invalid_grant: code expired');

        try {
            $service->exchangeAuthorizationCode('bad-code', 'verifier', 'https://admidio.example/callback');
            $this->fail('The invalid authorization code must throw an exception.');
        } catch (Exception $exception) {
            $this->assertSame('SYS_SMTP_OAUTH2_TOKEN_REQUEST_FAILED', $exception->getTranslationId());
        }

        $this->assertSame(0, $store->clearCount);
        $this->assertSame('existing-refresh', $store->refreshToken);
    }

    /**
     * Parse the query of an authorization URL.
     *
     * @param string $url Authorization URL.
     * @return array<string,string>
     */
    private function parseQuery(string $url): array
    {
        parse_str((string)parse_url($url, PHP_URL_QUERY), $query);

        return $query;
    }

    /**
     * Remove the query string from a URL.
     *
     * @param string $url URL with query.
     * @return string
     */
    private function withoutQuery(string $url): string
    {
        return (string)strtok($url, '?');
    }

    /**
     * Compute the expected PKCE challenge for a verifier.
     *
     * @param string $verifier PKCE verifier.
     * @return string
     */
    private function pkceChallenge(string $verifier): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
    }
}
