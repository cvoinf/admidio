<?php

namespace Admidio\Tests\Unit\Infrastructure;

use Admidio\Infrastructure\Database;
use Admidio\Infrastructure\Exception;
use Admidio\Infrastructure\Service\MailOAuthFlowService;
use Admidio\Preferences\ValueObject\SettingsManager;

/**
 * Tests for the session-bound authorization-code flow.
 */
class MailOAuthFlowServiceTest extends MailOAuthUnitTestCase
{
    private const REDIRECT_URI = 'https://admidio.example/modules/preferences.php?mode=oauth_mail_callback';

    /**
     * Remove a pending authorization before and after each test.
     *
     * @return void
     */
    protected function setUp(): void
    {
        parent::setUp();
        unset($_SESSION[MailOAuthFlowService::SESSION_KEY]);
    }

    /**
     * @return void
     */
    protected function tearDown(): void
    {
        unset($_SESSION[MailOAuthFlowService::SESSION_KEY]);
        parent::tearDown();
    }

    /**
     * Create the settings values of a complete Microsoft authorization-code configuration.
     *
     * @param array<string,string> $overrides Values that should replace the defaults.
     * @return array<string,string>
     */
    private function settingsValues(array $overrides = array()): array
    {
        return array_merge(array(
            'mail_send_method' => 'SMTP',
            'mail_smtp_auth_method' => 'oauth2',
            'mail_smtp_user' => 'sender@example.com',
            'mail_smtp_oauth2_provider' => 'microsoft',
            'mail_smtp_oauth2_grant_type' => 'authorization_code',
            'mail_smtp_oauth2_tenant' => 'common',
            'mail_smtp_oauth2_client_id' => 'client-id',
            'mail_smtp_oauth2_client_secret' => 'client-secret',
            'mail_smtp_oauth2_token_endpoint' => '',
            'mail_smtp_oauth2_authorization_endpoint' => '',
            'mail_smtp_oauth2_scope' => '',
            'mail_smtp_oauth2_allow_private_network' => '0'
        ), $overrides);
    }

    /**
     * Create a settings manager double backed by an array.
     *
     * @param array<string,string> $values Settings values.
     * @return SettingsManager
     */
    private function settings(array $values): SettingsManager
    {
        $settings = $this->getMockBuilder(SettingsManager::class)
            ->disableOriginalConstructor()
            ->onlyMethods(array('has', 'getString', 'getAll'))
            ->getMock();
        $settings->method('has')->willReturnCallback(
            static fn (string $name, bool $update = false): bool => array_key_exists($name, $values)
        );
        $settings->method('getString')->willReturnCallback(
            static fn (string $name, bool $update = false): string => (string)($values[$name] ?? '')
        );
        $settings->method('getAll')->willReturn($values);

        return $settings;
    }

    /**
     * Build the flow service with a database mock and the given settings.
     *
     * @param array<string,string> $values Settings values.
     * @return MailOAuthFlowService
     */
    private function flow(array $values): MailOAuthFlowService
    {
        return new MailOAuthFlowService(
            $this->createMock(Database::class),
            $this->settings($values),
            1
        );
    }

    /**
     * Build a pending authorization array.
     *
     * @param array<string,mixed> $overrides Values that should replace the defaults.
     * @return array<string,mixed>
     */
    private function pending(array $overrides = array()): array
    {
        return array_merge(array(
            'state' => 'state-value',
            'code_verifier' => 'verifier-value',
            'redirect_uri' => self::REDIRECT_URI,
            'organization_id' => 1,
            'created_at' => time()
        ), $overrides);
    }

    /**
     * @testdox Starting the flow stores state and PKCE verifier and returns the provider URL
     */
    public function testStartStoresPendingAuthorization(): void
    {
        $flow = $this->flow($this->settingsValues());

        $url = $flow->startAuthorization(self::REDIRECT_URI);
        $pending = $_SESSION[MailOAuthFlowService::SESSION_KEY];
        $query = $this->parseQuery($url);

        $this->assertStringStartsWith(
            'https://login.microsoftonline.com/common/oauth2/v2.0/authorize?',
            $url
        );
        $this->assertIsArray($pending);
        $this->assertSame($pending['state'], $query['state']);
        $this->assertSame($pending['redirect_uri'], self::REDIRECT_URI);
        $this->assertSame(1, $pending['organization_id']);
        $this->assertSame('S256', $query['code_challenge_method']);
        $this->assertSame($this->pkceChallenge($pending['code_verifier']), $query['code_challenge']);
        $this->assertMatchesRegularExpression('/^[a-f0-9]{64}$/', $pending['state']);
        $this->assertGreaterThanOrEqual(43, strlen($pending['code_verifier']));
    }

    /**
     * @testdox Starting the flow requires SMTP and OAuth 2.0 to be active
     */
    public function testStartRequiresOAuth2(): void
    {
        $flow = $this->flow($this->settingsValues(array('mail_smtp_auth_method' => 'password')));

        $this->expectException(Exception::class);
        $this->expectExceptionMessage('SYS_SMTP_OAUTH2_NOT_CONFIGURED');
        $flow->startAuthorization(self::REDIRECT_URI);
    }

    /**
     * @testdox A callback without a pending authorization is rejected
     */
    public function testCompleteWithoutPendingStateIsRejected(): void
    {
        $flow = $this->flow($this->settingsValues());

        $this->expectException(Exception::class);
        $this->expectExceptionMessage('SYS_SMTP_OAUTH2_STATE_INVALID');
        $flow->completeAuthorization('state-value', 'code', self::REDIRECT_URI);
    }

    /**
     * @testdox A callback with a different state is rejected and consumes the pending state
     */
    public function testWrongStateIsRejected(): void
    {
        $_SESSION[MailOAuthFlowService::SESSION_KEY] = $this->pending();
        $flow = $this->flow($this->settingsValues());

        try {
            $flow->completeAuthorization('other-state', 'code', self::REDIRECT_URI);
            $this->fail('A wrong state must be rejected.');
        } catch (Exception $exception) {
            $this->assertSame('SYS_SMTP_OAUTH2_STATE_INVALID', $exception->getTranslationId());
        }

        $this->assertArrayNotHasKey(MailOAuthFlowService::SESSION_KEY, $_SESSION);
    }

    /**
     * @testdox An expired authorization is rejected
     */
    public function testExpiredAuthorizationIsRejected(): void
    {
        $_SESSION[MailOAuthFlowService::SESSION_KEY] = $this->pending(array(
            'created_at' => time() - MailOAuthFlowService::STATE_LIFETIME_SECONDS - 1
        ));
        $flow = $this->flow($this->settingsValues());

        try {
            $flow->completeAuthorization('state-value', 'code', self::REDIRECT_URI);
            $this->fail('An expired authorization must be rejected.');
        } catch (Exception $exception) {
            $this->assertSame('SYS_SMTP_OAUTH2_STATE_EXPIRED', $exception->getTranslationId());
        }
    }

    /**
     * @testdox A callback without an authorization code is rejected
     */
    public function testMissingCodeIsRejected(): void
    {
        $_SESSION[MailOAuthFlowService::SESSION_KEY] = $this->pending();
        $flow = $this->flow($this->settingsValues());

        try {
            $flow->completeAuthorization('state-value', '', self::REDIRECT_URI);
            $this->fail('A missing authorization code must be rejected.');
        } catch (Exception $exception) {
            $this->assertSame('SYS_SMTP_OAUTH2_CODE_MISSING', $exception->getTranslationId());
        }
    }

    /**
     * @testdox A callback with a different redirect URI is rejected
     */
    public function testWrongRedirectUriIsRejected(): void
    {
        $_SESSION[MailOAuthFlowService::SESSION_KEY] = $this->pending();
        $flow = $this->flow($this->settingsValues());

        $this->expectException(Exception::class);
        $this->expectExceptionMessage('SYS_SMTP_OAUTH2_STATE_INVALID');
        $flow->completeAuthorization('state-value', 'code', 'https://other.example/callback');
    }

    /**
     * @testdox A callback for another organization is rejected
     */
    public function testWrongOrganizationIsRejected(): void
    {
        $_SESSION[MailOAuthFlowService::SESSION_KEY] = $this->pending(array('organization_id' => 2));
        $flow = $this->flow($this->settingsValues());

        $this->expectException(Exception::class);
        $this->expectExceptionMessage('SYS_SMTP_OAUTH2_STATE_INVALID');
        $flow->completeAuthorization('state-value', 'code', self::REDIRECT_URI);
    }

    /**
     * @testdox A callback is rejected when OAuth was switched off during the flow
     */
    public function testCompleteRequiresOAuth2(): void
    {
        $_SESSION[MailOAuthFlowService::SESSION_KEY] = $this->pending();
        $flow = $this->flow($this->settingsValues(array('mail_smtp_auth_method' => 'password')));

        try {
            $flow->completeAuthorization('state-value', 'code', self::REDIRECT_URI);
            $this->fail('A disabled OAuth configuration must reject the callback.');
        } catch (Exception $exception) {
            $this->assertSame('SYS_SMTP_OAUTH2_NOT_CONFIGURED', $exception->getTranslationId());
        }

        $this->assertArrayNotHasKey(MailOAuthFlowService::SESSION_KEY, $_SESSION);
    }

    /**
     * @testdox Clearing the pending authorization removes it from the session
     */
    public function testClearPendingAuthorization(): void
    {
        $_SESSION[MailOAuthFlowService::SESSION_KEY] = $this->pending();

        $this->flow($this->settingsValues())->clearPendingAuthorization();

        $this->assertArrayNotHasKey(MailOAuthFlowService::SESSION_KEY, $_SESSION);
    }

    /**
     * Parse the query string of the authorization URL.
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
     * Compute the expected PKCE challenge.
     *
     * @param string $verifier PKCE verifier.
     * @return string
     */
    private function pkceChallenge(string $verifier): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
    }
}
