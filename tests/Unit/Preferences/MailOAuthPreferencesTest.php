<?php

namespace Admidio\Tests\Unit\Preferences;

use Admidio\Preferences\Service\PreferenceDefinitions;
use Admidio\Tests\Support\AdmidioTestCase;
use InvalidArgumentException;

/**
 * Tests for the SMTP OAuth preference definitions.
 */
class MailOAuthPreferencesTest extends AdmidioTestCase
{
    /**
     * @testdox The SMTP OAuth preferences define stable defaults
     */
    public function testDefaults(): void
    {
        $this->assertSame('password', PreferenceDefinitions::definition('mail_smtp_auth_method')['default']);
        $this->assertSame('microsoft', PreferenceDefinitions::definition('mail_smtp_oauth2_provider')['default']);
        $this->assertSame('authorization_code', PreferenceDefinitions::definition('mail_smtp_oauth2_grant_type')['default']);
        $this->assertSame('0', PreferenceDefinitions::definition('mail_smtp_oauth2_allow_private_network')['default']);
    }

    /**
     * @testdox Enum preferences reject unknown values
     */
    public function testEnumValidation(): void
    {
        $this->assertSame('google', PreferenceDefinitions::normalize('mail_smtp_oauth2_provider', 'google'));
        $this->assertSame('client_credentials', PreferenceDefinitions::normalize('mail_smtp_oauth2_grant_type', 'client_credentials'));
        $this->assertSame('oauth2', PreferenceDefinitions::normalize('mail_smtp_auth_method', 'oauth2'));

        $this->expectException(InvalidArgumentException::class);
        PreferenceDefinitions::normalize('mail_smtp_oauth2_provider', 'unknown');
    }

    /**
     * @testdox OAuth endpoint preferences accept absolute URLs and reject malformed values
     */
    public function testEndpointValidation(): void
    {
        $this->assertSame(
            'https://login.example/token',
            PreferenceDefinitions::normalize('mail_smtp_oauth2_token_endpoint', 'https://login.example/token')
        );
        $this->assertSame(
            '',
            PreferenceDefinitions::normalize('mail_smtp_oauth2_authorization_endpoint', '')
        );

        $this->expectException(InvalidArgumentException::class);
        PreferenceDefinitions::normalize('mail_smtp_oauth2_token_endpoint', 'not a url');
    }

    /**
     * @testdox The client secret is the only OAuth secret marked as sensitive
     */
    public function testSensitiveDefinition(): void
    {
        $this->assertTrue(PreferenceDefinitions::isSensitive('mail_smtp_oauth2_client_secret'));
        $this->assertFalse(PreferenceDefinitions::isSensitive('mail_smtp_oauth2_client_id'));
        $this->assertFalse(PreferenceDefinitions::isSensitive('mail_smtp_oauth2_provider'));
        $this->assertSame(255, PreferenceDefinitions::definition('mail_smtp_oauth2_client_secret')['maxLength']);
    }

    /**
     * @testdox The boolean private-network option is normalized
     */
    public function testBooleanValidation(): void
    {
        $this->assertSame('1', PreferenceDefinitions::normalize('mail_smtp_oauth2_allow_private_network', true));
        $this->assertSame('0', PreferenceDefinitions::normalize('mail_smtp_oauth2_allow_private_network', false));
    }
}
