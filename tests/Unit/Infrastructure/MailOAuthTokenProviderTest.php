<?php

namespace Admidio\Tests\Unit\Infrastructure;

use Admidio\Infrastructure\Exception;
use Admidio\Infrastructure\MailOAuthTokenProvider;
use Admidio\Infrastructure\Service\MailOAuthService;

/**
 * A MailOAuthService double that only returns a fixed access token.
 */
final class StaticTokenMailOAuthService extends MailOAuthService
{
    /**
     * @param string $accessToken Access token returned to the provider.
     */
    public function __construct(private string $accessToken)
    {
    }

    /**
     * Return the fixed access token.
     *
     * @return string
     */
    public function getAccessToken(): string
    {
        return $this->accessToken;
    }
}

/**
 * Tests for the PHPMailer XOAUTH2 adapter.
 */
class MailOAuthTokenProviderTest extends MailOAuthUnitTestCase
{
    /**
     * @testdox The provider encodes the SASL XOAUTH2 payload exactly as PHPMailer expects
     */
    public function testBuildsBase64Xoauth2Payload(): void
    {
        $provider = new MailOAuthTokenProvider(new StaticTokenMailOAuthService('access-token'), 'sender@example.com');

        $expected = base64_encode("user=sender@example.com\x01auth=Bearer access-token\x01\x01");

        $this->assertSame($expected, $provider->getOauth64());
    }

    /**
     * @testdox An empty SMTP user is rejected with an Admidio error
     */
    public function testRejectsEmptyUser(): void
    {
        $this->expectException(Exception::class);
        $this->expectExceptionMessage('SYS_SMTP_OAUTH2_USER_MISSING');

        new MailOAuthTokenProvider(new StaticTokenMailOAuthService('access-token'), '   ');
    }
}
