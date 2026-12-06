<?php

namespace Admidio\Infrastructure;

use Admidio\Infrastructure\Service\MailOAuthService;
use PHPMailer\PHPMailer\OAuthTokenProvider;

/**
 * @brief Provides PHPMailer with the XOAUTH2 token for SMTP authentication.
 *
 * PHPMailer calls getOauth64() when it authenticates an SMTP connection with AuthType XOAUTH2.
 * The method returns the SASL XOAUTH2 payload base64-encoded in the form
 * "user=<mailbox>\x01auth=Bearer <access-token>\x01\x01".
 *
 * @copyright The Admidio Team
 * @see https://www.admidio.org/
 * @license https://www.gnu.org/licenses/gpl-2.0.html GNU General Public License v2.0 only
 */
class MailOAuthTokenProvider implements OAuthTokenProvider
{
    /**
     * @var MailOAuthService Service that obtains and refreshes the access token.
     */
    private MailOAuthService $oauthService;

    /**
     * @var string Mailbox address that is used as the XOAUTH2 user.
     */
    private string $userName;

    /**
     * Constructor that prepares the XOAUTH2 provider for one SMTP connection.
     *
     * @param MailOAuthService $oauthService Service that returns a valid access token.
     * @param string $userName Mailbox address that authenticates against the SMTP server.
     * @throws Exception If the mailbox address is empty.
     */
    public function __construct(MailOAuthService $oauthService, string $userName)
    {
        if (trim($userName) === '') {
            throw new Exception('SYS_SMTP_OAUTH2_USER_MISSING');
        }

        $this->oauthService = $oauthService;
        $this->userName = trim($userName);
    }

    /**
     * Return the base64-encoded SASL XOAUTH2 payload that PHPMailer sends to the SMTP server.
     *
     * @return string Base64-encoded XOAUTH2 authentication string.
     * @throws Exception If no access token can be obtained.
     */
    public function getOauth64(): string
    {
        $accessToken = $this->oauthService->getAccessToken();

        return base64_encode(
            'user=' . $this->userName . "\x01auth=Bearer " . $accessToken . "\x01\x01"
        );
    }
}
