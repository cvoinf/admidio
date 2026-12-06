<?php

namespace Admidio\Infrastructure\Service;

use Admidio\Infrastructure\Database;
use Admidio\Infrastructure\Entity\MailOAuthToken;
use Admidio\Infrastructure\Exception;

/**
 * @brief Reads and writes the OAuth 2.0 tokens of the SMTP mail transport.
 *
 * Each organization has at most one token record. The refresh token is long-lived and may be
 * rotated by the provider, while the access token is short-lived and is cached with its expiry
 * date. Both are protocol state, not configuration, and are therefore stored outside the
 * preference table and outside the change history.
 *
 * @copyright The Admidio Team
 * @see https://www.admidio.org/
 * @license https://www.gnu.org/licenses/gpl-2.0.html GNU General Public License v2.0 only
 */
class MailOAuthTokenService
{
    /**
     * @var Database An object of the class Database for communication with the database
     */
    private Database $db;

    /**
     * Constructor that creates the token service for the given database connection.
     *
     * @param Database $database Object of the class Database. This should be the default global object **$gDb**.
     */
    public function __construct(Database $database)
    {
        $this->db = $database;
    }

    /**
     * Read the token record of one organization.
     *
     * @param int $organizationId ID of the organization whose token should be read.
     * @return MailOAuthToken|null The token record or null if the organization has no tokens yet.
     * @throws Exception If the token table cannot be read.
     */
    public function read(int $organizationId): ?MailOAuthToken
    {
        $token = new MailOAuthToken($this->db);

        return $token->readDataByColumns(array('mot_org_id' => $organizationId)) ? $token : null;
    }

    /**
     * Check whether an organization has a refresh token and can therefore renew access tokens.
     *
     * @param int $organizationId ID of the organization whose connection state should be checked.
     * @return bool True if a refresh token is stored, otherwise false.
     * @throws Exception If the token table cannot be read.
     */
    public function isConnected(int $organizationId): bool
    {
        return $this->getRefreshToken($organizationId) !== '';
    }

    /**
     * Return the stored refresh token of one organization.
     *
     * @param int $organizationId ID of the organization whose refresh token should be returned.
     * @return string The refresh token or an empty string if none is stored.
     * @throws Exception If the token table cannot be read.
     */
    public function getRefreshToken(int $organizationId): string
    {
        $token = $this->read($organizationId);

        return $token === null ? '' : (string)$token->getValue('mot_refresh_token', 'database');
    }

    /**
     * Return a cached access token if it has not expired yet.
     *
     * A safety margin of one minute avoids handing out a token that expires while the SMTP
     * connection is being established.
     *
     * @param int $organizationId ID of the organization whose access token should be returned.
     * @return string The access token or an empty string if none is cached or it has expired.
     * @throws Exception If the token table cannot be read.
     */
    public function getAccessToken(int $organizationId): string
    {
        $token = $this->read($organizationId);
        if ($token === null) {
            return '';
        }

        $accessToken = (string)$token->getValue('mot_access_token', 'database');
        $expiresAt = (string)$token->getValue('mot_access_token_expires', 'database');
        if ($accessToken === '' || $expiresAt === '') {
            return '';
        }

        $expiryTimestamp = strtotime($expiresAt);
        if ($expiryTimestamp === false || $expiryTimestamp <= time() + 60) {
            return '';
        }

        return $accessToken;
    }

    /**
     * Store a new refresh token for one organization.
     *
     * @param int $organizationId ID of the organization whose refresh token should be stored.
     * @param string $refreshToken The refresh token returned by the provider.
     * @return void
     * @throws Exception If the token record cannot be saved.
     */
    public function saveRefreshToken(int $organizationId, string $refreshToken): void
    {
        $token = $this->readOrCreate($organizationId);
        $token->setValue('mot_refresh_token', $refreshToken);
        $this->saveToken($token);
    }

    /**
     * Store a new access token and its expiry date for one organization.
     *
     * @param int $organizationId ID of the organization whose access token should be stored.
     * @param string $accessToken The access token returned by the provider.
     * @param int $expiresAt Unix timestamp at which the access token expires.
     * @return void
     * @throws Exception If the token record cannot be saved.
     */
    public function saveAccessToken(int $organizationId, string $accessToken, int $expiresAt): void
    {
        $token = $this->readOrCreate($organizationId);
        $token->setValue('mot_access_token', $accessToken);
        $token->setValue('mot_access_token_expires', date('Y-m-d H:i:s', $expiresAt));
        $this->saveToken($token);
    }

    /**
     * Store a refresh token and an access token in one write.
     *
     * This is used after an authorization-code exchange, where the provider returns both tokens
     * together. Passing an empty refresh token is valid for the client-credentials flow, which
     * does not issue one.
     *
     * @param int $organizationId ID of the organization whose tokens should be stored.
     * @param string $refreshToken The refresh token returned by the provider or an empty string.
     * @param string $accessToken The access token returned by the provider or an empty string.
     * @param int|null $expiresAt Unix timestamp at which the access token expires or null if unknown.
     * @return void
     * @throws Exception If the token record cannot be saved.
     */
    public function saveTokens(int $organizationId, string $refreshToken, string $accessToken, ?int $expiresAt): void
    {
        $token = $this->readOrCreate($organizationId);
        $token->setValue('mot_refresh_token', $refreshToken);
        $token->setValue('mot_access_token', $accessToken);
        $token->setValue(
            'mot_access_token_expires',
            $expiresAt === null ? null : date('Y-m-d H:i:s', $expiresAt)
        );
        $this->saveToken($token);
    }

    /**
     * Remove all stored tokens of one organization.
     *
     * @param int $organizationId ID of the organization whose tokens should be removed.
     * @return void
     * @throws Exception If the token record cannot be deleted.
     */
    public function clear(int $organizationId): void
    {
        $token = $this->read($organizationId);
        if ($token !== null) {
            $token->delete();
        }
    }

    /**
     * Read the token record of an organization or create an empty record for it.
     *
     * @param int $organizationId ID of the organization whose record should be returned.
     * @return MailOAuthToken Existing or new token record.
     * @throws Exception If the token table cannot be read or initialized.
     */
    private function readOrCreate(int $organizationId): MailOAuthToken
    {
        $token = $this->read($organizationId);
        if ($token !== null) {
            return $token;
        }

        $token = new MailOAuthToken($this->db);
        $token->setValue('mot_org_id', $organizationId);

        return $token;
    }

    /**
     * Update the change timestamp and persist the token record.
     *
     * @param MailOAuthToken $token The token record that should be saved.
     * @return void
     * @throws Exception If the token record cannot be saved.
     */
    private function saveToken(MailOAuthToken $token): void
    {
        $token->setValue('mot_timestamp_change', DATETIME_NOW);
        $token->save();
    }
}
