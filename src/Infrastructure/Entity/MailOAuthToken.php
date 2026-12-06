<?php

namespace Admidio\Infrastructure\Entity;

use Admidio\Infrastructure\Database;
use Admidio\Infrastructure\Exception;

/**
 * @brief Manages the OAuth 2.0 tokens that authenticate SMTP mail delivery.
 *
 * The table stores one token record per organization. Refresh and access tokens are protocol
 * state of the mail transport, so they are kept out of the preference table and out of the
 * changelog. Callers should read the values through MailOAuthTokenService, which also handles
 * access-token expiry and creates the organization's record on demand.
 *
 * @copyright The Admidio Team
 * @see https://www.admidio.org/
 * @license https://www.gnu.org/licenses/gpl-2.0.html GNU General Public License v2.0 only
 */
class MailOAuthToken extends Entity
{
    /**
     * Constructor that creates an object for the table adm_mail_oauth_tokens.
     *
     * If an ID is given, the corresponding record is loaded. Otherwise an empty object is
     * created and the caller can fill it before saving.
     *
     * @param Database $database Object of the class Database. This should be the default global object **$gDb**.
     * @param int $id ID of the token record that should be loaded. Zero creates an empty record.
     * @throws Exception If the database table or its metadata cannot be read.
     */
    public function __construct(Database $database, int $id = 0)
    {
        parent::__construct($database, TBL_MAIL_OAUTH_TOKENS, 'mot', $id);
    }

    /**
     * Set a new value for a column of the token table.
     *
     * OAuth tokens are opaque strings and must be stored unchanged. The generic entity
     * sanitizer removes HTML tags and decodes HTML entities, which could alter a token that
     * contains such characters. The token columns therefore bypass that sanitizer.
     *
     * @param string $columnName The name of the database column whose value should get a new value.
     * @param mixed $newValue The new value that should be stored in the database field.
     * @param bool $checkValue The value will be checked if it's valid. If set to **false** than the value will not be checked.
     * @return bool Returns **true** if the value is stored in the current object and **false** if a check failed.
     * @throws Exception If the column does not exist in the token table.
     */
    public function setValue(string $columnName, mixed $newValue, bool $checkValue = true): bool
    {
        if (in_array($columnName, array('mot_refresh_token', 'mot_access_token'), true)) {
            return parent::setValue($columnName, $newValue === '' ? null : $newValue, false);
        }

        return parent::setValue($columnName, $newValue, $checkValue);
    }
}
