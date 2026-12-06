<?php
/**
 ***********************************************************************************************
 * Organization preferences
 *
 * @copyright The Admidio Team
 * @see https://www.admidio.org/
 * @license https://www.gnu.org/licenses/gpl-2.0.html GNU General Public License v2.0 only
 *
 * Parameters:
 *
 * mode     : html           - (default) Show page with all preferences panels
 *            html_form      - Returns the HTML of the requested form
 *            save           - Save organization preferences
 *            htaccess       - set directory protection, write htaccess
 *            test_email     - send test email
 *            backup         - back up the database into the directory of the backups
 *            backup_download - send a backup from the directory of the backups
 *            backup_delete  - remove a backup from the directory of the backups
 *            update_check   - Check for a new version of Admidio
 *            oauth_mail_authorize - Start the OAuth authorization for SMTP
 *            oauth_mail_callback - Handle the OAuth provider callback
 *            oauth_mail_disconnect - Remove the stored SMTP OAuth connection
 *            oauth_mail_test_token - Request an OAuth token without sending a mail
 * panel    : The name of the preferences panel that should be shown or saved.
 * name     : The name of the backup to send or remove.
 * state    : OAuth state value returned by the provider callback.
 * code     : OAuth authorization code returned by the provider callback.
 * error    : OAuth error code returned by the provider callback.
 ***********************************************************************************************
 */

use Admidio\Changelog\Service\ChangelogService;
use Admidio\Infrastructure\Backups;
use Admidio\Infrastructure\Exception;
use Admidio\Infrastructure\Service\MailOAuthFlowService;
use Admidio\Infrastructure\Service\MailOAuthService;
use Admidio\Infrastructure\Service\MailOAuthTokenService;
use Admidio\Infrastructure\Utils\FileSystemUtils;
use Admidio\Infrastructure\Utils\SecurityUtils;
use Admidio\Preferences\Service\PreferencesService;
use Admidio\UI\Presenter\PreferencesPresenter;

try {
    require_once(__DIR__ . '/../system/common.php');
    require(__DIR__ . '/../system/login_valid.php');

    // Initialize and check the parameters
    $getMode = admFuncVariableIsValid($_GET, 'mode', 'string',
        array(
            'defaultValue' => 'html',
            'validValues' => array('html', 'html_form', 'save', 'htaccess', 'test_email', 'backup', 'backup_download', 'backup_delete',
                'update_check', 'changelog_purge', 'oauth_mail_authorize', 'oauth_mail_callback', 'oauth_mail_disconnect',
                'oauth_mail_test_token')
        ));
    $getPanel = admFuncVariableIsValid($_GET, 'panel', 'string', array('defaultValue' => 'system_information'));
    $getName = admFuncVariableIsValid($_GET, 'name', 'string');

    // only administrators are allowed to view, edit organization preferences or create new organizations
    if (!$gCurrentUser->isAdministrator()) {
        throw new Exception('SYS_NO_RIGHTS');
    }

    switch ($getMode) {
        case 'html':
            // create HTML page object
            $page = new PreferencesPresenter($getPanel);

            if ($getPanel === '') {
                $gNavigation->addStartUrl(CURRENT_URL, $page->getHeadline(), 'bi-gear-fill');
            } else {
                $gNavigation->addUrl(CURRENT_URL, $page->getHeadline());
            }

            $page->show();
            break;
        case 'save':
            $preferences = new PreferencesService();
            $preferences->save($getPanel, $_POST);

            echo json_encode(array('status' => 'success', 'message' => $gL10n->get('SYS_SAVE_DATA'), 'url' => SecurityUtils::encodeUrl(ADMIDIO_URL . FOLDER_MODULES . '/preferences.php', array('panel' => strtolower($getPanel)))));
            break;

        // Returns the HTML of the requested form
        case 'html_form':
            $preferencesUI = new PreferencesPresenter('adm_preferences_form');
            echo $preferencesUI->createPanel($getPanel);
            break;

        // delete the entries of the change history that are older than the retention period
        case 'changelog_purge':
            SecurityUtils::validateCsrfToken($_POST['adm_csrf_token']);

            $deletedEntries = ChangelogService::purgeOldEntries();
            echo $gL10n->get('SYS_CHANGELOG_PURGE_RESULT', array($deletedEntries));
            break;

        // set directory protection, write htaccess
        case 'htaccess':
            SecurityUtils::validateCsrfToken($_POST['adm_csrf_token']);

            $preferences = new PreferencesService();
            if ($preferences->setHtaccessProtection()) {
                echo $gL10n->get('SYS_ON');
            } else {
                echo $gL10n->get('SYS_OFF');
            }
            break;

        // send test email
        case 'test_email':
            SecurityUtils::validateCsrfToken($_POST['adm_csrf_token']);

            $debugOutput = '';
            $preferences = new PreferencesService();
            $sendResult = $preferences->sendTestEmail();

            if (isset($GLOBALS['phpmailer_output_debug'])) {
                $debugOutput .= '<br /><br /><h3>' . $gL10n->get('SYS_DEBUG_OUTPUT') . '</h3>' . $GLOBALS['phpmailer_output_debug'];
            }

            // message if send/save is OK
            if ($sendResult === true) { // don't remove check === true. ($sendResult) won't work
                $gMessage->setForwardUrl(SecurityUtils::encodeUrl(ADMIDIO_URL . FOLDER_MODULES . '/preferences.php', array('panel' => 'email_dispatch')));
                $gMessage->show($gL10n->get('SYS_EMAIL_SEND') . $debugOutput);
                // => EXIT
            } else {
                $gMessage->show($gL10n->get('SYS_EMAIL_NOT_SEND', array($gL10n->get('SYS_RECIPIENT'), $sendResult)) . $debugOutput);
                // => EXIT
            }
            break;

        // start the interactive OAuth authorization for the SMTP connection
        case 'oauth_mail_authorize':
            SecurityUtils::validateCsrfToken((string)($_POST['adm_csrf_token'] ?? ''));

            $redirectUri = SecurityUtils::encodeUrl(
                ADMIDIO_URL . FOLDER_MODULES . '/preferences.php',
                array('mode' => 'oauth_mail_callback')
            );
            if (headers_sent()) {
                throw new Exception('SYS_HEADER_ALREADY_SENT');
            }
            $oauthFlow = new MailOAuthFlowService($gDb, $gSettingsManager, (int)$gCurrentOrgId);
            $authorizationUrl = $oauthFlow->startAuthorization($redirectUri);
            header('Cache-Control: no-store');
            header('Location: ' . $authorizationUrl, true, 302);
            exit();

        // handle the provider callback and store the refresh token
        case 'oauth_mail_callback':
            // The callback URL contains the one-time authorization code. Do not cache it and do
            // not forward it as a referrer to theme resources or other external content.
            header('Cache-Control: no-store');
            header('Referrer-Policy: no-referrer');

            $preferencesUrl = SecurityUtils::encodeUrl(
                ADMIDIO_URL . FOLDER_MODULES . '/preferences.php',
                array('panel' => 'email_dispatch')
            );
            $redirectUri = SecurityUtils::encodeUrl(
                ADMIDIO_URL . FOLDER_MODULES . '/preferences.php',
                array('mode' => 'oauth_mail_callback')
            );
            $oauthFlow = new MailOAuthFlowService($gDb, $gSettingsManager, (int)$gCurrentOrgId);

            $providerError = is_string($_GET['error'] ?? null) ? trim($_GET['error']) : '';
            if ($providerError !== '') {
                $providerDescription = is_string($_GET['error_description'] ?? null)
                    ? trim($_GET['error_description'])
                    : '';
                $errorText = $providerError;
                if ($providerDescription !== '') {
                    $errorText .= ': ' . $providerDescription;
                }
                $gMessage->setForwardUrl($preferencesUrl);
                $gMessage->show($gL10n->get(
                    'SYS_SMTP_OAUTH2_PROVIDER_ERROR',
                    array(SecurityUtils::encodeHTML(strip_tags($errorText)))
                ));
                // => EXIT
            }

            try {
                $oauthFlow->completeAuthorization(
                    is_string($_GET['state'] ?? null) ? $_GET['state'] : '',
                    is_string($_GET['code'] ?? null) ? $_GET['code'] : '',
                    $redirectUri
                );
            } catch (Exception $exception) {
                $gMessage->setForwardUrl($preferencesUrl);
                $gMessage->show($exception->getMessage());
                // => EXIT
            } catch (Throwable $exception) {
                // Unexpected errors are handled by the central exception handler, not exposed here.
                throw $exception;
            }

            $gMessage->setForwardUrl($preferencesUrl);
            $gMessage->show($gL10n->get('SYS_SMTP_OAUTH2_CONNECTED_SUCCESS'));
            // => EXIT

        // request an OAuth access token without sending an email
        case 'oauth_mail_test_token':
            SecurityUtils::validateCsrfToken((string)($_POST['adm_csrf_token'] ?? ''));

            $preferencesUrl = SecurityUtils::encodeUrl(
                ADMIDIO_URL . FOLDER_MODULES . '/preferences.php',
                array('panel' => 'email_dispatch')
            );

            try {
                $oauthService = MailOAuthService::fromSettings($gDb, (int)$gCurrentOrgId, $gSettingsManager);
                $oauthService->getAccessToken();

                $tokenRecord = (new MailOAuthTokenService($gDb))->read((int)$gCurrentOrgId);
                $expiresAt = $tokenRecord === null
                    ? ''
                    : (string)$tokenRecord->getValue('mot_access_token_expires', 'database');

                $gMessage->setForwardUrl($preferencesUrl);
                $gMessage->show($expiresAt === ''
                    ? $gL10n->get('SYS_SMTP_OAUTH2_TOKEN_TEST_SUCCESS_NO_EXPIRY')
                    : $gL10n->get('SYS_SMTP_OAUTH2_TOKEN_TEST_SUCCESS', array($expiresAt)));
                // => EXIT
            } catch (Exception $exception) {
                $gMessage->setForwardUrl($preferencesUrl);
                $gMessage->show($exception->getMessage());
                // => EXIT
            } catch (Throwable $exception) {
                throw $exception;
            }

        // remove the stored OAuth connection
        case 'oauth_mail_disconnect':
            SecurityUtils::validateCsrfToken((string)($_POST['adm_csrf_token'] ?? ''));

            $preferencesUrl = SecurityUtils::encodeUrl(
                ADMIDIO_URL . FOLDER_MODULES . '/preferences.php',
                array('panel' => 'email_dispatch')
            );
            (new MailOAuthFlowService($gDb, $gSettingsManager, (int)$gCurrentOrgId))->disconnect();
            $gMessage->setForwardUrl($preferencesUrl);
            $gMessage->show($gL10n->get('SYS_SMTP_OAUTH2_DISCONNECTED_SUCCESS'));
            // => EXIT

        // back up the database into the directory of the backups, then show the list of the backups
        case 'backup':
            SecurityUtils::validateCsrfToken($_POST['adm_csrf_token']);

            Backups::createDatabaseBackup();
            admRedirect(SecurityUtils::encodeUrl(ADMIDIO_URL . FOLDER_MODULES . '/preferences.php', array('panel' => 'update_backup')));
            break;

        // a backup contains every data of the installation: only an administrator gets it, and only from the list
        case 'backup_download':
            $file = Backups::getFile($getName);
            header('Content-Type: application/zip');
            header('Content-Disposition: ' . FileSystemUtils::getContentDisposition('attachment', $getName));
            header('Content-Length: ' . filesize($file));
            header('Cache-Control: private, no-store');
            readfile($file);
            exit();

        case 'backup_delete':
            SecurityUtils::validateCsrfToken($_POST['adm_csrf_token']);

            Backups::delete($getName);
            admRedirect(SecurityUtils::encodeUrl(ADMIDIO_URL . FOLDER_MODULES . '/preferences.php', array('panel' => 'update_backup')));
            break;

        case 'update_check':
            SecurityUtils::validateCsrfToken($_POST['adm_csrf_token']);

            $preferences = new PreferencesService();
            echo $preferences->showUpdateInfo();
            break;
    }
} catch (Throwable $e) {
    handleException($e, in_array($getMode, array('save', 'update_check')));
}
