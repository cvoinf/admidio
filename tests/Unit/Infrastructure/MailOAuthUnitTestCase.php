<?php

namespace Admidio\Tests\Unit\Infrastructure;

use Admidio\Tests\Support\AdmidioTestCase;

/**
 * Base test case for the pure SMTP OAuth unit tests.
 *
 * The OAuth services throw Admidio exceptions, whose constructor uses the global language and
 * logger objects. The unit suite runs without the full database bootstrap, so lightweight stubs
 * are installed for these tests and removed afterwards.
 */
abstract class MailOAuthUnitTestCase extends AdmidioTestCase
{
    /**
     * @var array<string,mixed> Original global values that must be restored after the test.
     */
    private array $originalGlobals = array();

    /**
     * Install minimal language and logger stubs for Admidio exceptions.
     *
     * @return void
     */
    protected function setUp(): void
    {
        parent::setUp();

        foreach (array('gL10n', 'gLogger') as $globalName) {
            if (array_key_exists($globalName, $GLOBALS)) {
                $this->originalGlobals[$globalName] = $GLOBALS[$globalName];
            }
        }

        $GLOBALS['gL10n'] = new class {
            /**
             * Return the translation id so assertions can check stable identifiers.
             *
             * @param string $id Translation id.
             * @param array<int,string> $params Optional translation parameters.
             * @return string
             */
            public function get(string $id, array $params = array()): string
            {
                return $id;
            }
        };

        $GLOBALS['gLogger'] = new class {
            /**
             * Accept the notice that the Admidio exception writes.
             *
             * @param string $message Log message.
             * @param array<string,mixed> $context Optional log context.
             * @return void
             */
            public function notice(string $message, array $context = array()): void
            {
            }
        };
    }

    /**
     * Restore the global language and logger objects.
     *
     * @return void
     */
    protected function tearDown(): void
    {
        foreach (array('gL10n', 'gLogger') as $globalName) {
            if (array_key_exists($globalName, $this->originalGlobals)) {
                $GLOBALS[$globalName] = $this->originalGlobals[$globalName];
            } else {
                unset($GLOBALS[$globalName]);
            }
        }

        $this->originalGlobals = array();
        parent::tearDown();
    }
}
