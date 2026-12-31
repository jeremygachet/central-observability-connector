<?php
/**
 * Constants and classes that PHPStan cannot find by itself.
 *
 * @package CentralObservabilityConnector
 */

// phpcs:ignoreFile
define( 'CENTOBS_ALLOW_HTTP', false );
define( 'WP_CLI', false );
define( 'WP_CACHE', false );
define( 'SAVEQUERIES', false );
define( 'REST_REQUEST', false );
define( 'XMLRPC_REQUEST', false );
define( 'WP_UNINSTALL_PLUGIN', '' );
class WP_CLI {
	public static function warning( string $message ): void {}
}
