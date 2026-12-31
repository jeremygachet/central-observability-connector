<?php
/**
 * PHP warnings of the site: how many, and the first one. Only if the option is on, as this puts a function around the whole site.
 *
 * Rule for any change: the site must see no difference. PHP goes on exactly as without us.
 *
 * Not seen: warnings before this plugin is loaded, those that a handler installed later keeps for itself, and all of them when
 * another handler was there first (see watch_warnings()).
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

const MAX_WARNINGS = 10000000;

/** Starts counting the warnings, if the option is on. WP-CLI commands give no "request" event: nothing to count there. */
function watch_warnings(): void {
	if ( is_wp_cli() || '1' !== (string) get_option( 'centobs_php_warnings', '0' ) ) {
		return;
	}
	// If another handler is already there, it stays alone. Ours could call it, but PHP does not tell for which levels it was
	// installed, and its plugin can call restore_error_handler() later, which would remove ours instead.
	// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- there is no other way to see a warning; off by default, and explained above.
	if ( null !== set_error_handler( __NAMESPACE__ . '\\handle_php_error', E_WARNING | E_USER_WARNING ) ) {
		restore_error_handler();
	}
}

/**
 * Counts a warning, then lets PHP go on. Must stay short, and must never throw anything itself: it runs
 * in the middle of the code of others. No option is read here, as reading one can run that code again.
 *
 * @param mixed ...$error Level, text, file and line. Another handler may call this one with anything.
 * @return false PHP does what it does without a handler, and error_get_last() works as usual.
 */
function handle_php_error( ...$error ): bool {
	$level = $error[0] ?? 0;
	// Since PHP 8, "@" leaves some levels in error_reporting(), but not these.
	if ( ( E_WARNING === $level || E_USER_WARNING === $level ) && ( error_reporting() & $level ) ) { // phpcs:ignore WordPress.PHP.DevelopmentFunctions.prevent_path_disclosure_error_reporting, WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_error_reporting, PluginCheck.CodeAnalysis.PHPErrorReporting.DirectErrorReportingCall -- only read.
		++Request_State::$warnings;
		Request_State::$first_warning ??= array(
			'type'    => E_WARNING === $level ? 'E_WARNING' : 'E_USER_WARNING',
			'file'    => is_string( $error[2] ?? null ) ? $error[2] : '',
			'line'    => is_int( $error[3] ?? null ) ? $error[3] : 0,
			'message' => is_string( $error[1] ?? null ) && strlen( $error[1] ) <= MAX_KEPT_MESSAGE ? $error[1] : null,
		);
	}
	return false;
}

/**
 * Fields about the warnings of this request. Empty without any.
 *
 * @return array<string, int|string>
 */
function warnings(): array {
	$first = Request_State::$first_warning;
	if ( null === $first ) {
		return array();
	}
	return array(
		'warnings'     => min( MAX_WARNINGS, Request_State::$warnings ),
		'warning_type' => $first['type'],
		'warning_file' => relative_code_file( $first['file'] ),
		'warning_line' => max( 0, min( 10000000, $first['line'] ) ),
	) + message_field( 'warning_message', $first['message'] );
}
