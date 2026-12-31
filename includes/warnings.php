<?php
/**
 * PHP warnings of the site: how many, and the first one. Only if the option is on, as this puts a function around the whole site.
 *
 * Rule for any change: the site must see no difference. PHP goes on exactly as without us, and the handler that was there before
 * is called with the same values, and its answer returned.
 *
 * Not seen: warnings before this plugin is loaded, and those that a handler installed later keeps for itself.
 * Known limits: PHP does not tell for which levels the previous handler was installed, so it is called for all of them. If it is
 * installed again above ours and calls the one before it, it sees each error twice.
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

const MAX_WARNINGS     = 10000000;
const MAX_KEPT_MESSAGE = 65536; // Bytes. The text of an error stays in memory until the end of the request: above, it is not kept.

/** Starts counting the warnings, if the option is on. WP-CLI commands give no "request" event: nothing to count there. */
function watch_warnings(): void {
	if ( is_wp_cli() || '1' !== (string) get_option( 'centobs_php_warnings', '0' ) ) {
		return;
	}
	// phpcs:disable WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- there is no other way to see a warning; off by default, and explained above.
	$previous = set_error_handler( __NAMESPACE__ . '\\handle_php_error' );
	if ( null === $previous ) {
		// Nobody to call: PHP can keep the other levels for itself.
		restore_error_handler();
		set_error_handler( __NAMESPACE__ . '\\handle_php_error', E_WARNING | E_USER_WARNING );
	} elseif ( is_callable( $previous ) ) { // @phpstan-ignore function.alreadyNarrowedType (it may be a private method)
		Request_State::$previous_handler = $previous;
		add_action( 'shutdown', __NAMESPACE__ . '\\leave_previous_handler', PHP_INT_MIN, 0 );
	} else {
		restore_error_handler(); // Only its own class can call it: that handler stays alone.
	}
	// phpcs:enable
}

/** After an exit in the previous handler, PHP skips "finally", but errors can still happen until the end. */
function leave_previous_handler(): void {
	Request_State::$in_previous_handler = false;
}

/**
 * Counts a warning, then does what would have been done without us. Must stay short, and must never throw anything itself: it runs
 * in the middle of the code of others. No option is read here, as reading one can run that code again.
 *
 * @param mixed ...$error Level, text, file and line. Another handler may call this one with anything.
 * @return mixed Answer of the previous handler. False without one: PHP goes on, and error_get_last() works as usual.
 */
function handle_php_error( ...$error ) {
	if ( Request_State::$in_previous_handler ) {
		return false; // The previous handler was installed a second time, above us, and calls us back: this would never end.
	}
	$level = $error[0] ?? 0;
	// Since PHP 8, "@" leaves some levels in error_reporting(), but not these.
	if ( ( E_WARNING === $level || E_USER_WARNING === $level ) && ( error_reporting() & $level ) ) { // phpcs:ignore WordPress.PHP.DevelopmentFunctions.prevent_path_disclosure_error_reporting, WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_error_reporting -- only read.
		++Request_State::$warnings;
		Request_State::$first_warning ??= array(
			'type'    => E_WARNING === $level ? 'E_WARNING' : 'E_USER_WARNING',
			'file'    => is_string( $error[2] ?? null ) ? $error[2] : '',
			'line'    => is_int( $error[3] ?? null ) ? $error[3] : 0,
			'message' => is_string( $error[1] ?? null ) && strlen( $error[1] ) <= MAX_KEPT_MESSAGE ? $error[1] : null,
		);
	}
	if ( null === Request_State::$previous_handler ) {
		return false;
	}
	Request_State::$in_previous_handler = true;
	try {
		return ( Request_State::$previous_handler )( ...$error ); // What it throws goes through.
	} finally {
		Request_State::$in_previous_handler = false;
	}
}

/**
 * Fields about the warnings of this request. Empty without any.
 *
 * @return array<string, int|string>
 */
function warnings(): array {
	$first = Request_State::$first_warning;
	return null === $first ? array() : array(
		'warnings'     => min( MAX_WARNINGS, Request_State::$warnings ),
		'warning_type' => $first['type'],
		'warning_file' => relative_code_file( $first['file'] ),
		'warning_line' => max( 0, min( 10000000, $first['line'] ) ),
	);
}
