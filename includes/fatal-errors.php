<?php
/**
 * Description of the fatal error that ended a request.
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

/** Runs first on "shutdown", before another plugin can replace the last PHP error. */
function remember_fatal_error(): void {
	Request_State::$fatal ??= describe_fatal_error( error_get_last() );
}

/**
 * Type, class, file and line of a fatal error. The message is never kept, as it may contain personal data.
 *
 * @param array{type: int, message: string, file: string, line: int}|null $error Result of error_get_last().
 * @return array<string, mixed>|null
 */
function describe_fatal_error( ?array $error ): ?array {
	$types = array(
		E_ERROR             => 'E_ERROR',
		E_PARSE             => 'E_PARSE',
		E_CORE_ERROR        => 'E_CORE_ERROR',
		E_COMPILE_ERROR     => 'E_COMPILE_ERROR',
		E_USER_ERROR        => 'E_USER_ERROR',
		E_RECOVERABLE_ERROR => 'E_RECOVERABLE_ERROR',
	);
	if ( ! $error || ! isset( $types[ $error['type'] ] ) ) {
		return null;
	}
	$fields = array(
		'fatal'      => true,
		'fatal_type' => $types[ $error['type'] ],
	);
	// PHP writes "Uncaught", then the exception as text. That usually starts with the class, but a class that redefines
	// __toString() can put its message there: only the name of an exception class already loaded is kept.
	// An exception thrown while handling another one comes last, after "Next", but the file and line are its own: no class then.
	if ( E_ERROR === $error['type'] && ! str_contains( $error['message'], "\n\nNext " ) && preg_match( '/^Uncaught ([A-Za-z_][\w\\\\]{0,99})(?=[:@\s])/', $error['message'], $m )
		&& class_exists( $m[1], false ) && is_subclass_of( $m[1], \Throwable::class ) ) {
		$fields['fatal_class'] = ( new \ReflectionClass( $m[1] ) )->getName();
	}
	return $fields + array(
		'fatal_file' => relative_code_file( $error['file'] ),
		'fatal_line' => (int) $error['line'],
	);
}

/**
 * Path relative to wp-content or WordPress, revealing nothing else about the server.
 *
 * @param string $file Full path.
 */
function relative_code_file( string $file ): string {
	$file = wp_normalize_path( $file );
	foreach ( array( WP_CONTENT_DIR, ABSPATH ) as $root ) {
		$root = trailingslashit( wp_normalize_path( $root ) );
		if ( str_starts_with( $file, $root ) ) {
			// Outside the code (cache, uploads), a file name may come from a visitor. Some plugins keep such folders inside their own.
			if ( preg_match( '#^((?:plugins|themes|mu-plugins|wp-includes|wp-admin)/[\w./-]{1,180}\.php|[\w-]{1,60}\.php)#', substr( $file, strlen( $root ) ), $m )
				&& ! str_contains( $m[1], '..' ) && ! preg_match( '#/(?:cache|tmp|uploads)/#', $m[1] ) ) {
				return $m[1];
			}
			return 'other';
		}
	}
	return 'outside';
}
