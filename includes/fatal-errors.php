<?php
/**
 * Description of the fatal error that ended a request.
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

const MAX_STACK_FRAMES = 10;

/**
 * Runs first on "shutdown", before another plugin can replace the last PHP error. That error stays in place for the plugins
 * that read it after us: a handler that answers "handled" keeps our own warnings out of error_get_last().
 */
function remember_fatal_error(): void {
	$error = error_get_last();
	if ( null === $error || null !== Request_State::$fatal ) {
		return;
	}
	set_error_handler( fn() => true ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- see above; restored below.
	try {
		Request_State::$fatal = describe_fatal_error( $error );
	} catch ( \Throwable $e ) {
		return; // The rest of "shutdown" must run.
	} finally {
		restore_error_handler();
	}
}

/**
 * Type, class, file, line and stack of a fatal error, and its message if the option for messages is on.
 *
 * @param array{type: int, message: string, file: string, line: int, trace?: mixed}|null $error Result of error_get_last().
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
	$stack = fatal_stack( $error );
	return $fields + array(
		'fatal_file' => relative_code_file( $error['file'] ),
		'fatal_line' => (int) $error['line'],
	) + message_field( 'fatal_message', $error['message'] ) + ( $stack ? array( 'fatal_stack' => $stack ) : array() );
}

/**
 * The calls that led to a fatal error, innermost first, each as "file(line)". Functions and arguments are never kept: PHP
 * writes the beginning of each argument in its text.
 *
 * @param array{type: int, message: string, file: string, line: int, trace?: mixed} $error Result of error_get_last().
 * @return string[]
 */
function fatal_stack( array $error ): array {
	$calls = array();
	if ( E_ERROR === $error['type'] && str_starts_with( $error['message'], 'Uncaught ' ) ) {
		// The message of the exception comes before its stack, and could imitate one: only the last stack counts, and only if
		// PHP wrote the place of this very error just before it.
		$start  = strrpos( $error['message'], "\nStack trace:\n" );
		$is_php = false !== $start && str_ends_with( substr( $error['message'], 0, $start ), " in {$error['file']}:{$error['line']}" );
		$lines  = $is_php ? explode( "\n", substr( $error['message'], $start + 14, 65536 ) ) : array();
		foreach ( array_slice( $lines, 0, 100 ) as $line ) {
			if ( preg_match( '/^#\d+ (.+?)\((\d{1,7})\): /', $line, $m ) ) {
				$calls[] = array( $m[1], (int) $m[2] );
			}
		}
	} elseif ( is_array( $error['trace'] ?? null ) ) { // From PHP 8.5, for the other fatal errors.
		foreach ( array_slice( $error['trace'], 0, 100 ) as $call ) {
			if ( is_string( $call['file'] ?? null ) && is_int( $call['line'] ?? null ) ) {
				$calls[] = array( $call['file'], $call['line'] );
			}
		}
	}
	$stack = array();
	foreach ( $calls as list( $path, $line ) ) {
		$file = relative_code_file( $path );
		// "other" and "outside" say nothing, and a made-up line has no real file behind it.
		if ( str_ends_with( $file, '.php' ) && str_ends_with( wp_normalize_path( $path ), '/' . $file ) && is_file( $path ) ) {
			$stack[] = "$file($line)";
			if ( MAX_STACK_FRAMES === count( $stack ) ) {
				break;
			}
		}
	}
	return $stack;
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
