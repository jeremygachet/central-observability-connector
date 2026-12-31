<?php
/**
 * One event per request handled by PHP, written at the very end of the request.
 * The requested address is never recorded: only a model of the route ("page:post").
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

const HTTP_METHODS = array( 'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS' );

/** WordPress offers the name that was tried; it is deliberately not asked for. */
function count_failed_login(): void {
	++Request_State::$failed_logins;
}

/** Entry points recognised without looking at the main query, or null. */
function entry_point_route(): ?string {
	if ( wp_doing_cron() ) {
		return 'cron';
	}
	if ( wp_doing_ajax() ) {
		return 'ajax';
	}
	if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
		return Request_State::$rest_route ?? 'rest:unknown';
	}
	if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
		return 'xmlrpc';
	}
	if ( 'wp-login.php' === ( $GLOBALS['pagenow'] ?? '' ) ) {
		return 'login';
	}
	return is_admin() ? 'admin' : null;
}

/** Model of the route: a kind of page, never an address. */
function route_model(): string {
	$route = entry_point_route();
	if ( null !== $route ) {
		return $route;
	}
	$query = $GLOBALS['wp_the_query'] ?? null;
	if ( ! $query instanceof \WP_Query || ! did_action( 'parse_query' ) ) {
		return 'other';
	}
	$kinds = array(
		'sitemap' => $query->get( 'sitemap' ) || $query->get( 'sitemap-stylesheet' ),
		'robots'  => $query->is_robots(),
		'favicon' => $query->is_favicon(),
		'404'     => $query->is_404(),
		'feed'    => $query->is_feed(),
		'search'  => $query->is_search(),
		'front'   => $query->is_front_page(),
	);
	foreach ( $kinds as $name => $matches ) {
		if ( $matches ) {
			return (string) $name;
		}
	}
	if ( $query->is_singular() ) {
		$type = $query->posts[0]->post_type ?? '';
		return post_type_exists( $type ) ? 'page:' . sanitize_key( $type ) : 'page';
	}
	return $query->is_home() || $query->is_archive() ? 'archive' : 'other';
}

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

/**
 * First fields of every event.
 *
 * @param string $name  Event name.
 * @param int    $ts_ms Date in milliseconds.
 * @return array<string, mixed>
 */
function event_header( string $name, int $ts_ms ): array {
	return array(
		'schema_version' => EVENT_SCHEMA,
		'@timestamp'     => gmdate( 'Y-m-d\TH:i:s', intdiv( $ts_ms, 1000 ) ) . sprintf( '.%03dZ', $ts_ms % 1000 ),
		'event_name'     => $name,
	);
}

/**
 * One value of $_SERVER as plain text. The requested address and the browser name have their own reader, raw_server_value().
 *
 * @param string $name Key of $_SERVER.
 */
function server_value( string $name ): string {
	return isset( $_SERVER[ $name ] ) && is_string( $_SERVER[ $name ] ) ? sanitize_text_field( wp_unslash( $_SERVER[ $name ] ) ) : '';
}

/** Request method, or a fixed word for one that is missing or unusual. */
function request_method(): string {
	$method = server_value( 'REQUEST_METHOD' );
	if ( '' === $method ) {
		return 'CLI';
	}
	return in_array( $method, HTTP_METHODS, true ) ? $method : 'OTHER';
}

/** Milliseconds since PHP received the request. */
function elapsed_ms(): float {
	$start = filter_var( wp_unslash( $_SERVER['REQUEST_TIME_FLOAT'] ?? '' ), FILTER_VALIDATE_FLOAT );
	return false === $start ? 0.0 : round( max( 0, microtime( true ) - $start ) * 1000, 1 );
}

/**
 * Measurements of the current request.
 *
 * @param array<string, mixed>|null $fatal Description of the fatal error, if any.
 * @return array<string, mixed>
 */
function measurements( ?array $fatal ): array {
	$status = http_response_code();
	return array_merge(
		array(
			'method'         => request_method(),
			'route'          => route_model(),
			'status'         => is_int( $status ) ? $status : 0,
			'duration_ms'    => elapsed_ms(),
			'db_queries'     => (int) $GLOBALS['wpdb']->num_queries,
			'memory_peak_mb' => round( memory_get_peak_usage( true ) / 1048576, 1 ),
			'fatal'          => false,
		),
		$fatal ?? array()
	);
}

/**
 * The events of the current request: "request", and "login_failed" if a login failed.
 *
 * @param array<string, mixed>|null $fatal Description of the fatal error, if any.
 * @param int                       $ts_ms Date in milliseconds.
 * @return array<int, array<string, mixed>>
 */
function build_events( ?array $fatal, int $ts_ms ): array {
	$measurements = measurements( $fatal );
	$threat       = '0' === (string) get_option( 'centobs_detect_threats', '1' ) ? null : detect_threat();
	$reputation   = ip_reputation( (string) filter_var( server_value( 'REMOTE_ADDR' ), FILTER_VALIDATE_IP ) );
	$reputation   = null === $reputation ? array() : array( 'ip_reputation' => $reputation );
	$events       = array( event_header( 'request', $ts_ms ) + $measurements + ( null === $threat ? array() : array( 'threat' => $threat ) ) + $reputation );
	if ( Request_State::$failed_logins ) {
		$events[] = event_header( 'login_failed', $ts_ms ) + array(
			'route'    => $measurements['route'],
			'attempts' => min( 65535, Request_State::$failed_logins ),
		) + $reputation;
	}
	return $events;
}

/**
 * Records the current request. Known limits, covered by the KnownLimits class in tests/test_plugin.py. Nothing is recorded if:
 *   - another plugin calls exit, or causes a fatal error, during the "shutdown" action: PHP then skips this function;
 *   - a transaction was left open without an error: MySQL cancels it, and our row with it. It is not closed here, because
 *     a shutdown function registered after this one may still use it.
 */
function record_request(): void {
	$last_error = error_get_last(); // Before anything else: this may be the fatal error.
	// Even silenced, a warning would replace that error in error_get_last(), and plugins that read it after us would miss it.
	// A handler that answers "handled" prevents that until it is restored.
	set_error_handler( fn() => true ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- keeps our own warnings out of the site; restored below.
	try {
		$fatal = Request_State::$fatal ?? describe_fatal_error( $last_error );
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || ( Request_State::$pull_served && ! $fatal ) || Request_State::$stopped || is_paused() ) {
			return;
		}
		$ts_ms  = now_ms();
		$events = build_events( $fatal, $ts_ms );
		with_short_waits(
			function () use ( $events, $ts_ms, $fatal ) {
				if ( $fatal ) {
					// MySQL will cancel a transaction left open by the error. Doing it first keeps our row out of it.
					$GLOBALS['wpdb']->query( 'ROLLBACK' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- wpdb has no function for this.
				}
				if ( insert_events( $events, $ts_ms, Request_State::$failed_logins ) ) {
					clean_up_sometimes();
				}
			}
		);
		end_pause();
	} catch ( \Throwable $e ) {
		return; // Measuring must never break a page.
	} finally {
		restore_error_handler();
	}
}
