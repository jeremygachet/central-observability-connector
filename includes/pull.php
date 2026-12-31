<?php
/**
 * The pull: a read-only address that only exists for whoever shows the right token.
 * Without it the route is not even declared: WordPress answers its usual 404 and mentions the route nowhere.
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own table, which a cache would make wrong.

const REST_NAMESPACE = 'central-observability-connector/v1';
const REST_PATH      = '/events';
const SETTLE_MS      = 5000;
const MAX_PAGE_ROWS  = 1000; // Whatever is asked: larger pages would not fit in the 40 MB that WordPress leaves to a page by default.
const TOKEN_FORMAT   = '/^centobs_[A-Za-z0-9_-]{43}$/D'; // As made by collector.py --new-token.

/** The token presented in X-Centobs-Token or "Authorization: Bearer", or an empty string if it does not have the exact format. */
function presented_token(): string {
	$token = server_value( 'HTTP_X_CENTOBS_TOKEN' );
	if ( preg_match( TOKEN_FORMAT, $token ) ) {
		return $token;
	}
	$header = server_value( 'HTTP_AUTHORIZATION' );
	$header = '' === $header ? server_value( 'REDIRECT_HTTP_AUTHORIZATION' ) : $header;
	if ( '' === $header && function_exists( 'getallheaders' ) ) { // Apache does not always pass it on otherwise.
		$header = (string) ( array_change_key_case( getallheaders() )['authorization'] ?? '' );
	}
	return preg_match( '/^Bearer\s+(\S+)$/iD', $header, $m ) && preg_match( TOKEN_FORMAT, $m[1] ) ? $m[1] : '';
}

/**
 * Without HTTPS, the token and the measurements would travel in clear. The constant is only for tests on a local machine.
 * Behind a proxy, wp-config.php has to tell WordPress that the visit is in HTTPS (see the readme).
 */
function connection_is_secure(): bool {
	return is_ssl() || ( defined( 'CENTOBS_ALLOW_HTTP' ) && true === CENTOBS_ALLOW_HTTP );
}

/** The site only knows the SHA-256 fingerprint of the token, compared in constant time. */
function token_is_valid(): bool {
	$expected = get_option( 'centobs_fingerprint' );
	$token    = presented_token();
	return connection_is_secure() && is_string( $expected ) && 64 === strlen( $expected ) && '' !== $token
		&& hash_equals( $expected, hash( 'sha256', $token ) );
}

/** Declares the route if this very request asks for it with the right token. */
function open_pull_route(): void {
	static $opened = false;
	$requested     = $GLOBALS['wp']->query_vars['rest_route'] ?? '';
	if ( $opened || ! did_action( 'rest_api_init' ) || ! is_string( $requested )
		|| '/' . REST_NAMESPACE . REST_PATH !== untrailingslashit( $requested ) || ! token_is_valid() ) {
		return;
	}
	$opened = true;
	defined( 'DONOTCACHEPAGE' ) || define( 'DONOTCACHEPAGE', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- shared by the cache plugins.
	$integer = array(
		'type'    => 'integer',
		'minimum' => 0,
		'default' => 0,
	);
	register_rest_route(
		REST_NAMESPACE,
		REST_PATH,
		array(
			'methods'             => 'GET',
			'callback'            => fn( $request ) => with_short_waits( fn() => serve_events( $request ) ) ?? unavailable(),
			'permission_callback' => __NAMESPACE__ . '\\token_is_valid',
			'show_in_index'       => false,
			'args'                => array(
				'after'      => $integer,
				'checkpoint' => $integer,
				'limit'      => array(
					'type'    => 'integer',
					'minimum' => 1,
					'maximum' => 5000,
					'default' => 1000,
				),
				'stream'     => array(
					'type'    => 'string',
					'pattern' => '^[0-9a-f]{0,16}$',
					'default' => '',
				),
			),
		)
	);
	add_filter( 'rest_pre_serve_request', __NAMESPACE__ . '\\send_ndjson', PHP_INT_MAX, 2 );
}

/** Answer when the table is missing or locked. */
function unavailable(): \WP_Error {
	return new \WP_Error( 'centobs_unavailable', __( 'The table is missing or locked.', 'central-observability-connector' ), array( 'status' => 503 ) );
}

/**
 * What is remembered of the pulls, valid for one stream only: date ("time"), last number sent ("sent"),
 * last lost number already counted ("counted") and losses not reported yet ("dropped").
 *
 * @param string $stream Name of the stream.
 * @return array{stream: string, time: int, sent: int, counted: int, dropped: int}
 */
function pull_status( string $stream ): array {
	$saved = get_option( 'centobs_last_pull' );
	$saved = is_array( $saved ) ? $saved : array();
	$same  = ( $saved['stream'] ?? '' ) === $stream;
	return array(
		'stream'  => $stream,
		'time'    => (int) ( $saved['time'] ?? 0 ),
		'sent'    => $same ? (int) ( $saved['sent'] ?? 0 ) : 0,
		'counted' => $same ? (int) ( $saved['counted'] ?? 0 ) : 0,
		'dropped' => $same ? (int) ( $saved['dropped'] ?? 0 ) : 0,
	);
}

/** Highest number already deleted. */
function last_deleted_id(): int {
	global $wpdb;
	$first = $wpdb->get_var( $wpdb->prepare( 'SELECT MIN(id) FROM %i', table() ) );
	if ( null === $first ) { // Empty: the next number is only given by the definition of the table.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.SchemaChange -- reads the definition, changes nothing.
		$first = preg_match( '/ AUTO_INCREMENT=(\d+)/', (string) $wpdb->get_var( $wpdb->prepare( 'SHOW CREATE TABLE %i', table() ), 1 ), $m ) ? $m[1] : 1;
	}
	return (int) $first - 1;
}

/**
 * Adds the events deleted before they were sent (buffer full, or collector stopped for too long). This is an estimate based on
 * the numbers: what is missing between the last one received and the oldest one kept is lost.
 * A collector that lost its cursor ($after = 0) had received the rows already sent: they do not count.
 *
 * @param array{stream: string, time: int, sent: int, counted: int, dropped: int} $status Result of pull_status().
 * @param int                                                                     $after  Last number received by the collector.
 * @return array{stream: string, time: int, sent: int, counted: int, dropped: int}
 */
function count_dropped( array $status, int $after ): array {
	$deleted = last_deleted_id();
	$missing = $deleted - max( $status['counted'], $after ? $after : $status['sent'] );
	if ( $missing > 0 ) {
		// Some replicated servers number rows in steps of 2 or more.
		$status['dropped'] += intdiv( $missing, max( 1, (int) $GLOBALS['wpdb']->get_var( 'SELECT @@auto_increment_increment' ) ) );
		$status['counted']  = $deleted;
	}
	return $status;
}

/**
 * Whether numbering went back (restored backup): the last row read by the collector does not exist yet, or exists with another
 * date, its "checkpoint". An empty table proves nothing: the rows may have been deleted while the plugin was stopped.
 *
 * @param int $last       Highest number in the table.
 * @param int $after      Last number received by the collector.
 * @param int $checkpoint Date of that row, or 0 if unknown.
 */
function numbering_went_back( int $last, int $after, int $checkpoint ): bool {
	global $wpdb;
	if ( ! $last || $after > $last ) {
		return $last > 0;
	}
	$date = $checkpoint ? $wpdb->get_var( $wpdb->prepare( 'SELECT ts_ms FROM %i WHERE id = %d', table(), $after ) ) : null;
	return null !== $date && (int) $date !== $checkpoint;
}

/**
 * Where to start reading, or null if the table cannot be read.
 *
 * @param \WP_REST_Request $request Current request.
 * @phpstan-param \WP_REST_Request<array<string, mixed>> $request
 * @return array{after: int, checkpoint: int, status: array{stream: string, time: int, sent: int, counted: int, dropped: int}}|null
 */
function starting_point( \WP_REST_Request $request ): ?array {
	global $wpdb;
	$last = $wpdb->get_var( $wpdb->prepare( 'SELECT COALESCE(MAX(id), 0) FROM %i', table() ) );
	if ( null === $last ) {
		return null;
	}
	$stream     = (string) get_option( 'centobs_stream' );
	$after      = (int) $request['after'];
	$checkpoint = (int) $request['checkpoint'];
	$same       = in_array( $request['stream'], array( '', $stream ), true );
	if ( '' === $stream || ( $same && numbering_went_back( (int) $last, $after, $checkpoint ) ) ) {
		$stream = is_paused() ? '' : new_stream();
		if ( '' === $stream ) {
			return null;
		}
		$same = false;
	}
	return array(
		'after'      => $same ? $after : 0,
		'checkpoint' => $same ? $checkpoint : 0,
		'status'     => pull_status( $stream ),
	);
}

/**
 * Cleans up, counts the losses and records the site state if it is due.
 *
 * @param array{stream: string, time: int, sent: int, counted: int, dropped: int} $status Result of pull_status().
 * @param int                                                                     $after  Last number received by the collector.
 * @return array{stream: string, time: int, sent: int, counted: int, dropped: int}
 */
function prepare_pull( array $status, int $after ): array {
	if ( is_paused() ) {
		return $status; // Under a lock, what is already there is still read.
	}
	clean_up( 20 );
	$status = count_dropped( $status, $after );
	if ( ! is_paused() && record_site_state_if_due( $status['dropped'] ) ) {
		$status['dropped'] = 0;
		save_option( 'centobs_last_pull', $status ); // Right away, so that losses are not reported twice.
	}
	return $status;
}

/**
 * Rows after a given number, as text, or null if the table cannot be read.
 *
 * Two simultaneous requests can finish writing out of order: reading stops before any row less than five seconds old, so
 * that a number still being written is never skipped. A date in the future (corrected clock) does not block.
 * The page also stops at 1 KB per row asked, after one row at least: a collector refuses a page that is too large, and would
 * then ask for the same one for ever.
 *
 * @param string $stream     Name of the stream.
 * @param int    $after      Last number received by the collector.
 * @param int    $checkpoint Date of that row.
 * @param int    $limit      Highest number of rows, reduced to MAX_PAGE_ROWS.
 * @return array{body: string, count: int, cursor: int, checkpoint: int, more: bool}|null
 */
function read_page( string $stream, int $after, int $checkpoint, int $limit ): ?array {
	global $wpdb;
	$limit = min( $limit, MAX_PAGE_ROWS );
	$rows  = $wpdb->get_results( $wpdb->prepare( 'SELECT id, ts_ms, data FROM %i WHERE id > %d ORDER BY id LIMIT %d', table(), $after, $limit + 1 ) );
	if ( '' !== $wpdb->last_error ) {
		return null; // A failed read must not pass for "nothing new".
	}
	$page = array(
		'body'       => '',
		'count'      => 0,
		'cursor'     => $after,
		'checkpoint' => $checkpoint,
		'more'       => count( $rows ) > $limit,
	);
	$now  = now_ms();
	foreach ( array_slice( $rows, 0, $limit ) as $row ) {
		if ( $row->ts_ms > $now - SETTLE_MS && $row->ts_ms < $now + 60000 ) {
			$page['more'] = false;
			break;
		}
		if ( str_starts_with( $row->data, '{"' ) ) {
			$line = '{"event_id":"' . $stream . '-' . $row->id . '",' . substr( $row->data, 1 ) . "\n";
			if ( $page['count'] && strlen( $page['body'] ) + strlen( $line ) > 1024 * $limit ) {
				$page['more'] = true;
				break;
			}
			$page['body'] .= $line;
			++$page['count'];
		}
		$page['cursor']     = (int) $row->id;
		$page['checkpoint'] = (int) $row->ts_ms;
	}
	return $page;
}

/**
 * Answers a pull. To be called inside with_short_waits().
 *
 * @param \WP_REST_Request $request Current request.
 * @phpstan-param \WP_REST_Request<array<string, mixed>> $request
 * @return \WP_REST_Response|\WP_Error
 */
function serve_events( \WP_REST_Request $request ) {
	$start = starting_point( $request );
	if ( null === $start ) {
		pause_if_locked();
		return unavailable();
	}
	$status = prepare_pull( $start['status'], $start['after'] );
	$page   = read_page( $status['stream'], $start['after'], $start['checkpoint'], (int) $request['limit'] );
	if ( null === $page ) {
		pause_if_locked();
		return unavailable();
	}
	$status['time'] = time();
	$status['sent'] = max( $status['sent'], $page['cursor'] );
	save_option( 'centobs_last_pull', $status );
	end_pause();
	Request_State::$pull_served = true;
	return new \WP_REST_Response(
		$page['body'],
		200,
		array(
			'Content-Type'         => 'application/x-ndjson; charset=UTF-8',
			'X-Centobs-Stream'     => $status['stream'],
			'X-Centobs-Cursor'     => (string) $page['cursor'],
			'X-Centobs-Checkpoint' => (string) $page['checkpoint'],
			'X-Centobs-Count'      => (string) $page['count'],
			'X-Centobs-More'       => $page['more'] ? '1' : '0',
		)
	);
}

/**
 * Sends the text as it is; WordPress would put it between JSON quotes.
 * The headers against caching are set here, at the last moment, so that they also apply to an error, or with "_envelope", which
 * moves those of the response into the text.
 *
 * @param mixed             $served   Whether the answer was already sent.
 * @param \WP_HTTP_Response $response Answer.
 * @return mixed
 */
function send_ndjson( $served, $response ) {
	if ( ! headers_sent() ) {
		header( 'Cache-Control: no-store, private, max-age=0' );
		header( 'Pragma: no-cache' );
		header( 'Vary: X-Centobs-Token, Authorization', false );
	}
	if ( $served || ! Request_State::$pull_served || ! is_string( $response->get_data() ) ) {
		return $served;
	}
	// What another plugin already wrote (blank line, warning) would mix with our lines.
	while ( ob_get_level() && @ob_end_clean() ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- some buffers refuse to close.
		continue;
	}
	echo $response->get_data(); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- JSON lines sent as application/x-ndjson; escaping would break them.
	return true;
}
