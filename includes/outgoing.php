<?php
/**
 * Outgoing HTTP calls of the site: how many, how long, and the worst one. Never an address, a parameter or an error text.
 *
 * Not seen: plugins that use cURL or Guzzle directly, and a call that never comes back. A call made inside another one
 * restarts the clock.
 * A host is only compared with the current request: one that a visitor gave earlier, and that WP-Cron calls later, is recorded.
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

const SLOW_CALL_MS    = 1000; // From there on, or after a failure, the host is worth recording.
const MAX_CALLS       = 1000000;
const MAX_DURATION_MS = 86400000;
// Of what the visitor sent. Above, any host counts as theirs.
const MAX_EXAMINED_BYTES = 524288; // The request is read twice: as received, and as it is now.
const MAX_EXAMINED_BODY  = 65536;
// Beginnings of host names that say nothing about the visitor, even when they were sent.
const ORDINARY_LABELS = array(
	...array( 'www', 'web', 'api', 'rest', 'graphql', 'hooks', 'app', 'apps', 'cdn', 'static', 'assets', 'files', 'img', 'images', 'media', 'download', 'downloads' ),
	...array( 'mail', 'smtp', 'admin', 'auth', 'login', 'account', 'secure', 'pay', 'payment', 'payments', 'checkout', 'shop', 'store', 'blog', 'search', 'update', 'updates', 'test', 'staging' ),
);

/**
 * Starts the clock, after every other filter: an answer supplied by another plugin is not a call.
 *
 * @param mixed $answer False, or the answer of another plugin. Returned unchanged.
 * @return mixed
 */
function start_outgoing_call( $answer ) {
	if ( false === $answer ) {
		Request_State::$call_started = hrtime( true );
	}
	return $answer;
}

/**
 * Counts a call that has just ended. Only the host is taken from the address, and stays in memory until the end of the request.
 *
 * @param mixed $response Answer or \WP_Error.
 * @param mixed $context  Always "response" since WordPress 3.7.
 * @param mixed $library  Unused.
 * @param mixed $args     Arguments of the call.
 * @param mixed $url      Address.
 */
function count_outgoing_call( $response, $context = '', $library = '', $args = array(), $url = '' ): void {
	// WordPress starts WP-Cron without waiting for the answer: a time-out is normal there.
	if ( null === Request_State::$call_started || 'response' !== $context || ! is_array( $args ) || empty( $args['blocking'] ) ) {
		return;
	}
	$call = array(
		'error' => outgoing_error( $response ),
		'ms'    => ( hrtime( true ) - Request_State::$call_started ) / 1000000,
	);
	++Request_State::$calls;
	Request_State::$calls_failed += null === $call['error'] ? 0 : 1;
	Request_State::$calls_ms     += $call['ms'];
	$worst                        = Request_State::$worst_call;
	if ( null === $worst || array( null !== $call['error'], $call['ms'] ) > array( null !== $worst['error'], $worst['ms'] ) ) {
		Request_State::$worst_call = $call + array( 'host' => is_string( $url ) ? (string) wp_parse_url( $url, PHP_URL_HOST ) : '' );
	}
}

/**
 * Kind of failure, or null for a success. The text of the error often contains the full address: only the cURL number is read.
 *
 * @param mixed $response Answer or \WP_Error.
 */
function outgoing_error( $response ): ?string {
	if ( ! is_wp_error( $response ) ) {
		// Another plugin can fire the same hook with an object, which WordPress cannot read.
		$status = is_array( $response ) ? (int) wp_remote_retrieve_response_code( $response ) : 0;
		return $status < 400 ? null : ( $status > 999 ? 'other' : (string) $status );
	}
	if ( 'http_request_not_executed' === $response->get_error_code() ) {
		return 'blocked';
	}
	$text = (string) $response->get_error_message();
	if ( ! preg_match( '/^cURL error (\d{1,3}):/', $text, $m ) ) {
		return str_contains( $text, 'timed out' ) ? 'timeout' : 'other'; // Without cURL, WordPress gives no number.
	}
	switch ( (int) $m[1] ) {
		case 5:
		case 6:
			return 'dns';
		case 7:
			return 'connect';
		case 28:
			return 'timeout';
		default:
			return in_array( (int) $m[1], array( 35, 51, 53, 54, 58, 59, 60, 64, 66, 77, 80, 82, 83, 90, 91, 98 ), true ) ? 'tls' : 'other';
	}
}

/**
 * Fields about the outgoing calls of this request. Empty without any.
 *
 * @return array<string, mixed>
 */
function outgoing_calls(): array {
	$worst = Request_State::$worst_call;
	if ( null === $worst ) {
		return array();
	}
	$fields = array(
		'http_calls'        => min( MAX_CALLS, Request_State::$calls ),
		'http_calls_failed' => min( MAX_CALLS, Request_State::$calls_failed ),
		'http_calls_ms'     => min( MAX_DURATION_MS, round( Request_State::$calls_ms, 1 ) ),
	);
	if ( null === $worst['error'] && $worst['ms'] < SLOW_CALL_MS ) {
		return $fields;
	}
	$details = array(
		'http_call_host'  => outgoing_host( $worst['host'] ),
		'http_call_ms'    => min( MAX_DURATION_MS, round( $worst['ms'], 1 ) ),
		'http_call_error' => $worst['error'],
	);
	return $fields + array_filter( $details, fn( $value ) => null !== $value );
}

/**
 * What is recorded of a host, or null if it is not an ordinary one.
 *
 * @param string $host Host of an address.
 */
function outgoing_host( string $host ): ?string {
	$host = strtolower( $host );
	$host = str_ends_with( $host, '.' ) ? substr( $host, 0, -1 ) : $host;
	if ( strlen( $host ) > 253 ) {
		return null; // Before any comparison: its cost grows with the length of the name.
	}
	$labels = explode( '.', $host );
	// IPv6, or IPv4 in any form: cURL also accepts 3405803853, 0xcb007147 and 203.0.113.0x4d. No real domain ends with a number.
	if ( str_contains( $host, ':' ) || preg_match( '/^(?:\d+|0x[0-9a-f]*)$/D', end( $labels ) ) ) {
		return 'ip';
	}
	foreach ( $labels as $label ) {
		if ( ! preg_match( '/^[a-z0-9_-]{1,63}$/D', $label ) ) {
			return null;
		}
	}
	// Every visitor sends the name of the site itself, which reveals nothing.
	$own = strtolower( (string) wp_parse_url( (string) get_option( 'home' ), PHP_URL_HOST ) );
	if ( $own !== $host && host_sent_by_visitor( $host, $own ) ) {
		return '{request}';
	}
	// What looks like an identifier: a number, four digits or more, a long mixture of letters and digits, a very long word.
	$name = implode( '.', preg_replace( '/^(?:\d+|(?:\D*\d){4}.*|(?=.*\d).{16,}|.{41,})$/D', '{redacted}', $labels ) );
	return strlen( $name ) > 253 ? null : $name;
}

/**
 * Whether the visitor sent this host (pingback, preview of a link): it may then say something about them.
 * A search of the full name, of the name without its first label, and of each label before the last two ("jane-doe.myshopify.com" is
 * often built from "jane-doe", "Jane Doe" or "Jané_Doe"), in the address, the parameters, the headers and the body.
 * In doubt, the answer is yes.
 *
 * @param string $host Host in lower case.
 * @param string $own  Host of this site, in lower case.
 */
function host_sent_by_visitor( string $host, string $own ): bool {
	if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
		return true; // Anybody can send a pingback, and its XML can write a name in many ways.
	}
	$original = original_request();
	if ( null === $original || memory_is_short() ) {
		return true;
	}
	// phpcs:disable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- only compared in memory; cleaning the values would hide a match.
	$body = (string) file_get_contents( 'php://input', false, null, 0, MAX_EXAMINED_BODY + 1 );
	$sent = array( $body );
	foreach ( array( $original, array( $_GET, $_POST, $_COOKIE, array(), $_SERVER ) ) as list( $get, $post, $cookies, , $server ) ) {
		array_push( $sent, $server['REQUEST_URI'] ?? '', $get, $post, $cookies, visitor_headers( $server ) );
	}
	// phpcs:enable
	$text = '';
	array_walk_recursive(
		$sent,
		function ( $value ) use ( &$text ) {
			if ( is_string( $value ) && strlen( $text ) <= MAX_EXAMINED_BYTES ) {
				$text .= "\n" . $value;
			}
		}
	);
	if ( strlen( $body ) > MAX_EXAMINED_BODY || strlen( $text ) > MAX_EXAMINED_BYTES ) {
		return true;
	}
	$pattern = fn( string $name ): string => '/(?<![a-z0-9_-])(?:' . $name . ')(?![a-z0-9_-])/';
	$labels  = explode( '.', $host );
	$parts   = preg_grep( '/[a-z0-9].*[a-z0-9]/', array_diff( array_slice( $labels, 0, -2 ), ORDINARY_LABELS ) );
	// Between two words of a label, anything that is neither a letter nor a digit may have been sent.
	$parts = preg_replace( '/(?<=[a-z0-9])[_-]+(?=[a-z0-9])/', '[^a-z0-9]++', $parts );
	if ( count( $labels ) > 2 ) {
		$parts[] = preg_quote( explode( '.', $host, 2 )[1], '/' );
	}
	try {
		for ( $decoded = 0; $decoded < 4; $decoded++ ) {
			// Accents written as separate characters go first: they would look like a space between two words.
			$bare = without_accents( replace_or_fail( '/\xCC[\x80-\xBF]|\xCD[\x80-\xAF]/', '', $text ) );
			foreach ( $bare === $text ? array( $text ) : array( $text, $bare ) as $form ) {
				$form = strtolower( $form );
				if ( found_or_fail( $pattern( preg_quote( $host, '/' ) ), $form ) ) {
					return true;
				}
				// Every visitor sends the name of the site, which would hide each of its neighbours: "api.example.com" for "www.example.com".
				$form = ! $parts ? '' : replace_or_fail( '/(?<![a-z0-9_.-])' . preg_quote( $own, '/' ) . '(?![a-z0-9_.-])/', '', $form );
				if ( $parts && found_or_fail( $pattern( implode( '|', $parts ) ), $form ) ) {
					return true;
				}
			}
			$before = $text;
			$text   = decode_once( $text );
			if ( $text === $before ) {
				break;
			}
		}
	} catch ( \UnexpectedValueException $e ) {
		return true;
	}
	return false;
}

/**
 * One round of decoding: the same letter can be written %61, &#97; or \u0061, and these forms can be nested.
 *
 * @param string $text Text.
 * @throws \UnexpectedValueException After an error of the regex engine, or for half a character (\ud83d alone).
 */
function decode_once( string $text ): string {
	$text = html_entity_decode( rawurldecode( $text ), ENT_QUOTES | ENT_HTML5, 'UTF-8' );
	$text = preg_replace_callback(
		// The first backslash of a row only: starting again from each of them would take a time that grows with the square of their number.
		'/(?<!\\\\)\\\\++u([0-9a-f]{4})(?:(?<=d[89ab]..)\\\\++u(d[c-f][0-9a-f]{2}))?/i',
		function ( array $m ): string {
			$character = json_decode( '"\u' . $m[1] . ( isset( $m[2] ) ? '\u' . $m[2] : '' ) . '"' );
			if ( ! is_string( $character ) ) {
				throw new \UnexpectedValueException( 'half' );
			}
			return $character;
		},
		$text
	);
	if ( null === $text ) {
		throw new \UnexpectedValueException( 'regex' );
	}
	return $text;
}

/**
 * Time spent in the database, only if the site itself sets SAVEQUERIES. This plugin never does: WordPress then keeps the text
 * of every query in memory.
 *
 * @return array<string, float>
 */
function database_time(): array {
	$queries = $GLOBALS['wpdb']->queries ?? null;
	if ( ! defined( 'SAVEQUERIES' ) || ! SAVEQUERIES || ! is_array( $queries ) || ! $queries ) {
		return array();
	}
	$seconds = 0.0;
	foreach ( $queries as $query ) {
		$seconds += is_array( $query ) && is_numeric( $query[1] ?? null ) ? (float) $query[1] : 0;
	}
	return array( 'db_ms' => min( MAX_DURATION_MS, max( 0.0, round( $seconds * 1000, 1 ) ) ) );
}
