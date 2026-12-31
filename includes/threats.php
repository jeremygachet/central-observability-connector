<?php
/**
 * Recognises well-known web attacks in a requested address.
 *
 * The address and the browser name are read in memory, then forgotten: only the name of the category is recorded, and
 * nothing is blocked. The patterns were written for this plugin from public descriptions of the attacks (docs/credits.md).
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

const EXAMINED_URL_BYTES = 4096;

/**
 * Patterns per category, in the order in which they are tried.
 *
 * Each list applies to one text:
 * - "whole":      the whole address, search terms included;
 * - "filtered":   the address without the values of search fields;
 * - "path":       the part before the "?", decoded;
 * - "files":      the same part, also examined for logged-in users;
 * - "query":      the address without search terms, not decoded;
 * - "author":     the same text, unless the site uses plain permalinks;
 * - "user_agent": the browser name.
 *
 * Every repetition is bounded, so that a hostile address cannot cause endless backtracking.
 *
 * @return array<string, array<string, string[]>>
 */
function threat_patterns(): array {
	// SQL separator: blanks or short comments.
	$sep = '(?:\s|/\*[^*]{0,30}\*/){1,8}+';
	// Comparison that is always true: 1=1, 'a'='a, etc.
	$always_true = '([\'"]?)(\w{1,12})\1\s{0,4}+=\s{0,4}+\1\2(?!\w)';

	return array(
		'jndi'           => array(
			'whole' => array(
				'~\$\{\s{0,4}+jndi\s{0,4}+:~',
				// A lookup inside another one: a form of disguise.
				'~\$\{\s{0,4}+\$\{\s{0,4}+(?:lower|upper|env|sys|date|::-)~',
			),
		),
		'webshell'       => array(
			'path'     => array(
				'~/(?:wso\d{0,2}|wso-?ng|c99(?:shell)?|r57(?:shell)?|b374k(?:-[\d.]{1,8})?)\.php(?![\w.])~',
			),
			'filtered' => array(
				// Usual command parameter whose value is a system command. A bare "id" is too common a value.
				'~[?&](?:c|cmd|exec|command|run|ping|shell)=(?:whoami|uname(?:\s{1,4}+-a)?|cat\s{1,8}+/etc/(?:passwd|shadow))(?=&|$)~',
				// Value that starts with a download.
				'~=\s{0,4}+(?:wget|curl)\s{1,8}+(?:-{1,2}+[\w-]{1,20}+\s{1,8}+){0,4}+https?://~',
			),
		),
		'sql_injection'  => array(
			'whole'    => array(
				// UNION SELECT followed by a list of columns.
				'~\bunion' . $sep . '(?:(?:all|distinct)' . $sep . ')?select(?:\s|/\*[^*]{0,30}\*/|\()\s{0,8}+(?:null|\d{1,10}|@@\w{1,30})\s{0,8}+,~',
				// Quote, condition that is always true, then a comment.
				'~[\'"]\s{0,8}+\)?\s{0,8}+(?:or|and)\s{1,8}+' . $always_true . '[\'")]?\s{0,8}+(?:--|#|/\*)~',
				// Quote followed by a second, destructive query.
				'~[\'"]\s{0,8}+\)?\s{0,8}+;\s{0,8}+(?:drop\s{1,8}+table|delete\s{1,8}+from|insert\s{1,8}+into)\b~',
				// Quote followed by a forced wait.
				'~[\'"]\s{0,8}+\)?\s{0,8}+(?:and|or|\|\||&&)\s{1,8}+\(?\s{0,4}+(?:sleep|pg_sleep|benchmark)\s{0,4}+\(\s{0,4}+\d~',
			),
			'filtered' => array(
				'~(?:\d|[\'")])' . $sep . 'union' . $sep . '(?:(?:all|distinct)' . $sep . ')?select\b~',
				'~\bunion' . $sep . 'all' . $sep . 'select\b~',
				'~(?:[\d\'")]\s{0,8}+|=\s{0,4}+)\b(?:or|and)\b\s{0,8}+' . $always_true . '~',
				'~[\'"]\s{0,8}+(?:or|and)\b\s{0,8}+' . $always_true . '~',
				'~[\d\'")]\s{1,8}+order\s{1,8}+by\s{1,8}+\d{1,3}+\s{0,8}+(?:--|#)~',
				'~\binformation_schema\s{0,4}+\.\s{0,4}+[a-z_]~',
				'~=[^&=]{0,100}?(?<![a-z])(?:sleep|pg_sleep)\s{0,4}+\(\s{0,4}+\d~',
				'~=[^&=]{0,100}?\bbenchmark\s{0,4}+\(\s{0,4}+\d~',
				'~\bwaitfor\s{1,8}+delay\s{1,8}+\'~',
				'~;\s{0,8}+(?:drop|truncate)\s{1,8}+table\s~',
			),
		),
		'code_injection' => array(
			'whole'    => array(
				// Template engine probes.
				'~\{\{\s{0,4}+\d{1,6}+\s{0,4}+\*\s{0,4}+\d{1,6}+\s{0,4}+\}\}~',
				'~\$\{\s{0,4}+\d{1,6}+\s{0,4}+\*\s{0,4}+\d{1,6}+\s{0,4}+\}~',
				'~\$\{\s{0,4}+@java\.lang\.~',
				'~php://filter/[^&]{0,200}?resource=~',
			),
			'path'     => array(
				'~/eval-stdin\.php(?![\w.])~',
			),
			'filtered' => array(
				'~php://(?:filter|input)~',
				'~=\s{0,4}+(?:phar|expect)://~',
				'~=\s{0,4}+data://text/~',
				'~<\?(?:php\b|=)~',
				// Command chained after a shell operator.
				'~(?:;|\||&&|\$\(|`)\s{0,8}+(?:(?:wget|curl)\s{1,8}+(?:-|https?:)|whoami(?![\w=.-])|uname\s{1,4}+-a|cat\s{1,8}+/etc/|nc\s{1,8}+-e)~',
			),
		),
		'path_traversal' => array(
			'whole'    => array(
				'~\.\.[/\\\\]{1,3}+(?:etc[/\\\\]{1,3}+(?:passwd|shadow|hosts)(?![\w-])|windows[/\\\\]{1,3}+win\.ini|proc[/\\\\]{1,3}+self[/\\\\])~',
				// Slash in overlong UTF-8, decoded or not.
				'~\.\.(?:\xc0\xaf|\xc1\x9c|%c0%af|%c1%9c)~',
			),
			'filtered' => array(
				'~(?:\.\.[/\\\\]{1,3}+){2}~',
				'~=(?:file://)?/{1,3}+(?:etc/(?:passwd|shadow)|proc/self/environ)(?![\w-])~',
				'~=(?:file:/{2,3}+)?[a-z]:[/\\\\]{1,3}+(?:windows[/\\\\]{1,3}+(?:win|system)\.ini|boot\.ini)~',
			),
		),
		'xss'            => array(
			'whole'    => array(
				'~<script\b[^<>]{0,100}>[^<]{0,200}?(?:\b(?:alert|confirm|prompt)\s{0,4}+[(`]|document\.cookie)~',
				'~<script\b[^<>]{0,100}?\ssrc\s{0,4}+=~',
				// Tag with an event handler.
				'~<[a-z]{1,12}+[\s/][^<>]{0,100}?(?<=[\s/"\'])on[a-z]{3,20}+\s{0,4}+=~',
			),
			'filtered' => array(
				'~<script[\s/>]~',
				'~=\s{0,4}+javascript:~',
				'~[\'"]\s{0,8}+on(?:error|load|mouseover|focus|click)\s{0,4}+=~',
			),
		),
		'enumeration'    => array(
			// Sensitive files requested directly.
			'files'  => array(
				'~/\.git/(?:config|head|index)(?![\w.-])~',
				'~/\.env(?:\.(?:local|prod|production|dev|bak|old|save))?/?$~',
				'~/\.?wp-config(?:\.php)?(?:\.(?:bak|old|orig|save|swp|txt)|\x7e)$~',
			),
			// Not decoded: an "author=1" inside a return address does not count.
			'author' => array(
				'~[?&]author=\d{1,10}+(?=&|$)~',
			),
			// The list of accounts only: themes and embeds ask for one account by number.
			'query'  => array(
				'~[?&]rest_route=(?:/|%2f)wp(?:/|%2f)v2(?:/|%2f)users(?:/|%2f)?(?=&|$)~',
			),
			'path'   => array(
				'~/wp-json/wp/v2/users/?$~',
			),
		),
		'scanner'        => array(
			'user_agent' => array(
				'~\b(?:sqlmap|gobuster|masscan|feroxbuster)/~',
				'~\bnikto/\d~',
				'~\bwpscan v\d~',
				'~\bfuzz faster u fool\b~',
				'~\bnmap scripting engine\b~',
				'~\bdirbuster-\d~',
				'~^nuclei\b|\bnuclei - ~',
			),
		),
	);
}

/**
 * Removes the values of ordinary search fields.
 *
 * @param string $url Address in lower case, not decoded.
 */
function without_search_terms( string $url ): string {
	$parts = explode( '?', $url, 2 );
	// Search written in the path: /search/words/.
	$path = (string) preg_replace( '~/(search|recherche)/[^/]{1,4096}~', '/$1/', $parts[0] );
	if ( ! isset( $parts[1] ) ) {
		return $path;
	}
	$fields = explode( '&', $parts[1] );
	foreach ( $fields as $i => $field ) {
		$name = rawurldecode( explode( '=', $field, 2 )[0] );
		if ( 1 === preg_match( '~^(?:s|q|search|query|keywords?|recherche|term|fwp_search|_sf_s)(?:\[|$)~', $name ) ) {
			$fields[ $i ] = '';
		}
	}
	return $path . '?' . implode( '&', $fields );
}

/**
 * Decodes twice; "+" stands for a space.
 *
 * @param string $text Encoded text.
 */
function decode_twice( string $text ): string {
	return rawurldecode( rawurldecode( str_replace( '+', ' ', $text ) ) );
}

/**
 * Undoes the usual disguise of Log4j lookups: ${lower:j}, ${::-j}.
 *
 * @param string $text Decoded text.
 */
function unfold_lookups( string $text ): string {
	for ( $i = 0; $i < 3; $i++ ) {
		if ( ! str_contains( $text, '${' ) ) {
			break;
		}
		$next = preg_replace( '~\$\{(?:(?:lower|upper):|[^${}]{0,40}?:-)([^${}]{0,20})\}~', '$1', $text );
		if ( null === $next || $next === $text ) {
			break;
		}
		$text = $next;
	}
	return $text;
}

/**
 * The requested address or the browser name as received, cut to a maximum length.
 *
 * Not sanitised on purpose: sanitising would remove the very characters the patterns look for. The value is only
 * compared with the patterns of this file, never stored or printed.
 *
 * @param string $name  Key of $_SERVER.
 * @param int    $bytes Maximum length.
 */
function raw_server_value( string $name, int $bytes ): string {
	// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- see above.
	$value = isset( $_SERVER[ $name ] ) ? wp_unslash( $_SERVER[ $name ] ) : '';
	return is_string( $value ) ? substr( $value, 0, $bytes ) : '';
}

/**
 * Lists the category scopes that make no sense for this visit.
 *
 * @return string[]
 */
function skipped_enumeration_scopes(): array {
	if ( function_exists( 'is_user_logged_in' ) && is_user_logged_in() ) {
		return array( 'author', 'query', 'path' ); // The editor lists accounts.
	}
	return '' === get_option( 'permalink_structure' ) ? array( 'author' ) : array(); // With plain permalinks, "?author=1" is an ordinary page.
}

/** First category of attack recognised in the current request, or null. */
function detect_threat(): ?string {
	$url      = strtolower( raw_server_value( 'REQUEST_URI', EXAMINED_URL_BYTES ) );
	$filtered = without_search_terms( $url );
	$decoded  = decode_twice( $url );
	$path     = decode_twice( explode( '?', $url, 2 )[0] );
	$texts    = array(
		'whole'      => array( $url, $decoded, unfold_lookups( $decoded ) ),
		'filtered'   => array( $filtered, decode_twice( $filtered ) ),
		'path'       => array( $path ),
		'files'      => array( $path ),
		'query'      => array( $filtered ),
		'author'     => array( $filtered ),
		'user_agent' => array( strtolower( raw_server_value( 'HTTP_USER_AGENT', 512 ) ) ),
	);
	foreach ( threat_patterns() as $category => $scopes ) {
		if ( 'enumeration' === $category ) {
			$scopes = array_diff_key( $scopes, array_flip( skipped_enumeration_scopes() ) );
		}
		foreach ( $scopes as $scope => $patterns ) {
			foreach ( $patterns as $pattern ) {
				foreach ( $texts[ $scope ] as $text ) {
					// An error of the regex engine (false) never counts as a detection.
					if ( 1 === preg_match( $pattern, $text ) ) {
						return $category;
					}
				}
			}
		}
	}
	return null;
}
