<?php
/**
 * Is the visitor's address on the public list of malicious addresses? It is compared in memory, then forgotten:
 * only the word "malicious" or "suspicious" is recorded.
 *
 * The file is sorted and searched by bisection: about twenty reads of a few bytes, never the whole file.
 *   header, 12 bytes: "CENTOBS1", then the number of entries (32 bits)
 *   each entry, 5 bytes: IPv4 address (4) + number of blocklists that mention it (1)
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_fread, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- WP_Filesystem cannot read a few bytes in the middle of a file, and is not loaded on public pages.
// phpcs:disable WordPress.PHP.NoSilencedErrors.Discouraged -- a missing or unreadable file is an expected case.

const IP_LIST_HEADER_BYTES = 12;
const IP_LIST_ENTRY_BYTES  = 5;
const IP_LIST_MAX_AGE      = 7 * DAY_IN_SECONDS; // Beyond, an address may have changed hands.

/** Whether the administrator turned the list on. Off by default. */
function ip_list_enabled(): bool {
	return '1' === (string) get_option( 'centobs_ip_list_enabled' );
}

/**
 * File built from the downloaded list, or an empty string if there is no place for it. Its name is drawn at random when the list
 * is turned on: web servers other than Apache ignore the .htaccess file that closes the folder.
 */
function ip_list_file(): string {
	$name = (string) get_option( 'centobs_ip_list_file' );
	return '' === data_dir() || ! preg_match( '/^[0-9a-f]{32}$/D', $name ) ? '' : data_dir() . "/reputation-$name.bin";
}

/** True if the file exists and is recent enough. A date in the future (corrected clock) proves nothing. */
function ip_list_is_fresh(): bool {
	$date = is_file( ip_list_file() ) ? (int) filemtime( ip_list_file() ) : 0;
	return $date >= time() - IP_LIST_MAX_AGE && $date <= time() + CLOCK_TOLERANCE;
}

/**
 * Number of entries, or null if the file is damaged.
 *
 * @param resource $file Open file, at its start.
 */
function read_ip_list_header( $file ): ?int {
	$header = (string) fread( $file, IP_LIST_HEADER_BYTES );
	if ( IP_LIST_HEADER_BYTES !== strlen( $header ) || ! str_starts_with( $header, 'CENTOBS1' ) ) {
		return null;
	}
	$count = (int) hexdec( bin2hex( substr( $header, 8 ) ) );
	return ( fstat( $file )['size'] ?? 0 ) === IP_LIST_HEADER_BYTES + IP_LIST_ENTRY_BYTES * $count ? $count : null;
}

/**
 * Word to record for an address, or null. Give it REMOTE_ADDR only: anyone can forge headers such as X-Forwarded-For.
 * The list only has IPv4 addresses.
 *
 * @param string $ip Address as text.
 */
function ip_reputation( string $ip ): ?string {
	$ip = @inet_pton( $ip );
	if ( false === $ip || ! ip_list_enabled() || ! ip_list_is_fresh() ) {
		return null;
	}
	if ( 16 === strlen( $ip ) && str_starts_with( $ip, "\0\0\0\0\0\0\0\0\0\0\xff\xff" ) ) {
		$ip = substr( $ip, 12 ); // IPv4 address written as IPv6.
	}
	$file = 4 === strlen( $ip ) ? @fopen( ip_list_file(), 'rb' ) : false;
	if ( ! $file ) {
		return null;
	}
	stream_set_read_buffer( $file, 0 );
	$score = ip_score( $file, (int) read_ip_list_header( $file ), $ip );
	fclose( $file );
	return $score >= 3 ? 'malicious' : ( $score ? 'suspicious' : null );
}

/**
 * Number of blocklists that mention the address, or 0.
 *
 * @param resource $file  Open file.
 * @param int      $count Number of entries.
 * @param string   $ip    Address, 4 bytes.
 */
function ip_score( $file, int $count, string $ip ): int {
	$low  = 0;
	$high = $count - 1;
	while ( $low <= $high ) {
		$middle = intdiv( $low + $high, 2 );
		fseek( $file, IP_LIST_HEADER_BYTES + $middle * IP_LIST_ENTRY_BYTES );
		$entry = (string) fread( $file, IP_LIST_ENTRY_BYTES );
		if ( IP_LIST_ENTRY_BYTES !== strlen( $entry ) ) {
			return 0;
		}
		$order = strcmp( substr( $entry, 0, 4 ), $ip );
		if ( 0 === $order ) {
			return ord( $entry[4] );
		}
		if ( $order < 0 ) {
			$low = $middle + 1;
		} else {
			$high = $middle - 1;
		}
	}
	return 0;
}
