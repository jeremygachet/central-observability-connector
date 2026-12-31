<?php
/**
 * Is the visitor's address on a public list of malicious addresses? It is compared in memory, then forgotten:
 * only the word "malicious" or "suspicious" is recorded.
 *
 * The file is sorted and searched by bisection: about twenty reads of a few bytes, never the whole file.
 *   header, 20 bytes: "CENTOBS1", then the number of entries in A, B and C (32 bits each)
 *   A: IPv4 address (4) + score (1)    B: IPv4 range, start and end (4 + 4)    C: IPv6 range (16 + 16)
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions -- WP_Filesystem cannot read a few bytes in the middle of a file, and is not loaded on public pages.
// phpcs:disable WordPress.PHP.NoSilencedErrors.Discouraged -- a missing or unreadable file is an expected case.

const IP_LISTS_MAX_AGE = 7 * DAY_IN_SECONDS; // Beyond, an address may have changed hands.

/** Whether the administrator turned the lists on. Off by default. */
function ip_lists_enabled(): bool {
	return '1' === (string) get_option( 'centobs_ip_lists_enabled' );
}

/** File built from the downloaded lists. */
function ip_lists_file(): string {
	return data_dir() . '/reputation.bin';
}

/** True if the file exists and is recent enough. A date in the future (corrected clock) proves nothing. */
function ip_lists_are_fresh(): bool {
	$date = is_file( ip_lists_file() ) ? (int) filemtime( ip_lists_file() ) : 0;
	return $date >= time() - IP_LISTS_MAX_AGE && $date <= time() + CLOCK_TOLERANCE;
}

/**
 * Number of entries in each part, or null if the file is damaged.
 *
 * @param resource $file Open file, at its start.
 * @return array{a: int, b: int, c: int}|null
 */
function read_ip_lists_header( $file ): ?array {
	$header = (string) fread( $file, 20 );
	if ( 20 !== strlen( $header ) || ! str_starts_with( $header, 'CENTOBS1' ) ) {
		return null;
	}
	/**
	 * The format always gives three integers.
	 *
	 * @var array{a: int, b: int, c: int} $count
	 */
	$count = unpack( 'Na/Nb/Nc', $header, 8 );
	return ( fstat( $file )['size'] ?? 0 ) === 20 + 5 * $count['a'] + 8 * $count['b'] + 32 * $count['c'] ? $count : null;
}

/**
 * Word to record for an address, or null. Give it REMOTE_ADDR only: anyone can forge headers such as X-Forwarded-For.
 *
 * @param string $ip Address as text.
 */
function ip_reputation( string $ip ): ?string {
	$ip = @inet_pton( $ip );
	if ( false === $ip || ! ip_lists_enabled() || ! ip_lists_are_fresh() ) {
		return null;
	}
	if ( 16 === strlen( $ip ) && str_starts_with( $ip, "\0\0\0\0\0\0\0\0\0\0\xff\xff" ) ) {
		$ip = substr( $ip, 12 ); // IPv4 address written as IPv6.
	}
	$file = @fopen( ip_lists_file(), 'rb' );
	if ( ! $file ) {
		return null;
	}
	stream_set_read_buffer( $file, 0 );
	$count = read_ip_lists_header( $file );
	$word  = $count ? look_up_ip( $file, $count, $ip ) : null;
	fclose( $file );
	return $word;
}

/**
 * Searches the part of the file that suits the address.
 *
 * @param resource                      $file  Open file.
 * @param array{a: int, b: int, c: int} $count Number of entries.
 * @param string                        $ip    Address, 4 or 16 bytes.
 */
function look_up_ip( $file, array $count, string $ip ): ?string {
	$ranges_v4 = 20 + 5 * $count['a'];
	if ( 16 === strlen( $ip ) ) {
		return ip_in_a_range( $file, $ranges_v4 + 8 * $count['b'], $count['c'], $ip ) ? 'malicious' : null;
	}
	$entry = last_entry_up_to( $file, 20, $count['a'], 5, $ip );
	$score = null !== $entry && str_starts_with( $entry, $ip ) ? ord( $entry[4] ) : 0;
	if ( $score >= 3 || ip_in_a_range( $file, $ranges_v4, $count['b'], $ip ) ) {
		return 'malicious';
	}
	return $score ? 'suspicious' : null;
}

/**
 * Last entry whose start is lower than or equal to the address.
 *
 * @param resource $file  Open file.
 * @param int      $start Position of the first entry.
 * @param int      $count Number of entries.
 * @param int      $size  Size of an entry.
 * @param string   $ip    Address in bytes.
 */
function last_entry_up_to( $file, int $start, int $count, int $size, string $ip ): ?string {
	$low   = 0;
	$high  = $count - 1;
	$found = null;
	while ( $low <= $high ) {
		$middle = intdiv( $low + $high, 2 );
		fseek( $file, $start + $middle * $size );
		$entry = (string) fread( $file, $size );
		if ( strlen( $entry ) !== $size ) {
			return null;
		}
		if ( strcmp( substr( $entry, 0, strlen( $ip ) ), $ip ) <= 0 ) {
			$found = $entry;
			$low   = $middle + 1;
		} else {
			$high = $middle - 1;
		}
	}
	return $found;
}

/**
 * Whether one of the sorted ranges contains the address.
 *
 * @param resource $file  Open file.
 * @param int      $start Position of the first range.
 * @param int      $count Number of ranges.
 * @param string   $ip    Address in bytes.
 */
function ip_in_a_range( $file, int $start, int $count, string $ip ): bool {
	$range = last_entry_up_to( $file, $start, $count, 2 * strlen( $ip ), $ip );
	return null !== $range && strcmp( $ip, substr( $range, strlen( $ip ) ) ) <= 0;
}
