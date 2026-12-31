<?php
/**
 * Daily download of the public lists of malicious addresses.
 *
 * Off by default. The administrator has to tick a box, because the server then contacts GitHub and Spamhaus, which see its
 * IP address. Visitors' addresses never leave the site.
 *
 * Lists: IPsum (github.com/stamparm/ipsum) and DROP, (c) The Spamhaus Project SLU (www.spamhaus.org/drop).
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions -- files read line by line and replaced by renaming, which WP_Filesystem does not do.
// phpcs:disable WordPress.PHP.NoSilencedErrors.Discouraged -- each result is checked.

const IPSUM_MAX_ENTRIES = 400000; // Beyond, PHP could run out of memory.

/** In the order of the file. "minimum": number of entries below which a list is suspect. "bytes": largest size accepted. */
const IP_LISTS = array(
	'ipsum' => array(
		// phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- a list of addresses read by the server if the administrator turns it on, not a script, style or image.
		'url'     => 'https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt',
		'minimum' => 10000,
		'bytes'   => 7 * MB_IN_BYTES,
	),
	'drop4' => array(
		'url'     => 'https://www.spamhaus.org/drop/drop_v4.json',
		'minimum' => 500,
		'bytes'   => 512 * KB_IN_BYTES,
	),
	'drop6' => array(
		'url'     => 'https://www.spamhaus.org/drop/drop_v6.json',
		'minimum' => 20,
		'bytes'   => 512 * KB_IN_BYTES,
	),
);

/** First download within a minute, then every day at a random time, so that sites do not all ask at once. */
function schedule_ip_lists(): void {
	if ( ! wp_next_scheduled( 'centobs_update_ip_lists' ) ) {
		wp_schedule_event( time() + random_int( HOUR_IN_SECONDS, DAY_IN_SECONDS ), 'daily', 'centobs_update_ip_lists' );
		wp_schedule_single_event( time() + MINUTE_IN_SECONDS, 'centobs_update_ip_lists' );
	}
}

/**
 * Turns the lists on or off. Turning them off deletes them and their status.
 *
 * @param bool $enabled Choice of the administrator.
 */
function set_ip_lists_enabled( bool $enabled ): void {
	update_option( 'centobs_ip_lists_enabled', $enabled ? '1' : '0', true );
	if ( $enabled ) {
		schedule_ip_lists();
		return;
	}
	wp_clear_scheduled_hook( 'centobs_update_ip_lists' );
	delete_option( 'centobs_ip_lists' );
	if ( is_file( ip_lists_file() ) ) {
		wp_delete_file( ip_lists_file() );
	}
}

/**
 * Seconds before the next download: 23 hours, or 1, 3 then 9 hours after one, two or three failures in a row.
 *
 * @param int $failures Failures in a row.
 */
function ip_lists_delay( int $failures ): int {
	return HOUR_IN_SECONDS * ( $failures ? min( 23, 3 ** min( 3, $failures - 1 ) ) : 23 );
}

/** Scheduled task. */
function run_ip_lists_task(): void {
	update_ip_lists();
}

/**
 * Downloads, checks and replaces the lists, once a day at most, a little earlier after a failure.
 * All or nothing: at the slightest doubt, the previous file stays.
 *
 * @param bool $force Ignore the delay.
 * @return string "ok", "disabled", "too_early", "database_busy", or "<list>: <reason>" after a refusal.
 */
function update_ip_lists( bool $force = false ): string {
	if ( ! ip_lists_enabled() ) {
		return 'disabled';
	}
	$status   = (array) get_option( 'centobs_ip_lists', array() );
	$now      = time();
	$tried    = (int) ( $status['tried'] ?? 0 );
	$failures = (int) ( $status['failures'] ?? 0 );
	if ( ! $force && $tried <= $now + CLOCK_TOLERANCE && $now - $tried < ip_lists_delay( $failures ) ) {
		return 'too_early';
	}
	// Counted as a failure in advance: if PHP stops on the way, the delay still applies.
	$status['tried']    = $now;
	$status['failures'] = $failures + 1;
	with_short_waits( fn() => save_option( 'centobs_ip_lists', $status ) );
	if ( is_paused() ) {
		return 'database_busy'; // Without a trace of this attempt, there could be too many downloads.
	}
	try {
		$status = build_ip_lists( $status );
		$result = 'ok';
	} catch ( \DomainException $e ) {
		$result = $e->getMessage();
	} catch ( \Throwable $e ) {
		$result = 'unexpected_error';
	}
	$status['result'] = $result;
	$GLOBALS['wpdb']->check_connection( false ); // MySQL may have hung up during the downloads.
	with_short_waits( fn() => save_option( 'centobs_ip_lists', $status ) );
	if ( 'ok' !== $result ) {
		wp_schedule_single_event( $now + ip_lists_delay( $status['failures'] ), 'centobs_update_ip_lists' );
	}
	return $result;
}

/**
 * Downloads each list and writes the file.
 *
 * @param array<string, mixed> $status Status of the lists.
 * @return array<string, mixed> Updated status.
 * @throws \DomainException If a list is refused.
 */
function build_ip_lists( array $status ): array {
	prepare_data_dir();
	$previous         = ip_lists_are_fresh() ? read_ip_list_parts() : null;
	$status['counts'] = $previous ? ( $status['counts'] ?? array() ) : array();
	$parts            = array();
	foreach ( IP_LISTS as $name => $list ) {
		try {
			$fresh = download_and_parse( $name, $list, $previous ? (string) ( $status['etags'][ $name ] ?? '' ) : '' );
			$count = $fresh ? count( $fresh['entries'] ) : 0;
			if ( $fresh && ( $count < $list['minimum'] || $count < ( $status['counts'][ $name ] ?? 0 ) / 2 ) ) {
				throw new \DomainException( 'too_short' );
			}
		} catch ( \DomainException $e ) {
			throw new \DomainException( esc_html( $name . ': ' . $e->getMessage() ) );
		}
		if ( ! $fresh ) { // Unchanged: the matching part of the previous file is used again.
			$parts[ $name ] = $previous[ $name ] ?? '';
			continue;
		}
		$parts[ $name ]            = implode( '', $fresh['entries'] );
		$status['counts'][ $name ] = $count;
		$status['etags'][ $name ]  = $fresh['etag'];
		if ( 'drop4' === $name ) {
			$status['drop_date'] = (int) ( $fresh['meta']['timestamp'] ?? 0 );
			$status['copyright'] = substr( sanitize_text_field( (string) ( $fresh['meta']['copyright'] ?? '' ) ), 0, 100 );
		}
	}
	write_ip_lists(
		'CENTOBS1' . pack( 'N3', intdiv( strlen( $parts['ipsum'] ), 5 ), intdiv( strlen( $parts['drop4'] ), 8 ), intdiv( strlen( $parts['drop6'] ), 32 ) )
		. implode( '', $parts )
	);
	$status['updated']  = time();
	$status['failures'] = 0;
	return $status;
}

/**
 * One list, sorted, or null if it has not changed since $etag.
 *
 * @param string                                       $name Key of IP_LISTS.
 * @param array{url: string, minimum: int, bytes: int} $source Entry of IP_LISTS.
 * @param string                                       $etag Label of the version already held, or empty.
 * @return array{entries: string[], etag: string, meta: array<string, mixed>}|null
 */
function download_and_parse( string $name, array $source, string $etag ): ?array {
	$file = data_dir() . "/$name.tmp";
	try {
		$etag = download_list( $source, $file, $etag );
		if ( null === $etag ) {
			return null;
		}
		$meta = array();
		if ( 'ipsum' === $name ) {
			$entries = parse_ipsum( $file );
			sort( $entries, SORT_STRING );
		} else {
			$parsed  = 'drop4' === $name ? parse_drop( $file, 4, 8 ) : parse_drop( $file, 16, 16 );
			$entries = merge_ranges( $parsed['ranges'], 'drop4' === $name ? 4 : 16 );
			$meta    = $parsed['meta'];
		}
		return array(
			'entries' => $entries,
			'etag'    => $etag,
			'meta'    => $meta,
		);
	} finally {
		if ( is_file( $file ) ) {
			wp_delete_file( $file );
		}
	}
}

/**
 * The three parts of the file in use, or null if it is damaged.
 *
 * @return array<string, string>|null
 */
function read_ip_list_parts(): ?array {
	$file = @fopen( ip_lists_file(), 'rb' );
	if ( ! $file ) {
		return null;
	}
	$count = read_ip_lists_header( $file );
	$rest  = $count ? (string) stream_get_contents( $file ) : '';
	fclose( $file );
	return $count ? array(
		'ipsum' => substr( $rest, 0, 5 * $count['a'] ),
		'drop4' => substr( $rest, 5 * $count['a'], 8 * $count['b'] ),
		'drop6' => substr( $rest, 5 * $count['a'] + 8 * $count['b'] ),
	) : null;
}

/**
 * Writes a list to a file, without following any redirect.
 *
 * @param array  $source Entry of IP_LISTS.
 * @param string $file   Where to write it.
 * @param string $etag   Label of the version already held, or empty.
 * @phpstan-param array{url: string, bytes: int, ...} $source
 * @return string|null Label of this version (empty if the source gives none), or null if it has not changed.
 * @throws \DomainException If the download fails or is too large.
 */
function download_list( array $source, string $file, string $etag ): ?string {
	$response = wp_safe_remote_get(
		$source['url'],
		array(
			'timeout'             => 20,
			'redirection'         => 0,
			'stream'              => true,
			'filename'            => $file,
			'limit_response_size' => $source['bytes'] + 1, // One byte too many gives away a list that was cut.
			'user-agent'          => 'central-observability-connector', // WordPress's own contains the site address.
			'headers'             => '' === $etag ? array() : array( 'If-None-Match' => $etag ),
		)
	);
	$code     = is_wp_error( $response ) ? 0 : (int) wp_remote_retrieve_response_code( $response );
	if ( 304 === $code && '' !== $etag ) {
		return null;
	}
	clearstatcache();
	if ( 200 !== $code || ! is_file( $file ) ) {
		throw new \DomainException( 'download_failed' );
	}
	if ( filesize( $file ) > $source['bytes'] ) {
		throw new \DomainException( 'too_large' );
	}
	$received = wp_remote_retrieve_header( $response, 'etag' );
	return is_string( $received ) && preg_match( '~^(?:W/)?"[\x21\x23-\x7e]{1,200}"$~D', $received ) ? $received : '';
}

/**
 * Reads line by line, never holding the whole file. A huge line is cut, hence refused afterwards.
 *
 * @param string $path File to read.
 * @return \Generator<int, string>
 * @throws \DomainException If the file cannot be opened.
 */
function lines_of_file( string $path ): \Generator {
	$file = @fopen( $path, 'rb' );
	if ( ! $file ) {
		throw new \DomainException( 'download_failed' );
	}
	try {
		$line = fgets( $file, 1024 );
		while ( false !== $line ) {
			yield rtrim( $line, "\r\n" );
			$line = fgets( $file, 1024 );
		}
	} finally {
		fclose( $file );
	}
}

/**
 * One line per address: the address, a tab, the number of lists that mention it.
 *
 * @param string $file File to read.
 * @return string[] Entries of 5 bytes.
 * @throws \DomainException If the content is not the expected one.
 */
function parse_ipsum( string $file ): array {
	$entries = array();
	$invalid = 0;
	foreach ( lines_of_file( $file ) as $line ) {
		if ( '' === $line || '#' === $line[0] ) {
			continue;
		}
		$parts = explode( "\t", $line );
		if ( 2 === count( $parts ) && ctype_digit( $parts[1] ) && $parts[1] > 0
			&& filter_var( $parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			$entries[] = (string) inet_pton( $parts[0] ) . chr( min( 255, (int) $parts[1] ) );
		} else {
			++$invalid;
		}
		if ( count( $entries ) > IPSUM_MAX_ENTRIES || $invalid > IPSUM_MAX_ENTRIES ) {
			throw new \DomainException( 'too_large' );
		}
	}
	if ( $invalid > count( $entries ) / 20 ) {
		throw new \DomainException( 'unexpected_content' );
	}
	return $entries;
}

/**
 * One JSON line per range; the "metadata" line gives the expected number, the date and the copyright.
 *
 * @param string $file       File to read.
 * @param int    $bytes      Size of an address: 4 or 16.
 * @param int    $min_prefix Shortest prefix accepted.
 * @return array{ranges: string[], meta: array<string, mixed>}
 * @throws \DomainException If the content is not the expected one.
 */
function parse_drop( string $file, int $bytes, int $min_prefix ): array {
	$ranges = array();
	$meta   = null;
	foreach ( lines_of_file( $file ) as $line ) {
		$data = json_decode( $line, true );
		if ( is_array( $data ) && 'metadata' === ( $data['type'] ?? '' ) ) {
			$meta = $data;
			continue;
		}
		$range = cidr_to_range( is_array( $data ) && is_string( $data['cidr'] ?? null ) ? $data['cidr'] : '', $bytes, $min_prefix );
		if ( null === $range ) {
			throw new \DomainException( 'unexpected_content' );
		}
		$ranges[] = $range;
	}
	if ( ! $meta || ( $meta['records'] ?? null ) !== count( $ranges ) ) {
		throw new \DomainException( 'incomplete' );
	}
	return array(
		'ranges' => $ranges,
		'meta'   => $meta,
	);
}

/**
 * First and last address of "192.0.2.0/24", one after the other, or null if the text is not a public range.
 *
 * @param string $cidr       Range.
 * @param int    $bytes      Size of an address: 4 or 16.
 * @param int    $min_prefix Shortest prefix accepted.
 */
function cidr_to_range( string $cidr, int $bytes, int $min_prefix ): ?string {
	$parts  = explode( '/', $cidr );
	$ip     = filter_var( $parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ? (string) inet_pton( $parts[0] ) : '';
	$prefix = $parts[1] ?? '';
	if ( strlen( $ip ) !== $bytes || ! ctype_digit( $prefix ) || (int) $prefix < $min_prefix || (int) $prefix > 8 * $bytes ) {
		return null;
	}
	$prefix = (int) $prefix;
	$mask   = str_repeat( "\xff", intdiv( $prefix, 8 ) ) . ( $prefix % 8 ? chr( 256 - ( 1 << ( 8 - $prefix % 8 ) ) ) : '' );
	$mask   = str_pad( $mask, $bytes, "\0" );
	return ( $ip & $mask ) . ( $ip | ~$mask );
}

/**
 * Sorts ranges and merges those that overlap: the search by bisection depends on it.
 *
 * @param string[] $ranges Ranges, start and end one after the other.
 * @param int      $bytes  Size of an address.
 * @return string[]
 */
function merge_ranges( array $ranges, int $bytes ): array {
	sort( $ranges, SORT_STRING );
	$merged = array();
	foreach ( $ranges as $range ) {
		$i = count( $merged ) - 1;
		if ( $i >= 0 && strcmp( substr( $range, 0, $bytes ), substr( $merged[ $i ], $bytes ) ) <= 0 ) {
			$end          = strcmp( substr( $merged[ $i ], $bytes ), substr( $range, $bytes ) ) >= 0 ? substr( $merged[ $i ], $bytes ) : substr( $range, $bytes );
			$merged[ $i ] = substr( $merged[ $i ], 0, $bytes ) . $end;
		} else {
			$merged[] = $range;
		}
	}
	return $merged;
}

/**
 * Creates the folder, closed to visitors where Apache applies .htaccess files.
 *
 * @throws \DomainException If the folder is not writable.
 */
function prepare_data_dir(): void {
	$folder = data_dir();
	wp_mkdir_p( $folder );
	foreach ( array(
		'.htaccess'  => "Require all denied\n",
		'index.html' => '',
	) as $name => $text ) {
		if ( ! is_file( "$folder/$name" ) ) {
			@file_put_contents( "$folder/$name", $text );
		}
	}
	if ( ! wp_is_writable( $folder ) ) {
		throw new \DomainException( 'folder_not_writable' );
	}
}

/**
 * Writes next to the file, then renames: a page being served reads the old file or the new one, never a mix.
 *
 * @param string $content Whole file.
 * @throws \DomainException If the file cannot be written.
 */
function write_ip_lists( string $content ): void {
	$temporary = ip_lists_file() . '.tmp';
	if ( @file_put_contents( $temporary, $content, LOCK_EX ) !== strlen( $content ) || ! @rename( $temporary, ip_lists_file() ) ) {
		wp_delete_file( $temporary );
		throw new \DomainException( 'folder_not_writable' );
	}
	clearstatcache();
}
