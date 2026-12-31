<?php
/**
 * Daily download of the public list of malicious addresses, IPsum (github.com/stamparm/ipsum).
 *
 * Off by default. The administrator has to tick a box, because the server then contacts GitHub, which sees its IP address.
 * Visitors' addresses never leave the site.
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- a file read line by line, which WP_Filesystem does not do.
// phpcs:disable WordPress.PHP.NoSilencedErrors.Discouraged -- each result is checked.

// phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- a list of addresses read by the server if the administrator turns it on, not a script, style or image.
const IPSUM_URL         = 'https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt';
const IPSUM_MAX_BYTES   = 7 * MB_IN_BYTES;
const IPSUM_MIN_ENTRIES = 10000; // Below, the list is suspect.
const IPSUM_MAX_ENTRIES = 400000; // Beyond, PHP could run out of memory.

/** First download within a minute, then every day at a random time, so that sites do not all ask at once. */
function schedule_ip_list(): void {
	if ( ! wp_next_scheduled( 'centobs_update_ip_list' ) ) {
		wp_schedule_event( time() + random_int( HOUR_IN_SECONDS, DAY_IN_SECONDS ), 'daily', 'centobs_update_ip_list' );
		wp_schedule_single_event( time() + MINUTE_IN_SECONDS, 'centobs_update_ip_list' );
	}
}

/**
 * Turns the list on or off. Turning it off deletes it and its status.
 *
 * @param bool $enabled Choice of the administrator.
 */
function set_ip_list_enabled( bool $enabled ): void {
	update_option( 'centobs_ip_list_enabled', $enabled ? '1' : '0', true );
	if ( $enabled ) {
		add_option( 'centobs_ip_list_file', bin2hex( random_bytes( 16 ) ), '', true );
		schedule_ip_list();
		return;
	}
	wp_clear_scheduled_hook( 'centobs_update_ip_list' );
	delete_option( 'centobs_ip_list' );
	delete_option( 'centobs_ip_list_file' );
	foreach ( '' !== data_dir() && is_dir( data_dir() ) ? (array) scandir( data_dir() ) : array() as $name ) {
		if ( str_starts_with( (string) $name, 'reputation-' ) ) {
			wp_delete_file( data_dir() . "/$name" );
		}
	}
}

/**
 * Seconds before the next download: 23 hours, or 1, 3 then 9 hours after one, two or three failures in a row.
 *
 * @param int $failures Failures in a row.
 */
function ip_list_delay( int $failures ): int {
	return HOUR_IN_SECONDS * ( $failures ? min( 23, 3 ** min( 3, $failures - 1 ) ) : 23 );
}

/** Scheduled task. */
function run_ip_list_task(): void {
	update_ip_list();
}

/**
 * Downloads, checks and replaces the list, once a day at most, a little earlier after a failure.
 * At the slightest doubt, the previous file stays.
 *
 * @param bool $force Ignore the delay.
 * @return string "ok", "disabled", "too_early", "database_busy", or the reason of a refusal, such as "too_short".
 */
function update_ip_list( bool $force = false ): string {
	if ( ! ip_list_enabled() ) {
		return 'disabled';
	}
	$status   = (array) get_option( 'centobs_ip_list', array() );
	$now      = time();
	$tried    = (int) ( $status['tried'] ?? 0 );
	$failures = (int) ( $status['failures'] ?? 0 );
	if ( ! $force && $tried <= $now + CLOCK_TOLERANCE && $now - $tried < ip_list_delay( $failures ) ) {
		return 'too_early';
	}
	// Counted as a failure in advance: if PHP stops on the way, the delay still applies.
	$status['tried']    = $now;
	$status['failures'] = $failures + 1;
	with_short_waits( fn() => save_option( 'centobs_ip_list', $status ) );
	if ( is_paused() ) {
		return 'database_busy'; // Without a trace of this attempt, there could be too many downloads.
	}
	try {
		$status = build_ip_list( $status );
		$result = 'ok';
	} catch ( \DomainException $e ) {
		$result = $e->getMessage();
	} catch ( \Throwable $e ) {
		$result = 'unexpected_error';
	}
	if ( 'disabled' === $result ) {
		return $result;
	}
	$status['result'] = $result;
	$GLOBALS['wpdb']->check_connection( false ); // MySQL may have hung up during the download.
	with_short_waits( fn() => save_option( 'centobs_ip_list', $status ) );
	if ( 'ok' !== $result ) {
		wp_schedule_single_event( $now + ip_list_delay( $status['failures'] ), 'centobs_update_ip_list' );
	}
	return $result;
}

/**
 * Downloads the list and writes the file.
 *
 * @param array<string, mixed> $status Status of the list.
 * @return array<string, mixed> Updated status.
 * @throws \DomainException If the list is refused.
 */
function build_ip_list( array $status ): array {
	prepare_data_dir();
	$usable   = ip_list_is_usable();
	$download = ip_list_file() . '.download';
	try {
		$etag = download_list( IPSUM_URL, IPSUM_MAX_BYTES, $download, $usable ? (string) ( $status['etag'] ?? '' ) : '' );
		if ( null === $etag ) { // Unchanged: the file in use counts as new.
			check_list_is_still_wanted();
			if ( ! touch( ip_list_file() ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_touch -- WP_Filesystem is not loaded by scheduled tasks.
				throw new \DomainException( 'folder_not_writable' );
			}
			clearstatcache();
		} else {
			$entries = parse_ipsum( $download );
			$count   = count( $entries );
			if ( $count < IPSUM_MIN_ENTRIES || ( $usable && $count < ( $status['count'] ?? 0 ) / 2 ) ) {
				throw new \DomainException( 'too_short' );
			}
			sort( $entries, SORT_STRING );
			check_list_is_still_wanted();
			write_ip_list( 'CENTOBS1' . pack( 'N', $count ) . implode( '', $entries ) );
			$status['count'] = $count;
			$status['etag']  = $etag;
		}
	} finally {
		if ( is_file( $download ) ) {
			wp_delete_file( $download );
		}
	}
	$status['updated']  = time();
	$status['failures'] = 0;
	return $status;
}

/**
 * Stops if the box was unticked during the download. Reads the database: the options in memory date from before.
 *
 * @throws \DomainException If the list is not wanted any more.
 */
function check_list_is_still_wanted(): void {
	global $wpdb;
	$wpdb->check_connection( false ); // MySQL may have hung up during the download.
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery -- see above.
	$name = $wpdb->get_var( $wpdb->prepare( 'SELECT option_value FROM %i WHERE option_name = %s', $wpdb->options, 'centobs_ip_list_file' ) );
	if ( get_option( 'centobs_ip_list_file' ) !== $name ) {
		throw new \DomainException( 'disabled' );
	}
}

/** Whether the file in use is recent and undamaged. */
function ip_list_is_usable(): bool {
	$file = ip_list_is_fresh() ? @fopen( ip_list_file(), 'rb' ) : false;
	if ( ! $file ) {
		return false;
	}
	$count = read_ip_list_header( $file );
	fclose( $file );
	return null !== $count;
}

/**
 * Writes a list to a file, without following any redirect.
 *
 * @param string $url   Address of the list.
 * @param int    $bytes Largest size accepted.
 * @param string $file  Where to write it.
 * @param string $etag  Label of the version already held, or empty.
 * @return string|null Label of this version (empty if the source gives none), or null if it has not changed.
 * @throws \DomainException If the download fails or is too large.
 */
function download_list( string $url, int $bytes, string $file, string $etag ): ?string {
	$response = wp_safe_remote_get(
		$url,
		array(
			'timeout'             => 20,
			'redirection'         => 0,
			'stream'              => true,
			'filename'            => $file,
			'limit_response_size' => $bytes + 1, // One byte too many gives away a list that was cut.
			'user-agent'          => 'central-observability-connector', // WordPress's own contains the site address.
			// Without curl, WordPress would save a compressed answer as it is.
			'headers'             => array( 'Accept-Encoding' => 'identity' ) + ( '' === $etag ? array() : array( 'If-None-Match' => $etag ) ),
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
	if ( filesize( $file ) > $bytes ) {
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
 * One line per address: the address, a tab, the number of blocklists that mention it.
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
 * Creates the folder, closed to visitors where Apache applies .htaccess files.
 *
 * @throws \DomainException If there is no folder, or if it is not writable.
 */
function prepare_data_dir(): void {
	if ( '' === ip_list_file() ) {
		throw new \DomainException( 'folder_not_writable' );
	}
	$folder = data_dir();
	wp_mkdir_p( $folder );
	foreach ( array(
		'.htaccess'  => "Require all denied\n",
		'index.html' => '',
	) as $name => $text ) {
		if ( ! is_file( "$folder/$name" ) ) {
			@file_put_contents( "$folder/$name", $text ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- WP_Filesystem is not loaded by scheduled tasks.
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
function write_ip_list( string $content ): void {
	$temporary = ip_list_file() . '.tmp';
	// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, WordPress.WP.AlternativeFunctions.rename_rename -- WP_Filesystem copies instead of renaming, and is not loaded by scheduled tasks.
	if ( @file_put_contents( $temporary, $content, LOCK_EX ) !== strlen( $content ) || ! @rename( $temporary, ip_list_file() ) ) {
		wp_delete_file( $temporary );
		throw new \DomainException( 'folder_not_writable' );
	}
	clearstatcache();
}
