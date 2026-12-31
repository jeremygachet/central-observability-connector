<?php
/**
 * The buffer table (creation, writing, cleanup) and the plugin's folder.
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own table, which a cache would make wrong.

const HIGHEST_MAX_ROWS = 200000; // Beyond, counting the rows would slow down some visits.
const MAX_ROW_BYTES    = 3500; // Collectors discard a line above 4,096 bytes, and the pull adds the event number.

/** Name of the buffer table. */
function table(): string {
	return $GLOBALS['wpdb']->prefix . 'centobs_events';
}

/** Current time in milliseconds. */
function now_ms(): int {
	return (int) ( microtime( true ) * 1000 );
}

/**
 * Whether a table exists. Not blocked by a lock. Some servers keep table names in lower case, whatever the case of the prefix.
 *
 * @param string $table Table name.
 */
function table_exists( string $table ): bool {
	global $wpdb;
	return 0 === strcasecmp( $table, (string) $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) ) );
}

/** Whether the table has all its columns. */
function table_is_sound(): bool {
	global $wpdb;
	$suppressed = $wpdb->suppress_errors( true );
	$result     = $wpdb->query( $wpdb->prepare( 'SELECT id, ts_ms, data, failed_logins FROM %i LIMIT 0', table() ) );
	$wpdb->suppress_errors( $suppressed );
	return false !== $result;
}

/**
 * Folder of the plugin, inside uploads: the IP list file and the pause marker. Empty if another plugin moved uploads to remote
 * storage, which every page would then have to read: the site does without the list and the pause.
 */
function data_dir(): string {
	static $folder = null;
	if ( null === $folder ) {
		$uploads = (string) wp_get_upload_dir()['basedir'];
		$folder  = wp_is_stream( $uploads ) ? '' : $uploads . '/central-observability-connector';
	}
	return $folder;
}

/** Creates the table, or adds what is missing. */
function create_table(): void {
	global $wpdb;
	require_once ABSPATH . 'wp-admin/includes/upgrade.php';
	dbDelta(
		'CREATE TABLE ' . table() . ' (
		id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
		ts_ms bigint(20) unsigned NOT NULL,
		data text NOT NULL,
		failed_logins smallint(5) unsigned NOT NULL DEFAULT 0,
		PRIMARY KEY  (id),
		KEY ts_ms (ts_ms)
		) ' . $wpdb->get_charset_collate()
	);
}

/** Deletes every row and gives the numbering a new name, as it may restart from zero. To be called inside with_short_waits(). */
function empty_buffer(): bool {
	global $wpdb;
	if ( ! table_exists( table() ) ) {
		return true;
	}
	if ( false === $wpdb->query( $wpdb->prepare( 'TRUNCATE TABLE %i', table() ) ) ) {
		// TRUNCATE needs the DROP privilege, which some hosts do not grant.
		if ( last_query_hit_a_lock() || false === $wpdb->query( $wpdb->prepare( 'DELETE FROM %i', table() ) ) ) {
			return false;
		}
	}
	new_stream();
	return true;
}

/**
 * Deletes the rows older than $before_ms when the plugin is stopped, and with_short_waits() therefore not usable.
 * After a switch to multisite, the table keeps the prefix of the main site.
 *
 * @param int $before_ms Date in milliseconds.
 * @return bool False if a table could not be cleaned.
 */
function empty_tables_without_guard( int $before_ms ): bool {
	global $wpdb;
	$suppressed = $wpdb->suppress_errors( true );
	$wpdb->query( 'SET SESSION lock_wait_timeout = 1, SESSION innodb_lock_wait_timeout = 1' );
	$done = true;
	foreach ( array_unique( array( $wpdb->prefix, $wpdb->base_prefix ) ) as $prefix ) {
		$table = $prefix . 'centobs_events';
		if ( table_exists( $table ) ) {
			$done = false !== $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE ts_ms < %d', $table, $before_ms ) ) && $done;
		}
	}
	$wpdb->query( 'SET SESSION lock_wait_timeout = DEFAULT, SESSION innodb_lock_wait_timeout = DEFAULT' );
	$wpdb->suppress_errors( $suppressed );
	return $done;
}

/**
 * Names the current series of numbers. The name changes when numbering restarts (new installation, restored backup),
 * which tells the collector to read everything again. Empty if it could not be saved.
 * What an existing table already lost belongs to the previous series: it is not to be counted as lost again.
 */
function new_stream(): string {
	$stream = bin2hex( random_bytes( 8 ) );
	if ( ! update_option( 'centobs_stream', $stream, false ) ) {
		return '';
	}
	$deleted = last_deleted_id();
	if ( $deleted > 0 ) {
		update_option( 'centobs_last_pull', array( 'counted' => $deleted ) + pull_status( $stream ), false );
	}
	return $stream;
}

/**
 * One event as text, ASCII only, which spares wpdb a query about the character set. An event that is too large loses the end
 * of its stack, then its messages, the one of the fatal error last. Empty if it cannot be written as JSON.
 *
 * @param array<string, mixed> $event Event to store.
 */
function encode_event( array $event ): string {
	$json = (string) wp_json_encode( $event, JSON_UNESCAPED_SLASHES );
	$size = strlen( $json );
	while ( $size > MAX_ROW_BYTES ) {
		if ( count( $event['fatal_stack'] ?? array() ) > 1 ) {
			array_pop( $event['fatal_stack'] );
		} else {
			$messages = array_intersect( array( 'mail_message', 'warning_message', 'fatal_message' ), array_keys( $event ) );
			if ( ! $messages ) {
				break; // Every other field is short.
			}
			unset( $event[ reset( $messages ) ] );
		}
		$json = (string) wp_json_encode( $event, JSON_UNESCAPED_SLASHES );
		$size = strlen( $json );
	}
	return $json;
}

/**
 * Adds one or more rows in a single write; failed logins are counted on the first one.
 * To be called inside with_short_waits(), which has just checked the connection.
 *
 * @param array<int, array<string, mixed>> $events        Events to store.
 * @param int                              $ts_ms         Date in milliseconds.
 * @param int                              $failed_logins Failed logins of this request.
 * @return int Number of the first row, or 0 on failure.
 */
function insert_events( array $events, int $ts_ms, int $failed_logins = 0 ): int {
	global $wpdb;
	$values = array();
	foreach ( $events as $event ) {
		$json = encode_event( $event );
		if ( '' === $json ) {
			return 0;
		}
		array_push( $values, $ts_ms, $json, $values ? 0 : min( 65535, $failed_logins ) );
	}
	$rows = implode( ', ', array_fill( 0, count( $events ), '(%d, %s, %d)' ) );
	// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- $rows only holds placeholders, one group per event.
	if ( ! $wpdb->query( $wpdb->prepare( "INSERT INTO %i (ts_ms, data, failed_logins) VALUES $rows", array( table(), ...$values ) ) ) ) {
		pause_if_locked();
		return 0;
	}
	return (int) $wpdb->insert_id;
}

/** Number of rows to keep. An absurd value (zero, negative, text) would delete everything: it is ignored. */
function max_rows(): int {
	$wanted = defined( 'CENTOBS_MAX_ROWS' ) ? constant( 'CENTOBS_MAX_ROWS' ) : null;
	$wanted = is_int( $wanted ) || is_string( $wanted ) ? filter_var( $wanted, FILTER_VALIDATE_INT ) : false;
	return false === $wanted || $wanted < 1 ? DEFAULT_MAX_ROWS : min( $wanted, HIGHEST_MAX_ROWS );
}

/** Cleans up after one write in a hundred, at random: row numbers cannot be used, some servers count in steps of 2 or more. */
function clean_up_sometimes(): void {
	if ( 1 === random_int( 1, 100 ) ) {
		clean_up( 2 );
	}
}

/** Date in milliseconds before which rows are too old. */
function oldest_kept_ms(): int {
	return now_ms() - RETENTION_DAYS * DAY_IN_SECONDS * 1000;
}

/** Daily task, for sites without visits or pulls. */
function run_cleanup_task(): void {
	if ( ! is_paused() ) {
		with_short_waits( fn() => clean_up( 1000 ) );
	}
}

/** The same task while the plugin is stopped by an incompatibility. */
function clean_up_while_stopped(): void {
	empty_tables_without_guard( oldest_kept_ms() );
}

/**
 * Newest row in excess of the ceiling, or 0. Rows are counted, as numbers have gaps, but only when the numbers show
 * that the ceiling may be exceeded.
 *
 * @param int $first Lowest number.
 * @param int $last  Highest number.
 */
function newest_row_in_excess( int $first, int $last ): int {
	global $wpdb;
	if ( $last - $first < max_rows() ) {
		return 0;
	}
	$excess = (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', table() ) ) - max_rows();
	return $excess > 0 ? (int) $wpdb->get_var( $wpdb->prepare( 'SELECT id FROM %i ORDER BY id LIMIT 1 OFFSET %d', table(), $excess - 1 ) ) : 0;
}

/**
 * Deletes, in small batches, what is older than the retention or above the ceiling. The very last row always stays, so that
 * numbering never restarts from zero. To be called inside with_short_waits(); stops at the first lock.
 *
 * @param int $batches Highest number of batches of 1,000 rows.
 */
function clean_up( int $batches ): void {
	global $wpdb;
	$table = table();
	$range = $wpdb->get_row( $wpdb->prepare( 'SELECT MIN(id) AS low, MAX(id) AS high FROM %i', $table ) );
	if ( ! $range || null === $range->high ) { // Empty, missing or locked.
		pause_if_locked();
		return;
	}
	$last    = (int) $range->high;
	$excess  = newest_row_in_excess( (int) $range->low, $last );
	$old     = oldest_kept_ms();
	$future  = now_ms() + HOUR_IN_SECONDS * 1000; // Written while the clock was ahead: these rows would never get old.
	$queries = array(
		$wpdb->prepare( 'DELETE FROM %i WHERE (ts_ms < %d OR ts_ms > %d) AND id < %d LIMIT 1000', $table, $old, $future, $last ),
		$wpdb->prepare( 'DELETE FROM %i WHERE id <= %d AND id < %d LIMIT 1000', $table, $excess, $last ),
	);
	for ( $i = 0; $i < $batches; $i++ ) {
		$deleted = 0;
		foreach ( $queries as $query ) {
			$rows = $wpdb->query( $query ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- prepared just above.
			if ( false === $rows ) {
				pause_if_locked();
				return;
			}
			$deleted += (int) $rows;
		}
		if ( ! $deleted ) {
			break;
		}
	}
}
