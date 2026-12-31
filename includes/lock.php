<?php
/**
 * Protection against long table locks.
 *
 * A backup (mysqldump) or a maintenance task can lock the tables for a long time. MySQL then makes each write wait for up to
 * 24 hours by default, and the page with it. Hence two rules:
 *   - a query of this plugin on its table waits one second at most;
 *   - after the first lock met, nothing is written for one minute.
 * The pause is the date of an empty file, outside the database since the database is what is blocked.
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_touch, WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- WP_Filesystem may ask for FTP credentials and is not loaded on public pages.
// phpcs:disable WordPress.PHP.NoSilencedErrors.Discouraged -- each failure is expected and handled; a warning would hide the site's own last error.

const PAUSE_SECONDS     = 60;
const LOCK_WAIT_TIMEOUT = 1205; // MySQL error ER_LOCK_WAIT_TIMEOUT, for a table as for a row.

/**
 * File whose date marks the start of the pause. Never in the shared temporary directory, where another account could prepare
 * a file or a link. Empty without a local uploads folder; then, as when the folder is not writable, each page waits its second
 * for as long as the lock lasts.
 */
function pause_file(): string {
	return '' === data_dir() ? '' : data_dir() . '/pause';
}

/** Stops every write for one minute. */
function start_pause(): void {
	Request_State::$paused = true;
	if ( '' === data_dir() ) {
		return;
	}
	if ( ! is_dir( data_dir() ) ) {
		@mkdir( data_dir(), 0755, true );
	}
	@touch( pause_file() );
}

/**
 * True when nothing must be written. Once the minute is over, the first request extends the pause before it tries:
 * the others carry on, and it alone waits if the lock is still there.
 *
 * @phpstan-impure
 */
function is_paused(): bool {
	if ( null === Request_State::$paused ) {
		Request_State::$paused = false;
		$file                  = pause_file();
		$date                  = @is_file( $file ) ? @filemtime( $file ) : false;
		if ( false === $date || $date < 10 ) { // Missing, or cancelled by end_pause().
			return false;
		}
		if ( abs( time() - $date ) < PAUSE_SECONDS ) {
			Request_State::$paused = true;
		} else {
			@touch( $file );
			Request_State::$probing = true;
		}
	}
	return Request_State::$paused;
}

/** To be called after a write: if this request was the one trying and met no lock, the pause is over. */
function end_pause(): void {
	if ( Request_State::$probing && ! Request_State::$paused ) {
		$file = pause_file();
		if ( is_file( $file ) && ! @unlink( $file ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- the result is needed.
			@touch( $file, 1 ); // The folder became read-only: a date in 1970 cancels the file.
		}
	}
}

/** True if the last query failed on a lock. wpdb gives the error text only, which depends on the server language. */
function last_query_hit_a_lock(): bool {
	$connection = $GLOBALS['wpdb']->dbh;
	return $connection instanceof \mysqli && LOCK_WAIT_TIMEOUT === mysqli_errno( $connection ); // phpcs:ignore WordPress.DB.RestrictedFunctions.mysql_mysqli_errno -- wpdb only gives the text of the error; SHOW ERRORS gives nothing on servers where max_error_count is 0.
}

/** To be called right after a query: starts the pause if it failed on a lock. */
function pause_if_locked(): void {
	if ( last_query_hit_a_lock() ) {
		start_pause();
	}
}

/**
 * Runs $work with lock waits of one second at most, then gives WordPress its own timeouts back, since the connection is
 * WordPress's own. Returns null without running $work if the timeouts cannot be set.
 *
 * Both SET queries use mysqli: when the server has hung up, wpdb::query() tries to reconnect for up to five seconds
 * and can then end the request with an error page. Here the first SET simply fails. All other queries use wpdb.
 *
 * @param callable $work Function without parameters.
 * @return mixed
 */
function with_short_waits( callable $work ) {
	global $wpdb;
	$connection = $wpdb->dbh;
	// phpcs:ignore WordPress.DB.RestrictedFunctions.mysql_mysqli_query -- see above; constant text.
	if ( ! ( $connection instanceof \mysqli ) || ! @mysqli_query(
		$connection,
		'SET @centobs_table_wait = @@SESSION.lock_wait_timeout, @centobs_row_wait = @@SESSION.innodb_lock_wait_timeout,
		SESSION lock_wait_timeout = 1, SESSION innodb_lock_wait_timeout = 1'
	) ) {
		return null;
	}
	$suppressed = $wpdb->suppress_errors( true );
	try {
		return $work();
	} finally {
		$wpdb->suppress_errors( $suppressed );
		// phpcs:ignore WordPress.DB.RestrictedFunctions.mysql_mysqli_query -- see above; constant text.
		@mysqli_query( $connection, 'SET SESSION lock_wait_timeout = @centobs_table_wait, SESSION innodb_lock_wait_timeout = @centobs_row_wait' );
	}
}

/**
 * Writes an option unless writing is paused. To be called inside with_short_waits().
 *
 * @param string $name  Option name.
 * @param mixed  $value Option value.
 */
function save_option( string $name, $value ): bool {
	if ( is_paused() ) {
		return false;
	}
	$saved = update_option( $name, $value, false );
	pause_if_locked();
	return $saved;
}
