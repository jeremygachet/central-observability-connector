<?php
/**
 * Deletes the table, the options, the scheduled tasks and the files when the plugin is deleted.
 *
 * @package CentralObservabilityConnector
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

// Inside an anonymous function, to leave no global variable behind.
( static function (): void {
	global $wpdb;
	// phpcs:disable WordPress.DB.DirectDatabaseQuery -- the plugin's own table.
	$suppressed = $wpdb->suppress_errors( true );
	$wpdb->query( 'SET SESSION lock_wait_timeout = 1, SESSION innodb_lock_wait_timeout = 1' ); // A backup can lock tables for hours.
	// After a switch to multisite, the table keeps the prefix of the main site.
	foreach ( array_unique( array( $wpdb->prefix, $wpdb->base_prefix ) ) as $prefix ) {
		$table = $prefix . 'centobs_events';
		if ( null === $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) ) ) {
			continue;
		}
		// Some hosts do not grant the DROP privilege: the table then stays, but empty.
		if ( false === $wpdb->query( $wpdb->prepare( 'DROP TABLE %i', $table ) )
			&& false === $wpdb->query( $wpdb->prepare( 'DELETE FROM %i', $table ) ) ) {
			// Stops WordPress before it deletes the plugin, which could no longer remove its table.
			// phpcs:ignore WordPress.DB.RestrictedFunctions.mysql_mysqli_errno -- as in includes/lock.php, which is not loaded here.
			$locked = $wpdb->dbh instanceof mysqli && 1205 === mysqli_errno( $wpdb->dbh );
			wp_die(
				$locked
					? esc_html__( 'The table of Central Observability Connector is locked, probably by a backup. Nothing was deleted: try again later.', 'central-observability-connector' )
					: esc_html__( 'The table of Central Observability Connector could not be emptied. Nothing was deleted.', 'central-observability-connector' )
			);
		}
	}
	$wpdb->query( 'SET SESSION lock_wait_timeout = DEFAULT, SESSION innodb_lock_wait_timeout = DEFAULT' );
	$wpdb->suppress_errors( $suppressed );
	// phpcs:enable WordPress.DB.DirectDatabaseQuery
	foreach ( array( 'fingerprint', 'stream', 'schema', 'detect_threats', 'last_pull', 'last_state', 'ip_list', 'ip_list_enabled', 'ip_list_file', 'purge_pending', 'php_warnings', 'error_messages', 'admin_logins' ) as $name ) {
		delete_option( "centobs_$name" );
	}
	wp_clear_scheduled_hook( 'centobs_update_ip_list' );
	wp_clear_scheduled_hook( 'centobs_cleanup' );
	$folder = wp_get_upload_dir()['basedir'] . '/central-observability-connector';
	if ( wp_is_stream( $folder ) || ! is_dir( $folder ) ) {
		return;
	}
	foreach ( (array) scandir( $folder ) as $name ) {
		if ( preg_match( '/^(?:reputation-[0-9a-f]{32}\.bin(?:\.tmp|\.download)?|pause|index\.html|\.htaccess)$/D', (string) $name ) ) {
			wp_delete_file( "$folder/$name" );
		}
	}
	@rmdir( $folder ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- fails silently if someone else put a file there.
} )();
