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
	// After a switch to multisite, the table keeps the prefix of the main site.
	foreach ( array_unique( array( $wpdb->prefix, $wpdb->base_prefix ) ) as $prefix ) {
		$wpdb->query( "DROP TABLE IF EXISTS {$prefix}centobs_events" ); // phpcs:ignore WordPress.DB, PluginCheck.Security.DirectDB.UnescapedDBParameter -- the plugin's own table.
	}
	foreach ( array( 'fingerprint', 'stream', 'schema', 'detect_threats', 'last_pull', 'last_state', 'ip_lists', 'ip_lists_enabled', 'purge_pending' ) as $name ) {
		delete_option( "centobs_$name" );
	}
	wp_clear_scheduled_hook( 'centobs_update_ip_lists' );
	wp_clear_scheduled_hook( 'centobs_cleanup' );
	// The two places data_dir() can choose.
	foreach ( array( wp_get_upload_dir()['basedir'], WP_CONTENT_DIR . '/uploads' ) as $uploads ) {
		$folder = $uploads . '/central-observability-connector';
		if ( wp_is_stream( $folder ) || ! is_dir( $folder ) ) {
			continue;
		}
		foreach ( array( 'reputation.bin', 'reputation.bin.tmp', 'ipsum.tmp', 'drop4.tmp', 'drop6.tmp', 'pause', 'index.html', '.htaccess' ) as $name ) {
			if ( is_file( "$folder/$name" ) ) {
				wp_delete_file( "$folder/$name" );
			}
		}
		@rmdir( $folder ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions -- fails silently if someone else put a file there.
	}
} )();
