<?php
/**
 * Activation, updates, deactivation, and refusal of sites where the plugin cannot work.
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

const DEACTIVATION_ATTEMPTS = 5; // Each one waits one second at most for a lock.

// What can say something about people, or surrounds the whole site: off until an administrator ticks the box. Names without "centobs_".
const EXTRA_OPTIONS = array( 'php_warnings', 'error_messages', 'admin_logins' );

/**
 * Tells why the plugin cannot run, as a short code.
 *
 * The plugin sets lock timeouts on the mysqli connection opened by WordPress. SQLite has no such timeouts, and a wpdb
 * replacement that spreads queries over several servers would apply them to the wrong one.
 * QM_DB, from Query Monitor, only watches queries: it is accepted.
 *
 * @param bool  $multisite     Whether the site is a multisite.
 * @param int   $integer_bytes Size of a PHP integer.
 * @param mixed $database      The $wpdb object.
 */
function incompatibility_reason( bool $multisite, int $integer_bytes, $database ): ?string {
	if ( $multisite ) {
		return 'multisite';
	}
	if ( $integer_bytes < 8 ) {
		return '32bit';
	}
	if ( ! is_object( $database ) || ! in_array( get_class( $database ), array( 'wpdb', 'QM_DB' ), true ) ) {
		return 'custom_database_class';
	}
	return $database->dbh instanceof \mysqli ? null : 'not_mysql';
}

/** Reason for the current site, or null if the plugin can run. */
function incompatibility(): ?string {
	return incompatibility_reason( is_multisite(), PHP_INT_SIZE, $GLOBALS['wpdb'] ?? null );
}

/**
 * Sentence for the administrator. Not to be called before "init": it is translated.
 *
 * @param string $reason Code from incompatibility_reason().
 */
function incompatibility_text( string $reason ): string {
	switch ( $reason ) {
		case 'multisite':
			return __( 'Multisite is not supported.', 'central-observability-connector' );
		case '32bit':
			return __( 'A 64-bit version of PHP is required.', 'central-observability-connector' );
		case 'custom_database_class':
			return __( 'Another plugin or the wp-content/db.php file replaces the usual database access.', 'central-observability-connector' );
		default:
			return __( 'A MySQL or MariaDB database opened with mysqli is required.', 'central-observability-connector' );
	}
}

/** Shown on the dashboard and the plugin list only, for as long as the plugin is stopped. */
function show_stopped_notice(): void {
	$reason = incompatibility();
	$screen = get_current_screen();
	if ( null === $reason || ! current_user_can( 'activate_plugins' ) || ! $screen || ! in_array( $screen->id, array( 'dashboard', 'plugins' ), true ) ) {
		return;
	}
	printf(
		'<div class="notice notice-error"><p>%s %s %s</p></div>',
		esc_html__( 'Central Observability Connector is stopped and records nothing.', 'central-observability-connector' ),
		esc_html( incompatibility_text( $reason ) ),
		esc_html__( 'Undo that change, or deactivate the plugin.', 'central-observability-connector' )
	);
}

/** Since WordPress 6.8, the "Domain Path" header is enough. */
function load_translations(): void {
	if ( version_compare( get_bloginfo( 'version' ), '6.8', '<' ) ) {
		// phpcs:ignore PluginCheck.CodeAnalysis.DiscouragedFunctions.load_plugin_textdomainFound -- needed for the bundled translation on 6.5 to 6.7.
		load_plugin_textdomain( 'central-observability-connector', false, dirname( plugin_basename( __DIR__ ) ) . '/languages' );
	}
}

/** Refuses with an explanation, or creates what is missing. */
function activate(): void {
	$reason = incompatibility();
	if ( null !== $reason ) {
		wp_die(
			esc_html( __( 'Central Observability Connector cannot be activated here.', 'central-observability-connector' ) . ' ' . incompatibility_text( $reason ) ),
			'',
			array( 'back_link' => true )
		);
	}
	with_short_waits( __NAMESPACE__ . '\\install_schema' ); // If it fails, check_schema() tries again at the next request.
}

/**
 * A deactivated plugin can no longer delete old rows, so the table is emptied now. Settings stay until the plugin is
 * deleted. If a lock outlasts every attempt, the administrator is told and the table is emptied at the next activation:
 * without centobs_schema, check_schema() tries again until it works.
 */
function deactivate(): void {
	Request_State::$stopped = true;
	wp_clear_scheduled_hook( 'centobs_update_ip_list' );
	wp_clear_scheduled_hook( 'centobs_cleanup' );
	if ( null !== incompatibility() ) {
		$emptied = empty_tables_without_guard( PHP_INT_MAX );
	} else {
		$emptied = false;
		for ( $i = 0; $i < DEACTIVATION_ATTEMPTS && ! $emptied; $i++ ) {
			$emptied = (bool) with_short_waits( __NAMESPACE__ . '\\empty_buffer' );
		}
		with_short_waits( fn() => update_option( 'centobs_purge_pending', $emptied ? '0' : '1', false ) );
		if ( ! $emptied ) {
			delete_option( 'centobs_schema' );
		}
	}
	if ( ! $emptied ) {
		warn_about_remaining_rows();
	}
}

/**
 * The plugin is not loaded any more on the next page, so the warning replaces the redirect that ends the deactivation.
 * WordPress has saved the deactivation by then, unless the redirect comes from another plugin that is being deactivated
 * with this one: that one is left alone. A deactivation through the REST API has no redirect, hence no warning.
 */
function warn_about_remaining_rows(): void {
	$text = __( 'Central Observability Connector is deactivated, but its table is locked, probably by a backup, and could not be emptied. Its measurements stay in the database until you activate the plugin again, or delete it.', 'central-observability-connector' );
	if ( is_wp_cli() ) {
		\WP_CLI::warning( $text );
		return;
	}
	add_filter(
		'wp_redirect',
		function ( $location ) use ( $text ) {
			if ( in_array( plugin_basename( dirname( __DIR__ ) . '/central-observability-connector.php' ), (array) get_option( 'active_plugins' ), true ) ) {
				return $location;
			}
			wp_die(
				esc_html( $text ),
				esc_html__( 'Measurements not deleted', 'central-observability-connector' ),
				array(
					'response'  => 200,
					'link_url'  => esc_url( admin_url( 'plugins.php' ) ),
					'link_text' => esc_html__( 'Back to the plugins', 'central-observability-connector' ),
				)
			);
		}
	);
}

/**
 * Creates or completes the table, missing options and scheduled tasks. Safe to run again.
 * To change the schema: edit the definition in create_table() and increase DB_SCHEMA.
 */
function install_schema(): bool {
	$is_new = ! table_exists( table() );
	create_table();
	if ( ! table_is_sound() ) {
		return false;
	}
	if ( '1' === get_option( 'centobs_purge_pending' ) ) {
		if ( ! empty_buffer() ) {
			return false;
		}
		delete_option( 'centobs_purge_pending' );
	}
	if ( $is_new || ! get_option( 'centobs_stream' ) ) {
		new_stream();
	}
	// Autoloaded: reading them at the end of a page costs no query.
	add_option( 'centobs_detect_threats', '1', '', true );
	add_option( 'centobs_ip_list_enabled', '0', '', true );
	foreach ( EXTRA_OPTIONS as $name ) {
		add_option( "centobs_$name", '0', '', true );
	}
	schedule_tasks();
	update_option( 'centobs_schema', (string) DB_SCHEMA, true );
	return true;
}

/** WordPress does not run the activation hook after an update, so the schema is checked on every request. */
function check_schema(): void {
	$current = (int) get_option( 'centobs_schema' ) >= DB_SCHEMA;
	if ( ( $current && ! is_admin() && ! wp_doing_cron() ) || is_paused() ) {
		return;
	}
	if ( $current ) {
		with_short_waits( __NAMESPACE__ . '\\schedule_tasks' ); // Another plugin, or two simultaneous writes, can lose a task.
		return;
	}
	if ( ! with_short_waits( __NAMESPACE__ . '\\install_schema' ) ) {
		start_pause(); // Next try in one minute, not on every page.
	}
}

/** Schedules the daily tasks that are missing. */
function schedule_tasks(): void {
	if ( ! wp_next_scheduled( 'centobs_cleanup' ) ) {
		wp_schedule_event( time() + random_int( HOUR_IN_SECONDS, DAY_IN_SECONDS ), 'daily', 'centobs_cleanup' );
	}
	if ( ip_list_enabled() ) {
		schedule_ip_list();
	}
}
