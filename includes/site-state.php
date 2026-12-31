<?php
/**
 * The "site_state" event: versions, pending updates and counters, at most once an hour, during a pull.
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own table, which a cache would make wrong.

/**
 * Records the state of the site if the last one is more than an hour old. To be called inside with_short_waits().
 *
 * @param int $dropped Events deleted before they were pulled.
 * @return bool True if it was recorded.
 */
function record_site_state_if_due( int $dropped ): bool {
	$saved    = (int) get_option( 'centobs_last_state' );
	$now      = time();
	$previous = $saved > $now + CLOCK_TOLERANCE ? 0 : $saved;
	if ( $now - $previous < HOUR_IN_SECONDS || ! save_option( 'centobs_last_state', $now ) ) {
		return false;
	}
	try {
		$ts_ms = now_ms();
		$event = event_header( 'site_state', $ts_ms ) + site_versions() + pending_updates() + site_counters( $previous, $now, $dropped );
		$done  = insert_events( array( $event ), $ts_ms ) > 0;
	} catch ( \Throwable $e ) {
		$done = false; // A failure here must not prevent the pull.
	}
	if ( ! $done ) {
		update_option( 'centobs_last_state', $previous, false ); // The period is still to be reported: next try at the next pull.
	}
	return $done;
}

/**
 * Versions of this plugin, WordPress, PHP and the theme.
 *
 * @return array<string, string>
 */
function site_versions(): array {
	$theme = wp_get_theme();
	return array(
		'plugin_version' => VERSION,
		'wp_version'     => substr( get_bloginfo( 'version' ), 0, 40 ),
		'php_version'    => substr( PHP_VERSION, 0, 40 ),
		'theme'          => substr( sanitize_key( $theme->get_stylesheet() ), 0, 60 ),
		'theme_version'  => substr( (string) preg_replace( '/[^\w.+-]/', '', (string) $theme->get( 'Version' ) ), 0, 40 ),
	);
}

/**
 * Plugins and pending updates, as numbers. Reads what WordPress already knows, without asking wordpress.org.
 *
 * @return array<string, int>
 */
function pending_updates(): array {
	require_once ABSPATH . 'wp-admin/includes/plugin.php';
	$core = get_site_transient( 'update_core' );
	return array(
		'plugins_active'    => count( (array) get_option( 'active_plugins' ) ),
		'plugins_installed' => count( get_plugins() ),
		'updates_core'      => array_filter( $core->updates ?? array(), fn( $offer ) => 'upgrade' === ( $offer->response ?? '' ) ) ? 1 : 0,
		'updates_plugins'   => count( get_site_transient( 'update_plugins' )->response ?? array() ),
		'updates_themes'    => count( get_site_transient( 'update_themes' )->response ?? array() ),
	);
}

/**
 * Counters since the previous state.
 *
 * @param int $previous Date of the previous state, in seconds, or 0.
 * @param int $now      Current date, in seconds.
 * @param int $dropped  Events deleted before they were pulled.
 * @return array<string, int|string>
 */
function site_counters( int $previous, int $now, int $dropped ): array {
	global $wpdb;
	$since    = max( $previous, $now - RETENTION_DAYS * DAY_IN_SECONDS );
	$counters = array(
		'failed_logins'  => (int) $wpdb->get_var(
			$wpdb->prepare( 'SELECT SUM(failed_logins) FROM %i WHERE ts_ms >= %d AND ts_ms < %d', table(), $since * 1000, $now * 1000 )
		),
		'period_s'       => $previous ? $now - $since : 0,
		'cron_late'      => count_late_tasks( $now ),
		'page_cache'     => detect_page_cache(),
		'buffer_rows'    => (int) $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', table() ) ),
		'buffer_dropped' => $dropped,
	);
	$admins   = count_administrators();
	$updated  = (int) ( get_option( 'centobs_ip_list' )['updated'] ?? 0 );
	return $counters + ( null === $admins ? array() : array( 'administrators' => $admins ) ) + ( $updated ? array( 'ip_list_age_h' => max( 0, intdiv( $now - $updated, HOUR_IN_SECONDS ) ) ) : array() );
}

/**
 * Accounts with the "administrator" role, or null if they cannot be counted. Read from the database: malware often adds its
 * account there, where no hook sees it, and hides it from the list of accounts with a filter.
 * An account that has the same rights through another role is not counted.
 */
function count_administrators(): ?int {
	global $wpdb;
	$count = $wpdb->get_var(
		$wpdb->prepare(
			'SELECT COUNT(DISTINCT user_id) FROM %i WHERE meta_key = %s AND meta_value LIKE %s',
			$wpdb->usermeta,
			$wpdb->get_blog_prefix() . 'capabilities',
			'%"administrator"%'
		)
	);
	return null === $count ? null : (int) $count;
}

/**
 * Scheduled tasks more than ten minutes late.
 *
 * @param int $now Current date, in seconds.
 */
function count_late_tasks( int $now ): int {
	$late = 0;
	foreach ( _get_cron_array() as $time => $hooks ) {
		$late += $time < $now - 600 ? array_sum( array_map( 'count', $hooks ) ) : 0;
	}
	return $late;
}

/** Page cache plugin recognised, "other" or "none". Pages served by such a cache do not go through PHP: they are not recorded. */
function detect_page_cache(): string {
	$known = array( 'wp-fastest-cache', 'wp-super-cache', 'w3-total-cache', 'litespeed-cache', 'wp-rocket', 'cache-enabler', 'wp-optimize', 'sg-cachepress', 'breeze', 'hummingbird-performance' );
	foreach ( (array) get_option( 'active_plugins' ) as $plugin ) {
		$folder = strtok( (string) $plugin, '/' );
		if ( in_array( $folder, $known, true ) ) {
			return $folder;
		}
	}
	return defined( 'WP_CACHE' ) && WP_CACHE ? 'other' : 'none';
}
