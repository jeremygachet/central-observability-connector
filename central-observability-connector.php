<?php
/**
 * Plugin Name:       Central Observability Connector
 * Plugin URI:        https://github.com/jeremygachet/central-observability-connector
 * Description:       Records durations, errors and site state, with no field for personal data by default, for a collector you run to pull into your monitoring stack.
 * Version:           0.2.0
 * Requires at least: 6.5
 * Requires PHP:      8.1
 * Author:            Jeremy Gachet
 * Author URI:        https://github.com/jeremygachet
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       central-observability-connector
 * Domain Path:       /languages
 *
 * Never recorded: page address, parameters, slug, search terms, IP address, browser, referrer, cookies,
 * user name, e-mail, token, submitted content. The request address, the IP address and the browser name are only
 * compared in memory; the name of the matching category is kept. The text of errors is only recorded if its option
 * is on, and goes through mask_message() first. Any change must keep this rule (see the Privacy class in
 * tests/test_plugin.py).
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

const VERSION          = '0.2.0';
const EVENT_SCHEMA     = 1; // Version of docs/event-format.md, sent in every event.
const DB_SCHEMA        = 2; // Increase when the table or the default options change.
const RETENTION_DAYS   = 3;
const DEFAULT_MAX_ROWS = 50000; // About 13 MB. Change with CENTOBS_MAX_ROWS in wp-config.php.

// A date further ahead than this comes from a clock that has been corrected since: it is ignored.
const CLOCK_TOLERANCE = 300;

require __DIR__ . '/includes/class-request-state.php';
require __DIR__ . '/includes/environment.php';
require __DIR__ . '/includes/lock.php';
require __DIR__ . '/includes/storage.php';
require __DIR__ . '/includes/threats.php';
require __DIR__ . '/includes/ip-lookup.php';
require __DIR__ . '/includes/ip-list.php';
require __DIR__ . '/includes/rest-routes.php';
require __DIR__ . '/includes/messages.php';
require __DIR__ . '/includes/fatal-errors.php';
require __DIR__ . '/includes/outgoing.php';
require __DIR__ . '/includes/warnings.php';
require __DIR__ . '/includes/request.php';
require __DIR__ . '/includes/site-changes.php';
require __DIR__ . '/includes/site-state.php';
require __DIR__ . '/includes/pull.php';

register_activation_hook( __FILE__, __NAMESPACE__ . '\\activate' );
register_deactivation_hook( __FILE__, __NAMESPACE__ . '\\deactivate' );
add_action( 'init', __NAMESPACE__ . '\\load_translations', 0, 0 );

// The site may have changed since activation (db.php added, switch to multisite…).
if ( null !== incompatibility() ) {
	add_action( 'admin_notices', __NAMESPACE__ . '\\show_stopped_notice' );
	add_action( 'centobs_cleanup', __NAMESPACE__ . '\\clean_up_while_stopped', 10, 0 );
	return;
}

original_request( true );
watch_warnings();

add_action( 'init', __NAMESPACE__ . '\\check_schema', 0, 0 );
add_action( 'centobs_update_ip_list', __NAMESPACE__ . '\\run_ip_list_task', 10, 0 );
add_action( 'centobs_cleanup', __NAMESPACE__ . '\\run_cleanup_task', 10, 0 );

// WordPress registers its own shutdown function first, so this one runs after the "shutdown" action.
register_shutdown_function( __NAMESPACE__ . '\\record_request' );
add_action( 'shutdown', __NAMESPACE__ . '\\remember_fatal_error', PHP_INT_MIN );
add_action( 'set_current_user', __NAMESPACE__ . '\\remember_user', 10, 0 );
add_action( 'wp_login_failed', __NAMESPACE__ . '\\count_failed_login', 10, 0 );
add_action( 'wp_mail_failed', __NAMESPACE__ . '\\count_mail_failure' );
add_action( 'cron_reschedule_event_error', __NAMESPACE__ . '\\count_cron_error', 10, 3 );
add_action( 'cron_unschedule_event_error', __NAMESPACE__ . '\\count_cron_error', 10, 3 );
add_filter( 'pre_http_request', __NAMESPACE__ . '\\start_outgoing_call', PHP_INT_MAX );
add_action( 'http_api_debug', __NAMESPACE__ . '\\count_outgoing_call', 10, 5 );
add_action( 'add_user_role', __NAMESPACE__ . '\\note_role', 10, 2 );
add_action( 'activated_plugin', __NAMESPACE__ . '\\note_plugin_activated' );
add_action( 'deactivated_plugin', __NAMESPACE__ . '\\note_plugin_deactivated' );
add_action( 'deleted_plugin', __NAMESPACE__ . '\\note_plugin_deleted', 10, 2 );
add_action( 'deleted_theme', __NAMESPACE__ . '\\note_theme_deleted', 10, 2 );
add_action( 'switch_theme', __NAMESPACE__ . '\\note_theme_switched', 10, 2 );
add_action( 'upgrader_process_complete', __NAMESPACE__ . '\\note_upgrade', 10, 2 );
add_action( 'wp_ajax_edit-theme-plugin-file', __NAMESPACE__ . '\\note_file_editor', 0, 0 );
add_action( 'load-plugin-editor.php', __NAMESPACE__ . '\\note_file_editor', 0, 0 );
add_action( 'load-theme-editor.php', __NAMESPACE__ . '\\note_file_editor', 0, 0 );
add_action( 'wp_login', __NAMESPACE__ . '\\note_admin_login', 10, 2 );
add_filter( 'rest_dispatch_request', __NAMESPACE__ . '\\remember_rest_route', 10, 3 );
add_filter( 'rest_request_after_callbacks', __NAMESPACE__ . '\\remember_refused_rest_route', 10, 3 );
add_action( 'rest_api_init', __NAMESPACE__ . '\\open_pull_route', 0, 0 );
// When another plugin starts the REST API early, the requested address is not known yet: second try.
add_action( 'parse_request', __NAMESPACE__ . '\\open_pull_route', 0, 0 );

if ( is_admin() ) {
	require __DIR__ . '/includes/settings.php';
	add_action( 'admin_menu', __NAMESPACE__ . '\\add_settings_page' );
	add_action( 'admin_init', __NAMESPACE__ . '\\suggest_privacy_text' );
	add_action( 'admin_post_centobs_save_fingerprint', __NAMESPACE__ . '\\save_fingerprint' );
	add_action( 'admin_post_centobs_save_options', __NAMESPACE__ . '\\save_options' );
	add_action( 'admin_post_centobs_revoke_access', __NAMESPACE__ . '\\revoke_access' );
	add_filter( 'plugin_action_links_' . plugin_basename( __FILE__ ), __NAMESPACE__ . '\\add_settings_link' );
}
