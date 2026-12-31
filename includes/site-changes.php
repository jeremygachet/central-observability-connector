<?php
/**
 * The "site_change" and "admin_login" events: what was changed on the site, and that an administrator logged in.
 * Never who did it, nor from where.
 *
 * Not seen: files changed without WordPress, direct writes to the database, a single update that fails before its files are
 * unpacked, and the deactivation of this very plugin.
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

const MAX_CHANGES = 20; // Per request.

/**
 * Remembers a change until the end of the request.
 *
 * @param string      $change  Kind of change, see docs/event-format.md.
 * @param mixed       $name    Theme, or main file of a plugin. Left out if it is not an ordinary name.
 * @param string|null $outcome "ok", "failed", or null when unknown.
 */
function remember_change( string $change, $name = '', ?string $outcome = null ): void {
	if ( count( Request_State::$changes ) >= MAX_CHANGES ) {
		return;
	}
	$event     = array( 'change' => $change );
	$component = is_string( $name ) ? explode( '/', $name )[0] : '';
	if ( preg_match( '/^(?!.*\.\.)[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}$/D', $component ) ) {
		$event['component'] = $component;
	}
	if ( null !== $outcome ) {
		$event['outcome'] = $outcome;
	}
	Request_State::$changes[] = $event;
}

/**
 * A role was given to an account. The account is deliberately not looked at.
 *
 * @param mixed $user_id Unused.
 * @param mixed $role    Name of the role.
 */
function note_role( $user_id, $role = '' ): void {
	if ( 'administrator' === $role ) {
		remember_change( 'administrator_added' );
	}
}

/**
 * A plugin was activated.
 *
 * @param mixed $plugin Main file.
 */
function note_plugin_activated( $plugin ): void {
	remember_change( 'plugin_activated', $plugin );
}

/**
 * A plugin was deactivated.
 *
 * @param mixed $plugin Main file.
 */
function note_plugin_deactivated( $plugin ): void {
	remember_change( 'plugin_deactivated', $plugin );
}

/**
 * A plugin was deleted, or could not be.
 *
 * @param mixed $plugin  Main file.
 * @param mixed $deleted Whether it worked.
 */
function note_plugin_deleted( $plugin, $deleted = null ): void {
	remember_change( 'plugin_deleted', $plugin, is_bool( $deleted ) ? ( $deleted ? 'ok' : 'failed' ) : null );
}

/**
 * A theme was deleted, or could not be.
 *
 * @param mixed $theme   Its folder.
 * @param mixed $deleted Whether it worked.
 */
function note_theme_deleted( $theme, $deleted = null ): void {
	remember_change( 'theme_deleted', $theme, is_bool( $deleted ) ? ( $deleted ? 'ok' : 'failed' ) : null );
}

/**
 * Another theme is in use.
 *
 * @param mixed $name  Unused: its title.
 * @param mixed $theme Theme.
 */
function note_theme_switched( $name, $theme = null ): void {
	remember_change( 'theme_switched', $theme instanceof \WP_Theme ? $theme->get_stylesheet() : '' );
}

/**
 * An installation or an update has ended. WordPress also says so after most failures.
 *
 * @param mixed $upgrader Object that did the work.
 * @param mixed $details  What was done: "type", "action", and "plugin", "plugins", "theme" or "themes" for an update.
 */
function note_upgrade( $upgrader, $details = array() ): void {
	$type   = is_array( $details ) ? $details['type'] ?? '' : '';
	$action = is_array( $details ) ? $details['action'] ?? '' : '';
	if ( 'core' === $type ) {
		remember_change( 'core_updated', '', did_action( '_core_updated_successfully' ) ? 'ok' : 'failed' );
		return;
	}
	if ( ! in_array( $type, array( 'plugin', 'theme' ), true ) || ! in_array( $action, array( 'install', 'update' ), true ) ) {
		return; // Translations, or something else.
	}
	$result  = $upgrader->skin->result ?? null; // Of the last item. "true" or "up_to_date" means that there was nothing to do.
	$outcome = is_array( $result ) ? 'ok' : 'failed';
	if ( 'install' === $action ) {
		remember_change( "{$type}_installed", is_array( $result ) ? $result['destination_name'] ?? '' : '', $outcome );
		return;
	}
	$names  = array_values( (array) ( $details[ "{$type}s" ] ?? $details[ $type ] ?? array() ) );
	$single = 1 === count( $names );
	if ( $single && in_array( $result, array( true, 'up_to_date' ), true ) ) {
		return;
	}
	foreach ( $names as $name ) {
		remember_change( "{$type}_updated", $name, $single ? $outcome : null );
	}
}

/**
 * Somebody who may edit files asked to save one in the editor of WordPress. There is no hook once it is done, and WordPress has
 * not checked the nonce yet: the outcome is unknown.
 */
function note_file_editor(): void {
	// phpcs:disable WordPress.Security.NonceVerification.Missing -- nothing is changed here, and WordPress checks the nonce just after.
	if ( 'POST' !== request_method() ) {
		return;
	}
	$plugin = isset( $_POST['plugin'] ) && is_string( $_POST['plugin'] ) ? sanitize_text_field( wp_unslash( $_POST['plugin'] ) ) : '';
	$theme  = isset( $_POST['theme'] ) && is_string( $_POST['theme'] ) ? sanitize_text_field( wp_unslash( $_POST['theme'] ) ) : '';
	// phpcs:enable
	if ( ! current_user_can( 'edit_plugins' ) && ! current_user_can( 'edit_themes' ) ) {
		return;
	}
	// The name comes from the request: it is only kept if it is on the site.
	$is_plugin = '' !== $plugin && 0 === validate_file( $plugin ) && is_file( WP_PLUGIN_DIR . '/' . $plugin );
	$is_theme  = '' === $plugin && '' !== $theme && 0 === validate_file( $theme ) && wp_get_theme( $theme )->exists();
	remember_change( 'file_editor_used', $is_plugin ? $plugin : ( $is_theme ? $theme : '' ) );
}

/**
 * An administrator logged in: only if the option is on, and without the name. Some plugins ask for a second factor after this.
 *
 * @param mixed $login Unused.
 * @param mixed $user  Account, only asked whether it can manage the site.
 */
function note_admin_login( $login, $user = null ): void {
	if ( $user instanceof \WP_User && '1' === (string) get_option( 'centobs_admin_logins', '0' ) && $user->has_cap( 'manage_options' ) ) {
		Request_State::$admin_login = true;
	}
}

/**
 * The changes of this request, as events.
 *
 * @param int $ts_ms Date in milliseconds.
 * @return array<int, array<string, mixed>>
 */
function change_events( int $ts_ms ): array {
	return array_map( fn( $change ) => event_header( 'site_change', $ts_ms ) + $change, Request_State::$changes );
}
