<?php
/**
 * Settings > Observability, for administrators only.
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

const SETTINGS_PAGE = 'central-observability-connector';

/** Adds the page to the Settings menu. */
function add_settings_page(): void {
	add_options_page( 'Central Observability Connector', __( 'Observability', 'central-observability-connector' ), 'manage_options', SETTINGS_PAGE, __NAMESPACE__ . '\\show_settings_page' );
}

/**
 * Adds a "Settings" link to the plugin list.
 *
 * @param string[] $links Existing links.
 * @return string[]
 */
function add_settings_link( array $links ): array {
	array_unshift( $links, '<a href="' . esc_url( admin_url( 'options-general.php?page=' . SETTINGS_PAGE ) ) . '">' . esc_html__( 'Settings', 'central-observability-connector' ) . '</a>' );
	return $links;
}

/** Text offered in Settings > Privacy > Policy Guide. */
function suggest_privacy_text(): void {
	$text = '<p class="privacy-policy-tutorial">' . esc_html__( 'Central Observability Connector stores technical measurements in your database: date, kind of page, duration, status code, PHP errors, category of a recognised attack. It stores no IP address, page address, browser name, user name or cookie. The optional lists of malicious addresses are downloaded by your server; visitors\' addresses are not sent to anyone.', 'central-observability-connector' ) . '</p>'
		. '<strong class="privacy-policy-tutorial">' . esc_html__( 'Suggested text:', 'central-observability-connector' ) . '</strong> '
		. esc_html__( 'To keep this site working and secure, we record technical measurements about each request: its date, the kind of page, how long it took and whether it failed. Your IP address and the address you request may be compared, in memory only, with descriptions of known attacks and lists of malicious addresses. They are not stored with these measurements. The measurements are deleted from this site after about three days and may be copied to our monitoring system.', 'central-observability-connector' );
	wp_add_privacy_policy_content( 'Central Observability Connector', wp_kses_post( wpautop( $text, false ) ) );
}

/** Refuses anyone who is not an administrator. Each handler then checks its own nonce. */
function require_administrator(): void {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( esc_html__( 'Only administrators can do this.', 'central-observability-connector' ), '', array( 'response' => 403 ) );
	}
}

/**
 * Goes back to the page with a message.
 *
 * @param string $notice Key of the message.
 */
function return_to_settings( string $notice ): void {
	wp_safe_redirect( admin_url( 'options-general.php?page=' . SETTINGS_PAGE . '&centobs_notice=' . $notice ) );
	exit;
}

/** Form "Authorise the collector". */
function save_fingerprint(): void {
	require_administrator();
	check_admin_referer( 'centobs_save_fingerprint' );
	$received = isset( $_POST['fingerprint'] ) && is_string( $_POST['fingerprint'] ) ? strtolower( sanitize_text_field( wp_unslash( $_POST['fingerprint'] ) ) ) : '';
	if ( ! preg_match( '/^[0-9a-f]{64}$/D', $received ) ) {
		return_to_settings( 'invalid' );
	}
	update_option( 'centobs_fingerprint', $received, false );
	return_to_settings( 'saved' );
}

/** Form "Options". */
function save_options(): void {
	require_administrator();
	check_admin_referer( 'centobs_save_options' );
	update_option( 'centobs_detect_threats', isset( $_POST['detect_threats'] ) ? '1' : '0', true );
	set_ip_lists_enabled( isset( $_POST['ip_lists'] ) );
	return_to_settings( 'options' );
}

/** Button "Revoke access". */
function revoke_access(): void {
	require_administrator();
	check_admin_referer( 'centobs_revoke_access' );
	delete_option( 'centobs_fingerprint' );
	return_to_settings( 'revoked' );
}

/** Number of rows, or null if the table is locked. To be called inside with_short_waits(). */
function count_rows(): ?int {
	if ( is_paused() ) {
		return null;
	}
	$count = $GLOBALS['wpdb']->get_var( 'SELECT COUNT(*) FROM ' . table() ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared -- table name only.
	pause_if_locked();
	return null === $count ? null : (int) $count;
}

/**
 * Date and time in the format of the site.
 *
 * @param int $time Date in seconds.
 */
function format_time( int $time ): string {
	return (string) wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $time );
}

/**
 * Sentence for a refused list, such as "ipsum: too_short".
 *
 * @param string $result Result of update_ip_lists().
 */
function ip_lists_error_text( string $result ): string {
	$parts   = explode( ': ', $result, 2 );
	$reasons = array(
		'download_failed'     => __( 'download failed', 'central-observability-connector' ),
		'too_large'           => __( 'list too large', 'central-observability-connector' ),
		'too_short'           => __( 'list unusually short', 'central-observability-connector' ),
		'unexpected_content'  => __( 'unexpected content', 'central-observability-connector' ),
		'incomplete'          => __( 'incomplete list', 'central-observability-connector' ),
		'folder_not_writable' => __( 'the uploads folder is not writable', 'central-observability-connector' ),
	);
	$reason  = $reasons[ $parts[1] ?? $parts[0] ] ?? __( 'unexpected error', 'central-observability-connector' );
	return isset( $parts[1] ) ? $parts[0] . ': ' . $reason : $reason;
}

/**
 * Status of the IP lists, as a sentence.
 *
 * @param array<string, mixed> $status Option centobs_ip_lists.
 */
function ip_lists_status_text( array $status ): string {
	if ( ! ip_lists_enabled() ) {
		return __( 'Off', 'central-observability-connector' );
	}
	$text = empty( $status['updated'] )
		? __( 'Not downloaded yet.', 'central-observability-connector' )
		/* translators: %s: date and time. */
		: sprintf( __( 'Updated on %s.', 'central-observability-connector' ), format_time( (int) $status['updated'] ) );
	if ( 'ok' !== ( $status['result'] ?? 'ok' ) ) {
		/* translators: %s: reason, for example "ipsum: download failed". */
		$text .= ' ' . sprintf( __( 'The last attempt was refused (%s).', 'central-observability-connector' ), ip_lists_error_text( (string) $status['result'] ) );
	}
	return $text;
}

/** Message after a form, and problems the administrator can solve. */
function show_settings_notices(): void {
	$messages = array(
		'saved'   => array( 'success', __( 'Fingerprint saved. The collector can now pull the measurements.', 'central-observability-connector' ) ),
		'invalid' => array( 'error', __( 'This is not a fingerprint. Copy the 64 characters (digits and letters a to f) shown by the collector.', 'central-observability-connector' ) ),
		'options' => array( 'success', __( 'Options saved.', 'central-observability-connector' ) ),
		'revoked' => array( 'success', __( 'Access revoked. Nobody can pull the measurements any more.', 'central-observability-connector' ) ),
	);
	$key      = isset( $_GET['centobs_notice'] ) && is_string( $_GET['centobs_notice'] ) ? sanitize_key( $_GET['centobs_notice'] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only picks a fixed message.
	$notices  = isset( $messages[ $key ] ) ? array( $messages[ $key ] ) : array();
	if ( ! connection_is_secure() ) {
		$notices[] = array( 'warning', __( 'WordPress does not see this page as HTTPS, so every pull is refused. If the site is behind a proxy, see "HTTPS behind a proxy" in the FAQ of the plugin.', 'central-observability-connector' ) );
	}
	foreach ( $notices as $notice ) {
		printf( '<div class="notice notice-%s"><p>%s</p></div>', esc_attr( $notice[0] ), esc_html( $notice[1] ) );
	}
}

/** Table "Status". */
function show_status(): void {
	$exists = table_exists( table() );
	$rows   = $exists ? with_short_waits( __NAMESPACE__ . '\\count_rows' ) : 0; // Null: locked table.
	if ( ! $exists || ( null !== $rows && ! table_is_sound() ) ) {
		echo '<div class="notice notice-error"><p>' . esc_html__( 'The table is missing or damaged: nothing is recorded. Deactivate the plugin, then activate it again.', 'central-observability-connector' ) . '</p></div>';
	}
	$pulled = pull_status( (string) get_option( 'centobs_stream' ) )['time'];
	$cache  = detect_page_cache();
	/* translators: %s: name of a cache plugin, or "other". */
	$cache_text = 'none' === $cache ? __( 'None detected', 'central-observability-connector' ) : sprintf( __( '%s: pages served by this cache are not recorded', 'central-observability-connector' ), $cache );
	$lines      = array(
		array( __( 'Collector access', 'central-observability-connector' ), get_option( 'centobs_fingerprint' ) ? __( 'Authorised', 'central-observability-connector' ) : __( 'Not authorised yet', 'central-observability-connector' ) ),
		array( __( 'Last pull', 'central-observability-connector' ), $pulled ? format_time( $pulled ) : __( 'Never', 'central-observability-connector' ) ),
		array( __( 'Events stored', 'central-observability-connector' ), null === $rows ? __( 'Table busy, try again in a moment', 'central-observability-connector' ) : number_format_i18n( (int) $rows ) ),
		array(
			__( 'Deletion', 'central-observability-connector' ),
			/* translators: 1: number of days, 2: number of rows. */
			sprintf( __( 'At the first cleanup after %1$d days, or beyond %2$s rows', 'central-observability-connector' ), RETENTION_DAYS, number_format_i18n( max_rows() ) ),
		),
		array( __( 'Lists of malicious addresses', 'central-observability-connector' ), ip_lists_status_text( (array) get_option( 'centobs_ip_lists', array() ) ) ),
		array( __( 'Page cache', 'central-observability-connector' ), $cache_text ),
	);
	echo '<table class="widefat striped"><tbody>';
	foreach ( $lines as $line ) {
		printf( '<tr><th scope="row">%s</th><td>%s</td></tr>', esc_html( $line[0] ), esc_html( $line[1] ) );
	}
	echo '</tbody></table>';
}

/**
 * Start of a form sent to admin-post.php.
 *
 * @param string $action Action, also used for the nonce.
 */
function open_form( string $action ): void {
	printf( '<form method="post" action="%s"><input type="hidden" name="action" value="%s">', esc_url( admin_url( 'admin-post.php' ) ), esc_attr( $action ) );
	wp_nonce_field( $action );
}

/** Form "Options". */
function show_options_form(): void {
	$status = (array) get_option( 'centobs_ip_lists', array() );
	open_form( 'centobs_save_options' );
	?>
	<p><label><input type="checkbox" name="detect_threats" value="1" <?php checked( '0' !== (string) get_option( 'centobs_detect_threats', '1' ) ); ?>>
		<?php esc_html_e( 'Recognise known attacks in the requested address', 'central-observability-connector' ); ?></label><br>
		<span class="description"><?php esc_html_e( 'Everything happens on this site. Only the name of the category is stored, never the address. Nothing is blocked.', 'central-observability-connector' ); ?></span></p>
	<p><label><input type="checkbox" name="ip_lists" value="1" <?php checked( ip_lists_enabled() ); ?>>
		<?php esc_html_e( 'Compare visitors\' IP addresses with public lists of malicious addresses', 'central-observability-connector' ); ?></label><br>
		<?php // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- a sentence that names the service; nothing is loaded from it here. ?>
		<span class="description"><?php esc_html_e( 'Once a day, your server downloads these lists from GitHub (raw.githubusercontent.com) and Spamhaus (www.spamhaus.org). Both see the IP address of your server, the time and the name "central-observability-connector". They receive neither your site address nor your visitors\' addresses: the comparison happens here, and the address is then forgotten. By ticking the box, you accept the terms of these lists. Unticking it deletes them.', 'central-observability-connector' ); ?></span></p>
	<p class="description"><a href="https://github.com/stamparm/ipsum">IPsum</a> ·
		<a href="https://www.spamhaus.org/drop/">Spamhaus DROP</a>
		(<a href="https://www.spamhaus.org/blocklists/drop-fair-use-policy/"><?php esc_html_e( 'terms', 'central-observability-connector' ); ?></a>)
		<?php
		if ( ! empty( $status['copyright'] ) ) {
			/* translators: 1: copyright notice of the list, 2: date. */
			echo esc_html( sprintf( __( '%1$s, list of %2$s', 'central-observability-connector' ), $status['copyright'], (string) wp_date( get_option( 'date_format' ), (int) $status['drop_date'] ) ) );
		}
		?>
	</p>
	<?php
	submit_button( __( 'Save options', 'central-observability-connector' ) );
	echo '</form>';
}

/** Forms that give or remove the access of the collector. */
function show_access_forms(): void {
	open_form( 'centobs_save_fingerprint' );
	?>
	<p><?php esc_html_e( 'Paste the fingerprint shown by "collector.py --new-token". It is not a secret: it lets the site recognise the token, not find it.', 'central-observability-connector' ); ?></p>
	<p><label for="centobs-fingerprint"><?php esc_html_e( 'Fingerprint (64 characters)', 'central-observability-connector' ); ?></label><br>
	<input type="text" id="centobs-fingerprint" name="fingerprint" class="large-text code" autocomplete="off" spellcheck="false" required></p>
	<?php
	submit_button( __( 'Save', 'central-observability-connector' ) );
	echo '</form>';
	if ( get_option( 'centobs_fingerprint' ) ) {
		open_form( 'centobs_revoke_access' );
		submit_button( __( 'Revoke access', 'central-observability-connector' ), 'delete' );
		echo '</form>';
	}
}

/** The whole page. */
function show_settings_page(): void {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}
	echo '<div class="wrap"><h1>Central Observability Connector</h1>';
	show_settings_notices();
	echo '<p>' . esc_html__( 'This plugin records how long pages take, errors and the state of the site. It stores no page address, search, IP address, name or e-mail.', 'central-observability-connector' ) . '</p>';
	echo '<h2>' . esc_html__( 'Status', 'central-observability-connector' ) . '</h2>';
	show_status();
	echo '<h2>' . esc_html__( 'Options', 'central-observability-connector' ) . '</h2>';
	show_options_form();
	echo '<h2>' . esc_html__( 'Collector', 'central-observability-connector' ) . '</h2>';
	show_access_forms();
	echo '</div>';
}
