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

/** Text offered in Settings > Privacy > Policy Guide. It follows the options that concern people. */
function suggest_privacy_text(): void {
	$about  = array( __( 'Central Observability Connector stores technical measurements in your database: date, kind of page, duration, status code, PHP errors with their file, number of e-mails that could not be sent, name of a server that your site calls and that fails or is slow, name of a scheduled task that fails, category of a recognised attack, number of failed logins, changes to plugins, themes and WordPress, number of administrators, versions, name of your theme and, if you turn on the list of malicious addresses, whether the address of the visitor is on it ("malicious" or "suspicious"). It has no field for an IP address, page address, browser name, user name or cookie. No field is meant for personal data, but two things can still say something about a person: the date of each request to the login page or the administration and of each change, when one person runs the site, and a technical name that contains the name of a person (server called, REST path, theme, plugin, file, scheduled task). That list is downloaded by your server; visitors\' addresses are not sent to anyone.', 'central-observability-connector' ) );
	$policy = array( __( 'To keep this site working and secure, we record technical measurements about each request: its date, the kind of page, how long it took, whether it failed and whether a login failed. Your IP address, the address you request and the name of your browser may be compared, in memory only, with descriptions of known attacks and a list of malicious addresses. They are not stored: only the category of the attack, or the word "malicious" or "suspicious", is. The measurements are deleted from this site after about three days and may be copied to our monitoring system.', 'central-observability-connector' ) );
	if ( records_messages() ) {
		$about[]  = __( 'You record the text of error messages. What looks personal is masked first, but a message can still contain a name or another personal detail read from your database or from an uploaded file.', 'central-observability-connector' );
		$policy[] = __( 'We also record the text of errors. E-mail addresses, IP addresses, links, long numbers and what you typed are masked first, but a name may remain.', 'central-observability-connector' );
	}
	if ( '1' === (string) get_option( 'centobs_admin_logins', '0' ) ) {
		$about[]  = __( 'You record administrator logins: their date and time and, if you use the list of malicious addresses, whether the address is on it. No name is stored. If your site has a single administrator, these dates still say when that person works.', 'central-observability-connector' );
		$policy[] = __( 'When an administrator logs in, we record the date and time, without the name.', 'central-observability-connector' );
	}
	$text = '';
	foreach ( $about as $paragraph ) {
		$text .= '<p class="privacy-policy-tutorial">' . esc_html( $paragraph ) . '</p>';
	}
	$text .= '<strong class="privacy-policy-tutorial">' . esc_html__( 'Suggested text:', 'central-observability-connector' ) . '</strong> ' . implode( "\n\n", array_map( 'esc_html', $policy ) );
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
	foreach ( EXTRA_OPTIONS as $name ) {
		update_option( "centobs_$name", isset( $_POST[ $name ] ) ? '1' : '0', true );
	}
	set_ip_list_enabled( isset( $_POST['ip_list'] ) );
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
	global $wpdb;
	$count = $wpdb->get_var( $wpdb->prepare( 'SELECT COUNT(*) FROM %i', table() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the plugin's own table, counted live.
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
 * Reason of a refused list, as text.
 *
 * @param string $result Result of update_ip_list().
 */
function ip_list_error_text( string $result ): string {
	$reasons = array(
		'download_failed'     => __( 'download failed', 'central-observability-connector' ),
		'too_large'           => __( 'list too large', 'central-observability-connector' ),
		'too_short'           => __( 'list unusually short', 'central-observability-connector' ),
		'unexpected_content'  => __( 'unexpected content', 'central-observability-connector' ),
		'folder_not_writable' => __( 'the uploads folder is not writable', 'central-observability-connector' ),
	);
	return $reasons[ $result ] ?? __( 'unexpected error', 'central-observability-connector' );
}

/**
 * Status of the IP list, as a sentence.
 *
 * @param array<string, mixed> $status Option centobs_ip_list.
 */
function ip_list_status_text( array $status ): string {
	if ( ! ip_list_enabled() ) {
		return __( 'Off', 'central-observability-connector' );
	}
	$text = empty( $status['updated'] )
		? __( 'Not downloaded yet.', 'central-observability-connector' )
		/* translators: %s: date and time. */
		: sprintf( __( 'Updated on %s.', 'central-observability-connector' ), format_time( (int) $status['updated'] ) );
	if ( 'ok' !== ( $status['result'] ?? 'ok' ) ) {
		/* translators: %s: reason, for example "download failed". */
		$text .= ' ' . sprintf( __( 'The last attempt was refused (%s).', 'central-observability-connector' ), ip_list_error_text( (string) $status['result'] ) );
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
		array( __( 'List of malicious addresses', 'central-observability-connector' ), ip_list_status_text( (array) get_option( 'centobs_ip_list', array() ) ) ),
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

/**
 * One checkbox with its explanation.
 *
 * @param string $name        Name of the field.
 * @param bool   $checked     Whether it is ticked.
 * @param string $label       Label.
 * @param string $description What it does, and what it reveals.
 */
function show_checkbox( string $name, bool $checked, string $label, string $description ): void {
	printf(
		'<p><label><input type="checkbox" name="%1$s" value="1" aria-describedby="centobs-%1$s"%2$s> %3$s</label><br><span class="description" id="centobs-%1$s">%4$s</span></p>',
		esc_attr( $name ),
		checked( $checked, true, false ),
		esc_html( $label ),
		esc_html( $description )
	);
}

/** Form "Options". */
function show_options_form(): void {
	open_form( 'centobs_save_options' );
	show_checkbox(
		'detect_threats',
		'0' !== (string) get_option( 'centobs_detect_threats', '1' ),
		__( 'Recognise known attacks in the requested address', 'central-observability-connector' ),
		__( 'Everything happens on this site. Only the name of the category is stored, never the address. Nothing is blocked.', 'central-observability-connector' )
	);
	show_checkbox(
		'ip_list',
		ip_list_enabled(),
		__( 'Compare visitors\' IP addresses with a public list of malicious addresses', 'central-observability-connector' ),
		// phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- a sentence that names the service; nothing is loaded from it here.
		__( 'Once a day, your server downloads the IPsum list from GitHub (raw.githubusercontent.com). GitHub sees the IP address of your server, the time and the name "central-observability-connector". It receives neither your site address nor your visitors\' addresses: the comparison happens here, and the address is then forgotten. Unticking the box deletes the list.', 'central-observability-connector' )
	);
	echo '<p class="description"><a href="https://github.com/stamparm/ipsum">IPsum</a></p>';
	show_checkbox(
		'php_warnings',
		'1' === (string) get_option( 'centobs_php_warnings', '0' ),
		__( 'Count PHP warnings', 'central-observability-connector' ),
		__( 'For each request: how many, and the file and line of the first one. Notices and deprecations are not counted. Only if no other plugin handles PHP errors before this one: otherwise nothing is counted, so as not to disturb it.', 'central-observability-connector' )
	);
	show_checkbox(
		'error_messages',
		records_messages(),
		__( 'Record the text of error messages', 'central-observability-connector' ),
		// Must say what mask_message() really does: see "Known limits" in tests/message-cases.php.
		__( 'The text of fatal errors, of the first e-mail that could not be sent and, if you count them, of the first PHP warning. These are masked first: e-mail and IP addresses, links, file paths, quoted text, long codes, numbers of four digits or more, and the words that the visitor sent. This cannot be guaranteed: a message can still contain a name or a postal address read from your database, for example "Customer Smith not found", or from an uploaded file, or the name of a form field. Turn it on only if your privacy policy allows it. Messages are deleted from this site after about three days, and stay in your monitoring system as long as you decide. Unticking the box stops new ones; those already stored follow the same delay.', 'central-observability-connector' )
	);
	show_checkbox(
		'admin_logins',
		'1' === (string) get_option( 'centobs_admin_logins', '0' ),
		__( 'Record administrator logins', 'central-observability-connector' ),
		__( 'The date and time of each login and, if you use the list of malicious addresses, whether the address is on it. Never the name or the address. If your site has a single administrator, this still shows when that person works.', 'central-observability-connector' )
	);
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
	echo '<p>' . esc_html__( 'This plugin records how long pages take, errors and the state of the site. It has no field for a page address, search, IP address, user name or e-mail.', 'central-observability-connector' ) . '</p>';
	echo '<h2>' . esc_html__( 'Status', 'central-observability-connector' ) . '</h2>';
	show_status();
	echo '<h2>' . esc_html__( 'Options', 'central-observability-connector' ) . '</h2>';
	show_options_form();
	echo '<h2>' . esc_html__( 'Collector', 'central-observability-connector' ) . '</h2>';
	show_access_forms();
	echo '</div>';
}
