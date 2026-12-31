<?php
/**
 * One event per request handled by PHP, written at the very end of the request.
 * The requested address is never recorded: only a model of the route ("page:post").
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

const MAX_KEPT_MESSAGE   = 65536; // Bytes. The text of a warning or of a failed e-mail waits in memory for the end of the request: above, it is not kept.
const MAX_CORRESPONDENTS = 50;
const MAX_DOMAIN_BYTES   = 253;

const HTTP_METHODS = array( 'GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS' );

/** WordPress offers the name that was tried; it is deliberately not asked for. */
function count_failed_login(): void {
	++Request_State::$failed_logins;
}

/** Whether the text of errors is recorded. Off by default: the masking cannot recognise everything. */
function records_messages(): bool {
	return '1' === (string) get_option( 'centobs_error_messages', '0' );
}

/**
 * The text of an error as a field, masked. Empty if the option is off or if nothing can be shown for certain. The masking takes a
 * few milliseconds: only to be called for a text that is going to be recorded.
 *
 * @param string      $name Name of the field.
 * @param string|null $text Text as PHP or WordPress gave it.
 * @return array<string, string>
 */
function message_field( string $name, ?string $text ): array {
	$message = null !== $text && records_messages() ? mask_message( $text ) : null;
	return null === $message ? array() : array( $name => $message );
}

/**
 * Counts an e-mail that could not be handed over. WordPress also offers its subject and content, deliberately not asked for.
 *
 * @param mixed $error A \WP_Error.
 */
function count_mail_failure( $error = null ): void {
	++Request_State::$mail_failures;
	if ( Request_State::$mail_failures > 1 || ! $error instanceof \WP_Error || ! records_messages() ) {
		return;
	}
	$text = $error->get_error_message();
	$data = $error->get_error_data();
	// @phpstan-ignore function.alreadyNarrowedType (another plugin can put anything there)
	if ( is_string( $text ) && strlen( $text ) <= MAX_KEPT_MESSAGE && ! names_a_correspondent( $text, is_array( $data ) ? $data['to'] ?? null : null ) ) {
		Request_State::$mail_message = $text;
	}
}

/**
 * Whether a text repeats a name or a domain of the e-mail outside an address: mail servers answer "user jane.doe unknown", which
 * has no recognisable shape. WordPress only gives the recipients: the sender, the copies, the reply address and the login of the
 * mail server are read from its mailer. All of them are only compared, never recorded. In doubt, the answer is yes.
 *
 * @param string $text       Text of the error.
 * @param mixed  $recipients One address or several, as "Jane Doe <jane.doe@example.com>".
 */
function names_a_correspondent( string $text, $recipients ): bool {
	$mailer     = $GLOBALS['phpmailer'] ?? null;
	$recipients = is_string( $recipients ) ? explode( ',', $recipients ) : $recipients;
	if ( ! $mailer instanceof \PHPMailer\PHPMailer\PHPMailer || ! is_array( $recipients ) || array_filter( $recipients, 'is_string' ) !== $recipients ) {
		return true;
	}
	$used = array_merge( $mailer->getToAddresses(), $mailer->getCcAddresses(), $mailer->getBccAddresses(), array_values( $mailer->getReplyToAddresses() ) );
	if ( ! $mailer->getToAddresses() || count( $recipients ) > MAX_CORRESPONDENTS || count( $used ) > MAX_CORRESPONDENTS ) {
		return true;
	}
	foreach ( $mailer->getToAddresses() as $to ) {
		if ( false === stripos( implode( ' ', $recipients ), $to[0] ) ) {
			return true; // The mailer still holds another e-mail.
		}
	}
	try {
		$names = array_filter( array_merge( $recipients, array( $mailer->From, $mailer->FromName, $mailer->Sender, $mailer->Username ), ...$used ) ); // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- names chosen by PHPMailer.
		$all   = implode( ' ', $names );
		// A form can let the visitor choose the name of the sender, and each domain is searched in the whole text.
		if ( strlen( $all ) > KNOWN_BYTES || substr_count( $all, '@' ) > 5 * MAX_CORRESPONDENTS ) {
			return true;
		}
		// Addresses go first: they are always masked. Same limits of a word as in shape_spans(). Only from the start of a word: trying
		// again from each of its letters would take a time that grows with the square of its length.
		$text  = fold( ' ' . replace_or_fail( '/(?<![^\s<>(),@])[^\s<>(),@]*+@[^\s<>(),]++/u', ' ', $text ) );
		$words = folded_words( $text );
		foreach ( $names as $name ) {
			foreach ( matches_or_fail( '/@([^\s<>@]++)/u', $name ) as $m ) {
				if ( strlen( $m[1][0] ) > MAX_DOMAIN_BYTES || found_or_fail( '/(?<![\p{L}\p{N}])' . preg_quote( fold( $m[1][0] ), '/' ) . '(?![\p{L}\p{N}])/u', $text ) ) {
					return true;
				}
			}
			$person = replace_or_fail( '/@[^@]*$/D', '', $name );
			foreach ( '' === $person ? array() : array_intersect_key( folded_words( $person ), $words ) as $word => $unused ) {
				if ( char_count( (string) $word ) > 1 ) {
					return true;
				}
			}
		}
	} catch ( \Throwable $e ) {
		return true;
	}
	return false;
}

/**
 * Counts a scheduled task that WordPress could not reschedule or remove. A task that fails both ways counts once: the two
 * errors then follow each other.
 *
 * @param mixed $error Unused.
 * @param mixed $hook  Name of the task.
 * @param mixed $event Its schedule and arguments, only compared.
 */
function count_cron_error( $error, $hook = '', $event = null ): void {
	static $previous = null;
	if ( array( $hook, $event ) === $previous ) {
		return;
	}
	$previous = array( $hook, $event );
	++Request_State::$cron_errors;
	Request_State::$cron_hook ??= task_name( $hook );
}

/**
 * Name of a scheduled task. What looks like an identifier is redacted: every part with a digit when the name has four digits or
 * more, even far apart ("call_06_a_12"), or a long mixture of letters and digits.
 *
 * @param mixed $hook Name of the hook.
 */
function task_name( $hook ): string {
	if ( ! is_string( $hook ) || ! preg_match( '#^[A-Za-z0-9_./-]{1,80}$#D', $hook ) ) {
		return 'other';
	}
	$many = preg_match( '/(?:\d\D*){4}/', $hook );
	$name = (string) preg_replace_callback(
		'#[A-Za-z0-9]*\d[A-Za-z0-9]*(?:[_./-][A-Za-z0-9]*\d[A-Za-z0-9]*)*|[A-Za-z]{41,}#',
		fn( $m ) => $many || strlen( $m[0] ) >= 16 ? '{redacted}' : $m[0],
		$hook
	);
	return '' === $name || strlen( $name ) > 80 ? 'other' : $name;
}

/**
 * Name of the scheduled task that a fatal error has just stopped, or null. WordPress leaves its hook at the bottom of the
 * list of current hooks. An error elsewhere in wp-cron.php leaves another one there ("init"): the variable of its loop tells them
 * apart, and tasks only start once "wp_loaded" is over. With ALTERNATE_WP_CRON, the loop runs inside a function: no name then.
 */
function stopped_task(): ?string {
	$hook = $GLOBALS['wp_current_filter'][0] ?? null;
	return wp_doing_cron() && did_action( 'wp_loaded' ) && null !== $hook && 'wp_loaded' !== $hook && ( $GLOBALS['hook'] ?? null ) === $hook ? task_name( $hook ) : null;
}

/**
 * What failed without anybody seeing it: scheduled tasks and e-mails. Empty on an ordinary request.
 *
 * @param bool $fatal Whether the request ended in a fatal error. A plain exit() in a task also leaves its hook in the list.
 * @return array<string, int|string>
 */
function background_failures( bool $fatal ): array {
	return array_filter(
		array(
			'mail_failures' => min( 1000000, Request_State::$mail_failures ),
			'cron_hook'     => ( $fatal ? stopped_task() : null ) ?? Request_State::$cron_hook,
			'cron_errors'   => min( 1000000, Request_State::$cron_errors ),
		)
	) + message_field( 'mail_message', Request_State::$mail_message );
}

/** Entry points recognised without looking at the main query, or null. */
function entry_point_route(): ?string {
	if ( wp_doing_cron() ) {
		return 'cron';
	}
	if ( wp_doing_ajax() ) {
		return 'ajax';
	}
	if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
		return Request_State::$rest_route ?? 'rest:unknown';
	}
	if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
		return 'xmlrpc';
	}
	if ( 'wp-login.php' === ( $GLOBALS['pagenow'] ?? '' ) ) {
		return 'login';
	}
	return is_admin() ? 'admin' : null;
}

/** Model of the route: a kind of page, never an address. */
function route_model(): string {
	$route = entry_point_route();
	if ( null !== $route ) {
		return $route;
	}
	$query = $GLOBALS['wp_the_query'] ?? null;
	if ( ! $query instanceof \WP_Query || ! did_action( 'parse_query' ) ) {
		return 'other';
	}
	$kinds = array(
		'sitemap' => $query->get( 'sitemap' ) || $query->get( 'sitemap-stylesheet' ),
		'robots'  => $query->is_robots(),
		'favicon' => $query->is_favicon(),
		'404'     => $query->is_404(),
		'feed'    => $query->is_feed(),
		'search'  => $query->is_search(),
		'front'   => $query->is_front_page(),
	);
	foreach ( $kinds as $name => $matches ) {
		if ( $matches ) {
			return (string) $name;
		}
	}
	if ( $query->is_singular() ) {
		$type = $query->posts[0]->post_type ?? '';
		return post_type_exists( $type ) ? 'page:' . sanitize_key( $type ) : 'page';
	}
	return $query->is_home() || $query->is_archive() ? 'archive' : 'other';
}

/**
 * First fields of every event.
 *
 * @param string $name  Event name.
 * @param int    $ts_ms Date in milliseconds.
 * @return array<string, mixed>
 */
function event_header( string $name, int $ts_ms ): array {
	return array(
		'schema_version' => EVENT_SCHEMA,
		'@timestamp'     => gmdate( 'Y-m-d\TH:i:s', intdiv( $ts_ms, 1000 ) ) . sprintf( '.%03dZ', $ts_ms % 1000 ),
		'event_name'     => $name,
	);
}

/**
 * One value of $_SERVER as plain text. The requested address and the browser name have their own reader, raw_server_value().
 *
 * @param string $name Key of $_SERVER.
 */
function server_value( string $name ): string {
	return isset( $_SERVER[ $name ] ) && is_string( $_SERVER[ $name ] ) ? sanitize_text_field( wp_unslash( $_SERVER[ $name ] ) ) : '';
}

/** Request method, or a fixed word for one that is missing or unusual. */
function request_method(): string {
	$method = server_value( 'REQUEST_METHOD' );
	if ( '' === $method ) {
		return 'CLI';
	}
	return in_array( $method, HTTP_METHODS, true ) ? $method : 'OTHER';
}

/** Milliseconds since PHP received the request. */
function elapsed_ms(): float {
	$start = filter_var( wp_unslash( $_SERVER['REQUEST_TIME_FLOAT'] ?? '' ), FILTER_VALIDATE_FLOAT );
	return false === $start ? 0.0 : round( max( 0, microtime( true ) - $start ) * 1000, 1 );
}

/**
 * Measurements of the current request.
 *
 * @param array<string, mixed>|null $fatal Description of the fatal error, if any.
 * @return array<string, mixed>
 */
function measurements( ?array $fatal ): array {
	$status = http_response_code();
	return array_merge(
		array(
			'method'         => request_method(),
			'route'          => route_model(),
			'status'         => is_int( $status ) ? $status : 0,
			'duration_ms'    => elapsed_ms(),
			'db_queries'     => (int) $GLOBALS['wpdb']->num_queries,
			'memory_peak_mb' => round( memory_get_peak_usage( true ) / 1048576, 1 ),
			'fatal'          => false,
		),
		$fatal ?? array(),
		warnings(),
		background_failures( null !== $fatal ),
		outgoing_calls(),
		database_time()
	);
}

/**
 * The events of the current request: "request", then what else happened. WP-CLI commands only give the changes made to the site.
 *
 * @param array<string, mixed>|null $fatal Description of the fatal error, if any.
 * @param int                       $ts_ms Date in milliseconds.
 * @return array<int, array<string, mixed>>
 */
function build_events( ?array $fatal, int $ts_ms ): array {
	if ( is_wp_cli() ) {
		return change_events( $ts_ms );
	}
	$measurements = measurements( $fatal );
	$threat       = '0' === (string) get_option( 'centobs_detect_threats', '1' ) ? null : detect_threat();
	$reputation   = ip_reputation( (string) filter_var( server_value( 'REMOTE_ADDR' ), FILTER_VALIDATE_IP ) );
	$reputation   = null === $reputation ? array() : array( 'ip_reputation' => $reputation );
	$events       = array( event_header( 'request', $ts_ms ) + $measurements + ( null === $threat ? array() : array( 'threat' => $threat ) ) + $reputation );
	if ( Request_State::$failed_logins ) {
		$events[] = event_header( 'login_failed', $ts_ms ) + array(
			'route'    => $measurements['route'],
			'attempts' => min( 65535, Request_State::$failed_logins ),
		) + $reputation;
	}
	if ( Request_State::$admin_login ) {
		$events[] = event_header( 'admin_login', $ts_ms ) + array( 'route' => $measurements['route'] ) + $reputation;
	}
	return array_merge( $events, change_events( $ts_ms ) );
}

/** Whether this is a WP-CLI command. */
function is_wp_cli(): bool {
	return defined( 'WP_CLI' ) && WP_CLI;
}

/**
 * Records the current request. Known limits, covered by the KnownLimits class in tests/test_plugin.py. Nothing is recorded if:
 *   - another plugin calls exit, or causes a fatal error, during the "shutdown" action: PHP then skips this function;
 *   - a transaction was left open without an error: MySQL cancels it, and our row with it. It is not closed here, because
 *     a shutdown function registered after this one may still use it.
 */
function record_request(): void {
	$last_error = error_get_last(); // Before anything else: this may be the fatal error.
	// Even silenced, a warning would replace that error in error_get_last(), and plugins that read it after us would miss it.
	// A handler that answers "handled" prevents that until it is restored.
	set_error_handler( fn() => true ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_set_error_handler -- keeps our own warnings out of the site; restored below.
	try {
		$fatal = Request_State::$fatal ?? describe_fatal_error( $last_error );
		if ( ( is_wp_cli() && ! Request_State::$changes ) || ( Request_State::$pull_served && ! $fatal ) || Request_State::$stopped || is_paused() ) {
			return;
		}
		$ts_ms  = now_ms();
		$events = build_events( $fatal, $ts_ms );
		with_short_waits(
			function () use ( $events, $ts_ms, $fatal ) {
				if ( $fatal ) {
					// MySQL will cancel a transaction left open by the error. Doing it first keeps our row out of it.
					$GLOBALS['wpdb']->query( 'ROLLBACK' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- wpdb has no function for this.
				}
				if ( insert_events( $events, $ts_ms, Request_State::$failed_logins ) ) {
					clean_up_sometimes();
				}
			}
		);
		end_pause();
	} catch ( \Throwable $e ) {
		return; // Measuring must never break a page.
	} finally {
		restore_error_handler();
	}
}
