<?php
/**
 * What has to be remembered during the current request.
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

/** Values shared between the hooks of one request. */
final class Request_State {
	/**
	 * Fields describing the fatal error, once seen.
	 *
	 * @var array<string, mixed>|null
	 */
	public static ?array $fatal = null;

	/**
	 * Model of the REST route, prefixed with "rest:".
	 *
	 * @var string|null
	 */
	public static ?string $rest_route = null;

	/**
	 * Failed logins during this request.
	 *
	 * @var int
	 */
	public static int $failed_logins = 0;

	/**
	 * E-mails that WordPress could not hand over.
	 *
	 * @var int
	 */
	public static int $mail_failures = 0;

	/**
	 * Text of the first failure, as WordPress gave it. In memory only, and only if messages are recorded.
	 *
	 * @var string|null
	 */
	public static ?string $mail_message = null;

	/**
	 * Scheduled tasks that WordPress could not reschedule or remove.
	 *
	 * @var int
	 */
	public static int $cron_errors = 0;

	/**
	 * Name of the first of these tasks, as recorded.
	 *
	 * @var string|null
	 */
	public static ?string $cron_hook = null;

	/**
	 * Start of the outgoing HTTP call in progress, in nanoseconds.
	 *
	 * @var int|null
	 */
	public static ?int $call_started = null;

	/**
	 * Outgoing HTTP calls that ended.
	 *
	 * @var int
	 */
	public static int $calls = 0;

	/**
	 * Of these, those that failed.
	 *
	 * @var int
	 */
	public static int $calls_failed = 0;

	/**
	 * Time spent in all of them, in milliseconds.
	 *
	 * @var float
	 */
	public static float $calls_ms = 0.0;

	/**
	 * The worst one: a failure first, then the slowest. Its host is as it was called, not as recorded.
	 *
	 * @var array{error: string|null, ms: float, host: string}|null
	 */
	public static ?array $worst_call = null;

	/**
	 * PHP warnings that were not silenced.
	 *
	 * @var int
	 */
	public static int $warnings = 0;

	/**
	 * The first one, as PHP gave it. In memory only.
	 *
	 * @var array{type: string, file: string, line: int, message: string|null}|null
	 */
	public static ?array $first_warning = null;

	/**
	 * Error handler that was there before ours.
	 *
	 * @var callable|null
	 */
	public static $previous_handler = null;

	/**
	 * That handler is running, called by ours.
	 *
	 * @var bool
	 */
	public static bool $in_previous_handler = false;

	/**
	 * Changes made to the site.
	 *
	 * @var array<int, array<string, string>>
	 */
	public static array $changes = array();

	/**
	 * An administrator logged in, and the option to record it is on.
	 *
	 * @var bool
	 */
	public static bool $admin_login = false;

	/**
	 * A pull was answered: the request is not recorded.
	 *
	 * @var bool
	 */
	public static bool $pull_served = false;

	/**
	 * Writing is paused. Null: not checked yet.
	 *
	 * @var bool|null
	 */
	public static ?bool $paused = null;

	/**
	 * This request checks whether the lock is gone.
	 *
	 * @var bool
	 */
	public static bool $probing = false;

	/**
	 * The plugin has just been deactivated: nothing more may be written.
	 *
	 * @var bool
	 */
	public static bool $stopped = false;
}
