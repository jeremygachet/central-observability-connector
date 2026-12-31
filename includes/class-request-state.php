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
