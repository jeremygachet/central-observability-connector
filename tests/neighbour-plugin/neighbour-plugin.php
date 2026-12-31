<?php
/**
 * Plugin Name: Neighbour plugin
 * Description: For the tests only: causes errors, adds routes, behaves badly. Never shipped.
 * Version: 1.0.0
 */

// Chooses the address of the visitor: in the disposable site, every visit comes from the same Docker address.
if ( isset( $_SERVER['HTTP_X_TEST_IP'] ) ) {
	$_SERVER['REMOTE_ADDR'] = $_SERVER['HTTP_X_TEST_IP'];
}
// Replaces the public list with a local file: the tests never call the real server.
add_filter( 'pre_http_request', function ( $previous, $args, $url ) {
	$name = basename( $url );
	if ( 'ipsum.txt' !== $name || 'raw.githubusercontent.com' !== parse_url( $url, PHP_URL_HOST ) ) {
		return $previous;
	}
	$folder = WP_CONTENT_DIR . '/test-lists/';
	if ( ! is_file( $folder . $name ) ) {
		return new WP_Error( 'test', 'no such list' );
	}
	$body = file_get_contents( $folder . $name );
	$etag = '"' . md5( $body ) . '"';
	$code = is_file( $folder . 'redirect' ) ? 302 : ( ( $args['headers']['If-None-Match'] ?? '' ) === $etag ? 304 : 200 );
	file_put_contents( $folder . 'log', wp_json_encode( array( $name, $code, $args['redirection'], $args['limit_response_size'], $args['user-agent'] ) ) . "\n", FILE_APPEND );
	$body = 200 === $code ? substr( $body, 0, $args['limit_response_size'] ?? PHP_INT_MAX ) : '';
	if ( $args['stream'] ) {
		file_put_contents( $args['filename'], $body );
	}
	return array( 'response' => array( 'code' => $code, 'message' => '' ), 'headers' => array( 'etag' => $etag ), 'cookies' => array(),
		'filename' => $args['filename'], 'body' => $args['stream'] ? '' : $body );
}, 10, 3 );
// Like some plugins: a blank line as soon as it is loaded, or the REST API opened too early.
if ( isset( $_SERVER['HTTP_X_TEST_MEMORY'] ) ) {
	ini_set( 'memory_limit', $_SERVER['HTTP_X_TEST_MEMORY'] );
}
if ( get_option( 'test_blank_line' ) ) {
	echo "\n";
}
/** An exception whose text starts with its message, not with the name of its class. */
class Test_Talkative_Exception extends Exception {
	public function __toString(): string {
		return $this->getMessage();
	}
}
/** Outgoing calls. "web" is the container itself. The visitor names the kind of call, not the host, except with "test_call_host". */
function test_calls( $kinds ) {
	$server = '/wp-content/plugins/neighbour-plugin/server.php?email=jane.doe@example.com&token=secret-message&';
	$calls  = array(
		'good'        => "http://web{$server}status=200",
		'slow'        => "http://web{$server}ms=1100",
		'refused'     => "http://web{$server}status=503",
		'closed'      => 'http://db:9/secret-message',
		'dns'         => 'http://secret-user:secret-message@nowhere.invalid/secret-message',
		'timeout'     => "http://web{$server}ms=3000",
		'tls'         => 'https://web:80/secret-message',
		'blocked'     => 'http://blocked.example/secret-message',
		'invalid'     => 'secret-message',
		'nonblocking' => 'http://db:9/secret-message',
		'answered'    => 'http://answered.example/secret-message',
		'address'     => 'http://127.0.0.1:9/secret-message',
		'chosen'      => 'http://' . wp_unslash( $_REQUEST['test_call_host'] ?? '' ) . ':9/',
		'json'        => 'http://' . ( json_decode( file_get_contents( 'php://input' ) )->host ?? '' ) . ':9/',
	);
	foreach ( explode( ',', $kinds ) as $kind ) {
		'blocked' === $kind && define( 'WP_HTTP_BLOCK_EXTERNAL', true );
		wp_remote_get( $calls[ $kind ], array( 'timeout' => 'timeout' === $kind ? 1 : 5, 'blocking' => 'nonblocking' !== $kind ) );
	}
}
add_filter( 'pre_http_request', fn( $previous, $args, $url ) => str_contains( $url, 'answered.example' ) ? new WP_Error( 'test', 'secret-message' ) : $previous, 10, 3 );
// The tests give this name an address of the container itself, which WordPress refuses otherwise.
add_filter( 'http_request_host_is_external', fn( $external, $host ) => $external || 'jane-doe.example' === $host, 10, 2 );
/** Errors that do not stop PHP, then what this page saw of them. Handlers: see the Warnings class in test_plugin.py. */
function test_errors( $kinds ) {
	$caught = array();
	foreach ( explode( ',', $kinds ) as $kind ) {
		try {
			switch ( $kind ) {
				case 'missing':
					$none = array();
					$none['jane-doe'];
					break;
				case 'user':
					trigger_error( 'Stock of jane.doe@example.com is low', E_USER_WARNING );
					break;
				case 'silenced':
					@trigger_error( 'secret-message', E_USER_WARNING );
					@file_get_contents( '/secret-message' );
					break;
				case 'notice':
					trigger_error( 'secret-message', E_USER_NOTICE );
					break;
				case 'deprecated':
					trigger_error( 'secret-message', E_USER_DEPRECATED );
					break;
				case 'storm':
					ini_set( 'log_errors', '0' );
					for ( $i = 0; $i < 10000; $i++ ) {
						trigger_error( "secret-message $i", E_USER_WARNING );
					}
					break;
				case 'temporary': // A handler that hides everything for a moment.
					set_error_handler( fn() => true );
					trigger_error( 'secret-message', E_USER_WARNING );
					restore_error_handler();
					break;
				case 'above': // A handler that calls the one before it, and stays.
					$before = set_error_handler( function ( ...$error ) use ( &$before ) {
						return $before ? $before( ...$error ) : false;
					} );
					break;
			}
		} catch ( Throwable $e ) {
			$caught[] = array( get_class( $e ), $e->getMessage(), $e->getLine() );
		}
	}
	$handler = set_error_handler( null );
	$last    = error_get_last();
	echo 'report=' . wp_json_encode( array( $caught, $GLOBALS['test_handled'] ?? null, $last ? array( $last['type'], $last['message'], $last['line'] ) : null ) )
		. ' handler=' . ( is_string( $handler ) ? $handler : gettype( $handler ) );
	exit;
}
function test_deep( $secret, $more ) {
	if ( ! $more ) {
		throw new DomainException( 'secret-message' );
	}
	test_deep( $secret, $more - 1 );
}
// Scheduled tasks that end badly, or that WordPress cannot reschedule or remove.
add_action( 'test_task_exception', fn() => apply_filters( 'test_inner_filter', test_deep( 'secret-argument', 1 ) ) );
add_action( 'test_task_memory', function () {
	ini_set( 'memory_limit', '64M' );
	$x = array();
	while ( true ) {
		$x[] = str_repeat( 'x', 100000 );
	}
} );
add_action( 'test_task_exit', fn() => exit );
// An error before the tasks, in a hook whose name is also in a global variable, as any plugin may leave one.
foreach ( array( 'init', 'wp_loaded' ) as $test_hook ) {
	add_action( $test_hook, function () use ( $test_hook ) {
		if ( ( $_GET['test_global_hook'] ?? '' ) === $test_hook ) {
			$GLOBALS['hook'] = $test_hook;
			throw new LogicException( 'secret-message' );
		}
	} );
}
// Only ours: WordPress adds its own tasks on every visit where they are missing.
add_filter( 'pre_reschedule_event', fn( $result, $event ) => isset( $_GET['test_no_reschedule'] ) && str_starts_with( $event->hook, 'test_' ) ? false : $result, 10, 2 );
add_filter( 'pre_unschedule_event', fn( $result, $time, $hook ) => isset( $_GET['test_no_unschedule'] ) && str_starts_with( $hook, 'test_' ) ? false : $result, 10, 3 );
add_filter( 'centobs_trusted_rest_namespaces', function ( $namespaces ) {
	if ( isset( $_SERVER['HTTP_X_TEST_BROKEN_FILTER'] ) ) {
		throw new LogicException( 'secret-message' );
	}
	return isset( $_SERVER['HTTP_X_TEST_TRUST'] ) ? array_merge( $namespaces, array( 'neighbour/v1' ) ) : $namespaces;
} );
add_filter( 'centobs_rest_namespace_name', fn( $name ) => $_SERVER['HTTP_X_TEST_NAME'] ?? $name );
add_action( 'init', function () {
	if ( get_option( 'test_early_rest' ) ) {
		rest_get_server();
	}
	if ( isset( $_GET['test_talkative'] ) ) {
		throw new Test_Talkative_Exception( $_GET['test_talkative'] );
	}
	if ( isset( $_GET['test_open_transaction'] ) ) {
		$GLOBALS['wpdb']->query( 'START TRANSACTION' );
	}
	if ( isset( $_GET['test_basedir'] ) ) {
		// The temporary folder becomes forbidden, as with some hosts; "strict": index.php too, which is in every stack.
		$allowed = array_diff( glob( ABSPATH . '*' ), array( ABSPATH . 'index.php' ) );
		ini_set( 'open_basedir', 'strict' === $_GET['test_basedir'] ? implode( ':', $allowed ) : '/var/www/html' );
		'strict' === $_GET['test_basedir'] && define( 'WP_SANDBOX_SCRAPING', true ); // The error page of WordPress would look for a forbidden file before us.
	}
	register_post_type( 'book', array( 'public' => true, 'has_archive' => true, 'show_in_rest' => true, 'rest_base' => 'books', 'label' => 'Books' ) );
	if ( isset( $_GET['test_session'] ) ) {
		$GLOBALS['wpdb']->query( 'SET SESSION lock_wait_timeout = 77, SESSION innodb_lock_wait_timeout = 33' );
		// Registered after the one of the plugin under test, so it runs after its write.
		register_shutdown_function( function () {
			echo 'waits=' . implode( ',', $GLOBALS['wpdb']->get_row( 'SELECT @@lock_wait_timeout, @@innodb_lock_wait_timeout', ARRAY_N ) );
		} );
	}
	if ( isset( $_GET['test_transaction'] ) ) {
		$GLOBALS['wpdb']->query( 'START TRANSACTION' );
		update_option( 'test_unfinished', '1' );
		throw new LogicException( 'secret-message' );
	}
	if ( isset( $_GET['test_exception'] ) ) {
		throw new DomainException( 'secret-message jane.doe@example.com' );
	}
	if ( isset( $_GET['test_message'] ) ) {
		throw new DomainException( $_GET['test_message'] );
	}
	if ( isset( $_GET['test_changed'] ) ) { // As plugins do once a form is handled. PHP keeps no other copy of a form with files.
		$_POST = $_REQUEST = $_COOKIE = $_FILES = array();
		$_SERVER['REQUEST_URI'] = '/';
		unset( $_SERVER['QUERY_STRING'], $_SERVER['HTTP_REFERER'] );
	}
	if ( isset( $_GET['test_filled'] ) ) {
		$_POST['test'] = 'x';
	}
	if ( isset( $_GET['test_logout'] ) ) {
		wp_logout();
	}
	if ( isset( $_GET['test_client'] ) ) {
		throw new DomainException( 'Client Dupont unknown, see jane.doe@example.com' ); // Whatever the visitor sent.
	}
	if ( isset( $_GET['test_deep'] ) ) {
		// php.ini-production hides the arguments; the PHP default, and the official images, show them.
		ini_set( 'zend.exception_ignore_args', '0' );
		ini_set( 'zend.exception_string_param_max_len', '15' );
		register_shutdown_function( fn() => print 'argument ' . ( str_contains( error_get_last()['message'], "test_deep('secret-argument'" ) ? 'shown' : 'hidden' ) );
		test_deep( 'secret-argument', 14 );
	}
	if ( isset( $_GET['test_call'] ) ) {
		test_calls( $_GET['test_call'] );
	}
	if ( isset( $_GET['test_errors'] ) ) {
		test_errors( $_GET['test_errors'] );
	}
	if ( isset( $_GET['test_mail'] ) ) {
		for ( $i = 0; $i < (int) $_GET['test_mail']; $i++ ) {
			wp_mail( 'jane.doe@example.com', 'secret-message', 'secret-message' ); // The container has no mail server.
		}
	}
	if ( isset( $_GET['test_previous'] ) ) {
		throw new RuntimeException( 'secret-message', 0, new DomainException( 'secret-message' ) );
	}
	if ( isset( $_GET['test_generated_file'] ) ) {
		$file = __DIR__ . '/' . $_GET['test_generated_file'] . '/jane-doe.php'; // Some plugins name a generated file after a visitor.
		wp_mkdir_p( dirname( $file ) );
		file_put_contents( $file, '<?php throw new LogicException();' );
		require $file;
	}
	if ( isset( $_GET['test_missing_function'] ) ) {
		test_absent_function_secret_message();
	}
	if ( isset( $_GET['test_memory'] ) ) {
		ini_set( 'memory_limit', '64M' );
		$x = array();
		if ( 'global' === $_GET['test_memory'] ) {
			$x = &$GLOBALS['test_held']; // Unlike a local variable, still held at the end.
		}
		while ( true ) {
			$x[] = str_repeat( 'x', 100000 );
		}
	}
} );
// A page that breaks late, then a deprecation in "shutdown" that hides the fatal error.
add_action( 'wp_footer', function () {
	if ( isset( $_GET['test_late'] ) ) {
		throw new RuntimeException( 'secret-message' );
	}
} );
add_action( 'shutdown', function () {
	if ( isset( $_GET['test_exit'] ) ) {
		exit;
	}
	if ( isset( $_GET['test_broken_end'] ) ) {
		throw new RuntimeException( 'secret-message' );
	}
	if ( ! isset( $_GET['test_reader'] ) ) {
		@trigger_error( 'secret-message', E_USER_DEPRECATED );
	}
} );
add_action( 'rest_api_init', function () {
	$open   = array( 'callback' => fn() => array( 'ok' => true ), 'permission_callback' => '__return_true' );
	$closed = array( 'callback' => fn() => array(), 'permission_callback' => '__return_false' );
	register_rest_route( 'neighbour/v1', '/item/(?P<id>[\d]+)/(?P<name>(?:a|b)[^/]*)', $open );
	register_rest_route( 'neighbour/v1', '/hook/9f8e7d6c5b4a39281706abcdef', $open );
	register_rest_route( 'neighbour/v1', '/optional/9f8e7d6c5b4a39281706abcdef(?:/(?P<id>\d+))?', $open );
	register_rest_route( 'hook-9f8e7d6c5b/v1', '/jane-doe', $open );
	register_rest_route( 'neighbour/v1', '/closed/(?P<id>\d+)', $closed );
	register_rest_route( 'wp/v2', '/clients/jane-doe', $open );
	register_rest_route( 'wp/v2', '/(?P<secret>zz[a-z]+)/jane', $open );
	register_rest_route( 'neighbour/v1', '/internal', array(
		'callback'            => fn() => rest_do_request( new WP_REST_Request( 'GET', '/wp/v2/types' ) ),
		'permission_callback' => '__return_true',
	) );
} );
// Like some plugins: leaves for its own page while it is being deactivated.
register_deactivation_hook( __FILE__, function () {
	if ( get_option( 'test_redirect' ) ) {
		wp_redirect( admin_url( 'index.php' ) );
		exit;
	}
} );
add_action( 'wp_ajax_nopriv_test', fn() => wp_send_json_success() );
