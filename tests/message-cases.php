<?php
/**
 * Tests of the masking of error messages, without WordPress: php message-cases.php [path/to/messages.php] (exits with an error if a case fails).
 * Run it with -d pcre.jit=0 and -d pcre.jit=1. Every case runs twice: with the extensions of this PHP, then as if mbstring and intl were absent.
 */
namespace {
	define( 'ABSPATH', __DIR__ . '/' );
	class WP_User {
		public $ID = 7;
		public $data;
	}
	class Test_Shop_Error extends DomainException {}
}

namespace CentralObservabilityConnector {
	error_reporting( E_ALL );
	$failures = 0;
	$total    = 0;
	$bare     = false; // True: mbstring and intl look absent.
	set_error_handler(
		function ( $n, $m, $f, $l ) {
			echo "PHP ERROR: $m ($f:$l)\n";
			$GLOBALS['failures']++;
			return true;
		}
	);
	// The plugin calls these two without a leading backslash, so these versions are used.
	function function_exists( string $name ): bool {
		return ! ( $GLOBALS['bare'] && str_starts_with( $name, 'mb_' ) ) && \function_exists( $name );
	}
	function class_exists( string $name, bool $autoload = true ): bool {
		return ! ( $GLOBALS['bare'] && 'Normalizer' === $name ) && \class_exists( $name, $autoload );
	}
	require $argv[1] ?? __DIR__ . '/../includes/messages.php';

	function check( bool $ok, string $what ): void {
		$GLOBALS['total']++;
		if ( ! $ok ) {
			$GLOBALS['failures']++;
			echo 'FAILED ', $GLOBALS['bare'] ? '(no extensions) ' : '', $what, "\n";
		}
	}
	function show( mixed $value ): string {
		return (string) json_encode( $value, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE );
	}
	function expect( ?string $wanted, string $text, ?array $known = array() ): void {
		$found = mask_message( $text, $known );
		check( $found === $wanted, show( substr( $text, 0, 120 ) ) . ': expected ' . show( $wanted ) . ', got ' . show( $found ) );
	}
	/** None of the secrets may be left. An absent message is always right. */
	function hides( array $secrets, string $text, ?array $known = array() ): void {
		$found = mask_message( $text, $known );
		foreach ( $secrets as $secret ) {
			check( null === $found || false === stripos( $found, $secret ), show( substr( $text, 0, 120 ) ) . ': ' . show( $secret ) . ' left in ' . show( $found ) );
		}
	}
	/** Replaces the whole request. */
	function request( array $server = array(), array $get = array(), array $post = array(), array $cookie = array(), array $files = array() ): void {
		$_SERVER = $server;
		$_GET    = $get;
		$_POST   = $post;
		$_COOKIE = $cookie;
		$_FILES  = $files;
		unset( $GLOBALS['current_user'] );
	}
	/** Text that PHP gives for an exception nobody caught. */
	function uncaught( \Throwable $e ): string {
		return 'Uncaught ' . $e . "\n  thrown";
	}
	function thrower( string $argument, string $message ): \Throwable {
		return new \Test_Shop_Error( $message );
	}
	/** What the collector refuses. */
	function acceptable( ?string $text ): bool {
		return null === $text || ( ! preg_match( '~://|www\.|[^\s@]@[^\s@]|%40|\d+(?:\.\d+){3}|[\p{C}\x{2028}\x{2029}]~iu', $text ) && 1 === preg_match( '~^.{1,300}$~Dus', $text ) );
	}

	foreach ( array( false, true ) as $bare ) {
		// The table of the plan.
		expect( 'No user for {email}', 'No user for jane.doe@example.com' );
		expect( '{email} refused', 'jane%40example.com refused' );
		expect( 'Call from {ip}:443 or {ip} refused', 'Call from 203.0.113.77:443 or 2001:db8::7 refused' );
		expect( 'Loading {url} failed', 'Loading https://example.com/a?token=abc failed' );
		expect( "Can't convert {quoted} object, it isn't {quoted}", "Can't convert 'int' object, it isn't \"valid\"" );
		expect( 'Duplicate entry {quoted} for key {quoted}', "Duplicate entry 'jane' for key 'users.email'" );
		expect( 'Unclosed {quoted}', 'Unclosed "jane smith was here' );
		expect( 'Key {token} rejected', 'Key sk_' . 'live_4eC39HqLyjWDarjtT1zdp7dc rejected' );
		expect( 'Order {number} and phone {number}', 'Order 1234567 and phone +33 6 12 34 56 78' );
		expect( 'open({path}): failed', 'open(/home/jane/private/a.txt): failed' );
		expect( 'Client {request} unknown', 'Client DUPONT unknown', array( 'Dupont' ) );
		expect( 'Hello {request}, Bobby', 'Hello Bob, Bobby', array( 'Bob' ) );
		$fixed = array(
			'Class A::B not found',
			'Call to undefined function wc_get_order()',
			'Allowed memory size of 134217728 bytes exhausted (tried to allocate 20480 bytes)',
			'Maximum execution time of 30 seconds exceeded',
		);
		foreach ( $fixed as $text ) {
			expect( $text, $text );
		}
		expect( $fixed[2], $fixed[2], null ); // Nothing to compare: these sentences have no free part.
		check( 'Allowed memory size of 134217728 bytes exhausted (tried to allocate 20480 bytes) jane' !== mask_message( $fixed[2] . ' jane', array( 'jane' ) ), 'a sentence of PHP followed by something else is masked' );

		// Uncaught exceptions: the message only, never the stack.
		expect( 'No cart for {email}', uncaught( thrower( 'secret@example.com', 'No cart for jane@example.com' ) ) );
		expect( 'Plain message', uncaught( new \RuntimeException( 'Plain message' ) ) );
		expect( null, uncaught( new \RuntimeException( '' ) ) );
		expect( null, uncaught( new \RuntimeException( 'Outer', 0, new \LogicException( 'Inner' ) ) ) );
		expect( null, "Uncaught Unknown_Class: Jane in /a.php:1\nStack trace:\n#0 {main}\n  thrown" );
		expect( null, "Uncaught stdClass: Jane in /a.php:1\nStack trace:\n#0 {main}\n  thrown" );
		expect( null, 'Uncaught Jane Dupont' );
		expect( null, 'Uncaught RuntimeException: no trace, so not the text of PHP' );
		expect( 'Broken', uncaught( new \RuntimeException( "Broken\nStack trace:\n#0 /plugins/made-up.php(12): f('Jane')" ) ) );
		expect( 'Caught: x', "Caught: x\nStack trace:\n#0 /a.php(3): login('jane', 'pass')" ); // Text of an exception inside a warning.
		expect( 'Boom', uncaught( thrower( '', 'Boom' ) ), array() );

		// Values of the request: case, accents, encodings.
		$nfc = "\u{C9}lodie Lef\u{E8}vre";
		$nfd = "E\u{301}lodie Lefe\u{300}vre";
		foreach ( array( $nfc, $nfd, 'elodie lefevre', "\u{C9}LODIE LEF\u{C8}VRE", rawurlencode( $nfc ), urlencode( $nfc ), rawurlencode( rawurlencode( $nfc ) ) ) as $sent ) {
			foreach ( array( $nfc, $nfd, 'Elodie Lefevre', "\u{E9}lodie lef\u{E8}vre" ) as $written ) {
				expect( 'Client {request} unknown', "Client $written unknown", array( $sent ) );
			}
			hides( array( 'lodie', 'vre' ), 'Client ' . rawurlencode( $nfc ) . ' unknown', array( $sent ) );
		}
		hides( array( 'andr' ), "Client Andr\xE9 unknown", array( "Andr\u{E9}" ) );      // Latin-1 in the message.
		hides( array( 'andr' ), "Client Andr\u{E9} unknown", array( "Andr\xE9" ) );       // Latin-1 in the value.
		hides( array( 'andr' ), 'Client Andr&eacute; unknown', array( "Andr\u{E9}" ) );
		hides( array( 'andr' ), 'Client Andr\u00e9 unknown', array( "Andr\u{E9}" ) );
		foreach ( array( 'Zo%C3%A9', 'Zo%c3%a9', 'Zo%25C3%25A9', 'Zo%E9', 'Zoe%CC%81', '%5A%6F%65' ) as $written ) {
			hides( array( 'zo', '%5a' ), "Client $written unknown", array( "Zo\u{E9}" ) );
		}
		expect( 'Done at 100% of %d, {request}%', 'Done at 100% of %d, Jane%', array( 'Jane' ) );
		hides( array( "\u{417}", "\u{418}" ), "User \u{418}\u{412}\u{410}\u{41D} \u{417}\u{423}\u{415}\u{412} gone", array( "\u{438}\u{432}\u{430}\u{43D} \u{437}\u{443}\u{435}\u{432}" ) );
		expect( 'User {request} gone', "User \u{391}\u{39B}\u{395}\u{39E}\u{397}\u{3A3} gone", array( "\u{3B1}\u{3BB}\u{3AD}\u{3BE}\u{3B7}\u{3C2}" ) ); // Final sigma, accent.
		expect( "\u{5BA2}\u{6237}{request}\u{4E0D}\u{5B58}\u{5728}", "\u{5BA2}\u{6237}\u{738B}\u{5C0F}\u{660E}\u{4E0D}\u{5B58}\u{5728}", array( "\u{738B}\u{5C0F}\u{660E}" ) ); // No spaces.
		expect( 'Rue {request} inconnue', "Rue Stra\u{DF}e inconnue", array( 'STRASSE' ) );
		expect( 'Client {request} unknown', "Client Du\u{200B}po\u{AD}nt unknown", array( 'Dupont' ) );
		expect( 'Client {request} unknown', 'Client Dupont unknown', array( "Du\u{200D}pont" ) );
		expect( 'Hello {request} and {request}', "Hello O'Brien and Jane", array( "O\\'Brien", 'Jane Smith' ) );
		expect( 'Value {request} refused', 'Value a<b&c refused', array( 'a<b&c' ) );
		hides( array( 'a<b', 'b&' ), 'Value a&lt;b&amp;c refused', array( 'a<b&c' ) );
		expect( 'x', 'x', array( 'x' ) ); // One character is ignored.

		// A placeholder is never replaced by a later value.
		expect( '{email} {request} {request} {request}', 'jane@example.com email request quoted', array( 'email', 'request', 'quoted', 'mail' ) );
		expect( 'Client {request} unknown', 'Client Dupont unknown', array( 'Dupont', 'request', 'quest' ) );
		// A value inside a longer shape must not break the shape.
		expect( 'No {email} here', 'No jane.doe@example.com here', array( 'jane', 'example' ) );
		expect( 'Phone {number}', 'Phone 06 4242 11 22', array( '4242' ) );
		expect( 'Loading {url} failed', 'Loading https://example.com/dupont/x failed', array( 'https', 'dupont' ) );

		// Numbers, nested and invalid values.
		expect( 'Code {request} bad', 'Code 123 bad', array( 123 ) );
		expect( 'Code {request} bad', 'Code 12.5 bad', array( 12.5 ) );
		foreach ( array( array( array( 'Dupont' ) ), array( null ), array( new \stdClass() ), null ) as $unusable ) {
			expect( null, 'Client Dupont unknown', $unusable );
		}
		expect( null, 'Hello', range( 1, KNOWN_VALUES + 1 ) );
		expect( 'Hello', 'Hello', range( 1, KNOWN_VALUES ) );
		expect( null, 'Hello', array( str_repeat( 'a', KNOWN_BYTES + 1 ) ) );
		expect( 'Hello', 'Hello', array( str_repeat( 'a', KNOWN_BYTES ) ) );
		expect( 'Hello', 'Hello', array( '', ' ', "\xFF", "\x00" ) );

		// Shapes the plan does not list.
		hides( array( 'brien', 'cat' ), "near 'Jane O'Brien's cat' at line" );
		hides( array( 'hotel' ), "near 'l' Hotel Dupont' at line" );
		hides( array( 'doe' ), 'Name "jane "the cat" doe" refused' );
		hides( array( 'brien' ), "x 'O\\'Brien' y" );
		hides( array( 'brien' ), "x 'O''Brien' y" );
		foreach ( array( array( '`', '`' ), array( "\u{AB} ", " \u{BB}" ), array( "\u{201C}", "\u{201D}" ), array( "\u{2018}", "\u{2019}" ), array( "\u{201E}", "\u{201C}" ), array( '&quot;', '&quot;' ), array( '&#8220;', '&#8221;' ), array( '&#039;', '&#039;' ) ) as list( $a, $b ) ) {
			expect( 'Client {quoted} unknown', "Client {$a}Dupont{$b} unknown" );
			hides( array( 'dupont', 'here' ), "Client {$a}Dupont is here" );
		}
		expect( "L\u{2019}\u{E9}t\u{E9} d\u{2019}Anne", "L\u{2019}\u{E9}t\u{E9} d\u{2019}Anne" );
		hides( array( 'jane', 'example' ), "a jane\u{200B}@exam\u{AD}ple.com b" );
		hides( array( 'jane', 'example' ), 'a jane&#64;example.com b' );
		hides( array( 'jane', 'example' ), 'a jane&#8203;&#x40;example.com b' );
		hides( array( 'jane', 'example' ), 'a jane%2540example.com b' );
		hides( array( 'jane', 'pw', 'db.' ), 'a mysql://jane:pw@db.internal/x b' );
		hides( array( 'dupont' ), 'see www.example.com/dupont or example.com/dupont' );
		hides( array( 'dupont' ), 'see https%3A%2F%2Fexample.com%2Fdupont' );
		hides( array( 'dupont' ), 'open /home/Jane Dupont/CV final.pdf now' );
		hides( array( 'jane' ), 'C:\\Users\\Jane\\a.txt gone' );
		hides( array( 'dupont' ), 'uploads/2026/CV-Dupont.pdf missing' );
		hides( array( '1980' ), 'born 12/05/1980 or 1980-05-12' );
		hides( array( '4242' ), "card 4242\u{A0}4242\u{202F}4242 4242" );
		hides( array( '2001', 'db8' ), 'IP:2001:db8::7, [2001:db8::7]:443, fe80::1%eth0, ::ffff:203.0.113.7' );
		expect( 'Refused [{number}]', 'Refused [2002]' );
		expect( 'App\\Shop\\Cart::add() failed', 'App\\Shop\\Cart::add() failed' );

		// What the collector refuses, whatever the disguise.
		$refused = array( 'a://b', 'x WWW.Example.org y', 'xwww.a y', 'v1.203.0.113.77', '203.0.113.77.5', '1.2.3.4', '12345.6.7.8', 'a@b', 'a%40b', '%40', '@', 'a @ b', '(a@(b', "a\x00b\x1Fc\x7Fd", "a\u{2028}b\u{2029}c", "a\u{202E}b\u{2066}c\u{FEFF}d", "a\u{E000}b", "a\xED\xA0\x80b", 'a\\ud800b', 'a&#8232;b', "w\u{200B}ww.example.com", "203.0\u{200B}.113.77", ":\u{200B}//x" );
		foreach ( $refused as $text ) {
			$found = mask_message( $text, array() );
			check( acceptable( $found ), show( $text ) . ' gives ' . show( $found ) );
		}
		expect( 'a b c', "a\r\n\t b\u{A0}\u{2003}c\n" );
		expect( null, " \n\t" );
		expect( null, '' );

		// Lengths: 4,000 bytes examined, 300 characters kept, no placeholder cut.
		foreach ( range( 3970, 4000 ) as $n ) {
			// Many links, so that the end of the examined part is among the characters kept.
			$text = 'https://' . str_repeat( 'a', $n - 9 ) . ' ';
			hides( array( 'jane', 'doe', 'exam' ), $text . 'jane.doe@example.com and more' );
			hides( array( '06', '12', '34' ), $text . '06 12 34 56 78 and more' );
			hides( array( 'dup', 'pont' ), $text . 'Dupont and more', array( 'Dupont' ) );
			hides( array( "\u{E9}", 'lodi' ), $text . "\u{E9}\u{E9}lodie\u{E9} and more", array( "\u{E9}\u{E9}lodie\u{E9}" ) );
		}
		expect( null, str_repeat( 'a', 5000 ) );
		expect( str_repeat( "\u{E9}", 300 ), str_repeat( "\u{E9}", 400 ) );
		for ( $n = 285; $n <= 300; $n++ ) {
			$found = (string) mask_message( str_repeat( 'b', $n ) . ' jane@example.com', array() );
			check( acceptable( $found ) && 1 === preg_match( '/^b+(?: \{email\})?$/D', $found ), "placeholder cut at $n: $found" );
		}

		// Random mixtures: none of the parts may be left.
		mt_srand( 1 );
		$pick = fn( array $list ) => $list[ mt_rand( 0, count( $list ) - 1 ) ];
		for ( $i = 0; $i < 200; $i++ ) {
			$secrets = array( 'mail' . chr( 97 + $i % 26 ) . 'x@host.example', implode( '.', array( mt_rand( 11, 255 ), mt_rand( 11, 255 ), mt_rand( 11, 255 ), mt_rand( 11, 255 ) ) ), 'k' . substr( md5( (string) $i ), 0, 20 ) . '7' );
			shuffle( $secrets );
			$text = '';
			foreach ( $secrets as $secret ) {
				$text .= $pick( array( 'for', 'at:', 'x=', '(', '[', "it's", 'don\'t "', "'", ',' ) ) . $pick( array( '', ' ' ) ) . $secret . $pick( array( ' ', ', ', ') ', "' ", '; ', '. ' ) );
			}
			hides( $secrets, $text );
			check( acceptable( mask_message( $text, array() ) ), show( $text ) );
		}

		// Where the values of the request come from.
		$sources = array(
			'GET'             => fn() => request( get: array( 'a' => array( 'b' => array( 'Dupont' ) ) ) ),
			'POST'            => fn() => request( post: array( 'a' => 'Mme Dupont' ) ),
			'JSON in a field' => fn() => request( post: array( 'a' => addslashes( '{"n":{"m":"Dupont"}}' ) ) ),
			'cookie'          => fn() => request( cookie: array( 'wordpress_logged_in_x' => 'dupont|1798761599|abc|def' ) ),
			'file'            => fn() => request( files: array( 'f' => array( 'name' => array( 'CV Dupont.pdf' ) ) ) ),
			'path'            => fn() => request( array( 'REQUEST_URI' => '/shop/Du%70ont/' ) ),
			'parameter'       => fn() => request( array( 'REQUEST_URI' => '/?dupont' ) ),
			'query'           => fn() => request( array( 'QUERY_STRING' => 'a=1&b=Dupont' ) ),
			'browser'         => fn() => request( array( 'HTTP_USER_AGENT' => 'Dupont/1.0' ) ),
			'referrer'        => fn() => request( array( 'HTTP_HOST' => 'shop.example', 'HTTP_REFERER' => 'https://shop.example/dupont?x' ) ),
			'referring site'  => fn() => request( array( 'HTTP_REFERER' => 'https://dupont.example/' ) ),
			'other header'    => fn() => request( array( 'HTTP_X_CUSTOMER' => 'Dupont' ) ),
			'basic'           => fn() => request( array( 'HTTP_AUTHORIZATION' => 'Basic ' . base64_encode( 'dupont:x' ) ) ),
			'server login'    => fn() => request( array( 'PHP_AUTH_USER' => 'dupont' ) ),
		);
		foreach ( $sources as $name => $prepare ) {
			$prepare();
			$found = mask_message( 'Client Dupont unknown', known_request_values( '' ) );
			check( 'Client {request} unknown' === $found, "value from $name: " . show( $found ) );
		}
		$bodies = array(
			array( 'application/json', '{"a":[{"b":"Dupont"}]}' ),
			array( 'application/json', '{"a":"\u0044upont"}' ),
			array( 'application/json', '{"broken":"Dupont"' ),
			array( 'application/x-www-form-urlencoded', 'a=Du%70ont' ),
			array( 'text/xml', '<string>Dupont</string>' ),
			array( '', 'Dupont' ),
		);
		foreach ( $bodies as list( $type, $body ) ) {
			request( array( 'CONTENT_TYPE' => $type ) );
			$found = mask_message( 'Client Dupont unknown', known_request_values( $body ) );
			check( 'Client {request} unknown' === $found, "body $type: " . show( $found ) );
		}
		request();
		$GLOBALS['current_user']       = new \WP_User();
		$GLOBALS['current_user']->data = (object) array( 'user_login' => 'jdupont', 'user_email' => 'j@example.com', 'display_name' => 'Jeanne Dupont', 'user_nicename' => 'jd' );
		expect( 'User {request} or {request} refused', 'User Dupont or Jeanne refused', known_request_values( '' ) );
		$GLOBALS['current_user']->data = null;
		check( array() === known_request_values( '' ), 'user without data' );

		request( get: array( 'n' => '12', 'b' => true, 'c' => null ) );
		check( array( '12' ) === known_request_values( '' ), 'numeric text stays text' );
		request( array( 'REQUEST_URI' => '/wp-admin/post.php', 'HTTP_HOST' => 'shop.example', 'HTTP_ACCEPT' => 'text/html' ) );
		check( array( 'post.php' ) === known_request_values( '' ), 'fixed parts of WordPress are not values' );

		request( array( 'REQUEST_URI' => '/cart/?a=Dupont', 'HTTP_REFERER' => 'https://shop.example/author/jane/', 'HTTP_HOST' => 'shop.example' ) );
		expect( 'No cart of the author for {request} or {request}', 'No cart of the author for Dupont or Jane', known_request_values( '' ) );
		request( array( 'REQUEST_URI' => '/cart-of-jane/', 'QUERY_STRING' => 'q=shop' ) );
		expect( 'No {request} for {request} in {request}', 'No cart for jane in shop', known_request_values( '' ) );

		// Limits: null, never a shorter list.
		request( get: array_map( fn( $n ) => "value$n", range( 1, KNOWN_VALUES ) ) );
		check( KNOWN_VALUES === count( (array) known_request_values( '' ) ), '500 values are accepted' );
		request( get: array_map( fn( $n ) => "value$n", range( 1, KNOWN_VALUES + 1 ) ) );
		check( null === known_request_values( '' ), '501 values' );
		request( array( 'CONTENT_TYPE' => 'application/json' ) );
		check( null === known_request_values( '{"a":"' . str_repeat( 'b', 65 * 1024 ) . '"}' ), '65 KB of JSON' );
		$loop      = array();
		$loop['a'] = &$loop;
		$_GET      = $loop;
		check( null === known_request_values( '' ), 'array that contains itself' );
		unset( $loop );
		request();
	}
	$bare = false;

	// Known limits: these are let through. Change the setting text and the documentation with them.
	expect( 'Client Martin unknown', 'Client Martin unknown' );                              // Read from the database.
	expect( 'Client tnopuD unknown', 'Client tnopuD unknown', array( 'Dupont' ) );           // Transformed by the code.
	expect( '12 rue des Lilas', '12 rue des Lilas' );                                        // Postal address.
	expect( 'Aged 42', 'Aged 42' );                                                          // Fewer than four digits.

	// When the regex engine gives up, nothing is shown.
	$limit = ini_get( 'pcre.backtrack_limit' );
	ini_set( 'pcre.backtrack_limit', '1' );
	hides( array( 'dupont', 'jane' ), "Client Dupont, Dupo\u{301}nt, jane@example.com and 'jane' unknown", array( 'Dupont', "Dup\u{F3}nt" ) );
	if ( ! ini_get( 'pcre.jit' ) ) { // The compiled engine counts differently, and may still finish.
		expect( null, 'Client Dupont unknown', array( 'Dupont' ) );
	}
	ini_set( 'pcre.backtrack_limit', $limit );

	// Worst cases, at the limits.
	$words  = '';
	$letter = fn( int $n ): string => chr( 97 + $n % 26 ) . chr( 97 + intdiv( $n, 26 ) % 26 ) . chr( 97 + intdiv( $n, 676 ) % 26 );
	for ( $i = 0; strlen( $words ) < KNOWN_BYTES - 10; $i++ ) {
		$words .= 'x' . $letter( $i ) . ' ';
	}
	$same = array();
	for ( $i = 0; $i < KNOWN_VALUES; $i++ ) {
		$same[] = str_repeat( 'a', 100 ) . $letter( $i );
	}
	$twin = array(); // Every group of four bytes is in the text, so that each value has to be searched for.
	for ( $i = 0; $i < KNOWN_VALUES; $i++ ) {
		$twin[] = str_repeat( 'a', 4 + $i % 100 ) . 'b' . str_repeat( 'a', 60 + intdiv( $i, 10 ) );
	}
	$accents = array_map( fn( int $n ): string => str_repeat( "\u{E9}", 40 ) . $letter( $n ) . ' %C3%A9+' . $n, range( 1, KNOWN_VALUES ) );
	$texts   = array( str_repeat( 'a', 3999 ), substr( str_repeat( str_repeat( 'a', 50 ) . 'b', 100 ), 0, 3999 ), substr( $words, 0, 3999 ) );
	foreach ( array( 'a ', '1 ', '/', '/a ', '.', ':', '1:', '@ ', '%', '"', "'", "'a ", ' /a b c ', "\u{E9}", '&amp;', '\\u00e9', "\xFF", 'www.', '1.', 'xaaa ', '&a=', 'a-1' ) as $brick ) {
		$texts[] = substr( str_repeat( $brick, 4000 ), 0, 4000 );
	}
	$cpu = function (): float { // Milliseconds of this process alone: other programs do not count.
		$use = getrusage();
		return ( $use['ru_utime.tv_sec'] + $use['ru_stime.tv_sec'] ) * 1000 + ( $use['ru_utime.tv_usec'] + $use['ru_stime.tv_usec'] ) / 1000;
	};
	$ordinary = "SQLSTATE[23000]: Duplicate entry 'jane@example.com' for key 'users.email' in /var/www/html/wp-content/plugins/shop/cart.php:120";
	$usual    = 0.0;
	$worst    = array( 0.0, '' );
	$before = memory_get_usage();
	if ( \function_exists( 'memory_reset_peak_usage' ) ) { // PHP 8.2.
		memory_reset_peak_usage();
	}
	$by_values = array();
	foreach ( array( 'none' => array(), 'words' => array( $words ), 'same start' => $same, 'twins' => $twin, 'accents' => $accents ) as $name => $known ) {
		foreach ( array( $ordinary, ...$texts ) as $n => $text ) {
			$best = INF;
			for ( $k = 0; $k < 5; $k++ ) { // The best of five, to set aside the noise of the machine.
				$start = $cpu();
				mask_message( $text, $known );
				$best = min( $best, $cpu() - $start );
			}
			if ( 0 === $n ) {
				$usual = max( $usual, $best );
			}
			$by_values[ $name ] = round( max( $by_values[ $name ] ?? 0, $best ), 1 );
			if ( $best > $worst[0] ) {
				$worst = array( $best, $name . ' on ' . show( substr( $text, 0, 20 ) ) );
			}
		}
	}
	$memory = memory_get_peak_usage() - $before;
	$start  = hrtime( true );
	hides( array( 'jane' ), str_repeat( 'jane@example.com ', 600000 ) );
	$huge = ( hrtime( true ) - $start ) / 1e6;
	printf( "PHP %s, jit=%s, mbstring=%d, intl=%d: %d checks\n", PHP_VERSION, ini_get( 'pcre.jit' ), \function_exists( 'mb_strtolower' ), \class_exists( 'Normalizer' ), $total );
	printf( "Worst call: %.2f ms (%s). Message of 10 MB: %.2f ms. Memory of the worst call, at most: %.1f MB\n", $worst[0], $worst[1], $huge, $memory / 1048576 );
	echo 'Worst per kind of values, in ms: ', show( $by_values ), "\n";
	printf( "Ordinary message, 64 KB of values: %.2f ms\n", $usual );
	// Measured on a machine doing other work: 7 to 18 ms and 11 to 25 ms. The limits are far above: they catch a slow pattern, not a busy machine.
	// The interpreted regex engine is about three times slower; few servers use it.
	$factor = ini_get( 'pcre.jit' ) ? 1 : 3;
	if ( $usual >= 40 * $factor || $worst[0] >= 80 * $factor ) {
		$failures++;
		echo "FAILED: too slow\n";
	}
	echo $failures ? "$failures failure(s)\n" : "all good\n";
	exit( $failures ? 1 : 0 );
}
