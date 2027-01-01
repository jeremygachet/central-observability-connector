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
	function wp_convert_hr_to_bytes( $value ) {
		return (int) $value * ( array( 'k' => 1024, 'm' => 1048576, 'g' => 1073741824 )[ strtolower( substr( $value, -1 ) ) ] ?? 1 );
	}
	/** A few letters of the real function, which knows several hundred. */
	function remove_accents( $text, $locale = '' ) {
		return 'en_US' === $locale ? strtr( $text, array( 'é' => 'e', 'É' => 'E', 'è' => 'e', 'È' => 'E', 'ó' => 'o', 'ø' => 'o', 'Ø' => 'O', 'ß' => 's', 'ü' => 'u' ) ) : 'wrong locale';
	}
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
	// The plugin calls functions without a leading backslash, so these versions are used.
	$without_accents = false; // True: WordPress stopped before loading remove_accents().
	function function_exists( string $name ): bool {
		return ! ( $GLOBALS['bare'] && str_starts_with( $name, 'mb_' ) ) && ! ( $GLOBALS['without_accents'] && 'remove_accents' === $name ) && \function_exists( $name );
	}
	function class_exists( string $name, bool $autoload = true ): bool {
		return ! ( $GLOBALS['bare'] && 'Normalizer' === $name ) && \class_exists( $name, $autoload );
	}
	require dirname( $argv[1] ?? __DIR__ . '/../includes/messages.php' ) . '/class-request-state.php';
	require $argv[1] ?? __DIR__ . '/../includes/messages.php';

	// Run by this same file: memory really exhausted, by blocks of $argv[3] bytes, then a message masked at shutdown.
	if ( isset( $argv[3] ) ) {
		error_reporting( 0 );
		restore_error_handler();
		ini_set( 'memory_limit', '32M' );
		for ( $i = 0; $i < 500; $i++ ) {
			$_POST[ "k$i" ] = "valeur \u{E9}" . md5( (string) $i ) . str_repeat( " zz$i", 14 );
		}
		$kept = array();
		register_shutdown_function(
			function () use ( $argv ) {
				$message = 'fixed' === $argv[2] ? error_get_last()['message'] : 'Client Dupont unknown';
				echo show( mask_message( $message ) );
			}
		);
		register_shutdown_function( fn() => print( ' next function ran' ) );
		while ( true ) {
			$kept[] = str_repeat( 'x', (int) $argv[3] ) . count( $kept );
		}
	}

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
	function expect( ?string $wanted, string $text, array $known = array() ): void {
		$found = mask_message( $text, $known );
		check( $found === $wanted, show( substr( $text, 0, 120 ) ) . ': expected ' . show( $wanted ) . ', got ' . show( $found ) );
	}
	/** None of the secrets may be left. An absent message is always right. */
	function hides( array $secrets, string $text, array $known = array() ): void {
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
		Request_State::$users = array();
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
		expect( "Can't convert {quoted}", "Can't convert 'int' object, it isn't \"valid\"" );
		expect( 'Duplicate entry {quoted}', "Duplicate entry 'jane' for key 'users.email'" );
		expect( 'Unclosed {quoted}', 'Unclosed "jane smith was here' );
		// In two pieces: a false key, which would look like a real one to the tools that search for secrets.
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
		foreach ( array( $nfc, $nfd, 'elodie lefevre', "\u{C9}LODIE LEF\u{C8}VRE", rawurlencode( $nfc ), urlencode( $nfc ), rawurlencode( rawurlencode( $nfc ) ), '&Eacute;lodie Lef&egrave;vre' ) as $sent ) {
			foreach ( array( $nfc, $nfd, 'Elodie Lefevre', "\u{E9}lodie lef\u{E8}vre", rawurlencode( $nfc ), rawurlencode( rawurlencode( $nfc ) ), urlencode( $nfc ), 'Lef&egrave;vre &Eacute;lodie' ) as $written ) {
				hides( array( 'lodie', 'vre' ), "Client $written unknown", array( $sent ) );
				check( null !== mask_message( "Client $written unknown", array( $sent ) ), "$written, $sent: a message is expected" );
			}
		}
		// Every name that starts like a "%XX" sequence.
		foreach ( array( 'Beatrice', 'Daniel', 'Caroline', 'Adele', 'Fanny', 'Bea' ) as $name ) {
			foreach ( array( "LIKE %$name% failed", "100%$name failed", "LIKE %25$name%25 failed" ) as $text ) {
				hides( array( substr( $name, 1 ) ), $text, array( $name ) );
				hides( array( substr( $name, 1 ) ), $text, array( "%$name" ) );
			}
		}
		expect( 'LIKE {request}% failed', 'LIKE %Beatrice% failed', array( 'Beatrice' ) );
		expect( 'LIKE {request}% failed', 'LIKE %5Dupont% failed', array( 'Dupont' ) ); // "%5D" is a real character: the name is only in the text as written.
		foreach ( array( 'Zo%C3%A9', 'Zo%c3%a9', 'Zo%25C3%25A9', 'Zo%E9', 'Zoe%CC%81', '%5A%6F%65' ) as $written ) {
			hides( array( 'zo', '%5a' ), "Client $written unknown", array( "Zo\u{E9}" ) );
		}
		expect( 'Done at 100% of %d, {request}%', 'Done at 100% of %d, Jane%', array( 'Jane' ) );
		// Text that cannot be read for certain: no message.
		foreach ( array( "Andr\xE9", "Andr\u{C3}\u{A9}", 'Andr\\u00e9', 'Andr\\\\u00e9', 'Andru00e9', 'Andr\\xC3\\xA9', 'Andr=C3=A9', 'Andr&amp;amp;eacute;', 'A&nbsp;B', 'A&#32;B', 'A&#8203;B', 'A&unknown;B' ) as $written ) {
			expect( null, "Client $written unknown" );
		}
		foreach ( array( "Andr\xE9", 'Andr%E9', 'Andr\\u00e9' ) as $sent ) {
			expect( null, "Client Andr\u{E9} unknown", array( $sent ) );
		}
		// A script with other letters needs mbstring and intl.
		$written = array( "User \u{418}\u{412}\u{410}\u{41D} gone" => "\u{438}\u{432}\u{430}\u{43D}", "User \u{391}\u{39B}\u{395}\u{39E}\u{397}\u{3A3} gone" => "\u{3B1}\u{3BB}\u{3AD}\u{3BE}\u{3B7}\u{3C2}" );
		foreach ( $written as $text => $sent ) {
			expect( $bare ? null : 'User {request} gone', $text, array( $sent ) );
		}
		// The end of a line written as two characters, right before a name too short to be looked for inside a word.
		foreach ( array( '\n', '\r', '\t', '\r\n' ) as $end ) {
			foreach ( array( 'Bob', 'Ed', "Zo\u{E9}" ) as $name ) {
				hides( array( $name ), "line{$end}$name unknown", array( $name ) );
				hides( array( $name ), "line$end" . rawurlencode( $name ) . ' unknown', array( $name ) );
			}
			expect( "line{$end}Bob unknown", "line{$end}Bob unknown", array( 'Jane' ) );
		}
		// Scripts without spaces: the whole word goes as soon as the visitor sent some text of that kind.
		foreach ( array( "\u{738B}\u{5C0F}\u{660E}", rawurlencode( "\u{738B}\u{5C0F}\u{660E}" ), rawurlencode( rawurlencode( "\u{738B}\u{5C0F}\u{660E}" ) ), '&#29579;&#23567;&#26126;', "\u{6211}\u{662F}\u{738B}\u{5C0F}\u{660E}" ) as $sent ) {
			expect( $bare ? null : 'User {request} unknown', "User \u{5BA2}\u{738B}\u{5C0F}\u{660E}\u{4E0D} unknown", array( $sent ) );
		}
		hides( array( 'stra' ), "Rue Stra\u{DF}e inconnue", array( "Stra\u{DF}e" ) );
		hides( array( 'S' . "\u{F8}" ), "Client S\u{F8}ren unknown", array( 'SOREN' ) );
		expect( 'Client {request} unknown', "Client Du\u{200B}po\u{AD}nt unknown", array( 'Dupont' ) );
		expect( 'Client {request} unknown', 'Client Dupont unknown', array( "Du\u{200D}pont" ) );
		hides( array( 'brien', 'jane' ), "Hello O'Brien and Jane", array( "O\\'Brien", 'Jane Smith' ) );
		expect( 'Client user_{request} unknown', 'Client user_dupont2 unknown', array( 'Dupont' ) );
		expect( 'Value {request} refused', 'Value a<b&c refused', array( 'a<b&c' ) );
		expect( 'Value {request} refused', 'Value a&lt;b&amp;c refused', array( 'a<b&c' ) );
		expect( 'Password {request} refused', 'Password !$-a%? refused', array( '!$-a%?' ) ); // No word in it.
		expect( 'Password {request} refused', 'Password $\\-!? refused', array( addslashes( '$\\-!?' ) ) ); // As WordPress adds slashes.
		expect( 'x', 'x', array( 'x' ) ); // One character is ignored.
		$without_accents = true;
		expect( $bare ? null : 'Client {request} unknown', "Client Andr\u{E9} unknown", array( "Andr\u{E9}" ) );
		expect( 'Client {request} unknown', 'Client Andre unknown', array( 'Andre' ) );
		$without_accents = false;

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
		foreach ( array( array( array( 'Dupont' ) ), array( null ), array( new \stdClass() ) ) as $unusable ) {
			expect( null, 'Client Dupont unknown', $unusable );
		}
		expect( null, 'Hello', range( 1, KNOWN_VALUES + 1 ) );
		expect( 'Hello', 'Hello', range( 1, KNOWN_VALUES ) );
		expect( null, 'Hello', array( str_repeat( 'a', KNOWN_BYTES + KNOWN_VALUES + 1 ) ) );
		expect( 'Hello', 'Hello', array( str_repeat( 'a', KNOWN_BYTES ) ) );
		expect( 'Hello', 'Hello', array( '', ' ', "\x00" ) );

		// Shapes the plan does not list.
		hides( array( 'brien', 'cat' ), "near 'Jane O'Brien's cat' at line" );
		hides( array( 'hotel' ), "near 'l' Hotel Dupont' at line" );
		hides( array( 'doe' ), 'Name "jane "the cat" doe" refused' );
		hides( array( 'brien' ), "x 'O\\'Brien' y" );
		hides( array( 'brien' ), "x 'O''Brien' y" );
		foreach ( array( array( '`', '`' ), array( "\u{AB} ", " \u{BB}" ), array( "\u{201C}", "\u{201D}" ), array( "\u{2018}", "\u{2019}" ), array( "\u{201B}", "\u{2019}" ), array( "\u{201E}", "\u{201C}" ), array( "\u{FF02}", "\u{FF02}" ), array( "\u{300C}", "\u{300D}" ), array( "\u{300A}", "\u{300B}" ), array( "\u{301D}", "\u{301F}" ), array( '&quot;', '&quot;' ), array( '&#8220;', '&#8221;' ), array( '&#039;', '&#039;' ) ) as list( $a, $b ) ) {
			expect( 'Client {quoted} unknown', "Client {$a}Dupont{$b} unknown" );
			hides( array( 'dupont', 'here' ), "Client {$a}Dupont is here" );
		}
		// One quoted part, from the first mark to the last.
		$quotes = array(
			"near 'cat', Dupont (Paris)' at line 1",
			"near 's order', 12, Dupont!)' at line 1",
			"near 'x') OR name = Dupont) LIMIT 1' at line 1",
			"near 'x' and ' Dupont",
			"near 'a 'b' c,'Dupont",
			"near 'a 'b' c ' Dupont",
			"near 'x':'(Dupont",
			"near 'd'Dupont' at line 1",
			"Compte d'Dupont' inconnu",
			"Illegal value _utf8mb4'Dupont' for column",
			"\u{7528}\u{6237}'Dupont'\u{4E0D}\u{5B58}\u{5728}",
			"\u{7528}\u{6237}\"Dupont\"\u{4E0D}\u{5B58}\u{5728}",
			'{\\"name\\":\\"Dupont\\"} bad',
			"INSERT INTO `a` (`b`) VALUES ('O\\'Brien','Dupont') made by require('x.php')",
		);
		foreach ( $quotes as $text ) {
			hides( array( 'dupont' ), $text );
		}
		// Apostrophes of English and French are not quotes.
		foreach ( array( "Can't, isn't, it's, they're, we've, he'll, I'd, I'm", "L'utilisateur n'existe pas, aujourd'hui jusqu'ici", "L\u{2019}\u{E9}t\u{E9} d\u{2019}Anne qu\u{2019}il" ) as $text ) {
			expect( $text, $text );
		}
		// PHP writes "function(argument): ", with spaces in the argument.
		$calls = array(
			'scandir(/home/Jean Dupont): Failed to open directory'                    => 'scandir({path}): Failed to open directory',
			'copy(CV Dupont.pdf): Failed to open stream'                             => 'copy({path}): Failed to open stream',
			'unlink(/x/CV (Dupont): final.pdf): No such file or directory'            => 'unlink({path}): No such file or directory',
			'file_get_contents(https://api.x.com/?q=Jean Dupont): Failed to open'    => 'file_get_contents({path}): Failed to open',
			'rmdir(Mme Jeanne Dupont)'                                               => 'rmdir({path})',
			'f(a) then fopen(CV de Jeanne Dupont'                                   => 'f(a) then fopen({path}',
			'fopen(CV de Jeanne Dupont'                                              => 'fopen({path}',
			'strlen(): Argument #1 ($string) must be of type string, array given'    => 'strlen(): Argument #1 ($string) must be of type string, array given',
			'Shop\\Cart::add(): Argument #2 ($count) must be of type int'            => 'Shop\\Cart::add(): Argument #2 ($count) must be of type int',
		);
		foreach ( $calls as $text => $wanted ) {
			expect( $wanted, $text );
		}
		expect( 'hash {token} bad', 'hash $2y$10$abcdef.GhIjKl12.mnOpQr.StUvWx34.yzABCD.EfGhIj56.kLmNo bad' );
		expect( 'hash {token} bad', 'hash $P$BZxcvb12.Qwert34.Asdfg56.poiuy78 bad' );
		hides( array( 'jane' ), 'mail jane=40example.com' );
		hides( array( 'jane' ), 'mail jane @ example.com or jane @example.com' );
		hides( array( 'beef' ), 'from dead:beef::cafe refused' );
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
			hides( array( "\u{E9}\u{E9}", 'lodi' ), $text . "\u{E9}\u{E9}lodie\u{E9} and more", array( "\u{E9}\u{E9}lodie\u{E9}" ) );
		}
		expect( null, str_repeat( 'a', 5000 ) );
		expect( trim( str_repeat( "\u{E9} ", 150 ) ), str_repeat( "\u{E9} ", 400 ) ); // Characters, not bytes.
		expect( null, str_repeat( 'a ', 524289 ) );
		expect( 'A {request} b', 'A ' . str_repeat( 'b', 65 ) . ' b', array() ); // Too long a word to be compared.
		for ( $n = 285; $n <= 300; $n++ ) {
			$found = (string) mask_message( substr( str_repeat( 'b ', 200 ), 0, $n ) . ' jane@example.com', array() );
			check( acceptable( $found ) && 1 === preg_match( '/^[b ]+(?:\{email\})?$/D', $found ), "placeholder cut at $n: $found" );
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
			'forwarded'       => fn() => request( array( 'HTTP_X_FORWARDED_FOR' => 'dupont.example' ) ),
			'basic'           => fn() => request( array( 'HTTP_AUTHORIZATION' => 'Basic ' . base64_encode( 'dupont:x' ) ) ),
			'any header'      => fn() => request( array( 'HTTP_X_CUSTOMER' => 'Dupont' ) ),
			'origin'          => fn() => request( array( 'HTTP_ORIGIN' => 'https://dupont.example' ) ),
			'proxy'           => fn() => request( array( 'HTTP_HOST' => 'shop.example', 'HTTP_X_FORWARDED_HOST' => 'dupont.example' ) ),
			'file header'     => fn() => request( array( 'HTTP_CONTENT_DISPOSITION' => 'attachment; filename="CV Dupont.pdf"' ) ),
			'redirected login' => fn() => request( array( 'REDIRECT_REMOTE_USER' => 'dupont' ) ),
			'certificate'     => fn() => request( array( 'SSL_CLIENT_S_DN_CN' => 'Jeanne Dupont' ) ),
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
		$GLOBALS['current_user'] = new \WP_User(); // Another account since, as after wp_logout().
		$GLOBALS['current_user']->ID = 0;
		expect( 'User {request} or {request} refused', 'User Dupont or Jeanne refused', known_request_values( '' ) );
		for ( $i = 8; $i <= 28; $i++ ) {
			$GLOBALS['current_user']     = new \WP_User();
			$GLOBALS['current_user']->ID = $i;
			remember_user();
		}
		check( null === known_request_values( '' ), 'too many accounts' );
		request();
		$GLOBALS['current_user']       = new \WP_User();
		$GLOBALS['current_user']->data = null;
		check( array() === known_request_values( '' ), 'user without data' );

		foreach ( array( 'CONTENT_TYPE', 'REQUEST_URI', 'HTTP_HOST', 'HTTP_REFERER', 'HTTP_AUTHORIZATION' ) as $name ) {
			request( array( $name => array( 'x' ) ), array( 'a' => 'b' ) );
			check( array( 'b' ) === known_request_values( '' ), "$name as an array" );
		}
		request( get: array( 'a' => new \ArrayObject( array( 'Dupont' ) ) ) );
		check( null === known_request_values( '' ), 'an object cannot be read for certain' );
		request( get: array( 'a' => new \Exception( 'Dupont' ) ) );
		check( null === known_request_values( '' ), 'an object is not converted to text, which would run its code' );
		request( get: array( 'n' => '12', 'b' => true, 'c' => null ) );
		check( array( '12' ) === known_request_values( '' ), 'numeric text stays text' );
		request( array( 'REQUEST_URI' => '/wp-admin/post.php', 'HTTP_HOST' => 'shop.example', 'HTTP_ACCEPT' => 'text/html' ) );
		check( array( 'post.php' ) === known_request_values( '' ), 'fixed parts of WordPress are not values' );

		// Headers that every browser or proxy sends, and the name of our own site.
		$own = array( 'HTTP_HOST' => 'shop.example', 'HTTP_X_FORWARDED_HOST' => 'shop.example', 'HTTP_ORIGIN' => 'https://shop.example', 'HTTP_REFERER' => 'https://shop.example/' );
		$all = array( 'ACCEPT_LANGUAGE', 'ACCEPT_ENCODING', 'CONNECTION', 'CACHE_CONTROL', 'PRAGMA', 'SEC_FETCH_MODE', 'SEC_CH_UA', 'UPGRADE_INSECURE_REQUESTS', 'IF_NONE_MATCH', 'DNT', 'CONTENT_TYPE', 'X_FORWARDED_PROTO', 'COOKIE' );
		request( $own + array_fill_keys( array_map( fn( $name ) => "HTTP_$name", $all ), 'ordinary' ) );
		check( array() === known_request_values( '' ), 'ordinary headers are not values: ' . show( known_request_values( '' ) ) );

		request( array( 'REQUEST_URI' => '/cart/?a=Dupont', 'HTTP_REFERER' => 'https://shop.example/author/jane/', 'HTTP_HOST' => 'shop.example' ) );
		expect( 'No cart of the author for {request} or {request}', 'No cart of the author for Dupont or Jane', known_request_values( '' ) );
		request( array( 'REQUEST_URI' => '/cart-of-jane/', 'QUERY_STRING' => 'q=shop' ) );
		expect( 'No {request} for {request} in {request}', 'No cart for jane in shop', known_request_values( '' ) );

		// Kept from the start of the request: another plugin can empty $_POST before the error.
		request( post: array( 'a' => "O'Dupont" ) );
		original_request( true );
		request();
		check( 'Client {request} unknown' === mask_message( 'Client Dupont unknown' ), 'a value removed since the start is still compared' );
		original_request( true );
		check( 'Client Dupont unknown' === mask_message( 'Client Dupont unknown' ), 'nothing was sent' );

		// WordPress replaces every value by one with slashes: the copy of a large form would then stay in memory for nothing.
		foreach ( array( 'one value' => fn() => array( str_repeat( "'", 4000000 ) ), 'many values' => fn() => range( 1, 100000 ) ) as $name => $large ) {
			request( post: array( 'a' => $large() ) );
			original_request( true );
			check( null === known_request_values( '' ), "$name: no message" );
			$held = memory_get_usage();
			request();
			check( $held - memory_get_usage() > 1000000, "$name: not kept" );
			check( null === mask_message( 'Client Dupont unknown' ), "$name: still no message once removed" );
		}
		original_request( true );

		// A plugin fills $_POST itself when PHP does not read the body.
		request( array( 'CONTENT_TYPE' => 'text/plain' ) );
		original_request( true );
		$_POST = array( 'a' => 'b' );
		expect( 'Client {request} unknown', 'Client Dupont unknown', known_request_values( 'Dupont' ) );
		request();
		original_request( true );

		// Everything together, as the plugin calls it.
		request( get: array( 'a' => 'Dupont' ) );
		check( 'Client {request} unknown' === mask_message( uncaught( new \RuntimeException( 'Client Dupont unknown' ) ) ), 'the values of the request are read by default' );

		// Limits: null, never a shorter list.
		request( get: array_map( fn( $n ) => "value$n", range( 1, KNOWN_VALUES ) ) );
		check( KNOWN_VALUES === count( (array) known_request_values( '' ) ), '500 values are accepted' );
		request( get: array_map( fn( $n ) => "value$n", range( 1, KNOWN_VALUES + 1 ) ) );
		check( null === mask_message( 'Hello' ), '501 values, no message' );
		check( $fixed[2] === mask_message( $fixed[2] ), '501 values, sentence of PHP' );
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

	expect( 'Folder {path} Dupont missing', 'Folder /home/Jean Dupont missing' );              // Path with a space, neither quoted nor in PHP's own form.
	expect( '{path} Jean Dupont.pdf missing', 'uploads/2026/CV Jean Dupont.pdf missing' );    // Relative path with spaces, outside quotation marks.
	expect( 'Client Dupont unknown', 'Client Dupont unknown', array( 'jeandupont' ) );       // Part of a longer word that was sent.
	expect( 'No answer from dupont.example', 'No answer from dupont.example' );              // Host name without a link.

	request( post: array( 'Dupont' => '1' ) );
	expect( 'Client Dupont unknown', 'Client Dupont unknown', known_request_values( '' ) );    // Name of a field, not its value.
	$upload = tempnam( sys_get_temp_dir(), 'coc' );
	file_put_contents( $upload, "name,city\nDupont,Paris\n" );
	request( files: array( 'f' => array( 'name' => 'customers.csv', 'tmp_name' => $upload ) ) );
	expect( 'Line 2: Dupont refused', 'Line 2: Dupont refused', known_request_values( '' ) );  // Content of an uploaded file: only its name is compared.
	unlink( $upload );
	request();

	// When the regex engine gives up, nothing is shown.
	$limit = ini_get( 'pcre.backtrack_limit' );
	ini_set( 'pcre.backtrack_limit', '1' );
	hides( array( 'dupont', 'jane' ), "Client Dupont, Dupo\u{301}nt, jane@example.com and 'jane' unknown", array( 'Dupont', "Dup\u{F3}nt" ) );
	if ( ! ini_get( 'pcre.jit' ) ) { // The compiled engine counts differently, and may still finish.
		expect( null, 'Client Dupont unknown', array( 'Dupont' ) );
	}
	ini_set( 'pcre.backtrack_limit', $limit );

	// Too many places to hide: no message.
	expect( null, str_repeat( '-+', 2000 ), array_map( fn( int $n ): string => str_repeat( '-+', $n ), range( 1, 30 ) ) );
	expect( 'Value {request} refused', 'Value -+-+ refused', array_map( fn( int $n ): string => str_repeat( '-+', $n ), range( 1, 30 ) ) );

	// After a memory error, a second one would stop PHP before the shutdown functions of other plugins.
	foreach ( array( 100, 3000, 100000, 1500000 ) as $block ) {
		foreach ( array( 'fixed', 'other' ) as $kind ) {
			$command = array( PHP_BINARY, '-d', 'display_errors=0', '-d', 'log_errors=0', '-d', 'pcre.jit=' . ini_get( 'pcre.jit' ), __FILE__, $argv[1] ?? __DIR__ . '/../includes/messages.php', $kind, (string) $block );
			$out     = (string) shell_exec( implode( ' ', array_map( 'escapeshellarg', $command ) ) );
			$pattern = 'fixed' === $kind ? '~^"Allowed memory size of \d+ bytes exhausted \(tried to allocate \d+ bytes\)" next function ran$~D' : '~^null next function ran$~D';
			check( 1 === preg_match( $pattern, $out ), "memory exhausted by blocks of $block, $kind: " . show( $out ) );
		}
	}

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
		$twin[] = str_repeat( 'a', 4 + $i % 100 ) . 'b' . str_repeat( 'a', 40 + intdiv( $i, 10 ) );
	}
	$accents = array_map( fn( int $n ): string => str_repeat( "\u{E9}", 40 ) . $letter( $n ) . ' %C3%A9+' . $n, range( 1, KNOWN_VALUES ) );
	$variants = array(); // The same signs in 500 different cases: each one is found everywhere.
	for ( $i = 0; $i < KNOWN_VALUES; $i++ ) {
		$variants[] = implode( '-', array_map( fn( int $bit ): string => ( $i >> $bit ) & 1 ? 'A' : 'a', range( 0, 8 ) ) ) . '-';
	}
	$pieces = array(); // 500 pieces of one repeated pattern.
	for ( $i = 0; $i < KNOWN_VALUES; $i++ ) {
		$pieces[] = substr( str_repeat( '-+-*-#-!', 10 ), $i % 8, 2 + intdiv( $i, 8 ) );
	}
	$texts = array( str_repeat( 'a-', 2000 ), str_repeat( '-+-*-#-!', 500 ), str_repeat( 'a', 3999 ), str_repeat( '-', 3999 ), str_repeat( 'a(', 1999 ) . ')', str_repeat( '1:', 1999 ) . 'z', str_repeat( 'aaaaaaaaaaaaaaa1', 249 ), str_repeat( str_repeat( 'a', 64 ) . ' ', 61 ), substr( str_repeat( str_repeat( 'a', 50 ) . 'b', 100 ), 0, 3999 ), substr( $words, 0, 3999 ) );
	foreach ( array( 'a ', '1 ', '/', '/a ', '.', ':', '1:', '@ ', '%', '"', "'", "'a ", ' /a b c ', "\u{E9}", '&amp;', '\\u00e9', "\xFF", 'www.', '1.', 'xaaa ', '&a=', 'a-1', 'a(', 'a(b) ', 'a.b/', '=a&', "qu'", 'a @ ', '%Be' ) as $brick ) {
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
	foreach ( array( 'none' => array(), 'expanding' => array( str_repeat( "\u{FDFA} ", 16000 ) ), 'marks' => array( str_repeat( "\u{F73}", 21000 ) ), 'mixed marks' => array( str_repeat( "\u{20D0}\u{1DCE}", 10500 ) ), 'symbols' => array_map( fn( int $n ): string => str_repeat( '-', 28 ) . $n, range( 100, 599 ) ), 'words' => array( $words ), 'same start' => $same, 'twins' => $twin, 'accents' => $accents, 'variants' => $variants, 'pieces' => $pieces ) as $name => $known ) {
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
	printf( "PHP %s, jit=%s, mbstring=%d, intl=%d: %d checks\n", PHP_VERSION, ini_get( 'pcre.jit' ), \function_exists( 'mb_strtolower' ), \class_exists( 'Normalizer' ), $total );
	printf( "Worst call: %.2f ms (%s). Memory of the worst call, at most: %.1f MB\n", $worst[0], $worst[1], $memory / 1048576 );
	echo 'Worst per kind of values, in ms: ', show( $by_values ), "\n";
	printf( "Ordinary message, 64 KB of values: %.2f ms\n", $usual );
	// Measured on a machine doing other work: 7 to 12 ms and 16 to 43 ms. The limits are far above: they catch a slow pattern, not a busy machine.
	// The interpreted regex engine is about three times slower; few servers use it.
	$factor = ini_get( 'pcre.jit' ) ? 1 : 3;
	if ( $usual >= 40 * $factor || $worst[0] >= 80 * $factor ) {
		$failures++;
		echo "FAILED: too slow\n";
	}
	if ( $memory > 4194304 ) {
		$failures++;
		echo "FAILED: too much memory\n";
	}
	echo $failures ? "$failures failure(s)\n" : "all good\n";
	exit( $failures ? 1 : 0 );
}
