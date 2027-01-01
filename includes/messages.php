<?php
/**
 * Masks personal data in the text of an error message.
 *
 * Two methods: comparison with the values of the current request, and recognition of shapes (address, number, quoted text…).
 * Both read the same original text and only note positions, so neither hides something from the other.
 * Rule for any change: a failure hides, it never shows. A text that is hard to read gives null, which means "record no message".
 * What is still let through is listed under "Known limits" in tests/message-cases.php.
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

const MESSAGE_CHARS          = 300;
const MESSAGE_BYTES          = 1048576; // Above, there is no message.
const EXAMINED_MESSAGE_BYTES = 4000;
// Above these limits there is no message either: otherwise, sending one field too many would switch the comparison off.
const KNOWN_VALUES      = 500;
const KNOWN_BYTES       = 65536;
const FOLDED_BYTES      = 524288; // One character can become eighteen.
const MAX_KEPT_REQUEST  = 262144; // Half of MAX_EXAMINED_BYTES, as hosts are compared with the request twice.
const WORD_BYTES        = 64; // A longer word is hidden without being compared: the cost of comparing grows with the cube of its length.
const CACHED_CHARACTERS = 4096; // Different characters of one text whose replacement is remembered.
const KNOWN_SPANS       = 5000; // Values that overlap can be found many thousand times: above, there is no message.
// Twice the most that was measured, 4.1 MB for the values and the message together; without KNOWN_SPANS it would be 33 MB. Running out of memory a second time would stop PHP before the shutdown functions of other plugins.
const LEAST_FREE_MEMORY = 8388608;

// Parts of an address that WordPress and WooCommerce chose, not the visitor. Hiding "admin" or "cart" everywhere would make messages useless.
// Only skipped as a whole segment: in /author/jane/ or /cart-of-jane/, the rest is still hidden.
const STATIC_SEGMENTS = array(
	...array( 'https:', 'http:', 'wp-admin', 'wp-json', 'wp-content', 'wp-includes', 'index.php', 'wp-login.php', 'admin-ajax.php', 'admin-post.php', 'wp-cron.php', 'xmlrpc.php' ),
	...array( 'author', 'category', 'tag', 'page', 'feed', 'cart', 'checkout', 'shop', 'product', 'product-category', 'my-account', 'order-received' ),
);

// Sentences of PHP itself, without any free part.
const FIXED_SENTENCES = '/^(?:Allowed memory size of \d{1,15} bytes exhausted \(tried to allocate \d{1,15} bytes\)|Maximum execution time of \d{1,6} seconds? exceeded)$/D';

// Values of $_SERVER that say something about the visitor, along with visitor_headers().
const VISITOR_VALUES = array( 'REMOTE_ADDR', 'REMOTE_USER', 'REDIRECT_REMOTE_USER', 'SSL_CLIENT_S_DN_CN', 'PHP_AUTH_USER', 'PHP_AUTH_PW' );
// Headers that every browser or proxy sends, with ordinary words that would be hidden everywhere.
const ORDINARY_HEADERS = '/^HTTP_(?:(?:ACCEPT|CONTENT_(?!DISPOSITION$)|IF_|SEC_|UPGRADE).*|CACHE_CONTROL|CONNECTION|DNT|EXPECT|KEEP_ALIVE|PRAGMA|PRIORITY|RANGE|SAVE_DATA|TE|(?:X_|FRONT_END_)?HTTPS|X_FORWARDED_(?:PORT|PROTO|SCHEME|SSL))$/D';
const MAX_USERS        = 20;

/**
 * The preg_ functions answer null or false after an error. Here an error always becomes an exception, hence no message.
 *
 * @param string $pattern     Pattern.
 * @param string $replacement Text.
 * @param string $text        Text.
 * @throws \UnexpectedValueException After an error of the regex engine.
 */
function replace_or_fail( string $pattern, string $replacement, string $text ): string {
	$result = preg_replace( $pattern, $replacement, $text );
	if ( ! is_string( $result ) ) {
		throw new \UnexpectedValueException( 'regex' );
	}
	return $result;
}

/**
 * Every match, as lists of groups; a group is its text and its position.
 *
 * @param string $pattern Pattern.
 * @param string $text    Text.
 * @return array<int, array<int, array{0: string, 1: int}>>
 * @throws \UnexpectedValueException After an error of the regex engine.
 */
function matches_or_fail( string $pattern, string $text ): array {
	if ( false === preg_match_all( $pattern, $text, $matches, PREG_SET_ORDER | PREG_OFFSET_CAPTURE ) || PREG_NO_ERROR !== preg_last_error() ) {
		throw new \UnexpectedValueException( 'regex' );
	}
	return $matches;
}

/**
 * Whether the pattern is found.
 *
 * @param string $pattern Pattern.
 * @param string $text    Text.
 * @throws \UnexpectedValueException After an error of the regex engine.
 */
function found_or_fail( string $pattern, string $text ): bool {
	$found = preg_match( $pattern, $text );
	if ( false === $found ) {
		throw new \UnexpectedValueException( 'regex' );
	}
	return 1 === $found;
}

/**
 * The message alone, without the stack: its lines contain the arguments of the functions. Null if it cannot be isolated for certain.
 *
 * @param string $text Text given by PHP.
 */
function extract_message( string $text ): ?string {
	$end = stripos( $text, 'Stack trace:' );
	if ( ! str_starts_with( $text, 'Uncaught ' ) ) {
		return false === $end ? $text : rtrim( substr( $text, 0, $end ) );
	}
	// Same rule as describe_fatal_error(): one exception only, and a class that is really one.
	if ( false === $end || str_contains( $text, "\n\nNext " ) || 1 !== preg_match( '/^Uncaught ([A-Za-z_][\w\\\\]{0,99}): /', $text, $m )
		|| $end < strlen( $m[0] ) || ! class_exists( $m[1], false ) || ! is_subclass_of( $m[1], \Throwable::class ) ) {
		return null;
	}
	$message = rtrim( substr( $text, strlen( $m[0] ), $end - strlen( $m[0] ) ) );
	$place   = strrpos( $message, ' in ' );
	return false !== $place && 1 === preg_match( '/:\d+$/D', substr( $message, -12 ) ) ? substr( $message, 0, $place ) : $message;
}

/**
 * Cuts a long text. The last word goes, as half an e-mail address has no recognisable shape; so does a number that may go on.
 *
 * @param string $text Text.
 */
function cut_message( string $text ): string {
	if ( strlen( $text ) <= EXAMINED_MESSAGE_BYTES ) {
		return $text;
	}
	$text = substr( $text, 0, EXAMINED_MESSAGE_BYTES );
	$text = substr( $text, 0, strlen( $text ) - strcspn( strrev( $text ), " \t\r\n\v\f" ) );
	return rtrim( $text, " \t\r\n\v\f0..9(),+/_-" );
}

/**
 * The message on one line, without HTML entities or invisible characters.
 *
 * @param string $text Text.
 * @throws \UnexpectedValueException If the text is not UTF-8, or still contains an encoded character.
 */
function clean_text( string $text ): string {
	$blanks = '~[^\s\p{C}\p{Z}]++~u'; // Fails if the text is not UTF-8.
	$plain  = html_entity_decode( html_entity_decode( $text, ENT_QUOTES | ENT_HTML5, 'UTF-8' ), ENT_QUOTES | ENT_HTML5, 'UTF-8' );
	// An encoded space would cut a link in two. The other forms are entities, \u00e9, \xE9, =C3=A9, and UTF-8 read as Latin-1.
	if ( replace_or_fail( $blanks, '', $text ) !== replace_or_fail( $blanks, '', $plain )
		|| found_or_fail( '~&#?[a-z0-9]{1,31};|\\\\u[0-9a-f]{4}|u00[c-f][0-9a-f]|\\\\x[0-9a-f]{2}|=[0-9a-f]{2}=[0-9a-f]{2}|\x{C3}~iu', str_replace( 'ã', '', $plain ) ) ) {
		throw new \UnexpectedValueException( 'encoded' );
	}
	// Zero-width characters go first: they can split a name or an address.
	return trim( replace_or_fail( '~[\s\p{C}\p{Z}]++~u', ' ', replace_or_fail( '~\p{Cf}++~u', '', $plain ) ) );
}

/**
 * Number of characters.
 *
 * @param string $text Valid UTF-8.
 */
function char_count( string $text ): int {
	return strlen( replace_or_fail( '~[\x80-\xBF]++~', '', $text ) );
}

/**
 * The text with each character outside ASCII replaced, one at a time. Never normalize a whole text that a visitor sent: the time
 * grows with the square of the number of marks in a row, and 60 KB can take 8 seconds. A byte that is not UTF-8 counts as a character.
 *
 * @param string   $text   Text.
 * @param callable $change Gives the replacement of one character, or null for one that stays and need not be remembered: thousands
 *                         of these would leave no room for the others.
 * @throws \UnexpectedValueException After an error of the regex engine.
 */
function change_characters( string $text, callable $change ): string {
	$known  = array();
	$result = preg_replace_callback(
		'/[\xC2-\xDF][\x80-\xBF]|[\xE0-\xEF][\x80-\xBF]{2}|[\xF0-\xF4][\x80-\xBF]{3}|[\x80-\xFF]/',
		function ( array $m ) use ( &$known, $change ): string {
			$new = $known[ $m[0] ] ?? $change( $m[0] );
			if ( null !== $new && count( $known ) < CACHED_CHARACTERS ) {
				$known[ $m[0] ] = $new;
			}
			return $new ?? $m[0];
		},
		$text
	);
	if ( ! is_string( $result ) ) {
		throw new \UnexpectedValueException( 'regex' );
	}
	return $result;
}

/**
 * Text without accents, in linear time. The language matters: "ä" becomes "ae" in German.
 *
 * @param string $text Text.
 */
function without_accents( string $text ): string {
	// remove_accents() is slow, and only useful for these. What is not valid UTF-8 gives false, and goes there too.
	return change_characters( $text, fn( string $character ): ?string => 0 === preg_match( '~[\p{Latin}\p{Sc}]~u', $character ) ? null : remove_accents( $character, 'en_US' ) );
}

/**
 * Text without case or accents: "ÉLODIE" and "elodie" become the same.
 *
 * @param string $text Text.
 * @throws \UnexpectedValueException If the text is not UTF-8, is too long, or has letters that this PHP cannot compare.
 */
function fold( string $text ): string {
	if ( found_or_fail( '~[^\x00-\x7F]~u', $text ) ) {
		$complete = class_exists( 'Normalizer' ) && function_exists( 'mb_convert_case' );
		$accents  = function_exists( 'remove_accents' );
		$text     = change_characters(
			$text,
			function ( string $character ) use ( $complete, $accents ): string {
				$plain = $complete ? \Normalizer::normalize( mb_convert_case( $character, MB_CASE_FOLD, 'UTF-8' ), \Normalizer::FORM_KD ) : $character;
				if ( ! is_string( $plain ) ) {
					throw new \UnexpectedValueException( 'letters' );
				}
				$plain = replace_or_fail( '~[\p{M}\p{Cf}]++~u', '', $plain );
				// Slow, and only useful for the letters that have no decomposition ("ø"): WordPress has none outside these.
				return $accents && ( ! $complete || found_or_fail( '~[\p{Latin}\p{Sc}]~u', $plain ) ) ? without_accents( $plain ) : $plain;
			}
		);
		if ( ! $complete && found_or_fail( '~(?![\x00-\x7F])[\p{L}\p{N}]~u', $text ) ) {
			throw new \UnexpectedValueException( 'letters' );
		}
	}
	if ( '' === $text || strlen( $text ) > FOLDED_BYTES ) {
		throw new \UnexpectedValueException( 'size' );
	}
	// Not strtolower(): before PHP 8.2, it depends on the locale.
	return strtr( $text, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz' );
}

/**
 * The folded words of a text, as keys.
 *
 * @param string $text Text.
 * @return array<int|string, true>
 * @throws \UnexpectedValueException After an error of the regex engine.
 */
function folded_words( string $text ): array {
	$words = preg_split( '~[^\p{L}\p{N}]++~u', fold( $text ), -1, PREG_SPLIT_NO_EMPTY );
	if ( false === $words ) {
		throw new \UnexpectedValueException( 'regex' );
	}
	return array_fill_keys( $words, true );
}

/**
 * Whether a word of the message was sent: the whole word, or four characters or more of it.
 *
 * @param string                  $word Folded word.
 * @param array<int|string, true> $sent Folded words sent.
 */
function is_sent( string $word, array $sent ): bool {
	$size = strlen( $word );
	if ( $size > WORD_BYTES || ( isset( $sent[ $word ] ) && char_count( $word ) > 1 ) ) {
		return true;
	}
	for ( $at = 0; $at < $size - 3; $at++ ) {
		for ( $length = 4; $length <= $size - $at; $length++ ) {
			$piece = substr( $word, $at, $length );
			if ( isset( $sent[ $piece ] ) && char_count( $piece ) >= 4 ) {
				return true;
			}
		}
	}
	return false;
}

/**
 * Where the values of the request are in the message. A span is its start, its end and the name of its placeholder.
 *
 * @param string            $text  Clean text.
 * @param array<int, mixed> $known Values.
 * @return array<int, array{0: int, 1: int, 2: string}>
 * @throws \UnexpectedValueException If there are too many values or places, or something else than text and numbers.
 */
function known_spans( string $text, array $known ): array {
	$texts = array_filter( $known, 'is_scalar' );
	$raw   = implode( "\n", $texts );
	if ( count( $known ) > KNOWN_VALUES || count( $known ) !== count( $texts ) || strlen( $raw ) > KNOWN_BYTES + KNOWN_VALUES
		|| found_or_fail( '~\\\\u[0-9a-f]{4}~i', $raw ) ) {
		throw new \UnexpectedValueException( 'values' );
	}
	$sent = array();
	foreach ( array_unique( array( $raw, urldecode( $raw ), urldecode( urldecode( $raw ) ), html_entity_decode( $raw, ENT_QUOTES | ENT_HTML5, 'UTF-8' ) ) ) as $form ) {
		$sent += '' === $form ? array() : folded_words( $form );
	}
	// These scripts have no space between words: any text of theirs that was sent hides all theirs in the message.
	$unspaced = '~[\p{Han}\p{Hiragana}\p{Katakana}\p{Hangul}\p{Thai}\p{Lao}\p{Khmer}\p{Myanmar}]~u';
	$no_space = found_or_fail( $unspaced, implode( ' ', array_keys( $sent ) ) );

	$spans = array();
	foreach ( matches_or_fail( '~(?:%[0-9a-f]{2}|[\p{L}\p{N}\p{M}])++~iu', $text ) as $m ) {
		list( $part, $at ) = $m[0];
		// "%Be" may start a name or be an encoded byte: both readings count, and one that makes no sense hides the word.
		$plain  = rawurldecode( rawurldecode( rawurldecode( $part ) ) );
		$hidden = 1 !== preg_match( '//u', $plain ) || ( $no_space && found_or_fail( $unspaced, $plain ) );
		// After a backslash, the first letter may be the end of "\n", "\r" or "\t": the word is also compared without it.
		$rest = $at > 0 && '\\' === $text[ $at - 1 ] && strspn( $part, 'nrt', 0, 1 ) ? substr( $plain, 1 ) : '';
		foreach ( $hidden ? array() : folded_words( "$part $plain $rest" ) as $word => $unused ) {
			$hidden = $hidden || is_sent( (string) $word, $sent );
		}
		if ( $hidden ) {
			$spans[] = array( $at, $at + strlen( $part ), 'request' );
		}
	}
	// Values that are not a single word are also searched for as written: a password may contain no word at all.
	$lower = strtolower( $text );
	foreach ( array_unique( array_merge( $texts, array_map( fn( mixed $value ): string => stripslashes( (string) $value ), $texts ) ) ) as $value ) {
		$value = strtolower( trim( (string) $value ) );
		$size  = strlen( $value );
		$at    = $size > 1 && $size <= WORD_BYTES && found_or_fail( '~[^\p{L}\p{N}]~u', $value ) ? strpos( $lower, $value ) : false;
		while ( false !== $at ) {
			if ( count( $spans ) > KNOWN_SPANS ) {
				throw new \UnexpectedValueException( 'spans' );
			}
			$spans[] = array( $at, $at + $size, 'request' );
			$at      = strpos( $lower, $value, $at + $size );
		}
	}
	return $spans;
}

/**
 * One quoted part, from the first quotation mark to the last: a value may contain marks, so pairs prove nothing.
 *
 * @param string $text Clean text.
 * @return array<int, array{0: int, 1: int, 2: string}>
 */
function quoted_spans( string $text ): array {
	// Not marks: the apostrophes of "isn't", "it's", "l'image", "jusqu'ici".
	$apostrophe = '(?<=[a-z])[\'’](?:[tsdm]|re|ve|ll)(?![\p{L}\p{N}])|(?<![\p{L}\p{N}])(?:[cdjlmnst]|[a-z]{0,6}qu|aujourd)[\'’](?=\p{L})';
	$marks      = matches_or_fail( '~(?:' . $apostrophe . ')(*SKIP)(*FAIL)|[\'"`´‘’‚‛“”„‟«»‹›「」『』《》〝〟＂＇]~iu', $text );
	if ( ! $marks ) {
		return array();
	}
	list( $mark, $at ) = end( $marks )[0];
	$start             = $marks[0][0][1];
	$end               = $at + strlen( $mark );
	// Not closed: an odd number, or a last mark that looks like an opening one.
	if ( count( $marks ) % 2 || found_or_fail( '~^[\p{L}\p{N}]~u', substr( $text, $end ) )
		|| ( ! in_array( $mark, array( '»', '”', '’', '›' ), true ) && found_or_fail( '~[\s(=]$~D', substr( $text, 0, $at ) ) ) ) {
		$end = strlen( $text );
	}
	// A first mark right after a letter closes something: an apostrophe before it was the opening one.
	return array( array( found_or_fail( '~[\p{L}\p{N}]$~Du', substr( $text, 0, $start ) ) ? 0 : $start, $end, 'quoted' ) );
}

/**
 * Parts recognised by their shape. Every repetition is possessive, bounded or used once, so that no text causes endless backtracking.
 *
 * @param string $text Clean text.
 * @return array<int, array{0: int, 1: int, 2: string}>
 */
function shape_spans( string $text ): array {
	$spans    = array();
	$patterns = array(
		// PHP writes "function(argument): ", and the argument may contain spaces and brackets.
		// COMMIT: if the first one is not followed by "): ", no other is.
		array( 'path', '~\w\((?!\))(*COMMIT)\K.+(?=\)(?:: |:?$))~u' ),
		array( 'path', '~\w\(\K[^)]++$~Du' ),
		// Absolute path, of Windows too: up to the last word with a slash, then up to the last file name.
		array( 'path', '~(?<![\p{L}\p{N}_<])(?:[a-z]:[\\\\/]|\\\\\\\\|/)[^\s>]\S*+(?:.*[/\\\\]\S*+)?(?:.*\.[a-z0-9]{2,5}(?![\p{L}\p{N}]))?~iu' ),
		array( 'email', '~(?<!\S)\S++ @ ?\S++~u' ),
		array( 'ip', '~\d{1,3}(?:\.\d{1,3}){3,}+~u' ),
		array( 'ip', '~[0-9a-f:.]{3,}+(?:%\w{1,20}+)?~iu', '~^(?=.*\d)[^:]*+:[^:]*+:|^(?:[^:]*+:){3}~u' ), // "A::B" is a method.
		array( 'token', '#[\p{L}\p{N}_+/=.$~-]{16,}+#u', '~^(?=.*\p{L}).*\p{N}~u' ),
		array( 'number', '~\+?\d(?:[ .,()/_\x{2010}-\x{2015}\x{2212}-]{0,3}\d){3,}+~u' ),
	);
	foreach ( $patterns as $row ) {
		foreach ( matches_or_fail( $row[1], $text ) as $m ) {
			$part = rtrim( $m[0][0], '.,;:)]}' ); // Punctuation of the sentence.
			if ( '' !== $part && ( ! isset( $row[2] ) || found_or_fail( $row[2], $part ) ) ) {
				$spans[] = array( $m[0][1], $m[0][1] + strlen( $part ), $row[0] );
			}
		}
	}
	// Words that contain an address. A relative path counts: a file name may be that of a person.
	foreach ( matches_or_fail( '~[^\s<>(),]++~u', $text ) as $m ) {
		$word = rtrim( $m[0][0], '.,;:)]}' );
		if ( strlen( $m[0][0] ) > 1 && found_or_fail( '~@|＠|﹫|%(?:25){0,3}40|=40[a-z]~iu', $m[0][0] ) ) {
			$spans[] = array( $m[0][1], $m[0][1] + strlen( $m[0][0] ), 'email' );
		} elseif ( found_or_fail( '~://|www\.|\.[\p{L}\p{N}-]{2,63}+(?::\d{1,5}+)?/|[?&][^=&]{1,64}+=|%(?:25){0,3}3a%(?:25){0,3}2f~iu', $m[0][0] ) ) {
			$spans[] = array( $m[0][1], $m[0][1] + strlen( $m[0][0] ), 'url' );
		} elseif ( found_or_fail( '~/[^/]*+/|/[^/.]*+\.[a-z0-9]{2,5}~iu', $word ) ) {
			$spans[] = array( $m[0][1], $m[0][1] + strlen( $word ), 'path' );
		}
	}
	return $spans;
}

/**
 * The text with each group of overlapping spans replaced by one placeholder, that of its longest span, and cut without cutting one.
 *
 * @param string                                       $text  Clean text.
 * @param array<int, array{0: int, 1: int, 2: string}> $spans Spans in any order.
 */
function render_masked( string $text, array $spans ): string {
	usort( $spans, fn( array $a, array $b ): int => $a[0] <=> $b[0] );
	$groups = array();
	$length = 0;
	foreach ( $spans as $span ) {
		$i = count( $groups ) - 1;
		if ( $i < 0 || $span[0] >= $groups[ $i ][1] ) {
			$groups[] = $span;
			$length   = $span[1] - $span[0];
			continue;
		}
		$groups[ $i ][1] = max( $groups[ $i ][1], $span[1] );
		if ( $span[1] - $span[0] > $length ) {
			$groups[ $i ][2] = $span[2];
			$length          = $span[1] - $span[0];
		}
	}

	$first  = fn( string $part, int $count ): string => matches_or_fail( '~^.{0,' . $count . '}~us', $part )[0][0][0];
	$result = '';
	$room   = MESSAGE_CHARS;
	$at     = 0;
	foreach ( $groups as list( $start, $end, $label ) ) {
		$kept        = $first( substr( $text, $at, $start - $at ), $room );
		$room       -= char_count( $kept );
		$result     .= $kept;
		$placeholder = '{' . $label . '}';
		if ( strlen( $placeholder ) > $room ) {
			return trim( $result );
		}
		$result .= $placeholder;
		$room   -= strlen( $placeholder );
		$at      = $end;
	}
	return trim( $result . $first( substr( $text, $at ), $room ) );
}

/** Whether too little memory is left to compare anything, as after a memory error. */
function memory_is_short(): bool {
	$limit = wp_convert_hr_to_bytes( (string) ini_get( 'memory_limit' ) );
	return $limit > 0 && $limit - memory_get_usage( true ) < LEAST_FREE_MEMORY;
}

/**
 * The text of an error without what may be personal, 300 characters at most, or null: record no message.
 *
 * The only function to call from elsewhere to mask a text. Its order matters: after a memory error, nothing may be read or compared.
 *
 * @param string                 $text  Text as PHP gives it (error_get_last(), warning) or message of a WP_Error.
 * @param array<int, mixed>|null $known For the tests only: values used instead of those of the request.
 */
function mask_message( string $text, ?array $known = null ): ?string {
	try {
		$text = strlen( $text ) > MESSAGE_BYTES ? null : extract_message( $text );
		if ( null === $text || 1 === preg_match( FIXED_SENTENCES, $text ) ) {
			return $text;
		}
		if ( memory_is_short() ) {
			return null;
		}
		$known ??= known_request_values();
		$text    = clean_text( cut_message( $text ) );
		if ( null === $known || '' === $text ) {
			return null;
		}
		$result = render_masked( $text, array_merge( known_spans( $text, $known ), quoted_spans( $text ), shape_spans( $text ) ) );
		// Last check: these shapes cannot be left, and the collector refuses most of them. If one is, something above is wrong.
		return '' === $result || found_or_fail( '~[^\s@]@|@[^\s@]|%40|://|www\.|\d{4}|\d{1,3}(?:\.\d{1,3}){3}|[\p{C}\x{2028}\x{2029}]~iu', $result ) ? null : $result;
	} catch ( \Throwable $e ) {
		return null;
	}
}

/**
 * Every text and number found in the values, at any depth, including in JSON text (the editor and many forms send some).
 *
 * @param array<int, mixed> $stack Values or arrays of values.
 * @return string[]
 * @throws \UnexpectedValueException Above the limits, or for a value that cannot be read.
 */
function collect_values( array $stack ): array {
	$values = array();
	$bytes  = 0;
	$steps  = 0;
	while ( $stack ) {
		$item = array_pop( $stack );
		if ( ++$steps > 20 * KNOWN_VALUES || is_object( $item ) || ( is_string( $item ) && strlen( $item ) > KNOWN_BYTES ) ) {
			throw new \UnexpectedValueException( 'values' ); // The number of steps also stops an array that contains itself.
		}
		if ( is_array( $item ) ) {
			foreach ( $item as $child ) {
				$stack[] = $child;
			}
			continue;
		}
		$text = is_bool( $item ) ? '' : trim( (string) $item );
		if ( '' === $text || isset( $values[ "v$text" ] ) ) {
			continue;
		}
		if ( '{' === $text[0] || '[' === $text[0] ) {
			$json = json_decode( $text, true, 512, JSON_BIGINT_AS_STRING ) ?? json_decode( stripslashes( $text ), true, 512, JSON_BIGINT_AS_STRING );
			if ( is_array( $json ) ) {
				$stack[] = $json;
				continue;
			}
		}
		$values[ "v$text" ] = $text; // Without the "v", PHP would turn the key "12" into a number.
		$bytes             += strlen( $text );
		if ( $bytes > KNOWN_BYTES || count( $values ) > KNOWN_VALUES ) {
			throw new \UnexpectedValueException( 'limits' );
		}
	}
	return array_values( $values );
}

/**
 * Segments of a path and values of its parameters, not decoded: known_spans() does it.
 *
 * @param string $address Address without scheme or host.
 * @return string[]
 */
function address_values( string $address ): array {
	$parts  = explode( '?', $address, 2 );
	$values = array_udiff( explode( '/', $parts[0] ), STATIC_SEGMENTS, 'strcasecmp' );
	foreach ( explode( '&', $parts[1] ?? '' ) as $field ) {
		$pair     = explode( '=', $field, 2 );
		$values[] = $pair[1] ?? $pair[0]; // "?dupont" has a name and no value.
	}
	return array_values( $values );
}

/**
 * The headers of the request, except the ordinary ones.
 *
 * @param array<int|string, mixed> $server Content of $_SERVER.
 * @return array<int|string, mixed>
 */
function visitor_headers( array $server ): array {
	return array_filter( $server, fn( $name ) => str_starts_with( (string) $name, 'HTTP_' ) && ! preg_match( ORDINARY_HEADERS, (string) $name ), ARRAY_FILTER_USE_KEY );
}

/**
 * Remembers the current account, each time it changes: after wp_logout(), its name can still be in a message. In memory only.
 * Not wp_get_current_user(): no query after a fatal error.
 */
function remember_user(): void {
	$user = $GLOBALS['current_user'] ?? null;
	if ( $user instanceof \WP_User && $user->ID && count( Request_State::$users ) <= MAX_USERS ) {
		Request_State::$users[ $user->ID ] = $user;
	}
}

/**
 * Size of the texts in some values, at any depth, plus 64 bytes for each value.
 *
 * @param array<int|string, mixed> $values Values or arrays of values.
 */
function size_of_values( array $values ): int {
	$size = 0;
	foreach ( $values as $value ) {
		$size += 64 + ( is_array( $value ) ? size_of_values( $value ) : ( is_string( $value ) ? strlen( $value ) : 0 ) );
	}
	return $size;
}

/**
 * The request as PHP received it: $_GET, $_POST, $_COOKIE, $_FILES and $_SERVER. Other plugins change these, or empty them once a form
 * is handled, and a value must be recognised even then. In memory only. Null if it is too large: WordPress soon replaces the values by
 * others, with slashes, and this copy would then double the memory of a large form. Nothing can be shown for certain in that case.
 *
 * @param bool $keep True to keep the current one, once, when this plugin is loaded.
 * @return array<int, array<int|string, mixed>>|null
 */
function original_request( bool $keep = false ): ?array {
	static $original = array( array(), array(), array(), array(), array() );
	if ( $keep ) {
		// phpcs:ignore WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- only compared with a text, to hide what it contains.
		$original = array( $_GET, $_POST, $_COOKIE, $_FILES, $_SERVER );
		$original = size_of_values( $original ) > MAX_KEPT_REQUEST ? null : $original;
	}
	return $original;
}

/**
 * What the visitor sent, and who is logged in, to be compared with a message. Only read in memory, never recorded.
 * Null if there is too much of it, or if part of it cannot be read: there must be no message then.
 * The names of the fields, of the cookies and of the headers are not compared: a form usually chooses them, not the visitor.
 *
 * @param string|null $body Body of the request; read from PHP by default.
 * @return string[]|null
 */
function known_request_values( ?string $body = null ): ?array {
	$original = original_request();
	remember_user();
	if ( null === $original || count( Request_State::$users ) > MAX_USERS ) {
		return null;
	}
	try {
		// phpcs:disable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- the raw values are only compared with a text, to hide them.
		$sources = array();
		foreach ( array( $original, array( $_GET, $_POST, $_COOKIE, $_FILES, $_SERVER ) ) as list( $get, $post, $cookies, $files, $server ) ) {
			$server = array_filter( $server, 'is_string' );
			array_push( $sources, $get, $post, $cookies, array_intersect_key( $server, array_flip( VISITOR_VALUES ) ) );
			// The name of our own site is not personal. The headers left out here are read below, or are already in $_COOKIE.
			$own       = array( $server['HTTP_HOST'] ?? '' );
			$elsewhere = array_flip( array( 'HTTP_HOST', 'HTTP_COOKIE', 'HTTP_REFERER', 'HTTP_ORIGIN', 'HTTP_AUTHORIZATION' ) );
			$sources[] = array_diff( array_diff_key( visitor_headers( $server ), $elsewhere ), $own );
			$sources[] = array_diff( address_values( $server['HTTP_REFERER'] ?? '' ), $own );
			$sources[] = array_diff( address_values( $server['HTTP_ORIGIN'] ?? '' ), $own );
			foreach ( $files as $file ) {
				$sources[] = array( $file['name'] ?? null, $file['full_path'] ?? null );
			}
			$sources[] = address_values( $server['REQUEST_URI'] ?? '' );
			$sources[] = address_values( '?' . ( $server['QUERY_STRING'] ?? '' ) );
			$login     = explode( ' ', $server['HTTP_AUTHORIZATION'] ?? $server['REDIRECT_HTTP_AUTHORIZATION'] ?? '', 2 );
			$sources[] = $login[1] ?? $login[0];
			if ( 'basic' === strtolower( $login[0] ) ) {
				$sources[] = explode( ':', (string) base64_decode( $login[1] ?? '' ), 2 ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- name and password of basic authentication.
			}
		}
		// PHP only fills $_POST with forms sent by POST. A plugin can fill it since, without reading everything.
		$type = strtolower( $server['CONTENT_TYPE'] ?? '' );
		if ( ! $original[1] || str_contains( $type, 'json' ) ) {
			$body ??= file_get_contents( 'php://input', false, null, 0, KNOWN_BYTES + 1 );
			if ( ! is_string( $body ) ) {
				return null;
			}
			$sources[] = str_contains( $type, 'form-urlencoded' ) ? address_values( '?' . $body ) : $body;
		}
		// phpcs:enable
		foreach ( Request_State::$users as $user ) {
			foreach ( array( 'user_login', 'user_email', 'display_name', 'user_nicename' ) as $field ) {
				$sources[] = $user->data->$field ?? null;
			}
		}
		return collect_values( $sources );
	} catch ( \Throwable $e ) {
		return null;
	}
}
