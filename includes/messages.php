<?php
/**
 * Masks personal data in the text of an error message.
 *
 * Two methods, both applied to the original text, so that neither hides something from the other: comparison with the values
 * of the current request, and recognition of shapes (address, number, quoted text…). Whatever either one finds is replaced.
 * Rule for any change: a failure hides, it never shows. Every doubt ends with null, which means "record no message".
 * A name that comes from the database, in plain text, is still let through (see the known limits in tests/message-cases.php).
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

const MESSAGE_CHARS          = 300;
const EXAMINED_MESSAGE_BYTES = 4000;
// Above these limits there is no message: otherwise, sending one field too many would switch the comparison off.
const KNOWN_VALUES = 500;
const KNOWN_BYTES  = 65536;
// Bytes compared, at worst, while searching for the known values. Only a request made to be slow needs more.
const KNOWN_COMPARISONS = 10000000;

// Parts of an address that WordPress and WooCommerce chose, not the visitor. Hiding "admin" or "cart" everywhere would make messages useless.
// Only skipped as a whole segment: in /author/jane/ or /cart-of-jane/, the rest is still hidden.
const STATIC_SEGMENTS = array(
	...array( 'wp-admin', 'wp-json', 'wp-content', 'wp-includes', 'index.php', 'wp-login.php', 'admin-ajax.php', 'admin-post.php', 'wp-cron.php', 'xmlrpc.php' ),
	...array( 'author', 'category', 'tag', 'page', 'feed', 'cart', 'checkout', 'shop', 'product', 'product-category', 'my-account', 'order-received' ),
);

// Headers whose value describes the connection or the file wanted, or that are read separately. Any other header may name someone.
const HARMLESS_HEADERS = 'HOST|COOKIE|REFERER|ORIGIN|(?:PROXY_)?AUTHORIZATION|ACCEPT(?:_\w+)?|SEC_\w+|CONNECTION|KEEP_ALIVE|CACHE_CONTROL|PRAGMA|TE|DNT|PRIORITY|RANGE|EXPECT|UPGRADE\w*|CONTENT_(?:TYPE|LENGTH)|IF_\w+|X_REQUESTED_WITH|X_FORWARDED_(?:PROTO|PORT|HOST|SSL)|X_HTTP_METHOD(?:_OVERRIDE)?';

// "plain letters:variants". PHP may lack mbstring and intl, and code often removes accents: "Élodie" must also match "elodie".
const LETTER_VARIANTS =
	'a:ÀÁÂÃÄÅàáâãäåĀāĂăĄąǍǎẠạẢảẤấẦầẨẩẪẫẬậẮắẰằẲẳẴẵẶặ ae:Ææ c:ÇçĆćĈĉĊċČč e:ÈÉÊËèéêëĒēĔĕĖėĘęĚěẸẹẺẻẼẽẾếỀềỂểỄễỆệ '
	. 'i:ÌÍÎÏìíîïĨĩĪīĬĭĮįİıǏǐỈỉỊị d:ÐðĎďĐđ n:ÑñŃńŅņŇňŊŋ o:ÒÓÔÕÖØòóôõöøŌōŎŏŐőƠơǑǒỌọỎỏỐốỒồỔổỖỗỘộỚớỜờỞởỠỡỢợ '
	. 'u:ÙÚÛÜùúûüŨũŪūŬŭŮůŰűŲųƯưǓǔǕǖǗǘǙǚǛǜỤụỦủỨứỪừỬửỮữỰự y:ÝýÿŶŷŸỲỳỴỵỶỷỸỹ th:Þþ ss:ßẞ g:ĜĝĞğĠġĢģǦǧ h:ĤĥĦħ ij:Ĳĳ j:Ĵĵ k:Ķķĸ '
	. 'l:ĹĺĻļĽľĿŀŁł oe:Œœ r:ŔŕŖŗŘř s:ŚśŜŝŞşŠšſȘș t:ŢţŤťŦŧȚț w:Ŵŵ z:ŹźŻżŽž ʼn:ŉ α:ΆΑά ε:ΈΕέ η:ΉΗή ι:ΊΐΙΪίϊ ο:ΌΟό υ:ΎΥΫΰϋύ ω:ΏΩώ '
	. 'β:Β γ:Γ δ:Δ ζ:Ζ θ:Θ κ:Κ λ:Λ μ:Μ ν:Ν ξ:Ξ π:Π ρ:Ρ σ:Σς τ:Τ φ:Φ χ:Χ ψ:Ψ е:ЀЁЕѐё ђ:Ђ г:ЃГѓ є:Є ѕ:Ѕ і:ІЇї ј:Ј љ:Љ њ:Њ ћ:Ћ '
	. 'к:ЌКќ и:ЍИЙйѝ у:ЎУў џ:Џ а:А б:Б в:В д:Д ж:Ж з:З л:Л м:М н:Н о:О п:П р:Р с:С т:Т ф:Ф х:Х ц:Ц ч:Ч ш:Ш щ:Щ ъ:Ъ ы:Ы ь:Ь э:Э '
	. 'ю:Ю я:Я ґ:Ґ';

/**
 * The preg_ functions answer null or false after an error. Here an error always becomes an exception, hence no message.
 *
 * @param string          $pattern     Pattern.
 * @param string|\Closure $replacement Text or function.
 * @param string          $text        Text.
 * @throws \UnexpectedValueException After an error of the regex engine.
 */
function replace_or_fail( string $pattern, string|\Closure $replacement, string $text ): string {
	$result = is_string( $replacement ) ? preg_replace( $pattern, $replacement, $text ) : preg_replace_callback( $pattern, $replacement, $text );
	if ( ! is_string( $result ) || PREG_NO_ERROR !== preg_last_error() ) {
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
 * Sentences of PHP itself, without any free part.
 *
 * @param string $text Message.
 */
function is_fixed_php_sentence( string $text ): bool {
	return 1 === preg_match( '/^(?:Allowed memory size of \d{1,15} bytes exhausted \(tried to allocate \d{1,15} bytes\)|Maximum execution time of \d{1,6} seconds? exceeded)$/D', $text );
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
 * Reads invalid bytes as Latin-1. Removing them would turn "André" into "Andr", which no longer matches the value sent.
 *
 * @param string $text Text.
 */
function repair_utf8( string $text ): string {
	if ( 1 === preg_match( '//u', $text ) ) {
		return $text;
	}
	$valid = '[\x00-\x7F]++|[\xC2-\xDF][\x80-\xBF]|\xE0[\xA0-\xBF][\x80-\xBF]|[\xE1-\xEC\xEE\xEF][\x80-\xBF]{2}|\xED[\x80-\x9F][\x80-\xBF]'
		. '|\xF0[\x90-\xBF][\x80-\xBF]{2}|[\xF1-\xF3][\x80-\xBF]{3}|\xF4[\x80-\x8F][\x80-\xBF]{2}';
	return replace_or_fail(
		'/((?:' . $valid . ')++)|(.)/s',
		function ( array $m ): string {
			if ( ! isset( $m[2] ) ) {
				return $m[1];
			}
			$byte = ord( $m[2] );
			// Curly quotes of Windows.
			return array(
				0x91 => "'",
				0x92 => "'",
				0x93 => '"',
				0x94 => '"',
			)[ $byte ] ?? chr( 0xC0 | $byte >> 6 ) . chr( 0x80 | $byte & 0x3F );
		},
		$text
	);
}

/**
 * Undoes HTML entities and \u00e9, twice at most: WordPress writes some e-mail addresses and quotes that way.
 * A space stays encoded, as it would end an address too early and let the rest of it through.
 *
 * @param string $text Valid UTF-8.
 */
function decode_escapes( string $text ): string {
	$visible = function ( mixed $plain, string $original ): string {
		// Format characters (zero-width space…) would split a name or an address in two: they go, encoded or not.
		$plain = is_string( $plain ) ? replace_or_fail( '~\p{Cf}++~u', '', $plain ) : null;
		return '' === $plain || ( null !== $plain && found_or_fail( '~^[^\s\p{C}\p{Z}]++$~Du', $plain ) ) ? $plain : $original;
	};
	for ( $i = 0; $i < 2; $i++ ) {
		if ( ! str_contains( $text, '&' ) && ! str_contains( $text, '\\u' ) ) {
			break;
		}
		$text = replace_or_fail(
			'~&(?:#\d{1,7}|#x[0-9a-f]{1,6}|[a-z][a-z0-9]{1,31});~i',
			fn( array $m ): string => $visible( html_entity_decode( $m[0], ENT_QUOTES | ENT_HTML5, 'UTF-8' ), $m[0] ),
			$text
		);
		$text = replace_or_fail( '~(?:\\\\u[0-9a-fA-F]{4})++~', fn( array $m ): string => $visible( json_decode( '"' . $m[0] . '"' ), $m[0] ), $text );
	}
	return $text;
}

/**
 * Valid UTF-8 without escapes or invisible characters. Only "\n" is kept, between known values.
 *
 * @param string $text Text.
 */
function clean_text( string $text ): string {
	$text = decode_escapes( repair_utf8( $text ) );
	if ( ! found_or_fail( '/[\x80-\xFF]/', $text ) ) {
		return trim( replace_or_fail( '~[\x00-\x09\x0B-\x20\x7F]++~', ' ', $text ) ); // Same result, ten times faster.
	}
	return trim( replace_or_fail( '~(?:(?!\n)[\s\p{C}\p{Z}])++~u', ' ', replace_or_fail( '~\p{Cf}++~u', '', $text ) ) );
}

/**
 * Table for strtr(), from LETTER_VARIANTS.
 *
 * @return array<string, string>
 */
function letter_table(): array {
	static $table = null;
	if ( null === $table ) {
		$table = array();
		foreach ( explode( ' ', LETTER_VARIANTS ) as $row ) {
			list( $plain, $variants ) = explode( ':', $row, 2 );
			foreach ( matches_or_fail( '~.~u', $variants ) as $m ) {
				$table[ $m[0][0] ] = $plain;
			}
		}
	}
	return $table;
}

/**
 * Text without case or accents, whether an accent is part of its letter or a character of its own.
 *
 * @param string $text Valid UTF-8.
 */
function fold( string $text ): string {
	if ( found_or_fail( '/[\x80-\xFF]/', $text ) ) {
		if ( class_exists( 'Normalizer', false ) ) {
			$normal = \Normalizer::normalize( $text, \Normalizer::FORM_KD );
			$text   = is_string( $normal ) ? $normal : $text;
		}
		if ( function_exists( 'mb_strtolower' ) ) {
			$text = mb_strtolower( $text, 'UTF-8' );
		}
		$text = replace_or_fail( '~[\p{M}\p{Cf}]++~u', '', strtr( $text, letter_table() ) );
	}
	// Not strtolower(): before PHP 8.2, it depends on the locale and can damage UTF-8.
	return strtr( $text, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz' );
}

/**
 * The folded text and, for each of its bytes, where the original character starts and ends. Characters written as in an address
 * (%C3%A9, or %25C3%25A9 when encoded twice) are decoded here, not in the message itself: a space would cut a link in two.
 *
 * @param string $text Valid UTF-8.
 * @return array{0: string, 1: int[], 2: int[]}
 */
function fold_with_positions( string $text ): array {
	$folded  = '';
	$starts  = array();
	$ends    = array();
	$cache   = array();
	$encoded = '%(?:25){0,2}(?:[c-f][0-9a-f](?:%(?:25){0,2}[89ab][0-9a-f]){1,3}|[0-9a-f]{2})';
	foreach ( matches_or_fail( '~(' . $encoded . ')|(?:(?!' . $encoded . ')[\x00-\x7F])++|[^\x00-\x7F]~iu', $text ) as $m ) {
		list( $piece, $at ) = $m[0];
		$is_encoded         = isset( $m[1] );
		$ascii              = ! $is_encoded && ord( $piece ) < 0x80;
		if ( $ascii ) {
			$new = fold( $piece );
		} else {
			$cache[ $piece ] ??= fold( $is_encoded ? repair_utf8( rawurldecode( rawurldecode( rawurldecode( $piece ) ) ) ) : $piece );
			$new               = $cache[ $piece ];
		}
		if ( '' === $new && $ends ) {
			$ends[ count( $ends ) - 1 ] = $at + strlen( $piece ); // A separate accent belongs to the letter before it.
		}
		$length = strlen( $new );
		for ( $i = 0; $i < $length; $i++ ) {
			$starts[] = $ascii ? $at + $i : $at;
			$ends[]   = $ascii ? $at + $i + 1 : $at + strlen( $piece );
		}
		$folded .= $new;
	}
	return array( $folded, $starts, $ends );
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
 * What to look for because of the known values: each one as written, decoded or without slashes, and each of its words.
 * They are prepared together, one per line: one by one, 500 values would take fifty milliseconds.
 *
 * @param string[] $values Values sent.
 * @return array{0: array<string, bool>, 1: array<string, bool>} Texts of 2 or 3 characters, only replaced as whole words; then the others.
 * @throws \UnexpectedValueException After an error of the regex engine.
 */
function known_needles( array $values ): array {
	$forms = array();
	foreach ( $values as $value ) {
		// The text is compared with its "%XX" decoded, so the encoded form would never be found.
		$forms[] = rawurldecode( $value );
		if ( str_contains( $value, '\\' ) ) {
			$forms[] = stripslashes( $value );
		}
		if ( false !== strpbrk( $value, '%+' ) ) {
			$forms[] = urldecode( urldecode( $value ) );
		}
	}
	$lines = fold( clean_text( implode( "\n", str_replace( "\n", ' ', array_unique( $forms ) ) ) ) );
	$words = preg_split( found_or_fail( '/[\x80-\xFF]/', $lines ) ? '~[^\p{L}\p{N}]++~u' : '~[^a-z0-9]++~', $lines, -1, PREG_SPLIT_NO_EMPTY );
	if ( false === $words ) {
		throw new \UnexpectedValueException( 'regex' );
	}
	$words    = array_fill_keys( $words, true );
	$whole    = array();
	$anywhere = array();
	foreach ( array_keys( $words ) as $word ) {
		$word  = (string) $word; // PHP turns the key "1234" into a number.
		$chars = strlen( $word );
		if ( $chars < 16 && strspn( $word, 'abcdefghijklmnopqrstuvwxyz0123456789' ) < $chars ) {
			$chars = char_count( $word );
		}
		// Some scripts have no space between words: there, a name of two characters would never be a whole word.
		if ( $chars >= 4 || ( $chars >= 2 && strlen( $word ) > $chars
			&& found_or_fail( '~[\p{Han}\p{Hiragana}\p{Katakana}\p{Hangul}\p{Thai}\p{Lao}\p{Khmer}\p{Myanmar}]~u', $word ) ) ) {
			$anywhere[ $word ] = true;
		} elseif ( $chars >= 2 ) {
			$whole[ $word ] = true;
		}
	}
	foreach ( explode( "\n", $lines ) as $line ) {
		$line = trim( $line );
		if ( ! isset( $words[ $line ] ) && strlen( $line ) >= 2 && char_count( substr( $line, 0, 16 ) ) >= 2 ) {
			$anywhere[ $line ] = true;
		}
	}
	return array( $whole, $anywhere );
}

/**
 * Where the values of the request are in the text. A span is its start, its end and the name of its placeholder.
 *
 * @param string            $text  Clean text.
 * @param array<int, mixed> $known Values.
 * @return array<int, array{0: int, 1: int, 2: string}>
 * @throws \UnexpectedValueException If there are too many values, or something else than text and numbers.
 */
function known_spans( string $text, array $known ): array {
	$bytes  = 0;
	$values = array();
	if ( count( $known ) > KNOWN_VALUES ) {
		throw new \UnexpectedValueException( 'values' );
	}
	foreach ( $known as $value ) {
		if ( ! is_string( $value ) && ! is_int( $value ) && ! is_float( $value ) ) {
			throw new \UnexpectedValueException( 'type' );
		}
		$values[] = (string) $value;
		$bytes   += strlen( (string) $value );
		if ( $bytes > KNOWN_BYTES ) {
			throw new \UnexpectedValueException( 'bytes' );
		}
	}
	list( $whole, $anywhere ) = known_needles( $values );

	list( $folded, $starts, $ends ) = fold_with_positions( $text );

	$spans = array();
	foreach ( matches_or_fail( '~[\p{L}\p{N}]++~u', $folded ) as $m ) {
		list( $word, $at ) = $m[0];
		if ( isset( $whole[ $word ] ) ) {
			$spans[] = array( $starts[ $at ], $ends[ $at + strlen( $word ) - 1 ], 'request' );
		}
	}
	// Most values are ruled out without a search, because four bytes in a row are not in the text.
	$size  = strlen( $folded );
	$parts = array();
	for ( $i = $size - 4; $i >= 0; $i-- ) {
		$parts[ substr( $folded, $i, 4 ) ] = true;
	}
	$comparisons = 0;
	foreach ( array_keys( $anywhere ) as $needle ) {
		$needle = (string) $needle; // PHP turns the key "1234" into a number.
		$length = strlen( $needle );
		if ( $length > $size ) {
			continue;
		}
		if ( $length >= 4 && ! isset( $parts[ substr( $needle, -4 ) ] ) ) {
			continue;
		}
		for ( $i = 0; $i + 4 <= $length; $i += 4 ) {
			if ( ! isset( $parts[ substr( $needle, $i, 4 ) ] ) ) {
				continue 2;
			}
		}
		$at = 0;
		do {
			$from         = $at;
			$at           = strpos( $folded, $needle, $from );
			$comparisons += $length * ( ( false === $at ? $size : $at + 1 ) - $from );
			if ( $comparisons > KNOWN_COMPARISONS ) {
				throw new \UnexpectedValueException( 'comparisons' );
			}
			if ( false !== $at ) {
				$spans[] = array( $starts[ $at ], $ends[ $at + $length - 1 ], 'request' );
				$at     += $length;
			}
		} while ( false !== $at );
	}
	return $spans;
}

/**
 * Quoted parts. A quote that is never closed hides the rest. One that closes nothing means that a value contained a quote:
 * everything since the previous quoted part is then hidden.
 *
 * @param string $text Clean text.
 * @return array<int, array{0: int, 1: int, 2: string}>
 */
function quoted_spans( string $text ): array {
	$closing = array(
		'"' => '"',
		"'" => "'",
		'`' => "`'´",
		'´' => '´',
		'‘' => '’',
		'’' => '’',
		'‚' => '‘’',
		'“' => '”"',
		'”' => '”',
		'„' => '“”"',
		'«' => '»',
		'»' => '«',
		'‹' => '›',
		'›' => '‹',
		'「' => '」',
		'『' => '』',
	);
	$spans   = array();
	$last    = array();
	$open    = null;
	$start   = 0;
	$letter  = '[\p{L}\p{N}\p{M}_]';
	foreach ( matches_or_fail( '~(?:(?<=(' . $letter . '))|)(["\'`´‘’‚“”„«»‹›「」『』])(?=(' . $letter . ')|)~u', $text ) as $m ) {
		list( $mark, $at ) = $m[2];
		$after_letter      = '' !== $m[1][0];
		$before_letter     = '' !== ( $m[3][0] ?? '' );
		$end               = $at + strlen( $mark );
		$ambiguous         = in_array( $mark, array( '"', "'", '`', '’' ), true );
		if ( null !== $open ) {
			$escaped = 1 === strspn( strrev( substr( $text, $start, $at - $start ) ), '\\' ) % 2;
			if ( str_contains( $closing[ $open ] ?? '', $mark ) && ! $escaped && ! ( $ambiguous && $before_letter ) ) {
				$last[ $mark ] = count( $spans );
				$spans[]       = array( $start, $end, 'quoted' );
				$open          = null;
			}
			continue;
		}
		$apostrophe = in_array( $mark, array( "'", '’' ), true );
		if ( $after_letter && ! $before_letter && isset( $last[ $mark ] ) ) {
			$spans[ $last[ $mark ] ][1] = $end;
		} elseif ( ! $after_letter || ! $apostrophe ) {
			$open  = $mark;
			$start = $at;
		}
	}
	if ( null !== $open ) {
		$spans[] = array( $start, strlen( $text ), 'quoted' );
	}
	return $spans;
}

/**
 * Parts recognised by their shape. Every repetition is possessive or bounded, so that no text causes endless backtracking.
 *
 * @param string $text Clean text.
 * @return array<int, array{0: int, 1: int, 2: string}>
 */
function shape_spans( string $text ): array {
	$spans = array();
	$add   = function ( string $part, int $at, string $label ) use ( &$spans ): void {
		$part = rtrim( $part, '.,;:)]}' ); // Punctuation of the sentence.
		if ( '' !== $part ) {
			$spans[] = array( $at, $at + strlen( $part ), $label );
		}
	};

	// Links. The scheme is found backwards from "://", which needs no backtracking.
	foreach ( matches_or_fail( '~://\S*+~u', $text ) as $m ) {
		$scheme  = strspn( strrev( substr( $text, 0, $m[0][1] ) ), 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-' );
		$spans[] = array( $m[0][1] - $scheme, $m[0][1] + strlen( $m[0][0] ), 'url' );
	}

	// Words that contain an address of some kind.
	foreach ( matches_or_fail( '~[^\s<>(),]++~u', $text ) as $m ) {
		list( $word, $at ) = $m[0];
		if ( strlen( $word ) > 1 && found_or_fail( '~@|＠|﹫|%(?:25){0,3}40~iu', $word ) ) {
			$add( $word, $at, 'email' );
		} elseif ( found_or_fail( '~www\.|\.[\p{L}\p{N}-]{2,63}+(?::\d{1,5}+)?/|[?&][^=&]{1,64}+=|%(?:25){0,3}3a%(?:25){0,3}2f~iu', $word ) ) {
			$add( $word, $at, 'url' );
		} elseif ( found_or_fail( '~/[^/]*+/|/[^/.]*+\.[a-z0-9]{2,5}~iu', $word ) ) {
			$add( $word, $at, 'path' ); // Relative path: a file name may be that of a person.
		}
	}

	// Absolute paths, of Windows too. A folder or a file name may contain a few spaces.
	$name = ' [^\s/\\\\]{1,60}+';
	foreach ( matches_or_fail( '~(?<![\p{L}\p{N}_<])(?:[a-z]:[\\\\/]|\\\\\\\\|/)[^\s>]\S*+(?:(?:' . $name . '){1,3}[/\\\\]\S*+)*+(?:(?:' . $name . '){0,2} [^\s/\\\\.]{1,60}+\.[a-z0-9]{2,5}+(?![\p{L}\p{N}]))?~iu', $text ) as $m ) {
		$add( $m[0][0], $m[0][1], 'path' );
	}

	// Also inside a longer number, such as "v1.203.0.113.7".
	foreach ( matches_or_fail( '~\d{1,3}(?:\.\d{1,3}){3,}+~u', $text ) as $m ) {
		$add( $m[0][0], $m[0][1], 'ip' );
	}
	foreach ( matches_or_fail( '~(?:(?<=([\p{L}\p{N}_]))|)([0-9a-f:.]{2,}+)(?:%\w{1,20}+)?(?=([\p{L}\p{N}_])|)~iu', $text ) as $m ) {
		$colons = substr_count( $m[2][0], ':' );
		$inside = '' !== $m[1][0] || '' !== ( $m[3][0] ?? '' );
		// "A::B" is a method, and "file.php:12:3" a place in a file.
		if ( $colons >= 4 || ( $colons >= ( $inside ? 3 : 2 ) && false !== strpbrk( $m[2][0], '0123456789' ) ) ) {
			$spans[] = array( $m[0][1], $m[0][1] + strlen( $m[0][0] ), 'ip' );
		}
	}

	foreach ( matches_or_fail( '#[\p{L}\p{N}_+/=~-]{16,}+#u', $text ) as $m ) {
		if ( found_or_fail( '~\p{L}~u', $m[0][0] ) && found_or_fail( '~\p{N}~u', $m[0][0] ) ) {
			$add( $m[0][0], $m[0][1], 'token' );
		}
	}
	foreach ( matches_or_fail( '~\+?\d(?:[ .,()/_\x{2010}-\x{2015}\x{2212}-]{0,3}\d){3,}+~u', $text ) as $m ) {
		$add( $m[0][0], $m[0][1], 'number' );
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

	$result = '';
	$room   = MESSAGE_CHARS;
	$at     = 0;
	foreach ( $groups as list( $start, $end, $label ) ) {
		$kept        = first_chars( substr( $text, $at, $start - $at ), $room );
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
	return trim( $result . first_chars( substr( $text, $at ), $room ) );
}

/**
 * The first characters of a text.
 *
 * @param string $text  Valid UTF-8.
 * @param int    $count Number of characters.
 */
function first_chars( string $text, int $count ): string {
	return matches_or_fail( '~^.{0,' . $count . '}~us', $text )[0][0][0];
}

/**
 * The message without what may be personal, 300 characters at most. Null: record no message.
 *
 * @param string                 $text  Message, or the whole text of error_get_last().
 * @param array<int, mixed>|null $known Result of known_request_values(). Null, "too many values", gives no message.
 */
function mask_message( string $text, ?array $known ): ?string {
	try {
		$text = extract_message( $text );
		if ( null === $text || is_fixed_php_sentence( $text ) ) {
			return $text;
		}
		if ( null === $known ) {
			return null;
		}
		$text   = clean_text( str_replace( "\n", ' ', cut_message( $text ) ) );
		$result = render_masked( $text, array_merge( known_spans( $text, $known ), quoted_spans( $text ), shape_spans( $text ) ) );
		// Last check: these shapes cannot be left, and the collector refuses most of them. If one is, something above is wrong.
		return '' === $result || found_or_fail( '~[^\s@]@|@[^\s@]|%40|://|www\.|\d{4}|\d{1,3}(?:\.\d{1,3}){3}|[\p{C}\x{2028}\x{2029}]~iu', $result ) ? null : $result;
	} catch ( \Throwable $e ) {
		return null;
	}
}

/**
 * Adds every text and number found in a value, at any depth, including in JSON text (the editor and many forms send some).
 *
 * @param mixed               $source Value or array of values.
 * @param array<string, true> $values Receives the values as keys, each after a "v": PHP would turn the key "12" into a number.
 * @throws \UnexpectedValueException Above the limits.
 */
function collect_values( mixed $source, array &$values ): void {
	static $bytes = 0;
	if ( ! $values ) {
		$bytes = 0;
	}
	$stack = array( $source );
	$steps = 0;
	while ( $stack ) {
		$item = array_pop( $stack );
		if ( ++$steps > 20 * KNOWN_VALUES ) {
			throw new \UnexpectedValueException( 'steps' ); // Also stops an array that contains itself.
		}
		if ( is_object( $item ) ) {
			$item = get_object_vars( $item );
		}
		if ( is_array( $item ) ) {
			foreach ( $item as $child ) {
				$stack[] = $child;
			}
			continue;
		}
		if ( ! is_string( $item ) && ! is_int( $item ) && ! is_float( $item ) ) {
			continue; // True, false and null say nothing.
		}
		$text = trim( (string) $item );
		if ( '' === $text || isset( $values[ 'v' . $text ] ) ) {
			continue;
		}
		if ( strlen( $text ) > KNOWN_BYTES ) {
			throw new \UnexpectedValueException( 'bytes' );
		}
		if ( '{' === $text[0] || '[' === $text[0] ) {
			$json = json_decode( $text, true, 512, JSON_BIGINT_AS_STRING ) ?? json_decode( stripslashes( $text ), true, 512, JSON_BIGINT_AS_STRING );
			if ( is_array( $json ) ) {
				$stack[] = $json;
				continue;
			}
		}
		$values[ 'v' . $text ] = true;
		$bytes                += strlen( $text );
		if ( $bytes > KNOWN_BYTES || count( $values ) > KNOWN_VALUES ) {
			throw new \UnexpectedValueException( 'limits' );
		}
	}
}

/**
 * Segments of a path and values of its parameters, not decoded: known_needles() does it.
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
 * What the headers and the address say about the visitor.
 *
 * @param array<string, mixed> $server Copy of $_SERVER.
 * @return array<int, mixed>
 */
function server_values( array $server ): array {
	$values = array();
	foreach ( $server as $name => $value ) {
		if ( ! is_string( $value ) || '' === $value ) {
			continue;
		}
		if ( found_or_fail( '~^(?:REDIRECT_)*(?:HTTP_(?!(?:' . HARMLESS_HEADERS . ')$)\w+|PHP_AUTH_\w+|REMOTE_(?:ADDR|USER|HOST)|SSL_CLIENT_\w+)$~D', (string) $name ) ) {
			$values[] = $value;
		} elseif ( found_or_fail( '~^(?:REDIRECT_)*(?:REQUEST_URI|PATH_INFO|ORIG_PATH_INFO|URL)$~D', (string) $name ) ) {
			$values[] = address_values( $value );
		} elseif ( found_or_fail( '~^(?:REDIRECT_)*QUERY_STRING$~D', (string) $name ) ) {
			$values[] = address_values( '?' . $value );
		} elseif ( found_or_fail( '~^(?:REDIRECT_)*HTTP_(?:PROXY_)?AUTHORIZATION$~D', (string) $name ) ) {
			$parts    = explode( ' ', trim( $value ), 2 );
			$secret   = $parts[1] ?? $parts[0];
			$values[] = $secret;
			if ( 0 === strcasecmp( $parts[0], 'basic' ) ) {
				$values[] = explode( ':', (string) base64_decode( $secret ), 2 ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- name and password of basic authentication.
			}
		} elseif ( 'HTTP_REFERER' === $name || 'HTTP_ORIGIN' === $name ) {
			$parts    = preg_split( '~^[a-z][a-z0-9+.-]*+://~i', $value );
			$rest     = false === $parts ? $value : (string) end( $parts );
			$host     = substr( $rest, 0, strcspn( $rest, '/?#' ) );
			$values[] = address_values( substr( $rest, strlen( $host ) ) );
			if ( 0 !== strcasecmp( $host, (string) ( $server['HTTP_HOST'] ?? '' ) ) ) {
				$values[] = $host;
			}
		}
	}
	return $values;
}

/**
 * What the visitor sent, and who is logged in, to be compared with a message. Only read in memory, never recorded.
 * Null if there is too much of it, or if part of it cannot be read: there must be no message then.
 *
 * @param string|null $body Body of the request; read from PHP by default.
 * @return string[]|null
 */
function known_request_values( ?string $body = null ): ?array {
	try {
		$values = array();
		// phpcs:disable WordPress.Security.NonceVerification, WordPress.Security.ValidatedSanitizedInput -- the raw values are only compared with a text, to hide them.
		collect_values( array( $_GET, $_POST, $_COOKIE, server_values( $_SERVER ) ), $values );
		foreach ( $_FILES as $file ) {
			collect_values( array( $file['name'] ?? null, $file['full_path'] ?? null ), $values );
		}
		$type = strtolower( (string) ( $_SERVER['CONTENT_TYPE'] ?? $_SERVER['HTTP_CONTENT_TYPE'] ?? '' ) );
		// PHP only fills $_POST with forms sent by POST.
		if ( ! $_POST || str_contains( $type, 'json' ) ) {
			$body ??= file_get_contents( 'php://input', false, null, 0, KNOWN_BYTES + 1 );
			if ( ! is_string( $body ) ) {
				return null;
			}
			collect_values( str_contains( $type, 'form-urlencoded' ) ? address_values( '?' . $body ) : $body, $values );
		}
		// phpcs:enable
		$user = $GLOBALS['current_user'] ?? null; // Not wp_get_current_user(): no query after a fatal error.
		if ( $user instanceof \WP_User ) {
			foreach ( array( 'user_login', 'user_email', 'display_name', 'user_nicename' ) as $field ) {
				collect_values( $user->data->$field ?? null, $values );
			}
		}
		return array_map( fn( string $key ): string => substr( $key, 1 ), array_keys( $values ) );
	} catch ( \Throwable $e ) {
		return null;
	}
}
