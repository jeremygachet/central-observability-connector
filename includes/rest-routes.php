<?php
/**
 * What is kept of a REST route: its model, or only its namespace.
 *
 * A plugin can put a name or a secret in its paths ("/hook/9f8e…", "/clients/smith"), in its own namespace or in one of
 * WordPress's. The full model is kept only for paths that WordPress itself declares, and for namespaces the site trusts.
 *
 * @package CentralObservabilityConnector
 */

namespace CentralObservabilityConnector;

defined( 'ABSPATH' ) || exit;

/**
 * First path segments declared by WordPress (6.5 to 7.2), per namespace. Post types and taxonomies come on top for wp/v2.
 * A segment added by a later version is hidden until it is listed here.
 */
const CORE_REST_SEGMENTS = array(
	'wp/v2'              => array(
		'types',
		'statuses',
		'taxonomies',
		'users',
		'comments',
		'search',
		'block-renderer',
		'block-types',
		'settings',
		'themes',
		'plugins',
		'sidebars',
		'widget-types',
		'widgets',
		'block-directory',
		'pattern-directory',
		'block-patterns',
		'menu-locations',
		'font-collections',
		'global-styles', // A post type that older versions do not declare as visible in the REST API.
		'icons',
		'icon-collections',
		'view-config',
		'entity-actions',
		'entity-fields',
	),
	'oembed/1.0'         => array( 'embed', 'proxy' ),
	'wp-site-health/v1'  => array( 'tests', 'directory-sizes' ),
	'wp-block-editor/v1' => array( 'url-details', 'export', 'navigation-fallback' ),
	'wp-abilities/v1'    => array( 'categories', 'abilities' ),
);

/**
 * Remembers the route of the first REST call; the next ones are internal.
 *
 * @param mixed $result  Passed through.
 * @param mixed $request Unused.
 * @param mixed $route   Route pattern.
 * @return mixed
 */
function remember_rest_route( $result, $request, $route ) {
	if ( null === Request_State::$rest_route && is_string( $route ) ) {
		Request_State::$rest_route = 'rest:' . rest_route_model( $route );
	}
	return $result;
}

/**
 * A request refused before it reaches its route (permissions, parameters): the pattern is searched the way WordPress does.
 *
 * @param mixed $response Passed through.
 * @param mixed $handler  Unused.
 * @param mixed $request  Current request.
 * @return mixed
 */
function remember_refused_rest_route( $response, $handler, $request ) {
	if ( null === Request_State::$rest_route && $request instanceof \WP_REST_Request ) {
		foreach ( array_keys( rest_get_server()->get_routes() ) as $route ) {
			if ( @preg_match( '@^' . $route . '$@i', $request->get_route() ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- another plugin's pattern may be invalid.
				return remember_rest_route( $response, $request, $route );
			}
		}
	}
	return $response;
}

/**
 * Filters of the site, for one value. A failing filter does not break the page and reveals nothing more.
 *
 * @param string $kind  "trusted" or "name".
 * @param mixed  $value Value to filter, also returned if the filter fails.
 * @return mixed
 */
function filter_rest_setting( string $kind, $value ) {
	try {
		if ( 'trusted' === $kind ) {
			/**
			 * Namespaces of other plugins whose full route models may be recorded, for example array( 'shop/v3' ).
			 *
			 * @param string[] $namespaces Empty by default.
			 */
			return apply_filters( 'centobs_trusted_rest_namespaces', $value );
		}
		/**
		 * Name recorded for a namespace of another plugin. An empty string hides it.
		 *
		 * @param string $name Namespace.
		 */
		return apply_filters( 'centobs_rest_namespace_name', $value );
	} catch ( \Throwable $e ) {
		return 'trusted' === $kind ? $value : '';
	}
}

/**
 * Whether WordPress itself declares the first segment of this path in this namespace.
 *
 * @param string $rest_namespace Namespace.
 * @param string $path           Route pattern without the namespace.
 */
function is_core_rest_path( string $rest_namespace, string $path ): bool {
	$known = CORE_REST_SEGMENTS[ $rest_namespace ] ?? null;
	if ( null === $known ) {
		return false;
	}
	$segment = explode( '/', trim( $path, '/' ) )[0];
	if ( '' === $segment || in_array( $segment, $known, true ) ) {
		return true;
	}
	if ( 'wp/v2' === $rest_namespace ) {
		foreach ( array_merge( get_post_types( array( 'show_in_rest' => true ), 'objects' ), get_taxonomies( array( 'show_in_rest' => true ), 'objects' ) ) as $type ) {
			if ( ( $type->rest_base ? $type->rest_base : $type->name ) === $segment ) {
				return true;
			}
		}
	}
	return false;
}

/**
 * Text recorded for a route pattern.
 *
 * @param string $route Route pattern, as registered.
 */
function rest_route_model( string $route ): string {
	$rest_namespace = trim( (string) ( rest_get_server()->get_route_options( $route )['namespace'] ?? '' ), '/' );
	if ( '' === $rest_namespace && in_array( $route, array( '/', '/batch/v1' ), true ) ) {
		return $route; // The two routes WordPress declares without a namespace.
	}
	$path    = trim( substr( trim( $route, '/' ), strlen( $rest_namespace ) ), '/' );
	$trusted = in_array( $rest_namespace, (array) filter_rest_setting( 'trusted', array() ), true );
	if ( $trusted || is_core_rest_path( $rest_namespace, $path ) ) {
		return simplify_rest_pattern( $route );
	}
	$name = isset( CORE_REST_SEGMENTS[ $rest_namespace ] ) ? $rest_namespace : filter_rest_setting( 'name', $rest_namespace );
	return '/' . redact_namespace( is_string( $name ) ? $name : '' ) . ( '' === $path ? '' : '/{...}' );
}

/**
 * Keeps "name/v1". Any part that looks like an identifier, a domain or an e-mail address is redacted.
 *
 * @param string $name Namespace.
 */
function redact_namespace( string $name ): string {
	$parts = array_map(
		fn( $part ) => preg_match( '/^(?:v?\d{1,3}(?:\.\d{1,3}){0,2}|(?!(?:\D*\d){4})[a-z][a-z0-9_-]{0,39})$/iD', $part ) ? $part : '{redacted}',
		array_slice( explode( '/', $name ), 0, 4 )
	);
	return implode( '/', $parts );
}

/**
 * Turns "/wp/v2/posts/(?P<id>[\d]+)" into "/wp/v2/posts/{id}".
 *
 * @param string $route Route pattern.
 */
function simplify_rest_pattern( string $route ): string {
	$output = '';
	$depth  = 0;
	$length = strlen( $route );
	for ( $i = 0; $i < $length; $i++ ) {
		$c = $route[ $i ];
		if ( '\\' === $c ) {
			++$i;
		} elseif ( '(' === $c ) {
			if ( 0 === $depth ) {
				$output .= preg_match( '/\G\(\?P?<(\w{1,40})>/', $route, $m, 0, $i ) ? '{' . $m[1] . '}' : '{}';
			}
			++$depth;
		} elseif ( ')' === $c ) {
			$depth = max( 0, $depth - 1 );
		} elseif ( 0 === $depth && preg_match( '#[\w/.-]#', $c ) ) {
			$output .= $c;
		}
	}
	// Some plugins put a secret in the path itself: any part that looks like one is redacted.
	// A parameter can touch it: "/hook/9f8e…{id}".
	$parts = array_map(
		function ( $part ) {
			$literal = (string) preg_replace( '/\{\w*\}/', '', $part );
			return preg_match( '/^(?=.*\d)(?=.*[a-z])[\w.-]{16,}$/i', $literal ) || strlen( $literal ) > 40 ? '{redacted}' : $part;
		},
		explode( '/', $output )
	);
	return substr( implode( '/', $parts ), 0, 150 );
}
