<?php
// For the tests only: a mail server that refuses one command. php smtp.php <file: start of the command, line end, answer>
$server = stream_socket_server( 'tcp://127.0.0.1:2525' );
while ( $client = stream_socket_accept( $server, 60 ) ) {
	fwrite( $client, "220 test\r\n" );
	while ( false !== ( $line = fgets( $client ) ) ) {
		list( $refused, $answer ) = explode( "\n", file_get_contents( $argv[1] ), 2 );
		fwrite( $client, ( str_starts_with( $line, $refused ) ? $answer : '250 ok' ) . "\r\n" );
	}
}
