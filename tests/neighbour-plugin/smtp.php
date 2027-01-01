<?php
// For the tests only: a mail server that refuses one command. php smtp.php <file: start of the command, line end, answer>
$server = stream_socket_server( 'tcp://127.0.0.1:2525' );
while ( $client = stream_socket_accept( $server, 60 ) ) {
	fwrite( $client, "220 test\r\n" );
	$expected = array(); // Answers to the name and the password, which follow "AUTH LOGIN".
	while ( false !== ( $line = fgets( $client ) ) ) {
		list( $refused, $answer ) = explode( "\n", file_get_contents( $argv[1] ), 2 );
		if ( str_starts_with( $line, 'EHLO' ) ) {
			$reply = "250-test\r\n250 AUTH LOGIN";
		} elseif ( str_starts_with( $line, 'AUTH LOGIN' ) ) {
			$reply    = '334 VXNlcm5hbWU6';
			$expected = array( '334 UGFzc3dvcmQ6', '235 ok' );
		} else {
			$reply = array_shift( $expected ) ?? '250 ok';
		}
		fwrite( $client, ( str_starts_with( $line, $refused ) ? $answer : $reply ) . "\r\n" );
	}
}
