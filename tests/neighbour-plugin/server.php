<?php
// For the tests only: the server that the outgoing calls reach. Outside WordPress, so that it records no event.
usleep( 1000 * (int) ( $_GET['ms'] ?? 0 ) );
http_response_code( (int) ( $_GET['status'] ?? 200 ) );
