"""Measures the cost of the plugin: time of a page with and without it, and of the write alone. Run with MEASURE=1 tests/run.sh."""
import http.client
import os
import statistics
import time

from bench import PORT, SLUG, php, wp


def page_times(path, count):
    connection = http.client.HTTPConnection("127.0.0.1", int(PORT), timeout=30)
    times = []
    for _ in range(count):
        start = time.perf_counter()
        connection.request("GET", path)
        connection.getresponse().read()
        times.append((time.perf_counter() - start) * 1000)
    return times


wp("plugin", "deactivate", "neighbour-plugin", check=False)
for path in ("/", "/hello-world/", "/wp-json/wp/v2/posts/1"):
    samples = {True: [], False: []}
    for turn in range(16):  # Alternates, so that variations of the machine affect both.
        active = turn % 4 in (1, 2)
        wp("plugin", "activate" if active else "deactivate", SLUG)
        page_times(path, 5)
        samples[active] += page_times(path, 25)
    without, with_plugin = (statistics.median(samples[k]) for k in (False, True))
    print(f"{path:26} median without {without:7.2f} ms, with {with_plugin:7.2f} ms, difference {with_plugin - without:+.2f} ms "
          f"(200 + 200 requests, load {os.getloadavg()[0]:.1f})")
wp("plugin", "activate", SLUG)
print(php(r"""
$_SERVER['REQUEST_URI'] = '/an-ordinary-page/?utm_source=letter&utm_medium=email';
$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0';
$steps = array(
    'write alone' => fn() => with_short_waits( fn() => insert_events( array( array( 'event_name' => 'request', 'route' => 'page:post' ) ), now_ms() ) ),
    'threat patterns' => fn() => detect_threat(),
);
foreach ( $steps as $name => $step ) {
    $times = array();
    for ( $i = 0; $i < 1000; $i++ ) { $start = hrtime( true ); $step(); $times[] = ( hrtime( true ) - $start ) / 1e6; }
    sort( $times );
    printf( "%s: median %.3f ms, 95 %% under %.3f ms\n", $name, $times[500], $times[950] );
}
"""))
