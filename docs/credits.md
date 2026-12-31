# Sources and credits

The plugin is licensed under GPL-2.0-or-later and contains no third-party code.

## Threat patterns

The patterns in `includes/threats.php` were written for this plugin from public descriptions of the attacks. No existing set of
detection rules was used.

| Category | Sources |
|---|---|
| `jndi` | [Apache Logging security](https://logging.apache.org/security.html) (CVE-2021-44228), [Log4j lookups](https://logging.apache.org/log4j/2.x/manual/lookups.html) |
| `sql_injection` | OWASP: [SQL Injection](https://community.owasp.org/attacks/SQL_Injection), [Blind SQL Injection](https://community.owasp.org/attacks/Blind_SQL_Injection); MySQL manual: [UNION](https://dev.mysql.com/doc/refman/8.0/en/union.html), [INFORMATION_SCHEMA](https://dev.mysql.com/doc/refman/8.0/en/information-schema-introduction.html), [SLEEP](https://dev.mysql.com/doc/refman/8.0/en/miscellaneous-functions.html), [BENCHMARK](https://dev.mysql.com/doc/refman/8.0/en/information-functions.html) |
| `code_injection`, `webshell` | OWASP: [Command Injection](https://community.owasp.org/attacks/Command_Injection), [Server-side Template Injection](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection); [PHP wrappers](https://www.php.net/manual/en/wrappers.php); [CVE-2017-9841](https://github.com/advisories/GHSA-r7c9-c69m-rph8); [CISA alert on web shells](https://www.cisa.gov/news-events/alerts/2015/11/10/compromised-web-servers-and-web-shells-threat-awareness-and-guidance) |
| `path_traversal` | OWASP: [Path Traversal](https://community.owasp.org/attacks/Path_Traversal) |
| `xss` | OWASP: [Cross Site Scripting](https://community.owasp.org/attacks/xss) |
| `enumeration` | WordPress: [users in the REST API](https://developer.wordpress.org/rest-api/reference/users/), [query variables](https://codex.wordpress.org/WordPress_Query_Vars), [wp-config.php](https://developer.wordpress.org/advanced-administration/wordpress/wp-config/) |
| `scanner` | Name each tool gives itself: [Nmap](https://nmap.org/nsedoc/lib/http.html), [sqlmap](https://github.com/sqlmapproject/sqlmap/wiki/Usage), [ffuf](https://github.com/ffuf/ffuf); the others are common knowledge |

## Lists of addresses

This repository and the zip contain no list. If the administrator turns the option on, the site downloads them once a day.

- **DROP**: (c) The Spamhaus Project SLU, [project](https://www.spamhaus.org/blocklists/do-not-route-or-peer/),
  [terms of use](https://www.spamhaus.org/blocklists/drop-fair-use-policy/). The copyright notice and the date of the list in use are
  shown on the settings page.
- **IPsum**: Miroslav Stampar, [project](https://github.com/stamparm/ipsum), under the
  [Unlicense](https://github.com/stamparm/ipsum/blob/master/LICENSE).

This project is not affiliated with, or endorsed by, any of them.
