# Web server log samples

Synthetic access logs, one per format, written for the tests and the demo. Outside addresses come only from the
documentation ranges (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24); no real logs.

Each file has 45 requests with the same story: normal browsing, SQL injection, cross-site scripting, path traversal,
a scanner and a log-in brute force. `WebFormatTests` checks that every file is recognised, read completely and that
the attacks are found.
