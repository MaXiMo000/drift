# `http.cap`

**Source.** Wireshark's sample captures,
<https://wiki.wireshark.org/SampleCaptures>, listed there as "A simple
HTTP request and response". The Wireshark project publishes these
captures for developers and learners to test tools against.

**File.** 25,803 bytes, SHA-256
`25a72bdf10339f2c29916920c8b9501d294923108de8f29b19aba7cc001ab60d`,
committed as downloaded and unchanged since.

**Contents.** Traffic from 2004. A client (`145.254.160.237`) requests
`http://www.ethereal.com/download.html` (Ethereal was Wireshark's former
name), and the page pulls in a Google AdSense ad from
`pagead2.googlesyndication.com`: a DNS query and an HTTP request to a
third-party ad server, next to the site the client asked for. That is
the pattern drift checks for, in traffic that was not made for it.

**Personal data.** None: a client fetching a public download page and a
public ad network, both long gone as specific endpoints.
