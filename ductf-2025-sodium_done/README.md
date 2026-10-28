# sodium: three parser disagreements, one flag

*DownUnderCTF 2025 · web · 22 solves*

The handout provides a URL-scanning web app, an internal RPC service, and a Pound reverse proxy that routes requests to them. The flag is held by the RPC service, which requires both a shared authentication key and an allowed client IP address. A normal scanner account gives us neither.

The solution crosses those checks one at a time. First, two URL parsers disagree and let us read the scanner's configuration file. Then Pound and the backend HTTP parser disagree about where a request ends, letting us change the IP allowlist. Finally, the stats page treats text from its logs as a Python format string and exposes the flag.

> **Idea:** bypass a `file:` blacklist with a leading space, steal the shared RPC key, smuggle an allowlist update through Pound to h11, then turn a log entry into a second-pass Python format expression.

## Finding the real applications

The public front page does not expose the useful routes. Reading `pound.cfg` shows that the `Host` header selects two other applications. We can send either header to the same public endpoint; these names do not need to resolve on the solver's machine:

| Host | Backend | Why it matters |
| --- | --- | --- |
| `dev.customer.ductf` | Flask on port 5000 | Logged-in users can ask it to fetch a URL. |
| `dev.rpc-service.ductf` | h11 on port 8081 | It holds the flag and an IP allowlist. |

The Dockerfile pins Python 3.11.3, Pound 4.15, and `h11==0.15.0`. Those versions matter because the first two stages rely on their parsing behavior. h11 is the Python library the RPC service uses to parse HTTP/1.1.

## A blacklist and a fetcher that do not agree

The scanner blocks a few schemes using `urllib.parse.urlparse` and later calls `urllib.request.urlopen`:

```python
scheme = urlparse(url).scheme
if scheme in ['file', 'gopher', 'dict']:
    return False

preview = urlopen(url).read()
```

The scheme is the part before the colon, such as `http` or `file`. In Python 3.11.3, a leading ASCII space makes `urlparse()` report an empty scheme, so the blacklist does not match. `urlopen()` strips the space and opens the local file. This is the parsing discrepancy associated with CVE-2023-24329; the version-specific behavior is visible in [Python 3.11.3's URL parser](https://github.com/python/cpython/blob/v3.11.3/Lib/urllib/parse.py). The payload starts with one space:

```text
 file:///home/customerapp/customer_app/.env
```

The solver first registers and logs in because scanning requires a session. The scanner returns the file contents as its preview, revealing `AUTHENTICATION_KEY`. That gives us one of the RPC service's two requirements; our IP address is still blocked.

## Smuggling an allowlist update

The RPC service initially allows only `127.0.0.1`. It checks the client address in `X-Forwarded-For`, the header supplied by the proxy, before checking `Auth-Key`. It also has an authenticated endpoint that adds an address to the allowlist. In abbreviated form, the checks and update are:

```python
if config.authorized_ips and forwarded_for not in config.authorized_ips:
    return forbidden()
elif auth_key != config.auth_key:
    return forbidden()

elif target.startswith('/update_allowlist'):
    config.authorized_ips.append(ip_address)
```

We need the backend to see `X-Forwarded-For: 127.0.0.1` on the update request without Pound treating it as an ordinary new request and supplying our real address. Request smuggling provides that separation: Pound sees bytes as the body of one request, while h11 sees a second request inside them.

Chunked HTTP bodies normally contain a hexadecimal length, a carriage return and line feed (CRLF), that many data bytes, and another CRLF. Here h11 accepts any two bytes as the final CRLF. Pound instead reads through the next line ending. The outer request begins with this malformed body; `\r\n` below denotes the actual line-ending bytes:

```text
5\r\n
AAAAAXX2\r\n
...
```

After the five `A` bytes, h11 consumes `XX` as the terminator and reads `2` as the next chunk size. Pound consumes `XX2` through the line ending, then reads the following line as a much larger size. The solver calculates that larger size from the hidden request. Under h11's interpretation, a zero-length chunk ends the first request before the hidden `GET`; under Pound's interpretation, the hidden request is still body data. This is the disagreement described in the [h11 security advisory](https://github.com/python-hyper/h11/security/advisories/GHSA-vqfr-h8mv-ghfj).

The exact byte construction is in [`smuggle_allowlist_update` in solve.py](solve.py). The backend's next parse cycle sees the hidden request, including our loopback header:

```http
GET /update_allowlist?ip=<my-address> HTTP/1.1
Host: dev.rpc-service.ductf
Auth-Key: <leaked key>
X-Forwarded-For: 127.0.0.1
Transfer-Encoding: chunked

0

```

`<my-address>` is the address that ordinary requests need added to the allowlist. An unauthenticated `/ping` request gets a 403 response containing the address Pound supplied in `X-Forwarded-For`. The solver reads it before constructing the hidden request, so it does not need to assume a Docker bridge address. Once the update works, later requests can use that address and the leaked key normally.

## Logs are data until someone formats them again

The stats page provides the final read. Its query parameters are logged before being passed as keyword arguments to `build_stats_page`. An unexpected parameter therefore leaves text in the log even though the request fails. Later, `get_log=1` inserts that log into a template which receives another `.format()` call. The relevant flow, with whitespace and branches shortened, is:

```python
template = '<h1>Admin Stats Page</h1>{logs}'.format(logs=get_logs())
template += '<h2>Current Configuration</h2>{config}'
return template.format(config=config)
```

So I first request a malformed query containing a format expression:

```text
/stats?x={config.__init__.__globals__[FLAG]}
```

The function does not accept an `x` keyword, so this request enters the error path after logging the expression. The supplied solver checks for the 500 response. A second request asks for `/stats?get_log=1&get_config=1`. The first format pass inserts the log as text; the second interprets the braces we placed inside it.

The expression starts with the `config` object passed to `.format`. Its `__init__` method leads to `__globals__`, the dictionary of globals in the module where that method was defined. `[FLAG]` selects the `FLAG` entry. Python format fields allow these attribute and dictionary lookups, so the page can disclose the value without calling a function or evaluating arbitrary Python code.

One small false start was useful here. Sending `Connection: close` made h11 log a state-transition error containing braces. Those unrelated braces poisoned the second formatter before the payload could be reached. The final solver keeps the server-side connection alive and closes its own client socket instead.

```mermaid
flowchart LR
    A[Space-prefixed file URL] --> B[Customer .env]
    B --> C[Shared RPC key]
    C --> D[Pound/h11 desync]
    D --> E[Allowlisted client]
    E --> F[Format payload in debug.log]
    F --> G[Second render exposes FLAG]
```

## Running the same environment

[`src.zip`](src.zip) is the player handout and carries `fake_token` and `DUCTF{TEST_FLAG}`. The included screenshot is from the organizer's later public [source tree](https://github.com/DownUnderCTF/Challenges_2025_Public/tree/main/web/sodium), which contains the event configuration.

This distinction also affects whether the unchanged solver runs: its key extractor matches only `[0-9a-f]+`, so it does not recover the handout's `fake_token` correctly. The recorded run uses the matching hexadecimal key in the organizer's [customer configuration](https://github.com/DownUnderCTF/Challenges_2025_Public/blob/main/web/sodium/src/customer_app/.env) and [RPC configuration](https://github.com/DownUnderCTF/Challenges_2025_Public/blob/main/web/sodium/src/rpc_service/.env). Use that configuration to reproduce the supplied solver as written.

The original write-up reports using a snapshot-backed derivative of the Bullseye Dockerfile to work around package-repository build failures. That derivative and its exact snapshot settings are not included, so this repository does not provide the complete build recipe used for the screenshot. Any build repair needs to preserve the application's Python 3.11.3, h11 0.15.0, and Pound 4.15 behavior. With that environment exposed on local port 31883, run from this directory:

```sh
python3 -m pip install requests
python3 solve.py --host 127.0.0.1 --port 31883
```

The solver uses normal HTTP only for the Flask scanner. It sends the smuggled and RPC requests over raw sockets to preserve their exact bytes. A response to the outer `/ping` request does not prove the smuggled update worked. The later stats error and, finally, the flag in the rendered response show that the chain reached its next stages.

![Local solver output: a key leak, allowlist bypass, and final format-string read.](images/local-solver-run.png)
