# sodium: three parser disagreements, one flag

*DownUnderCTF 2025 · web · 22 solves*

`sodium` is the kind of web challenge that rewards reading the seams between components. No single bug gives the flag. A customer-facing URL scanner trusts one Python parser and fetches with another. A reverse proxy and an HTTP library disagree about chunk boundaries. Finally, a diagnostic page formats attacker-controlled log text twice.

Each mistake is survivable on its own. Together, they form a clean chain from a low-privilege account to a secret held by an internal service.

> **Idea:** bypass a `file:` blacklist with a leading space, steal the shared RPC key, smuggle an allowlist update through Pound to h11, then turn a log entry into a second-pass Python format expression.

## Finding the real applications

The public front page is a distraction. `pound.cfg` routes two internal applications based on the `Host` header:

| Host | Backend | Why it matters |
| --- | --- | --- |
| `dev.customer.ductf` | Flask on port 5000 | Logged-in users can ask it to fetch a URL. |
| `dev.rpc-service.ductf` | h11 on port 8081 | It holds the flag and an IP allowlist. |

The Dockerfile pins the fragile versions that make the chain possible: Python 3.11.3, Pound 4.15, and `h11==0.15.0`.

## A blacklist and a fetcher that do not agree

The scanner blocks a few schemes using `urllib.parse.urlparse` and later calls `urllib.request.urlopen`:

```python
scheme = urlparse(url).scheme
if scheme in ['file', 'gopher', 'dict']:
    return False

preview = urlopen(url).read()
```

On the supplied Python version, a leading ASCII space creates the discrepancy behind CVE-2023-24329. `urlparse()` sees no scheme; `urlopen()` normalizes the value and opens the file:

```text
 file:///home/customerapp/customer_app/.env
```

The scanner is authenticated, so the solver first registers and logs in. The response discloses `AUTHENTICATION_KEY`, the shared key required by the internal RPC service.

## Smuggling an allowlist update

The RPC service initially allows only `127.0.0.1`; it checks `X-Forwarded-For` before it checks the key. It also exposes an authenticated endpoint that adds an address to the allowlist:

```python
if config.authorized_ips and forwarded_for not in config.authorized_ips:
    return forbidden()
elif auth_key != config.auth_key:
    return forbidden()

elif target.startswith('/update_allowlist'):
    config.authorized_ips.append(ip_address)
```

Pound 4.15 and h11 0.15.0 parse a malformed chunk differently. h11 accepts two arbitrary bytes where a chunk terminator should be; Pound does not consume the subsequent bytes as part of the same request. The outer request carries this deliberately malformed body:

```text
5\r\n
AAAAAXX2\r\n
...
```

The backend's next parse cycle sees the hidden request:

```http
GET /update_allowlist?ip=<my-address> HTTP/1.1
Host: dev.rpc-service.ductf
Auth-Key: <leaked key>
X-Forwarded-For: 127.0.0.1
Transfer-Encoding: chunked

0

```

The address is not guessed. An unauthenticated `/ping` response reflects the address Pound supplied in `X-Forwarded-For`, and the solver extracts that value before building the smuggled request. That makes the local reproduction independent of the Docker bridge subnet.

## Logs are data until someone formats them again

The final primitive appears in the stats page. Request parameters are logged before a malformed parameter causes an exception; later, `get_log=1` inserts the log text into a template that receives another `.format()` call:

```python
template = '<h1>Admin Stats Page</h1>{logs}'.format(logs=get_logs())
template += '<h2>Current Configuration</h2>{config}'
return template.format(config=config)
```

So I first request a malformed query containing a format expression:

```text
/stats?x={config.__init__.__globals__[FLAG]}
```

It produces a 500, but only after logging the braces. A second request renders the logs with `get_log=1&get_config=1`; now the expression is part of the format string and resolves `FLAG` from the RPC module globals.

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

[`src.zip`](src.zip) is the player handout and deliberately carries `fake_token` and `DUCTF{TEST_FLAG}`. The screenshot and static flag below were reproduced from the organizer's later public [source tree](https://github.com/DownUnderCTF/Challenges_2025_Public/tree/main/web/sodium), which contains the event configuration. Keeping that distinction explicit avoids a common and confusing mismatch when reproducing old CTFs.

The original Dockerfile needs Python 3.11.3. Its Bullseye APT repositories have since aged out, so build from a snapshot-backed derivative while leaving the application and pinned Python/h11/Pound versions unchanged. With the service exposed locally, run:

```sh
python3 -m pip install requests
python3 solve.py --host 127.0.0.1 --port 31883
```

The solver uses normal HTTP only for the Flask scanner. The smuggled and RPC requests are raw sockets, so a client library cannot silently repair the malformed framing.

![Local solver output: a key leak, allowlist bypass, and final format-string read.](images/local-solver-run.png)

The chain is a good reminder that request validation is not a property of a single component. The parser that approves input, the component that consumes it, and every proxy in between must agree about what was sent.
