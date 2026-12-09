# Client certificate authentication

A TLS listener accepts ordinary HTTPS clients by default. To require a trusted
X.509 client certificate, set `Policy.client_auth` to
`ClientAuth.Require { ca_file: "service-ca.pem" }` before preparing the
listener's certificate context.

For a shared listener, give each `HostIdentity` its own `client_auth` policy.
`Inherit` uses the listener's policy, and `Disabled` allows ordinary HTTPS on
that host even when the listener default requires client authentication.
The configured bundle may contain multiple CA certificates, including
intermediate trust anchors. Silly prepares the trust stores at startup;
missing CA material is a startup error.

On a mixed-policy listener, the TLS provider authenticates the peer during
the handshake. Silly checks the routed HTTP scope against the verified policy
before dispatch, including subsequent requests on a persistent connection.
Application handlers need no per-request certificate configuration. TLS
resumption is disabled listener-wide whenever an effective scope requires
client authentication, including public sibling scopes. The public ticket
policy does not override this guard; a trusted client still completes a fresh
handshake and the existing routed-scope authorization check. Client raw public
keys are outside this feature.

## Phase 1 release verification

From the repository root, use a Goose compiler and OpenSSL 3 development
headers/libraries and command-line tool. Set `CPATH` and `LIBRARY_PATH` to
the OpenSSL installation's include and lib directories if needed. Set
`OPENSSL` to that installation's command-line executable and
`PYTHON_TLS13` to a Python 3 interpreter whose SSL module supports TLS 1.3.
On macOS the system Python may not support TLS 1.3; a Homebrew Python can be
used for this fixture without changing the interpreter for other checks.
Install libsaul and saul.goose locally and set `SAUL_DIR` and
`SAUL_GOOSE_DIR` to their checkout directories.

With those prerequisites, run:

```sh
check_dir=$(mktemp -d)
export GOOSE_HOME="$check_dir/goose-home"
goose build tests/support/goose_check/check.goose --offline -o "$check_dir/silly-check" &&
  "$check_dir/silly-check" --group all --mode both &&
  sh tests/saul/verify.sh
```

The regression runner exercises two hostnames on one socket in the reference
application and checks client and server certificate selection, persistent HTTP/1
requests, streamed responses, handshake timeout, cancellation and progress
of another connection during a stalled handshake. The Saul verifier checks the
paired laws and replays observations from actual TLS handshakes and HTTP
dispatch.
