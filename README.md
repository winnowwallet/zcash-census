# zcash-census

Which Zcash nodes will take a new connection, measured daily with the
[Winnow](https://github.com/winnowwallet/winnow-lean) wallet's own handshake
and published as a signed list a wallet build can start from.

It is the Zcash counterpart of
[winnowwallet/census](https://github.com/winnowwallet/census), which does the
same for Bitcoin, and is separate from it: its own repository, its own daily
job, its own page and its own signing key and tag, so neither can hold the
other up and neither list can be passed off as the other.

## Why it exists

The wallet is to hold Zcash and to sync it from peers alone, as it does
Bitcoin. Zcash has no compact filters and no server-free light protocol, so
that means headers and whole blocks from ordinary nodes, and the first
question is which nodes will take the connection.

Few will, at any given moment. A Zcash node accepts a fixed number of inbound
connections (125 with Zebra's defaults) and past that "drops new inbound
connections, without handshaking on them" (`zebra-network/src/config.rs`).
Measured on 2026-12-04 from one address: of the 84 addresses the five DNS
seeders gave, 5 or 6 completed a handshake and the rest closed the connection
before a byte was sent; the nodes that answered gossiped 301 further
addresses, of which none accepted and 294 were not listening at all. The
listening network is about 85 nodes, mostly full, and everything else that is
gossiped is other clients. The same handful answered each time it was tried
over an hour, so which nodes have room is not noise: it can be measured, and
it has to be, because nothing else says.

## A day

`.github/workflows/census.yml` runs daily (cron `41 2 * * *`, UTC; GitHub
starts scheduled runs late, so that is not the hour of the dial) on a
Linux runner (macOS at first; GitHub had none to give on four of the first
ten days, and three of those went unpublished). The dialling job runs where the
repository variable `CENSUS_RUNNER` says, by runner label, and on GitHub's own
`ubuntu-latest` when it is not set; signing and publishing are always on
GitHub's. If that machine is down the run waits: delete the variable and start
it again.

1. It builds `zcash-dial` from winnowwallet/winnow-lean at the commit the
   workflow pins (`WALLET_COMMIT`): the wallet's own Zcash handshake (protocol
   170210, no services), a `verack`, and nothing else. The wallet's peer
   protocol tests (`zcash-test`) are run on the same build first.
2. It runs it three times, eight minutes apart. Each run (a round) resolves
   every seeder, tries every address at once, and writes one JSON line per
   endpoint: `accepted` (with the peer's version, services, user agent, height
   and whether the wallet would keep it), `refused`, `unreachable`, `silent`
   or `garbled`. It then dials the endpoints the seeders gave on earlier days
   and not this time (`scripts/census-known`), until one has gone 14 days
   without being reached, and marks those lines `"known": true`.
3. `scripts/census-publish` holds the rounds to that format, refuses a run too
   small or too silent to be a measurement of the network rather than of the
   runner (fewer than 20 endpoints with a verdict in a round, or no acceptance
   at all), and writes the day's files. An older day cannot replace a newer
   list. Nothing overrides a refusal; a missing day stays a gap.
4. `scripts/sign` signs the list, `scripts/verify` checks it against
   `signing-public-key.txt`, and only then is anything committed
   (`census: <date>`). A missing or mismatched secret fails publication and
   leaves the last list up.
5. The page is rebuilt and deployed (`.github/workflows/site.yml`).

A scheduled run whose dial job never got a runner (GitHub cancels a job that
has waited fifteen minutes for one, as on 2026-12-08) is run again, once, by
`.github/workflows/census-retry.yml`. A run that dialled and then failed is
not: a refusal or a signature that does not verify stays failed.

Until `signing-public-key.txt` is committed the run is a rehearsal: it dials,
makes the day's files in a scratch directory, shows the counts and publishes
nothing. Running the workflow by hand with `publish` off does the same. Each
run's rounds are kept as a workflow artifact for two weeks.

## What it publishes

| File | What it is |
|---|---|
| `census/peers.json`, `census/peers.json.sig` | The endpoints that accepted the wallet that day, best record first, and the signature. |
| `census/<date>.json` | The day's counts: each round's outcomes, how many endpoints accepted once and in every round, the software they report, the median height. |
| `census/history.json` | Per endpoint, the dials accepted, tried and reached (anything but `unreachable`; kept since 2026-12-17) on each of the last 30 days. The score is computed from this. |
| `census/index.json` | Every published day's counts. |
| `signing-public-key.txt` | The Ed25519 key the list is signed under, as 64 hex digits. |

```json
{
  "schemaVersion": 1, "chain": "zcash", "network": "mainnet",
  "date": "2026-12-05", "tip": 3644163, "rounds": 3,
  "peers": [{"host": "192.0.2.4", "port": 8233, "userAgent": "/Zebra:7.2.0/", "startHeight": 3644163,
             "accepted": 3, "tried": 3, "score": 0.93, "days": 11}]
}
```

An endpoint is listed when it completed the handshake that day, the wallet
would keep it, its address is a public IP literal (names are never listed),
and the height it reported is within 200 blocks of the median. `accepted` and
`tried` are that day's dials; `score` is the share of dials accepted over the
last 14 days, and `days` the number of those days it accepted at least once.

The page is at <https://winnowwallet.github.io/zcash-census/>. It has no
script: `scripts/census-page` writes every figure into the HTML. A wallet
build does not read the page. It takes `census/peers.json` and its signature
from this repository at one commit.

## The signature

The list is signed with Ed25519 over the tag `winnow-census-zcash-peers-v1`,
a zero byte, and the exact bytes of `peers.json`. `peers.json.sig` is

```json
{"algorithm":"ed25519","publicKey":"<32 bytes hex>","signature":"<64 bytes hex>"}
```

which is the form of the Bitcoin census's signature file under another tag
(`winnow-census-peers-v1`), so a signature over one list never verifies as
the other's (`tests/test_signing.py`).

To check a list with nothing but Python:

```bash
scripts/verify --public-key-file signing-public-key.txt census/peers.json
```

`scripts/ed25519_verify.py` is the wallet repository's verifier, unchanged:
the code a wallet build checks the Bitcoin list with. Signing is OpenSSL's
(`openssl pkeyutl`, version 3 or later; macOS's own `openssl` is LibreSSL and
is refused), the key reaches it on standard input and is never written to
disk, and every signature is checked with that verifier before it is written.

### The key

The secret is the repository's `CENSUS_SIGNING_KEY` Actions secret: a base64
32-byte Ed25519 seed. To make one, with the secret going straight into the
secret store and never shown:

```bash
scripts/keygen | gh secret set CENSUS_SIGNING_KEY --repo winnowwallet/zcash-census
```

That writes `signing-public-key.txt`; commit it, and pin the same key in the
wallet's build. Nothing keeps a copy of the secret: if it is lost, make a new
key (`--replace`) and pin that one. Replacing the key orphans every wallet
build that pins the old one.

## By hand

```bash
python3 -m unittest discover -s tests
```

The tests need Python 3 and an OpenSSL of version 3 or later, and nothing
else: no network, no Lean. They cover the publisher (what is listed, the
score, each refusal), signing (OpenSSL's output against RFC 8032's, each way
a signature is refused, the two tags), and the page (what it shows, that a
peer's user agent is escaped, what it will overwrite).

A round by hand needs the wallet checked out and built
(`cd Zcash && lake build zcash-dial`), and dials every Zcash node the seeders
list, so it is not something to run in a loop: Zebra bans peers it judges to
misbehave for a day.

```bash
path/to/winnow-lean/Zcash/.lake/build/bin/zcash-dial --seconds 15 > round-1.jsonl
```

```bash
scripts/census-publish --date "$(date -u +%Y-%m-%d)" --round round-1.jsonl --dir /tmp/census-rehearsal
```

## Layout

| Path | What it is |
|---|---|
| `scripts/census-publish` | One day's rounds in, the day's files out, or a refusal and nothing written. |
| `scripts/sign`, `scripts/verify`, `scripts/keygen`, `scripts/signing.py` | The signature, over OpenSSL and the wallet's verifier. |
| `scripts/ed25519_verify.py` | winnowwallet/winnow-lean's pure-Python Ed25519 verifier. |
| `scripts/census-page` | The page and the site directory around it. |
| `scripts/census-known` | The endpoints in the history worth dialling that the seeders did not give this round. |
| `scripts/install-lean` | elan and the toolchain the wallet names, for the runner. |
| `tests/` | The offline tests. |
| `.github/workflows/census.yml` | The daily run. |
| `.github/workflows/census-retry.yml` | One more try for a scheduled run whose dial job never got a runner, and for no other failure. |
| `.github/workflows/site.yml` | The page's deployment, after the list has been checked against the committed key. |
| `.github/workflows/test.yml` | The tests, on pull requests and on pushes to main that touch the code. |

Moving the wallet pin is a one-line change to `WALLET_COMMIT` in
`census.yml`, made by hand when the wallet's Zcash handshake changes.
