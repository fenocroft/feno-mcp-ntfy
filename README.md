# feno-mcp-ntfy

Stateless FenoCroft ChatOps adapter for a self-hosted ntfy server. It opens an outbound authenticated stream on the inbound topic and publishes lifecycle updates to the outbound topic; no inbound firewall port, database, thread map, or persistent process state is required.

## Configuration

Set these environment variables in the plugin host (do not pass them to a Croft):

* `NTFY_URL` — ntfy origin, optionally with a base path (for example `https://ntfy.home.arpa`).
* `NTFY_OUTBOUND_TOPIC` — topic subscribed to by authorized Feno users.
* `NTFY_INBOUND_TOPIC` — dedicated tap-to-post topic monitored by this adapter. It must be distinct from outbound and configured to allow anonymous publishing (the publisher's ntfy ACL restricts this to the dedicated action use).
* `NTFY_TOKEN` — ntfy access token with read access to the inbound topic and write access to the outbound topic. It is not used for tap-to-post requests.
* `NTFY_ACTOR_ID` — immutable principal ID assigned to this private outbound topic. Subscribers to the outbound topic are trusted to act as this principal.

Use separate, unguessable topics, and configure server-side ACLs so only intended subscribers can read the outbound topic. Anonymous publishing to inbound is necessary because ntfy HTTP actions cannot safely carry the subscriber's ntfy credential. Tap-to-post is authorized by an HMAC signature with a strict expiry, bound to the configured inbound topic and `NTFY_ACTOR_ID`. Use HTTPS outside a trusted local network. The adapter never logs tokens or response bodies.

Run with `cargo run --release --manifest-path feno-mcp-ntfy/Cargo.toml`. `--tools-json` works offline and prints the four reserved `feno_chat.*` schemas; this channel intentionally exposes no LLM-visible message sending or context tools.

## Actions and identity

Approval and cancel buttons post a narrowly scoped, HMAC-SHA256-signed JSON action to the inbound topic. The signature is bound to action kind and identifier; it is not an ntfy credential and cannot authorize arbitrary topic publishing. `NTFY_TOKEN` is used only by the adapter's outbound HTTP requests and is never embedded in notification action bodies.

Standard ntfy `/json` events do not reliably identify the subscriber who tapped an action. The adapter therefore does not trust the event `user` field: it attributes a valid tap to the explicitly configured immutable `NTFY_ACTOR_ID`. This principal represents the trust boundary of the private outbound topic; every subscriber who can read it can exercise its signed actions. Action signatures cover kind, action ID, principal, inbound topic, private outbound audience topic, issue time, and expiry; signatures expire after 24 hours by default and the verifier rejects expired, mismatched-topic/principal, altered, malformed, and unsupported actions. `fenod` still enforces RBAC and approval authorization for that configured actor. Give outbound-topic access only to users authorized to act as this principal.

Status updates are append-only (`supports_live_edits = false`). ntfy does not provide stable mutable message IDs/threads, so the returned identifiers are logical run/approval IDs; the host should configure the plugin as milestone-only.

## Development

`cargo test` runs parser, signature, API-mock publisher/subscriber, and SDK duplex framing tests using synthetic data. No live ntfy server or real credentials are used.
