use anyhow::{Context, bail};
use hmac::{Hmac, Mac};
use reqwest::{Client, Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use std::{env, time::Duration};
use url::Url;

type HmacSha256 = Hmac<Sha256>;
const MAX_EVENT_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub struct Config {
    pub base: Url,
    pub outbound: String,
    pub inbound: String,
    pub token: String,
    pub actor_id: String,
    client: Client,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let raw = env::var("NTFY_URL").context("NTFY_URL is required")?;
        let base = Url::parse(&raw).context("NTFY_URL must be an absolute URL")?;
        if !matches!(base.scheme(), "http" | "https")
            || base.host_str().is_none()
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
        {
            bail!("NTFY_URL must be an http(s) origin/path without embedded credentials or query");
        }
        let outbound =
            topic(&env::var("NTFY_OUTBOUND_TOPIC").context("NTFY_OUTBOUND_TOPIC is required")?)?;
        let inbound =
            topic(&env::var("NTFY_INBOUND_TOPIC").context("NTFY_INBOUND_TOPIC is required")?)?;
        if inbound == outbound {
            bail!("NTFY_INBOUND_TOPIC and NTFY_OUTBOUND_TOPIC must be distinct");
        }
        let token = env::var("NTFY_TOKEN").context("NTFY_TOKEN is required")?;
        if token.trim().is_empty() || token.contains(['\r', '\n']) {
            bail!("NTFY_TOKEN is invalid");
        }
        let actor_id = env::var("NTFY_ACTOR_ID")
            .context("NTFY_ACTOR_ID is required (stable immutable account ID)")?;
        if actor_id.trim().is_empty()
            || actor_id.len() > 128
            || actor_id.bytes().any(|b| b.is_ascii_control())
        {
            bail!("NTFY_ACTOR_ID is invalid");
        }
        let client = Client::builder()
            .https_only(base.scheme() == "https")
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(40))
            .user_agent(concat!("feno-mcp-ntfy/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            base,
            outbound,
            inbound,
            token,
            actor_id,
            client,
        })
    }

    pub fn endpoint(&self, topic: &str, suffix: Option<&str>) -> anyhow::Result<Url> {
        let mut url = self.base.clone();
        let prefix = url.path().trim_end_matches('/');
        let path = match suffix {
            Some(s) => format!("{prefix}/{topic}/{s}"),
            None => format!("{prefix}/{topic}"),
        };
        url.set_path(&path);
        Ok(url)
    }

    pub async fn publish(
        &self,
        title: &str,
        body: &str,
        actions: Option<&str>,
    ) -> anyhow::Result<()> {
        let mut req = self
            .client
            .post(self.endpoint(&self.outbound, None)?)
            .bearer_auth(&self.token)
            .header("Title", title)
            .body(body.to_owned());
        if let Some(actions) = actions {
            req = req.header("Actions", actions);
        }
        let response = req.send().await.context("ntfy publish request failed")?;
        check_response(response).await
    }

    pub async fn post_action(&self, payload: &ActionPayload) -> anyhow::Result<()> {
        // This endpoint is intentionally configured for anonymous publish; the signature is its auth.
        let body = serde_json::to_string(payload)?;
        let url = self.endpoint(&self.inbound, None)?;
        check_response(
            self.client
                .post(url)
                .header("Content-Type", "application/json")
                .body(body)
                .send()
                .await?,
        )
        .await
    }

    pub async fn events(&self) -> anyhow::Result<Response> {
        let response = self
            .client
            .get(self.endpoint(&self.inbound, Some("json"))?)
            .bearer_auth(&self.token)
            .header("Accept", "application/stream+json")
            .send()
            .await?;
        if !response.status().is_success() {
            check_status(response.status())?;
        }
        Ok(response)
    }
}

async fn check_response(response: Response) -> anyhow::Result<()> {
    check_status(response.status())
}

fn check_status(status: StatusCode) -> anyhow::Result<()> {
    if status.is_success() {
        return Ok(());
    }
    // Never include server response bodies, headers, URLs, or credentials in diagnostics.
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        bail!(
            "ntfy rejected authentication/authorization (HTTP {})",
            status.as_u16()
        );
    }
    bail!("ntfy request failed (HTTP {})", status.as_u16())
}

fn topic(value: &str) -> anyhow::Result<String> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        bail!("ntfy topics must be 1-128 ASCII letters, digits, '_' or '-'");
    }
    Ok(value.to_owned())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionPayload {
    pub kind: String,
    pub id: String,
    pub principal: String,
    pub topic: String,
    pub audience_topic: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub sig: String,
}

#[allow(clippy::too_many_arguments)]
pub fn sign_action(
    secret: &str,
    kind: &str,
    id: &str,
    principal: &str,
    topic: &str,
    audience_topic: &str,
    now: u64,
    ttl: u64,
) -> anyhow::Result<ActionPayload> {
    if !matches!(kind, "approve" | "deny" | "cancel")
        || id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || principal.is_empty()
        || principal.len() > 128
        || principal.bytes().any(|b| b.is_ascii_control())
        || topic.is_empty()
        || topic.len() > 128
        || audience_topic.is_empty()
        || audience_topic.len() > 128
        || now == 0
        || ttl == 0
        || ttl > 7 * 24 * 60 * 60
    {
        bail!("invalid action");
    }
    let expires_at = now.checked_add(ttl).context("action expiry overflow")?;
    let mut payload = ActionPayload {
        kind: kind.to_owned(),
        id: id.to_owned(),
        principal: principal.to_owned(),
        topic: topic.to_owned(),
        audience_topic: audience_topic.to_owned(),
        issued_at: now,
        expires_at,
        sig: String::new(),
    };
    payload.sig = signature(secret, &payload)?;
    Ok(payload)
}

fn signature(secret: &str, payload: &ActionPayload) -> anyhow::Result<String> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())?;
    mac.update(
        format!(
            "feno-ntfy-v1\0{}\0{}\0{}\0{}\0{}\0{}\0{}",
            payload.kind,
            payload.id,
            payload.principal,
            payload.topic,
            payload.audience_topic,
            payload.issued_at,
            payload.expires_at
        )
        .as_bytes(),
    );
    Ok(base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        mac.finalize().into_bytes(),
    ))
}

pub fn verify_action(
    secret: &str,
    payload: &ActionPayload,
    expected_principal: &str,
    expected_topic: &str,
    expected_audience: &str,
    now: u64,
) -> bool {
    if !matches!(payload.kind.as_str(), "approve" | "deny" | "cancel") {
        return false;
    }
    if payload.principal != expected_principal
        || payload.topic != expected_topic
        || payload.audience_topic != expected_audience
        || payload.issued_at > now
        || payload.expires_at <= now
        || payload.expires_at.saturating_sub(payload.issued_at) > 7 * 24 * 60 * 60
        || payload.id.is_empty()
        || payload.id.len() > 128
    {
        return false;
    }
    let (Ok(expected), Ok(provided)) = (
        signature(secret, payload),
        base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            &payload.sig,
        ),
    ) else {
        return false;
    };
    use subtle::ConstantTimeEq;
    expected.as_bytes().ct_eq(payload.sig.as_bytes()).into() && !provided.is_empty()
}

pub fn build_actions(
    secret: &str,
    principal: &str,
    inbound_topic: &str,
    outbound_topic: &str,
    tap_url: &str,
    buttons: &[(&str, &str, &str)],
    now: u64,
) -> anyhow::Result<Option<String>> {
    if buttons.is_empty() {
        return Ok(None);
    }
    let mut specs = Vec::with_capacity(buttons.len());
    for (label, kind, id) in buttons {
        if label.is_empty() || label.contains([',', ';', '\'', '\r', '\n']) {
            bail!("invalid action label");
        }
        let payload = sign_action(
            secret,
            kind,
            id,
            principal,
            inbound_topic,
            outbound_topic,
            now,
            24 * 60 * 60,
        )?;
        let body = serde_json::to_string(&payload)?;
        specs.push(format!(
            "http, {}, {}, method=POST, body='{}'",
            label, tap_url, body
        ));
    }
    Ok(Some(specs.join("; ")))
}

#[derive(Debug, Deserialize)]
pub struct NtfyEvent {
    pub event: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub topic: Option<String>,
}

pub fn normalize_action(
    secret: &str,
    expected_actor: &str,
    inbound_topic: &str,
    outbound_topic: &str,
    now: u64,
    event: &NtfyEvent,
) -> Option<Value> {
    if event.event != "message" || event.topic.as_deref() != Some(inbound_topic) {
        return None;
    }
    let action: ActionPayload = serde_json::from_str(&event.message).ok()?;
    if !verify_action(
        secret,
        &action,
        expected_actor,
        inbound_topic,
        outbound_topic,
        now,
    ) {
        return None;
    }
    let action_value = match action.kind.as_str() {
        "approve" | "deny" => {
            json!({"kind":"approval_decision","approval_id":action.id,"approved": action.kind == "approve","note":null})
        }
        "cancel" => json!({"kind":"cancel_run","run_id":action.id}),
        _ => return None,
    };
    Some(json!({"platform":"ntfy","actor_id":expected_actor,"action":action_value}))
}

/// Parse bounded newline-delimited JSON as emitted by ntfy's `/json` SSE-compatible endpoint.
pub fn parse_event_line(line: &[u8]) -> anyhow::Result<Option<NtfyEvent>> {
    if line.len() > MAX_EVENT_BYTES {
        bail!("ntfy event exceeds size limit");
    }
    if line.is_empty() {
        return Ok(None);
    }
    let event: NtfyEvent = serde_json::from_slice(line).context("invalid ntfy event")?;
    Ok(Some(event))
}

#[allow(clippy::too_many_arguments)]
pub fn render_status(
    agent: &str,
    short_code: &str,
    state: &str,
    goal: &str,
    step: i64,
    budget: usize,
    tool: Option<&str>,
    cache: u8,
) -> String {
    format!(
        "[#{short_code}] {agent}\nState: {state}\nProgress: {step}/{budget}\nGoal: {goal}{}Cache hit: {cache}%",
        tool.map(|t| format!("\nActive tool: {t}"))
            .unwrap_or_default()
    )
}

pub fn render_approval(
    agent: &str,
    short_code: &str,
    tool: &str,
    risk: &str,
    preview: Option<&str>,
) -> String {
    let mut text = format!("[#{short_code}] {agent} requests approval\nTool: {tool}\nRisk: {risk}");
    if let Some(diff) = preview {
        text.push_str("\n\n");
        text.push_str(&diff.chars().take(1800).collect::<String>());
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use httpmock::{Method::GET, Method::POST, MockServer};
    use std::str::FromStr;
    #[test]
    fn action_signature_is_scoped_and_token_is_not_in_payload() {
        let p = sign_action(
            "secret-token",
            "approve",
            "01ABC",
            "actor-1",
            "tap-topic",
            "private-topic",
            100,
            60,
        )
        .unwrap();
        assert!(verify_action(
            "secret-token",
            &p,
            "actor-1",
            "tap-topic",
            "private-topic",
            120
        ));
        assert!(!verify_action(
            "other",
            &p,
            "actor-1",
            "tap-topic",
            "private-topic",
            120
        ));
        assert!(!serde_json::to_string(&p).unwrap().contains("secret-token"));
        assert!(!verify_action(
            "secret-token",
            &p,
            "actor-2",
            "tap-topic",
            "private-topic",
            120
        ));
        assert!(!verify_action(
            "secret-token",
            &p,
            "actor-1",
            "other-topic",
            "private-topic",
            120
        ));
        assert!(!verify_action(
            "secret-token",
            &p,
            "actor-1",
            "tap-topic",
            "other-private",
            120
        ));
        assert!(!verify_action(
            "secret-token",
            &p,
            "actor-1",
            "tap-topic",
            "private-topic",
            160
        ));
        assert!(!verify_action(
            "secret-token",
            &ActionPayload {
                kind: "deny".into(),
                ..p
            },
            "actor-1",
            "tap-topic",
            "private-topic",
            120
        ));
    }
    #[test]
    fn authenticated_events_require_server_identity_and_signature() {
        let signed = sign_action(
            "token",
            "approve",
            "A123",
            "account-immutable-17",
            "tap-topic",
            "private-topic",
            1000,
            3600,
        )
        .unwrap();
        let valid = NtfyEvent {
            event: "message".into(),
            message: serde_json::to_string(&signed).unwrap(),
            user: None,
            id: Some("ntfy-id".into()),
            topic: Some("tap-topic".into()),
        };
        let normalized = normalize_action(
            "token",
            "account-immutable-17",
            "tap-topic",
            "private-topic",
            1200,
            &valid,
        )
        .unwrap();
        assert_eq!(normalized["actor_id"], "account-immutable-17");
        assert_eq!(normalized["action"]["kind"], "approval_decision");
        let spoof = NtfyEvent {
            topic: Some("other-topic".into()),
            ..valid
        };
        assert!(
            normalize_action(
                "token",
                "account-immutable-17",
                "tap-topic",
                "private-topic",
                1200,
                &spoof
            )
            .is_none()
        );
    }
    #[test]
    fn topics_and_event_bounds_are_checked() {
        assert!(topic("../private").is_err());
        assert!(parse_event_line(&vec![b'x'; MAX_EVENT_BYTES + 1]).is_err());
        assert!(
            render_approval("agent", "ABCD", "git.push", "high", Some(&"x".repeat(1900)))
                .chars()
                .count()
                < 2100
        );
    }

    #[tokio::test]
    async fn ntfy_publisher_and_json_subscriber_use_real_http_contract() {
        let server = MockServer::start_async().await;
        let signed = sign_action(
            "test-secret",
            "approve",
            "approval-1",
            "configured-principal",
            "tap",
            "outgoing",
            1_700_000_000,
            3600,
        )
        .unwrap();
        let event_line = serde_json::json!({
            "id":"N1", "time":1_700_000_001, "event":"message", "topic":"tap",
            "message":serde_json::to_string(&signed).unwrap()
        })
        .to_string()
            + "\n";
        let expected_actions = build_actions(
            "test-secret",
            "configured-principal",
            "tap",
            "outgoing",
            "https://ntfy.example/tap",
            &[("Approve", "approve", "approval-1")],
            1_700_000_000,
        )
        .unwrap()
        .unwrap();
        let publish = server
            .mock_async(|when, then| {
                when.method(POST)
                    .path("/outgoing")
                    .header("Authorization", "Bearer test-secret")
                    .header("Title", "Feno")
                    .header("Actions", expected_actions);
                then.status(200).body(r#"{"id":"abc","topic":"outgoing"}"#);
            })
            .await;
        let subscribe = server
            .mock_async(|when, then| {
                when.method(GET)
                    .path("/tap/json")
                    .header("Authorization", "Bearer test-secret")
                    .header("Accept", "application/stream+json");
                then.status(200)
                    .header("Content-Type", "application/stream+json")
                    .body(event_line);
            })
            .await;
        let cfg = Config {
            base: Url::from_str(&server.url("/")).unwrap(),
            outbound: "outgoing".into(),
            inbound: "tap".into(),
            token: "test-secret".into(),
            actor_id: "principal-immutable".into(),
            client: Client::new(),
        };
        cfg.publish(
            "Feno",
            "status",
            Some(
                &build_actions(
                    "test-secret",
                    "configured-principal",
                    "tap",
                    "outgoing",
                    "https://ntfy.example/tap",
                    &[("Approve", "approve", "approval-1")],
                    1_700_000_000,
                )
                .unwrap()
                .unwrap(),
            ),
        )
        .await
        .unwrap();
        let response = cfg.events().await.unwrap();
        let bytes = response.bytes().await.unwrap();
        let event = parse_event_line(bytes.strip_suffix(b"\n").unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(event.id.as_deref(), Some("N1"));
        assert_eq!(event.topic.as_deref(), Some("tap"));
        assert_eq!(
            normalize_action(
                "test-secret",
                "configured-principal",
                "tap",
                "outgoing",
                1_700_000_100,
                &event
            )
            .unwrap()["actor_id"],
            "configured-principal"
        );
        publish.assert_async().await;
        subscribe.assert_async().await;
    }

    #[tokio::test]
    async fn tap_action_posts_without_ntfy_auth_and_is_topic_bound() {
        let server = MockServer::start_async().await;
        let signed = sign_action(
            "do-not-send",
            "approve",
            "approval123",
            "principal",
            "tap",
            "outgoing",
            100,
            3600,
        )
        .unwrap();
        let action_body = serde_json::to_string(&signed).unwrap();
        let tap = server
            .mock_async(|when, then| {
                when.method(POST).path("/tap").body(action_body);
                then.status(200);
            })
            .await;
        let unauthorized = server
            .mock_async(|when, then| {
                when.method(POST)
                    .path("/tap")
                    .header_exists("Authorization");
                then.status(400);
            })
            .await;
        let cfg = Config {
            base: Url::from_str(&server.url("/")).unwrap(),
            outbound: "outgoing".into(),
            inbound: "tap".into(),
            token: "do-not-send".into(),
            actor_id: "principal".into(),
            client: Client::new(),
        };
        cfg.post_action(&signed).await.unwrap();
        tap.assert_async().await;
        unauthorized.assert_hits_async(0).await;
    }
}
