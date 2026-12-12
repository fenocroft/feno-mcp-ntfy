use feno_mcp_ntfy::{Config, build_actions, render_approval, render_status};
use feno_plugin_sdk::{
    async_trait,
    chat::{
        AckInputArgs, AckResult, ChatInboundEmitter, FenoChatPlugin, FinishRunArgs,
        InboundChatAction, InboundChatParams, MessageIdResult, PromptApprovalArgs,
        UpsertStatusArgs, UpsertStatusResult,
    },
};
use serde_json::Value;
use std::{sync::Arc, time::Duration};

struct Ntfy {
    cfg: Arc<Config>,
}

impl Ntfy {
    async fn post(
        &self,
        title: &str,
        body: &str,
        buttons: &[(&str, &str, &str)],
    ) -> anyhow::Result<()> {
        let url = self.cfg.endpoint(&self.cfg.inbound, None)?.to_string();
        let actions = build_actions(
            &self.cfg.token,
            &self.cfg.actor_id,
            &self.cfg.inbound,
            &self.cfg.outbound,
            &url,
            buttons,
            unix_now(),
        )?;
        self.cfg.publish(title, body, actions.as_deref()).await
    }
}

#[async_trait]
impl FenoChatPlugin for Ntfy {
    async fn start_listener(&self, emitter: ChatInboundEmitter) -> anyhow::Result<()> {
        let cfg = self.cfg.clone();
        tokio::spawn(async move {
            loop {
                let result = cfg.events().await;
                match result {
                    Ok(response) => {
                        let mut stream = response.bytes_stream();
                        use futures_util::StreamExt;
                        let mut line = Vec::new();
                        loop {
                            let next = tokio::select! {
                                _ = emitter.closed() => return,
                                next = stream.next() => next,
                            };
                            let Some(chunk) = next else { break };
                            let Ok(chunk) = chunk else { break };
                            for byte in chunk {
                                if byte == b'\n' {
                                    let parsed = feno_mcp_ntfy::parse_event_line(&line);
                                    line.clear();
                                    if let Ok(Some(event)) = parsed
                                        && let Some(value) = feno_mcp_ntfy::normalize_action(
                                            &cfg.token,
                                            &cfg.actor_id,
                                            &cfg.inbound,
                                            &cfg.outbound,
                                            unix_now(),
                                            &event,
                                        )
                                    {
                                        let Some(source_msg_id) = event.id.clone() else {
                                            continue;
                                        };
                                        let action: InboundChatAction =
                                            match serde_json::from_value(value["action"].clone()) {
                                                Ok(a) => a,
                                                Err(_) => continue,
                                            };
                                        let params = InboundChatParams {
                                            platform: Some("ntfy".into()),
                                            actor_id: value["actor_id"]
                                                .as_str()
                                                .unwrap_or_default()
                                                .to_owned(),
                                            channel_id: cfg.inbound.clone(),
                                            thread_id: None,
                                            source_msg_id,
                                            reply_to_msg_id: None,
                                            action,
                                        };
                                        if emitter.emit(params).await.is_err() {
                                            return;
                                        }
                                    }
                                } else if line.len() < 64 * 1024 {
                                    line.push(byte);
                                } else {
                                    line.clear();
                                }
                            }
                        }
                    }
                    Err(err) => tracing::warn!("ntfy inbound stream unavailable: {err}"),
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        });
        Ok(())
    }

    async fn upsert_status(&self, req: UpsertStatusArgs) -> anyhow::Result<UpsertStatusResult> {
        let body = render_status(
            &req.agent_id,
            &req.short_code,
            &req.state,
            &req.goal,
            req.step_current,
            req.step_budget,
            req.active_tool.as_deref(),
            req.cache_hit_pct,
        );
        let actions = if req.show_cancel_button {
            vec![("Cancel run", "cancel", req.run_id.as_str())]
        } else {
            vec![]
        };
        self.post(
            &format!("[#{}] {}", req.short_code, req.state),
            &body,
            &actions,
        )
        .await?;
        Ok(UpsertStatusResult {
            thread_id: req.run_id.clone(),
            status_msg_id: req.run_id,
        })
    }

    async fn prompt_approval(&self, req: PromptApprovalArgs) -> anyhow::Result<MessageIdResult> {
        let body = render_approval(
            &req.agent_id,
            &req.short_code,
            &req.tool_name,
            &req.risk_summary,
            req.diff_preview.as_deref(),
        );
        self.post(
            &format!("[#{}] Approval required", req.short_code),
            &body,
            &[
                ("Approve", "approve", &req.approval_id),
                ("Deny", "deny", &req.approval_id),
            ],
        )
        .await?;
        Ok(MessageIdResult::new(req.approval_id))
    }

    async fn finish_run(&self, req: FinishRunArgs) -> anyhow::Result<MessageIdResult> {
        let body = format!(
            "[#{}] {} — {}\n{}",
            req.short_code, req.agent_id, req.state, req.summary_markdown
        );
        self.post(&format!("[#{}] {}", req.short_code, req.state), &body, &[])
            .await?;
        Ok(MessageIdResult::new(req.run_id))
    }

    async fn ack_input(&self, req: AckInputArgs) -> anyhow::Result<AckResult> {
        self.cfg
            .publish(
                "Feno",
                &format!("{}: {}", req.reaction, req.message_id),
                None,
            )
            .await?;
        Ok(AckResult::default())
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

fn tool_schemas() -> Vec<Value> {
    feno_plugin_sdk::chat::tools()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    feno_plugin_sdk::init_tracing();
    if feno_plugin_sdk::handle_tools_json(tool_schemas)? {
        return Ok(());
    }
    let cfg = Arc::new(Config::from_env()?);
    feno_plugin_sdk::serve_chat(Ntfy { cfg }).await
}
