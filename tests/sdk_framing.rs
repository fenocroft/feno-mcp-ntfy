use anyhow::Result;
use feno_plugin_sdk::{
    async_trait,
    chat::{
        AckInputArgs, AckResult, ChatInboundEmitter, FenoChatPlugin, FinishRunArgs,
        InboundChatAction, InboundChatParams, MessageIdResult, PromptApprovalArgs,
        UpsertStatusArgs, UpsertStatusResult,
    },
    testing::spawn_chat,
};
use serde_json::json;

struct MockChat;

#[async_trait]
impl FenoChatPlugin for MockChat {
    async fn start_listener(&self, emitter: ChatInboundEmitter) -> Result<()> {
        tokio::spawn(async move {
            let _ = emitter
                .emit(InboundChatParams {
                    platform: Some("ntfy".into()),
                    actor_id: "configured-principal".into(),
                    channel_id: "tap".into(),
                    thread_id: None,
                    source_msg_id: "event-1".into(),
                    reply_to_msg_id: None,
                    action: InboundChatAction::CancelRun {
                        run_id: "run-1".into(),
                    },
                })
                .await;
        });
        Ok(())
    }
    async fn upsert_status(&self, _: UpsertStatusArgs) -> Result<UpsertStatusResult> {
        Ok(UpsertStatusResult {
            thread_id: "run-1".into(),
            status_msg_id: "run-1".into(),
        })
    }
    async fn prompt_approval(&self, _: PromptApprovalArgs) -> Result<MessageIdResult> {
        Ok(MessageIdResult::new("approval-1"))
    }
    async fn finish_run(&self, _: FinishRunArgs) -> Result<MessageIdResult> {
        Ok(MessageIdResult::new("run-1"))
    }
    async fn ack_input(&self, _: AckInputArgs) -> Result<AckResult> {
        Ok(AckResult::default())
    }
}

#[tokio::test]
async fn sdk_exposes_reserved_tools_and_emits_valid_duplex_frames() -> Result<()> {
    let definitions = feno_plugin_sdk::chat::tools();
    assert_eq!(definitions.len(), 4);
    assert_eq!(
        definitions
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect::<Vec<_>>(),
        vec![
            "feno_chat.upsert_status",
            "feno_chat.prompt_approval",
            "feno_chat.finish_run",
            "feno_chat.ack_input"
        ]
    );
    let mut harness = spawn_chat(MockChat);
    harness.initialize().await?;
    let notification = harness.recv().await?.expect("inbound notification");
    assert_eq!(notification["method"], "notifications/feno.chat.inbound");
    assert_eq!(notification["params"]["actor_id"], "configured-principal");
    assert_eq!(notification["params"]["action"]["kind"], "cancel_run");

    harness
        .send(&json!({"jsonrpc":"2.0","id":8,"method":"tools/list"}))
        .await?;
    let listing = harness.recv().await?.expect("tool list response");
    assert_eq!(listing["id"], 8);
    assert_eq!(listing["result"]["tools"].as_array().unwrap().len(), 4);
    assert_eq!(listing["result"]["tools"][3]["name"], "feno_chat.ack_input");

    harness.send(&json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{
        "name":"feno_chat.ack_input","arguments":{"channel_id":"tap","message_id":"evt1","reaction":"eyes"}
    }})).await?;
    let response = harness.recv().await?.expect("tool response");
    assert_eq!(response["id"], 9);
    assert_eq!(response["result"]["structuredContent"]["ok"], true);
    harness.shutdown().await?;
    Ok(())
}
