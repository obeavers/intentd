use super::*;
use intent_core::{AgentId, WorkspaceRole};
use intent_services::test_support::fixtures;
use serde_json::json;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;

async fn wss_rpc(socket: &mut common::TlsWs, id: u64, method: &str, params: Value) -> Value {
    let request = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
    socket
        .send(Message::Text(request.to_string().into()))
        .await
        .unwrap();
    tokio::time::timeout(
        intentd_test_support::test_timeout(Duration::from_secs(10)),
        async {
            loop {
                match socket.next().await {
                    Some(Ok(Message::Text(text))) => {
                        let reply: Value = serde_json::from_str(&text).unwrap();
                        if reply["id"] == id {
                            return reply;
                        }
                    }
                    Some(Ok(Message::Ping(bytes))) => {
                        socket.send(Message::Pong(bytes)).await.unwrap();
                    }
                    other => panic!("{method}: expected JSON-RPC text response, got {other:?}"),
                }
            }
        },
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn wss_task_work_evidence_returns_original_run_and_refuses_foreign_cursor() {
    let srv = start(WsOptions::default()).await;
    let workspace = WorkspaceId::new();
    srv.store
        .insert_workspace(&fixture_workspace(&workspace))
        .await
        .unwrap();
    let mut note = fixture_note(&workspace, "original-task", "Not exposed as evidence");
    note.metadata.task = Some(TaskMetadata {
        acceptance_criteria: vec!["Keep original evidence".into()],
        ..Default::default()
    });
    srv.store.insert_note(&note).await.unwrap();
    let revision = srv
        .store
        .capture_task_revision(&workspace, &note.id, Some(0))
        .await
        .unwrap();
    let mut first = fixtures::session(&AgentId::from("first-agent"), &workspace);
    first.task_note_id = Some(note.id.clone());
    let mut second = fixtures::session(&AgentId::from("second-agent"), &workspace);
    second.task_note_id = Some(note.id.clone());
    for agent in [&first, &second] {
        srv.store
            .insert_agent_session_for_confirmed_plan(agent, false, false, &revision.reference)
            .await
            .unwrap();
    }
    let fence = srv
        .store
        .read_work_turn_fence(&workspace, &first.id)
        .await
        .unwrap();
    let binding = srv
        .store
        .admit_work_turn(
            &fence,
            "original-attempt",
            None,
            None,
            "2026-11-28T00:00:00Z",
        )
        .await
        .unwrap()
        .unwrap();
    srv.store
        .retire_work_turn(&workspace, &first.id, "original-attempt")
        .await
        .unwrap();

    let tls = tls_connect(srv.port, srv.cfg.clone()).await;
    let mut request = format!("wss://localhost:{}/ws", srv.port)
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("origin", "http://localhost".parse().unwrap());
    request
        .headers_mut()
        .insert("authorization", format!("Bearer {TOKEN}").parse().unwrap());
    let (mut socket, _) = tokio::time::timeout(
        intentd_test_support::test_timeout(Duration::from_secs(10)),
        tokio_tungstenite::client_async(request, tls),
    )
    .await
    .unwrap()
    .unwrap();
    let hello = wss_rpc(
        &mut socket,
        1,
        "client.hello",
        json!({"clientId":"task-evidence-wss","name":"Task evidence WSS"}),
    )
    .await;
    assert_eq!(
        hello["result"]["server"]["capabilities"]["taskEvidenceRead"], 1,
        "{hello}"
    );

    let index = wss_rpc(
        &mut socket,
        2,
        "task.workEvidence",
        json!({"workspaceId":workspace,"noteId":note.id,"query":{"kind":"runs","limit":1}}),
    )
    .await;
    let first_run = &index["result"]["runs"][0];
    let confirmed_at = first_run["confirmedAt"]
        .as_str()
        .filter(|at| !at.is_empty())
        .unwrap();
    let admitted_at = first_run["admission"]["admittedAt"]
        .as_str()
        .filter(|at| !at.is_empty())
        .unwrap();
    let cursor = index["result"]["next"]
        .as_str()
        .filter(|after| !after.is_empty())
        .unwrap();
    let expected_run = json!({
        "agentId": first.id,
        "taskRevision": revision.reference,
        "confirmedAt": confirmed_at,
        "admission": {"status":"admitted","bindingId":"original-attempt","turnAttempt":"original-attempt","admittedAt":admitted_at},
    });
    assert_eq!(
        index,
        json!({"jsonrpc":"2.0","id":2,"result":{
            "kind":"runs","workspaceId":workspace,"noteId":note.id,"runs":[expected_run],
            "next":cursor,"coverage":{"returnedRecords":1,"retainedPageComplete":false,"byteLimited":false},
            "readBasis":{"queryVersion":1,"sourceEventWatermark":0,"scope":"confirmedRuns"},
        }})
    );

    let detail = wss_rpc(
        &mut socket,
        3,
        "task.workEvidence",
        json!({"workspaceId":workspace,"noteId":note.id,"query":{"kind":"run","agentId":first.id}}),
    )
    .await;
    let empty_coverage =
        json!({"returnedRecords":0,"retainedPageComplete":true,"byteLimited":false});
    let unavailable = json!({"status":"unavailable","reason":"noQualifiedRunLinkage"});
    assert_eq!(
        detail,
        json!({"jsonrpc":"2.0","id":3,"result":{
            "kind":"run","workspaceId":workspace,"noteId":note.id,"run":expected_run,
            "source":{"status":"available","titlePreview":"original-task","titleTruncated":false,
                "criteria":[{"index":0,"textPreview":"Keep original evidence","textTruncated":false,
                    "textDigest":revision.criteria[0].text_digest,"requiredKinds":[]}],
                "criteriaTotal":1,"criteriaOmitted":0,"purpose":null},
            "binding":{"bindingId":"original-attempt","turnAttempt":"original-attempt","root":null,
            "nativeState":"not-required","admissionActive":false,"createdAt":binding.created_at},
            "contributions":[],"effects":[],"next":{"contributions":null,"effects":null},
            "coverage":{"contributions":empty_coverage,"effects":empty_coverage},
            "checks":unavailable,"reviews":unavailable,"settlement":unavailable,
            "readBasis":{"queryVersion":1,"sourceEventWatermark":0,"scope":"firstConfirmedTurnOnly"},
        }})
    );

    let refused = wss_rpc(&mut socket, 4, "task.workEvidence", json!({"workspaceId":workspace,"noteId":"foreign-task","query":{"kind":"runs","after":cursor}})).await;
    assert_eq!(
        refused,
        json!({"jsonrpc":"2.0","id":4,"error":{
            "code":-32602,"message":"invalid params: task work evidence cursor belongs to another scope",
            "data":{"code":"invalid-params"},
        }})
    );

    let mut guest = Guest::connect(&srv, &"ae".repeat(32)).await;
    let params =
        json!({"workspaceId":workspace,"noteId":note.id,"query":{"kind":"run","agentId":first.id}});
    let nonmember = guest.call("task.workEvidence", params.clone()).await;
    assert_eq!(nonmember["error"]["code"], -32602, "{nonmember}");
    assert_eq!(
        nonmember["error"]["message"],
        format!("not found: workspace {workspace}")
    );
    srv.store
        .add_workspace_member(&workspace, &guest.principal.id, WorkspaceRole::Collaborator)
        .await
        .unwrap();
    let member = guest.call("task.workEvidence", params).await;
    assert_eq!(member["result"], detail["result"], "{member}");
    drop(guest);

    drop(socket);
    srv.ws.stop().await;
}
