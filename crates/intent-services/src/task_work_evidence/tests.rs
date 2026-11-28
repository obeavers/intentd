use super::*;
use crate::atomic_tracer::tests::association_for_binding;
use crate::test_support::{fixtures, test_tempdir};
use intent_core::vcs::{GitCommitId, GitTreeId, NativeStateRef, VcsKind};
use intent_core::{
    with_caller, AgentId, Caller, HostRole, PrincipalId, TaskMetadata, WorkspaceApi,
};
use serde_json::json;

#[tokio::test]
async fn retained_association_projects_corrected_facts_and_refuses_a_tampered_blob() {
    let directory = test_tempdir("task-work-evidence");
    let store = intent_store::Store::open(&directory.path().join("store.db"))
        .await
        .unwrap();
    let workspace = WorkspaceId::new();
    let mut ws = fixtures::workspace(&workspace);
    ws.repository_path = Some(directory.path().display().to_string());
    store.insert_workspace(&ws).await.unwrap();
    let mut note = fixtures::note(
        &workspace,
        "original-task",
        "retained, not the current assignment",
    );
    note.metadata.task = Some(TaskMetadata::default());
    store.insert_note(&note).await.unwrap();
    let revision = store
        .capture_task_revision(&workspace, &note.id, Some(note.rev))
        .await
        .unwrap();
    let mut agent = fixtures::session(&AgentId::new(), &workspace);
    agent.task_note_id = Some(note.id.clone());
    store
        .insert_agent_session_for_confirmed_plan(&agent, false, false, &revision.reference)
        .await
        .unwrap();
    let root = store
        .ensure_vcs_root_binding(
            &workspace,
            "primary",
            None,
            directory.path(),
            VcsKind::Git,
            1,
        )
        .await
        .unwrap();
    let baseline = NativeStateRef::Git {
        repository_id: root.repository_id.clone(),
        commit: Some(GitCommitId("c".repeat(40))),
        tree: GitTreeId("d".repeat(40)),
    };
    let fence = store
        .read_work_turn_fence(&workspace, &agent.id)
        .await
        .unwrap();
    let binding = store
        .admit_work_turn(
            &fence,
            "original-turn",
            Some(&root),
            Some(&baseline),
            &intent_core::now_iso(),
        )
        .await
        .unwrap()
        .unwrap();
    let blob_root = directory.path().join("evidence-blobs");
    let services = Services::new(store.clone()).with_evidence_blob_root(blob_root.clone());
    let query = TaskWorkEvidenceQuery::Run {
        agent_id: agent.id.clone(),
        page: None,
    };
    let read = || services.task_work_evidence(workspace.clone(), note.id.clone(), query.clone());
    let initial = with_caller(Caller::Daemon, read()).await.unwrap();
    assert!(serde_json::to_value(initial)
        .unwrap()
        .get("derivedQuery")
        .is_none());

    let mut association = association_for_binding(binding);
    let mut extra = association.corrected_query.facts[0].clone();
    extra.line = None;
    extra.preview = "é".repeat(1050);
    association
        .corrected_query
        .facts
        .extend(std::iter::repeat_n(extra, 25));
    let bytes = association.retained_bytes().unwrap();
    let blobs = EvidenceBlobStore::open(&blob_root).unwrap();
    let blob = blobs.put(&bytes).unwrap();
    store
        .retain_evidence_blob(
            &blob,
            "atomic-tracer",
            "original-turn",
            "task-query-association",
        )
        .await
        .unwrap();
    let result = with_caller(Caller::Daemon, read()).await.unwrap();
    let result = serde_json::to_value(result).unwrap();
    let derived = &result["derivedQuery"];
    assert_eq!(derived["authority"], "intent-composed-evidence");
    assert_eq!(derived["provenance"], "importedGitSnapshot");
    assert_eq!(derived["nativeTaskLinkage"], false);
    assert_eq!(
        derived["source"],
        json!({"commit": "a".repeat(40), "tree": "b".repeat(40)})
    );
    assert_eq!(derived["derivedGeneration"], "durable-generation");
    assert_eq!(derived["indexEpoch"], 17);
    assert_eq!(derived["queryVersion"], 1);
    assert_eq!(derived["ontologyVersion"], "recorded-code-v1");
    assert_eq!(derived["coverageComplete"], true);
    assert_eq!(derived["truncated"], false);
    assert_eq!(derived["association"], json!(blob));
    assert_eq!(derived["testObservation"]["exitCode"], 0);
    assert!(derived["testObservation"].get("stdout").is_none());
    let hits = derived["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 20);
    assert_eq!(hits[0]["line"], 1);
    assert!(hits[0]["preview"].as_str().unwrap().contains("Math.round"));
    assert!(hits[1].get("line").is_none());
    assert_eq!(hits[1]["preview"].as_str().unwrap().chars().count(), 1024);
    for unavailable in ["checks", "reviews", "settlement"] {
        assert_eq!(
            result[unavailable],
            json!({"status":"unavailable","reason":"noQualifiedRunLinkage"})
        );
    }

    let path = blobs.path_for(&blob).unwrap();
    let mut tampered = bytes;
    tampered[0] ^= 1;
    std::fs::write(path, tampered).unwrap();
    assert!(matches!(with_caller(Caller::Daemon, read()).await,
        Err(Error::Internal(message)) if message.contains("object bytes differ from their reference")));
    assert!(matches!(
        with_caller(
            Caller::Wire {
                principal_id: PrincipalId::from("non-member"),
                host_role: HostRole::Guest,
            },
            read()
        )
        .await,
        Err(Error::NotFound(_))
    ));
}
