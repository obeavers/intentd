use super::super::tests::{admit, fixture, insert, AT};
use super::*;
use intent_core::vcs::{GitCommitId, NativeChangeRef, RecordedChange, RootBinding, VcsKind};
use intent_core::Error;

#[tokio::test]
async fn confirmed_runs_page_by_ledger_order_and_refuse_foreign_or_invalid_cursors() {
    let f = fixture().await;
    let first = insert(&f, "z-first").await;
    let second = insert(&f, "a-second").await;
    let binding = admit(&f, &second, "second-first-turn").await;
    let (page, blob) = f
        .store
        .task_work_evidence(
            &f.workspace,
            &f.note,
            &TaskWorkEvidenceQuery::Runs {
                after: None,
                limit: Some(1),
            },
        )
        .await
        .unwrap();
    assert!(blob.is_none());
    let TaskWorkEvidenceResult::Runs {
        runs,
        next: Some(cursor),
        coverage,
        ..
    } = page
    else {
        panic!("expected a first page and a continuation");
    };
    assert_eq!(runs[0].agent_id, first.id);
    assert_eq!(
        runs[0].admission,
        TaskEvidenceAdmission::AwaitingFirstAdmission
    );
    assert!(!coverage.retained_page_complete);
    let query = TaskWorkEvidenceQuery::Runs {
        after: Some(cursor.clone()),
        limit: Some(1),
    };
    let (page, _) = f
        .store
        .task_work_evidence(&f.workspace, &f.note, &query)
        .await
        .unwrap();
    let TaskWorkEvidenceResult::Runs {
        runs,
        next: None,
        coverage,
        ..
    } = page
    else {
        panic!("expected the final page");
    };
    assert_eq!(runs[0].agent_id, second.id);
    assert!(
        matches!(&runs[0].admission, TaskEvidenceAdmission::Admitted { binding_id, .. }
        if *binding_id == binding.admission.binding_id)
    );
    assert!(coverage.retained_page_complete);
    assert!(matches!(
        f.store
            .task_work_evidence(&f.workspace, &NoteId::from("other-note"), &query)
            .await,
        Err(Error::InvalidParams(_))
    ));
    for (after, limit) in [(Some("malformed".into()), 1), (None, 0), (None, 21)] {
        let query = TaskWorkEvidenceQuery::Runs {
            after,
            limit: Some(limit),
        };
        assert!(matches!(
            f.store
                .task_work_evidence(&f.workspace, &f.note, &query)
                .await,
            Err(Error::InvalidParams(_))
        ));
    }
}

async fn admit_with_root(
    store: &Store,
    agent: &intent_core::AgentSession,
    attempt: &str,
    root: &RootBinding,
) -> WorkBinding {
    let fence = store
        .read_work_turn_fence(&agent.workspace_id, &agent.id)
        .await
        .unwrap();
    store
        .admit_work_turn(&fence, attempt, Some(root), None, AT)
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn detail_pages_only_the_claimed_binding_even_when_a_later_turn_is_active() {
    let f = fixture().await;
    let agent = insert(&f, "original-agent").await;
    let other = insert(&f, "other-agent").await;
    let root = f
        .store
        .ensure_vcs_root_binding(
            &f.workspace,
            "primary",
            None,
            std::path::Path::new("/tmp/owned-tracer"),
            VcsKind::Git,
            1,
        )
        .await
        .unwrap();
    let binding = admit_with_root(&f.store, &agent, "original", &root).await;
    let other_binding = admit_with_root(&f.store, &other, "other", &root).await;
    let replacement = admit_with_root(&f.store, &agent, "later", &root).await;
    let recording = RecordedChange {
        change: NativeChangeRef::Git {
            repository_id: root.repository_id.clone(),
            commit: GitCommitId("c".repeat(40)),
        },
        files: vec!["unprojected-path".into(); 2000],
        index_refresh_error: Some("unprojected warning".into()),
    };
    for (id, owner) in [
        ("original-1", &binding),
        ("later-1", &replacement),
        ("other-1", &other_binding),
        ("original-2", &binding),
    ] {
        f.store
            .retain_work_contribution(&OperationId::from_string(id), owner, &root, &recording)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE agent_session SET task_note_id=NULL WHERE id=?")
        .bind(agent.id.as_str())
        .execute(f.store.write_pool())
        .await
        .unwrap();
    let query = |agent_id, contributions| TaskWorkEvidenceQuery::Run {
        agent_id,
        page: Some(intent_core::task_work_evidence::TaskEvidenceRunPage {
            limit: Some(1),
            after: TaskEvidenceRunCursor {
                contributions,
                effects: None,
            },
        }),
    };
    let (page, _) = f
        .store
        .task_work_evidence(&f.workspace, &f.note, &query(agent.id.clone(), None))
        .await
        .unwrap();
    let TaskWorkEvidenceResult::Run {
        run,
        binding,
        contributions,
        next,
        ..
    } = page
    else {
        panic!("expected exact first-turn detail");
    };
    assert_eq!(run.task_revision, f.revision);
    assert_eq!(binding.binding_id.as_str(), "original");
    assert!(!binding.admission_active);
    assert_eq!(contributions[0].operation_id.as_str(), "original-1");
    let cursor = next
        .contributions
        .expect("original binding has a second contribution");
    assert!(matches!(
        f.store
            .task_work_evidence(
                &f.workspace,
                &f.note,
                &query(other.id, Some(cursor.clone()))
            )
            .await,
        Err(Error::InvalidParams(_))
    ));
    let (page, _) = f
        .store
        .task_work_evidence(&f.workspace, &f.note, &query(agent.id, Some(cursor)))
        .await
        .unwrap();
    let TaskWorkEvidenceResult::Run {
        contributions,
        next,
        ..
    } = page
    else {
        panic!("expected second contribution page");
    };
    assert_eq!(contributions[0].operation_id.as_str(), "original-2");
    assert!(next.contributions.is_none());
}

#[tokio::test]
async fn detail_refuses_a_claim_without_its_matching_admission() {
    let f = fixture().await;
    let first = insert(&f, "first").await;
    let other = insert(&f, "other").await;
    let binding = admit(&f, &first, "first-binding").await;
    // A claim is not sufficient by itself: the referenced binding and persisted
    // admission belong to the other agent, even on the exact same task revision.
    sqlx::query("INSERT INTO work_t1_evidence(record_kind,record_key,payload_json,created_at) VALUES('confirmed-claim',?,?,?)")
        .bind(other.id.as_str()).bind(serde_json::to_string(&binding.admission.binding_id).unwrap())
        .bind(AT).execute(f.store.write_pool()).await.unwrap();
    let query = TaskWorkEvidenceQuery::Run {
        agent_id: other.id,
        page: None,
    };
    assert!(matches!(
        f.store
            .task_work_evidence(&f.workspace, &f.note, &query)
            .await,
        Err(Error::Internal(_))
    ));
}
