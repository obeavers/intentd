//! Retained confirmation and contribution pages for the real UDS budget sweep.

use intent_core::vcs::{GitCommitId, NativeChangeRef, OperationId, RecordedChange, VcsKind};
use intent_core::{now_iso, AgentId, AgentSession, AgentStatus, TaskMetadata, WorkspaceId};
use intent_services::test_support::{fixtures, large_state::LargeState};

pub(super) const WORKSPACE: &str = "task-evidence-payload-workspace";

pub(super) async fn seed(state: &LargeState) -> (String, String) {
    // The large private body belongs to this row's fixture, not to the
    // shared workspace's task.subscribe snapshot budget.
    let workspace = &WorkspaceId::from(WORKSPACE);
    let mut owner = fixtures::workspace(workspace);
    owner.worktree_path = Some(state.worktree.display().to_string());
    state.store.insert_workspace(&owner).await.unwrap();
    let content = "This full source body is private to the note read.\n".repeat(2500);
    let mut note = fixtures::note(workspace, "task-evidence-payload-source", &content);
    note.title = "Bounded evidence source".into();
    note.metadata.task = Some(TaskMetadata {
        acceptance_criteria: (0..25)
            .map(|index| {
                format!(
                    "Criterion {index}: {}",
                    "bounded source preview ".repeat(64)
                )
            })
            .collect(),
        ..Default::default()
    });
    state.store.insert_note(&note).await.unwrap();
    let revision = state
        .store
        .capture_task_revision(workspace, &note.id, Some(0))
        .await
        .unwrap();
    let timestamp = now_iso();
    let primary = AgentId::from("task-evidence-payload-primary");
    for id in std::iter::once(primary.clone()).chain(
        (1..40).map(|index| AgentId::from(format!("task-evidence-payload-agent-{index:03}"))),
    ) {
        let agent = AgentSession {
            id,
            workspace_id: workspace.clone(),
            name: "Confirmed history".into(),
            status: AgentStatus::RuntimeIdle,
            task_note_id: Some(note.id.clone()),
            created_at: timestamp.clone(),
            updated_at: timestamp.clone(),
            ..Default::default()
        };
        state
            .store
            .insert_agent_session_for_confirmed_plan(&agent, false, false, &revision.reference)
            .await
            .unwrap();
    }
    let root = state
        .store
        .ensure_vcs_root_binding(workspace, "primary", None, &state.worktree, VcsKind::Git, 1)
        .await
        .unwrap();
    let fence = state
        .store
        .read_work_turn_fence(workspace, &primary)
        .await
        .unwrap();
    let binding = state
        .store
        .admit_work_turn(
            &fence,
            "task-evidence-payload-first-turn",
            Some(&root),
            None,
            &timestamp,
        )
        .await
        .unwrap()
        .unwrap();
    for index in 0..40 {
        let operation =
            OperationId::from_string(format!("task-evidence-payload-contribution-{index:03}"));
        let recording = RecordedChange {
            change: NativeChangeRef::Git {
                repository_id: root.repository_id.clone(),
                commit: GitCommitId(format!("{index:040x}")),
            },
            files: vec!["src/large_state/hot_file.rs".into()],
            index_refresh_error: None,
        };
        state
            .store
            .retain_work_contribution(&operation, &binding, &root, &recording)
            .await
            .unwrap();
    }
    (note.id.0, primary.0)
}
