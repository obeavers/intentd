//! Member-authorized evidence reads, including the tracer's retained association.

use std::path::PathBuf;

use intent_core::task_work_evidence::{
    TaskEvidenceAssociation, TaskEvidenceDerivedAuthority, TaskEvidenceDerivedHit,
    TaskEvidenceDerivedQuery, TaskEvidenceDerivedSource, TaskEvidenceRun,
    TaskEvidenceTestObservation, TaskWorkEvidenceQuery, TaskWorkEvidenceResult,
    TASK_WORK_EVIDENCE_BYTE_BUDGET,
};
use intent_core::vcs::OperationId;
use intent_core::{Error, NoteId, Result, WorkspaceId};
use intent_store::{EvidenceBlob, EvidenceBlobStore};

use crate::atomic_tracer::TaskQueryAssociation;
use crate::Services;

#[cfg(all(test, unix))]
mod tests;

// Includes the tracer's two bounded test logs and its query/fixture metadata.
const ASSOCIATION_MAX_BYTES: u64 = 8 * 1024 * 1024;
const HIT_LIMIT: usize = 20;
const HIT_PREVIEW_CHARS: usize = 1024;

impl Services {
    /// Wire the daemon-owned directory where the tracer retains evidence bytes.
    #[must_use]
    pub fn with_evidence_blob_root(mut self, root: PathBuf) -> Self {
        self.evidence_blob_root = Some(root);
        self
    }

    pub(crate) async fn read_task_work_evidence(
        &self,
        workspace: &WorkspaceId,
        note: &NoteId,
        query: &TaskWorkEvidenceQuery,
    ) -> Result<TaskWorkEvidenceResult> {
        self.require_member(workspace).await?;
        let (mut result, blob) = self
            .store
            .task_work_evidence(workspace, note, query)
            .await?;
        if let (
            TaskWorkEvidenceResult::Run {
                run,
                binding,
                derived_query,
                ..
            },
            Some(blob),
        ) = (&mut result, blob)
        {
            *derived_query = self
                .read_derived_query(run, &binding.binding_id, blob)
                .await?
                .map(Box::new);
        }
        self.require_member(workspace).await?;
        let bytes = serde_json::to_vec(&result).map_err(association_error)?;
        if bytes.len() > TASK_WORK_EVIDENCE_BYTE_BUDGET {
            return Err(Error::Internal(
                "Task work evidence exceeded its bounded public projection".into(),
            ));
        }
        Ok(result)
    }

    async fn read_derived_query(
        &self,
        run: &TaskEvidenceRun,
        binding_id: &OperationId,
        blob: EvidenceBlob,
    ) -> Result<Option<TaskEvidenceDerivedQuery>> {
        if blob.length > ASSOCIATION_MAX_BYTES {
            return Err(association_error(
                "retained association exceeds the read bound",
            ));
        }
        let path = self
            .evidence_blob_root
            .clone()
            .ok_or_else(|| association_error("daemon evidence blob directory is not configured"))?;
        let (association, blob) = tokio::task::spawn_blocking(move || {
            let bytes = EvidenceBlobStore::open(&path)?.read(&blob)?;
            let association: TaskQueryAssociation =
                serde_json::from_slice(&bytes).map_err(association_error)?;
            association.validate().map_err(association_error)?;
            Ok::<_, Error>((association, blob))
        })
        .await
        .map_err(association_error)??;
        let admission = &association.run.binding.admission;
        if &admission.binding_id != binding_id {
            return Ok(None);
        }
        if association.run.task.reference != run.task_revision || admission.agent_id != run.agent_id
        {
            return Err(association_error(
                "retained association does not match the original run",
            ));
        }
        Ok(Some(project(association, blob)))
    }
}

fn association_error(error: impl std::fmt::Display) -> Error {
    Error::Internal(format!("Task work evidence: {error}"))
}

fn project(association: TaskQueryAssociation, blob: EvidenceBlob) -> TaskEvidenceDerivedQuery {
    let query = association.corrected_query;
    let basis = query.read_basis;
    let test = association.test_observation;
    TaskEvidenceDerivedQuery {
        authority: TaskEvidenceDerivedAuthority::IntentComposedEvidence,
        provenance: basis.provenance,
        native_task_linkage: false,
        source: TaskEvidenceDerivedSource {
            commit: association.run.source.commit,
            tree: association.run.source.tree,
        },
        derived_generation: association.preparation.index.generation,
        index_epoch: basis.index_epoch,
        query_version: basis.query_version,
        ontology_version: basis.ontology_version,
        coverage_complete: basis.coverage.complete,
        truncated: !basis.truncation.is_empty(),
        hits: query
            .facts
            .into_iter()
            .take(HIT_LIMIT)
            .map(|fact| {
                let mut preview = fact.preview;
                if let Some((end, _)) = preview.char_indices().nth(HIT_PREVIEW_CHARS) {
                    preview.truncate(end);
                }
                TaskEvidenceDerivedHit {
                    path: fact.path,
                    line: fact.line,
                    preview,
                }
            })
            .collect(),
        test_observation: TaskEvidenceTestObservation {
            command: test.command,
            exit_code: test.exit_code,
            log_digest: test.log_digest,
            fixed_test_digest: test.fixed_test_digest,
        },
        association: TaskEvidenceAssociation {
            digest: blob.digest,
            length: blob.length,
        },
    }
}
