//! Public reads of the retained T1 ledger, never of live assignment state.

use intent_core::task_work_evidence::{
    TaskEvidenceAdmission, TaskEvidenceCoverage, TaskEvidenceReadBasis, TaskEvidenceReadScope,
    TaskEvidenceRun, TaskEvidenceRunCoverage, TaskEvidenceRunCursor, TaskEvidenceRunPage,
    TaskEvidenceUnavailable, TaskWorkEvidenceQuery, TaskWorkEvidenceResult,
    TASK_WORK_EVIDENCE_VERSION,
};
use intent_core::vcs::OperationId;
use intent_core::work_evidence::{TaskRevisionRef, WorkBinding};
use intent_core::{AgentId, NoteId, Result, WorkspaceId};

use super::{
    blob_reference_key, database, decode, invalid, key, with_tx, Admission, Confirmation,
    EvidenceTx,
};
use crate::{EvidenceBlob, Store};

#[path = "task_work_evidence/paging.rs"]
mod paging;
#[path = "task_work_evidence/projection.rs"]
mod projection;
#[cfg(test)]
#[path = "task_work_evidence/tests.rs"]
mod tests;

use paging::{limit, OutputPage, PageCursor};

pub(crate) const RECORD_BYTES: i64 = 16 * 1024;
// Only the exact selected source may cross this larger bound. Page rows never do.
const SOURCE_BYTES: i64 = 256 * 1024;

#[derive(sqlx::FromRow)]
pub(crate) struct PublicRecord {
    #[sqlx(rename = "record_sequence")]
    sequence: i64,
    #[sqlx(rename = "record_key")]
    key: String,
    created_at: String,
    #[sqlx(rename = "public_payload")]
    payload: Option<String>,
}

impl PublicRecord {
    fn decode<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        decode(
            self.payload
                .as_deref()
                .ok_or_else(|| database("retained evidence record exceeds the read bound"))?,
        )
    }
}

pub(crate) enum PageOwner<'a> {
    Note(&'a NoteId),
    Binding(&'a OperationId),
}

pub(crate) struct LedgerPage<'a> {
    pub(crate) workspace: &'a WorkspaceId,
    pub(crate) owner: PageOwner<'a>,
    pub(crate) start: i64,
    pub(crate) limit: i64,
}

async fn exact(
    tx: &mut impl EvidenceTx,
    confirmation: PublicRecord,
    workspace: &WorkspaceId,
    note: &NoteId,
) -> Result<(TaskEvidenceRun, Option<WorkBinding>)> {
    let Confirmation { reference, .. } = confirmation.decode()?;
    if reference.workspace_id != *workspace || reference.note_id != *note {
        return Err(invalid("confirmed task run is not retained in this scope"));
    }
    let agent = AgentId::from(confirmation.key);
    let mut run = TaskEvidenceRun {
        agent_id: agent.clone(),
        task_revision: reference,
        confirmed_at: confirmation.created_at,
        admission: TaskEvidenceAdmission::AwaitingFirstAdmission,
    };
    let Some(claim) = tx
        .public_record("confirmed-claim", agent.as_str(), RECORD_BYTES)
        .await?
    else {
        return Ok((run, None));
    };
    let binding_id: OperationId = claim.decode()?;
    let mut binding: WorkBinding = tx
        .public_record("binding", binding_id.as_str(), RECORD_BYTES)
        .await?
        .ok_or_else(inexact)?
        .decode()?;
    let pin = &binding.admission;
    if pin.binding_id != binding_id
        || pin.workspace_id != *workspace
        || pin.note_id != *note
        || pin.agent_id != agent
        || pin.expected_task_rev != run.task_revision.rev
        || binding.task_revision != run.task_revision
        || pin
            .root
            .as_ref()
            .is_some_and(|root| root.workspace_id != *workspace)
    {
        return Err(inexact());
    }
    let record = tx
        .public_record("admission", &pin.turn_attempt, RECORD_BYTES)
        .await?
        .ok_or_else(inexact)?;
    let admission: Admission = record.decode()?;
    if admission.workspace != *workspace
        || admission.agent != agent
        || admission.binding.as_ref() != Some(&binding_id)
    {
        return Err(inexact());
    }
    let active = tx
        .public_record("active-binding", agent.as_str(), RECORD_BYTES)
        .await?
        .map(|row| row.decode::<Option<OperationId>>())
        .transpose()?
        .flatten();
    binding.active = active.as_ref() == Some(&binding_id);
    run.admission = TaskEvidenceAdmission::Admitted {
        binding_id,
        turn_attempt: pin.turn_attempt.clone(),
        admitted_at: record.created_at,
    };
    Ok((run, Some(binding)))
}

fn inexact() -> intent_core::Error {
    database("retained first claim has no exact matching turn admission and binding")
}

async fn runs(
    tx: &mut impl EvidenceTx,
    workspace: &WorkspaceId,
    note: &NoteId,
    after: Option<&str>,
    limit: u32,
    read_basis: TaskEvidenceReadBasis,
) -> Result<TaskWorkEvidenceResult> {
    let cursor = PageCursor::new(&("runs", workspace, note), after)?;
    let mut output = OutputPage::new(limit);
    for row in cursor
        .fetch(tx, workspace, PageOwner::Note(note), limit)
        .await?
    {
        if output.full() {
            break;
        }
        let sequence = row.sequence;
        let (run, _) = exact(tx, row, workspace, note).await?;
        if !output.push(sequence, run)? {
            break;
        }
    }
    let (runs, next, coverage) = output.finish(&cursor);
    Ok(TaskWorkEvidenceResult::Runs {
        workspace_id: workspace.clone(),
        note_id: note.clone(),
        runs,
        next,
        coverage,
        read_basis,
    })
}

async fn source(
    tx: &mut impl EvidenceTx,
    reference: &TaskRevisionRef,
) -> Result<intent_core::task_work_evidence::TaskEvidenceSource> {
    use intent_core::task_work_evidence::{TaskEvidenceSource, TaskEvidenceSourceUnavailable};
    let id = key(&(&reference.workspace_id, &reference.note_id, reference.rev))?;
    let reason = match tx.public_record("task-revision", &id, SOURCE_BYTES).await? {
        None => TaskEvidenceSourceUnavailable::SourceNotRetained,
        Some(record) if record.payload.is_none() => TaskEvidenceSourceUnavailable::SourceByteBudget,
        Some(record) => {
            let revision: super::RevisionSource = record.decode()?;
            if revision.source.reference != *reference {
                return Err(inexact());
            }
            return projection::source(revision.source);
        }
    };
    Ok(TaskEvidenceSource::Unavailable { reason })
}

async fn detail(
    tx: &mut impl EvidenceTx,
    workspace: &WorkspaceId,
    note: &NoteId,
    agent: &AgentId,
    page: &TaskEvidenceRunPage,
    read_basis: TaskEvidenceReadBasis,
) -> Result<(TaskWorkEvidenceResult, Option<EvidenceBlob>)> {
    let limit = limit(page.limit)?;
    if page.after.effects.is_some() {
        return Err(invalid("T1 does not retain task work effect cursors"));
    }
    let confirmation = tx
        .public_record("confirmed-plan", agent.as_str(), RECORD_BYTES)
        .await?
        .ok_or_else(|| invalid("confirmed task run is not retained in this scope"))?;
    let (run, binding) = exact(tx, confirmation, workspace, note).await?;
    let binding =
        binding.ok_or_else(|| invalid("confirmed task run is awaiting first admission"))?;
    let cursor = PageCursor::new(
        &(
            "contributions",
            &run.task_revision,
            &run.agent_id,
            &binding.admission.binding_id,
            &binding.admission.turn_attempt,
        ),
        page.after.contributions.as_deref(),
    )?;
    let mut output = OutputPage::new(limit);
    let id = &binding.admission.binding_id;
    for row in cursor
        .fetch(tx, workspace, PageOwner::Binding(id), limit)
        .await?
    {
        if output.full() || !output.push(row.sequence, projection::contribution(&row, &binding)?)? {
            break;
        }
    }
    let (contributions, next, coverage) = output.finish(&cursor);
    let blob = tx
        .public_record(
            "blob-reference",
            &blob_reference_key("atomic-tracer", id.as_str(), "task-query-association")?,
            RECORD_BYTES,
        )
        .await?
        .map(|row| row.decode())
        .transpose()?;
    let source = source(tx, &run.task_revision).await?;
    Ok((
        TaskWorkEvidenceResult::Run {
            workspace_id: workspace.clone(),
            note_id: note.clone(),
            run: Box::new(run),
            source: Box::new(source),
            binding: Box::new(projection::binding(binding)),
            contributions,
            effects: vec![],
            next: TaskEvidenceRunCursor {
                contributions: next,
                effects: None,
            },
            coverage: TaskEvidenceRunCoverage {
                contributions: coverage,
                effects: TaskEvidenceCoverage {
                    retained_page_complete: true,
                    ..Default::default()
                },
            },
            checks: TaskEvidenceUnavailable::default(),
            reviews: TaskEvidenceUnavailable::default(),
            settlement: TaskEvidenceUnavailable::default(),
            read_basis,
            derived_query: None,
        },
        blob,
    ))
}

impl Store {
    /// Read one bounded T1 snapshot and, for detail only, its exact tracer blob reference.
    ///
    /// # Errors
    /// Rejects foreign cursors, invalid limits, missing exact admissions and corrupt data.
    pub async fn task_work_evidence(
        &self,
        workspace: &WorkspaceId,
        note: &NoteId,
        query: &TaskWorkEvidenceQuery,
    ) -> Result<(TaskWorkEvidenceResult, Option<EvidenceBlob>)> {
        with_tx!(self, false, tx => {
            let basis = TaskEvidenceReadBasis {
                query_version: TASK_WORK_EVIDENCE_VERSION,
                source_event_watermark: u64::try_from(tx.event_watermark().await?).map_err(database)?,
                scope: match query {
                    TaskWorkEvidenceQuery::Runs { .. } => TaskEvidenceReadScope::ConfirmedRuns,
                    TaskWorkEvidenceQuery::Run { .. } => TaskEvidenceReadScope::FirstConfirmedTurnOnly,
                },
            };
            match query {
                TaskWorkEvidenceQuery::Runs { after, limit: page_limit } => {
                    Ok((runs(&mut tx, workspace, note, after.as_deref(), limit(*page_limit)?, basis).await?, None))
                }
                TaskWorkEvidenceQuery::Run { agent_id, page } => {
                    let default_page = TaskEvidenceRunPage::default();
                    detail(&mut tx, workspace, note, agent_id, page.as_ref().unwrap_or(&default_page), basis).await
                }
            }
        })
    }
}
