use intent_core::task_work_evidence::{
    TaskEvidenceBinding, TaskEvidenceContribution, TaskEvidenceCriterion, TaskEvidencePublicRoot,
    TaskEvidenceSource,
};
use intent_core::vcs::RootBinding;
use intent_core::work_evidence::{TaskRevision, WorkBinding};
use intent_core::work_explanation::WorkContributionReceipt;
use intent_core::{Result, TaskMetadata};

use super::{database, decode, inexact, PublicRecord};

const PREVIEW_BYTES: usize = 1024;
const CRITERIA_LIMIT: usize = 8;

fn preview(mut value: String) -> (String, bool) {
    if value.len() <= PREVIEW_BYTES {
        return (value, false);
    }
    let mut boundary = PREVIEW_BYTES;
    while !value.is_char_boundary(boundary) {
        boundary -= 1;
    }
    value.truncate(boundary);
    (value, true)
}

pub(super) fn source(revision: TaskRevision) -> Result<TaskEvidenceSource> {
    let task: TaskMetadata = decode(&revision.task_json)?;
    let (title_preview, title_truncated) = preview(revision.title);
    let criteria_total = u32::try_from(revision.criteria.len()).map_err(database)?;
    let criteria = revision
        .criteria
        .into_iter()
        .take(CRITERIA_LIMIT)
        .map(|criterion| {
            let (text_preview, text_truncated) = preview(criterion.text);
            TaskEvidenceCriterion {
                index: criterion.index,
                text_preview,
                text_truncated,
                text_digest: criterion.text_digest,
                required_kinds: criterion.required_kinds,
            }
        })
        .collect::<Vec<_>>();
    let criteria_omitted = criteria_total - u32::try_from(criteria.len()).map_err(database)?;
    Ok(TaskEvidenceSource::Available {
        title_preview,
        title_truncated,
        criteria,
        criteria_total,
        criteria_omitted,
        purpose: task.work_definition.map(|definition| definition.purpose),
    })
}

fn root(value: &RootBinding) -> TaskEvidencePublicRoot {
    TaskEvidencePublicRoot {
        repository_id: value.repository_id.clone(),
        root_id: value.root_id.clone(),
        root_epoch: value.epoch,
        kind: value.kind,
    }
}

pub(super) fn binding(value: WorkBinding) -> TaskEvidenceBinding {
    TaskEvidenceBinding {
        binding_id: value.admission.binding_id,
        turn_attempt: value.admission.turn_attempt,
        root: value.admission.root.as_ref().map(root),
        native_state: value.native_state,
        admission_active: value.active,
        created_at: value.created_at,
    }
}

pub(super) fn contribution(
    row: &PublicRecord,
    binding: &WorkBinding,
) -> Result<TaskEvidenceContribution> {
    let receipt: WorkContributionReceipt = row.decode()?;
    let root = binding.admission.root.as_ref().ok_or_else(inexact)?;
    if receipt.operation_id.as_str() != row.key
        || receipt.binding_id != binding.admission.binding_id
        || receipt.task_revision != binding.task_revision
        || receipt.root.repository_id != root.repository_id
        || receipt.root.root_id != root.root_id
        || receipt.root.root_epoch != root.epoch
        || receipt.recording.change.repository_id() != &root.repository_id
        || receipt.recording.change.kind() != root.kind
    {
        return Err(inexact());
    }
    Ok(TaskEvidenceContribution {
        operation_id: receipt.operation_id,
        binding_id: receipt.binding_id,
        root: self::root(root),
        change: receipt.recording.change,
        provenance: receipt.provenance,
        receipt_digest: receipt.receipt_digest,
        recorded_at: receipt.recorded_at,
    })
}
