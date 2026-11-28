//! Scoped cursors and count/byte bounds shared by retained evidence pages.

use intent_core::task_work_evidence::{
    TaskEvidenceCoverage, TASK_WORK_EVIDENCE_PAGE_LIMIT, TASK_WORK_EVIDENCE_VERSION,
};
use intent_core::{Result, WorkspaceId};
use serde::Serialize;

use super::{database, invalid, key, EvidenceTx, LedgerPage, PageOwner, PublicRecord};

// Leave space for the run's fixed projections and optional derived evidence.
const PAGE_BYTES: usize = 48 * 1024;

pub(super) struct PageCursor {
    scope: String,
    after: Option<i64>,
}

impl PageCursor {
    pub(super) fn new(scope: &impl Serialize, after: Option<&str>) -> Result<Self> {
        let scope = key(&(TASK_WORK_EVIDENCE_VERSION, scope))?;
        let after = after
            .map(|cursor| {
                let malformed = || invalid("invalid task work evidence cursor");
                let (prefix, sequence) = cursor.split_once(':').ok_or_else(malformed)?;
                if prefix != scope {
                    return Err(invalid(
                        "task work evidence cursor belongs to another scope",
                    ));
                }
                if sequence.len() > 19 {
                    return Err(malformed());
                }
                let sequence = sequence.parse::<i64>().map_err(|_| malformed())?;
                if sequence < 1 {
                    return Err(malformed());
                }
                Ok(sequence)
            })
            .transpose()?;
        Ok(Self { scope, after })
    }

    pub(super) async fn fetch(
        &self,
        tx: &mut impl EvidenceTx,
        workspace: &WorkspaceId,
        owner: PageOwner<'_>,
        limit: u32,
    ) -> Result<std::vec::IntoIter<PublicRecord>> {
        // Include the anchor (when present) and one lookahead row; neither
        // is returned. A forged sequence cannot skip across a foreign scope.
        let mut rows = tx
            .public_page(LedgerPage {
                workspace,
                owner,
                start: self.after.unwrap_or(0),
                limit: i64::from(limit) + 1 + i64::from(self.after.is_some()),
            })
            .await?
            .into_iter();
        if self
            .after
            .is_some_and(|after| rows.next().map(|row| row.sequence) != Some(after))
        {
            return Err(invalid("task work evidence cursor has no retained anchor"));
        }
        Ok(rows)
    }
}

pub(super) struct OutputPage<T> {
    rows: Vec<T>,
    last: Option<i64>,
    remaining_bytes: usize,
    limit: u32,
    returned_records: u32,
    more: bool,
    byte_limited: bool,
}

impl<T: Serialize> OutputPage<T> {
    pub(super) fn new(limit: u32) -> Self {
        Self {
            rows: Vec::new(),
            last: None,
            remaining_bytes: PAGE_BYTES,
            limit,
            returned_records: 0,
            more: false,
            byte_limited: false,
        }
    }

    pub(super) fn full(&mut self) -> bool {
        self.more = self.returned_records == self.limit;
        self.more
    }

    pub(super) fn push(&mut self, sequence: i64, value: T) -> Result<bool> {
        let bytes = serde_json::to_vec(&value).map_err(database)?.len() + 1;
        if bytes > self.remaining_bytes {
            if self.last.is_none() {
                return Err(database("one public evidence row exceeds the page budget"));
            }
            self.more = true;
            self.byte_limited = true;
            return Ok(false);
        }
        self.remaining_bytes -= bytes;
        self.returned_records += 1;
        self.rows.push(value);
        self.last = Some(sequence);
        Ok(true)
    }

    pub(super) fn finish(
        self,
        cursor: &PageCursor,
    ) -> (Vec<T>, Option<String>, TaskEvidenceCoverage) {
        let next = self
            .last
            .filter(|_| self.more)
            .map(|seq| format!("{}:{seq}", cursor.scope));
        let coverage = TaskEvidenceCoverage {
            returned_records: self.returned_records,
            retained_page_complete: !self.more,
            byte_limited: self.byte_limited,
        };
        (self.rows, next, coverage)
    }
}

pub(super) fn limit(value: Option<u32>) -> Result<u32> {
    let value = value.unwrap_or(TASK_WORK_EVIDENCE_PAGE_LIMIT);
    if !(1..=TASK_WORK_EVIDENCE_PAGE_LIMIT).contains(&value) {
        return Err(invalid("task work evidence limit must be between 1 and 20"));
    }
    Ok(value)
}
