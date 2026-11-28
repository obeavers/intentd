use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use intent_atomic_proto::knowledge::DerivedReceipt;
use intent_core::{BoxFuture, Error, Result};
use serde::{Deserialize, Serialize};

use super::{
    associate,
    association::{invalid, validate_preparation, validate_query},
    digest,
    fixture::{execute_test, io_error},
    owned_directory::Identity,
    ExecutionCounts, Fixture, GitSourceIdentity, QueryObservation, RecordedRun,
    RetainedAssociation, TaskQueryAssociation, TaskSpec, TracerOutcome, TracerReport, SOURCE_PATH,
};

/// Services-owned ports for the executable scenario. Implementations must use
/// ordinary task confirmation, admission, configured provider execution and
/// retained Git contributions. No command may create a synthetic run receipt.
pub trait TracerDriver: Send {
    fn prepare_fixture<'a>(
        &'a mut self,
        fixture: &'a Fixture,
    ) -> BoxFuture<'a, Result<GitSourceIdentity>>;
    fn confirm_and_run<'a>(
        &'a mut self,
        fixture: &'a Fixture,
        task: &'a TaskSpec,
    ) -> BoxFuture<'a, Result<RecordedRun>>;
    /// Materialize precisely the recorded commit through the rooted Git adapter.
    fn materialize<'a>(
        &'a mut self,
        run: &'a RecordedRun,
        destination: &'a Path,
    ) -> BoxFuture<'a, Result<GitSourceIdentity>>;
    fn prepare_recorded_code<'a>(
        &'a mut self,
        run: &'a RecordedRun,
    ) -> BoxFuture<'a, Result<DerivedReceipt>>;
    /// Literal query restricted to src/fees.js through actual Services/host transport.
    fn query_recorded_code<'a>(
        &'a mut self,
        run: &'a RecordedRun,
        pattern: &'a str,
    ) -> BoxFuture<'a, Result<QueryObservation>>;
    /// Store exact bytes in the existing immutable evidence store before reopening.
    fn retain_association<'a>(
        &'a mut self,
        association: &'a TaskQueryAssociation,
    ) -> BoxFuture<'a, Result<RetainedAssociation>>;
    /// Stop Services and the host, keeping their fixture data. The caller then
    /// exits this process before another one calls [`Self::reopen`].
    fn stop(&mut self) -> BoxFuture<'_, Result<()>>;
    /// Recreate Services and the host from the retained fixture data.
    fn reopen(&mut self) -> BoxFuture<'_, Result<()>>;
    /// Owned-path identities and run ids the reopened process needs.
    /// # Errors
    /// Refuses a first generation that retained no complete run identity.
    fn handoff(&self) -> Result<serde_json::Value>;
    /// Adopt a previous process's [`Self::handoff`] before [`Self::reopen`].
    /// # Errors
    /// Refuses a malformed handoff or a replaced owned path.
    fn resume(&mut self, handoff: serde_json::Value) -> Result<()>;
    fn retained_run<'a>(
        &'a mut self,
        original: &'a RecordedRun,
    ) -> BoxFuture<'a, Result<RecordedRun>>;
    fn read_association<'a>(
        &'a mut self,
        retained: &'a RetainedAssociation,
    ) -> BoxFuture<'a, Result<TaskQueryAssociation>>;
    /// Count actual agent-run admissions and Git contribution receipts in this scenario.
    fn execution_counts(&mut self) -> BoxFuture<'_, Result<ExecutionCounts>>;
    /// Settle providers, Services writers and the host on every final outcome.
    fn shutdown(&mut self) -> BoxFuture<'_, Result<()>>;
}

#[derive(Clone, Debug)]
pub struct TracerOptions {
    /// Dedicated developer output/data directory. Existing project directories
    /// are never reset; an existing fixture or report refuses a new scenario.
    pub directory: PathBuf,
    pub node_binary: PathBuf,
    pub test_timeout: Duration,
}

impl TracerOptions {
    #[must_use]
    pub fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            node_binary: "node".into(),
            test_timeout: Duration::from_secs(30),
        }
    }
}

/// Retained by the first generation's process for the reopened one.
const HANDOFF: &str = "restart-handoff.json";

/// What the first generation's process leaves for the second.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Handoff {
    output: Identity,
    report: TracerReport,
    first: FirstGeneration,
    driver: serde_json::Value,
}

/// How the first generation ended.
pub enum FirstGenerationOutcome {
    /// Services and the host stopped and the handoff is retained: run
    /// [`run_second_generation`] in a new process.
    Restart,
    /// The scenario ended early; its final report is already written.
    Finished(Box<TracerReport>),
}

/// Run the first Services generation, from the fixture through sentinel
/// exclusion, then stop it and retain the handoff.
///
/// The restart is a process restart, as the daemon's is: the caller exits this
/// process before [`run_second_generation`] reopens the retained data. An
/// in-process reopen cannot qualify, because Services state created during a
/// provider turn keeps the exclusive database lease until the process exits.
/// # Errors
/// Refuses unsafe output reuse or an inability to retain the report or handoff.
pub async fn run_first_generation(
    driver: &mut impl TracerDriver,
    options: &TracerOptions,
) -> Result<FirstGenerationOutcome> {
    let output = Arc::new(super::DirectoryGuard::create(&options.directory)?);
    let mut report = TracerReport::default();
    let result = match execute_first(driver, options, &output, &mut report).await {
        Ok(first) => match driver.stop().await {
            Ok(()) => {
                let handoff = Handoff {
                    output: output.identity(),
                    report,
                    first,
                    driver: driver.handoff()?,
                };
                let bytes = serde_json::to_vec(&handoff)
                    .map_err(|error| Error::Internal(format!("encode tracer handoff: {error}")))?;
                output.write_new(HANDOFF, &bytes)?;
                return Ok(FirstGenerationOutcome::Restart);
            }
            Err(error) => Err(error),
        },
        Err(error) => Err(error),
    };
    finish(driver, &output, report, result)
        .await
        .map(|report| FirstGenerationOutcome::Finished(Box::new(report)))
}

/// Reopen the first generation's retained data in this new process, verify
/// durable reopen and idempotent preparation, and write the final report.
/// # Errors
/// Refuses a missing, replaced or unreadable handoff, or an inability to
/// retain the report itself.
pub async fn run_second_generation(
    driver: &mut impl TracerDriver,
    options: &TracerOptions,
) -> Result<TracerReport> {
    let output = Arc::new(super::DirectoryGuard::open(&options.directory)?);
    let handoff: Handoff = serde_json::from_slice(&output.read_owned(HANDOFF)?)
        .map_err(|error| Error::Internal(format!("decode tracer handoff: {error}")))?;
    if handoff.output != output.identity() {
        return Err(invalid(
            "tracer output directory was replaced across the restart",
        ));
    }
    let mut report = handoff.report;
    let result = match driver.resume(handoff.driver) {
        Ok(()) => execute_second(driver, handoff.first, &mut report).await,
        Err(error) => Err(error),
    };
    finish(driver, &output, report, result).await
}

/// Settle the driver and write the final report for `result`.
async fn finish(
    driver: &mut impl TracerDriver,
    output: &super::DirectoryGuard,
    mut report: TracerReport,
    result: Result<()>,
) -> Result<TracerReport> {
    match result {
        Ok(()) => report.outcome = TracerOutcome::Passed,
        Err(error) => report.error = Some(error.to_string()),
    }
    if let Err(error) = driver.shutdown().await {
        report.outcome = TracerOutcome::Failed;
        report.error = Some(match report.error {
            Some(previous) => format!("{previous}; shutdown also failed: {error}"),
            None => format!("Tracer shutdown failed: {error}"),
        });
    }
    let bytes = serde_json::to_vec_pretty(&report)
        .map_err(|error| Error::Internal(format!("encode tracer report: {error}")))?;
    output.write_new("report.json", &bytes)?;
    output.write_new("report.md", report.markdown()?.as_bytes())?;
    Ok(report)
}

/// Evidence the first generation hands to the reopened one.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FirstGeneration {
    run: RecordedRun,
    counts: ExecutionCounts,
    prepared: DerivedReceipt,
    association: TaskQueryAssociation,
    bytes: Vec<u8>,
    retained: RetainedAssociation,
    sentinel: String,
}

async fn execute_first(
    driver: &mut impl TracerDriver,
    options: &TracerOptions,
    output: &Arc<super::DirectoryGuard>,
    report: &mut TracerReport,
) -> Result<FirstGeneration> {
    let fixture = Fixture::create_owned(&options.directory.join("fixture"), Arc::clone(output))?;
    let initial = driver.prepare_fixture(&fixture).await?;
    initial.validate()?;
    report.baseline = Some(initial.clone());
    report.observed(
        "fixture",
        "Created a disposable committed Git fixture with an unchanged fixed test.",
    );

    let initial_test = execute_test(
        &fixture.directory,
        &initial,
        &options.node_binary,
        options.test_timeout,
    )
    .await?;
    report.baseline_test = Some(initial_test.clone());
    if initial_test.exit_code == 0 {
        return Err(invalid(
            "the initial floor-based fixture unexpectedly passed the fixed test",
        ));
    }
    report.observed(
        "baseline test",
        "The actual fixed test fails against the initial recorded floor implementation.",
    );

    let run = driver
        .confirm_and_run(&fixture, &TaskSpec::default())
        .await?;
    run.validate_baseline(&initial)?;
    let counts = driver.execution_counts().await?;
    if counts
        != (ExecutionCounts {
            agent_runs: 1,
            contributions: 1,
        })
    {
        return Err(invalid(
            "the scenario did not retain exactly one agent run and one contribution",
        ));
    }
    report.observed("task and contribution", "One real configured provider ran from the confirmed original task; exactly src/fees.js changed.");

    let recorded = options.directory.join("recorded");
    if driver.materialize(&run, &recorded).await? != run.source {
        return Err(invalid(
            "test materialization source differs from the retained contribution",
        ));
    }
    Fixture::validate_fixed_inputs(&recorded)?;
    let recorded_source =
        std::fs::read_to_string(recorded.join(SOURCE_PATH)).map_err(|error| io_error(&error))?;
    if !recorded_source.contains("Math.round") || !recorded_source.contains("feeCents") {
        return Err(invalid(
            "recorded source does not contain the corrected feeCents implementation",
        ));
    }
    let observed_test = execute_test(
        &recorded,
        &run.source,
        &options.node_binary,
        options.test_timeout,
    )
    .await?;
    observed_test.validate(&run.source)?;
    report.observed(
        "recorded test",
        "The actual unchanged Node test passed against a materialization of the recorded commit.",
    );

    let prepared = driver.prepare_recorded_code(&run).await?;
    validate_preparation(&run.source, &prepared)?;
    let symbol = driver.query_recorded_code(&run, "feeCents").await?;
    validate_query(&run.source, &prepared, &symbol)?;
    if !symbol
        .facts
        .iter()
        .any(|fact| fact.path == SOURCE_PATH && fact.preview.contains("feeCents"))
    {
        return Err(invalid(
            "the real recorded-code query returned no positive feeCents hit",
        ));
    }
    let corrected = driver.query_recorded_code(&run, "Math.round").await?;
    let association = associate(run.clone(), observed_test, prepared.clone(), corrected)?;
    let bytes = association.retained_bytes()?;
    let retained = driver.retain_association(&association).await?;
    if retained.digest != digest(&bytes) || retained.length != bytes.len() as u64 {
        return Err(invalid(
            "retained task/query association differs from its exact observed bytes",
        ));
    }
    report.association = Some(association.clone());
    report.retained_association = Some(retained.clone());
    report.observed("Atomic query", "The real host returned positive symbol and corrected-content hits with matching commit, tree, root, epoch and imported provenance.");

    let sentinel = format!(
        "INTENT_ATOMIC_TRACER_UNCOMMITTED_SENTINEL_{}",
        uuid::Uuid::now_v7()
    );
    fixture.add_sentinel(&sentinel)?;
    let absent = driver.query_recorded_code(&run, &sentinel).await?;
    validate_query(&run.source, &prepared, &absent)?;
    if !absent.facts.is_empty() {
        return Err(invalid(
            "recorded-code query leaked the uncommitted working-file sentinel",
        ));
    }
    report.sentinel_excluded = true;
    report.observed(
        "uncommitted sentinel",
        "A working-file-only sentinel was absent from the exact recorded query.",
    );

    Ok(FirstGeneration {
        run,
        counts,
        prepared,
        association,
        bytes,
        retained,
        sentinel,
    })
}

async fn execute_second(
    driver: &mut impl TracerDriver,
    first: FirstGeneration,
    report: &mut TracerReport,
) -> Result<()> {
    let FirstGeneration {
        run,
        counts,
        prepared,
        association,
        bytes,
        retained,
        sentinel,
    } = first;
    driver.reopen().await?;
    if driver.execution_counts().await? != counts || driver.retained_run(&run).await? != run {
        return Err(invalid(
            "restart changed original lineage or created an agent run/contribution",
        ));
    }
    let reopened = driver.read_association(&retained).await?;
    reopened.validate()?;
    if reopened.retained_bytes()? != bytes {
        return Err(invalid(
            "reopened task/query association differs from retained original evidence",
        ));
    }
    let reprepared = driver.prepare_recorded_code(&run).await?;
    validate_preparation(&run.source, &reprepared)?;
    if reprepared != prepared {
        return Err(invalid(
            "explicit preparation did not reopen the same durable derived generation",
        ));
    }
    let requeried = driver.query_recorded_code(&run, "Math.round").await?;
    validate_query(&run.source, &reprepared, &requeried)?;
    if requeried != association.corrected_query {
        return Err(invalid(
            "reopened recorded query differs from the retained original result",
        ));
    }
    let absent = driver.query_recorded_code(&run, &sentinel).await?;
    validate_query(&run.source, &reprepared, &absent)?;
    if !absent.facts.is_empty() || driver.execution_counts().await? != counts {
        return Err(invalid(
            "restart lost recorded-source isolation or duplicated execution",
        ));
    }
    report.durable_reopen_verified = true;
    report.observed("durable reopen", "Services and host restarted; explicit reprepare reused the same derived generation and original task evidence without another agent run or contribution.");
    Ok(())
}
