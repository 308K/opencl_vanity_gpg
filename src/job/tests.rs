use super::*;
use crate::utils::{CipherSuite, Cli};
use clap::{Parser, ValueEnum};
use tempfile::tempdir;

fn example() -> Result<Job> {
    let args = Cli::try_parse_from([
        "gpg",
        "-p",
        "11XXYYZZ",
        "-o",
        "output",
        "--oneshot",
        "--no-secret-key-logging",
        "--future-timestamp",
        "--timeout",
        "0.5",
        "-t",
        "64",
        "-i",
        "16",
    ])?
    .args;
    Job::new(args)
}

#[test]
fn checkpoint_restores_parameters_and_completed_batches() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("进度.json");
    let mut job = example()?.save_as(path.clone())?;
    let original_time = job.args.start_timestamp.unwrap();
    job.progress = Progress {
        batches: 13,
        hashes: 13312,
        elapsed: Duration::from_millis(125),
        ..Default::default()
    };
    job.save()?;
    let loaded = Job::load(path.clone())?;
    assert_eq!(job.progress, loaded.progress);
    assert_eq!(loaded.args.start_timestamp, Some(original_time));
    assert!(loaded.args.output.unwrap().is_absolute());
    assert!(loaded.args.future_timestamp && loaded.args.no_secret_key_logging);
    assert_eq!(loaded.args.thread, Some(64));
    assert_eq!(loaded.args.iteration, 16);
    assert_eq!(loaded.args.timeout, Some(0.5));
    assert_eq!(loaded.args.pattern.as_deref(), Some("11XXYYZZ"));
    let json = fs::read_to_string(&path)?;
    assert!(!json.contains("PRIVATE KEY") && !json.contains("seed"));
    assert!(example()?.save_as(path.clone()).is_err());
    assert_eq!(fs::read_to_string(&path)?, json);
    Ok(())
}

#[test]
fn only_oneshot_jobs_complete_on_first_hit() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("state.json");
    let mut job = example()?.save_as(path.clone())?;
    job.progress.batches = 1;
    job.progress.found = 1;
    job.progress.last_fingerprint = Some("A".repeat(40));
    job.save()?;
    assert!(Job::load(path.clone())?.completed());
    job.args.oneshot = false;
    job.save()?;
    assert!(!Job::load(path)?.completed());
    Ok(())
}

#[test]
fn corrupt_or_incompatible_checkpoints_are_rejected_without_writing() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("bad.json");
    fs::write(&path, b"{")?;
    assert!(Job::load(path.clone()).is_err());
    for (key, value) in [
        ("/version", serde_json::json!(42)),
        ("/args/start_timestamp", serde_json::Value::Null),
        ("/args/iteration", serde_json::json!(0)),
        ("/args/output", serde_json::json!("relative")),
        ("/progress/found", serde_json::json!(7)),
    ] {
        let mut json = serde_json::to_value(example()?)?;
        *json.pointer_mut(key).unwrap() = value;
        let bytes = serde_json::to_vec(&json)?;
        fs::write(&path, &bytes)?;
        assert!(Job::load(path.clone()).is_err(), "{key}");
        assert_eq!(fs::read(&path)?, bytes);
    }
    Ok(())
}

#[test]
fn serialized_algorithms_use_cli_names() -> Result<()> {
    for cipher in CipherSuite::value_variants() {
        assert_eq!(serde_json::to_value(cipher)?, cipher.to_string());
    }
    Ok(())
}

#[test]
fn cli_rejects_ambiguous_resume_and_missing_output() {
    assert!(Cli::try_parse_from(["gpg", "--resume", "a.json"]).is_ok());
    assert!(Cli::try_parse_from(["gpg", "--resume", "a.json", "-p", "ABC"]).is_err());
    assert!(Cli::try_parse_from(["gpg", "--checkpoint", "a.json", "-p", "ABC"]).is_err());
    assert!(Cli::try_parse_from(["gpg", "--gui", "--resume", "a.json"]).is_err());
}

#[test]
fn legacy_checkpoint_without_backend_defaults_to_auto() -> Result<()> {
    let dir = tempdir()?;
    let path = dir.path().join("legacy.json");
    let mut json = serde_json::to_value(example()?)?;
    json["args"].as_object_mut().unwrap().remove("backend");
    fs::write(&path, serde_json::to_vec_pretty(&json)?)?;
    let loaded = Job::load(path)?;
    assert_eq!(loaded.args.backend, crate::utils::Backend::Auto);
    Ok(())
}
