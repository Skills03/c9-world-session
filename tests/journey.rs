use c9_min::id::IdKind;

#[test]
fn the_temporary_sovereign_computer_survives_the_complete_journey() {
    let report = c9_world_session::run().unwrap();
    let failed = report.failed().map(|check| check.name).collect::<Vec<_>>();
    assert!(failed.is_empty(), "failed checks: {failed:?}");
    assert_eq!(report.checks.len(), 13);
    assert_eq!(report.owner.kind(), IdKind::Principal);
    assert_eq!(report.session.kind(), IdKind::Object);
    assert_eq!(report.data.kind(), IdKind::Object);
    assert_eq!(report.final_world_version.kind(), IdKind::Version);
    assert!(report.final_epoch > 10);
    assert_eq!(report.residue.len(), 2);
    assert!(report.residue.iter().all(|report| report.verify().is_ok()));
    assert!(
        report
            .residue
            .iter()
            .all(|report| !report.hostile_recording_excluded())
    );
}
