//! The child of a run: the reading of `/proc/<pid>/stat`, the pid file, and the rule that only the captured process is ever signalled.
//!
//! Pattern: Table of rows.
#![cfg(unix)]

use std::time::Duration;

use fs_connection_kanidm_live::{Outcome, OwnChild, ProcessError, parse_stat};

#[test]
fn the_start_time_is_field_22_even_when_the_name_holds_spaces_and_brackets() {
    let rest = "S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 123456 24 25";
    let plain = parse_stat(&format!("4242 (kanidmd) {rest}")).unwrap();
    let odd = parse_stat(&format!("4242 (a b) c)) {rest}")).unwrap();
    assert_eq!((plain.state, plain.start_ticks), ('S', 123_456));
    assert_eq!(plain, odd);
    assert!(matches!(
        parse_stat("4242 no bracket"),
        Err(ProcessError::NoStat(_))
    ));
    assert!(matches!(
        parse_stat("4242 (x) S 1 2"),
        Err(ProcessError::NoStat(_))
    ));
}

#[test]
fn the_pid_file_has_the_pid_the_start_time_and_the_program() {
    let child = OwnChild::from_text("4242 987 /srv/a b/kanidmd\n").unwrap();
    assert_eq!(child.to_text(), "4242 987 /srv/a b/kanidmd\n");
    for bad in ["", "x 1 /p", "1 x /p", "1 2", "1 2 "] {
        assert_eq!(
            OwnChild::from_text(bad),
            Err(ProcessError::BadPidFile),
            "{bad:?}"
        );
    }
}

#[test]
fn this_very_process_is_known_and_a_changed_start_time_is_not_it() {
    let me = std::env::current_exe().unwrap();
    let captured = OwnChild::capture(std::process::id(), &me).unwrap();
    assert!(captured.is_still());
    let own = captured.to_text();
    assert_eq!(
        OwnChild::from_text(&own).unwrap(),
        captured,
        "the pid file keeps what was captured"
    );
    let wrong = own.replacen(
        &format!("{} ", std::process::id()),
        &format!("{} 1", std::process::id()),
        1,
    );
    let wrong_time = OwnChild::from_text(&wrong).unwrap();
    assert!(
        !wrong_time.is_still(),
        "another start time: this pid is reused, not the child"
    );
    assert_eq!(
        wrong_time.terminate(Duration::from_millis(10)),
        Ok(Outcome::AlreadyGone),
        "nothing is sent to it"
    );
}

#[test]
fn a_pid_that_does_not_exist_is_gone_and_never_signalled() {
    let ghost = OwnChild::from_text(&format!("{} 1 /nowhere\n", i32::MAX)).unwrap();
    assert!(!ghost.is_still());
    assert_eq!(
        ghost.terminate(Duration::from_millis(10)),
        Ok(Outcome::AlreadyGone)
    );
}
