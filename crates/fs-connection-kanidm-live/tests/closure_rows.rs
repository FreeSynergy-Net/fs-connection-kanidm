//! Rows of the closure of a set of rpm files: the lines of `rpm -qp`, the versions, the cycle and the files nobody answers.
//!
//! Pattern: Table of rows.
#![cfg(unix)]

use fs_connection_kanidm_live::{
    ClosureError, MAX_LINES, MAX_PACKAGES, Op, PackageFacts, compare_versions, parse_provides,
    parse_requires, solve,
};
use std::cmp::Ordering;

fn facts(name: &str, version: &str, requires: &str, provides: &str) -> PackageFacts {
    let mut own = format!("{name} = {version}\n");
    own.push_str(provides);
    PackageFacts {
        name: name.to_owned(),
        requires: parse_requires(requires).expect("requires"),
        provides: parse_provides(&own).expect("provides"),
    }
}

/// The shape of the fs-people closure as read on 28.12.2026 with `rpm -qp --requires`.
fn people() -> Vec<PackageFacts> {
    vec![
        facts(
            "fs-people",
            "0.0.20-1",
            "freesynergy-filesystem\nfs-module-person >= 0.7.2\nfs-starter >= 0.8.0\n",
            "",
        ),
        facts(
            "fs-frontend-people-people-manager",
            "0.0.20-1",
            "freesynergy-filesystem\nfs-people >= 0.0.20\n",
            "fs-frontend(people) = 0.0.20\n",
        ),
        facts(
            "fs-module-person",
            "0.9.1-1",
            "freesynergy-filesystem\nfreesynergy-form-source >= 1\n",
            "",
        ),
        facts(
            "fs-starter",
            "0.15.11-1",
            "freesynergy-filesystem\nfs-module-settings >= 0.11.2\nlibc.so.6()(64bit)\n",
            "freesynergy-form-source = 2\n",
        ),
        facts(
            "fs-module-settings",
            "0.13.0-1",
            "freesynergy-filesystem\nfreesynergy-form-source >= 1\nfs-module-person >= 0.6.6\n",
            "",
        ),
    ]
}

#[test]
fn the_lines_the_system_answers_are_left_out() {
    let text = "rpmlib(PayloadIsZstd) <= 5.4.18-1\nrtld(GNU_HASH)\n/bin/sh\nlibc.so.6()(64bit)\nfs-starter >= 0.8.0\nfreesynergy-filesystem\n";
    let got = parse_requires(text).expect("parse");
    let names: Vec<&str> = got.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["fs-starter", "freesynergy-filesystem"]);
    assert_eq!(got[0].constraint, Some((Op::AtLeast, "0.8.0".to_owned())));
    assert_eq!(got[1].constraint, None);
}

#[test]
fn a_line_of_another_shape_is_refused() {
    assert!(matches!(
        parse_requires("fs-starter >=\n"),
        Err(ClosureError::BadLine(_))
    ));
    assert!(matches!(
        parse_requires("fs-starter ~> 1\n"),
        Err(ClosureError::BadLine(_))
    ));
    assert!(matches!(
        parse_provides("name >= 1\n"),
        Err(ClosureError::BadLine(_))
    ));
}

#[test]
fn an_answer_over_the_bound_is_refused() {
    let many = "name\n".repeat(MAX_LINES + 1);
    assert_eq!(parse_requires(&many), Err(ClosureError::TooManyLines));
}

#[test]
fn versions_compare_by_their_parts_and_not_as_text() {
    assert_eq!(compare_versions("0.13.0-1", "0.11.2"), Ordering::Greater);
    assert_eq!(compare_versions("0.9.1", "0.10.0"), Ordering::Less);
    assert_eq!(compare_versions("2", "1"), Ordering::Greater);
    assert_eq!(compare_versions("1", "1.0.0-3"), Ordering::Equal);
}

#[test]
fn the_people_closure_has_one_cycle_and_one_file_nobody_answers() {
    let plan = solve(&people()).expect("plan");
    assert_eq!(
        plan.unmet.len(),
        5,
        "every file needs the filesystem package"
    );
    assert!(
        plan.unmet
            .iter()
            .all(|u| u.requirement.name == "freesynergy-filesystem")
    );
    let cycle: Vec<&Vec<String>> = plan.groups.iter().filter(|g| g.len() > 1).collect();
    assert_eq!(cycle.len(), 1);
    let mut names = cycle[0].clone();
    names.sort();
    assert_eq!(
        names,
        ["fs-module-person", "fs-module-settings", "fs-starter"]
    );
}

#[test]
fn a_group_comes_after_the_groups_it_needs() {
    let plan = solve(&people()).expect("plan");
    let at = |name: &str| {
        plan.groups
            .iter()
            .position(|g| g.iter().any(|n| n == name))
            .expect(name)
    };
    assert!(at("fs-module-person") < at("fs-people"));
    assert!(at("fs-people") < at("fs-frontend-people-people-manager"));
}

#[test]
fn a_version_that_is_too_old_is_not_an_answer() {
    let set = vec![
        facts("a", "1-1", "b >= 2\n", ""),
        facts("b", "1.5-1", "", ""),
    ];
    let plan = solve(&set).expect("plan");
    assert_eq!(plan.unmet.len(), 1);
    assert_eq!(plan.unmet[0].package, "a");
}

#[test]
fn a_set_with_two_files_of_one_name_or_too_many_is_refused() {
    let twice = vec![facts("a", "1", "", ""), facts("a", "2", "", "")];
    assert!(matches!(solve(&twice), Err(ClosureError::BadSet(_))));
    let many: Vec<PackageFacts> = (0..=MAX_PACKAGES)
        .map(|i| facts(&format!("p{i}"), "1", "", ""))
        .collect();
    assert!(matches!(solve(&many), Err(ClosureError::BadSet(_))));
}

#[test]
fn a_set_without_a_need_is_one_group_per_file() {
    let set = vec![facts("a", "1", "", ""), facts("b", "1", "a\n", "")];
    let plan = solve(&set).expect("plan");
    assert_eq!(plan.unmet, Vec::new());
    assert_eq!(
        plan.groups,
        vec![vec!["a".to_owned()], vec!["b".to_owned()]]
    );
}
