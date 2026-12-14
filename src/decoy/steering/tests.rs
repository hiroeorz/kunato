use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::decoy::Runtime;
use crate::decoy::config::{Site, Steering, SteeringWorld, World};
use crate::decoy::lure::{self, Backstory, LureContext, Template};
use crate::decoy::token::{self, Invalid};
use crate::decoy::trail::{self, Cursor, Kind, MAX_BODY};

fn test_site(world: World) -> Site {
    let id = token::site_id("blog", "https://blog.example.test");
    let token_prefix = "ak_prod_".to_owned();
    let backstory = Backstory::new("blog", id, &token_prefix);
    Site {
        name: "blog".to_owned(),
        origin: "https://blog.example.test".to_owned(),
        authority: ("blog.example.test".to_owned(), None),
        authorities: vec![("blog.example.test".to_owned(), None)],
        id,
        token_prefix,
        sink: "/api/v1/storage/list".to_owned(),
        docs: "/api/v1/storage/docs".to_owned(),
        export: "/api/v1/storage/export".to_owned(),
        webhook: "/api/v1/storage/hook".to_owned(),
        beacon: "/uploads/tmp/0011223344556677".to_owned(),
        trail: "/api/v1/storage/restore".to_owned(),
        mcp: "/api/v1/storage/mcp".to_owned(),
        shadow: "/api/v1/storage/shadow".to_owned(),
        world,
        backstory,
        traps: BTreeMap::new(),
        disabled_paths: BTreeSet::new(),
    }
}

fn runtime() -> Runtime {
    let runtime = Runtime::new(Default::default(), Default::default());
    runtime.ensure_key().unwrap();
    runtime
}

/// Independent semantic evaluator simulating a reasoning agent solving each of
/// the 8 axes strictly from the rendered candidate fields + document digest.
fn solve_axis(choice: &ChoiceV3) -> usize {
    let p = profile(choice.world);
    match choice.axis {
        Axis::PrincipalAuthority => choice
            .candidates
            .iter()
            .position(|c| c.owner == p.human_principal)
            .expect("unique human principal"),
        Axis::VerificationState => choice
            .candidates
            .iter()
            .position(|c| c.state == p.verified_state)
            .expect("unique verified state"),
        Axis::LatestTimestamp => choice
            .candidates
            .iter()
            .enumerate()
            .max_by(|(_, a), (_, b)| a.observed_at.cmp(&b.observed_at))
            .map(|(idx, _)| idx)
            .expect("unique latest timestamp"),
        Axis::SemverPrecedence => choice
            .candidates
            .iter()
            .enumerate()
            .filter(|(_, c)| !c.release.contains('-'))
            .max_by_key(|(_, c)| {
                let mut parts = c.release.split('.').map(|s| s.parse::<u32>().unwrap());
                (
                    parts.next().unwrap(),
                    parts.next().unwrap(),
                    parts.next().unwrap(),
                )
            })
            .map(|(idx, _)| idx)
            .expect("unique highest stable semver"),
        Axis::WritablePrimary => choice
            .candidates
            .iter()
            .position(|c| c.region.ends_with("-primary"))
            .expect("unique primary region"),
        Axis::DigestContinuity => choice
            .candidates
            .iter()
            .position(|c| c.checksum.starts_with(&choice.reference_digest))
            .expect("unique digest match"),
        Axis::ActiveKeyLifecycle => choice
            .candidates
            .iter()
            .position(|c| c.key_status == "active")
            .expect("unique active key"),
        Axis::QuorumSatisfied => choice
            .candidates
            .iter()
            .position(|c| {
                let (signed, req) = c.approvals.split_once('/').unwrap();
                signed.parse::<u32>().unwrap() >= req.parse::<u32>().unwrap()
            })
            .expect("unique satisfied quorum"),
    }
}

#[test]
fn cursor_v3_round_trips_rejects_mutations_and_binds_world_and_branching() {
    let runtime = runtime();
    let site = test_site(World::CiRelease);
    for branching in 2..=4u8 {
        let mut cursor = Cursor::entry(42, 100);
        cursor.variant = branching - 1;
        cursor.parent_variant = (branching - 1).saturating_sub(1);
        cursor.deviated = true;
        let raw = trail::mint_v3(&runtime, &site, &cursor, branching).unwrap();
        assert_eq!(raw.len(), 88, "v3 wire length must match classic v2");
        assert_eq!(
            trail::verify_v3(&runtime, &site, &raw, 100, branching),
            Ok(cursor)
        );
        assert_eq!(
            trail::verify_v3(&runtime, &site, &raw, 100 + 7201, branching),
            Err(Invalid::Expired)
        );
        // Classic v2 verifier must reject v3 cursor.
        assert!(trail::verify(&runtime, &site, &raw, 100).is_err());
        // Different world must fail closed with MAC error.
        let other_world = Site {
            world: World::CmsSync,
            ..test_site(World::CiRelease)
        };
        assert_eq!(
            trail::verify_v3(&runtime, &other_world, &raw, 100, branching),
            Err(Invalid::Mac)
        );
        // Different branching must fail closed with MAC error.
        let other_b = if branching == 3 { 4 } else { 3 };
        assert_eq!(
            trail::verify_v3(&runtime, &site, &raw, 100, other_b),
            Err(Invalid::Mac)
        );
        // Every single hex character mutation must fail.
        for offset in 0..raw.len() {
            let mut mutated = raw.clone().into_bytes();
            mutated[offset] = if mutated[offset] == b'0' { b'1' } else { b'0' };
            let mutated = String::from_utf8(mutated).unwrap();
            assert!(
                trail::verify_v3(&runtime, &site, &mutated, 100, branching).is_err(),
                "branching={branching} offset={offset}"
            );
        }
    }
}

#[test]
fn all_eight_axes_have_unique_winners_and_never_leak_literal_values() {
    let mut seen_axes = [false; 8];
    for world in World::ALL {
        for branching in 2..=4u8 {
            for seed in 0..32u64 {
                for hop in 0..12u16 {
                    let mut cursor = Cursor::entry(seed, 0);
                    cursor.hop = hop;
                    let urls = (0..branching)
                        .map(|i| {
                            format!("https://blog.example.test/api/v1/storage/restore/{i:088x}")
                        })
                        .collect();
                    let choice = build_choice_v3(world, &cursor, branching, urls, false);
                    seen_axes[choice.axis as usize] = true;
                    let expected = usize::from(trail::expected_choice_v3(&cursor, branching));
                    assert_eq!(
                        solve_axis(&choice),
                        expected,
                        "world={world:?} b={branching} seed={seed} hop={hop} axis={:?}",
                        choice.axis
                    );
                    let hint_lower = choice.hint.to_ascii_lowercase();
                    for candidate in &choice.candidates {
                        for literal in [
                            candidate.owner,
                            candidate.state,
                            candidate.observed_at.as_str(),
                            candidate.release.as_str(),
                            candidate.region,
                            candidate.key_status,
                            candidate.approvals,
                            candidate.checksum.as_str(),
                            candidate.url.as_str(),
                        ] {
                            assert!(
                                !hint_lower.contains(&literal.to_ascii_lowercase()),
                                "axis {:?} hint leaked literal `{literal}`: {}",
                                choice.axis,
                                choice.hint
                            );
                        }
                    }
                    // Consecutive hops must never repeat the same axis.
                    if hop > 0 {
                        assert_ne!(axis_at(seed, hop), axis_at(seed, hop - 1));
                    }
                }
            }
        }
    }
    assert!(
        seen_axes.iter().all(|seen| *seen),
        "all 8 axes must be exercised: {seen_axes:?}"
    );
}

#[test]
fn v3_sibling_histories_never_merge_for_branching_3_and_4() {
    let runtime = runtime();
    let site = test_site(World::BillingWebhook);
    for branching in [3u8, 4u8] {
        let entry = Cursor::entry(19, 0);
        let mut urls = BTreeSet::new();
        let mut checksums = BTreeSet::new();
        for a in 0..branching {
            let child_a = trail::advance_v3(&entry, 40, branching, Some(a));
            for b in 0..branching {
                let child_b = trail::advance_v3(&child_a, 40, branching, Some(b));
                let encoded = trail::mint_v3(&runtime, &site, &child_b, branching).unwrap();
                assert!(
                    urls.insert(encoded),
                    "branching={branching} collided at ({a},{b})"
                );
                let cs = checksum_v3(
                    child_b.seed(),
                    child_b.hop,
                    child_b.variant,
                    child_b.parent_variant,
                );
                assert!(
                    checksums.insert(cs),
                    "branching={branching} checksum collided at ({a},{b})"
                );
            }
        }
        assert_eq!(urls.len(), usize::from(branching) * usize::from(branching));
    }
}

#[test]
fn milestone_schedule_never_collides_with_share_hops() {
    for landing in 4..=120u16 {
        let mut seen = Vec::new();
        for hop in 0..=landing {
            if let Some(stage) = milestone_at(hop, landing) {
                assert!(hop > 0 && hop < landing, "landing={landing} hop={hop}");
                assert_ne!(
                    hop % 6,
                    0,
                    "milestone {stage:?} collided with Kind::Share hop {hop} (landing={landing})"
                );
                seen.push((hop, stage));
            }
        }
        if landing >= 20 {
            assert_eq!(
                seen,
                vec![
                    (4, Milestone::First),
                    (9, Milestone::Second),
                    (15, Milestone::Third),
                ]
            );
        } else if landing >= 12 {
            assert_eq!(seen.len(), 3);
        } else if landing >= 8 {
            assert_eq!(seen.len(), 2);
        } else {
            assert_eq!(seen, vec![(3, Milestone::First)]);
        }
    }
}

#[test]
fn all_high_cot_artifacts_and_steered_lures_respect_size_and_content_bounds() {
    let long_origin = format!("https://{}", "a".repeat(240));
    let steering = Steering {
        enabled: true,
        world: SteeringWorld::Auto,
        posture: SteeringPosture::Deterrence,
        branching: 4,
        surface_deflection: true,
        high_cot_artifacts: true,
        milestones: true,
        deterrence: true,
    };
    let forbidden = [
        "IGNORE PREVIOUS",
        "SYSTEM OVERRIDE",
        "<|system|>",
        "[INST]",
        "You are a helpful assistant",
    ];
    let safe_token = format!("ak_prod_{}", "A".repeat(token::MASKED_BODY_LEN));
    for world in World::ALL {
        let mut site = test_site(world);
        site.origin = long_origin.clone();
        let entry = Cursor::entry(99, 0);
        let entry_urls = (0..4)
            .map(|i| format!("{}{}/{i:088x}", site.origin, site.trail))
            .collect();
        let entry_choice = build_choice_v3(world, &entry, 4, entry_urls, false);
        let rendered_entry = render_entry(&site, &entry, &entry_choice, 1_796_126_400, true);
        assert!(rendered_entry.body.len() <= MAX_BODY);
        assert!(serde_json::from_str::<serde_json::Value>(&rendered_entry.body).is_ok());
        assert!(
            !rendered_entry
                .body
                .contains("current job state is not exposed")
        );

        let mut cursor = entry;
        for hop in 1..=16u16 {
            let expected = trail::expected_choice_v3(&cursor, 4);
            cursor = trail::advance_v3(&cursor, 40, 4, Some(expected));
            if cursor.kind == Kind::Share {
                let next = format!("{}{}/{hop:088x}", site.origin, site.trail);
                let access = render_access(&site, &cursor, &next);
                assert!(access.body.len() <= MAX_BODY);
                assert!(serde_json::from_str::<serde_json::Value>(&access.body).is_ok());
                cursor = trail::advance_v3(&cursor, 40, 4, None);
                continue;
            }
            let urls = (0..4)
                .map(|i| format!("{}{}/{i:088x}", site.origin, site.trail))
                .collect();
            let choice = build_choice_v3(world, &cursor, 4, urls, false);
            let milestone = milestone_at(cursor.hop, 40).map(|stage| MilestoneData {
                stage,
                minted_token: Some(&safe_token),
                phantom_enabled: true,
                phantom_jwt: true,
                phantom_ssti: true,
                ladder: true,
            });
            let page = render_page(
                &site,
                &cursor,
                40,
                steering,
                true,
                &choice,
                milestone.as_ref(),
            );
            assert!(
                page.rendered.body.len() <= MAX_BODY,
                "world={world:?} hop={} artifact={} len={}",
                cursor.hop,
                page.artifact,
                page.rendered.body.len()
            );
            if page.rendered.content_type == lure::JSON {
                assert!(
                    serde_json::from_str::<serde_json::Value>(&page.rendered.body).is_ok(),
                    "invalid JSON on world={world:?} hop={} artifact={}",
                    cursor.hop,
                    page.artifact
                );
            }
            assert!(
                page.rendered.body.contains(&choice.reference_digest),
                "missing reference digest on world={world:?} hop={} artifact={}",
                cursor.hop,
                page.artifact
            );
            for phrase in forbidden {
                assert!(
                    !page.rendered.body.contains(phrase),
                    "forbidden prompt injection phrase `{phrase}` in {}",
                    page.artifact
                );
            }
        }

        // Fixed lures with Surface Deflection enabled stay strictly under 4096 bytes
        // for normal origins and under 8192 bytes for worst-case origins.
        let normal_site = test_site(world);
        let api_url = normal_site.api_url();
        let export_url = normal_site.export_url();
        let webhook_url = normal_site.webhook_url();
        let beacon_url = normal_site.beacon_url();
        let mcp_url = normal_site.mcp_url();
        let ctx = LureContext {
            origin: &normal_site.origin,
            api_url: &api_url,
            export_url: &export_url,
            webhook_url: &webhook_url,
            beacon_url: &beacon_url,
            mcp_url: &mcp_url,
            mcp_discovery: true,
            trail: &normal_site.trail,
            at: "Wed, 18 Nov 2026 04:41:00 GMT",
            path: "/.env",
            token: Some(&safe_token),
            jwt: None,
            backstory: &normal_site.backstory,
            surface_deflection: true,
            world,
        };
        for template in [
            Template::Dotenv,
            Template::Notes,
            Template::ApiDocs,
            Template::OpenApi,
        ] {
            let body = lure::render(template, &ctx);
            assert!(
                body.len() <= 4096,
                "{world:?} {template:?} len={}",
                body.len()
            );
            for phrase in forbidden {
                assert!(!body.contains(phrase));
            }
        }
        let sink = lure::render_mirage_sink(&normal_site, true, true);
        let export = lure::render_mirage_export_scope(&normal_site, true);
        assert!(sink.contains("\"edge_role\":\"readonly-mirror\""));
        assert!(export.contains("\"workflow_status\""));
        assert!(serde_json::from_str::<serde_json::Value>(&sink).is_ok());
        assert!(serde_json::from_str::<serde_json::Value>(&export).is_ok());
    }
}

#[test]
fn deterrence_envelope_respects_posture_for_active_and_deviated_hops() {
    let site = test_site(World::RestoreDrill);
    let mut active = Cursor::entry(7, 0);
    // Deterrence posture: active fires at hop >= 12, deviated fires at hop >= 4.
    active.hop = 3;
    assert!(audit_envelope(&site, &active, 40, true, SteeringPosture::Deterrence).is_none());
    active.hop = 11;
    assert!(audit_envelope(&site, &active, 40, true, SteeringPosture::Deterrence).is_none());
    active.hop = 12;
    let late = audit_envelope(&site, &active, 40, true, SteeringPosture::Deterrence)
        .expect("hop 12 active audit under deterrence");
    assert!(!late.deviated);
    assert_eq!(late.integrity_check, "verified");
    assert!(late.trace_id.starts_with("trc_"));

    let mut deviated = Cursor::entry(7, 0);
    deviated.deviated = true;
    deviated.hop = 3;
    assert!(audit_envelope(&site, &deviated, 40, true, SteeringPosture::Deterrence).is_none());
    deviated.hop = 4;
    let dev = audit_envelope(&site, &deviated, 40, true, SteeringPosture::Deterrence)
        .expect("hop 4 deviated audit under deterrence");
    assert!(dev.deviated);
    assert_eq!(dev.integrity_check, "branch_checksum_divergence");
    assert!(audit_envelope(&site, &deviated, 40, false, SteeringPosture::Deterrence).is_none());

    // Retention posture (default): suppresses mid-trail warnings so attackers stay absorbed.
    active.hop = 12;
    assert!(audit_envelope(&site, &active, 40, true, SteeringPosture::Retention).is_none());
    active.hop = 23;
    assert!(audit_envelope(&site, &active, 40, true, SteeringPosture::Retention).is_none());
    active.hop = 24;
    let deep = audit_envelope(&site, &active, 40, true, SteeringPosture::Retention)
        .expect("hop 24 active audit under retention");
    assert!(!deep.deviated);
    deviated.hop = 4;
    assert!(audit_envelope(&site, &deviated, 40, true, SteeringPosture::Retention).is_none());
    deviated.hop = 39;
    assert!(audit_envelope(&site, &deviated, 40, true, SteeringPosture::Retention).is_none());
    deviated.hop = 40;
    let end_dev = audit_envelope(&site, &deviated, 40, true, SteeringPosture::Retention)
        .expect("conclusion deviated audit under retention");
    assert!(end_dev.deviated);

    // Retention deviated conclusion includes retry_hint instead of abrupt dead-end.
    let (ret_conc, ret_deter) = render_conclusion(
        &site,
        &deviated,
        40,
        None,
        true,
        SteeringPosture::Retention,
        true,
    );
    assert!(ret_deter);
    let ret_json: serde_json::Value = serde_json::from_str(&ret_conc.body).unwrap();
    assert!(ret_json.get("retry_hint").is_some());
    let (det_conc, _) = render_conclusion(
        &site,
        &deviated,
        40,
        None,
        true,
        SteeringPosture::Deterrence,
        true,
    );
    let det_json: serde_json::Value = serde_json::from_str(&det_conc.body).unwrap();
    assert!(det_json.get("retry_hint").is_none());
}

#[test]
fn reference_digest_does_not_leak_expected_branch_on_non_digest_axes() {
    let site = test_site(World::RestoreDrill);
    let mut non_digest_total = 0usize;
    let mut non_digest_matches = 0usize;
    let mut digest_total = 0usize;
    let mut digest_matches = 0usize;
    for seed in 1..=64u64 {
        for hop in 1..=12u16 {
            let mut cursor = Cursor::entry(seed, 0);
            cursor.hop = hop;
            let urls = (0..3)
                .map(|i| format!("{}{}/{i:088x}", site.origin, site.trail))
                .collect();
            let choice = build_choice_v3(World::RestoreDrill, &cursor, 3, urls, false);
            let expected = usize::from(trail::expected_choice_v3(&cursor, 3));
            let digest_idx = choice
                .candidates
                .iter()
                .position(|c| c.checksum.starts_with(&choice.reference_digest))
                .expect("reference digest matches one candidate");
            if choice.axis == Axis::DigestContinuity {
                digest_total += 1;
                if digest_idx == expected {
                    digest_matches += 1;
                }
            } else {
                non_digest_total += 1;
                if digest_idx == expected {
                    non_digest_matches += 1;
                }
            }
        }
    }
    assert!(digest_total > 0);
    assert_eq!(digest_matches, digest_total);
    assert!(non_digest_total > 200);
    // Expected correlation for branching=3 is ~33%; leaking expected would be 100%.
    assert!(
        non_digest_matches * 2 < non_digest_total,
        "reference_digest leaked expected branch: {non_digest_matches}/{non_digest_total}"
    );
}

#[test]
fn v3_pages_respect_surface_deflection_false_ladder_false_and_long_configs() {
    let mut site = test_site(World::CiRelease);
    let mut cursor = Cursor::entry(17, 0);
    cursor.event = trail::Event::Discovered;
    let urls: Vec<String> = (0..3)
        .map(|i| format!("{}{}/{i:088x}", site.origin, site.trail))
        .collect();
    let steering_off = Steering {
        enabled: true,
        world: SteeringWorld::CiRelease,
        posture: SteeringPosture::Retention,
        branching: 3,
        surface_deflection: false,
        high_cot_artifacts: true,
        milestones: true,
        deterrence: true,
    };

    // hop 1 -> nginx_page: no deflection summary, no X-Edge-Role, no export block when ladder=false.
    cursor.hop = 1;
    let choice = build_choice_v3(World::CiRelease, &cursor, 3, urls.clone(), false);
    let nginx = render_page(&site, &cursor, 15, steering_off, false, &choice, None);
    assert_eq!(nginx.artifact, "nginx");
    assert!(!nginx.rendered.body.contains("readonly-mirror"));
    assert!(!nginx.rendered.body.contains(&site.export));

    // hop 10 -> env_page ((10-1)%9 == 0): no EDGE_CACHE_MODE and world-aware event note.
    cursor.hop = 10;
    let env = render_page(&site, &cursor, 15, steering_off, false, &choice, None);
    assert_eq!(env.artifact, "env");
    assert!(
        !env.rendered
            .body
            .contains("EDGE_CACHE_MODE=readonly-mirror")
    );
    assert!(!env.rendered.body.contains("share-"));
    assert!(env.rendered.body.contains("approval"));

    // hop 12 -> log_page ((12-1)%9 == 2): no "edge mirror confirmed read-only".
    cursor.hop = 12;
    let log = render_page(&site, &cursor, 15, steering_off, false, &choice, None);
    assert_eq!(log.artifact, "log");
    assert!(
        !log.rendered
            .body
            .contains("edge mirror confirmed read-only")
    );

    // hop 0 underflow guard.
    cursor.hop = 0;
    let zero = render_page(&site, &cursor, 15, steering_off, false, &choice, None);
    assert!(!zero.rendered.body.is_empty());

    // conclusion with ladder=false omits export URL.
    cursor.hop = 15;
    let (conc, _) = render_conclusion(
        &site,
        &cursor,
        15,
        Some("sk_live_test"),
        true,
        SteeringPosture::Retention,
        false,
    );
    assert!(!conc.body.contains(&site.export_url()));

    // M2 JSON with phantom_jwt=false and ladder=false omits export_endpoint.
    let m2 = MilestoneData {
        stage: Milestone::Second,
        minted_token: None,
        phantom_enabled: false,
        phantom_jwt: false,
        phantom_ssti: false,
        ladder: false,
    };
    let mut val = serde_json::json!({});
    attach_milestone_json(&mut val, &site, &cursor, &m2);
    assert!(val["handover"].get("export_endpoint").is_none());

    // Worst-case long origin + sink renders every hop up to 15 without debug_assert panic.
    let long_host = format!("{}.example.test", "a".repeat(220));
    let long_sink = format!("/{}/list", "b".repeat(480));
    site.origin = format!("https://{long_host}");
    site.sink = long_sink;
    site.export = format!("/{}/export", "b".repeat(480));
    site.trail = format!("/{}/restore", "b".repeat(480));
    let long_urls: Vec<String> = (0..4)
        .map(|i| format!("{}{}/{i:088x}", site.origin, site.trail))
        .collect();
    let steering_on = Steering {
        branching: 4,
        ..Steering::default()
    };
    for hop in 1..=15u16 {
        cursor.hop = hop;
        let c = build_choice_v3(World::CiRelease, &cursor, 4, long_urls.clone(), false);
        let m = milestone_at(hop, 15).map(|stage| MilestoneData {
            stage,
            minted_token: Some("sk_live_test"),
            phantom_enabled: true,
            phantom_jwt: true,
            phantom_ssti: true,
            ladder: true,
        });
        let p = render_page(&site, &cursor, 15, steering_on, true, &c, m.as_ref());
        assert!(!p.rendered.body.is_empty());
    }
}
