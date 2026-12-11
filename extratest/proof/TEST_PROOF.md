# Test proof: every test case, run one by one

This file is **generated** by `python extratest/run_tests_with_proof.py`. Do not edit it by hand:
run the script again and it is rewritten. The full console output of each suite is in `proof/raw/`.

## Environment

| Item | Value |
| --- | --- |
| date_utc | 2026-12-02 07:16:27 UTC |
| git_commit | 6e3246b |
| os | Linux 6.18.44-fc-v1098 |
| machine | x86_64 |
| python | 3.13.18 |
| cryptography | 50.0.1 |
| scikit_learn | 1.9.1 |
| numpy | 2.5.3 |
| pytest | 9.1.1 |
| node | v22.23.5 |
| node_path_env | set |

## Summary

| Suite | Responsible | Test cases | Passed | Failed | Time | Result |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| Post-quantum crypto, S3 storage, release service, API | Aditya Renushe | 121 | 121 | 0 | 12.4 s | **PASS** |
| AI threat detection | Aditya Renushe | 31 | 31 | 0 | 26.5 s | **PASS** |
| Access control and dashboard | Aditya Renushe | 35 | 35 | 0 | 10.2 s | **PASS** |
| Chain gateway (unit) | Aditya Renushe, Harsh Kapile | 12 | 12 | 0 | 0.4 s | **PASS** |
| ChronoSeal crypto library | Aditya Renushe, Harsh Kapile | 7 | 7 | 0 | 0.7 s | **PASS** |
| extra/ algorithm files (this folder's own tests) | Aditya Renushe | 81 | 81 | 0 | 3.5 s | **PASS** |
| **Total** | | **287** | **287** | **0** | | **ALL PASS** |
| Smart contracts + gateway on a Hardhat chain | Aditya Renushe, Harsh Kapile | 27 | - | - | - | NOT RUN here (see note) |

> **Note:** the Hardhat suite needs `npm install` (it downloads Hardhat and the Solidity compiler). It was not available on the machine that generated this file. Run it with `python extratest/run_tests_with_proof.py --hardhat` after `./start.sh --real-chain` has installed the packages once, and this table will include its 27 tests (19 contract + 8 gateway).

## Post-quantum crypto, S3 storage, release service, API (Aditya Renushe)

Command: `python -m pytest tests -v -p no:cacheprovider --junitxml=./extratest/proof/raw/core_crypto.xml` - exit code 0 - raw output: [`raw/core_crypto.txt`](raw/core_crypto.txt)

| # | File | Group | Test case | Result | Time (s) |
| ---: | --- | --- | --- | --- | ---: |
| 1 | test_adapters | AuditChain | test_chain_continues_after_restart | ✅ PASS | 0.018 |
| 2 | test_adapters | AuditChain | test_delete_detected | ✅ PASS | 0.006 |
| 3 | test_adapters | AuditChain | test_edit_detected | ✅ PASS | 0.007 |
| 4 | test_adapters | AuditChain | test_no_none_values_written | ✅ PASS | 0.007 |
| 5 | test_adapters | AuditChain | test_recomputed_hash_still_needs_signature | ✅ PASS | 0.008 |
| 6 | test_adapters | AuditChain | test_reorder_detected | ✅ PASS | 0.006 |
| 7 | test_adapters | AuditChain | test_valid_chain | ✅ PASS | 0.006 |
| 8 | test_adapters | AuditChain | test_wrong_key | ✅ PASS | 0.006 |
| 9 | test_adapters | S3Adapter | test_demo_overwrite_is_an_unconditional_encrypted_put | ✅ PASS | 0.000 |
| 10 | test_adapters | S3Adapter | test_describe_reads_encryption_back_from_s3 | ✅ PASS | 0.000 |
| 11 | test_adapters | S3Adapter | test_full_pipeline_on_fake_s3 | ✅ PASS | 0.098 |
| 12 | test_adapters | S3Adapter | test_illegal_keys_rejected | ✅ PASS | 0.000 |
| 13 | test_adapters | S3Adapter | test_missing_and_outage | ✅ PASS | 0.000 |
| 14 | test_adapters | S3Adapter | test_put_get_versions | ✅ PASS | 0.000 |
| 15 | test_adapters | S3Adapter | test_sse_s3_when_no_kms_key | ✅ PASS | 0.000 |
| 16 | test_adapters | S3Adapter | test_write_once_and_sse_kms_headers | ✅ PASS | 0.000 |
| 17 | test_adapters | GatewayClient | test_gateway_down | ✅ PASS | 0.025 |
| 18 | test_adapters | GatewayClient | test_info_and_demo_custodians | ✅ PASS | 0.004 |
| 19 | test_adapters | GatewayClient | test_seal_status_anchor_round_trip | ✅ PASS | 0.506 |
| 20 | test_api | Routes | test_admin_cannot_release_403 | ✅ PASS | 0.098 |
| 21 | test_api | Routes | test_bad_token_401 | ✅ PASS | 0.090 |
| 22 | test_api | Routes | test_bad_version_param_400 | ✅ PASS | 0.092 |
| 23 | test_api | Routes | test_events_route_role_restricted | ✅ PASS | 0.091 |
| 24 | test_api | Routes | test_health_needs_no_token | ✅ PASS | 0.080 |
| 25 | test_api | Routes | test_manifest_route_has_no_secrets | ✅ PASS | 0.084 |
| 26 | test_api | Routes | test_missing_file_400 | ✅ PASS | 0.077 |
| 27 | test_api | Routes | test_new_version_route | ✅ PASS | 0.090 |
| 28 | test_api | Routes | test_no_token_401 | ✅ PASS | 0.091 |
| 29 | test_api | Routes | test_not_pdf_415 | ✅ PASS | 0.080 |
| 30 | test_api | Routes | test_release_early_423_then_200 | ✅ PASS | 0.088 |
| 31 | test_api | Routes | test_status_before_and_after_release_time | ✅ PASS | 0.117 |
| 32 | test_api | Routes | test_student_cannot_upload_403 | ✅ PASS | 0.095 |
| 33 | test_api | Routes | test_tampered_ciphertext_shows_in_status_and_blocks_release | ✅ PASS | 0.084 |
| 34 | test_api | Routes | test_tampered_manifest_shows_signature_invalid | ✅ PASS | 0.099 |
| 35 | test_api | Routes | test_too_large_413 | ✅ PASS | 0.122 |
| 36 | test_api | Routes | test_unknown_paper_404 | ✅ PASS | 0.074 |
| 37 | test_api | Routes | test_unknown_route_404_json | ✅ PASS | 0.100 |
| 38 | test_api | Routes | test_upload_201_and_response_shape | ✅ PASS | 0.095 |
| 39 | test_api | EventsAndChain | test_anchor_record_matches_stored_ciphertext | ✅ PASS | 0.081 |
| 40 | test_api | EventsAndChain | test_chain_unavailable_upload_still_sealed_then_retry_anchor | ✅ PASS | 0.088 |
| 41 | test_api | EventsAndChain | test_error_bodies_never_contain_internal_details | ✅ PASS | 0.067 |
| 42 | test_api | EventsAndChain | test_every_request_emits_one_event_with_safe_fields_only | ✅ PASS | 0.078 |
| 43 | test_api | ChainAuthorization | test_chain_down_at_release_fails_closed | ✅ PASS | 0.084 |
| 44 | test_api | ChainAuthorization | test_chain_record_mismatch | ✅ PASS | 0.088 |
| 45 | test_api | ChainAuthorization | test_custodians_cannot_approve_early | ✅ PASS | 0.083 |
| 46 | test_api | ChainAuthorization | test_demo_route_absent_without_demo_mode | ✅ PASS | 0.084 |
| 47 | test_api | ChainAuthorization | test_frozen_paper_cannot_be_released_and_key_untouched | ✅ PASS | 0.098 |
| 48 | test_api | ChainAuthorization | test_reschedule_later_on_chain_is_respected | ✅ PASS | 0.089 |
| 49 | test_api | ChainAuthorization | test_revoked_and_compromised_block_release | ✅ PASS | 0.136 |
| 50 | test_api | ChainAuthorization | test_two_approvals_are_not_enough | ✅ PASS | 0.099 |
| 51 | test_api | ChainAuthorization | test_unregistered_paper_cannot_be_released | ✅ PASS | 0.099 |
| 52 | test_api | DemoMode | test_demo_approve_before_release_time_is_refused | ✅ PASS | 0.108 |
| 53 | test_api | DemoMode | test_demo_approve_needs_login_and_is_audited | ✅ PASS | 0.129 |
| 54 | test_api | DemoMode | test_demo_status_needs_login | ✅ PASS | 0.091 |
| 55 | test_api | DemoMode | test_new_custodians_route_and_votes_listed | ✅ PASS | 0.123 |
| 56 | test_api | DemoMode | test_tampered_paper_still_shows_its_signed_details | ✅ PASS | 0.098 |
| 57 | test_api | DemoMode | test_tampering_demo_is_admin_only_and_blocks_release | ✅ PASS | 0.121 |
| 58 | test_api | Inspect | test_checks_follow_the_release_rules | ✅ PASS | 0.091 |
| 59 | test_api | Inspect | test_ciphertext_download_admin_auditor_only | ✅ PASS | 0.126 |
| 60 | test_api | Inspect | test_inspect_never_reveals_plaintext_and_is_audited | ✅ PASS | 0.094 |
| 61 | test_api | Inspect | test_roles_and_bad_ids | ✅ PASS | 0.091 |
| 62 | test_api | Inspect | test_tampering_shows_as_a_failed_integrity_check | ✅ PASS | 0.089 |
| 63 | test_api | AuditAnchoring | test_anchor_events_contiguous_batches | ✅ PASS | 0.098 |
| 64 | test_api | AuditAnchoring | test_only_admin_can_anchor | ✅ PASS | 0.084 |
| 65 | test_api | AuditAnchoring | test_verify_events_detects_tampering | ✅ PASS | 0.089 |
| 66 | test_attacks_extra | InsiderAttacks | test_aad_text_inconsistent_with_fields | ✅ PASS | 0.079 |
| 67 | test_attacks_extra | InsiderAttacks | test_ciphertext_moved_from_another_paper | ✅ PASS | 0.082 |
| 68 | test_attacks_extra | InsiderAttacks | test_ciphertext_tag_changed_and_digest_resigned | ✅ PASS | 0.081 |
| 69 | test_attacks_extra | InsiderAttacks | test_manifest_copied_to_another_version_slot | ✅ PASS | 0.092 |
| 70 | test_attacks_extra | InsiderAttacks | test_nonce_changed_and_resigned | ✅ PASS | 0.082 |
| 71 | test_attacks_extra | InsiderAttacks | test_release_time_moved_earlier_and_resigned | ✅ PASS | 0.076 |
| 72 | test_attacks_extra | InsiderAttacks | test_salt_changed_and_resigned | ✅ PASS | 0.080 |
| 73 | test_attacks_extra | TrustAndKeys | test_kem_and_signing_keys_are_different_key_types | ✅ PASS | 0.074 |
| 74 | test_attacks_extra | TrustAndKeys | test_lost_passphrase_means_no_release | ✅ PASS | 0.153 |
| 75 | test_attacks_extra | TrustAndKeys | test_verifier_trusts_a_different_authority | ✅ PASS | 0.149 |
| 76 | test_attacks_extra | Randomness | test_nonce_salt_and_kem_ciphertext_never_repeat | ✅ PASS | 0.141 |
| 77 | test_attacks_extra | CommandLine | test_cli_full_story | ✅ PASS | 1.752 |
| 78 | test_attacks_extra | CommandLine | test_cli_missing_input_file | ✅ PASS | 0.374 |
| 79 | test_pipeline | HappyPath | test_fresh_randomness_each_seal | ✅ PASS | 0.079 |
| 80 | test_pipeline | HappyPath | test_keys_persist_across_restart | ✅ PASS | 0.147 |
| 81 | test_pipeline | HappyPath | test_plaintext_never_stored | ✅ PASS | 0.079 |
| 82 | test_pipeline | HappyPath | test_release_exactly_at_release_time_allowed | ✅ PASS | 0.080 |
| 83 | test_pipeline | HappyPath | test_round_trip | ✅ PASS | 0.074 |
| 84 | test_pipeline | HappyPath | test_stored_digest_matches_ciphertext_bytes | ✅ PASS | 0.077 |
| 85 | test_pipeline | HappyPath | test_verify_without_decryption_key | ✅ PASS | 0.088 |
| 86 | test_pipeline | HappyPath | test_versioning | ✅ PASS | 0.102 |
| 87 | test_pipeline | AccessControl | test_release_before_time_never_touches_private_key | ✅ PASS | 0.087 |
| 88 | test_pipeline | AccessControl | test_wrong_passphrase | ✅ PASS | 0.173 |
| 89 | test_pipeline | AccessControl | test_wrong_recipient_key | ✅ PASS | 0.163 |
| 90 | test_pipeline | AccessControl | test_wrong_role_cannot_release | ✅ PASS | 0.096 |
| 91 | test_pipeline | AccessControl | test_wrong_role_cannot_seal | ✅ PASS | 0.078 |
| 92 | test_pipeline | Tampering | test_attacker_resigns_but_keeps_trusted_key_id | ✅ PASS | 0.087 |
| 93 | test_pipeline | Tampering | test_attacker_resigns_with_own_key | ✅ PASS | 0.084 |
| 94 | test_pipeline | Tampering | test_bad_kem_ciphertext_even_if_validly_signed | ✅ PASS | 0.080 |
| 95 | test_pipeline | Tampering | test_ciphertext_changed | ✅ PASS | 0.100 |
| 96 | test_pipeline | Tampering | test_file_swapped_and_digest_updated | ✅ PASS | 0.078 |
| 97 | test_pipeline | Tampering | test_release_time_moved_earlier | ✅ PASS | 0.075 |
| 98 | test_pipeline | Tampering | test_signature_bytes_flipped | ✅ PASS | 0.075 |
| 99 | test_pipeline | MalformedData | test_ciphertext_missing | ✅ PASS | 0.080 |
| 100 | test_pipeline | MalformedData | test_manifest_not_json | ✅ PASS | 0.079 |
| 101 | test_pipeline | MalformedData | test_missing_manifest_field | ✅ PASS | 0.077 |
| 102 | test_pipeline | MalformedData | test_path_traversal_id_rejected | ✅ PASS | 0.073 |
| 103 | test_pipeline | MalformedData | test_unknown_paper | ✅ PASS | 0.077 |
| 104 | test_pipeline | MalformedData | test_unsupported_algorithm_label | ✅ PASS | 0.103 |
| 105 | test_pipeline | MalformedData | test_unsupported_schema_version | ✅ PASS | 0.080 |
| 106 | test_pipeline | UploadValidation | test_bad_exam_id | ✅ PASS | 0.072 |
| 107 | test_pipeline | UploadValidation | test_bad_time_format | ✅ PASS | 0.073 |
| 108 | test_pipeline | UploadValidation | test_empty_file | ✅ PASS | 0.075 |
| 109 | test_pipeline | UploadValidation | test_new_version_of_unknown_paper | ✅ PASS | 0.079 |
| 110 | test_pipeline | UploadValidation | test_not_a_pdf | ✅ PASS | 0.078 |
| 111 | test_pipeline | UploadValidation | test_release_time_in_past | ✅ PASS | 0.075 |
| 112 | test_pipeline | UploadValidation | test_too_large | ✅ PASS | 0.081 |
| 113 | test_pipeline | KeysAndStorage | test_init_keys_refuses_overwrite | ✅ PASS | 0.081 |
| 114 | test_pipeline | KeysAndStorage | test_legacy_key_folder_still_loads | ✅ PASS | 0.085 |
| 115 | test_pipeline | KeysAndStorage | test_missing_keys | ✅ PASS | 0.084 |
| 116 | test_pipeline | KeysAndStorage | test_passphrase_is_scrypt_stretched | ✅ PASS | 0.073 |
| 117 | test_pipeline | KeysAndStorage | test_private_keys_are_encrypted_on_disk | ✅ PASS | 0.073 |
| 118 | test_pipeline | KeysAndStorage | test_short_passphrase_rejected | ✅ PASS | 0.076 |
| 119 | test_pipeline | KeysAndStorage | test_storage_is_write_once | ✅ PASS | 0.080 |
| 120 | test_pipeline | CanonicalForm | test_key_order_does_not_change_signed_bytes | ✅ PASS | 0.000 |
| 121 | test_pipeline | CanonicalForm | test_non_ascii_and_float_rejected | ✅ PASS | 0.000 |

## AI threat detection (Aditya Renushe)

Command: `python -m pytest tests -v -p no:cacheprovider --junitxml=./extratest/proof/raw/ai_detection.xml` - exit code 0 - raw output: [`raw/ai_detection.txt`](raw/ai_detection.txt)

| # | File | Group | Test case | Result | Time (s) |
| ---: | --- | --- | --- | --- | ---: |
| 1 | test_threatdetect | SyntheticData | test_deterministic_and_labelled | ✅ PASS | 0.019 |
| 2 | test_threatdetect | Features | test_actors_are_separate_and_ist_hours | ✅ PASS | 0.001 |
| 3 | test_threatdetect | Features | test_login_failures_count_as_auth_failures | ✅ PASS | 0.000 |
| 4 | test_threatdetect | Features | test_no_look_ahead | ✅ PASS | 0.000 |
| 5 | test_threatdetect | Features | test_windows_and_counts | ✅ PASS | 0.000 |
| 6 | test_threatdetect | Rules | test_benign_scores_zero | ✅ PASS | 0.000 |
| 7 | test_threatdetect | Rules | test_each_rule_fires | ✅ PASS | 0.000 |
| 8 | test_threatdetect | Rules | test_score_combines_and_caps | ✅ PASS | 0.000 |
| 9 | test_threatdetect | Model | test_anomaly_range_and_attack_ranking | ✅ PASS | 0.704 |
| 10 | test_threatdetect | Model | test_explanation_adds_up_exactly | ✅ PASS | 1.237 |
| 11 | test_threatdetect | Model | test_save_load_roundtrip_and_feature_guard | ✅ PASS | 0.186 |
| 12 | test_threatdetect | Scoring | test_alert_has_link_to_audit_event | ✅ PASS | 0.001 |
| 13 | test_threatdetect | Scoring | test_auto_refresh_and_demo_actions_are_not_scored | ✅ PASS | 0.000 |
| 14 | test_threatdetect | Scoring | test_benign_event_no_alert | ✅ PASS | 0.000 |
| 15 | test_threatdetect | Scoring | test_different_attack_opens_a_new_alert | ✅ PASS | 0.001 |
| 16 | test_threatdetect | Scoring | test_escalation_upgrades_the_open_alert | ✅ PASS | 0.002 |
| 17 | test_threatdetect | Scoring | test_every_alert_explains_itself | ✅ PASS | 20.809 |
| 18 | test_threatdetect | Scoring | test_isolation_forest_alone_never_restricts | ✅ PASS | 0.001 |
| 19 | test_threatdetect | Scoring | test_ordinary_night_logins_are_not_alerts | ✅ PASS | 0.072 |
| 20 | test_threatdetect | Scoring | test_rf_can_raise_high | ✅ PASS | 0.001 |
| 21 | test_threatdetect | Scoring | test_suppression_folds_repeats_and_persists | ✅ PASS | 0.004 |
| 22 | test_threatdetect | Store | test_invalid_updates_rejected | ✅ PASS | 0.001 |
| 23 | test_threatdetect | Store | test_updates_merge_with_history | ✅ PASS | 0.001 |
| 24 | test_threatdetect | ChainFlag | test_payload_and_gateway_call | ✅ PASS | 0.019 |
| 25 | test_threatdetect | ChainFlag | test_salt_created_once | ✅ PASS | 0.002 |
| 26 | test_threatdetect | ChainFlag | test_subject_hash_is_salted_pseudonym | ✅ PASS | 0.001 |
| 27 | test_threatdetect | WatcherOnRealExamcryptoLog | test_chain_compatible_and_alerts_flagged | ✅ PASS | 0.027 |
| 28 | test_threatdetect | WatcherOnRealExamcryptoLog | test_half_written_last_line_is_skipped_not_crashed | ✅ PASS | 0.002 |
| 29 | test_threatdetect | WatcherOnRealExamcryptoLog | test_medium_alerts_are_not_written_on_chain | ✅ PASS | 0.007 |
| 30 | test_threatdetect | WatcherOnRealExamcryptoLog | test_tampered_log_raises_single_system_alert_and_stops | ✅ PASS | 0.004 |
| 31 | test_threatdetect | Evaluation | test_report_shape_and_complementarity | ✅ PASS | 1.612 |

## Access control and dashboard (Aditya Renushe)

Command: `python -m pytest tests -v -p no:cacheprovider --junitxml=./extratest/proof/raw/control_center.xml` - exit code 0 - raw output: [`raw/control_center.txt`](raw/control_center.txt)

| # | File | Group | Test case | Result | Time (s) |
| ---: | --- | --- | --- | --- | ---: |
| 1 | test_controlcenter | Passwords | test_hash_verify_and_salt | ✅ PASS | 0.175 |
| 2 | test_controlcenter | Passwords | test_policy | ✅ PASS | 0.001 |
| 3 | test_controlcenter | Totp | test_rfc4226_vectors | ✅ PASS | 0.001 |
| 4 | test_controlcenter | Totp | test_rfc6238_vectors | ✅ PASS | 0.000 |
| 5 | test_controlcenter | Totp | test_verify_window_and_replay | ✅ PASS | 0.001 |
| 6 | test_controlcenter | Stores | test_lockout_after_five_failures_then_expires | ✅ PASS | 0.050 |
| 7 | test_controlcenter | Stores | test_restrictions_expire_and_lift | ✅ PASS | 0.001 |
| 8 | test_controlcenter | Stores | test_sessions_idle_absolute_revoke_and_hashed | ✅ PASS | 0.001 |
| 9 | test_controlcenter | Stores | test_users_persist_and_validate | ✅ PASS | 0.052 |
| 10 | test_controlcenter | Server | test_admin_creates_user | ✅ PASS | 0.456 |
| 11 | test_controlcenter | Server | test_anonymous_actor_cannot_be_restricted | ✅ PASS | 0.296 |
| 12 | test_controlcenter | Server | test_architecture_page_facts_for_every_role | ✅ PASS | 0.365 |
| 13 | test_controlcenter | Server | test_auditor_is_read_only | ✅ PASS | 0.367 |
| 14 | test_controlcenter | Server | test_auto_refresh_is_audited_but_marked | ✅ PASS | 0.339 |
| 15 | test_controlcenter | Server | test_dashboard_served_with_security_headers | ✅ PASS | 0.287 |
| 16 | test_controlcenter | Server | test_demo_quick_login_only_in_demo_mode | ✅ PASS | 0.277 |
| 17 | test_controlcenter | Server | test_dev_tokens_are_not_accepted | ✅ PASS | 0.252 |
| 18 | test_controlcenter | Server | test_every_action_is_in_the_signed_audit_chain | ✅ PASS | 0.336 |
| 19 | test_controlcenter | Server | test_failed_logins_become_an_alert | ✅ PASS | 0.605 |
| 20 | test_controlcenter | Server | test_lockout | ✅ PASS | 0.472 |
| 21 | test_controlcenter | Server | test_login_success_and_me | ✅ PASS | 0.295 |
| 22 | test_controlcenter | Server | test_logout_and_bad_tokens | ✅ PASS | 0.340 |
| 23 | test_controlcenter | Server | test_mfa_flow_and_replay | ✅ PASS | 0.406 |
| 24 | test_controlcenter | Server | test_only_admin_reviews | ✅ PASS | 0.357 |
| 25 | test_controlcenter | Server | test_overview_and_health | ✅ PASS | 0.422 |
| 26 | test_controlcenter | Server | test_paper_flow_with_real_accounts | ✅ PASS | 0.515 |
| 27 | test_controlcenter | Server | test_paper_roles_cannot_use_admin_pages | ✅ PASS | 0.322 |
| 28 | test_controlcenter | Server | test_restrict_blocks_everything_then_lift | ✅ PASS | 0.400 |
| 29 | test_controlcenter | Server | test_restriction_expires | ✅ PASS | 0.353 |
| 30 | test_controlcenter | Server | test_restriction_guards | ✅ PASS | 0.283 |
| 31 | test_controlcenter | Server | test_restriction_recorded_elsewhere_still_blocks_open_session | ✅ PASS | 0.290 |
| 32 | test_controlcenter | Server | test_session_expires_after_idle | ✅ PASS | 0.328 |
| 33 | test_controlcenter | Server | test_watcher_alert_reviewed_and_actor_restricted | ✅ PASS | 0.374 |
| 34 | test_controlcenter | Server | test_watcher_thread_runs_in_background | ✅ PASS | 0.244 |
| 35 | test_controlcenter | Server | test_wrong_password_and_unknown_user_look_identical | ✅ PASS | 0.407 |

## Chain gateway (unit) (Aditya Renushe, Harsh Kapile)

Command: `/opt/node22/bin/node --test --test-reporter=tap gateway/test/core.test.js` - exit code 0 - raw output: [`raw/blockchain_gateway.txt`](raw/blockchain_gateway.txt)

| # | File | Group | Test case | Result | Time (s) |
| ---: | --- | --- | --- | --- | ---: |
| 1 | core.test | - | ids match ethers.id() / keccak256(utf8) convention | ✅ PASS | 0.004 |
| 2 | core.test | - | single-variant manifest root equals the variant leaf and verifies with an empty proof | ✅ PASS | 0.004 |
| 3 | core.test | - | seal maps the record onto SealParams exactly | ✅ PASS | 0.006 |
| 4 | core.test | - | seal input validation | ✅ PASS | 0.002 |
| 5 | core.test | - | duplicate seal -> 409 PaperExists; past release time -> 400 BadParam | ✅ PASS | 0.007 |
| 6 | core.test | - | status: unknown 404, SEALED -> RELEASED only after time and 3 custodians | ✅ PASS | 0.005 |
| 7 | core.test | - | frozen status is reported | ✅ PASS | 0.003 |
| 8 | core.test | - | audit anchoring: contiguous batches, inclusion proofs, gap rejected | ✅ PASS | 0.006 |
| 9 | core.test | - | risk flag: validated, recorded, indexed | ✅ PASS | 0.001 |
| 10 | core.test | - | unknown route 404, contract failure never leaks internals | ✅ PASS | 0.002 |
| 11 | core.test | - | HTTP layer: JSON in/out, invalid JSON -> 400 | ✅ PASS | 0.079 |
| 12 | core.test | - | dev custodians (local chain demo): refused before time, 3 votes release after time; off by default | ✅ PASS | 0.004 |

## ChronoSeal crypto library (Aditya Renushe, Harsh Kapile)

Command: `/opt/node22/bin/node --test --test-reporter=tap test/crypto.test.js` - exit code 0 - raw output: [`raw/blockchain_chronoseal.txt`](raw/blockchain_chronoseal.txt)

| # | File | Group | Test case | Result | Time (s) |
| ---: | --- | --- | --- | --- | ---: |
| 1 | crypto.test | - | AES-256-GCM round trip, AAD binding and tamper detection | ✅ PASS | 0.013 |
| 2 | crypto.test | - | Shamir: any k of n reconstruct, k-1 do not | ✅ PASS | 0.001 |
| 3 | crypto.test | - | Shamir: blinded extension gives a new custodian a valid share without reconstructing | ✅ PASS | 0.000 |
| 4 | crypto.test | - | Shamir: proactive refresh keeps the secret but kills old shares | ✅ PASS | 0.001 |
| 5 | crypto.test | - | Merkle: proofs verify, wrong leaf fails, odd sizes ok | ✅ PASS | 0.052 |
| 6 | crypto.test | - | AuditChain: verifies; detects edit, deletion, reorder, wrong key | ✅ PASS | 0.012 |
| 7 | crypto.test | - | ChronoSeal end to end: seal -> custodian re-encrypt -> centre open | ✅ PASS | 0.536 |

## extra/ algorithm files (this folder's own tests) (Team)

Command: `python -m pytest test_extra_algorithms.py -v -p no:cacheprovider --junitxml=./extratest/proof/raw/extra.xml` - exit code 0 - raw output: [`raw/extra.txt`](raw/extra.txt)

| # | File | Group | Test case | Result | Time (s) |
| ---: | --- | --- | --- | --- | ---: |
| 1 | test_extra_algorithms | TestMLKEM | test_sizes_match_fips_203 | ✅ PASS | 0.006 |
| 2 | test_extra_algorithms | TestMLKEM | test_right_key_recovers_secret_wrong_key_does_not | ✅ PASS | 0.001 |
| 3 | test_extra_algorithms | TestMLKEM | test_demo_runs | ✅ PASS | 0.004 |
| 4 | test_extra_algorithms | TestHKDF | test_hand_written_equals_library | ✅ PASS | 0.001 |
| 5 | test_extra_algorithms | TestHKDF | test_rfc5869_test_case_1 | ✅ PASS | 0.000 |
| 6 | test_extra_algorithms | TestHKDF | test_different_paper_version_gives_different_key | ✅ PASS | 0.000 |
| 7 | test_extra_algorithms | TestAESGCM | test_round_trip_and_tag_size | ✅ PASS | 0.000 |
| 8 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[0] | ✅ PASS | 0.000 |
| 9 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[13] | ✅ PASS | 0.000 |
| 10 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[26] | ✅ PASS | 0.000 |
| 11 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[39] | ✅ PASS | 0.000 |
| 12 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[52] | ✅ PASS | 0.000 |
| 13 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[65] | ✅ PASS | 0.000 |
| 14 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[78] | ✅ PASS | 0.004 |
| 15 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[91] | ✅ PASS | 0.000 |
| 16 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[104] | ✅ PASS | 0.000 |
| 17 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[117] | ✅ PASS | 0.000 |
| 18 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[130] | ✅ PASS | 0.000 |
| 19 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[143] | ✅ PASS | 0.000 |
| 20 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[156] | ✅ PASS | 0.000 |
| 21 | test_extra_algorithms | TestAESGCM | test_changed_aad_is_refused | ✅ PASS | 0.000 |
| 22 | test_extra_algorithms | TestAESGCM | test_demo_runs | ✅ PASS | 0.000 |
| 23 | test_extra_algorithms | TestSHA3 | test_fips_202_empty_string_vector | ✅ PASS | 0.000 |
| 24 | test_extra_algorithms | TestSHA3 | test_avalanche_about_half_the_bits | ✅ PASS | 0.002 |
| 25 | test_extra_algorithms | TestMLDSA | test_signature_size_fips_204 | ✅ PASS | 0.002 |
| 26 | test_extra_algorithms | TestMLDSA | test_edit_wrong_key_and_wrong_context_refused | ✅ PASS | 0.002 |
| 27 | test_extra_algorithms | TestMLDSA | test_demo_runs | ✅ PASS | 0.003 |
| 28 | test_extra_algorithms | TestScryptKeyFile | test_same_salt_same_key_different_salt_different_key | ✅ PASS | 0.265 |
| 29 | test_extra_algorithms | TestHybridPipeline | test_all_checks_pass_returns_paper | ✅ PASS | 0.002 |
| 30 | test_extra_algorithms | TestHybridPipeline | test_each_attack_stopped_at_expected_check[early-check 4] | ✅ PASS | 0.001 |
| 31 | test_extra_algorithms | TestHybridPipeline | test_each_attack_stopped_at_expected_check[chain_sealed-check 5] | ✅ PASS | 0.001 |
| 32 | test_extra_algorithms | TestHybridPipeline | test_each_attack_stopped_at_expected_check[two_approvals-check 6] | ✅ PASS | 0.001 |
| 33 | test_extra_algorithms | TestHybridPipeline | test_each_attack_stopped_at_expected_check[swap_file-check 3] | ✅ PASS | 0.001 |
| 34 | test_extra_algorithms | TestHybridPipeline | test_each_attack_stopped_at_expected_check[edit_time-check 2] | ✅ PASS | 0.001 |
| 35 | test_extra_algorithms | TestHybridPipeline | test_each_attack_stopped_at_expected_check[own_signer-check 1] | ✅ PASS | 0.001 |
| 36 | test_extra_algorithms | TestInsider | test_real_key_is_not_enough | ✅ PASS | 0.003 |
| 37 | test_extra_algorithms | TestAuditChain | test_edit_delete_and_rebuild_all_detected | ✅ PASS | 0.005 |
| 38 | test_extra_algorithms | TestPasswords | test_hash_verify_and_salt | ✅ PASS | 0.113 |
| 39 | test_extra_algorithms | TestPasswords | test_policy[short1-False] | ✅ PASS | 0.001 |
| 40 | test_extra_algorithms | TestPasswords | test_policy[password123-False] | ✅ PASS | 0.001 |
| 41 | test_extra_algorithms | TestPasswords | test_policy[aaaaaaaaaaaa-False] | ✅ PASS | 0.000 |
| 42 | test_extra_algorithms | TestPasswords | test_policy[ayu-secret-ayu-False] | ✅ PASS | 0.000 |
| 43 | test_extra_algorithms | TestPasswords | test_policy[Officer@2026-True] | ✅ PASS | 0.000 |
| 44 | test_extra_algorithms | TestTOTP | test_rfc6238_sha1_vectors_6_digits | ✅ PASS | 0.001 |
| 45 | test_extra_algorithms | TestTOTP | test_replay_and_window | ✅ PASS | 0.000 |
| 46 | test_extra_algorithms | TestSessions | test_timeouts_logout_and_roles | ✅ PASS | 0.000 |
| 47 | test_extra_algorithms | TestLockout | test_fifth_failure_locks_even_correct_password | ✅ PASS | 0.001 |
| 48 | test_extra_algorithms | TestMerkle | test_keccak_vectors | ✅ PASS | 0.002 |
| 49 | test_extra_algorithms | TestMerkle | test_every_leaf_proves_and_edits_fail[1] | ✅ PASS | 0.001 |
| 50 | test_extra_algorithms | TestMerkle | test_every_leaf_proves_and_edits_fail[2] | ✅ PASS | 0.003 |
| 51 | test_extra_algorithms | TestMerkle | test_every_leaf_proves_and_edits_fail[3] | ✅ PASS | 0.006 |
| 52 | test_extra_algorithms | TestMerkle | test_every_leaf_proves_and_edits_fail[5] | ✅ PASS | 0.013 |
| 53 | test_extra_algorithms | TestMerkle | test_every_leaf_proves_and_edits_fail[8] | ✅ PASS | 0.036 |
| 54 | test_extra_algorithms | TestMerkle | test_every_leaf_proves_and_edits_fail[13] | ✅ PASS | 0.067 |
| 55 | test_extra_algorithms | TestShamir | test_any_3_of_5_rebuild_2_do_not | ✅ PASS | 0.001 |
| 56 | test_extra_algorithms | TestContractModel | test_reverts_and_release | ✅ PASS | 0.001 |
| 57 | test_extra_algorithms | TestContractModel | test_proposals | ✅ PASS | 0.001 |
| 58 | test_extra_algorithms | TestAI | test_features_count_and_window | ✅ PASS | 0.001 |
| 59 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case0-0-None] | ✅ PASS | 0.002 |
| 60 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case1-0-None] | ✅ PASS | 0.001 |
| 61 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case2-40-REPEATED_DENIALS] | ✅ PASS | 0.001 |
| 62 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case3-80-EARLY_RELEASE_PROBING] | ✅ PASS | 0.001 |
| 63 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case4-80-INTEGRITY_FAILURE] | ✅ PASS | 0.001 |
| 64 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case5-75-AUTH_FAILURE_BURST] | ✅ PASS | 0.001 |
| 65 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case6-70-ROLE_PROBING] | ✅ PASS | 0.001 |
| 66 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case7-70-BLOCKED_PAPER_ACCESS] | ✅ PASS | 0.001 |
| 67 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case8-65-OFF_HOURS_BULK_ACCESS] | ✅ PASS | 0.001 |
| 68 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case9-45-HIGH_REQUEST_RATE] | ✅ PASS | 0.001 |
| 69 | test_extra_algorithms | TestAI | test_rules_match_the_real_project | ✅ PASS | 0.002 |
| 70 | test_extra_algorithms | TestAI | test_isolation_forest_capped_at_medium | ✅ PASS | 1.385 |
| 71 | test_extra_algorithms | TestAI | test_random_forest_fairness_and_exact_explanation | ✅ PASS | 0.814 |
| 72 | test_extra_algorithms | TestAI | test_fusion_grouping_escalation | ✅ PASS | 0.001 |
| 73 | test_extra_algorithms | TestAI | test_risk_flag_privacy | ✅ PASS | 0.001 |
| 74 | test_extra_algorithms | test_extra_algorithms | test_each_rule_file_quiet_on_normal_fires_on_attack[rule_1_integrity_failure.py-INTEGRITY_FAILURE-80] | ✅ PASS | 0.001 |
| 75 | test_extra_algorithms | test_extra_algorithms | test_each_rule_file_quiet_on_normal_fires_on_attack[rule_2_auth_failure_burst.py-AUTH_FAILURE_BURST-75] | ✅ PASS | 0.001 |
| 76 | test_extra_algorithms | test_extra_algorithms | test_each_rule_file_quiet_on_normal_fires_on_attack[rule_3_early_release_probing.py-EARLY_RELEASE_PROBING-75] | ✅ PASS | 0.001 |
| 77 | test_extra_algorithms | test_extra_algorithms | test_each_rule_file_quiet_on_normal_fires_on_attack[rule_4_blocked_paper_access.py-BLOCKED_PAPER_ACCESS-70] | ✅ PASS | 0.001 |
| 78 | test_extra_algorithms | test_extra_algorithms | test_each_rule_file_quiet_on_normal_fires_on_attack[rule_5_role_probing.py-ROLE_PROBING-70] | ✅ PASS | 0.001 |
| 79 | test_extra_algorithms | test_extra_algorithms | test_each_rule_file_quiet_on_normal_fires_on_attack[rule_6_off_hours_bulk_access.py-OFF_HOURS_BULK_ACCESS-65] | ✅ PASS | 0.001 |
| 80 | test_extra_algorithms | test_extra_algorithms | test_each_rule_file_quiet_on_normal_fires_on_attack[rule_7_high_request_rate.py-HIGH_REQUEST_RATE-45] | ✅ PASS | 0.001 |
| 81 | test_extra_algorithms | test_extra_algorithms | test_each_rule_file_quiet_on_normal_fires_on_attack[rule_8_repeated_denials.py-REPEATED_DENIALS-40] | ✅ PASS | 0.001 |
