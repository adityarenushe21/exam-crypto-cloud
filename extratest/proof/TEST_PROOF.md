# Test proof: every test case, run one by one

This file is **generated** by `python extratest/run_tests_with_proof.py`. Do not edit it by hand:
run the script again and it is rewritten. The full console output of each suite is in `proof/raw/`.

## Environment

| Item | Value |
| --- | --- |
| date_utc | 2026-12-02 03:09:07 UTC |
| git_commit | e3b8344 |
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
| Post-quantum crypto, S3 storage, release service, API | Aditya Renushe | 121 | 121 | 0 | 12.2 s | **PASS** |
| AI threat detection | Ansh Sahni | 31 | 31 | 0 | 26.4 s | **PASS** |
| Access control and dashboard | Nayan D. Padghan | 35 | 35 | 0 | 10.2 s | **PASS** |
| Chain gateway (unit) | Harsh Kapile | 12 | 12 | 0 | 0.3 s | **PASS** |
| ChronoSeal crypto library | Harsh Kapile | 7 | 7 | 0 | 0.5 s | **PASS** |
| extra/ algorithm files (this folder's own tests) | Team | 72 | 72 | 0 | 3.4 s | **PASS** |
| **Total** | | **278** | **278** | **0** | | **ALL PASS** |
| Smart contracts + gateway on a Hardhat chain | Harsh Kapile | 27 | - | - | - | NOT RUN here (see note) |

> **Note:** the Hardhat suite needs `npm install` (it downloads Hardhat and the Solidity compiler). It was not available on the machine that generated this file. Run it with `python extratest/run_tests_with_proof.py --hardhat` after `./start.sh --real-chain` has installed the packages once, and this table will include its 27 tests (19 contract + 8 gateway).

## Post-quantum crypto, S3 storage, release service, API (Aditya Renushe)

Command: `python -m pytest tests -v -p no:cacheprovider --junitxml=./extratest/proof/raw/aditya.xml` - exit code 0 - raw output: [`raw/aditya.txt`](raw/aditya.txt)

| # | File | Group | Test case | Result | Time (s) |
| ---: | --- | --- | --- | --- | ---: |
| 1 | test_adapters | AuditChain | test_chain_continues_after_restart | ✅ PASS | 0.020 |
| 2 | test_adapters | AuditChain | test_delete_detected | ✅ PASS | 0.013 |
| 3 | test_adapters | AuditChain | test_edit_detected | ✅ PASS | 0.012 |
| 4 | test_adapters | AuditChain | test_no_none_values_written | ✅ PASS | 0.009 |
| 5 | test_adapters | AuditChain | test_recomputed_hash_still_needs_signature | ✅ PASS | 0.012 |
| 6 | test_adapters | AuditChain | test_reorder_detected | ✅ PASS | 0.008 |
| 7 | test_adapters | AuditChain | test_valid_chain | ✅ PASS | 0.011 |
| 8 | test_adapters | AuditChain | test_wrong_key | ✅ PASS | 0.012 |
| 9 | test_adapters | S3Adapter | test_demo_overwrite_is_an_unconditional_encrypted_put | ✅ PASS | 0.001 |
| 10 | test_adapters | S3Adapter | test_describe_reads_encryption_back_from_s3 | ✅ PASS | 0.000 |
| 11 | test_adapters | S3Adapter | test_full_pipeline_on_fake_s3 | ✅ PASS | 0.090 |
| 12 | test_adapters | S3Adapter | test_illegal_keys_rejected | ✅ PASS | 0.000 |
| 13 | test_adapters | S3Adapter | test_missing_and_outage | ✅ PASS | 0.000 |
| 14 | test_adapters | S3Adapter | test_put_get_versions | ✅ PASS | 0.000 |
| 15 | test_adapters | S3Adapter | test_sse_s3_when_no_kms_key | ✅ PASS | 0.000 |
| 16 | test_adapters | S3Adapter | test_write_once_and_sse_kms_headers | ✅ PASS | 0.000 |
| 17 | test_adapters | GatewayClient | test_gateway_down | ✅ PASS | 0.014 |
| 18 | test_adapters | GatewayClient | test_info_and_demo_custodians | ✅ PASS | 0.005 |
| 19 | test_adapters | GatewayClient | test_seal_status_anchor_round_trip | ✅ PASS | 0.505 |
| 20 | test_api | Routes | test_admin_cannot_release_403 | ✅ PASS | 0.102 |
| 21 | test_api | Routes | test_bad_token_401 | ✅ PASS | 0.101 |
| 22 | test_api | Routes | test_bad_version_param_400 | ✅ PASS | 0.084 |
| 23 | test_api | Routes | test_events_route_role_restricted | ✅ PASS | 0.088 |
| 24 | test_api | Routes | test_health_needs_no_token | ✅ PASS | 0.080 |
| 25 | test_api | Routes | test_manifest_route_has_no_secrets | ✅ PASS | 0.089 |
| 26 | test_api | Routes | test_missing_file_400 | ✅ PASS | 0.078 |
| 27 | test_api | Routes | test_new_version_route | ✅ PASS | 0.091 |
| 28 | test_api | Routes | test_no_token_401 | ✅ PASS | 0.086 |
| 29 | test_api | Routes | test_not_pdf_415 | ✅ PASS | 0.094 |
| 30 | test_api | Routes | test_release_early_423_then_200 | ✅ PASS | 0.105 |
| 31 | test_api | Routes | test_status_before_and_after_release_time | ✅ PASS | 0.092 |
| 32 | test_api | Routes | test_student_cannot_upload_403 | ✅ PASS | 0.082 |
| 33 | test_api | Routes | test_tampered_ciphertext_shows_in_status_and_blocks_release | ✅ PASS | 0.088 |
| 34 | test_api | Routes | test_tampered_manifest_shows_signature_invalid | ✅ PASS | 0.090 |
| 35 | test_api | Routes | test_too_large_413 | ✅ PASS | 0.117 |
| 36 | test_api | Routes | test_unknown_paper_404 | ✅ PASS | 0.080 |
| 37 | test_api | Routes | test_unknown_route_404_json | ✅ PASS | 0.081 |
| 38 | test_api | Routes | test_upload_201_and_response_shape | ✅ PASS | 0.088 |
| 39 | test_api | EventsAndChain | test_anchor_record_matches_stored_ciphertext | ✅ PASS | 0.098 |
| 40 | test_api | EventsAndChain | test_chain_unavailable_upload_still_sealed_then_retry_anchor | ✅ PASS | 0.092 |
| 41 | test_api | EventsAndChain | test_error_bodies_never_contain_internal_details | ✅ PASS | 0.105 |
| 42 | test_api | EventsAndChain | test_every_request_emits_one_event_with_safe_fields_only | ✅ PASS | 0.097 |
| 43 | test_api | ChainAuthorization | test_chain_down_at_release_fails_closed | ✅ PASS | 0.091 |
| 44 | test_api | ChainAuthorization | test_chain_record_mismatch | ✅ PASS | 0.100 |
| 45 | test_api | ChainAuthorization | test_custodians_cannot_approve_early | ✅ PASS | 0.088 |
| 46 | test_api | ChainAuthorization | test_demo_route_absent_without_demo_mode | ✅ PASS | 0.088 |
| 47 | test_api | ChainAuthorization | test_frozen_paper_cannot_be_released_and_key_untouched | ✅ PASS | 0.094 |
| 48 | test_api | ChainAuthorization | test_reschedule_later_on_chain_is_respected | ✅ PASS | 0.093 |
| 49 | test_api | ChainAuthorization | test_revoked_and_compromised_block_release | ✅ PASS | 0.109 |
| 50 | test_api | ChainAuthorization | test_two_approvals_are_not_enough | ✅ PASS | 0.100 |
| 51 | test_api | ChainAuthorization | test_unregistered_paper_cannot_be_released | ✅ PASS | 0.098 |
| 52 | test_api | DemoMode | test_demo_approve_before_release_time_is_refused | ✅ PASS | 0.104 |
| 53 | test_api | DemoMode | test_demo_approve_needs_login_and_is_audited | ✅ PASS | 0.098 |
| 54 | test_api | DemoMode | test_demo_status_needs_login | ✅ PASS | 0.086 |
| 55 | test_api | DemoMode | test_new_custodians_route_and_votes_listed | ✅ PASS | 0.097 |
| 56 | test_api | DemoMode | test_tampered_paper_still_shows_its_signed_details | ✅ PASS | 0.100 |
| 57 | test_api | DemoMode | test_tampering_demo_is_admin_only_and_blocks_release | ✅ PASS | 0.106 |
| 58 | test_api | Inspect | test_checks_follow_the_release_rules | ✅ PASS | 0.117 |
| 59 | test_api | Inspect | test_ciphertext_download_admin_auditor_only | ✅ PASS | 0.121 |
| 60 | test_api | Inspect | test_inspect_never_reveals_plaintext_and_is_audited | ✅ PASS | 0.108 |
| 61 | test_api | Inspect | test_roles_and_bad_ids | ✅ PASS | 0.105 |
| 62 | test_api | Inspect | test_tampering_shows_as_a_failed_integrity_check | ✅ PASS | 0.102 |
| 63 | test_api | AuditAnchoring | test_anchor_events_contiguous_batches | ✅ PASS | 0.103 |
| 64 | test_api | AuditAnchoring | test_only_admin_can_anchor | ✅ PASS | 0.083 |
| 65 | test_api | AuditAnchoring | test_verify_events_detects_tampering | ✅ PASS | 0.091 |
| 66 | test_attacks_extra | InsiderAttacks | test_aad_text_inconsistent_with_fields | ✅ PASS | 0.072 |
| 67 | test_attacks_extra | InsiderAttacks | test_ciphertext_moved_from_another_paper | ✅ PASS | 0.092 |
| 68 | test_attacks_extra | InsiderAttacks | test_ciphertext_tag_changed_and_digest_resigned | ✅ PASS | 0.083 |
| 69 | test_attacks_extra | InsiderAttacks | test_manifest_copied_to_another_version_slot | ✅ PASS | 0.073 |
| 70 | test_attacks_extra | InsiderAttacks | test_nonce_changed_and_resigned | ✅ PASS | 0.083 |
| 71 | test_attacks_extra | InsiderAttacks | test_release_time_moved_earlier_and_resigned | ✅ PASS | 0.083 |
| 72 | test_attacks_extra | InsiderAttacks | test_salt_changed_and_resigned | ✅ PASS | 0.082 |
| 73 | test_attacks_extra | TrustAndKeys | test_kem_and_signing_keys_are_different_key_types | ✅ PASS | 0.082 |
| 74 | test_attacks_extra | TrustAndKeys | test_lost_passphrase_means_no_release | ✅ PASS | 0.150 |
| 75 | test_attacks_extra | TrustAndKeys | test_verifier_trusts_a_different_authority | ✅ PASS | 0.156 |
| 76 | test_attacks_extra | Randomness | test_nonce_salt_and_kem_ciphertext_never_repeat | ✅ PASS | 0.141 |
| 77 | test_attacks_extra | CommandLine | test_cli_full_story | ✅ PASS | 1.694 |
| 78 | test_attacks_extra | CommandLine | test_cli_missing_input_file | ✅ PASS | 0.349 |
| 79 | test_pipeline | HappyPath | test_fresh_randomness_each_seal | ✅ PASS | 0.082 |
| 80 | test_pipeline | HappyPath | test_keys_persist_across_restart | ✅ PASS | 0.134 |
| 81 | test_pipeline | HappyPath | test_plaintext_never_stored | ✅ PASS | 0.079 |
| 82 | test_pipeline | HappyPath | test_release_exactly_at_release_time_allowed | ✅ PASS | 0.082 |
| 83 | test_pipeline | HappyPath | test_round_trip | ✅ PASS | 0.144 |
| 84 | test_pipeline | HappyPath | test_stored_digest_matches_ciphertext_bytes | ✅ PASS | 0.084 |
| 85 | test_pipeline | HappyPath | test_verify_without_decryption_key | ✅ PASS | 0.073 |
| 86 | test_pipeline | HappyPath | test_versioning | ✅ PASS | 0.071 |
| 87 | test_pipeline | AccessControl | test_release_before_time_never_touches_private_key | ✅ PASS | 0.075 |
| 88 | test_pipeline | AccessControl | test_wrong_passphrase | ✅ PASS | 0.161 |
| 89 | test_pipeline | AccessControl | test_wrong_recipient_key | ✅ PASS | 0.134 |
| 90 | test_pipeline | AccessControl | test_wrong_role_cannot_release | ✅ PASS | 0.067 |
| 91 | test_pipeline | AccessControl | test_wrong_role_cannot_seal | ✅ PASS | 0.070 |
| 92 | test_pipeline | Tampering | test_attacker_resigns_but_keeps_trusted_key_id | ✅ PASS | 0.069 |
| 93 | test_pipeline | Tampering | test_attacker_resigns_with_own_key | ✅ PASS | 0.098 |
| 94 | test_pipeline | Tampering | test_bad_kem_ciphertext_even_if_validly_signed | ✅ PASS | 0.080 |
| 95 | test_pipeline | Tampering | test_ciphertext_changed | ✅ PASS | 0.077 |
| 96 | test_pipeline | Tampering | test_file_swapped_and_digest_updated | ✅ PASS | 0.078 |
| 97 | test_pipeline | Tampering | test_release_time_moved_earlier | ✅ PASS | 0.080 |
| 98 | test_pipeline | Tampering | test_signature_bytes_flipped | ✅ PASS | 0.092 |
| 99 | test_pipeline | MalformedData | test_ciphertext_missing | ✅ PASS | 0.078 |
| 100 | test_pipeline | MalformedData | test_manifest_not_json | ✅ PASS | 0.073 |
| 101 | test_pipeline | MalformedData | test_missing_manifest_field | ✅ PASS | 0.074 |
| 102 | test_pipeline | MalformedData | test_path_traversal_id_rejected | ✅ PASS | 0.069 |
| 103 | test_pipeline | MalformedData | test_unknown_paper | ✅ PASS | 0.068 |
| 104 | test_pipeline | MalformedData | test_unsupported_algorithm_label | ✅ PASS | 0.076 |
| 105 | test_pipeline | MalformedData | test_unsupported_schema_version | ✅ PASS | 0.079 |
| 106 | test_pipeline | UploadValidation | test_bad_exam_id | ✅ PASS | 0.071 |
| 107 | test_pipeline | UploadValidation | test_bad_time_format | ✅ PASS | 0.070 |
| 108 | test_pipeline | UploadValidation | test_empty_file | ✅ PASS | 0.068 |
| 109 | test_pipeline | UploadValidation | test_new_version_of_unknown_paper | ✅ PASS | 0.070 |
| 110 | test_pipeline | UploadValidation | test_not_a_pdf | ✅ PASS | 0.072 |
| 111 | test_pipeline | UploadValidation | test_release_time_in_past | ✅ PASS | 0.071 |
| 112 | test_pipeline | UploadValidation | test_too_large | ✅ PASS | 0.077 |
| 113 | test_pipeline | KeysAndStorage | test_init_keys_refuses_overwrite | ✅ PASS | 0.070 |
| 114 | test_pipeline | KeysAndStorage | test_legacy_key_folder_still_loads | ✅ PASS | 0.073 |
| 115 | test_pipeline | KeysAndStorage | test_missing_keys | ✅ PASS | 0.077 |
| 116 | test_pipeline | KeysAndStorage | test_passphrase_is_scrypt_stretched | ✅ PASS | 0.077 |
| 117 | test_pipeline | KeysAndStorage | test_private_keys_are_encrypted_on_disk | ✅ PASS | 0.076 |
| 118 | test_pipeline | KeysAndStorage | test_short_passphrase_rejected | ✅ PASS | 0.070 |
| 119 | test_pipeline | KeysAndStorage | test_storage_is_write_once | ✅ PASS | 0.074 |
| 120 | test_pipeline | CanonicalForm | test_key_order_does_not_change_signed_bytes | ✅ PASS | 0.000 |
| 121 | test_pipeline | CanonicalForm | test_non_ascii_and_float_rejected | ✅ PASS | 0.000 |

## AI threat detection (Ansh Sahni)

Command: `python -m pytest tests -v -p no:cacheprovider --junitxml=./extratest/proof/raw/ansh.xml` - exit code 0 - raw output: [`raw/ansh.txt`](raw/ansh.txt)

| # | File | Group | Test case | Result | Time (s) |
| ---: | --- | --- | --- | --- | ---: |
| 1 | test_threatdetect | SyntheticData | test_deterministic_and_labelled | ✅ PASS | 0.024 |
| 2 | test_threatdetect | Features | test_actors_are_separate_and_ist_hours | ✅ PASS | 0.001 |
| 3 | test_threatdetect | Features | test_login_failures_count_as_auth_failures | ✅ PASS | 0.000 |
| 4 | test_threatdetect | Features | test_no_look_ahead | ✅ PASS | 0.001 |
| 5 | test_threatdetect | Features | test_windows_and_counts | ✅ PASS | 0.001 |
| 6 | test_threatdetect | Rules | test_benign_scores_zero | ✅ PASS | 0.000 |
| 7 | test_threatdetect | Rules | test_each_rule_fires | ✅ PASS | 0.000 |
| 8 | test_threatdetect | Rules | test_score_combines_and_caps | ✅ PASS | 0.000 |
| 9 | test_threatdetect | Model | test_anomaly_range_and_attack_ranking | ✅ PASS | 0.774 |
| 10 | test_threatdetect | Model | test_explanation_adds_up_exactly | ✅ PASS | 1.215 |
| 11 | test_threatdetect | Model | test_save_load_roundtrip_and_feature_guard | ✅ PASS | 0.195 |
| 12 | test_threatdetect | Scoring | test_alert_has_link_to_audit_event | ✅ PASS | 0.001 |
| 13 | test_threatdetect | Scoring | test_auto_refresh_and_demo_actions_are_not_scored | ✅ PASS | 0.001 |
| 14 | test_threatdetect | Scoring | test_benign_event_no_alert | ✅ PASS | 0.000 |
| 15 | test_threatdetect | Scoring | test_different_attack_opens_a_new_alert | ✅ PASS | 0.001 |
| 16 | test_threatdetect | Scoring | test_escalation_upgrades_the_open_alert | ✅ PASS | 0.002 |
| 17 | test_threatdetect | Scoring | test_every_alert_explains_itself | ✅ PASS | 20.370 |
| 18 | test_threatdetect | Scoring | test_isolation_forest_alone_never_restricts | ✅ PASS | 0.001 |
| 19 | test_threatdetect | Scoring | test_ordinary_night_logins_are_not_alerts | ✅ PASS | 0.077 |
| 20 | test_threatdetect | Scoring | test_rf_can_raise_high | ✅ PASS | 0.001 |
| 21 | test_threatdetect | Scoring | test_suppression_folds_repeats_and_persists | ✅ PASS | 0.003 |
| 22 | test_threatdetect | Store | test_invalid_updates_rejected | ✅ PASS | 0.001 |
| 23 | test_threatdetect | Store | test_updates_merge_with_history | ✅ PASS | 0.001 |
| 24 | test_threatdetect | ChainFlag | test_payload_and_gateway_call | ✅ PASS | 0.020 |
| 25 | test_threatdetect | ChainFlag | test_salt_created_once | ✅ PASS | 0.002 |
| 26 | test_threatdetect | ChainFlag | test_subject_hash_is_salted_pseudonym | ✅ PASS | 0.001 |
| 27 | test_threatdetect | WatcherOnRealExamcryptoLog | test_chain_compatible_and_alerts_flagged | ✅ PASS | 0.040 |
| 28 | test_threatdetect | WatcherOnRealExamcryptoLog | test_half_written_last_line_is_skipped_not_crashed | ✅ PASS | 0.004 |
| 29 | test_threatdetect | WatcherOnRealExamcryptoLog | test_medium_alerts_are_not_written_on_chain | ✅ PASS | 0.006 |
| 30 | test_threatdetect | WatcherOnRealExamcryptoLog | test_tampered_log_raises_single_system_alert_and_stops | ✅ PASS | 0.007 |
| 31 | test_threatdetect | Evaluation | test_report_shape_and_complementarity | ✅ PASS | 1.845 |

## Access control and dashboard (Nayan D. Padghan)

Command: `python -m pytest tests -v -p no:cacheprovider --junitxml=./extratest/proof/raw/nayan.xml` - exit code 0 - raw output: [`raw/nayan.txt`](raw/nayan.txt)

| # | File | Group | Test case | Result | Time (s) |
| ---: | --- | --- | --- | --- | ---: |
| 1 | test_controlcenter | Passwords | test_hash_verify_and_salt | ✅ PASS | 0.128 |
| 2 | test_controlcenter | Passwords | test_policy | ✅ PASS | 0.000 |
| 3 | test_controlcenter | Totp | test_rfc4226_vectors | ✅ PASS | 0.000 |
| 4 | test_controlcenter | Totp | test_rfc6238_vectors | ✅ PASS | 0.000 |
| 5 | test_controlcenter | Totp | test_verify_window_and_replay | ✅ PASS | 0.001 |
| 6 | test_controlcenter | Stores | test_lockout_after_five_failures_then_expires | ✅ PASS | 0.044 |
| 7 | test_controlcenter | Stores | test_restrictions_expire_and_lift | ✅ PASS | 0.002 |
| 8 | test_controlcenter | Stores | test_sessions_idle_absolute_revoke_and_hashed | ✅ PASS | 0.001 |
| 9 | test_controlcenter | Stores | test_users_persist_and_validate | ✅ PASS | 0.037 |
| 10 | test_controlcenter | Server | test_admin_creates_user | ✅ PASS | 0.399 |
| 11 | test_controlcenter | Server | test_anonymous_actor_cannot_be_restricted | ✅ PASS | 0.313 |
| 12 | test_controlcenter | Server | test_architecture_page_facts_for_every_role | ✅ PASS | 0.369 |
| 13 | test_controlcenter | Server | test_auditor_is_read_only | ✅ PASS | 0.312 |
| 14 | test_controlcenter | Server | test_auto_refresh_is_audited_but_marked | ✅ PASS | 0.326 |
| 15 | test_controlcenter | Server | test_dashboard_served_with_security_headers | ✅ PASS | 0.289 |
| 16 | test_controlcenter | Server | test_demo_quick_login_only_in_demo_mode | ✅ PASS | 0.280 |
| 17 | test_controlcenter | Server | test_dev_tokens_are_not_accepted | ✅ PASS | 0.282 |
| 18 | test_controlcenter | Server | test_every_action_is_in_the_signed_audit_chain | ✅ PASS | 0.393 |
| 19 | test_controlcenter | Server | test_failed_logins_become_an_alert | ✅ PASS | 0.568 |
| 20 | test_controlcenter | Server | test_lockout | ✅ PASS | 0.470 |
| 21 | test_controlcenter | Server | test_login_success_and_me | ✅ PASS | 0.345 |
| 22 | test_controlcenter | Server | test_logout_and_bad_tokens | ✅ PASS | 0.309 |
| 23 | test_controlcenter | Server | test_mfa_flow_and_replay | ✅ PASS | 0.423 |
| 24 | test_controlcenter | Server | test_only_admin_reviews | ✅ PASS | 0.341 |
| 25 | test_controlcenter | Server | test_overview_and_health | ✅ PASS | 0.404 |
| 26 | test_controlcenter | Server | test_paper_flow_with_real_accounts | ✅ PASS | 0.450 |
| 27 | test_controlcenter | Server | test_paper_roles_cannot_use_admin_pages | ✅ PASS | 0.360 |
| 28 | test_controlcenter | Server | test_restrict_blocks_everything_then_lift | ✅ PASS | 0.426 |
| 29 | test_controlcenter | Server | test_restriction_expires | ✅ PASS | 0.377 |
| 30 | test_controlcenter | Server | test_restriction_guards | ✅ PASS | 0.318 |
| 31 | test_controlcenter | Server | test_restriction_recorded_elsewhere_still_blocks_open_session | ✅ PASS | 0.319 |
| 32 | test_controlcenter | Server | test_session_expires_after_idle | ✅ PASS | 0.327 |
| 33 | test_controlcenter | Server | test_watcher_alert_reviewed_and_actor_restricted | ✅ PASS | 0.365 |
| 34 | test_controlcenter | Server | test_watcher_thread_runs_in_background | ✅ PASS | 0.266 |
| 35 | test_controlcenter | Server | test_wrong_password_and_unknown_user_look_identical | ✅ PASS | 0.380 |

## Chain gateway (unit) (Harsh Kapile)

Command: `/opt/node22/bin/node --test --test-reporter=tap gateway/test/core.test.js` - exit code 0 - raw output: [`raw/harsh_gateway.txt`](raw/harsh_gateway.txt)

| # | File | Group | Test case | Result | Time (s) |
| ---: | --- | --- | --- | --- | ---: |
| 1 | core.test | - | ids match ethers.id() / keccak256(utf8) convention | ✅ PASS | 0.004 |
| 2 | core.test | - | single-variant manifest root equals the variant leaf and verifies with an empty proof | ✅ PASS | 0.004 |
| 3 | core.test | - | seal maps the record onto SealParams exactly | ✅ PASS | 0.005 |
| 4 | core.test | - | seal input validation | ✅ PASS | 0.001 |
| 5 | core.test | - | duplicate seal -> 409 PaperExists; past release time -> 400 BadParam | ✅ PASS | 0.007 |
| 6 | core.test | - | status: unknown 404, SEALED -> RELEASED only after time and 3 custodians | ✅ PASS | 0.005 |
| 7 | core.test | - | frozen status is reported | ✅ PASS | 0.002 |
| 8 | core.test | - | audit anchoring: contiguous batches, inclusion proofs, gap rejected | ✅ PASS | 0.007 |
| 9 | core.test | - | risk flag: validated, recorded, indexed | ✅ PASS | 0.001 |
| 10 | core.test | - | unknown route 404, contract failure never leaks internals | ✅ PASS | 0.002 |
| 11 | core.test | - | HTTP layer: JSON in/out, invalid JSON -> 400 | ✅ PASS | 0.070 |
| 12 | core.test | - | dev custodians (local chain demo): refused before time, 3 votes release after time; off by default | ✅ PASS | 0.004 |

## ChronoSeal crypto library (Harsh Kapile)

Command: `/opt/node22/bin/node --test --test-reporter=tap test/crypto.test.js` - exit code 0 - raw output: [`raw/harsh_chronoseal.txt`](raw/harsh_chronoseal.txt)

| # | File | Group | Test case | Result | Time (s) |
| ---: | --- | --- | --- | --- | ---: |
| 1 | crypto.test | - | AES-256-GCM round trip, AAD binding and tamper detection | ✅ PASS | 0.010 |
| 2 | crypto.test | - | Shamir: any k of n reconstruct, k-1 do not | ✅ PASS | 0.001 |
| 3 | crypto.test | - | Shamir: blinded extension gives a new custodian a valid share without reconstructing | ✅ PASS | 0.001 |
| 4 | crypto.test | - | Shamir: proactive refresh keeps the secret but kills old shares | ✅ PASS | 0.002 |
| 5 | crypto.test | - | Merkle: proofs verify, wrong leaf fails, odd sizes ok | ✅ PASS | 0.043 |
| 6 | crypto.test | - | AuditChain: verifies; detects edit, deletion, reorder, wrong key | ✅ PASS | 0.010 |
| 7 | crypto.test | - | ChronoSeal end to end: seal -> custodian re-encrypt -> centre open | ✅ PASS | 0.363 |

## extra/ algorithm files (this folder's own tests) (Team)

Command: `python -m pytest test_extra_algorithms.py -v -p no:cacheprovider --junitxml=./extratest/proof/raw/extra.xml` - exit code 0 - raw output: [`raw/extra.txt`](raw/extra.txt)

| # | File | Group | Test case | Result | Time (s) |
| ---: | --- | --- | --- | --- | ---: |
| 1 | test_extra_algorithms | TestMLKEM | test_sizes_match_fips_203 | ✅ PASS | 0.005 |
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
| 14 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[78] | ✅ PASS | 0.000 |
| 15 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[91] | ✅ PASS | 0.000 |
| 16 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[104] | ✅ PASS | 0.000 |
| 17 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[117] | ✅ PASS | 0.000 |
| 18 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[130] | ✅ PASS | 0.000 |
| 19 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[143] | ✅ PASS | 0.000 |
| 20 | test_extra_algorithms | TestAESGCM | test_any_flipped_bit_is_refused[156] | ✅ PASS | 0.000 |
| 21 | test_extra_algorithms | TestAESGCM | test_changed_aad_is_refused | ✅ PASS | 0.000 |
| 22 | test_extra_algorithms | TestAESGCM | test_demo_runs | ✅ PASS | 0.000 |
| 23 | test_extra_algorithms | TestSHA3 | test_fips_202_empty_string_vector | ✅ PASS | 0.000 |
| 24 | test_extra_algorithms | TestSHA3 | test_avalanche_about_half_the_bits | ✅ PASS | 0.001 |
| 25 | test_extra_algorithms | TestMLDSA | test_signature_size_fips_204 | ✅ PASS | 0.001 |
| 26 | test_extra_algorithms | TestMLDSA | test_edit_wrong_key_and_wrong_context_refused | ✅ PASS | 0.002 |
| 27 | test_extra_algorithms | TestMLDSA | test_demo_runs | ✅ PASS | 0.003 |
| 28 | test_extra_algorithms | TestScryptKeyFile | test_same_salt_same_key_different_salt_different_key | ✅ PASS | 0.294 |
| 29 | test_extra_algorithms | TestHybridPipeline | test_all_checks_pass_returns_paper | ✅ PASS | 0.006 |
| 30 | test_extra_algorithms | TestHybridPipeline | test_each_attack_stopped_at_expected_check[early-check 4] | ✅ PASS | 0.001 |
| 31 | test_extra_algorithms | TestHybridPipeline | test_each_attack_stopped_at_expected_check[chain_sealed-check 5] | ✅ PASS | 0.001 |
| 32 | test_extra_algorithms | TestHybridPipeline | test_each_attack_stopped_at_expected_check[two_approvals-check 6] | ✅ PASS | 0.001 |
| 33 | test_extra_algorithms | TestHybridPipeline | test_each_attack_stopped_at_expected_check[swap_file-check 3] | ✅ PASS | 0.001 |
| 34 | test_extra_algorithms | TestHybridPipeline | test_each_attack_stopped_at_expected_check[edit_time-check 2] | ✅ PASS | 0.001 |
| 35 | test_extra_algorithms | TestHybridPipeline | test_each_attack_stopped_at_expected_check[own_signer-check 1] | ✅ PASS | 0.001 |
| 36 | test_extra_algorithms | TestAuditChain | test_edit_delete_and_rebuild_all_detected | ✅ PASS | 0.004 |
| 37 | test_extra_algorithms | TestPasswords | test_hash_verify_and_salt | ✅ PASS | 0.138 |
| 38 | test_extra_algorithms | TestPasswords | test_policy[short1-False] | ✅ PASS | 0.001 |
| 39 | test_extra_algorithms | TestPasswords | test_policy[password123-False] | ✅ PASS | 0.001 |
| 40 | test_extra_algorithms | TestPasswords | test_policy[aaaaaaaaaaaa-False] | ✅ PASS | 0.000 |
| 41 | test_extra_algorithms | TestPasswords | test_policy[ayu-secret-ayu-False] | ✅ PASS | 0.000 |
| 42 | test_extra_algorithms | TestPasswords | test_policy[Officer@2026-True] | ✅ PASS | 0.000 |
| 43 | test_extra_algorithms | TestTOTP | test_rfc6238_sha1_vectors_6_digits | ✅ PASS | 0.001 |
| 44 | test_extra_algorithms | TestTOTP | test_replay_and_window | ✅ PASS | 0.001 |
| 45 | test_extra_algorithms | TestSessions | test_timeouts_logout_and_roles | ✅ PASS | 0.000 |
| 46 | test_extra_algorithms | TestLockout | test_fifth_failure_locks_even_correct_password | ✅ PASS | 0.000 |
| 47 | test_extra_algorithms | TestMerkle | test_keccak_vectors | ✅ PASS | 0.002 |
| 48 | test_extra_algorithms | TestMerkle | test_every_leaf_proves_and_edits_fail[1] | ✅ PASS | 0.001 |
| 49 | test_extra_algorithms | TestMerkle | test_every_leaf_proves_and_edits_fail[2] | ✅ PASS | 0.004 |
| 50 | test_extra_algorithms | TestMerkle | test_every_leaf_proves_and_edits_fail[3] | ✅ PASS | 0.007 |
| 51 | test_extra_algorithms | TestMerkle | test_every_leaf_proves_and_edits_fail[5] | ✅ PASS | 0.014 |
| 52 | test_extra_algorithms | TestMerkle | test_every_leaf_proves_and_edits_fail[8] | ✅ PASS | 0.024 |
| 53 | test_extra_algorithms | TestMerkle | test_every_leaf_proves_and_edits_fail[13] | ✅ PASS | 0.046 |
| 54 | test_extra_algorithms | TestShamir | test_any_3_of_5_rebuild_2_do_not | ✅ PASS | 0.001 |
| 55 | test_extra_algorithms | TestContractModel | test_reverts_and_release | ✅ PASS | 0.000 |
| 56 | test_extra_algorithms | TestContractModel | test_proposals | ✅ PASS | 0.000 |
| 57 | test_extra_algorithms | TestAI | test_features_count_and_window | ✅ PASS | 0.001 |
| 58 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case0-0-None] | ✅ PASS | 0.001 |
| 59 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case1-0-None] | ✅ PASS | 0.001 |
| 60 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case2-40-REPEATED_DENIALS] | ✅ PASS | 0.000 |
| 61 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case3-80-EARLY_RELEASE_PROBING] | ✅ PASS | 0.000 |
| 62 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case4-80-INTEGRITY_FAILURE] | ✅ PASS | 0.000 |
| 63 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case5-75-AUTH_FAILURE_BURST] | ✅ PASS | 0.005 |
| 64 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case6-70-ROLE_PROBING] | ✅ PASS | 0.000 |
| 65 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case7-70-BLOCKED_PAPER_ACCESS] | ✅ PASS | 0.000 |
| 66 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case8-65-OFF_HOURS_BULK_ACCESS] | ✅ PASS | 0.000 |
| 67 | test_extra_algorithms | TestAI | test_each_of_the_8_rules[case9-45-HIGH_REQUEST_RATE] | ✅ PASS | 0.000 |
| 68 | test_extra_algorithms | TestAI | test_rules_match_the_real_project | ✅ PASS | 0.001 |
| 69 | test_extra_algorithms | TestAI | test_isolation_forest_capped_at_medium | ✅ PASS | 1.392 |
| 70 | test_extra_algorithms | TestAI | test_random_forest_fairness_and_exact_explanation | ✅ PASS | 0.714 |
| 71 | test_extra_algorithms | TestAI | test_fusion_grouping_escalation | ✅ PASS | 0.001 |
| 72 | test_extra_algorithms | TestAI | test_risk_flag_privacy | ✅ PASS | 0.001 |
