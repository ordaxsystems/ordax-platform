"""Canonical MCP: interactive candidate may deploy; production still requires independent E2E proofs."""
import copy
import json
import tomllib
import unittest

from scripts.cloudflare.check_mcp_release import (
    ROOT, FOUNDATION, CONFIG, McpReleaseError, validate, validate_interactive_candidate,
    validate_maintenance_upgrade,
    REQUIRED_PROOFS, PENDING_PRODUCTION_BLOCKERS, VALIDATION_BASELINE_EVIDENCE,
    TRUSTED_CLIENT_INGRESS,
)


class McpReleaseContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.foundation=json.loads(FOUNDATION.read_text(encoding="utf-8"))
        with CONFIG.open("rb") as f: cls.config=tomllib.load(f)

    def test_no_duplicate_retired_worker_publication_authority(self):
        f=self.foundation
        for obsolete in ("worker_name", "deployment", "deployment_ready",
                         "readiness_blockers", "dns"):
            self.assertNotIn(obsolete, f)
        self.assertEqual(f["mcp_release"]["worker_name"], "ordax-mcp")
        for rel in ("src/index.ts", "wrangler.toml", "wrangler.ci.toml",
                    "d1-cutover-authority-map.json"):
            candidate=(ROOT / "control-plane/cloudflare" / rel)
            self.assertFalse(candidate.exists(), f"Retired Worker artifact restored: {rel}")
        for rel in ("check_deploy_readiness.py",):
            self.assertFalse((ROOT / "scripts/cloudflare" / rel).exists())

    def test_release_rejects_legacy_foundation_and_weak_security(self):
        f=copy.deepcopy(self.foundation)
        f["worker_name"]="ordax-control-plane-v3"
        with self.assertRaisesRegex(McpReleaseError,"mcp_legacy_foundation"):
            validate(f,self.config)
        for key,value,expected in (
            ("allow_d1",True,"mcp_foundation_forbids_d1"),
            ("allow_dual_write",True,"mcp_foundation_forbids_d1"),
        ):
            f=copy.deepcopy(self.foundation)
            f["policy"][key]=value
            with self.assertRaisesRegex(McpReleaseError,expected):
                validate(f,self.config)
        for key in ("member_two_factor_enabled","account_enforce_twofactor"):
            f=copy.deepcopy(self.foundation)
            f["live_evidence"]["security"][key]=False
            with self.assertRaisesRegex(McpReleaseError,"mcp_account_2fa"):
                validate(f,self.config)
        f=copy.deepcopy(self.foundation)
        f["security"]["require_two_factor"]=False
        with self.assertRaisesRegex(McpReleaseError,"mcp_account_2fa"):
            validate(f,self.config)
        f=copy.deepcopy(self.foundation)
        f["policy"]["forbidden_runtime_secrets"]=[]
        with self.assertRaisesRegex(McpReleaseError,"mcp_foundation_forbidden"):
            validate(f,self.config)

    def test_recursive_source_scanner_rejects_computed_d1_access(self):
        from scripts.cloudflare.check_mcp_release import (
            d1_access_count, d1_source_names, worker_source_texts, SOURCES,
            assert_no_legacy_worker_authority,
        )
        samples=(
            "env.DB", "this.env.DB", "env['DB']", 'env["DB"]',
            "env[`DB`]", "env?.DB", "env?.['DB']", "this?.env?.DB",
        )
        self.assertEqual(d1_access_count("; ".join(samples)),len(samples))
        self.assertEqual(
            d1_source_names({"bad.mts":"env?.['DB']", "good.ts":"export {}"}),
            {"bad.mts"},
        )
        sources=worker_source_texts(SOURCES)
        self.assertIn("product_mcp_entry.ts",sources)
        self.assertNotIn("index.ts",sources)
        self.assertEqual(d1_source_names(sources),set())
        assert_no_legacy_worker_authority()

    def test_release_gate_is_blocked_without_proofs_and_inspection_is_readonly(self):
        import subprocess
        import sys
        gate=ROOT / "scripts/cloudflare/check_mcp_release.py"
        inspected=subprocess.run(
            [sys.executable,str(gate),"--inspect"],cwd=ROOT,
            capture_output=True,text=True,check=False,
        )
        self.assertEqual(inspected.returncode,0,inspected.stderr)
        self.assertIn("ORDAX_MCP_RELEASE=BLOCKED",inspected.stdout)
        direct=subprocess.run(
            [sys.executable,str(gate)],cwd=ROOT,
            capture_output=True,text=True,check=False,
        )
        self.assertEqual(direct.returncode,3,direct.stderr)
        self.assertIn("ORDAX_MCP_RELEASE=BLOCKED",direct.stdout)

    def test_canonical_worker_and_domain_exist_in_one_ssot(self):
        f=self.foundation;c=self.config
        self.assertEqual(f["mcp_release"]["worker_name"],"ordax-mcp")
        self.assertEqual(f["mcp_release"]["hostname"],"mcp.ordax.com.br")
        self.assertEqual(c["name"],f["mcp_release"]["worker_name"])
        self.assertEqual(c["main"],"src/product_mcp_entry.ts")
        self.assertNotIn("d1_databases",c)
        self.assertEqual(c["durable_objects"], {"bindings": [
            {"name":"DEVICE_WAKE","class_name":"ProductDeviceWake"},
        ]})
        self.assertEqual(c["migrations"], [{
            "tag":"product-device-wake-v1",
            "new_sqlite_classes":["ProductDeviceWake"],
        }])
        self.assertNotIn("r2_buckets",c)
        self.assertEqual(c["hyperdrive"][0]["binding"],"POSTGRES")

    def test_mcp_oauth_and_forge_https_transport_are_bounded(self):
        import re
        value=self.config["vars"]["PRODUCT_OWNER_OAUTH_CLIENT_ID"]
        forge_key=self.config["vars"]["FORGE_SUPABASE_PUBLISHABLE_KEY"]
        self.assertRegex(value,r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
        self.assertRegex(forge_key,r"^sb_publishable_[A-Za-z0-9_-]{20,}$")
        self.assertNotIn("FORGE_NATIVE_OAUTH_CLIENT_ID",self.config["vars"])
        self.assertEqual(self.config["vars"]["FORGE_NATIVE_DELEGATION_ENABLED"],"enabled")
        for invalid in (None,"disabled","true",""):
            c=copy.deepcopy(self.config)
            if invalid is None:
                c["vars"].pop("FORGE_NATIVE_DELEGATION_ENABLED")
            else:
                c["vars"]["FORGE_NATIVE_DELEGATION_ENABLED"]=invalid
            with self.subTest(forge_native_gate=invalid):
                with self.assertRaisesRegex(McpReleaseError,"forge_native_rollout_flag_invalid"):
                    validate(self.foundation,c)
        self.assertEqual(self.config["vars"]["PRODUCT_GENERIC_MCP_SESSION_ENABLED"],"enabled")
        for invalid in (None,"disabled","true",""):
            c=copy.deepcopy(self.config)
            if invalid is None:
                c["vars"].pop("PRODUCT_GENERIC_MCP_SESSION_ENABLED")
            else:
                c["vars"]["PRODUCT_GENERIC_MCP_SESSION_ENABLED"]=invalid
            with self.subTest(generic_mcp_session_gate=invalid):
                with self.assertRaisesRegex(McpReleaseError,"generic_mcp_session_rollout_flag_invalid"):
                    validate(self.foundation,c)
        self.assertFalse(validate(self.foundation,self.config))
        for bad in (None, "", "not-a-uuid", "a"*512):
            c=copy.deepcopy(self.config)
            if bad is None:
                c["vars"].pop("PRODUCT_OWNER_OAUTH_CLIENT_ID")
            else:
                c["vars"]["PRODUCT_OWNER_OAUTH_CLIENT_ID"]=bad
            with self.subTest(pin=bad):
                with self.assertRaisesRegex(McpReleaseError,"owner_oauth_client_not_canonical"):
                    validate(self.foundation,c)
        for bad in (None, "", "not-a-publishable-key", "sb_publishable_x"):
            c=copy.deepcopy(self.config)
            if bad is None:
                c["vars"].pop("FORGE_SUPABASE_PUBLISHABLE_KEY")
            else:
                c["vars"]["FORGE_SUPABASE_PUBLISHABLE_KEY"]=bad
            with self.subTest(forge_key=bad):
                with self.assertRaisesRegex(McpReleaseError,"forge_supabase_publishable_key_not_canonical"):
                    validate(self.foundation,c)
        c=copy.deepcopy(self.config)
        c["vars"]["FORGE_NATIVE_OAUTH_CLIENT_ID"]="6a94ae80-a59c-4f48-a32c-2e15da34374f"
        with self.assertRaisesRegex(McpReleaseError,"forge_native_oauth_client_must_be_postgres_ssot"):
            validate(self.foundation,c)
        for gate in ("CENTRAL_OWNER_SELECTION_ENABLED",
                     "CENTRAL_OWNER_TARGET_PREFLIGHT_ENABLED"):
            self.assertEqual(self.config["vars"][gate],"enabled")
            for invalid in (None,"disabled","true",""):
                c=copy.deepcopy(self.config)
                if invalid is None:
                    del c["vars"][gate]
                else:
                    c["vars"][gate]=invalid
                with self.subTest(gate=gate,invalid=invalid):
                    with self.assertRaisesRegex(McpReleaseError,"owner_central_rollout_flags_incomplete"):
                        validate(self.foundation,c)
        self.assertEqual(self.config["vars"]["PRODUCT_DEVICE_WAKE_ENABLED"], "enabled")
        c=copy.deepcopy(self.config)
        c["vars"]["PRODUCT_DEVICE_WAKE_ENABLED"]="disabled"
        with self.assertRaisesRegex(McpReleaseError,"product_device_wake_rollout_incomplete"):
            validate(self.foundation,c)
        c=copy.deepcopy(self.config)
        c["vars"]["UNTRUSTED_SECOND_OWNER_AUTHORITY"]="enabled"
        with self.assertRaisesRegex(McpReleaseError,"mcp_auth_vars_not_canonical"):
            validate(self.foundation,c)

    def test_machine_endpoint_edge_policy_is_explicit_and_hostname_scoped(self):
        edge=self.foundation["mcp_release"].get("edge_machine_endpoint")
        self.assertEqual(edge,{
            "scope":"hostname_only",
            "hostname":"mcp.ordax.com.br",
            "cloudflare_phase":"http_config_settings",
            "cloudflare_rule_ref":"ordax_mcp_disable_bic",
            "browser_integrity_check":False,
            "reason":"machine_to_machine_clients_must_not_require_browser_headers",
        })
        evidence=self.foundation["mcp_release"]["verified_evidence"]
        self.assertEqual(evidence["edge_config_rule_ref"],edge["cloudflare_rule_ref"])
        self.assertRegex(
            evidence["public_read_only_smoke_run_url"],
            r"^https://github\.com/ordaxsystems/ordax-platform/actions/runs/[0-9]+$",
        )

    def test_trusted_client_ingress_is_separate_from_public_mcp_identity(self):
        release=self.foundation["mcp_release"]
        self.assertFalse(release["workers_dev"])
        self.assertTrue(self.config["workers_dev"])
        self.assertFalse(self.config["preview_urls"])
        self.assertEqual(release["trusted_client_ingress"],TRUSTED_CLIENT_INGRESS)
        self.assertIn("/v3/owner/devices",TRUSTED_CLIENT_INGRESS["allowed_exact_paths"])
        self.assertEqual(
            self.foundation["connection_modes"]["direct_user_chatgpt_mcp"]["windows_delivery"],
            "ordax_mcp_runtime",
        )
        self.assertFalse(release["trusted_client_ingress"]["public_mcp_exposed"])
        self.assertEqual(release["trusted_client_ingress"]["authority"],"same_worker_postgresql_oauth")
        self.assertNotIn("device_machine_ingress",release)
        self.assertNotEqual(
            release["trusted_client_ingress"]["hostname"],
            release["hostname"],
        )

    def test_candidate_has_actions_but_production_is_still_blocked(self):
        self.assertFalse(validate(self.foundation,self.config))
        release=self.foundation["mcp_release"]
        self.assertFalse(release["deployment_ready"])
        self.assertTrue(release["supports_remote_actions"])
        self.assertTrue(
            PENDING_PRODUCTION_BLOCKERS.issubset(set(release["readiness_blockers"]))
        )
        validation=release["validation_evidence"]
        self.assertFalse(validation["production_release_authority"])
        self.assertTrue(validation["interactive_computer_grant_authorized"])
        self.assertTrue(validation["attested_interactive_end_to_end_verified"])
        self.assertTrue(validation["canonical_remote_actions_verified"])
        progress=release["release_evidence_progress"]
        self.assertEqual(set(progress),REQUIRED_PROOFS)
        self.assertEqual({
            key for key,item in progress.items() if item["status"]=="verified"
        },{
            "custom_domain_tls_run_url",
            "remote_actions_contract_run_url",
            "legacy_worker_retirement_run_url",
        })
        self.assertEqual({
            key for key,item in progress.items() if item["status"]=="missing"
        },{
            "oauth_chatgpt_consent_run_url",
            "paired_device_and_grants_run_url",
            "trusted_host_attestation_run_url",
            "multi_device_end_to_end_run_url",
        })
        evidence=release.get("verified_evidence") or {}
        self.assertRegex(
            evidence.get("custom_domain_tls_run_url", ""),
            r"^https://github\.com/ordaxsystems/ordax-platform/actions/runs/[0-9]+$",
        )
        self.assertEqual(evidence.get("worker_version_id"),"e0d2049f-adec-46db-b094-6c9f051964ef")
        self.assertFalse(release["workers_dev"])
        self.assertTrue(self.config["workers_dev"])
        self.assertFalse(self.config["preview_urls"])

    def test_interactive_candidate_is_eligible_while_production_remains_blocked(self):
        self.assertFalse(validate(self.foundation,self.config))
        self.assertTrue(validate_interactive_candidate(self.foundation,self.config))
        release=self.foundation["mcp_release"]
        self.assertEqual(release["validation_mode"],"attested-interactive-candidate")
        self.assertTrue(release["validation_deployment_ready"])
        self.assertTrue(release["supports_remote_actions"])
        evidence=release["oauth_baseline_evidence"]
        self.assertEqual(set(evidence),VALIDATION_BASELINE_EVIDENCE)
        self.assertEqual(evidence["chatgpt_oauth_client_id"],"95d41a8f-0fb8-4c4b-9757-83ba6345062d")

    def test_existing_canonical_worker_can_receive_validated_maintenance_upgrade(self):
        self.assertFalse(validate(self.foundation,self.config))
        self.assertTrue(validate_interactive_candidate(self.foundation,self.config))
        self.assertTrue(validate_maintenance_upgrade(self.foundation,self.config))
        f=copy.deepcopy(self.foundation)
        f["mcp_release"]["verified_evidence"]["worker_version_id"]="not-a-version"
        self.assertFalse(validate_maintenance_upgrade(f,self.config))

    def test_interactive_candidate_cannot_disable_remote_actions(self):
        f=copy.deepcopy(self.foundation)
        f["mcp_release"]["supports_remote_actions"]=False
        f["mcp_release"]["readiness_blockers"].append("canonical_remote_actions_not_ready")
        with self.assertRaisesRegex(McpReleaseError,"interactive_candidate_remote_actions_required"):
            validate_interactive_candidate(f,self.config)

    def test_interactive_candidate_requires_exact_oauth_baseline(self):
        f=copy.deepcopy(self.foundation)
        f["mcp_release"]["oauth_baseline_evidence"]={}
        with self.assertRaisesRegex(McpReleaseError,"baseline_evidence_incomplete"):
            validate_interactive_candidate(f,self.config)
        f=copy.deepcopy(self.foundation)
        f["mcp_release"]["oauth_baseline_evidence"]["candidate_run_url"]="https://evil.example/run/1"
        with self.assertRaisesRegex(McpReleaseError,"baseline_invalid_candidate_run_url"):
            validate_interactive_candidate(f,self.config)
        f=copy.deepcopy(self.foundation)
        f["mcp_release"]["oauth_baseline_evidence"]["chatgpt_oauth_client_id"]="11111111-1111-4111-8111-111111111111"
        with self.assertRaisesRegex(McpReleaseError,"chatgpt_client_invalid"):
            validate_interactive_candidate(f,self.config)

    def test_candidate_flag_cannot_replace_production_readiness(self):
        f=copy.deepcopy(self.foundation)
        f["mcp_release"]["validation_deployment_ready"]=False
        self.assertFalse(validate(f,self.config))
        with self.assertRaisesRegex(McpReleaseError,"interactive_candidate_not_ready"):
            validate_interactive_candidate(f,self.config)

    def test_candidate_must_keep_real_production_blockers_until_release_proofs_exist(self):
        expected={
            "multi_device_end_to_end_not_verified":"multi_device_blocker_inconsistent",
            "production_release_evidence_incomplete":"evidence_blocker_inconsistent",
        }
        for blocker in PENDING_PRODUCTION_BLOCKERS:
            f=copy.deepcopy(self.foundation)
            f["mcp_release"]["readiness_blockers"].remove(blocker)
            with self.subTest(blocker=blocker):
                with self.assertRaisesRegex(McpReleaseError,expected[blocker]):
                    validate(f,self.config)
                with self.assertRaisesRegex(McpReleaseError,expected[blocker]):
                    validate_interactive_candidate(f,self.config)

    def test_release_proof_progress_is_exact_and_cannot_hide_missing_evidence(self):
        f=copy.deepcopy(self.foundation)
        f["mcp_release"]["release_evidence_progress"].pop("oauth_chatgpt_consent_run_url")
        with self.assertRaisesRegex(McpReleaseError,"proof_progress_invalid"):
            validate(f,self.config)

        f=copy.deepcopy(self.foundation)
        f["mcp_release"]["release_evidence_progress"]["paired_device_and_grants_run_url"]={
            "status":"verified","run_url":"https://evil.example/run/1"
        }
        with self.assertRaisesRegex(McpReleaseError,"proof_progress_run"):
            validate(f,self.config)

        f=copy.deepcopy(self.foundation)
        f["mcp_release"]["release_evidence_progress"]["trusted_host_attestation_run_url"]={
            "status":"missing","reason":"short"
        }
        with self.assertRaisesRegex(McpReleaseError,"proof_progress_reason"):
            validate(f,self.config)

        f=copy.deepcopy(self.foundation)
        f["mcp_release"]["readiness_blockers"].remove("production_release_evidence_incomplete")
        with self.assertRaisesRegex(McpReleaseError,"evidence_blocker_inconsistent"):
            validate(f,self.config)

        f=copy.deepcopy(self.foundation)
        f["mcp_release"]["release_evidence_progress"]["multi_device_end_to_end_run_url"]={
            "status":"verified",
            "run_url":"https://github.com/ordaxsystems/ordax-platform/actions/runs/1",
        }
        with self.assertRaisesRegex(McpReleaseError,"multi_device_blocker_inconsistent"):
            validate(f,self.config)

    def test_bogus_production_enablement_without_proofs_is_rejected(self):
        f=copy.deepcopy(self.foundation)
        f["mcp_release"]["deployment_ready"]=True
        f["mcp_release"]["supports_remote_actions"]=True
        f["mcp_release"]["readiness_blockers"]=[]
        proof_url="https://github.com/ordaxsystems/ordax-platform/actions/runs/38183091421"
        f["mcp_release"]["release_evidence_progress"]={
            p:{"status":"verified","run_url":proof_url} for p in REQUIRED_PROOFS
        }
        with self.assertRaisesRegex(McpReleaseError,"independent_proofs"):
            validate(f,self.config)
        f["mcp_release"]["release_evidence"]={p:"not-a-verified-run" for p in REQUIRED_PROOFS}
        with self.assertRaisesRegex(McpReleaseError,"invalid_proof"):
            validate(f,self.config)
        f["mcp_release"]["release_evidence"]={p:proof_url for p in REQUIRED_PROOFS}
        with self.assertRaisesRegex(McpReleaseError,"device_dispatch_not_verified"):
            validate(f,self.config)

    def test_ready_release_cannot_disable_remote_actions(self):
        f=copy.deepcopy(self.foundation)
        f["mcp_release"]["deployment_ready"]=True
        f["mcp_release"]["readiness_blockers"]=[]
        f["mcp_release"]["supports_remote_actions"]=False
        proof_url="https://github.com/ordaxsystems/ordax-platform/actions/runs/38183091421"
        f["mcp_release"]["release_evidence_progress"]={
            p:{"status":"verified","run_url":proof_url} for p in REQUIRED_PROOFS
        }
        with self.assertRaisesRegex(McpReleaseError,"remote_actions_not_ready"):
            validate(f,self.config)

    def test_d1_old_worker_or_broader_bindings_are_never_accepted(self):
        for change in (
            {"name":"ordax-control-plane-v3"},
            {"name":"ordax-control-plane-v3-canary"},
            {"main":"src/index.ts"},
            {"d1_databases":[{"binding":"DB","database_id":"legacy"}]},
            {"durable_objects":{"bindings":[{"name":"DEVICE_SESSIONS"}]}},
            {"durable_objects":{"bindings":[
                {"name":"DEVICE_WAKE","class_name":"ProductDeviceWake"},
                {"name":"SECOND_QUEUE","class_name":"ProductDeviceWake"},
            ]}},
            {"migrations":[{"tag":"product-device-wake-v2",
                "new_sqlite_classes":["DeviceActionAuthority"]}]},
            {"r2_buckets":[{"binding":"ARTIFACTS"}]},
            {"routes":["mcp.ordax.com.br/*"]},
            {"workers_dev":False},
            {"preview_urls":True},
            {"vars":{"PRODUCT_AUTH_ISSUER":"https://evil.example.invalid"}},
        ):
            with self.subTest(change=change):
                c=copy.deepcopy(self.config);c.update(change)
                with self.assertRaises(McpReleaseError): validate(self.foundation,c)
                with self.assertRaises(McpReleaseError): validate_interactive_candidate(self.foundation,c)

    def test_trusted_client_ingress_contract_cannot_be_broadened_or_renamed(self):
        for mutate in (
            lambda ingress: ingress.update({"hostname":"evil.example"}),
            lambda ingress: ingress.update({"public_mcp_exposed":True}),
            lambda ingress: ingress.update({"authority":"other_backend"}),
            lambda ingress: ingress["allowed_exact_paths"].append("/mcp"),
            lambda ingress: ingress["allowed_path_prefixes"].append("/v3/product/"),
        ):
            f=copy.deepcopy(self.foundation)
            mutate(f["mcp_release"]["trusted_client_ingress"])
            with self.assertRaisesRegex(McpReleaseError,"trusted_client_ingress_contract_invalid"):
                validate(f,self.config)
            with self.assertRaises(McpReleaseError):
                validate_interactive_candidate(f,self.config)

    def test_obsolete_device_machine_ingress_is_rejected(self):
        f=copy.deepcopy(self.foundation)
        f["mcp_release"]["device_machine_ingress"]={}
        with self.assertRaisesRegex(McpReleaseError,"obsolete_device_machine_ingress"):
            validate(f,self.config)

    def test_alias_or_duplicate_name_is_rejected(self):
        for field,value in (
            ("worker_name","ordax-control-plane-v3"),
            ("hostname","ordax-control-plane-v3.ordaxsystems.workers.dev"),
            ("entrypoint","src/index.ts"),
            ("transport","stdio"),
        ):
            with self.subTest(field=field):
                f=copy.deepcopy(self.foundation)
                f["mcp_release"][field]=value
                with self.assertRaises(McpReleaseError): validate(f,self.config)
                with self.assertRaises(McpReleaseError): validate_interactive_candidate(f,self.config)

    def test_chatgpt_refresh_contract_keeps_catalog_and_grants_separate(self):
        doc = (ROOT / "docs/CHATGPT-CUSTOM-MCP-SERVER.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("https://mcp.ordax.com.br/mcp", doc)
        self.assertIn("control-plane/cloudflare/src/mcp_http.ts", doc)
        self.assertIn("control-plane/cloudflare/src/product_mcp_entry.ts", doc)
        self.assertIn("Atualizar ferramentas", doc)
        self.assertIn("terminal_exec", doc)
        self.assertIn("process_list", doc)
        self.assertIn("project-native-terminal", doc)
        self.assertIn("project-native-process", doc)
        self.assertIn("snapshot anterior", doc)
        self.assertNotIn("18 para 23 tools", doc)
        self.assertNotIn("reinstalar o servidor para adicionar tools", doc)

    def test_validation_deploy_auto_maintains_existing_canonical_worker_fail_closed(self):
        source = (ROOT / ".github/workflows/ordax-mcp-validation-deploy.yml").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("inputs.publish_production == true", source)
        self.assertIn("maintenance_ready", source)
        self.assertIn("--maintenance-upgrade", source)
        self.assertIn("environment: cloudflare-v3", source)
        self.assertIn("deploy --dry-run --config wrangler.mcp.toml", source)

    def test_public_deployment_smoke_requires_actual_hyperdrive_sql_readiness(self):
        source = (ROOT / ".github/workflows/ordax-mcp-validation-deploy.yml").read_text(
            encoding="utf-8"
        )
        # The OAuth issuer may be healthy while Hyperdrive is disconnected.
        # A public smoke that only checks OAuth could approve that outage.
        self.assertIn("deadline=time.monotonic()+30", source)
        self.assertIn("health=get('/health')", source)
        self.assertIn("direct_oauth_mcp_client", source)
        self.assertNotIn("user_chatgpt_direct", source)
        self.assertIn("ready=get('/ready',timeout=15)", source)
        self.assertIn("assert ready.get('oauth_discovery_ready') is True, ready", source)
        self.assertIn("assert ready.get('postgres_ready') is True, ready", source)
        self.assertIn("assert ready.get('supports_remote_actions') is True, ready", source)

    def test_target_discovery_postgres_changes_trigger_every_mcp_release_gate(self):
        # Worker source changes must reach production validation. New test
        # files are covered by the two non-deploy candidate gates instead.
        workflows = (
            (".github/workflows/product-mcp-canary.yml", 2, 2),
            (".github/workflows/ordax-mcp-canonical.yml", 2, 2),
            (".github/workflows/ordax-mcp-validation-deploy.yml", 1, 0),
        )
        for name, expected_source_count, expected_test_count in workflows:
            with self.subTest(workflow=name):
                source = (ROOT / name).read_text(encoding="utf-8")
                self.assertEqual(
                    source.count('- "control-plane/cloudflare/src/product_mcp_discovery_store.ts"'),
                    expected_source_count,
                )
                self.assertEqual(
                    source.count('- "control-plane/tests/*.test.mts"'),
                    expected_test_count,
                    "new regression tests trigger candidate CI, never a test-only production deploy",
                )
                self.assertNotIn(
                    '- "control-plane/tests/product_mcp_discovery_store.test.mts"',
                    source,
                    "per-test allowlist must not be maintained in parallel",
                )
                self.assertIn(
                    "run: bash scripts/cloudflare/run_mcp_candidate_tests.sh",
                    source,
                )
                runner = (ROOT / "scripts/cloudflare/run_mcp_candidate_tests.sh").read_text("utf-8")
                self.assertIn("node --test control-plane/tests/*.test.mts", runner)
                self.assertTrue(
                    (ROOT / "control-plane/tests/product_mcp_discovery_store.test.mts").is_file()
                )

    def test_new_source_has_one_canonical_attested_action_boundary(self):
        entry=(ROOT/"control-plane/cloudflare/src/product_mcp_entry.ts").read_text("utf-8")
        config=CONFIG.read_text("utf-8")
        self.assertNotIn("src/index.ts",config)
        self.assertNotIn("D1Database",entry)
        self.assertNotIn("env.DB",entry)
        self.assertNotIn("ordax-control-plane-v3",entry)
        self.assertIn('supports_remote_actions: true',entry)
        self.assertIn('supports_attested_remote_reads: true',entry)
        self.assertIn('trusted_operation_required',entry)
        self.assertIn('createCanonicalProductMcpReadHandlers',entry)
        self.assertIn('PRODUCT_MCP_CORE_READ_TOOLS',entry)
        self.assertIn('PRODUCT_MCP_DIRECT_TOOLS',entry)
        self.assertIn('ATTESTED_DEVICE_ACTION_TOOLS',entry)
        self.assertIn('createAttestedDeviceActionHandler',entry)
        self.assertIn('PRODUCT_TRUSTED_CLIENT_HOSTNAME',entry)
        self.assertIn('isProductTrustedClientPath',entry)
        self.assertNotIn('PRODUCT_DEVICE_MACHINE_HOSTNAME',entry)
        self.assertNotIn('isProductDeviceMachinePath',entry)
        self.assertNotIn('createAttestedDeviceReadActionHandler',entry)


if __name__=="__main__":
    unittest.main()
