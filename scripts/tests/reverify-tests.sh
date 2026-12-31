#!/usr/bin/env bash
# Revert one gate behaviour at a time and require the suite to NAME it.
#
# scripts/tests/reverify-gates.sh proves a GATE rejects a planted defect. This
# proves the TESTS reject a reverted behaviour, which is the other half and the
# one a passing suite cannot supply on its own: a test that asserts what it just
# constructed passes forever, and so does a test whose subject was quietly
# rewritten underneath it.
#
# Each probe below names the test ids that must fail. Requiring a non-zero exit
# alone is not enough — it proves the suite noticed something, not that the
# assertion which noticed is the one that describes the behaviour. A suite can
# catch a mutant by accident through an unrelated fixture, and then the mutant
# has demonstrated detection without demonstrating coverage.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || { echo "Cannot run: $ROOT cannot be entered."; exit 2; }
SP="$(mktemp -d)"

# Backups live outside $SP, for the reason reverify-gates.sh records: between
# planting and restoring, the backup is the only copy of the original, and
# keeping it in the directory the cleanup removes means an interrupt destroys
# the means of restoration.
BK="$(mktemp -d)"
OUT="$SP/rt.out"

MUT_FILES=()

_slot() { printf '%s' "$1" | tr '/' '_'; }

mut() {
  local f="$1" s
  s="$(_slot "$f")"
  [ -e "$BK/$s" ] || cp "$f" "$BK/$s"
  case " ${MUT_FILES[*]:-} " in
    *" $f "*) ;;
    *) MUT_FILES+=("$f") ;;
  esac
}

res() {
  local f="$1" s
  s="$(_slot "$f")"
  [ -e "$BK/$s" ] && cp "$BK/$s" "$f"
  return 0
}

restore_all() {
  [ "${#MUT_FILES[@]}" -eq 0 ] && return 0
  local f
  for f in "${MUT_FILES[@]}"; do res "$f"; done
}

cleanup() { restore_all; rm -rf "$SP" "$BK"; }
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

pass=0; fail=0

# Every module this harness plants against. Named rather than discovered: a
# module that stops being loaded would otherwise drop out of the clean-tree and
# restored-tree checks without either of them failing.
# The modules whose assertions this harness reverts behaviour against, plus the
# one holding the vacuity floors those same gates carry. check-platform-crs.py,
# check-policy-admission.py and validate-dashboards.py each assert a floor under
# their corpus AND the verdict over it; a mutant reverting the floor half is held
# by test_corpus_floors and by nothing in the list below, so without it that
# mutant reads as a miss when a test does in fact catch it.
ALL_MODULES=(test_policy_admission test_platform_crs test_dashboards
  test_render_addons test_image_pins test_log_volume_budget test_controls
  test_corpus_floors test_registry test_chart_deprecation test_falco_rule_floor
  test_falco_floor_alarm
  test_image_vulnerabilities test_renovate_coverage test_lb_scheme_inputs
  test_kubeconform_scan test_image_extraction test_image_verification
  test_policy_validity test_verdicts test_kyverno_test test_digest_rewrite
  test_digest_rewrite_run test_workflows test_ai_config test_alert_coverage
  test_athena_panel_columns test_catalog_revision test_env_coverage
  test_externalsecret_keys test_serviceaccount_bindings test_workflow_id_masking
  test_hardcoded_org test_catalog test_kustomize_roots test_properties
  test_pod_security
  test_druid_runtime test_sync_waves test_render_determinism
  test_disruption_budgets test_node_images test_named_things
  test_dashboard_roots test_dashboard_placement test_alert_severity_routes
  test_burn_rate_budgets
  test_alert_rule_tests test_values_keys test_cilium_policies
  test_secret_store_refs test_gatelib test_rate_denominators)

# Bytecode caching keys on (mtime, size). A restore and the next mutation inside
# the same second can hand the run the PREVIOUS mutant's module, and the suite
# then reports the previous mutant's failing test against this mutant's label —
# a green line naming the wrong assertion, which is worse than a red one.
_suite() {
  rm -rf "$ROOT/scripts/__pycache__" "$ROOT/scripts/tests/__pycache__"
  ( cd "$ROOT/scripts/tests" \
    && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest "$@" ) >"$OUT" 2>&1
}

# rejects <label> <module>[,<module>...] <test-id>...
#
# The suite must exit non-zero AND every named test id must appear on a FAIL: or
# ERROR: line. A mutant caught only by tests other than the ones that name the
# behaviour is reported as a miss, because the assertion that was supposed to
# hold the behaviour did not.
#
# A behaviour one module decides and a script acts on is held in two places,
# the unit test on the decision and the gate test on the run it changes, so a
# probe may name several modules, comma-separated. A test id is matched by its
# name alone, so the ids a probe names are distinct across its modules.
#
# The verdict reads the named tests and nothing else, so they are what runs:
# each id selects the test methods of that name in the modules the probe names,
# and they must reject the mutant on their own, not only after other tests have
# run. A probe that misses runs its modules whole, so the report says what it
# always has: whether any test rejected the mutant, and which ones did.
rejects() {
  local label="$1" modules=() only=() t rc alone whole
  IFS=, read -ra modules <<<"$2"
  shift 2
  # A module outside ALL_MODULES is one the clean-tree check never ran, so its
  # suite may be red before anything is planted, and a red suite rejects every
  # mutant. A probe names only modules that check found green.
  for t in "${modules[@]}"; do
    case " ${ALL_MODULES[*]} " in
      *" $t "*) ;;
      *) printf "  HARNESS %-56s %s is not in ALL_MODULES, so the clean tree never ran it\n" "$label" "$t"
         fail=$((fail+1)); return ;;
    esac
  done
  # An identifier carries no glob or regex metacharacter, so the selection
  # below and the FAIL: lines read after it both match the name exactly.
  for t in "$@"; do
    if ! [[ "$t" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
      printf "  HARNESS %-56s %s is not a test method's name\n" "$label" "$t"
      fail=$((fail+1)); return
    fi
    only+=(-k "*.$t")
  done
  _suite "${only[@]}" "${modules[@]}"
  rc=$?
  _python_ran "$label" "$rc" || return
  alone="$(_unrejected "$@")"
  if [ "$rc" -ne 0 ] && [ -z "$alone" ]; then
    printf "  ok    %-56s\n" "$label"
    for t in "$@"; do printf "          %s\n" "$(grep -m1 -E "^(FAIL|ERROR): ${t} " "$OUT")"; done
    pass=$((pass+1)); return
  fi
  _suite "${modules[@]}"
  rc=$?
  _python_ran "$label" "$rc" || return
  fail=$((fail+1))
  if [ "$rc" -eq 0 ]; then
    printf "  MISS  %-56s the suite passed the mutant\n" "$label"
    return
  fi
  whole="$(_unrejected "$@")"
  if [ -n "$whole" ]; then
    printf "  MISS  %-56s rejected, but not by %s\n" "$label" "$whole"
  else
    printf "  MISS  %-56s rejected by %s only after other tests have run\n" "$label" "$alone"
  fi
  grep -E "^(FAIL|ERROR): " "$OUT" | sed 's/^/          /'
}

# A run python never started is no verdict on the mutant either way.
_python_ran() {
  if [ "$2" -eq 126 ] || [ "$2" -eq 127 ]; then
    printf "  HARNESS %-56s rc=%s — python did not run; not a verdict\n" "$1" "$2"
    fail=$((fail+1)); return 1
  fi
}

# The named ids that no FAIL: or ERROR: line of the last run names.
_unrejected() {
  local t missing=()
  for t in "$@"; do
    grep -qE "^(FAIL|ERROR): ${t} " "$OUT" || missing+=("$t")
  done
  printf '%s' "${missing[*]:-}"
}

# edit <file> <<'PY' … PY
#
# The mutation is a Python string replacement over a backed-up copy, and it
# asserts its own anchor. scripts/tests/controls.py records why: sed address
# ranges, in-place flags and character classes differ between BSD and GNU, so a
# mutation written with them lands on one platform and no-ops on the other while
# reporting the same result on both. A mutation that silently fails to apply
# hands the suite an unchanged file, the suite correctly passes, and the pass is
# recorded as evidence the probe worked.
edit() {
  local f="$1"
  mut "$f"
  python3 - "$f" || { echo "HARNESS mutation script failed for $f"; fail=$((fail+1)); }
}

echo "── Clean tree: the suite must PASS before anything is planted ──"
if ! _suite "${ALL_MODULES[@]}"; then
  echo "  FAIL  the suite is already red, so a red result below would prove nothing"
  sed -n '1,40p' "$OUT" | sed 's/^/          /'
  exit 1
fi
echo "  ok    all ${#ALL_MODULES[@]} module(s) this harness mutates against are green on the unmodified tree"
echo

echo "── One behaviour reverted at a time; the suite must name it ──"

# The store admits no tenant's namespace. Each probe weakens how its conditions
# are read, and the tests that plant the weakness it lets through must fail.
F=scripts/check-secret-store-refs.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if key not in tenant:\n            continue\n",
              "        if key not in tenant:\n            return True\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store conditions: take a requirement on a label a tenant lacks as refusing it" test_secret_store_refs \
  test_one_condition_the_tenant_labels_pass_is_reported \
  test_a_requirement_rules_a_tenant_out_only_on_the_tenants_own_labels
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('or (op == "NotIn" and tenant[key] in values)',
              'or (op == "NotIn" and tenant[key] not in values)', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store conditions: read NotIn as In" test_secret_store_refs \
  test_a_requirement_rules_a_tenant_out_only_on_the_tenants_own_labels \
  test_the_catalog_passes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if not conditions:\n        return [\n", "    if not conditions:\n        return []\n        return [\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store conditions: pass a store that declares none" test_secret_store_refs \
  test_a_store_without_conditions_admits_every_namespace
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if condition.get("namespaces") or condition.get("namespaceRegexes"):\n',
              "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store conditions: let a condition admit namespaces by name" test_secret_store_refs \
  test_a_condition_naming_namespaces_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if not any(admits_unlabelled(selector) for selector in selectors):\n",
              "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store conditions: refuse the catalog's own namespaces unread" test_secret_store_refs \
  test_conditions_admitting_no_unlabelled_namespace_are_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if not operators <= {"In", "NotIn", "Exists", "DoesNotExist"}:\n',
              "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store conditions: read an operator no selector has as a requirement" test_secret_store_refs \
  test_an_operator_no_selector_has_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('for key in ("path", "from")', 'for key in ("path",)', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store patches: read where an op writes and not where it moves from" test_secret_store_refs \
  test_a_patch_reaching_the_conditions_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        return not isinstance(spec, dict) or "conditions" in spec or "$patch" in spec\n',
              "        return False\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store patches: take a strategic merge patch for one that reaches nothing" test_secret_store_refs \
  test_a_patch_reaching_the_conditions_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('REACHES_CONDITIONS = ("", "/", "/spec", CONDITIONS)',
              "REACHES_CONDITIONS = (CONDITIONS,)", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store patches: miss an op replacing the object that holds the conditions" test_secret_store_refs \
  test_a_patch_reaching_the_conditions_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    except yaml.YAMLError:\n        return True\n",
              "    except yaml.YAMLError:\n        return False\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store patches: pass a patch the gate cannot read" test_secret_store_refs \
  test_a_patch_reaching_the_conditions_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if not tenant:\n        print(\n", "    if False:\n        print(\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store conditions: hold the store to a fence that selects nothing" test_secret_store_refs \
  test_a_fence_selecting_no_namespace_by_label_cannot_run
res $F

# A store the conditions keep out means nothing while a tenant can write any
# External Secrets kind. Each probe loosens what the gate takes for a policy
# refusing them all.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(' or spec.get("validationActions") != ["Deny"]:', ":", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store refusal: take an auditing policy for a refusal" test_secret_store_refs \
  test_a_tenant_left_an_external_secrets_kind_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('if doc.get("kind") != "ValidatingPolicy" or ', "if ", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store refusal: take any kind of policy for a refusal" test_secret_store_refs \
  test_a_tenant_left_an_external_secrets_kind_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if {str(k): str(v) for k, v in labels.items()} != tenant:\n        return False\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store refusal: take a refusal of other namespaces for one of a tenant's" test_secret_store_refs \
  test_a_tenant_left_an_external_secrets_kind_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        and set(rule.get("operations") or []) >= TENANT_WRITES\n', "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store refusal: take a refusal of creates alone" test_secret_store_refs \
  test_a_tenant_left_an_external_secrets_kind_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if any({"DELETE", "*"} & set(rule.get("operations") or []) for rule in rules):\n        return False\n', "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store refusal: take a refusal that holds a tenant's teardown" test_secret_store_refs \
  test_a_refusal_matching_a_delete_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        "*" in (rule.get("apiGroups") or [])\n', "        True\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store refusal: take today's groups by name for every group" test_secret_store_refs \
  test_a_tenant_left_an_external_secrets_kind_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        and "*" in (rule.get("resources") or [])\n', "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store refusal: take some kinds for every kind" test_secret_store_refs \
  test_a_tenant_left_an_external_secrets_kind_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        and rule.get("scope") == "Namespaced"\n', "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store refusal: take a rule over every scope" test_secret_store_refs \
  test_a_tenant_left_an_external_secrets_kind_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if any(refuses_tenant_external_secrets(doc, tenant) for doc in documents(path)):\n            return path\n",
              "        return path\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store refusal: take the first policy found for the refusal" test_secret_store_refs \
  test_a_tenant_left_an_external_secrets_kind_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('POLICY_DIR.glob("*/base/*.y*ml")', 'POLICY_DIR.glob("networking/base/*.y*ml")', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store refusal: look for the refusal in one policy group" test_secret_store_refs \
  test_the_shipped_refusal_is_found \
  test_a_policy_refusing_every_kind_and_no_delete_passes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    refusal = refusal_policy(tenant)\n    if refusal is None:\n",
              "    refusal = refusal_policy(tenant)\n    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store refusal: pass a tree nothing refuses a tenant's External Secrets in" test_secret_store_refs \
  test_a_tenant_left_an_external_secrets_kind_is_reported
res $F

# The Kyverno suite's fixtures are what a tenant might write, not what the
# catalog ships, and the two gates asking what it ships leave them out.
F=scripts/gatelib.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(".is_relative_to(KYVERNO_FIXTURES)", ".as_posix().startswith(KYVERNO_FIXTURES.as_posix())", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "fixtures: take a sibling sharing the prefix for the suite" test_gatelib \
  test_a_sibling_sharing_the_prefix_is_not
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    return pathlib.PurePosixPath(pathlib.PurePath(rel).as_posix()).is_relative_to(KYVERNO_FIXTURES)\n",
              "    return False\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "fixtures: read the suite's fixtures as shipped" test_gatelib,test_externalsecret_keys,test_secret_store_refs \
  test_a_path_under_the_suite_is_a_fixture \
  test_the_kyverno_suites_fixtures_are_not_read \
  test_the_kyverno_suites_fixtures_are_not_consumers
res $F

F=scripts/check-externalsecret-keys.py
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(" or gatelib.is_kyverno_fixture(rel):", ":", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "externalsecret-keys: ask the suite's fixtures for a patched key" test_externalsecret_keys \
  test_the_kyverno_suites_fixtures_are_not_read
res $F

F=scripts/check-secret-store-refs.py
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(" or gatelib.is_kyverno_fixture(rel):", ":", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "store refs: count the suite's fixtures as the store's consumers" test_secret_store_refs \
  test_the_kyverno_suites_fixtures_are_not_consumers
res $F

F=scripts/check-policy-admission.py
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('index = (result.get("properties") or {}).get("cel.validationIndex", "?")',
              'index = result.get("rule", "?")', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "report keys: read the rule field a ValidatingPolicy fills with one word" \
  test_policy_admission \
  test_the_key_is_the_policy_and_its_validation_index \
  test_a_second_validation_keys_apart_from_the_first
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('if not isinstance(doc, dict) or not doc.get("kind"):',
              'if not isinstance(doc, dict):', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "prepare: keep kind-less documents" test_policy_admission \
  test_a_kindless_document_is_dropped
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if not passes:\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "runtime pod: admit on absence of denials alone" test_policy_admission \
  test_a_pod_no_rule_evaluated_is_not_admitted \
  test_a_skip_is_neither_a_pass_nor_a_denial \
  test_a_clean_canary_cannot_carry_a_missing_runtime_pod
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        and not _is_runtime_pod(r)\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "judge: count the runtime pod as a foreign addon" test_policy_admission \
  test_the_runtime_pod_is_not_counted_among_flagged_addons
res $F

F=scripts/check-platform-crs.py
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if want != "boolean" and isinstance(value, bool):',
              "    if False:", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "types: let a bool satisfy integer, as Python does" test_platform_crs \
  test_a_bool_does_not_satisfy_integer
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if "default" in (props.get(name) or {}):', "        if False:", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "required: drop the defaulting exemption" test_platform_crs \
  test_a_missing_required_property_that_declares_a_default_is_admitted
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        check_list_uniqueness(value, schema, path, kind, source, problems)",
              "        pass", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "list identity: check only the top level" test_platform_crs \
  test_a_set_list_identifies_a_scalar_by_itself \
  test_an_absent_key_participates_in_the_identity \
  test_three_entries_sharing_an_identity_report_each_repeat
res $F

# The version the pin resolves is upstream of every schema assertion above: read
# the wrong source and the CRDs come from a chart the fleet does not install,
# read no source and there is nothing to check against. Both are refusals rather
# than empty answers, and an emptied corpus produces the first.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if not OPERATOR_APPSET.is_file():", "    if False:", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pin: an absent ApplicationSet resolves nothing and walks on" test_platform_crs \
  test_an_absent_appset_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        sys.exit(gatelib.CANNOT_RUN)\n',
    '        sys.exit(1)\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pin: an absent ApplicationSet is the tree's fault, not a refusal" test_platform_crs \
  test_an_absent_appset_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(r'        r"repoURL:\s*\S*ghcr\.io/nanohype/eks-agent-platform/charts.*?targetRevision:\s*(\S+)",',
              r'        r"targetRevision:\s*(\S+)",', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pin: read any source's targetRevision, not the operator's" test_platform_crs \
  test_the_operator_source_is_the_one_read \
  test_an_appset_with_no_operator_source_stops
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('''    return m.group(1).strip().strip("\\"'")''', "    return m.group(1).strip()", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pin: keep the quotes a YAML scalar carries" test_platform_crs \
  test_a_quoted_revision_is_unquoted
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    missed = sorted(candidates - reached)\n", "    missed: list[str] = []\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "platform-crs run: pass a CR no schema reached as walked" test_platform_crs \
  test_a_cr_of_a_kind_the_chart_ships_no_schema_for_fails
res $F

F=scripts/validate-dashboards.py
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    r"|\\$(\\w+)"  # $name\n'
              '    r"|\\[\\[(\\w+)(?::[^\\]]*)?\\]\\]"  # [[name]] and [[name:csv]]\n', "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "variables: match only the braced form" test_dashboards \
  test_the_bare_form_every_dashboard_here_uses \
  test_the_bracket_form \
  test_a_builtin_beside_a_real_variable_leaves_the_real_one
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        for child in node.get("panels", []) or []:\n'
              "            alert_panels(child, titles)", "        pass", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alerts: scan panels flat, skipping collapsed rows" test_dashboards \
  test_an_alert_inside_a_collapsed_row_is_found \
  test_a_top_level_alert_panel_is_found \
  test_an_untitled_alert_panel_is_still_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    for rel in KUSTOMIZE_DS.findall(kustom.read_text(encoding="utf-8")):\n'
              "        ds = kustom.parent / rel",
              '    for ds in sorted((kustom.parent / "datasources").glob("*.yaml")):\n'
              "        rel = ds.name", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "datasources: glob the directory, not the kustomization" test_dashboards \
  test_a_datasource_file_absent_from_resources_is_not_wired
res $F

# The verdicts, as opposed to the extractors they compose. Each of these empties
# a decision rather than changing how a helper behaves, which is the shape a
# coverage figure cannot see and a return-nothing assertion does not catch.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("def check_local_dashboards(root: pathlib.Path) -> list[str]:\n"
              "    wired = wired_datasource_refs(root)",
              "def check_local_dashboards(root: pathlib.Path) -> list[str]:\n"
              "    return []\n"
              "    wired = wired_datasource_refs(root)", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "offline verdict: report nothing, whatever the tree holds" test_dashboards \
  test_a_panel_naming_an_unwired_datasource_is_reported \
  test_an_undeclared_template_variable_is_reported \
  test_a_locally_authored_board_whose_json_cannot_be_read_is_reported \
  test_a_declared_variable_nothing_references_reports_a_broken_parser \
  test_every_detection_is_reported_from_one_pass
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if json.loads(f'\"{expected}\"') != name:\n", "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboards run: compare no pinned title with the board's" test_dashboards \
  test_an_id_resolving_to_another_board_fails_naming_both_titles
res $F

F=scripts/render-addons.py
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        return self.oci_ref() if self.is_oci else self.repo",
              "        return self.repo", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "source: fetch an OCI chart from its bare repoURL" test_render_addons \
  test_an_oci_chart_is_fetched_from_its_reference
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    cmd = ["helm", "template", unit.release, str(archive)]',
              '    cmd = ["helm", "template", unit.release, unit.source, "--version", unit.version]', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render: hand helm the registry reference, not the archive" test_render_addons \
  test_the_archive_is_fetched_from_the_unit_source_and_rendered
res $F

# Release names: a unit renders under the release Argo CD installs, read the way
# the ApplicationSet controller fills the template in, or it does not render.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    cmd = ["helm", "template", unit.release, str(archive)]',
              '    cmd = ["helm", "template", unit.chart, str(archive)]', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "release: render under the chart's own name" test_render_addons \
  test_the_chart_renders_under_the_release_argo_cd_names
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if not unit.release:\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "release: render a unit whose release cannot be read" test_render_addons \
  test_a_unit_whose_release_cannot_be_read_is_refused_before_anything_is_fetched \
  test_a_unit_built_without_a_release_is_refused_the_same_way
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    raw = helm.get("releaseName") or (template.get("metadata") or {}).get("name")\n',
    '    raw = helm.get("releaseName")\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "release: name no release after its Application" test_render_addons \
  test_without_one_the_release_is_the_application_name
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if "{{" in name:\n', '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "release: take a name still reading a cluster as a release" test_render_addons \
  test_a_name_reading_anything_but_the_element_is_refused \
  test_an_element_field_that_is_itself_a_template_is_refused \
  test_a_chart_pinned_on_the_source_reads_no_element
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(r'''    r"(?:[ \t\r\n]*\{\{-[ \t\r\n]+|\{\{[ \t\r\n]*)"''',
              r'''    r"\{\{-?[ \t\r\n]*"''', 1)
m = m.replace(r'''    r"(?:[ \t\r\n]+-\}\}[ \t\r\n]*|[ \t\r\n]*\}\})"''',
              r'''    r"[ \t\r\n]*-?\}\}"''', 1)
assert m.count(r'''-?''') == s.count(r'''-?''') + 2, "mutation did not land"
p.write_text(m)
PY
rejects "release: leave the white space a trim marker takes" test_render_addons \
  test_a_trim_marker_takes_the_white_space_beside_it_and_no_more
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    "    return {k: v for k, v in element.items() if k not in gen.shadowed}\n",
    "    return dict(element)\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "fields: read an element field a clusters member sets over" test_render_addons,test_sync_waves \
  test_an_element_field_a_clusters_member_ahead_of_it_sets_is_the_clusters \
  test_a_clusters_member_sets_values_only_when_it_lists_some \
  test_a_field_a_clusters_generator_ahead_of_the_list_sets_is_the_clusters
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    "        lambda ref: str(fields[ref.group(1)]) if ref.group(1) in fields else ref.group(0),\n",
    "        lambda ref: ref.group(0),\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "fields: leave a list element's fields out of what they fill" test_render_addons,test_sync_waves \
  test_a_release_name_reading_an_element_field_takes_its_value \
  test_a_list_element_fills_in_the_fields_the_name_reads \
  test_every_application_is_named_as_argo_cd_names_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    return name if name and "{{" not in name else appset.removesuffix(".yaml")\n', '    return name\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "names: name an Application by a template it cannot render" test_render_addons \
  test_a_name_read_from_anything_else_is_the_appsets
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if "clusters" in member and not after_list:\n',
              '            if "clusters" in member:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "release: let a clusters member after the list set over it" test_render_addons \
  test_an_element_field_a_clusters_member_ahead_of_it_sets_is_the_clusters
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('                shadowed |= CLUSTER_PARAMS | ({"values"} if values else set())\n',
              '                shadowed |= CLUSTER_PARAMS | {"values"}\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "release: take values as set by a clusters member listing none" test_render_addons \
  test_a_clusters_member_sets_values_only_when_it_lists_some
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("\n                            release=release,\n", "\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "release: discover a listed unit without its release" test_render_addons \
  test_a_release_name_reading_an_element_field_takes_its_value \
  test_a_catalog_rendering_one_owner_per_object_passes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("\n                    release=release,\n", "\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "release: discover a pinned unit without its release" test_render_addons \
  test_a_chart_pinned_on_the_source_reads_no_element
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    (
        '    kept = {\n'
        '        gatelib.chart_archive_or_exit(u.source, u.chart, u.version)\n'
        '        for u in units\n'
        '        if u.chart not in SKIP_CHARTS\n'
        '    }\n'
    ),
    '    kept = {gatelib.chart_archive_or_exit(u.source, u.chart, u.version) for u in units}\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "fetch: fetch the charts SKIP_CHARTS says cannot be fetched" test_render_addons \
  test_a_skipped_chart_is_neither_fetched_nor_kept
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if self.repo.rsplit("/", 1)[-1] == self.chart:', "        if False:", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "oci: append the chart name to every repoURL" test_render_addons \
  test_a_repo_url_ending_in_the_chart_name_is_used_as_is
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(r'm = re.match(r"\$values/(.+)/values\.yaml$", vf)',
              r'm = re.match(r"\$values/(.+)/values.*\.yaml$", vf)', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "addon path: take it from any values file" test_render_addons \
  test_a_per_environment_file_alone_does_not_supply_the_path
res $F

# stale_skips is the only thing that re-reads a skip's stated reason. Read
# wrong one way, every skip is reported expired; the other, none ever is.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            except registry.ChartUnavailable:\n                continue\n'
              '        stale.append(',
              '            except registry.ChartUnavailable:\n                pass\n'
              '        stale.append(', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "stale skips: call an unreachable chart fetchable" test_render_addons \
  test_a_skipped_chart_that_still_cannot_be_fetched_stays
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        stale.append((u.chart, SKIP_CHARTS[u.chart]))', '        pass', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "stale skips: never report one" test_render_addons \
  test_a_skipped_chart_that_fetches_is_stale
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    dropped = registry.prune_archives(kept)', '    dropped = 0', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "fetch: carry the files no pin names" test_render_addons \
  test_the_pinned_archives_and_their_records_are_what_the_cache_holds
res $F

# The probe asks as a client with no login and no cache would, because a run
# for a fork's pull request has neither.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    (
        '                registry.chart_archive(\n'
        '                    u.source, u.chart, u.version, cache=pathlib.Path(empty), credentials={}\n'
        '                )\n'
    ),
    '                registry.chart_archive(u.source, u.chart, u.version, cache=pathlib.Path(empty))\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "stale skips: fetch with the login stored where the gate runs" test_render_addons \
  test_a_chart_only_the_stored_login_fetches_is_no_stale_skip \
  test_the_fetch_is_handed_no_login_and_an_empty_cache_of_its_own
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    (
        '                registry.chart_archive(\n'
        '                    u.source, u.chart, u.version, cache=pathlib.Path(empty), credentials={}\n'
        '                )\n'
    ),
    '                registry.chart_archive(u.source, u.chart, u.version, credentials={})\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "stale skips: take an archive the chart cache holds for a fetch" test_render_addons \
  test_an_archive_left_in_the_chart_cache_is_no_stale_skip
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            ok, msg = render(u, env, objects)\n", "            ok, msg = render(u, env, None)\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render-addons run: pool no render's cluster-scoped objects" test_render_addons \
  test_an_object_two_applications_install_fails_naming_both \
  test_a_catalog_rendering_one_owner_per_object_passes
res $F

# Placement: an Application lands on the clusters its own generator selects, and
# a source deployed through generators that select apart is refused, not read as
# one of them.
F=scripts/render-addons.py
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        labels: dict[str, str] = {}\n        expressions: list[object] = []\n", "        expressions: list[object] = []\n", 1)
m = m.replace("    generated: list[Generated] = []\n", "    generated: list[Generated] = []\n    labels: dict[str, str] = {}\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: read every generator's selector into each one's" test_render_addons \
  test_each_generator_carries_its_own_selector_and_elements \
  test_each_unit_is_placed_by_the_generator_it_sits_in
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            expressions += written if isinstance(written, list) else [written]\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: drop a generator's matchExpressions" test_render_addons,test_dashboard_roots \
  test_a_generator_carries_its_match_expressions_as_written \
  test_the_spoke_roots_land_on_every_full_tier_cluster_but_the_hub
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    "            expressions += written if isinstance(written, list) else [written]\n",
    "            expressions += written if isinstance(written, list) else []\n",
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: drop matchExpressions that are not a list" test_render_addons \
  test_a_generator_carries_its_match_expressions_as_written
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if len(distinct) > 1:\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: read generators that select apart as one of them" \
  test_render_addons,test_render_determinism \
  test_a_chart_deployed_through_generators_that_select_apart_is_refused \
  test_an_element_listed_under_two_generators_that_select_apart_is_refused \
  test_an_overlay_two_generators_place_apart_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            if _listed_again(twin, unit):\n                continue\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: keep an element listed under two generators twice" test_render_addons \
  test_an_element_listed_under_two_generators_that_select_alike_is_one_unit
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            twin.placement_refused = twin.placement_refused or refused\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: let the first listing of a split element pass" test_render_addons \
  test_an_element_listed_under_two_generators_that_select_apart_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    return moved == first\n", "    return True\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: fold two releases of one path into one unit" test_render_addons \
  test_two_elements_naming_one_path_stay_two_units
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                if (str(key), str(value)) != SECRET_TYPE:\n", "                if True:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: read the secret-type marker as narrowing" test_render_addons \
  test_the_secret_type_marker_narrows_nothing
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                if (str(key), str(value)) != SECRET_TYPE:\n",
              "                if str(key) != SECRET_TYPE[0]:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: drop every secret-type value, not just the cluster marker" test_render_addons \
  test_a_secret_type_other_than_cluster_is_kept
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    return moved == first\n",
              "    return (second.path, second.namespace) == (first.path, first.namespace)\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: take a listing by its path and namespace alone" test_render_addons \
  test_a_listing_that_differs_in_version_is_another_unit
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    refused = sorted({u.placement_refused for u in rendered if u.placement_refused})\n", "    refused: list[str] = []\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render-addons run: read ownership through a split placement" test_render_addons \
  test_a_unit_whose_generators_select_apart_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                    placement_refused=placement.refused,\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: place a literal chart as if its generators agreed" test_render_addons \
  test_a_chart_deployed_through_generators_that_select_apart_is_refused
res $F

F=scripts/check-policy-admission.py
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
line = [ln for ln in s.splitlines() if "Exclusion-list parity" in ln][0]
m = s.replace(line, line + "\n    return True, set(), set()", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "parity verdict: agree, whatever the six policies hold" test_policy_admission \
  test_six_identical_lists_agree \
  test_one_list_missing_a_namespace_is_a_mismatch \
  test_one_list_carrying_an_extra_namespace_is_a_mismatch \
  test_the_namespaces_returned_are_the_shared_baseline \
  test_the_shipped_policies_agree
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if len(exprs) != 1:\n", "    if not exprs:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "parity: read the first namespace expression and ignore the rest" \
  test_policy_admission test_a_second_namespace_expression
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if spec.get("matchConditions"):\n', "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "parity: let a matchCondition narrow one policy unseen" test_policy_admission \
  test_each_other_narrowing_field
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if len(validations) != 1:\n", "        if not validations:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "parity: accept a policy whose second validation no canary reaches" \
  test_policy_admission test_a_policy_holding_two_validations_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            if got != want:\n", "            if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "tier split: accept any validationActions on any overlay" test_policy_admission \
  test_development_never_denies_and_production_never_only_audits \
  test_an_added_warn_is_a_different_action_set
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if seen < len(EXCLUSION_POLICIES):\n", "    if seen < 1:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "tier split: judge an overlay that rendered almost nothing" test_policy_admission \
  test_an_overlay_rendering_too_few_policies_is_not_vacuously_right
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if name not in listed:\n', '            if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "tier split: pass a policy EXCLUSION_POLICIES does not list" test_policy_admission \
  test_a_policy_nothing_else_reads_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('sorted(controllers or []) != JUDGED_CONTROLLERS', 'controllers == []', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "tier split: judge whatever controllers a policy on pods names" test_policy_admission \
  test_a_policy_on_pods_judges_every_controller_but_replica_sets
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("held = (parity_ok, coverage_ok, actions_ok, boundary_ok, exceptions_ok, unread_ok)",
              "held = (parity_ok, coverage_ok, boundary_ok, exceptions_ok, unread_ok)", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "main: pass with the tier split broken" test_policy_admission \
  test_any_one_failing_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("held = (parity_ok, coverage_ok, actions_ok, boundary_ok, exceptions_ok, unread_ok)",
              "held = (parity_ok, coverage_ok, actions_ok, exceptions_ok, unread_ok)", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "main: pass with a boundary policy that only audits" test_policy_admission \
  test_any_one_failing_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("held = (parity_ok, coverage_ok, actions_ok, boundary_ok, exceptions_ok, unread_ok)",
              "held = (parity_ok, coverage_ok, actions_ok, boundary_ok, unread_ok)", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "main: pass with PolicyExceptions honoured everywhere" test_policy_admission \
  test_any_one_failing_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("held = (parity_ok, coverage_ok, actions_ok, boundary_ok, exceptions_ok, unread_ok)",
              "held = (parity_ok, coverage_ok, actions_ok, boundary_ok, exceptions_ok)", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "main: pass with a filter that admits what a policy judges" test_policy_admission \
  test_any_one_failing_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("set.intersection(*excluded)", "set.union(*excluded)", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "filters: a namespace one policy leaves alone is one none reaches" test_policy_admission \
  test_the_policies_and_the_namespaces_all_of_them_leave_alone_are_read \
  test_any_other_kind_is_refused_whatever_name_it_carries \
  test_the_shipped_policies_leave_the_system_namespaces_alone
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('str(resource).partition("/")[0]', "str(resource)", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "filters: read a subresource as a resource of its own" test_policy_admission \
  test_the_policies_and_the_namespaces_all_of_them_leave_alone_are_read \
  test_a_listed_kind_a_policy_names_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if not str(doc.get("kind")).endswith("Policy"):\n            continue\n', "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "filters: read every document in a policy group as a policy" test_policy_admission \
  test_the_policies_and_the_namespaces_all_of_them_leave_alone_are_read \
  test_the_shipped_policies_leave_the_system_namespaces_alone
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if doc.get("kind") == "ConfigMap"\n        for entry', "        for entry", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "filters: read the list out of any object that carries one" test_policy_admission \
  test_only_a_config_map_carries_the_list
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if not entries:\n        return [", "    if False:\n        return [", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "filters: pass a render that lists none" test_policy_admission \
  test_a_render_with_no_filters_is_not_vacuously_right
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if len(scope) != 2:\n            problems.append(", "        if len(scope) != 2:\n            str(", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "filters: pass an entry that is not three fields" test_policy_admission \
  test_an_entry_of_another_shape_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        elif scope[0] in unreached:\n", '        elif scope[0] in unreached or scope[1] != "*":\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "filters: a name confines a filter" test_policy_admission \
  test_any_other_kind_is_refused_whatever_name_it_carries
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        elif kind not in UNJUDGED:\n", "        elif False:\n", 1).replace(
    "if UNJUDGED[kind] in resources", "if UNJUDGED.get(kind) in resources", 1
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "filters: a kind nobody recorded is one no policy judges" test_policy_admission \
  test_any_other_kind_is_refused_whatever_name_it_carries \
  test_policies_with_no_exclusion_list_leave_no_namespace_alone
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                if UNJUDGED[kind] in resources\n", "                if False\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "filters: a recorded kind stays recorded whatever a policy names" test_policy_admission \
  test_a_listed_kind_a_policy_names_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            problems = problems_of(manifest) if rendered else [message]\n",
              '            problems = problems_of(manifest) if env == "development" else []\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "filters: judge development alone" test_policy_admission \
  test_every_environment_is_held
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        lambda rendered: filter_problems(rendered) + bypass_problems(rendered),\n', '        filter_problems,\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "unread writes: judge the filters alone" test_policy_admission \
  test_every_environment_is_held
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if data.get(setting) != want\n', '        if data.get(setting) and not want\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "unread writes: any value of a setting is the catalog's" test_policy_admission \
  test_any_other_value_of_a_setting_that_lets_a_write_past_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if flags.get("forceFailurePolicyIgnore", "false") != "false"\n', '        if False\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "unread writes: every policy may run at Ignore" test_policy_admission \
  test_a_policy_admitting_what_kyverno_does_not_answer_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if not judge_replica_set(results):\n        ok = False\n", "    judge_replica_set(results)\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ReplicaSet: a refusal is reported and the run passes" test_policy_admission \
  test_a_refused_replica_set_fails_the_run_and_is_no_addon
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
line = [ln for ln in s.splitlines() if "r for r in results if _is_replica_set(r)" in ln][0]
m = s.replace(line, line.replace('in ("fail", "warn", "error")', '== "fail"'), 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ReplicaSet: count an error or a warning as admitted" test_policy_admission \
  test_each_refusal_fails_and_names_its_validation
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        and not _is_replica_set(r)\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ReplicaSet: name it an addon" test_policy_admission \
  test_a_refused_replica_set_fails_the_run_and_is_no_addon
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    (dest / "zz-policy-gate-replicaset.yaml").write_text(REPLICASET_MANIFEST)\n', "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ReplicaSet: leave it out of the render" test_policy_admission \
  test_the_fleet_is_written_once_per_identity_beside_the_probes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('_noncompliant("ReplicaSet", REPLICASET_NAME)', '_noncompliant("Deployment", REPLICASET_NAME)', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ReplicaSet: write it as a Deployment" test_policy_admission \
  test_it_differs_from_the_canary_in_kind_and_name_alone
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('namespace in ("", "*"):', 'namespace == "":', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "exception namespace: accept the wildcard" test_policy_admission \
  test_a_missing_empty_or_wildcard_namespace_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            for mode in EXPECTED_ACTIONS\n        }\n        boundary_ok",
              "            for mode in [\"production\"]\n        }\n        boundary_ok", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "main: hold the boundary policies on production alone" test_policy_admission \
  test_everything_holding_passes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    for group in groups:\n", "    for group in POLICY_GROUPS:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "build: build the tiered groups whatever is asked for" test_policy_admission \
  test_the_groups_asked_for_are_the_ones_built
res $F

# The boundary check repeats two of the tier split's conditions, so each edit
# is made inside check_boundary_policies alone.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
head, sep, tail = s.partition("def check_boundary_policies(")
m = head + sep + tail.replace('            if spec.get("validationActions") != ["Deny"]:\n',
                              "            if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "boundary: accept a policy that only audits" test_policy_admission \
  test_auditing_is_refused_in_development_too \
  test_an_added_action_is_a_different_set \
  test_each_wrong_policy_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
head, sep, tail = s.partition("def check_boundary_policies(")
m = head + sep + tail.replace('            if spec.get("failurePolicy") != "Fail":\n',
                              "            if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "boundary: accept a policy that fails open" test_policy_admission \
  test_a_failure_policy_of_ignore_is_refused \
  test_each_wrong_policy_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
head, sep, tail = s.partition("def check_boundary_policies(")
old = '            if ((spec.get("evaluation") or {}).get("admission") or {}).get("enabled") is False:\n'
m = head + sep + tail.replace(old, "            if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "boundary: accept a policy that evaluates nothing at admission" test_policy_admission \
  test_admission_switched_off_is_refused_and_left_at_its_default_passes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if not refusing:\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "boundary: judge an overlay that rendered no policy" test_policy_admission \
  test_an_overlay_rendering_none_is_not_vacuously_right
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(' and rule.get("scope") != "Namespaced"\n', ' and rule.get("scope") == "Cluster"\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "boundary: a rule over every resource may reach the cluster-scoped ones" \
  test_policy_admission test_a_rule_over_every_resource_reaches_the_namespaced_ones_alone
res $F

F=scripts/check-pod-security.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if enforce is not None and enforce not in LEVELS:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security labels: accept an enforce that is no level" test_pod_security \
  test_an_enforce_that_is_no_level \
  test_bad_labels_give_no_level
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if value is not None and value != WARN_AUDIT_LEVEL:\n',
              '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security labels: let warn and audit sit at any level" test_pod_security \
  test_warn_and_audit_are_restricted
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    unpinned = floating and not any(k in psa for k in VERSION_LABELS)\n',
              '    unpinned = floating\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security labels: let a floating namespace pin one version of three" test_pod_security \
  test_a_floating_namespace_that_pins_one_version_pins_all_three
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if (labels, notes) != (first_labels, first_notes):\n',
              '            if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security judge: let two Applications write different labels" test_pod_security \
  test_applications_that_disagree_fight_under_one_field_manager \
  test_annotations_count_too
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if app.labels is not None:\n                shippers',
              '            if False:\n                shippers', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security judge: let metadata be written over a shipped Namespace" test_pod_security \
  test_metadata_written_over_a_shipped_namespace_strips_its_tracking
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if app.namespace == KUBE_SYSTEM:\n            if app.labels is not None:\n',
              '        if app.namespace == KUBE_SYSTEM:\n            if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security judge: let an Application label kube-system" test_pod_security \
  test_kube_system_is_left_as_eks_leaves_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            problems.append(f"{app.where}: creates {app.namespace} with no Pod Security labels")\n',
              '            pass\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security judge: let a created namespace go unlabelled" test_pod_security \
  test_a_namespace_created_unlabelled_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        shipped.setdefault(m.name, {}).setdefault(m.owner, []).append(m)\n',
              '        shipped.setdefault(m.name, {}).setdefault(m.where, []).append(m)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security judge: count one chart in three environments as three owners" test_pod_security \
  test_one_owner_in_every_environment_is_one_source
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if name not in sources:\n',
              '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security judge: keep a FLOATING_VERSION entry nothing ships" test_pod_security \
  test_a_floating_entry_nothing_ships_is_stale
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if len(versions) > 1:\n        problems.append(\n            f"the namespaces pin',
              '    if False:\n        problems.append(\n            f"the namespaces pin', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security judge: let the namespaces pin several versions" test_pod_security \
  test_every_namespace_pins_one_version
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if ns != KUBE_SYSTEM and ns not in levels\n',
              '        if False\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security coverage: let a landed namespace go without a level" test_pod_security \
  test_coverage_names_a_landed_namespace_with_no_level
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    return LEVELS.index(level) <= LEVELS.index(needs)\n',
              '    return True\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security runtime: let any level admit any runtime pod" test_pod_security \
  test_admits_orders_the_levels \
  test_a_namespace_lowered_below_what_its_runtime_pods_need
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        elif not (pod.manifest and pod.needs == WARN_AUDIT_LEVEL):\n',
              '        elif False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security runtime: take an unlabelled namespace's level on trust" test_pod_security \
  test_a_namespace_the_catalog_does_not_label_needs_a_restricted_pod
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('group == "gateway.networking.k8s.io"',
              'group.startswith("gateway.networking.k8s.io")', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security absent pods: compare an API group by its prefix" test_pod_security \
  test_the_api_group_is_compared_whole
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if any(isinstance(s, dict) and "http01" in s for s in solvers):\n',
              '            if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security absent pods: let an HTTP-01 issuer through" test_pod_security \
  test_an_http01_issuer_creates_solver_pods
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        elif not r.get("allowed"):\n',
              '        elif False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security verdicts: count a refused pod as admitted" test_pod_security \
  test_each_refused_or_unjudged_subject_is_a_finding \
  test_a_refused_pod_fails_the_gate
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if pinned and int(pinned[1]) > int(lib[1]):\n',
              '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security library: accept a pin newer than its checks" test_pod_security \
  test_a_pin_newer_than_the_library
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if kinds:\n            problems.append(',
              '        if False:\n            problems.append(', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security kustomize: accept a root the renderer never builds" test_pod_security \
  test_a_root_outside_the_renderer_that_renders_pods_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if len(renders) < MIN_RENDERED:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security main: judge a fleet below the render floor" test_pod_security \
  test_a_fleet_below_the_floor_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if not isinstance(named, list) or not named:\n',
              '    if not isinstance(named, list):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security kinds: judge by an answer naming no kind" test_pod_security \
  test_an_answer_naming_no_kind_stops_the_gate
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if not isinstance(kind, str) or not kind:\n',
              '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security kinds: keep an entry that names no kind" test_pod_security \
  test_an_entry_naming_no_kind_stops_the_gate
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('admission.prepare_docs(r.text, r.namespace, landed, template_kinds)',
              'admission.prepare_docs(r.text, r.namespace, landed)', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security fleet: backfill only the kinds Kyverno matches" test_pod_security \
  test_prepared_backfills_every_kind_the_plugin_reads \
  test_a_pod_template_is_judged_in_the_namespace_it_lands_in
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if d.get("kind") not in template_kinds:\n',
              '        if d.get("kind") not in admission.WORKLOAD_KINDS:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pod security subjects: judge only the kinds Kyverno matches" test_pod_security \
  test_a_pod_template_is_judged_in_the_namespace_it_lands_in
res $F

F=scripts/check-policy-admission.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if doc.get("kind") in kinds:\n',
              '        if doc.get("kind") in WORKLOAD_KINDS:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "policy admission prepare: backfill WORKLOAD_KINDS whatever is asked" test_pod_security \
  test_prepared_backfills_every_kind_the_plugin_reads
res $F

F=scripts/check-druid-runtime.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if line not in allowed:\n',
              '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime runtime lines: let a glued header through" test_druid_runtime \
  test_a_header_glued_onto_a_line_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    for line in sorted(wanted - reached):\n',
              '    for line in sorted(set[str]()):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime runtime lines: let a values line reach no file" test_druid_runtime \
  test_a_values_line_that_reaches_no_file_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if key.endswith("runtime.properties") and isinstance(text, str)\n',
              '        if key == "runtime.properties" and isinstance(text, str)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime runtime lines: read runtime.properties alone" test_druid_runtime \
  test_both_names_druid_reads_a_properties_file_by_are_read
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if PEON_LOG_CONTAINER not in names:\n',
              '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime peon log: accept any container name" test_druid_runtime \
  test_a_peon_container_under_any_other_name_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if isinstance(doc, dict) and doc.get("kind") == "PodTemplate":\n',
              '            if isinstance(doc, dict) and doc.get("kind") == "Pod":\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime peon log: read no PodTemplate" test_druid_runtime \
  test_a_peon_container_named_main_passes \
  test_a_peon_container_under_any_other_name_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        elif level.lower() not in COARSE_ENOUGH:\n',
              '        elif level.lower() == "all":\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime root level: let debug through" test_druid_runtime \
  test_a_root_finer_than_info_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if level is None:\n',
              '        if level is None and False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime root level: let a root with no level through" test_druid_runtime \
  test_a_root_with_no_level_and_a_file_with_no_root_are_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('STRICT_SNI_DEFAULT = True\n',
              'STRICT_SNI_DEFAULT = False\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime strict sni: read the check as off by default" test_druid_runtime \
  test_with_the_check_on_by_default_each_probe_at_the_pod_ip_and_the_peon_are_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if host is None:\n',
              '            if host is None and False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime strict sni: let a probe at the pod IP through" test_druid_runtime \
  test_with_the_check_on_by_default_each_probe_at_the_pod_ip_and_the_peon_are_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if pod.peon:\n',
              '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime strict sni: let a peon through" test_druid_runtime \
  test_with_the_check_on_by_default_each_probe_at_the_pod_ip_and_the_peon_are_named \
  test_with_the_check_on_a_probe_host_the_certificate_names_passes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if len(set(readings.values())) > 1:\n',
              '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime strict sni: let a value set both ways through" test_druid_runtime \
  test_a_pod_whose_configmaps_set_it_both_ways_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if doc.get("kind") != "Certificate" or group != "cert-manager.io" or spec.get("isCA"):\n',
              '        if doc.get("kind") != "Certificate" or group != "cert-manager.io":\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime certificates: count a CA's names" test_druid_runtime \
  test_only_server_certificates_from_cert_manager_count
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if dot and domain in wilds:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime certificates: cover no name under a wildcard" test_druid_runtime \
  test_a_host_is_covered_as_jetty_matches_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        return ipaddress.ip_address(host) in addresses\n',
              '        return False\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime certificates: cover no IP address" test_druid_runtime \
  test_a_host_is_covered_as_jetty_matches_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if version != DRUID_READ_AT:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime chart: accept a Druid version nobody read" test_druid_runtime \
  test_a_druid_version_nobody_read_the_source_at_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if not count:\n',
              '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime chart: accept a check that read nothing" test_druid_runtime \
  test_a_chart_rendering_none_of_what_a_check_reads_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if not charts:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime main: pass a catalog with no Druid" test_druid_runtime \
  test_a_catalog_with_no_druid_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if isinstance(value, dict) and isinstance(out.get(key), dict):\n',
              '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime values: replace a map instead of merging it" test_druid_runtime \
  test_maps_merge_key_by_key_and_scalars_are_replaced \
  test_the_tenant_inputs_land_over_the_chart_values
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('                if name in NUMERIC_PROPERTIES and not WHOLE_NUMBER.match(value):\n',
              '                if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "druid runtime numbers: let a period through" test_druid_runtime \
  test_a_period_where_druid_binds_a_number_is_named
res $F

F=scripts/registry.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if err.code not in RETRYABLE:\n',
              '            if err.code >= 500 and err.code not in RETRYABLE:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "429: retry every client error too" test_registry \
  test_other_statuses_are_reported_on_the_first_attempt
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('if attempt == RETRY_ATTEMPTS:', 'if attempt == RETRY_ATTEMPTS + 1:')
assert m.count('if attempt == RETRY_ATTEMPTS + 1:') == 2, "mutation did not land"
p.write_text(m)
PY
rejects "bound: allow one request past RETRY_ATTEMPTS" test_registry \
  test_a_registry_that_never_relents_is_reported_after_the_bound \
  test_a_rate_limit_after_the_challenge_is_reported_at_the_bound
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if asked is not None and asked > RETRY_MAX_WAIT_SECONDS:',
              '            if False:', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cap: sleep however long Retry-After asks" test_registry \
  test_a_wait_beyond_the_cap_is_reported_not_slept
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    (
        '            asked = retry_after(err.headers.get("Retry-After") if err.headers else None, clock())\n'
        '            err.close()\n'
    ),
    '            asked = retry_after(err.headers.get("Retry-After") if err.headers else None, clock())\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "close: sleep holding the refused response" test_registry \
  test_the_refused_response_is_closed_before_the_wait
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        when = when.replace(tzinfo=datetime.UTC)',
              '        pass', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "Retry-After: read a zoneless date in the local zone" test_registry \
  test_a_naive_http_date_is_read_as_utc
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)',
              '    query = []', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "token: drop the query the realm carries" test_registry \
  test_a_realm_that_already_carries_a_query_keeps_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        return self._get(url, headers, f"Bearer {self.token}")',
              '        return self._get(url, headers, f"Bearer {self.token}", challenge=self._authorize)', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "token: answer a 401 on a read that already carries one" test_registry \
  test_a_401_on_the_blob_read_is_reported_not_answered_again
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if hashlib.sha256(data).hexdigest() != expected:',
              '        if False:', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "blob: keep bytes that do not match their digest" test_registry \
  test_a_blob_that_does_not_match_its_digest_is_refused
res $F

# A challenge is the registry's to write, so the stored credentials go to a
# realm only when the realm and the registry being read are the one host they
# were stored for, port included, and the realm is HTTPS.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    basic = None\n'
              '    if registry and parts.scheme == "https" and parts.netloc == registry:\n'
              '        basic = None if registry in _REFUSED_LOGINS else (credentials or {}).get(registry)\n',
              '    basic = next(iter((credentials or {}).values()), None)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "token: send stored credentials to whichever realm a challenge names" test_registry \
  test_a_realm_on_another_host_is_asked_anonymously \
  test_a_realm_over_plain_http_is_asked_anonymously
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    basic = None\n'
              '    if registry and parts.scheme == "https" and parts.netloc == registry:\n'
              '        basic = None if registry in _REFUSED_LOGINS else (credentials or {}).get(registry)\n',
              '    basic = (credentials or {}).get(parts.netloc) if parts.scheme == "https" else None\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "token: key the credentials by the realm a foreign registry names" test_registry \
  test_a_registry_naming_the_realm_of_the_host_the_credentials_are_for_is_anonymous \
  test_a_registry_naming_another_hosts_realm_is_sent_no_token_the_credentials_bought
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if registry and parts.scheme == "https" and parts.netloc == registry:',
              '    if registry and parts.scheme == "https" and parts.hostname == registry:', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "token: match the realm by hostname, dropping its port" test_registry \
  test_a_registry_on_a_port_is_matched_with_its_port \
  test_a_realm_on_another_port_of_the_host_is_asked_anonymously
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if registry and parts.scheme == "https" and parts.netloc == registry:',
              '    if registry and parts.netloc == registry:', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "token: send stored credentials over plain HTTP" test_registry \
  test_a_realm_over_plain_http_is_asked_anonymously
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '            www_authenticate, self.path, get, registry=self.host, credentials=self._credentials\n',
    '            www_authenticate, self.path, get, registry=None, credentials=self._credentials\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "repository: name no registry to the token request" test_registry \
  test_the_repository_hands_its_credentials_to_the_token_request
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('else f"//{key}").netloc', 'else f"//{key}").hostname', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "credentials: key a stored login by hostname, dropping its port" test_registry \
  test_a_key_keeps_the_port_it_names
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('key if "://" in key else', 'key if key.startswith("https://") else', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "credentials: read only an https:// key as a URL" test_registry \
  test_a_bare_host_and_a_url_key_each_name_their_host
res $F

# A docker config that leaves a logged-in client anonymous is said once on
# stderr, and a missing one, which leaves nothing to say, is not.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    except FileNotFoundError:\n        return {}\n', '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "credentials: say a missing docker config" test_registry \
  test_no_file_is_no_credentials_and_says_nothing
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if unusable:\n', '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "credentials: leave a helper-held entry unsaid" test_registry \
  test_an_entry_a_credential_helper_holds_is_left_out_and_said
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if line not in _SAID:\n', '    if True:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "credentials: say a config once for every read of it" test_registry \
  test_a_config_is_said_once_however_many_reads_meet_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    try:\n        return urllib.parse.urlsplit(key if "://" in key else f"//{key}").netloc\n'
              '    except ValueError:\n        return ""\n',
              '    return urllib.parse.urlsplit(key if "://" in key else f"//{key}").netloc\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "credentials: raise on a key that names no URL" test_registry \
  test_an_entry_a_credential_helper_holds_is_left_out_and_said
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    repo = OciRepository(ref, get, credentials)\n    config = ',
              '    repo = OciRepository(ref, get)\n    config = ', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "chart metadata: drop the credentials it is given" test_registry \
  test_each_reader_asks_for_its_token_with_the_credentials_it_is_given
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    repo = OciRepository(ref, get, credentials)\n    manifest = ',
              '    repo = OciRepository(ref, get)\n    manifest = ', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "chart content: drop the credentials it is given" test_registry \
  test_each_reader_asks_for_its_token_with_the_credentials_it_is_given
res $F

# A login the registry refuses is refused for a reason an anonymous client
# need not share, so the refusal is asked again anonymously once, the host is
# read anonymously from then on, and a refusal of that too names the login.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if not (basic and registry) or err.code not in LOGIN_REFUSED:\n',
              '        if True:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refused login: leave a realm's refusal of the login as it is" test_registry \
  test_a_realm_refusing_the_login_is_asked_again_anonymously \
  test_a_realm_refusing_the_anonymous_request_too_names_the_login
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if not (basic and registry) or err.code not in LOGIN_REFUSED:\n',
              '        if not (basic and registry):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refused login: ask the realm again whatever it answered" test_registry \
  test_another_status_from_the_realm_is_no_refusal_of_the_login
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if not (basic and registry) or err.code not in LOGIN_REFUSED:\n',
              '        if not registry or err.code not in LOGIN_REFUSED:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refused login: ask again a realm that refused no login" test_registry \
  test_a_refused_anonymous_request_is_not_asked_again
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    _REFUSED_LOGINS.add(host)\n', '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refused login: forget the refusal" test_registry \
  test_a_login_refused_once_is_not_offered_again_in_the_process \
  test_a_repository_made_after_the_refusal_asks_anonymously_from_the_start
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        basic = None if registry in _REFUSED_LOGINS else (credentials or {}).get(registry)\n',
              '        basic = (credentials or {}).get(registry)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refused login: offer it again to the host that refused it" test_registry \
  test_a_host_that_refused_its_login_is_asked_anonymously \
  test_a_login_refused_once_is_not_offered_again_in_the_process
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        _refuse_login(registry, f"HTTP {err.code} from {realm}")\n        basic = None\n',
              '        _refuse_login(registry, f"HTTP {err.code} from {realm}")\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refused login: call the anonymous token the login's" test_registry \
  test_a_realm_refusing_the_login_is_asked_again_anonymously
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    return PullToken(str(token), logged_in=bool(basic))',
              '    return PullToken(str(token), logged_in=False)', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refused login: never say the login bought the token" test_registry \
  test_the_repository_hands_its_credentials_to_the_token_request \
  test_a_read_refused_the_logins_token_is_made_again_anonymously
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    (
        '    _REFUSED_LOGINS.add(host)\n'
        '    _say_once(\n'
    ),
    (
        '    _REFUSED_LOGINS.add(host)\n'
        '    (lambda _: None)(\n'
    ),
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refused login: go anonymous without saying so" test_registry \
  test_a_realm_refusing_the_login_is_asked_again_anonymously \
  test_a_read_refused_the_logins_token_is_made_again_anonymously
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if not self.logged_in or err.code not in LOGIN_REFUSED:\n',
              '            if True:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refused login: leave a read refused the login's token as it is" test_registry \
  test_a_read_refused_the_logins_token_is_made_again_anonymously \
  test_a_later_read_refused_the_logins_token_is_made_again_anonymously
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if not self.logged_in or err.code not in LOGIN_REFUSED:\n',
              '            if err.code not in LOGIN_REFUSED:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refused login: make a read refused an anonymous token again" test_registry \
  test_a_read_refused_an_anonymous_token_is_not_made_again \
  test_a_401_on_the_blob_read_is_reported_not_answered_again
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if not self.logged_in or err.code not in LOGIN_REFUSED:\n',
              '            if not self.logged_in:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refused login: make a read failing otherwise again" test_registry \
  test_another_failure_under_the_logins_token_is_not_made_again
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        self.token, self.logged_in = None, False\n', '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refused login: make the read again with the refused token" test_registry \
  test_a_read_refused_the_logins_token_is_made_again_anonymously
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if err.code not in LOGIN_REFUSED:\n                raise\n            err.close()\n            raise RegistryError(',
              '            if True:\n                raise\n            err.close()\n            raise RegistryError(', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refused login: report the anonymous refusal without the login" test_registry \
  test_a_read_refused_anonymously_too_names_the_login
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if err.code not in LOGIN_REFUSED:\n                raise\n            err.close()\n            raise RegistryError(',
              '            err.close()\n            raise RegistryError(', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refused login: blame the login for a 404" test_registry \
  test_any_other_failure_of_the_anonymous_read_is_left_as_it_is
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            data = oci_chart_content(source, version, get, credentials=credentials)\n',
              '            data = oci_chart_content(source, version, get)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "chart archive: drop the credentials it is given" test_registry \
  test_an_archive_is_read_with_the_credentials_it_is_given
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('answered=err.code == 404)',
              'answered=True)', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "unavailable: call every HTTP status an answer" test_registry \
  test_a_server_fault_or_network_error_was_not_answered
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if path.resolve() not in kept:", "        if False:", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "prune: carry every archive ever pinned" test_registry \
  test_archives_no_pin_names_are_dropped_and_pinned_ones_kept
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if algorithm != "sha256" or not expected:', '        if False:', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "blob: read by a digest there is nothing to check against" test_registry \
  test_a_digest_that_is_not_sha256_is_refused_before_anything_is_read
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('                if attempt == RETRY_ATTEMPTS:\n'
              '                    raise RegistryError(\n'
              '                        f"{host} asked for a token',
              '                if False:\n'
              '                    raise RegistryError(\n'
              '                        f"{host} asked for a token', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "token: answer a challenge with no attempt left to repeat it" test_registry \
  test_a_challenge_on_the_last_attempt_is_reported_not_answered
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('READ_FAILURES = (OSError, http.client.HTTPException, RegistryError, ValueError)',
              'READ_FAILURES = (OSError, http.client.HTTPException, RegistryError)', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "read failures: let a body that is not JSON escape" test_registry \
  test_a_body_that_is_not_the_json_the_api_promises_was_not_answered \
  test_a_realm_that_answers_something_other_than_json_raises_a_read_failure
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    bare = version.removeprefix("v")', '    bare = version', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "index: match a v-prefixed pin only to a v-prefixed entry" test_registry \
  test_a_v_prefixed_pin_matches_a_bare_index_entry
res $F

# The digest is the only thing that makes a fetched archive the pinned one. An
# entry publishing none, and a cached archive nobody re-checked, each render
# bytes nothing verified while the run reads the same as one that did.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    (
        '    if not digest:\n'
        '        raise ChartUnavailable(\n'
        '            f"{index} publishes no digest for {chart} {version}, so "\n'
        '            f"its archive could not be checked",\n'
        '            answered=True,\n'
        '        )\n'
        '    data = get(urllib.parse.urljoin(repo.rstrip("/") + "/", str(urls[0])), {}, None)\n'
        '    if hashlib.sha256(data).hexdigest() != digest:\n'
    ),
    (
        '    if False:\n'
        '        raise ChartUnavailable(\n'
        '            f"{index} publishes no digest for {chart} {version}, so "\n'
        '            f"its archive could not be checked",\n'
        '            answered=True,\n'
        '        )\n'
        '    data = get(urllib.parse.urljoin(repo.rstrip("/") + "/", str(urls[0])), {}, None)\n'
        '    if digest and hashlib.sha256(data).hexdigest() != digest:\n'
    ),
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "digest: keep an archive its index publishes no digest for" test_registry \
  test_an_entry_that_publishes_no_digest_is_refused_unfetched
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if _intact(path):\n        return path\n',
              '    if path.is_file():\n        return path\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cache: hand out a cached archive on existence alone" test_registry \
  test_an_archive_whose_bytes_changed_is_fetched_again \
  test_an_archive_kept_with_no_record_is_fetched_again \
  test_a_record_that_is_not_the_archives_digest_is_not_trusted
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    return hashlib.sha256(data).hexdigest() == recorded\n',
              '    return bool(recorded)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cache: trust a record without hashing the archive" test_registry \
  test_an_archive_whose_bytes_changed_is_fetched_again \
  test_a_record_that_is_not_the_archives_digest_is_not_trusted
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    for target, content in ((archive, data), (digest_path(archive), digest)):',
              '    for target, content in ((archive, data),):', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "keep: record no digest beside the archive" test_registry \
  test_the_archive_is_fetched_relative_to_the_repository_and_kept \
  test_an_oci_archive_is_kept_under_its_reference
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('root.glob("*/*")', 'root.glob("*/[!.]*")', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "prune: leave the partial an interrupted fetch wrote" test_registry \
  test_a_partial_left_by_an_interrupted_fetch_is_dropped
res $F

# CALL_BOUND_SECONDS is what every CI job that reads through this client is held
# above. A bound that leaves out a wait the client can take lets a job be
# cancelled mid-wait, with nothing reported about the registry that refused it.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    (
        '    RETRY_ATTEMPTS * HTTP_TIMEOUT\n'
        '    + (RETRY_ATTEMPTS - 1) * (1 + RETRY_JITTER) * RETRY_MAX_WAIT_SECONDS\n'
    ),
    '    RETRY_ATTEMPTS * HTTP_TIMEOUT + (RETRY_ATTEMPTS - 1) * RETRY_MAX_WAIT_SECONDS\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: leave the jitter out of a call's worst case" test_registry \
  test_a_call_throttled_at_every_retry_ends_inside_the_bound
res $F

# One deadline covers a call and the token request its challenge leads to. A
# token request given a deadline of its own, a wait taken past the deadline, or
# a request given longer than the call has left each let one call outlast the
# job reading through it, which is then cancelled with nothing reported.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        get = functools.partial(self._get, deadline=deadline)\n',
              '        get = self._get\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "deadline: give the token request one of its own" test_registry \
  test_a_challenged_call_throttled_everywhere_ends_inside_the_bound
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if timer() + wait >= deadline:\n', '            if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "deadline: take a wait that ends past it" test_registry \
  test_a_wait_that_would_end_past_the_deadline_is_reported_not_slept \
  test_a_challenged_call_throttled_everywhere_ends_inside_the_bound
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('timeout=min(HTTP_TIMEOUT, left)', 'timeout=HTTP_TIMEOUT', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "deadline: give a request longer than the call has left" test_registry \
  test_no_request_is_given_longer_than_the_call_has_left
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if left <= 0:\n', '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "deadline: make a request after it has passed" test_registry \
  test_a_call_whose_deadline_has_passed_makes_no_request \
  test_a_spacing_wait_that_overran_the_deadline_sends_nothing
res $F

# urlopen's timeout bounds one wait on the socket, not a body. Read in one call,
# or with one check covering several socket reads, a body that keeps arriving
# inside that timeout runs the call past its deadline and every job timeout
# above it. A bound that leaves out the read under way when the deadline passes
# is one a call cut off mid-body exceeds.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('                resp.fp = io.BufferedReader(_Paced(resp.fp, deadline, timer, host, url))\n',
              '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "body: read it in one call, whatever the deadline" test_registry \
  test_a_body_that_trickles_past_the_deadline_is_cut_off_and_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        data = self._beneath.read1(len(view))\n',
              '        data = self._beneath.read(len(view))\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "body: let one check cover many socket reads" test_registry \
  test_a_body_that_trickles_past_the_deadline_is_cut_off_and_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('CALL_BOUND_SECONDS = CALL_DEADLINE_SECONDS + HTTP_TIMEOUT\n',
              'CALL_BOUND_SECONDS = CALL_DEADLINE_SECONDS\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: leave out the socket read under way at the deadline" test_registry \
  test_a_body_that_trickles_past_the_deadline_is_cut_off_and_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('RETRYABLE = frozenset({429, 502, 503, 504})', 'RETRYABLE = frozenset({429})', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "retryable: report a gateway or unavailable server at once" test_registry \
  test_a_gateway_or_an_unavailable_server_is_retried \
  test_a_503_waits_as_long_as_its_retry_after_asks
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('asked > RETRY_MAX_WAIT_SECONDS:', 'asked >= RETRY_MAX_WAIT_SECONDS:', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cap: report a Retry-After of exactly the cap" test_registry \
  test_a_retry_after_at_the_cap_is_slept
res $F

# The token realm issues tokens and holds no charts. Its status passed through
# as an HTTPError reaches _unavailable as if the registry had answered for the
# pin, and a realm's 404 then reads as a pin that does not exist.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    except urllib.error.HTTPError as err:\n'
              '        err.close()\n'
              '        if not (basic and registry) or err.code not in LOGIN_REFUSED:\n',
              '    except KeyError as err:\n'
              '        if True:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "realm: let its status read as the registry's answer" test_registry \
  test_a_404_from_the_token_realm_was_not_answered
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    for target, content in ((archive, data), (digest_path(archive), digest)):',
              '    for target, content in ((digest_path(archive), digest), (archive, data)):', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "keep: record the digest before the archive is in place" test_registry \
  test_an_archive_cut_off_before_its_rename_leaves_no_record
res $F

# A chart read from ECR Public is four requests, and sent back to back they
# draw a 429 on their own. The spacing holds every request to a spaced host
# apart, measured from the last request to that host by any call in the process,
# and spends the same deadline as every other wait.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('kept between requests to it")\n    sleep(wait)\n',
              'kept between requests to it")\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "spacing: send a spaced host's requests back to back" test_registry \
  test_successive_reads_of_a_spaced_host_are_spaced \
  test_a_chart_read_spaces_its_challenge_token_and_repeat
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    spacing = REQUEST_SPACING_SECONDS.get(host)\n',
              '    spacing = max(REQUEST_SPACING_SECONDS.values())\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "spacing: hold every host to it" test_registry \
  test_a_host_with_no_spacing_is_not_spaced
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        last_sent[host] = timer()\n',
              '        last_sent.update(dict.fromkeys(REQUEST_SPACING_SECONDS, timer()))\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "spacing: measure it from the last request to any host" test_registry \
  test_each_host_is_spaced_from_its_own_last_request
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if timer() + wait >= deadline:\n        raise _ran_out(host, f"{where}, inside',
              '    if False:\n        raise _ran_out(host, f"{where}, inside', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "spacing: take a wait that ends past the deadline" test_registry \
  test_a_spacing_wait_that_would_end_past_the_deadline_is_reported_not_slept
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        last_sent = _LAST_SENT\n', '        last_sent = {}\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "spacing: start every call from an empty record" test_registry \
  test_calls_given_no_record_share_the_processes
res $F

# A Retry-After shorter than the spacing still leaves the retry spaced from the
# request it answered, and one longer than it counts toward the spacing rather
# than having it added on top.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        _space(host, last_sent, deadline, where, sleep, timer)\n',
              '        if attempt == 1:\n'
              '            _space(host, last_sent, deadline, where, sleep, timer)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "spacing: skip it before a retry" test_registry \
  test_a_retry_after_inside_the_spacing_is_followed_by_what_it_left
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '            sleep(wait)\n',
    (
        '            sleep(wait)\n'
        '            last_sent[host] = timer()\n'
    ),
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "spacing: run it from the end of a retry's wait" test_registry \
  test_a_retry_after_that_outlasts_the_spacing_has_no_spacing_on_top
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('REQUEST_SPACING_SECONDS = {"public.ecr.aws": 1.1}',
              'REQUEST_SPACING_SECONDS = {"public.ecr.aws": 1.0}', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "spacing: hold ECR Public to its quota with no margin" test_registry \
  test_the_spacing_sits_above_the_quota_ecr_public_allows
res $F

# The deadline holds room for RETRY_MAX_WAIT_SECONDS before every retry, and a
# registry that names no wait is the one a backoff stopping short of it serves
# worst.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('RETRY_BASE_SECONDS = RETRY_MAX_WAIT_SECONDS / 2 ** (RETRY_ATTEMPTS - 2)\n',
              'RETRY_BASE_SECONDS = 5.0\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "backoff: stop short of the longest wait" test_registry \
  test_the_backoff_doubles_to_the_longest_wait_by_the_last_retry
res $F

# The harness every registry-touching suite loads through keeps the process
# off the logins of whoever runs it.
F=scripts/tests/gateloader.py
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('os.environ["DOCKER_CONFIG"] = DOCKER_CONFIG\n', '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "harness: read the docker config of whoever runs the suite" test_registry \
  test_docker_config_is_an_empty_directory_the_harness_made
res $F

# A job that reads through the client and allows no longer than one call is
# cancelled mid-call. The scheduled reads of upstream are held to it as much as
# the jobs that restore the chart cache.
F=.github/workflows/chart-provenance.yml
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    timeout-minutes: 20\n') == 2, "mutation did not land"
p.write_text(s.replace('    timeout-minutes: 20\n', ''))
PY
rejects "jobs: leave a scheduled upstream read on the runner default" test_registry \
  test_each_allows_longer_than_one_call
res $F

# A job with no timeout runs to the runner's six-hour default, a download with no
# bound to the job's, the chart cache is kept by conditions over the fetch's
# outcome, and a schema cache under its key. test_workflows reads each out of the
# YAML, and test_kustomize_roots the roots the validate job renders.
F=.github/workflows/ci.yml
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    name: Zero-placeholder gate\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n',
              '    name: Zero-placeholder gate\n    runs-on: ubuntu-latest\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "jobs: leave one on the runner's six-hour default" test_workflows \
  test_every_job_sets_a_timeout
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("key: kubeconform-${{ matrix.environment }}-", "key: kubeconform-", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "jobs: save every environment's schemas under one key" test_workflows \
  test_no_two_jobs_save_one_key
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            kubeconform-appsets-${{ env.KUBECONFORM_VERSION }}-\n", "            kubeconform-\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "jobs: restore the schemas another job saved" test_workflows \
  test_each_restores_what_it_saved_and_nothing_another_did
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        uses: actions/cache@", "        uses: actions/cache/restore@", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "jobs: restore schemas and save none" test_workflows \
  test_no_two_jobs_save_one_key
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            kubeconform-${{ matrix.environment }}-${{ env.KUBECONFORM_VERSION }}-\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "jobs: save schemas and restore none" test_workflows \
  test_each_restores_what_it_saved_and_nothing_another_did
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(" dashboards/velero dashboards/opencost ", " dashboards/opencost ", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "jobs: leave a root out of the validate job's list" test_kustomize_roots \
  test_each_workflow_renders_every_root
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("dashboards/falco \\\n", "dashboards/falco\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "jobs: end the validate job's list at its first line" test_kustomize_roots \
  test_each_workflow_renders_every_root
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('--max-time 120 --retry 3 \\\n            -o /tmp/gitleaks',
              '--retry 3 \\\n            -o /tmp/gitleaks', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "curl: read a download for as long as bytes arrive" test_workflows \
  test_every_curl_carries_each_bound
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if: always() && (steps.fetch.outcome == 'failure'",
              "        if: (steps.fetch.outcome == 'failure'", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cache: keep a partial set only while the job is passing" test_workflows \
  test_every_save_runs_whatever_the_job_did_before_it \
  test_what_a_failed_or_cancelled_fetch_verified_is_kept_under_a_key_of_its_own
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("          key: charts-partial-${{ hashFiles('applicationsets/*.yaml', "
              "'scripts/registry.py') }}-${{ github.run_id }}-${{ github.run_attempt }}\n",
              "          key: ${{ steps.chart-cache.outputs.cache-primary-key }}\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cache: keep a partial set under the key the rendering jobs restore" test_workflows \
  test_what_a_failed_or_cancelled_fetch_verified_is_kept_under_a_key_of_its_own \
  test_no_incomplete_set_is_kept_under_a_key_the_rendering_jobs_restore
res $F

# A restore that misses its key exactly takes the newest key beginning with it,
# so a partial key that extends the rendering jobs' key is one they restore.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("          key: charts-partial-${{ hashFiles('applicationsets/*.yaml', "
              "'scripts/registry.py') }}-${{ github.run_id }}-${{ github.run_attempt }}\n",
              "          key: ${{ steps.chart-cache.outputs.cache-primary-key }}"
              "-partial-${{ github.run_id }}-${{ github.run_attempt }}\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cache: keep a partial set under a key extending the restored one" test_workflows \
  test_no_incomplete_set_is_kept_under_a_key_the_rendering_jobs_restore
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            charts-partial-${{ hashFiles('applicationsets/*.yaml', "
              "'scripts/registry.py') }}-\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cache: restore any pins' newest set before these pins' own" test_workflows \
  test_restore_keys_try_the_incomplete_set_these_pins_left_first
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("          key: charts-partial-${{ hashFiles('applicationsets/*.yaml', "
              "'scripts/registry.py') }}-",
              "          key: charts-partial-${{ hashFiles('applicationsets/*.yaml') }}-", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cache: keep a partial set under a pins hash its restore key misses" test_workflows \
  test_restore_keys_try_the_incomplete_set_these_pins_left_first
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            charts-\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cache: restore nothing for pins no set was kept for" test_workflows \
  test_restore_keys_then_hand_a_pin_bump_the_newest_set_complete_or_not
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(" && steps.chart-cache.outputs.cache-hit != 'true'", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cache: save a set that was restored whole" test_workflows \
  test_a_set_restored_whole_is_not_saved_again
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6\n"
              "        with:\n          path: &chart-cache",
              "        uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6\n"
              "        with:\n          path: &chart-cache", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cache: restore and save in one step that saves on success" test_workflows \
  test_the_cache_is_restored_and_saved_as_separate_steps_around_the_fetch
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("'scripts/registry.py') }}\n", "'scripts/registry.py') }}-${{ github.ref }}\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cache: key the set on the branch, so a pull request starts empty" test_workflows \
  test_the_key_names_the_pins_and_not_the_branch_or_the_run
res $F

# The ECR Public login: the role ARN masked first and a leftover variable
# refused, the role assumed only when the secret names one and never for a fork, the login only once it was, the role's credentials handed
# to the login step alone, the pipe failing on a token that could not be
# fetched, and the OIDC grant held to the jobs that log in.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(" && (github.event_name != 'pull_request' || "
              "github.event.pull_request.head.repo.full_name == github.repository)", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ecr-public: assume the role for a fork's pull request" test_workflows \
  test_the_role_is_assumed_only_when_configured_and_never_for_a_fork
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if: steps.ecr-public-role.outputs.configured == 'true' && (", "        if: (", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ecr-public: assume a role no secret names" test_workflows \
  test_the_role_is_assumed_only_when_configured_and_never_for_a_fork
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('          if [ "$ROLE_ARN_VARIABLE" != "false" ]; then\n',
              '          if [ "$ROLE_ARN_VARIABLE" = "true" ]; then\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ecr-public: pass a guard that rendered empty" test_workflows \
  test_a_leftover_variable_fails_the_job_naming_the_remedy
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('          bash "$GITHUB_WORKSPACE/scripts/mask-aws-ids.sh" --optional ECR_PUBLIC_PULL_ROLE_ARN\n',
              '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ecr-public: hand the role ARN on unmasked" test_workflows \
  test_the_mask_step_receives_the_secret_whole_and_the_guard_alone \
  test_a_role_arn_is_masked_before_anything_else_prints
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if: steps.ecr-public.outcome == 'success'\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ecr-public: log in whether or not the role was assumed" test_workflows \
  test_the_login_runs_only_once_the_role_was_assumed
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("          output-env-credentials: false\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ecr-public: export the role's credentials to every later step" test_workflows \
  test_the_role_credentials_reach_the_login_step_alone
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("          set -o pipefail\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ecr-public: leave the login's status to docker" test_workflows \
  test_a_token_that_could_not_be_fetched_fails_the_step_whatever_docker_does
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("permissions:\n  contents: read\n", "permissions:\n  contents: read\n  id-token: write\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ecr-public: grant id-token to the whole workflow" test_workflows \
  test_id_token_is_granted_only_to_the_jobs_that_log_in
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        id: ecr-public\n", "        id: ecr-public\n        continue-on-error: true\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ecr-public: read anonymously when the role cannot be assumed" test_workflows \
  test_a_login_that_fails_fails_the_job
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("      contents: read\n      id-token: write  #", "      contents: write\n      id-token: write  #", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ecr-public: grant a logging-in job contents: write" test_workflows \
  test_the_jobs_that_log_in_add_id_token_to_contents_read_and_nothing_else
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("          ECR_PUBLIC_REGION: *ecr-public-region\n", "          ECR_PUBLIC_REGION: us-west-2\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ecr-public: ask for the token outside us-east-1" test_workflows \
  test_the_role_and_the_token_are_both_asked_of_us_east_1 \
  test_the_minted_token_is_handed_to_docker_on_stdin
res $F



F=scripts/check-chart-deprecation.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        except registry.ChartUnavailable as exc:\n            if exc.answered:\n',
              '        except KeyError as exc:\n            if exc.answered:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "live: let an unreadable chart raise" test_chart_deprecation \
  test_a_404_names_the_status_and_the_url_as_a_finding \
  test_an_exhausted_rate_limit_cannot_run_in_its_own_words \
  test_a_network_error_cannot_run
res $F

# A chart upstream could not be read for says nothing about the pin. Filing it
# as a finding hands a network failure to whoever reads the scheduled run.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if exc.answered:\n                problems.append(',
              '            if True:\n                problems.append(', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "live: read every unreadable chart as a finding" test_chart_deprecation \
  test_an_unreadable_chart_cannot_run \
  test_a_finding_outweighs_a_chart_that_could_not_be_read \
  test_an_exhausted_rate_limit_cannot_run_in_its_own_words
res $F

# The same holds for --sync: a pin it could not read stops it with the status
# for a read that was not made, and an exit of 1 there reads as a finding.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            gatelib.refuse_chart(chart, pin["version"], pin["repo"], exc)\n',
              '            die(f"{chart}: {exc}")\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync: read every unreadable chart as a finding" test_chart_deprecation \
  test_an_unreadable_chart_stops_the_sync_and_cannot_run
res $F


F=scripts/check-falco-rule-floor.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if exc.code == 404:',
              '        if exc.code == 0:', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rulesfile: read a 404 as the network's fault" test_falco_rule_floor \
  test_a_ref_the_registry_does_not_have_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    except registry.READ_FAILURES as exc:',
              '    except (OSError, registry.RegistryError, ValueError) as exc:')
assert m.count('except (OSError, registry.RegistryError, ValueError) as exc:') == 2, \
    "mutation did not land"
p.write_text(m)
PY
rejects "rulesfile: catch a narrower tuple than READ_FAILURES" test_falco_rule_floor \
  test_a_manifest_cut_off_mid_body_cannot_run \
  test_a_layer_cut_off_mid_body_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            return None\n'
              '        _unreachable(f"{REGISTRY}/{repo}:{tag}", exc)\n',
              '            return None\n'
              '        fail(f"{REGISTRY} answered {exc.code} for {repo}:{tag}.")\n'
              '        return None\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rulesfile: read every manifest status as a finding" test_falco_rule_floor \
  test_a_manifest_status_other_than_404_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if (config or {}).get("mediaType") != RULESFILE_CONFIG:',
              '    if False:', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rulesfile: unpack a plugin as if it carried rules" test_falco_rule_floor \
  test_an_artifact_that_is_not_a_rulesfile_installs_no_rules
res $F

# The manifest and the layer are upstream's. Indexed into unchecked, a shape the
# OCI image spec does not describe escapes as a traceback with exit status 1,
# the status this gate gives a finding about a ref in this repo.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if not isinstance(digest, str) or not digest:\n', '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rulesfile: read a rule set with no layer digest" test_falco_rule_floor \
  test_a_manifest_of_the_wrong_shape_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if config is not None and not isinstance(config, dict):\n', '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rulesfile: read a config that is not an object" test_falco_rule_floor \
  test_a_manifest_of_the_wrong_shape_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    except (tarfile.TarError, UnicodeDecodeError) as exc:\n',
              '    except UnicodeDecodeError as exc:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rulesfile: unpack a layer that is not an archive" test_falco_rule_floor \
  test_a_layer_that_is_not_a_rule_set_archive_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                is_read = reachable(path, files, dirs)\n", "                is_read = True\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "falco run: count a rule set read wherever it is written" test_falco_rule_floor \
  test_a_rule_set_installed_where_falco_does_not_read_fails
res $F

# Falco's floor, read as Falco reads it: unset is its built-in debug, and a
# spelling it cannot parse stops it starting.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if floor is None:\n', '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "falco run: read an unset floor as one Falco cannot parse" test_falco_rule_floor \
  test_a_render_leaving_the_floor_unset_fails_and_counts_nothing
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if rank(str(floor)) < 0:\n', '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "falco run: count at a floor Falco cannot parse" test_falco_rule_floor \
  test_a_priority_falco_does_not_know_fails_and_counts_nothing
res $F

# The floor-alarm gate, reverted at each decision on the counter's route to
# CloudWatch: which filters pass it, which exporter it reaches, what that
# exporter keeps, which dimensions it carries and how many.
F=scripts/check-falco-floor-alarm.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        drops = drops or ((value == metric) == (operator == "=="))\n',
              '        drops = drops or ((value == metric) != (operator == "=="))\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: read a filter's == as passing the counter" test_falco_floor_alarm \
  test_each_condition_shape_decides_the_counter
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if len(carried) != 1:\n        where = ", ".join(f"{e} (pipeline {p})" for p, e, _ in carried)',
              '    if not carried:\n        where = ", ".join(f"{e} (pipeline {p})" for p, e, _ in carried)', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: take a counter that reaches two exporters" test_falco_floor_alarm \
  test_a_counter_both_routes_pass_is_written_twice
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if spec.get("namespace") != contract.namespace:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: accept any namespace" test_falco_floor_alarm \
  test_the_wrong_namespace_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if retained != contract.first_value_retained:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: accept a first value dropped" test_falco_floor_alarm \
  test_a_first_value_dropped_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            and (other_spec or {}).get("retain_initial_value_of_delta_metric") is True\n',
              '            and False\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: let another exporter keep first values" test_falco_floor_alarm \
  test_another_exporter_keeping_first_values_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    missing = [d for d in contract.dimensions if d not in FALCO_LABELS | route_sets]\n',
              '    missing: list[str] = []\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: pass a dimension nothing writes" test_falco_floor_alarm \
  test_a_dimension_nothing_writes_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        | {OTEL_LIB}\n',
              '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: count without the scope awsemf adds" test_falco_floor_alarm \
  test_each_distinct_key_counts_once
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if 0 <= rank <= rulesets.rank(floor) and enabled.get(name, True)\n',
              '        if 0 <= rank <= rulesets.rank(floor)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: count a rule disabled last" test_falco_floor_alarm \
  test_a_rule_disabled_last_does_not_load
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if (receivers[name] or {}).get("trim_metric_suffixes"):\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: follow a receiver that trims suffixes" test_falco_floor_alarm \
  test_a_receiver_that_trims_suffixes_renames_the_counter
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        elif action not in RELABEL_KEEPS_LABELS:\n',
              '        elif False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: follow a relabel it does not read" test_falco_floor_alarm \
  test_a_relabel_other_than_replace_keep_or_drop_is_not_followed
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if findings or rulesets.failures:\n',
              '    if findings:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: pass when the rule-floor gate could not read a rule set" test_falco_floor_alarm \
  test_a_rule_set_the_other_gate_could_not_read_fails
res $F

# The floor page's route, reverted at each decision on how Falco writes its
# events and how its records reach the group the page's metric filter reads.

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if not isinstance(page.raw_log, bool) or not isinstance(page.json_output, bool):\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: accept a string for a contract flag" test_falco_floor_alarm \
  test_a_page_contract_with_a_string_for_a_flag_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if (falco.get("json_output") is True) != page.json_output:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: accept Falco writing its events as text" test_falco_floor_alarm \
  test_json_output_off_or_unset_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if not isinstance(stdout, dict) or stdout.get("enabled") is not True:\n',
              '    if isinstance(stdout, dict) and stdout.get("enabled") is False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: take stdout_output as on unless it is set off" test_falco_floor_alarm \
  test_stdout_output_off_unset_or_misshapen_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if doc.get("kind") != "DaemonSet":\n',
              '        if doc.get("kind") not in ("DaemonSet", "Deployment"):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: read a Deployment's container as Falco's" test_falco_floor_alarm \
  test_a_deployment_running_the_container_is_not_read
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if container in names:\n',
              '        if names:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: take any DaemonSet as running Falco's container" test_falco_floor_alarm \
  test_no_daemonset_container_by_that_name_is_a_finding \
  test_falco_running_no_container_by_the_pages_name_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('                    namespace=namespace, daemonset=daemonset, uid=POD_UID, container=container\n',
              '                    namespace="falco", daemonset=daemonset, uid=POD_UID, container=container\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: write the log path under a namespace of its own" test_falco_floor_alarm \
  test_the_log_path_names_the_destination_namespace
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if braced:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: read a glob's alternation as literal text" test_falco_floor_alarm \
  test_a_glob_with_alternation_is_not_evaluated
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if not any(log.full_match(g) for g in include):\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: pass a receiver that reads no log of Falco's" test_falco_floor_alarm \
  test_an_include_that_misses_falcos_log_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    excluded = [g for g in exclude if log.full_match(g)]\n',
              '    excluded: list[str] = []\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: ignore an exclude that takes Falco's log" test_falco_floor_alarm \
  test_an_exclude_that_takes_falcos_log_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if len(found) != 1:\n',
              '    if not found:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: follow the first of two file log receivers" test_falco_floor_alarm \
  test_two_file_log_receivers_cannot_be_followed
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if receiver.get("include_file_path") is not True:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: pass a record without its path" test_falco_floor_alarm \
  test_a_record_without_its_path_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if others:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: follow an operator besides the container parser" test_falco_floor_alarm \
  test_an_operator_besides_the_container_parser_is_not_followed
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if len(parsers) != 1:\n',
              '    if len(parsers) > 1:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: pass a receiver with no container operator" test_falco_floor_alarm \
  test_no_container_operator_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    elif parsers[0].get("add_metadata_from_filepath") is False:\n',
              '    elif False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: pass a container operator without path metadata" test_falco_floor_alarm \
  test_a_container_operator_without_path_metadata_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if page.container_attribute != CONTAINER_ATTRIBUTE:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: pass a page that selects on another attribute" test_falco_floor_alarm \
  test_a_page_selecting_on_another_attribute_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if not pipelines:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: pass a receiver no logs pipeline takes" test_falco_floor_alarm \
  test_a_receiver_in_no_logs_pipeline_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if kind(processor) not in LOG_INERT:\n                findings.append(\n                    f"the agent\'s {pipeline_name} pipeline runs {processor} on Falco\'s records, "',
              '            if False:\n                findings.append(\n                    f"the agent\'s {pipeline_name} pipeline runs {processor} on Falco\'s records, "', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: let a processor run on the agent's records" test_falco_floor_alarm \
  test_a_processor_on_the_records_is_not_followed
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if kind(processor) not in LOG_INERT:\n                findings.append(\n                    f"pipeline {pipeline_name}: {processor} is a processor this gate does not "',
              '            if False:\n                findings.append(\n                    f"pipeline {pipeline_name}: {processor} is a processor this gate does not "', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: let a processor run on the gateway's records" test_falco_floor_alarm \
  test_a_processor_on_a_record_is_not_followed
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if kind(pipeline_name) != "logs" or "otlp" not in receivers:\n',
              '        if kind(pipeline_name) != "logs":\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: take a logs pipeline without OTLP as on the route" test_falco_floor_alarm \
  test_a_logs_pipeline_without_otlp_is_not_on_the_route
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if len(carried) != 1:\n        where = ", ".join(f"{e} (pipeline {p})" for p, e in carried)',
              '    if not carried:\n        where = ", ".join(f"{e} (pipeline {p})" for p, e in carried)', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: take records that reach two exporters" test_falco_floor_alarm \
  test_records_reaching_two_exporters_are_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if spec.get("log_group_name") != group:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: accept any log group" test_falco_floor_alarm \
  test_another_group_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    group = page.log_group.replace(CLUSTER, CLUSTER_ENV)\n',
              '    group = page.log_group\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: compare the group without the gateway's cluster name" test_falco_floor_alarm \
  test_the_catalogs_logs_pipeline_writes_records_where_the_page_reads
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if (spec.get("raw_log") is True) != page.raw_log:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: accept raw records" test_falco_floor_alarm \
  test_raw_records_are_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if isinstance(contract, str) or isinstance(page, str):\n',
              '    if isinstance(contract, str):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: run without the page's contract" test_falco_floor_alarm \
  test_an_unreadable_page_contract_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    missing = [p for p in (AGENT, GATEWAY, FALCO) if p not in units]\n',
              '    missing = [p for p in (AGENT, GATEWAY) if p not in units]\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: run without Falco's unit" test_falco_floor_alarm \
  test_a_catalog_without_falco_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        paths, found = falco_output(falco, docs, page, units[FALCO].namespace)\n        findings += [f"{env}: {f}" for f in found]\n',
              '        paths, found = falco_output(falco, docs, page, units[FALCO].namespace)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: drop Falco's findings" test_falco_floor_alarm \
  test_findings_on_the_page_route_fail_with_their_environment \
  test_falco_running_no_container_by_the_pages_name_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        findings += [f"{env}: {f}" for f in agent_log_route(agent_cfg, page, paths, endpoints)]\n',
              '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: drop the agent's findings on the records" test_falco_floor_alarm \
  test_findings_on_the_page_route_fail_with_their_environment
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        logs_exporter, found = gateway_log_route(gateway_cfg, page)\n        findings += [f"{env}: {f}" for f in found]\n',
              '        logs_exporter, found = gateway_log_route(gateway_cfg, page)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: drop the gateway's findings on the records" test_falco_floor_alarm \
  test_findings_on_the_page_route_fail_with_their_environment
res $F

# Each route ends at the floor gateway, and the page reads what Falco writes:
# reverted at each decision on where an agent's exporter lands and at which
# priorities Falco writes the events the page reads.

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if not isinstance(value, list):\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: read a string as a list of priorities" test_falco_floor_alarm \
  test_a_page_contract_with_a_string_for_a_list_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if page.body_encoding not in BODY_ENCODINGS:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: accept a body encoding the gate does not hold" test_falco_floor_alarm \
  test_a_page_contract_with_a_body_the_gate_does_not_hold_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if page.raw_log or not page.json_output:\n',
              '    if page.raw_log and not page.json_output:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: hold a json-string body to only one of its two flags" test_falco_floor_alarm \
  test_a_json_string_body_needs_json_output_and_no_raw_log
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if rulesets.rank(priority) < 0:\n',
              '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: pass a priority Falco does not write" test_falco_floor_alarm \
  test_a_priority_falco_does_not_write_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        elif rulesets.rank(floor) < rulesets.rank(priority):\n',
              '        elif rulesets.rank(floor) > rulesets.rank(priority):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: read the priority floor's order backwards" test_falco_floor_alarm \
  test_a_floor_above_a_priority_the_page_reads_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('FALCO_DEFAULT_FLOOR = "debug"\n',
              'FALCO_DEFAULT_FLOOR = ""\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: take an unset floor as admitting nothing" test_falco_floor_alarm \
  test_falco_with_no_floor_set_loads_every_rule \
  test_falco_with_no_floor_set_counts_every_rule
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    floor = falco_floor(falco)\n',
              '    floor = str(falco.get("priority", ""))\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: read Falco's floor without its default" test_falco_floor_alarm \
  test_falco_with_no_floor_set_loads_every_rule
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        rules = loaded_rules(rule_texts(falco, falcoctl, env), falco_floor(falco))\n',
              '        rules = loaded_rules(rule_texts(falco, falcoctl, env), str(falco.get("priority", "")))\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: count rules at a floor without Falco's default" test_falco_floor_alarm \
  test_falco_with_no_floor_set_counts_every_rule
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    return findings + unexported(cfg, name, endpoints, "Falco\'s records")\n',
              '    return findings\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor page: leave the agent's records wherever they are exported" test_falco_floor_alarm \
  test_records_sent_only_to_debug_never_reach_the_gateway \
  test_an_exporter_to_another_endpoint_does_not_reach_the_gateway
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    return targets, findings + unexported(cfg, name, endpoints, metric)\n',
              '    return targets, findings\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: leave the scraped counter wherever it is exported" test_falco_floor_alarm \
  test_a_counter_sent_only_to_debug_never_reaches_the_gateway
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            kind(e) in OTLP_EXPORTERS\n            and ',
              '            True\n            and ', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: take any exporter at the gateway's address as OTLP gRPC" test_falco_floor_alarm \
  test_an_exporter_of_another_kind_at_the_gateways_address_does_not_reach_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('OTLP_EXPORTERS = frozenset({"otlp_grpc", "otlp"})\n',
              'OTLP_EXPORTERS = frozenset({"otlp_grpc"})\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: refuse the OTLP exporter's deprecated name" test_falco_floor_alarm \
  test_the_deprecated_exporter_name_reaches_the_gateway
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            and str((exporters.get(e) or {}).get("endpoint", "")) in endpoints\n',
              '            and True\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: accept an OTLP exporter at any endpoint" test_falco_floor_alarm \
  test_an_exporter_to_another_endpoint_does_not_reach_the_gateway
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if receiver not in (pipeline.get("receivers") or []):\n            continue\n        names',
              '        names', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: hold a pipeline that does not take the receiver" test_falco_floor_alarm \
  test_a_pipeline_without_the_receiver_is_not_on_the_route
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('                if selector.items() <= ((t.get("metadata") or {}).get("labels") or {}).items()\n',
              '                if True\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: take a Service selecting other pods as the gateway's" test_falco_floor_alarm \
  test_a_service_selecting_other_pods_is_no_way_in
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if doc.get("kind") != "Service" or not selector:\n',
              '        if doc.get("kind") != "Service":\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: take a Service without a selector as the gateway's" test_falco_floor_alarm \
  test_a_service_without_a_selector_is_no_way_in
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('WORKLOADS = frozenset({"Deployment", "StatefulSet", "DaemonSet"})\n',
              'WORKLOADS = frozenset({"StatefulSet", "DaemonSet"})\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: read only Deployments' and StatefulSets' pods" test_falco_floor_alarm \
  test_each_service_in_front_of_the_grpc_receiver_answers_by_every_qualified_name
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if port.get("name") == target:\n',
              '            if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: read a named targetPort as a number" test_falco_floor_alarm \
  test_a_named_target_port_is_read_from_the_pod
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            target = container_port(template, port.get("targetPort", port.get("port")))\n',
              '            target = container_port(template, port.get("targetPort"))\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: read a port without a target as landing nowhere" test_falco_floor_alarm \
  test_a_port_without_a_target_lands_on_its_own_number
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if target in ports:\n',
              '            if True:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: take a Service port as landing on the receiver wherever it points" test_falco_floor_alarm \
  test_a_port_landing_elsewhere_is_no_way_in
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if kind(name) != "otlp" or "grpc" not in protocols:\n',
              '        if "grpc" not in protocols:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: take any receiver's gRPC port as OTLP's" test_falco_floor_alarm \
  test_a_receiver_other_than_otlp_is_no_way_in
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if not loopback(host):\n',
              '        if True:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: count a receiver bound to loopback" test_falco_floor_alarm \
  test_a_receiver_bound_to_loopback_is_no_way_in \
  test_a_grpc_receiver_naming_no_endpoint_binds_loopback
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('GRPC_DEFAULT = "localhost:4317"\n',
              'GRPC_DEFAULT = "0.0.0.0:4317"\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: take an unset gRPC bind as every address" test_falco_floor_alarm \
  test_a_grpc_receiver_naming_no_endpoint_binds_loopback
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if host == "localhost":\n        return True\n',
              '    if False:\n        return True\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: read localhost as reachable" test_falco_floor_alarm \
  test_a_receiver_bound_to_loopback_is_no_way_in
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        return ipaddress.ip_address(host.strip("[]")).is_loopback\n',
              '        return host == "127.0.0.1"\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: read only 127.0.0.1 as loopback" test_falco_floor_alarm \
  test_a_receiver_bound_to_loopback_is_no_way_in
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    except ValueError:\n        return False\n',
              '    except ValueError:\n        return True\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: read a bind that is no address as loopback" test_falco_floor_alarm \
  test_each_service_in_front_of_the_grpc_receiver_answers_by_every_qualified_name
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        hosts = SERVICE_HOSTS + ((SERVICE_HOST_LOCAL,) if where == client else ())\n',
              '        hosts = SERVICE_HOSTS + (SERVICE_HOST_LOCAL,)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: let a pod resolve another namespace's Service by its bare name" test_falco_floor_alarm \
  test_each_service_in_front_of_the_grpc_receiver_answers_by_every_qualified_name
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        hosts = SERVICE_HOSTS + ((SERVICE_HOST_LOCAL,) if where == client else ())\n',
              '        hosts = SERVICE_HOSTS\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: deny a pod the bare name of its own namespace's Service" test_falco_floor_alarm \
  test_a_pod_in_the_services_own_namespace_also_reaches_it_by_its_bare_name
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('                at = target if headless else port.get("port")\n',
              '                at = port.get("port")\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: reach a headless Service at its own port" test_falco_floor_alarm \
  test_a_headless_service_is_reached_at_the_port_its_target_names
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('                at = target if headless else port.get("port")\n',
              '                at = target\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: reach every Service at the port its target names" test_falco_floor_alarm \
  test_a_named_target_port_is_read_from_the_pod
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if not endpoints:\n',
              '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: pass when no Service reaches the gateway" test_falco_floor_alarm \
  test_a_gateway_with_no_way_in_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            gateway_cfg, gateway_docs, units[GATEWAY].namespace, units[AGENT].namespace\n',
              '            gateway_cfg, gateway_docs, units[GATEWAY].namespace, units[GATEWAY].namespace\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor route: resolve the gateway's names from its own namespace" test_falco_floor_alarm \
  test_an_agent_naming_the_gateway_by_its_bare_name_fails
res $F

# The ticket backs the page: the alarm contract's priorities, as Falco numbers
# them on the counter, reverted at each decision holding them to the page's.

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            dimensions=tuple(str(d) for d in listed(raw["dimensions"])),\n            priorities=tuple(str(p) for p in listed(raw["priorities"])),\n',
              '            dimensions=tuple(str(d) for d in listed(raw["dimensions"])),\n            priorities=tuple(str(p) for p in raw["priorities"]),\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: read a string as the ticket's priorities" test_falco_floor_alarm \
  test_a_contract_with_a_string_for_a_list_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            dimensions=tuple(str(d) for d in listed(raw["dimensions"])),\n',
              '            dimensions=tuple(str(d) for d in raw["dimensions"]),\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: read a string as the ticket's dimensions" test_falco_floor_alarm \
  test_a_contract_with_a_string_for_a_list_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if p not in written\n',
              '        if False\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: accept a ticket priority Falco never writes" test_falco_floor_alarm \
  test_a_priority_falco_never_writes_on_the_counter_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if number not in contract.priorities\n',
              '        if False\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: let the ticket miss a priority the page reads" test_falco_floor_alarm \
  test_a_ticket_missing_a_priority_the_page_reads_is_a_finding \
  test_a_ticket_that_does_not_back_the_page_fails_once
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if p in written and p not in paged\n',
              '        if False\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: let the ticket read priorities the page does not" test_falco_floor_alarm \
  test_a_ticket_reading_a_priority_the_page_does_not_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    written = {str(number): name for number, name in enumerate(rulesets.SEVERITY)}\n',
              '    written = {str(number): name for number, name in enumerate(rulesets.SEVERITY, 1)}\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: number the counter's priorities from one" test_falco_floor_alarm \
  test_the_shipped_contracts_read_the_same_detections \
  test_a_ticket_reading_a_priority_the_page_does_not_is_a_finding \
  test_a_priority_falco_never_writes_on_the_counter_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    paged = {str(rulesets.rank(p)): p for p in page.priorities if rulesets.rank(p) >= 0}\n',
              '    paged = {str(rulesets.rank(p) + 1): p for p in page.priorities if rulesets.rank(p) >= 0}\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: number the page's priorities from one" test_falco_floor_alarm \
  test_the_shipped_contracts_read_the_same_detections \
  test_falco_numbers_a_priority_by_its_place_in_falcos_order
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    paged = {str(rulesets.rank(p)): p for p in page.priorities if rulesets.rank(p) >= 0}\n',
              '    paged = {str(rulesets.rank(p)): p for p in page.priorities}\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: hold a page name Falco does not write against the ticket" test_falco_floor_alarm \
  test_a_page_name_falco_does_not_write_is_left_to_falcos_own_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    findings = ticket_backs_page(contract, page)\n',
              '    findings: list[str] = []\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "floor alarm: run without holding the ticket to the page" test_falco_floor_alarm \
  test_a_ticket_that_does_not_back_the_page_fails_once
res $F




# A chart repository that could not be read says nothing about the controller
# this catalog pins. Exiting 1 for it hands a network failure to whoever reads
# the run as a finding about the pin.
F=scripts/check-lb-scheme-inputs.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        gatelib.refuse_chart(pin["chart"], pin["chartVersion"], pin["chartRepo"], exc)\n',
    '        die(f"{pin[\'chart\']} {pin[\'chartVersion\']} does not resolve — {exc}")\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "metadata: read every unreadable chart as a finding" test_lb_scheme_inputs \
  test_metadata_that_could_not_be_read_cannot_run
res $F

# urlopen's timeout bounds each wait on the socket, not a whole response. A
# source file read with urlopen alone keeps reading a server that trickles its
# body inside every timeout, and the scheduled job is cancelled saying nothing.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        return get(url, {}, None).decode("utf-8")\n',
              '        with urllib.request.urlopen(url, timeout=120) as resp:\n'
              '            return resp.read().decode("utf-8")\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "source: read a controller file with urlopen alone" test_lb_scheme_inputs \
  test_a_body_that_trickles_past_the_deadline_cannot_run \
  test_a_rate_limit_is_waited_out_as_the_host_asks
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if isinstance(exc, urllib.error.HTTPError) and exc.code == 404:\n',
              '        if isinstance(exc, urllib.error.HTTPError) and exc.code == 0:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "source: read a 404 as the network's fault" test_lb_scheme_inputs \
  test_a_file_the_ref_does_not_hold_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        sys.exit(gatelib.cannot_read(url, [f"{type(exc).__name__}: {exc}"]))\n',
              '        die(f"could not read {path} at {ref} — {exc}")\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "source: read every unreadable file as a finding" test_lb_scheme_inputs \
  test_a_source_that_could_not_be_read_cannot_run \
  test_a_body_that_trickles_past_the_deadline_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    archive = gatelib.chart_archive_or_exit(pin["chartRepo"], pin["chart"], '
    'pin["chartVersion"])\n',
    '    try:\n'
    '        archive = registry.chart_archive(pin["chartRepo"], pin["chart"], '
    'pin["chartVersion"])\n'
    '    except registry.ChartUnavailable as exc:\n'
    '        die(f"would not resolve — {exc}")\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "archive: read every unreadable chart as a finding" test_lb_scheme_inputs \
  test_an_archive_that_could_not_be_read_cannot_run
res $F


# What a failed scan leaves in the log is the script's doing: it captures
# kubeconform's output to read the summary, and an EXIT trap names the two
# catalog commits. Under `set -e` an assignment from a failing substitution
# exits before the capture is printed.
F=scripts/kubeconform-scan.sh

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('out="$(kubeconform "${args[@]}" "$@" 2>&1)" || rc=$?',
              'out="$(kubeconform "${args[@]}" "$@" 2>&1)"', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scan: let set -e exit before the output is printed" test_kubeconform_scan \
  test_a_rejected_manifest_reaches_the_log_with_the_refs \
  test_a_status_other_than_1_is_passed_through
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
start = s.index("trap '[ \"$?\" -eq 0 ]")
end = s.index("' EXIT\n", start) + len("' EXIT\n")
p.write_text(s[:start] + s[end:])
PY
rejects "scan: fail without naming the catalog commits" test_kubeconform_scan \
  test_a_rejected_manifest_reaches_the_log_with_the_refs \
  test_a_scan_that_validated_nothing_names_the_refs_too
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('-schema-location "$K8S_SCHEMAS"', '-schema-location default', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scan: validate against the unpinned default catalog" test_kubeconform_scan \
  test_kubeconform_reads_only_the_pinned_catalogs
res $F

# A schema the host did not hand over says nothing about a manifest, so the scan
# runs again while that is all that is wrong, and ends at 2 if it stays so. A
# manifest kubeconform rejected is decided, whatever the host refused beside it.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('if [ "$unjudged" -eq 0 ] || ! grep -qE', 'if true || ! grep -qE', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scan: fail on a schema refused once" test_kubeconform_scan \
  test_each_way_kubeconform_reports_one_is_run_again \
  test_one_no_run_was_given_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("|failed parsing schema from )'", ")'", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scan: take a schema cut off partway for a finding" test_kubeconform_scan \
  test_each_way_kubeconform_reports_one_is_run_again
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("(403|408|5[0-9]{2})", "(5[0-9]{2})", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scan: take a refusal with a status of its own for a finding" test_kubeconform_scan \
  test_each_way_kubeconform_reports_one_is_run_again
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(" .* HTTP status (403|408|5[0-9]{2})$", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scan: blame the host for any status it answers with" test_kubeconform_scan \
  test_a_schema_no_run_can_be_given_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('failed downloading schema at .*: Get "|', 'failed downloading schema at|', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scan: blame the host for a URL that does not parse" test_kubeconform_scan \
  test_a_schema_no_run_can_be_given_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('Errors: $unjudged,"', 'Errors: $unjudged"', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scan: read one refusal among ten errors as the only one" test_kubeconform_scan \
  test_one_among_ten_errors_is_not_read_as_the_only_one
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('"^Summary: .* Invalid: 0, Errors: $unjudged,"', '"^Summary: .* Errors: $unjudged,"', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scan: run again over a manifest it rejected" test_kubeconform_scan \
  test_a_manifest_rejected_beside_one_fails_at_once
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('"^Summary: .* Invalid: 0, Errors: $unjudged,"', '"^Summary: .* Invalid: 0, "', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scan: run again over a kind no catalog has" test_kubeconform_scan \
  test_an_error_of_another_kind_beside_one_fails_at_once
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('Run the scan again later."\n    exit 2\n', 'Run the scan again later."\n    exit "$rc"\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scan: call a schema no run was given a finding" test_kubeconform_scan \
  test_one_no_run_was_given_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('Run the scan again later."\n    exit 2\n', 'Run the scan again later."\n    rc=0; break\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scan: pass once every run has been refused" test_kubeconform_scan \
  test_one_no_run_was_given_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("pause=$((PAUSE * 2 ** (attempt - 1)))", "pause=$PAUSE", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scan: wait no longer before a later run" test_kubeconform_scan \
  test_one_no_run_was_given_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("PAUSE=20\n", "PAUSE=0\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scan: run again without waiting" test_kubeconform_scan \
  test_the_waits_leave_the_job_time_for_the_runs
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("ATTEMPTS=4\n", "ATTEMPTS=7\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scan: wait longer than its job allows" test_kubeconform_scan \
  test_the_waits_leave_the_job_time_for_the_runs
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('''  printf '%s\\n' "$out"\n  unjudged=''', "  unjudged=", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scan: keep a refused run out of the log" test_kubeconform_scan \
  test_the_log_carries_every_run_and_why_the_scan_waited
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  attempt=$((attempt + 1))\ndone\n', '  attempt=$((attempt + 1)); unset "args[-1]" "args[-2]"\ndone\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scan: run again without the cache CI restores" test_kubeconform_scan \
  test_every_run_scans_everything_with_the_callers_cache
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  attempt=$((attempt + 1))\ndone\n', '  attempt=$((attempt + 1)); set -- "$1"\ndone\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scan: run again over the first path alone" test_kubeconform_scan \
  test_every_run_scans_everything_with_the_callers_cache
res $F


F=scripts/check-image-vulnerabilities.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        today = datetime.datetime.now(datetime.UTC).date()',
              '        today = datetime.date.today()', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "review_by: count days on the runner's local calendar" test_image_vulnerabilities \
  test_an_entry_dated_the_local_day_is_due_on_the_utc_day
res $F

# A registry refusing trivy for now has said nothing about the image, and every
# other failure has. Retried, the first is a scan; reported at once, it is an
# image the gate examined nothing of. What trivy said is what tells a reader
# which one an unscanned image was.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if clears is None:\n', '        if True:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "trivy: report a refusal that clears at once" test_image_vulnerabilities \
  test_a_refused_scan_is_run_again_and_its_findings_are_the_result \
  test_each_way_trivy_names_a_refusal_that_clears_is_retried
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    (
        'REFUSED_FOR_NOW = re.compile(\n'
        '    r"\\b(?:TOOMANYREQUESTS|UNAVAILABLE): |unexpected status code (?:429|5\\d\\d)\\b"\n'
        ')\n'
    ),
    'REFUSED_FOR_NOW = re.compile(r"\\b(?:TOOMANYREQUESTS|UNAVAILABLE): ")\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "trivy: miss a refusal whose body names no code" test_image_vulnerabilities \
  test_each_way_trivy_names_a_refusal_that_clears_is_retried
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(r'unexpected status code (?:429|5\d\d)\b', r'unexpected status code \d\d\d\b', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "trivy: retry a status a wait cannot clear" test_image_vulnerabilities \
  test_a_failure_a_wait_cannot_clear_is_reported_at_once
res $F

# A layer whose stream ended short is a dropped connection, not a fact about the
# image; a bare EOF, as from a config that does not parse, is.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        clears = REFUSED_FOR_NOW.search(said) or CUT_OFF.search(said)\n',
              '        clears = REFUSED_FOR_NOW.search(said)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "trivy: report a transfer cut off mid-layer at once" test_image_vulnerabilities \
  test_a_transfer_cut_off_mid_layer_is_run_again
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(r'CUT_OFF = re.compile(r"\bunexpected EOF\b")', r'CUT_OFF = re.compile(r"EOF")', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "trivy: retry any EOF trivy names" test_image_vulnerabilities \
  test_a_failure_a_wait_cannot_clear_is_reported_at_once
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('wait = SCAN_BACKOFF_SECONDS * 2 ** (attempt - 1) * (1',
              'wait = SCAN_BACKOFF_SECONDS * (1', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "trivy: wait the same before every retry" test_image_vulnerabilities \
  test_each_retry_waits_twice_the_last_and_the_attempts_are_bounded
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if attempt == SCAN_ATTEMPTS:\n', '        if attempt == SCAN_ATTEMPTS + 1:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "trivy: allow one invocation past SCAN_ATTEMPTS" test_image_vulnerabilities \
  test_each_retry_waits_twice_the_last_and_the_attempts_are_bounded
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        return [f"{indent}{self}; trivy\'s stderr ends:", *(f"{indent}  {line}" for line in said)]\n',
    (
        '        return [\n'
        '            f"{indent}{self}; trivy\'s stderr ends:",\n'
        '        ]\n'
    ),
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "trivy: name an unscanned image without what trivy said" test_image_vulnerabilities \
  test_each_image_that_did_not_scan_is_named_with_trivys_stderr \
  test_a_canary_that_did_not_scan_says_what_trivy_said \
  test_only_the_end_of_a_long_stderr_is_quoted
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('self.stderr.splitlines()[-STDERR_LINES:]', 'self.stderr.splitlines()[:STDERR_LINES]', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "trivy: quote the start of a long stderr" test_image_vulnerabilities \
  test_only_the_end_of_a_long_stderr_is_quoted
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        raise Unscannable("trivy exited 0 and wrote no JSON report", proc.stderr) from exc\n',
              '        return []\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "trivy: read a run that wrote no report as a clean scan" test_image_vulnerabilities \
  test_a_run_that_wrote_no_report_is_not_a_clean_one
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '                f"trivy ran past the {SCAN_TIMEOUT}s one scan is allowed", exc.stderr\n',
    '                f"trivy ran past the {SCAN_TIMEOUT}s one scan is allowed", None\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "trivy: drop what a scan past its timeout had written" test_image_vulnerabilities \
  test_a_scan_past_its_timeout_is_reported_with_what_trivy_had_said
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    run_canary()\n    if args.self_test:\n", "    if args.self_test:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "image-vulnerabilities run: scan without the canary first" test_image_vulnerabilities \
  test_a_canary_reporting_nothing_cannot_run \
  test_the_self_test_scans_the_canary_alone
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
anchor = "            *(f\"  {problem}\" for problem in coverage),\n        )\n"
m = s.replace(anchor, anchor + "    if len(images) < len(units):\n        cannot_run(\"Cannot run: fewer images than charts.\")\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "image-vulnerabilities run: refuse charts sharing an image" test_image_vulnerabilities \
  test_charts_sharing_their_one_image_scan_it_once
res $F


F=scripts/check-renovate-coverage.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        AnnotatedPins(ANNOTATED_REF),',
              '        AnnotatedPins(ANNOTATED),', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "schema refs: read their annotation as a CI tool's" test_renovate_coverage \
  test_an_annotated_ref_is_claimed_by_the_git_refs_manager \
  test_the_shipped_scan_pins_both_catalogs
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('(?P<ver>[0-9a-f]{40})\\"?\\s*$", re.M),\n        AnnotatedPins(ANNOTATED_REF),',
              '(?P<ver>[0-9a-f]{7,40})\\"?\\s*$", re.M),\n        AnnotatedPins(ANNOTATED_REF),', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "schema refs: read a short commit as a ref" test_renovate_coverage \
  test_only_a_full_commit_is_read_as_a_ref
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('GO_REQUIRE, check_gomod_pins)',
              'GO_REQUIRE, check_git_pins)', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "Go modules: check them as git-pinned directories" test_renovate_coverage \
  test_a_go_module_needs_the_gomod_manager
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        for path in sorted(ROOT.rglob("go.mod"))\n',
              '        for path in [ROOT / "applicationsets/rendertest/go.mod"]\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "Go modules: hold only the one the gate used to name" test_renovate_coverage \
  test_every_go_module_in_the_tree_is_held_but_a_fixture test_every_shipped_go_module_is_a_family
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if not {".git", "testdata"} & set(path.relative_to(ROOT).parts)\n',
              '        if not {".git"} & set(path.relative_to(ROOT).parts)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "Go modules: read a testdata fixture as a module" test_renovate_coverage \
  test_every_go_module_in_the_tree_is_held_but_a_fixture
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    go_modules = go_module_families()\n    if not go_modules:\n',
              '    go_modules = go_module_families()\n    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "Go modules: call a tree with none of them clean" test_renovate_coverage \
  test_a_tree_with_no_go_module_is_vacuous_not_clean
res $F

F=scripts/check-image-pins.py
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    name = ref.rsplit("/", 1)[-1]\n    if ":" not in name:',
              "    name = ref\n    if \":\" not in name:", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "classify: find the tag colon anywhere in the reference" test_image_pins \
  test_a_registry_port_is_not_read_as_a_tag
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    for bare, reason in sorted(allowed.items()):\n"
              "        if bare not in mutable_seen:",
              "    for bare, reason in sorted(allowed.items()):\n        if False:", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "exemptions: stop re-checking them against the render" test_image_pins \
  test_an_exemption_the_fleet_no_longer_renders_mutably_fails \
  test_an_exemption_for_an_image_now_pinned_by_tag_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if exc.answered:\n'
              '                gatelib.refuse_chart(u.chart, u.version, u.source, exc)\n', '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "inventory: file a pin the registry ruled out as unrendered" test_image_extraction \
  test_a_pin_the_registry_ruled_out_is_a_finding
res $F

F=scripts/check-log-volume-budget.py
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    elif warn is not None and not warn < float(cutoff):",
              "    elif warn is not None and warn > float(cutoff):", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cutoff: let the alert fire AT it rather than before" test_log_volume_budget \
  test_a_warning_at_the_cutoff_leaves_no_window
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            if EDGE_COUNTER in joined:", "            if False:", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert: accept a rule keyed on the edge counter" test_log_volume_budget \
  test_a_rule_querying_the_edge_counter_fails_twice \
  test_a_rule_querying_both_still_fails_on_the_edge_counter
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        for problem in problems:\n            fail(problem)\n", "        del problems\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "log-volume run: drop each environment's problems" test_log_volume_budget \
  test_an_environment_whose_cutoff_falls_to_the_alert_fails_naming_it \
  test_retention_the_render_turns_off_fails
res $F

# The harness layer. controls.py excuses four executables from a positive
# control on the grounds that each asserts its own outcome when it runs, and
# these revert the reader that decides whether anything runs them.
F=scripts/tests/controls.py
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    wanted = {f"scripts/{rel}", f"./scripts/{rel}"}\n'
              '    commands, _unreadable = caller_commands(root)\n'
              '    return any(word in wanted for command in commands '
              'for word in command_words(command))\n',
              '    return bool(rel)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "invocation: answer yes for any name at all" test_controls \
  test_a_yaml_comment_in_the_taskfile_does_not_count \
  test_a_task_description_does_not_count \
  test_a_step_name_does_not_count \
  test_a_harness_this_repo_does_not_run_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    wanted = {f"scripts/{rel}", f"./scripts/{rel}"}\n'
              '    commands, _unreadable = caller_commands(root)\n'
              '    return any(word in wanted for command in commands '
              'for word in command_words(command))\n',
              '    needle = f"scripts/{rel}"\n'
              '    return any(needle in c.read_text() for c in caller_files(root))\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "invocation: search the caller's text, not its commands" test_controls \
  test_a_yaml_comment_in_the_taskfile_does_not_count \
  test_a_task_description_does_not_count \
  test_a_step_name_does_not_count \
  test_a_shell_comment_inside_a_run_block_does_not_count \
  test_a_quoted_mention_inside_a_command_does_not_count
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('                for step in job.get("steps") or []:',
              '                for step in []:', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "callers: read the Taskfile's commands and no workflow's" test_controls \
  test_a_workflow_run_step_counts \
  test_a_command_below_a_comment_naming_it_still_counts
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    text = blank_comments(command)\n', '    text = command\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "words: read a run block's shell comments as command text" test_controls \
  test_a_shell_comment_inside_a_run_block_does_not_count
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        return shlex.split(text)\n', '        return text.split()\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "words: split on whitespace, ignoring quoting" test_controls \
  test_a_quoted_mention_inside_a_command_does_not_count
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        except yaml.YAMLError as exc:\n',
              '        except yaml.YAMLError:\n            continue\n        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "callers: read an unparseable caller as one running nothing" test_controls \
  test_the_unparseable_caller_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    invoked = invoked_anywhere if invoked is None else invoked\n',
              '    invoked = (lambda _name: True) if invoked is None else invoked\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rule: reach a constant instead of the reader" test_controls \
  test_a_harness_this_repo_does_not_run_is_reported
res $F

# The signing-identity contract. A validation is compared whole, so one that
# names the call and every field and still passes every image is refused; and
# the contract is held on each rendered overlay, because that is what a cluster
# installs.
F=scripts/check-image-verification.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if any(canonical(x) in present for x in expected):\n",
              "        if any(call in e for e in exprs):\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "validations: accept any expression making the call" test_image_verification \
  test_a_validation_neutralised_with_or_true \
  test_a_count_that_passes_an_unverified_image \
  test_a_signature_validation_over_containers_only
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    return "".join(expr.split())\n', "    return expr\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "validations: compare with the YAML's whitespace kept" test_image_verification \
  test_the_same_expression_wrapped_differently_passes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        for overlay in overlays:\n", "        for overlay in overlays[:0]:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "overlays: hold the base alone to the contract" test_image_verification \
  test_an_overlay_widening_the_subject \
  test_an_overlay_swapping_the_issuer \
  test_an_overlay_growing_the_namespace_exclusion
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            check_actions(overlay.name, doc)\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "actions: leave a tier's validationActions unread" test_image_verification \
  test_an_enforcing_tier_that_only_reports
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if absent:\n", "    if absent and False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "overlays: render whichever environments exist" test_image_verification \
  test_an_environment_with_no_overlay
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if globs != {SCOPE}:\n", "    if not globs:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "scope: accept any glob under ghcr.io/nanohype/" test_image_verification \
  test_a_narrower_nanohype_glob
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if set(ctlog) - {"url"}:\n', '        if set(ctlog) - {"url"} - {"rekorPubKey", "ctLogPubKey", "tsaCertChain"}:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ctlog: trust a log key or timestamp chain of its own" test_image_verification \
  test_a_log_key_or_timestamp_chain_of_its_own
res $F

# The digest pin on every rendered ImageValidatingPolicy. The CRD defaults both
# fields to true, so an absent field is the pin and not a finding.
F=scripts/check-policy-validity.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            if cfg.get(field, True) is not True:\n",
              "            if cfg.get(field) is not True:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "digest pin: read an absent field as false" test_policy_validity \
  test_an_absent_field_reads_as_the_crd_default
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            if legacy:\n", "            if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "legacy kinds: hand a ClusterPolicy to a CLI that will not run it" test_policy_validity \
  test_a_legacy_policy_in_a_render
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(' "failed to compile policy")', ")", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rejections: read a CEL compile failure as a clean load" test_policy_validity \
  test_a_cel_expression_that_does_not_compile
res $F

# The policy files, held to what each environment's overlays render from them.
# Neither kustomize nor Kyverno says a word about a file left out.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("if without:", "if False:", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "policy files: pass one no overlay renders" test_policy_validity \
  test_a_file_no_kustomization_lists
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("in (CEL_GROUP, LEGACY_GROUP) else", "in (CEL_GROUP,) else", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "policy files: pass one that holds a retired kind" test_policy_validity \
  test_a_file_no_kustomization_lists
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('if "items" in node:', "if False:", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "policy files: count a List as one policy at most" test_policy_validity \
  test_the_policies_in_a_list_count_one_by_one
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("if rendered[env][path] < held]", "if not rendered[env][path]]", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "policy files: pass one that renders some of its policies" test_policy_validity \
  test_a_policy_an_overlay_deletes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("if rendered[env][path] < held]", "if rendered[ENVS[-1]][path] < held]", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "policy files: hold every environment to what production renders" test_policy_validity \
  test_a_copy_that_only_some_overlays_take_in
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("for env in own or ENVS if", "for env in ENVS if", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "policy files: want one overlay's own policy in every environment" test_policy_validity \
  test_a_policy_for_one_environment_is_a_file_of_its_overlay
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("if o.name in ENVS and path.is_relative_to(o)]", "if path.is_relative_to(o)]", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "policy files: read any overlay directory as an environment" test_policy_validity \
  test_an_overlay_directory_that_names_no_environment_is_for_them_all
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("if not any(docs):", "if False:", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "policy files: pass one that holds nothing" test_policy_validity \
  test_a_file_that_holds_nothing
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("if not policy_files:", "if False:", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "policy files: pass a tree that holds none" test_policy_validity \
  test_a_tree_with_no_policy_file_is_not_a_clean_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if build.returncode != 0:\n        print(", "    if False:\n        print(", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "policy files: read a build that names no file as one that renders none" test_policy_validity \
  test_a_kustomize_that_cannot_name_the_files_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("pathlib.Path(td).resolve())", "pathlib.Path(td))", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "policy files: count the way up from a linked temporary directory" test_policy_validity \
  test_a_temporary_directory_behind_a_link
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("if group / env not in overlays]", "if env not in {o.name for o in overlays}]", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "overlays: pass a group without an environment another group has" test_policy_validity \
  test_an_environment_with_no_overlay_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if not failures:\n", "        if True:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "overlays: report what one that does not build leaves out" test_policy_validity \
  test_an_overlay_that_does_not_build_is_the_only_finding
res $F

# Every verdict on the image-verification path is decided in scripts/verdicts.py
# and acted on by the shell gate that asked. A reverted verdict is named by the
# unit test holding it and by the gate test whose run it changes; a reverted
# action is named by the gate test alone.
F=scripts/verdicts.py

# A transport failure on the image-verification path decides no row: reading
# the image reports it as the row's error, and anything after that reports the
# policy's own message with only the verifier's log naming the cause.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    reasons = [ended] if ended else transport_failures(output)\n",
              "    reasons = [ended] if ended else []\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "transport: decide a run that met one on its rows" test_verdicts,test_kyverno_test \
  test_a_failure_behind_the_policys_message_is_run_again \
  test_the_last_attempt_could_not_verify \
  test_one_that_clears_is_run_again \
  test_one_behind_the_policy_message_is_not_a_regression \
  test_an_expected_failure_it_produced_is_not_a_pass
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if attempt >= attempts:\n", "    if attempt > attempts:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "attempts: run the suite again after the last attempt" test_verdicts,test_kyverno_test \
  test_the_last_attempt_could_not_verify \
  test_one_killed_every_time_cannot_run \
  test_one_cut_off_every_time_cannot_run
res $F

# GNU timeout exits 124 for a command its TERM ended and 137 for one it killed
# after the grace. Neither finished, so neither decided anything, and the step
# itself wrote nothing that says so.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if status == TIMED_OUT:\n", "    if status == -TIMED_OUT:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: read a command its TERM ended as one that finished" \
  test_verdicts,test_kyverno_test,test_digest_rewrite \
  test_a_command_its_term_ended_did_not_finish \
  test_a_run_its_bound_ended_is_run_again_whatever_it_printed \
  test_one_cut_off_is_run_again \
  test_one_cut_off_every_time_cannot_run \
  test_a_wait_the_bound_ended_says_so \
  test_a_cluster_the_bound_ended_says_so
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if status == KILLED:\n", "    if status == -KILLED:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: read a command the kill ended as one that finished" \
  test_verdicts,test_kyverno_test,test_digest_rewrite \
  test_a_command_its_kill_ended_was_killed \
  test_a_run_killed_is_run_again_whatever_it_printed \
  test_one_killed_is_run_again \
  test_one_killed_every_time_cannot_run \
  test_an_install_the_bound_killed_says_so
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    reasons = [ended] if ended else transport_failures(output)\n",
              "    reasons = [ended, *transport_failures(output)] if ended else transport_failures(output)\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: quote what a run the bound ended had printed" test_verdicts \
  test_a_bound_ending_the_last_run_is_named_and_not_its_output
res $F

# Each endpoint on the verification path is reached before any row is run.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('REACHABLE = re.compile(r"2[0-9][0-9]|401")', 'REACHABLE = re.compile(r"[0-9]+")', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "endpoint: run the suite against one that did not answer" test_verdicts,test_kyverno_test \
  test_anything_else_did_not \
  test_an_endpoint_that_does_not_answer_cannot_run_and_tests_nothing
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('REACHABLE = re.compile(r"2[0-9][0-9]|401")', 'REACHABLE = re.compile(r"2[0-9][0-9]")', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "endpoint: read the registry's token challenge as no answer" test_verdicts \
  test_a_success_or_the_registrys_challenge_answered
res $F

# The one transport-failure pattern both gates read. Each phrase a fixture
# carries alone is held by the test naming that outage.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('|tuf: failed to download|', '|', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pattern: miss a trusted root that could not be fetched" test_verdicts,test_digest_rewrite \
  test_each_phrase_is_one \
  test_a_trusted_root_that_could_not_be_fetched_is_not_a_denial
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('|unexpected status code (?:429|5[0-9][0-9])|', '|unexpected status code 5[0-9][0-9]|', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pattern: miss a throttled registry" test_verdicts,test_digest_rewrite \
  test_each_phrase_is_one \
  test_a_registry_429_refusal_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('|\\]\\[(?:429|5[0-9][0-9])\\]"', '"', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pattern: miss a Rekor 5xx" test_verdicts,test_digest_rewrite \
  test_each_phrase_is_one \
  test_a_rekor_5xx_is_not_a_denial
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    (
        '    r"dial tcp|no such host|i/o timeout|connection refused|connection reset|broken pipe|TLS handshake timeout|context deadline exceeded|Client\\.Timeout exceeded|unexpected EOF|tuf: failed to download|unexpected status code (?:429|5[0-9][0-9])|toomanyrequests|\\]\\[(?:429|5[0-9][0-9])\\]",\n'
        '    re.IGNORECASE,\n'
    ),
    '    r"dial tcp|no such host|i/o timeout|connection refused|connection reset|broken pipe|TLS handshake timeout|context deadline exceeded|Client\\.Timeout exceeded|unexpected EOF|tuf: failed to download|unexpected status code (?:429|5[0-9][0-9])|toomanyrequests|\\]\\[(?:429|5[0-9][0-9])\\]"\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pattern: read it in one case only" test_verdicts \
  test_case_is_ignored
res $F

# How a diagnostic quotes the lines naming one: uncoloured, from shortly before
# the phrase, cut to width, each once, three at most.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    for line in lines_of(uncoloured(text)):\n", "    for line in lines_of(text):\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "quote: read a line with its colour codes in it" test_verdicts \
  test_its_colour_is_cut_away_before_it_is_read
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        excerpt = line[max(0, found.start() - CONTEXT) :][:WIDTH]\n',
    '        excerpt = line[:WIDTH]\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "quote: quote a line from its start whatever its length" test_verdicts \
  test_a_line_is_quoted_from_shortly_before_its_first_phrase
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if excerpt in quoted:\n            continue\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "quote: quote a line each time it is seen" test_verdicts \
  test_a_line_seen_twice_is_quoted_once
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if len(quoted) == QUOTED:\n            break\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "quote: quote every line naming one" test_verdicts \
  test_at_most_three_distinct_lines_are_quoted
res $F

# The verdict on a foreign identity, one function for the pod and the
# ephemeral container alike.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    blocks = "Deny" in actions.split(",")\n', '    blocks = True\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "foreign: fail an admission under any action" test_verdicts,test_digest_rewrite \
  test_admitted_under_audit_holds_and_is_reported \
  test_denied_for_its_identity_under_audit_is_a_finding \
  test_admitted_under_audit_is_reported_not_blocked \
  test_denied_for_its_identity_under_audit_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    blocks = "Deny" in actions.split(",")\n', '    blocks = "Deny" in actions\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "foreign: block under an action merely containing Deny" test_verdicts \
  test_an_action_merely_containing_deny_does_not_block
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    status, said = refusal_cause(refusal)\n    if status != HOLDS:\n        return status, said\n"
              "    if IDENTITY_MESSAGE not in refusal.text:\n",
              "    if IDENTITY_MESSAGE not in refusal.text:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "foreign: read a transport refusal as a regression" test_verdicts,test_digest_rewrite \
  test_refused_for_a_transport_failure_could_not_decide \
  test_refused_for_a_transport_failure_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if IDENTITY_MESSAGE not in refusal.text:\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "foreign: read any refusal as one for its identity" test_verdicts,test_digest_rewrite \
  test_refused_for_another_reason_is_a_finding_that_shows_it \
  test_refused_for_another_reason_fails_and_shows_it
res $F

# A transport failure inside verification refuses with the policy's identity
# message, which under Deny is what a correct denial says. Only the verifier's
# log names the cause, and only a log carrying a verifier line is the
# verifier's. Every refusal, foreign or release-signed, is decided on that one
# rule, whichever step made the request.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    cause = transport_failures("\\n".join(lines))\n', "    cause = []\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refusal: read the refusal text and not the verifier's log" test_verdicts,test_digest_rewrite \
  test_an_outage_behind_the_identity_message_is_not_a_denial \
  test_a_trusted_root_that_could_not_be_fetched_is_not_a_denial \
  test_a_rekor_5xx_is_not_a_denial
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if IDENTITY_MESSAGE in refusal.text and not lines:\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refusal: decide an identity refusal with no verifier line behind it" \
  test_verdicts,test_digest_rewrite \
  test_an_identity_refusal_with_no_verifier_line_is_of_unknown_cause \
  test_a_log_without_the_verifiers_line_decides_no_denial \
  test_a_log_without_the_verifiers_line_decides_no_audit_verdict \
  test_a_signed_pod_refused_with_no_verifier_line_cannot_decide \
  test_a_signed_ephemeral_container_refused_with_no_verifier_line_cannot_decide \
  test_a_deployment_refused_with_no_verifier_line_cannot_decide \
  test_a_deployments_pod_refused_with_no_verifier_line_cannot_decide
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    status, said = refusal_cause(refusal)\n    if status != HOLDS:\n        return status, said\n'
              '    return FINDING, [f"  FAIL  {means}:"',
              '    return FINDING, [f"  FAIL  {means}:"', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refusal: fail a release-signed refusal whose cause is unknown" \
  test_verdicts,test_digest_rewrite \
  test_one_of_unknown_cause_is_not \
  test_its_log_is_asked_for_before_it_is_decided \
  test_a_signed_pod_refused_with_no_verifier_line_cannot_decide \
  test_a_signed_ephemeral_container_refused_with_no_verifier_line_cannot_decide \
  test_a_deployment_refused_with_no_verifier_line_cannot_decide \
  test_a_deployments_pod_refused_with_no_verifier_line_cannot_decide
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    return [line for line in lines_of(uncoloured(log)) if VERIFIER_FAILED in line]\n",
              "    return lines_of(uncoloured(log))\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "log: read the controller's own errors as the verifier's" test_verdicts,test_digest_rewrite \
  test_the_controllers_own_errors_are_not \
  test_a_connection_the_webhook_server_dropped_is_not_the_verifiers
res $F

# A transport failure in the refusal is named by the link it broke: kubectl's
# own request to the API server, the API server's call to Kyverno's webhook, or
# the verifier's reads of the registry, the trusted root and Rekor.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if not ANSWERED.search(refusal.text):\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cause: blame the registry for a request kubectl got no answer for" \
  test_verdicts,test_digest_rewrite \
  test_a_request_kubectl_got_no_answer_for_reads_no_log \
  test_a_request_kubectl_got_no_answer_for_is_not_the_registry \
  test_a_signed_pod_kubectl_got_no_answer_for_is_not_the_registry
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if WEBHOOK_UNANSWERED in refusal.text:\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cause: blame the registry for a webhook that did not answer" \
  test_verdicts,test_digest_rewrite \
  test_a_webhook_the_api_server_got_no_answer_from \
  test_a_webhook_the_api_server_got_no_answer_from_is_not_the_registry
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('ANSWERED = re.compile(r"^Error (?:from server|creating:)", re.MULTILINE)',
              'ANSWERED = re.compile(r"^Error from server", re.MULTILINE)', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cause: read the ReplicaSet's refusal as kubectl's own" test_verdicts,test_digest_rewrite \
  test_the_replicasets_refusal_carries_an_answer \
  test_a_deployments_pod_the_registry_throttled_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('ANSWERED = re.compile(r"^Error (?:from server|creating:)", re.MULTILINE)',
              'ANSWERED = re.compile(r"^Error (?:from server|creating:)")', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cause: read only a refusal's first line for an answer" test_verdicts \
  test_an_answer_after_kubectls_warnings_is_an_answer
res $F

# The messages a refusal is decided on are the ones the policy and the
# verifier write.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('\nIDENTITY_MESSAGE = "image is not signed by a nanohype release workflow"\n',
              '\nIDENTITY_MESSAGE = "image is not signed by a nanohype workflow"\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "identity: decide a denial on a message the policy does not write" test_verdicts \
  test_it_is_the_policys
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('\nVERIFIER_FAILED = "image verification failed"\n',
              '\nVERIFIER_FAILED = "image verification error"\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "verifier: look for a line the verifier does not write" test_verdicts \
  test_a_failed_verification_is_the_verifiers \
  test_the_fixtures_line_is_one_the_verifier_writes
res $F

# A pin is the tag joined to a digest, and nothing else.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    return re.fullmatch(re.escape(tagged) + r"@sha256:[0-9a-f]{64}", image) is not None\n',
              '    return re.match(re.escape(tagged) + r"@sha256:[0-9a-f]{64}", image) is not None\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pin: accept a digest with more after it" test_verdicts \
  test_what_is_not_the_tag_joined_to_a_digest_is_not
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if pinned(tagged, image):\n', '    if image.startswith(tagged):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pin: accept the tag with no digest joined to it" test_verdicts,test_digest_rewrite \
  test_each_site_names_where_the_pin_was_read \
  test_a_tag_left_unpinned_fails
res $F

# The Deployment's template is stored as git wrote it: the pin belongs on its pod.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if image == tagged:\n        return HOLDS, [f"  ok    stored',
              '    if image.startswith(tagged):\n        return HOLDS, [f"  ok    stored', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "stored: read a template admission pinned as written" test_verdicts,test_digest_rewrite,test_digest_rewrite_run \
  test_a_template_stored_as_anything_else_is_a_finding \
  test_a_template_admission_rewrote_fails \
  test_a_finding_fails_the_run
res $F

# A run's outcome: a finding fails it, and a run that checked no overlay decided
# nothing.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if failed:\n        return FINDING, [', '    if False:\n        return FINDING, [', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "outcome: pass a run that reached a finding" test_verdicts,test_digest_rewrite_run \
  test_a_finding_fails_the_run_however_many_overlays_were_checked \
  test_a_finding_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if checked < 1:\n', '    if checked < 0:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "outcome: pass a run that checked no overlay" test_verdicts \
  test_a_run_that_checked_no_overlay_decided_nothing
res $F

# What the Kyverno suite's runner does with each answer.
F=scripts/kyverno-test.sh

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('if [ -n "$found" ]; then\n', "if false; then\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "excluded rows: count a row its policy never saw as a pass" test_kyverno_test \
  test_a_pair_with_only_excluded_rows_fails \
  test_a_pair_evaluated_only_in_another_test_still_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    key = (test, cells[1], cells[3])\n", '    key = ("", cells[1], cells[3])\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "excluded rows: let another test file's row stand in" test_kyverno_test \
  test_a_pair_evaluated_only_in_another_test_still_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if source and sidecar.is_file():\n", "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "excluded listing: read no test's excluded.yaml" test_kyverno_test \
  test_a_listed_pair_the_policy_did_not_evaluate_passes \
  test_a_listed_pair_the_policy_evaluated_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("evaluated = [k for k in sorted(listed) if k in seen and not seen[k]]\n", "evaluated = []\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "excluded listing: let a listed pair its policy evaluated pass" test_kyverno_test \
  test_a_listed_pair_the_policy_evaluated_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("unprinted = [k for k in sorted(listed) if k not in seen]\n", "unprinted = []\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "excluded listing: let a listed pair no row printed pass" test_kyverno_test \
  test_a_listed_pair_no_row_printed_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("if excluded and k not in listed]\n", "if excluded and not listed]\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "excluded listing: let one listing quiet every Excluded pair" test_kyverno_test \
  test_an_unlisted_excluded_pair_still_fails_beside_a_listed_one
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            if not isinstance(entries, list) or not entries or not all(\n", "            if False and not all(\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "excluded listing: read a listing that is not a list of pairs" test_kyverno_test \
  test_a_listing_that_is_not_a_list_of_pairs_cannot_run \
  test_an_empty_listing_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    4) printf '%s\\n' \"$said\"\n", "    4) break ;;\n    40) printf '%s\\n' \"$said\"\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "transport: decide a run verdicts.py asked to repeat on its rows" test_kyverno_test \
  test_one_that_clears_is_run_again \
  test_one_behind_the_policy_message_is_not_a_regression \
  test_an_expected_failure_it_produced_is_not_a_pass
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    *) printf '%s\\n' \"$out\"\n", "    *) break ;;\n    99) printf '%s\\n' \"$out\"\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "verdicts: read a run verdicts.py could not decide as a decided one" test_kyverno_test \
  test_a_verdict_that_could_not_be_reached_is_not_a_pass
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('kyverno-run --status="$rc" \\\n', 'kyverno-run --status=0 \\\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: hand verdicts.py a status the run did not exit with" test_kyverno_test \
  test_one_cut_off_is_run_again \
  test_one_killed_is_run_again
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('--status="$code" || exit 2\n', '--status="$code" || :\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "endpoint: run the suite past one that did not answer" test_kyverno_test \
  test_an_endpoint_that_does_not_answer_cannot_run_and_tests_nothing
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('if ! command -v python3 >/dev/null 2>&1; then\n', 'if false; then\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "verdicts: run with no python3 to decide a run" test_kyverno_test \
  test_no_python_cannot_run_and_tests_nothing
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('kyverno test "$TESTS" --detailed-results -v 1 2>&1',
              'kyverno test "$TESTS" --detailed-results 2>&1', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "kyverno: run without the verifier's log" test_kyverno_test \
  test_the_suite_is_asked_for_the_reasons_it_is_classified_by
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("\nATTEMPTS=3\n", "\nATTEMPTS=1\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "attempts: report the first transport failure as final" test_kyverno_test \
  test_one_that_clears_is_run_again
res $F

# Each run is bounded: GNU timeout sends it TERM at RUN_TIMEOUT, and KILL
# KILL_TIMEOUT seconds later if it is still going. A read that stops answering
# holds the CLI, and the job's timeout would otherwise end the run with no
# diagnostic at all. A run either signal ended is a transport failure.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('out="$("$TIMEOUT_CMD" -k "$KILL_TIMEOUT" "$RUN_TIMEOUT" kyverno test ', 'out="$(kyverno test ', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: run the suite unbounded" test_kyverno_test \
  test_each_run_is_sent_term_at_the_bound_and_killed_after_the_grace \
  test_gtimeout_bounds_the_run_where_timeout_is_absent
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(' -k "$KILL_TIMEOUT" "$RUN_TIMEOUT" kyverno test ', ' "$RUN_TIMEOUT" kyverno test ', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: never kill a run that ignores the bound" test_kyverno_test \
  test_each_run_is_sent_term_at_the_bound_and_killed_after_the_grace \
  test_gtimeout_bounds_the_run_where_timeout_is_absent
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('if [ -z "$TIMEOUT_CMD" ]; then\n', 'if false; then\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: run with neither timeout nor gtimeout" test_kyverno_test \
  test_no_bound_cannot_run_and_tests_nothing
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('\nRUN_TIMEOUT=240\n', '\nRUN_TIMEOUT=600\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: let every attempt outlast the job" test_kyverno_test \
  test_every_attempt_fits_inside_the_jobs_timeout
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('\nKILL_TIMEOUT=10\n', '\nKILL_TIMEOUT=200\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: let the kill grace outlast the job" test_kyverno_test \
  test_every_attempt_fits_inside_the_jobs_timeout
res $F

# A test naming one object under two operations: an Excluded row on the one the
# policy stopped matching passes beside the row that evaluated the other.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('if [ -n "$shared" ]; then\n', "if false; then\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "operations: let a test name one object under two" test_kyverno_test \
  test_one_object_under_two_operations_fails_before_anything_runs \
  test_a_row_naming_no_operation_is_a_create \
  test_a_row_naming_its_object_alone_is_read_too
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('add(row.get("operation") or "CREATE")', 'add(row.get("operation") or "")', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "operations: read a row naming none as an operation of its own" test_kyverno_test \
  test_a_row_naming_no_operation_is_a_create \
  test_each_object_under_one_operation_passes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('names = row.get("resources") or [row.get("resource")]',
              'names = row.get("resources") or []', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "operations: skip a row naming its object in the singular" test_kyverno_test \
  test_a_row_naming_its_object_alone_is_read_too
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('key = (str(path), row.get("policy") or "", row.get("kind") or "", name)',
              'key = (row.get("policy") or "", name)', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "operations: take another kind or test file's object for the same one" test_kyverno_test \
  test_each_object_under_one_operation_passes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('key = (str(path), row.get("policy") or "", row.get("kind") or "", name)',
              'key = (str(path), row.get("kind") or "", name)', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "operations: take another policy's row on an object for the same one" test_kyverno_test \
  test_each_object_under_one_operation_passes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("  echo \"one object under two operations is unknown. No policy was tested.\"\n  exit 2\n",
              "  echo \"one object under two operations is unknown. No policy was tested.\"\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "operations: run the suite over test files the scan could not read" test_kyverno_test \
  test_a_test_file_it_cannot_read_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("if ! python3 -c 'import yaml' >/dev/null 2>&1; then\n", "if false; then\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "operations: report a missing PyYAML as an unreadable test file" test_kyverno_test \
  test_no_yaml_cannot_run_and_tests_nothing
res $F

# Neither gate words a transport failure or a refusal message of its own: a
# phrase only one of them knew would be an outage one gate reports as a run
# that could not verify and the other as a verdict on a signature.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('VERDICTS="$ROOT/scripts/verdicts.py"\n',
              'VERDICTS="$ROOT/scripts/verdicts.py"\n'
              "own_failures() { grep -oiE '.{0,60}(no such host|i/o timeout).*'; }\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pattern: classify with phrases of its own beside verdicts.py" test_digest_rewrite \
  test_no_gate_words_a_transport_failure_of_its_own
res $F

# What the digest-rewrite gate does with each answer.
F=scripts/check-digest-rewrite.sh

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('VERDICTS="$ROOT/scripts/verdicts.py"\n',
              'VERDICTS="$ROOT/scripts/verdicts.py"\n'
              "own_failures() { grep -iE 'no such host|i/o timeout|connection refused|toomanyrequests'; }\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "pattern: classify with a list of its own beside verdicts.py" test_digest_rewrite \
  test_no_gate_words_a_transport_failure_of_its_own
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('VERDICTS="$ROOT/scripts/verdicts.py"\n',
              'VERDICTS="$ROOT/scripts/verdicts.py"\n'
              'IDENTITY_MESSAGE="image is not signed by a nanohype release workflow"\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "identity: decide on a copy of the policy's message" test_digest_rewrite \
  test_no_gate_decides_on_a_message_of_its_own
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('VERDICTS="$ROOT/scripts/verdicts.py"\n', 'VERDICTS="$ROOT/scripts/verdicts-own.py"\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "verdicts: decide through a module of its own" test_digest_rewrite \
  test_both_gates_ask_verdicts
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    3) fail=1 ;;\n", "    3) ;;\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "act: read a finding as a pass" test_digest_rewrite \
  test_admitted_under_deny_fails \
  test_a_tag_left_unpinned_fails \
  test_a_signed_pod_the_verifier_refused_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    2) exit 2 ;;\n", "    2) ;;\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "act: carry on past a refusal of unknown cause" test_digest_rewrite \
  test_refused_for_a_transport_failure_cannot_run \
  test_a_registry_429_refusal_cannot_run \
  test_a_signed_pod_refused_with_no_verifier_line_cannot_decide
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    *) cannot_run "scripts/verdicts.py exited $1 answering $2, so no verdict was reached." ;;\n',
              '    *) ;;\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "act: read a verdict verdicts.py could not reach as a pass" test_digest_rewrite \
  test_a_pin_verdicts_py_could_not_decide_is_no_verdict
res $F

# A refusal's cause is read from the refusal first. Only when the refusal
# names none is the verifier's log read, so a request kubectl got no answer for
# is never followed by a read of a log no admission wrote to.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  if [ "$rc" -eq 4 ]; then\n', '  if false; then\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refusal: decide without the verifier's log" test_digest_rewrite \
  test_denied_for_its_identity_under_deny_passes \
  test_a_signed_pod_the_verifier_refused_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  python3 "$VERDICTS" "${args[@]}"\n  rc=$?\n',
              '  read_verifier_log\n  python3 "$VERDICTS" "${args[@]}" --log="$WORK/log"\n  rc=$?\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refusal: read the log for a request no admission answered" test_digest_rewrite \
  test_a_request_kubectl_got_no_answer_for_is_not_the_registry
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    decide release-signed --what="the signed pod" ', '    fail=1; : --what="the signed pod" ', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refusal: fail the signed pod past the rule" test_digest_rewrite \
  test_a_signed_pod_refused_with_no_verifier_line_cannot_decide
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    decide release-signed --what="the signed ephemeral container" ',
              '    fail=1; : --what="the signed ephemeral container" ', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refusal: fail the signed ephemeral container past the rule" test_digest_rewrite \
  test_a_signed_ephemeral_container_refused_with_no_verifier_line_cannot_decide
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    decide release-signed --what="the Deployment" ', '    fail=1; : --what="the Deployment" ', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refusal: fail the Deployment past the rule" test_digest_rewrite \
  test_a_deployment_refused_with_no_verifier_line_cannot_decide
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    decide release-signed --what="the Deployment\'s pod" ',
              '    fail=1; : --what="the Deployment\'s pod" ', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "refusal: fail the Deployment's pod past the rule" test_digest_rewrite \
  test_a_deployments_pod_refused_with_no_verifier_line_cannot_decide
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(' -l "$VERIFIER_PODS" --tail=-1 \\\n', ' -l "$VERIFIER_PODS" \\\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "log: read ten lines a replica" test_digest_rewrite \
  test_the_log_is_read_whole_from_every_admission_controller_replica
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(' >"$WORK/log" 2>"$WORK/log.err"; then\n', ' >"$WORK/log" 2>"$WORK/log.err" || true; then\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "log: decide over a log that could not be read" test_digest_rewrite \
  test_a_log_that_cannot_be_read_decides_no_refusal \
  test_a_log_read_that_times_out_decides_no_refusal
res $F

# Each request is marked before it is sent, and the log is read from before
# the mark, so the window holds the line the verifier logged as it refused.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  mark_sent\n  if ! admitted="$(kube create', '  if ! admitted="$(kube create', 1)
m = m.replace('    decide release-signed --what="the signed pod" ', '    mark_sent\n    decide release-signed --what="the signed pod" ', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "window: mark the signed pod after its create" test_digest_rewrite \
  test_the_signed_pods_window_opens_before_its_create
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  mark_sent\n  if ephemeral="$(kube patch', '  if ephemeral="$(kube patch', 1)
m = m.replace('    decide release-signed --what="the signed ephemeral container"',
              '    mark_sent\n    decide release-signed --what="the signed ephemeral container"', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "window: mark the signed ephemeral container after its patch" test_digest_rewrite \
  test_the_signed_ephemeral_containers_window_opens_before_its_patch
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  local outcome=refused\n  mark_sent\n', '  local outcome=refused\n', 1)
m = m.replace('  decide foreign-identity --what="the branch-signed ephemeral container"',
              '  mark_sent\n  decide foreign-identity --what="the branch-signed ephemeral container"', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "window: mark the branch-signed ephemeral container after its patch" test_digest_rewrite \
  test_the_branch_signed_ephemeral_containers_window_opens_before_its_patch
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  mark_sent\n  if ! stored="$(kube create', '  if ! stored="$(kube create', 1)
m = m.replace('    decide release-signed --what="the Deployment" ', '    mark_sent\n    decide release-signed --what="the Deployment" ', 1)
m = m.replace('  if [ "$stored" = "$TAGGED" ]; then\n', '  mark_sent\n  if [ "$stored" = "$TAGGED" ]; then\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "window: mark the Deployment after its create" test_digest_rewrite \
  test_the_deployments_window_opens_before_its_create \
  test_the_deployments_pods_window_opens_before_the_deployment_was_created
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  mark_sent\n  if kube create -f "$SUITE/branch-signed.yaml"', '  if kube create -f "$SUITE/branch-signed.yaml"', 1)
m = m.replace('    decide foreign-identity --what="the branch-signed image" --outcome=refused',
              '    mark_sent\n    decide foreign-identity --what="the branch-signed image" --outcome=refused', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "window: mark the branch-signed pod after its create" test_digest_rewrite \
  test_the_branch_signed_pods_window_opens_before_its_create
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('\nLOG_SLACK=5\n', '\nLOG_SLACK=0\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "window: open it at the second the request was marked" test_digest_rewrite \
  test_the_signed_pods_window_opens_before_its_create \
  test_the_signed_ephemeral_containers_window_opens_before_its_patch \
  test_the_branch_signed_ephemeral_containers_window_opens_before_its_patch \
  test_the_deployments_window_opens_before_its_create \
  test_the_deployments_pods_window_opens_before_the_deployment_was_created \
  test_the_branch_signed_pods_window_opens_before_its_create
res $F

# Every step is bounded on its own under the job's timeout, so a step that
# stops answering ends on the gate's diagnostic.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  kubectl --request-timeout="${REQUEST_TIMEOUT}s" "$@"\n', '  kubectl "$@"\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: send each request with no timeout" test_digest_rewrite \
  test_the_log_is_read_whole_from_every_admission_controller_replica \
  test_every_kubectl_call_goes_through_a_bounded_wrapper
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  if kube logs -n ', '  if kubectl logs -n ', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: read the verifier's log past the wrapper" test_digest_rewrite \
  test_the_log_is_read_whole_from_every_admission_controller_replica \
  test_every_kubectl_call_goes_through_a_bounded_wrapper
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('\nHELM_TIMEOUT=600\n', '\nHELM_TIMEOUT=3600\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: let a step outlast the job" test_digest_rewrite \
  test_each_steps_bound_is_under_the_jobs_timeout
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('--wait "${READY_TIMEOUT}s"', '--wait 180s', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: bound a step by a literal" test_digest_rewrite \
  test_each_steps_bound_is_under_the_jobs_timeout
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('deadline=$(( $(date +%s) + CREATE_TIMEOUT ))', 'deadline=$(( $(date +%s) + 2 * CREATE_TIMEOUT ))', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: wait for the Deployment's pod past its bound" test_digest_rewrite \
  test_a_deployments_pod_is_waited_for_until_the_bound_and_no_longer
res $F

# A step GNU timeout ended says so, since the step itself wrote nothing that
# does, and the kill after the grace stops one that ignores TERM.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  python3 "$VERDICTS" bound --command="$1" --status="$rc" --seconds="$seconds" >&2\n', '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: leave a step the bound ended unnamed" test_digest_rewrite \
  test_a_wait_the_bound_ended_says_so \
  test_a_cluster_the_bound_ended_says_so \
  test_an_install_the_bound_killed_says_so
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  "$TIMEOUT_CMD" -k "$KILL_TIMEOUT" "$seconds" "$@"\n', '  "$TIMEOUT_CMD" "$seconds" "$@"\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: never kill a step that ignores the bound" test_digest_rewrite \
  test_kind_creates_the_cluster_under_its_bound \
  test_helm_installs_kyverno_under_its_bound \
  test_each_wait_runs_under_gnu_timeout_above_its_own
res $F

# kind's --wait and helm's --timeout bound their own waits and not the node
# image pull or the chart fetch before them, so each runs under GNU timeout.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  bounded "$KIND_TIMEOUT" kind create cluster ', '  kind create cluster ', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: create the cluster unbounded" test_digest_rewrite \
  test_kind_creates_the_cluster_under_its_bound \
  test_a_cluster_the_bound_ended_says_so
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  bounded "$HELM_TIMEOUT" helm install ', '  helm install ', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bound: install Kyverno unbounded" test_digest_rewrite \
  test_helm_installs_kyverno_under_its_bound \
  test_an_install_the_bound_killed_says_so
res $F

# A wait runs to its own --timeout. --request-timeout ends every connection the
# wait opens, its watch included, so a wait runs without it, under GNU timeout
# REQUEST_TIMEOUT above its own bound.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  bounded "$(( seconds + REQUEST_TIMEOUT ))" kubectl "$@" ', '  bounded "$(( seconds + REQUEST_TIMEOUT ))" kubectl --request-timeout="${REQUEST_TIMEOUT}s" "$@" ', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "wait: send every wait under the request bound" test_digest_rewrite \
  test_no_wait_is_given_a_request_timeout_below_its_own \
  test_every_kubectl_call_goes_through_a_bounded_wrapper
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  kube_wait "$DELETE_TIMEOUT" delete "$@" --wait=true ', '  kube delete "$@" --wait=true --timeout="${DELETE_TIMEOUT}s" ', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "wait: delete under the request bound" test_digest_rewrite \
  test_no_wait_is_given_a_request_timeout_below_its_own \
  test_every_wait_goes_through_the_wait_wrapper
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  if ! kube_wait "$READY_TIMEOUT" wait --for=', '  if ! kube wait --timeout="${READY_TIMEOUT}s" --for=', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "wait: wait for the policy under the request bound" test_digest_rewrite \
  test_no_wait_is_given_a_request_timeout_below_its_own \
  test_every_wait_goes_through_the_wait_wrapper
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  kube_wait "$DELETE_TIMEOUT" wait --for=delete ', '  kube wait --timeout="${DELETE_TIMEOUT}s" --for=delete ', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "wait: wait out an earlier overlay's pods under the request bound" test_digest_rewrite \
  test_no_wait_is_given_a_request_timeout_below_its_own \
  test_every_wait_goes_through_the_wait_wrapper
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  bounded "$(( seconds + REQUEST_TIMEOUT ))" kubectl ', '  bounded "$seconds" kubectl ', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "wait: end a wait from outside at its own bound" test_digest_rewrite \
  test_each_wait_runs_under_gnu_timeout_above_its_own \
  test_a_wait_the_bound_ended_says_so
res $F

# An object still present after the delete's bound ends the run: the next
# overlay would meet it.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  delete_within "its policy" -f "$rendered"\n', '  kube delete -f "$rendered" >/dev/null 2>&1\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "delete: retire a policy without waiting for it to go" test_digest_rewrite \
  test_a_policy_not_deleted_in_time_cannot_run \
  test_a_policy_is_deleted_and_waited_for
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    || cannot_run "$rel: $what was not deleted within', '    || true "$rel: $what was not deleted within', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "delete: carry on past an object still present" test_digest_rewrite \
  test_a_policy_not_deleted_in_time_cannot_run \
  test_an_admitted_signed_pod_not_deleted_in_time_cannot_run
res $F

# The stored template is a verdict of its own, and the run's outcome is the
# status the script exits with.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  verdict stored --tagged="$TAGGED" --image="$stored"\n', '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "stored: leave the Deployment's template unread" test_digest_rewrite \
  test_a_template_stored_as_written_passes \
  test_a_template_admission_rewrote_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('[ "$fail" -eq 0 ] || exit 1\n', '[ "$fail" -eq 0 ] || exit 0\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "outcome: exit 0 over a finding" test_digest_rewrite_run \
  test_a_finding_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('verdict outcome --policy="$POLICY" --checked="$checked" --failed="$fail"\n', '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "outcome: end a run without its verdict" test_digest_rewrite_run \
  test_every_overlay_holding_passes \
  test_a_finding_fails_the_run
res $F

# The tree is read before any cluster exists, and a shape the run cannot use
# refuses there.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("if grep -q '@sha256:' <<<\"$TAGGED\"; then\n", "if false; then\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "tree: admit a fixture pinned by digest already" test_digest_rewrite_run \
  test_a_signed_fixture_pinned_by_digest_refuses
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  command -v "$tool" >/dev/null 2>&1 \\\n    || cannot_run',
              '  command -v "$tool" >/dev/null 2>&1 \\\n    || true', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "tree: carry on with a cluster tool missing" test_digest_rewrite_run \
  test_a_missing_tool_refuses
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('  *) cannot_run "KIND_NODE_IMAGE is', '  *) : "KIND_NODE_IMAGE is', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "tree: bring a cluster up on an unpinned node image" test_digest_rewrite_run \
  test_a_node_image_not_pinned_by_digest_refuses \
  test_the_node_image_the_environment_names_is_held_to_the_same_pin
res $F

# Once the cluster exists, an overlay that does not render, and a policy
# Kyverno never reports ready, each leave nothing to admit through.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    || cannot_run "$rel does not render', '    || : "$rel does not render', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cluster: admit through an overlay that did not render" test_digest_rewrite_run \
  test_an_overlay_that_does_not_render_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    cannot_run "$rel: Kyverno never reported', '    : "$rel: Kyverno never reported', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "policy: admit before Kyverno reports the policy ready" test_digest_rewrite \
  test_a_policy_never_reported_ready_cannot_run
res $F

# Kyverno's values name a PriorityClass the catalog installs before it. Without
# the class the API server refuses every Kyverno pod, so the classes are read
# from the element that installs them, at the overlay the values are read for,
# applied first, and a refusal of them ends the run.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("create_cluster\ninstall_priority_classes\ninstall_kyverno\n",
              "create_cluster\ninstall_kyverno\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "priority classes: install Kyverno without them" test_digest_rewrite_run \
  test_every_overlay_holding_passes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    || cannot_run "the API server refused the PriorityClasses',
              '    || : "the API server refused the PriorityClasses', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "priority classes: install Kyverno past a refusal of them" test_digest_rewrite \
  test_priority_classes_the_api_server_refused_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('PRIORITY_CLASSES="$ROOT/$PRIORITY_PATH/overlays/production"',
              'PRIORITY_CLASSES="$ROOT/$PRIORITY_PATH/overlays/development"', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "priority classes: apply another environment's overlay" test_digest_rewrite_run \
  test_every_overlay_holding_passes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('if n.get("appName") == "priority-classes" and n.get("path"):',
              'if n.get("path"):', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "priority classes: take the first element's path" test_digest_rewrite_run \
  test_every_overlay_holding_passes \
  test_an_appset_with_no_priority_classes_element_refuses
res $F

# The configuration gates, each reverted at the decision its verdict rests on.
F=scripts/check-ai-config.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            if allowed and mid not in allowed:\n", "            if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ai-config: route to a model the allowlist omits" test_ai_config \
  test_a_route_outside_the_allowlist_is_denied_by_iam
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            if not mid.startswith(GEO_PREFIX):\n", "            if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "ai-config: accept another region's inference profile" test_ai_config \
  test_a_global_profile_is_refused_for_its_prefix \
  test_another_regions_profile_is_refused_for_its_prefix
res $F

F=scripts/check-alert-coverage.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(r'==\s*bool\s+0")', r'==\s*(?:bool\s+)?0")', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert-coverage: count a bare == 0 as a cover" test_alert_coverage \
  test_covered_without_the_bool_modifier_never_fires
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    return sorted(path for root in dashboard_roots.roots() for path in root.alerting.glob("*.yaml"))\n',
    '    return sorted(dashboard_roots.roots()[0].alerting.glob("*.yaml"))\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert-coverage: read the first dashboards root alone" test_alert_coverage \
  test_every_root_is_read \
  test_the_files_are_every_roots_in_path_order
res $F

# The roots the alert gates read and where each lands: which way "reaches every
# cluster another root does" runs, the in-tree filter, the refusals a placement
# guess would otherwise hide behind, and each reading of a selector's
# matchExpressions, which place the root that leaves out the hub.
F=scripts/dashboard_roots.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    "            theirs.get(key, Values()).within(values) for key, values in self.allowed().items()\n",
    "            values.within(theirs.get(key, Values())) for key, values in self.allowed().items()\n",
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: read reaching every cluster the wrong way round" test_dashboard_roots \
  test_a_narrower_root_does_not_reach_wherever_a_wider_one_lands \
  test_base_lands_everywhere_the_others_do
res $F

# kustomize writes a matcher's = unquoted, and loading the module is what lets
# every gate that reads a root's render past it.

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    "tag:yaml.org,2002:value",\n', '    "tag:yaml.org,2002:unused",\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: leave a plain = to PyYAML" test_dashboard_roots \
  test_a_plain_equals_is_a_string
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if "path" not in src or dms.URL_ANNOTATION not in str(src.get("repoURL", "")):\n',
    '        if "path" not in src:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: take another repository's path for a root here" test_dashboard_roots \
  test_a_source_in_another_repository_is_no_root_here
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if len(placed[path]) > 1:\n", "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: place a root two generators place differently" test_dashboard_roots \
  test_a_root_two_generators_place_differently_is_refused \
  test_a_root_two_generators_place_apart_by_an_expression_alone_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if "{{" in path or not (ROOT / path).is_dir():\n',
    '        if "{{" in path:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: read a root that is not a directory" test_dashboard_roots \
  test_a_root_that_is_not_a_directory_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if kustomization.parent not in delivered:\n", "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: read past a root in the tree no generator delivers" test_dashboard_roots \
  test_a_root_in_the_tree_no_generator_delivers_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '                    Root(ROOT / expanded, dict(gen.labels), expressions)\n',
    '                    Root(ROOT / expanded, dict(gen.labels))\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: place a root by its matchLabels alone" test_dashboard_roots \
  test_a_generators_match_expressions_place_its_root \
  test_base_lands_everywhere_the_others_do \
  test_the_spoke_roots_land_on_every_full_tier_cluster_but_the_hub \
  test_the_velero_root_leaves_out_development_as_well
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '            "NotIn": Values(listed),\n',
    '            "NotIn": Values(listed, absent=False),\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: read NotIn as leaving out a cluster without the label" test_dashboard_roots \
  test_every_requirement_a_selector_can_make
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '            return Values(self.listed | other.listed, True, absent)\n',
    '            return Values(self.listed & other.listed, True, absent)\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: leave out only what two exclusions both name" test_dashboard_roots \
  test_every_requirement_a_selector_can_make \
  test_the_spoke_roots_land_on_every_full_tier_cluster_but_the_hub
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '            return other.excluded and other.listed <= self.listed\n',
    '            return other.excluded\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: hold one exclusion within any other" test_dashboard_roots \
  test_every_requirement_a_selector_can_make \
  test_base_lands_everywhere_the_others_do
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '            return not self.listed & other.listed\n',
    '            return True\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: hold a listing within an exclusion of its values" test_dashboard_roots \
  test_every_requirement_a_selector_can_make
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if other.empty:\n',
    '        if False:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: read a selector no cluster meets as landing somewhere" test_dashboard_roots \
  test_every_requirement_a_selector_can_make
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '            and operator in OPERATORS\n',
    '            and isinstance(operator, str)\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: read an operator Kubernetes does not" test_dashboard_roots \
  test_an_expression_kubernetes_would_not_read_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '            and bool(values) == (operator in LISTING)\n',
    '            and True\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: read In without values, or Exists with them" test_dashboard_roots \
  test_an_expression_kubernetes_would_not_read_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        expressions = set(self.expressions) | set(other.expressions)\n',
    '        expressions = set(self.expressions)\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: meet two selectors as the first alone" test_dashboard_roots \
  test_two_selectors_meet_where_both_select
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '            if labels.get(key, value) == value:\n',
    '            if True:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: meet a label two selectors require apart as the second's" test_dashboard_roots \
  test_a_label_two_selectors_require_apart_meets_on_no_cluster
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '            "In": "NotIn",\n',
    '            "In": "DoesNotExist",\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: negate In as Exists" test_dashboard_roots \
  test_a_requirement_negated_holds_wherever_it_does_not \
  test_selectors_covering_another_between_them
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        return any(values.empty for values in self.allowed().values())\n',
    '        return all(values.empty for values in self.allowed().values())\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: call a selector some cluster meets empty" test_dashboard_roots \
  test_a_selector_no_cluster_meets_is_empty
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '            self.meet(Selector({}, (broken.negated(),))).covered_by(rest)\n',
    '            self.meet(Selector({}, (broken.negated(),))).empty\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: cover a selector by the first of the others alone" test_dashboard_roots \
  test_selectors_covering_another_between_them
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        return all(\n            self.meet(Selector({}, (broken.negated(),))).covered_by(rest)\n',
    '        return any(\n            self.meet(Selector({}, (broken.negated(),))).covered_by(rest)\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: cover a selector the others leave part of" test_dashboard_roots \
  test_selectors_covering_another_between_them
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '            for broken in (*required, *first.expressions)\n',
    '            for broken in first.expressions\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: cover a selector without the others' matchLabels" test_dashboard_roots \
  test_selectors_covering_another_between_them
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '            for broken in (*required, *first.expressions)\n',
    '            for broken in required\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "dashboard roots: cover a selector without the others' matchExpressions" test_dashboard_roots \
  test_selectors_covering_another_between_them
res $F

# Where each board and rule group lands against where the systems it reads run:
# the two directions the root is held to the systems, the Applications and the
# records it places them by, what it holds a root to whatever it renders, and the
# refusals that keep a run over nothing from passing.
F=scripts/check-dashboard-placement.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if not held.root.selector.covered_by([p.selector for p in placed]):\n',
    '        if False:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: pass a board reaching clusters its system does not run on" test_dashboard_placement \
  test_a_board_reaching_a_cluster_its_system_does_not_run_on
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if not held.root.selector.covered_by([p.selector for p in placed]):\n',
    '        if not all(held.root.selector.reaches_wherever(p.selector) for p in placed):\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: hold the root within its system, not the system around the root" test_dashboard_placement \
  test_a_board_landing_where_its_systems_run_is_clean
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if not held.root.selector.covered_by([p.selector for p in placed]):\n',
    '        if not all(p.selector.reaches_wherever(held.root.selector) for p in placed):\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: hold a system placed twice to every place it runs" test_dashboard_placement \
  test_a_system_two_generators_place_holds_where_one_of_them_reaches \
  test_a_system_placed_twice_is_held_to_both_places_together
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if not held.root.selector.covered_by([p.selector for p in placed]):\n',
    '        if not any(p.selector.reaches_wherever(held.root.selector) for p in placed):\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: ask one place a system runs to hold the whole root" test_dashboard_placement \
  test_a_system_placed_twice_is_held_to_both_places_together \
  test_a_clean_tree_names_every_root_and_record
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if not held.root.selector.reaches_wherever(together):\n',
    '        if False:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: pass a cluster running the systems without the root" test_dashboard_placement \
  test_a_cluster_running_its_systems_without_the_board \
  test_a_rule_group_off_the_clusters_running_its_system_is_named_a_rule
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    for combination in itertools.product(*found.values()):\n',
    '    for combination in list(itertools.product(*found.values()))[:1]:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: hold a root to the first place its systems run" test_dashboard_placement \
  test_a_board_missing_from_the_second_place_its_system_runs
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        together = base.selector\n',
    '        together = dashboard_roots.Selector()\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: ask a root to reach the clusters no board can land on" test_dashboard_placement \
  test_a_board_landing_where_its_systems_run_is_clean
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if not placed:\n',
    '        if False:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: pass a system nothing places" test_dashboard_placement \
  test_a_system_nothing_places
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    if system in EXTERNAL:\n',
    '    if False:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: leave out what something outside the catalog runs" test_dashboard_placement \
  test_a_system_installed_elsewhere_is_placed_by_its_record \
  test_a_system_installed_here_and_elsewhere_is_placed_by_both
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    placed = list(apps.get(system, []))\n',
    '    placed: list[Placed] = [] if system in EXTERNAL else list(apps.get(system, []))\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: place a system by its record alone" test_dashboard_placement \
  test_a_system_installed_here_and_elsewhere_is_placed_by_both
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    placed = list(apps.get(system, []))\n',
    '    placed = apps.get(system, [])\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: add a record's place to the Application's own" test_dashboard_placement \
  test_a_system_installed_here_and_elsewhere_is_placed_by_both
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if held.key in UNINSTALLED:\n            return []\n',
    '        if True:\n            return []\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: pass a board that names no system" test_dashboard_placement \
  test_an_object_naming_no_system
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if held.key in UNINSTALLED:\n            return []\n',
    '        if False:\n            return []\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: fail an object recorded as reading nothing installed" test_dashboard_placement \
  test_an_object_recorded_as_reading_nothing_installed
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    if held.key in UNINSTALLED:\n        return [\n',
    '    if False:\n        return [\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: keep the record of an object that now names its systems" test_dashboard_placement \
  test_an_object_recorded_as_reading_nothing_installed
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        for key in sorted(set(UNINSTALLED) - keys)\n',
    '        for key in sorted(set(UNINSTALLED) & set())\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: keep the record of a board no root renders" test_dashboard_placement \
  test_a_board_no_root_renders
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if system not in read:\n',
    '        if False:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: keep a record of a system nothing names" test_dashboard_placement \
  test_a_system_recorded_and_named_by_nothing \
  test_each_kind_of_finding_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        elif external.selector.covered_by([p.selector for p in made]):\n',
    '        elif False:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: pass a record of a system an Application runs there already" test_dashboard_placement \
  test_a_system_an_application_runs_there_already
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        elif external.selector.covered_by([p.selector for p in made]):\n',
    '        elif made:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: call a record redundant where an Application runs it anywhere" test_dashboard_placement \
  test_records_in_use_are_not_stale \
  test_a_clean_tree_names_every_root_and_record
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if not base.reaches_wherever(root)\n',
    '        if False\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: pass a root landing past the full tier" test_dashboard_placement \
  test_a_root_landing_past_base \
  test_each_kind_of_finding_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        for key in sorted(ours & theirs)\n',
    '        for key in sorted(set(ours) & set())\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: pass one object two roots deliver to one cluster" test_dashboard_placement \
  test_an_object_two_roots_deliver_to_one_cluster \
  test_each_kind_of_finding_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if not one.selector.meet(other.selector).empty\n',
    '        if True\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: fail one object in two roots that share no cluster" test_dashboard_placement \
  test_one_object_in_two_roots_that_share_no_cluster
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '                    tuple(sorted({dashboard_roots.requirement(e, path) for e in gen.expressions})),\n',
    '                    (),\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: place an Application by its matchLabels alone" test_dashboard_placement \
  test_each_element_is_placed_by_the_generator_it_sits_in
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '                fields = [ra.template_fields(gen, el) for el in gen.elements] or [{}]\n',
    '                fields = [ra.template_fields(gen, el) for el in gen.elements]\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: make no Application of a generator with no list" test_dashboard_placement \
  test_a_generator_with_no_list_makes_one_application
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '                fields = [ra.template_fields(gen, el) for el in gen.elements] or [{}]\n',
    '                fields = [dict(el) for el in gen.elements] or [{}]\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: name an Application by a field the cluster sets" test_dashboard_placement \
  test_a_name_the_cluster_sets_is_not_read_from_the_element
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '                    name = ra.application_name(path.name, template.get("name"), each)\n',
    '                    name = path.stem\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: name an Application by its ApplicationSet's file" test_dashboard_placement \
  test_each_element_is_placed_by_the_generator_it_sits_in
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '                    out.setdefault(name, []).append(Placed(path.name, selector))\n',
    '                    out[name] = [Placed(path.name, selector)]\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: keep one generator's placement of an Application two make" test_dashboard_placement \
  test_an_application_two_applicationsets_make_is_placed_by_both
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    return [d for d in yaml.safe_load_all(proc.stdout) if isinstance(d, dict)]\n',
    '    return [d for d in yaml.safe_load_all(proc.stdout) if isinstance(d, dict) and d.get("kind") in HELD]\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: read a root's boards and rule groups alone" test_dashboard_placement \
  test_every_object_the_root_builds_is_read
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if d.get("kind") in HELD\n',
    '        if d.get("kind")\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: hold every kind a root renders to a system" test_dashboard_placement \
  test_a_clean_tree_names_every_root_and_record \
  test_roots_rendering_nothing_held_stop_the_gate
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    return tuple(part.strip() for part in str(annotations[ANNOTATION]).split(","))\n',
    '    return (str(annotations[ANNOTATION]),)\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: read the annotation as one system" test_dashboard_placement \
  test_the_annotation_names_each_system_once_split_on_commas
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    if not objects:\n',
    '    if False:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: pass a run that held nothing" test_dashboard_placement \
  test_roots_rendering_nothing_held_stop_the_gate
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    if base is None:\n',
    '    if False:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: run without the root marking the full tier" test_dashboard_placement \
  test_no_base_root_stops_the_gate
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    if failures:\n',
    '    if False:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: pass a run with findings" test_dashboard_placement \
  test_each_kind_of_finding_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    failures = beyond(roots, base) + claimed_twice(delivered)\n',
    '    failures = claimed_twice(delivered)\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: run without holding a root to the full tier" test_dashboard_placement \
  test_each_kind_of_finding_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    failures = beyond(roots, base) + claimed_twice(delivered)\n',
    '    failures = beyond(roots, base)\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: run without holding an object to one root" test_dashboard_placement \
  test_each_kind_of_finding_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    failures += [p for held in objects for p in problems(held, base, apps)] + stale(objects, apps)\n',
    '    failures += stale(objects, apps)\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: run without holding an object to its systems" test_dashboard_placement \
  test_each_kind_of_finding_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    failures += [p for held in objects for p in problems(held, base, apps)] + stale(objects, apps)\n',
    '    failures += [p for held in objects for p in problems(held, base, apps)]\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "placement: run without holding the records to their use" test_dashboard_placement \
  test_each_kind_of_finding_fails_the_run
res $F

# The routing gate across roots: a rule group is matched against the tree on its
# own cluster, and a route against the contact points there.
F=scripts/check-alert-severity-routes.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if not policy_root.reaches_wherever(group_root):\n", "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert routes: pass rules where the routing tree does not land" test_alert_severity_routes \
  test_rules_where_the_tree_does_not_land_are_reported
res $F

# The matchers themselves: Grafana applies a tree whole or refuses it whole, so
# one it cannot read leaves every alert with the workspace default.

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if "matchers" in node:\n', '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert routes: pass a tree written with matchers" test_alert_severity_routes \
  test_a_route_written_with_matchers_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if "matchers" in node:\n', '        if "matchers" in node and "object_matchers" not in node:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert routes: pass matchers beside object_matchers" test_alert_severity_routes \
  test_matchers_beside_object_matchers_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if not is_matcher(entry):\n', '            if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert routes: pass a matcher Grafana does not read" test_alert_severity_routes \
  test_a_matcher_grafana_does_not_read_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        and entry[1] in OPERATORS\n', '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert routes: take any operator a matcher carries" test_alert_severity_routes \
  test_a_matcher_grafana_does_not_read_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    for node in routes_of(tree):\n', '    for node in [tree, *(tree.get("routes") or [])]:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert routes: look for refused matchers on the first level only" test_alert_severity_routes \
  test_a_matcher_refused_below_the_first_level_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    'for label, _, _ in node.get("object_matchers") or []}',
    'for label, operator, _ in node.get("object_matchers") or [] if operator[0] != "!"}',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert routes: pass a route that negates a label" test_alert_severity_routes \
  test_a_negated_matcher_decides_and_vouches_for_nothing
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if operator == EQUAL\n', '        if operator in (EQUAL, REGEX)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert routes: let a pattern vouch for a value" test_alert_severity_routes \
  test_a_regex_matcher_routes_its_key_but_vouches_for_no_value
res $F

# Where the rules, the tree and the contact points land.

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    "        if not policy_root.reaches_wherever(group_root):\n",
    "        if not group_root.reaches_wherever(policy_root):\n",
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert routes: hold the tree to the rules' reach the wrong way round" test_alert_severity_routes \
  test_rules_where_the_tree_lands_pass \
  test_rules_where_the_tree_does_not_land_are_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if not point_root.reaches_wherever(policy_root):\n", "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert routes: pass a contact point where the tree reaches further" test_alert_severity_routes \
  test_a_contact_point_where_the_tree_does_not_reach_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    for delivering in every:\n',
    '    for delivering in roots:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert routes: read only the roots with an alerting directory" test_alert_severity_routes \
  test_a_rule_group_in_a_root_with_no_alerting_directory_is_reported
res $F

# The burn-rate gate across roots: a rule's objective is a panel delivered
# wherever the rule's own root lands, wider roots included.
F=scripts/check-burn-rate-budgets.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if root.reaches_wherever(rule_root):\n", "        if True:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "burn rate: measure a rule against a panel it does not reach" test_burn_rate_budgets \
  test_a_panel_in_a_narrower_root_is_not_the_objective
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if root.reaches_wherever(rule_root):\n", "        if root == rule_root:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "burn rate: read a rule's objective from its own root alone" test_burn_rate_budgets \
  test_rules_in_a_narrower_root_burn_against_the_wider_roots_panels
res $F

# Which divisors floor a rate, by an event rate in a floor's first argument or by a
# filter above zero, at any depth of the divisor and nowhere past it, in every rule
# and on every board in the tree, and the refusal that keeps a run over nothing from
# passing.
F=scripts/check-rate-denominators.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '            if any(calls(floored, k, EVENTS) for k in range(len(floored))):\n',
    '            if True:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: call any floor a rate floor" test_rate_denominators \
  test_a_floor_under_anything_else_is_not_a_rate_denominator
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    'EVENTS = ("rate", "irate", "increase")\n',
    'EVENTS = ("rate",)\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: call rate alone an event rate" test_rate_denominators \
  test_every_function_that_counts_events_over_a_window_is_a_rate
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    'FLOORS = ("clamp_min", "clamp")\n',
    'FLOORS = ("clamp_min",)\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: look for clamp_min alone" test_rate_denominators \
  test_a_floor_anywhere_in_the_divisor_is_a_floor
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    'toks[i].text.lower() in MATCHING:\n',
    'toks[i].text.lower() in ():\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: stop at the vector matching after the division" test_rate_denominators \
  test_vector_matching_in_either_case_is_looked_past
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    'toks[i].text.lower() in MATCHING:\n',
    'toks[i].text in MATCHING:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: read vector matching in lower case alone" test_rate_denominators \
  test_vector_matching_in_either_case_is_looked_past
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    while i < len(toks) and toks[i].text in ("+", "-"):\n',
    '    while False:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: stop at the sign before the divisor" test_rate_denominators \
  test_a_floor_anywhere_in_the_divisor_is_a_floor
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    for span in divisors(toks):\n        for j in span:\n',
    '    for span in divisors(toks):\n        for j in span[:1]:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: look for a floor at the divisor's start alone" test_rate_denominators \
  test_a_floor_anywhere_in_the_divisor_is_a_floor
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if (kind, text) in ENDS:\n',
    '        if False:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: read past the end of the divisor" test_rate_denominators \
  test_a_floor_past_the_divisor_is_not_in_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        kind, text = toks[i].kind, toks[i].text.lower()\n',
    '        kind, text = toks[i].kind, toks[i].text\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: read a set operator in lower case alone" test_rate_denominators \
  test_a_floor_past_the_divisor_is_not_in_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '                found[j] = expr[',
    '                found[j, span.start] = expr[',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: count a floor inside two divisors twice" test_rate_denominators \
  test_a_floor_inside_two_divisors_is_one_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '            return call[:k]\n',
    '            return call\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: read the floor's every argument as the first" test_rate_denominators \
  test_a_floor_whose_value_is_read_from_a_rate_floors_no_rate
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    r"""(?P<string>"(?:[^"\\\\]|\\\\.)*"|\'(?:[^\'\\\\]|\\\\.)*\'|`[^`]*`)"""\n    r"""|(?P<word>',
    '    r"""(?P<word>',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: read brackets inside quoted text" test_rate_denominators \
  test_quoted_text_cannot_open_or_close_anything
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '(?P<space>\\s+|\\#[^\\n]*)',
    '(?P<space>\\s+)',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: read a comment as part of the expression" test_rate_denominators \
  test_a_comment_is_white_space
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '            if depth == 0:\n                return i\n',
    '            return i\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: close a bracket at the first closing one" test_rate_denominators \
  test_a_rate_divided_by_its_floored_total_is_found_as_written
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        elif doc.get("kind") == BOARD and isinstance(spec.get("json"), str):\n',
    '        elif False:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: read the rules alone" test_rate_denominators \
  test_every_query_of_every_rule_and_every_board_expression
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        for value in node.values():\n            yield from walk(value, panel)\n',
    '',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: read a board's top level alone" test_rate_denominators \
  test_walk_reads_expr_strings_at_any_depth
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    if floored or filtered or stale:\n',
    '    if filtered or stale:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: pass a run with a floored divisor" test_rate_denominators \
  test_a_floored_divisor_fails_the_run_and_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    if not read:\n',
    '    if False:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: pass a run that read nothing" test_rate_denominators \
  test_roots_rendering_no_expression_stop_the_gate
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    'TILES = ("stat", "gauge", "bargauge")\n',
    'TILES = ("stat",)\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: take a stat alone for a tile" test_rate_denominators \
  test_a_tile_whose_query_runs_over_the_range
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    return panel.get("type") in TILES and bool(query.get("range") or not query.get("instant"))\n',
    '    return bool(query.get("range") or not query.get("instant"))\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: take every panel for a tile" test_rate_denominators \
  test_a_panel_that_draws_the_range_is_no_tile
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    return panel.get("type") in TILES and bool(query.get("range") or not query.get("instant"))\n',
    '    return panel.get("type") in TILES and bool(not query.get("instant"))\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: pass a tile that queries the range as well" test_rate_denominators \
  test_a_tile_whose_query_runs_over_the_range
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    return panel.get("type") in TILES and bool(query.get("range") or not query.get("instant"))\n',
    '    return panel.get("type") in TILES and bool(query.get("range"))\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: take a query that sets neither for an instant one" test_rate_denominators \
  test_a_tile_whose_query_runs_over_the_range
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    stale = [e.where for e in read if e.ranged_tile and divides_by_events(e.expr)]\n',
    '    stale = [e.where for e in read if e.ranged_tile]\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: refuse a ranged tile whatever it shows" test_rate_denominators \
  test_a_ranged_tile_of_a_ratio_fails_the_run_and_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    return any(calls(toks, j, EVENTS) for span in divisors(toks) for j in span)\n',
    '    return any(True for span in divisors(toks) for j in span)\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: refuse a tile of any ratio" test_rate_denominators \
  test_a_division_by_the_events_of_a_window
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if "targets" in node:\n            panel = node\n',
    '',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: read a query with no panel" test_rate_denominators \
  test_walk_pairs_a_query_with_the_panel_it_is_on
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    if floored or filtered or stale:\n',
    '    if floored or filtered:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: pass a run with a ranged tile" test_rate_denominators \
  test_a_ranged_tile_of_a_ratio_fails_the_run_and_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    ' and [toks[k].text for k in against] == ["0"]:\n',
    ':\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: pass a filter above any number" test_rate_denominators \
  test_any_other_comparison_is_found_as_written
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '            if toks[j].text == ">" and single and ',
    '            if single and ',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: pass a filter that keeps only what is below zero" test_rate_denominators \
  test_any_other_comparison_is_found_as_written
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '            single = "=" not in [t.text for t in toks[j + 1 : j + 2]]\n',
    '            single = True\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: read an operator with an equals sign as the one without" test_rate_denominators \
  test_any_other_comparison_is_found_as_written
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    'not in (">", "<"):\n',
    '!= ">":\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: look for a filter from below alone" test_rate_denominators \
  test_any_other_comparison_is_found_as_written
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if not any(calls(toks, j, EVENTS) for j in span):\n',
    '        if False:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: refuse a filter in a divisor that counts no events" test_rate_denominators \
  test_a_divisor_that_counts_no_events_may_be_filtered
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '                continue\n            found[j] = expr[',
    '                continue\n            found[j, span.start] = expr[',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: count a filter inside two divisors twice" test_rate_denominators \
  test_every_filter_of_a_divisor_is_found_once
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    if floored or filtered or stale:\n',
    '    if floored or stale:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "rate denominators: pass a run with a filtered divisor" test_rate_denominators \
  test_a_filtered_divisor_fails_the_run_and_is_named
res $F

F=scripts/check-athena-panel-columns.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    return idents - SQL_VOCAB - TABLE_NAMES - aliases\n",
              "    return idents - SQL_VOCAB - TABLE_NAMES\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "athena-columns: read a query's alias as a column" test_athena_panel_columns \
  test_an_alias_is_not_a_column_wherever_it_is_named
res $F

F=scripts/check-catalog-revision.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                if URL_ANNOTATION not in url:\n"
              "                    continue  # a chart registry, not this catalog\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "catalog-revision: read a chart version as a catalog revision" test_catalog_revision \
  test_a_chart_version_is_not_a_catalog_revision
res $F

F=scripts/check-env-coverage.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            envs -= vals\n", "            pass\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "env-coverage: ignore an environment the selector excludes" test_env_coverage \
  test_an_exclusion_narrows_reach \
  test_an_addon_its_appset_excludes_from_the_hub_needs_no_hub_values
res $F

F=scripts/check-externalsecret-keys.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    return max(matches, key=len) if matches else None\n",
              "    return dirs[0] if dirs else None\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "externalsecret-keys: let one app's patch vouch for another's" test_externalsecret_keys \
  test_the_longest_directory_shipping_the_manifest_owns_it \
  test_another_apps_patch_does_not_vouch_for_a_same_named_secret
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('posix.startswith(d.rstrip("/") + "/")', 'posix.startswith(d.rstrip("/"))', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "externalsecret-keys: let a sibling sharing a prefix own a manifest" test_externalsecret_keys \
  test_a_sibling_sharing_a_prefix_does_not_own_it
res $F

# The fork-safety gate: which lines name this catalog as a source, and what a
# scan concludes. Each mutant leaves the planted repoURL in the real tree
# rejected, which is why the control alone does not hold these.
F=scripts/check-hardcoded-org.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    rf"(?:\\.git)?[\'\\"]?\\s*(?:#.*)?$",\n', '    rf"[\'\\"]?\\s*(?:#.*)?$",\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "fork-safety: leave a catalog repoURL ending in .git" test_hardcoded_org \
  test_each_spelling_of_the_catalog_is_taken \
  test_a_hardcoded_repo_url_fails_a_blocking_scan
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    rf"(?:\\.git)?[\'\\"]?\\s*(?:#.*)?$",\n', '    rf"(?:\\.git)?",\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "fork-safety: take another repo sharing the catalog's prefix" test_hardcoded_org \
  test_what_is_not_the_catalog_as_a_source_is_left
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if args.blocking:\n        return 1\n", "    if args.blocking:\n        return 0\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "fork-safety: pass a blocking scan that found one" test_hardcoded_org \
  test_a_hardcoded_repo_url_fails_a_blocking_scan
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('appsets.glob("*.y*ml")', 'appsets.rglob("*.y*ml")', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "fork-safety: read the opt-in ApplicationSets nothing applies" test_hardcoded_org \
  test_opt_in_appsets_are_not_applied_so_not_read
res $F

F=scripts/check-serviceaccount-bindings.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            if (name, sa) in EXTERNAL_CONSUMERS:\n",
              "            if sa in {s for _, s in EXTERNAL_CONSUMERS}:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "serviceaccount-bindings: exempt an account in any chart" test_serviceaccount_bindings \
  test_the_exemption_is_keyed_on_the_chart
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        for sa in sorted(used - created):\n", "        for sa in sorted(set()):\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "serviceaccount-bindings: let a pod name an account nothing creates" test_serviceaccount_bindings \
  test_a_pod_naming_an_account_the_chart_does_not_create_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        except catalog.CannotRender as exc:\n"
              "            print(f\"Cannot run: {exc}. No chart after it was checked.\")\n"
              "            return gatelib.CANNOT_RUN\n",
              "        except catalog.CannotRender:\n            continue\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "serviceaccount-bindings: pass over a render that never finished" test_serviceaccount_bindings \
  test_a_render_that_runs_out_of_time_cannot_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("this gate verified nothing\")\n        return gatelib.CANNOT_RUN\n",
              "this gate verified nothing\")\n        return 1\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "serviceaccount-bindings: report an empty catalog as a finding" test_serviceaccount_bindings \
  test_no_chart_is_a_gate_that_verified_nothing
res $F

F=scripts/catalog.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if missing:\n        raise RenderFailed(',
              '    if False:\n        raise RenderFailed(', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "catalog: render a chart without its tenant inputs" test_catalog \
  test_missing_inputs_are_named_and_helm_is_not_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    for values in chart.value_files:\n        cmd += ["-f", str(values)]\n',
              '    for values in chart.value_files[:1]:\n        cmd += ["-f", str(values)]\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "catalog: leave the tenant inputs out of the command" test_catalog \
  test_it_renders_the_chart_with_its_values_then_its_inputs_then_the_environment
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        raise CannotRender(\n',
              '        raise RenderFailed(\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "catalog: report a hung render as a finding" test_catalog \
  test_a_render_that_runs_out_of_time_decided_nothing
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    return 1 if failed else 0\n',
              '    return 0\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "catalog: exit 0 over a chart that did not render" test_catalog \
  test_a_chart_that_fails_fails_the_run_and_the_rest_still_render
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        ap.error("--out must contain {name}, or every chart would be written to one file")\n',
              '        pass\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "catalog: write every chart to one --out file" test_catalog \
  test_an_out_path_without_the_chart_name_is_refused
res $F

# The Kustomize roots every cluster renders alike, derived from the
# ApplicationSets for the Taskfile to render, and listed in two workflows.
F=.github/workflows/diff.yml

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(" dashboards/spokes dashboards/velero", " dashboards/velero", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "kustomize roots: leave one out of the diff workflow's list" test_kustomize_roots \
  test_each_workflow_renders_every_root
res $F

F=scripts/kustomize-roots.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if not isinstance(doc, dict) or doc.get("kind") != "ApplicationSet":\n',
              '            if not isinstance(doc, dict):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "kustomize roots: read a document that is no ApplicationSet" test_kustomize_roots \
  test_what_is_not_an_in_tree_kustomize_root
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('                if "path" not in src or dms.URL_ANNOTATION not in str(src.get("repoURL", "")):\n',
              '                if "path" not in src:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "kustomize roots: render a source from another repository" test_kustomize_roots \
  test_what_is_not_an_in_tree_kustomize_root
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('                if "path" not in src or dms.URL_ANNOTATION not in str(src.get("repoURL", "")):\n',
              '                if dms.URL_ANNOTATION not in str(src.get("repoURL", "")):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "kustomize roots: read a chart source as a path" test_kustomize_roots \
  test_what_is_not_an_in_tree_kustomize_root
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                    for path in dms.expand(str(src[\"path\"]), elements, []):\n",
              "                    for path in dms.expand(str(src[\"path\"]), elements, [\"staging\"]):\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "kustomize roots: take an environment's overlay for a root" test_kustomize_roots \
  test_a_source_that_reads_the_environment_is_left_to_the_overlay_walk
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('                        if "{{" in path:\n                            continue\n', "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "kustomize roots: read a path that is still a template" test_kustomize_roots \
  test_what_is_not_an_in_tree_kustomize_root
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                        if not local.is_dir():\n", "                        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "kustomize roots: pass over a path that is not here" test_kustomize_roots \
  test_a_path_that_is_not_a_directory_here_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('== "Kustomize":\n', '!= "Helm":\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "kustomize roots: render a plain directory as a root" test_kustomize_roots \
  test_what_is_not_an_in_tree_kustomize_root
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("(dms.explicit_type(src) or dms.discovered_type(local))", "dms.discovered_type(local)", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "kustomize roots: classify a source past the type it names" test_kustomize_roots \
  test_what_is_not_an_in_tree_kustomize_root
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if missing:\n        return 1\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "kustomize roots: print the roots past a path that is not here" test_kustomize_roots \
  test_a_path_that_is_not_here_fails_the_run_naming_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if not found:\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "kustomize roots: print no root and pass" test_kustomize_roots \
  test_no_root_at_all_cannot_run
res $F

F=scripts/check-image-pins.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    return [*render_addons.discover(), *catalog.discover()]\n',
              '    return list(render_addons.discover())\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "image-pins: leave the catalog's charts out of the units" test_image_extraction \
  test_the_units_are_the_fleets_pins_then_the_catalogs
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            images.setdefault(ref_str, set()).add(chart.chart)\n',
              '            pass\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "image-pins: render a catalog chart and drop its images" test_image_extraction \
  test_a_catalog_chart_renders_for_the_environment_and_records_its_images
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            unrendered.append((chart.path, str(exc)[:200]))\n            continue\n',
              '            continue\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "image-pins: pass over a catalog chart that did not render" test_image_extraction \
  test_a_catalog_chart_that_does_not_render_was_not_examined
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if authors and classify(ref) != "digest":\n',
              '        if authors and classify(ref) == "mutable":\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "image-pins: hold a first-party image to a tag" test_image_extraction \
  test_a_tag_alone_on_a_first_party_image_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    failures += first_party_verdict(images, {c.chart for c in catalog.discover()})\n',
              '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "image-pins: never ask the first-party question" test_image_extraction \
  test_main_fails_a_first_party_image_pinned_by_tag
res $F

F=scripts/check-renovate-coverage.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(' and m["digest"] == img.digest',
              '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "renovate-coverage: take a reader of another digest as coverage" test_renovate_coverage \
  test_a_manager_reading_another_digest_does_not_cover_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if len(holding) != 1:\n',
              '        if not holding:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "renovate-coverage: read a catalog image written twice" test_renovate_coverage \
  test_an_image_written_twice_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('                    if m["dep"] == img.repo and m["value"] != img.tag:\n',
              '                    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "renovate-coverage: leave a chart version behind its image" test_renovate_coverage \
  test_a_chart_version_left_behind_its_image_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        cm = next((r for r in readers if reaches(r, rel)), readers[0])\n        assert_reach(\n',
              '        cm = next((r for r in readers if reaches(r, rel)), readers[0])\n        continue\n        assert_reach(\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "renovate-coverage: count a reader that opens no such file" test_renovate_coverage \
  test_a_reader_that_opens_no_such_file_is_not_coverage
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    catalogued = check_catalog_images(catalog_images(), managers)\n',
              '    catalogued = 0\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "renovate-coverage: skip the catalog's images in main" test_renovate_coverage \
  test_a_catalog_image_whose_manager_is_removed_is_caught
res $F

F=scripts/check-label-values.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('LABEL_VALUE = re.compile(r"(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?")\n',
              'LABEL_VALUE = re.compile(r"^(([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9])?$")\n', 1)
start = m.index("    bad = sorted({c for c in elided if not LABEL_CHAR.fullmatch(c)})\n")
end = m.index("    return None\n", m.index("    head, tail = ")) + len("    return None\n")
m = m[:start] + (
    "    if not LABEL_VALUE.match(elided):\n"
    "        bad = sorted({c for c in elided if not LABEL_CHAR.fullmatch(c)})\n"
    "        if bad:\n"
    "            return 'contains ' + ', '.join(f'{c!r}' for c in bad)\n"
    "        return 'must start and end with an alphanumeric character'\n"
    "    return None\n"
) + m[end:]
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "label values: judge the elided text with a \$-anchored match" test_properties \
  test_a_value_is_refused_exactly_when_the_api_server_refuses_it \
  test_a_template_is_never_refused_for_what_it_renders
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    head, tail = raw[: spans[0][0]], raw[spans[-1][1] :]\n",
              "    head = tail = elided\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "label values: hold an end a template holds to the literal text" test_properties \
  test_a_template_is_never_refused_for_what_it_renders
res $F

F=scripts/check-burn-rate-budgets.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    whole, rest = divmod(abs(units), 10**places)\n"
              "    return f\"{'-' if units < 0 else ''}{whole}.{rest:0{places}d}\"\n",
              "    return f\"{units / 10**places:.{places}f}\"\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "burn rate: write a percentage through a float" test_properties \
  test_a_percentage_is_written_exactly
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    rest, twos, fives = value.denominator, 0, 0\n",
              "    return f\"{float(value):g}\"\n    rest, twos, fives = value.denominator, 0, 0\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "burn rate: print a factor rounded to six digits" test_properties \
  test_a_factor_prints_as_the_expression_writes_it \
  test_a_printed_factor_reads_back_as_the_value_it_is
res $F

# The sync-wave gate's CRD consumers: the retry arithmetic Argo CD's backoff
# follows, the protections a consumer carries, and the derivation that holds the
# record to the fleet's renders.
F=scripts/check-sync-waves.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        total += min(cap, wait) if cap > 0 else wait\n", "        total += wait\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: retry without Argo CD's backoff cap" test_sync_waves \
  test_ten_retries_are_about_seventeen_minutes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        wait = duration * factor**n\n", "        wait = duration * factor ** (n + 1)\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: wait the second backoff before the first retry" test_sync_waves \
  test_the_five_retries_every_appset_carried \
  test_ten_retries_are_about_seventeen_minutes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if re.fullmatch(r"\\d+", s):\n        return float(s)\n', "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: refuse a backoff written as bare seconds" test_sync_waves \
  test_the_forms_argo_cd_reads
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if SKIP_DRY_RUN not in (policy.get("syncOptions") or []):\n', "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: let a consumer go without the dry-run skip" test_sync_waves \
  test_a_consumer_without_the_dry_run_skip
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if budget != math.inf:\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: let a consumer's retries end" test_sync_waves \
  test_a_consumer_with_the_old_retry \
  test_a_consumer_with_the_bounded_retry_it_carried \
  test_a_consumer_with_no_retry_at_all
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    "    elif isinstance(retry, Mapping) and backoff_of(retry) != backoff_of(CONSUMER_RETRY):\n",
    "    elif False:\n",
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: hold a consumer retrying without end to its limit alone" test_sync_waves \
  test_a_consumer_retrying_without_end_on_another_backoff
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    "and backoff_of(retry) != backoff_of(CONSUMER_RETRY):\n",
    'and retry["backoff"] != CONSUMER_RETRY["backoff"]:\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: compare a consumer's backoff as written" test_sync_waves \
  test_the_consumer_backoff_is_read_as_argo_cd_reads_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        replaced = sorted(written & {"syncOptions", "retry"})\n', "        replaced: list[str] = []\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: read a policy a templatePatch rewrites" test_sync_waves \
  test_a_template_patch_writing_the_retry_cannot_be_judged \
  test_a_template_patch_writing_both_protections
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if replaced:\n", "        if written:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: refuse a templatePatch that only sets prune" test_sync_waves \
  test_a_template_patch_setting_only_prune_is_read_through
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                if not field_ref:\n                    raise _Unread\n", "                if not field_ref:\n                    continue\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: read past an action that can change the keys" test_sync_waves \
  test_a_template_patch_whose_keys_depend_on_its_render
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    return set(policy) if isinstance(policy, dict) else None\n", "    return set(policy) if isinstance(policy, dict) else set()\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: take a removed syncPolicy for an untouched one" test_sync_waves \
  test_a_template_patch_that_removes_or_is_not_a_policy
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            out = out + sequence(depth)\n", "            sequence(depth)\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: read only a conditional's first arm" test_sync_waves \
  test_the_keys_are_those_any_arm_writes \
  test_each_arm_is_parsed_on_its_own
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                return out if final else out + [[]]\n", "                return out\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: always render one arm of a conditional with no else" test_sync_waves \
  test_an_arm_left_out_can_move_the_lines_after_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    for lines in renderings:\n", "    for lines in renderings[:1]:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: read one rendering of a conditional patch" test_sync_waves \
  test_the_keys_are_those_any_arm_writes \
  test_each_arm_is_parsed_on_its_own \
  test_an_arm_left_out_can_move_the_lines_after_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("(?<!-)", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: read a right-trimmed conditional as its arms" test_sync_waves \
  test_what_is_not_read_as_a_conditional
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            if final:\n                raise _Unread\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: read an arm after a conditional's else" test_sync_waves \
  test_a_conditional_that_does_not_close
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                if depth == 0:\n                    raise _Unread\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: stop reading a patch at an arm no conditional opened" test_sync_waves \
  test_a_conditional_that_does_not_close
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if depth:\n            raise _Unread\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: read a conditional that never closes" test_sync_waves \
  test_a_conditional_that_does_not_close
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                if len(out) * len(choices) > PATCH_RENDERINGS_READ:\n", "                if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: parse every rendering however many there are" test_sync_waves \
  test_the_renderings_read
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                if len(out) * len(choices) > PATCH_RENDERINGS_READ:\n",
              "                if len(out) * len(choices) >= PATCH_RENDERINGS_READ:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: refuse a patch with exactly the renderings read" test_sync_waves \
  test_the_renderings_read
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    limit = int(retry["limit"])\n',
              '    limit = int(retry["limit"])\n    if limit < 0:\n        return math.inf\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: read a retry without end without its backoff" test_sync_waves \
  test_a_retry_without_end_states_its_backoff_too
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if retry.get("refresh") is True:\n', "        if True:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: let a retry without end go without refresh" test_sync_waves \
  test_a_retry_without_end_that_does_not \
  test_a_template_patch_writing_other_keys_is_read_through
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            unbounded = int(retry["limit"]) < 0\n', '            unbounded = int(retry["limit"]) <= 0\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: hold a retry that makes none to refresh" test_sync_waves \
  test_a_retry_that_ends_needs_no_refresh
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if "retry" in written:\n', "            if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: read a refresh past a templatePatch that writes the retry" test_sync_waves \
  test_a_template_patch_writing_the_retry
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            written = patched_policy_keys(patch)\n            if written is None:\n",
              "            written = patched_policy_keys(patch) or set()\n            if written is None:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: read a refresh past a templatePatch it cannot read" test_sync_waves \
  test_a_template_patch_that_cannot_be_read
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        cat.applications.append((ra.application_name(name, template_name, {}), int(wave)))\n", "        cat.applications.append((name.removesuffix('.yaml'), int(wave)))\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: name a single-source Application by its file, not its template" test_sync_waves \
  test_every_application_is_named_as_argo_cd_names_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                fields = ra.template_fields(gen, el)\n", "                fields = el\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: name an Application by an element field a clusters member sets over" test_sync_waves \
  test_a_field_a_clusters_generator_ahead_of_the_list_sets_is_the_clusters
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if in_fence:\n            continue\n        if line.startswith("#"):\n', '        if line.startswith("#"):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: read a wave table out of a fenced block" test_sync_waves \
  test_the_table_is_read_where_it_stands
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if header is not None:\n                break\n            in_section = line.strip() == WAVE_TABLE_HEADING\n', '            in_section = line.strip() == WAVE_TABLE_HEADING\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: read a second wave-ordering section into the first table" test_sync_waves \
  test_the_table_is_read_where_it_stands
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if not line.startswith("|"):\n            if header is not None:\n                break\n', '        if not line.startswith("|"):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: read rows past the end of the wave table" test_sync_waves \
  test_the_table_ends_at_its_first_line_that_is_not_a_row
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        elif not set(line.strip()) <= set("|-: "):\n', '        else:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: read a table's separator as a row" test_sync_waves \
  test_a_table_naming_every_application_at_its_wave
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if len(row) != len(header):\n', '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: read a row the table's columns do not split" test_sync_waves \
  test_rows_that_cannot_be_read
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if not named:\n', '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: pass a wave-table row that names no Application" test_sync_waves \
  test_rows_that_cannot_be_read
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            elif lo == hi:\n', '            elif True:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: give a name in a band the band's first wave" test_sync_waves \
  test_a_name_in_a_band_states_its_own_wave
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if not lo <= wave <= hi:\n', '            if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: take a name's own wave outside its row's band" test_sync_waves \
  test_a_name_in_a_band_states_its_own_wave
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if held and len(problems) == before and (min(held), max(held)) != (lo, hi):\n",
              "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: pass a row wider than its Applications' waves" test_sync_waves \
  test_a_row_runs_from_its_first_wave_to_its_last
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if held and len(problems) == before and (min(held), max(held)) != (lo, hi):\n",
              "        if held and (min(held), max(held)) != (lo, hi):\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: report a row's range beside a name in it nothing reads" test_sync_waves \
  test_a_name_in_a_band_states_its_own_wave
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if not actual:\n', '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: pass a table naming an Application nothing generates" test_sync_waves \
  test_the_table_and_the_catalog_both_ways
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        elif not stated:\n', '        elif False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: pass a table that leaves an Application out" test_sync_waves \
  test_the_table_and_the_catalog_both_ways \
  test_a_name_in_a_band_states_its_own_wave
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        elif stated != actual:\n', '        elif False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: pass a table giving an Application another wave" test_sync_waves \
  test_the_table_and_the_catalog_both_ways
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        cat.applications.append((ra.application_name(name, template_name, {}), int(wave)))\n', '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: leave a single-source Application out of the tables' population" test_sync_waves \
  test_every_application_is_named_as_argo_cd_names_it \
  test_both_tables_hold_the_catalog
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        errors.extend(table_problems)\n', '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: report a drifted wave table and pass the run" test_sync_waves \
  test_a_wave_table_that_drifted_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            if pw >= cw:\n", "            if pw > cw:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: create a consumer with its provider" test_sync_waves \
  test_a_consumer_created_with_its_provider
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if name.endswith("-crds.yaml") and name not in providers:\n', "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: let a CRD ApplicationSet provide nothing" test_sync_waves \
  test_a_crd_appset_that_provides_nothing
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                    if provider != app:\n", "                    if True:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: count an Application consuming its own CRDs" test_sync_waves \
  test_every_way_a_crd_is_installed
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        for group, provider, consumer in sorted(recorded - derived)\n",
              "        for group, provider, consumer in sorted(recorded - recorded)\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: keep a recorded edge no render shows" test_sync_waves \
  test_drift_both_ways
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if consumer not in UNRENDERED\n", "        if True\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: expect a render of an unrendered consumer" test_sync_waves \
  test_the_record_a_render_can_show
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if not fleet.renders or not derived:\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: pass a derivation that read nothing" test_sync_waves \
  test_a_derivation_that_read_nothing
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if edge.registered_at_runtime:\n", "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: forget the CRDs a controller registers" test_sync_waves \
  test_every_kind_of_provider
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if appset in owners or appset in UNRENDERED:\n", "        if True:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: pass a remote source nothing renders" test_sync_waves \
  test_remote_sources
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    "                if (group, kind) not in builtin and not self.providers(group, kind):\n",
    "                if False:\n",
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: serve a kind nothing installs" test_sync_waves \
  test_only_kinds_with_no_server_are_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    "                if (group, kind) not in builtin and not self.providers(group, kind):\n",
    "                if (group, kind) not in builtin:\n",
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: refuse a kind a CRD installs" test_sync_waves \
  test_only_kinds_with_no_server_are_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    "    problems = edge_drift(derived, recorded) + unserved_problems(unserved, builtin)\n",
    "    problems = edge_drift(derived, recorded)\n",
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: print a kind nothing serves and pass it" test_sync_waves \
  test_a_kind_nothing_serves_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if group in builtin_groups:\n", "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: send a mistyped built-in kind to a CRD" test_sync_waves \
  test_a_custom_group_and_a_builtin_one_are_told_apart
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    "    if not isinstance(named, list) or not named:\n", "    if not isinstance(named, list):\n", 1
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: take an answer naming no built-in kind" test_sync_waves \
  test_answers_that_name_no_kind
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    "        if not isinstance(group, str) or not isinstance(kind, str) or not kind:\n",
    "        if not isinstance(group, str) or not isinstance(kind, str):\n",
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: take a built-in entry with an empty kind" test_sync_waves \
  test_answers_that_name_no_kind
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if built.returncode != 0:\n", "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: run a built-in lister that did not build" test_sync_waves \
  test_a_program_that_does_not_build_or_answer
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    "    library, builtin = builtin_kinds()\n    fleet, failures = render_fleet(CRD_PRECEDENCE)\n",
    "    fleet, failures = render_fleet(CRD_PRECEDENCE)\n    library, builtin = builtin_kinds()\n",
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: render the fleet before the built-in kinds" test_sync_waves \
  test_a_program_that_cannot_answer_renders_nothing
res $F

# The sync-wave gate's PriorityClasses: which mapping is a pod spec, which
# objects create a class and which name one, and the wave each class is held to.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if isinstance(node.get("containers"), list):\n', '        if "containers" in node:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: read a schema's containers property as a pod spec" test_sync_waves \
  test_a_pod_spec_is_any_mapping_with_a_list_of_containers
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    "    elif isinstance(node, list):\n        for value in node:\n            yield from pod_specs(value)\n",
    "",
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: skip the pod specs a list holds" test_sync_waves \
  test_a_pod_spec_is_any_mapping_with_a_list_of_containers \
  test_the_classes_created_and_the_classes_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '        if doc["kind"] == "PriorityClass" and api_group(doc) == "scheduling.k8s.io":\n',
    '        if doc["kind"] == "PriorityClass":\n',
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: take a PriorityClass of any group for the scheduler's" test_sync_waves \
  test_the_classes_created_and_the_classes_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            if isinstance(name, str) and name:\n", "            if isinstance(name, str):\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: count an empty priorityClassName as a class" test_sync_waves \
  test_the_classes_created_and_the_classes_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            for name in named - SYSTEM_PRIORITY_CLASSES:\n", "            for name in named:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: want an Application to create a class the API server does" test_sync_waves \
  test_each_class_with_who_creates_it_and_who_names_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                if name not in creators:\n", "                if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: pass a class nothing creates" test_sync_waves \
  test_each_class_with_who_creates_it_and_who_names_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    "        pw, cw = appset_waves[provider], appset_waves[consumer]\n        if pw >= cw:\n",
    "        pw, cw = appset_waves[provider], appset_waves[consumer]\n        if pw > cw:\n",
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: create a pod's class together with the pod" test_sync_waves \
  test_a_class_created_with_or_after_a_pod_naming_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    "        provider = min(creating, key=lambda a: (appset_waves[a], a))\n",
    "        provider = max(creating, key=lambda a: (appset_waves[a], a))\n",
    1,
)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: wait for the latest of a class's creators" test_sync_waves \
  test_the_earliest_of_several_creators_is_the_one_a_pod_waits_for \
  test_a_class_created_with_or_after_a_pod_naming_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if unread:\n", "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: read a wave an ApplicationSet does not carry" test_sync_waves \
  test_a_wave_that_cannot_be_read
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    problems += class_problems\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: print a class created too late and pass it" test_sync_waves \
  test_a_class_created_too_late_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if not uses:\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "sync waves: pass a derivation that found no class" test_sync_waves \
  test_a_derivation_that_named_no_class
res $F

# The bands as each document restates them: held to BANDS and EXCEPTIONS both
# ways, and a statement that is gone is a failure, not a pass.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if not statement.doc.is_file():\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: read a document that is not there" test_sync_waves \
  test_a_statement_that_is_gone_asserts_nothing_and_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if found is None:\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: read a statement that is gone" test_sync_waves \
  test_a_statement_that_is_gone_asserts_nothing_and_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    """            problems.append(f"{label}: '{text.strip()}' in {statement.what} is not a band")\n""",
    "            pass\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: pass over an entry that is not a band" test_sync_waves \
  test_an_entry_that_is_not_a_band
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if key not in expected:\n", "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: take a name for no category as a band" test_sync_waves \
  test_a_band_named_twice_or_named_for_no_category
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        elif key in stated:\n", "        elif False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: take a band stated twice" test_sync_waves \
  test_a_band_named_twice_or_named_for_no_category
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if key not in stated:\n", "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: pass a statement that leaves a band out" test_sync_waves \
  test_a_band_left_out
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        elif stated[key] != actual:\n", "        elif False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: pass a band at another range" test_sync_waves \
  test_each_statement_is_read_in_its_own_syntax \
  test_any_drifted_statement_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    expected |= {addon: ((wave, wave), "EXCEPTIONS") for _, addon, wave in sorted(EXCEPTIONS)}\n',
    "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: hold a statement to BANDS alone" test_sync_waves \
  test_every_statement_in_the_tree_holds_the_bands \
  test_each_statement_is_read_in_its_own_syntax
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    key = re.sub(r"\\s+", "-", re.sub(r"\\s*\\(.*\\)$", "", name.strip()).lower())\n',
    '    key = re.sub(r"\\s+", "-", name.strip().lower())\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: read a note in parentheses as part of the name" test_sync_waves \
  test_names_read_as_the_documents_write_them
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    '    key = re.sub(r"\\s+", "-", re.sub(r"\\s*\\(.*\\)$", "", name.strip()).lower())\n',
    '    key = re.sub(r"\\s*\\(.*\\)$", "", name.strip()).lower()\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: read a name's spaces as they are written" test_sync_waves \
  test_names_read_as_the_documents_write_them \
  test_every_statement_in_the_tree_holds_the_bands
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    return BAND_ALIASES.get(key, key)\n", "    return key\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: read no name as a reader knows it" test_sync_waves \
  test_names_read_as_the_documents_write_them \
  test_every_statement_in_the_tree_holds_the_bands
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('BAND_RANGE = r"(?P<lo>-?\\d+)(?:(?: to |-)(?P<hi>-?\\d+))?"\n',
              'BAND_RANGE = r"(?P<lo>-?\\d+)(?:-(?P<hi>-?\\d+))?"\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: read no band written with 'to'" test_sync_waves \
  test_every_statement_in_the_tree_holds_the_bands
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        hi = lo if band["hi"] is None else int(band["hi"])\n', "        hi = lo\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: read every band as its first wave" test_sync_waves \
  test_every_statement_in_the_tree_holds_the_bands
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    "        text = item.group(1) if statement.items.groups else item.group(0)\n",
    "        text = item.group(0)\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: read the diagram's nodes with their brackets" test_sync_waves \
  test_every_statement_in_the_tree_holds_the_bands
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        re.compile(r"(?:\\bWave |/ )([', '        re.compile(r"(?:\\bWave )([', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: read one band of a diagram node that holds two" test_sync_waves \
  test_every_statement_in_the_tree_holds_the_bands \
  test_each_statement_is_read_in_its_own_syntax
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        errors.extend(stated_problems)\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: report a drifted statement and pass the run" test_sync_waves \
  test_any_drifted_statement_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    for statement in BAND_STATEMENTS:\n",
              "    for statement in BAND_STATEMENTS[:1]:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: read the first document alone" test_sync_waves \
  test_any_drifted_statement_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if later is not None:\n",
              "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: pass an order with a band after a later one" test_sync_waves \
  test_an_order_with_a_band_after_one_created_later
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    problems = arrow_problems(label, body) if statement.drawn else []\n', '    problems: list[str] = []\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: leave the diagram's arrows unread" test_sync_waves \
  test_arrows_that_run_another_way_than_the_nodes_are_written
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if (a, b) not in written\n', '        if False\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: pass an arrow the written order does not hold" test_sync_waves \
  test_arrows_that_run_another_way_than_the_nodes_are_written
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if (a, b) not in arrows\n', '        if False\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: pass two nodes no arrow joins" test_sync_waves \
  test_arrows_that_run_another_way_than_the_nodes_are_written
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            problems.append(f"{label}: \'{line.strip()}\' is not nodes joined by arrows")\n', '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: skip an arrow it cannot read" test_sync_waves \
  test_arrows_in_a_shape_nothing_reads
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("""(?:[\\[({]+("[^"]*"|[^"\\])}]*)[\\])}]+)?""", r"""(?:[\[({](.*)[\])}])?""", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: read two nodes joined by & as one" test_sync_waves \
  test_several_nodes_at_one_end_of_an_arrow
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("""("[^"]*"|[^"\\])}]*)""", """([^"\\])}]*)""", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: refuse a node whose text is quoted" test_sync_waves \
  test_a_node_quoted_or_given_its_text_after_its_id
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if "Wave " not in text\n', '        if False\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: pass a node that gives no wave" test_sync_waves \
  test_a_node_that_gives_no_wave
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('nodes[node] = nodes.get(node) or text or ""', 'nodes.setdefault(node, text or "")', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: read a node's text only where it is first drawn" test_sync_waves \
  test_a_node_quoted_or_given_its_text_after_its_id
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if statement.drawn:\n', '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: read a diagram's comments as drawn" test_sync_waves \
  test_arrows_chained_on_one_line_and_comments_beside_them
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    for key in stated if statement.ordered else ():\n",
              "    for key in stated:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: hold a checklist to the creation order" test_sync_waves \
  test_each_syntax_states_the_bands \
  test_every_statement_in_the_tree_holds_the_bands
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("if expected[other][0][0] > last), None)\n",
              "if expected[other][0][0] >= last), None)\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: order two bands that share a wave" test_sync_waves \
  test_each_syntax_states_the_bands
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(r'''(?:\s+\([^()\d]*\))?"),''',
              r'''(?:\s+\([^()]*\))?"),''', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: pass a wave written in a note" test_sync_waves \
  test_a_wave_written_where_nothing_reads_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(r'''(?P<name>[^()]+?)\s\(''',
              r'''(?P<name>.+?)\s\(''', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: read a first range as part of the name" test_sync_waves \
  test_a_wave_written_where_nothing_reads_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(r'''(?:\bWave |/ )''',
              r'''(?:\[Wave |/ )''', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: read diagram nodes in square brackets alone" test_sync_waves \
  test_a_wave_written_where_nothing_reads_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(r'''((?:(?:- |  )[^\n]*\n)+)''',
              r'''((?:- [^\n]*\n)+)''', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "bands restated: end a checklist at an item's second line" test_sync_waves \
  test_a_statement_wrapped_onto_another_line \
  test_each_syntax_states_the_bands
res $F

# The render-determinism gate: what it renders, that it renders everything twice,
# how it keys an object, and that it holds each difference to the record's paths
# in both directions.
F=scripts/check-render-determinism.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        ok, message, again = r.render()\n", '        ok, message, again = True, "rendered", manifest\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: compare the first pass with itself" test_render_determinism \
  test_every_source_renders_once_before_any_renders_again \
  test_a_difference_is_recorded_by_source_environment_and_object
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        result.seen.setdefault(r.source, set()).update(a, b)\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: forget which objects rendered" test_render_determinism \
  test_a_difference_is_recorded_by_source_environment_and_object
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("""    kind = f"{doc.get('apiVersion')}/{doc.get('kind')}"\n""", """    kind = f"{doc.get('kind')}"\n""", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: key objects without their API group" test_render_determinism \
  test_one_name_in_two_groups_is_two_objects
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("""    return f"{kind}/{namespace}/{name}" if namespace else f"{kind}/{name}"\n""", """    return f"{kind}/{name}"\n""", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: key objects without their namespace" test_render_determinism \
  test_a_namespaced_object
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        elif key in out:\n            raise DuplicateObject(key)\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: keep the last of an object named twice" test_render_determinism \
  test_a_name_twice_in_one_render \
  test_a_render_naming_one_object_twice
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            key = f"{key}#{unnamed[key]}"\n', "            pass\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: collapse unnamed objects into one" test_render_determinism \
  test_unnamed_objects_are_told_apart_by_place
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('.replace(r"\\[\\*\\]", r"\\[\\d+\\]")', "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: read [*] as itself" test_render_determinism \
  test_any_index_and_nothing_else
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('r"\\[\\d+\\]") + "$")', 'r"\\[\\d+\\]"))', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: let a recorded path match a longer one" test_render_determinism \
  test_any_index_and_nothing_else
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                if unexpected:\n", "                if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: pass a path the record does not list" test_render_determinism \
  test_a_listed_object_changing_where_the_record_does_not_say \
  test_an_object_the_record_does_not_list \
  test_a_source_the_record_does_not_name
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            if key not in result.seen.get(source, set()):\n", "            if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: say an object no longer rendered renders the same" test_render_determinism \
  test_a_listed_object_that_no_longer_renders
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        for key, patterns in sorted(known.paths.items()):\n", "        for key, patterns in sorted(known.paths.items())[:0]:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: keep an entry its fix made stale" test_render_determinism \
  test_a_listed_object_that_renders_the_same_every_time \
  test_a_listed_object_that_no_longer_renders \
  test_a_listed_source_that_is_fixed_entirely
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                for pattern in sorted(set(patterns) - matched[(source, key)]):\n", "                for pattern in sorted(set()):\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: keep a path no render changes" test_render_determinism \
  test_a_listed_path_no_render_changes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if source not in result.rendered:\n", "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: keep an entry for a source nothing renders" test_render_determinism \
  test_a_listed_source_nothing_renders
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    out = list(result.duplicates)\n", "    out: list[str] = []\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: pass a render that names an object twice" test_render_determinism \
  test_a_render_naming_one_object_twice_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            result.duplicates.append(\n", "            [].append(\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: drop what an object named twice says" test_render_determinism \
  test_a_render_naming_one_object_twice
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if result.failures:\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: read renders that failed as the same" test_render_determinism \
  test_renders_that_did_not_complete
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if not result.renders:\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: pass having compared nothing" test_render_determinism \
  test_every_environment_had_nothing_to_render
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    out += [kustomize_source(path, *where) for path, where in kustomize_sources().items()]\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: leave the in-tree kustomizations out" test_render_determinism \
  test_units_overlays_and_catalog_charts_in_every_environment
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            ["kustomize", "build", "--enable-helm", str(ROOT / path)],\n', '            ["kustomize", "build", str(ROOT / path)],\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: build without the charts a kustomization inflates" test_render_determinism \
  test_an_overlay_builds_with_helm_enabled
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('lists in {listed} object(s)" if listed else ""', 'lists in {listed} object(s)" if True else ""', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: name an empty record as listing paths" test_render_determinism \
  test_a_clean_run_with_nothing_listed_says_so_plainly
res $F

# The ExternalSecret-keys gate reads an overlay as delivering its addon's base.
F=scripts/check-externalsecret-keys.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    return [path.split("/overlays/", 1)[0] for path in resolved]\n', "    return resolved\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "externalsecret-keys: miss the base an overlay builds" test_externalsecret_keys \
  test_an_overlay_delivers_its_addon_whole
res $F

# The disruption-budget gate: which pods a budget covers, the controller's
# arithmetic over the fewest pods they run, and the three verdicts it reaches.
F=scripts/check-disruption-budgets.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if not isinstance(selector, dict):\n        return False\n", "    if not isinstance(selector, dict):\n        return True\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "disruption budgets: let an absent selector match every pod" test_disruption_budgets \
  test_absent_and_empty
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if not rd.ra.can_share_a_cluster(self.cluster_labels, other.cluster_labels):\n            return False\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "disruption budgets: match across clusters that never meet" test_disruption_budgets \
  test_sources_that_never_share_a_cluster_are_not_side_by_side \
  test_two_tiers_that_never_share_a_cluster
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    refused = sorted({r.placement_refused for r in work if r.placement_refused})\n", "    refused: list[str] = []\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "disruption budgets: match through a placement no selector states" test_disruption_budgets \
  test_a_placement_no_one_selector_states_cannot_run
res $F

F=scripts/check-render-determinism.py
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        unit.namespace,\n        unit.cluster_labels,\n        unit.placement_refused,\n    )\n", "        unit.namespace,\n    )\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: drop the clusters a Helm unit lands on" test_render_determinism \
  test_a_helm_unit_renders_through_render_addons \
  test_units_overlays_and_catalog_charts_in_every_environment
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        unit.cluster_labels,\n        unit.placement_refused,\n", "        unit.cluster_labels,\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: lose a unit's split placement" test_render_determinism \
  test_a_helm_unit_renders_through_render_addons
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        render,\n        "",\n        cluster_labels,\n        placement_refused,\n    )\n', '        render,\n    )\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: build an overlay as if it landed anywhere" test_render_determinism \
  test_an_overlay_builds_with_helm_enabled \
  test_units_overlays_and_catalog_charts_in_every_environment
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("                            placed.setdefault(expanded, []).append(labels)\n", "                            placed.setdefault(expanded, []).append({})\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "render determinism: place no overlay by the generator naming it" test_render_determinism \
  test_each_overlay_is_placed_by_the_generator_that_names_it \
  test_an_overlay_two_generators_place_apart_is_refused
res $F
F=scripts/check-disruption-budgets.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            matched = not (present and labels[key] in values)\n", "            matched = present and labels[key] not in values\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "disruption budgets: let NotIn refuse a pod without the label" test_disruption_budgets \
  test_every_operator
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            return max(1, default if least is None else int(least))\n", "            return default if least is None else int(least)\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "disruption budgets: count a scaler that can reach zero as no pods" test_disruption_budgets \
  test_a_scaler_sets_the_floor
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    return -(-int(m[1]) * total // 100)\n", "    return int(m[1]) * total // 100\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "disruption budgets: round a percentage down" test_disruption_budgets \
  test_counts_and_percentages
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        must_stay = max(0, pods - unavailable)\n", "        must_stay = unavailable\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "disruption budgets: read maxUnavailable as the pods that stay" test_disruption_budgets \
  test_budgets_that_allow_no_eviction \
  test_budgets_that_allow_one
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if pods and pods - must_stay < 1:\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "disruption budgets: pass a budget that allows no eviction" test_disruption_budgets \
  test_budgets_that_allow_no_eviction \
  test_a_budget_that_blocks_drains
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if pods and pods - must_stay < 1:\n", "    if pods - must_stay < 1:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "disruption budgets: fail a budget over workloads scaled to nothing" test_disruption_budgets \
  test_workloads_scaled_to_nothing
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if len(over) > 1:\n", "        if len(over) > 2:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "disruption budgets: let two budgets cover one pod" test_disruption_budgets \
  test_a_pod_two_budgets_cover
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            if w.beside(budget) and selects(", "            if selects(", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "disruption budgets: cover a workload in another namespace" test_disruption_budgets \
  test_budgets_match_workloads_in_their_own_namespace
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        return self.source == other.source\n", "        return True\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "disruption budgets: match unplaced objects across sources" test_disruption_budgets \
  test_side_by_side
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            namespace = (doc.get("metadata") or {}).get("namespace") or rendering.namespace\n', '            namespace = (doc.get("metadata") or {}).get("namespace") or ""\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "disruption budgets: forget a Helm unit's destination namespace" test_disruption_budgets \
  test_a_render_sorted_into_its_cluster
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    for r, manifest in everywhere:\n        for cluster in clusters.values():\n            cluster.add(r, manifest)\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "disruption budgets: leave an every-environment source out" test_disruption_budgets \
  test_every_environment_and_what_did_not_render
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if not budgets:\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "disruption budgets: pass renders that held no budget" test_disruption_budgets \
  test_renders_holding_no_budget
res $F

# The node-image gate, reverted at each verdict it reaches, and the Renovate
# coverage gate's Bottlerocket family, at each of its own.
F=scripts/check-node-images.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if not isinstance(term, dict) or set(term) != {"alias"}:\n',
              '    if not isinstance(term, dict) or "alias" not in term:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "node images: read an alias beside another term field as a pin" test_node_images \
  test_terms_that_pin_no_release
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if not isinstance(terms, list) or len(terms) != 1:\n',
              '    if not isinstance(terms, list) or not terms:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "node images: read the first of two terms as the pin" test_node_images \
  test_terms_that_pin_no_release
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if r is None:\n',
              '        if r is None:\n            continue\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "node images: pass a class that pins no release" test_node_images \
  test_an_unpinned_class_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('newest[later] > newest[earlier]',
              'newest[later] > newest[later]', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "node images: let a later environment run ahead" test_node_images \
  test_a_later_environment_ahead_of_an_earlier_one_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if len(by_env[env]) > 1:\n',
              '        if len(by_env[env]) > 2:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "node images: allow two releases in one environment" test_node_images \
  test_two_releases_in_one_environment_are_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if env not in PROMOTION:\n',
              '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "node images: skip an environment outside the order" test_node_images \
  test_an_environment_outside_the_order_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if env not in present:\n',
              '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "node images: skip an environment rendering no class" test_node_images \
  test_an_environment_in_the_order_rendering_none_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if not classes:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "node images: pass having read no class" test_node_images \
  test_renders_holding_no_class
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if failures:\n        print("Cannot run: these did not render, so their node classes',
              '    if False:\n        print("Cannot run: these did not render, so their node classes', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "node images: carry on past a render that failed" test_node_images \
  test_a_render_that_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        for target in sorted(envs) if env == rd.EVERY_ENVIRONMENT else [env]:\n',
              '        for target in [env]:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "node images: keep a source with no overlay out of the environments" test_node_images \
  test_a_source_with_no_overlay_lands_in_every_environment
res $F
F=scripts/check-renovate-coverage.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if not NODE_IMAGE_RELEASE.fullmatch(ver):\n',
              '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "coverage: read an alias naming no release as watched" test_renovate_coverage \
  test_a_node_image_naming_no_release_is_reported
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if cm is None:\n            fail(\n                f"{family.rel}: {what} is read as {NODE_IMAGE_PACKAGE} by no "\n',
              '        if False:\n            fail(\n                f"{family.rel}: {what} is read as {NODE_IMAGE_PACKAGE} by no "\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "coverage: certify a node image no manager reads" test_renovate_coverage \
  test_a_node_image_needs_the_bottlerocket_manager
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    for family in [*OTHER_FAMILIES, *go_modules, *dashboards, *node_images]:\n',
              '    for family in [*OTHER_FAMILIES, *go_modules, *dashboards]:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "coverage: leave the node images out of the families" test_renovate_coverage \
  test_a_node_image_needs_the_bottlerocket_manager
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if not node_images:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "coverage: pass a tree naming no node image" test_renovate_coverage \
  test_a_tree_naming_no_node_image_is_vacuous_not_clean
res $F

# scripts/check-workflow-id-masking.py and scripts/mask-aws-ids.py carry no
# probe here. Both are vendored (scripts/vendored.json): an edit to either is
# refused by the record check before any rule is reached, so a probe planted in
# one proves only the digest. Each rule's planted-defect proof is the gate's own
# self-test, kept in landing-zone, which test_workflow_id_masking runs here over
# this repository's workflows and policy.

F=scripts/check-named-things.py
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    return " ".join(text.split())\n', '    return text\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: compare a quote without folding whitespace" test_named_things \
  test_a_quote_that_wraps_where_the_file_does_not_resolves
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if found == 1:\n        return None\n', '    if found >= 1:\n        return None\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: accept a quote the file holds twice" test_named_things \
  test_a_quote_the_file_holds_twice_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if found == 1:\n        return None\n', '    if found in (0, 1):\n        return None\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: accept a quote the file no longer holds" test_named_things \
  test_a_quote_the_file_no_longer_holds_fails test_a_stale_citation_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('for base in (doc.parent, root) if (base / path).is_file()',
              'for base in (root,) if (base / path).is_file()', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: resolve a quote against the root alone" test_named_things \
  test_a_quote_resolves_against_the_document_directory_too
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if not from_link and QUOTE_CITATION.match(ref.strip()):\n            continue\n', '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: read a quoted citation as a path too" test_named_things \
  test_a_quote_without_spaces_is_not_also_read_as_a_path
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            prose = prose.replace(span.group(0), _blank(span), 1)\n', '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: scan quoted text for line numbers" test_named_things \
  test_a_line_number_inside_a_quote_is_part_of_the_quote
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        for m in shape.citation.finditer(prose):\n', '        for m in shape.citation.finditer(""):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: let a line-number citation through" test_named_things \
  test_a_line_citation_fails test_a_range_citation_fails test_a_line_citation_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('BARE_LINE.finditer(CODE_SPAN.sub(_blank, prose))', 'BARE_LINE.finditer("")', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: let a continued line number through" test_named_things \
  test_a_line_number_continuing_a_citation_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('BARE_LINE.finditer(CODE_SPAN.sub(_blank, prose))', 'BARE_LINE.finditer(prose)', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: read a continued line number inside code" test_named_things \
  test_a_port_written_as_code_is_not_a_continuation
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(r'(?<![\w.:/\]\)>-])', '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: read a port or an address as a continuation" test_named_things \
  test_a_port_or_an_address_is_not_a_continuation
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('shapes({p.suffix[1:] for p in tracked if p.suffix})',
              'shapes(("yaml", "yml", "py", "sh", "go", "json", "md"))', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: cite by a fixed extension list" test_named_things \
  test_a_template_cited_by_line_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('(?:{alternatives})', '[A-Za-z0-9]+', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: read any extension, a host's included" test_named_things \
  test_a_host_and_port_is_not_a_citation
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if quotes < MIN_QUOTES:\n', '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: pass with no quoted citations read" test_named_things \
  test_too_few_quoted_citations_cannot_pass
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if cited is None:\n                continue\n',
              '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: read a port as a line with no file named before it" test_named_things \
  test_a_port_with_no_file_named_before_it_is_not_a_line
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('cited = before[-1] if before else named',
              'cited = before[-1] if before else None', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: forget a file named on an earlier line" test_named_things \
  test_a_line_number_continues_a_file_named_on_an_earlier_line
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('cited = before[-1] if before else named',
              'cited = before[0] if before else named', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: continue the first file named, not the last" test_named_things \
  test_a_line_number_continues_the_last_file_named_before_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            files.append((span.end(), q.group("path")))\n',
              '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: forget the file a quoted citation names" test_named_things \
  test_a_line_number_continuing_a_citation_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if not line.strip() or HEADING.match(line):\n',
              '        if HEADING.match(line):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: carry a file past a blank line" test_named_things \
  test_a_blank_line_ends_the_paragraph_that_named_a_file
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if not line.strip() or HEADING.match(line):\n',
              '        if not line.strip():\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: carry a file past a heading" test_named_things \
  test_a_heading_ends_the_paragraph_that_named_a_file
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if q is None or not cites_a_file(q.group("path"), rooted, shape):\n',
              '            if q is None:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: read a struct tag as a quoted citation" test_named_things \
  test_code_that_is_not_a_path_and_a_quote_is_not_a_quoted_citation
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        elif LINE_ANCHOR.search(ref):\n',
              '        elif False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: let a line anchor through" test_named_things \
  test_a_line_anchor_on_a_path_into_the_tree_fails
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('                for rel in (p.relative_to(root) for p in tracked)\n',
              '                for rel in (p.relative_to(root) for p in tracked)\n                if not rel.parts[0].startswith(".git")\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: leave out every top-level entry named .git-something" test_named_things \
  test_a_workflow_path_is_checked test_rooted_backtick_is_a_claim
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('for p in tracked)\n',
              'for p in root.iterdir() if p.name != ".git")\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: root a path at whatever the directory holds" test_named_things \
  test_an_untracked_top_level_directory_is_not_a_root
res $F

# The prose gate's drawing of the tree: the block it reads, the claims it reads
# out of it, and where the drawing and the tracked files differ.
F=scripts/check-named-things.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if in_fence and in_section:\n                return block\n', '            if in_fence and False:\n                return block\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: read past the README's drawing of the tree" test_named_things \
  test_the_block_under_the_heading
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        elif HEADING.match(line):\n', '        if HEADING.match(line):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: take a heading inside a fenced block for the tree's" test_named_things \
  test_the_block_under_the_heading
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if not block or not re.fullmatch(r"[\\w.-]+/", block[0].strip()):\n', '    if not block:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: read a drawing that starts at no root" test_named_things \
  test_lines_the_drawing_cannot_hold
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            text += line.lstrip("│ ").split("#", 1)[0].strip()\n', '            text += line.strip()\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: join a wrapped brace list with the drawing's own characters" test_named_things \
  test_every_claim_the_drawing_makes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if rest and not rest.startswith("#"):\n', '            if rest:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: read a comment's continuation as a line of the tree" test_named_things \
  test_every_claim_the_drawing_makes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if rest and not rest.startswith("#"):\n', '            if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: pass a line of the drawing it cannot read" test_named_things \
  test_lines_the_drawing_cannot_hold
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if open_entry is not None:\n        tree.unread.append(open_entry[1])\n', '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: pass a brace list that never closes" test_named_things \
  test_lines_the_drawing_cannot_hold
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if depth > len(above):\n', '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: hang an entry under a file" test_named_things \
  test_lines_the_drawing_cannot_hold
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        elif "{" in text or "}" in text:\n', '        elif False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: read braces of another shape as a file" test_named_things \
  test_lines_the_drawing_cannot_hold
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            tree.dirs |= {path} | {f"{path}{child}/" for child in children}\n', '            tree.dirs |= {path}\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: check a brace list's directory but not its children" test_named_things \
  test_every_claim_the_drawing_makes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            tree.listed[path] = children\n', '', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: hold a brace list to nothing" test_named_things \
  test_every_claim_the_drawing_makes \
  test_where_the_drawing_and_the_tree_differ
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    for path in sorted(tree.dirs - dirs):\n', '    for path in sorted(tree.dirs - tree.dirs):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: pass a drawing naming a directory git does not track" test_named_things \
  test_where_the_drawing_and_the_tree_differ
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    for path in sorted(tree.files - files):\n', '    for path in sorted(tree.files - tree.files):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: pass a drawing naming a file git does not track" test_named_things \
  test_where_the_drawing_and_the_tree_differ
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            rel.rpartition("/")[0] == parent and fnmatch.fnmatchcase(rel.rpartition("/")[2], name)\n', '            fnmatch.fnmatchcase(rel.rpartition("/")[2], name)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: match a glob in a directory below its own" test_named_things \
  test_a_glob_matches_files_in_its_own_directory
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            if not child.startswith("."):\n', '            if True:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: require a tool's dot-directory in the drawing" test_named_things \
  test_every_claim_the_drawing_makes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if tree.paths() < MIN_TREE_PATHS:\n', '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: pass a drawing the parser stopped reading" test_named_things \
  test_a_tree_the_parser_stopped_reading_cannot_be_checked
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if failures or drift or addon_drift:\n', '    if failures or addon_drift:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: report a drawing that left a directory out and pass the run" test_named_things \
  test_a_tree_that_left_a_directory_out_fails_the_run
res $F

# AGENTS.md's list of what each addon category holds, against the tree both
# ways, and a list that is gone is a failure, not a pass.
edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(
    "        elif in_fence:\n            continue\n        elif HEADING.match(line):\n            if listed:\n",
    "        elif HEADING.match(line):\n            if listed:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: read the addon list inside a fenced block" test_named_things \
  test_the_list_under_its_heading
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            if listed:\n                break\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: read the addon list past the next heading" test_named_things \
  test_the_list_under_its_heading
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        elif not in_section:\n            continue\n", "", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: read an addon line outside its section" test_named_things \
  test_the_list_under_its_heading
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    return listed or None\n", "    return listed\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: read a section with no addon list as an empty one" test_named_things \
  test_the_list_under_its_heading \
  test_an_agents_file_without_its_list_cannot_be_checked
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(r'''(?P<addons>[^()]+?)(?: \([^()]*\))?"''', r'''(?P<addons>[^()]+?)"''', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: read no addon line that ends in a note" test_named_things \
  test_the_list_under_its_heading \
  test_agents_lists_every_addon_it_ships
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        elif item := ADDON_ITEM.match(line.strip()):\n",
              "        elif (item := ADDON_ITEM.match(line.strip())) and False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: pass over a category's line it cannot read" test_named_things \
  test_a_category_line_in_another_shape_is_reported_as_it_stands
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace(r'''[-*+] \W*addons/''',
              r'''[-*+] .*?addons/''', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: take an item about something else for a category's" test_named_things \
  test_a_category_line_in_another_shape_is_reported_as_it_stands
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            seen.add(category)\n            continue\n",
              "            continue\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: report a line it cannot read as a category left out" test_named_things \
  test_a_category_line_in_another_shape_is_reported_as_it_stands
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('        if len(parts) > 3 and parts[0] == "addons":\n',
              '        if len(parts) > 2 and parts[0] == "addons":\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: take a file in a category for an addon" test_named_things \
  test_a_list_naming_every_addon_once
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if category in seen:\n", "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: pass a category the addon list names twice" test_named_things \
  test_where_the_list_and_the_tree_differ
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if category not in tracked:\n", "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: pass a category git tracks no addon under" test_named_things \
  test_where_the_list_and_the_tree_differ
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            if addon in named:\n", "            if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: pass an addon the list names twice" test_named_things \
  test_where_the_list_and_the_tree_differ
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            elif addon not in tracked[category]:\n", "            elif False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: pass an addon git tracks nothing under" test_named_things \
  test_where_the_list_and_the_tree_differ
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        for addon in sorted(tracked[category] - named):\n",
              "        for addon in sorted(set[str]()):\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: pass an addon list that leaves an addon out" test_named_things \
  test_where_the_list_and_the_tree_differ \
  test_a_list_that_left_an_addon_out_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    for category in sorted(tracked.keys() - seen):\n",
              "    for category in sorted(set[str]()):\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: pass an addon list that leaves a category out" test_named_things \
  test_where_the_list_and_the_tree_differ
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if listed is None:\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: run on without an addon list" test_named_things \
  test_an_agents_file_without_its_list_cannot_be_checked
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    addon_drift = addon_list_failures(listed, relative)\n",
              "    addon_drift: list[str] = []\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: hold the addon list to nothing" test_named_things \
  test_a_list_that_left_an_addon_out_fails_the_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if failures or drift or addon_drift:\n", "    if failures or drift:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "named things: report an addon list that left an addon out and pass the run" test_named_things \
  test_a_list_that_left_an_addon_out_fails_the_run
res $F

F=scripts/check-alert-rule-tests.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if rule.get("noDataState") != NO_DATA:\n', '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: run a rule whose empty answer Grafana judges otherwise" test_alert_rule_tests \
  test_any_other_no_data_state
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if rule.get("execErrState") != EXEC_ERR:\n', '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: run a rule whose failed query Grafana judges otherwise" test_alert_rule_tests \
  test_any_other_exec_err_state
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if asked.get("instant") is not True or asked.get("range"):\n',
              '    if asked.get("instant") is not True:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: run a range query as if it were instant" test_alert_rule_tests \
  test_a_range_query
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('    if kind not in EVALUATORS:\n', '    if kind is None:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: read an evaluator it does not run" test_alert_rule_tests \
  test_an_evaluator_it_does_not_run
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('EVALUATORS = {"gt": float.__gt__, "lt": float.__lt__}\n',
              'EVALUATORS = {"gt": float.__ge__, "lt": float.__lt__}\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: fire on a value equal to the threshold" test_alert_rule_tests \
  test_a_value_holds_as_grafana_compares_it
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    back = math.ceil(rule.hold / rule.interval)\n", "    back = rule.hold // rule.interval\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: rest a firing on too few evaluations of a for that is no whole number of intervals" test_alert_rule_tests \
  test_a_firing_rests_on_every_evaluation_back_across_the_for
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("for step in range(back + 1)]\n", "for step in range(back)]\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: leave out the evaluation the for starts at" test_alert_rule_tests \
  test_a_firing_rests_on_every_evaluation_back_across_the_for \
  test_a_series_fires_only_once_it_has_held_across_the_for
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("for t in evaluations_at(rule, alert) if t >= 0})\n", "for t in evaluations_at(rule, alert)})\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: ask the engine about evaluations before the first" test_alert_rule_tests \
  test_the_request_asks_each_test_once_at_every_time_its_alerts_rest_on
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            fired = set.intersection(*(holding[t] for t in times))\n",
              "            fired = set.union(*(holding[t] for t in times))\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: fire on a series that held at one evaluation of the for" test_alert_rule_tests \
  test_a_series_fires_only_once_it_has_held_across_the_for
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if all(t >= 0 for t in times):\n", "        if True:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: count an evaluation before the first as one that held" test_alert_rule_tests \
  test_a_firing_that_would_rest_on_an_evaluation_before_the_first_never_happened
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('in sample["labels"].items() if k != "__name__")\n', 'in sample["labels"].items())\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: name an alert by its metric name as well" test_alert_rule_tests \
  test_a_series_fires_where_the_test_says
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if findings:\n        return findings\n    for alert in test.alerts:\n",
              "    for alert in test.alerts:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: compare a test whose query failed" test_alert_rule_tests \
  test_a_query_that_failed_is_named_at_each_time_and_nothing_is_compared
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if not any(a.firing for a in alerts):\n", "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: pass a rule never tested firing" test_alert_rule_tests \
  test_what_is_missing
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if all(a.firing for a in alerts):\n", "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: pass a rule never tested quiet" test_alert_rule_tests \
  test_a_rule_only_ever_tested_firing
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        elif test.rule not in unrun:\n", "        elif False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: keep a test of a rule nothing renders" test_alert_rule_tests \
  test_what_is_missing
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("            elif (seen.interval, seen.hold,", "            elif False and (seen.interval, seen.hold,", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: pass two different rules sharing a uid" test_alert_rule_tests \
  test_a_uid_rendered_twice_differently_is_a_finding
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if len(by_id) != len(results) or set(by_id) != set(asked):\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: match an answer missing or repeating an evaluation" test_alert_rule_tests \
  test_an_answer_that_cannot_be_matched_to_the_tests
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
old = ('            refuse(\n'
       '                f"promrules evaluate answered evaluation {ident} at other times than it was asked"\n'
       '            )\n')
m = s.replace(old, "            pass\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: judge an answer at other times than were asked" test_alert_rule_tests \
  test_points_at_other_times_than_asked
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("        if (test.rule, test.name) in named:\n", "        if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: read two tests of a rule under one name" test_alert_rule_tests \
  test_two_tests_of_a_rule_with_one_name
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace("    if not rules and not unrun:\n", "    if False:\n", 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: run over no rule rendered" test_alert_rule_tests \
  test_no_rule_rendered_is_nothing_examined
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
m = s.replace('            print(f"  - {finding}")\n        return 1\n', '            print(f"  - {finding}")\n        return 0\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "alert rule tests: report a finding and pass the run" test_alert_rule_tests \
  test_a_finding_fails_the_run_and_marks_its_rule \
  test_a_rule_that_fires_otherwise_fails_the_run
res $F

# The values-key gate: what a chart declares, through its values, its schema and
# its subcharts; which probe reads a key; and how each key unread, and each entry
# in UNREAD, reaches the verdict.
F=scripts/check-values-keys.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('        if not isinstance(values, dict) or part not in values:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('        if not isinstance(values, dict) or part not in values:\n',
              '        if not isinstance(values, dict) or values.get(part) is None:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: treat a key set to null as one the chart's values do not hold" test_values_keys \
  test_has_counts_a_null_value_as_set
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('        if isinstance(value, dict) and value:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('        if isinstance(value, dict) and value:\n',
              '        if isinstance(value, dict):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: drop a key whose value is an empty map" test_values_keys \
  test_an_empty_map_is_a_leaf_and_null_is_one_too
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('        token = token.replace("~1", "/").replace("~0", "~")\n') == 1, "the mutant's anchor is not unique"
m = s.replace('        token = token.replace("~1", "/").replace("~0", "~")\n',
              '        pass\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: read a schema pointer without its escapes" test_values_keys \
  test_resolve_follows_a_local_pointer_and_its_escapes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if not ref.startswith("#"):\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if not ref.startswith("#"):\n',
              '    if not ref:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: follow a pointer into another document as if into this one" test_values_keys \
  test_resolve_follows_no_pointer_into_another_document
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('            pending.append(resolve(schema, ref))\n') == 1, "the mutant's anchor is not unique"
m = s.replace('            pending.append(resolve(schema, ref))\n',
              '            pending.append(None)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: stop at a schema reference" test_values_keys \
  test_properties_at_every_step
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('        for combinator in ("allOf", "anyOf", "oneOf"):\n') == 1, "the mutant's anchor is not unique"
m = s.replace('        for combinator in ("allOf", "anyOf", "oneOf"):\n',
              '        for combinator in ("allOf",):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: read allOf and not anyOf or oneOf" test_values_keys \
  test_every_combinator_branch_and_both_arms_of_a_condition
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('for branch in ("if", "then", "else")') == 1, "the mutant's anchor is not unique"
m = s.replace('for branch in ("if", "then", "else")',
              'for branch in ("if",)', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: read a condition and not its arms" test_values_keys \
  test_every_combinator_branch_and_both_arms_of_a_condition
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('        if head == "global":\n') == 1, "the mutant's anchor is not unique"
m = s.replace('        if head == "global":\n',
              '        if head == "globals":\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: credit no global to a subchart" test_values_keys \
  test_a_global_any_subchart_declares_is_declared
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('        return sub is not None and (not rest or sub.declares(rest))\n') == 1, "the mutant's anchor is not unique"
m = s.replace('        return sub is not None and (not rest or sub.declares(rest))\n',
              '        return sub is not None\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: count every key under a subchart as declared" test_values_keys \
  test_a_subchart_declares_under_the_key_its_values_are_passed_under
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('            subcharts[dependency.get("alias") or dependency["name"]] = found[dependency["name"]]\n') == 1, "the mutant's anchor is not unique"
m = s.replace('            subcharts[dependency.get("alias") or dependency["name"]] = found[dependency["name"]]\n',
              '            subcharts[dependency["name"]] = found[dependency["name"]]\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: pass a subchart its values under its name when it has an alias" test_values_keys \
  test_a_chart_with_its_schema_and_subcharts_by_alias_by_name_and_unlisted
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('        if name.startswith("charts/") and name.count("/") == 1 and name.endswith(".tgz"):\n') == 1, "the mutant's anchor is not unique"
m = s.replace('        if name.startswith("charts/") and name.count("/") == 1 and name.endswith(".tgz"):\n',
              '        if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: leave out a subchart packed as an archive" test_values_keys \
  test_a_chart_with_its_schema_and_subcharts_by_alias_by_name_and_unlisted \
  test_a_chart_with_no_name_no_values_and_no_schema
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if not ok:\n        return True\n    if plain == again:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if not ok:\n        return True\n    if plain == again:\n',
              '    if not ok:\n        return False\n    if plain == again:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: read a probe the chart refuses as unread" test_values_keys \
  test_a_render_the_chart_refuses_was_read \
  test_a_key_the_chart_refuses_a_probe_of_is_read
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if plain == again:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if plain == again:\n',
              '    if True:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: compare a chart that generates a value each render whole" test_values_keys \
  test_what_a_chart_generates_each_render_is_left_out
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('if first.get(path) != second.get(path)\n') == 1, "the mutant's anchor is not unique"
m = s.replace('if first.get(path) != second.get(path)\n',
              'if path\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: leave out every path a chart renders, not only what it generates" test_values_keys \
  test_what_a_chart_generates_each_render_is_left_out
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('            for value in (None, SENTINEL):\n') == 1, "the mutant's anchor is not unique"
m = s.replace('            for value in (None, SENTINEL):\n',
              '            for value in (None,):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: probe with null alone" test_values_keys \
  test_a_false_key_tested_is_read_by_the_sentinel
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('        if ok and message == "no env delta":\n') == 1, "the mutant's anchor is not unique"
m = s.replace('        if ok and message == "no env delta":\n',
              '        if ok and message == "no env delta" and False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: render an environment the addon has no values for" test_values_keys \
  test_an_environment_with_no_values_is_not_rendered
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('            if key not in probed.read:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('            if key not in probed.read:\n',
              '            if True:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: probe again a key already read" test_values_keys \
  test_a_key_read_in_one_environment_is_not_probed_again
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('                probed.declared.add(key)\n                continue\n') == 1, "the mutant's anchor is not unique"
m = s.replace('                probed.declared.add(key)\n                continue\n',
              '                probed.declared.add(key)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: probe a key the chart declares" test_values_keys \
  test_an_environment_with_no_values_is_not_rendered
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('            raise CannotJudge(f"{unit.path} ({env}) rendered once and then did not: {message}")\n') == 1, "the mutant's anchor is not unique"
m = s.replace('            raise CannotJudge(f"{unit.path} ({env}) rendered once and then did not: {message}")\n',
              '            pass\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: compare probes to a render of the values that did not complete" test_values_keys \
  test_a_render_that_completes_once_and_not_again_cannot_be_judged
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('            if all(key in unread for key in keys):\n') == 1, "the mutant's anchor is not unique"
m = s.replace('            if all(key in unread for key in keys):\n',
              '            if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: report every key under an undeclared path one by one" test_values_keys \
  test_keys_under_one_undeclared_path_are_reported_as_it_when_none_is_read
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('                listed.append((source, name))\n                continue\n') == 1, "the mutant's anchor is not unique"
m = s.replace('                listed.append((source, name))\n                continue\n',
              '                listed.append((source, name))\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: fail a key UNREAD lists" test_values_keys \
  test_a_listed_key_that_is_still_unread_is_listed_and_passes
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('        for name in sorted(set(entries) - set(named)):\n') == 1, "the mutant's anchor is not unique"
m = s.replace('        for name in sorted(set(entries) - set(named)):\n',
              '        for name in sorted(set(entries) - set(entries)):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: keep an entry whose key is read, declared or gone" test_values_keys \
  test_an_entry_whose_key_the_chart_reads_now \
  test_an_entry_whose_key_the_chart_declares_now \
  test_an_entry_no_values_file_sets
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    for source in sorted(set(record) - set(probed)):\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    for source in sorted(set(record) - set(probed)):\n',
              '    for source in sorted(set(record) - set(record)):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: keep an entry for an addon nothing renders" test_values_keys \
  test_an_entry_for_an_addon_nothing_renders
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if problems:\n        return 1\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if problems:\n        return 1\n',
              '    if problems:\n        return 0\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: report a finding and pass the run" test_values_keys \
  test_a_finding_fails_and_names_the_key
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('                failures.append(f"{unit.chart} {unit.version}: its archive cannot be read: {exc}")\n') == 1, "the mutant's anchor is not unique"
m = s.replace('                failures.append(f"{unit.chart} {unit.version}: its archive cannot be read: {exc}")\n',
              '                pass\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "values keys: pass over a chart whose archive cannot be read" test_values_keys \
  test_a_chart_archive_that_cannot_be_read
res $F

# The Cilium policy gate: how a selector is read and scoped, which entity,
# source and port a rule may name, and how each reaches the verdict.
F=scripts/check-cilium-policies.py

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('ENTITIES = frozenset({"host"})\n') == 1, "the mutant's anchor is not unique"
m = s.replace('ENTITIES = frozenset({"host"})\n',
              'ENTITIES = frozenset({"host", "all"})\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: admit an entity past the node" test_cilium_policies \
  test_an_entity_past_the_node_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('        return pod.namespace == self.namespace and db.selects(self.match, pod.labels)\n') == 1, "the mutant's anchor is not unique"
m = s.replace('        return pod.namespace == self.namespace and db.selects(self.match, pod.labels)\n',
              '        return db.selects(self.match, pod.labels)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: select across namespaces" test_cilium_policies \
  test_a_selector_selects_by_namespace_and_labels test_a_peer_no_pod_carries_admits_nothing
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('            namespace = str(value)\n') == 1, "the mutant's anchor is not unique"
m = s.replace('            namespace = str(value)\n',
              '            pass\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: drop the namespace a selector names" test_cilium_policies \
  test_a_selector_is_scoped_to_its_namespace_unless_it_names_another test_falcos_two_rules_admit_the_node_and_the_agent test_falcos_policy_holds
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('        if source not in SOURCES:\n            return None\n') == 1, "the mutant's anchor is not unique"
m = s.replace('        if source not in SOURCES:\n            return None\n',
              '        if source not in SOURCES:\n            pass\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: read any label source as a pod's" test_cilium_policies \
  test_another_source_or_a_cilium_key_names_no_pod_label test_what_this_gate_cannot_read_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    return None if key.startswith("io.cilium.") else key\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    return None if key.startswith("io.cilium.") else key\n',
              '    return key\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: read Cilium's own keys as pod labels" test_cilium_policies \
  test_another_source_or_a_cilium_key_names_no_pod_label test_what_this_gate_cannot_read_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if port.isdigit() and int(port) == 0:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if port.isdigit() and int(port) == 0:\n',
              '    if port.isdigit() and int(port) < 0:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: open port 0" test_cilium_policies \
  test_port_0_a_missing_port_and_no_port_are_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if port.isdigit() and int(port) > HIGHEST_PORT:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if port.isdigit() and int(port) > HIGHEST_PORT:\n',
              '    if port.isdigit() and int(port) > 2 * HIGHEST_PORT:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: open a port past 65535" test_cilium_policies \
  test_port_0_a_missing_port_and_no_port_are_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if not port:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if not port:\n',
              '    if port is None:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: take a port entry with no port" test_cilium_policies \
  test_port_0_a_missing_port_and_no_port_are_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if protocol not in PROTOCOLS:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if protocol not in PROTOCOLS:\n',
              '    if protocol and protocol not in PROTOCOLS:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: take a missing protocol" test_cilium_policies \
  test_a_protocol_must_be_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    unread = sorted(set(item) - PORT_KEYS)\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    unread = sorted(set(item) - PORT_KEYS)\n',
              '    unread = sorted(set(item) - PORT_KEYS - {"endPort"})\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: take an endPort" test_cilium_policies \
  test_a_range_and_an_entry_that_is_not_one_are_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('        if not pod.serves(port, protocol):\n') == 1, "the mutant's anchor is not unique"
m = s.replace('        if not pod.serves(port, protocol):\n',
              '        if not pod.serves(port, protocol) and not selected:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: open a port the pods do not serve" test_cilium_policies \
  test_a_port_a_selected_pod_does_not_serve_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('                if str(declared.get("protocol") or "TCP") != protocol:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('                if str(declared.get("protocol") or "TCP") != protocol:\n',
              '                if str(declared.get("protocol")) != protocol:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: read an undeclared protocol as unset" test_cilium_policies \
  test_an_undeclared_protocol_is_tcp_and_a_container_without_ports_serves_none
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if not isinstance(to_ports, list) or not to_ports:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if not isinstance(to_ports, list) or not to_ports:\n',
              '    if not isinstance(to_ports, list):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: take a rule naming no port" test_cilium_policies \
  test_a_rule_without_ports_admits_every_one
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('        if not isinstance(listed, list) or not listed:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('        if not isinstance(listed, list) or not listed:\n',
              '        if not isinstance(listed, list):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: take a toPorts entry naming no port" test_cilium_policies \
  test_a_rule_without_ports_admits_every_one
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if not entities and not peers:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if not entities and not peers:\n',
              '    if not entities and not peers and not body:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: take a rule naming no source" test_cilium_policies \
  test_a_rule_naming_no_source_admits_every_one
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if not owners:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if not owners:\n',
              '    if owners is None:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: take a peer no pod carries" test_cilium_policies \
  test_a_peer_no_pod_carries_admits_nothing
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if not selected:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if not selected:\n',
              '    if selected is None:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: take a selector no pod carries" test_cilium_policies \
  test_a_selector_no_pod_carries_holds_nothing test_a_pod_on_clusters_the_policy_cannot_share_is_not_selected
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    beside = [p for p in pods if rd.ra.can_share_a_cluster(policy.cluster_labels, p.cluster_labels)]\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    beside = [p for p in pods if rd.ra.can_share_a_cluster(policy.cluster_labels, p.cluster_labels)]\n',
              '    beside = list(pods)\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: select pods on clusters the policy cannot share" test_cilium_policies \
  test_a_pod_on_clusters_the_policy_cannot_share_is_not_selected
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    unread = sorted(set(policy.spec) - SPEC_KEYS)\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    unread = sorted(set(policy.spec) - SPEC_KEYS)\n',
              '    unread = sorted(set(policy.spec) - SPEC_KEYS - {"egress"})\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: pass a policy setting what the gate does not hold" test_cilium_policies \
  test_an_unreadable_endpoint_selector_stops_the_reading
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    unread = sorted(set(body) - RULE_KEYS)\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    unread = sorted(set(body) - RULE_KEYS)\n',
              '    unread = sorted(set(body) - RULE_KEYS - {"fromCIDR"})\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: pass a rule setting what the gate does not hold" test_cilium_policies \
  test_what_a_rule_sets_beyond_this_gate_is_named
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if not isinstance(rules, list) or not rules:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if not isinstance(rules, list) or not rules:\n',
              '    if not isinstance(rules, list):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: take a policy with no ingress rule" test_cilium_policies \
  test_a_policy_without_ingress_holds_no_caller
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('            if written and doc.get("kind") == KIND:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('            if written and doc.get("kind") == KIND:\n',
              '            if doc.get("kind") == KIND:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: hold a chart's own policy" test_cilium_policies \
  test_a_chart_policy_is_the_charts_and_its_pods_are_read
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('            yield from pod_templates(value)\n    elif') == 1, "the mutant's anchor is not unique"
m = s.replace('            yield from pod_templates(value)\n    elif',
              '            pass\n    elif', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: read only a template at the top of an object" test_cilium_policies \
  test_a_workload_a_cronjob_a_pod_and_a_list_are_read
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    return [(r, (r.source, r.env) in written) for r in rd.renderings()]\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    return [(r, (r.source, r.env) in written) for r in rd.renderings()]\n',
              '    return [(r, True) for r in rd.renderings()]\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: read every source as the catalog's" test_cilium_policies \
  test_an_in_tree_overlay_is_written_and_a_chart_is_not
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if not policies:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if not policies:\n',
              '    if policies < 0:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: pass a run that read no policy" test_cilium_policies \
  test_what_cannot_be_read_is_a_refusal_not_a_verdict
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('        return 1\n    print(\n        f"\\nEvery one of') == 1, "the mutant's anchor is not unique"
m = s.replace('        return 1\n    print(\n        f"\\nEvery one of',
              '        return 0\n    print(\n        f"\\nEvery one of', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: report a finding and pass the run" test_cilium_policies \
  test_a_finding_fails_the_run_and_names_the_environment
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if len(owners) > 1:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if len(owners) > 1:\n',
              '    if len(owners) > 99:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: admit a peer that selects several workloads" test_cilium_policies \
  test_a_peer_admitting_two_workloads_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if missing:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if missing:\n',
              '    if False and missing:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: admit a peer without the labels its workload's controller selects by" test_cilium_policies \
  test_a_peer_without_its_workloads_selector_labels_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if pod.selector_unread:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if pod.selector_unread:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: read a workload that selects its pods by expression" test_cilium_policies \
  test_a_workload_selecting_by_expression_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if peers and not named:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if peers and not named:\n',
              '    if False:\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: take a policy that names no workload its peers are for" test_cilium_policies \
  test_a_policy_naming_no_peer_workload_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('sorted(peers - named)') == 1, "the mutant's anchor is not unique"
m = s.replace('sorted(peers - named)',
              'sorted(set[str]())', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: admit a workload the policy does not name" test_cilium_policies \
  test_a_peer_swapped_to_a_workload_the_policy_does_not_name_is_refused
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('sorted(named - peers)') == 1, "the mutant's anchor is not unique"
m = s.replace('sorted(named - peers)',
              'sorted(set[str]())', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: keep a named workload no peer admits" test_cilium_policies \
  test_a_peer_swapped_to_a_workload_the_policy_does_not_name_is_refused test_a_pod_on_clusters_the_policy_cannot_share_is_not_selected
res $F

edit $F <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
assert s.count('    if not isinstance(spec, Mapping) or "template" not in spec:\n') == 1, "the mutant's anchor is not unique"
m = s.replace('    if not isinstance(spec, Mapping) or "template" not in spec:\n',
              '    if not isinstance(spec, Mapping):\n', 1)
assert m != s, "mutation did not land"
p.write_text(m)
PY
rejects "cilium policies: read a selector beside a template that is not the object's own" test_cilium_policies \
  test_a_workloads_controller_selector_is_read_with_its_pods
res $F

echo
echo "── Restored tree must be green again ──"
if ! _suite "${ALL_MODULES[@]}"; then
  echo "  FAIL  the suite is red after restoration — a mutation was left in the tree"
  sed -n '1,40p' "$OUT" | sed 's/^/          /'
  fail=$((fail+1))
else
  echo "  ok    all ${#ALL_MODULES[@]} module(s) green again"
fi

echo
echo "RESULT pass=$pass fail=$fail"

# The floor this harness owes for the same reason the gates owe theirs: with
# every `rejects` line deleted it would report pass=0 fail=0 and exit 0, which is
# a green run over nothing planted.
MIN_PROBES=175
total=$((pass + fail))
if [ "$total" -lt "$MIN_PROBES" ]; then
  echo "FAIL  ran $total probe(s), under the floor of $MIN_PROBES — this harness"
  echo "      planted almost nothing, which is not the same as every test holding."
  exit 2
fi

[ "$fail" -eq 0 ]
