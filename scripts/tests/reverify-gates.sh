#!/usr/bin/env bash
# Re-verify every Tier-1 claim with the tool's OWN exit status.
#
# No pipe stands between a command and the status read from it. Every earlier
# reading that went through `| tail` or `| grep` and then `${PIPESTATUS[0]}`
# printed an EMPTY STRING under zsh, where the array is `pipestatus` and is
# 1-indexed. Those readings measured nothing.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || { echo "Cannot run: $ROOT cannot be entered."; exit 2; }
SP="$(mktemp -d)"

# Backups live OUTSIDE $SP, and that placement is the whole fix. This harness
# plants defects in TRACKED files and restores them afterwards, so between mut
# and res the only copy of a file's original content is the backup. Keeping that
# copy inside the directory the cleanup removes meant the teardown destroyed the
# means of restoration: interrupt the run in that window — a timeout is enough —
# and the trap fired, deleted the scratch dir, and left a planted defect in the
# working tree with nothing able to put it back.
#
# The recovery in practice was `git checkout --`, which works only because these
# victims happen to be tracked. That is luck, not design, and it does not cover a
# harness that mutates something untracked.
BK="$(mktemp -d)"
OUT=$SP/rv.out

# Every file mutated this run, so restoration does not depend on reaching the
# matching `res` call.
MUT_FILES=()

_slot() { printf '%s' "$1" | tr '/' '_'; }

# Back a file up before mutating it. The first mutation of a file wins: a second
# mut on the same path must not overwrite the pristine copy with a mutated one.
mut() {
  local f="$1" s
  s="$(_slot "$f")"
  [ -e "$BK/$s" ] || cp "$f" "$BK/$s"
  case " ${MUT_FILES[*]:-} " in
    *" $f "*) ;;
    *) MUT_FILES+=("$f") ;;
  esac
}

# Idempotent by construction: restoring from the pristine copy is repeatable, so
# an explicit res followed by the trap's sweep is a no-op rather than a conflict.
# Also recreates a file the harness DELETED, which one case does.
res() {
  local f="$1" s
  s="$(_slot "$f")"
  [ -e "$BK/$s" ] && cp "$BK/$s" "$f"
  return 0
}

# Files this harness CREATES rather than edits. mut/res restore a tracked file
# from a backup taken before the edit; a file that did not exist has no backup,
# and leaving one behind after an interrupt makes the next run measure a tree
# nobody wrote. So creation is registered and the same trap removes it.
NEW_FILES=()
add_file() { NEW_FILES+=("$1"); }
drop_file() { rm -f "$1"; }

# plant <file...>: run the Python read from stdin against the files named, to
# plant the defect a probe exists for. Every planting asserts that its edit
# landed, since a chart bump or a pin that moved can take away the text it
# searches for. One that misses leaves the tree as it was, and the gate run next
# passes on a tree nobody planted anything in, which reads as the gate failing
# to reject. So a planting that exits non-zero is recorded, and the `run` after
# it reports the probe as a harness failure without running the gate.
PLANT_FAILED=0
plant() {
  python3 - "$@" || PLANT_FAILED=1
}

restore_all() {
  local f
  for f in "${NEW_FILES[@]:-}"; do [ -n "$f" ] && rm -f "$f"; done
  NEW_FILES=()
  [ "${#MUT_FILES[@]}" -eq 0 ] && return 0
  for f in "${MUT_FILES[@]}"; do res "$f"; done
}

# Restore BEFORE removing anything, and on the signals a timeout or a Ctrl-C
# actually sends — not EXIT alone, which a killed shell never reaches for TERM.
cleanup() { restore_all; rm -rf "$SP" "$BK"; }
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
pass=0; fail=0

# run <want> <label> <cmd...>
#
# 126 and 127 EXACTLY are "not executable" and "not found" — the tool never ran.
# Scoring either as a rejection is the crash-scores-as-catch defect wearing a
# shell costume, and the first draft of this harness did exactly that: an
# off-by-one shift ate the command name and five 127s were reported as green
# rejections.
#
# Only those two. A first draft of the fix rejected everything at or above 126
# and then misread `task`'s own aggregate failure code, 201, as a missing
# binary — a harness rule too broad is its own kind of wrong answer.
run() {
  local want="$1" label="$2"; shift 2
  if [ "$PLANT_FAILED" -ne 0 ]; then
    PLANT_FAILED=0
    printf "  HARNESS %-50s the defect did not land, so the gate was not run\n" "$label"
    fail=$((fail+1)); return
  fi
  "$@" >"$OUT" 2>&1
  local rc=$?
  if [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ]; then
    printf "  HARNESS %-50s rc=%s — the tool did not run; this is not a verdict\n" "$label" "$rc"
    sed -n '1,3p' "$OUT" | sed 's/^/          /'
    fail=$((fail+1)); return
  fi
  # grep answers four ways: 0 matched, 1 definitely did not, >=2 the search
  # itself failed, 127 absent. An `if grep` has two branches, so everything
  # above 1 lands in the did-not-match one and an absent grep would delete this
  # crash check silently — the check that exists because a gate which CRASHES
  # exits non-zero and is otherwise indistinguishable from one that rejected the
  # tree. Require the definite outcome; treat anything else as harness failure
  # and name the status.
  grep -qE "Traceback \(most recent call last\)|^panic: " "$OUT"
  local grc=$?
  if [ "$grc" -eq 0 ]; then
    printf "  HARNESS %-50s rc=%s — CRASHED, not rejected\n" "$label" "$rc"
    fail=$((fail+1)); return
  elif [ "$grc" -ne 1 ]; then
    printf "  HARNESS %-50s crash-scan itself failed (grep exited %s); no verdict\n" "$label" "$grc"
    fail=$((fail+1)); return
  fi
  # On a FAIL the captured output is the only thing that can name a cause: the
  # branch itself carries a label and an integer, and `run 0 "task validate"`
  # fronts an aggregate of parallel gates where rc=1 does not say which one
  # rejected. $OUT is truncated by the next `run` and removed by the EXIT trap,
  # so a status printed without it is the last chance to know why.
  if [ "$want" = "nonzero" ]; then
    if [ "$rc" -ne 0 ]; then printf "  ok    %-52s rc=%s\n" "$label" "$rc"; pass=$((pass+1));
    else printf "  FAIL  %-52s rc=0 (wanted non-zero)\n" "$label"; sed 's/^/          /' "$OUT"; fail=$((fail+1)); fi
  else
    if [ "$rc" -eq "$want" ]; then printf "  ok    %-52s rc=%s\n" "$label" "$rc"; pass=$((pass+1));
    else printf "  FAIL  %-52s rc=%s (wanted %s)\n" "$label" "$rc" "$want"; sed 's/^/          /' "$OUT"; fail=$((fail+1)); fi
  fi
}

echo "── Clean tree: every gate must ACCEPT ──"
run 0 "task validate" task validate
run 0 "controls floor" ./scripts/tests/controls.py
run 0 "check-workflows.sh (zizmor)" ./scripts/check-workflows.sh
run 0 "check-image-pins.py" ./scripts/check-image-pins.py

run 0 "check-renovate-coverage.py" ./scripts/check-renovate-coverage.py
run 0 "check-ai-config.py" ./scripts/check-ai-config.py
run 0 "check-alert-severity-routes.py" ./scripts/check-alert-severity-routes.py
run 0 "check-env-coverage.py" ./scripts/check-env-coverage.py
run 0 "check-burn-rate-budgets.py" ./scripts/check-burn-rate-budgets.py
run 0 "check-secret-store-refs.py" ./scripts/check-secret-store-refs.py
run 0 "check-directory-manifest-size.py" ./scripts/check-directory-manifest-size.py
run 0 "check-lb-scheme-inputs.py" ./scripts/check-lb-scheme-inputs.py
run 0 "check-named-things.py" ./scripts/check-named-things.py
run 0 "check-policy-validity.py" ./scripts/check-policy-validity.py
run 0 "no-placeholders.sh" ./scripts/no-placeholders.sh
run 0 "check-platform-crs --self-test" ./scripts/check-platform-crs.py --self-test
run 0 "check-chart-deprecation --self-test" ./scripts/check-chart-deprecation.py --self-test
run 0 "kyverno test" kyverno test policies/kyverno/tests
run 0 "check-digest-rewrite.sh" ./scripts/check-digest-rewrite.sh
run 0 "gitleaks dir (CI invocation)" gitleaks dir . --redact
run 0 "yamllint" yamllint -c .yamllint.yaml .

echo
echo "── Known-bad fed in: every gate must REJECT ──"



# Both readiness-checker pins, the test hook's top-level block and the
# webhooksCleanup hook's image, moved to a tag that moves. Deleting them unpins
# nothing any more: since chart 3.10, kyverno sets the tag to its own
# appVersion, so the render stays pinned and the gate is right to pass. Matched
# by shape rather than by version, so a chart bump that moves the pins leaves
# this mutation landing.
F=addons/security/kyverno/values.yaml; mut $F
plant "$F" <<'PY'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
pin=r"(\n(?:test|webhooksCleanup):\n(?:  [^\n]*\n)*?  image:\n    tag: )v\d+\.\d+\.\d+\n"
m,n=re.subn(pin, r"\1latest\n", s)
assert n==2, f"mutation did not land: {n} of the 2 readiness-checker pins moved"
p.write_text(m)
print("   both readiness-checker hooks on tag latest")
PY
run nonzero "image-pins: a readiness-checker on a moving tag" ./scripts/check-image-pins.py
res $F

# What the gate cannot read is not therefore absent, and the two ways it can
# fail to read are two verdicts. A reference the classifier cannot place is a
# chart that rendered and a question this gate owes an answer to; a chart that
# did not render leaves the fleet's image set unknown.
#
# The digest form is the one the gate's own remediation recommends. Written with
# no tag it matched neither tag alternative, so the whole reference yielded only
# its `sha256:<hex>` tail — a single-segment shape a declaration by that name
# passed over.
F=addons/networking/external-dns/values.yaml; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
a="podAnnotations:\n"
assert a in s, "podAnnotations anchor not found"
ref="ghcr.io/example/probe-worker@sha256:" + "9f8e" + "a"*60
m=s.replace(a, a + f'  probe/image: "{ref}"\n', 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print(f"   planted {ref[:52]}...")
PY
run nonzero "image-pins: a digest-only reference nothing declares" ./scripts/check-image-pins.py
res $F

# A chart that contributes no images and is DECLARED to contribute none, so the
# per-chart floor passes over it and the unrendered verdict is what is being
# read. Any other chart would be caught by the floor first, which would score
# this probe green for a reason it did not plant.
F=addons/ai-platform/envoy-ai-gateway-crds/values.yaml; mut $F
printf '\nbroken: [unclosed\n' >> $F
echo "   planted unparseable values for a chart declared imageless"
run nonzero "image-pins: a chart that did not render cannot report a clean fleet" ./scripts/check-image-pins.py
res $F

F=applicationsets/addons-agent-operator.yaml; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("oci://ghcr.io/nanohype/eks-agent-platform/charts/operator",
            "oci://ghcr.io/nanohype/eks-agent-platform/charts",1)
assert m!=s, "mutation did not land"
p.write_text(m)
PY
run nonzero "renovate-coverage: tidied OCI repoURL" ./scripts/check-renovate-coverage.py
res $F

# Coverage is REACH, not attribution. A manager on enabledManagers is one
# Renovate runs; managerFilePatterns decides which files it opens. Pointing one
# manager at a path this repo does not have is valid config that opens nothing —
# the schema passes, no lookup is attempted so the Dependency Dashboard reports
# nothing, and the only symptom is a version that stops moving. Each of these
# repoints ONE manager: repointing them all at once is a failure any pooled
# check would also catch, while repointing one leaves every other manager
# matching, which is the shape a pooled check reports as covered.
F=renovate.json; mut $F
plant "$F" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]); c=json.loads(p.read_text())
c["pip-compile"]["managerFilePatterns"]=["/^locks/requirements\\.txt$/"]
p.write_text(json.dumps(c,indent=2)+"\n")
print("   pip-compile ->", c["pip-compile"]["managerFilePatterns"])
PY
run nonzero "renovate-coverage: pip-compile reaches no file" ./scripts/check-renovate-coverage.py
res $F

F=renovate.json; mut $F
plant "$F" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]); c=json.loads(p.read_text())
c["customManagers"][0]["managerFilePatterns"]=["/^nowhere/[^/]+$/"]
p.write_text(json.dumps(c,indent=2)+"\n")
print("   customManagers[0] ->", c["customManagers"][0]["managerFilePatterns"])
PY
run nonzero "renovate-coverage: one customManager reaches no file" ./scripts/check-renovate-coverage.py
res $F

# A manager resting on the default shipped inside the Renovate package. The
# record scripts/renovate-manager-defaults.json holds is what makes these
# provable offline, and configuring one is how a repo narrows what it reads.
F=renovate.json; mut $F
plant "$F" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]); c=json.loads(p.read_text())
c["github-actions"]={"managerFilePatterns":["/^workflows/[^/]+\\.ya?ml$/"]}
p.write_text(json.dumps(c,indent=2)+"\n")
print("   github-actions ->", c["github-actions"]["managerFilePatterns"])
PY
run nonzero "renovate-coverage: github-actions narrowed off .github/workflows" ./scripts/check-renovate-coverage.py
res $F

# The naturally-shaped one: no config edit at all. A job installs a second
# lockfile, two pins are derived from it, and the pip-compile pattern that
# reaches requirements.txt reaches nothing else.
F=.github/workflows/ci.yml; mut $F
add_file requirements-dev.txt
printf 'pytest==8.4.2\nhypothesis==6.140.3\n' > requirements-dev.txt
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
cmd="pip install --require-hashes -r requirements.txt"
a=f"        run: {cmd}\n"
assert a in s, "install step anchor not found"
m=s.replace(a, f"        run: |\n          {cmd}\n          pip install -r requirements-dev.txt\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   added: pip install -r requirements-dev.txt")
PY
run nonzero "renovate-coverage: a second lockfile no pattern reaches" ./scripts/check-renovate-coverage.py
drop_file requirements-dev.txt
res $F

# A version file for a runtime nobody wrote a reader for. Recognised by shape,
# so it is SEEN and unattributable — which is a different answer from absent and
# exits 2 rather than passing over it. Ruby because this repository installs no
# Ruby: every runtime with a reader is one a workflow here resolves, so a probe
# has to name one that is not.
F=.github/workflows/ci.yml; mut $F
add_file .ruby-version
printf '3.4.1\n' > .ruby-version
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
a="      - name: No unfilled placeholders in deploy config\n"
assert a in s, "step anchor not found"
step=("      - name: Probe ruby setup\n"
      "        uses: ruby/setup-ruby@v1\n"
      "        with:\n"
      "          ruby-version-file: .ruby-version\n\n")
m=s.replace(a, step+a, 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   added: a setup-ruby step reading .ruby-version")
PY
run 2 "renovate-coverage: a version file for an unread runtime" ./scripts/check-renovate-coverage.py
drop_file .ruby-version
res $F

# The refusal, kept as its own probe because it is the one that holds when
# everything else is unavailable. scripts/check-renovate-defaults.mjs needs the
# Renovate package, which this repository does not vendor — so here it can
# resolve nothing, and the answer must be EXACTLY 2. Exit 0 would be a green run
# over nothing compared; exit 1 would call it a defect in a tree it never read.
run 2 "renovate-defaults: nothing resolved is a refusal, not a verdict" \
  node scripts/check-renovate-defaults.mjs

# The Node the renovate-coverage job installs is read from .node-version, and
# the coverage gate derives a pin from it. Delete the file the workflow names
# and what that step installs is unknown, which is not the same as unpinned.
F=.node-version; mut $F; rm -f $F
run 2 "renovate-coverage: the version file a setup step names is gone" \
  ./scripts/check-renovate-coverage.py
res $F

F=addons/ai-platform/agent-platform/base/platform.yaml; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("      modelId: us.anthropic.claude-sonnet-5",
            "      modelId: global.anthropic.claude-sonnet-5",1)
assert m!=s and "global.anthropic" in m, "mutation did not land"
p.write_text(m)
PY
run nonzero "ai-config: global. geo prefix" ./scripts/check-ai-config.py
res $F

# A rule labelled to page is asking for a human to be woken, and Grafana keeps
# that promise by matching the label against a route. Relabelled to a severity
# the tree does not route, the rule still parses, still evaluates and still
# changes state in the alert list — and falls to the root receiver instead of
# the destination it asked for. The rule and the policy never name each other,
# so nothing else in this tree can see it.
F=dashboards/agent-platform/alerting/agent-operator.yaml; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        severity: page\n", "        severity: urgent\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   relabelled one rule severity: page -> urgent")
PY
run nonzero "alert-severity-routes: a severity the tree does not route" \
  ./scripts/check-alert-severity-routes.py
res $F

# The other direction, and the one that rots: a destination nothing reaches.
F=dashboards/base/alerting/notification-policy.yaml; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("      - receiver: platform-page\n", "      - receiver: platform-paige\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   misspelled the receiver one route delivers to")
PY
run nonzero "alert-severity-routes: a route to a contact point nobody declares" \
  ./scripts/check-alert-severity-routes.py
res $F

# The other field the CRD takes. The tree renders and matches the same labels,
# and Grafana refuses it whole, because the operator sends these as objects and
# its API reads strings.
F=dashboards/base/alerting/notification-policy.yaml; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace('        object_matchers:\n          - [severity, "=", ticket]\n',
            '        matchers:\n          - {name: severity, value: ticket, isEqual: true, isRegex: false}\n', 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   wrote one route with matchers, which Grafana refuses")
PY
run nonzero "alert-severity-routes: a route written with matchers" \
  ./scripts/check-alert-severity-routes.py
res $F

# The routing tree stops being delivered without moving, being edited, or
# failing to render. Every earlier check here still passes on this tree: the
# rules are labelled, the routes match, the contact points are declared. What a
# cluster receives is the rule groups and nothing to match them against.
F=dashboards/base/kustomization.yaml; mut $F
plant "$F" <<'PYX'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("  - alerting/notification-policy.yaml\n", "", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the notification policy from the kustomization's resources")
PYX
run nonzero "alert-severity-routes: the routing tree stops shipping" \
  ./scripts/check-alert-severity-routes.py
res $F

# The roots land on different clusters, and a rule is matched against the tree
# on its own cluster. A generator that drops the full-tier label sends the hub's
# rule groups to hub clusters on the floor tier too, where dashboards/base and
# its routing tree never land.
F=applicationsets/dashboards.yaml; mut $F
plant "$F" <<'PYH'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("                  observability/tier: full\n                  environment: hub\n", "                  environment: hub\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped observability/tier: full from the hub root's generator")
PYH
run nonzero "alert-severity-routes: a root of rules lands where the routing tree does not" \
  ./scripts/check-alert-severity-routes.py
res $F

# Every alert gate reads a root's rules from its alerting directory. A rule group
# listed beside a root's boards is delivered like any other and none of them
# opens it, so a root with no such directory is read for one too.
F=dashboards/spokes/addons/kyverno.yaml; mut $F
plant "$F" <<'PYR'
import pathlib,sys,yaml
p=pathlib.Path(sys.argv[1])
assert not (p.parent.parent/"alerting").exists(), "dashboards/spokes has an alerting directory"
docs=yaml.safe_load_all(pathlib.Path("dashboards/falco/alerting/falco.yaml").read_text())
group=next(d for d in docs if d and d["kind"]=="GrafanaAlertRuleGroup")
group["metadata"]["name"]="stray"
p.write_text(p.read_text()+"---\n"+yaml.safe_dump(group))
print("   a rule group sits beside the Kyverno board")
PYR
run 1 "alert-severity-routes: a rule group beside a root's boards" \
  ./scripts/check-alert-severity-routes.py
res $F

# Each root reaches clusters only through its own generator, and the tree's roots
# are held to the generators: one deleted takes its root off every cluster, and
# the gates reading the roots refuse rather than read one fewer.
F=applicationsets/dashboards.yaml; mut $F
plant "$F" <<'PYD'
import pathlib,sys,yaml
p=pathlib.Path(sys.argv[1]); doc=yaml.safe_load(p.read_text())
gone=doc["spec"]["generators"].pop(0)
path=gone["matrix"]["generators"][1]["list"]["elements"][0]["path"]
assert path=="dashboards/base", f"generator 0 delivers {path}, not dashboards/base"
p.write_text(yaml.safe_dump(doc))
print("   deleted the generator delivering dashboards/base")
PYD
run nonzero "dashboard roots: the generator delivering dashboards/base is deleted" \
  ./scripts/check-alert-severity-routes.py
res $F

F=applicationsets/dashboards.yaml; mut $F
plant "$F" <<'PYD'
import pathlib,sys,yaml
p=pathlib.Path(sys.argv[1]); doc=yaml.safe_load(p.read_text())
gone=doc["spec"]["generators"].pop(1)
path=gone["matrix"]["generators"][1]["list"]["elements"][0]["path"]
assert path=="dashboards/hub", f"generator 1 delivers {path}, not dashboards/hub"
p.write_text(yaml.safe_dump(doc))
print("   deleted the generator delivering dashboards/hub")
PYD
run nonzero "dashboard roots: the generator delivering dashboards/hub is deleted" \
  ./scripts/check-alert-severity-routes.py
res $F

F=applicationsets/dashboards.yaml; mut $F
plant "$F" <<'PYD'
import pathlib,sys,yaml
p=pathlib.Path(sys.argv[1]); doc=yaml.safe_load(p.read_text())
gone=doc["spec"]["generators"].pop(2)
path=gone["matrix"]["generators"][1]["list"]["elements"][0]["path"]
assert path=="dashboards/agent-platform", f"generator 2 delivers {path}, not dashboards/agent-platform"
p.write_text(yaml.safe_dump(doc))
print("   deleted the generator delivering dashboards/agent-platform")
PYD
run nonzero "dashboard roots: the generator delivering dashboards/agent-platform is deleted" \
  ./scripts/check-alert-severity-routes.py
res $F

# A board or rule group lands where its root's generator places it, and the
# system it reads where that system's ApplicationSet does. Each plant moves one
# side and leaves the other where it was, and every file still renders.
F=applicationsets/dashboards.yaml; mut $F
plant "$F" <<'PYP'
import pathlib,sys,yaml
p=pathlib.Path(sys.argv[1]); doc=yaml.safe_load(p.read_text())
gens=[g for g in doc["spec"]["generators"] if g["matrix"]["generators"][1]["list"]["elements"][0]["path"]=="dashboards/spokes"]
assert len(gens)==1, f"{len(gens)} generators deliver dashboards/spokes"
selector=gens[0]["matrix"]["generators"][0]["clusters"]["selector"]
assert selector.pop("matchExpressions", None), "the spokes generator leaves out no cluster"
p.write_text(yaml.safe_dump(doc))
print("   the generator delivering dashboards/spokes no longer leaves out the hub")
PYP
run 1 "dashboard placement: the spoke systems' boards reach the hub" \
  ./scripts/check-dashboard-placement.py
res $F

F=applicationsets/dashboards.yaml; mut $F
plant "$F" <<'PYP'
import pathlib,sys,yaml
p=pathlib.Path(sys.argv[1]); doc=yaml.safe_load(p.read_text())
gens=[g for g in doc["spec"]["generators"] if g["matrix"]["generators"][1]["list"]["elements"][0]["path"]=="dashboards/velero"]
assert len(gens)==1, f"{len(gens)} generators deliver dashboards/velero"
(requirement,)=gens[0]["matrix"]["generators"][0]["clusters"]["selector"]["matchExpressions"]
assert "development" in requirement["values"], requirement
requirement["values"].remove("development")
p.write_text(yaml.safe_dump(doc))
print("   the generator delivering dashboards/velero reaches development")
PYP
run 1 "dashboard placement: Velero's board reaches development" \
  ./scripts/check-dashboard-placement.py
res $F

F=applicationsets/addons-velero.yaml; mut $F
plant "$F" <<'PYP'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m,n=re.subn(r"(\n(\s*)- hub\n)\2- development\n", r"\1", s)
assert n==1, f"{n} exclusions of development beside the hub's"
p.write_text(m)
print("   addons-velero.yaml installs Velero in development too")
PYP
run 1 "dashboard placement: Velero reaches development and its board does not" \
  ./scripts/check-dashboard-placement.py
res $F

# The hub runs Cilium as well, installed by landing-zone and not by an
# ApplicationSet here, so its boards in the spokes' root would leave the hub
# running it with none.
F=dashboards/base/kustomization.yaml; mut $F; mut dashboards/spokes/addons/kyverno.yaml
plant "$F" dashboards/spokes/addons/kyverno.yaml <<'PYP'
import pathlib,sys
base,spokes=map(pathlib.Path,sys.argv[1:]); s=base.read_text()
line="  - platform/cilium-overview.yaml\n"
assert s.count(line)==1, "dashboards/base does not list the Cilium board"
base.write_text(s.replace(line,""))
spokes.write_text(spokes.read_text()+"---\n"+(base.parent/"platform/cilium-overview.yaml").read_text())
print("   the Cilium board lands on the spokes alone")
PYP
run 1 "dashboard placement: the hub runs Cilium with no board for it" \
  ./scripts/check-dashboard-placement.py
res dashboards/spokes/addons/kyverno.yaml
res $F

# Only the full tier runs a grafana-operator, so a root landing past it is an
# Application that cannot sync.
F=applicationsets/dashboards.yaml; mut $F
plant "$F" <<'PYP'
import pathlib,sys,yaml
p=pathlib.Path(sys.argv[1]); doc=yaml.safe_load(p.read_text())
gens=[g for g in doc["spec"]["generators"] if g["matrix"]["generators"][1]["list"]["elements"][0]["path"]=="dashboards/spokes"]
assert len(gens)==1, f"{len(gens)} generators deliver dashboards/spokes"
labels=gens[0]["matrix"]["generators"][0]["clusters"]["selector"]["matchLabels"]
assert labels.pop("observability/tier", None)=="full", labels
p.write_text(yaml.safe_dump(doc))
print("   the generator delivering dashboards/spokes reaches floor-tier clusters")
PYP
run 1 "dashboard placement: a root lands past the full tier" \
  ./scripts/check-dashboard-placement.py
res $F

# Two roots land on one spoke, and an object both render is one two Applications
# claim there.
F=dashboards/spokes/addons/kyverno.yaml; mut $F
plant "$F" <<'PYP'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); board=pathlib.Path("dashboards/falco/addons/falco.yaml").read_text()
assert "kind: GrafanaDashboard" in board, "dashboards/falco has no board"
p.write_text(p.read_text()+"---\n"+board)
print("   the Falco board sits in dashboards/spokes as well")
PYP
run 1 "dashboard placement: one board in two roots on one cluster" \
  ./scripts/check-dashboard-placement.py
res $F

F=dashboards/base/platform/cert-manager.yaml; mut $F
plant "$F" <<'PYP'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m,n=re.subn(r"\n    nanohype\.dev/system: [^\n]*", "", s)
assert n==1, f"{n} system annotations"
p.write_text(m)
print("   the cert-manager board names no system")
PYP
run 1 "dashboard placement: a board naming no system" \
  ./scripts/check-dashboard-placement.py
res $F

# A consumer retries without end, so once its waits reach the cap, the cap is how
# often it tries. With none the waits grow without bound, and with a day's a
# consumer whose CRDs have arrived waits up to a day to sync. Each passed the
# sync-wave gate while it held only the limit.
F=applicationsets/kyverno-policies.yaml; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("            maxDuration: 3m\n", '            maxDuration: "0"\n', 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   kyverno-policies.yaml: the consumer retry's cap removed")
PY
run nonzero "sync waves: a consumer retrying without end, uncapped" ./scripts/check-sync-waves.py
res $F

F=applicationsets/kyverno-policies.yaml; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("            maxDuration: 3m\n", "            maxDuration: 24h\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   kyverno-policies.yaml: the consumer retry capped at a day")
PY
run nonzero "sync waves: a consumer retrying without end, capped at a day" ./scripts/check-sync-waves.py
res $F

# Falco's policy, held to the pods the fleet renders: each of these is accepted by
# the API server and every schema, and each passed every gate before the Cilium
# policy gate. A selector or peer no pod carries holds or admits nothing; `all`
# reaches past the node; Cilium reads port 0 as every port.
F=addons/security/falco-resources/base/ciliumnetworkpolicy.yaml; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("      app.kubernetes.io/name: falco\n", "      app.kubernetes.io/name: falko\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   falco-resources: the endpointSelector's Falco label misspelt")
PY
run 1 "cilium policies: a selector the Falco pods do not carry" ./scripts/check-cilium-policies.py
res $F

F=addons/security/falco-resources/base/ciliumnetworkpolicy.yaml; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("            component: agent-collector\n", "            component: gateway-collector\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   falco-resources: the scraper's component changed")
PY
run 1 "cilium policies: a scraper component no agent pod carries" ./scripts/check-cilium-policies.py
res $F

F=addons/security/falco-resources/base/ciliumnetworkpolicy.yaml; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("            k8s:io.kubernetes.pod.namespace: otel-agent\n", "            k8s:io.kubernetes.pod.namespace: monitoring\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   falco-resources: the scraper's namespace changed")
PY
run 1 "cilium policies: a scraper namespace the agent does not run in" ./scripts/check-cilium-policies.py
res $F

F=addons/security/falco-resources/base/ciliumnetworkpolicy.yaml; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        - host\n", "        - host\n        - all\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   falco-resources: fromEntities widened to all")
PY
run 1 "cilium policies: every entity admitted beside the node" ./scripts/check-cilium-policies.py
res $F

F=addons/security/falco-resources/base/ciliumnetworkpolicy.yaml; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("            - port: \"8765\"\n              protocol: TCP\n    - fromEndpoints:", "            - port: \"0\"\n              protocol: TCP\n    - fromEndpoints:", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   falco-resources: the node's port widened to 0")
PY
run 1 "cilium policies: the probe port widened to every port" ./scripts/check-cilium-policies.py
res $F

# Each peer is held to the one workload the policy names, by the labels that
# workload's controller selects its pods by. Each of these still selects a
# pod that exists, so the checks above pass them.

F=addons/security/falco-resources/base/ciliumnetworkpolicy.yaml; mut $F
plant "$F" <<'PYP'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("            k8s:io.kubernetes.pod.namespace: otel-agent\n            app.kubernetes.io/name: opentelemetry-collector\n            app.kubernetes.io/instance: otel-agent\n            component: agent-collector\n", "            k8s:io.kubernetes.pod.namespace: falco\n            app.kubernetes.io/name: falco\n            app.kubernetes.io/instance: falco\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   falco-resources: the scraper peer swapped to Falco's own pods")
PYP
run 1 "cilium policies: a peer swapped to a workload the policy does not name" ./scripts/check-cilium-policies.py
res $F

F=addons/security/falco-resources/base/ciliumnetworkpolicy.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("            k8s:io.kubernetes.pod.namespace: otel-agent\n            app.kubernetes.io/name: opentelemetry-collector\n            app.kubernetes.io/instance: otel-agent\n            component: agent-collector\n", "            k8s:io.kubernetes.pod.namespace: otel-agent\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   falco-resources: the scraper peer narrowed to the agent's namespace")
PYQ
run 1 "cilium policies: a peer narrowed to its namespace alone" ./scripts/check-cilium-policies.py
res $F

F=addons/security/falco-resources/base/ciliumnetworkpolicy.yaml; mut $F
plant "$F" <<'PYR'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("            k8s:io.kubernetes.pod.namespace: otel-agent\n            app.kubernetes.io/name: opentelemetry-collector\n            app.kubernetes.io/instance: otel-agent\n            component: agent-collector\n", "            k8s:io.kubernetes.pod.namespace: falco\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   falco-resources: the scraper peer narrowed to Falco's namespace")
PYR
run 1 "cilium policies: a peer admitting every workload in a namespace" ./scripts/check-cilium-policies.py
res $F

# The number an on-call reads first. The expression stays correct and only the
# sentence changes, which is every rule-level validation's blind spot.
F=dashboards/agent-platform/alerting/agent-operator.yaml; mut $F
plant "$F" <<'PYX'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("budget burning slowest (10% in 3d)", "budget burning (100% over 3d)", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   claimed the 3d tier consumes the whole budget")
PYX
run nonzero "burn-rate-budgets: a summary claiming a budget its expression does not spend" \
  ./scripts/check-burn-rate-budgets.py
res $F

# The other term, and the one that lives outside the alerting directory. The
# dashboard is unedited and still renders; it is simply no longer in the
# kustomization's resources. The rules ship and burn, the panel measuring what
# they burn against does not, and every figure is then anchored to a document no
# cluster receives.
F=dashboards/agent-platform/kustomization.yaml; mut $F
plant "$F" <<'PYZ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("  - platform/agent-operator.yaml\n", "", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the panel measuring the objective from the kustomization")
PYZ
run nonzero "burn-rate-budgets: the panel measuring the objective stops shipping" \
  ./scripts/check-burn-rate-budgets.py
res $F

# A floor under a rate replaces it in a quiet window, and the ratio then reads
# wrong while the rule parses, evaluates and passes its tests at real traffic.
F=dashboards/hub/alerting/portal.yaml; mut $F
plant "$F" <<'PYR'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m,n=re.subn(r"/ \((sum\(rate\(portal_http_request_duration_seconds_count\[1h\]\)\)) > 0\)", r"/ clamp_min(\1, 0.001)", s, count=1)
assert n==1, f"{n} positive-filtered 1h denominators"
p.write_text(m)
print("   portal.yaml: the fast burn's 1h denominator floored at 0.001/s")
PYR
run 1 "rate denominators: a ratio divides by a floored rate" \
  ./scripts/check-rate-denominators.py
res $F

# A filter above zero is that floor written another way: a quieter window has no
# ratio, and the rule stays silent in it with every request failing.
F=dashboards/hub/alerting/portal.yaml; mut $F
plant "$F" <<'PYR'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m,n=re.subn(r"/ \((sum\(rate\(portal_http_request_duration_seconds_count\[1h\]\)\)) > 0\)", r"/ (\1 > 0.05)", s, count=1)
assert n==1, f"{n} positive-filtered 1h denominators"
p.write_text(m)
print("   portal.yaml: the fast burn's 1h denominator kept above 0.05/s alone")
PYR
run 1 "rate denominators: a ratio divides by a rate filtered above zero" \
  ./scripts/check-rate-denominators.py
res $F

# A tile over the board's time range keeps the last ratio it had after its window
# has emptied, and nothing on the board says how old it is. The board is found by
# name, so the plant lands whichever root delivers it.
F=$(git ls-files 'dashboards/*/platform/portal.yaml'); mut "$F"
plant "$F" <<'PYR'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m,n=re.subn(r'(\[1h\]\)\) > 0\)\) / 0\.001"), "instant": true', r"\1", s, count=1)
assert n==1, f"{n} instant queries of the 1h burn"
p.write_text(m)
print("   portal.yaml: the 1h burn's tile queries the board's time range")
PYR
run 1 "rate denominators: a tile shows a ratio from a range query" \
  ./scripts/check-rate-denominators.py
res "$F"

# The two states a rule takes when its query cannot be judged. Each is one word
# on the rule, every query and threshold around it unchanged, so the rule still
# fires in each of its tests; what moves is what an empty or a failed query does
# on a cluster. The rule-test gate models the one state of each that the tests
# speak for, and refuses the rest.
F=dashboards/falco/alerting/falco.yaml; mut $F
plant "$F" <<'PYN'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
i=s.index("title: FalcoMetricsAbsent"); j=s.index("noDataState: OK", i)
m=s[:j]+"noDataState: Alerting"+s[j+len("noDataState: OK"):]
assert m!=s, "mutation did not land"
p.write_text(m)
print("   FalcoMetricsAbsent fires on a query with no series")
PYN
run nonzero "alert rule tests: a rule an empty query fires" \
  ./scripts/check-alert-rule-tests.py
res $F

F=dashboards/falco/alerting/falco.yaml; mut $F
plant "$F" <<'PYE'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
i=s.index("title: FalcoMetricsAbsent"); j=s.index("execErrState: Error", i)
m=s[:j]+"execErrState: OK"+s[j+len("execErrState: Error"):]
assert m!=s, "mutation did not land"
p.write_text(m)
print("   FalcoMetricsAbsent clears on a query that fails")
PYE
run nonzero "alert rule tests: a rule a failed query clears" \
  ./scripts/check-alert-rule-tests.py
res $F

# The store is renamed and the eight references that name it are not. Nothing
# else in this tree sees it: helm renders, kustomize builds, kubeconform passes,
# and the ExternalSecrets record SecretSyncedError on an object nothing in the
# install path reads.
F=addons/bootstrap/secret-stores/cluster-secret-store.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("  name: aws-secrets-manager\n", "  name: aws-sm\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   renamed the ClusterSecretStore the whole catalog references")
PYQ
run nonzero "secret-store-refs: the store is renamed and nothing follows it" \
  ./scripts/check-secret-store-refs.py
res $F

# The reference kustomize will not fail on. An unmatched patch target is not an
# error: the build exits 0 and emits the base, so every cluster keeps us-west-2
# and looks its secrets up in the wrong region.
F=applicationsets/secret-stores.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("                name: aws-secrets-manager\n",
            "                name: aws-secretsmanager\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   pointed the region patch at a store that does not exist")
PYQ
run nonzero "secret-store-refs: an ApplicationSet patch target stops matching" \
  ./scripts/check-secret-store-refs.py
res $F

# The published half. A contract that has drifted from the manifest is worse
# than none, because the repositories asserting against it pass.
F=contracts/secret-store.json; mut $F
plant "$F" <<'PYQ'
import pathlib,sys,json
p=pathlib.Path(sys.argv[1]); d=json.loads(p.read_text())
d["clusterSecretStore"]["name"]="aws-secretsmanager"
p.write_text(json.dumps(d, indent=2)+"\n")
print("   hand-edited the published contract away from the manifest")
PYQ
run nonzero "secret-store-refs: the published contract drifts from the tree" \
  ./scripts/check-secret-store-refs.py
res $F

# The store's scope. A tenant naming the cluster store reads whatever the
# External Secrets controller's identity can read, and nothing at sync time
# says so: the store is valid with any conditions or none.
F=addons/bootstrap/secret-stores/cluster-secret-store.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys,re
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=re.sub(r"  conditions:\n(?:    .*\n)+", "", s, count=1)
assert m!=s and "conditions:" not in m, "mutation did not land"
p.write_text(m)
print("   dropped the conditions, so the store admits every namespace")
PYQ
run nonzero "secret-store-refs: the store admits a tenant's namespace" \
  ./scripts/check-secret-store-refs.py
res $F

F=addons/bootstrap/secret-stores/cluster-secret-store.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("            values: [tenant]\n", "            values: [tenants]\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   refused a component label no tenant namespace carries")
PYQ
run nonzero "secret-store-refs: one condition stops refusing a tenant's namespace" \
  ./scripts/check-secret-store-refs.py
res $F

F=applicationsets/secret-stores.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("                  path: /spec/provider/aws/region\n",
            "                  path: /spec/conditions\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   pointed the per-cluster patch at the store's conditions")
PYQ
run nonzero "secret-store-refs: an ApplicationSet patch rewrites the store's conditions" \
  ./scripts/check-secret-store-refs.py
res $F

# The conditions keep the cluster store out of a tenant's namespace, and mean
# nothing while a tenant can write any External Secrets kind, each of which
# reaches Secrets Manager with the controller's role. Each planting leaves the
# refusal in a shape that misses some of them, or holds a teardown.
F=policies/kyverno/identity/base/restrict-tenant-external-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); assert p.exists(), "mutation did not land"
p.unlink()
print("   removed the policy refusing a tenant every External Secrets kind")
PYQ
run nonzero "secret-store-refs: nothing refuses a tenant an External Secrets kind" \
  ./scripts/check-secret-store-refs.py
res $F

F=policies/kyverno/identity/base/restrict-tenant-external-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("  validationActions: [Deny]\n", "  validationActions: [Audit]\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   set the refusal to Audit")
PYQ
run nonzero "secret-store-refs: the External Secrets refusal only audits" \
  ./scripts/check-secret-store-refs.py
res $F

F=policies/kyverno/identity/base/restrict-tenant-external-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        app.kubernetes.io/component: tenant\n", "        app.kubernetes.io/component: tenants\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   selected a component label no tenant namespace carries")
PYQ
run nonzero "secret-store-refs: the External Secrets refusal selects no tenant's namespace" \
  ./scripts/check-secret-store-refs.py
res $F

F=policies/kyverno/identity/base/restrict-tenant-external-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace('      - apiGroups: ["*"]\n', "      - apiGroups: [external-secrets.io, generators.external-secrets.io]\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   named today's two groups rather than matching every one")
PYQ
run nonzero "secret-store-refs: the External Secrets refusal names today's groups" \
  ./scripts/check-secret-store-refs.py
res $F

F=policies/kyverno/identity/base/restrict-tenant-external-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        operations: [CREATE, UPDATE]\n", "        operations: [CREATE]\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   matched creates alone")
PYQ
run nonzero "secret-store-refs: the External Secrets refusal leaves updates through" \
  ./scripts/check-secret-store-refs.py
res $F

F=policies/kyverno/identity/base/restrict-tenant-external-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        operations: [CREATE, UPDATE]\n", "        operations: [CREATE, UPDATE, DELETE]\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   matched deletes as well")
PYQ
run nonzero "secret-store-refs: the External Secrets refusal holds a tenant's teardown" \
  ./scripts/check-secret-store-refs.py
res $F

F=policies/kyverno/identity/base/restrict-tenant-external-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        resources: [\"*\"]\n        scope: Namespaced\n", "        resources: [\"*\"]\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the scope, so the rule reaches cluster-scoped kinds")
PYQ
run nonzero "secret-store-refs: the External Secrets refusal reaches the cluster store" \
  ./scripts/check-secret-store-refs.py
res $F

# The configuration the incident arrived under. Nothing about the source
# changes — same eight files, same pin — only the ceiling the host is
# configured for, and at the one ArgoCD ships with the repo-server refuses to
# generate the Application at all.
F=contracts/repo-server.json; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace('"maxCombinedDirectoryManifestsSize": "20M"',
            '"maxCombinedDirectoryManifestsSize": "10M"', 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   lowered the ceiling to the one argocd-repo-server ships with")
PYQ
run nonzero "directory-manifest-size: the host is configured below what the catalog needs" \
  ./scripts/check-directory-manifest-size.py
res $F

# The shape a Renovate pull request has. Moving the tag changes what the
# repo-server would combine, and the recorded measurement was taken against the
# tag that was there before — so a bump that grows the directory past the
# ceiling has to land its new size in the same diff. The pin is found by shape
# and moved by one patch release, so a bump that moves it leaves this mutation
# landing.
F=applicationsets/argo-workflows-crds.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
pin=re.compile(r"^(\s*targetRevision: \S*?)(\d+)\.(\d+)\.(\d+)$", re.M)
found=pin.findall(s)
assert len(found)==1, f"mutation did not land: {len(found)} version pins, not one"
_, major, minor, patch = found[0]
m=pin.sub(lambda g: f"{g.group(1)}{major}.{minor}.{int(patch)+1}", s, count=1)
assert m!=s, "mutation did not land"
p.write_text(m)
print(f"   moved the pin from {major}.{minor}.{patch} to {major}.{minor}.{int(patch)+1} and left the measurement where it was")
PYQ
run nonzero "directory-manifest-size: a pin moves away from what was measured" \
  ./scripts/check-directory-manifest-size.py
res $F

# A directory source nothing bounds. The Application is valid in every way the
# rest of this repository can check and produces nothing on a cluster.
F=scripts/directory-sources.json; mut $F
plant "$F" <<'PYQ'
import pathlib,sys,json
p=pathlib.Path(sys.argv[1]); d=json.loads(p.read_text())
d["sources"].pop("argo-workflows-crds")
p.write_text(json.dumps(d, indent=2)+"\n")
print("   dropped the size record for a directory source that still ships")
PYQ
run nonzero "directory-manifest-size: a directory source nothing measured" \
  ./scripts/check-directory-manifest-size.py
res $F

# The defect as it was. aws-load-balancer-internal is still honoured by the
# controller and still ahead of its default, so a Service setting it and nothing
# else is internet-facing to the controller and internal to a policy reading only
# the newer spelling — the private-subnet list on a load balancer the controller
# puts on public subnets.
F=policies/kyverno/networking/base/inject-adopt-lb-subnets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("(!variables.isIngress && variables.internalannotation == 'false') ? 'internet-facing' :\n        ",
            "")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the legacy spelling from the scheme the policy computes")
PYQ
run nonzero "kyverno: a Service the controller calls internet-facing takes private subnets" \
  ./scripts/kyverno-test.sh
res $F

# A policy the engine refuses is not a policy that passed. A row expecting a
# skip is satisfied by the policy never running, and the CLI counts those as
# passes.
F=policies/kyverno/networking/base/inject-adopt-lb-subnets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("variables.lbclass == 'service.k8s.aws/nlb' || variables.lbtype == 'nlb-ip' ||",
            "variables.undeclared ||")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   made the policy one Kyverno will not accept")
PYQ
run nonzero "kyverno: a rejected policy reports every expected skip as a pass" \
  ./scripts/kyverno-test.sh
res $F

# The tenant fence. Each planting leaves a policy Kyverno accepts and that still
# refuses someone, so only the suite's cases tell it from the real one. The
# fence's own suite is all each one runs: it evaluates every row the policy has,
# offline. Each is held to exit 1, a row the suite found failing, so neither a
# run that could not decide nor one under the harness's floor (both exit 2)
# passes for a planting caught.
FENCE=policies/kyverno/tests/tenant-network-policies
F=policies/kyverno/networking/base/restrict-tenant-network-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace('        resources: ["*"]\n        scope: Namespaced\n',
            '        resources: [ciliumnetworkpolicies]\n        scope: Namespaced\n')
assert m!=s, "mutation did not land"
p.write_text(m)
print("   narrowed the cilium.io rule to CiliumNetworkPolicy")
PYQ
run 1 "kyverno: a tenant's CiliumEnvoyConfig and CiliumEndpoint go unrefused" \
  ./scripts/kyverno-test.sh "$FENCE"
res $F

F=policies/kyverno/networking/base/restrict-tenant-network-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        variables.operator ||\n", "")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   took the operator off the writers the policy admits")
PYQ
run 1 "kyverno: the operator is refused the fence it writes" \
  ./scripts/kyverno-test.sh "$FENCE"
res $F

F=policies/kyverno/networking/base/restrict-tenant-network-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("request.userInfo.username == 'system:serviceaccount:eks-agent-platform:operator'",
            "request.userInfo.username.endsWith(':operator')")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   admitted any ServiceAccount named operator, whatever its namespace")
PYQ
run 1 "kyverno: a tenant's own operator ServiceAccount passes for the operator" \
  ./scripts/kyverno-test.sh "$FENCE"
res $F

F=policies/kyverno/networking/base/restrict-tenant-network-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
assert s.count("        operations: [CREATE, UPDATE, DELETE]\n")==2, "mutation did not land"
m=s.replace("        operations: [CREATE, UPDATE, DELETE]\n", "        operations: [CREATE, DELETE]\n")
p.write_text(m)
print("   matched creates and deletes alone, in both rules")
PYQ
run 1 "kyverno: Argo CD overwrites the operator's policies unrefused" \
  ./scripts/kyverno-test.sh "$FENCE"
res $F

F=policies/kyverno/networking/base/restrict-tenant-network-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
assert s.count("        operations: [CREATE, UPDATE, DELETE]\n")==2, "mutation did not land"
m=s.replace("        operations: [CREATE, UPDATE, DELETE]\n", "        operations: [CREATE, UPDATE]\n")
p.write_text(m)
print("   matched creates and updates alone, in both rules")
PYQ
run 1 "kyverno: a tenant deletes the operator's egress policy unrefused" \
  ./scripts/kyverno-test.sh "$FENCE"
res $F

F=policies/kyverno/networking/base/restrict-tenant-network-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("          ('Egress' in object.?spec.?policyTypes.orValue([]) ||\n"
            "          size(object.?spec.?egress.orValue([])) > 0)) ||\n",
            "          'Egress' in object.?spec.?policyTypes.orValue([])) ||\n")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   read a NetworkPolicy's egress from its policyTypes alone")
PYQ
run 1 "kyverno: a NetworkPolicy declaring egress by a rule alone goes unrefused" \
  ./scripts/kyverno-test.sh "$FENCE"
res $F

# No planting drops the half of declaresEgress that reads the object an update
# replaces. The Kyverno CLI hands an update one object twice, as object and as
# oldObject, and `kyverno apply` takes no old resource either, so that half
# reads exactly what the other half reads and a fence without it passes every
# row the CLI can express. Only an API server hands a policy the two objects an
# update is made of, and the policy's comment and the threat model's residual
# say so rather than a planting that would pass unnoticed.

F=policies/kyverno/networking/base/restrict-tenant-network-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("          (request.operation == 'DELETE' || !variables.declaresEgress))\n",
            "          request.operation == 'DELETE')\n")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   refused every NetworkPolicy write, the tenant's ingress ones included")
PYQ
run 1 "kyverno: a tenant chart's ingress NetworkPolicy is refused" \
  ./scripts/kyverno-test.sh "$FENCE"
res $F

F=policies/kyverno/networking/base/restrict-tenant-network-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("oldObject.metadata.?labels[?'app.kubernetes.io/managed-by'].orValue('') == 'eks-agent-platform'",
            "oldObject.metadata.?labels[?'app.kubernetes.io/managed-by'].orValue('') != ''")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   took any managed-by label for the operator's")
PYQ
run 1 "kyverno: a tenant chart's own policy passes for the operator's" \
  ./scripts/kyverno-test.sh "$FENCE"
res $F

F=policies/kyverno/networking/base/restrict-tenant-network-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        oldObject != null && has(oldObject.kind) &&\n"
            "        oldObject.metadata.?labels[?'app.kubernetes.io/managed-by']",
            "        object != null && has(object.kind) &&\n"
            "        object.metadata.?labels[?'app.kubernetes.io/managed-by']")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   read whose an object is off the object a delete does not carry")
PYQ
run 1 "kyverno: a tenant deletes the operator's policy, read off an empty object" \
  ./scripts/kyverno-test.sh "$FENCE"
res $F

F=policies/kyverno/networking/base/restrict-tenant-network-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        !(request.kind.group == 'cilium.io' &&\n          request.userInfo.username in [",
            "        !(request.userInfo.username in [")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   skipped Cilium's writes of every kind, NetworkPolicies included")
PYQ
run 1 "kyverno: Cilium's identity writes a tenant's egress NetworkPolicy" \
  ./scripts/kyverno-test.sh "$FENCE"
res $F

F=policies/kyverno/networking/base/restrict-tenant-network-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("          request.userInfo.username in [\n"
            "            'system:serviceaccount:kube-system:cilium',\n"
            "            'system:serviceaccount:kube-system:cilium-operator'\n"
            "          ])\n",
            "          (request.userInfo.username.endsWith(':cilium') ||\n"
            "           request.userInfo.username.endsWith(':cilium-operator')))\n")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   skipped any ServiceAccount named after Cilium's, whatever its namespace")
PYQ
run 1 "kyverno: a tenant's own cilium ServiceAccount passes for Cilium" \
  ./scripts/kyverno-test.sh "$FENCE"
res $F

F=policies/kyverno/networking/base/restrict-tenant-network-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys,re
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=re.sub(r"\n  matchConditions:\n(?:    .*\n|      .*\n)+", "\n", s, count=1)
assert m!=s and "matchConditions" not in m, "mutation did not land"
p.write_text(m)
print("   dropped the match condition that skips Cilium's own writes")
PYQ
run 1 "kyverno: Cilium publishing a tenant pod's endpoint waits on Kyverno" \
  ./scripts/kyverno-test.sh "$FENCE"
res $F

F=policies/kyverno/networking/base/restrict-tenant-network-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        (request.operation == 'DELETE' && variables.namespaceController) ||\n", "")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   refused the namespace controller the operator's policies")
PYQ
run 1 "kyverno: deleting a tenant's namespace stalls on the operator's policies" \
  ./scripts/kyverno-test.sh "$FENCE"
res $F

F=policies/kyverno/networking/base/restrict-tenant-network-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        (request.operation == 'DELETE' && variables.namespaceController) ||\n",
            "        variables.namespaceController ||\n")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   admitted the namespace controller's every write, not its deletes alone")
PYQ
run 1 "kyverno: the namespace controller rewrites the operator's policies" \
  ./scripts/kyverno-test.sh "$FENCE"
res $F

F=policies/kyverno/networking/base/restrict-tenant-network-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        (request.operation == 'DELETE' && variables.namespaceController) ||\n",
            "        (request.operation == 'DELETE' &&\n"
            "          (variables.namespaceController ||\n"
            "           request.userInfo.username == 'system:serviceaccount:kube-system:generic-garbage-collector')) ||\n")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   let the garbage collector delete what the operator owns")
PYQ
run 1 "kyverno: the garbage collector deletes the operator's policies" \
  ./scripts/kyverno-test.sh "$FENCE"
res $F

F=policies/kyverno/networking/base/restrict-tenant-network-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        (!variables.operatorsOwn && variables.networkPolicy &&\n",
            "        (request.operation == 'DELETE' && !variables.operatorsOwn &&\n"
            "          request.userInfo.username == 'system:serviceaccount:kube-system:generic-garbage-collector') ||\n"
            "        (!variables.operatorsOwn && variables.networkPolicy &&\n")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   excepted the garbage collector for what the operator does not own")
PYQ
run 1 "kyverno: the garbage collector deletes a pod's endpoint, which ADR 0003 does not except" \
  ./scripts/kyverno-test.sh "$FENCE"
res $F

F=policies/kyverno/networking/base/restrict-tenant-network-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        (!variables.operatorsOwn && variables.networkPolicy &&\n"
            "          (request.operation == 'DELETE' || !variables.declaresEgress))\n",
            "        (!variables.operatorsOwn &&\n"
            "          (request.operation == 'DELETE' ||\n"
            "            variables.networkPolicy && !variables.declaresEgress))\n")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   let anyone delete a cilium.io object the operator does not own")
PYQ
run 1 "kyverno: a tenant deletes a Cilium endpoint in its namespace unrefused" \
  ./scripts/kyverno-test.sh "$FENCE"
res $F

# A tenant's External Secrets kinds. Each planting leaves a policy Kyverno
# accepts that lets one through, refuses something it must not, or skips the
# controller's own updates for someone else. Held to exit 1 on the suite alone,
# as the fence's are: a row it found failing, or one its policy stopped
# matching, which the harness refuses as asserting nothing.
SECRETS=policies/kyverno/tests/tenant-external-secrets
F=policies/kyverno/identity/base/restrict-tenant-external-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
import re
m=re.sub(r"    - name: external-secrets-kinds\n(?:      .*\n)+", "", s, count=1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the condition that keeps the policy to External Secrets' groups")
PYQ
run 1 "kyverno: every write in a tenant's namespace is refused, a ConfigMap's included" \
  ./scripts/kyverno-test.sh "$SECRETS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-external-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace(" ||\n        request.kind.group.endsWith('.external-secrets.io')\n", "\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   kept the condition to the bare group, without the groups under it")
PYQ
run 1 "kyverno: a tenant mints a token with a generator unrefused" \
  ./scripts/kyverno-test.sh "$SECRETS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-external-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace('      - apiGroups: ["*"]\n', "      - apiGroups: [external-secrets.io]\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   matched the bare group alone")
PYQ
run 1 "kyverno: the generators group goes unmatched" \
  ./scripts/kyverno-test.sh "$SECRETS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-external-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        operations: [CREATE, UPDATE]\n", "        operations: [CREATE]\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   matched creates alone")
PYQ
run 1 "kyverno: a tenant repoints an ExternalSecret already there" \
  ./scripts/kyverno-test.sh "$SECRETS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-external-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
import re
m=re.sub(r"    - name: not-the-controllers-own-update\n(?:      .*\n|        .*\n)+", "", s, count=1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the skip for the controller's own updates")
PYQ
run 1 "kyverno: the controller's finalizer updates wait on Kyverno and are refused" \
  ./scripts/kyverno-test.sh "$SECRETS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-external-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        !(request.operation == 'UPDATE' &&\n          request.userInfo.username", "        !(request.userInfo.username", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   skipped the controller's creates as well as its updates")
PYQ
run 1 "kyverno: the External Secrets controller creates in a tenant's namespace" \
  ./scripts/kyverno-test.sh "$SECRETS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-external-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("request.userInfo.username == 'system:serviceaccount:external-secrets:external-secrets'", "request.userInfo.username.endsWith(':external-secrets')", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   skipped any ServiceAccount named external-secrets, whatever its namespace")
PYQ
run 1 "kyverno: a tenant's own external-secrets ServiceAccount passes for the controller" \
  ./scripts/kyverno-test.sh "$SECRETS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-external-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace('    - expression: "false"\n', "    - expression: request.userInfo.username == 'system:serviceaccount:eks-agent-platform:operator'\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   excepted the eks-agent-platform operator again")
PYQ
run 1 "kyverno: the operator writes an ExternalSecret into a tenant's namespace" \
  ./scripts/kyverno-test.sh "$SECRETS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-external-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("request.kind.group.endsWith('.external-secrets.io')", "request.kind.group == 'generators.external-secrets.io'")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   named today's two groups rather than every group under external-secrets.io")
PYQ
run 1 "kyverno: a kind in a group a later release adds goes unrefused" \
  ./scripts/kyverno-test.sh "$SECRETS"
res $F

F=policies/kyverno/tests/tenant-external-secrets/cluster-resources.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
old="      metadata:\n        name: tenants-beta\n"
m=s.replace(old, old+"        labels:\n          app.kubernetes.io/managed-by: eks-agent-platform\n          app.kubernetes.io/component: tenant\n")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   gave tenants-beta, the namespace named like a tenant's, the tenant labels")
PYQ
run 1 "kyverno: an object in a namespace the policy selects passes as excluded" \
  ./scripts/kyverno-test.sh "$SECRETS"
res $F

# Kyverno's own kinds in a tenant's namespace. Each planting leaves a policy
# Kyverno accepts that lets one through, or that refuses a kind it must leave
# alone. Held to exit 1 on the suite alone, as the External Secrets ones are.
KYVERNOS=policies/kyverno/tests/tenant-kyverno-policies
F=policies/kyverno/identity/base/restrict-tenant-kyverno-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("(request.kind.group == 'kyverno.io' || request.kind.group.endsWith('.kyverno.io'))", "request.kind.group.endsWith('.kyverno.io')", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   kept the condition to the groups under kyverno.io")
PYQ
run 1 "kyverno: a policy in the bare kyverno.io group goes unrefused" \
  ./scripts/kyverno-test.sh "$KYVERNOS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-kyverno-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("request.kind.group.endsWith('.kyverno.io')", "request.kind.group == 'policies.kyverno.io'", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   named today's group rather than every group under kyverno.io")
PYQ
run 1 "kyverno: a Kyverno kind in a group a later release adds goes unrefused" \
  ./scripts/kyverno-test.sh "$KYVERNOS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-kyverno-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("request.kind.group.endsWith('.kyverno.io')", "request.kind.group.endsWith('kyverno.io')", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   read the group's ending without its dot")
PYQ
run 1 "kyverno: a group that only ends in Kyverno's name is refused" \
  ./scripts/kyverno-test.sh "$KYVERNOS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-kyverno-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace(" &&\n        request.kind.group != 'reports.kyverno.io'\n", "\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the exception for Kyverno's reports")
PYQ
run 1 "kyverno: Kyverno's own report is refused in a tenant's namespace" \
  ./scripts/kyverno-test.sh "$KYVERNOS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-kyverno-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        operations: [CREATE, UPDATE]\n", "        operations: [CREATE]\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   matched creates alone")
PYQ
run 1 "kyverno: a tenant changes a Kyverno policy already there" \
  ./scripts/kyverno-test.sh "$KYVERNOS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-kyverno-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        operations: [CREATE, UPDATE]\n", "        operations: [CREATE, UPDATE, DELETE]\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   matched deletes too")
PYQ
run 1 "kyverno: a Kyverno policy in a tenant's namespace cannot be deleted" \
  ./scripts/kyverno-test.sh "$KYVERNOS"
res $F

# The CLI hands an update the same object as old and new, so the suite cannot see
# what the policy compares. The match-condition tests run it on distinct ones.
F=policies/kyverno/identity/base/restrict-tenant-kyverno-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("object.?spec.hasValue() && object.?spec == oldObject.?spec &&", "object.?spec.hasValue() &&", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   compared no spec")
PYQ
run 1 "match conditions: a change to a Kyverno policy's spec goes unrefused" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/identity/base/restrict-tenant-kyverno-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("          object.metadata.?labels == oldObject.metadata.?labels &&\n", "", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   compared no labels")
PYQ
run 1 "match conditions: a change to a PolicyException's labels goes unrefused" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/identity/base/restrict-tenant-kyverno-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=re.sub(r"    - name: not-an-update-that-leaves-it-as-it-was\n(?:      .*\n)+", "", s, count=1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the skip for an update that changes nothing")
PYQ
run 1 "match conditions: a foreground delete of a Kyverno policy waits on an update it refuses" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

# The labels the operator puts on a tenant's namespace. The policy matches updates
# alone, so the match-condition tests, which run it on distinct old and new
# objects, hold what it refuses, and its suite, held to exit 1 on its own as the
# ones above are, that a create and a delete never reach it. Each plant below is
# named by what the tests hold.
NSLABELS=policies/kyverno/tests/tenant-namespace-labels
F=policies/kyverno/identity/base/restrict-tenant-namespace-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=re.sub(r"    - name: not-the-operator\n(?:      .*\n)+?(?=    [-#]|  [a-z])", "", s, count=1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   asked Kyverno about the operator's writes too")
PYQ
run 1 "match conditions: the operator changes its own labels" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/identity/base/restrict-tenant-namespace-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("request.userInfo.username != 'system:serviceaccount:eks-agent-platform:operator'", "request.userInfo.username.endsWith(':operator') == false", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   matched the operator by the end of its username")
PYQ
run 1 "match conditions: the operator is matched by its full username" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/identity/base/restrict-tenant-namespace-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("          'app.kubernetes.io/component',\n", "", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   left one label out of the ones the operator puts there")
PYQ
run 1 "match conditions: the policy holds each of the operator's labels" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/identity/base/restrict-tenant-namespace-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("          'pod-security.kubernetes.io/enforce-version',\n", "", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   left one version label out")
PYQ
run 1 "match conditions: the policy holds the Pod Security version labels" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/identity/base/restrict-tenant-namespace-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("].exists(key, object.metadata.?labels[?key] != oldObject.metadata.?labels[?key]) ||", "].exists(key, object.metadata.?labels[?key].hasValue() && object.metadata.?labels[?key] != oldObject.metadata.?labels[?key]) ||", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   compared only the labels the update leaves there")
PYQ
run 1 "match conditions: a label taken off is a label changed" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/identity/base/restrict-tenant-namespace-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=re.sub(r"    - name: a-tenants-namespace\n(?:      .*\n)+?(?=    [-#]|  [a-z])", "", s, count=1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the condition on the labels the namespace had")
PYQ
run 1 "match conditions: the policy holds a namespace that was a tenant's before the update" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/identity/base/restrict-tenant-namespace-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=re.sub(r"    objectSelector:\n      matchLabels:\n(?:        .*\n)+", "", s, count=1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   selected every namespace")
PYQ
run 1 "match conditions: the policy selects a tenant's namespaces" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/identity/base/restrict-tenant-namespace-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("[namespaces, namespaces/status, namespaces/finalize]", "[namespaces, namespaces/finalize]", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   stopped matching the status subresource")
PYQ
run 1 "match conditions: the policy matches namespaces/status" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/identity/base/restrict-tenant-namespace-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("[namespaces, namespaces/status, namespaces/finalize]", "[namespaces, namespaces/status]", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   stopped matching the finalize subresource")
PYQ
run 1 "match conditions: the policy matches namespaces/finalize" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/identity/base/restrict-tenant-namespace-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("  matchConstraints:\n", "  matchConstraints:\n    namespaceSelector: {}\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   narrowed the policy by a field the cases are not run through")
PYQ
run 1 "match conditions: every matchConstraints field of a policy on updates alone is read" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/identity/base/restrict-tenant-namespace-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace('    - expression: "false"\n', '    - expression: "true"\n', 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   admitted what the conditions let through")
PYQ
run 1 "match conditions: the policy refuses what its conditions let through" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/tests/tenant-namespace-labels/match-conditions.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("refusal: its pods are held to; kubernetes-admin may not", "refusal: its pods are held to; an administrator may not", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   had a case expect words the refusal does not hold")
PYQ
run 1 "match conditions: a case quotes the refusal" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/identity/base/restrict-tenant-namespace-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("operations: [UPDATE]", "operations: [CREATE, UPDATE]", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   matched creates too")
PYQ
run 1 "kyverno: creating a tenant's namespace is outside the policy" \
  ./scripts/kyverno-test.sh "$NSLABELS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-namespace-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("operations: [UPDATE]", "operations: [UPDATE, DELETE]", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   matched deletes too")
PYQ
run 1 "kyverno: deleting a tenant's namespace is outside the policy" \
  ./scripts/kyverno-test.sh "$NSLABELS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-kyverno-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace('    - expression: "false"\n', "    - expression: request.userInfo.username == 'system:serviceaccount:argocd:argocd-application-controller'\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   excepted Argo CD's application controller")
PYQ
run 1 "kyverno: Argo CD writes a Kyverno policy into a tenant's namespace" \
  ./scripts/kyverno-test.sh "$KYVERNOS"
res $F

F=policies/kyverno/tests/tenant-kyverno-policies/cluster-resources.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
old="      metadata:\n        name: tenants-beta\n"
m=s.replace(old, old+"        labels:\n          app.kubernetes.io/managed-by: eks-agent-platform\n          app.kubernetes.io/component: tenant\n")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   gave tenants-beta, the namespace named like a tenant's, the tenant labels")
PYQ
run 1 "kyverno: a Kyverno policy in a namespace the policy selects passes as excluded" \
  ./scripts/kyverno-test.sh "$KYVERNOS"
res $F

# A tenant's token Secrets. Each planting leaves a policy Kyverno accepts that
# lets a token through, refuses a write of Kubernetes' own, or skips a writer a
# tenant can be. Held to exit 1 on the suite alone, as the External Secrets
# ones are.
TOKENS=policies/kyverno/tests/tenant-token-secrets
F=policies/kyverno/identity/base/restrict-tenant-token-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
import re
m=re.sub(r"    - name: a-service-account-token\n(?:      .*\n)+", "", s, count=1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the condition that keeps the policy to token Secrets")
PYQ
run 1 "kyverno: every Secret a tenant writes is refused, an Opaque one's included" \
  ./scripts/kyverno-test.sh "$TOKENS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-token-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("== 'kubernetes.io/service-account-token'\n", "== 'kubernetes.io/service-account'\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   matched a type no token Secret carries")
PYQ
run 1 "kyverno: a tenant mints a token for argocd-sync unrefused" \
  ./scripts/kyverno-test.sh "$TOKENS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-token-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("          'system:apiserver',\n",
            "          'system:apiserver',\n"
            "          'system:serviceaccount:' + request.namespace + ':vc-vcluster',\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   excepted the vcluster syncer's account in the request's namespace")
PYQ
run 1 "kyverno: a tenant's account named like the syncer mints a token unrefused" \
  ./scripts/kyverno-test.sh "$TOKENS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-token-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("          'system:kube-controller-manager',\n", "", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the controller manager's own identity from Kubernetes' writers")
PYQ
run 1 "kyverno: the token controller is refused filling a token" \
  ./scripts/kyverno-test.sh "$TOKENS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-token-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("          'system:apiserver',\n", "", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the API server from Kubernetes' writers")
PYQ
run 1 "kyverno: the API server is refused recording a token's last use" \
  ./scripts/kyverno-test.sh "$TOKENS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-token-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("'system:serviceaccount:kube-system:legacy-service-account-token-cleaner'",
            "'system:serviceaccount:' + request.namespace + ':legacy-service-account-token-cleaner'", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   read the legacy token cleaner's account in the request's namespace")
PYQ
run 1 "kyverno: a tenant's account named like the cleaner writes a token unrefused" \
  ./scripts/kyverno-test.sh "$TOKENS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-token-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        operations: [CREATE, UPDATE]\n", "        operations: [CREATE]\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   matched creates alone")
PYQ
run 1 "kyverno: a tenant changes a token Secret already there unrefused" \
  ./scripts/kyverno-test.sh "$TOKENS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-token-secrets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace('    - expression: "false"\n', '    - expression: "true"\n', 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   admitted whatever the conditions let through")
PYQ
run 1 "kyverno: the policy refuses no token Secret" \
  ./scripts/kyverno-test.sh "$TOKENS"
res $F

F=policies/kyverno/tests/tenant-token-secrets/cluster-resources.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
old="      metadata:\n        name: tenants-beta\n"
m=s.replace(old, old+"        labels:\n          app.kubernetes.io/managed-by: eks-agent-platform\n          app.kubernetes.io/component: tenant\n")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   gave tenants-beta, the namespace named like a tenant's, the tenant labels")
PYQ
run 1 "kyverno: a token Secret in a namespace the policy selects passes as excluded" \
  ./scripts/kyverno-test.sh "$TOKENS"
res $F

# A pod's account. Each planting leaves a policy Kyverno accepts that admits a
# pod or a template under another account, refuses one ADR 0003 excepts, or
# reads the account the pods run as differently from the API server. Held to
# exit 1 on the suite alone, as the token ones are.
PODS=policies/kyverno/tests/tenant-pod-service-accounts
F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
import re
m=re.sub(r"    - name: names-another-account\n(?:      .*\n)+", "", s, count=1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the condition that reads the account the pods run as")
PYQ
run 1 "kyverno: every pod a tenant writes is refused, its runtime account's included" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("(s.?serviceAccountName.orValue('') != ''\n            ? s.serviceAccountName\n            : s.?serviceAccount.orValue('') != '' ? s.serviceAccount : 'default')",
            "(s.?serviceAccount.orValue('') != ''\n            ? s.serviceAccount\n            : s.?serviceAccountName.orValue('') != '' ? s.serviceAccountName : 'default')", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   read the deprecated alias ahead of serviceAccountName")
PYQ
run 1 "kyverno: a pod the API server runs as the runtime account is refused" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("? s.serviceAccount : 'default') != 'tenant-runtime')", "? s.serviceAccount : 'tenant-runtime') != 'tenant-runtime')", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   took a pod naming no account for one under the runtime account")
PYQ
run 1 "kyverno: a tenant pod runs as the namespace's default account unrefused" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("            ? [object.spec.?jobTemplate.?spec.?template.?spec.orValue({})]\n", "            ? [object.spec.?template.?spec.orValue({})]\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   read a CronJob's template where a Job's is")
PYQ
run 1 "kyverno: a tenant CronJob under the runtime account is refused" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        !((request.userInfo.username == 'system:serviceaccount:eks-agent-platform:operator' &&\n            request.?subResource.orValue('') == '') ||\n", "        !(", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the operator from the writers ADR 0003 excepts")
PYQ
run 1 "kyverno: the operator's workloads are refused" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("          (request.kind.kind == 'Deployment' &&\n            request.userInfo.username == 'system:serviceaccount:envoy-gateway-system:envoy-gateway') ||\n", "          request.userInfo.username == 'system:serviceaccount:envoy-gateway-system:envoy-gateway' ||\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   excepted Envoy Gateway for every kind")
PYQ
run 1 "kyverno: Envoy Gateway's account writes a pod under the gateway's account unrefused" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("            'system:serviceaccount:kube-system:replicaset-controller',\n", "            'system:serviceaccount:kube-system:replicaset-controller',\n            'system:serviceaccount:kube-system:deployment-controller',\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   excepted the deployment controller for Pods as well")
PYQ
run 1 "kyverno: the deployment controller's account writes a pod unrefused" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("            'system:serviceaccount:kube-system:job-controller'\n", "            'system:serviceaccount:kube-system:daemon-set-controller'\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the Job controller from the makers of Pods")
PYQ
run 1 "kyverno: a Job's pods are refused to the Job controller" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("request.userInfo.username == 'system:serviceaccount:' + request.namespace + ':vc-vcluster')", "request.userInfo.username.endsWith(':vc-vcluster'))", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   excepted a syncer's account in any namespace")
PYQ
run 1 "kyverno: another namespace's syncer writes a pod here unrefused" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("'system:serviceaccount:kube-system:replicaset-controller'", "'system:serviceaccount:' + request.namespace + ':replicaset-controller'", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   read the ReplicaSet controller's account in the request's namespace")
PYQ
run 1 "kyverno: a tenant's account named like the ReplicaSet controller writes a pod unrefused" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        operations: [CREATE, UPDATE]\n        resources: [deployments, replicasets, statefulsets, daemonsets]\n", "        operations: [CREATE]\n        resources: [deployments, replicasets, statefulsets, daemonsets]\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   matched creates alone")
PYQ
run 1 "kyverno: a tenant points a workload already there at another account unrefused" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        resources: [pods, replicationcontrollers]\n", "        resources: [pods]\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   left ReplicationControllers unmatched")
PYQ
run 1 "kyverno: a tenant ReplicationController under argocd-sync goes unrefused" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        resources: [deployments, replicasets, statefulsets, daemonsets]\n", "        resources: [deployments, replicasets, statefulsets]\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   left DaemonSets unmatched")
PYQ
run 1 "kyverno: a tenant DaemonSet under argocd-sync goes unrefused" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace('    - expression: "false"\n', '    - expression: "true"\n', 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   admitted whatever the conditions let through")
PYQ
run 1 "kyverno: the policy refuses no pod" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        !(request.operation == 'UPDATE' &&\n          request.userInfo.username == 'system:serviceaccount:envoy-gateway-system:ai-gateway-controller' &&\n", "        !(request.userInfo.username == 'system:serviceaccount:envoy-gateway-system:ai-gateway-controller' &&\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   excepted Envoy AI Gateway's controller for every operation")
PYQ
run 1 "kyverno: Envoy AI Gateway's controller creates a pod under the proxy's account unrefused" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("            : request.kind.kind == 'Deployment' &&\n              object.spec.template.spec == oldObject.spec.template.spec))", "            : object.spec.template.spec == oldObject.spec.template.spec))", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   excepted Envoy AI Gateway's controller for every kind with a pod template")
PYQ
run 1 "kyverno: Envoy AI Gateway's controller updates a ReplicaSet under the proxy's account unrefused" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("          request.userInfo.username == 'system:serviceaccount:envoy-gateway-system:ai-gateway-controller' &&\n          (request.kind.kind == 'Pod'", "          request.userInfo.username == 'system:serviceaccount:' + request.namespace + ':ai-gateway-controller' &&\n          (request.kind.kind == 'Pod'", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   read Envoy AI Gateway's controller in the request's namespace")
PYQ
run 1 "kyverno: Envoy AI Gateway's annotation of the proxy is refused" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

# The CLI hands an update the same object as old and new, so the suite above
# cannot see the spec comparison go. The match-condition tests run it on
# distinct ones.
F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
old='''          (request.kind.kind == 'Pod'
            ? object.spec == oldObject.spec
            : request.kind.kind == 'Deployment' &&
              object.spec.template.spec == oldObject.spec.template.spec))'''
m=s.replace(old, "          request.kind.kind in ['Pod', 'Deployment'])", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the spec comparison from Envoy AI Gateway's exception")
PYQ
run 1 "match conditions: Envoy AI Gateway's controller changes what a proxy runs in an update unrefused" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

# The vcluster Application's exception, the syncer's narrowing, and the
# ephemeral containers, each held where its rows run.
F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("request.userInfo.username == 'system:serviceaccount:' + request.namespace + ':argocd-vcluster-sync' &&", "request.userInfo.username.endsWith(':argocd-vcluster-sync') &&", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   excepted the vcluster Application in any namespace")
PYQ
run 1 "kyverno: another namespace's vcluster Application writes a control plane here unrefused" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace(" &&\n            object.spec.?template.?spec.?serviceAccountName.orValue('') == 'vc-vcluster')", ')', 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   excepted the vcluster Application whatever account its StatefulSet names")
PYQ
run 1 "kyverno: the vcluster Application writes a StatefulSet under argocd-sync unrefused" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("          (request.kind.kind == 'StatefulSet' &&\n            request.userInfo.username == 'system:serviceaccount:' + request.namespace + ':argocd-vcluster-sync' &&", "          (request.userInfo.username == 'system:serviceaccount:' + request.namespace + ':argocd-vcluster-sync' &&", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   excepted the vcluster Application for every kind")
PYQ
run 1 "kyverno: the vcluster Application writes a DaemonSet under the syncer's account unrefused" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("          (request.kind.kind == 'Pod' &&\n            request.userInfo.username == 'system:serviceaccount:' + request.namespace + ':vc-vcluster') ||", "          request.userInfo.username == 'system:serviceaccount:' + request.namespace + ':vc-vcluster' ||", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   excepted the vcluster syncer for every kind")
PYQ
run 1 "kyverno: the vcluster syncer writes a control-plane StatefulSet unrefused" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("(request.kind.kind == 'Pod' && request.?subResource.orValue('') == '' && request.userInfo.username in [", "(request.kind.kind == 'Pod' && request.userInfo.username in [", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   excepted the workload controllers for an ephemeral container")
PYQ
run 1 "match conditions: the ReplicaSet controller adds an ephemeral container to a proxy Pod unrefused" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        !((request.userInfo.username == 'system:serviceaccount:eks-agent-platform:operator' &&\n            request.?subResource.orValue('') == '') ||", "        !(request.userInfo.username == 'system:serviceaccount:eks-agent-platform:operator' ||", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   excepted the operator for an ephemeral container")
PYQ
run 1 "match conditions: the operator adds an ephemeral container to a proxy Pod unrefused" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace('      - apiGroups: [""]\n        apiVersions: [v1]\n        operations: [UPDATE]\n        resources: [pods/ephemeralcontainers]\n', '', 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   matched no ephemeral container")
PYQ
run 1 "match conditions: an ephemeral container added under another account never reaches Kyverno" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/tests/tenant-pod-service-accounts/cluster-resources.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
old="      metadata:\n        name: tenants-beta\n"
m=s.replace(old, old+"        labels:\n          app.kubernetes.io/managed-by: eks-agent-platform\n          app.kubernetes.io/component: tenant\n")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   gave tenants-beta, the namespace named like a tenant's, the tenant labels")
PYQ
run 1 "kyverno: a pod in a namespace the policy selects passes as excluded" \
  ./scripts/kyverno-test.sh "$PODS"
res $F

# A tenant's RoleBindings. Each planting leaves a policy Kyverno accepts that
# admits a subject outside the namespace or refuses one inside it. Held to exit
# 1 on the suite alone, as the token ones are.
BINDINGS=policies/kyverno/tests/tenant-role-bindings
F=policies/kyverno/identity/base/restrict-tenant-role-bindings.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("      expression: >-\n        object.?subjects.orValue([]).exists(s,\n          s.kind == 'User' ||\n", "      expression: >-\n        object.?subjects.orValue([]).exists(s,\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the User subject from the condition")
PYQ
run 1 "kyverno: a tenant binds its grants to a User unrefused" \
  ./scripts/kyverno-test.sh "$BINDINGS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-role-bindings.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("          (s.kind == 'Group' && s.name != 'system:serviceaccounts:' + object.metadata.namespace) ||\n          (s.kind == 'ServiceAccount' && s.?namespace.orValue('') != '' &&\n            s.namespace != object.metadata.namespace))\n  variables:", "          (s.kind == 'Group' && !s.name.startsWith('system:serviceaccounts')) ||\n          (s.kind == 'ServiceAccount' && s.?namespace.orValue('') != '' &&\n            s.namespace != object.metadata.namespace))\n  variables:", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   admitted every group of ServiceAccounts")
PYQ
run 1 "kyverno: a tenant binds its grants to every account in the cluster unrefused" \
  ./scripts/kyverno-test.sh "$BINDINGS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-role-bindings.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace(" ||\n          (s.kind == 'ServiceAccount' && s.?namespace.orValue('') != '' &&\n            s.namespace != object.metadata.namespace))\n  variables:", ")\n  variables:", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the ServiceAccount's namespace from the condition")
PYQ
run 1 "kyverno: a tenant binds its grants to another namespace's account unrefused" \
  ./scripts/kyverno-test.sh "$BINDINGS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-role-bindings.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("          (s.kind == 'ServiceAccount' && s.?namespace.orValue('') != '' &&\n            s.namespace != object.metadata.namespace))\n  variables:", "          (s.kind == 'ServiceAccount' && s.?namespace.orValue('') != object.metadata.namespace))\n  variables:", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   read a ServiceAccount named without a namespace as another namespace's")
PYQ
run 1 "kyverno: a tenant's binding of its own account is refused" \
  ./scripts/kyverno-test.sh "$BINDINGS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-role-bindings.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("      expression: >-\n        object.?subjects.orValue([]).exists(s,\n", "      expression: >-\n        object.?subjects.orValue([]).all(s,\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   refused a binding only when every subject reaches outside")
PYQ
run 1 "kyverno: a subject outside beside the namespace's own passes" \
  ./scripts/kyverno-test.sh "$BINDINGS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-role-bindings.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        operations: [CREATE, UPDATE]\n", "        operations: [CREATE]\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   matched creates alone")
PYQ
run 1 "kyverno: a tenant adds a subject outside to a binding already there unrefused" \
  ./scripts/kyverno-test.sh "$BINDINGS"
res $F

F=policies/kyverno/identity/base/restrict-tenant-role-bindings.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace('    - expression: "false"\n', '    - expression: "true"\n', 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   admitted whatever the condition lets through")
PYQ
run 1 "kyverno: the policy refuses no binding" \
  ./scripts/kyverno-test.sh "$BINDINGS"
res $F

F=policies/kyverno/tests/tenant-role-bindings/cluster-resources.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
old="      metadata:\n        name: tenants-beta\n"
m=s.replace(old, old+"        labels:\n          app.kubernetes.io/managed-by: eks-agent-platform\n          app.kubernetes.io/component: tenant\n")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   gave tenants-beta, the namespace named like a tenant's, the tenant labels")
PYQ
run 1 "kyverno: a binding in a namespace the policy selects passes as excluded" \
  ./scripts/kyverno-test.sh "$BINDINGS"
res $F

# The CLI reports a refusal as fail whether the policy denies or audits, so the
# tier is held on the rendered overlay. A development patch the tiered groups
# carry, applied to the boundary group.
F=policies/kyverno/networking/overlays/development/kustomization.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("resources:\n  - ../../base\n", """resources:
  - ../../base

patches:
  - patch: |-
      - op: replace
        path: /spec/validationActions
        value: [Audit]
    target:
      group: policies.kyverno.io
      kind: ValidatingPolicy
""")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   set the tenant fence to Audit in development")
PYQ
run nonzero "policy admission: the tenant fence only audits in development" \
  ./scripts/check-policy-admission.py
res $F

F=policies/kyverno/identity/overlays/development/kustomization.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("resources:\n  - ../../base\n", """resources:
  - ../../base

patches:
  - patch: |-
      - op: replace
        path: /spec/validationActions
        value: [Audit]
    target:
      group: policies.kyverno.io
      kind: ValidatingPolicy
""")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   set the tenant External Secrets refusal to Audit in development")
PYQ
run nonzero "policy admission: the tenant External Secrets refusal only audits in development" \
  ./scripts/check-policy-admission.py
res $F

# What the suites cannot see. Neither `kyverno test` nor `kyverno apply` reads
# Kyverno's filters, and a rule derived for ReplicaSets refuses the rollout of a
# Deployment that predates Deny.
F=addons/security/kyverno/values.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace('    - "[ReplicaSet,*,*]"\n', "", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   left [ReplicaSet,*,*] on the filters")
PYQ
run nonzero "policy admission: Kyverno admits ReplicaSet unread" \
  ./scripts/check-policy-admission.py
res $F

F=addons/security/kyverno/values.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace('    - "[Pod/binding,*,*]"\n', "", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   left [Pod/binding,*,*] on the filters")
PYQ
run nonzero "policy admission: Kyverno admits Pod/binding unread" \
  ./scripts/check-policy-admission.py
res $F

F=addons/security/kyverno/values.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("\nconfig:\n", "\nconfig:\n  excludeUsernames: [\"system:serviceaccount:argocd:argocd-application-controller\"]\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   excluded Argo CD's application controller from every policy")
PYQ
run nonzero "policy admission: Kyverno reads no policy for a writer it excludes" \
  ./scripts/check-policy-admission.py
res $F

F=policies/kyverno/pod-security-standards/base/require-cpu-limit.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("      controllers: [cronjobs, daemonsets, deployments, jobs, statefulsets]\n", "      controllers: [cronjobs, daemonsets, deployments, jobs, replicasets, statefulsets]\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   derived the CPU limit's rule for ReplicaSets")
PYQ
run nonzero "policy admission: a derived rule refuses an older Deployment's ReplicaSet" \
  ./scripts/check-policy-admission.py
res $F

F=policies/kyverno/best-practices/base/require-readiness-probe.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace('resources: ["deployments", "statefulsets", "daemonsets"]', 'resources: ["deployments", "statefulsets", "daemonsets", "replicasets"]', 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   matched ReplicaSets in the readiness rule")
PYQ
run nonzero "policy admission: a policy that names ReplicaSets refuses an older Deployment's" \
  ./scripts/check-policy-admission.py
res $F

F=policies/kyverno/pod-security-standards/base/kustomization.yaml; mut $F
N=policies/kyverno/pod-security-standards/base/disallow-latest-tag.yaml; add_file "$N"
plant "$F" "$N" <<'PYQ'
import pathlib,sys
f,n=map(pathlib.Path,sys.argv[1:]); s=(f.parent/"require-cpu-limit.yaml").read_text()
m=s.replace("  name: require-cpu-limit\n", "  name: disallow-latest-tag\n", 1)
assert m!=s, "mutation did not land"
n.write_text(m); f.write_text(f.read_text()+"  - disallow-latest-tag.yaml\n")
print("   added a policy EXCLUSION_POLICIES does not list")
PYQ
run nonzero "policy admission: a policy no run is held to" \
  ./scripts/check-policy-admission.py
res $F; drop_file "$N"

F=policies/kyverno/identity/base/restrict-tenant-kyverno-policies.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        scope: Namespaced\n", "", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the scope from a rule over every resource")
PYQ
run nonzero "policy admission: a tenant boundary reaches cluster-scoped objects" \
  ./scripts/check-policy-admission.py
res $F

# The gateway's proxy labels. Each planting leaves a policy that still refuses
# some writer, so only the suite's chain of identities tells it from the real one.
GP=policies/kyverno/tests/gateway-proxy-labels
F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace(" &&\n              l[?'app.kubernetes.io/managed-by'].orValue('') == 'envoy-gateway')", ")")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   read two of the three labels gateway-egress selects on")
PYQ
run 1 "kyverno: a tenant pod carrying two of the proxy labels is refused" \
  ./scripts/kyverno-test.sh "$GP"
res $F

F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("? 'system:serviceaccount:kube-system:deployment-controller'", "? 'system:serviceaccount:kube-system:replicaset-controller'")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   named the ReplicaSet controller as the maker of ReplicaSets")
PYQ
run 1 "kyverno: the proxy's ReplicaSet is refused to the deployment controller" \
  ./scripts/kyverno-test.sh "$GP"
res $F

F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("          : [object.metadata.?labels.orValue({}), object.spec.?template.?metadata.?labels.orValue({})]",
            "          : [object.metadata.?labels.orValue({})]")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   read a Deployment's own labels rather than its pods'")
PYQ
run 1 "kyverno: a tenant Deployment whose pods carry the proxy labels goes unrefused" \
  ./scripts/kyverno-test.sh "$GP"
res $F

F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("          : [object.metadata.?labels.orValue({}), object.spec.?template.?metadata.?labels.orValue({})]",
            "          : [object.spec.?template.?metadata.?labels.orValue({})]")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   read a Deployment's and ReplicaSet's pods' labels alone, not their own")
PYQ
run 1 "kyverno: a tenant ReplicaSet wearing the proxy labels on itself goes unrefused" \
  ./scripts/kyverno-test.sh "$GP"
res $F

F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("request.userInfo.username == variables.maker\"",
            "(request.userInfo.username == variables.maker || request.userInfo.username.startsWith('system:serviceaccount:kube-system:'))\"")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   admitted every controller in kube-system for every kind")
PYQ
run 1 "kyverno: a StatefulSet's pods carry the proxy labels unrefused" \
  ./scripts/kyverno-test.sh "$GP"
res $F

F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        operations: [CREATE, UPDATE]\n", "        operations: [CREATE]\n")
assert s.count("        operations: [CREATE, UPDATE]\n")==2, "mutation did not land"
assert m!=s, "mutation did not land"
p.write_text(m)
print("   matched creates alone, in both rules")
PYQ
run 1 "kyverno: Argo CD relabels the proxy's Deployment unrefused" \
  ./scripts/kyverno-test.sh "$GP"
res $F

F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=re.sub(r"\n  matchConditions:\n(?:    .*\n|      .*\n|        .*\n|          .*\n)+", "\n", s)
assert m!=s and "matchConditions" not in m, "mutation did not land"
p.write_text(m)
print("   judged every write in a tenant namespace, not only the labelled ones")
PYQ
run 1 "kyverno: a tenant's own Deployment and pods are skipped, not refused" \
  ./scripts/kyverno-test.sh "$GP"
res $F

F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace('      - apiGroups: [""]\n        apiVersions: [v1]\n        operations: [CREATE, UPDATE]\n        resources: [pods, ', '      - apiGroups: [""]\n        apiVersions: [v1]\n        operations: [CREATE]\n        resources: [pods, ', 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   matched creates alone in the Pod rule")
PYQ
run 1 "kyverno: a tenant relabels a Pod in its namespace to the proxy's labels unrefused" \
  ./scripts/kyverno-test.sh "$GP"
res $F

F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace('        operations: [CREATE, UPDATE]\n        resources: [deployments, ', '        operations: [CREATE]\n        resources: [deployments, ', 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   matched creates alone in the Deployment and ReplicaSet rule")
PYQ
run 1 "kyverno: a tenant relabels a ReplicaSet in its namespace to the proxy's labels unrefused" \
  ./scripts/kyverno-test.sh "$GP"
res $F

F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        !(request.operation == 'UPDATE' &&\n          request.userInfo.username == 'system:serviceaccount:envoy-gateway-system:ai-gateway-controller' &&\n", "        !(request.userInfo.username == 'system:serviceaccount:envoy-gateway-system:ai-gateway-controller' &&\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   excepted Envoy AI Gateway's controller for every operation")
PYQ
run 1 "kyverno: Envoy AI Gateway's controller creates a proxy Pod unrefused" \
  ./scripts/kyverno-test.sh "$GP"
res $F

F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("          request.kind.kind in ['Pod', 'Deployment'] &&\n", "", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   excepted Envoy AI Gateway's controller for every kind")
PYQ
run 1 "kyverno: Envoy AI Gateway's controller updates a proxy ReplicaSet unrefused" \
  ./scripts/kyverno-test.sh "$GP"
res $F

F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("request.userInfo.username == 'system:serviceaccount:envoy-gateway-system:ai-gateway-controller' &&", "request.userInfo.username == 'system:serviceaccount:' + request.namespace + ':ai-gateway-controller' &&", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   read Envoy AI Gateway's controller in the request's namespace")
PYQ
run 1 "kyverno: Envoy AI Gateway's annotation of the proxy is refused" \
  ./scripts/kyverno-test.sh "$GP"
res $F

F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("orValue('') == 'envoy' ||\n", "orValue('') == 'envoy' &&\n", 1).replace("orValue('') == 'proxy' ||\n", "orValue('') == 'proxy' &&\n", 1)
assert m.count("&&")==s.count("&&")+2, "mutation did not land"
p.write_text(m)
print("   read a Binding for all three labels together")
PYQ
run 1 "kyverno: a Binding carrying one of the proxy labels goes unrefused" \
  ./scripts/kyverno-test.sh "$GP"
res $F

F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        object.kind == 'Binding' || request.?subResource", "        request.?subResource", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   let a Pod's maker write its labels on a Binding")
PYQ
run 1 "kyverno: the ReplicaSet controller labels a Pod through a Binding" \
  ./scripts/kyverno-test.sh "$GP"
res $F

# The CLI hands an update the same object as old and new, so the suite above
# cannot see the label comparison go. The match-condition tests run it on
# distinct ones.
F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
old='''          request.kind.kind in ['Pod', 'Deployment'] &&
          ['app.kubernetes.io/name', 'app.kubernetes.io/component', 'app.kubernetes.io/managed-by'].all(k,
            object.metadata.?labels[?k] == oldObject.metadata.?labels[?k] &&
            object.spec.?template.?metadata.?labels[?k] == oldObject.spec.?template.?metadata.?labels[?k]))'''
m=s.replace(old, "          request.kind.kind in ['Pod', 'Deployment'])", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the label comparison from Envoy AI Gateway's exception")
PYQ
run 1 "match conditions: Envoy AI Gateway's controller adds the proxy labels in an update unrefused" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("        !(request.?subResource.orValue('') == 'status' &&\n          ['app.kubernetes.io/name', 'app.kubernetes.io/component', 'app.kubernetes.io/managed-by'].all(k,\n            object.metadata.?labels[?k] == oldObject.metadata.?labels[?k]))",
            "        request.?subResource.orValue('') != 'status'", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   skipped every status write, whatever it does to the labels")
PYQ
run 1 "match conditions: a status write adds the proxy labels unrefused" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
import re
m=re.sub(r"    - name: not-a-status-write-that-keeps-them\n(?:      .*\n|        .*\n)+", "", s, count=1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   dropped the skip for a status write that keeps the labels")
PYQ
run 1 "match conditions: a proxy's status writes wait on Kyverno" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

# A subresource the rules do not name reaches no webhook, whatever the conditions
# say, so each is taken out on its own.
F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace(", replicasets/status", "", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   took replicasets/status out of the rules")
PYQ
run 1 "match conditions: a write through replicasets/status reaches no policy" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace(", pods/status", "", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   took pods/status out of the rules")
PYQ
run 1 "match conditions: a write through pods/status reaches no policy" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace(", pods/binding", "", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   took pods/binding out of the rules")
PYQ
run 1 "match conditions: a write through pods/binding reaches no policy" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace(", bindings", "", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   took bindings out of the rules")
PYQ
run 1 "match conditions: a write through bindings reaches no policy" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/tests/gateway-proxy-labels/match-conditions.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("    calls: false\n    skippedBy: not-ai-gateways-annotation\n", "    calls: true\n")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   recorded the controller's annotation as sent to Kyverno")
PYQ
run 1 "match conditions: a case the API server decides otherwise passes" \
  go -C scripts/matchconditions test -count=1 ./...
res $F

F=policies/kyverno/tests/gateway-proxy-labels/cluster-resources.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
old="      metadata:\n        name: tenants-beta\n"
m=s.replace(old, old+"        labels:\n          app.kubernetes.io/managed-by: eks-agent-platform\n          app.kubernetes.io/component: tenant\n")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   gave tenants-beta, the namespace named like a tenant's, the tenant labels")
PYQ
run 1 "kyverno: a proxy object in a namespace the policy selects passes as excluded" \
  ./scripts/kyverno-test.sh "$GP"
res $F

# The policy stops reading an input the controller still decides on. Renamed
# rather than deleted: an annotation nobody sets is the same silence.
F=policies/kyverno/networking/base/inject-adopt-lb-subnets.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("aws-load-balancer-internal", "aws-load-balancer-private")
assert m!=s, "mutation did not land"
p.write_text(m)
print("   renamed the legacy annotation the policy reads")
PYQ
run nonzero "lb-scheme-inputs: an input the controller decides on goes unread" \
  ./scripts/check-lb-scheme-inputs.py
res $F

# The shape a Renovate pull request has. Moving the chart pin moves the
# controller, and every symbol in the record was derived from the version that
# was there before. The pin is found by shape and moved by one patch release, so
# a bump that moves it leaves this mutation landing.
F=applicationsets/addons-networking.yaml; mut $F
plant "$F" <<'PYQ'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
pin=re.compile(r'(chart: aws-load-balancer-controller\n\s*chartVersion: "?)(\d+)\.(\d+)\.(\d+)')
found=pin.findall(s)
assert len(found)==1, f"mutation did not land: {len(found)} controller chart pins, not one"
_, major, minor, patch = found[0]
m=pin.sub(lambda g: f"{g.group(1)}{major}.{minor}.{int(patch)+1}", s, count=1)
assert m!=s, "mutation did not land"
p.write_text(m)
print(f"   moved the controller chart pin from {major}.{minor}.{patch} to {major}.{minor}.{int(patch)+1} and left the derivation where it was")
PYQ
run nonzero "lb-scheme-inputs: the controller moves and the derivation does not" \
  ./scripts/check-lb-scheme-inputs.py
res $F

F=addons/bootstrap/cert-manager/values-hub.yaml; mut $F; rm -f $F
run nonzero "env-coverage: deleted hub delta" ./scripts/check-env-coverage.py
res $F

F=policies/kyverno/best-practices/base/require-labels.yaml; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("apiVersion: policies.kyverno.io/v1","apiVersion: policies.kyverno.io/vBOGUS",1)
assert m!=s, "mutation did not land"
p.write_text(m)
PY
run nonzero "policy-validity: kyverno discards the policy" ./scripts/check-policy-validity.py
res $F

F=policies/kyverno/identity/base/kustomization.yaml; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("  - restrict-tenant-role-bindings.yaml\n","",1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   took a policy off the list its group's overlays are built from, and left its file")
PY
run nonzero "policy-validity: a policy no kustomization lists" ./scripts/check-policy-validity.py
res $F

F=policies/kyverno/networking/overlays/staging/kustomization.yaml; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("  - ../../base\n","  - ../../base\npatches:\n  - patch: |-\n      $patch: delete\n"
  "      apiVersion: policies.kyverno.io/v1\n      kind: ValidatingPolicy\n"
  "      metadata:\n        name: restrict-gateway-proxy-labels\n",1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   had staging's overlay delete a policy its base lists")
PY
run nonzero "policy-validity: an overlay that drops a policy of its base" \
  ./scripts/check-policy-validity.py
res $F

F=docs/runbooks/troubleshooting.md; mut $F
printf "\nRun \`task nonexistent-target-probe\`.\n" >> "$F"
run nonzero "named-things: fabricated task target" ./scripts/check-named-things.py
res $F

F=README.md; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("| 2 | Bootstrap continued: `metrics-server`, `reloader` |", "| 2 | Bootstrap continued: `metrics-server` |", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   README: the wave table leaves out reloader")
PY
run nonzero "sync waves: a wave table that leaves out an Application" ./scripts/check-sync-waves.py
res $F

F=docs/architecture/overview.md; mut $F
plant "$F" <<'PY'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=re.sub(r"(?m)^\| (\d+)-(\d+) \| Observability \|", lambda r: f"| {int(r[1])-2}-{int(r[2])+5} | Observability |", s, count=1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   overview: observability's row runs past its Applications' waves")
PY
run nonzero "sync waves: a wave-table row wider than its Applications' waves" ./scripts/check-sync-waves.py
res $F

# Every document in BAND_STATEMENTS, not the first alone: the gate reads four.
for F in CLAUDE.md .claude/agents/validator.md .claude/commands/add-addon.md docs/architecture/overview.md; do
  mut $F
  plant "$F" <<'PY'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=re.sub(r"(?:(?<=tenants \()|(?<=tenants: )|(?<=\[Wave ))\d+(?=\)|\n|: Tenants\])", "7", s, count=1)
assert m!=s, "mutation did not land"
p.write_text(m)
print(f"   {sys.argv[1]}: tenants at wave 7")
PY
  run nonzero "sync waves: $F gives a band another range" ./scripts/check-sync-waves.py
  res $F
done

F=CLAUDE.md; mut $F
plant "$F" <<'PY'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=re.sub(r"(networking \([^)]*\)) → (karpenter \([^)]*\))", r"\2 → \1", s, count=1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   CLAUDE.md: karpenter ahead of networking, each at its own wave")
PY
run nonzero "sync waves: the creation order with a band ahead of an earlier one" ./scripts/check-sync-waves.py
res $F

F=docs/architecture/overview.md; mut $F
plant "$F" <<'PY'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=re.sub(r"^    (\w+) --> (\w+)(\[Wave [^\n]*Tenants\])$", r"    \2\3 --> \1", s, count=1, flags=re.M)
assert m!=s, "mutation did not land"
p.write_text(m)
print(f"   {sys.argv[1]}: the arrow into tenants runs out of it")
PY
run nonzero "sync waves: the overview's diagram draws an arrow backwards" ./scripts/check-sync-waves.py
res $F

F=README.md; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("{argo-rollouts,argo-rollouts-resources,argo-events,", "{argo-rollouts,argo-rollouts-resources,", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   README: the directory tree leaves out addons/argo-platform/argo-events/")
PY
run nonzero "named-things: a directory tree that leaves out a directory" ./scripts/check-named-things.py
res $F

F=AGENTS.md; mut $F
plant "$F" <<'PY'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=re.sub(r"(?m)^(- \*\*`addons/networking/`\*\* — .*), [\w-]+$", r"\1", s, count=1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   AGENTS.md: the networking line leaves out its last addon")
PY
run nonzero "named-things: an addon list that leaves out an addon" ./scripts/check-named-things.py
res $F

F=AGENTS.md; mut $F
plant "$F" <<'PY'
import pathlib,re,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=re.sub(r"(?m)^(- \*\*`addons/networking/`\*\* )— (.*)$", r"\g<0>\n\1– \2, calico", s, count=1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   AGENTS.md: a second networking line, with an en dash and an addon that is not there")
PY
run nonzero "named-things: an addon-list line in a shape the check does not read" ./scripts/check-named-things.py
res $F

# Planted in a TRACKED file, and restored after. An untracked probe file used
# to work and stopped the moment no-placeholders was scoped to `git ls-files`:
# the gate correctly ignored it, and this harness read that correct behaviour as
# the gate failing to reject. A fixture outside the population its gate examines
# tests nothing and reports a defect that is not there.
F=addons/operations/karpenter/values-development.yaml; mut $F
printf '\nrvProbe: REPLACE_ME\n' >> $F
run nonzero "no-placeholders: planted sentinel" ./scripts/no-placeholders.sh
res $F

# Assembled at run time rather than written as a literal. Committing a
# credential-shaped string makes the repo's own secret scan fail on the file
# that tests the secret scan — which is exactly what happened on the first
# attempt, caught by gitleaks in this same harness.
leak="ghp_$(printf '%s' '016C6e7Ab2Cd3Ef4Gh5Ij6Kl7Mn8Op9Qr0St1Uv')"
printf 'k = "%s"\n' "$leak" > ./rv-leak.yaml
run nonzero "gitleaks: planted GitHub PAT" gitleaks dir . --redact
rm -f ./rv-leak.yaml

printf 'a: 1\na: 2\nb: 3   \n' > ./rv-lint.yaml
run nonzero "yamllint: duplicate key + trailing space" yamllint -c .yamllint.yaml .
rm -f ./rv-lint.yaml

mkdir -p "$SP/tbad"
cat > "$SP/tbad/bad.yaml" <<'YAML'
apiVersion: v1
kind: Pod
metadata: {name: bad}
spec:
  hostNetwork: true
  containers:
    - name: c
      image: nginx:latest
      securityContext: {privileged: true, runAsUser: 0}
YAML
run nonzero "trivy config: privileged pod" trivy config --exit-code 1 --severity MEDIUM,HIGH,CRITICAL --quiet "$SP/tbad"

mkdir -p "$SP/wbad/.github/workflows"
cat > "$SP/wbad/.github/workflows/bad.yml" <<'YAML'
on: push
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
YAML
run 1 "zizmor: unpinned action" ./scripts/check-workflows.sh "$SP/wbad/.github/workflows"

# A finding whose highest severity is medium: a pinned checkout that persists the
# job token. zizmor exits 13 for it, not 14, and a wrapper that read only 14 as
# findings reported this as a run that never audited (exit 2) instead of the
# blocking finding it is.
mkdir -p "$SP/wmedium/.github/workflows"
cat > "$SP/wmedium/.github/workflows/medium.yml" <<'YAML'
on: push
permissions:
  contents: read
jobs:
  a:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
YAML
run 1 "zizmor: a medium finding alone" ./scripts/check-workflows.sh "$SP/wmedium/.github/workflows"

# A workflow-level id-token grant hands every job the OIDC token, and only the
# auditor persona's excessive-permissions audit sees it. Everything else in the
# file is clean, so a rejection is the grant's.
mkdir -p "$SP/wgrant/.github/workflows"
cat > "$SP/wgrant/.github/workflows/grant.yml" <<'YAML'
on: push
permissions:
  contents: read
  id-token: write
jobs:
  a:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
        with:
          persist-credentials: false
YAML
run 1 "zizmor: workflow-level id-token grant" ./scripts/check-workflows.sh "$SP/wgrant/.github/workflows"

# A rejection is only as useful as what reaches the log: the line naming the
# manifest, and the two catalog commits the scan read its schemas at. The status
# alone says neither, so the captured output is read as well.
mkdir -p "$SP/kbad"
cat > "$SP/kbad/rv-bad.yaml" <<'YAML'
apiVersion: v1
kind: ConfigMap
metadata: {name: rv-bad}
data: {a: 1}
YAML
run 1 "kubeconform-scan: a manifest the schema rejects" ./scripts/kubeconform-scan.sh "$SP/kbad"
for want in "rv-bad.yaml" "FAIL  kubeconform exited 1." \
    "yannh/kubernetes-json-schema@$(sed -n 's/^K8S_SCHEMA_REF="\(.*\)"$/\1/p' scripts/kubeconform-scan.sh)" \
    "datreeio/CRDs-catalog@$(sed -n 's/^CRD_CATALOG_REF="\(.*\)"$/\1/p' scripts/kubeconform-scan.sh)"; do
  if grep -qF -- "$want" "$OUT"; then
    printf "  ok    %-52s\n" "kubeconform-scan: the log names ${want%%@*}"; pass=$((pass+1))
  else
    printf "  FAIL  %-52s not in the output\n" "kubeconform-scan: the log names ${want%%@*}"
    sed 's/^/          /' "$OUT"; fail=$((fail+1))
  fi
done

# renovate-config-validator is deliberately absent from this harness: it runs
# through `npx --package renovate`, which fetches the whole Renovate package and
# takes minutes. It is a CI-only gate, and this harness is meant to be runnable.
# Its rejection was proven by hand once (an invalid regex in a matchString ->
# rc=1) and that proof is recorded in the report, not re-run here.

F=policies/kyverno/networking/base/inject-adopt-lb-subnets.yaml; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("alb.ingress.kubernetes.io/subnets","alb.ingress.kubernetes.io/subnets-MUT",1)
assert m!=s, "mutation did not land"
p.write_text(m)
PY
run nonzero "kyverno test: mutated injected annotation" kyverno test policies/kyverno/tests
res $F

# The digest pin is written by Kyverno's mutating webhook, which the CLI never
# runs for an ImageValidatingPolicy. Two structural gates assert the field; this
# asserts the behaviour. Turned off in the base, admission returns the pod with
# the tag it arrived with.
F=policies/kyverno/supply-chain/base/verify-images.yaml; mut $F
plant "$F" <<'PY'
import pathlib,sys
p=pathlib.Path(sys.argv[1]); s=p.read_text()
m=s.replace("    mutateDigest: true\n", "    mutateDigest: false\n", 1)
assert m!=s, "mutation did not land"
p.write_text(m)
print("   base: mutateDigest -> false")
PY
run nonzero "digest-rewrite: admission stops pinning" ./scripts/check-digest-rewrite.sh
res $F

echo
echo "── Restored tree must be clean again ──"
run 0 "task validate (post)" task validate

echo
echo "RESULT pass=$pass fail=$fail"

# The harness owes the same assertion it demands of the gates: with every `run`
# line deleted it would report pass=0 fail=0 and exit 0, which is a green run
# over nothing checked.
MIN_CHECKS=59
total=$((pass + fail))
if [ "$total" -lt "$MIN_CHECKS" ]; then
  echo "FAIL  ran $total check(s), under the floor of $MIN_CHECKS — this harness"
  echo "      verified almost nothing, which is not the same as everything passing."
  exit 2
fi

[ "$fail" -eq 0 ]
