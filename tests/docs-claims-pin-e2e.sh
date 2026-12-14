#!/usr/bin/env bash
# Regression pins for s263 — the documentation-truth pass.
#
# DockPanel publishes the same facts on three surfaces: the .md files GitHub
# renders, docs.dockpanel.dev (mdBook, built from docs/), and the dockpanel.dev
# marketing site (website/client). Every number on them was maintained by hand
# in a dozen places at once.
#
# It drifted, exactly as you would expect. s263 found the Docker-app template
# count published as 152 on all three surfaces while the catalogue in source
# held 153 — one template added, ten claim sites not updated, nobody able to
# notice because checking meant counting a Rust array by hand.
#
# So the rule this suite enforces is: a number on a public surface must have a
# derivation from source, and that derivation runs in CI. The suite LOCATES the
# claims by pattern rather than by hard-coded line number, so adding a new claim
# site puts it under the pin automatically instead of creating a blind spot —
# the failure mode that produced the drift in the first place.
#
# Pure source/text analysis: no box, no network, no build.

set -uo pipefail
cd "$(dirname "$0")/.."

PASS=0 FAIL=0
ok()  { PASS=$((PASS+1)); printf '  \033[0;32m✓\033[0m %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  \033[0;31m✗\033[0m %s\n' "$1"; }

# The surfaces a reader can actually reach. website/client/src is the marketing
# SPA's source; it is built and served separately, so it drifts independently.
MD_SURFACES=(README.md FEATURES.md COMPARISON.md SECURITY.md CONTRIBUTING.md)
while IFS= read -r f; do MD_SURFACES+=("$f"); done < <(find docs -name '*.md' -not -path 'docs/book/*')
WEB_SURFACES=()
while IFS= read -r f; do WEB_SURFACES+=("$f"); done < <(find website/client/src -name '*.tsx' -o -name '*.ts' 2>/dev/null)

echo "── 1. Docker app template count is derived from the catalogue, not typed ──"

# The catalogue is a single static slice; each entry opens with `id:`. Counting
# `AppTemplateDef` would be one too many — the slice's own type annotation
# names it as well.
CATALOGUE=panel/agent/src/services/docker_apps.rs
N_TEMPLATES=$(awk '
  /static TEMPLATES/ { inside = 1; next }
  inside && /^\];/   { exit }
  inside && /^        id: "/ { n++ }
  END { print n + 0 }
' "$CATALOGUE")

if [ "$N_TEMPLATES" -gt 100 ]; then
  ok "catalogue parsed: $N_TEMPLATES templates in $CATALOGUE"
else
  bad "catalogue parse returned $N_TEMPLATES — the parser has drifted from the source shape, not the docs"
  echo; printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"; exit 1
fi

# Locate template-count claims by what they say, on every surface at once.
CLAIM_RE='[0-9]{2,4}([[:space:]]+(one-click|Docker|app))*[[:space:]]+[Tt]emplates'
drift=0
for f in "${MD_SURFACES[@]}" "${WEB_SURFACES[@]}"; do
  [ -f "$f" ] || continue
  while IFS= read -r hit; do
    num=$(grep -oE '^[0-9]+' <<<"$hit")
    [ -z "$num" ] && continue
    if [ "$num" != "$N_TEMPLATES" ]; then
      bad "$f claims '$hit' but the catalogue holds $N_TEMPLATES"
      drift=1
    fi
  done < <(grep -ohE "$CLAIM_RE" "$f" 2>/dev/null)
done

# The marketing site used to carry the count a second time as a bare stat-tile
# value, which the prose pattern above could not see, so it had its own arm here.
# That tile was removed in s271 and the arm then matched nothing on every run —
# a check that cannot fail, sitting in the suite looking like coverage. It is
# gone; §6 covers the site instead, by way of the register.
[ "$drift" -eq 0 ] && ok "every template-count claim on all three surfaces reads $N_TEMPLATES"

echo
echo "── 2. FEATURES.md's version stamp tracks the shipped version ──"

VERSION=$(grep -m1 '^version = ' panel/backend/Cargo.toml | sed -e 's/.*"\(.*\)".*/\1/')
STAMP=$(grep -m1 -oE '\*\*Version\*\*: v?[0-9]+\.[0-9]+\.[0-9]+' FEATURES.md | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')

if [ -z "$STAMP" ]; then
  bad "FEATURES.md has no '**Version**: vX.Y.Z' stamp to check"
elif [ "$STAMP" = "$VERSION" ]; then
  ok "FEATURES.md stamped v$STAMP, matching panel/backend/Cargo.toml"
else
  bad "FEATURES.md stamped v$STAMP but the shipped version is v$VERSION — the manifest is describing an older product"
fi

echo
echo "── 3. docs/testing.md is checked against the suites it describes ──"

TESTING=docs/testing.md
if [ ! -f "$TESTING" ]; then
  bad "docs/testing.md is missing — the published evidence page is the point of this suite"
else
  t_stamp=$(grep -m1 -oE 'Reflects v[0-9]+\.[0-9]+\.[0-9]+' "$TESTING" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')
  if [ "$t_stamp" = "$VERSION" ]; then
    ok "docs/testing.md stamped v$t_stamp, matching the shipped version"
  else
    bad "docs/testing.md stamped v${t_stamp:-none} but the shipped version is v$VERSION"
  fi

  # Every suite named in the page's assertion table must exist AND still report
  # the number the page publishes. This is the row most likely to rot: it
  # changes whenever anyone adds a pin.
  rows=0
  sum=0
  while IFS='|' read -r _ name count _; do
    suite=$(tr -d ' `' <<<"$name")
    want=$(tr -d ' ' <<<"$count")
    [[ "$suite" =~ \.sh$ ]] || continue
    [[ "$want" =~ ^[0-9]+$ ]] || continue
    rows=$((rows+1))
    sum=$((sum+want))

    if [ ! -f "tests/$suite" ]; then
      bad "docs/testing.md names tests/$suite, which does not exist"
      continue
    fi

    # Each suite prints its own tally in its own format — "passed: 25",
    # "PASS 52", "══ 17 passed, 0 failed ══". Match the number ADJACENT to the
    # word on either side rather than assuming a separator, since assuming one
    # is what made this check silently report "nothing" for the one suite whose
    # format differed.
    # </dev/null: this loop reads the table from its own stdin, and a suite that
    # runs a stdin-forwarding wrapper (docker run -i, ssh) would swallow the REST
    # of the table. The loop then ends early and the row count is silently short:
    # that is how "13 rows" once stood in for 144.
    got=$(bash "tests/$suite" 2>/dev/null </dev/null | grep -iE '(pass(ed)?[^a-z]*[0-9]+|[0-9]+[^a-z]*pass(ed)?)' | tail -1 \
          | grep -oiE '(pass(ed)?[^0-9a-z]*([0-9]+)|([0-9]+)[^0-9a-z]*pass(ed)?)' | head -1 | grep -oE '[0-9]+')
    if [ "$got" = "$want" ]; then
      ok "$suite reports $got assertions, as published"
    elif [ "$suite" = nginx-headers-pin-e2e.sh ] && [ -z "${CI:-}" ] && ! command -v nginx >/dev/null 2>&1; then
      # Its serving assertions need a real nginx and it skips them without one.
      # Never excused in CI, where the published count must be reproduced.
      echo "  NOT CHECKED: $suite count (nginx is not installed here; CI checks it)"
    else
      bad "docs/testing.md publishes $want assertions for $suite; it actually reports ${got:-nothing}"
    fi
  done < <(grep -E '^\| *`[a-z0-9-]+\.sh` *\|' "$TESTING")

  if [ "$rows" -eq 0 ]; then
    bad "no assertion-table rows parsed out of docs/testing.md — the table shape changed and this check went blind"
  else
    ok "assertion table parsed: $rows suites checked against live output"
  fi

  # Every check above walks the rows the PAGE lists, so a suite that exists on
  # disk and is simply absent from the table is invisible to all of them — the
  # page can be internally consistent and still undercount the tree. That is not
  # hypothetical: s288 shipped two new suites, neither was added here, and the
  # published total was wrong until s289 caught it from the other direction.
  # Count the tree and compare.
  # ONE deliberate exclusion, named with its reason rather than absorbed into a
  # fudge factor, so a second unpublished suite still fails:
  #
  #   docs-claims  — this suite. It re-runs the others; a row for itself would
  #                  recurse.
  #
  # There were two until s346. The other was tier2, excluded because despite its
  # `-pin-e2e.sh` name it is a LIVE-BOX suite — the arm below EXECUTES every
  # suite it publishes, and tier2 needs a running API and a database, so on this
  # runner it exits before printing any tally at all. That is still true, which
  # is exactly why publishing a row for it would have been wrong: it was renamed
  # out of the glob instead, and is described in prose on the page beside
  # live-surfaces-check.sh, which is excluded for the same reason.
  on_disk=$(find tests -maxdepth 1 -name '*-pin-e2e.sh' \
              ! -name 'docs-claims-pin-e2e.sh' | wc -l)
  if [ "$on_disk" -eq "$rows" ]; then
    ok "every pin suite on disk has a row in the table ($on_disk)"
  else
    missing=$(comm -23 \
      <(find tests -maxdepth 1 -name '*-pin-e2e.sh' ! -name 'docs-claims-pin-e2e.sh' -printf '%f\n' | sort) \
      <(grep -oE '^\| *`[a-z0-9-]+\.sh`' "$TESTING" | tr -d '|` ' | sort) | tr '\n' ' ')
    bad "$on_disk pin suites on disk but $rows rows in docs/testing.md — unpublished: ${missing:-?}"
  fi

  # The sentence introducing the table publishes its own totals ("Ten suites,
  # 260 assertions"). Every row was verified above and that sentence was not, so
  # it drifted: it read "Seven suites, 195 assertions" over an eight-row table
  # summing to 228 — two published numbers, both wrong, in front of a table that
  # was right. A number nothing derives is a number that rots.
  # The word class must admit a hyphen: every count from twenty-one on is
  # hyphenated, and `[A-Za-z]+` silently captured only the tail — "Twenty-two"
  # was read as "two". Found the moment the word check above started running
  # again, which is what an arm that cannot fail costs you.
  prose=$(grep -oE '[A-Za-z-]+ suites, \*\*[0-9]+ assertions\*\*' "$TESTING" | head -1)
  if [ -z "$prose" ]; then
    bad "no 'N suites, M assertions' summary found above the table — if it was removed, drop this check deliberately"
  else
    p_assert=$(printf '%s' "$prose" | grep -oE '[0-9]+')
    p_suites=$(printf '%s' "$prose" | sed -E 's/ suites.*//')
    # This list stopped at "twelve" while the table grew to twenty rows, so
    # `want_word` came back empty, the guard below was skipped, and the arm fell
    # straight to its ok branch: the suite-count WORD had been unverified since
    # the thirteenth suite landed, sitting in the suite looking like coverage
    # while only the assertion half still checked anything. Extended well past
    # the current count — and if it is ever exhausted again the arm now says so
    # instead of quietly agreeing.
    words="one two three four five six seven eight nine ten eleven twelve
           thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty
           twenty-one twenty-two twenty-three twenty-four twenty-five twenty-six
           twenty-seven twenty-eight twenty-nine thirty thirty-one thirty-two
           thirty-three thirty-four thirty-five thirty-six thirty-seven
           thirty-eight thirty-nine forty forty-one forty-two forty-three
           forty-four forty-five forty-six forty-seven forty-eight forty-nine
           fifty fifty-one fifty-two fifty-three fifty-four fifty-five
           fifty-six fifty-seven fifty-eight fifty-nine sixty sixty-one
           sixty-two sixty-three sixty-four sixty-five sixty-six sixty-seven
           sixty-eight sixty-nine seventy seventy-one seventy-two seventy-three
           seventy-four seventy-five seventy-six seventy-seven seventy-eight
           seventy-nine eighty eighty-one eighty-two eighty-three eighty-four
           eighty-five eighty-six eighty-seven eighty-eight eighty-nine ninety
           ninety-one ninety-two ninety-three ninety-four ninety-five
           ninety-six ninety-seven ninety-eight ninety-nine one-hundred
           one-hundred-one one-hundred-two one-hundred-three one-hundred-four
           one-hundred-five one-hundred-six one-hundred-seven one-hundred-eight
           one-hundred-nine one-hundred-ten one-hundred-eleven one-hundred-twelve
           one-hundred-thirteen one-hundred-fourteen one-hundred-fifteen
           one-hundred-sixteen one-hundred-seventeen one-hundred-eighteen
           one-hundred-nineteen one-hundred-twenty one-hundred-twenty-one
           one-hundred-twenty-two one-hundred-twenty-three one-hundred-twenty-four
           one-hundred-twenty-five one-hundred-twenty-six one-hundred-twenty-seven
           one-hundred-twenty-eight one-hundred-twenty-nine one-hundred-thirty
           one-hundred-thirty-one one-hundred-thirty-two one-hundred-thirty-three
           one-hundred-thirty-four one-hundred-thirty-five one-hundred-thirty-six
           one-hundred-thirty-seven one-hundred-thirty-eight one-hundred-thirty-nine
           one-hundred-forty one-hundred-forty-one one-hundred-forty-two
           one-hundred-forty-three one-hundred-forty-four one-hundred-forty-five
           one-hundred-forty-six one-hundred-forty-seven one-hundred-forty-eight
           one-hundred-forty-nine one-hundred-fifty
           one-hundred-fifty-one one-hundred-fifty-two one-hundred-fifty-three
           one-hundred-fifty-four one-hundred-fifty-five one-hundred-fifty-six
           one-hundred-fifty-seven one-hundred-fifty-eight one-hundred-fifty-nine
           one-hundred-sixty one-hundred-sixty-one one-hundred-sixty-two
           one-hundred-sixty-three one-hundred-sixty-four one-hundred-sixty-five
           one-hundred-sixty-six one-hundred-sixty-seven one-hundred-sixty-eight
           one-hundred-sixty-nine one-hundred-seventy one-hundred-seventy-one
           one-hundred-seventy-two one-hundred-seventy-three one-hundred-seventy-four
           one-hundred-seventy-five one-hundred-seventy-six one-hundred-seventy-seven
           one-hundred-seventy-eight one-hundred-seventy-nine one-hundred-eighty
           one-hundred-eighty-one one-hundred-eighty-two one-hundred-eighty-three
           one-hundred-eighty-four one-hundred-eighty-five one-hundred-eighty-six
           one-hundred-eighty-seven one-hundred-eighty-eight one-hundred-eighty-nine
           one-hundred-ninety one-hundred-ninety-one one-hundred-ninety-two
           one-hundred-ninety-three one-hundred-ninety-four one-hundred-ninety-five
           one-hundred-ninety-six one-hundred-ninety-seven one-hundred-ninety-eight
           one-hundred-ninety-nine two-hundred two-hundred-one two-hundred-two
           two-hundred-three two-hundred-four two-hundred-five two-hundred-six
           two-hundred-seven two-hundred-eight two-hundred-nine two-hundred-ten
           two-hundred-eleven two-hundred-twelve two-hundred-thirteen
           two-hundred-fourteen two-hundred-fifteen two-hundred-sixteen
           two-hundred-seventeen two-hundred-eighteen two-hundred-nineteen
           two-hundred-twenty two-hundred-twenty-one two-hundred-twenty-two
           two-hundred-twenty-three two-hundred-twenty-four
           two-hundred-twenty-five two-hundred-twenty-six two-hundred-twenty-seven
           two-hundred-twenty-eight two-hundred-twenty-nine two-hundred-thirty
           two-hundred-thirty-one two-hundred-thirty-two two-hundred-thirty-three
           two-hundred-thirty-four two-hundred-thirty-five two-hundred-thirty-six
           two-hundred-thirty-seven two-hundred-thirty-eight
           two-hundred-thirty-nine two-hundred-forty two-hundred-forty-one
           two-hundred-forty-two two-hundred-forty-three two-hundred-forty-four
           two-hundred-forty-five two-hundred-forty-six two-hundred-forty-seven
           two-hundred-forty-eight two-hundred-forty-nine two-hundred-fifty"
    n=0; want_word=""
    for w in $words; do n=$((n+1)); [ "$n" -eq "$rows" ] && want_word="$w"; done
    if [ "$p_assert" != "$sum" ]; then
      bad "docs/testing.md's summary says $p_assert assertions; its own table sums to $sum"
    else
      ok "the summary's assertion total ($p_assert) matches the table it introduces"
    fi
    # One arm, one verdict. Reporting the exhausted list as a `bad` and then
    # falling through to the `else` below emitted a red AND an unearned green for
    # the same claim — which is how the count would go on being published while
    # the summary line said it was checked.
    if [ -z "$want_word" ]; then
      bad "$rows suites is past the end of this check's word list — extend it rather than lose the arm"
    elif [ "$(printf '%s' "$p_suites" | tr 'A-Z' 'a-z')" != "$want_word" ]; then
      bad "docs/testing.md's summary says '$p_suites suites'; the table has $rows rows ($want_word)"
    else
      ok "the summary's suite count matches the $rows rows in the table"
    fi
  fi
fi

echo
echo "── 4. Claims the behavioural drills disproved must not reappear ──"

# docs/guides/backups.md claimed for months that site backups contained the
# database while `create_backup` was tar-over-the-webroot and nothing else
# (s259). The claim is TRUE now, since v2.34.0 — this pin exists so that if the
# database half is ever reverted, the documentation cannot go back to lying
# about it silently.
if grep -q 'site_database_specs' panel/backend/src/routes/backups.rs 2>/dev/null; then
  ok "site backups still collect database specs — the backups guide's claim remains true"
else
  bad "site backups no longer collect database specs, but docs/guides/backups.md still promises databases are included"
fi

# The mail sandbox fix (s262): OpenDKIM's config was RELOCATED into a permitted
# path. "Fixing" it by widening ReadWritePaths would pass every functional test
# while removing the reason the bug was survivable.
UNIT=$(find . -name 'dockpanel-agent.service' -not -path './panel/*/target/*' | head -1)
if [ -n "$UNIT" ] && grep -qE '^ReadWritePaths=.*/etc/opendkim\.conf' "$UNIT"; then
  bad "the agent unit was widened to /etc/opendkim.conf instead of relocating the config (see docs/testing.md)"
else
  ok "agent sandbox still not widened for opendkim — as docs/testing.md tells readers"
fi

echo
echo "── 5. The published support matrix cannot exceed the tested matrix ──"

# README's masthead names six distro families. Until 2026-07-26 the smoke matrix
# tested two of them, so four families were advertised on the strength of
# nothing — the same "green check measuring the honest half" shape the drills
# keep finding in the product, this time in our own marketing copy. The claim
# and the evidence are now bound together: name a family in the README and CI
# must exec the release binaries on it.
SMOKE=.github/workflows/smoke-test.yml

# The support claim is NOT in one place. It is in README.md, docs/getting-started.md
# and TWICE in the marketing SPA (the FAQ answer and the strip under the install
# box) — four independently-edited sites, which is precisely the shape that let
# the template count drift to 152-in-ten-places. So locate claims by what they
# SAY: any line naming three or more distro families IS a support claim,
# wherever it lives. A new claim site joins the pin by existing.
#
# Prose that merely mentions one or two distros (docs/testing.md describing the
# apt matrix, cli-reference.md's sample output) stays below the threshold.
#
# Threshold: four families, OR three families plus a word that makes the line a
# promise rather than a mention. Three-alone is not enough — CONTRIBUTING.md's
# build-tools line names Ubuntu/Debian and Fedora purely to give two package
# lists, and reading that as a support claim would put a distro under the pin
# that nobody promised. The marketing strip (`Ubuntu · Debian · CentOS · Rocky ·
# Amazon Linux`) has no promise-word at all, which is why the count arm exists.
# `Arch` is here despite nothing claiming it yet, and that is the point: the gate
# is NAME-KEYED, so a family it cannot spell is a family it cannot police. Issue
# #88 asks for an Arch installer; without this line, adding "Arch Linux" to the
# README would pass CI green with no smoke image behind it — the exact
# advertised-on-the-strength-of-nothing failure this pin exists to prevent. The
# gate only fired in the other direction, when the matrix gained an image
# `family_of` could not classify. Verified by simulation before adding it.
DISTRO_RE='Ubuntu|Debian|CentOS|Rocky|Alma[Ll]inux|Fedora|Amazon Linux|Arch'
PROMISE_RE='[Ss]upports?|[Rr]uns on|\*\*OS\*\*|Requirements'

# Normalise a distro name to a family slug, from either side of the comparison.
family_of() {
  case "$(tr '[:upper:]' '[:lower:]' <<<"$1")" in
    ubuntu*)              echo ubuntu ;;
    debian*)              echo debian ;;
    *centos*)             echo centos ;;
    rocky*)               echo rocky ;;
    alma*)                echo alma ;;
    fedora*)              echo fedora ;;
    amazon*|amzn*)        echo amazon ;;
    arch*|manjaro*)       echo arch ;;
    *)                    echo UNKNOWN ;;
  esac
}

if [ ! -f "$SMOKE" ]; then
  bad "$SMOKE is missing — nothing verifies the support claim"
else
  # Every claim site, and the families each one names.
  CLAIMED=""
  sites=0
  for f in "${MD_SURFACES[@]}" "${WEB_SURFACES[@]}"; do
    [ -f "$f" ] || continue
    while IFS= read -r line; do
      fams=$(grep -oE "$DISTRO_RE" <<<"$line" | while read -r n; do family_of "$n"; done | sort -u)
      n_fams=$(wc -w <<<"$fams")
      if [ "$n_fams" -lt 4 ]; then
        [ "$n_fams" -ge 3 ] && grep -qE "$PROMISE_RE" <<<"$line" || continue
      fi
      sites=$((sites+1))
      CLAIMED="$CLAIMED $fams"
    done < <(grep -hE "$DISTRO_RE" "$f" 2>/dev/null)
  done
  CLAIMED=$(tr ' ' '\n' <<<"$CLAIMED" | grep -v '^$' | sort -u)

  if [ "$sites" -eq 0 ]; then
    bad "no support-claim line found on any surface — the claim moved and this check went blind"
  else
    ok "support claim located on $sites site(s) across the three surfaces"
  fi

  # Tested images, from the matrix. Stops at the first non-item line so a later
  # `container:` key cannot be swept in.
  IMAGES=$(awk '
    /^ *distro:/      { inside=1; next }
    inside && /^ *#/  { next }
    inside && /^ *- / { sub(/^ *- /,""); print; next }
    inside            { exit }
  ' "$SMOKE")

  if [ -z "$CLAIMED" ] || [ -z "$IMAGES" ]; then
    bad "parsed $(wc -w <<<"$CLAIMED") claimed families and $(wc -w <<<"$IMAGES") matrix images — one side of the comparison went blind"
  else
    TESTED=$(while read -r i; do [ -n "$i" ] && family_of "$i"; done <<<"$IMAGES" | sort -u)

    # An image nobody can classify would silently count for nothing.
    if grep -qx UNKNOWN <<<"$TESTED"; then
      bad "$SMOKE lists an image this check cannot map to a distro family — extend family_of()"
    fi

    missing=""
    for fam in $CLAIMED; do
      grep -qx "$fam" <<<"$TESTED" || missing="$missing $fam"
    done

    if [ -n "$missing" ]; then
      bad "a published surface claims support for:${missing} — no image in $SMOKE tests $([ "$(wc -w <<<"$missing")" -eq 1 ] && echo it || echo them)"
    else
      ok "all $(wc -w <<<"$CLAIMED") claimed distro families are exec-tested by $SMOKE"
    fi
  fi

  # The same surfaces claim ARM64. That half IS covered — by a separate job,
  # since arm64 needs QEMU binfmt on the host rather than a container image — so
  # the matrix check above structurally cannot see it.
  if grep -qi 'ARM64' README.md; then
    if grep -qE '^ *smoke-arm64:' "$SMOKE"; then
      ok "ARM64 is claimed and $SMOKE has the smoke-arm64 job that proves it"
    else
      bad "ARM64 support is claimed but $SMOKE has no smoke-arm64 job"
    fi
  fi
fi

echo
echo "── 6. Every published figure is quoted from the measurement register ──"

# FEATURES.md §"Verified Metrics" is the register: the one place a number about
# DockPanel is written down.
#
# s271 audited every figure on the marketing page by hand and corrected six of
# them. s272 found three still wrong in the same file — two of them entries of
# the same FAQ list, three lines apart, giving different answers for the same
# measurement — and found that the GitHub and docs surfaces, which that audit
# never opened, were still publishing the panel's own memory footprint at
# ~19 MB against a real reading of ~49 MB. Five register rows were wrong, one by
# a factor of three.
#
# Auditing a page of numbers does not converge. Writing each number down once
# does. So this section enforces two properties: the register agrees with the
# source it claims to describe, and no surface states a figure the register does
# not.

REGISTER=FEATURES.md
MEAS=website/client/src/measurements.ts

declare -A REG REG_SRC REG_UNIT
reg_rows=0
while IFS='|' read -r _ metric value source _; do
  metric=$(sed -e 's/^ *//' -e 's/ *$//' -e 's/\*\*//g' <<<"$metric")
  value=$(sed -e 's/^ *//' -e 's/ *$//' <<<"$value")
  source=$(tr -d ' ' <<<"$source")
  [ "$metric" = "Metric" ] && continue
  num=$(grep -oE '[0-9]+(\.[0-9]+)?' <<<"$value" | head -1)
  [ -z "$metric" ] || [ -z "$num" ] && continue
  REG["$metric"]="$num"
  REG_SRC["$metric"]="$source"
  # The unit comes from the register's own value cell, so §6c can demand it
  # without a second hand-maintained structure to fall out of step. A bare
  # number is a weak predicate: README publishes "14 categories" twice, which
  # would satisfy a presence check for the 14 MB API footprint on its own.
  case "$value" in
    *MB*) REG_UNIT["$metric"]="MB" ;;
    *)    REG_UNIT["$metric"]="" ;;
  esac
  reg_rows=$((reg_rows+1))
done < <(awk '/^## Verified Metrics/ {inside=1; next} inside && /^## / {exit} inside && /^\|/ {print}' "$REGISTER")

if [ "$reg_rows" -lt 10 ]; then
  bad "parsed only $reg_rows rows out of $REGISTER's register — the table shape changed and this whole section went blind"
else
  ok "measurement register parsed: $reg_rows metrics from $REGISTER"
fi

# --- 6a. Every metric the register calls "derived" must match its derivation ---
#
# The derivation lives here, beside the assertion, so that reading the check
# tells you what the number means. A register row marked `derived` with no case
# below is a FAILURE rather than a skip: otherwise adding a metric would quietly
# create the blind spot this suite exists to prevent.

# Count axum route registrations under a source tree.
#
# ⚠ s354: this used to be `grep -oE '\.route\("[^"]+"'`, which requires the path
# to sit on the SAME LINE as `.route(`. rustfmt is free to wrap a registration
# whose path and handlers exceed 100 columns, and NINE routes in this tree are
# wrapped that way — `/api/ssl/contact-email`, four nginx routes and four
# wordpress routes. Every one was invisible, so the published figure read 813
# against a real 821, and it drifted further every time a handler list grew long
# enough to wrap. A line-anchored count of a construct the formatter may wrap is
# not a count of that construct.
#
# Slurped per file with `perl -0777` so the newline between `.route(` and its
# path stops mattering. Per FILE, never a concatenated stream: on one stream a
# file ending in `.route(` could match the next file's opening string literal.
route_count() {
  local total=0 n f
  while IFS= read -r f; do
    n=$(perl -0777 -ne '$c++ while /\.route\(\s*"[^"]+"/gs; END{print $c+0}' "$f")
    total=$((total + n))
  done < <(find "$1" -name '*.rs')
  echo "$total"
}

derive() {
  case "$1" in
    "App templates")
      echo "$N_TEMPLATES" ;;
    "HTTP routes")
      # Routes registered on the two axum routers. The published figure used to
      # be "776 API endpoints (496 backend + 280 agent)" — a decomposition that
      # summed correctly and matched source on neither side.
      echo $(( $(route_count panel/backend/src) + $(route_count panel/agent/src) )) ;;
    "Regression-pin assertions")
      # Re-summed from docs/testing.md's own table, independently of §3.
      awk -F'|' '/^\| *`[a-z0-9-]+\.sh` *\|/ { gsub(/ /,"",$3); s+=$3 } END { print s+0 }' docs/testing.md ;;
    "Frontend pages")
      find panel/frontend/src/pages -maxdepth 1 -name '*.tsx' 2>/dev/null | wc -l ;;
    "DB migrations")
      find panel/backend/migrations -maxdepth 1 -name '*.sql' 2>/dev/null | wc -l ;;
    "Supervised background services")
      grep -cE '^ *spawn_supervised\("' panel/backend/src/main.rs 2>/dev/null ;;
    *)
      return 1 ;;
  esac
}

derived_checked=0
for metric in "${!REG[@]}"; do
  [ "${REG_SRC[$metric]}" = "derived" ] || continue
  if ! got=$(derive "$metric"); then
    bad "the register marks '$metric' as derived, but this suite has no derivation for it — add one, or the row is published on nothing"
    continue
  fi
  got=$(tr -d ' \n' <<<"$got")
  derived_checked=$((derived_checked+1))
  if [ "$got" = "${REG[$metric]}" ]; then
    ok "$metric: register says ${REG[$metric]}, source derives $got"
  else
    bad "$metric: register says ${REG[$metric]}, source derives $got"
  fi
done

if [ "$derived_checked" -eq 0 ]; then
  bad "no derived metric was checked — either the register lost its Source column or every row stopped being derivable"
else
  ok "$derived_checked derived metrics re-computed from source"
fi

# --- 6b. The marketing site quotes the register rather than restating it ---
#
# website/client/src/measurements.ts is the SPA's single copy of these figures;
# every page imports it, so the intra-page contradiction s272 found is no longer
# expressible. What remains checkable is that the SPA's copy still agrees with
# the register — the one seam left between them.

# Read a value out of one nested block, so that `api` under `binary` and `api`
# under `ram` cannot satisfy each other's assertion.
meas_value() {
  awk -v blk="$1" -v key="$2" '
    $0 ~ "^  " blk ": \\{" { inside = 1; next }
    inside && /^  \},/     { exit }
    inside && $0 ~ "^ +" key ": " {
      line = $0
      sub(/^[^:]+: */, "", line)
      sub(/,.*$/, "", line)
      print line
      exit
    }
  ' "$MEAS"
}

check_spa() {
  local metric="$1" blk="$2" key="$3"
  local want="${REG[$metric]:-}"
  if [ -z "$want" ]; then
    bad "the register has no '$metric' row — the site check for $blk.$key lost its anchor"
    return
  fi
  local got; got=$(meas_value "$blk" "$key")
  if [ -z "$got" ]; then
    bad "$MEAS has no $blk.$key — the site's copy of '$metric' moved and this check went blind"
  elif [ "$got" = "$want" ]; then
    ok "$MEAS quotes $metric as $want"
  else
    bad "$MEAS says $blk.$key = $got; the register says '$metric' is $want"
  fi
}

if [ ! -f "$MEAS" ]; then
  bad "$MEAS is missing — the marketing site has gone back to writing its own numbers"
else
  check_spa "API binary"                               binary api
  check_spa "Agent binary"                             binary agent
  check_spa "CLI binary"                               binary cli
  check_spa "MCP binary"                               binary mcp
  check_spa "Panel binaries, all four"                 binary total
  check_spa "API RAM (RSS)"                            ram    api
  check_spa "Agent RAM (RSS)"                          ram    agent
  check_spa "Panel services RAM (agent + API)"         ram    services
  check_spa "Full-stack RAM (with bundled PostgreSQL)" ram    fullStack
fi

# --- 6c. Every surface that publishes a figure still carries the current one ---
#
# The markdown surfaces cannot import anything, so the seam there is a presence
# check: a file listed below must contain the register's value for that metric.
# Change the register and forget a surface, and that surface no longer contains
# the new number — which is exactly the drift, and it fails here.
#
# The map is deliberately explicit rather than a scan. A scan would have to read
# English to tell "the panel idles at 49 MB" from "cPanel uses 800 MB", and a
# regex that tries and quietly matches nothing is the failure mode this suite
# keeps finding elsewhere.

declare -A SURFACES=(
  ["Panel services RAM (agent + API)"]="README.md COMPARISON.md docs/getting-started.md website/client/index.html"
  ["Panel binaries, all four"]="README.md COMPARISON.md website/client/index.html"
  # s354: the two agent metrics had NO row here at all, so `docs/guides` — the
  # only surface that publishes them — could not have been checked even if it had
  # been listed. It published ~20MB/~30MB against a register reading 21/~35 for
  # 146 days, live on docs.dockpanel.dev, and no arm could see it.
  # s377: `App templates` was mapped to README alone while THREE more surfaces
  # publish it. Same shape as the s354 agent-metric gap and the s376
  # api-reference gap — the third recurrence of "the map is a hand list, and
  # what is missing from it is exactly what drifts".
  # s412: a FOURTH surface was missing — measurements.ts's own `templates: N`.
  # §1's CLAIM_RE above only matches "N templates" (number BEFORE the word),
  # so it never saw `templates: 148,` (word before number, TypeScript object
  # syntax); §1's own trailing comment claimed "§6 covers the site instead, by
  # way of the register" — untrue until this line, since the site was not
  # actually listed here. Nothing anywhere checked the one file every other
  # surface derives its own count from.
  ["App templates"]="README.md FEATURES.md docs/api-reference.md docs/cli-reference.md website/client/src/measurements.ts"
  # s377: `API binary` and `CLI binary` had NO row at all, while README.md:245
  # publishes both on the same line as `Agent binary`, which DID have one. So
  # `a37e43c` re-measured the register from the published v2.103.0 assets, moved
  # the README masthead, and left the README body quoting 22 MB against a
  # register reading 23 — for seven days, invisible, because the only arm that
  # could have seen it had no row for that metric. Its two line-mates moved
  # because they were mapped. That is the whole mechanism.
  ["API binary"]="README.md"
  ["CLI binary"]="README.md"
  ["MCP binary"]="README.md"
  # s378: the s377 repair of README.md:245 mapped that line's API and CLI
  # binaries and stopped there, while the SAME LINE also publishes the agent
  # binary, both RAM figures and the full-stack total. Four of the five gaps
  # below were on the one line the previous fix had open in front of it — the
  # class reproduced one column over. `API RAM (RSS)` had no row at all, and the
  # two s354 rows below covered one of their three publishers each.
  ["Agent binary"]="README.md docs/guides/multi-server.md"
  ["Agent RAM (RSS)"]="README.md COMPARISON.md docs/guides/multi-server.md"
  ["API RAM (RSS)"]="README.md COMPARISON.md"
  ["Full-stack RAM (with bundled PostgreSQL)"]="README.md COMPARISON.md docs/getting-started.md"
  ["HTTP routes"]="README.md docs/api-reference.md"
  ["Regression-pin assertions"]="README.md docs/testing.md"
  ["Supervised background services"]="README.md"
  # s412: both of these were declared REGISTER_ONLY below while
  # CONTRIBUTING.md:61-70 published them the whole time, inside the ASCII repo
  # tree under "Architecture" — "Frontend pages" as a stale 48 against a real
  # 53, "DB migrations" as a stale 118 against a real 119 (five OTHER counts on
  # the same tree, not register-tracked, had also drifted — fixed in the same
  # commit but not pinned, since they are not `FEATURES.md` rows). A
  # REGISTER_ONLY declaration is not verified against anything; it is trusted
  # on the strength of the person who wrote it having actually checked. Neither
  # had been.
  ["Frontend pages"]="CONTRIBUTING.md"
  ["DB migrations"]="CONTRIBUTING.md"
)

# Metrics the register is the ONLY publisher of. Declared rather than absent:
# an unlisted metric used to be silently skipped by the loop below, which is
# how four of the rows above went unguarded. Being register-only is a decision,
# and this is where it is recorded.
declare -A REGISTER_ONLY=(
)

# The map must be TOTAL over the register. §6a three sections up already rejects
# a register row marked `derived` that has no derivation, and says why: adding a
# metric would otherwise quietly create the blind spot this suite exists to
# prevent. §6c stated the same rule and did not enforce it — an unmapped metric
# was silently skipped, which is exactly how the s354, s376, s377 and s378 gaps
# each survived. A new metric now has to be placed on one side or the other.
for metric in "${!REG[@]}"; do
  if [ -n "${SURFACES[$metric]+x}" ] && [ -n "${REGISTER_ONLY[$metric]+x}" ]; then
    bad "'$metric' is both mapped to surfaces and declared register-only — one of the two is wrong"
  elif [ -z "${SURFACES[$metric]+x}" ] && [ -z "${REGISTER_ONLY[$metric]+x}" ]; then
    bad "the register publishes '$metric' but §6c neither maps it to a surface nor declares it register-only — no arm can see it drift"
  fi
done
ok "every one of the $reg_rows register metrics is either mapped to its surfaces or declared register-only"

surface_checks=0
for metric in "${!SURFACES[@]}"; do
  want="${REG[$metric]:-}"
  if [ -z "$want" ]; then
    bad "the register has no '$metric' row, but surfaces are mapped to it — the map and the register disagree"
    continue
  fi
  # A bare number is a presence check a coincidence can satisfy: README carries
  # "148 templates across 14 categories" twice, which would green the 14 MB API
  # footprint on README no matter what :245 said. Where the register states a
  # unit, demand it.
  if [ -n "${REG_UNIT[$metric]}" ]; then
    pat="(^|[^0-9.])${want} ?${REG_UNIT[$metric]}"
  else
    pat="(^|[^0-9.])${want}([^0-9.]|\$)"
  fi
  for f in ${SURFACES[$metric]}; do
    if [ ! -f "$f" ]; then
      bad "$f is mapped as publishing '$metric' but does not exist"
      continue
    fi
    surface_checks=$((surface_checks+1))
    if grep -qE "$pat" "$f"; then
      ok "$f carries the register's $metric ($want${REG_UNIT[$metric]})"
    else
      bad "$f publishes '$metric' but does not contain the register's value $want${REG_UNIT[$metric]} — it is quoting an older measurement"
    fi
  done
done

if [ "$surface_checks" -eq 0 ]; then
  bad "no surface was checked against the register — the map is empty and this arm proves nothing"
else
  ok "$surface_checks surface/metric pairs checked against the register"
fi

# --- 6d. The superseded figures must not come back ---
#
# 6c is a presence check, and mutation testing showed exactly where that is not
# enough: README states the panel's memory footprint in THREE places, so reverting
# one of them to the old ~19MB left the other two carrying the current value and
# the file still "contained" it. The arm passed while the masthead — the most-read
# line in the project — was wrong again.
#
# So the corrected figures get the same treatment §4 gives a disproved claim: an
# assertion that the old one cannot reappear. These are matched as full published
# strings rather than bare digits, because 11 and 41 occur innocently everywhere
# and a pin that fires on a coincidence gets disabled, which is worse than no pin.

declare -A SUPERSEDED=(
  ["~19MB"]="the panel's memory footprint, published for four months against a real reading of ~49MB"
  ["~19 MB"]="the panel's memory footprint, published for four months against a real reading of ~49MB"
  ["~85MB"]="full-stack memory; the real figure with PostgreSQL is ~109MB"
  ["~85 MB"]="full-stack memory; the real figure with PostgreSQL is ~109MB"
  ["~41MB"]="binaries on disk; the published release totals ~46MB"
  ["~41 MB"]="binaries on disk; the published release totals ~46MB"
  ["776 API endpoints"]="a count whose own decomposition matched source on neither side; it is 809 routes"
  ["454 E2E tests"]="a total nothing derived; the derived figure is 302 regression assertions"
  ["11 background services"]="there are 15 supervised background services"
  ["~20MB, ~30MB RAM"]="the agent's size and footprint, published on docs.dockpanel.dev for 146 days against a register reading 21 MB / ~35 MB"
  ["22 MB on disk"]="binaries on disk in the site's meta tags; the register totals 46 MB, and the tags matched no register row in either figure"
  ["~52 MB of memory"]="the panel's footprint in the site's meta tags; the two services measure ~49 MB"
  ["API (~22MB)"]="the API binary in README's own 'Under the hood' line; the published asset is 23.2 MB and the register says 23"
)

# s354 added the last two. `index.html` was the sharpest gap in this list: it is
# served on EVERY request to dockpanel.dev and is what a search engine and a
# social preview render, it hardcodes figures instead of quoting
# `measurements.ts` like the rest of the site, and it sat in neither this list
# nor the surface map above while both of its neighbours were in both.
STALE_SURFACES=(README.md COMPARISON.md FEATURES.md docs/getting-started.md
                docs/testing.md website/client/src/measurements.ts
                website/client/src/pages/Landing.tsx
                website/client/index.html docs/guides/multi-server.md)

stale_hits=0
stale_checked=0
for phrase in "${!SUPERSEDED[@]}"; do
  for f in "${STALE_SURFACES[@]}"; do
    [ -f "$f" ] || continue
    stale_checked=$((stale_checked+1))
    # FEATURES.md explains the correction in prose, so it is allowed to name the
    # old figure inside a line that also says what replaced it.
    if grep -nF -- "$phrase" "$f" 2>/dev/null | grep -cv 'against a real reading\|had been published at' >/dev/null; then
      bad "$f has gone back to publishing '$phrase' — $(printf '%s' "${SUPERSEDED[$phrase]}")"
      stale_hits=$((stale_hits+1))
    fi
  done
done

if [ "$stale_checked" -eq 0 ]; then
  bad "no surface was scanned for superseded figures — this arm proves nothing"
elif [ "$stale_hits" -eq 0 ]; then
  ok "none of the ${#SUPERSEDED[@]} superseded figures has reappeared on any of the ${#STALE_SURFACES[@]} surfaces"
fi


# ── s309: the forecast the guide advertised and the query could not reach ──
#
# docs/guides/monitoring.md publishes a disk-full forecast ("full within 48
# hours"). disk_full_forecast() refuses any window under 6 hours, and the caller
# took `LIMIT 60` against a 30s collector cadence — a ~30-minute window, so the
# alert could not fire for ANY input on ANY install. It never had: this box held
# 20,159 metrics rows at a 30.0s mean gap and 0 disk_forecast alerts, against 7
# for memory_leak, which runs the identical query WITHOUT the time gate.
#
# The unit test covering disk_full_forecast was green throughout — correctly, it
# tests the pure function and supplies its own 8-hour trend. Nothing measured
# the CALLER's window. That is what this arm exists for: a row-count bound here
# is a dead feature with a live doc claim.
echo
echo "── s309: the disk-full forecast the guide promises must be reachable ──"

DISK_Q=$(sed -n '/GAP 6: Disk-full forecast/,/fetch_all/p' panel/backend/src/services/alert_engine.rs)
if [ -z "$DISK_Q" ]; then
  bad "could not extract the disk-forecast query — this arm is measuring nothing"
else
  ok "extracted the disk-forecast query ($(wc -l <<< "$DISK_Q") lines)"
  if grep -qE "created_at > NOW\(\) - INTERVAL" <<< "$DISK_Q"; then
    ok "the disk trend is bounded by TIME, so the 6-hour minimum is reachable"
  else
    bad "the disk trend is bounded by ROW COUNT — at a 30s cadence the 6h minimum can never be met and the advertised forecast cannot fire"
  fi
fi

if grep -q "Disk-Full Forecast" docs/guides/monitoring.md; then
  ok "the guide still publishes the forecast (the claim this arm defends)"
else
  ok "the guide no longer publishes the forecast — claim withdrawn, arm moot"
fi

echo "── 7. The licence the project ships under is the one it claims ──"

# Nothing has ever checked this, which is why it rotted twice from ONE commit.
# `3274a8c` relicensed to AGPL: it rewrote LICENSE, updated five manifests and
# the ToS — and missed `website/server/package.json`, which kept declaring ISC,
# and `COMPARISON.md`, whose comparison table kept telling readers MIT. Both
# survived every review since, because a licence claim looks like prose and
# nothing derived it from the file that decides it.

if grep -q "GNU AFFERO GENERAL PUBLIC LICENSE" LICENSE; then
  ok "LICENSE is the AGPL text"
else
  bad "LICENSE is not the AGPL text — every claim below is measured against nothing"
fi

# Enumerated from disk, not listed by hand: a hand-written list cannot fail when
# somebody adds a seventh manifest, which is the failure this arm exists for. And
# the enumeration is asserted before it is trusted — an empty find would print a
# clean green having examined nothing.
mapfile -t MANIFESTS < <(find . -maxdepth 4 \( -name Cargo.toml -o -name package.json \) \
  -not -path '*/node_modules/*' -not -path '*/target/*' -not -path '*/dist/*' \
  -not -path './.git/*' | sort)
if [ "${#MANIFESTS[@]}" -lt 6 ]; then
  bad "only ${#MANIFESTS[@]} first-party manifests enumerated — the sweep went blind"
else
  ok "${#MANIFESTS[@]} first-party manifests enumerated"
  wrong=""
  for m in "${MANIFESTS[@]}"; do
    grep -qE '"?license"?[[:space:]]*[:=][[:space:]]*"AGPL-3.0-only"' "$m" \
      || wrong="$wrong ${m#./}"
  done
  if [ -z "$wrong" ]; then
    ok "every first-party manifest declares AGPL-3.0-only"
  else
    bad "manifest(s) not declaring AGPL-3.0-only:$wrong"
  fi
fi

# The reader-facing half. Scoped to DockPanel's OWN column so a comparison table
# may still say a competitor is MIT — the defect was a row asserting it about us.
if grep -qE '^\|[^|]*[Oo]pen source[^|]*\|[[:space:]]*MIT' COMPARISON.md; then
  bad "COMPARISON.md still tells readers DockPanel is MIT"
else
  ok "COMPARISON.md does not claim MIT for DockPanel"
fi

# --- 9. FEATURES.md's Source columns must name files that exist ------------
#
# The register's numbers are checked in six ways above. Its SOURCE columns —
# the "where does this live" citation on every feature row — were checked in
# none, and that is not hypothetical: `**Credential Encryption**` cited
# `services/credential_crypto.rs`, a file that has never existed in this tree
# (the real one is `services/secrets_crypto.rs`). A reader chasing the one row
# that names the project's encryption implementation was sent to nothing.
#
# The population is DERIVED from the tables rather than listed, and the offenders
# are reported in ONE assertion naming them, so the arm cannot pass by measuring
# an empty set and cannot flood the log with one line per row.
FEAT_PATHS=$(awk '/^\|/ {print}' FEATURES.md \
  | grep -oE '`[a-z_]+(/[a-z_.]+)+\.(rs|tsx|ts)`' \
  | tr -d '`' | sort -u)
feat_total=0; feat_missing=""
for rel in $FEAT_PATHS; do
  feat_total=$((feat_total+1))
  # The columns are relative to different crates (backend, agent, frontend), so
  # the path is resolved by SUFFIX anywhere under panel/ rather than by guessing
  # which column a token came from.
  if [ -z "$(find panel -path "*/$rel" -print -quit 2>/dev/null)" ]; then
    feat_missing="$feat_missing $rel"
  fi
done
if [ "$feat_total" -lt 30 ]; then
  bad "extracted only $feat_total source citations from FEATURES.md — the table shape changed and this arm proves nothing"
elif [ -n "$feat_missing" ]; then
  bad "FEATURES.md cites source file(s) that do not exist:$feat_missing"
else
  ok "all $feat_total source citations in FEATURES.md resolve to real files"
fi

echo
printf 'passed: %d   failed: %d\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
