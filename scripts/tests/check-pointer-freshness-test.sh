#!/bin/bash
# Tests for scripts/check-pointer-freshness.sh --ci, the comparison of a PR
# against its base commit, and for sign-pointer-records.sh on the same files.
#
# Each case is a pair of commits in a throwaway repository, with records signed
# by a key minted here, so no real key is needed. Every rejection is matched on
# its message as well as its exit code: a gate that fails for some other reason
# (a bad fixture, a missing tool) must not count as having caught the problem.
#
# Usage:
#   scripts/tests/check-pointer-freshness-test.sh
#   POINTER_GATE_SCRIPT=/path/to/other/check-pointer-freshness.sh scripts/tests/...
#     runs the same cases against another version of the gate, e.g. to confirm
#     that they fail on a version with the bug.
set -euo pipefail

SCRIPTS="$(cd "$(dirname "$0")/.." && pwd)"
GATE="$(realpath "${POINTER_GATE_SCRIPT:-$SCRIPTS/check-pointer-freshness.sh}")"

# Missing tools are a failure, never a skip: a test that quietly does not run
# is how the bug these cases cover went unnoticed.
for tool in b3sum pointer-record openssl xxd git python3; do
    command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: $tool not found" >&2; exit 1; }
done

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Keep the caller's git configuration (signing, hooks, templates) out of it.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.invalid
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.invalid
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE

# The raw 32-byte seed and public key are the tail of their DER encodings.
openssl genpkey -algorithm ed25519 -outform DER -out "$WORK/key.der" 2>/dev/null
(umask 077; tail -c 32 "$WORK/key.der" > "$WORK/seed")
SEED="$(xxd -p -c 64 "$WORK/seed")"
VK="$(openssl pkey -inform DER -in "$WORK/key.der" -pubout -outform DER | tail -c 32 | xxd -p -c 64)"

REPO="$WORK/repo"
git init -q -b main "$REPO"
cd "$REPO"
mkdir scripts
cp "$GATE" scripts/check-pointer-freshness.sh
cp "$SCRIPTS/pointer-toml-lib.sh" "$SCRIPTS/sign-pointer-records.sh" scripts/
chmod +x scripts/check-pointer-freshness.sh
printf '%s\n' "$VK" > FREENET.md

# registry_start; record APP VERSION WASM_FILE ...: write pointer-records.toml.
registry_start() { printf 'author_verifying_key = "%s"\n' "$VK" > pointer-records.toml; }
record() {
    local hash out
    hash="$(b3sum "$3" | cut -d' ' -f1)"
    out="$(printf '%s\n' "$SEED" | pointer-record sign \
        --author-vk "$VK" --app-id "$1" --version "$2" --code-hash "$hash")"
    cat >> pointer-records.toml <<REC

[[record]]
app_id = "$1"
wasm_path = "$3"
pointer_key = "$(sed -n 's/^key=//p' <<<"$out")"
version = $2
code_hash = "$hash"
state = "$(sed -n 's/^state=//p' <<<"$out")"
REC
}
commit() { git add -A; git commit -q --allow-empty -m "$1"; git rev-parse HEAD; }
# Start a case on a fresh commit with parent $1.
from() { git checkout -q --detach "$1"; }

FAILURES=0
# report NAME pass|fail EXPECTED_TEXT GOT OUTPUT
report() {
    local got="$4" out="$5"
    if [ "$got" = "$2" ] && grep -qF -- "$3" <<<"$out"; then
        echo "ok    $1"
    else
        echo "WRONG $1: expected $2 with '$3', got $got:"
        printf '%s\n' "$out" | tail -n 15 | sed 's/^/        /'
        FAILURES=$((FAILURES + 1))
    fi
}

# expect NAME pass|fail EXPECTED_TEXT BASE HEAD
expect() {
    local got=pass out
    out="$(./scripts/check-pointer-freshness.sh --ci "$4" "$5" 2>&1)" || got=fail
    report "$1" "$2" "$3" "$got" "$out"
}

# ---------------------------------------------------------------------- cases

echo one > a.wasm
echo two > b.wasm
NO_REGISTRY="$(commit 'no registry yet')"

registry_start; record app.a 3 a.wasm; record app.b 3 b.wasm
BASE="$(commit 'two records at version 3')"

expect "nothing changed" pass "All 2 pointer record(s)" "$BASE" "$BASE"
expect "the registry is new" pass "no pointer-records.toml at the base" "$NO_REGISTRY" "$BASE"

from "$BASE"; registry_start; record app.a 3 a.wasm
expect "a record was deleted" fail "is GONE at head" "$BASE" "$(commit x)"

from "$BASE"; registry_start; record app.a 3 a.wasm; record appxb 3 b.wasm
expect "a record was renamed" fail "is GONE at head" "$BASE" "$(commit x)"

from "$BASE"; echo new > a.wasm; registry_start; record app.a 3 a.wasm; record app.b 3 b.wasm
expect "re-signed at the same version" fail "version did not increase" "$BASE" "$(commit x)"

from "$BASE"; echo new > a.wasm; registry_start; record app.a 2 a.wasm; record app.b 3 b.wasm
expect "re-signed at a lower version" fail "version did not increase" "$BASE" "$(commit x)"

from "$BASE"; echo new > a.wasm; registry_start; record app.b 3 b.wasm; record app.a 3 a.wasm
expect "same version, records reordered" fail "version did not increase" "$BASE" "$(commit x)"

from "$BASE"; echo new > a.wasm; registry_start; record app.a 4 a.wasm; record app.b 3 b.wasm
ADVANCED="$(commit 'app.a at version 4')"
expect "re-signed at a higher version" pass "version advanced 3 -> 4" "$BASE" "$ADVANCED"

from "$BASE"; echo three > c.wasm; record app.c 1 c.wasm
ADDED="$(commit 'app.c added')"
expect "a record was added" pass "All 3 pointer record(s)" "$BASE" "$ADDED"

# One app_id per record, no app_id twice.
from "$BASE"; registry_start; record app.a 3 a.wasm; echo 'app_id = "app.b"' >> pointer-records.toml
expect "a deleted record left its app_id behind" fail "different number of app_id lines" "$BASE" "$(commit x)"

from "$BASE"; registry_start; record app.a 3 a.wasm; record app.b 2 b.wasm
awk '/^\[\[record\]\]/ && ++n == 2 { $0 = "  " $0 } { print }' pointer-records.toml > t && mv t pointer-records.toml
expect "an indented record header hides a record" fail "line(s) the pointer scripts do not read" "$BASE" "$(commit x)"

from "$BASE"; record app.a 4 a.wasm
expect "two records for one app" fail "more than one record" "$BASE" "$(commit x)"

# A NEW record in valid TOML that the reader does not see must be refused, not
# passed over: it would never be checked, signed or published. Each case adds
# app.c to a registry that is otherwise fine and rewrites only the added lines.
# hidden NAME SED_SCRIPT
hidden() {
    local kept
    from "$BASE"
    kept="$(wc -l < pointer-records.toml)"
    echo three > c.wasm; record app.c 1 c.wasm
    sed -i -E "$((kept + 1)),\$ { $2 }" pointer-records.toml
    expect "a new record is hidden: $1" fail "line(s) the pointer scripts do not read" \
        "$BASE" "$(commit x)"
}
hidden "the whole block is indented" 's/^(.)/  \1/'
hidden "the whole block is indented with tabs" 's/^(.)/\t\1/'
hidden "spaces in the header, fields indented" 's/^([a-z])/  \1/; s/^\[\[record\]\]/[[ record ]]/'
hidden "spaces in the header only" 's/^\[\[record\]\]/[[ record ]]/'
hidden "quoted header, fields indented" 's/^([a-z])/  \1/; s/^\[\[record\]\]/[["record"]]/'
hidden "quoted keys" 's/^([a-z_]+) =/"\1" =/; s/^\[\[record\]\]/[[ record ]]/'

# Not indented, and shaped like a field, but its value is not one the reader knows.
from "$BASE"; registry_start; echo 'record = [{ app_id = "app.c" }]' >> pointer-records.toml
record app.a 3 a.wasm; record app.b 3 b.wasm
expect "records in an inline array" fail "line(s) the pointer scripts do not read" "$BASE" "$(commit x)"

from "$BASE"; sed -i '/^version = /s/^/  /' pointer-records.toml
expect "an indented field" fail "line(s) the pointer scripts do not read" "$BASE" "$(commit x)"

from "$BASE"; sed -i 's/^app_id = "app.b"/app_id = "app\\u002eb"/' pointer-records.toml
expect "an escape in a string" fail "line(s) the pointer scripts do not read" "$BASE" "$(commit x)"

# What the reader does handle must still pass, including a header in a comment.
from "$BASE"
sed -i -E 's/^\[\[record\]\]/&  # a comment/; s/^version = (.*)/version=\1\t# [[record]]/' pointer-records.toml
printf '   \n  # an indented comment, [[record]]\n#[[record]]\n' >> pointer-records.toml
expect "comments, blank lines and spacing" pass "All 2 pointer record(s)" "$BASE" "$(commit x)"

# The signer rewrites the file with its own code, which must find the same
# records. It runs the gate itself at the end, against the working tree.
# expect_sign NAME pass|fail EXPECTED_TEXT
expect_sign() {
    local got=pass out
    out="$(ATLAS_POINTER_KEY_FILE="$WORK/seed" ./scripts/sign-pointer-records.sh 2>&1)" || got=fail
    report "$1" "$2" "$3" "$got" "$out"
}
from "$BASE"; echo new > a.wasm
sed -i -E 's/^app_id = .*/&  # a comment\n# [[record]]/; s/^version = .*/&  # [[record]]/' pointer-records.toml
expect_sign "the signer reads past comments" pass "All 2 pointer record(s)"
expect "and raised the version" pass "version advanced 3 -> 4" "$BASE" "$(commit x)"

from "$BASE"; echo three > c.wasm; record app.c 1 c.wasm
sed -i 's/^app_id = "app.c"/  &/' pointer-records.toml
expect_sign "the signer refuses a line it does not read" fail "line(s) the pointer scripts do not read"
git reset -q --hard

# A base record without a version or state cannot show that the version moved.
from "$BASE"; sed -i '/^version = /d' pointer-records.toml; NO_VERSION="$(commit 'versions lost')"
echo new > a.wasm; registry_start; record app.a 4 a.wasm; record app.b 3 b.wasm
expect "the base record has no version" fail "version did not increase" "$NO_VERSION" "$(commit x)"

from "$BASE"; sed -i '/^state = /d' pointer-records.toml; NO_STATE="$(commit 'states lost')"
registry_start; record app.a 3 a.wasm; record app.b 3 b.wasm
expect "the base record has no state" fail "version did not increase" "$NO_STATE" "$(commit x)"

# The PR's base SHA is the tip of main, which may be ahead of the commit the PR
# forked from. What main gained since then is not something the PR removed.
from "$BASE"; echo unrelated > README; OLDER_PR="$(commit 'unrelated change')"
expect "main added a record after the PR forked" pass "All 2 pointer record(s)" "$ADDED" "$OLDER_PR"
expect "main re-signed a record after the PR forked" pass "All 2 pointer record(s)" "$ADVANCED" "$OLDER_PR"

# Two merge bases: main and the PR each merged the other's first commit, and the
# PR's merge dropped what main had changed.
from "$BASE"; echo unrelated > OTHER; PR1="$(commit 'PR, first commit')"
from "$ADVANCED"; git merge -q --no-edit "$PR1"; MAIN2="$(git rev-parse HEAD)"
from "$PR1"; git merge -q --no-edit -s ours "$ADVANCED"; PR2="$(git rev-parse HEAD)"
expect "more than one merge base" fail "more than one merge base" "$MAIN2" "$PR2"

git checkout -q --orphan unrelated "$BASE"; ORPHAN="$(commit 'no parent')"
expect "no common ancestor" fail "no common ancestor" "$BASE" "$ORPHAN"

# On a PR the working tree is a merge commit, not the head: it must not be read.
from "$BASE"; rm pointer-records.toml FREENET.md a.wasm
expect "the working tree is not read" pass "All 2 pointer record(s)" "$BASE" "$BASE"
git reset -q --hard

# An unreadable base must fail, not read as "nothing to compare".
expect "the base commit does not exist" fail "is not readable" \
    1111111111111111111111111111111111111111 "$BASE"

# The same for a commit that can be read but whose registry cannot.
BLOB="$(git rev-parse "$BASE:pointer-records.toml")"
from "$ADVANCED"
mv ".git/objects/${BLOB:0:2}/${BLOB:2}" "$WORK/blob"
expect "the base registry is unreadable" fail "cannot read pointer-records.toml at" "$BASE" "$ADVANCED"
mv "$WORK/blob" ".git/objects/${BLOB:0:2}/${BLOB:2}"

echo ""
if [ "$FAILURES" -ne 0 ]; then
    echo "$FAILURES case(s) gave the wrong result"
    exit 1
fi
echo "check-pointer-freshness-test: all cases as expected"
