# Shared by the scripts that read a candidate. All expect CAND; those that
# start a guest also set VM, WORK, S and TART.

fail() {
    printf 'FAILED: %s\n' "$*" >&2
    exit 1
}
step() { printf '\n== %s\n' "$*"; }
guest() { "$TART" exec "$VM" "$@"; }
GUEST_EXEC_TIMEOUT=${GUEST_EXEC_TIMEOUT:-10}
guest_timed() {
    limit=$1
    shift
    "$TART" exec "$VM" "$@" &
    cmd_pid=$!
    (
        /bin/sleep "$limit" &
        sleeper=$!
        trap 'kill "$sleeper" 2> /dev/null; exit 0' TERM INT HUP
        wait "$sleeper" 2> /dev/null || exit 0
        kill "$cmd_pid" 2> /dev/null || exit 0
        /bin/sleep 1 &
        sleeper=$!
        wait "$sleeper" 2> /dev/null && kill -9 "$cmd_pid" 2> /dev/null || true
    ) >/dev/null 2>&1 &
    timer_pid=$!
    if wait "$cmd_pid"; then rc=0; else rc=$?; fi
    kill "$timer_pid" 2> /dev/null || true
    wait "$timer_pid" 2> /dev/null || true
    return "$rc"
}

# Compare only fixed candidate paths, never paths read from a manifest.
# This detects accidental changes; the manifest is not a signature.
verify_candidate() {
    read -r COMMIT VERSION < "$CAND/commit" || fail 'candidate commit is missing'
    printf '%s\n' "$COMMIT" | grep -Eq '^[0-9a-f]{40}$' || fail 'invalid candidate commit'
    printf '%s\n' "$VERSION" | grep -Eq '^0\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' \
        || fail 'invalid candidate version'
    ZIP="Loose-Keys-$VERSION.zip"
    DMG="Loose-Keys-$VERSION.dmg"
    sums=$(cd "$CAND" && shasum -a 256 commit share/repo.tar share/security-harness "share/$ZIP" "share/$DMG") \
        || fail 'candidate files are missing'
    printf '%s\n' "$sums" | cmp -s - "$CAND/SHA256SUMS" || fail 'candidate changed; build a new candidate'
}

# Stop only the clone created by this invocation, even if startup or unpacking
# fails, and delete one whose cloning did not finish. A failed stop must not
# be reported as successful cleanup.
OWNED_VM=
CLONING_VM=
cleanup_guest() {
    code=$?
    trap - EXIT HUP INT TERM
    if [ -n "$CLONING_VM" ]; then
        discard_clone || code=1
    elif [ -n "$OWNED_VM" ]; then
        stop_guest || code=1
    fi
    exit "$code"
}
own_guest() {
    OWNED_VM=$VM
    trap cleanup_guest EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
}

# Clone $1 as $VM, a name no VM has yet, so that an unfinished clone of that
# name is this invocation's to delete.
clone_guest() {
    listing=$("$TART" list) || fail 'tart list failed'
    if printf '%s\n' "$listing" | awk -v vm="$VM" '$2 == vm { found = 1 } END { exit !found }'; then
        fail "a VM named $VM already exists"
    fi
    CLONING_VM=$VM
    own_guest
    "$TART" clone "$1" "$VM" > "$WORK/clone.log" 2>&1 || fail "clone; see $WORK/clone.log"
    CLONING_VM=
}

# It never ran, so it holds nothing worth keeping.
discard_clone() {
    listing=$("$TART" list) || {
        printf 'FAILED: could not list VMs to delete the unfinished clone %s; inspect it\n' "$VM" >&2
        return 1
    }
    if printf '%s\n' "$listing" | awk -v vm="$VM" '$2 == vm { found = 1 } END { exit !found }'; then
        if ! "$TART" delete "$VM" > /dev/null 2>&1; then
            printf 'FAILED: could not delete the unfinished clone %s; inspect it\n' "$VM" >&2
            return 1
        fi
    fi
    CLONING_VM=
    OWNED_VM=
}

# Clone $1 as $VM, start it headless with the candidate's share folder, and
# wait until it answers.
start_guest() {
    step "Starting a new VM, $VM, from $1"
    clone_guest "$1"
    nohup "$TART" run "$VM" --no-graphics --dir="share:$CAND/share:ro" > "$WORK/run.log" 2>&1 &
    GUEST_PID=$!
    deadline=$(( $(date +%s) + 180 ))
    until guest_timed "$GUEST_EXEC_TIMEOUT" test -f "$S/repo.tar" > /dev/null 2>&1; do
        kill -0 "$GUEST_PID" 2> /dev/null || fail "VM process exited; see $WORK/run.log"
        [ "$(date +%s)" -lt "$deadline" ] || fail "the VM did not answer within three minutes; see $WORK/run.log"
        sleep 2
    done
}

# Check the share by SHA-256, then unpack the source and the bundle under
# ~/work, where the guest checks expect them.
unpack_candidate() {
    step 'Copying the candidate in'
    for file in repo.tar security-harness "$ZIP"; do
        here=$(shasum -a 256 "$CAND/share/$file") || fail "could not hash $file"
        here=${here%% *}
        there=$(guest shasum -a 256 "$S/$file") || fail "could not hash $file in the guest"
        there=${there%% *}
        [ -n "$here" ] && [ "$here" = "$there" ] || fail "$file differs in the guest"
    done
    guest sh -c 'mkdir -p ~/work/target/release/bundle/macos &&
        tar -xf "$1/repo.tar" -C ~/work &&
        ditto -x -k "$1/$2" ~/work/target/release/bundle/macos &&
        codesign --verify --deep --strict ~/work/target/release/bundle/macos/"Loose Keys.app"' \
        sh "$S" "$ZIP" > "$WORK/unpack.log" 2>&1 || fail "unpack; see $WORK/unpack.log"
}

# Flush the guest's disk before stopping it, or a copy made just before the
# stop can be lost.
stop_guest() {
    guest_timed "$GUEST_EXEC_TIMEOUT" sync > /dev/null 2>&1 || true
    if ! "$TART" stop "$VM" > /dev/null 2>&1; then
        if ! "$TART" list | awk -v vm="$VM" '$2 == vm && $NF == "stopped" { found = 1 } END { exit !found }'; then
            printf 'FAILED: could not stop %s; inspect it before continuing\n' "$VM" >&2
            return 1
        fi
    fi
    OWNED_VM=
}
