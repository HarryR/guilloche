#!/bin/bash
# Test byte-compatibility between C, Python, and JS implementations
set -e

PASS=0
FAIL=0
TMPDIR=$(mktemp -d)
trap "rm -rf $TMPDIR" EXIT

# Compare all implementation outputs against C as reference
check() {
    local desc="$1"
    local impl fail=0
    for impl in py js; do
        if ! cmp -s "$TMPDIR/c.eps" "$TMPDIR/${impl}.eps"; then
            printf "  FAIL: %s (C vs %s)\n" "$desc" "$impl"
            diff "$TMPDIR/c.eps" "$TMPDIR/${impl}.eps" | head -5
            fail=1
        fi
    done
    if [ "$fail" -eq 0 ]; then
        printf "  PASS: %s\n" "$desc"
        PASS=$((PASS + 1))
    else
        FAIL=$((FAIL + 1))
    fi
}

check_quad() {
    local desc="$1" q impl fail
    for q in 1 2 3 4; do
        fail=0
        for impl in py js; do
            if ! cmp -s "$TMPDIR/c_q${q}.eps" "$TMPDIR/${impl}_q${q}.eps"; then
                printf "  FAIL: %s q%d (C vs %s)\n" "$desc" "$q" "$impl"
                diff "$TMPDIR/c_q${q}.eps" "$TMPDIR/${impl}_q${q}.eps" | head -5
                fail=1
            fi
        done
        if [ "$fail" -eq 0 ]; then
            printf "  PASS: %s q%d\n" "$desc" "$q"
            PASS=$((PASS + 1))
        else
            FAIL=$((FAIL + 1))
        fi
    done
}

run() {
    # run c|py|js [args...]
    local impl="$1"; shift
    case "$impl" in
        c)  "$C" "$@" ;;
        py) ./guilloche.py "$@" ;;
        js) node guilloche.mjs "$@" ;;
    esac
}

# Generate output for all three implementations
run_all() {
    # run_all [args...] — appends -o $TMPDIR/{c,py,js}.eps
    local args=("$@")
    run c  "${args[@]}" -o "$TMPDIR/c.eps"  >/dev/null 2>&1
    run py "${args[@]}" -o "$TMPDIR/py.eps" >/dev/null 2>&1
    run js "${args[@]}" -o "$TMPDIR/js.eps" >/dev/null 2>&1
}

run_all_quad() {
    local args=("$@")
    run c  "${args[@]}" -q -o "$TMPDIR/c.eps"  >/dev/null 2>&1
    run py "${args[@]}" -q -o "$TMPDIR/py.eps" >/dev/null 2>&1
    run js "${args[@]}" -q -o "$TMPDIR/js.eps" >/dev/null 2>&1
}

echo "Building C version..."
cc -std=c99 -O2 -Wall -Wextra -pedantic -o "$TMPDIR/guilloche" guilloche.c -lcrypto -lm
C="$TMPDIR/guilloche"

echo ""
echo "--- Key-value pairs ---"
run_all -k doc=INV-2024-003 -k page=1 -k total=42.50 -s "my-secret"
check "basic kv"

echo "--- Special characters ---"
run_all -k "name=John O'Brien" -k "amount=1,000.50" -s sec
check "special chars"

echo "--- Hex digest ---"
run_all -d a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2
check "hex digest"

echo "--- All zeros ---"
run_all -d 0000000000000000000000000000000000000000000000000000000000000000
check "all zeros"

echo "--- All 0xff ---"
run_all -d ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
check "all ff"

echo "--- Empty secret ---"
run_all -k data=value
check "empty secret"

echo "--- Custom size ---"
run_all -k x=1 -s k -S 200
check "size 200"

echo "--- Quadrants ---"
run_all_quad -k test=quad -s key
check_quad "quadrants"

echo "--- HMAC agreement ---"
C_HASH=$(run c -k a=1 -k b=2 -s secret -o /dev/null 2>&1 | grep HMAC | awk '{print $2}')
PY_HASH=$(run py -k a=1 -k b=2 -s secret -o /dev/null 2>&1 | grep HMAC | awk '{print $NF}')
JS_HASH=$(run js -k a=1 -k b=2 -s secret -o /dev/null 2>&1 | grep HMAC | awk '{print $2}')
if [ "$C_HASH" = "$PY_HASH" ] && [ "$C_HASH" = "$JS_HASH" ]; then
    printf "  PASS: hmac digest (%s)\n" "$C_HASH"
    PASS=$((PASS + 1))
else
    printf "  FAIL: hmac C=%s PY=%s JS=%s\n" "$C_HASH" "$PY_HASH" "$JS_HASH"
    FAIL=$((FAIL + 1))
fi

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] && exit 0 || exit 1
