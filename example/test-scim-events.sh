#!/bin/bash
# Test script for SCIM event payloads

BINARY=../release/secevent

echo "=== SCIM Event Payload Testing ==="
echo

# Test each SCIM event payload
EVENTS_DIR="events"
FAILED=0
PASSED=0

echo "Testing SCIM event payloads..."
echo

for event_file in "$EVENTS_DIR"/*.json; do
    [ -f "$event_file" ] || continue
    
    filename=$(basename "$event_file")
    printf "Testing %-40s " "$filename"
    
    # Encode and decode the event
    "$BINARY" encode -p "$event_file" -k private-key.pem 2>/dev/null | \
       "$BINARY" decode > /dev/null 2>&1
    
    if [ $? -eq 0 ]; then
        echo "✓ PASS"
        PASSED=$((PASSED + 1))
    else
        echo "✗ FAIL"
        FAILED=$((FAILED + 1))
    fi
done

echo
echo "================================"
echo "Results: $PASSED passed, $FAILED failed"
echo "================================"

if [ $FAILED -eq 0 ]; then
    echo "✓ All SCIM event tests passed!"
    exit 0
else
    echo "✗ Some tests failed"
    exit 1
fi
