#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# Run KHO timing tests multiple times and collect results.
# Usage: ./run_kho_timing.sh [-n iterations] [-d build_dir] [-o output_dir]

set -ue

test_dir=$(realpath "$(dirname "$0")")
kernel_dir=$(realpath "$test_dir/../../../..")

ITERATIONS=10
BUILD_DIR="$kernel_dir/.kho"
OUTPUT_DIR="$kernel_dir/kho-timing-results"

while getopts 'n:d:o:h' opt; do
	case $opt in
	n)	ITERATIONS="$OPTARG" ;;
	d)	BUILD_DIR="$OPTARG" ;;
	o)	OUTPUT_DIR="$OPTARG" ;;
	h)
		echo "Usage: $0 [-n iterations] [-d build_dir] [-o output_dir]"
		echo "  -n  Number of test iterations (default: 10)"
		echo "  -d  Kernel build directory (default: .kho)"
		echo "  -o  Output directory for results (default: kho-timing-results)"
		exit 0
		;;
	*)	exit 1 ;;
	esac
done

mkdir -p "$OUTPUT_DIR"
SUMMARY="$OUTPUT_DIR/summary.txt"

echo "KHO Timing Test Results" > "$SUMMARY"
echo "=======================" >> "$SUMMARY"
echo "Date: $(date)" >> "$SUMMARY"
echo "Iterations: $ITERATIONS" >> "$SUMMARY"
echo "" >> "$SUMMARY"

echo "Running $ITERATIONS KHO timing iterations..."

for i in $(seq 1 "$ITERATIONS"); do
	echo "--- Iteration $i/$ITERATIONS ---"

	# Run the vmtest - it will build kernel on first run
	if "$test_dir/vmtest.sh" -d "$BUILD_DIR" 2>&1 | tee "$OUTPUT_DIR/run_${i}.log"; then
		# Extract timing data from the log
		echo "Iteration $i:" >> "$SUMMARY"
		grep "KHO_TIMING" "$OUTPUT_DIR/run_${i}.log" >> "$SUMMARY" 2>/dev/null || true
		echo "" >> "$SUMMARY"
	else
		echo "Iteration $i: FAILED" >> "$SUMMARY"
		echo "" >> "$SUMMARY"
	fi
done

echo ""
echo "=== Summary ==="
cat "$SUMMARY"
echo ""
echo "Full results saved in: $OUTPUT_DIR"
