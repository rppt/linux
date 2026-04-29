#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
# Run KHO timing tests multiple times and collect results.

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
		exit 0
		;;
	*)	exit 1 ;;
	esac
done

mkdir -p "$OUTPUT_DIR"

echo "Running $ITERATIONS KHO timing iterations..."

for i in $(seq 1 "$ITERATIONS"); do
	echo "--- Iteration $i/$ITERATIONS ---"
	if "$test_dir/vmtest.sh" -d "$BUILD_DIR" 2>&1 | tee "$OUTPUT_DIR/run_${i}.log"; then
		echo "Iteration $i: OK"
	else
		echo "Iteration $i: FAILED"
	fi
done

echo "Full results saved in: $OUTPUT_DIR"
