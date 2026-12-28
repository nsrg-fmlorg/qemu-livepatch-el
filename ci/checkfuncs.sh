#!/bin/sh
#
# checkfuncs.sh binary debuginfo functions-file
#
# Whether replacing the functions of the file, and no others, replaces all
# the code the patch changes in this binary.
#
set -eu

BIN=$1
DBG=$2
LIST=$3
TOP=$(cd "$(dirname "$0")/.." && pwd)
REPLACED=$(grep -v '^#' "$LIST" | awk 'NF == 1 { print $1 }')
status=0

rm -f checkfuncs.failed
grep -v '^#' "$LIST" | while read -r f how; do
	# A copy of a changed function inlined into a function that stays
	# is a place the patch does not reach.  gdb puts a breakpoint at
	# every place the function's code was put; the symbol table says
	# which function each lies in.
	addrs=$(gdb -q -batch -ex "break $f" -ex "info breakpoints" "$DBG" \
	    2>/dev/null | grep -o '0x[0-9a-f]\{6,\}' | sort -u)
	if [ -z "$addrs" ]; then
		echo "FAIL: gdb finds no code of $f"
		echo fail >>checkfuncs.failed
		continue
	fi
	where=
	for a in $addrs; do
		g=$(gdb -q -batch -ex "info symbol $a" "$DBG" 2>/dev/null |
		    sed -n 's/^\([A-Za-z0-9_.]*\).* in section .*/\1/p' |
		    sed 's/\.llvm.*$//')
		where="$where ${g:-?}"
		[ "$g" = "$f" ] && continue
		if ! echo "$REPLACED" | grep -q -x "$g"; then
			echo "FAIL: code of $f lies in ${g:-an unknown place}"
			echo fail >>checkfuncs.failed
		fi
	done
	echo "$f:$where"

	if [ "$how" = inlined ]; then
		# Its own copy stays as it is, so nothing that stays may
		# get to it.
		python3 "$TOP/tools/callers.py" "$BIN" "$DBG" "$f" $REPLACED ||
		    echo fail >>checkfuncs.failed
		continue
	fi

	# The optimizer may change how a function that only this program
	# calls takes its arguments, and then marks it DW_CC_nocall (DWARF 5,
	# 7.15).  A replacement compiled on its own takes them the usual way.
	llvm-dwarfdump --name="$f" "$DBG" >die.txt 2>/dev/null || :
	if ! grep -q DW_TAG_subprogram die.txt; then
		echo "FAIL: no debug information about $f"
		echo fail >>checkfuncs.failed
	elif grep -q DW_CC_nocall die.txt; then
		echo "FAIL: $f does not take its arguments the usual way"
		echo fail >>checkfuncs.failed
	fi
done
if [ -e checkfuncs.failed ]; then
	rm -f checkfuncs.failed
	status=1
fi
exit $status
