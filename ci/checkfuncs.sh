#!/bin/sh
#
# checkfuncs.sh debuginfo function...
#
# Whether replacing these functions, and no others, replaces all of their
# code in the program the debuginfo belongs to.
#
set -eu

DBG=$1
shift
FUNCS=$*
status=0

for f in $FUNCS; do
	# An inlined copy of a changed function is a place the patch does
	# not reach.  gdb puts a breakpoint at every place the function's
	# code was put; the symbol table says which function each lies in.
	addrs=$(gdb -q -batch -ex "break $f" -ex "info breakpoints" "$DBG" \
	    2>/dev/null | grep -o '0x[0-9a-f]\{6,\}' | sort -u)
	if [ -z "$addrs" ]; then
		echo "FAIL: gdb finds no code of $f"
		status=1
		continue
	fi
	where=
	for a in $addrs; do
		g=$(gdb -q -batch -ex "info symbol $a" "$DBG" 2>/dev/null |
		    sed -n 's/^\([A-Za-z0-9_.]*\).* in section .*/\1/p')
		g=${g%%.llvm.*}
		where="$where ${g:-?}"
		if [ "$g" != "$f" ]; then
			echo "FAIL: code of $f lies in ${g:-an unknown place}"
			status=1
		fi
	done
	echo "$f:$where"

	# The optimizer may change how a function that only this program
	# calls takes its arguments, and then marks it DW_CC_nocall (DWARF 5,
	# 7.15).  A replacement compiled on its own takes them the usual way.
	llvm-dwarfdump --name="$f" "$DBG" >die.txt 2>/dev/null || :
	if ! grep -q DW_TAG_subprogram die.txt; then
		echo "FAIL: no debug information about $f"
		status=1
	elif grep -q DW_CC_nocall die.txt; then
		echo "FAIL: $f does not take its arguments the usual way"
		status=1
	fi
done
exit $status
