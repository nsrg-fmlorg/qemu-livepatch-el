/*
 * total() is what the test replaces in the running program.  The patched
 * version needs everything mkkpatch has to get right: a static variable of
 * the running program, a global function of it, a static function of its
 * own, string constants, a jump table, and functions and data of libc.
 */
#include <stdio.h>

#include "sample.h"

static int calls;

int
scale(int n)
{
	return n + 1;
}

#ifndef PATCHED

static int
weight(int n)
{
	return n * 2;
}

int
total(struct box *b)
{
	calls++;
	b->n = scale(weight(1));
	return b->n;
}

#else

static const char *
name(int n)
{
	switch (n) {
	case 0:
		return "zero";
	case 1:
		return "one";
	case 2:
		return "two";
	case 3:
		return "three";
	case 4:
		return "four";
	case 5:
		return "five";
	default:
		return "many";
	}
}

int
total(struct box *b)
{
	calls++;
	if (!b->seen) {
		b->seen = 1;
		fprintf(stderr, "first call after the patch\n");
	}
	fprintf(stderr, "%s\n", name(calls % 7));
	return 1000 * scale(0) + calls;
}

#endif

#ifdef INLINABLE
int
outer(struct box *b)
{
	return total(b);
}
#endif
