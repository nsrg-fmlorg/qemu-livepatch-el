/*
 * A structure with padding after its first member, like the one the
 * qemu-kvm patch puts its state into.
 */
struct box {
	int		 n;
#ifdef PATCHED
	unsigned char	 seen;
#endif
	long		 x;
};

int	scale(int);
/*
 * Not inlined, or LTO would put the only copy of it into main() and there
 * would be no function to replace.  checkfuncs.sh looks for that in
 * qemu-kvm, and INLINABLE is for seeing that it finds it.
 */
#ifdef INLINABLE
int	total(struct box *) __attribute__((always_inline));
int	outer(struct box *) __attribute__((noinline));
#else
int	total(struct box *) __attribute__((noinline));
#endif
