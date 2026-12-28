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
 * would be no function to replace.  build.sh checks qemu-kvm for the same.
 */
int	total(struct box *) __attribute__((noinline));
