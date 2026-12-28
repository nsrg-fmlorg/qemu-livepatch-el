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
int	total(struct box *);
