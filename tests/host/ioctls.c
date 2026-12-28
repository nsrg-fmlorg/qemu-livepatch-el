/* Print the numbers of the two ioctls the test traces. */
#include <sys/ioctl.h>

#include <stdio.h>

#include <linux/vhost.h>

int
main(void)
{
	printf("SET_BACKEND=%#lx\nSET_ADDR=%#lx\n",
	    (unsigned long)VHOST_NET_SET_BACKEND,
	    (unsigned long)VHOST_SET_VRING_ADDR);
	return 0;
}
