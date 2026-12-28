#include <stdio.h>
#include <unistd.h>

#include "sample.h"

int
main(void)
{
	struct box b = { 0 };

	for (;;) {
		printf("%d\n", total(&b));
		fflush(stdout);
		usleep(100000);
	}
}
