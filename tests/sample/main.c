#include <stdio.h>
#include <unistd.h>

#include "sample.h"

int
main(void)
{
	struct box b = { 0 };

	for (;;) {
#ifdef INLINABLE
		printf("%d\n", outer(&b));
#else
		printf("%d\n", total(&b));
#endif
		fflush(stdout);
		usleep(100000);
	}
}
