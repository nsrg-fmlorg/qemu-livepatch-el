/*
 * The guest side of the test: /init of an initramfs, driving a modern
 * virtio-net-pci device through its registers with no driver bound.
 *
 * It brings the device up the way a driver does and sends frames (phase A),
 * waits for a line on the console, then does one of the things a driver
 * never does and that CVE-2026-137688 is about (phase B), and at the end
 * brings the device up properly once more (phase C), to see that QEMU still
 * serves it.  What QEMU told the kernel meanwhile is judged on the host.
 *
 * Register offsets and bits come from the kernel's uapi headers.  The order
 * of the initialization is the one of the virtio specification 1.2, section
 * 3.1.1, and the common configuration structure is that of section 4.1.4.3.
 * The legacy registers and the layout of a legacy queue are the ones
 * <linux/virtio_pci.h> and vring_size() of <linux/virtio_ring.h> describe.
 */

#include <sys/io.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/select.h>
#include <sys/stat.h>

#include <dirent.h>
#include <err.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <linux/pci_regs.h>
#include <linux/virtio_config.h>
#include <linux/virtio_ids.h>
#include <linux/virtio_net.h>
#include <linux/virtio_pci.h>
#include <linux/virtio_ring.h>

#define PCI_DEVICES	"/sys/bus/pci/devices"
#define PAGE		4096UL
#define QSIZE		8		/* entries in each ring */
#define RXQ		0
#define TXQ		1
#define IDLEQ		3		/* TX of a second pair, never used */
#define POOL_PAGES	4096		/* to find adjacent pages in */
#define LEGACY_MAX_NUM	1024		/* largest queue QEMU can have */
#define FRAME_LEN	60		/* shortest Ethernet frame, no FCS */
/* 4.1.2: a modern device has the ID 0x1040 plus its device type. */
#define MODERN_NET_ID	(0x1040 + VIRTIO_ID_NET)
/* 4.1.2.1: a transitional network device has the ID 0x1000. */
#define TRANS_NET_ID	0x1000

/* Where a ring lives: in our memory, at address 0, or outside guest RAM. */
enum ring_place {
	RINGS_OURS,
	RINGS_ZERO,
	RINGS_NOT_RAM
};

struct queue {
	struct vring_desc	*desc;
	struct vring_avail	*avail;
	struct vring_used	*used;
	uint64_t		 desc_gpa, avail_gpa, used_gpa;
	uint16_t		 notify_off;
};

static volatile uint8_t	*common;	/* VIRTIO_PCI_CAP_COMMON_CFG */
static volatile uint8_t	*notify;	/* VIRTIO_PCI_CAP_NOTIFY_CFG */
static uint32_t		 notify_mult;
static struct queue	 queues[2];
static uint8_t		*frame;
static uint64_t		 frame_gpa;
static uint64_t		 not_ram_gpa;
static int		 has_ring_reset;
static unsigned		 legacy_port;	/* BAR 0 of a transitional device */
static uint64_t		 pool[POOL_PAGES];	/* their addresses, sorted */
static unsigned		 pool_next;
static uint32_t		 net_features;	/* device features to ask for */

static void
say(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	fflush(stdout);
}

static void
done(void)
{
	say("vqtest: end\n");
	sync();
	/* QEMU runs with -no-reboot, so this ends it. */
	reboot(RB_AUTOBOOT);
	for (;;)
		pause();
}

static void
fail(const char *fmt, ...)
{
	va_list ap;

	printf("vqtest: FAIL: ");
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
	done();
}

static uint8_t
r8(unsigned off)
{
	return common[off];
}

static uint16_t
r16(unsigned off)
{
	return *(volatile uint16_t *)(common + off);
}

static uint32_t
r32(unsigned off)
{
	return *(volatile uint32_t *)(common + off);
}

static void
w8(unsigned off, uint8_t v)
{
	common[off] = v;
}

static void
w16(unsigned off, uint16_t v)
{
	*(volatile uint16_t *)(common + off) = v;
}

static void
w32(unsigned off, uint32_t v)
{
	*(volatile uint32_t *)(common + off) = v;
}

static void
w64(unsigned off_lo, unsigned off_hi, uint64_t v)
{
	w32(off_lo, (uint32_t)v);
	w32(off_hi, (uint32_t)(v >> 32));
}

/* The guest physical address behind a page of ours. */
static uint64_t
gpa_of(void *p)
{
	uint64_t ent;
	int fd;

	fd = open("/proc/self/pagemap", O_RDONLY);
	if (fd == -1)
		fail("pagemap: %m");
	if (pread(fd, &ent, sizeof(ent),
	    (uintptr_t)p / PAGE * sizeof(ent)) != sizeof(ent))
		fail("pagemap read: %m");
	close(fd);
	/* Documentation/admin-guide/mm/pagemap.rst: bit 63 present,
	 * bits 0-54 the page frame number. */
	if (!(ent >> 63))
		fail("page not present");
	return (ent & ((1ULL << 55) - 1)) * PAGE + (uintptr_t)p % PAGE;
}

static void *
page(void)
{
	void *p;

	p = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANONYMOUS | MAP_LOCKED | MAP_POPULATE, -1, 0);
	if (p == MAP_FAILED)
		fail("mmap: %m");
	memset(p, 0, PAGE);
	return p;
}

static void
alloc_memory(void)
{
	struct queue *q;
	int i;

	for (i = 0; i < 2; i++) {
		q = &queues[i];
		q->desc = page();
		q->avail = page();
		q->used = page();
		q->desc_gpa = gpa_of(q->desc);
		q->avail_gpa = gpa_of(q->avail);
		q->used_gpa = gpa_of(q->used);
	}
	frame = page();
	frame_gpa = gpa_of(frame);
}

static unsigned long
sysfs_hex(const char *dev, const char *attr)
{
	char path[512], buf[64];
	ssize_t n;
	int fd;

	snprintf(path, sizeof(path), PCI_DEVICES "/%s/%s", dev, attr);
	fd = open(path, O_RDONLY);
	if (fd == -1)
		return 0;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return 0;
	buf[n] = '\0';
	return strtoul(buf, NULL, 16);
}

static void
find_device(char *dev, size_t len)
{
	struct dirent *de;
	DIR *d;

	d = opendir(PCI_DEVICES);
	if (d == NULL)
		fail("%s: %m", PCI_DEVICES);
	while ((de = readdir(d)) != NULL) {
		if (de->d_name[0] == '.' || strlen(de->d_name) >= len)
			continue;
		if (sysfs_hex(de->d_name, "vendor") == 0x1af4 &&
		    (sysfs_hex(de->d_name, "device") == MODERN_NET_ID ||
		    sysfs_hex(de->d_name, "device") == TRANS_NET_ID)) {
			strcpy(dev, de->d_name);
			closedir(d);
			return;
		}
	}
	fail("no virtio-net device");
}

/* The I/O ports of BAR 0, where a transitional device has them. */
static unsigned
io_bar0(const char *dev)
{
	char path[512];
	unsigned long long start, end, flags;
	FILE *f;
	int n;

	snprintf(path, sizeof(path), PCI_DEVICES "/%s/resource", dev);
	f = fopen(path, "r");
	if (f == NULL)
		return 0;
	n = fscanf(f, "%llx %llx %llx", &start, &end, &flags);
	fclose(f);
	/* include/linux/ioport.h: IORESOURCE_IO is 0x100. */
	if (n != 3 || !(flags & 0x100) || start == 0 || end > 0xffff ||
	    end < start + VIRTIO_PCI_STATUS)
		return 0;
	return start;
}

static void *
map_bar(const char *dev, unsigned bar)
{
	char path[512];
	struct stat st;
	void *p;
	int fd;

	snprintf(path, sizeof(path), PCI_DEVICES "/%s/resource%u", dev, bar);
	fd = open(path, O_RDWR | O_SYNC);
	if (fd == -1 || fstat(fd, &st) == -1)
		fail("%s: %m", path);
	p = mmap(NULL, st.st_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED)
		fail("mmap %s: %m", path);
	close(fd);
	return p;
}

/*
 * Take the device from the kernel's virtio-pci, which holds its BARs, and
 * find the structures of 4.1.4 through the vendor capabilities.
 */
static void
attach(void)
{
	char dev[64], path[512];
	uint8_t cfg[256];
	uint16_t cmd;
	void *bars[PCI_STD_NUM_BARS] = { NULL };
	unsigned pos, bar, guard;
	uint32_t off;
	int fd;

	find_device(dev, sizeof(dev));

	snprintf(path, sizeof(path), PCI_DEVICES "/%s/driver/unbind", dev);
	fd = open(path, O_WRONLY);
	if (fd != -1) {
		if (write(fd, dev, strlen(dev)) == -1)
			fail("unbind: %m");
		close(fd);
	}

	snprintf(path, sizeof(path), PCI_DEVICES "/%s/config", dev);
	fd = open(path, O_RDWR);
	if (fd == -1)
		fail("%s: %m", path);
	cmd = PCI_COMMAND_IO | PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER;
	if (pwrite(fd, &cmd, sizeof(cmd), PCI_COMMAND) != sizeof(cmd))
		fail("PCI command: %m");
	if (pread(fd, cfg, sizeof(cfg), 0) != sizeof(cfg))
		fail("PCI config: %m");
	close(fd);

	guard = 0;
	for (pos = cfg[PCI_CAPABILITY_LIST]; pos != 0 && guard++ < 48;
	    pos = cfg[pos + PCI_CAP_LIST_NEXT]) {
		if (pos + sizeof(struct virtio_pci_notify_cap) > sizeof(cfg))
			break;
		if (cfg[pos + PCI_CAP_LIST_ID] != PCI_CAP_ID_VNDR)
			continue;
		bar = cfg[pos + VIRTIO_PCI_CAP_BAR];
		if (bar >= PCI_STD_NUM_BARS)
			continue;
		memcpy(&off, cfg + pos + VIRTIO_PCI_CAP_OFFSET, sizeof(off));
		switch (cfg[pos + VIRTIO_PCI_CAP_CFG_TYPE]) {
		case VIRTIO_PCI_CAP_COMMON_CFG:
		case VIRTIO_PCI_CAP_NOTIFY_CFG:
			break;
		default:
			continue;
		}
		if (bars[bar] == NULL)
			bars[bar] = map_bar(dev, bar);
		if (cfg[pos + VIRTIO_PCI_CAP_CFG_TYPE] ==
		    VIRTIO_PCI_CAP_COMMON_CFG) {
			common = (uint8_t *)bars[bar] + off;
		} else {
			notify = (uint8_t *)bars[bar] + off;
			memcpy(&notify_mult,
			    cfg + pos + VIRTIO_PCI_NOTIFY_CAP_MULT,
			    sizeof(notify_mult));
		}
	}
	if (common == NULL || notify == NULL)
		fail("device has no common or notify structure");
	legacy_port = io_bar0(dev);
}

static void
enable_at(unsigned n, uint64_t desc, uint64_t avail, uint64_t used)
{
	w16(VIRTIO_PCI_COMMON_Q_SELECT, n);
	w16(VIRTIO_PCI_COMMON_Q_SIZE, QSIZE);
	w64(VIRTIO_PCI_COMMON_Q_DESCLO, VIRTIO_PCI_COMMON_Q_DESCHI, desc);
	w64(VIRTIO_PCI_COMMON_Q_AVAILLO, VIRTIO_PCI_COMMON_Q_AVAILHI, avail);
	w64(VIRTIO_PCI_COMMON_Q_USEDLO, VIRTIO_PCI_COMMON_Q_USEDHI, used);
	w16(VIRTIO_PCI_COMMON_Q_ENABLE, 1);
}

static void
set_queue(unsigned n, enum ring_place place)
{
	struct queue *q = &queues[n];
	uint64_t desc, avail, used;

	switch (place) {
	case RINGS_ZERO:
		desc = avail = used = 0;
		break;
	case RINGS_NOT_RAM:
		desc = not_ram_gpa + n * 4 * PAGE;
		avail = desc + PAGE;
		used = avail + PAGE;
		break;
	default:
		memset(q->desc, 0, PAGE);
		memset(q->avail, 0, PAGE);
		memset(q->used, 0, PAGE);
		desc = q->desc_gpa;
		avail = q->avail_gpa;
		used = q->used_gpa;
		break;
	}

	w16(VIRTIO_PCI_COMMON_Q_SELECT, n);
	q->notify_off = r16(VIRTIO_PCI_COMMON_Q_NOFF);
	enable_at(n, desc, avail, used);
}

static void	reset_device(void);

/* 3.1.1, steps 1 to 6. */
static void
negotiate(void)
{
	uint32_t hi, lo, want;

	reset_device();
	w8(VIRTIO_PCI_COMMON_STATUS, VIRTIO_CONFIG_S_ACKNOWLEDGE);
	w8(VIRTIO_PCI_COMMON_STATUS,
	    VIRTIO_CONFIG_S_ACKNOWLEDGE | VIRTIO_CONFIG_S_DRIVER);

	/* Feature bits 32 and up are in the second word. */
	w32(VIRTIO_PCI_COMMON_DFSELECT, 1);
	hi = r32(VIRTIO_PCI_COMMON_DF);
	want = 1U << (VIRTIO_F_VERSION_1 - 32);
	if (!(hi & want))
		fail("device does not offer VIRTIO_F_VERSION_1");
	has_ring_reset = (hi >> (VIRTIO_F_RING_RESET - 32)) & 1;
	if (has_ring_reset)
		want |= 1U << (VIRTIO_F_RING_RESET - 32);
	w32(VIRTIO_PCI_COMMON_DFSELECT, 0);
	lo = r32(VIRTIO_PCI_COMMON_DF);
	if ((lo & net_features) != net_features) {
		say("vqtest: SKIP: device offers %#x, not %#x\n", lo,
		    net_features);
		done();
	}
	w32(VIRTIO_PCI_COMMON_GFSELECT, 0);
	w32(VIRTIO_PCI_COMMON_GF, net_features);
	w32(VIRTIO_PCI_COMMON_GFSELECT, 1);
	w32(VIRTIO_PCI_COMMON_GF, want);

	w8(VIRTIO_PCI_COMMON_STATUS, VIRTIO_CONFIG_S_ACKNOWLEDGE |
	    VIRTIO_CONFIG_S_DRIVER | VIRTIO_CONFIG_S_FEATURES_OK);
	if (!(r8(VIRTIO_PCI_COMMON_STATUS) & VIRTIO_CONFIG_S_FEATURES_OK))
		fail("device refuses the features");
}

/* 3.1.1, steps 1 to 8. */
static void
bring_up(enum ring_place tx_place)
{
	negotiate();
	set_queue(RXQ, RINGS_OURS);
	set_queue(TXQ, tx_place);

	w8(VIRTIO_PCI_COMMON_STATUS, VIRTIO_CONFIG_S_ACKNOWLEDGE |
	    VIRTIO_CONFIG_S_DRIVER | VIRTIO_CONFIG_S_FEATURES_OK |
	    VIRTIO_CONFIG_S_DRIVER_OK);
}

static void
kick(unsigned n)
{
	*(volatile uint16_t *)(notify + queues[n].notify_off * notify_mult) =
	    n;
}

/* Send one frame and wait for the device to hand the buffer back. */
static int
send_frame(void)
{
	struct queue *q = &queues[TXQ];
	struct virtio_net_hdr_v1 *hdr = (void *)frame;
	uint8_t *eth = frame + sizeof(*hdr);
	uint16_t idx;
	int i;

	memset(frame, 0, sizeof(*hdr) + FRAME_LEN);
	memset(eth, 0xff, 6);				/* broadcast */
	memcpy(eth + 6, "\x52\x54\x00\x12\x34\x56", 6);
	eth[12] = 0x88;					/* 0x88b5: IEEE 802 */
	eth[13] = 0xb5;					/* local experimental */

	idx = q->avail->idx;
	q->desc[0].addr = frame_gpa;
	q->desc[0].len = sizeof(*hdr) + FRAME_LEN;
	q->desc[0].flags = 0;
	q->desc[0].next = 0;
	q->avail->ring[idx % QSIZE] = 0;
	__sync_synchronize();
	q->avail->idx = idx + 1;
	__sync_synchronize();
	kick(TXQ);

	for (i = 0; i < 2000; i++) {
		if (q->used->idx == (uint16_t)(idx + 1))
			return 0;
		usleep(1000);
	}
	return -1;
}

static int
line_waiting(void)
{
	struct timeval tv = { 0, 0 };
	char buf[64];
	fd_set fds;

	FD_ZERO(&fds);
	FD_SET(STDIN_FILENO, &fds);
	if (select(STDIN_FILENO + 1, &fds, NULL, NULL, &tv) <= 0)
		return 0;
	return read(STDIN_FILENO, buf, sizeof(buf)) > 0;
}

static void
reset_queue(unsigned n)
{
	int i;

	w16(VIRTIO_PCI_COMMON_Q_SELECT, n);
	w16(VIRTIO_PCI_COMMON_Q_RESET, 1);
	for (i = 0; r16(VIRTIO_PCI_COMMON_Q_ENABLE) != 0; i++) {
		if (i == 1000)
			fail("queue does not reset");
		usleep(1000);
	}
}

static void
reset_tx_queue(void)
{
	if (!has_ring_reset) {
		say("vqtest: SKIP: device does not offer VIRTIO_F_RING_RESET\n");
		done();
	}
	reset_queue(TXQ);
}

static void
reset_device(void)
{
	int i;

	w8(VIRTIO_PCI_COMMON_STATUS, 0);
	for (i = 0; r8(VIRTIO_PCI_COMMON_STATUS) != 0; i++) {
		if (i == 1000)
			fail("device does not reset");
		usleep(1000);
	}
}

static int
by_address(const void *a, const void *b)
{
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;

	return (x > y) - (x < y);
}

/*
 * The address of this many pages of ours that lie next to each other in
 * the memory of the guest.  Where they are in ours does not matter: only
 * the device looks at them.
 */
static uint64_t
adjacent_pages(unsigned want)
{
	uint8_t *p;
	unsigned i, run;

	if (pool[0] == 0) {
		p = mmap(NULL, POOL_PAGES * PAGE, PROT_READ | PROT_WRITE,
		    MAP_PRIVATE | MAP_ANONYMOUS | MAP_LOCKED | MAP_POPULATE,
		    -1, 0);
		if (p == MAP_FAILED)
			fail("mmap: %m");
		memset(p, 0, POOL_PAGES * PAGE);
		for (i = 0; i < POOL_PAGES; i++)
			pool[i] = gpa_of(p + i * PAGE);
		qsort(pool, POOL_PAGES, sizeof(pool[0]), by_address);
	}
	run = 0;
	for (i = pool_next; i < POOL_PAGES; i++) {
		if (run != 0 && pool[i] == pool[i - 1] + PAGE)
			run++;
		else
			run = 1;
		if (run == want) {
			pool_next = i + 1;
			return pool[i - (want - 1)];
		}
	}
	fail("no %u adjacent pages", want);
	return 0;
}

/* A legacy queue: one piece of memory, named by its page number. */
static void
legacy_queue(unsigned n)
{
	uint64_t gpa;
	unsigned num, pages;

	outw(n, legacy_port + VIRTIO_PCI_QUEUE_SEL);
	num = inw(legacy_port + VIRTIO_PCI_QUEUE_NUM);
	if (num == 0 || num > LEGACY_MAX_NUM)
		fail("legacy queue %u has %u entries", n, num);
	pages = (vring_size(num, VIRTIO_PCI_VRING_ALIGN) + PAGE - 1) / PAGE;
	gpa = adjacent_pages(pages);
	if (gpa >> VIRTIO_PCI_QUEUE_ADDR_SHIFT > UINT32_MAX)
		fail("legacy queue %u is too high in memory", n);
	outl(gpa >> VIRTIO_PCI_QUEUE_ADDR_SHIFT,
	    legacy_port + VIRTIO_PCI_QUEUE_PFN);
}

/* Bring the device up through the registers of before virtio 1.0. */
static void
legacy_bring_up(void)
{
	if (legacy_port == 0) {
		say("vqtest: SKIP: device has no legacy registers\n");
		done();
	}
	if (iopl(3) == -1)
		fail("iopl: %m");
	outb(0, legacy_port + VIRTIO_PCI_STATUS);
	outb(VIRTIO_CONFIG_S_ACKNOWLEDGE, legacy_port + VIRTIO_PCI_STATUS);
	outb(VIRTIO_CONFIG_S_ACKNOWLEDGE | VIRTIO_CONFIG_S_DRIVER,
	    legacy_port + VIRTIO_PCI_STATUS);
	outl(0, legacy_port + VIRTIO_PCI_GUEST_FEATURES);
	legacy_queue(RXQ);
	legacy_queue(TXQ);
	outb(VIRTIO_CONFIG_S_ACKNOWLEDGE | VIRTIO_CONFIG_S_DRIVER |
	    VIRTIO_CONFIG_S_DRIVER_OK, legacy_port + VIRTIO_PCI_STATUS);
	usleep(100000);
}

static void
misbehave(const char *mode)
{
	if (strcmp(mode, "cold") == 0) {
		/* Reset the device, then enable TX with no rings. */
		bring_up(RINGS_ZERO);
	} else if (strcmp(mode, "qreset") == 0) {
		/* Reset the queue, then enable it with no rings. */
		reset_tx_queue();
		set_queue(TXQ, RINGS_ZERO);
	} else if (strcmp(mode, "bounce") == 0) {
		/* Reset the queue, then enable it with rings outside RAM. */
		reset_tx_queue();
		set_queue(TXQ, RINGS_NOT_RAM);
	} else if (strcmp(mode, "qenable") == 0) {
		/* Enable the running queue again, with rings outside RAM. */
		set_queue(TXQ, RINGS_NOT_RAM);
	} else if (strcmp(mode, "legacy") == 0) {
		/*
		 * Set the queues up the legacy way, which leaves them
		 * disabled in the modern registers, and enable TX there.
		 */
		legacy_bring_up();
		set_queue(TXQ, RINGS_OURS);
	} else if (strcmp(mode, "idlereset") == 0) {
		/*
		 * With the device not yet running, give a queue that never
		 * ran its rings and reset it.
		 */
		negotiate();
		w16(VIRTIO_PCI_COMMON_Q_SELECT, IDLEQ);
		if (r16(VIRTIO_PCI_COMMON_Q_SIZE) == 0) {
			say("vqtest: SKIP: device has no queue %d\n", IDLEQ);
			done();
		}
		enable_at(IDLEQ, queues[TXQ].desc_gpa, queues[TXQ].avail_gpa,
		    queues[TXQ].used_gpa);
		reset_queue(IDLEQ);
	} else if (strcmp(mode, "none") != 0) {
		fail("unknown vqmode %s", mode);
	}
	if (strcmp(mode, "none") != 0 && strcmp(mode, "idlereset") != 0)
		kick(TXQ);
	usleep(300000);
}

static void
cmdline(const char *key, char *val, size_t len)
{
	char buf[2048], *p;
	ssize_t n;
	int fd;

	val[0] = '\0';
	fd = open("/proc/cmdline", O_RDONLY);
	if (fd == -1)
		return;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return;
	buf[n] = '\0';
	for (p = strtok(buf, " \n"); p != NULL; p = strtok(NULL, " \n")) {
		if (strncmp(p, key, strlen(key)) == 0 &&
		    p[strlen(key)] == '=') {
			snprintf(val, len, "%s", p + strlen(key) + 1);
			return;
		}
	}
}

int
main(void)
{
	char mode[32], gpa[32];
	unsigned sent;
	int i;

	mount("proc", "/proc", "proc", 0, NULL);
	mount("sysfs", "/sys", "sysfs", 0, NULL);

	cmdline("vqmode", mode, sizeof(mode));
	cmdline("vqgpa", gpa, sizeof(gpa));
	not_ram_gpa = strtoull(gpa, NULL, 0);
	if (mode[0] == '\0' || not_ram_gpa == 0)
		fail("vqmode= and vqgpa= are needed");

	/* The device keeps its second pair of queues only for a driver
	 * that takes VIRTIO_NET_F_MQ, which needs the control queue. */
	if (strcmp(mode, "idlereset") == 0)
		net_features = 1U << VIRTIO_NET_F_MQ |
		    1U << VIRTIO_NET_F_CTRL_VQ;

	alloc_memory();
	attach();

	bring_up(RINGS_OURS);
	say("vqtest: A: running\n");
	for (sent = 0; !line_waiting(); sent++) {
		if (send_frame() == -1)
			fail("A: frame %u did not come back", sent);
		usleep(20000);
	}
	say("vqtest: A: ok, %u frames\n", sent);

	misbehave(mode);
	say("vqtest: B: done (%s)\n", mode);

	bring_up(RINGS_OURS);
	for (i = 0; i < 8; i++) {
		if (send_frame() == -1)
			fail("C: frame %d did not come back", i);
	}
	say("vqtest: C: ok\n");
	done();
	return 0;
}
