/*
 * Author: Alexander Atanasov <alex@zazolabs.com> 2025
 * Licensed under: GNU Affero General Public License v3.0	AGPL-3.0
 */
// ebpflb_udp_wrr.c
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <stdbool.h>
#include <unistd.h>
#include <net/if.h>
#include <time.h>

// generated from bpftool
#include "ebpflb_udp_wrr.skel.h"

static volatile bool run_expiry_flag = false;
static volatile bool keepRunning = true;

struct pgw {
	__s32 quant;
	__u32 ip;
	__u16 port;
	__u32 weight;
	__u64 last_seen;
};

struct wrr_params {
    struct bpf_spin_lock lock;
	__s32 cw;     // current weight
	__u32 mw;     // maximum weight
	__s32 di;     // decreasing interval
};

static struct wrr_params wrr_params;
static int expiry_time_seconds;

#define REG_PORT 3000
static int ebpflb_udp_wrr_pgws_changed(struct ebpflb_udp_wrr_bpf *skel);
static int ebpflb_udp_wrr_del_pgw(struct ebpflb_udp_wrr_bpf *skel, struct pgw *p);

static int expire_regs(struct ebpflb_udp_wrr_bpf *skel)
{
	struct pgw pgw;
	__u64 lookup_key = -1, next_key;
	int err, fd = bpf_map__fd(skel->maps.pgws);
	time_t now = time(0);
	int changed = 0;

	fprintf(stderr, "Expiring PGWs\n");
	while (!bpf_map_get_next_key(fd, &lookup_key, &next_key)) {
		err = bpf_map_lookup_elem(fd, &next_key, &pgw);
		if (err < 0) {
			fprintf(stderr, "failed to lookup pgw: %d\n", err);
			return -1;
		}
		if (pgw.last_seen + expiry_time_seconds < now) {
			fprintf(stderr, "Expire pgw: %x:%x\n", pgw.ip, pgw.port);
			ebpflb_udp_wrr_del_pgw(skel, &pgw);
			changed = 1;

		} else {
			fprintf(stderr, "Fresh pgw: %x:%x\n", pgw.ip, pgw.port);
		}
		lookup_key = next_key;
	}

	if (changed) {
		ebpflb_udp_wrr_pgws_changed(skel);
	}

	return 0;
}

void handle_alarm(int sig)
{
    run_expiry_flag = true;
    fprintf(stderr, "Got ALRM\n");

}

static int gcd(int a, int b)
{
	int tmp;

	while (b != 0) {
		tmp = a % b;
		a = b;
		b = tmp;
	}

	return a;
}

static int ebpflb_udp_wrr_wrr_gcd_weight(struct ebpflb_udp_wrr_bpf *skel)
{
	int g = 0;
	struct pgw ptmp;
	int err, fd = bpf_map__fd(skel->maps.pgws);
	__u64 lookup_key = -1, next_key;

	while (!bpf_map_get_next_key(fd, &lookup_key, &next_key)) {
		err = bpf_map_lookup_elem(fd, &next_key, &ptmp);
		if (err < 0) {
			fprintf(stderr, "failed to lookup pgw: %d\n", err);
			return -1;
		}

		if (ptmp.ip != 0) {
			if (ptmp.weight > 0) {
				if (g > 0) {
					g = gcd(ptmp.weight, g);
				} else {
					g = ptmp.weight;
				}
			}
		}
		lookup_key = next_key;
	}

	return g ? g : 1;
}

static int ebpflb_udp_wrr_wrr_max_weight(struct ebpflb_udp_wrr_bpf *skel)
{
	int weight = 0;
	struct pgw ptmp;
	int err, fd = bpf_map__fd(skel->maps.pgws);
	__u64 lookup_key = -1, next_key;

	while (!bpf_map_get_next_key(fd, &lookup_key, &next_key)) {
		err = bpf_map_lookup_elem(fd, &next_key, &ptmp);
		if (err < 0) {
			fprintf(stderr, "failed to lookup pgw: %d\n", err);
			return -1;
		}
		if (ptmp.weight > weight) {
			weight = ptmp.weight;
		}
		lookup_key = next_key;
	}

	return weight;
}

static int ebpflb_udp_wrr_pgws_changed(struct ebpflb_udp_wrr_bpf *skel)
{
	wrr_params.di = ebpflb_udp_wrr_wrr_gcd_weight(skel);
	wrr_params.mw = ebpflb_udp_wrr_wrr_max_weight(skel) - (wrr_params.di - 1);
	if (wrr_params.cw > wrr_params.mw || !wrr_params.cw)
		wrr_params.cw = wrr_params.mw;
	else if (wrr_params.di > 1)
		wrr_params.cw = (wrr_params.cw / wrr_params.di) * wrr_params.di + 1;

	fprintf(stderr, "cl=0 di=%d mw=%d cw=%d\n", wrr_params.di, wrr_params.mw, wrr_params.cw);
	int i = 0;
	return bpf_map_update_elem(bpf_map__fd(skel->maps.wrr_params), &i, &wrr_params, BPF_ANY);
}

static int ebpflb_udp_wrr_add_pgw(struct ebpflb_udp_wrr_bpf *skel, struct pgw *p)
{
	int rc;
	__u64 k = (__u64)p->ip | (__u64)p->port << 32;

	rc = bpf_map_update_elem(bpf_map__fd(skel->maps.pgws), &k, p, BPF_ANY);
	if (!rc) {
		ebpflb_udp_wrr_pgws_changed(skel);
	} else {
		fprintf(stderr, "Failed to add gw:%d\n", rc);
	}

	return rc;
}

static int ebpflb_udp_wrr_del_pgw(struct ebpflb_udp_wrr_bpf *skel, struct pgw *p)
{
	int rc;
#ifdef USE_MAP_ARRAY
	struct pgw p;
	p.ip = 0;
	p.port = 0;
	p.weight = 0;
	p.last_seen = 0;
	rc = bpf_map_update_elem(bpf_map__fd(skel->maps.pgws), &idx, &p, BPF_ANY);
#endif
	__u64 k = (__u64)p->ip | (__u64)p->port << 32;
	rc = bpf_map_delete_elem(bpf_map__fd(skel->maps.pgws), &k);

	return rc;
}

static int ebpflb_udp_wrr_manage_lb(struct ebpflb_udp_wrr_bpf *skel)
{
	int sockfd, n;
	struct sockaddr_in servaddr;
	int broadcast = 1;
	char buffer[128];
	struct sockaddr_in src_addr;
	unsigned int sa_len;
	struct pgw p;

	bzero(&servaddr, sizeof(servaddr));
	servaddr.sin_addr.s_addr = inet_addr("127.0.0.1");
	servaddr.sin_port = htons(REG_PORT);
	servaddr.sin_family = AF_INET;

	sockfd = socket(AF_INET, SOCK_DGRAM, 0);


	// this call is what allows broadcast packets to be sent:
	// for some strange reason go sends packets in broadcast mode so need to enable rcv here
	if (setsockopt(sockfd, SOL_SOCKET, SO_BROADCAST, &broadcast, sizeof broadcast) == -1) {
		perror("setsockopt (SO_BROADCAST)");
		exit(1);
	}

	struct timeval tv;
	tv.tv_sec = 1;
	tv.tv_usec = 0;
	if (setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO,&tv,sizeof(tv)) < 0) {
	    perror("Error");
	}

	// connect to server
	if(bind(sockfd, (struct sockaddr *)&servaddr, sizeof(servaddr)) < 0) {
		printf("\n Error : Bind Failed \n");
		exit(0);
	}



	while (keepRunning) {
		n = recvfrom(sockfd, buffer, sizeof(buffer), 0, (struct sockaddr*)&src_addr, &sa_len);
		if (n == -1) {
			if (errno == EINTR) {
				if (run_expiry_flag) {
					expire_regs(skel);
					run_expiry_flag = false;
					alarm(1);
				}
				continue;
			}
			if (errno == EAGAIN)
				continue;
			break;
		}
		if (n < 0) return n;
		if (n != 4 || n == 0)
			continue;
		unsigned int *wp = (unsigned int *)&buffer[0];
		unsigned int weight = ntohl(*wp);
		inet_ntop(AF_INET, &src_addr.sin_addr, buffer, sizeof(buffer));
		fprintf(stderr, "PGW: %s:%d weight=%d\n", buffer, ntohs(src_addr.sin_port), weight);
		p.ip = src_addr.sin_addr.s_addr;
		p.port = ntohs(src_addr.sin_port);
		p.quant = p.weight = weight;
		p.last_seen = time(0);
		// fprintf(stderr, "p.ip=%x p.port=%x p.weight=%d\n", p.ip, p.port, p.weight);
		if (ebpflb_udp_wrr_add_pgw(skel, &p) < 0) {
			perror("ebpflb_udp_wrr_add_pgw");
			ebpflb_udp_wrr_bpf__destroy(skel);
			return 1;
		}
		// if (npgws == 3) {
		//    int nnd = 1;
		//    ebpflb_udp_wrr_del_pgw(skel, nnd);
		//    fprintf(stderr, "Deleting second reg\n");
		// }
		// if (npgws == 3) {
		// 	expire_regs(skel);
		// }
	}

	// close the descriptor
	close(sockfd);
	// TODO: cleanup here
	return 0;
}

static void help(const char *me)
{
	fprintf(stderr, "Usage: %s [-t ] [-e seconds] <ifname>\n", me);
	fprintf(stderr, "-t trace all\n");
	fprintf(stderr, "-e <sec> enable gateways expiration\n");
	fprintf(stderr, "-u use gateway registration in userspace\n");
	exit(1);
}

void intHandler(int dummy) {
    keepRunning = false;
    fprintf(stderr, "Got ctrl-c\n");
}


static void setup_signals(int alrm)
{
	struct sigaction sa;


    sa.sa_handler = intHandler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART; /* Restart functions if
                                 interrupted by handler */
    if (sigaction(SIGINT, &sa, NULL) == -1) {
        fprintf(stderr, "Failed to setup INT handler\n");
    }

	if (alrm) {
	    sa.sa_handler = handle_alarm;
	    sigemptyset(&sa.sa_mask);
	    sa.sa_flags = SA_RESTART; /* Restart functions if
	                                 interrupted by handler */
	    if (sigaction(SIGALRM, &sa, NULL) == -1) {
	        fprintf(stderr, "Failed to setup ALRM handler\n");
	    }
	}
}

int main(int argc, char **argv) {
	int opt;
	int trace_all = 0;
	int kern_reg = 1;
	int expiry_time = 0;
	const char *ifname = NULL;

	while((opt = getopt(argc, argv, "e:tu")) != -1) {
		switch (opt) {
			case 't':
				trace_all = 1;
				break;
			case 'u':
				kern_reg = 0;
				break;
			case 'e':
				expiry_time = atoi(optarg);
				break;
		}
	}

	if (optind < argc) {
		ifname = argv[optind++];
	} else {
		help(argv[0]);
	}

	if (!ifname) {
		fprintf(stderr, "Error need interface name\n");
		help(argv[0]);
	}

	// Load and attach the BPF program
#ifdef NO_OPTIONS
	struct ebpflb_udp_wrr_bpf *skel = ebpflb_udp_wrr_bpf__open_and_load();
	if (!skel) {
		fprintf(stderr, "Failed to open and load BPF skeleton\n");
		return 1;
	}
#else
	struct ebpflb_udp_wrr_bpf *skel = ebpflb_udp_wrr_bpf__open();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF skeleton\n");
		return 1;
	}

	if (trace_all) {
		skel->rodata->trace_all = 1;
	}

	skel->rodata->pgw_regs = kern_reg;

	if (kern_reg && expiry_time) {
		skel->rodata->expire_gws_ns = expiry_time * 1000000000LLU;
	}

	if (ebpflb_udp_wrr_bpf__load(skel)) {
		fprintf(stderr, "Failed to load BPF object\n");
		return 1;
	}
#endif
	int ifindex = if_nametoindex(ifname);
	if (ifindex < 0) {
		perror("if_nametoindex");
		ebpflb_udp_wrr_bpf__destroy(skel);
		return 1;
	}

	if (bpf_program__attach_xdp(skel->progs.ebpflb_udp_wrr_load_balancer, ifindex) < 0) {
		fprintf(stderr, "Failed to attach XDP program\n");
		ebpflb_udp_wrr_bpf__destroy(skel);
		return 1;
	}

	if (kern_reg)
		expiry_time = 0;

	setup_signals(!!expiry_time);
	if (expiry_time) {
		expiry_time_seconds = expiry_time;
		alarm(1);
		printf("PGW expire enabled: %d sec timeout\n", expiry_time);
	}


	// signal(SIGINT, intHandler);
	printf("XDP load balancer started\n");
	printf("Press Ctrl+C to exit...\n");
	ebpflb_udp_wrr_manage_lb(skel);

	// Cleanup and detach
	printf("Cleanup ...\n");
	ebpflb_udp_wrr_bpf__detach(skel);
	ebpflb_udp_wrr_bpf__destroy(skel);
	return 0;
}
