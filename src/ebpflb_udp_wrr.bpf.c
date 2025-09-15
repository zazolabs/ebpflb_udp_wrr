/*
 * Author: Alexander Atanasov <alex@zazolabs.com> 2025
 * Licensed under: GNU Affero General Public License v3.0	AGPL-3.0
 */
// ebpflb_udp_wrr.bpf.c
#include <bpf/bpf_endian.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/udp.h>
#include <sys/socket.h>
#include <stdbool.h>

// Packet GateWay
struct pgw {
	__s32 quant;
	__u32 ip;
	__u16 port;
	__u32 weight;
	__u64 last_seen;
};

// PGWs IP Port address
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u64);
	__type(value, struct pgw);
} pgws SEC(".maps");

struct wrr_params {
	struct bpf_spin_lock lock;
	__s32 cw;     // current weight
	__u32 mw;     // maximum weight
	__s32 di;     // decreasing interval
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct wrr_params);
} wrr_params SEC(".maps");

static __u64 last_expire = 0;

const volatile __u64 expire_gws_ns = 0;
const volatile bool trace_all = false;
const volatile bool pgw_regs = true;

struct wrr_search {
	__u32 cw;
	struct pgw *pgw;
	__s32 gwidx;
	__u64 nstime;
};

static __always_inline struct wrr_params *ebpflb_udp_wrr_get_wrr(void);

static long restart_callback_fn(void *map, const __u64 *key, void *value, void *ctx)
{
	struct pgw *p = value;
	struct wrr_params *wrr;

	wrr = ebpflb_udp_wrr_get_wrr();
	if (!wrr)
		return 0;

	bpf_spin_lock(&wrr->lock);
	p->quant = p->weight;
	bpf_spin_unlock(&wrr->lock);

	return 0;
}

static
long sched_callback_fn(void *map, const __u64 *key, void *value, void *ctx)
{
	struct wrr_search *ws = ctx;
	struct pgw *p = value;
	if (trace_all) bpf_printk("gw: %x:%x %d key=%d cw:%d", p->ip, p->port, p->weight, *key, ws->cw);

	// need to use time_before/after here
	if (expire_gws_ns && p->last_seen + expire_gws_ns < ws->nstime) {
		if (trace_all) bpf_printk("exp: %x:%x %llu vs %llu\n", p->ip, p->port, p->last_seen, ws->nstime);
		bpf_map_delete_elem(&pgws, key);
		return 0;
	}

	if (p->quant >= ws->cw) {
		if (trace_all) bpf_printk("rgw: %d quant:%d", *key, p->quant);
		ws->pgw = p;
		ws->gwidx = *key;
		return 1;
	}
	return 0;
}


static __always_inline
struct wrr_params *ebpflb_udp_wrr_get_wrr(void)
{
	__u32 kzero = 0;
	struct wrr_params *wrr;

	wrr = bpf_map_lookup_elem(&wrr_params, &kzero);

	return wrr;
}

static __always_inline
struct pgw *ebpflb_udp_wrr_schedule(void)
{
	struct pgw *p;
	int max_restart = 16; // to avoid verifier problems
	struct wrr_params *wrr;
	int last_pass = 0;
	int restarted = 0;

	wrr = ebpflb_udp_wrr_get_wrr();
	if (!wrr) {
		if (trace_all) bpf_printk("no wrr set");
		return NULL;
	}
	if (wrr->mw == 0) {
		if (trace_all) bpf_printk("wrr mw 0");
		return NULL;
	}

	if (trace_all) bpf_printk("cw:%d", wrr->cw);

	long (*cb_p)(void *, const __u64 *, void *, void *) = &sched_callback_fn;
	struct wrr_search wss;

restart:
	// try from start to end
	wss.pgw = NULL;
	wss.gwidx = -1;
	wss.cw = wrr->cw;
	// expiry can be done from timer or be done less frequentyl
	if (expire_gws_ns)
		wss.nstime = bpf_ktime_get_coarse_ns();
	bpf_for_each_map_elem(&pgws, cb_p, &wss, 0);
	if (wss.pgw != NULL) {
#if 0
		__sync_fetch_and_sub(&wss.pgw->quant, wrr->di);
		results in clang compiler bug so use the spin lock
		no time to chase the bug
#endif
		bpf_spin_lock(&wrr->lock);
		wss.pgw->quant -= wrr->di;
		bpf_spin_unlock(&wrr->lock);

		return wss.pgw;
	}

	// same probelm as above use a lock
	// __sync_fetch_and_sub(&wrr->cw, wrr->di);
	bpf_spin_lock(&wrr->lock);
	wrr->cw -= wrr->di;
	if (wrr->cw <= 0) {
		wrr->cw = wrr->mw;
		bpf_spin_unlock(&wrr->lock);
		if (last_pass) {
			// found nothing, reset quants back and retry
			long (*cbr_p)(void *, const __u64 *, void *, void *) = &restart_callback_fn;
			bpf_for_each_map_elem(&pgws, cbr_p, NULL, 0);
			restarted = 0;
		} else {
			restarted = 1;
		}
		bpf_spin_lock(&wrr->lock);
	}
	last_pass = wrr->cw <= wrr->di;
	bpf_spin_unlock(&wrr->lock);

	if (max_restart-- > 0) {
		if (trace_all) bpf_printk("rest: cw=%d", wrr->cw);
		goto restart;
	}

	if (trace_all) bpf_printk("end null");

	return NULL;
}

static __always_inline __u16
csum_fold_helper(__u64 csum)
{
	int i;
	for (i = 0; i < 4; i++)
	{
		if (csum >> 16)
			csum = (csum & 0xffff) + (csum >> 16);
	}
	return ~csum;
}

static __always_inline __u16
iph_csum(struct iphdr *iph)
{
	iph->check = 0;
	unsigned long long csum = bpf_csum_diff(0, 0, (unsigned int *)iph, sizeof(struct iphdr), 0);
	return csum_fold_helper(csum);
}

// a better way is to create a kfunc using kernel's gcd function
static __always_inline
unsigned int gcd(unsigned int a, unsigned int b)
{
	int tmp;

	// while (b != 0) {
	//     tmp = a % b;
	//     a = b;
	//     b = tmp;
	// }

	// unroll to keep verifier happy - we have some tolerance 
	tmp = a % b;
	a = b;
	b = tmp;
	if (b == 0) return a;

	tmp = a % b;
	a = b;
	b = tmp;
	if (b == 0) return a;

	tmp = a % b;
	a = b;
	b = tmp;
	if (b == 0) return a;

	tmp = a % b;
	a = b;
	b = tmp;
	if (b == 0) return a;

	tmp = a % b;
	a = b;
	b = tmp;
	if (b == 0) return a;

	tmp = a % b;
	a = b;
	b = tmp;
	if (b == 0) return a;

	tmp = a % b;
	a = b;
	b = tmp;
	if (b == 0) return a;

	return a;
}

struct gcd_ctx {
	int g;
};

static long gcd_callback_fn(void *map, const __u64 *key, void *value, void *ctx)
{
	struct pgw *p = value;
	struct gcd_ctx *g = ctx;
	if (p->weight > 0) {
		if (g->g > 0) {
			g->g = gcd(p->weight, g->g);
		} else {
			g->g = p->weight;
		}
	}
	return 0;
}

static __always_inline int
ebpflb_udp_wrr_wrr_gcd_weight(void)
{
	long (*cb_p)(void *, const __u64 *, void *, void *) = &gcd_callback_fn;
	struct gcd_ctx gcd_ctx;

	gcd_ctx.g = 0;
	bpf_for_each_map_elem(&pgws, cb_p, &gcd_ctx, 0);

	return gcd_ctx.g;
}

struct maxw_ctx {
	int weight;
};

static long maxw_callback_fn(void *map, const __u64 *key, void *value, void *ctx)
{
	struct pgw *p = value;
	struct maxw_ctx *m = ctx;

	if (p->weight > m->weight)
		m->weight = p->weight;

	return 0;
}

static __always_inline int
ebpflb_udp_wrr_wrr_max_weight(void)
{
	long (*cb_p)(void *, const __u64 *, void *, void *) = &maxw_callback_fn;
	struct maxw_ctx maxw_ctx;

	maxw_ctx.weight = 0;
	bpf_for_each_map_elem(&pgws, cb_p, &maxw_ctx, 0);

	return maxw_ctx.weight;
}

static __always_inline int
ebpflb_udp_wrr_calc_wrr(void)
{
	struct wrr_params *wrr;

	wrr = ebpflb_udp_wrr_get_wrr();
	if (!wrr)
		return 0;

	int di = ebpflb_udp_wrr_wrr_gcd_weight();
	int mw = ebpflb_udp_wrr_wrr_max_weight() - (di - 1);
	bpf_spin_lock(&wrr->lock);
	wrr->di = di;
	wrr->mw = mw;
	if (wrr->cw > wrr->mw || !wrr->cw)
		wrr->cw = wrr->mw;
	else if (wrr->di > 1)
		wrr->cw = ((__u32)wrr->cw / wrr->di) * wrr->di + 1;

	bpf_spin_unlock(&wrr->lock);
	if (trace_all) bpf_printk("cl=0 di=%d mw=%d cw=%d\n", wrr->di, wrr->mw, wrr->cw);

	return 0;
}

SEC("xdp")
int ebpflb_udp_wrr_load_balancer(struct xdp_md *ctx) {
	void *data_end = (void *)(long)ctx->data_end;
	void *data = (void *)(long)ctx->data;

	if (trace_all) bpf_printk("ebpflb_udp_wrr_balancer received packet");

	// Ethernet header
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end) {
		if (trace_all) bpf_printk("eth1");
		return XDP_PASS;
	}


	// Check if the packet is IP (IPv4)
	if (eth->h_proto != __constant_htons(ETH_P_IP)) {
		if (trace_all)  bpf_printk("ip1");
		return XDP_PASS;
	}

	// IP header
	struct iphdr *iph = (struct iphdr *)(eth + 1);
	if ((void *)(iph + 1) > data_end) {
		if (trace_all)  bpf_printk("iph1");
		return XDP_PASS;
	}

	// Check if the protocol is TCP or UDP
	if (iph->protocol != IPPROTO_UDP || iph->ihl < 5) {
		// if (trace_all) bpf_printk("proto : %x %x", iph->protocol, iph->ihl );
		return XDP_PASS;

	}

	// packet is for us ?
	if (bpf_ntohl(iph->daddr) != 0x7f000001) {
		return XDP_PASS;
	}

	struct udphdr *udp;
	if (data + sizeof(*eth) + (iph->ihl << 2) + sizeof(*udp) > data_end) {
		bpf_printk("bad datasize");
		return 0;
	}

	udp = (struct udphdr *)((unsigned char *)iph  + (iph->ihl << 2));

	// 127.0.0.1:2152
	if (udp->dest != __constant_htons(2152)) {
		if (pgw_regs && udp->dest == __constant_htons(3000)) {
			void *cursor = udp;
			if (cursor + sizeof(*udp) + 4 > data_end) {
				bpf_printk("short payload");
				return 0;
			}
			cursor += sizeof(*udp);
			__u32 w = bpf_ntohl(*(__u32 *)(cursor));
			struct pgw p;
			p.ip = iph->saddr;
			p.port = bpf_ntohs(udp->source);
			__u64 k = (__u64)p.ip | (__u64)p.port << 32;
			p.weight = w;
			p.quant = w;
			bpf_printk("Reg %x:%x weight:%d", p.ip, p.port, w);
			// expiration can be done from a timer - keep it easy
			if (expire_gws_ns)
				p.last_seen = bpf_ktime_get_coarse_ns();
			bpf_map_update_elem(&pgws, &k, &p, BPF_ANY);
			ebpflb_udp_wrr_calc_wrr();
			return 0;
		}

		return XDP_PASS;
	}

	// ok, got a packet for us
	if (trace_all) bpf_printk("Received Source IP: 0x%x %x", bpf_ntohl(iph->saddr), bpf_ntohs(udp->source));
	if (trace_all) bpf_printk("Received Destination IP: 0x%x %x", bpf_ntohl(iph->daddr), bpf_ntohs(udp->dest));

	// select PGW to deliver packet to
	struct pgw *pgw = ebpflb_udp_wrr_schedule();
	if (!pgw) {
		bpf_printk("No PGWs found");
		return XDP_PASS;
	}

	iph->saddr = __constant_htonl(0x7f000001);
	udp->source = __constant_htons(3000);

	iph->daddr = pgw->ip;
	udp->dest = bpf_htons(pgw->port);

	/*
	 * Recalculate IP header checksum
	 * NB: We can go without updating the checksum , no body checks it on the loopback device
	 * But leave it here for correctness
	 */
	iph->check = iph_csum(iph);

	if (trace_all)
		bpf_printk("Redirecting packet to new IP 0x%x %x from IP 0x%x %x",
				bpf_ntohl(iph->daddr),
				bpf_ntohs(udp->dest),
				bpf_ntohl(iph->saddr),
				bpf_ntohs(udp->source)
			);

	// Return XDP_TX to transmit the modified packet back to the network
	return XDP_TX;
}

char _license[] SEC("license") = "GPL";
