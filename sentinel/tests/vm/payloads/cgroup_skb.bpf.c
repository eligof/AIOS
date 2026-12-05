/* cgroup_skb: an egress counter of the kind systemd attaches per unit
 * (IPAccounting=, IPAddressDeny=), loaded through libbpf -- whose feature
 * probes load programs of their own first. guard_bpf_calls shows the
 * program-load scan refuses none of it (S5 §1.3). */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} bytes SEC(".maps");

SEC("cgroup_skb/egress")
int count_egress(struct __sk_buff *skb)
{
	__u32 k = 0;
	__u64 *v = bpf_map_lookup_elem(&bytes, &k);

	if (v)
		__sync_fetch_and_add(v, skb->len);
	return 1;
}
