/* other_lsm: a do-nothing LSM program that is not Sentinel's -- systemd's
 * PID 1 loads one (restrict_filesystems) at every boot when the BPF LSM is
 * on. restart_trusted binds a decoy GUARDED_BPF to it (S5 §1.2). */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "GPL";

SEC("lsm/file_open")
int other_lsm(unsigned long long *ctx)
{
	return 0;
}
