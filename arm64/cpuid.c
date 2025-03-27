#include "hypercalls.h"
#include "kvm/kvm.h"
#include "kvm/kvm-cpu.h"

#include <linux/arm-smccc.h>
#include <linux/psci.h>

struct pv_cpuid {
	u64	midr_el1;
	u64	revidr_el1;
	u64	aidr_el1;
};

static struct pv_cpuid *cpuids;
static size_t nr_cpuids;

static bool kvm_cpu__handle_pv_cpuid_version(struct kvm_cpu *vcpu)
{
	struct arm_smccc_res res = {
		.a0	= SMCCC_RET_SUCCESS,
		.a1	= PSCI_VERSION(1, 0),
		.a2	= nr_cpuids,
	};

	kvm_cpu__set_smccc_return(vcpu, &res);
	return true;
}

static bool kvm_cpu__handle_pv_cpuid(struct kvm_cpu *vcpu)
{
	struct arm_smccc_res res = {};
	u64 idx, r2, r3;

	kvm_cpu__get_one_reg(vcpu, ARM64_CORE_REG(regs.regs[1]), &idx);
	kvm_cpu__get_one_reg(vcpu, ARM64_CORE_REG(regs.regs[2]), &r2);
	kvm_cpu__get_one_reg(vcpu, ARM64_CORE_REG(regs.regs[3]), &r3);

	if (idx >= nr_cpuids || r2 || r3) {
		res.a0 = SMCCC_RET_INVALID_PARAMETER;
		kvm_cpu__set_smccc_return(vcpu, &res);
		return true;
	}

	res.a0 = SMCCC_RET_SUCCESS;
	res.a1 = cpuids[idx].midr_el1;
	res.a2 = cpuids[idx].revidr_el1;
	res.a3 = cpuids[idx].aidr_el1;

	kvm_cpu__set_smccc_return(vcpu, &res);
	return true;
}

#define FMT_SYS_CPUID_REG "/sys/devices/system/cpu/cpu%u/regs/identification/%s"

static u64 read_cpuid_reg(unsigned int cpu, const char *reg, bool optional)
{
	char *path, *buf;
	u64 val;
	int fd;

	path = calloc(1, PAGE_SIZE);
	if (!path)
		die_perror("calloc");

	buf = calloc(1, PAGE_SIZE);
	if (!buf)
		die_perror("calloc");

	if (snprintf(path, PAGE_SIZE, FMT_SYS_CPUID_REG, cpu, reg) >= PAGE_SIZE)
		die("snprintf");

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		if (errno != ENOENT || !optional)
			die_perror("open");

		free(path);
		free(buf);
		return 0;
	}

	free(path);

	if (read_file(fd, buf, PAGE_SIZE) < 0)
		die_perror("read_file");

	close(fd);

	val = strtoul(buf, NULL, 16);
	free(buf);
	return val;
}

static void add_cpuid_regs(unsigned int cpu)
{
	struct pv_cpuid cpuid = {
		.midr_el1	= read_cpuid_reg(cpu, "midr_el1", false),
		.revidr_el1	= read_cpuid_reg(cpu, "revidr_el1", false),

		/*
		 * Kernels prior to $COMMIT didn't expose AIDR_EL1 to userspace,
		 * handle gracefully.
		 */
		.aidr_el1	= read_cpuid_reg(cpu, "aidr_el1", true),
	};

	for (size_t i = 0; i < nr_cpuids; i++) {
		if (!memcmp(&cpuid, &cpuids[i], sizeof(cpuid)))
			return;
	}

	cpuids = realloc(cpuids, (++nr_cpuids) * sizeof(*cpuids));
	if (!cpuids)
		die("realloc");

	cpuids[nr_cpuids - 1] = cpuid;
}

void kvm_cpu__setup_pv_cpuid(struct kvm_cpu *vcpu)
{
	struct kvm *kvm = vcpu->kvm;
	cpu_set_t default_affinity;
	cpu_set_t *affinity;

	affinity = kvm->arch.vcpu_affinity_cpuset;
	if (!affinity) {
		if (sched_getaffinity(0, sizeof(cpu_set_t), &default_affinity) < 0)
			die_perror("sched_getaffinity");

		affinity = &default_affinity;
	}

	for (unsigned int cpu = 0; cpu < CPU_SETSIZE; cpu++) {
		if (!CPU_ISSET(cpu, affinity))
			continue;

		add_cpuid_regs(cpu);
	}

	kvm__insert_hypercall(kvm,
			      ARM_SMCCC_VENDOR_HYP_KVM_DISCOVER_IMPL_VER_FUNC_ID,
			      kvm_cpu__handle_pv_cpuid_version);
	kvm__insert_hypercall(kvm,
			      ARM_SMCCC_VENDOR_HYP_KVM_DISCOVER_IMPL_CPUS_FUNC_ID,
			      kvm_cpu__handle_pv_cpuid);
}

void kvm__teardown_pv_cpuid(struct kvm *kvm)
{
	free(cpuids);
}
