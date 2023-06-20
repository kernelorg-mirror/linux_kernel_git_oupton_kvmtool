#include "asm/smccc.h"
#include "kvm/kvm.h"
#include "kvm/kvm-cpu.h"
#include "kvm/util.h"

#include <linux/psci.h>
#include <linux/types.h>

static void psci_features(struct kvm_cpu *vcpu, struct arm_smccc_res *res)
{
	u32 arg = smccc_get_arg(vcpu, 1);

	res->a0 = PSCI_RET_NOT_SUPPORTED;
	if (!smccc_calling_conv_allowed(vcpu, arg))
		return;

	switch (arg) {
	case ARM_SMCCC_VERSION_FUNC_ID:
		res->a0 = PSCI_RET_SUCCESS;
		break;
	}
}

void handle_psci(struct kvm_cpu *vcpu, struct arm_smccc_res *res)
{
	switch (vcpu->kvm_run->hypercall.nr) {
	case PSCI_0_2_FN_PSCI_VERSION:
		res->a0 = PSCI_VERSION(1, 0);
		break;
	case PSCI_1_0_FN_PSCI_FEATURES:
		psci_features(vcpu, res);
		break;
	default:
		res->a0 = PSCI_RET_NOT_SUPPORTED;
	}
}
