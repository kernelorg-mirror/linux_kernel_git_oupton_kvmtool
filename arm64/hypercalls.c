#include "hypercalls.h"
#include "kvm/kvm.h"
#include "kvm/kvm-cpu.h"

#include <linux/arm-smccc.h>
#include <linux/bitops.h>
#include <stdint.h>

static bool kvm__supports_smccc_filter(struct kvm *kvm)
{
	struct kvm_device_attr attr = {
		.group	= KVM_ARM_VM_SMCCC_CTRL,
		.attr	= KVM_ARM_VM_SMCCC_FILTER,
	};

	if (!kvm__supports_extension(kvm, KVM_CAP_DEVICE_CTRL))
		return false;

	if (ioctl(kvm->vm_fd, KVM_HAS_DEVICE_ATTR, &attr))
		return false;

	return true;
}

struct hypercall_desc {
	struct rb_node		node;
	u32			fn;
	hypercall_handler_fn	handler;
};

static struct rb_root hypercall_tree;
static u32 kvm_hyp_features[4];

int kvm__insert_hypercall(struct kvm *kvm, u32 fn, hypercall_handler_fn handler)
{
	struct kvm_smccc_filter filter = {
		.base		= fn,
		.nr_functions	= 1,
		.action		= KVM_SMCCC_FILTER_FWD_TO_USER,
	};
	struct kvm_device_attr attr = {
		.group		= KVM_ARM_VM_SMCCC_CTRL,
		.attr		= KVM_ARM_VM_SMCCC_FILTER,
		.addr		= (uintptr_t)&filter,
	};
	struct rb_node **node, *parent = NULL;
	struct hypercall_desc *desc;
	u32 owner;

	if (!kvm__supports_smccc_filter(kvm))
		return -ENOSYS;

	desc = calloc(1, sizeof(*desc));
	if (!desc)
		die_perror("calloc");

	desc->fn	= fn;
	desc->handler	= handler;

	if (ioctl(kvm->vm_fd, KVM_SET_DEVICE_ATTR, &attr))
		die_perror("KVM_SET_DEVICE_ATTR (SMCCC filter)");

	node = &hypercall_tree.rb_node;
	while (*node) {
		u32 cur = rb_entry(*node, struct hypercall_desc, node)->fn;

		parent = *node;
		if (fn < cur)
			node = &((*node)->rb_left);
		else if (fn > cur)
			node = &((*node)->rb_right);
		else
			die("Hypercall entry already exists?");
	}

	rb_link_node(&desc->node, parent, node);
	rb_insert_color(&desc->node, &hypercall_tree);

	owner = (fn >> ARM_SMCCC_OWNER_SHIFT) & ARM_SMCCC_OWNER_MASK;
	fn = fn & ARM_SMCCC_FUNC_MASK;
	if (owner != ARM_SMCCC_OWNER_VENDOR_HYP ||
	    fn > sizeof(kvm_hyp_features) * BITS_PER_BYTE)
		return 0;

	kvm_hyp_features[fn / 32] |= 1 << (fn % 32);
	return 0;
}

void kvm__teardown_hypercalls(struct kvm *kvm)
{
	struct hypercall_desc *cur, *next;

	kvm__teardown_pv_cpuid(kvm);

	rbtree_postorder_for_each_entry_safe(cur, next, &hypercall_tree, node) {
		rb_erase(&cur->node, &hypercall_tree);
		free(cur);
	}
}

bool kvm_cpu__handle_hypercall(struct kvm_cpu *vcpu)
{
	struct rb_node *node;
	u64 fn;

	kvm_cpu__get_one_reg(vcpu, ARM64_CORE_REG(regs.regs[0]), &fn);
	if (fn > UINT32_MAX)
		return false;

	node = hypercall_tree.rb_node;
	while (node) {
		struct hypercall_desc *desc = rb_entry(node, struct hypercall_desc,
						       node);

		if (fn < desc->fn)
			node = node->rb_left;
		else if (fn > desc->fn)
			node = node->rb_right;
		else
			return desc->handler(vcpu);
	}

	return false;
}

void kvm_cpu__set_smccc_return(struct kvm_cpu *vcpu, struct arm_smccc_res *res)
{
	kvm_cpu__set_one_reg(vcpu, ARM64_CORE_REG(regs.regs[0]), &res->a0);
	kvm_cpu__set_one_reg(vcpu, ARM64_CORE_REG(regs.regs[1]), &res->a1);
	kvm_cpu__set_one_reg(vcpu, ARM64_CORE_REG(regs.regs[2]), &res->a2);
	kvm_cpu__set_one_reg(vcpu, ARM64_CORE_REG(regs.regs[3]), &res->a3);
}

static bool kvm_cpu__handle_kvm_hyp_features(struct kvm_cpu *vcpu)
{
	struct arm_smccc_res res = {
		.a0	= kvm_hyp_features[0],
		.a1	= kvm_hyp_features[1],
		.a2	= kvm_hyp_features[2],
		.a3	= kvm_hyp_features[3],
	};

	kvm_cpu__set_smccc_return(vcpu, &res);
	return true;
}

static void kvm_cpu__setup_kvm_hyp_features(struct kvm_cpu *vcpu)
{
	u64 data;

	if (!kvm_cpu__has_one_reg(vcpu, KVM_REG_ARM_VENDOR_HYP_BMAP))
		return;

	kvm_cpu__get_one_reg(vcpu, KVM_REG_ARM_VENDOR_HYP_BMAP, &data);
	kvm_hyp_features[0] = data;
	kvm_hyp_features[1] = data >> 32;

	if (kvm_cpu__has_one_reg(vcpu, KVM_REG_ARM_VENDOR_HYP_BMAP_2)) {
		kvm_cpu__get_one_reg(vcpu, KVM_REG_ARM_VENDOR_HYP_BMAP_2, &data);
		kvm_hyp_features[2] = data;
		kvm_hyp_features[3] = data >> 32;
	}

	kvm__insert_hypercall(vcpu->kvm, ARM_SMCCC_VENDOR_HYP_KVM_FEATURES_FUNC_ID,
			      kvm_cpu__handle_kvm_hyp_features);
}

void kvm_cpu__setup_hypercalls(struct kvm_cpu *vcpu)
{
	if (vcpu->cpu_id != 0)
		return;

	kvm_cpu__setup_kvm_hyp_features(vcpu);
	kvm_cpu__setup_pv_cpuid(vcpu);
}
