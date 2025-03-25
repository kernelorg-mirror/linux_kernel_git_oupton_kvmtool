#include "hypercalls.h"
#include "kvm/kvm.h"
#include "kvm/kvm-cpu.h"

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
	return 0;
}

void kvm__teardown_hypercalls(struct kvm *kvm)
{
	struct hypercall_desc *cur, *next;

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
