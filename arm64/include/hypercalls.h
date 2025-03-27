#ifndef KVMTOOL_ARM64_HYPERCALLS_H_
#define KVMTOOL_ARM64_HYPERCALLS_H_

#include <linux/types.h>
#include <stdbool.h>

struct kvm;
struct kvm_cpu;
struct arm_smccc_res;

typedef bool (*hypercall_handler_fn)(struct kvm_cpu *vcpu);

int kvm__insert_hypercall(struct kvm *kvm, u32 fn, hypercall_handler_fn handler);
void kvm_cpu__setup_hypercalls(struct kvm_cpu *vcpu);
void kvm__teardown_hypercalls(struct kvm *kvm);
void kvm_cpu__set_smccc_return(struct kvm_cpu *vcpu, struct arm_smccc_res *res);
bool kvm_cpu__handle_hypercall(struct kvm_cpu *vcpu);
void kvm_cpu__setup_pv_cpuid(struct kvm_cpu *vcpu);
void kvm__teardown_pv_cpuid(struct kvm *kvm);

#endif /* KVMTOOL_ARM64_HYPERCALLS_H_ */
