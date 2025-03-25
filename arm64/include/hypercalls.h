#ifndef KVMTOOL_ARM64_HYPERCALLS_H_
#define KVMTOOL_ARM64_HYPERCALLS_H_

#include <linux/types.h>
#include <stdbool.h>

struct kvm;
struct kvm_cpu;

typedef bool (*hypercall_handler_fn)(struct kvm_cpu *vcpu);

int kvm__insert_hypercall(struct kvm *kvm, u32 fn, hypercall_handler_fn handler);
void kvm__teardown_hypercalls(struct kvm *kvm);
bool kvm_cpu__handle_hypercall(struct kvm_cpu *vcpu);

#endif /* KVMTOOL_ARM64_HYPERCALLS_H_ */
