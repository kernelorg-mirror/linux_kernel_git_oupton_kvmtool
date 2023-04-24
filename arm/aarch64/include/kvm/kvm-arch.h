#ifndef KVM__KVM_ARCH_H
#define KVM__KVM_ARCH_H

#include <linux/sizes.h>

struct kvm;
unsigned long long kvm__arch_get_kern_offset(struct kvm *kvm, int fd);
int kvm__arch_get_ipa_limit(struct kvm *kvm);
struct kvm_cpu *kvm__arch_mpidr_to_vcpu(struct kvm *kvm, u64 target_mpidr);

#define MAX_PAGE_SIZE	SZ_64K

#define ARCH_HAS_CFG_RAM_ADDRESS	1

#include "arm-common/kvm-arch.h"

#endif /* KVM__KVM_ARCH_H */
