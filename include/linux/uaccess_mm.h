/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __LINUX_UACCESS_MM_H__
#define __LINUX_UACCESS_MM_H__

#include <linux/bug.h>
#include <linux/sched.h>

/*
 * Return true, and warn, if the current task has no mm, in which case user
 * memory must not be accessed.
 *
 * Accessing user memory without an mm (e.g. from a kernel thread that is not
 * using kthread_use_mm(), or from a task that has already gone through
 * exit_mm()) is always a bug: the user portion of the address space belongs to
 * whatever mm happens to be lazily loaded, if any, so the access could
 * silently hit another task's memory.
 *
 * Note that this only catches a missing mm. It cannot catch a valid mm that
 * isn't the one the caller expects, e.g. when a file's release or ioctl
 * handlers run in a different process than the one that created it. Code
 * that keeps user addresses belonging to a specific mm must check
 * current->mm against that mm itself (see e.g. KVM's kvm->mm checks).
 *
 * This is in its own header, rather than in <linux/uaccess.h>, so that
 * <asm/uaccess.h> can use it in inline functions, even when it is included
 * before <linux/uaccess.h>.
 */
static __always_inline bool uaccess_without_mm(void)
{
	return WARN_ON_ONCE(!current->mm);
}

/*
 * Like uaccess_without_mm(), but only with CONFIG_DEBUG_UACCESS_MM. This is
 * for access_ok() (and so get_user(), put_user() and user_access_begin())
 * and the masked user access paths, which are meant to be as cheap as
 * possible, and in the masked case branchless.
 */
static __always_inline bool uaccess_debug_without_mm(void)
{
	return IS_ENABLED(CONFIG_DEBUG_UACCESS_MM) && uaccess_without_mm();
}

#endif /* __LINUX_UACCESS_MM_H__ */
