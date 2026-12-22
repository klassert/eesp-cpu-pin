dnl SPDX-License-Identifier: GPL-2.0
dnl Process this file with autoconf to produce a configure script.

AC_PREREQ([2.69])
AC_INIT([eesp-cpu-pin], [0.1], [steffen.klassert@secunet.com], [eesp-cpu-pin])
AC_CONFIG_SRCDIR([eesp_cpu_pin.c])
AC_CONFIG_AUX_DIR([build-aux])

AC_PROG_CC
AC_PROG_INSTALL
AC_PROG_SED
AC_PATH_TOOL([PKG_CONFIG], [pkg-config])

dnl The same defaults that AC_OUTPUT applies; needed below already.
test "x$prefix" = xNONE && prefix=$ac_default_prefix
test "x$exec_prefix" = xNONE && exec_prefix='${prefix}'

dnl ---------------------------------------------------------------------
dnl Options
dnl ---------------------------------------------------------------------

AC_ARG_WITH([bpf-objdir],
	[AS_HELP_STRING([--with-bpf-objdir=DIR],
		[where to install eesp_cpu_pin.bpf.o @<:@default: ${libexecdir}/eesp_cpu_pin@:>@])],
	[bpfobjdir="$withval"],
	[bpfobjdir='${libexecdir}/eesp_cpu_pin'])
AC_SUBST([bpfobjdir])

dnl The systemd unit is installed only when a unit directory is known.
dnl --without-systemd-unit disables it, --with-systemd-unit-dir=DIR
dnl overrides the directory.
AC_ARG_WITH([systemd-unit-dir],
	[AS_HELP_STRING([--with-systemd-unit-dir=DIR],
		[where to install the systemd unit @<:@default: auto-detected, empty disables@:>@])],
	[systemdunitdir="$withval"],
	[systemdunitdir="auto"])

dnl ---------------------------------------------------------------------
dnl BPF toolchain
dnl ---------------------------------------------------------------------

AC_ARG_VAR([CLANG], [clang compiler that supports the BPF target])
AC_ARG_VAR([LLVM_STRIP], [llvm-strip, strips the debug info of the BPF object])

if test -z "$CLANG"; then
	AC_PATH_PROG([CLANG], [clang])
fi
if test -z "$CLANG"; then
	AC_MSG_ERROR([clang not found; install clang or set CLANG])
fi

if test -z "$LLVM_STRIP"; then
	AC_PATH_PROG([LLVM_STRIP], [llvm-strip])
fi
if test -z "$LLVM_STRIP"; then
	AC_MSG_ERROR([llvm-strip not found; install LLVM or set LLVM_STRIP])
fi

AC_MSG_CHECKING([whether $CLANG runs])
if $CLANG --version >/dev/null 2>&1; then
	AC_MSG_RESULT([yes])
else
	AC_MSG_RESULT([no])
	AC_MSG_ERROR([$CLANG does not run])
fi

AC_MSG_CHECKING([whether $LLVM_STRIP runs])
if $LLVM_STRIP --version >/dev/null 2>&1; then
	AC_MSG_RESULT([yes])
else
	AC_MSG_RESULT([no])
	AC_MSG_ERROR([$LLVM_STRIP does not run])
fi

AC_MSG_CHECKING([for the BPF target architecture])
case "`uname -m`" in
x86_64|amd64)		bpf_arch=x86 ;;
aarch64|arm64)		bpf_arch=arm64 ;;
ppc64le|ppc64)		bpf_arch=powerpc ;;
mips*)			bpf_arch=mips ;;
riscv64)		bpf_arch=riscv ;;
loongarch64)		bpf_arch=loongarch ;;
s390x)			bpf_arch=s390 ;;
arm*)			bpf_arch=arm ;;
*)			bpf_arch="`uname -m`" ;;
esac
AC_MSG_RESULT([$bpf_arch])
AC_SUBST([BPF_ARCH], [$bpf_arch])

dnl The BPF object includes the system kernel uapi headers.  On
dnl multiarch systems asm/types.h and friends live in
dnl /usr/include/<triplet>, so add that directory when it exists.
AC_MSG_CHECKING([for the multiarch include directory])
bpf_cppflags=
multiarch=`$CC -print-multiarch 2>/dev/null`
if test -n "$multiarch" && test -d "/usr/include/$multiarch"; then
	bpf_cppflags="-I/usr/include/$multiarch"
	AC_MSG_RESULT([/usr/include/$multiarch])
else
	AC_MSG_RESULT([none])
fi
AC_SUBST([BPF_CPPFLAGS], [$bpf_cppflags])

dnl ---------------------------------------------------------------------
dnl Headers
dnl ---------------------------------------------------------------------

dnl bpf_helpers.h and bpf_endian.h need linux/types.h first.
for hdr in bpf/bpf.h bpf/libbpf.h bpf/bpf_helpers.h bpf/bpf_endian.h \
	   linux/bpf.h linux/if_link.h linux/if_xdp.h linux/xfrm.h \
	   linux/if_ether.h linux/if_vlan.h linux/ip.h linux/ipv6.h; do
	AC_CHECK_HEADER([$hdr], [],
		[AC_MSG_ERROR([required header $hdr not found (install libbpf-dev and the kernel headers)])],
		[[#include <linux/types.h>]])
done

dnl ---------------------------------------------------------------------
dnl Libraries
dnl ---------------------------------------------------------------------

_eesp_saved_libs=$LIBS

AC_CHECK_LIB([bpf], [bpf_object__open_file], [],
	[AC_MSG_ERROR([libbpf not found (install libbpf-dev)])])
AC_CHECK_LIB([elf], [elf_begin], [],
	[AC_MSG_ERROR([libelf not found (install libelf-dev)])])
AC_CHECK_LIB([z], [deflate], [],
	[AC_MSG_ERROR([zlib not found (install zlib1g-dev)])])

dnl Keep a deterministic link order for static libbpf builds.
LIBS="-lbpf -lelf -lz $_eesp_saved_libs"

dnl The feature must be available at link time, not only in the headers.
for fn in bpf_object__open_file bpf_xdp_attach bpf_xdp_detach \
	  bpf_program__attach_xdp bpf_link__open bpf_link__pin \
	  bpf_map__set_pin_path bpf_map__set_initial_value \
	  bpf_map__set_max_entries; do
	AC_CHECK_FUNC([$fn], [],
		[AC_MSG_ERROR([libbpf is missing $fn (libbpf >= 1.0 is required)])])
done

dnl ---------------------------------------------------------------------
dnl Kernel uapi features
dnl ---------------------------------------------------------------------

AC_MSG_CHECKING([for BPF_MAP_TYPE_CPUMAP])
AC_COMPILE_IFELSE([AC_LANG_SOURCE([[
#include <linux/bpf.h>
int x = BPF_MAP_TYPE_CPUMAP;
]])], [AC_MSG_RESULT([yes])],
	[AC_MSG_RESULT([no])
	 AC_MSG_ERROR([linux/bpf.h has no BPF_MAP_TYPE_CPUMAP (kernel headers too old)])])

AC_MSG_CHECKING([for struct bpf_cpumap_val])
AC_COMPILE_IFELSE([AC_LANG_SOURCE([[
#include <linux/bpf.h>
struct bpf_cpumap_val v;
]])], [AC_MSG_RESULT([yes])],
	[AC_MSG_RESULT([no])
	 AC_MSG_ERROR([linux/bpf.h has no struct bpf_cpumap_val (kernel headers too old)])])

AC_MSG_CHECKING([for the XDP attach flags])
AC_COMPILE_IFELSE([AC_LANG_SOURCE([[
#include <linux/if_link.h>
int x = XDP_FLAGS_DRV_MODE + XDP_FLAGS_SKB_MODE;
]])], [AC_MSG_RESULT([yes])],
	[AC_MSG_RESULT([no])
	 AC_MSG_ERROR([linux/if_link.h has no XDP_FLAGS_DRV_MODE/XDP_FLAGS_SKB_MODE (kernel headers too old)])])

AC_MSG_CHECKING([whether $CLANG can compile BPF programs])
cat <<EOF > conftest.c
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int xdp_probe(struct xdp_md *ctx)
{
	return XDP_PASS;
}
EOF
if $CLANG -g -O2 -target bpf -D__TARGET_ARCH_$bpf_arch \
	$bpf_cppflags $CPPFLAGS -c conftest.c -o conftest.o 2> conftest.err; then
	AC_MSG_RESULT([yes])
else
	AC_MSG_RESULT([no])
	cat conftest.err >&2
	AC_MSG_ERROR([$CLANG cannot compile BPF programs (see the error above)])
fi
rm -f conftest.c conftest.o conftest.err

dnl ---------------------------------------------------------------------
dnl systemd unit directory
dnl ---------------------------------------------------------------------

if test "x$systemdunitdir" = "xno"; then
	systemdunitdir=
fi
if test "x$systemdunitdir" = "xauto"; then
	systemdunitdir=
	dnl Use the distribution unit dir only for a /usr install.
	if test "x$prefix" = "x/usr" && test -n "$PKG_CONFIG" &&
	   $PKG_CONFIG --exists systemd 2>/dev/null; then
		systemdunitdir=`$PKG_CONFIG --variable=systemdsystemunitdir systemd`
	fi
	if test -z "$systemdunitdir"; then
		systemdunitdir='${libdir}/systemd/system'
	fi
fi
AC_MSG_CHECKING([for the systemd unit directory])
AC_MSG_RESULT([${systemdunitdir:-none}])
AC_SUBST([systemdunitdir])

dnl Expand the ${prefix}-style install dirs for the generated service file.
_eesp_expand() {
	_eesp_v=$1
	_eesp_n=0
	while test $_eesp_n -lt 4; do
		_eesp_e=`eval echo "$_eesp_v"`
		test "x$_eesp_e" = "x$_eesp_v" && break
		_eesp_v=$_eesp_e
		_eesp_n=`expr $_eesp_n + 1`
	done
	echo "$_eesp_v"
}
sbindir_expanded=`_eesp_expand "$sbindir"`
sysconfdir_expanded=`_eesp_expand "$sysconfdir"`
AC_SUBST([sbindir_expanded])
AC_SUBST([sysconfdir_expanded])

AC_CONFIG_FILES([Makefile test/Makefile eesp_cpu_pin.service])
AC_OUTPUT
