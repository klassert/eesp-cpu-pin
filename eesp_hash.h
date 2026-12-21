/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Shared CPU selection hash for the EESP receive path pinning.
 *
 * The hash is computed with the Jenkins lookup3 hash (jhash2) over the
 * IP addresses, the layer 4 protocol, the SPI and the session id:
 *
 *	index = jhash2(key, 10, 0) % nr_usable_cpus
 *
 * The key is ten 32 bit words so that IPv4 and IPv6 use the same code:
 *
 *	word 0-3   source address (IPv4 in word 0, the rest zero)
 *	word 4-7   destination address
 *	word 8     SPI
 *	word 9     session id (bits 16-31) and layer 4 protocol (bits 0-7)
 *
 * Addresses are kept in network byte order (as they are on the wire), the
 * SPI and the session id are host byte order. This header is included by
 * the BPF program and by the loader (the loader uses it to compute the
 * expected CPU in the self test), so both must agree on the layout.
 */
#ifndef EESP_HASH_H
#define EESP_HASH_H

#include <linux/types.h>

#define EESP_HASH_WORDS		10
#define EESP_JHASH_INITVAL	0xdeadbeefU

#define EESP_INLINE static inline __attribute__((always_inline))

EESP_INLINE __u32 eesp_rol32(__u32 word, unsigned int shift)
{
	return (word << (shift & 31)) | (word >> ((-shift) & 31));
}

#define EESP_JHASH_MIX(a, b, c)					\
do {								\
	a -= c;  a ^= eesp_rol32(c, 4);  c += b;		\
	b -= a;  b ^= eesp_rol32(a, 6);  a += c;		\
	c -= b;  c ^= eesp_rol32(b, 8);  b += a;		\
	a -= c;  a ^= eesp_rol32(c, 16); c += b;		\
	b -= a;  b ^= eesp_rol32(a, 19); a += c;		\
	c -= b;  c ^= eesp_rol32(b, 4);  b += a;		\
} while (0)

#define EESP_JHASH_FINAL(a, b, c)				\
do {								\
	c ^= b;  c -= eesp_rol32(b, 14);			\
	a ^= c;  a -= eesp_rol32(c, 11);			\
	b ^= a;  b -= eesp_rol32(a, 25);			\
	c ^= b;  c -= eesp_rol32(b, 16);			\
	a ^= c;  a -= eesp_rol32(c, 4);				\
	b ^= a;  b -= eesp_rol32(a, 14);			\
	c ^= b;  c -= eesp_rol32(b, 24);			\
} while (0)

/* jhash2() of the ten word key, initval 0. */
EESP_INLINE __u32 eesp_jhash(const __u32 key[EESP_HASH_WORDS])
{
	__u32 a, b, c;

	a = b = c = EESP_JHASH_INITVAL + (EESP_HASH_WORDS << 2);

	a += key[0]; b += key[1]; c += key[2];
	EESP_JHASH_MIX(a, b, c);

	a += key[3]; b += key[4]; c += key[5];
	EESP_JHASH_MIX(a, b, c);

	a += key[6]; b += key[7]; c += key[8];
	EESP_JHASH_MIX(a, b, c);

	a += key[9];
	EESP_JHASH_FINAL(a, b, c);

	return c;
}

EESP_INLINE __u32 eesp_hash_index(const __u32 key[EESP_HASH_WORDS],
				  __u32 nr_usable_cpus)
{
	return eesp_jhash(key) % nr_usable_cpus;
}

/* IPv4: saddr and daddr are network byte order, spi and session_id host. */
EESP_INLINE void eesp_hash_key4(__u32 key[EESP_HASH_WORDS], __u32 saddr,
				__u32 daddr, __u32 spi, __u16 session_id,
				__u8 proto)
{
	key[0] = saddr;
	key[1] = 0;
	key[2] = 0;
	key[3] = 0;
	key[4] = daddr;
	key[5] = 0;
	key[6] = 0;
	key[7] = 0;
	key[8] = spi;
	key[9] = ((__u32)session_id << 16) | proto;
}

/*
 * IPv6: saddr and daddr point to the 16 byte addresses in network byte
 * order, spi and session_id host byte order.
 */
EESP_INLINE void eesp_hash_key6(__u32 key[EESP_HASH_WORDS],
				const void *saddr, const void *daddr,
				__u32 spi, __u16 session_id, __u8 proto)
{
	__builtin_memcpy(&key[0], saddr, 16);
	__builtin_memcpy(&key[4], daddr, 16);
	key[8] = spi;
	key[9] = ((__u32)session_id << 16) | proto;
}

#endif /* EESP_HASH_H */
