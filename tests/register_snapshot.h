/*
 * SPDX-License-Identifier: LGPL-3.0-only
 *
 * Copyright (C) 2026 Corey Pennycuff
 *
 * This file is part of Ghoti.io Certificate.
 *
 * Ghoti.io Certificate is free software: you can redistribute it and/or modify it
 * under the terms of the GNU Lesser General Public License version 3 as
 * published by the Free Software Foundation.
 *
 * Ghoti.io Certificate is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU Lesser General Public
 * License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * @file
 *
 * One call, with every register filled beforehand and read afterwards.
 *
 * gcert_snapshot loads each register from a structure, calls a function, and
 * stores each register as the call left it. The registers a callee must
 * preserve get the pattern too, so a callee that destroys one is seen. The
 * trampoline is assembly: any compiled code between the call and the reading
 * could change what is read.
 *
 * Written for x86-64 (System V and Windows), i386 and AArch64. Elsewhere
 * GCERT_SNAPSHOT is not defined.
 *
 * The callee is called directly, with its arguments from an array, so only its
 * own code runs between the last instruction that can touch a secret and the
 * reading.
 *
 * Kept in step with the Ghoti.io Security header of the same name.
 */

#ifndef GHOTI_IO_GCERT_TEST_REGISTER_SNAPSHOT_H
#define GHOTI_IO_GCERT_TEST_REGISTER_SNAPSHOT_H

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#if (defined(__GNUC__) || defined(__clang__)) &&                               \
    ((defined(__x86_64__) && !defined(__ILP32__)) || defined(__i386__) ||      \
        defined(__aarch64__))
#define GCERT_SNAPSHOT 1
#endif

#ifdef GCERT_SNAPSHOT

#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#endif

namespace gcerttest {

/** What is loaded before a call, and what is read after it. The offsets are
 *  written into the assembly below. */
struct Registers {
  uint64_t level;      /* x86: 0 SSE, 1 AVX, 2 AVX-512 */
  uint64_t gpr[32];    /* at 8 */
  uint64_t mask[8];    /* at 264: k0-k7 */
  uint8_t vec[32][64]; /* at 328 */
};
static_assert(offsetof(Registers, gpr) == 8, "assembly offset");
static_assert(offsetof(Registers, mask) == 264, "assembly offset");
static_assert(offsetof(Registers, vec) == 328, "assembly offset");

/** One register, by name: where it is in Registers, how many bytes, and
 *  whether the callee has to preserve it. */
struct Slot {
  std::string name;
  size_t offset;
  size_t size;
  bool preserved;
};

} // namespace gcerttest

/* As many as the longest public signature takes, and every one is passed as a
 * register-sized integer, which is how each of these ABIs passes a pointer, a
 * size_t and a uint32_t. */
#define GCERT_SNAPSHOT_ARGS 20

/* Call fn with the arguments, and nothing compiled between its return and the
 * reading of the registers. */
extern "C" void gcert_snapshot(void (*fn)(void), const uintptr_t * args,
    const gcerttest::Registers * in, gcerttest::Registers * out);

#if defined(__APPLE__) || (defined(_WIN32) && defined(__i386__))
#define GCERT_SNAPSHOT_NAME "_gcert_snapshot"
#else
#define GCERT_SNAPSHOT_NAME "gcert_snapshot"
#endif

#define GCERT_S_(x) #x
#define GCERT_S(x) GCERT_S_(x)

/* The assembly is laid out by hand, one instruction to a line. */
/* clang-format off */
#if defined(__x86_64__)

/* gprs, in this order in Registers::gpr: rax rbx rcx rdx rsi rdi rbp r8-r15.
 * %r is the structure, and is loaded last. */
#define GCERT_VEC16(op, mem_first, reg)                                        \
  GCERT_V1(op, mem_first, reg, 0) GCERT_V1(op, mem_first, reg, 1)               \
  GCERT_V1(op, mem_first, reg, 2) GCERT_V1(op, mem_first, reg, 3)               \
  GCERT_V1(op, mem_first, reg, 4) GCERT_V1(op, mem_first, reg, 5)               \
  GCERT_V1(op, mem_first, reg, 6) GCERT_V1(op, mem_first, reg, 7)               \
  GCERT_V1(op, mem_first, reg, 8) GCERT_V1(op, mem_first, reg, 9)               \
  GCERT_V1(op, mem_first, reg, 10) GCERT_V1(op, mem_first, reg, 11)             \
  GCERT_V1(op, mem_first, reg, 12) GCERT_V1(op, mem_first, reg, 13)             \
  GCERT_V1(op, mem_first, reg, 14) GCERT_V1(op, mem_first, reg, 15)

#define GCERT_LOAD_X(n) "movdqu 328+64*" #n "(%rax), %xmm" #n "\n"
#define GCERT_LOAD_Y(n) "vmovdqu 328+64*" #n "(%rax), %ymm" #n "\n"
#define GCERT_LOAD_Z(n) "vmovdqu64 328+64*" #n "(%rax), %zmm" #n "\n"
#define GCERT_STORE_X(n) "movdqu %xmm" #n ", 328+64*" #n "(%rax)\n"
#define GCERT_STORE_Y(n) "vmovdqu %ymm" #n ", 328+64*" #n "(%rax)\n"
#define GCERT_STORE_Z(n) "vmovdqu64 %zmm" #n ", 328+64*" #n "(%rax)\n"
#define GCERT_LOW(M) M(0) M(1) M(2) M(3) M(4) M(5) M(6) M(7)
#define GCERT_MID(M) M(8) M(9) M(10) M(11) M(12) M(13) M(14) M(15)
#define GCERT_HIGH(M) M(16) M(17) M(18) M(19) M(20) M(21) M(22) M(23)          \
  M(24) M(25) M(26) M(27) M(28) M(29) M(30) M(31)
#define GCERT_LOAD_K(n) "kmovq 264+8*" #n "(%rax), %k" #n "\n"
#define GCERT_STORE_K(n) "kmovq %k" #n ", 264+8*" #n "(%rax)\n"

#define GCERT_LOAD_VECTORS                                                     \
  "cmpq $1, (%rax)\n"                                                         \
  "ja 3f\n"                                                                   \
  "je 2f\n"                                                                   \
  GCERT_LOW(GCERT_LOAD_X) GCERT_MID(GCERT_LOAD_X)                                 \
  "jmp 4f\n"                                                                  \
  "2:\n"                                                                      \
  GCERT_LOW(GCERT_LOAD_Y) GCERT_MID(GCERT_LOAD_Y)                                 \
  "jmp 4f\n"                                                                  \
  "3:\n"                                                                      \
  GCERT_LOW(GCERT_LOAD_Z) GCERT_MID(GCERT_LOAD_Z) GCERT_HIGH(GCERT_LOAD_Z)          \
  GCERT_LOW(GCERT_LOAD_K)                                                       \
  "4:\n"
#define GCERT_STORE_VECTORS                                                    \
  "cmpq $1, (%rax)\n"                                                         \
  "ja 3f\n"                                                                   \
  "je 2f\n"                                                                   \
  GCERT_LOW(GCERT_STORE_X) GCERT_MID(GCERT_STORE_X)                               \
  "jmp 4f\n"                                                                  \
  "2:\n"                                                                      \
  GCERT_LOW(GCERT_STORE_Y) GCERT_MID(GCERT_STORE_Y)                               \
  "jmp 4f\n"                                                                  \
  "3:\n"                                                                      \
  GCERT_LOW(GCERT_STORE_Z) GCERT_MID(GCERT_STORE_Z) GCERT_HIGH(GCERT_STORE_Z)       \
  GCERT_LOW(GCERT_STORE_K)                                                      \
  "4:\n"

#define GCERT_STACK_ARG(n, from, to)                                           \
  "movq " #from "(%r10), %r11\n movq %r11, " #to "(%rsp)\n"

#if defined(_WIN32)
/* rcx fn, rdx args, r8 in, r9 out. xmm6-xmm15, rsi and rdi are the caller's.
 * Above the 32 bytes of shadow space go the sixteen arguments that are not in
 * registers; fn is at 160, args at 168, out at 176 and our xmm at 192. */
#define GCERT_SNAP_ENTER                                                       \
  "pushq %rbp\n pushq %rbx\n pushq %rsi\n pushq %rdi\n"                       \
  "pushq %r12\n pushq %r13\n pushq %r14\n pushq %r15\n"                       \
  "subq $360, %rsp\n"                                                         \
  "movdqu %xmm6, 192(%rsp)\n movdqu %xmm7, 208(%rsp)\n"                       \
  "movdqu %xmm8, 224(%rsp)\n movdqu %xmm9, 240(%rsp)\n"                       \
  "movdqu %xmm10, 256(%rsp)\n movdqu %xmm11, 272(%rsp)\n"                     \
  "movdqu %xmm12, 288(%rsp)\n movdqu %xmm13, 304(%rsp)\n"                     \
  "movdqu %xmm14, 320(%rsp)\n movdqu %xmm15, 336(%rsp)\n"                     \
  "movq %rcx, 160(%rsp)\n movq %rdx, 168(%rsp)\n movq %r9, 176(%rsp)\n"       \
  "movq %rdx, %r10\n"                                                         \
  GCERT_STACK_ARG(0, 32, 32) GCERT_STACK_ARG(1, 40, 40)                         \
  GCERT_STACK_ARG(2, 48, 48) GCERT_STACK_ARG(3, 56, 56)                         \
  GCERT_STACK_ARG(4, 64, 64) GCERT_STACK_ARG(5, 72, 72)                         \
  GCERT_STACK_ARG(6, 80, 80) GCERT_STACK_ARG(7, 88, 88)                         \
  GCERT_STACK_ARG(8, 96, 96) GCERT_STACK_ARG(9, 104, 104)                       \
  GCERT_STACK_ARG(10, 112, 112) GCERT_STACK_ARG(11, 120, 120)                   \
  GCERT_STACK_ARG(12, 128, 128) GCERT_STACK_ARG(13, 136, 136)                   \
  GCERT_STACK_ARG(14, 144, 144) GCERT_STACK_ARG(15, 152, 152)                   \
  "movq %r8, %rax\n"
#define GCERT_SNAP_ARGS                                                        \
  "movq 168(%rsp), %rax\n movq 0(%rax), %rcx\n movq 8(%rax), %rdx\n"          \
  "movq 16(%rax), %r8\n movq 24(%rax), %r9\n"
#define GCERT_SNAP_FN "160"
#define GCERT_SNAP_OUT "184" /* 176, past the pushed rax */
#define GCERT_SNAP_LEAVE                                                       \
  "movdqu 192(%rsp), %xmm6\n movdqu 208(%rsp), %xmm7\n"                       \
  "movdqu 224(%rsp), %xmm8\n movdqu 240(%rsp), %xmm9\n"                       \
  "movdqu 256(%rsp), %xmm10\n movdqu 272(%rsp), %xmm11\n"                     \
  "movdqu 288(%rsp), %xmm12\n movdqu 304(%rsp), %xmm13\n"                     \
  "movdqu 320(%rsp), %xmm14\n movdqu 336(%rsp), %xmm15\n"                     \
  "addq $360, %rsp\n"                                                         \
  "popq %r15\n popq %r14\n popq %r13\n popq %r12\n"                           \
  "popq %rdi\n popq %rsi\n popq %rbx\n popq %rbp\n ret\n"
#else
/* rdi fn, rsi args, rdx in, rcx out. The fourteen arguments that are not in
 * registers start at 0; fn is at 112, args at 120 and out at 128. */
#define GCERT_SNAP_ENTER                                                       \
  "pushq %rbp\n pushq %rbx\n"                                                 \
  "pushq %r12\n pushq %r13\n pushq %r14\n pushq %r15\n"                       \
  "subq $152, %rsp\n"                                                         \
  "movq %rdi, 112(%rsp)\n movq %rsi, 120(%rsp)\n movq %rcx, 128(%rsp)\n"      \
  "movq %rsi, %r10\n"                                                         \
  GCERT_STACK_ARG(0, 48, 0) GCERT_STACK_ARG(1, 56, 8)                           \
  GCERT_STACK_ARG(2, 64, 16) GCERT_STACK_ARG(3, 72, 24)                         \
  GCERT_STACK_ARG(4, 80, 32) GCERT_STACK_ARG(5, 88, 40)                         \
  GCERT_STACK_ARG(6, 96, 48) GCERT_STACK_ARG(7, 104, 56)                        \
  GCERT_STACK_ARG(8, 112, 64) GCERT_STACK_ARG(9, 120, 72)                       \
  GCERT_STACK_ARG(10, 128, 80) GCERT_STACK_ARG(11, 136, 88)                     \
  GCERT_STACK_ARG(12, 144, 96) GCERT_STACK_ARG(13, 152, 104)                    \
  "movq %rdx, %rax\n"
#define GCERT_SNAP_ARGS                                                        \
  "movq 120(%rsp), %rax\n movq 0(%rax), %rdi\n movq 8(%rax), %rsi\n"          \
  "movq 16(%rax), %rdx\n movq 24(%rax), %rcx\n movq 32(%rax), %r8\n"          \
  "movq 40(%rax), %r9\n"
#define GCERT_SNAP_FN "112"
#define GCERT_SNAP_OUT "136" /* 128, past the pushed rax */
#define GCERT_SNAP_LEAVE                                                       \
  "addq $152, %rsp\n"                                                         \
  "popq %r15\n popq %r14\n popq %r13\n popq %r12\n"                           \
  "popq %rbx\n popq %rbp\n ret\n"
#endif

__asm__(".text\n"
    ".p2align 4\n"
    ".globl " GCERT_SNAPSHOT_NAME "\n"
    GCERT_SNAPSHOT_NAME ":\n"
    GCERT_SNAP_ENTER
    GCERT_LOAD_VECTORS
    "movq 16(%rax), %rbx\n movq 24(%rax), %rcx\n movq 32(%rax), %rdx\n"
    "movq 40(%rax), %rsi\n movq 48(%rax), %rdi\n movq 56(%rax), %rbp\n"
    "movq 64(%rax), %r8\n movq 72(%rax), %r9\n movq 80(%rax), %r10\n"
    "movq 88(%rax), %r11\n movq 96(%rax), %r12\n movq 104(%rax), %r13\n"
    "movq 112(%rax), %r14\n movq 120(%rax), %r15\n"
    GCERT_SNAP_ARGS
    "movabsq $0x5a5a5a5a5a5a5a5a, %rax\n"
    "call *" GCERT_SNAP_FN "(%rsp)\n"
    "pushq %rax\n"
    "movq " GCERT_SNAP_OUT "(%rsp), %rax\n"
    "movq %rbx, 16(%rax)\n movq %rcx, 24(%rax)\n movq %rdx, 32(%rax)\n"
    "movq %rsi, 40(%rax)\n movq %rdi, 48(%rax)\n movq %rbp, 56(%rax)\n"
    "movq %r8, 64(%rax)\n movq %r9, 72(%rax)\n movq %r10, 80(%rax)\n"
    "movq %r11, 88(%rax)\n movq %r12, 96(%rax)\n movq %r13, 104(%rax)\n"
    "movq %r14, 112(%rax)\n movq %r15, 120(%rax)\n"
    "popq %rcx\n movq %rcx, 8(%rax)\n"
    /* The level to store at is the one loaded at. */
    GCERT_STORE_VECTORS
    GCERT_SNAP_LEAVE);

#elif defined(__i386__)

/* gprs: eax ebx ecx edx esi edi ebp, each in the low half of its slot. */
#define GCERT_LOAD_X(n) "movdqu 328+64*" #n "(%eax), %xmm" #n "\n"
#define GCERT_LOAD_Y(n) "vmovdqu 328+64*" #n "(%eax), %ymm" #n "\n"
#define GCERT_STORE_X(n) "movdqu %xmm" #n ", 328+64*" #n "(%eax)\n"
#define GCERT_STORE_Y(n) "vmovdqu %ymm" #n ", 328+64*" #n "(%eax)\n"
#define GCERT_LOAD_ZZ(n) "vmovdqu64 328+64*" #n "(%eax), %zmm" #n "\n"
#define GCERT_STORE_ZZ(n) "vmovdqu64 %zmm" #n ", 328+64*" #n "(%eax)\n"
#define GCERT_LOW(M) M(0) M(1) M(2) M(3) M(4) M(5) M(6) M(7)
#define GCERT_LOAD_K(n) "kmovq 264+8*" #n "(%eax), %k" #n "\n"
#define GCERT_STORE_K(n) "kmovq %k" #n ", 264+8*" #n "(%eax)\n"

#define GCERT_ARG32(at) "movl " #at "(%esi), %eax\n movl %eax, " #at "(%esp)\n"

__asm__(".text\n"
    ".p2align 4\n"
    ".globl " GCERT_SNAPSHOT_NAME "\n"
    GCERT_SNAPSHOT_NAME ":\n"
    "pushl %ebp\n pushl %ebx\n pushl %esi\n pushl %edi\n"
    /* The twenty arguments at 0; fn at 80, out at 84. What was passed here is
     * at 112 (fn), 116 (args), 120 (in) and 124 (out). */
    "subl $92, %esp\n"
    "movl 116(%esp), %esi\n"
    GCERT_ARG32(0) GCERT_ARG32(4) GCERT_ARG32(8) GCERT_ARG32(12) GCERT_ARG32(16)
    GCERT_ARG32(20) GCERT_ARG32(24) GCERT_ARG32(28) GCERT_ARG32(32)
    GCERT_ARG32(36) GCERT_ARG32(40) GCERT_ARG32(44) GCERT_ARG32(48)
    GCERT_ARG32(52) GCERT_ARG32(56) GCERT_ARG32(60) GCERT_ARG32(64)
    GCERT_ARG32(68) GCERT_ARG32(72) GCERT_ARG32(76)
    "movl 112(%esp), %eax\n movl %eax, 80(%esp)\n"
    "movl 124(%esp), %eax\n movl %eax, 84(%esp)\n"
    "movl 120(%esp), %eax\n"
    "cmpl $1, (%eax)\n"
    "ja 3f\n"
    "je 2f\n"
    GCERT_LOW(GCERT_LOAD_X)
    "jmp 4f\n"
    "2:\n"
    GCERT_LOW(GCERT_LOAD_Y)
    "jmp 4f\n"
    "3:\n"
    GCERT_LOW(GCERT_LOAD_ZZ) GCERT_LOW(GCERT_LOAD_K)
    "4:\n"
    "movl 16(%eax), %ebx\n movl 24(%eax), %ecx\n movl 32(%eax), %edx\n"
    "movl 40(%eax), %esi\n movl 48(%eax), %edi\n movl 56(%eax), %ebp\n"
    "movl $0x5a5a5a5a, %eax\n"
    "call *80(%esp)\n"
    "pushl %eax\n"
    "movl 88(%esp), %eax\n"
    "movl %ebx, 16(%eax)\n movl %ecx, 24(%eax)\n movl %edx, 32(%eax)\n"
    "movl %esi, 40(%eax)\n movl %edi, 48(%eax)\n movl %ebp, 56(%eax)\n"
    "popl %ecx\n movl %ecx, 8(%eax)\n"
    "cmpl $1, (%eax)\n"
    "ja 3f\n"
    "je 2f\n"
    GCERT_LOW(GCERT_STORE_X)
    "jmp 4f\n"
    "2:\n"
    GCERT_LOW(GCERT_STORE_Y)
    "jmp 4f\n"
    "3:\n"
    GCERT_LOW(GCERT_STORE_ZZ) GCERT_LOW(GCERT_STORE_K)
    "4:\n"
    "addl $92, %esp\n"
    "popl %edi\n popl %esi\n popl %ebx\n popl %ebp\n ret\n");

#else /* AArch64 */

/* gpr[n] is xn, for x0-x30; x18 is neither loaded nor read, being the
 * platform's. vec[n] holds the 16 bytes of vn. */
#define GCERT_STACK_ARG(from, to)                                              \
  "ldr x4, [x1, #" #from "]\n str x4, [sp, #" #to "]\n"

__asm__(".text\n"
    ".p2align 4\n"
    ".globl " GCERT_SNAPSHOT_NAME "\n"
    GCERT_SNAPSHOT_NAME ":\n"
    "stp x29, x30, [sp, #-176]!\n"
    "stp x19, x20, [sp, #16]\n stp x21, x22, [sp, #32]\n"
    "stp x23, x24, [sp, #48]\n stp x25, x26, [sp, #64]\n"
    "stp x27, x28, [sp, #80]\n stp d8, d9, [sp, #96]\n"
    "stp d10, d11, [sp, #112]\n stp d12, d13, [sp, #128]\n"
    "stp d14, d15, [sp, #144]\n"
    /* The twelve arguments that are not in registers at 0; fn at 96, args at
     * 104, out at 112. */
    "sub sp, sp, #128\n"
    "stp x0, x1, [sp, #96]\n str x3, [sp, #112]\n"
    GCERT_STACK_ARG(64, 0) GCERT_STACK_ARG(72, 8) GCERT_STACK_ARG(80, 16)
    GCERT_STACK_ARG(88, 24) GCERT_STACK_ARG(96, 32) GCERT_STACK_ARG(104, 40)
    GCERT_STACK_ARG(112, 48) GCERT_STACK_ARG(120, 56) GCERT_STACK_ARG(128, 64)
    GCERT_STACK_ARG(136, 72) GCERT_STACK_ARG(144, 80) GCERT_STACK_ARG(152, 88)
    "add x0, x2, #328\n"
#define GCERT_Q(n) "ldr q" #n ", [x0, #64*" #n "]\n"
#define GCERT_ALL_Q(M)                                                         \
  M(0) M(1) M(2) M(3) M(4) M(5) M(6) M(7) M(8) M(9) M(10) M(11) M(12) M(13)   \
  M(14) M(15) M(16) M(17) M(18) M(19) M(20) M(21) M(22) M(23) M(24) M(25)     \
  M(26) M(27) M(28) M(29) M(30) M(31)
    GCERT_ALL_Q(GCERT_Q)
    "add x0, x2, #8\n"
#define GCERT_LDR(n) "ldr x" #n ", [x0, #8*" #n "]\n"
#define GCERT_SOME_X(M)                                                        \
  M(2) M(3) M(4) M(5) M(6) M(7) M(8) M(9) M(10) M(11) M(12) M(13) M(14)       \
  M(15) M(16) M(17) M(19) M(20) M(21) M(22) M(23) M(24) M(25) M(26) M(27)     \
  M(28) M(29) M(30)
    GCERT_SOME_X(GCERT_LDR)
    "ldr x16, [sp, #104]\n"
    "ldp x0, x1, [x16]\n ldp x2, x3, [x16, #16]\n"
    "ldp x4, x5, [x16, #32]\n ldp x6, x7, [x16, #48]\n"
    "ldr x16, [sp, #96]\n"
    "blr x16\n"
    "stp x0, x1, [sp, #-16]!\n"
    "ldr x0, [sp, #128]\n" /* out */
    "add x1, x0, #328\n"
#define GCERT_SQ(n) "str q" #n ", [x1, #64*" #n "]\n"
    GCERT_ALL_Q(GCERT_SQ)
    "add x0, x0, #8\n"
#define GCERT_STR(n) "str x" #n ", [x0, #8*" #n "]\n"
    GCERT_SOME_X(GCERT_STR)
    "ldp x2, x3, [sp], #16\n"
    "stp x2, x3, [x0]\n"
    "add sp, sp, #128\n"
    "ldp x19, x20, [sp, #16]\n ldp x21, x22, [sp, #32]\n"
    "ldp x23, x24, [sp, #48]\n ldp x25, x26, [sp, #64]\n"
    "ldp x27, x28, [sp, #80]\n ldp d8, d9, [sp, #96]\n"
    "ldp d10, d11, [sp, #112]\n ldp d12, d13, [sp, #128]\n"
    "ldp d14, d15, [sp, #144]\n"
    "ldp x29, x30, [sp], #176\n ret\n");

#endif
/* clang-format on */

namespace gcerttest {

/** How much of the register file this processor, and its operating system,
 *  have: the value of Registers::level. Read here rather than from the
 *  library, so that a library that asks wrongly is caught. */
inline uint64_t register_level() {
#if defined(__x86_64__) || defined(__i386__)
  unsigned a, b, c, d;
  if (!__get_cpuid(1, &a, &b, &c, &d) || !(c & (1u << 27)) ||
      !(c & (1u << 28))) {
    return 0;
  }
  uint32_t lo, hi;
  __asm__ __volatile__("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
  if ((lo & 0x6u) != 0x6u) {
    return 0;
  }
  if (__get_cpuid_count(7, 0, &a, &b, &c, &d) && (b & (1u << 16)) &&
      (b & (1u << 30)) && (lo & 0xe0u) == 0xe0u) {
    return 2;
  }
  return 1;
#else
  return 0;
#endif
}

/** The registers this trampoline loads and reads at a level. */
inline std::vector<Slot> register_slots(uint64_t level) {
  std::vector<Slot> out;
  const auto gpr = [&](const std::string & name, size_t n, bool preserved,
                       size_t size) {
    out.push_back({name, offsetof(Registers, gpr) + 8 * n, size, preserved});
  };
  const auto vec = [&](const std::string & name, size_t n, size_t from,
                       size_t size, bool preserved) {
    out.push_back(
        {name, offsetof(Registers, vec) + 64 * n + from, size, preserved});
  };
#if defined(__x86_64__)
  static const char * const names[] = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi",
      "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
  for (size_t n = 0; n < 15; n++) {
    bool preserved = n == 1 || n == 6 || n >= 11;
#if defined(_WIN32)
    preserved = preserved || n == 4 || n == 5;
#endif
    gpr(names[n], n, preserved, 8);
  }
  const size_t width = level == 0 ? 16 : level == 1 ? 32 : 64;
  for (size_t n = 0; n < (level == 2 ? 32u : 16u); n++) {
    const std::string name = "vector " + std::to_string(n);
#if defined(_WIN32)
    if (n >= 6 && n < 16) {
      vec(name + " low", n, 0, 16, true);
      if (width > 16) {
        vec(name + " high", n, 16, width - 16, false);
      }
      continue;
    }
#endif
    vec(name, n, 0, width, false);
  }
#elif defined(__i386__)
  static const char * const names[] = {
      "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp"};
  for (size_t n = 0; n < 7; n++) {
    gpr(names[n], n, n == 1 || n >= 4, 4);
  }
  for (size_t n = 0; n < 8; n++) {
    vec("vector " + std::to_string(n), n, 0,
        level == 0       ? 16
            : level == 1 ? 32
                         : 64,
        false);
  }
#else
  /* x30 is the link register: the call itself writes it. */
  for (size_t n = 0; n <= 29; n++) {
    if (n != 18) {
      gpr("x" + std::to_string(n), n, n >= 19, 8);
    }
  }
  for (size_t n = 0; n < 32; n++) {
    const std::string name = "v" + std::to_string(n);
    if (n >= 8 && n < 16) {
      vec(name + " low", n, 0, 8, true);
      vec(name + " high", n, 8, 8, false);
    }
    else {
      vec(name, n, 0, 16, false);
    }
  }
#endif
  if (level == 2) {
    for (size_t n = 0; n < 8; n++) {
      out.push_back({"k" + std::to_string(n), offsetof(Registers, mask) + 8 * n,
          8, false});
    }
  }
  return out;
}

/** Fill the input with a pattern that is different in every register. */
inline void fill_registers(Registers & r, uint64_t level, unsigned char seed) {
  unsigned char * p = reinterpret_cast<unsigned char *>(&r);
  for (size_t i = 0; i < sizeof r; i++) {
    p[i] = static_cast<unsigned char>(seed == 0 ? 0 : seed + i * 7 + i / 64);
  }
  r.level = level;
}

} // namespace gcerttest

#endif /* GCERT_SNAPSHOT */

#endif /* GHOTI_IO_GCERT_TEST_REGISTER_SNAPSHOT_H */
