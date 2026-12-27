#include "harness.h"
#include "exception.h"
#include "memop.h"
#include "mmu.h"
#include "translate.h"

#include <stdlib.h>
#include <unistd.h>

DECLARE_PROGRAM(arith);
DECLARE_PROGRAM(loop);
DECLARE_PROGRAM(condbr);
DECLARE_PROGRAM(csel_ops);
DECLARE_PROGRAM(bl_sub);
DECLARE_PROGRAM(simd_fp);
DECLARE_PROGRAM(stolen);
DECLARE_PROGRAM(pcrel);
DECLARE_PROGRAM(long_block);
DECLARE_PROGRAM(pstate_bits);
DECLARE_PROGRAM(pac);
DECLARE_PROGRAM(hop);
DECLARE_PROGRAM(bit_chain);
extern const char jit_programs_begin[], jit_programs_finish[];

static const TestProgram programs[] = {
    TEST_PROGRAM(arith),   TEST_PROGRAM(loop),   TEST_PROGRAM(condbr),
    TEST_PROGRAM(csel_ops), TEST_PROGRAM(bl_sub), TEST_PROGRAM(simd_fp),
    TEST_PROGRAM(stolen),  TEST_PROGRAM(pcrel),  TEST_PROGRAM(long_block), TEST_PROGRAM(pstate_bits), TEST_PROGRAM(hop),
    TEST_PROGRAM(bit_chain),
};

/* Enter one translated block, stopping on the first exit (including a guest
   abort). A refill loop never exits the block, so bound the entire test. */
static int test_rcpc_jit(HvMachine *m, uint64_t sp) {
    static HvCpu cpu;
    static uint8_t ram[32768] __attribute__((aligned(16384)));
    const uint64_t page = 0x40000000, pc = 0x100004;
    const uint64_t src = 0x1122334455667788ull, initial = 0x8877665544332211ull;
    const struct {
        uint32_t insn;
        int imm, offset, fault;
    } cases[] = { /* STLUR / LDAPUR X22, [X6 or X15, #imm9] */
        {0xd90000d6, 0, 0x1b5c, 1}, {0xd94000d6, 0, 0x1b5c, 1},
        {0xd90000d6, 0, 0x1b58, 0}, {0xd94000d6, 0, 0x1b58, 0},
        {0xd90001f6, 4, 0x1b5c, 1}, {0xd94001f6, -4, 0x1b5c, 1},
        {0xd90001f6, -4, 0x1b58, 0}, {0xd94001f6, 4, 0x1b58, 0},
        {0xd90000d6, 0, 0x3ff4, 1}, {0xd94000d6, 0, 0x3ff4, 1}, /* fits but misaligned */
        {0xd90000d6, 0, 0x3ff8, 0}, {0xd94000d6, 0, 0x3ff8, 0}, /* last aligned word */
        {0xd90000d6, 0, 0x3ffc, 1}, {0xd94000d6, 0, 0x3ffc, 1}, /* spans two pages */
        {0xc89ffcd6, 0, 0x1b5c, 1}, {0xc8dffcd6, 0, 0x1b5c, 1}, /* STLR / LDAR */
        {0xf80000d6, 0, 0x1b5c, 0}, {0xf80000d6, 0, 0x3ff4, 0}, /* ordinary STUR */
    };
    if (hv_machine_add_ram(m, page, sizeof ram, ram, 0)) return 1;
    m->stop_pc = pc + 4;
    m->stop_pc2 = 0x400; /* synchronous exception vector from EL0 */
    m->stats_interval = 1000000;
    int bad = 0;
    alarm(15);
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint32_t insn = cases[i].insn | ((uint32_t)cases[i].imm & 511) << 12;
        /* MOV X15, X1 makes the base live across the lookup and exercises its retry reload. */
        uint32_t code[] = {0xaa0103ef, insn};
        HvBlock b = {.va = pc - 4, .pa = pc - 4};
        HvMemOp op;
        if (hv_mem_decode(insn, &op) || (cases[i].fault && !op.align) ||
            hv_translate_block(m, &b, code, 2)) {
            printf("RCpc JIT: unsafe decode or translation failure %08x\n", insn);
            bad = 1;
            break;
        }
        for (int warm = 0; warm <= 1; warm++) {
            int off = cases[i].offset, fault = cases[i].fault;
            uint64_t va = page + off, pa;
            hv_cpu_reset(&cpu, m);
            cpu.el = cpu.spsel = 0;
            cpu.sp = sp;
            cpu.pc = b.va;
            cpu.x[6] = cpu.x[1] = va - cases[i].imm;
            cpu.x[22] = src;
            memcpy(ram + off, &initial, 8);
            if (warm && (hv_mmu_access(&cpu, va, op.store ? HV_ACC_WRITE : HV_ACC_READ, 0, &pa) || pa != va)) return 1;
            HvStats *s = hv_cpu_stats(&cpu);
            uint64_t helpers = s->helper[HV_OP_MEM], refills = s->refills;
            hv_enter(&cpu, b.code);
            uint64_t expected = !fault && op.store ? src : initial;
            uint32_t esr = (uint32_t)HV_EC_DABT_LOWER << 26 | 1u << 25 | (uint32_t)op.store << 6 | HV_FSC_ALIGNMENT;
            int exact = !op.align && off == 0x3ff4;
            int helper = hv_knob[HV_K_PREDSTAT] || fault || (exact && (!warm || !hv_knob[HV_K_RECHECK]));
            if (cpu.pc != (fault ? 0x400 : pc + 4) || (cpu.exit_reason == HV_EXIT_EXCEPTION) != fault ||
                (fault && (cpu.esr_el1 != esr || cpu.far_el1 != va || cpu.elr_el1 != pc)) ||
                cpu.x[op.rn] != va - cases[i].imm || cpu.x[22] != (!fault && op.load ? initial : src) ||
                memcmp(ram + off, &expected, 8) || s->helper[HV_OP_MEM] - helpers != (unsigned)helper ||
                s->refills - refills != (unsigned)(!warm && !helper)) {
                printf("RCpc JIT: FAIL %08x off %x warm %d pc %llx esr %llx helpers %llu refills %llu\n",
                       insn, off, warm, (unsigned long long)cpu.pc, (unsigned long long)cpu.esr_el1,
                       (unsigned long long)(s->helper[HV_OP_MEM] - helpers), (unsigned long long)(s->refills - refills));
                bad = 1;
            }
        }
    }
    alarm(0);
    m->stop_pc = m->stop_pc2 = m->stats_interval = 0;
    printf("RCpc JIT: cold and warm TLB, guest aborts and page end: %s\n", bad ? "FAIL" : "ok");
    return bad;
}

/* The upper five bits of an imm19 displacement overlap the bit number
   in TBZ/TBNZ. Check the encoding independently of the linker's mask. */
static int test_bit_branch_range(void) {
    static const int offsets[] = {-8193, -8192, -1, 0, 1, 8191, 8192};
    int bad = 0;
    for (unsigned bit = 0; bit < 64; bit++) {
        for (unsigned nz = 0; nz < 2; nz++) {
            uint32_t op = 0x36000013u | (nz << 24) | ((bit & 31) << 19) | ((bit >> 5) << 31);
            for (unsigned i = 0; i < sizeof offsets / sizeof *offsets; i++) {
                int off = offsets[i], fits = off >= -8192 && off <= 8191;
                uint32_t old = op | (123u << 5), insn = old;
                bad |= hv_branch_retarget(&insn, off) != fits;
                bad |= insn != (fits ? op | (((uint32_t)off & 0x3fffu) << 5) : old);
            }
        }
    }
    printf("test-bit branch range and bit selection: %s\n", bad ? "FAIL" : "ok");
    return bad;
}

/* The hot branch and its exit can straddle B's 128 MiB limit. Each word
   needs restoring independently, including a conditional close to the victim. */
static int test_eviction_branch_range(void) {
    static HvMachine m;
    if (hv_machine_init(&m, 160u << 20)) return 1;
    hv_jit_ring(&m.jit, 2);
    const int range = 1 << 25, split = m.jit.seg_words;
    const struct {
        int target, site, hot;
        uint32_t hot_op;
        int direct_site, direct_hot;
    } cases[] = {
        {32, range + 32, range + 33, 0x14000000, 1, 0},
        {64, range + 65, range + 64, 0x14000000, 0, 1},
        {96, range + 110, range + 109, 0x54000000, 0, 0},
        {split - 16, split + 8, split + 7, 0x54000000, 1, 1},
        {split - 8176, split + 17, split + 16, 0xb6380002, 1, 1}, /* TBZ x2, #39 */
        {split - 8177, split + 25, split + 24, 0x37900001, 1, 0} /* TBNZ w1, #18 */
    };
    int bad = 0;
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
        uint32_t *base = m.jit.base, *site = base + cases[i].site, *hot = base + cases[i].hot;
        m.slots[i] = (uintptr_t)(base + cases[i].target);
        m.slot_site[i] = hv_slot_enc(&m, site);
        m.slot_stub[i] = hv_slot_enc(&m, site + 4);
        m.slot_cond[i] = hv_slot_enc(&m, hot);
        hv_slot_target_insert(&m, 0, i, cases[i].direct_site || cases[i].direct_hot);
        uint32_t branch = 0x14000004, hot_branch = cases[i].hot_op;
        if (cases[i].direct_site) bad |= !hv_branch_retarget(&branch, cases[i].target - cases[i].site);
        int to = cases[i].direct_hot ? cases[i].target : cases[i].site;
        bad |= !hv_branch_retarget(&hot_branch, to - cases[i].hot);
        hv_jit_write(&m.jit, site, &branch, 4);
        hv_jit_write(&m.jit, hot, &hot_branch, 4);
    }
    hv_jit_finish_words(&m.jit, NULL, 0); /* return MAP_JIT to executable before the eviction reads the branches */
    hv_evict_blocks(&m);
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
        uint32_t hot_branch = cases[i].hot_op;
        bad |= !hv_branch_retarget(&hot_branch, cases[i].site - cases[i].hot);
        bad |= m.slots[i] != 0 || m.slot_tseg[i] != 0 || m.jit.base[cases[i].site] != 0x14000004 ||
               m.jit.base[cases[i].hot] != hot_branch;
    }
    bad |= m.stats.evict_unchained != sizeof cases / sizeof *cases || m.stats.evict_slot_only != 1;
    hv_machine_free(&m);
    printf("eviction at branch range limits: %s\n", bad ? "FAIL" : "ok");
    return bad;
}

/* Move an exit between segments, evict its old target, then reuse the slots after a full flush. */
static int test_incoming_slots(void) {
    static HvMachine m;
    if (hv_machine_init(&m, 1u << 20)) return 1;
    hv_jit_ring(&m.jit, 64);
    uint32_t last = m.max_slots - 1;
    m.slots[0] = m.slots[63] = m.slots[64] = m.slots[last] = 1;
    hv_slot_target_insert(&m, 0, 0, 0);
    hv_slot_target_insert(&m, 0, 63, 0);
    hv_slot_target_insert(&m, 0, 64, 0);
    hv_slot_target_insert(&m, 63, last, 0);
    hv_slot_target_remove(&m, 63);
    hv_slot_target_insert(&m, 1, 63, 0);
    hv_evict_blocks(&m);
    int bad = m.stats.evict_unchained != 2 || m.slots[0] || m.slots[64] || !m.slots[63] || !m.slots[last];
    hv_evict_blocks(&m);
    bad |= m.stats.evict_unchained != 3 || m.slots[63] || !m.slots[last];
    hv_flush_blocks(&m);
    hv_jit_ring(&m.jit, 64);
    m.slots[last] = 1;
    hv_slot_target_insert(&m, 1, last, 0);
    m.jit.end = (size_t)63 * m.jit.seg_words;
    hv_evict_blocks(&m);
    bad |= m.stats.evict_unchained != 3 || !m.slots[last];
    hv_machine_free(&m);
    printf("incoming slots across segments and full flush: %s\n", bad ? "FAIL" : "ok");
    return bad;
}

/* With no request the linked back edge should finish the loop inside hv_enter.
   With a request it must leave after one iteration, at the guest's choice of PC.
   Both paths give the same final state through hv_run, even if every iteration
   takes an unnecessary trip through the dispatcher. */
static int test_hoisted_loops(uint64_t sp) {
    static const uint32_t loops[][2] __attribute__((aligned(64))) = {
        {0xf1000463u, 0x54ffffe1u}, /* subs x3,x3,#1; b.ne .-4 */
        {0xf1000463u, 0xb5ffffe3u}, /* subs x3,x3,#1; cbnz x3,.-4 */
        {0xf1000463u, 0x3707ffe3u}, /* subs x3,x3,#1; tbnz x3,#0,.-4 */
    };
    static HvMachine m;
    static HvCpu cpu;
    if (hv_machine_init(&m, 4 << 20)) return 1;
    m.chain = 1;
    int bad = 0;
    int flat = hv_knob[HV_K_TEST2], hoist = hv_knob[HV_K_HOIST];
    hv_knob[HV_K_HOIST] = 1;
    for (int layout = 0; layout <= 1; layout++) {
        hv_knob[HV_K_TEST2] = layout;
        for (size_t i = 0; i < sizeof loops / sizeof *loops; i++) {
            uintptr_t va = (uintptr_t)loops[i];
            HvBlock b = {.va = va, .pa = va, .gen = m.jit_gen};
            m.stop_pc = va + 8;
            if (hv_translate_block(&m, &b, loops[i], 2)) {
                bad++;
                continue;
            }
            for (int request = 0; request <= 1; request++) {
                for (int count = 1; count <= 2; count++) {
                    hv_cpu_reset(&cpu, &m);
                    seed_cpu(&cpu, 73, sp);
                    cpu.x[3] = count;
                    cpu.exit_req = request;
                    uint64_t x0 = cpu.x[0], x1 = cpu.x[1];
                    hv_enter(&cpu, b.code);
                    uint64_t left = request && count == 2;
                    if (cpu.x[3] != left || cpu.pc != (left ? va : va + 8) ||
                        cpu.nzcv != (left ? 0x20000000u : 0x60000000u) ||
                        cpu.x[0] != x0 || cpu.x[1] != x1) {
                        printf("loop %zu flat=%d request=%d count=%d: wrong state at first exit\n",
                               i, layout, request, count);
                        bad++;
                    }
                }
            }
        }
    }
    hv_knob[HV_K_TEST2] = flat;
    hv_knob[HV_K_HOIST] = hoist;
    hv_machine_free(&m);
    printf("hoisted loop exits: %s\n", bad ? "FAIL" : "ok");
    return bad;
}

/* Enter the fallback stubs directly so a short host branch cannot skip them. */
static int test_chain_stubs(HvMachine *m, uint64_t sp) {
    uint32_t ids[2], n = 0;
    for (uint32_t i = 0; i < m->nslots && n < 2; i++)
        if (m->slot_stub[i]) ids[n++] = i;
    if (n != 2) return 1;

    static HvCpu cpu;
    hv_cpu_reset(&cpu, m);
    seed_cpu(&cpu, 27, sp);
    uint64_t lr = cpu.x[30], old[2], target[2];
    uint32_t *stub[2];
    int bad = 0;
    for (int i = 0; i < 2; i++) {
        old[i] = m->slots[ids[i]];
        m->slots[ids[i]] = 0;
        stub[i] = hv_slot_dec(m, m->slot_stub[ids[i]]);
        cpu.exit_req = 0;
        cpu.last_stub = 0;
        hv_enter(&cpu, stub[i]);
        target[i] = cpu.pc;
        bad |= cpu.x[30] != lr || cpu.last_stub != (uintptr_t)&m->slots[ids[i]];
    }
    m->slots[ids[0]] = (uintptr_t)stub[1];
    for (int requested = 0; requested <= 1; requested++) {
        cpu.exit_req = requested;
        cpu.last_stub = 0;
        hv_enter(&cpu, stub[0]);
        bad |= cpu.x[30] != lr || cpu.pc != target[requested ? 0 : 1] ||
               cpu.last_stub != (requested ? 0 : (uintptr_t)&m->slots[ids[1]]);
    }
    for (int i = 0; i < 2; i++) m->slots[ids[i]] = old[i];
    printf("linked, empty and interrupted branch stubs: %s\n", bad ? "FAIL" : "ok");
    return bad;
}

/* Walk the buckets after the ring turns, including older translations of the same PC. */
static int block_chains_ok(HvMachine *m) {
    int count = 0;
    for (uint32_t h = 0; h < HV_BLOCK_HASH; h++) {
        uint32_t prev = 0;
        for (HvBlock *b = m->hash[h]; b; b = b->next) {
            if (b->hash_prev != prev || hv_block_hash(b->va, b->pa, b->flags) != h || ++count > m->nblocks)
                return 0;
            prev = (uint32_t)(b - m->blocks) + 1;
        }
    }
    return count == m->nblocks;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    static HvMachine m;
    if (hv_machine_init(&m, 4 << 20) != 0) {
        printf("machine init failed\n");
        return 1;
    }
    /* The programs' own text is guest RAM at PA = host address, so ADR and
       pointer values agree with the native run. */
    hv_machine_add_ram(&m, (uint64_t)(uintptr_t)jit_programs_begin, jit_programs_finish - jit_programs_begin,
                       (void *)jit_programs_begin, 1);
    uint8_t *stack = aligned_alloc(16384, 65536);
    hv_machine_add_ram(&m, (uint64_t)(uintptr_t)stack, 65536, stack, 0);
    uint64_t sp = (uint64_t)(uintptr_t)stack + 32768;

    m.trace = getenv("HV_TRACE") != NULL;
    int failed = test_bit_branch_range() + test_eviction_branch_range() + test_incoming_slots();
    failed += test_rcpc_jit(&m, sp);
    size_t count = sizeof programs / sizeof programs[0];
    for (size_t i = 0; i < count; i++) {
        const TestProgram *p = &programs[i];
        /* Two seeds per program: one with flags clear, one with NZCV set going in. */
        for (int variant = 0; variant < 2; variant++) {
            static HvCpu init, native, jit;
            memset(&init, 0, sizeof init);
            seed_cpu(&init, i * 2 + variant + 1, sp);
            if (variant) init.nzcv = 0xa0000000;
            run_native(p, &init, &native, NULL);
            int bad = run_jit(&m, p, &init, &jit, NULL);
            if (!bad) bad = compare_cpus(p->name, &native, &jit);
            printf("%-12s seed %d: %s\n", p->name, variant, bad ? "FAIL" : "ok");
            failed += bad != 0;
        }
    }
    failed += test_chain_stubs(&m, sp);
    failed += test_hoisted_loops(sp);
    /* PAC: compare against the inputs, with canonical pointers in the registers. */
    {
        static HvCpu init, jit;
        static const TestProgram pac_prog = TEST_PROGRAM(pac);
        memset(&init, 0, sizeof init);
        seed_cpu(&init, 99, sp);
        for (int r = 0; r < 31; r++) init.x[r] = r & 1 ? 0xfffffe0007123450ull + r * 8 : 0x100004000ull + r * 8;
        int bad = run_jit(&m, &pac_prog, &init, &jit, NULL);
        static HvCpu want;
        want = init;
        want.x[4] = 0;
        want.x[9] = init.x[30];  /* RETAB came back here, so x30 was restored */
        want.x[10] = init.x[30];
        if (!bad) bad = compare_cpus("pac", &want, &jit);
        printf("%-12s       : %s\n", "pac", bad ? "FAIL" : "ok");
        failed += bad != 0;
    }
    /* Again with a JIT region so small that it fills (and everything is flushed)
       in the middle of a program, chains pending and all. */
    {
        static HvMachine small;
        if (hv_machine_init(&small, 1024) != 0) return 1;
        hv_machine_add_ram(&small, (uint64_t)(uintptr_t)jit_programs_begin, jit_programs_finish - jit_programs_begin,
                           (void *)jit_programs_begin, 1);
        hv_machine_add_ram(&small, (uint64_t)(uintptr_t)stack, 65536, stack, 0);
        for (size_t i = 0; i < count; i++) {
            static HvCpu init, native, jit;
            memset(&init, 0, sizeof init);
            seed_cpu(&init, i * 2 + 1, sp);
            run_native(&programs[i], &init, &native, NULL);
            int bad = run_jit(&small, &programs[i], &init, &jit, NULL);
            if (!bad) bad = compare_cpus(programs[i].name, &native, &jit);
            if (bad) printf("%-12s with a full JIT region: FAIL\n", programs[i].name);
            failed += bad != 0;
        }
        printf("with a 1 KB JIT region: %llu flushes\n", (unsigned long long)small.stats.block_flushes);
    }
    /* Again with the code cache a ring of two 32 KB segments (whatever HV_JIT_SEGMENTS says), the programs' pages
       invalidated after every round so they are translated again and the ring comes round about once a round:
       segments taken back in the middle of programs, with exits chained into their blocks from blocks that stay. */
    {
        static HvMachine ring;
        if (hv_machine_init(&ring, 64 << 10) != 0) return 1;
        hv_jit_ring(&ring.jit, 2);
        hv_machine_add_ram(&ring, (uint64_t)(uintptr_t)jit_programs_begin, jit_programs_finish - jit_programs_begin,
                           (void *)jit_programs_begin, 1);
        hv_machine_add_ram(&ring, (uint64_t)(uintptr_t)stack, 65536, stack, 0);
        int bad_rounds = 0;
        for (int round = 0; round < 64; round++) {
            for (size_t i = 0; i < count; i++) {
                static HvCpu init, native, jit;
                memset(&init, 0, sizeof init);
                seed_cpu(&init, i * 2 + 1 + (size_t)round, sp);
                run_native(&programs[i], &init, &native, NULL);
                int bad = run_jit(&ring, &programs[i], &init, &jit, NULL);
                if (!bad) bad = compare_cpus(programs[i].name, &native, &jit);
                if (bad) printf("%-12s with a ring, round %d: FAIL\n", programs[i].name, round);
                bad_rounds += bad != 0;
            }
            if (!block_chains_ok(&ring)) {
                printf("ring hash chains, round %d: FAIL\n", round);
                return 1;
            }
            uint64_t from = (uint64_t)(uintptr_t)jit_programs_begin & ~16383ull, to = (uint64_t)(uintptr_t)jit_programs_finish;
            for (uint64_t pa = from; pa < to; pa += 16384) hv_invalidate_code(&ring, pa < (uint64_t)(uintptr_t)jit_programs_begin ? (uint64_t)(uintptr_t)jit_programs_begin : pa);
        }
        printf("with a 64 KB ring of %u segments: %llu evictions (%llu blocks dropped, %llu exits unchained), %llu full flushes\n",
               ring.jit.nseg, (unsigned long long)ring.stats.evictions, (unsigned long long)ring.stats.evict_blocks,
               (unsigned long long)ring.stats.evict_unchained, (unsigned long long)ring.stats.block_flushes);
        if (!ring.stats.evictions || !ring.stats.evict_unchained || ring.stats.block_flushes) {
            printf("ring: expected evictions that undo chained exits, and no full flush: FAIL\n");
            bad_rounds++;
        }
        failed += bad_rounds;
    }
    printf("%zu programs x 2 seeds, %d failures, %d blocks translated\n", count, failed, m.nblocks);
    return failed != 0;
}
