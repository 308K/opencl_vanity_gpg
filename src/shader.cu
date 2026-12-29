#define __INJECTS__
#ifdef __INJECTS__
#define CHUNK (1)
#define FILTER(h) (false)
#define FUTURE_MODE (0)
#define USE_STAGED_FILTER (0)
#define MIN_WORD (0)
#define USE_EXACT_H4_FAST (0)
#define EXACT_H4_TARGET (0u)
#define HAS_STAGE_4 (0)
#define HAS_STAGE_3 (0)
#define HAS_STAGE_2 (0)
#define HAS_STAGE_1 (0)
#define HAS_STAGE_0 (0)
#define STAGE_4(h) (true)
#define STAGE_3(h) (true)
#define STAGE_2(h) (true)
#define STAGE_1(h) (true)
#define STAGE_0(h) (true)
#define BLOCK_SIZE (256)
#define USE_PARAM_STRUCT (1)
#endif

typedef unsigned int uint;

// Compatibility helpers so OpenCL-style custom --filter expressions work seamlessly in CUDA.
__device__ __forceinline__ uint rotate(uint x, uint n) {
    n &= 31u;
    return n ? __funnelshift_l(x, x, n) : x;
}

__device__ __forceinline__ uint bitselect(uint a, uint b, uint c) {
    return (a & ~c) | (b & c);
}

// rotl5 uses shift-or so `(e + rotl5(a))` fuses into a single SASS `LEA.HI` instruction.
// rotl1 and rotl30 use `__funnelshift_l` so they emit a single `SHF.L.W` instruction.
#define rotl5(x)  (((x) << 5u) | ((x) >> 27u))
#define rotl30(x) __funnelshift_l((x), (x), 30u)
#define rotl1(x)  __funnelshift_l((x), (x), 1u)

#define F0(b, c, d) ((d) ^ ((b) & ((c) ^ (d))))
#define F1(b, c, d) ((b) ^ (c) ^ (d))
#define F2(b, c, d) (((b) & (c)) | (((b) | (c)) & (d)))

#define K0 0x5A827999u
#define K1 0x6ED9EBA1u
#define K2 0x8F1BBCDCu
#define K3 0xCA62C1D6u

// Plain SHA-1 step used for rare staged-filter tail rounds and pre-Ampere GPUs.
#define SHA1_STEP_PLAIN(a, b, c, d, e, w_val, f_expr, k_val) \
    do { \
        (e) += (w_val) + (k_val); \
        (e) += (f_expr) + rotl5(a); \
        (b) = rotl30(b); \
    } while (0)

#define SHA1_STEP_WK_PLAIN(a, b, c, d, e, wk_val, f_expr) \
    do { \
        (e) += (wk_val); \
        (e) += (f_expr) + rotl5(a); \
        (b) = rotl30(b); \
    } while (0)

// On SM >= 8.0 (Ampere, Ada, Hopper, Blackwell), integer IMAD executes on the FP32/FMA pipe
// concurrently with LOP3 / SHF / LEA on the ALU pipe. Offloading SHA-1 additions via
// `mad.lo.u32(a, one, b)` (with runtime uniform `one == 1` to prevent folding back to IADD3)
// balances both execution pipes and yields +35-50% higher SHA-1 throughput.
#if defined(__CUDA_ARCH__) && __CUDA_ARCH__ >= 800
__device__ __forceinline__ uint imad_add(uint a, uint b, uint one) {
    uint r;
    asm("mad.lo.u32 %0, %1, %2, %3;" : "=r"(r) : "r"(a), "r"(one), "r"(b));
    return r;
}

#define STEP_C(a, b, c, d, e, wk_val, f_expr) \
    do { \
        (e) = imad_add((e), (wk_val), one); \
        (e) = imad_add((e), (f_expr), one); \
        (e) += rotl5(a); \
        (b) = rotl30(b); \
    } while (0)

#define STEP_M(a, b, c, d, e, w_val, f_expr, k_val) \
    do { \
        uint _t = imad_add((e), (w_val), one); \
        _t = imad_add(_t, (k_val), one); \
        _t = imad_add(_t, (f_expr), one); \
        (e) = _t + rotl5(a); \
        (b) = rotl30(b); \
    } while (0)

#define ADD_WK(w_val, k_val) imad_add((w_val), (k_val), one)
#else
#define STEP_C(a, b, c, d, e, wk_val, f_expr) \
    SHA1_STEP_WK_PLAIN(a, b, c, d, e, wk_val, f_expr)

#define STEP_M(a, b, c, d, e, w_val, f_expr, k_val) \
    SHA1_STEP_PLAIN(a, b, c, d, e, w_val, f_expr, k_val)

#define ADD_WK(w_val, k_val) ((w_val) + (k_val))
#endif

// GF(2) linear differential masks Delta[t](1) for SHA-1 message schedule when only w1 varies.
#define M2(m1) (((m1) << 1) | ((m1) >> 31))
#define M3(m1) ((m1) ^ M2(m1))

#define DM17 0x00000002u
#define DM20 0x00000004u
#define DM23 0x00000008u
#define DM25 0x00000004u
#define DM26 0x00000010u
#define DM29 0x00000020u
#define DM31 0x00000014u
#define DM32 0x00000040u
#define DM33 0x0000000Cu
#define DM35 0x00000080u
#define DM36 0x00000010u
#define DM37 0x00000050u
#define DM38 0x00000100u
#define DM39 0x00000010u
#define DM41 0x00000210u
#define DM43 0x00000140u
#define DM44 0x00000400u
#define DM45 0x000000C8u
#define DM47 0x00000810u
#define DM48 0x00000110u
#define DM49 0x00000538u
#define DM50 0x00001000u
#define DM51 0x00000100u
#define DM52 0x00000050u
#define DM53 0x00002110u
#define DM55 0x00001480u
#define DM56 0x00004000u
#define DM57 0x00000CD0u
#define DM58 0x00000100u
#define DM59 0x00008110u
#define DM60 0x00001100u
#define DM61 0x00005190u
#define DM62 0x00010000u
#define DM63 0x00001150u
#define DM64 0x00000100u
#define DM65 0x000211D0u
#define DM67 0x00014000u
#define DM68 0x00040100u
#define DM69 0x0000C800u
#define DM71 0x00081000u
#define DM72 0x00011000u
#define DM73 0x00053820u
#define DM74 0x00100000u
#define DM75 0x00010100u
#define DM76 0x00005040u
#define DM77 0x00211180u
#define DM79 0x00148180u

// 4-lane step where all 4 lanes share the exact same W word.
#define QSTEP_C(a, b, c, d, e, w_val, F, K) \
    do { \
        uint _wk = ADD_WK((w_val), (K)); \
        STEP_C(a##0, b##0, c##0, d##0, e##0, _wk, F(b##0, c##0, d##0)); \
        STEP_C(a##1, b##1, c##1, d##1, e##1, _wk, F(b##1, c##1, d##1)); \
        STEP_C(a##2, b##2, c##2, d##2, e##2, _wk, F(b##2, c##2, d##2)); \
        STEP_C(a##3, b##3, c##3, d##3, e##3, _wk, F(b##3, c##3, d##3)); \
    } while (0)

// 4-lane step for constant chunks >= 1 using CPU-precomputed W[t] + K[t].
#define QSTEP_WK(a, b, c, d, e, wk_val, F) \
    do { \
        uint _wk = (wk_val); \
        STEP_C(a##0, b##0, c##0, d##0, e##0, _wk, F(b##0, c##0, d##0)); \
        STEP_C(a##1, b##1, c##1, d##1, e##1, _wk, F(b##1, c##1, d##1)); \
        STEP_C(a##2, b##2, c##2, d##2, e##2, _wk, F(b##2, c##2, d##2)); \
        STEP_C(a##3, b##3, c##3, d##3, e##3, _wk, F(b##3, c##3, d##3)); \
    } while (0)

// 4-lane step where lanes 1..3 differ from lane 0 by compile-time GF(2) mask m1.
#define QSTEP_M(a, b, c, d, e, w_val, m1, F, K) \
    do { \
        uint _w = (w_val); \
        STEP_M(a##0, b##0, c##0, d##0, e##0, _w,          F(b##0, c##0, d##0), K); \
        STEP_M(a##1, b##1, c##1, d##1, e##1, _w ^ (m1),   F(b##1, c##1, d##1), K); \
        STEP_M(a##2, b##2, c##2, d##2, e##2, _w ^ M2(m1), F(b##2, c##2, d##2), K); \
        STEP_M(a##3, b##3, c##3, d##3, e##3, _w ^ M3(m1), F(b##3, c##3, d##3), K); \
    } while (0)

#define EXP0  (w0  = rotl1(w13 ^ w8  ^ w2  ^ w0))
#define EXP1  (w1  = rotl1(w14 ^ w9  ^ w3  ^ w1))
#define EXP2  (w2  = rotl1(w15 ^ w10 ^ w4  ^ w2))
#define EXP3  (w3  = rotl1(w0  ^ w11 ^ w5  ^ w3))
#define EXP4  (w4  = rotl1(w1  ^ w12 ^ w6  ^ w4))
#define EXP5  (w5  = rotl1(w2  ^ w13 ^ w7  ^ w5))
#define EXP6  (w6  = rotl1(w3  ^ w14 ^ w8  ^ w6))
#define EXP7  (w7  = rotl1(w4  ^ w15 ^ w9  ^ w7))
#define EXP8  (w8  = rotl1(w5  ^ w0  ^ w10 ^ w8))
#define EXP9  (w9  = rotl1(w6  ^ w1  ^ w11 ^ w9))
#define EXP10 (w10 = rotl1(w7  ^ w2  ^ w12 ^ w10))
#define EXP11 (w11 = rotl1(w8  ^ w3  ^ w13 ^ w11))
#define EXP12 (w12 = rotl1(w9  ^ w4  ^ w14 ^ w12))
#define EXP13 (w13 = rotl1(w10 ^ w5  ^ w15 ^ w13))
#define EXP14 (w14 = rotl1(w11 ^ w6  ^ w0  ^ w14))
#define EXP15 (w15 = rotl1(w12 ^ w7  ^ w1  ^ w15))

#define QCHUNK_R5_C(F, K, X0, X1, X2, X3, X4) \
    QSTEP_C(a, b, c, d, e, X0, F, K); \
    QSTEP_C(e, a, b, c, d, X1, F, K); \
    QSTEP_C(d, e, a, b, c, X2, F, K); \
    QSTEP_C(c, d, e, a, b, X3, F, K); \
    QSTEP_C(b, c, d, e, a, X4, F, K)

#define QCHUNK_R5_WK(F, OFF) \
    QSTEP_WK(a, b, c, d, e, WK_AT((OFF) + 0u), F); \
    QSTEP_WK(e, a, b, c, d, WK_AT((OFF) + 1u), F); \
    QSTEP_WK(d, e, a, b, c, WK_AT((OFF) + 2u), F); \
    QSTEP_WK(c, d, e, a, b, WK_AT((OFF) + 3u), F); \
    QSTEP_WK(b, c, d, e, a, WK_AT((OFF) + 4u), F)

// Lane mask selector for rounds 76..79 in Chunk 0 (L is a literal 0..3).
#define LANE_MASK_0(m1) (0u)
#define LANE_MASK_1(m1) (m1)
#define LANE_MASK_2(m1) M2(m1)
#define LANE_MASK_3(m1) M3(m1)

#define RECORD_HIT(cand_ts) \
    do { \
        uint _ts = (cand_ts); \
        if (_ts >= ts_min && _ts <= ts_max) { \
            if (atomicCAS(&result[0], 0u, 1u) == 0u) { \
                result[1] = _ts; \
            } \
            found = 1; \
        } \
    } while (0)

#define CHECK_CUSTOM_FILTER(CAND_TS) \
    do { \
        const uint lane_ts = (CAND_TS); \
        const uint ts = lane_ts; \
        if (ts >= ts_min && ts <= ts_max && (FILTER(h))) RECORD_HIT(ts); \
    } while (0)

#if MIN_WORD == 4
#define FINISH_STAGED_LANE_C1(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS) \
    do { RECORD_HIT(CAND_TS); } while (0)
#define FINISH_STAGED_LANE_CN(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS, B_OFF) \
    do { RECORD_HIT(CAND_TS); } while (0)
#elif MIN_WORD == 3
#define FINISH_STAGED_LANE_C1(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS) \
    do { \
        uint _a = a##L, _b = b##L, _c = c##L, _d = d##L, _e = e##L; \
        uint h[5]; \
        h[4] = (H4_L) + rotl30(_e); \
        SHA1_STEP_PLAIN(_e, _a, _b, _c, _d, w76 ^ LANE_MASK_##L(DM76), F1(_a, _b, _c), K3); \
        h[3] = (H3_L) + rotl30(_d); \
        if (STAGE_3(h)) RECORD_HIT(CAND_TS); \
    } while (0)
#define FINISH_STAGED_LANE_CN(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS, B_OFF) \
    do { \
        uint _a = a##L, _b = b##L, _c = c##L, _d = d##L, _e = e##L; \
        uint h[5]; \
        h[4] = (H4_L) + rotl30(_e); \
        SHA1_STEP_WK_PLAIN(_e, _a, _b, _c, _d, WK_AT((B_OFF) + 76u), F1(_a, _b, _c)); \
        h[3] = (H3_L) + rotl30(_d); \
        if (STAGE_3(h)) RECORD_HIT(CAND_TS); \
    } while (0)
#elif MIN_WORD == 2
#define FINISH_STAGED_LANE_C1(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS) \
    do { \
        uint _a = a##L, _b = b##L, _c = c##L, _d = d##L, _e = e##L; \
        uint h[5]; \
        h[4] = (H4_L) + rotl30(_e); \
        SHA1_STEP_PLAIN(_e, _a, _b, _c, _d, w76 ^ LANE_MASK_##L(DM76), F1(_a, _b, _c), K3); \
        h[3] = (H3_L) + rotl30(_d); \
        if (!HAS_STAGE_3 || (STAGE_3(h))) { \
            SHA1_STEP_PLAIN(_d, _e, _a, _b, _c, w77 ^ LANE_MASK_##L(DM77), F1(_e, _a, _b), K3); \
            h[2] = (H2_L) + rotl30(_c); \
            if (STAGE_2(h)) RECORD_HIT(CAND_TS); \
        } \
    } while (0)
#define FINISH_STAGED_LANE_CN(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS, B_OFF) \
    do { \
        uint _a = a##L, _b = b##L, _c = c##L, _d = d##L, _e = e##L; \
        uint h[5]; \
        h[4] = (H4_L) + rotl30(_e); \
        SHA1_STEP_WK_PLAIN(_e, _a, _b, _c, _d, WK_AT((B_OFF) + 76u), F1(_a, _b, _c)); \
        h[3] = (H3_L) + rotl30(_d); \
        if (!HAS_STAGE_3 || (STAGE_3(h))) { \
            SHA1_STEP_WK_PLAIN(_d, _e, _a, _b, _c, WK_AT((B_OFF) + 77u), F1(_e, _a, _b)); \
            h[2] = (H2_L) + rotl30(_c); \
            if (STAGE_2(h)) RECORD_HIT(CAND_TS); \
        } \
    } while (0)
#elif MIN_WORD == 1
#define FINISH_STAGED_LANE_C1(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS) \
    do { \
        uint _a = a##L, _b = b##L, _c = c##L, _d = d##L, _e = e##L; \
        uint h[5]; \
        h[4] = (H4_L) + rotl30(_e); \
        SHA1_STEP_PLAIN(_e, _a, _b, _c, _d, w76 ^ LANE_MASK_##L(DM76), F1(_a, _b, _c), K3); \
        h[3] = (H3_L) + rotl30(_d); \
        if (!HAS_STAGE_3 || (STAGE_3(h))) { \
            SHA1_STEP_PLAIN(_d, _e, _a, _b, _c, w77 ^ LANE_MASK_##L(DM77), F1(_e, _a, _b), K3); \
            h[2] = (H2_L) + rotl30(_c); \
            if (!HAS_STAGE_2 || (STAGE_2(h))) { \
                SHA1_STEP_PLAIN(_c, _d, _e, _a, _b, w78, F1(_d, _e, _a), K3); \
                h[1] = (H1_L) + _b; \
                if (STAGE_1(h)) RECORD_HIT(CAND_TS); \
            } \
        } \
    } while (0)
#define FINISH_STAGED_LANE_CN(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS, B_OFF) \
    do { \
        uint _a = a##L, _b = b##L, _c = c##L, _d = d##L, _e = e##L; \
        uint h[5]; \
        h[4] = (H4_L) + rotl30(_e); \
        SHA1_STEP_WK_PLAIN(_e, _a, _b, _c, _d, WK_AT((B_OFF) + 76u), F1(_a, _b, _c)); \
        h[3] = (H3_L) + rotl30(_d); \
        if (!HAS_STAGE_3 || (STAGE_3(h))) { \
            SHA1_STEP_WK_PLAIN(_d, _e, _a, _b, _c, WK_AT((B_OFF) + 77u), F1(_e, _a, _b)); \
            h[2] = (H2_L) + rotl30(_c); \
            if (!HAS_STAGE_2 || (STAGE_2(h))) { \
                SHA1_STEP_WK_PLAIN(_c, _d, _e, _a, _b, WK_AT((B_OFF) + 78u), F1(_d, _e, _a)); \
                h[1] = (H1_L) + _b; \
                if (STAGE_1(h)) RECORD_HIT(CAND_TS); \
            } \
        } \
    } while (0)
#else
#define FINISH_STAGED_LANE_C1(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS) \
    do { \
        uint _a = a##L, _b = b##L, _c = c##L, _d = d##L, _e = e##L; \
        uint h[5]; \
        h[4] = (H4_L) + rotl30(_e); \
        SHA1_STEP_PLAIN(_e, _a, _b, _c, _d, w76 ^ LANE_MASK_##L(DM76), F1(_a, _b, _c), K3); \
        h[3] = (H3_L) + rotl30(_d); \
        if (!HAS_STAGE_3 || (STAGE_3(h))) { \
            SHA1_STEP_PLAIN(_d, _e, _a, _b, _c, w77 ^ LANE_MASK_##L(DM77), F1(_e, _a, _b), K3); \
            h[2] = (H2_L) + rotl30(_c); \
            if (!HAS_STAGE_2 || (STAGE_2(h))) { \
                SHA1_STEP_PLAIN(_c, _d, _e, _a, _b, w78, F1(_d, _e, _a), K3); \
                h[1] = (H1_L) + _b; \
                if (!HAS_STAGE_1 || (STAGE_1(h))) { \
                    SHA1_STEP_PLAIN(_b, _c, _d, _e, _a, w79 ^ LANE_MASK_##L(DM79), F1(_c, _d, _e), K3); \
                    h[0] = (H0_L) + _a; \
                    if (STAGE_0(h)) RECORD_HIT(CAND_TS); \
                } \
            } \
        } \
    } while (0)
#define FINISH_STAGED_LANE_CN(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS, B_OFF) \
    do { \
        uint _a = a##L, _b = b##L, _c = c##L, _d = d##L, _e = e##L; \
        uint h[5]; \
        h[4] = (H4_L) + rotl30(_e); \
        SHA1_STEP_WK_PLAIN(_e, _a, _b, _c, _d, WK_AT((B_OFF) + 76u), F1(_a, _b, _c)); \
        h[3] = (H3_L) + rotl30(_d); \
        if (!HAS_STAGE_3 || (STAGE_3(h))) { \
            SHA1_STEP_WK_PLAIN(_d, _e, _a, _b, _c, WK_AT((B_OFF) + 77u), F1(_e, _a, _b)); \
            h[2] = (H2_L) + rotl30(_c); \
            if (!HAS_STAGE_2 || (STAGE_2(h))) { \
                SHA1_STEP_WK_PLAIN(_c, _d, _e, _a, _b, WK_AT((B_OFF) + 78u), F1(_d, _e, _a)); \
                h[1] = (H1_L) + _b; \
                if (!HAS_STAGE_1 || (STAGE_1(h))) { \
                    SHA1_STEP_WK_PLAIN(_b, _c, _d, _e, _a, WK_AT((B_OFF) + 79u), F1(_c, _d, _e)); \
                    h[0] = (H0_L) + _a; \
                    if (STAGE_0(h)) RECORD_HIT(CAND_TS); \
                } \
            } \
        } \
    } while (0)
#endif

#if USE_PARAM_STRUCT
struct HashParams {
    uint w[16];
#if CHUNK > 1
    uint wk[(CHUNK - 1) * 80];
#endif
};
#define HD_AT(idx) (hp.w[(idx)])
#define WK_AT(idx) (hp.wk[(idx)])
#else
#define HD_AT(idx) (__ldg(&hashdata[(idx)]))
#define WK_AT(idx) (__ldg(&wk[(idx)]))
#endif

extern "C" __global__ __launch_bounds__(BLOCK_SIZE, 4) void vanity_sha1(
#if USE_PARAM_STRUCT
    const HashParams hp,
#else
    const uint* __restrict__ hashdata,
    const uint* __restrict__ wk,
#endif
    uint* __restrict__ result,
    const uint ts_min,
    const uint ts_max,
    const uint total_threads,
    const uint one
) {
    uint gid = blockIdx.x * blockDim.x + threadIdx.x;
    if (gid >= total_threads) return;
    uint gsize = total_threads;

    uint q_lo = ts_min >> 2;
    uint q_hi = ts_max >> 2;
    uint total_quads = (q_hi - q_lo) + 1u;

    uint my_quads = 0u;
    if (gid < total_quads) {
        my_quads = (total_quads - 1u - gid) / gsize + 1u;
    }

#if FUTURE_MODE
    uint ts = (q_lo + gid) << 2;
#else
    uint ts = (q_hi - gid) << 2;
#endif
    uint step = gsize << 2;

    uint w0_c  = HD_AT(0);
    uint w2_c  = HD_AT(2);
    uint w3_c  = HD_AT(3);
    uint w4_c  = HD_AT(4);
    uint w5_c  = HD_AT(5);
    uint w6_c  = HD_AT(6);
    uint w7_c  = HD_AT(7);
    uint w8_c  = HD_AT(8);
    uint w9_c  = HD_AT(9);
    uint w10_c = HD_AT(10);
    uint w11_c = HD_AT(11);
    uint w12_c = HD_AT(12);
    uint w13_c = HD_AT(13);
    uint w14_c = HD_AT(14);
    uint w15_c = HD_AT(15);

    // Precompute Chunk 0 rounds 0..2, incoming state constants for rounds 3..5, and constant W[16..22].
    uint e0_init = 0xC3D2E1F0u + rotl5(0x67452301u) + F0(0xEFCDAB89u, 0x98BADCFEu, 0x10325476u) + K0 + w0_c;
    uint b0_init = rotl30(0xEFCDAB89u);
    uint c_r1    = 0x10325476u + rotl5(e0_init) + F0(0x67452301u, b0_init, 0x98BADCFEu) + K0;
    uint c1_init = rotl30(0x67452301u);
    uint c_r2    = 0x98BADCFEu + F0(e0_init, c1_init, b0_init) + K0 + w2_c;
    uint c2_init = rotl30(e0_init);
    uint c_r3    = b0_init + K0 + w3_c;
    uint c_r4    = c1_init + K0 + w4_c;
    uint c_r5    = c2_init + K0 + w5_c;

    uint w16_c = rotl1(w13_c ^ w8_c ^ w2_c ^ w0_c);
    uint x17_c = w14_c ^ w9_c ^ w3_c;
    uint w18_c = rotl1(w15_c ^ w10_c ^ w4_c ^ w2_c);
    uint w19_c = rotl1(w16_c ^ w11_c ^ w5_c ^ w3_c);
    uint x20_c = w12_c ^ w6_c ^ w4_c;
    uint w21_c = rotl1(w18_c ^ w13_c ^ w7_c ^ w5_c);
    uint w22_c = rotl1(w19_c ^ w14_c ^ w8_c ^ w6_c);

    for (uint i = 0u; i < my_quads; i++) {
        uint w0  = w16_c;
        uint w1  = rotl1(x17_c ^ ts);
        uint w2  = w18_c;
        uint w3  = w19_c;
        uint w4  = rotl1(w1 ^ x20_c);
        uint w5  = w21_c;
        uint w6  = w22_c;
        uint w7  = w7_c;
        uint w8  = w8_c;
        uint w9  = w9_c;
        uint w10 = w10_c;
        uint w11 = w11_c;
        uint w12 = w12_c;
        uint w13 = w13_c;
        uint w14 = w14_c;
        uint w15 = w15_c;

        // Rounds 1..5 for all 4 lanes (ts ^ 0..3)
        uint d0 = c_r1 + ts;        uint c0 = c_r2 + rotl5(d0);
        uint d1 = c_r1 + (ts ^ 1u); uint c1 = c_r2 + rotl5(d1);
        uint d2 = c_r1 + (ts ^ 2u); uint c2 = c_r2 + rotl5(d2);
        uint d3 = c_r1 + (ts ^ 3u); uint c3 = c_r2 + rotl5(d3);

        uint b0 = c_r3 + F0(d0, c2_init, c1_init) + rotl5(c0); d0 = rotl30(d0);
        uint b1 = c_r3 + F0(d1, c2_init, c1_init) + rotl5(c1); d1 = rotl30(d1);
        uint b2 = c_r3 + F0(d2, c2_init, c1_init) + rotl5(c2); d2 = rotl30(d2);
        uint b3 = c_r3 + F0(d3, c2_init, c1_init) + rotl5(c3); d3 = rotl30(d3);

        uint a0 = c_r4 + F0(c0, d0, c2_init) + rotl5(b0); c0 = rotl30(c0);
        uint a1 = c_r4 + F0(c1, d1, c2_init) + rotl5(b1); c1 = rotl30(c1);
        uint a2 = c_r4 + F0(c2, d2, c2_init) + rotl5(b2); c2 = rotl30(c2);
        uint a3 = c_r4 + F0(c3, d3, c2_init) + rotl5(b3); c3 = rotl30(c3);

        uint e0 = c_r5 + F0(b0, c0, d0) + rotl5(a0); b0 = rotl30(b0);
        uint e1 = c_r5 + F0(b1, c1, d1) + rotl5(a1); b1 = rotl30(b1);
        uint e2 = c_r5 + F0(b2, c2, d2) + rotl5(a2); b2 = rotl30(b2);
        uint e3 = c_r5 + F0(b3, c3, d3) + rotl5(a3); b3 = rotl30(b3);

        // Rounds 6..19 (F0, K0)
        QSTEP_C(e, a, b, c, d, w6_c, F0, K0);
        QSTEP_C(d, e, a, b, c, w7,   F0, K0);
        QSTEP_C(c, d, e, a, b, w8,   F0, K0);
        QSTEP_C(b, c, d, e, a, w9,   F0, K0);
        QCHUNK_R5_C(F0, K0, w10, w11, w12, w13, w14);
        QSTEP_C(a, b, c, d, e, w15,  F0, K0);
        QSTEP_C(e, a, b, c, d, w0,   F0, K0);
        QSTEP_M(d, e, a, b, c, w1, DM17, F0, K0);
        QSTEP_C(c, d, e, a, b, w2,   F0, K0);
        QSTEP_C(b, c, d, e, a, w3,   F0, K0);

        // Rounds 20..39 (F1, K1)
        QSTEP_M(a, b, c, d, e, w4,    DM20, F1, K1);
        QSTEP_C(e, a, b, c, d, w5,          F1, K1);
        QSTEP_C(d, e, a, b, c, w6,          F1, K1);
        QSTEP_M(c, d, e, a, b, EXP7,  DM23, F1, K1);
        QSTEP_C(b, c, d, e, a, EXP8,        F1, K1);

        QSTEP_M(a, b, c, d, e, EXP9,  DM25, F1, K1);
        QSTEP_M(e, a, b, c, d, EXP10, DM26, F1, K1);
        QSTEP_C(d, e, a, b, c, EXP11,       F1, K1);
        QSTEP_C(c, d, e, a, b, EXP12,       F1, K1);
        QSTEP_M(b, c, d, e, a, EXP13, DM29, F1, K1);

        QSTEP_C(a, b, c, d, e, EXP14,       F1, K1);
        QSTEP_M(e, a, b, c, d, EXP15, DM31, F1, K1);
        QSTEP_M(d, e, a, b, c, EXP0,  DM32, F1, K1);
        QSTEP_M(c, d, e, a, b, EXP1,  DM33, F1, K1);
        QSTEP_C(b, c, d, e, a, EXP2,        F1, K1);

        QSTEP_M(a, b, c, d, e, EXP3,  DM35, F1, K1);
        QSTEP_M(e, a, b, c, d, EXP4,  DM36, F1, K1);
        QSTEP_M(d, e, a, b, c, EXP5,  DM37, F1, K1);
        QSTEP_M(c, d, e, a, b, EXP6,  DM38, F1, K1);
        QSTEP_M(b, c, d, e, a, EXP7,  DM39, F1, K1);

        // Rounds 40..59 (F2, K2)
        QSTEP_C(a, b, c, d, e, EXP8,        F2, K2);
        QSTEP_M(e, a, b, c, d, EXP9,  DM41, F2, K2);
        QSTEP_C(d, e, a, b, c, EXP10,       F2, K2);
        QSTEP_M(c, d, e, a, b, EXP11, DM43, F2, K2);
        QSTEP_M(b, c, d, e, a, EXP12, DM44, F2, K2);

        QSTEP_M(a, b, c, d, e, EXP13, DM45, F2, K2);
        QSTEP_C(e, a, b, c, d, EXP14,       F2, K2);
        QSTEP_M(d, e, a, b, c, EXP15, DM47, F2, K2);
        QSTEP_M(c, d, e, a, b, EXP0,  DM48, F2, K2);
        QSTEP_M(b, c, d, e, a, EXP1,  DM49, F2, K2);

        QSTEP_M(a, b, c, d, e, EXP2,  DM50, F2, K2);
        QSTEP_M(e, a, b, c, d, EXP3,  DM51, F2, K2);
        QSTEP_M(d, e, a, b, c, EXP4,  DM52, F2, K2);
        QSTEP_M(c, d, e, a, b, EXP5,  DM53, F2, K2);
        QSTEP_C(b, c, d, e, a, EXP6,        F2, K2);

        QSTEP_M(a, b, c, d, e, EXP7,  DM55, F2, K2);
        QSTEP_M(e, a, b, c, d, EXP8,  DM56, F2, K2);
        QSTEP_M(d, e, a, b, c, EXP9,  DM57, F2, K2);
        QSTEP_M(c, d, e, a, b, EXP10, DM58, F2, K2);
        QSTEP_M(b, c, d, e, a, EXP11, DM59, F2, K2);

        // Rounds 60..75 (F1, K3)
        QSTEP_M(a, b, c, d, e, EXP12, DM60, F1, K3);
        QSTEP_M(e, a, b, c, d, EXP13, DM61, F1, K3);
        QSTEP_M(d, e, a, b, c, EXP14, DM62, F1, K3);
        QSTEP_M(c, d, e, a, b, EXP15, DM63, F1, K3);
        QSTEP_M(b, c, d, e, a, EXP0,  DM64, F1, K3);

        QSTEP_M(a, b, c, d, e, EXP1,  DM65, F1, K3);
        QSTEP_C(e, a, b, c, d, EXP2,        F1, K3);
        QSTEP_M(d, e, a, b, c, EXP3,  DM67, F1, K3);
        QSTEP_M(c, d, e, a, b, EXP4,  DM68, F1, K3);
        QSTEP_M(b, c, d, e, a, EXP5,  DM69, F1, K3);

        QSTEP_C(a, b, c, d, e, EXP6,        F1, K3);
        QSTEP_M(e, a, b, c, d, EXP7,  DM71, F1, K3);
        QSTEP_M(d, e, a, b, c, EXP8,  DM72, F1, K3);
        QSTEP_M(c, d, e, a, b, EXP9,  DM73, F1, K3);
        QSTEP_M(b, c, d, e, a, EXP10, DM74, F1, K3);

        QSTEP_M(a, b, c, d, e, EXP11, DM75, F1, K3);

#if CHUNK == 1
    #if USE_STAGED_FILTER && (USE_EXACT_H4_FAST || HAS_STAGE_4)
        #if USE_EXACT_H4_FAST
        int m0 = (e0 == EXACT_H4_TARGET);
        int m1 = (e1 == EXACT_H4_TARGET);
        int m2 = (e2 == EXACT_H4_TARGET);
        int m3 = (e3 == EXACT_H4_TARGET);
        #else
        uint _h0[5]; _h0[4] = 0xC3D2E1F0u + rotl30(e0); int m0 = (STAGE_4(_h0));
        uint _h1[5]; _h1[4] = 0xC3D2E1F0u + rotl30(e1); int m1 = (STAGE_4(_h1));
        uint _h2[5]; _h2[4] = 0xC3D2E1F0u + rotl30(e2); int m2 = (STAGE_4(_h2));
        uint _h3[5]; _h3[4] = 0xC3D2E1F0u + rotl30(e3); int m3 = (STAGE_4(_h3));
        #endif
        if (m0 | m1 | m2 | m3) {
            int found = 0;
            #if MIN_WORD <= 3
            uint w76 = rotl1(w9  ^ w4 ^ w14 ^ w12);
            #endif
            #if MIN_WORD <= 2
            uint w77 = rotl1(w10 ^ w5 ^ w15 ^ w13);
            #endif
            #if MIN_WORD <= 1
            uint w78 = rotl1(w11 ^ w6 ^ w0  ^ w14);
            #endif
            #if MIN_WORD == 0
            uint w79 = rotl1(w76 ^ w7 ^ w1  ^ w15);
            #endif
            if (m0) FINISH_STAGED_LANE_C1(0, 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u, ts);
            if (m1 && !found) FINISH_STAGED_LANE_C1(1, 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u, ts ^ 1u);
            if (m2 && !found) FINISH_STAGED_LANE_C1(2, 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u, ts ^ 2u);
            if (m3 && !found) FINISH_STAGED_LANE_C1(3, 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u, ts ^ 3u);
            if (found) break;
        }
    #else
        QSTEP_M(e, a, b, c, d, EXP12, DM76, F1, K3);
        #if !USE_STAGED_FILTER || MIN_WORD <= 2
        QSTEP_M(d, e, a, b, c, EXP13, DM77, F1, K3);
        #endif
        #if !USE_STAGED_FILTER || MIN_WORD <= 1
        QSTEP_C(c, d, e, a, b, EXP14,       F1, K3);
        #endif
        #if !USE_STAGED_FILTER || MIN_WORD == 0
        QSTEP_M(b, c, d, e, a, EXP15, DM79, F1, K3);
        #endif

        #if USE_STAGED_FILTER
        #define CHECK_FINAL_C1(L, CAND_TS) \
            do { \
                uint h[5] = { \
                    0x67452301u + a##L, \
                    0xEFCDAB89u + b##L, \
                    0x98BADCFEu + ((MIN_WORD == 0) ? c##L : rotl30(c##L)), \
                    0x10325476u + ((MIN_WORD <= 1) ? d##L : rotl30(d##L)), \
                    0xC3D2E1F0u + ((MIN_WORD <= 2) ? e##L : rotl30(e##L)) \
                }; \
                if (FILTER(h)) RECORD_HIT(CAND_TS); \
            } while (0)
        #else
        #define CHECK_FINAL_C1(L, CAND_TS) \
            do { \
                uint h[5] = { \
                    0x67452301u + a##L, \
                    0xEFCDAB89u + b##L, \
                    0x98BADCFEu + c##L, \
                    0x10325476u + d##L, \
                    0xC3D2E1F0u + e##L \
                }; \
                CHECK_CUSTOM_FILTER(CAND_TS); \
            } while (0)
        #endif

        {
            int found = 0;
            CHECK_FINAL_C1(0, ts);
            if (!found) CHECK_FINAL_C1(1, ts ^ 1u);
            if (!found) CHECK_FINAL_C1(2, ts ^ 2u);
            if (!found) CHECK_FINAL_C1(3, ts ^ 3u);
            if (found) break;
        }
    #endif
#else
        // Finish Chunk 0 rounds 76..79
        QSTEP_M(e, a, b, c, d, EXP12, DM76, F1, K3);
        QSTEP_M(d, e, a, b, c, EXP13, DM77, F1, K3);
        QSTEP_C(c, d, e, a, b, EXP14,       F1, K3);
        QSTEP_M(b, c, d, e, a, EXP15, DM79, F1, K3);

        uint h0_0 = 0x67452301u + a0, h1_0 = 0xEFCDAB89u + b0, h2_0 = 0x98BADCFEu + c0, h3_0 = 0x10325476u + d0, h4_0 = 0xC3D2E1F0u + e0;
        uint h0_1 = 0x67452301u + a1, h1_1 = 0xEFCDAB89u + b1, h2_1 = 0x98BADCFEu + c1, h3_1 = 0x10325476u + d1, h4_1 = 0xC3D2E1F0u + e1;
        uint h0_2 = 0x67452301u + a2, h1_2 = 0xEFCDAB89u + b2, h2_2 = 0x98BADCFEu + c2, h3_2 = 0x10325476u + d2, h4_2 = 0xC3D2E1F0u + e2;
        uint h0_3 = 0x67452301u + a3, h1_3 = 0xEFCDAB89u + b3, h2_3 = 0x98BADCFEu + c3, h3_3 = 0x10325476u + d3, h4_3 = 0xC3D2E1F0u + e3;

        // Intermediate constant chunks (1 .. CHUNK - 2) using CPU-precomputed W[t] + K[t]
        #if CHUNK > 2
        #if CHUNK <= 3
        #pragma unroll
        #endif
        for (uint ch = 0u; ch < (CHUNK - 2u); ch++) {
            uint b_off = ch * 80u;
            a0 = h0_0; b0 = h1_0; c0 = h2_0; d0 = h3_0; e0 = h4_0;
            a1 = h0_1; b1 = h1_1; c1 = h2_1; d1 = h3_1; e1 = h4_1;
            a2 = h0_2; b2 = h1_2; c2 = h2_2; d2 = h3_2; e2 = h4_2;
            a3 = h0_3; b3 = h1_3; c3 = h2_3; d3 = h3_3; e3 = h4_3;

            QCHUNK_R5_WK(F0, b_off + 0u);  QCHUNK_R5_WK(F0, b_off + 5u);
            QCHUNK_R5_WK(F0, b_off + 10u); QCHUNK_R5_WK(F0, b_off + 15u);
            QCHUNK_R5_WK(F1, b_off + 20u); QCHUNK_R5_WK(F1, b_off + 25u);
            QCHUNK_R5_WK(F1, b_off + 30u); QCHUNK_R5_WK(F1, b_off + 35u);
            QCHUNK_R5_WK(F2, b_off + 40u); QCHUNK_R5_WK(F2, b_off + 45u);
            QCHUNK_R5_WK(F2, b_off + 50u); QCHUNK_R5_WK(F2, b_off + 55u);
            QCHUNK_R5_WK(F1, b_off + 60u); QCHUNK_R5_WK(F1, b_off + 65u);
            QCHUNK_R5_WK(F1, b_off + 70u); QCHUNK_R5_WK(F1, b_off + 75u);

            h0_0 += a0; h1_0 += b0; h2_0 += c0; h3_0 += d0; h4_0 += e0;
            h0_1 += a1; h1_1 += b1; h2_1 += c1; h3_1 += d1; h4_1 += e1;
            h0_2 += a2; h1_2 += b2; h2_2 += c2; h3_2 += d2; h4_2 += e2;
            h0_3 += a3; h1_3 += b3; h2_3 += c3; h3_3 += d3; h4_3 += e3;
        }
        #endif

        // Final chunk (CHUNK - 1) using CPU-precomputed W[t] + K[t] with early-exit filter
        {
            const uint b_off = (CHUNK - 2u) * 80u;
            a0 = h0_0; b0 = h1_0; c0 = h2_0; d0 = h3_0; e0 = h4_0;
            a1 = h0_1; b1 = h1_1; c1 = h2_1; d1 = h3_1; e1 = h4_1;
            a2 = h0_2; b2 = h1_2; c2 = h2_2; d2 = h3_2; e2 = h4_2;
            a3 = h0_3; b3 = h1_3; c3 = h2_3; d3 = h3_3; e3 = h4_3;

            QCHUNK_R5_WK(F0, b_off + 0u);  QCHUNK_R5_WK(F0, b_off + 5u);
            QCHUNK_R5_WK(F0, b_off + 10u); QCHUNK_R5_WK(F0, b_off + 15u);
            QCHUNK_R5_WK(F1, b_off + 20u); QCHUNK_R5_WK(F1, b_off + 25u);
            QCHUNK_R5_WK(F1, b_off + 30u); QCHUNK_R5_WK(F1, b_off + 35u);
            QCHUNK_R5_WK(F2, b_off + 40u); QCHUNK_R5_WK(F2, b_off + 45u);
            QCHUNK_R5_WK(F2, b_off + 50u); QCHUNK_R5_WK(F2, b_off + 55u);
            QCHUNK_R5_WK(F1, b_off + 60u); QCHUNK_R5_WK(F1, b_off + 65u);
            QCHUNK_R5_WK(F1, b_off + 70u);

            QSTEP_WK(a, b, c, d, e, WK_AT(b_off + 75u), F1);

    #if USE_STAGED_FILTER && HAS_STAGE_4
            uint _h0[5]; _h0[4] = h4_0 + rotl30(e0); int m0 = (STAGE_4(_h0));
            uint _h1[5]; _h1[4] = h4_1 + rotl30(e1); int m1 = (STAGE_4(_h1));
            uint _h2[5]; _h2[4] = h4_2 + rotl30(e2); int m2 = (STAGE_4(_h2));
            uint _h3[5]; _h3[4] = h4_3 + rotl30(e3); int m3 = (STAGE_4(_h3));
            if (m0 | m1 | m2 | m3) {
                int found = 0;
                if (m0) FINISH_STAGED_LANE_CN(0, h0_0, h1_0, h2_0, h3_0, h4_0, ts, b_off);
                if (m1 && !found) FINISH_STAGED_LANE_CN(1, h0_1, h1_1, h2_1, h3_1, h4_1, ts ^ 1u, b_off);
                if (m2 && !found) FINISH_STAGED_LANE_CN(2, h0_2, h1_2, h2_2, h3_2, h4_2, ts ^ 2u, b_off);
                if (m3 && !found) FINISH_STAGED_LANE_CN(3, h0_3, h1_3, h2_3, h3_3, h4_3, ts ^ 3u, b_off);
                if (found) break;
            }
    #else
            QSTEP_WK(e, a, b, c, d, WK_AT(b_off + 76u), F1);
            #if !USE_STAGED_FILTER || MIN_WORD <= 2
            QSTEP_WK(d, e, a, b, c, WK_AT(b_off + 77u), F1);
            #endif
            #if !USE_STAGED_FILTER || MIN_WORD <= 1
            QSTEP_WK(c, d, e, a, b, WK_AT(b_off + 78u), F1);
            #endif
            #if !USE_STAGED_FILTER || MIN_WORD == 0
            QSTEP_WK(b, c, d, e, a, WK_AT(b_off + 79u), F1);
            #endif

            #if USE_STAGED_FILTER
            #define CHECK_FINAL_CN(L, CAND_TS) \
                do { \
                    uint h[5] = { \
                        h0_##L + a##L, \
                        h1_##L + b##L, \
                        h2_##L + ((MIN_WORD == 0) ? c##L : rotl30(c##L)), \
                        h3_##L + ((MIN_WORD <= 1) ? d##L : rotl30(d##L)), \
                        h4_##L + ((MIN_WORD <= 2) ? e##L : rotl30(e##L)) \
                    }; \
                    if (FILTER(h)) RECORD_HIT(CAND_TS); \
                } while (0)
            #else
            #define CHECK_FINAL_CN(L, CAND_TS) \
                do { \
                    uint h[5] = { \
                        h0_##L + a##L, \
                        h1_##L + b##L, \
                        h2_##L + c##L, \
                        h3_##L + d##L, \
                        h4_##L + e##L \
                    }; \
                    CHECK_CUSTOM_FILTER(CAND_TS); \
                } while (0)
            #endif

            {
                int found = 0;
                CHECK_FINAL_CN(0, ts);
                if (!found) CHECK_FINAL_CN(1, ts ^ 1u);
                if (!found) CHECK_FINAL_CN(2, ts ^ 2u);
                if (!found) CHECK_FINAL_CN(3, ts ^ 3u);
                if (found) break;
            }
    #endif
        }
#endif

#if FUTURE_MODE
        ts += step;
#else
        ts -= step;
#endif
    }
}
