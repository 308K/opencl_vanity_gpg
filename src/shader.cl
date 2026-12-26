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
#endif

#define F0(b, c, d) bitselect((d), (c), (b))
#define F1(b, c, d) ((b) ^ (c) ^ (d))
#define F2(b, c, d) (((b) & (c)) | (((b) | (c)) & (d)))

#define K0 0x5A827999u
#define K1 0x6ED9EBA1u
#define K2 0x8F1BBCDCu
#define K3 0xCA62C1D6u

// Critical-path-optimized SHA-1 step: rotate(a, 5) arrives last from the previous round.
#define SHA1_STEP(a, b, c, d, e, w_val, f_expr, k_val) \
    do { \
        (e) += (w_val) + (k_val); \
        (e) += (f_expr) + rotate((a), 5u); \
        (b) = rotate((b), 30u); \
    } while (0)

// GF(2) linear differential masks Delta[t](1) for SHA-1 message schedule when only w1 varies.
// For a 4-aligned timestamp quad {ts, ts^1, ts^2, ts^3}:
//   W_lane1[t] = W_lane0[t] ^ DM_t
//   W_lane2[t] = W_lane0[t] ^ M2(DM_t)
//   W_lane3[t] = W_lane0[t] ^ M3(DM_t)
// Rounds without a DM_t constant have Delta[t] == 0 (identical across all 4 lanes).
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
        uint _w = (w_val); \
        SHA1_STEP(a##0, b##0, c##0, d##0, e##0, _w, F(b##0, c##0, d##0), K); \
        SHA1_STEP(a##1, b##1, c##1, d##1, e##1, _w, F(b##1, c##1, d##1), K); \
        SHA1_STEP(a##2, b##2, c##2, d##2, e##2, _w, F(b##2, c##2, d##2), K); \
        SHA1_STEP(a##3, b##3, c##3, d##3, e##3, _w, F(b##3, c##3, d##3), K); \
    } while (0)

// 4-lane step where lanes 1..3 differ from lane 0 by compile-time GF(2) mask m1.
#define QSTEP_M(a, b, c, d, e, w_val, m1, F, K) \
    do { \
        uint _w = (w_val); \
        SHA1_STEP(a##0, b##0, c##0, d##0, e##0, _w,          F(b##0, c##0, d##0), K); \
        SHA1_STEP(a##1, b##1, c##1, d##1, e##1, _w ^ (m1),   F(b##1, c##1, d##1), K); \
        SHA1_STEP(a##2, b##2, c##2, d##2, e##2, _w ^ M2(m1), F(b##2, c##2, d##2), K); \
        SHA1_STEP(a##3, b##3, c##3, d##3, e##3, _w ^ M3(m1), F(b##3, c##3, d##3), K); \
    } while (0)

#define EXP0  (w0  = rotate(w13 ^ w8  ^ w2  ^ w0,  1u))
#define EXP1  (w1  = rotate(w14 ^ w9  ^ w3  ^ w1,  1u))
#define EXP2  (w2  = rotate(w15 ^ w10 ^ w4  ^ w2,  1u))
#define EXP3  (w3  = rotate(w0  ^ w11 ^ w5  ^ w3,  1u))
#define EXP4  (w4  = rotate(w1  ^ w12 ^ w6  ^ w4,  1u))
#define EXP5  (w5  = rotate(w2  ^ w13 ^ w7  ^ w5,  1u))
#define EXP6  (w6  = rotate(w3  ^ w14 ^ w8  ^ w6,  1u))
#define EXP7  (w7  = rotate(w4  ^ w15 ^ w9  ^ w7,  1u))
#define EXP8  (w8  = rotate(w5  ^ w0  ^ w10 ^ w8,  1u))
#define EXP9  (w9  = rotate(w6  ^ w1  ^ w11 ^ w9,  1u))
#define EXP10 (w10 = rotate(w7  ^ w2  ^ w12 ^ w10, 1u))
#define EXP11 (w11 = rotate(w8  ^ w3  ^ w13 ^ w11, 1u))
#define EXP12 (w12 = rotate(w9  ^ w4  ^ w14 ^ w12, 1u))
#define EXP13 (w13 = rotate(w10 ^ w5  ^ w15 ^ w13, 1u))
#define EXP14 (w14 = rotate(w11 ^ w6  ^ w0  ^ w14, 1u))
#define EXP15 (w15 = rotate(w12 ^ w7  ^ w1  ^ w15, 1u))

#define QCHUNK_R5_C(F, K, X0, X1, X2, X3, X4) \
    QSTEP_C(a, b, c, d, e, X0, F, K); \
    QSTEP_C(e, a, b, c, d, X1, F, K); \
    QSTEP_C(d, e, a, b, c, X2, F, K); \
    QSTEP_C(c, d, e, a, b, X3, F, K); \
    QSTEP_C(b, c, d, e, a, X4, F, K)

// Lane mask selector for rounds 76..79 in Chunk 0 (l is a literal 0..3).
#define LANE_MASK_0(m1) (0u)
#define LANE_MASK_1(m1) (m1)
#define LANE_MASK_2(m1) M2(m1)
#define LANE_MASK_3(m1) M3(m1)

// Compile-time pruned stage tails so unused h0..h2 and w77..w79 are never kept live in registers.
#define RECORD_HIT(cand_ts) \
    do { \
        uint _ts = (cand_ts); \
        if (_ts >= ts_min && _ts <= ts_max) { \
            if (atomic_cmpxchg(&result[0], 0u, 1u) == 0u) { \
                result[1] = _ts; \
            } \
            found = 1; \
        } \
    } while (0)

// Capture the lane expression before shadowing the quad's base timestamp.
// Custom filters see the timestamp of h, and never run on padded lanes.
#define CHECK_CUSTOM_FILTER(CAND_TS) \
    do { \
        const uint lane_ts = (CAND_TS); \
        const uint ts = lane_ts; \
        if (ts >= ts_min && ts <= ts_max && FILTER(h)) RECORD_HIT(ts); \
    } while (0)

#if MIN_WORD == 4
#define FINISH_STAGED_LANE_C1(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS) \
    do { RECORD_HIT(CAND_TS); } while (0)
#define FINISH_STAGED_LANE_CN(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS) \
    do { RECORD_HIT(CAND_TS); } while (0)
#elif MIN_WORD == 3
#define FINISH_STAGED_LANE_C1(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS) \
    do { \
        uint _a = a##L, _b = b##L, _c = c##L, _d = d##L, _e = e##L; \
        uint h[5]; \
        h[4] = (H4_L) + rotate(_e, 30u); \
        SHA1_STEP(_e, _a, _b, _c, _d, w76 ^ LANE_MASK_##L(DM76), F1(_a, _b, _c), K3); \
        h[3] = (H3_L) + rotate(_d, 30u); \
        if (STAGE_3(h)) RECORD_HIT(CAND_TS); \
    } while (0)
#define FINISH_STAGED_LANE_CN(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS) \
    do { \
        uint _a = a##L, _b = b##L, _c = c##L, _d = d##L, _e = e##L; \
        uint h[5]; \
        h[4] = (H4_L) + rotate(_e, 30u); \
        SHA1_STEP(_e, _a, _b, _c, _d, w76, F1(_a, _b, _c), K3); \
        h[3] = (H3_L) + rotate(_d, 30u); \
        if (STAGE_3(h)) RECORD_HIT(CAND_TS); \
    } while (0)
#elif MIN_WORD == 2
#define FINISH_STAGED_LANE_C1(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS) \
    do { \
        uint _a = a##L, _b = b##L, _c = c##L, _d = d##L, _e = e##L; \
        uint h[5]; \
        h[4] = (H4_L) + rotate(_e, 30u); \
        SHA1_STEP(_e, _a, _b, _c, _d, w76 ^ LANE_MASK_##L(DM76), F1(_a, _b, _c), K3); \
        h[3] = (H3_L) + rotate(_d, 30u); \
        if (!HAS_STAGE_3 || STAGE_3(h)) { \
            SHA1_STEP(_d, _e, _a, _b, _c, w77 ^ LANE_MASK_##L(DM77), F1(_e, _a, _b), K3); \
            h[2] = (H2_L) + rotate(_c, 30u); \
            if (STAGE_2(h)) RECORD_HIT(CAND_TS); \
        } \
    } while (0)
#define FINISH_STAGED_LANE_CN(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS) \
    do { \
        uint _a = a##L, _b = b##L, _c = c##L, _d = d##L, _e = e##L; \
        uint h[5]; \
        h[4] = (H4_L) + rotate(_e, 30u); \
        SHA1_STEP(_e, _a, _b, _c, _d, w76, F1(_a, _b, _c), K3); \
        h[3] = (H3_L) + rotate(_d, 30u); \
        if (!HAS_STAGE_3 || STAGE_3(h)) { \
            SHA1_STEP(_d, _e, _a, _b, _c, w77, F1(_e, _a, _b), K3); \
            h[2] = (H2_L) + rotate(_c, 30u); \
            if (STAGE_2(h)) RECORD_HIT(CAND_TS); \
        } \
    } while (0)
#elif MIN_WORD == 1
#define FINISH_STAGED_LANE_C1(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS) \
    do { \
        uint _a = a##L, _b = b##L, _c = c##L, _d = d##L, _e = e##L; \
        uint h[5]; \
        h[4] = (H4_L) + rotate(_e, 30u); \
        SHA1_STEP(_e, _a, _b, _c, _d, w76 ^ LANE_MASK_##L(DM76), F1(_a, _b, _c), K3); \
        h[3] = (H3_L) + rotate(_d, 30u); \
        if (!HAS_STAGE_3 || STAGE_3(h)) { \
            SHA1_STEP(_d, _e, _a, _b, _c, w77 ^ LANE_MASK_##L(DM77), F1(_e, _a, _b), K3); \
            h[2] = (H2_L) + rotate(_c, 30u); \
            if (!HAS_STAGE_2 || STAGE_2(h)) { \
                SHA1_STEP(_c, _d, _e, _a, _b, w78, F1(_d, _e, _a), K3); \
                h[1] = (H1_L) + _b; \
                if (STAGE_1(h)) RECORD_HIT(CAND_TS); \
            } \
        } \
    } while (0)
#define FINISH_STAGED_LANE_CN(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS) \
    do { \
        uint _a = a##L, _b = b##L, _c = c##L, _d = d##L, _e = e##L; \
        uint h[5]; \
        h[4] = (H4_L) + rotate(_e, 30u); \
        SHA1_STEP(_e, _a, _b, _c, _d, w76, F1(_a, _b, _c), K3); \
        h[3] = (H3_L) + rotate(_d, 30u); \
        if (!HAS_STAGE_3 || STAGE_3(h)) { \
            SHA1_STEP(_d, _e, _a, _b, _c, w77, F1(_e, _a, _b), K3); \
            h[2] = (H2_L) + rotate(_c, 30u); \
            if (!HAS_STAGE_2 || STAGE_2(h)) { \
                SHA1_STEP(_c, _d, _e, _a, _b, w78, F1(_d, _e, _a), K3); \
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
        h[4] = (H4_L) + rotate(_e, 30u); \
        SHA1_STEP(_e, _a, _b, _c, _d, w76 ^ LANE_MASK_##L(DM76), F1(_a, _b, _c), K3); \
        h[3] = (H3_L) + rotate(_d, 30u); \
        if (!HAS_STAGE_3 || STAGE_3(h)) { \
            SHA1_STEP(_d, _e, _a, _b, _c, w77 ^ LANE_MASK_##L(DM77), F1(_e, _a, _b), K3); \
            h[2] = (H2_L) + rotate(_c, 30u); \
            if (!HAS_STAGE_2 || STAGE_2(h)) { \
                SHA1_STEP(_c, _d, _e, _a, _b, w78, F1(_d, _e, _a), K3); \
                h[1] = (H1_L) + _b; \
                if (!HAS_STAGE_1 || STAGE_1(h)) { \
                    SHA1_STEP(_b, _c, _d, _e, _a, w79 ^ LANE_MASK_##L(DM79), F1(_c, _d, _e), K3); \
                    h[0] = (H0_L) + _a; \
                    if (STAGE_0(h)) RECORD_HIT(CAND_TS); \
                } \
            } \
        } \
    } while (0)
#define FINISH_STAGED_LANE_CN(L, H0_L, H1_L, H2_L, H3_L, H4_L, CAND_TS) \
    do { \
        uint _a = a##L, _b = b##L, _c = c##L, _d = d##L, _e = e##L; \
        uint h[5]; \
        h[4] = (H4_L) + rotate(_e, 30u); \
        SHA1_STEP(_e, _a, _b, _c, _d, w76, F1(_a, _b, _c), K3); \
        h[3] = (H3_L) + rotate(_d, 30u); \
        if (!HAS_STAGE_3 || STAGE_3(h)) { \
            SHA1_STEP(_d, _e, _a, _b, _c, w77, F1(_e, _a, _b), K3); \
            h[2] = (H2_L) + rotate(_c, 30u); \
            if (!HAS_STAGE_2 || STAGE_2(h)) { \
                SHA1_STEP(_c, _d, _e, _a, _b, w78, F1(_d, _e, _a), K3); \
                h[1] = (H1_L) + _b; \
                if (!HAS_STAGE_1 || STAGE_1(h)) { \
                    SHA1_STEP(_b, _c, _d, _e, _a, w79, F1(_c, _d, _e), K3); \
                    h[0] = (H0_L) + _a; \
                    if (STAGE_0(h)) RECORD_HIT(CAND_TS); \
                } \
            } \
        } \
    } while (0)
#endif

__kernel void vanity_sha1(
    __constant uint *hashdata,
    __global uint *result,
    const uint ts_min,
    const uint ts_max
) {
    uint gid = get_global_id(0);
    uint gsize = get_global_size(0);

    uint q_lo = ts_min >> 2;
    uint q_hi = ts_max >> 2;
    uint total_quads = (q_hi - q_lo) + 1u;

    uint my_quads = 0;
    if (gid < total_quads) {
        my_quads = (total_quads - 1u - gid) / gsize + 1u;
    }

#if FUTURE_MODE
    uint ts = (q_lo + gid) << 2;
#else
    uint ts = (q_hi - gid) << 2;
#endif
    uint step = gsize << 2;

    uint w0_c  = hashdata[0];
    uint w2_c  = hashdata[2];
    uint w3_c  = hashdata[3];
    uint w4_c  = hashdata[4];
    uint w5_c  = hashdata[5];
    uint w6_c  = hashdata[6];
    uint w7_c  = hashdata[7];
    uint w8_c  = hashdata[8];
    uint w9_c  = hashdata[9];
    uint w10_c = hashdata[10];
    uint w11_c = hashdata[11];
    uint w12_c = hashdata[12];
    uint w13_c = hashdata[13];
    uint w14_c = hashdata[14];
    uint w15_c = hashdata[15];

    // Precompute Chunk 0 rounds 0..2, incoming state constants for rounds 3..5, and constant W[16..22].
    uint e0_init = 0xC3D2E1F0u + rotate(0x67452301u, 5u) + F0(0xEFCDAB89u, 0x98BADCFEu, 0x10325476u) + K0 + w0_c;
    uint b0_init = rotate(0xEFCDAB89u, 30u);
    uint c_r1    = 0x10325476u + rotate(e0_init, 5u) + F0(0x67452301u, b0_init, 0x98BADCFEu) + K0;
    uint c1_init = rotate(0x67452301u, 30u);
    uint c_r2    = 0x98BADCFEu + F0(e0_init, c1_init, b0_init) + K0 + w2_c;
    uint c2_init = rotate(e0_init, 30u);
    uint c_r3    = b0_init + K0 + w3_c;
    uint c_r4    = c1_init + K0 + w4_c;
    uint c_r5    = c2_init + K0 + w5_c;

    uint w16_c = rotate(w13_c ^ w8_c ^ w2_c ^ w0_c, 1u);
    uint x17_c = w14_c ^ w9_c ^ w3_c;
    uint w18_c = rotate(w15_c ^ w10_c ^ w4_c ^ w2_c, 1u);
    uint w19_c = rotate(w16_c ^ w11_c ^ w5_c ^ w3_c, 1u);
    uint x20_c = w12_c ^ w6_c ^ w4_c;
    uint w21_c = rotate(w18_c ^ w13_c ^ w7_c ^ w5_c, 1u);
    uint w22_c = rotate(w19_c ^ w14_c ^ w8_c ^ w6_c, 1u);

    for (uint i = 0; i < my_quads; i++) {
        // Initialize lane 0's message window W[16..22] and W[7..15]
        uint w0  = w16_c;
        uint w1  = rotate(x17_c ^ ts, 1u);
        uint w2  = w18_c;
        uint w3  = w19_c;
        uint w4  = rotate(w1 ^ x20_c, 1u);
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
        uint d0 = c_r1 + ts;        uint c0 = c_r2 + rotate(d0, 5u);
        uint d1 = c_r1 + (ts ^ 1u); uint c1 = c_r2 + rotate(d1, 5u);
        uint d2 = c_r1 + (ts ^ 2u); uint c2 = c_r2 + rotate(d2, 5u);
        uint d3 = c_r1 + (ts ^ 3u); uint c3 = c_r2 + rotate(d3, 5u);

        uint b0 = c_r3 + F0(d0, c2_init, c1_init) + rotate(c0, 5u); d0 = rotate(d0, 30u);
        uint b1 = c_r3 + F0(d1, c2_init, c1_init) + rotate(c1, 5u); d1 = rotate(d1, 30u);
        uint b2 = c_r3 + F0(d2, c2_init, c1_init) + rotate(c2, 5u); d2 = rotate(d2, 30u);
        uint b3 = c_r3 + F0(d3, c2_init, c1_init) + rotate(c3, 5u); d3 = rotate(d3, 30u);

        uint a0 = c_r4 + F0(c0, d0, c2_init) + rotate(b0, 5u); c0 = rotate(c0, 30u);
        uint a1 = c_r4 + F0(c1, d1, c2_init) + rotate(b1, 5u); c1 = rotate(c1, 30u);
        uint a2 = c_r4 + F0(c2, d2, c2_init) + rotate(b2, 5u); c2 = rotate(c2, 30u);
        uint a3 = c_r4 + F0(c3, d3, c2_init) + rotate(b3, 5u); c3 = rotate(c3, 30u);

        uint e0 = c_r5 + F0(b0, c0, d0) + rotate(a0, 5u); b0 = rotate(b0, 30u);
        uint e1 = c_r5 + F0(b1, c1, d1) + rotate(a1, 5u); b1 = rotate(b1, 30u);
        uint e2 = c_r5 + F0(b2, c2, d2) + rotate(a2, 5u); b2 = rotate(b2, 30u);
        uint e3 = c_r5 + F0(b3, c3, d3) + rotate(a3, 5u); b3 = rotate(b3, 30u);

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
        uint _h0[5]; _h0[4] = 0xC3D2E1F0u + rotate(e0, 30u); int m0 = STAGE_4(_h0);
        uint _h1[5]; _h1[4] = 0xC3D2E1F0u + rotate(e1, 30u); int m1 = STAGE_4(_h1);
        uint _h2[5]; _h2[4] = 0xC3D2E1F0u + rotate(e2, 30u); int m2 = STAGE_4(_h2);
        uint _h3[5]; _h3[4] = 0xC3D2E1F0u + rotate(e3, 30u); int m3 = STAGE_4(_h3);
        #endif
        if (m0 | m1 | m2 | m3) {
            int found = 0;
            #if MIN_WORD <= 3
            uint w76 = rotate(w9  ^ w4 ^ w14 ^ w12, 1u);
            #endif
            #if MIN_WORD <= 2
            uint w77 = rotate(w10 ^ w5 ^ w15 ^ w13, 1u);
            #endif
            #if MIN_WORD <= 1
            uint w78 = rotate(w11 ^ w6 ^ w0  ^ w14, 1u);
            #endif
            #if MIN_WORD == 0
            uint w79 = rotate(w76 ^ w7 ^ w1  ^ w15, 1u);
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
        // MIN_WORD <= 3 and HAS_STAGE_4 == 0: check full filter on all 4 lanes
        #define CHECK_FINAL_C1(L, CAND_TS) \
            do { \
                uint h[5] = { \
                    0x67452301u + a##L, \
                    0xEFCDAB89u + b##L, \
                    0x98BADCFEu + ((MIN_WORD == 0) ? c##L : rotate(c##L, 30u)), \
                    0x10325476u + ((MIN_WORD <= 1) ? d##L : rotate(d##L, 30u)), \
                    0xC3D2E1F0u + ((MIN_WORD <= 2) ? e##L : rotate(e##L, 30u)) \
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

        // Intermediate constant chunks (1 .. CHUNK - 2): all 4 lanes share one message schedule
        #if CHUNK > 2
        #if CHUNK <= 3
        #pragma unroll
        #endif
        for (uint chunk = 1; chunk < CHUNK - 1; chunk++) {
            uint base = chunk * 16;
            w0  = hashdata[base + 0];  w1  = hashdata[base + 1];  w2  = hashdata[base + 2];  w3  = hashdata[base + 3];
            w4  = hashdata[base + 4];  w5  = hashdata[base + 5];  w6  = hashdata[base + 6];  w7  = hashdata[base + 7];
            w8  = hashdata[base + 8];  w9  = hashdata[base + 9];  w10 = hashdata[base + 10]; w11 = hashdata[base + 11];
            w12 = hashdata[base + 12]; w13 = hashdata[base + 13]; w14 = hashdata[base + 14]; w15 = hashdata[base + 15];

            a0 = h0_0; b0 = h1_0; c0 = h2_0; d0 = h3_0; e0 = h4_0;
            a1 = h0_1; b1 = h1_1; c1 = h2_1; d1 = h3_1; e1 = h4_1;
            a2 = h0_2; b2 = h1_2; c2 = h2_2; d2 = h3_2; e2 = h4_2;
            a3 = h0_3; b3 = h1_3; c3 = h2_3; d3 = h3_3; e3 = h4_3;

            QCHUNK_R5_C(F0, K0, w0,    w1,    w2,    w3,    w4);
            QCHUNK_R5_C(F0, K0, w5,    w6,    w7,    w8,    w9);
            QCHUNK_R5_C(F0, K0, w10,   w11,   w12,   w13,   w14);
            QCHUNK_R5_C(F0, K0, w15,   EXP0,  EXP1,  EXP2,  EXP3);
            QCHUNK_R5_C(F1, K1, EXP4,  EXP5,  EXP6,  EXP7,  EXP8);
            QCHUNK_R5_C(F1, K1, EXP9,  EXP10, EXP11, EXP12, EXP13);
            QCHUNK_R5_C(F1, K1, EXP14, EXP15, EXP0,  EXP1,  EXP2);
            QCHUNK_R5_C(F1, K1, EXP3,  EXP4,  EXP5,  EXP6,  EXP7);
            QCHUNK_R5_C(F2, K2, EXP8,  EXP9,  EXP10, EXP11, EXP12);
            QCHUNK_R5_C(F2, K2, EXP13, EXP14, EXP15, EXP0,  EXP1);
            QCHUNK_R5_C(F2, K2, EXP2,  EXP3,  EXP4,  EXP5,  EXP6);
            QCHUNK_R5_C(F2, K2, EXP7,  EXP8,  EXP9,  EXP10, EXP11);
            QCHUNK_R5_C(F1, K3, EXP12, EXP13, EXP14, EXP15, EXP0);
            QCHUNK_R5_C(F1, K3, EXP1,  EXP2,  EXP3,  EXP4,  EXP5);
            QCHUNK_R5_C(F1, K3, EXP6,  EXP7,  EXP8,  EXP9,  EXP10);
            QCHUNK_R5_C(F1, K3, EXP11, EXP12, EXP13, EXP14, EXP15);

            h0_0 += a0; h1_0 += b0; h2_0 += c0; h3_0 += d0; h4_0 += e0;
            h0_1 += a1; h1_1 += b1; h2_1 += c1; h3_1 += d1; h4_1 += e1;
            h0_2 += a2; h1_2 += b2; h2_2 += c2; h3_2 += d2; h4_2 += e2;
            h0_3 += a3; h1_3 += b3; h2_3 += c3; h3_3 += d3; h4_3 += e3;
        }
        #endif

        // Final chunk (CHUNK - 1) with early-exit filter
        {
            uint base = (CHUNK - 1) * 16;
            w0  = hashdata[base + 0];  w1  = hashdata[base + 1];  w2  = hashdata[base + 2];  w3  = hashdata[base + 3];
            w4  = hashdata[base + 4];  w5  = hashdata[base + 5];  w6  = hashdata[base + 6];  w7  = hashdata[base + 7];
            w8  = hashdata[base + 8];  w9  = hashdata[base + 9];  w10 = hashdata[base + 10]; w11 = hashdata[base + 11];
            w12 = hashdata[base + 12]; w13 = hashdata[base + 13]; w14 = hashdata[base + 14]; w15 = hashdata[base + 15];

            a0 = h0_0; b0 = h1_0; c0 = h2_0; d0 = h3_0; e0 = h4_0;
            a1 = h0_1; b1 = h1_1; c1 = h2_1; d1 = h3_1; e1 = h4_1;
            a2 = h0_2; b2 = h1_2; c2 = h2_2; d2 = h3_2; e2 = h4_2;
            a3 = h0_3; b3 = h1_3; c3 = h2_3; d3 = h3_3; e3 = h4_3;

            QCHUNK_R5_C(F0, K0, w0,    w1,    w2,    w3,    w4);
            QCHUNK_R5_C(F0, K0, w5,    w6,    w7,    w8,    w9);
            QCHUNK_R5_C(F0, K0, w10,   w11,   w12,   w13,   w14);
            QCHUNK_R5_C(F0, K0, w15,   EXP0,  EXP1,  EXP2,  EXP3);
            QCHUNK_R5_C(F1, K1, EXP4,  EXP5,  EXP6,  EXP7,  EXP8);
            QCHUNK_R5_C(F1, K1, EXP9,  EXP10, EXP11, EXP12, EXP13);
            QCHUNK_R5_C(F1, K1, EXP14, EXP15, EXP0,  EXP1,  EXP2);
            QCHUNK_R5_C(F1, K1, EXP3,  EXP4,  EXP5,  EXP6,  EXP7);
            QCHUNK_R5_C(F2, K2, EXP8,  EXP9,  EXP10, EXP11, EXP12);
            QCHUNK_R5_C(F2, K2, EXP13, EXP14, EXP15, EXP0,  EXP1);
            QCHUNK_R5_C(F2, K2, EXP2,  EXP3,  EXP4,  EXP5,  EXP6);
            QCHUNK_R5_C(F2, K2, EXP7,  EXP8,  EXP9,  EXP10, EXP11);
            QCHUNK_R5_C(F1, K3, EXP12, EXP13, EXP14, EXP15, EXP0);
            QCHUNK_R5_C(F1, K3, EXP1,  EXP2,  EXP3,  EXP4,  EXP5);
            QCHUNK_R5_C(F1, K3, EXP6,  EXP7,  EXP8,  EXP9,  EXP10);

            QSTEP_C(a, b, c, d, e, EXP11, F1, K3);

    #if USE_STAGED_FILTER && HAS_STAGE_4
            uint _h0[5]; _h0[4] = h4_0 + rotate(e0, 30u); int m0 = STAGE_4(_h0);
            uint _h1[5]; _h1[4] = h4_1 + rotate(e1, 30u); int m1 = STAGE_4(_h1);
            uint _h2[5]; _h2[4] = h4_2 + rotate(e2, 30u); int m2 = STAGE_4(_h2);
            uint _h3[5]; _h3[4] = h4_3 + rotate(e3, 30u); int m3 = STAGE_4(_h3);
            if (m0 | m1 | m2 | m3) {
                int found = 0;
                #if MIN_WORD <= 3
                uint w76 = rotate(w9  ^ w4 ^ w14 ^ w12, 1u);
                #endif
                #if MIN_WORD <= 2
                uint w77 = rotate(w10 ^ w5 ^ w15 ^ w13, 1u);
                #endif
                #if MIN_WORD <= 1
                uint w78 = rotate(w11 ^ w6 ^ w0  ^ w14, 1u);
                #endif
                #if MIN_WORD == 0
                uint w79 = rotate(w76 ^ w7 ^ w1  ^ w15, 1u);
                #endif
                if (m0) FINISH_STAGED_LANE_CN(0, h0_0, h1_0, h2_0, h3_0, h4_0, ts);
                if (m1 && !found) FINISH_STAGED_LANE_CN(1, h0_1, h1_1, h2_1, h3_1, h4_1, ts ^ 1u);
                if (m2 && !found) FINISH_STAGED_LANE_CN(2, h0_2, h1_2, h2_2, h3_2, h4_2, ts ^ 2u);
                if (m3 && !found) FINISH_STAGED_LANE_CN(3, h0_3, h1_3, h2_3, h3_3, h4_3, ts ^ 3u);
                if (found) break;
            }
    #else
            QSTEP_C(e, a, b, c, d, EXP12, F1, K3);
            #if !USE_STAGED_FILTER || MIN_WORD <= 2
            QSTEP_C(d, e, a, b, c, EXP13, F1, K3);
            #endif
            #if !USE_STAGED_FILTER || MIN_WORD <= 1
            QSTEP_C(c, d, e, a, b, EXP14, F1, K3);
            #endif
            #if !USE_STAGED_FILTER || MIN_WORD == 0
            QSTEP_C(b, c, d, e, a, EXP15, F1, K3);
            #endif

            #if USE_STAGED_FILTER
            #define CHECK_FINAL_CN(L, CAND_TS) \
                do { \
                    uint h[5] = { \
                        h0_##L + a##L, \
                        h1_##L + b##L, \
                        h2_##L + ((MIN_WORD == 0) ? c##L : rotate(c##L, 30u)), \
                        h3_##L + ((MIN_WORD <= 1) ? d##L : rotate(d##L, 30u)), \
                        h4_##L + ((MIN_WORD <= 2) ? e##L : rotate(e##L, 30u)) \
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
