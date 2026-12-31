/* PASCD fixture, public test exponents only. Keep the 4-bit window loop
   native. Both primitives come from the very same loaded blst DLL as MSM.
   All inputs are already in GT (after final exponentiation or subgroup check). */
#include "blst.h"

typedef void (*square_fn)(blst_fp12 *, const blst_fp12 *);
typedef void (*product_fn)(blst_fp12 *, const blst_fp12 *, const blst_fp12 *);

__declspec(dllexport) void gt_window(blst_fp12 *out, const blst_fp12 *x,
                                    const unsigned char be[32], const blst_fp12 *one,
                                    square_fn cyclotomic_square, product_fn multiply)
{
    blst_fp12 window[16];
    window[0] = *one;
    window[1] = *x;
    for (int i = 2; i < 16; i += 2) {
        cyclotomic_square(&window[i], &window[i / 2]);
        multiply(&window[i + 1], &window[i], x);
    }
    *out = window[be[0] >> 4];
    for (int i = 1; i < 64; ++i) {
        int digit = (be[i / 2] >> ((1 - (i & 1)) * 4)) & 15;
        for (int j = 0; j < 4; ++j)
            cyclotomic_square(out, out);
        if (digit) multiply(out, out, &window[digit]);
    }
}
