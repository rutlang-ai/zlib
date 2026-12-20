/* inffast.c -- fast decoding
 * Copyright (C) 1995-2026 Mark Adler
 * For conditions of distribution and use, see copyright notice in zlib.h
 */

#include "zutil.h"
#include "inftrees.h"
#include "inflate.h"
#include "inffast.h"
#include "safecpp_zlib.h"

#ifdef ASMINF
#  pragma message("Assembler code may have bugs -- use at your own risk")
#else

/*
   Decode literal, length, and distance codes and write out the resulting
   literal and match bytes until either not enough input or output is
   available, an end-of-block is encountered, or a data error is encountered.
   When large enough input and output buffers are supplied to inflate(), for
   example, a 16K input buffer and a 64K output buffer, more than 95% of the
   inflate execution time is spent in this routine.

   Entry assumptions:

        state->mode == LEN
        strm->avail_in >= 6
        strm->avail_out >= 258
        start >= strm->avail_out
        state->bits < 8

   On return, state->mode is one of:

        LEN -- ran out of enough output space or enough available input
        TYPE -- reached end of block code, inflate() to interpret next block
        BAD -- error in block data

   Notes:

    - The maximum input bits used by a length/distance pair is 15 bits for the
      length code, 5 bits for the length extra, 15 bits for the distance code,
      and 13 bits for the distance extra.  This totals 48 bits, or six bytes.
      Therefore if strm->avail_in >= 6, then there is enough input to avoid
      checking for available input while decoding.

    - The maximum bytes that a single length/distance pair can output is 258
      bytes, which is the maximum length that can be coded.  inflate_fast()
      requires strm->avail_out >= 258 for each loop to avoid checking for
      output space.
 */
void ZLIB_INTERNAL inflate_fast(z_streamp strm, unsigned start) {
    struct inflate_state FAR *state;
    z_const unsigned char FAR *in;      /* local strm->next_in */
    z_const unsigned char FAR *last;    /* have enough input while in < last */
    unsigned char FAR *out;     /* local strm->next_out */
    unsigned char FAR *beg;     /* inflate()'s initial strm->next_out */
    unsigned char FAR *end;     /* while out < end, enough space available */
#ifdef INFLATE_STRICT
    unsigned dmax;              /* maximum distance from zlib header */
#endif
    unsigned wsize;             /* window size or zero if not using window */
    unsigned whave;             /* valid bytes in the window */
    unsigned wnext;             /* window write index */
    unsigned char FAR *window;  /* allocated sliding window, if wsize != 0 */
    unsigned long hold;         /* local strm->hold */
    unsigned bits;              /* local strm->bits */
    code const FAR *lcode;      /* local strm->lencode */
    code const FAR *dcode;      /* local strm->distcode */
    unsigned lmask;             /* mask for first level of length codes */
    unsigned dmask;             /* mask for first level of distance codes */
    code const *here;           /* retrieved table entry */
    unsigned op;                /* code bits, operation, extra bits, or */
                                /*  window position, window bytes to copy */
    unsigned len;               /* match length, unused bytes */
    unsigned dist;              /* match distance */
    unsigned char FAR *from;    /* where to copy match from */

    /* copy state to local variables */
    state = (struct inflate_state FAR *)strm->state;
#if defined(__cplusplus) && defined(ZLIB_USE_SAFECPP)
    if (strm->avail_in < 6u || strm->avail_out < 258u || start < strm->avail_out ||
        state->bits > 32u || state->lenbits > 15u || state->distbits > 15u) {
        SAFECPP_TRAP("inflate_fast entry precondition violated");
    }
    const size_t in_cap = static_cast<size_t>(strm->avail_in);
    const size_t in_limit = in_cap - 5u;
    const size_t out_cap = static_cast<size_t>(start);
    const size_t out_limit = out_cap - 257u;
    size_t in_pos = 0;
    size_t out_pos = static_cast<size_t>(start - strm->avail_out);
    zlib_safe::SafeSpan<const unsigned char> in_span(strm->next_in, in_cap);
    unsigned char FAR *out_base = strm->next_out - out_pos;
    zlib_safe::SafeSpan<unsigned char> out_span(out_base, out_cap);
#ifdef INFLATE_STRICT
    dmax = state->dmax;
#endif
    wsize = state->wsize;
    whave = state->whave;
    wnext = state->wnext;
    window = state->window;
    zlib_safe::SafeSpan<const unsigned char> win_span(window, static_cast<size_t>(wsize));
    hold = state->hold;
    bits = state->bits;
    lcode = state->lencode;
    dcode = state->distcode;
    lmask = (1U << state->lenbits) - 1U;
    dmask = (1U << state->distbits) - 1U;

    auto read_in = [&]() noexcept -> unsigned char {
        return in_span.data()[in_pos++];
    };
    auto read_in2 = [&]() noexcept -> unsigned long {
        uint16_t val = 0;
        __builtin_memcpy(&val, in_span.data() + in_pos, 2);
        in_pos += 2;
        return static_cast<unsigned long>(val);
    };
    auto write_out = [&](unsigned char byte) noexcept {
        out_span.data()[out_pos++] = byte;
    };
    auto copy_from_win = [&](size_t win_pos, unsigned count) noexcept {
        if (!win_span.in_bounds(win_pos, static_cast<size_t>(count)) ||
            !out_span.in_bounds(out_pos, static_cast<size_t>(count))) {
            SAFECPP_TRAP("inflate_fast window copy out of bounds");
        }
        __builtin_memcpy(out_span.data() + out_pos, win_span.data() + win_pos, count);
        out_pos += count;
    };
    auto copy_from_out = [&](size_t dist_val, unsigned count) noexcept {
        if (dist_val == 0 || dist_val > out_pos ||
            !out_span.in_bounds(out_pos, static_cast<size_t>(count))) {
            SAFECPP_TRAP("inflate_fast output copy out of bounds");
        }
        unsigned char* dst = out_span.data() + out_pos;
        const unsigned char* src = dst - dist_val;
        out_pos += count;
        if (dist_val >= static_cast<size_t>(count)) {
            __builtin_memcpy(dst, src, count);
            return;
        }
        if (dist_val == 1u) {
            __builtin_memset(dst, src[0], count);
            return;
        }
        // Exponential doubling copy within proven [dst, dst + count) range.
        __builtin_memcpy(dst, src, dist_val);
        size_t copied = dist_val;
        const size_t total = static_cast<size_t>(count);
        while (copied < total) {
            const size_t step = (total - copied < copied) ? (total - copied) : copied;
            __builtin_memcpy(dst + copied, dst, step);
            copied += step;
        }
    };

    /* decode literals and length/distances until end-of-block or not enough
       input data or output space */
    do {
        if (bits < 15u) {
            hold += read_in2() << bits;
            bits += 16u;
        }
        here = lcode + (hold & lmask);
      dolen:
        op = static_cast<unsigned>(here->bits);
        hold >>= op;
        bits -= op;
        op = static_cast<unsigned>(here->op);
        if (op == 0u) {                         /* literal */
            Tracevv((stderr, here->val >= 0x20 && here->val < 0x7f ?
                    "inflate:         literal '%c'\n" :
                    "inflate:         literal 0x%02x\n", here->val));
            write_out(static_cast<unsigned char>(here->val));
        }
        else if (op & 16u) {                    /* length base */
            len = static_cast<unsigned>(here->val);
            op &= 15u;                          /* number of extra bits */
            if (op) {
                if (bits < op) {
                    hold += static_cast<unsigned long>(read_in()) << bits;
                    bits += 8u;
                }
                len += static_cast<unsigned>(hold) & ((1U << op) - 1U);
                hold >>= op;
                bits -= op;
            }
            Tracevv((stderr, "inflate:         length %u\n", len));
            if (bits < 15u) {
                hold += read_in2() << bits;
                bits += 16u;
            }
            here = dcode + (hold & dmask);
          dodist:
            op = static_cast<unsigned>(here->bits);
            hold >>= op;
            bits -= op;
            op = static_cast<unsigned>(here->op);
            if (op & 16u) {                     /* distance base */
                dist = static_cast<unsigned>(here->val);
                op &= 15u;                      /* number of extra bits */
                if (bits < op) {
                    hold += static_cast<unsigned long>(read_in()) << bits;
                    bits += 8u;
                    if (bits < op) {
                        hold += static_cast<unsigned long>(read_in()) << bits;
                        bits += 8u;
                    }
                }
                dist += static_cast<unsigned>(hold) & ((1U << op) - 1U);
#ifdef INFLATE_STRICT
                if (dist > dmax) {
                    strm->msg = (z_const char *)
                        "invalid distance too far back";
                    state->mode = BAD;
                    break;
                }
#endif
                hold >>= op;
                bits -= op;
                Tracevv((stderr, "inflate:         distance %u\n", dist));
                if (static_cast<size_t>(dist) > out_pos) {  /* copy from window */
                    op = dist - static_cast<unsigned>(out_pos);
                    if (op > whave) {
                        if (state->sane) {
                            strm->msg = (z_const char *)
                                "invalid distance too far back";
                            state->mode = BAD;
                            break;
                        }
#ifdef INFLATE_ALLOW_INVALID_DISTANCE_TOOFAR_ARRR
                        if (len <= op - whave) {
                            do {
                                write_out(0);
                            } while (--len);
                            continue;
                        }
                        len -= op - whave;
                        do {
                            write_out(0);
                        } while (--op > whave);
                        if (op == 0u) {
                            size_t src_pos = out_pos - static_cast<size_t>(dist);
                            do {
                                write_out(out_span[src_pos++]);
                            } while (--len);
                            continue;
                        }
#endif
                    }
                    if (wnext == 0u) {          /* very common case */
                        const size_t win_pos = static_cast<size_t>(wsize) - static_cast<size_t>(op);
                        const unsigned take = op < len ? op : len;
                        copy_from_win(win_pos, take);
                        len -= take;
                        if (len != 0u) {
                            copy_from_out(static_cast<size_t>(dist), len);
                        }
                    }
                    else if (wnext < op) {      /* wrap around window */
                        const size_t win_pos = static_cast<size_t>(wsize) +
                                               static_cast<size_t>(wnext) -
                                               static_cast<size_t>(op);
                        const unsigned tail_avail = op - wnext;
                        const unsigned take_tail = tail_avail < len ? tail_avail : len;
                        copy_from_win(win_pos, take_tail);
                        len -= take_tail;
                        if (len != 0u) {
                            const unsigned take_head = wnext < len ? wnext : len;
                            copy_from_win(0, take_head);
                            len -= take_head;
                        }
                        if (len != 0u) {
                            copy_from_out(static_cast<size_t>(dist), len);
                        }
                    }
                    else {                      /* contiguous in window */
                        const size_t win_pos = static_cast<size_t>(wnext) - static_cast<size_t>(op);
                        const unsigned take = op < len ? op : len;
                        copy_from_win(win_pos, take);
                        len -= take;
                        if (len != 0u) {
                            copy_from_out(static_cast<size_t>(dist), len);
                        }
                    }
                }
                else {
                    copy_from_out(static_cast<size_t>(dist), len);
                }
            }
            else if ((op & 64u) == 0u) {        /* 2nd level distance code */
                here = dcode + here->val + (hold & ((1U << op) - 1U));
                goto dodist;
            }
            else {
                strm->msg = (z_const char *)"invalid distance code";
                state->mode = BAD;
                break;
            }
        }
        else if ((op & 64u) == 0u) {            /* 2nd level length code */
            here = lcode + here->val + (hold & ((1U << op) - 1U));
            goto dolen;
        }
        else if (op & 32u) {                    /* end-of-block */
            Tracevv((stderr, "inflate:         end of block\n"));
            state->mode = TYPE;
            break;
        }
        else {
            strm->msg = (z_const char *)"invalid literal/length code";
            state->mode = BAD;
            break;
        }
    } while (in_pos < in_limit && out_pos < out_limit);

    /* return unused bytes consumed during this inflate_fast() call */
    len = bits >> 3;
    if (static_cast<size_t>(len) > in_pos) {
        len = static_cast<unsigned>(in_pos);
    }
    in_pos -= len;
    bits -= len << 3;
    hold &= (1UL << bits) - 1UL;

    /* update state and return */
    strm->next_in = strm->next_in + in_pos;
    strm->next_out = out_base + out_pos;
    strm->avail_in = static_cast<unsigned>(in_cap - in_pos);
    strm->avail_out = static_cast<unsigned>(out_cap - out_pos);
    state->hold = hold;
    state->bits = bits;
    (void)in;
    (void)last;
    (void)out;
    (void)beg;
    (void)end;
    (void)from;
    return;
#else
    in = strm->next_in;
    last = in + (strm->avail_in - 5);
    out = strm->next_out;
    beg = out - (start - strm->avail_out);
    end = out + (strm->avail_out - 257);
#ifdef INFLATE_STRICT
    dmax = state->dmax;
#endif
    wsize = state->wsize;
    whave = state->whave;
    wnext = state->wnext;
    window = state->window;
    hold = state->hold;
    bits = state->bits;
    lcode = state->lencode;
    dcode = state->distcode;
    lmask = (1U << state->lenbits) - 1;
    dmask = (1U << state->distbits) - 1;

    /* decode literals and length/distances until end-of-block or not enough
       input data or output space */
    do {
        if (bits < 15) {
            hold += (unsigned long)(*in++) << bits;
            bits += 8;
            hold += (unsigned long)(*in++) << bits;
            bits += 8;
        }
        here = lcode + (hold & lmask);
      dolen:
        op = (unsigned)(here->bits);
        hold >>= op;
        bits -= op;
        op = (unsigned)(here->op);
        if (op == 0) {                          /* literal */
            Tracevv((stderr, here->val >= 0x20 && here->val < 0x7f ?
                    "inflate:         literal '%c'\n" :
                    "inflate:         literal 0x%02x\n", here->val));
            *out++ = (unsigned char)(here->val);
        }
        else if (op & 16) {                     /* length base */
            len = (unsigned)(here->val);
            op &= 15;                           /* number of extra bits */
            if (op) {
                if (bits < op) {
                    hold += (unsigned long)(*in++) << bits;
                    bits += 8;
                }
                len += (unsigned)hold & ((1U << op) - 1);
                hold >>= op;
                bits -= op;
            }
            Tracevv((stderr, "inflate:         length %u\n", len));
            if (bits < 15) {
                hold += (unsigned long)(*in++) << bits;
                bits += 8;
                hold += (unsigned long)(*in++) << bits;
                bits += 8;
            }
            here = dcode + (hold & dmask);
          dodist:
            op = (unsigned)(here->bits);
            hold >>= op;
            bits -= op;
            op = (unsigned)(here->op);
            if (op & 16) {                      /* distance base */
                dist = (unsigned)(here->val);
                op &= 15;                       /* number of extra bits */
                if (bits < op) {
                    hold += (unsigned long)(*in++) << bits;
                    bits += 8;
                    if (bits < op) {
                        hold += (unsigned long)(*in++) << bits;
                        bits += 8;
                    }
                }
                dist += (unsigned)hold & ((1U << op) - 1);
#ifdef INFLATE_STRICT
                if (dist > dmax) {
                    strm->msg = (z_const char *)
                        "invalid distance too far back";
                    state->mode = BAD;
                    break;
                }
#endif
                hold >>= op;
                bits -= op;
                Tracevv((stderr, "inflate:         distance %u\n", dist));
                op = (unsigned)(out - beg);     /* max distance in output */
                if (dist > op) {                /* see if copy from window */
                    op = dist - op;             /* distance back in window */
                    if (op > whave) {
                        if (state->sane) {
                            strm->msg = (z_const char *)
                                "invalid distance too far back";
                            state->mode = BAD;
                            break;
                        }
#ifdef INFLATE_ALLOW_INVALID_DISTANCE_TOOFAR_ARRR
                        if (len <= op - whave) {
                            do {
                                *out++ = 0;
                            } while (--len);
                            continue;
                        }
                        len -= op - whave;
                        do {
                            *out++ = 0;
                        } while (--op > whave);
                        if (op == 0) {
                            from = out - dist;
                            do {
                                *out++ = *from++;
                            } while (--len);
                            continue;
                        }
#endif
                    }
                    from = window;
                    if (wnext == 0) {           /* very common case */
                        from += wsize - op;
                        if (op < len) {         /* some from window */
                            len -= op;
                            do {
                                *out++ = *from++;
                            } while (--op);
                            from = out - dist;  /* rest from output */
                        }
                    }
                    else if (wnext < op) {      /* wrap around window */
                        from += wsize + wnext - op;
                        op -= wnext;
                        if (op < len) {         /* some from end of window */
                            len -= op;
                            do {
                                *out++ = *from++;
                            } while (--op);
                            from = window;
                            if (wnext < len) {  /* some from start of window */
                                op = wnext;
                                len -= op;
                                do {
                                    *out++ = *from++;
                                } while (--op);
                                from = out - dist;      /* rest from output */
                            }
                        }
                    }
                    else {                      /* contiguous in window */
                        from += wnext - op;
                        if (op < len) {         /* some from window */
                            len -= op;
                            do {
                                *out++ = *from++;
                            } while (--op);
                            from = out - dist;  /* rest from output */
                        }
                    }
                    while (len > 2) {
                        *out++ = *from++;
                        *out++ = *from++;
                        *out++ = *from++;
                        len -= 3;
                    }
                    if (len) {
                        *out++ = *from++;
                        if (len > 1)
                            *out++ = *from++;
                    }
                }
                else {
                    from = out - dist;          /* copy direct from output */
                    do {                        /* minimum length is three */
                        *out++ = *from++;
                        *out++ = *from++;
                        *out++ = *from++;
                        len -= 3;
                    } while (len > 2);
                    if (len) {
                        *out++ = *from++;
                        if (len > 1)
                            *out++ = *from++;
                    }
                }
            }
            else if ((op & 64) == 0) {          /* 2nd level distance code */
                here = dcode + here->val + (hold & ((1U << op) - 1));
                goto dodist;
            }
            else {
                strm->msg = (z_const char *)"invalid distance code";
                state->mode = BAD;
                break;
            }
        }
        else if ((op & 64) == 0) {              /* 2nd level length code */
            here = lcode + here->val + (hold & ((1U << op) - 1));
            goto dolen;
        }
        else if (op & 32) {                     /* end-of-block */
            Tracevv((stderr, "inflate:         end of block\n"));
            state->mode = TYPE;
            break;
        }
        else {
            strm->msg = (z_const char *)"invalid literal/length code";
            state->mode = BAD;
            break;
        }
    } while (in < last && out < end);

    /* return unused bytes (on entry, bits < 8, so in won't go too far back) */
    len = bits >> 3;
    in -= len;
    bits -= len << 3;
    hold &= (1U << bits) - 1;

    /* update state and return */
    strm->next_in = in;
    strm->next_out = out;
    strm->avail_in = (unsigned)(in < last ? 5 + (last - in) : 5 - (in - last));
    strm->avail_out = (unsigned)(out < end ?
                                 257 + (end - out) : 257 - (out - end));
    state->hold = hold;
    state->bits = bits;
    return;
#endif
}

/*
   inflate_fast() speedups that turned out slower (on a PowerPC G3 750CXe):
   - Using bit fields for code structure
   - Different op definition to avoid & for extra bits (do & for table bits)
   - Three separate decoding do-loops for direct, window, and wnext == 0
   - Special case for distance > 1 copies to do overlapped load and store copy
   - Explicit branch predictions (based on measured branch probabilities)
   - Deferring match copy and interspersed it with decoding subsequent codes
   - Swapping literal/length else
   - Swapping window/direct else
   - Larger unrolled copy loops (three is about right)
   - Moving len -= 3 statement into middle of loop
 */

#endif /* !ASMINF */
