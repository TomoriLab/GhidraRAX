/*
 *  x86 condition code helpers
 *
 *  Copyright (c) 2008 Fabrice Bellard
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, see <http://www.gnu.org/licenses/>.
 */
// SPDX-License-Identifier: LGPL-2.1-or-later
// Adapted on 2026-12-21 from Unicorn 2.1.4, qemu/target/i386/cc_helper_template.h,
// 8028ec436f2d9376525352dd38ed9ed6b9f6be10, lines 42-54, 61-74, 82-94, 103-116,
// 126-138, 139-154, 155-170, 171-184, 190-206 and 207-219.
// Replace C type specialization with explicit masks. Reconstruct the hidden
// operand at guest width and derive low-byte parity without a generated table.
// The caller marks AF undefined for logic, shift and multiply results, which
// upstream computes as zero.

fn pack(width: u8, dst: u64, carry: bool, auxiliary: u64, overflow: u64) -> u16 {
    let cf = u16::from(carry);
    let pf = u16::from((dst as u8).count_ones().is_multiple_of(2)) << 2;
    let af = (auxiliary & 0x10) as u16;
    let zf = u16::from(dst == 0) << 6;
    let sf = (((dst >> (width - 1)) & 1) as u16) << 7;
    let of = (((overflow >> (width - 1)) & 1) as u16) << 11;
    cf | pf | af | zf | sf | of
}

pub fn compute_all_add(width: u8, dst: u64, src1: u64) -> u16 {
    let mask = u64::MAX >> (64 - width);
    let dst = dst & mask;
    let src1 = src1 & mask;
    let src2 = dst.wrapping_sub(src1) & mask;
    pack(
        width,
        dst,
        dst < src1,
        dst ^ src1 ^ src2,
        !(src1 ^ src2) & (src1 ^ dst),
    )
}

pub fn compute_all_adc(width: u8, dst: u64, src1: u64, carry: bool) -> u16 {
    let mask = u64::MAX >> (64 - width);
    let dst = dst & mask;
    let src1 = src1 & mask;
    let src2 = dst.wrapping_sub(src1).wrapping_sub(u64::from(carry)) & mask;
    pack(
        width,
        dst,
        if carry { dst <= src1 } else { dst < src1 },
        dst ^ src1 ^ src2,
        !(src1 ^ src2) & (src1 ^ dst),
    )
}

pub fn compute_all_sbb(width: u8, dst: u64, src2: u64, borrow: bool) -> u16 {
    let mask = u64::MAX >> (64 - width);
    let dst = dst & mask;
    let src2 = src2 & mask;
    let src1 = dst.wrapping_add(src2).wrapping_add(u64::from(borrow)) & mask;
    pack(
        width,
        dst,
        src1 < src2 || (borrow && src1 == src2),
        dst ^ src1 ^ src2,
        (src1 ^ src2) & (src1 ^ dst),
    )
}

pub fn compute_all_sub(width: u8, dst: u64, src2: u64) -> u16 {
    let mask = u64::MAX >> (64 - width);
    let dst = dst & mask;
    let src2 = src2 & mask;
    let src1 = dst.wrapping_add(src2) & mask;
    pack(
        width,
        dst,
        src1 < src2,
        dst ^ src1 ^ src2,
        (src1 ^ src2) & (src1 ^ dst),
    )
}

pub fn compute_all_logic(width: u8, dst: u64) -> u16 {
    let mask = u64::MAX >> (64 - width);
    let dst = dst & mask;
    pack(width, dst, false, 0, 0)
}

pub fn compute_all_inc(width: u8, dst: u64, carry: bool) -> u16 {
    let mask = u64::MAX >> (64 - width);
    let dst = dst & mask;
    let src1 = dst.wrapping_sub(1) & mask;
    let sign = 1u64 << (width - 1);
    pack(
        width,
        dst,
        carry,
        dst ^ src1 ^ 1,
        u64::from(dst == sign) << (width - 1),
    )
}

pub fn compute_all_dec(width: u8, dst: u64, carry: bool) -> u16 {
    let mask = u64::MAX >> (64 - width);
    let dst = dst & mask;
    let src1 = dst.wrapping_add(1) & mask;
    let sign = 1u64 << (width - 1);
    pack(
        width,
        dst,
        carry,
        dst ^ src1 ^ 1,
        u64::from(dst == sign - 1) << (width - 1),
    )
}

pub fn compute_all_shl(width: u8, dst: u64, before: u64) -> u16 {
    let mask = u64::MAX >> (64 - width);
    let dst = dst & mask;
    let before = before & mask;
    pack(width, dst, before >> (width - 1) != 0, 0, before ^ dst)
}

pub fn compute_all_sar(width: u8, dst: u64, before: u64) -> u16 {
    let mask = u64::MAX >> (64 - width);
    let dst = dst & mask;
    let before = before & mask;
    pack(width, dst, before & 1 != 0, 0, before ^ dst)
}

pub fn compute_all_mul(width: u8, dst: u64, high_nonzero: bool) -> u16 {
    let mask = u64::MAX >> (64 - width);
    let dst = dst & mask;
    pack(
        width,
        dst,
        high_nonzero,
        0,
        u64::from(high_nonzero) << (width - 1),
    )
}
