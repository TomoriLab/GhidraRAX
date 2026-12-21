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
// 8028ec436f2d9376525352dd38ed9ed6b9f6be10, lines 42-54 and 82-94.
// Replace C type specialization with explicit masks. Reconstruct the hidden
// operand at guest width and derive low-byte parity without a generated table.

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
